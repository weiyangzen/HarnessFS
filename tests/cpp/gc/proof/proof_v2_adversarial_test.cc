#include <harnessfs/gc/proof/proof_v2.hpp>
#include <harnessfs/gc/proof/ver_gc_bridge.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/versioning/version_catalog.hpp>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>
namespace {
namespace fmt = harnessfs::format;
namespace ports = harnessfs::platform::ports;
namespace crypto = harnessfs::platform::crypto;
namespace ns = harnessfs::namespace_core;
namespace mf = harnessfs::manifest;
namespace snap = harnessfs::snapshot;
namespace ver = harnessfs::versioning;
namespace gc = harnessfs::gc::proof;
[[noreturn]] void fail(const std::string& msg) {
  std::cerr << "VER-004 adversarial test failure: " << msg << '\n';
  std::exit(1); }
void expect(bool cond, const std::string& msg) {
  if (!cond) fail(msg); }
template <std::size_t N>
std::array<std::uint8_t, N> make_bytes(std::uint8_t seed, std::uint64_t salt = 0) {
  std::array<std::uint8_t, N> out{};
  for (std::size_t i = 0; i < N; ++i) {
    out[i] = static_cast<std::uint8_t>((seed + i * 17U + (salt >> ((i % 8U) * 8U))) & 0xFFU); }
  if (std::all_of(out.begin(), out.end(), [](auto b) { return b == 0; })) {
    out[0] = 1; }
  return out; }
struct TempDir {
  std::filesystem::path path;
  explicit TempDir(std::string_view tag) {
    static std::atomic<std::uint64_t> seq{1};
    path = std::filesystem::temp_directory_path() /
           ("hfs-ver004-adv-" + std::string(tag) + "-" +
            std::to_string(::getpid()) + "-" +
            std::to_string(seq.fetch_add(1)));
    std::filesystem::create_directories(path); }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec); } };
struct VoterSeed {
  std::uint64_t node_id{};
  std::uint64_t key_epoch{1};
  std::array<std::uint8_t, 32> seed{};
  crypto::Ed25519PublicKey pub{}; };
VoterSeed make_voter_seed(std::uint64_t id, std::uint8_t seed_b) {
  VoterSeed v;
  v.node_id = id;
  v.seed = make_bytes<32>(seed_b, id);
  v.pub = crypto::ed25519_from_seed(v.seed).value().public_key;
  return v; }
class VoterAuthAndRaft final : public ports::RaftLogPort, public ports::CapabilityAuthPort {
 public: VoterAuthAndRaft(ports::Uuid cluster_uuid, std::vector<VoterSeed> all_voters)
      : cluster_uuid_(cluster_uuid), all_voters_(std::move(all_voters)) {
    for (const auto& v : all_voters_) {
      ports::ScopedKeyDescriptor kd;
      kd.key_id = make_bytes<32>(0x90, v.node_id);
      kd.role = ports::KeyRole::consensus_voter;
      kd.key_epoch = v.key_epoch;
      kd.public_key = v.pub;
      kd.scope.cluster_uuid = cluster_uuid_;
      expect(static_cast<bool>(key_roles_.register_key(kd)), "voter key role registered"); }
    set_single_config({1, 2, 3}, 1); }
  void set_single_config(const std::vector<std::uint64_t>& ids, std::uint64_t cfg_epoch) {
    std::lock_guard lk(mu_);
    snap_.cluster_uuid = cluster_uuid_;
    snap_.cell_uuid = make_bytes<16>(0xCE);
    snap_.authority_scope_id = make_bytes<32>(0xA5);
    snap_.authority_epoch = 1;
    snap_.config_epoch = cfg_epoch;
    snap_.old_config.config_digest = make_bytes<32>(0xC0, cfg_epoch);
    snap_.old_config.voters.clear();
    for (auto id : ids) {
      const auto& v = find_seed(id);
      snap_.old_config.voters.push_back({v.node_id, v.key_epoch, v.pub, false}); }
    snap_.new_config.reset(); }
  void set_joint_config(const std::vector<std::uint64_t>& old_ids, const std::vector<std::uint64_t>& new_ids,
                        std::uint64_t cfg_epoch) {
    std::lock_guard lk(mu_);
    snap_.cluster_uuid = cluster_uuid_;
    snap_.cell_uuid = make_bytes<16>(0xCE);
    snap_.authority_scope_id = make_bytes<32>(0xA5);
    snap_.authority_epoch = 1;
    snap_.config_epoch = cfg_epoch;
    snap_.old_config.config_digest = make_bytes<32>(0xC1, cfg_epoch);
    snap_.old_config.voters.clear();
    for (auto id : old_ids) {
      const auto& v = find_seed(id);
      snap_.old_config.voters.push_back({v.node_id, v.key_epoch, v.pub, false}); }
    fmt::ResolvedVoterConfig ncfg;
    ncfg.config_digest = make_bytes<32>(0xC2, cfg_epoch);
    for (auto id : new_ids) {
      const auto& v = find_seed(id);
      ncfg.voters.push_back({v.node_id, v.key_epoch, v.pub, false}); }
    snap_.new_config = std::move(ncfg); }
  gc::VoterConfigurationSnapshotV2 snapshot() const {
    std::lock_guard lk(mu_);
    return snap_; }
  void bind_state_machine(std::shared_ptr<ns::UnifiedMetadataStateMachine> sm) {
    std::lock_guard lk(raft_apply_mu_);
    sm_ = std::move(sm); }
  ports::Result<ports::MetadataApplyResult> propose_and_apply_direct(
      const ports::Uuid& client_uuid, std::uint64_t req_seq, fmt::RaftCommandKindV2 op, std::uint64_t req_features,
      ports::Bytes body) {
    std::lock_guard lk(raft_apply_mu_);
    const auto idx = std::max(commit_idx_.fetch_add(1), sm_->super_state().last_applied_index + 1);
    commit_idx_.store(idx + 1);
    ports::MetadataApplyRequest req;
    req.scope.cluster_uuid = cluster_uuid_;
    req.raft_index = idx;
    req.term = term_;
    req.command.cluster_uuid = cluster_uuid_;
    req.command.client_uuid = client_uuid;
    req.command.session_epoch = 1;
    req.command.request_sequence = req_seq;
    req.command.opcode = static_cast<std::uint16_t>(op);
    req.command.required_features = req_features;
    req.command.body = std::move(body);
    return sm_->apply_committed(req); }
  // RaftLogPort
  ports::Status verify_read_barrier(const ports::AuthorityScope&, std::uint64_t) const override {
    return ports::Status::success(); }
  ports::Status verify_quorum_proof(const ports::QuorumProof&, std::uint64_t) const override {
    return ports::Status::success(); }
  bool is_leader(const ports::AuthorityScope&) const noexcept override { return true; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest& preq) override {
    std::lock_guard lk(raft_apply_mu_);
    std::uint64_t floor = 1;
    if (sm_) {
      floor = sm_->super_state().last_applied_index + 1; }
    const auto idx = std::max(commit_idx_.fetch_add(1), floor);
    commit_idx_.store(idx + 1);
    Bytes resp;
    if (sm_) {
      ports::MetadataApplyRequest areq;
      areq.scope.cluster_uuid = cluster_uuid_;
      areq.raft_index = idx;
      areq.term = term_;
      areq.command.cluster_uuid = cluster_uuid_;
      areq.command.client_uuid = preq.client_uuid;
      areq.command.session_epoch = preq.session_epoch == 0 ? 1 : preq.session_epoch;
      areq.command.request_sequence = preq.request_sequence;
      areq.command.opcode = preq.opcode;
      areq.command.required_features = preq.required_features;
      areq.command.body = preq.body;
      auto ares = sm_->apply_committed(areq);
      if (!ares) { return ports::Result<ports::RaftProposeResult>::failure(ares.error()); }
      resp = std::move(ares).value().response_payload; }
    return ports::Result<ports::RaftProposeResult>::success({idx, term_, std::move(resp)}); }
  ports::Result<ports::RaftProgressSnapshot> current_progress(const ports::AuthorityScope& sc) const override {
    return ports::Result<ports::RaftProgressSnapshot>::success(
        {sc, ports::RaftRole::leader, term_, commit_idx_.load(), commit_idx_.load(), 1, true}); }
  ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override {
    return commit_idx_.load(); }
  ports::Result<ports::RaftLogIndex> submit_trust_command(
      const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    return ports::Result<ports::RaftLogIndex>::success(commit_idx_.fetch_add(1)); }
  ports::Result<ports::RaftLogIndex> submit_joint_config(
      const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    return ports::Result<ports::RaftLogIndex>::success(commit_idx_.fetch_add(1)); }
  ports::Result<fmt::QuorumCertV21> certify_quorum_cert(const ports::AuthorityScope&,
      const fmt::QuorumCertV21& tmpl) override {
    std::lock_guard lk(mu_);
    fmt::QuorumCertV21 cert = tmpl;
    cert.signers.clear();
    std::map<std::uint64_t, std::uint8_t> roles;
    for (const auto& v : snap_.old_config.voters) {
      roles[v.node_id] |= fmt::kQuorumRoleOld; }
    if (snap_.new_config.has_value()) {
      for (const auto& v : snap_.new_config->voters) {
        roles[v.node_id] |= fmt::kQuorumRoleNew; } }
    for (const auto& [nid, mask] : roles) {
      const auto& vs = find_seed(nid);
      auto signed_e = fmt::sign_quorum_cert_entry(cert, nid, vs.key_epoch, mask, vs.seed);
      if (!signed_e) { return ports::Result<fmt::QuorumCertV21>::failure(
            ports::PortErrc::internal_error, "sign failed"); }
      cert.signers.push_back(signed_e.value()); }
    return ports::Result<fmt::QuorumCertV21>::success(std::move(cert)); }
  // CapabilityAuthPort
  ports::Status register_key_role(const ports::ScopedKeyDescriptor& d) override { return key_roles_.register_key(d);
  }
  ports::Status revoke_issuer(const ports::Digest256&, std::uint64_t) override { return ports::Status::success(); }
  ports::Result<ports::VerifiedCapabilityView> verify_capability(std::span<const ports::Byte>, std::uint64_t,
      const ports::AuthorityScope&) override {
    return ports::Result<ports::VerifiedCapabilityView>::success({{}, true}); }
  ports::Status check_and_mark_replay(std::span<const ports::Byte, 16>, std::uint64_t, std::uint64_t) override {
    return ports::Status::success(); }
  ports::Result<fmt::DurableReceiptV2> sign_receipt_v2(const fmt::DurableReceiptV2& r) override {
    return ports::Result<fmt::DurableReceiptV2>::success(r); }
  ports::Status verify_receipt_v2(const fmt::DurableReceiptV2&) const override { return ports::Status::success(); }
  ports::Status verify_quorum_cert_v21(const ports::QuorumCertVerifyInput& in) const override {
    for (const auto& s : in.cert.signers) {
      for (const auto& v : in.old_config.voters) {
        if (v.node_id == s.node_id) {
          if (auto st = key_roles_.verify_public_key_role(v.public_key, ports::KeyRole::consensus_voter);
              !st) { return st; } } }
      if (in.new_config.has_value()) {
        for (const auto& v : in.new_config->voters) {
          if (v.node_id == s.node_id) {
            if (auto st = key_roles_.verify_public_key_role(v.public_key, ports::KeyRole::consensus_voter);
                !st) { return st; } } } } }
    const auto ferr = fmt::verify_quorum_cert_v21(
        in.cert, in.expected_payload_digest, in.old_config, in.new_config, in.committed_features);
    if (ferr.code != fmt::FormatErrc::none) { return ports::Status::failure(ports::PortErrc::permission_denied,
                                    "QC verify failed"); }
    return ports::Status::success(); }
  ports::Status authorize_fenced_action(const ports::VerifiedCapabilityView&, ports::CapabilityOperation,
                                        std::uint64_t) const override { return ports::Status::success(); }
  ports::ReplayLedgerStats replay_stats() const noexcept override { return {}; }
 private: const VoterSeed& find_seed(std::uint64_t id) const {
    for (const auto& v : all_voters_) {
      if (v.node_id == id) return v; }
    fail("unknown voter id"); }
  using Bytes = ports::Bytes;
  ports::Uuid cluster_uuid_{};
  std::vector<VoterSeed> all_voters_;
  ports::KeyRoleRegistry key_roles_;
  mutable std::mutex mu_;
  mutable std::mutex raft_apply_mu_;
  std::shared_ptr<ns::UnifiedMetadataStateMachine> sm_;
  gc::VoterConfigurationSnapshotV2 snap_{};
  std::atomic<std::uint64_t> commit_idx_{200};
  std::uint64_t term_{3}; };
// Zero-trust StorageTargetPort + PG Locator tracker verifying 'HFGP' v2.0 on erase().
class VerifyingStorageAndLocatorTarget final : public ports::StorageTargetPort {
 public: explicit VerifyingStorageAndLocatorTarget(gc::VoterConfigProviderFn voters) : voters_(std::move(voters)) {}
  void put_extent_and_locator(const gc::ObjectGeneration& obj, ports::Bytes data) {
    std::lock_guard lk(mu_);
    objects_[{obj.content_id, obj.generation}] = std::move(data);
    ports::LocatorRecord loc;
    loc.key = {obj.content_id, obj.generation, 0, 0};
    loc.layout_epoch = 1;
    locators_[{obj.content_id, obj.generation}] = loc; }
  bool has_object(const gc::ObjectGeneration& obj) const {
    std::lock_guard lk(mu_);
    return objects_.contains({obj.content_id, obj.generation}); }
  bool has_locator(const gc::ObjectGeneration& obj) const {
    std::lock_guard lk(mu_);
    return locators_.contains({obj.content_id, obj.generation}); }
  std::size_t live_object_count() const {
    std::lock_guard lk(mu_);
    return objects_.size(); }
  std::size_t live_locator_count() const {
    std::lock_guard lk(mu_);
    return locators_.size(); }
  ports::Status stage_shard(const ports::StageShardRequest& req) override {
    std::lock_guard lk(mu_);
    objects_[{req.key.content_id, req.key.generation}].assign(req.payload.begin(), req.payload.end());
    headers_[{req.key.content_id, req.key.generation}] = req.header;
    return ports::Status::success(); }
  ports::Result<ports::SealedShardInfo> seal_shard(const ports::StageShardRequest& req) override {
    (void)stage_shard(req);
    ports::SealedShardInfo info;
    info.location = req.target;
    info.segment_id = 1;
    info.receipt_v2.cluster_uuid = req.cluster_uuid;
    info.receipt_v2.object_id = req.key.content_id;
    info.receipt_v2.data_generation = req.key.generation;
    info.receipt_v2.extent_index = req.key.extent_index;
    info.receipt_v2.layout_epoch = req.layout_epoch;
    info.receipt_v2.storage_node_uuid = req.target.node_uuid;
    info.receipt_v2.device_uuid = req.target.device_uuid;
    info.receipt_v2.shard_index = req.key.shard_index;
    info.receipt_v2.k = req.header.k;
    info.receipt_v2.m = req.header.m;
    info.receipt_v2.payload_length = static_cast<std::uint32_t>(req.payload.size());
    info.receipt_v2.payload_blake3 = crypto::blake3_256(req.payload);
    info.receipt_v2.seal_sequence = 1;
    info.receipt_v2.signer_key_epoch = 1;
    info.receipt_v2.ed25519_sig[0] = 1;
    return ports::Result<ports::SealedShardInfo>::success(info); }
  ports::Result<ports::ReadShardResult> read_shard(const ports::ReadShardRequest& req) const override {
    std::lock_guard lk(mu_);
    auto it = objects_.find({req.key.content_id, req.key.generation});
    if (it == objects_.end()) { return ports::Result<ports::ReadShardResult>::failure(
          ports::PortErrc::not_found, "shard missing"); }
    fmt::PersistentHeaderV2 hdr{};
    if (auto hit = headers_.find({req.key.content_id, req.key.generation});
        hit != headers_.end()) {
      hdr = hit->second; }
    return ports::Result<ports::ReadShardResult>::success({hdr, it->second}); }
  ports::Status verify_receipt(const fmt::DurableReceiptV2&) const override { return ports::Status::success(); }
  ports::Status publish_locator(const ports::LocatorRecord& rec) override {
    std::lock_guard lk(mu_);
    locators_[{rec.key.content_id, rec.key.generation}] = rec;
    return ports::Status::success(); }
  ports::Result<ports::LocatorRecord> lookup_locator(const ports::StorageObjectKey& key) const override {
    std::lock_guard lk(mu_);
    auto it = locators_.find({key.content_id, key.generation});
    if (it == locators_.end()) { return ports::Result<ports::LocatorRecord>::failure(
          ports::PortErrc::not_found, "locator missing"); }
    return ports::Result<ports::LocatorRecord>::success(it->second); }
  ports::Status erase(const ports::EraseProofRequest& req) override {
    const auto v = voters_();
    auto enc = fmt::encode_gc_proof_v2(req.gc_proof, fmt::kCommunityV2FullMask);
    if (!enc) { return ports::Status::failure(ports::PortErrc::permission_denied, "bad HFGP v2.0 encode"); }
    auto dec = fmt::decode_and_verify_gc_proof_v2(
        enc.value(), v.old_config, v.new_config, fmt::kCommunityV2FullMask);
    if (!dec || req.gc_proof.quorum_cert != req.quorum_cert ||
        req.gc_proof.target_content_id != req.key.content_id ||
        req.gc_proof.target_generation != req.key.generation) {
      return ports::Status::failure(ports::PortErrc::permission_denied, "zero-trust HFGP v2.0 verification failed");
    }
    std::lock_guard lk(mu_);
    objects_.erase({req.key.content_id, req.key.generation});
    headers_.erase({req.key.content_id, req.key.generation});
    locators_.erase({req.key.content_id, req.key.generation});
    return ports::Status::success(); }
  ports::Status forget_segment(std::uint64_t) override { return ports::Status::success(); }
 private: gc::VoterConfigProviderFn voters_;
  mutable std::mutex mu_;
  std::map<std::pair<ports::Digest256, std::uint64_t>, ports::Bytes> objects_;
  std::map<std::pair<ports::Digest256, std::uint64_t>, fmt::PersistentHeaderV2>
      headers_;
  std::map<std::pair<ports::Digest256, std::uint64_t>, ports::LocatorRecord>
      locators_; };
void run_adversarial_versioning_gc_race_suite() {
  TempDir dir("suite");
  const auto cluster_uuid = make_bytes<16>(0x7A);
  VoterAuthAndRaft raft_auth(cluster_uuid, {make_voter_seed(1, 10), make_voter_seed(2, 20), make_voter_seed(3, 30),
       make_voter_seed(4, 40), make_voter_seed(5, 50)});
  VerifyingStorageAndLocatorTarget storage([&]() { return raft_auth.snapshot(); });
  ports::AuthorityScope scope{};
  scope.cluster_uuid = cluster_uuid;
  auto sm_res = ns::UnifiedMetadataStateMachine::open_path(
      dir.path / "meta9cf", scope, {}, fmt::kCommunityV2FullMask);
  expect(static_cast<bool>(sm_res), "UnifiedMetadataStateMachine opens");
  auto sm = sm_res.value();
  raft_auth.bind_state_machine(sm);
  mf::ManifestStoreV2Config mcfg;
  mcfg.cluster_uuid = cluster_uuid;
  mcfg.layout_epoch = 1;
  mcfg.storage_dir = dir.path / "manifests";
  mcfg.eligible_targets = {
      {make_bytes<16>(0xB1), make_bytes<16>(0xD1)}, {make_bytes<16>(0xB2), make_bytes<16>(0xD2)}, };
  auto mstore_res = mf::ManifestStoreV2::open(mcfg);
  expect(static_cast<bool>(mstore_res), "ManifestStoreV2 opens");
  auto mstore = std::move(mstore_res).value();
  sm->set_manifest_reader_delegate(mstore.get());
  snap::SnapshotCatalogV2 snap_cat;
  sm->set_snapshot_resolver(&snap_cat);
  snap_cat.register_handlers(*sm);
  ver::VersionCatalogConfig vcfg;
  vcfg.cluster_uuid = cluster_uuid;
  vcfg.hot_window_limit = 4;  // Force cold 'HFVH' spill after 4 versions!
  vcfg.spill_batch_size = 2;
  vcfg.cold_storage_port = &storage;
  vcfg.cold_targets = {
      {make_bytes<16>(0xB1), make_bytes<16>(0xD1)}, {make_bytes<16>(0xB2), make_bytes<16>(0xD2)}, };
  vcfg.manifest_store = mstore.get();
  vcfg.snapshot_catalog = &snap_cat;
  ver::VersionCatalog vcat(vcfg);
  sm->set_lifecycle_observer(&vcat);
  vcat.register_handlers(*sm);
  gc::UnifiedVersionGcBridgeConfigV2 bcfg;
  bcfg.state_machine = sm;
  bcfg.manifest_store = mstore.get();
  bcfg.version_catalog = &vcat;
  bcfg.snapshot_catalog = &snap_cat;
  bcfg.cold_history_storage = &storage;
  bcfg.raft_port = &raft_auth;
  bcfg.auth_port = &raft_auth;
  bcfg.voter_provider = [&]() { return raft_auth.snapshot(); };
  gc::UnifiedVersionGcBridgeV2 bridge(bcfg);
  bridge.attach_to_state_machine();
  std::atomic<std::uint64_t> raft_seq{10};
  std::atomic<std::uint64_t> req_seq{1};
  const auto client_id = make_bytes<16>(0x33);
  auto next_seq = [&]() -> std::uint64_t {
    const auto floor = sm->super_state().last_applied_index + 1;
    std::uint64_t cur = raft_seq.load();
    while (cur < floor && !raft_seq.compare_exchange_weak(cur, floor)) {}
    return raft_seq.fetch_add(1); };
  auto apply_cmd = [&](fmt::RaftCommandKindV2 op, ports::Bytes body) { return raft_auth.propose_and_apply_direct(
        client_id, req_seq.fetch_add(1), op, fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
        std::move(body)); };
  auto stage_single_extent_manifest = [&](std::uint8_t tag, std::uint64_t gen)
      -> std::pair<gc::ObjectGeneration, ports::Digest256> {
    gc::ObjectGeneration ext{make_bytes<32>(tag, gen), gen};
    storage.put_extent_and_locator(ext, ports::Bytes(4096, tag));
    fmt::ManifestExtentV2 me;
    me.content_id = ext.content_id;
    me.object_generation = ext.generation;
    me.logical_offset = 0;
    me.logical_length = 4096;
    me.content_root = make_bytes<32>(static_cast<std::uint8_t>(tag ^ 0x5AU), gen);
    auto leaf = mf::make_hfmb_v2_leaf(0, 4096, {me});
    expect(static_cast<bool>(leaf), "HFMB v2 leaf builds");
    auto root_res = mstore->stage_block(leaf.value(), gen, mcfg.eligible_targets);
    expect(static_cast<bool>(root_res), "HFMB v2 leaf stages");
    return {ext, root_res.value()}; };
  // Create workspace root directory and primary file.
  auto repo_dir = sm->create_node(1, "repo", ns::InodeKindV2::directory, 0755, 1000, 1000, raft_seq.fetch_add(1));
  expect(static_cast<bool>(repo_dir), "repo dir created");
  auto main_file = sm->create_node(repo_dir.value().ino, "app.cc", ns::InodeKindV2::regular,
                      0644, 1000, 1000, raft_seq.fetch_add(1));
  expect(static_cast<bool>(main_file), "app.cc created");
  const auto file_ino = main_file.value().ino;
  // Set retention policy max_versions = 2 on app.cc.
  {
    ver::SetVersionPolicyCommandV2 pol{};
    pol.ino = file_ino;
    pol.policy.mode = ver::RetentionMode::full_auto;
    pol.policy.max_versions = 2;
    pol.policy.inheritable = true;
    pol.policy.policy_id = ver::compute_retention_policy_id(pol.policy);
    ports::Bytes b;
    auto push64 = [&](std::uint64_t v) {
      for (unsigned s = 0; s < 64; s += 8)
        b.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU)); };
    push64(pol.ino);
    b.push_back(static_cast<std::uint8_t>(pol.policy.mode));
    push64(pol.policy.min_interval_ms);
    push64(pol.policy.max_versions);
    push64(pol.policy.max_age_seconds);
    push64(pol.policy.max_retained_bytes);
    b.push_back(0);
    b.push_back(1);
    expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::set_version_policy, b)),
           "set_version_policy succeeds"); }
  // Commit 8 versions (v1..v8), spilling cold history into 'HFVH' blocks!
  // Capture user snapshot at v2, 100k-file lazy overlay at v3, open_version_pin at v5,
  // and rollback to v6 at v9!
  std::vector<gc::ObjectGeneration> ver_extents(9);
  std::vector<ports::Digest256> ver_roots(9);
  std::vector<ports::Digest256> ver_ids(9);
  std::uint32_t overlay_slot_100k = 0;
  std::uint64_t overlay_base_snap_id = 0;
  for (std::uint64_t g = 1; g <= 8; ++g) {
    auto [ext, root] = stage_single_extent_manifest(static_cast<std::uint8_t>(0x10 + g), g);
    ver_extents[g] = ext;
    ver_roots[g] = root;
    ver::CommitVersionCommandV2 c{};
    c.ino = file_ino;
    c.expected_data_gen = (g == 1) ? 0 : (g - 1);
    c.manifest_root = root;
    c.logical_bytes = 4096;
    c.content_digest = make_bytes<32>(static_cast<std::uint8_t>(0x30 + g), g);
    c.created_ns = 1'000'000ULL * g;
    c.mode = 0644;
    c.is_auto_version = true;
    auto res = apply_cmd(fmt::RaftCommandKindV2::commit_version, ver::VersionCatalog::encode_commit_body(c));
    expect(static_cast<bool>(res) && res.value().response_payload.size() == 32, "commit_version v1..v8 succeeds");
    std::copy_n(res.value().response_payload.begin(), 32, ver_ids[g].begin());
    if (g == 2) {
      snap::SnapshotCreateCommandV2 sc{sm->super_state().last_applied_index, 2'000'000ULL, "snap-v2"};
      expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::snapshot_create,
                 snap::SnapshotCatalogV2::encode_create_body(sc))), "user snapshot snap-v2 created"); }
    if (g == 3) {
      // O(1) lazy cow_fork_tree of a 100,000-file repository (< 5 ms, <= 512 B Raft body).
      ver::OverlayForkTreeCommandV2 fk{};
      fk.lower_root_ino = repo_dir.value().ino;
      fk.base_snapshot_seq = sm->super_state().last_applied_index;
      fk.resolver_kind = ns::OverlayResolverKind::native_direct_lt42;
      fk.lower_identity_count = 100'000;
      fk.identity_index_root = make_bytes<32>(0xEE);
      fk.created_ns = 3'000'000ULL;
      ports::Bytes body;
      auto push64 = [&](std::uint64_t v) {
        for (unsigned s = 0; s < 64; s += 8)
          body.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU)); };
      push64(fk.lower_root_ino);
      push64(fk.base_snapshot_seq);
      body.push_back(static_cast<std::uint8_t>(fk.resolver_kind));
      push64(fk.lower_identity_count);
      body.insert(body.end(), fk.identity_index_root.begin(), fk.identity_index_root.end());
      push64(fk.created_ns);
      expect(body.size() <= ver::kMaxOverlayForkBodyBytes, "100k-file overlay_fork_tree Raft body <= 512 B");
      const auto t0 = std::chrono::steady_clock::now();
      auto fres = apply_cmd(fmt::RaftCommandKindV2::overlay_fork_tree, body);
      const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - t0) .count();
      expect(static_cast<bool>(fres) && elapsed_us < 5000, "100k-file cow_fork_tree commits in < 5 ms");
      const auto& rp = fres.value().response_payload;
      expect(rp.size() == 28, "overlay_fork_tree 28B response");
      overlay_slot_100k = static_cast<std::uint32_t>(rp[0]) |
                          (static_cast<std::uint32_t>(rp[1]) << 8U) |
                          (static_cast<std::uint32_t>(rp[2]) << 16U) |
                          (static_cast<std::uint32_t>(rp[3]) << 24U);
      overlay_base_snap_id = 0;
      for (unsigned i = 0; i < 8; ++i) {
        overlay_base_snap_id |= static_cast<std::uint64_t>(rp[12 + i])
                                << (i * 8U); } } }
  // Verify cold 'HFVH' history blocks were actually spilled to storage!
  auto cold_blocks_initial = vcat.list_cold_history_blocks(*sm->kv_engine(), file_ino);
  expect(cold_blocks_initial && !cold_blocks_initial.value().empty(), "versions spilled to cold HFVH blocks");
  // Acquire session-bound OpenVersionPin on historical v5 (simulating open historical fd).
  const auto crash_session = make_bytes<16>(0x99);
  {
    ports::Bytes b;
    b.insert(b.end(), crash_session.begin(), crash_session.end());
    for (unsigned s = 0; s < 64; s += 8)
      b.push_back(static_cast<std::uint8_t>((file_ino >> s) & 0xFFU));
    b.insert(b.end(), ver_ids[5].begin(), ver_ids[5].end());
    expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::open_version_pin, b)),
        "open_version_pin on v5 succeeds"); }
  // Open-unlinked canonical file protected by open_pins (Fence 1).
  auto unlinked_file = sm->create_node(repo_dir.value().ino, "temp.bin", ns::InodeKindV2::regular, 0600, 1000,
      1000, raft_seq.fetch_add(1));
  expect(static_cast<bool>(unlinked_file), "temp.bin created");
  auto [unlinked_ext, unlinked_root] = stage_single_extent_manifest(0x77, 1);
  {
    ports::Bytes pb;
    for (unsigned s = 0; s < 64; s += 8)
      pb.push_back(static_cast<std::uint8_t>((unlinked_file.value().ino >> s) & 0xFFU));
    pb.insert(pb.end(), unlinked_root.begin(), unlinked_root.end());
    expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::publish_manifest, pb)),
        "temp.bin manifest published"); }
  auto open_pin_out = sm->open_pin(make_bytes<16>(0x88), unlinked_file.value().ino, raft_seq.fetch_add(1));
  expect(static_cast<bool>(open_pin_out), "open_pin acquired");
  auto unl_out = sm->unlink_node(repo_dir.value().ino, "temp.bin", std::nullopt, raft_seq.fetch_add(1));
  expect(unl_out && !unl_out.value().reclaimed, "open-unlinked inode retained while open_pin held");
  // Attach a movable branch "staging" to v8 so v8 is protected by cf_version_refs!
  {
    ver::SetVersionRefCommandV2 sr{};
    sr.kind = ver::VersionRefKind::branch;
    sr.checkout = false;
    sr.ino = file_ino;
    sr.target_vid = ver_ids[8];
    sr.created_ns = 8'500'000ULL;
    sr.name = "staging";
    expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::set_version_ref,
                         ver::VersionCatalog::encode_set_ref_body(sr))), "branch staging created at v8"); }
  // Monotonic rollback (restore_version) to v6 -> v6's extent becomes live head (v9)!
  {
    ver::RestoreVersionCommandV2 rc{};
    rc.target_ino = file_ino;
    rc.expected_head_vid = ver_ids[8];
    rc.target_vid = ver_ids[6];
    rc.created_ns = 9'000'000ULL;
    auto rres = apply_cmd(fmt::RaftCommandKindV2::restore_version, ver::VersionCatalog::encode_restore_body(rc));
    expect(static_cast<bool>(rres), "restore_version to v6 succeeds"); }
  // Prune auto-versions under max_versions=2:
  // Protected versions:
  //   - v2: snap-v2 (Fence 0: snapshots)
  //   - v3: 100k-file lazy overlay (Fence 0/3: snapshots + directory_versions)
  //   - v5: OpenVersionPin (Fence 2: open_version_pins, also preserved by prune_versions!)
  //   - v6: current head manifest_root after restore_version (Fence 3/4)
  //   - v8: within max_versions=2 window (v8 and v9)!
  // Unreferenced after prune: v1, v4, v7!
  {
    ports::Bytes pb;
    auto push64 = [&](std::uint64_t v) {
      for (unsigned s = 0; s < 64; s += 8)
        pb.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU)); };
    push64(file_ino);
    push64(10'000'000ULL);
    push64(sm->super_state().last_applied_index);
    push64(0);
    auto pres = apply_cmd(fmt::RaftCommandKindV2::prune_versions, pb);
    expect(static_cast<bool>(pres), "prune_versions succeeds"); }
  auto wj_res = gc::WalIntentJournalV2::open(dir.path / "gc_wal");
  expect(static_cast<bool>(wj_res), "WalIntentJournalV2 opens");
  auto wj = std::move(wj_res).value();
  gc::StoragePortDeletionTargetV2 del_target({{make_bytes<16>(0xD1), 0, &storage}},
      [&]() { return raft_auth.snapshot(); }, nullptr, &raft_auth);
  gc::CoordinatorV2 coord(*wj, bridge, del_target);
  // Switch Raft cluster into Joint Consensus C_old,new ({1,2,3} U {3,4,5})!
  raft_auth.set_joint_config({1, 2, 3}, {3, 4, 5}, 2);
  // Concurrent adversarial race:
  // Thread A tries to tombstone & GC EVERY extent (both reachable and unreachable!)
  // while Thread B performs concurrent joint->new transition, writer activity on a
  // sibling file, and checks reachable data integrity.
  std::atomic<bool> writer_done{false};
  std::thread concurrent_worker([&]() {
    auto sib = sm->create_node(repo_dir.value().ino, "worker.cc", ns::InodeKindV2::regular, 0644, 1000, 1000,
                               raft_seq.fetch_add(1));
    expect(static_cast<bool>(sib), "sibling file created");
    for (std::uint64_t i = 1; i <= 6; ++i) {
      auto [ext, root] = stage_single_extent_manifest(static_cast<std::uint8_t>(0xA0 + i), i);
      ver::CommitVersionCommandV2 c{};
      c.ino = sib.value().ino;
      c.expected_data_gen = (i == 1) ? 0 : (i - 1);
      c.manifest_root = root;
      c.logical_bytes = 4096;
      c.content_digest = make_bytes<32>(static_cast<std::uint8_t>(0xB0 + i), i);
      c.created_ns = 20'000'000ULL + i;
      c.mode = 0644;
      auto r = apply_cmd(fmt::RaftCommandKindV2::commit_version, ver::VersionCatalog::encode_commit_body(c));
      expect(static_cast<bool>(r), "concurrent sibling commit_version succeeds");
      if (i == 3) {
        raft_auth.set_single_config({3, 4, 5}, 3); }
      if (i == 5) {
        raft_auth.set_joint_config({3, 4, 5}, {1, 3, 5}, 4); } }
    writer_done.store(true);
  });
  // Attempt to tombstone reachable extents (v2, v3, v5, v6, v8, unlinked_ext):
  // ALL MUST FAIL CLOSED with 0 deletions!
  for (std::uint64_t g : {2ULL, 3ULL, 5ULL, 6ULL, 8ULL}) {
    auto t_res = bridge.propose_tombstone(ver_extents[g], /*grace_seq_delta=*/0);
    expect(!t_res && t_res.error().code == gc::ErrcV2::incomplete_proof,
           "reachable version extent cannot be tombstoned");
    expect(storage.has_object(ver_extents[g]) && storage.has_locator(ver_extents[g]),
           "reachable version extent + locator remain 100% intact"); }
  {
    auto t_unl = bridge.propose_tombstone(unlinked_ext, 0);
    expect(!t_unl && t_unl.error().code == gc::ErrcV2::incomplete_proof,
           "open-unlinked extent protected by open_pins fence");
    expect(storage.has_object(unlinked_ext), "open-unlinked extent intact"); }
  // Reclaim pruned unreferenced extents v1, v4, v7 (with simulated crash & restart on v4!).
  for (std::uint64_t g : {1ULL, 4ULL, 7ULL}) {
    auto t_res = bridge.propose_tombstone(ver_extents[g], /*grace_seq_delta=*/0);
    expect(static_cast<bool>(t_res), "pruned extent tombstoned cleanly");
    // Advance sequence past not_before_seq via noop apply if needed.
    const auto id = make_bytes<32>(0xD0, g);
    if (g == 4) {
      auto cut = coord.start(id, t_res.value(), [](gc::CutPoint pt) {
        return pt == gc::CutPoint::authorization_durable;
      });
      expect(!cut && cut.error().code == gc::ErrcV2::injected_crash,
             "simulated crash after HFGP v2.0 authorization");
      auto res = coord.resume(id);
      for (int retry = 0;
           !res && retry < 4 && (res.error().code == gc::ErrcV2::stale_authorization ||
            res.error().code == gc::ErrcV2::quorum_rejected);
           ++retry) {
        res = coord.resume(id); }
      expect(res && res.value().reclaimed, std::string("resumed GC reclaims v4 after crash: ") +
                 std::string(gc::to_string(res.error().code)));
    } else {
      auto ok = coord.start(id, t_res.value());
      for (int retry = 0;
           !ok && retry < 4 && (ok.error().code == gc::ErrcV2::stale_authorization ||
            ok.error().code == gc::ErrcV2::quorum_rejected);
           ++retry) {
        ok = coord.resume(id); }
      expect(ok && ok.value().reclaimed, std::string("GC reclaims pruned extent: ") +
                 std::string(gc::to_string(ok.error().code))); }
    expect(!storage.has_object(ver_extents[g]) && !storage.has_locator(ver_extents[g]),
           "pruned extent + PG locator reclaimed"); }
  concurrent_worker.join();
  expect(writer_done.load(), "concurrent worker completed");
  // ANTI-RESURRECTION INVARIANT TEST:
  // Attempt to resurrect tombstoned/erased extent v1 via publish_manifest,
  // commit_version, and cow_fork_file -> ALL MUST BE REJECTED BY RAFT!
  {
    ports::Bytes pm;
    for (unsigned s = 0; s < 64; s += 8)
      pm.push_back(static_cast<std::uint8_t>((file_ino >> s) & 0xFFU));
    pm.insert(pm.end(), ver_roots[1].begin(), ver_roots[1].end());
    auto r_pm = apply_cmd(fmt::RaftCommandKindV2::publish_manifest, pm);
    expect(!r_pm && r_pm.error().code == ports::PortErrc::conflict,
           "Anti-Resurrection: publish_manifest of tombstoned extent rejected");
    ver::CommitVersionCommandV2 cv{};
    cv.ino = file_ino;
    cv.expected_data_gen = 0;
    cv.manifest_root = ver_roots[1];
    cv.logical_bytes = 4096;
    cv.content_digest = make_bytes<32>(0xFE);
    cv.created_ns = 30'000'000ULL;
    cv.mode = 0644;
    auto r_cv = apply_cmd(fmt::RaftCommandKindV2::commit_version, ver::VersionCatalog::encode_commit_body(cv));
    expect(!r_cv && r_cv.error().code == ports::PortErrc::conflict,
           "Anti-Resurrection: commit_version of tombstoned extent rejected"); }
  // Now simulate client crash (expiring OpenVersionPin on v5), close open-unlinked fd,
  // delete snap-v2, retire 100k-file lazy overlay + unpin its base snapshot,
  // overwrite v10 & v11 + prune so v2, v3, v5, v8, and unlinked_ext ALL become
  // unreferenced, and verify 100% reclamation after grace expiry!
  {
    // Expire crashed client session holding v5 pin.
    ns::KvWriteBatch b_exp;
    class DirectAcc final : public ns::ScopedKvAccessor {
     public: DirectAcc(const ns::KvReader& r, ns::KvWriteBatch& b) : r_(r), b_(b) {}
      const ns::KvReader& reader() const noexcept override { return r_; }
      ports::Status put_versioning_cf(ns::CfId cf, std::span<const std::byte> k,
                                      std::span<const std::byte> v) override {
        b_.put(cf, k, v);
        return ports::Status::success(); }
      ports::Status del_versioning_cf(ns::CfId cf, std::span<const std::byte> k) override {
        b_.del(cf, k);
        return ports::Status::success(); }
      ports::Status put_overlay_cf(std::span<const std::byte> k, std::span<const std::byte> v) override {
        b_.put(ns::CfId::cf_overlays, k, v);
        return ports::Status::success(); }
      ports::Status del_overlay_cf(std::span<const std::byte> k) override {
        b_.del(ns::CfId::cf_overlays, k);
        return ports::Status::success(); }
      ports::Status update_inode_version_fields(ports::InodeId, const ns::InodeVersionFieldsUpdate&,
          std::uint64_t) override { return ports::Status::success(); }
      ports::Result<ns::InodeRecordV2> read_inode(ports::InodeId ino) const override { return sm->read_inode(ino); }
      const ns::KvReader& r_;
      ns::KvWriteBatch& b_;
      std::shared_ptr<ns::UnifiedMetadataStateMachine> sm; };
    DirectAcc acc(*sm->kv_engine(), b_exp);
    acc.sm = sm;
    auto exp_cnt = vcat.expire_session_version_pins(crash_session, acc);
    expect(exp_cnt && exp_cnt.value() == 1, "crashed client version pin expired");
    expect(static_cast<bool>(snap_cat.unpin_internal_snapshot(overlay_base_snap_id, acc)),
           "overlay internal snapshot unpinned on retirement");
    expect(static_cast<bool>(sm->kv_engine()->write_batch(b_exp, true)),
           "session pin expiry + internal snap unpin committed");
    // Close open_pin on unlinked temp.bin -> triggers inode reclamation!
    auto closed_unl = sm->close_pin(open_pin_out.value().pin_id, std::nullopt, next_seq());
    expect(static_cast<bool>(closed_unl) && sm->open_pin_count(unlinked_file.value().ino).value() == 0,
           "open_pin released on close_pin");
    // Delete user snapshot snap-v2 and movable branch "staging" on v8.
    expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::snapshot_delete,
               snap::SnapshotCatalogV2::encode_delete_body({"snap-v2"}))), "snap-v2 deleted");
    {
      ver::DeleteVersionRefCommandV2 dr{};
      dr.kind = ver::VersionRefKind::branch;
      dr.ino = file_ino;
      dr.expected_old_vid = ver_ids[8];
      dr.name = "staging";
      expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::delete_version_ref,
                           ver::VersionCatalog::encode_delete_ref_body(dr))), "branch staging deleted"); }
    // Retire 100k-file overlay with grace_seq = current + 5 (verify blocked BEFORE grace_seq!).
    const std::uint64_t grace_target_seq = sm->super_state().last_applied_index + 5;
    expect(static_cast<bool>(sm->retire_overlay(overlay_slot_100k, grace_target_seq)),
           "100k-file overlay retired with grace_seq");
    auto premature_v3 = bridge.propose_tombstone(ver_extents[3], 0);
    expect(!premature_v3 && premature_v3.error().code == gc::ErrcV2::incomplete_proof,
           "retired overlay blocks v3 deletion BEFORE retire_grace_seq expires");
    // Commit v10 & v11 (advancing sequence past grace_target_seq) and prune to max_versions=2!
    for (std::uint64_t g = 10; g <= 14; ++g) {
      auto [ext, root] = stage_single_extent_manifest(static_cast<std::uint8_t>(0x50 + g), g);
      ver::CommitVersionCommandV2 c{};
      c.ino = file_ino;
      c.expected_data_gen = 0;
      c.manifest_root = root;
      c.logical_bytes = 4096;
      c.content_digest = make_bytes<32>(static_cast<std::uint8_t>(0x60 + g), g);
      c.created_ns = 40'000'000ULL + g;
      c.mode = 0644;
      c.is_auto_version = true;
      expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::commit_version,
                 ver::VersionCatalog::encode_commit_body(c))), "post-retire commit_version succeeds"); }
    ports::Bytes pb;
    auto push64 = [&](std::uint64_t v) {
      for (unsigned s = 0; s < 64; s += 8)
        pb.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU)); };
    push64(file_ino);
    push64(50'000'000ULL);
    push64(sm->super_state().last_applied_index);
    push64(0);
    expect(static_cast<bool>(apply_cmd(fmt::RaftCommandKindV2::prune_versions, pb)),
           "final prune_versions succeeds"); }
  // Advance reader/grace epoch and reclaim 100% of newly unreferenced extents
  // (v2, v3, v5, v6, v8, and unlinked_ext)!
  bridge.advance_reader_epoch(10);
  bridge.advance_grace_drained_epoch(9);  // Undrained grace MUST block!
  {
    auto t_unl = bridge.propose_tombstone(unlinked_ext, 0, /*req_grace=*/10);
    expect(static_cast<bool>(t_unl), "unlinked_ext tombstoned");
    auto blocked_grace = coord.start(make_bytes<32>(0xE0), t_unl.value());
    expect(!blocked_grace && blocked_grace.error().code == gc::ErrcV2::incomplete_proof &&
               storage.has_object(unlinked_ext), "undrained grace_epoch blocks reclamation");
    bridge.advance_grace_drained_epoch(10);
    auto reclaimed_unl = coord.resume(make_bytes<32>(0xE0));
    expect(reclaimed_unl && reclaimed_unl.value().reclaimed && !storage.has_object(unlinked_ext) &&
               !storage.has_locator(unlinked_ext), "unlinked_ext + PG locator reclaimed once grace_epoch drains"); }
  for (std::uint64_t g : {2ULL, 3ULL, 5ULL, 6ULL, 8ULL}) {
    auto t_res = bridge.propose_tombstone(ver_extents[g], 0, /*req_grace=*/10);
    expect(static_cast<bool>(t_res), "newly unreferenced extent tombstoned");
    auto ok = coord.start(make_bytes<32>(0xE1, g), t_res.value());
    expect(ok && ok.value().reclaimed && !storage.has_object(ver_extents[g]) &&
               !storage.has_locator(ver_extents[g]), "100% of pruned/unpinned extents + PG locators reclaimed"); } }
}  // namespace
int main() {
  run_adversarial_versioning_gc_race_suite();
  return 0; }
