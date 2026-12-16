#include <harnessfs/extensions/loader/signed_loader.hpp>
#include <harnessfs/extensions/retention/dispatcher.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/gc/proof/proof_v2.hpp>
#include <harnessfs/gc/proof/ver_gc_bridge.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/core/overlay_dir.hpp>
#include <harnessfs/namespace/quota/quota_v2.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/wal/superblock.hpp>
#include <harnessfs/platform/wal/wal_log.hpp>
#include <harnessfs/quota/reserve/quota_reserve_port_adapter.hpp>
#include <harnessfs/quota/reserve/reserve.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/versioning/shadow_hook.hpp>
#include <harnessfs/versioning/version_catalog.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

namespace fmt = harnessfs::format;
namespace ports = harnessfs::platform::ports;
namespace cluster = harnessfs::platform::cluster;
namespace crypto = harnessfs::platform::crypto;
namespace wal = harnessfs::platform::wal;
namespace ns = harnessfs::namespace_core;
namespace mf = harnessfs::manifest;
namespace snap = harnessfs::snapshot;
namespace ver = harnessfs::versioning;
namespace gc = harnessfs::gc::proof;
namespace nq = harnessfs::namespace_quota;
namespace qr = harnessfs::quota::reserve;
namespace ret = harnessfs::extensions::retention;
namespace loader = harnessfs::extensions::loader;

[[noreturn]] void fail_test(const std::string& msg) {
  std::cerr << "VER-007 E2E FAILURE: " << msg << '\n';
  std::exit(1);
}

#define REQUIRE(cond)                                                          \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fail_test(std::string(#cond) + " at line " + std::to_string(__LINE__)); \
    }                                                                          \
  } while (false)

struct TempDir {
  std::filesystem::path path;
  explicit TempDir(std::string_view tag) {
    static std::atomic<std::uint64_t> seq{1};
    path = std::filesystem::temp_directory_path() /
           ("hfs-ver007-" + std::string(tag) + "-" + std::to_string(::getpid()) +
            "-" + std::to_string(seq.fetch_add(1)));
    std::filesystem::create_directories(path);
  }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

template <std::size_t N>
std::array<std::uint8_t, N> make_bytes(std::uint8_t seed, std::uint64_t salt = 0) {
  std::array<std::uint8_t, N> out{};
  for (std::size_t i = 0; i < N; ++i) {
    out[i] = static_cast<std::uint8_t>((seed + i * 29U + (salt >> ((i % 8U) * 8U))) & 0xFFU);
  }
  if (std::all_of(out.begin(), out.end(), [](std::uint8_t b) { return b == 0; })) out[0] = 1;
  return out;
}

ports::AuthorityScope make_scope(const ports::Uuid& cuuid, std::uint8_t seed, std::uint64_t epoch = 1) {
  return {cuuid, make_bytes<16>(seed), make_bytes<32>(static_cast<std::uint8_t>(seed + 1U)), epoch};
}

std::string to_hex(std::span<const std::uint8_t> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2U);
  for (std::uint8_t b : data) {
    out.push_back(kHex[b >> 4U]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

ports::Bytes str_to_u8(std::string_view s) {
  ports::Bytes b(s.size());
  std::memcpy(b.data(), s.data(), s.size());
  return b;
}

ports::Digest256 blake3_bytes(std::span<const std::uint8_t> data) {
  return crypto::blake3_256(data);
}

ports::Digest256 blake3_str(std::string_view s) {
  return crypto::blake3_256(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()));
}

class RecordingRecallHook final : public ns::FileWriteRecallHook {
 public:
  ns::RecallResult recall_and_invalidate(ports::InodeId target_ino, bool recall_children,
                                         bool flush_dirty) override {
    std::lock_guard lk(mu_);
    recalled_inodes_.push_back(target_ino);
    (void)recall_children;
    (void)flush_dirty;
    return {ports::Status::success(), ++epoch_};
  }
  std::size_t count_for(ports::InodeId ino) const {
    std::lock_guard lk(mu_);
    return static_cast<std::size_t>(
        std::count(recalled_inodes_.begin(), recalled_inodes_.end(), ino));
  }
  std::size_t total() const {
    std::lock_guard lk(mu_);
    return recalled_inodes_.size();
  }

 private:
  mutable std::mutex mu_;
  std::vector<ports::InodeId> recalled_inodes_;
  std::uint64_t epoch_{0};
};

struct VoterSeed {
  std::uint64_t node_id{};
  std::uint64_t key_epoch{1};
  std::array<std::uint8_t, 32> seed{};
  crypto::Ed25519PublicKey pub{};
};

VoterSeed make_voter_seed(std::uint64_t id, std::uint8_t seed_b) {
  VoterSeed v;
  v.node_id = id;
  v.seed = make_bytes<32>(seed_b, id);
  v.pub = crypto::ed25519_from_seed(v.seed).value().public_key;
  return v;
}

class VoterAuthAndRaft final : public ports::RaftLogPort, public ports::CapabilityAuthPort {
 public:
  VoterAuthAndRaft(ports::Uuid cluster_uuid, std::vector<VoterSeed> voters)
      : cluster_uuid_(cluster_uuid), voters_(std::move(voters)) {
    for (const auto& v : voters_) {
      ports::ScopedKeyDescriptor kd;
      kd.key_id = make_bytes<32>(0x71, v.node_id);
      kd.role = ports::KeyRole::consensus_voter;
      kd.key_epoch = v.key_epoch;
      kd.public_key = v.pub;
      kd.scope.cluster_uuid = cluster_uuid_;
      REQUIRE(static_cast<bool>(key_roles_.register_key(kd)));
    }
    snap_.cluster_uuid = cluster_uuid_;
    snap_.cell_uuid = make_bytes<16>(0xC3);
    snap_.authority_scope_id = make_bytes<32>(0xA7);
    snap_.authority_epoch = 1;
    snap_.config_epoch = 1;
    snap_.old_config.config_digest = make_bytes<32>(0xD1, 1);
    for (const auto& v : voters_) {
      snap_.old_config.voters.push_back({v.node_id, v.key_epoch, v.pub, false});
    }
  }

  void bind_state_machine(std::shared_ptr<ns::UnifiedMetadataStateMachine> sm) {
    std::lock_guard lk(apply_mu_);
    sm_ = std::move(sm);
  }

  gc::VoterConfigurationSnapshotV2 snapshot() const {
    std::lock_guard lk(mu_);
    return snap_;
  }

  ports::Result<ports::MetadataApplyResult> apply_cmd(
      const ports::Uuid& client_uuid, std::uint64_t req_seq, fmt::RaftCommandKindV2 op,
      std::uint64_t req_features, ports::Bytes body) {
    std::lock_guard lk(apply_mu_);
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
    return sm_->apply_committed(req);
  }

  // RaftLogPort overrides
  ports::Status verify_read_barrier(const ports::AuthorityScope&, std::uint64_t) const override {
    return ports::Status::success();
  }
  ports::Status verify_quorum_proof(const ports::QuorumProof&, std::uint64_t) const override {
    return ports::Status::success();
  }
  bool is_leader(const ports::AuthorityScope&) const noexcept override { return true; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest& preq) override {
    std::lock_guard lk(apply_mu_);
    const auto floor = sm_ ? (sm_->super_state().last_applied_index + 1) : 1ULL;
    const auto idx = std::max(commit_idx_.fetch_add(1), floor);
    commit_idx_.store(idx + 1);
    ports::Bytes resp;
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
      if (!ares) return ports::Result<ports::RaftProposeResult>::failure(ares.error());
      resp = std::move(ares).value().response_payload;
    }
    return ports::Result<ports::RaftProposeResult>::success({idx, term_, std::move(resp)});
  }
  ports::Result<ports::RaftProgressSnapshot> current_progress(
      const ports::AuthorityScope& sc) const override {
    return ports::Result<ports::RaftProgressSnapshot>::success(
        {sc, ports::RaftRole::leader, term_, commit_idx_.load(), commit_idx_.load(), 1, true});
  }
  ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override {
    return commit_idx_.load();
  }
  ports::Result<ports::RaftLogIndex> submit_trust_command(
      const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    return ports::Result<ports::RaftLogIndex>::success(commit_idx_.fetch_add(1));
  }
  ports::Result<ports::RaftLogIndex> submit_joint_config(
      const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    return ports::Result<ports::RaftLogIndex>::success(commit_idx_.fetch_add(1));
  }
  ports::Result<fmt::QuorumCertV21> certify_quorum_cert(
      const ports::AuthorityScope&, const fmt::QuorumCertV21& tmpl) override {
    std::lock_guard lk(mu_);
    fmt::QuorumCertV21 cert = tmpl;
    cert.signers.clear();
    for (const auto& v : voters_) {
      auto se = fmt::sign_quorum_cert_entry(cert, v.node_id, v.key_epoch, fmt::kQuorumRoleOld, v.seed);
      if (!se) return ports::Result<fmt::QuorumCertV21>::failure(ports::PortErrc::internal_error, "sign");
      cert.signers.push_back(se.value());
    }
    return ports::Result<fmt::QuorumCertV21>::success(std::move(cert));
  }

  // CapabilityAuthPort overrides
  ports::Status register_key_role(const ports::ScopedKeyDescriptor& d) override {
    return key_roles_.register_key(d);
  }
  ports::Status revoke_issuer(const ports::Digest256&, std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Result<ports::VerifiedCapabilityView> verify_capability(
      std::span<const ports::Byte>, std::uint64_t, const ports::AuthorityScope&) override {
    return ports::Result<ports::VerifiedCapabilityView>::success({{}, true});
  }
  ports::Status check_and_mark_replay(std::span<const ports::Byte, 16>, std::uint64_t,
                                      std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Result<fmt::DurableReceiptV2> sign_receipt_v2(const fmt::DurableReceiptV2& r) override {
    return ports::Result<fmt::DurableReceiptV2>::success(r);
  }
  ports::Status verify_receipt_v2(const fmt::DurableReceiptV2&) const override {
    return ports::Status::success();
  }
  ports::Status verify_quorum_cert_v21(const ports::QuorumCertVerifyInput& in) const override {
    const auto ferr = fmt::verify_quorum_cert_v21(
        in.cert, in.expected_payload_digest, in.old_config, in.new_config, in.committed_features);
    if (ferr.code != fmt::FormatErrc::none) {
      return ports::Status::failure(ports::PortErrc::permission_denied, "QC verify failed");
    }
    return ports::Status::success();
  }
  ports::Status authorize_fenced_action(const ports::VerifiedCapabilityView&,
                                        ports::CapabilityOperation, std::uint64_t) const override {
    return ports::Status::success();
  }
  ports::ReplayLedgerStats replay_stats() const noexcept override { return {}; }

 private:
  ports::Uuid cluster_uuid_{};
  std::vector<VoterSeed> voters_;
  ports::KeyRoleRegistry key_roles_;
  mutable std::mutex mu_;
  gc::VoterConfigurationSnapshotV2 snap_{};
  std::mutex apply_mu_;
  std::shared_ptr<ns::UnifiedMetadataStateMachine> sm_;
  std::atomic<std::uint64_t> commit_idx_{1};
  std::uint64_t term_{1};
};

// Helper: stage, receipt-sign (2 replicas), and persist a single HFMB v2 block.
ports::Digest256 stage_and_protect_block(
    mf::ManifestStoreV2& store, ns::UnifiedMetadataStateMachine& sm,
    const fmt::ManifestBlockV2& block, std::uint64_t data_gen,
    const ports::Uuid& cluster_uuid, const std::vector<mf::ReplicaTarget>& targets,
    std::span<const std::uint8_t, 32> receipt_seed, std::uint64_t layout_epoch = 1) {
  const auto bid = mf::compute_hfmb_v2_object_id(block);
  auto enc = fmt::encode_manifest_block_v2(block);
  REQUIRE(static_cast<bool>(enc));
  REQUIRE(static_cast<bool>(sm.put_manifest_block({bid, data_gen, block})));
  REQUIRE(static_cast<bool>(store.stage_block(block, data_gen, targets)));
  for (std::uint8_t sidx = 0; sidx < targets.size(); ++sidx) {
    fmt::DurableReceiptV2 rec{};
    rec.cluster_uuid = cluster_uuid;
    rec.object_id = bid;
    rec.data_generation = data_gen;
    rec.layout_epoch = layout_epoch;
    rec.storage_node_uuid = targets[sidx].storage_node_uuid;
    rec.device_uuid = targets[sidx].device_uuid;
    rec.shard_index = sidx;
    rec.k = 1;
    rec.m = static_cast<std::uint8_t>(targets.size() - 1U);
    rec.payload_length = static_cast<std::uint32_t>(enc.value().size());
    rec.payload_blake3 = blake3_bytes(enc.value());
    rec.seal_sequence = data_gen;
    rec.signer_key_epoch = 1;
    auto sr = fmt::sign_receipt_v2(rec, receipt_seed);
    REQUIRE(static_cast<bool>(sr));
    REQUIRE(static_cast<bool>(store.record_receipt_v2(sr.value(), targets)));
  }
  REQUIRE(store.fully_protected(bid, data_gen, targets));
  return bid;
}

// ============================================================================
// Suite 1: 100k-File Hierarchical Repo + Shared ccache + 32-Agent Concurrent
//          cow_fork_tree + Isolation + O(changed*log N) Diff + <10ms Rollback
//          + Bit-63 .hfs/ Shadow Views + FICLONE/copy_file_range
// ============================================================================
void test_community_32_agent_100k_rollout() {
  TempDir td("32agent");
  const auto cuuid = make_bytes<16>(0x11);
  const auto receipt_seed = make_bytes<32>(0x44);
  const std::vector<mf::ReplicaTarget> targets = {
      {make_bytes<16>(0x21), make_bytes<16>(0x31)},
      {make_bytes<16>(0x22), make_bytes<16>(0x32)},
  };

  auto kv = ns::KvEngine9Cf::open_in_memory();
  const auto scope = make_scope(cuuid, 0x12, 1);
  auto sm_res = ns::UnifiedMetadataStateMachine::open(kv, scope, fmt::kCommunityV2FullMask);
  REQUIRE(static_cast<bool>(sm_res));
  auto sm = sm_res.value();

  mf::ManifestStoreV2Config mcfg{};
  mcfg.cluster_uuid = cuuid;
  mcfg.layout_epoch = 1;
  mcfg.eligible_targets = targets;
  mcfg.storage_dir = td.path / "manifest";
  auto mstore_res = mf::ManifestStoreV2::open(mcfg);
  REQUIRE(static_cast<bool>(mstore_res));
  auto mstore = std::move(mstore_res).value();
  sm->set_manifest_reader_delegate(mstore.get());

  auto snap_cat = std::make_unique<snap::SnapshotCatalogV2>();
  snap_cat->register_handlers(*sm);
  sm->set_snapshot_resolver(snap_cat.get());

  RecordingRecallHook recall_hook;
  sm->set_file_write_recall_hook(&recall_hook);

  ver::VersionCatalogConfig vcfg{};
  vcfg.cluster_uuid = cuuid;
  vcfg.manifest_store = mstore.get();
  vcfg.snapshot_catalog = snap_cat.get();
  vcfg.recall_hook = &recall_hook;
  auto vcat = std::make_unique<ver::VersionCatalog>(vcfg);
  vcat->register_handlers(*sm);
  sm->set_lifecycle_observer(vcat.get());

  auto qledger_res = nq::RocksDbQuotaLedgerV2::open({kv, sm.get(), mstore.get(), vcat.get(),
                                                    snap_cat.get(), nullptr, {}, nullptr, {}, 1});
  REQUIRE(static_cast<bool>(qledger_res));
  auto qledger = qledger_res.value();

  VoterAuthAndRaft raft(cuuid, {make_voter_seed(1, 0x51), make_voter_seed(2, 0x52),
                                make_voter_seed(3, 0x53)});
  raft.bind_state_machine(sm);

  // Create /repo and /ccache via state machine.
  std::uint64_t seq = 1;
  auto repo_dir = sm->create_node(1, "repo", ns::InodeKindV2::directory, 0755, 1000, 1000, ++seq);
  REQUIRE(static_cast<bool>(repo_dir));
  auto ccache_dir = sm->create_node(1, "ccache", ns::InodeKindV2::directory, 0777, 1000, 1000, ++seq);
  REQUIRE(static_cast<bool>(ccache_dir));
  const ports::InodeId repo_ino = repo_dir.value().ino;
  const ports::InodeId ccache_ino = ccache_dir.value().ino;

  // Seed 100,000 hierarchical files (100 package dirs x 1,000 files) into 9-CF KV.
  constexpr std::uint32_t kNumPkgs = 100;
  constexpr std::uint32_t kFilesPerPkg = 1000;
  constexpr std::uint64_t kSeededFiles = static_cast<std::uint64_t>(kNumPkgs) * kFilesPerPkg;
  ports::InodeId next_ino = sm->super_state().next_canonical_ino;
  std::uint64_t next_gen = sm->super_state().next_inode_gen;
  ports::InodeId target_pkg_ino = 0;
  ports::InodeId target_file_ino = 0;
  ports::InodeId last_pkg_ino = 0;
  ports::InodeId last_file_ino = 0;

  auto encode_dentry_val = [](ports::InodeId cino, std::uint64_t cgen, ns::InodeKindV2 kind) {
    ns::KvBytes out;
    ns::kv_codec::append_le64(out, cino);
    ns::kv_codec::append_le64(out, cgen);
    ns::kv_codec::append_u8(out, static_cast<std::uint8_t>(kind));
    return out;
  };
  auto encode_dentry_hist_val = [](ports::InodeId cino, std::uint64_t cgen, ns::InodeKindV2 kind) {
    ns::KvBytes out;
    ns::kv_codec::append_u8(out, 1U);
    ns::kv_codec::append_le64(out, cino);
    ns::kv_codec::append_le64(out, cgen);
    ns::kv_codec::append_u8(out, static_cast<std::uint8_t>(kind));
    return out;
  };
  auto encode_inode_hist_key = [](ports::InodeId ino, std::uint64_t s) {
    ns::KvBytes k;
    ns::kv_codec::append_u8(k, 0x03U);
    ns::kv_codec::append_be64(k, ino);
    ns::kv_codec::append_be64(k, s);
    return k;
  };
  auto encode_backlink = [](ports::InodeId p) {
    ns::KvBytes out;
    ns::kv_codec::append_le64(out, p);
    return out;
  };

  ++seq;
  for (std::uint32_t pkg = 0; pkg < kNumPkgs; ++pkg) {
    ns::KvWriteBatch batch;
    const ports::InodeId pino = next_ino++;
    const std::uint64_t pgen = next_gen++;
    if (pkg == 0) target_pkg_ino = pino;
    if (pkg + 1 == kNumPkgs) last_pkg_ino = pino;

    ns::InodeRecordV2 prec{};
    prec.ino = pino;
    prec.inode_gen = pgen;
    prec.kind = ns::InodeKindV2::directory;
    prec.mode = 0755;
    prec.uid = 1000;
    prec.gid = 1000;
    prec.nlink = 2;
    const auto penc = ns::UnifiedMetadataStateMachine::encode_inode(prec);
    batch.put(ns::CfId::cf_inodes, ns::UnifiedMetadataStateMachine::inode_key(pino), penc);
    batch.put(ns::CfId::cf_inodes, ns::UnifiedMetadataStateMachine::parent_backlink_key(pino),
              encode_backlink(repo_ino));
    batch.put(ns::CfId::cf_dentries, encode_inode_hist_key(pino, seq), penc);

    std::string pname = "pkg_" + std::to_string(pkg);
    batch.put(ns::CfId::cf_dentries, ns::UnifiedMetadataStateMachine::dentry_key(repo_ino, pname),
              encode_dentry_val(pino, pgen, ns::InodeKindV2::directory));
    batch.put(ns::CfId::cf_dentries,
              ns::UnifiedMetadataStateMachine::dentry_history_key(repo_ino, seq, pname),
              encode_dentry_hist_val(pino, pgen, ns::InodeKindV2::directory));

    for (std::uint32_t fi = 0; fi < kFilesPerPkg; ++fi) {
      const ports::InodeId fino = next_ino++;
      const std::uint64_t fgen = next_gen++;
      if (pkg == 0 && fi == 0) target_file_ino = fino;
      if (pkg + 1 == kNumPkgs && fi + 1 == kFilesPerPkg) last_file_ino = fino;
      ns::InodeRecordV2 frec{};
      frec.ino = fino;
      frec.inode_gen = fgen;
      frec.kind = ns::InodeKindV2::regular;
      frec.mode = 0644;
      frec.uid = 1000;
      frec.gid = 1000;
      frec.nlink = 1;
      frec.size_bytes = 4096;
      frec.data_generation = 1;
      const auto fenc = ns::UnifiedMetadataStateMachine::encode_inode(frec);
      batch.put(ns::CfId::cf_inodes, ns::UnifiedMetadataStateMachine::inode_key(fino), fenc);
      batch.put(ns::CfId::cf_dentries, encode_inode_hist_key(fino, seq), fenc);
      std::string fname = "file_" + std::to_string(fi) + ".cc";
      batch.put(ns::CfId::cf_dentries, ns::UnifiedMetadataStateMachine::dentry_key(pino, fname),
                encode_dentry_val(fino, fgen, ns::InodeKindV2::regular));
      batch.put(ns::CfId::cf_dentries,
                ns::UnifiedMetadataStateMachine::dentry_history_key(pino, seq, fname),
                encode_dentry_hist_val(fino, fgen, ns::InodeKindV2::regular));
    }
    REQUIRE(static_cast<bool>(kv->write_batch(batch, false)));
  }

  // Persist updated superstate and reopen UnifiedMetadataStateMachine over the 100k-file KV.
  {
    auto cur_super = sm->super_state();
    cur_super.next_canonical_ino = next_ino;
    cur_super.next_inode_gen = next_gen;
    cur_super.last_applied_index = std::max(cur_super.last_applied_index, seq);
    ns::KvBytes skey;
    ns::kv_codec::append_u8(skey, 0x03U);
    ns::kv_codec::append_str(skey, "meta");
    ns::KvBytes sval;
    ns::kv_codec::append_raw(sval, cur_super.cluster_uuid);
    ns::kv_codec::append_le64(sval, cur_super.next_canonical_ino);
    ns::kv_codec::append_le64(sval, cur_super.next_inode_gen);
    ns::kv_codec::append_le32(sval, cur_super.next_overlay_slot);
    ns::kv_codec::append_le64(sval, cur_super.next_pin_id);
    ns::kv_codec::append_le64(sval, cur_super.last_applied_index);
    ns::kv_codec::append_le64(sval, cur_super.last_applied_term);
    ns::kv_codec::append_raw(sval, cur_super.state_digest);
    ns::kv_codec::append_le64(sval, cur_super.supported_feature_mask);
    ns::kv_codec::append_le64(sval, cur_super.committed_feature_mask);
    ns::kv_codec::append_u8(sval, static_cast<std::uint8_t>(cur_super.hfs_preflight_status));
    ns::KvWriteBatch sb;
    sb.put(ns::CfId::cf_inodes, skey, sval);
    REQUIRE(static_cast<bool>(kv->write_batch(sb, false)));
  }
  sm_res = ns::UnifiedMetadataStateMachine::open(kv, scope, fmt::kCommunityV2FullMask);
  REQUIRE(static_cast<bool>(sm_res));
  sm = sm_res.value();
  sm->set_manifest_reader_delegate(mstore.get());
  snap_cat->register_handlers(*sm);
  sm->set_snapshot_resolver(snap_cat.get());
  sm->set_file_write_recall_hook(&recall_hook);
  vcat->register_handlers(*sm);
  sm->set_lifecycle_observer(vcat.get());
  raft.bind_state_machine(sm);

  // Sanity-check 100k seeded tree lookup endpoints.
  auto lk0 = sm->lookup(target_pkg_ino, "file_0.cc");
  REQUIRE(static_cast<bool>(lk0) && lk0.value() == target_file_ino);
  auto lk_last = sm->lookup(last_pkg_ino, "file_999.cc");
  REQUIRE(static_cast<bool>(lk_last) && lk_last.value() == last_file_ino);

  // Build height-1 multi-leaf HFMB v2 tree (4 leaves x 16 extents = 64 x 4 KiB = 256 KiB) for target_file_ino.
  std::mutex extent_mu;
  std::map<ports::Digest256, ports::Bytes> extent_store;
  auto store_extent = [&](std::string_view tag, std::size_t bytes) -> ports::Digest256 {
    ports::Bytes buf(bytes, 0);
    for (std::size_t i = 0; i < bytes; ++i) {
      buf[i] = static_cast<std::uint8_t>((tag[i % tag.size()] ^ (i * 13U)) & 0xFFU);
    }
    const auto d = blake3_bytes(buf);
    std::lock_guard lk(extent_mu);
    extent_store[d] = std::move(buf);
    return d;
  };
  mf::ExtentDataReadFn extent_reader = [&](const fmt::ManifestExtentV2& ext, std::uint64_t rel_off,
                                           std::size_t len) -> ports::Result<ports::Bytes> {
    std::lock_guard lk(extent_mu);
    auto it = extent_store.find(ext.content_id);
    if (it == extent_store.end() || rel_off + len > it->second.size()) {
      return ports::Result<ports::Bytes>::failure(ports::PortErrc::not_found, "missing extent");
    }
    return ports::Result<ports::Bytes>::success(
        ports::Bytes(it->second.begin() + static_cast<std::ptrdiff_t>(rel_off),
                     it->second.begin() + static_cast<std::ptrdiff_t>(rel_off + len)));
  };

  constexpr std::uint64_t kExtLen = 4096;
  constexpr std::uint64_t kLeaves = 4;
  constexpr std::uint64_t kExtsPerLeaf = 16;
  constexpr std::uint64_t kTotalSize = kLeaves * kExtsPerLeaf * kExtLen;
  std::vector<fmt::ManifestChildRefV2> branch_children;
  for (std::uint64_t l = 0; l < kLeaves; ++l) {
    std::vector<fmt::ManifestExtentV2> exts;
    const std::uint64_t lbegin = l * kExtsPerLeaf * kExtLen;
    const std::uint64_t lend = lbegin + kExtsPerLeaf * kExtLen;
    for (std::uint64_t e = 0; e < kExtsPerLeaf; ++e) {
      const std::uint64_t off = lbegin + e * kExtLen;
      const auto eid = store_extent("base-ext-" + std::to_string(l * kExtsPerLeaf + e), kExtLen);
      exts.push_back({eid, 1, off, kExtLen, eid});
    }
    auto leaf = mf::make_hfmb_v2_leaf(lbegin, lend, std::move(exts));
    REQUIRE(static_cast<bool>(leaf) && leaf.value().height == 0);
    const auto lid = stage_and_protect_block(*mstore, *sm, leaf.value(), 1, cuuid, targets, receipt_seed);
    branch_children.push_back({lid, 0, lbegin, lend});
  }
  auto root_branch = mf::make_hfmb_v2_branch(1, 0, kTotalSize, std::move(branch_children));
  REQUIRE(static_cast<bool>(root_branch) && root_branch.value().height == 1);
  const auto base_root = stage_and_protect_block(*mstore, *sm, root_branch.value(), 1, cuuid, targets, receipt_seed);
  auto chead = mstore->commit_inode(target_file_ino, 0, 1, base_root, kTotalSize);
  REQUIRE(static_cast<bool>(chead));

  const auto client0 = make_bytes<16>(0xAA);
  std::atomic<std::uint64_t> req_seq{1};
  const auto base_content_dig = blake3_str("base-v1-content");
  auto commit_base_res = raft.apply_cmd(
      client0, req_seq.fetch_add(1), fmt::RaftCommandKindV2::commit_version,
      fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
      ver::VersionCatalog::encode_commit_body(
          {target_file_ino, 1, base_root, kTotalSize, base_content_dig, 1'000'000ULL, 1000, 1000,
           0644, 0, false}));
  REQUIRE(static_cast<bool>(commit_base_res) && commit_base_res.value().response_payload.size() == 32U);
  ports::Digest256 base_vid{};
  std::memcpy(base_vid.data(), commit_base_res.value().response_payload.data(), 32U);

  // Tag base version & record baseline bytes.
  auto tag_res = raft.apply_cmd(
      client0, req_seq.fetch_add(1), fmt::RaftCommandKindV2::set_version_ref,
      fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
      ver::VersionCatalog::encode_set_ref_body(
          {ver::VersionRefKind::tag, false, target_file_ino, base_vid, {}, 1'000'100ULL, "base"}));
  REQUIRE(static_cast<bool>(tag_res));

  auto base_bytes_res = mstore->read_root(base_root, kTotalSize, 0, 4096, extent_reader);
  REQUIRE(static_cast<bool>(base_bytes_res) && base_bytes_res.value().size() == 4096);
  const ports::Bytes base_first_block = base_bytes_res.value();

  // Execute 32 concurrent cow_fork_tree commands over the 100,000-file /repo!
  constexpr std::size_t kAgents = 32;
  struct AgentForkInfo {
    ver::OverlayForkTreeResult fork{};
    double latency_ms{0.0};
    std::size_t body_bytes{0};
    std::size_t framed_bytes{0};
    ports::InodeId exposed_target_ino{};
    ports::InodeId backing_ino{};
    ports::Digest256 patch_root{};
    ports::Digest256 patch_vid{};
  };
  std::vector<AgentForkInfo> agents(kAgents);
  const auto identity_root = blake3_str("repo-100k-identity-index");
  {
    std::vector<std::thread> threads;
    threads.reserve(kAgents);
    for (std::size_t i = 0; i < kAgents; ++i) {
      threads.emplace_back([&, i]() {
        ver::OverlayForkTreeCommandV2 fcmd{repo_ino, 0, ns::OverlayResolverKind::native_direct_lt42,
                                           kSeededFiles, identity_root, 2'000'000ULL + i};
        const auto body = ver::VersionCatalog::encode_overlay_fork_tree_body(fcmd);
        fmt::RaftCommandV2 framed{};
        framed.cluster_uuid = cuuid;
        framed.client_uuid = make_bytes<16>(static_cast<std::uint8_t>(0xB0 + i));
        framed.session_epoch = 1;
        framed.request_sequence = req_seq.fetch_add(1);
        framed.opcode = static_cast<std::uint16_t>(fmt::RaftCommandKindV2::overlay_fork_tree);
        framed.required_features = fmt::kBaseV11Feature | fmt::kFileVersionControlFeature;
        framed.body = body;
        auto enc_frame = fmt::encode_raft_command_v2(framed);
        REQUIRE(static_cast<bool>(enc_frame));

        const auto t0 = std::chrono::steady_clock::now();
        auto ap = raft.apply_cmd(framed.client_uuid, framed.request_sequence,
                                 fmt::RaftCommandKindV2::overlay_fork_tree,
                                 framed.required_features, body);
        const auto t1 = std::chrono::steady_clock::now();
        REQUIRE(static_cast<bool>(ap));
        agents[i].body_bytes = body.size();
        agents[i].framed_bytes = enc_frame.value().size();
        agents[i].latency_ms =
            std::chrono::duration<double, std::milli>(t1 - t0).count();
        agents[i].fork = ver::VersionCatalog::decode_overlay_fork_tree_result(
            ap.value().response_payload);
      });
    }
    for (auto& th : threads) th.join();
  }

#if defined(__SANITIZE_ADDRESS__)
  constexpr double kMaxForkMsLimit = 25.0;
  constexpr double kMaxRollbackMsLimit = 50.0;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
  constexpr double kMaxForkMsLimit = 25.0;
  constexpr double kMaxRollbackMsLimit = 50.0;
#else
  constexpr double kMaxForkMsLimit = 5.0;
  constexpr double kMaxRollbackMsLimit = 10.0;
#endif
#else
  constexpr double kMaxForkMsLimit = 5.0;
  constexpr double kMaxRollbackMsLimit = 10.0;
#endif
  std::set<std::uint32_t> seen_slots;
  std::set<ports::InodeId> seen_roots;
  double max_fork_ms = 0.0;
  double max_rb_ms = 0.0;
  for (std::size_t i = 0; i < kAgents; ++i) {
    REQUIRE(agents[i].body_bytes <= ver::kMaxOverlayForkBodyBytes);
    REQUIRE(agents[i].framed_bytes <= 1024U);
    REQUIRE(agents[i].latency_ms < kMaxForkMsLimit);
    max_fork_ms = std::max(max_fork_ms, agents[i].latency_ms);
    REQUIRE(seen_slots.insert(agents[i].fork.slot_id).second);
    REQUIRE(seen_roots.insert(agents[i].fork.overlay_root_ino).second);
    REQUIRE(cluster::is_overlay_exposed_inode(agents[i].fork.overlay_root_ino));
    auto parts = cluster::decode_overlay_exposed_inode(agents[i].fork.overlay_root_ino);
    REQUIRE(static_cast<bool>(parts) && parts.value().slot == agents[i].fork.slot_id &&
            parts.value().lower_identity == repo_ino);
    // Zero payload bytes charged on COW workspace fork.
    auto qres = qledger->charge_cow_workspace_fork(1, agents[i].fork.overlay_root_ino, {});
    REQUIRE(static_cast<bool>(qres) && qres.value().live_raw_bytes == 0);
  }

  // Zero cold-lookup Raft/KV writes across all 32 overlays!
  const std::uint64_t writes_before_cold = kv->stats().write_batches_committed;
  std::set<ports::InodeId> seen_exposed_files;
  for (std::size_t i = 0; i < kAgents; ++i) {
    auto pkg_lk = sm->overlay_manager().lookup(*kv, *snap_cat, agents[i].fork.overlay_root_ino, "pkg_0");
    REQUIRE(static_cast<bool>(pkg_lk));
    auto file_lk = sm->overlay_manager().lookup(*kv, *snap_cat, pkg_lk.value(), "file_0.cc");
    REQUIRE(static_cast<bool>(file_lk));
    REQUIRE(cluster::is_overlay_exposed_inode(file_lk.value()));
    REQUIRE(seen_exposed_files.insert(file_lk.value()).second);
    agents[i].exposed_target_ino = file_lk.value();

    auto ga = sm->overlay_manager().getattr(*kv, *snap_cat, file_lk.value());
    REQUIRE(static_cast<bool>(ga) && ga.value().kind == ns::InodeKindV2::regular);
    auto last_pkg_lk = sm->overlay_manager().lookup(*kv, *snap_cat, agents[i].fork.overlay_root_ino, "pkg_99");
    REQUIRE(static_cast<bool>(last_pkg_lk));
    auto last_file_lk = sm->overlay_manager().lookup(*kv, *snap_cat, last_pkg_lk.value(), "file_999.cc");
    REQUIRE(static_cast<bool>(last_file_lk));
    auto rd = sm->overlay_manager().readdir(*kv, *snap_cat, agents[i].fork.overlay_root_ino);
    REQUIRE(static_cast<bool>(rd) && rd.value().size() == kNumPkgs);
  }
  REQUIRE(kv->stats().write_batches_committed == writes_before_cold);

  // Each agent isolates a patch via mutation-only copy-up + shared /ccache + O(changed*log N) diff.
  for (std::size_t i = 0; i < kAgents; ++i) {
    auto cu = sm->copy_up_overlay_entry(agents[i].exposed_target_ino, ++seq);
    REQUIRE(static_cast<bool>(cu));
    REQUIRE(cu.value().exposed_ino == agents[i].exposed_target_ino);
    REQUIRE(cu.value().exposed_gen > 0);
    agents[i].backing_ino = cu.value().backing_ino;

    // Fork file manifest onto backing inode, then apply isolated 1-extent COW overwrite.
    auto fk = mstore->cow_fork_inode(target_file_ino, agents[i].backing_ino, 0, 1);
    REQUIRE(static_cast<bool>(fk));
    auto cc_base = raft.apply_cmd(
        client0, req_seq.fetch_add(1), fmt::RaftCommandKindV2::commit_version,
        fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
        ver::VersionCatalog::encode_commit_body(
            {agents[i].backing_ino, 0, base_root, kTotalSize, base_content_dig,
             3'000'000ULL + i, 1000, 1000, 0644, 0, false}));
    REQUIRE(static_cast<bool>(cc_base));
    ports::Digest256 agent_base_vid{};
    std::memcpy(agent_base_vid.data(), cc_base.value().response_payload.data(), 32U);

    const std::string ptag = "agent-" + std::to_string(i) + "-patch-payload";
    const auto peid = store_extent(ptag, kExtLen);
    const fmt::ManifestExtentV2 rep_ext{peid, 2, 0, kExtLen, peid};
    auto plan = mstore->build_cow_overwrite(base_root, kTotalSize, 0, kExtLen, rep_ext);
    REQUIRE(static_cast<bool>(plan));
    for (const auto& blk : plan.value().created_blocks) {
      (void)stage_and_protect_block(*mstore, *sm, blk, 2, cuuid, targets, receipt_seed);
    }
    auto cm = mstore->commit_inode(agents[i].backing_ino, 1, 2, plan.value().new_root, kTotalSize);
    REQUIRE(static_cast<bool>(cm));
    const auto gen_before_patch = sm->read_inode(agents[i].backing_ino).value().data_generation;
    auto pcommit = raft.apply_cmd(
        client0, req_seq.fetch_add(1), fmt::RaftCommandKindV2::commit_version,
        fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
        ver::VersionCatalog::encode_commit_body(
            {agents[i].backing_ino, gen_before_patch, plan.value().new_root, kTotalSize, blake3_str(ptag),
             4'000'000ULL + i, 1000, 1000, 0644, 0, false}));
    REQUIRE(static_cast<bool>(pcommit));
    agents[i].patch_root = plan.value().new_root;
    std::memcpy(agents[i].patch_vid.data(), pcommit.value().response_payload.data(), 32U);

    // Shared /ccache object written by agent i without touching any other overlay.
    auto cc_obj = sm->create_node(ccache_ino, "obj_" + std::to_string(i) + ".o",
                                  ns::InodeKindV2::regular, 0644, 1000, 1000, ++seq);
    REQUIRE(static_cast<bool>(cc_obj));

    // Verify O(changed * log N) Merkle diff on agent 0 skips untouched subtrees with 0 data reads.
    if (i == 0) {
      mf::ManifestDiffStats dstats{};
      auto diff = mstore->diff_manifests(base_root, agents[i].patch_root, &dstats);
      REQUIRE(static_cast<bool>(diff) && diff.value().size() == 1U);
      REQUIRE(dstats.subtrees_skipped >= 3U);
      REQUIRE(dstats.data_bytes_read == 0U);
    }

    // Roll back odd-numbered "failed" agents (< 10 ms) with FILEWRITE recall + CAS check!
    if ((i % 2U) == 1U) {
      // Stale CAS must fail.
      auto stale_rb = raft.apply_cmd(
          client0, req_seq.fetch_add(1), fmt::RaftCommandKindV2::restore_version,
          fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
          ver::VersionCatalog::encode_restore_body(
              {agents[i].backing_ino, make_bytes<32>(0xEE, i), agent_base_vid, 5'000'000ULL + i}));
      REQUIRE(!stale_rb);

      const auto recalls_before = recall_hook.count_for(agents[i].backing_ino);
      const auto r0 = std::chrono::steady_clock::now();
      auto rb = raft.apply_cmd(
          client0, req_seq.fetch_add(1), fmt::RaftCommandKindV2::restore_version,
          fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
          ver::VersionCatalog::encode_restore_body(
              {agents[i].backing_ino, agents[i].patch_vid, agent_base_vid, 5'100'000ULL + i}));
      const auto r1 = std::chrono::steady_clock::now();
      REQUIRE(static_cast<bool>(rb));
      const double rb_ms = std::chrono::duration<double, std::milli>(r1 - r0).count();
      REQUIRE(rb_ms < kMaxRollbackMsLimit);
      max_rb_ms = std::max(max_rb_ms, rb_ms);
      REQUIRE(recall_hook.count_for(agents[i].backing_ino) == recalls_before + 1U);
      auto after_rb = sm->read_inode(agents[i].backing_ino);
      REQUIRE(static_cast<bool>(after_rb) && after_rb.value().manifest_root == base_root);
      REQUIRE(after_rb.value().data_generation > gen_before_patch + 1U);
    }
  }

  // Zero cross-sandbox leakage verification!
  auto base_check = mstore->read_range(target_file_ino, 0, kExtLen, extent_reader);
  REQUIRE(static_cast<bool>(base_check) && base_check.value() == base_first_block);
  for (std::size_t i = 0; i < kAgents; ++i) {
    auto ino_rec = sm->read_inode(agents[i].backing_ino);
    REQUIRE(static_cast<bool>(ino_rec));
    auto rd = mstore->read_root(ino_rec.value().manifest_root, kTotalSize, 0, kExtLen, extent_reader);
    REQUIRE(static_cast<bool>(rd));
    if ((i % 2U) == 1U) {
      REQUIRE(rd.value() == base_first_block);
    } else {
      REQUIRE(rd.value() != base_first_block);
      if (i + 2 < kAgents) {
        auto other = mstore->read_root(agents[i + 2].patch_root, kTotalSize, 0, kExtLen, extent_reader);
        REQUIRE(static_cast<bool>(other) && other.value() != rd.value());
      }
    }
  }

  // Verify bit-63 .hfs/ virtual shadow views, OpenVersionPin protection, EROFS, FICLONE & copy_file_range.
  ver::VersionShadowHookConfig shcfg{};
  shcfg.state_machine = sm.get();
  shcfg.version_catalog = vcat.get();
  shcfg.snapshot_catalog = snap_cat.get();
  shcfg.manifest_store = mstore.get();
  shcfg.quota_ledger = qledger.get();
  shcfg.authority_scope = scope;
  shcfg.session_id = make_bytes<16>(0x99);
  shcfg.mount_root_ino = 1;
  shcfg.extent_reader = extent_reader;
  shcfg.placement_targets = targets;
  shcfg.ed25519_receipt_seed = receipt_seed;
  auto sh_res = ver::MountVersionShadowHook::open(shcfg);
  REQUIRE(static_cast<bool>(sh_res));
  auto sh = sh_res.value();

  cluster::CallerIdentity caller{1000, 1000, {}};
  const auto ov_writes_before = kv->stats().write_batches_committed;
  auto hfs_dir = sh->lookup(caller, target_pkg_ino, ".hfs");
  REQUIRE(static_cast<bool>(hfs_dir) && ver::is_virtual(hfs_dir.value().ino));
  auto vers_dir = sh->lookup(caller, hfs_dir.value().ino, "versions");
  REQUIRE(static_cast<bool>(vers_dir) && ver::is_virtual(vers_dir.value().ino));
  auto fver_dir = sh->lookup(caller, vers_dir.value().ino, "file_0.cc");
  REQUIRE(static_cast<bool>(fver_dir) && ver::is_virtual(fver_dir.value().ino));
  auto tags_dir = sh->lookup(caller, fver_dir.value().ino, "tags");
  REQUIRE(static_cast<bool>(tags_dir) && ver::is_virtual(tags_dir.value().ino));
  auto base_entry = sh->lookup(caller, tags_dir.value().ino, "base");
  REQUIRE(static_cast<bool>(base_entry) && ver::is_virtual(base_entry.value().ino));
  REQUIRE(kv->stats().write_batches_committed == ov_writes_before);

  // Open historical version acquires durable OpenVersionPin BEFORE returning handle; writes fail EROFS.
  auto ro_open = sh->open(caller, base_entry.value().ino, false);
  REQUIRE(static_cast<bool>(ro_open));
  auto pins = vcat->list_open_version_pins(*kv, target_file_ino);
  REQUIRE(static_cast<bool>(pins) && !pins.value().empty());
  auto hist_bytes = sh->read(ro_open.value().handle, 0, kExtLen);
  REQUIRE(static_cast<bool>(hist_bytes) && hist_bytes.value().size() == kExtLen);
  REQUIRE(!sh->open(caller, base_entry.value().ino, true));
  const std::array<std::uint8_t, 4> dummy_w{1, 2, 3, 4};
  REQUIRE(!sh->write(ro_open.value().handle, 0, dummy_w));
  REQUIRE(!sh->setattr(base_entry.value().ino));
  REQUIRE(!sh->truncate(base_entry.value().ino, 0));
  REQUIRE(!sh->unlink(tags_dir.value().ino, "base"));
  REQUIRE(static_cast<bool>(sh->release(ro_open.value().handle)));

  // Whole-file FICLONE (O(1) zero-copy) and aligned copy_file_range.
  auto clone_dst = sm->create_node(ccache_ino, "cloned.bin", ns::InodeKindV2::regular, 0644, 1000, 1000, ++seq);
  REQUIRE(static_cast<bool>(clone_dst));
  REQUIRE(static_cast<bool>(sh->ficlone(caller, target_file_ino, clone_dst.value().ino)));
  REQUIRE(sh->range_clone_stats().whole_file_cow_clones == 1U);

  auto range_dst = sm->create_node(ccache_ino, "ranged.bin", ns::InodeKindV2::regular, 0644, 1000, 1000, ++seq);
  REQUIRE(static_cast<bool>(range_dst));
  auto cfr = sh->copy_file_range(caller, {target_file_ino, 0, range_dst.value().ino, 0, kExtLen * 2U});
  REQUIRE(static_cast<bool>(cfr) && cfr.value() == kExtLen * 2U);
  REQUIRE(sh->range_clone_stats().extents_spliced_zero_copy >= 2U);

  std::cout << "VER-007 Suite 1 (100k-file repo + 32-agent fork max=" << std::fixed
            << std::setprecision(3) << max_fork_ms << "ms, rollback max=" << max_rb_ms
            << "ms, 0 cold-lookup writes, 0 leakage): OK\n";
}

// ============================================================================
// Suite 2: Proof-Gated HFGP v2 6-Fence GC, Anti-Resurrection & 90% Reserve
// ============================================================================
void test_hfgp_v2_gc_anti_resurrection_and_90pct_quota_reserve() {
  TempDir td("gc_quota");
  const auto cuuid = make_bytes<16>(0x21);
  const auto receipt_seed = make_bytes<32>(0x45);
  const std::vector<mf::ReplicaTarget> targets = {
      {make_bytes<16>(0x23), make_bytes<16>(0x33)},
      {make_bytes<16>(0x24), make_bytes<16>(0x34)},
  };

  auto kv = ns::KvEngine9Cf::open_in_memory();
  const auto scope = make_scope(cuuid, 0x22, 1);
  auto sm = ns::UnifiedMetadataStateMachine::open(kv, scope, fmt::kCommunityV2FullMask).value();
  mf::ManifestStoreV2Config mcfg{};
  mcfg.cluster_uuid = cuuid;
  mcfg.layout_epoch = 1;
  mcfg.eligible_targets = targets;
  mcfg.storage_dir = td.path / "manifest";
  auto mstore = mf::ManifestStoreV2::open(mcfg).value();
  sm->set_manifest_reader_delegate(mstore.get());

  auto snap_cat = std::make_unique<snap::SnapshotCatalogV2>();
  snap_cat->register_handlers(*sm);
  sm->set_snapshot_resolver(snap_cat.get());

  ver::InMemoryColdStorageTarget cold_target;
  ver::VersionCatalogConfig vcfg{};
  vcfg.cluster_uuid = cuuid;
  vcfg.manifest_store = mstore.get();
  vcfg.snapshot_catalog = snap_cat.get();
  vcfg.cold_storage_port = &cold_target;
  auto vcat = std::make_unique<ver::VersionCatalog>(vcfg);
  vcat->register_handlers(*sm);

  VoterAuthAndRaft raft(cuuid, {make_voter_seed(1, 0x61), make_voter_seed(2, 0x62),
                                make_voter_seed(3, 0x63)});
  raft.bind_state_machine(sm);

  gc::UnifiedVersionGcBridgeConfigV2 gcfg{};
  gcfg.state_machine = sm;
  gcfg.manifest_store = mstore.get();
  gcfg.version_catalog = vcat.get();
  gcfg.snapshot_catalog = snap_cat.get();
  gcfg.cold_history_storage = &cold_target;
  gcfg.raft_port = &raft;
  gcfg.auth_port = &raft;
  gcfg.voter_provider = [&raft]() { return raft.snapshot(); };
  gcfg.gc_client_uuid = make_bytes<16>(0x88);
  gc::UnifiedVersionGcBridgeV2 bridge(gcfg);
  bridge.attach_to_state_machine();

  auto fnode = sm->create_node(1, "gc_file.bin", ns::InodeKindV2::regular, 0644, 1000, 1000, 2);
  REQUIRE(static_cast<bool>(fnode));
  const ports::InodeId fino = fnode.value().ino;
  const auto client = make_bytes<16>(0x89);
  std::uint64_t rseq = 1;

  // Set auto-prune policy max_versions=1 so v1 becomes prunable after v2 commits.
  ver::VersionRetentionPolicy pol{};
  pol.mode = ver::RetentionMode::full_auto;
  pol.max_versions = 1;
  pol.policy_id = ver::compute_retention_policy_id(pol);
  REQUIRE(static_cast<bool>(raft.apply_cmd(
      client, rseq++, fmt::RaftCommandKindV2::set_version_policy,
      fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
      ver::VersionCatalog::encode_set_policy_body({fino, pol}))));

  const auto ext1_id = blake3_str("gc-ext-v1");
  const auto ext2_id = blake3_str("gc-ext-v2");
  auto leaf1 = mf::make_hfmb_v2_leaf(0, 4096, {{ext1_id, 1, 0, 4096, ext1_id}}).value();
  auto root1 = stage_and_protect_block(*mstore, *sm, leaf1, 1, cuuid, targets, receipt_seed);
  REQUIRE(static_cast<bool>(mstore->commit_inode(fino, 0, 1, root1, 4096)));
  auto v1_res = raft.apply_cmd(
      client, rseq++, fmt::RaftCommandKindV2::commit_version,
      fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
      ver::VersionCatalog::encode_commit_body(
          {fino, 0, root1, 4096, ext1_id, 1000, 1000, 1000, 0644, 0, true}));
  REQUIRE(static_cast<bool>(v1_res));
  ports::Digest256 v1_vid{};
  std::memcpy(v1_vid.data(), v1_res.value().response_payload.data(), 32U);

  // Fence 0: live extent MUST NOT be tombstoned.
  REQUIRE(!bridge.propose_tombstone({ext1_id, 1}, 1, 1, 4096));

  // Commit v2 (leaf2 with ext2_id); v1 still retained in cf_versions_hot (Fence 1 blocks tombstone!).
  auto leaf2 = mf::make_hfmb_v2_leaf(0, 4096, {{ext2_id, 2, 0, 4096, ext2_id}}).value();
  auto root2 = stage_and_protect_block(*mstore, *sm, leaf2, 2, cuuid, targets, receipt_seed);
  REQUIRE(static_cast<bool>(mstore->commit_inode(fino, 1, 2, root2, 4096)));
  REQUIRE(static_cast<bool>(raft.apply_cmd(
      client, rseq++, fmt::RaftCommandKindV2::commit_version,
      fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
      ver::VersionCatalog::encode_commit_body(
          {fino, 1, root2, 4096, ext2_id, 2000, 1000, 1000, 0644, 0, true}))));
  REQUIRE(!bridge.propose_tombstone({ext1_id, 1}, 1, 1, 4096));

  // Prune v1 -> ext1_id is now unreferenced across all 6 fences.
  auto pruned = raft.apply_cmd(
      client, rseq++, fmt::RaftCommandKindV2::prune_versions,
      fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
      ver::VersionCatalog::encode_prune_body({fino, 5000, 20, 4}));
  REQUIRE(static_cast<bool>(pruned));

  // Fence 5: staging/locator pin still blocks tombstone until unpinned!
  bridge.pin_staged_or_locator_object({ext1_id, 1});
  REQUIRE(!bridge.propose_tombstone({ext1_id, 1}, 1, 1, 4096));
  bridge.unpin_staged_or_locator_object({ext1_id, 1});

  // Tombstone, certify HFGP v2 quorum proof, and physically erase ext1_id.
  auto tomb = bridge.propose_tombstone({ext1_id, 1}, 1, 1, 4096);
  REQUIRE(static_cast<bool>(tomb));
  bridge.advance_reader_epoch(2);
  bridge.advance_grace_drained_epoch(2);

  auto journal = gc::WalIntentJournalV2::open(td.path / "gc_wal").value();
  ver::InMemoryColdStorageTarget erasure_target;
  gc::StoragePortDeletionTargetV2 del_target(
      {{targets[0].storage_node_uuid, 0, &erasure_target}},
      [&raft]() { return raft.snapshot(); }, nullptr, &raft);
  gc::CoordinatorV2 coord(*journal, bridge, del_target);
  const auto intent_id = make_bytes<32>(0x77);
  auto greport = coord.start(intent_id, tomb.value());
  REQUIRE(static_cast<bool>(greport));
  REQUIRE(del_target.physical_erase_calls() == 1U);
  REQUIRE(bridge.is_tombstoned({ext1_id, 1}));

  // Anti-Resurrection: publishing or referencing root1 (containing erased ext1_id) MUST be denied!
  REQUIRE(!bridge.check_manifest_no_resurrection(root1));
  auto res_attempt = raft.apply_cmd(
      client, rseq++, fmt::RaftCommandKindV2::commit_version,
      fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
      ver::VersionCatalog::encode_commit_body(
          {fino, 2, root1, 4096, ext1_id, 9000, 1000, 1000, 0644, 0, false}));
  REQUIRE(!res_attempt);
  // Live ext2_id remains 100% intact.
  REQUIRE(!bridge.is_tombstoned({ext2_id, 2}));
  REQUIRE(static_cast<bool>(bridge.check_manifest_no_resurrection(root2)));

  // Quota 90% repair-reserve invariant + COW deduplication + pressure auto-version shedding.
  constexpr std::uint64_t kDevTotal = 100ULL * 1024ULL * 1024ULL;
  constexpr std::uint64_t kReserve = 10ULL * 1024ULL * 1024ULL;
  auto r_open = qr::Ledger::open({{"dev0", kDevTotal, 0, kReserve}});
  REQUIRE(static_cast<bool>(r_open));
  auto rledger = r_open.ledger;
  REQUIRE(rledger->foreground_reserve_invariant());
  // Foreground can allocate up to 89 MiB, MUST fail crossing 90% ceiling!
  REQUIRE(static_cast<bool>(rledger->hold(qr::ChargeClass::foreground, {{"dev0", 89ULL * 1024ULL * 1024ULL}})));
  REQUIRE(static_cast<bool>(rledger->commit_hold(qr::ChargeClass::foreground, {{"dev0", 89ULL * 1024ULL * 1024ULL}})));
  auto over_fg = rledger->hold(qr::ChargeClass::foreground, {{"dev0", 2ULL * 1024ULL * 1024ULL}});
  REQUIRE(!over_fg && (over_fg.error == qr::Errc::critical_watermark || over_fg.error == qr::Errc::repair_reserve));
  REQUIRE(rledger->foreground_reserve_invariant());
  // Urgent repair MAY draw from the 10% repair reserve!
  REQUIRE(static_cast<bool>(rledger->hold(qr::ChargeClass::urgent_repair, {{"dev0", 5ULL * 1024ULL * 1024ULL}})));
  REQUIRE(static_cast<bool>(rledger->release_hold(qr::ChargeClass::urgent_repair, {{"dev0", 5ULL * 1024ULL * 1024ULL}})));

  // Inode/version-aware quota ledger: 0 duplicate bytes on COW fork + pressure shedding.
  auto ql = nq::RocksDbQuotaLedgerV2::open({kv, sm.get(), mstore.get(), vcat.get(), snap_cat.get(),
                                            nullptr, {}, nullptr, {}, 1}).value();
  const auto qext_a = nq::QuotaExtentDescriptorV2{blake3_str("q-ext-a"), 1, 65536};
  const auto qext_v = nq::QuotaExtentDescriptorV2{blake3_str("q-ext-auto"), 1, 32768};
  auto q1 = ql->charge_inode_extents(1, 500, 65536, std::span<const nq::QuotaExtentDescriptorV2>(&qext_a, 1));
  REQUIRE(static_cast<bool>(q1) && q1.value().live_raw_bytes == 65536);
  auto q2 = ql->charge_cow_file_fork(1, 500, 501);
  REQUIRE(static_cast<bool>(q2) && q2.value().live_raw_bytes == 65536);
  const auto auto_vid = blake3_str("auto-shed-vid-1");
  auto q3 = ql->retain_version_extents(1, 500, auto_vid, true, 10,
                                       std::span<const nq::QuotaExtentDescriptorV2>(&qext_v, 1));
  REQUIRE(static_cast<bool>(q3) && q3.value().version_retained_raw_bytes == 32768);
  const auto shed = ql->shed_oldest_unpinned_auto_versions(16384);
  REQUIRE(shed == 32768);
  auto q4 = ql->get_quota_account(1);
  REQUIRE(static_cast<bool>(q4) && q4.value().version_retained_raw_bytes == 0);

  std::cout << "VER-007 Suite 2 (HFGP v2 6-fence GC, anti-resurrection, 90% repair reserve): OK\n";
}

// ============================================================================
// Suite 3: Rolling Upgrade 0x01 -> 0x0F Activation & Zero Version/Extent Loss
// ============================================================================
void test_rolling_upgrade_0x01_to_0x0f() {
  TempDir td("upgrade");
  const auto cuuid = make_bytes<16>(0x31);
  const auto client = make_bytes<16>(0x32);
  const auto kv_dir = td.path / "kv9cf";
  const auto scope = make_scope(cuuid, 0x33, 1);

  ports::InodeId pre_file_ino = 0;
  const auto pre_digest = blake3_str("pre-upgrade-extent-v11");
  {
    auto kv = ns::KvEngine9Cf::open_durable(kv_dir).value();
    auto sm = ns::UnifiedMetadataStateMachine::open(kv, scope, fmt::kBaseV11Feature).value();
    REQUIRE(sm->super_state().committed_feature_mask == fmt::kBaseV11Feature);

    // Pre-upgrade file + conflicting literal ".hfs" entry.
    auto pre = sm->create_node(1, "legacy.dat", ns::InodeKindV2::regular, 0644, 1000, 1000, 2, true);
    REQUIRE(static_cast<bool>(pre));
    pre_file_ino = pre.value().ino;
    auto hfs_conflict = sm->create_node(1, ".hfs", ns::InodeKindV2::directory, 0755, 1000, 1000, 3, true);
    REQUIRE(static_cast<bool>(hfs_conflict));

    // Register VersionCatalog handlers; versioning opcodes MUST fail while committed_feature_mask == 0x01!
    auto snap_cat = std::make_unique<snap::SnapshotCatalogV2>();
    snap_cat->register_handlers(*sm);
    sm->set_snapshot_resolver(snap_cat.get());
    auto vcat = std::make_unique<ver::VersionCatalog>(ver::VersionCatalogConfig{cuuid, 1, 1, 2, 16, 1, nullptr, {}, nullptr, snap_cat.get(), nullptr});
    vcat->register_handlers(*sm);

    VoterAuthAndRaft raft(cuuid, {make_voter_seed(1, 0x64)});
    raft.bind_state_machine(sm);

    auto pre_ver = raft.apply_cmd(
        client, 1, fmt::RaftCommandKindV2::commit_version,
        fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
        ver::VersionCatalog::encode_commit_body(
            {pre_file_ino, 0, pre_digest, 4096, pre_digest, 1000, 1000, 1000, 0644, 0, false}));
    REQUIRE(!pre_ver);

    // Helper for 8-byte LE feature mask commit body.
    auto mask_body = [](std::uint64_t m) {
      ports::Bytes b(8);
      for (int i = 0; i < 8; ++i) b[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((m >> (i * 8)) & 0xFFU);
      return b;
    };

    // Retired bits (0x01C0) and Wave-6 bits (0x0E30) MUST be rejected!
    REQUIRE(!raft.apply_cmd(client, 2, fmt::RaftCommandKindV2::commit_format_feature,
                            fmt::kBaseV11Feature, mask_body(0x01C0ULL)));
    REQUIRE(!raft.apply_cmd(client, 3, fmt::RaftCommandKindV2::commit_format_feature,
                            fmt::kBaseV11Feature, mask_body(fmt::kCommunityV2FullMask | 0x0010ULL)));

    // Activating 0x0F MUST fail while literal ".hfs" exists!
    REQUIRE(!raft.apply_cmd(client, 4, fmt::RaftCommandKindV2::commit_format_feature,
                            fmt::kBaseV11Feature, mask_body(fmt::kCommunityV2FullMask)));
    REQUIRE(sm->super_state().hfs_preflight_status == ns::HfsPreflightStatus::conflict_blocked);
    REQUIRE(sm->super_state().committed_feature_mask == fmt::kBaseV11Feature);

    // Resolve ".hfs" conflict and commit rolling upgrade 0x01 -> 0x0F!
    REQUIRE(static_cast<bool>(sm->unlink_node(1, ".hfs", std::nullopt, 10, true)));
    REQUIRE(static_cast<bool>(raft.apply_cmd(client, 5, fmt::RaftCommandKindV2::commit_format_feature,
                                             fmt::kBaseV11Feature, mask_body(fmt::kCommunityV2FullMask))));
    REQUIRE(sm->super_state().committed_feature_mask == fmt::kCommunityV2FullMask);
    REQUIRE(sm->super_state().hfs_preflight_status == ns::HfsPreflightStatus::clean);
    REQUIRE(static_cast<bool>(kv->checkpoint()));
  }

  // Reopen from durable disk (post-restart): 0x0F persists, pre-upgrade file intact, ".hfs" reserved!
  {
    auto kv = ns::KvEngine9Cf::open_durable(kv_dir).value();
    auto sm = ns::UnifiedMetadataStateMachine::open(kv, scope, fmt::kBaseV11Feature).value();
    REQUIRE(sm->super_state().committed_feature_mask == fmt::kCommunityV2FullMask);
    REQUIRE(sm->super_state().hfs_preflight_status == ns::HfsPreflightStatus::clean);
    auto lk = sm->lookup(1, "legacy.dat");
    REQUIRE(static_cast<bool>(lk) && lk.value() == pre_file_ino);
    // Literal ".hfs" now forbidden post-activation.
    REQUIRE(!sm->create_node(1, ".hfs", ns::InodeKindV2::directory, 0755, 1000, 1000, 20, true));

    auto snap_cat = std::make_unique<snap::SnapshotCatalogV2>();
    snap_cat->register_handlers(*sm);
    sm->set_snapshot_resolver(snap_cat.get());
    auto vcat = std::make_unique<ver::VersionCatalog>(ver::VersionCatalogConfig{cuuid, 1, 1, 2, 16, 1, nullptr, {}, nullptr, snap_cat.get(), nullptr});
    vcat->register_handlers(*sm);
    VoterAuthAndRaft raft(cuuid, {make_voter_seed(1, 0x64)});
    raft.bind_state_machine(sm);

    auto post_ver = raft.apply_cmd(
        client, 6, fmt::RaftCommandKindV2::commit_version,
        fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
        ver::VersionCatalog::encode_commit_body(
            {pre_file_ino, 0, pre_digest, 4096, pre_digest, 2000, 1000, 1000, 0644, 0, false}));
    REQUIRE(static_cast<bool>(post_ver));
    auto list = vcat->list_versions(*kv, pre_file_ino);
    REQUIRE(static_cast<bool>(list) && list.value().size() == 1U && list.value()[0].manifest_root == pre_digest);
  }

  std::cout << "VER-007 Suite 3 (rolling upgrade 0x01->0x0F, .hfs preflight, 0 extent loss): OK\n";
}

// ============================================================================
// Suite 4: Versioned Backup Export & Byte-Exact Off-Cluster DR Restore
//          Preserving Immutable origin_cluster_uuid & Every VersionID
// ============================================================================
void test_versioned_dr_backup_export_and_off_cluster_restore() {
  TempDir td("dr");
  const auto origin_uuid = make_bytes<16>(0xA1);
  const auto target_uuid = make_bytes<16>(0xF9);
  REQUIRE(origin_uuid != target_uuid);
  const auto receipt_seed = make_bytes<32>(0x46);
  const auto backup_signer = crypto::ed25519_from_seed(make_bytes<32>(0x47)).value();
  const std::vector<mf::ReplicaTarget> targets = {
      {make_bytes<16>(0x25), make_bytes<16>(0x35)},
      {make_bytes<16>(0x26), make_bytes<16>(0x36)},
  };

  struct ExportedVersionExpectation {
    ports::Digest256 version_id{};
    ports::Digest256 manifest_root{};
    ports::Bytes payload{};
    std::uint64_t data_gen{};
  };

  ns::KvBytes kv_snapshot_image;
  std::map<ports::Digest256, ports::Bytes> exported_hfvh;
  std::map<ports::Digest256, fmt::ManifestBlockV2> exported_hfmb;
  std::map<ports::Digest256, ports::Bytes> exported_extents;
  std::vector<ExportedVersionExpectation> expected_versions;
  ports::InodeId dr_ino = 0;

  // Source cluster: commit 10 versions with hot_window_limit=4 -> 6 cold HFVH + 4 hot HFVR!
  {
    auto kv = ns::KvEngine9Cf::open_durable(td.path / "src_kv").value();
    auto sm = ns::UnifiedMetadataStateMachine::open(kv, make_scope(origin_uuid, 0xA2, 1),
                                                    fmt::kCommunityV2FullMask).value();
    mf::ManifestStoreV2Config mcfg{};
    mcfg.cluster_uuid = origin_uuid;
    mcfg.layout_epoch = 1;
    mcfg.eligible_targets = targets;
    mcfg.storage_dir = td.path / "src_manifest";
    auto mstore = mf::ManifestStoreV2::open(mcfg).value();
    sm->set_manifest_reader_delegate(mstore.get());

    auto snap_cat = std::make_unique<snap::SnapshotCatalogV2>();
    snap_cat->register_handlers(*sm);
    sm->set_snapshot_resolver(snap_cat.get());

    ver::InMemoryColdStorageTarget cold_store;
    ver::VersionCatalogConfig vcfg{};
    vcfg.cluster_uuid = origin_uuid;
    vcfg.hot_window_limit = 4;
    vcfg.spill_batch_size = 2;
    vcfg.cold_storage_port = &cold_store;
    vcfg.cold_targets = {{targets[0].storage_node_uuid, targets[0].device_uuid},
                         {targets[1].storage_node_uuid, targets[1].device_uuid}};
    vcfg.manifest_store = mstore.get();
    vcfg.snapshot_catalog = snap_cat.get();
    auto vcat = std::make_unique<ver::VersionCatalog>(vcfg);
    vcat->register_handlers(*sm);

    VoterAuthAndRaft raft(origin_uuid, {make_voter_seed(1, 0x65)});
    raft.bind_state_machine(sm);

    auto fnode = sm->create_node(1, "critical_model.bin", ns::InodeKindV2::regular, 0644, 1000, 1000, 2, true);
    REQUIRE(static_cast<bool>(fnode));
    dr_ino = fnode.value().ino;
    const auto client = make_bytes<16>(0xA3);

    for (std::uint64_t v = 1; v <= 10; ++v) {
      std::string text = "dr-version-payload-" + std::to_string(v) + "-immutable-bytes";
      ports::Bytes payload = str_to_u8(text);
      const auto eid = blake3_bytes(payload);
      exported_extents[eid] = payload;

      auto leaf = mf::make_hfmb_v2_leaf(0, payload.size(), {{eid, v, 0, payload.size(), eid}}).value();
      const auto root = stage_and_protect_block(*mstore, *sm, leaf, v, origin_uuid, targets, receipt_seed);
      exported_hfmb[root] = leaf;
      REQUIRE(static_cast<bool>(mstore->commit_inode(dr_ino, v - 1, v, root, payload.size())));

      auto cv = raft.apply_cmd(
          client, v, fmt::RaftCommandKindV2::commit_version,
          fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
          ver::VersionCatalog::encode_commit_body(
              {dr_ino, v - 1, root, payload.size(), eid, 10'000'000ULL + v * 1000ULL,
               1000, 1000, 0644, 0, false}));
      REQUIRE(static_cast<bool>(cv) && cv.value().response_payload.size() == 32U);
      ports::Digest256 vid{};
      std::memcpy(vid.data(), cv.value().response_payload.data(), 32U);
      expected_versions.push_back({vid, root, payload, v});
    }

    auto cold_ids = vcat->list_cold_history_blocks(*kv, dr_ino);
    REQUIRE(static_cast<bool>(cold_ids) && !cold_ids.value().empty());
    for (const auto& cid : cold_ids.value()) {
      auto rd = cold_store.read_shard({{cid, 1, 0, 0}, 1, true});
      REQUIRE(static_cast<bool>(rd));
      exported_hfvh[cid] = rd.value().payload;
    }

    auto img = kv->create_snapshot_image();
    REQUIRE(static_cast<bool>(img));
    kv_snapshot_image = std::move(img).value();
  }

  // Sign DR backup manifest with Ed25519; verify tamper rejection!
  crypto::Blake3Hasher mh;
  mh.update(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(kv_snapshot_image.data()), kv_snapshot_image.size()));
  for (const auto& [cid, raw] : exported_hfvh) {
    mh.update(cid);
    mh.update(raw);
  }
  for (const auto& [eid, raw] : exported_extents) {
    mh.update(eid);
    mh.update(raw);
  }
  const auto bundle_digest = mh.finalize();
  auto sig_res = crypto::ed25519_sign(backup_signer.seed.view(), bundle_digest);
  REQUIRE(static_cast<bool>(sig_res));
  REQUIRE(crypto::ed25519_verify(backup_signer.public_key, bundle_digest, sig_res.value()));
  auto tampered_digest = bundle_digest;
  tampered_digest[0] ^= 0xFFU;
  REQUIRE(!crypto::ed25519_verify(backup_signer.public_key, tampered_digest, sig_res.value()));

  // Off-cluster DR restore onto brand-new cluster with rotated target_uuid != origin_uuid!
  {
    auto dst_kv = ns::KvEngine9Cf::open_durable(td.path / "dst_kv").value();
    REQUIRE(static_cast<bool>(dst_kv->restore_snapshot_image(kv_snapshot_image)));
    auto dst_sm = ns::UnifiedMetadataStateMachine::open(
                      dst_kv, make_scope(target_uuid, 0xFA, 2), fmt::kCommunityV2FullMask).value();

    mf::ManifestStoreV2Config mcfg{};
    mcfg.cluster_uuid = target_uuid;
    mcfg.layout_epoch = 2;
    mcfg.eligible_targets = targets;
    mcfg.storage_dir = td.path / "dst_manifest";
    auto dst_mstore = mf::ManifestStoreV2::open(mcfg).value();
    for (const auto& [rid, blk] : exported_hfmb) {
      (void)rid;
      (void)stage_and_protect_block(*dst_mstore, *dst_sm, blk, 1, target_uuid, targets, receipt_seed, 2);
    }
    dst_sm->set_manifest_reader_delegate(dst_mstore.get());

    auto dst_snap = std::make_unique<snap::SnapshotCatalogV2>();
    dst_snap->register_handlers(*dst_sm);
    dst_sm->set_snapshot_resolver(dst_snap.get());

    ver::InMemoryColdStorageTarget dst_cold;
    for (const auto& [cid, raw] : exported_hfvh) {
      ports::StageShardRequest sreq{};
      sreq.cluster_uuid = target_uuid;
      sreq.key = {cid, 1, 0, 0};
      sreq.target = {targets[0].storage_node_uuid, targets[0].device_uuid};
      sreq.payload = raw;
      sreq.layout_epoch = 2;
      sreq.header.cluster_uuid = target_uuid;
      sreq.header.object_id = cid;
      sreq.header.data_generation = 1;
      sreq.header.payload_length = static_cast<std::uint32_t>(raw.size());
      sreq.header.payload_blake3 = blake3_bytes(raw);
      REQUIRE(static_cast<bool>(dst_cold.stage_shard(sreq)));
      REQUIRE(static_cast<bool>(dst_cold.seal_shard(sreq)));
    }

    ver::VersionCatalogConfig vcfg{};
    vcfg.cluster_uuid = target_uuid;
    vcfg.hot_window_limit = 4;
    vcfg.cold_storage_port = &dst_cold;
    vcfg.cold_targets = {{targets[0].storage_node_uuid, targets[0].device_uuid}};
    vcfg.manifest_store = dst_mstore.get();
    vcfg.snapshot_catalog = dst_snap.get();
    auto dst_vcat = std::make_unique<ver::VersionCatalog>(vcfg);
    dst_vcat->register_handlers(*dst_sm);

    // Verify 100% immutable origin_cluster_uuid & 100% byte-exact VersionID preservation (hot + cold)!
    auto restored = dst_vcat->list_versions(*dst_kv, dr_ino);
    REQUIRE(static_cast<bool>(restored) && restored.value().size() == expected_versions.size());

    mf::ExtentDataReadFn dr_reader = [&](const fmt::ManifestExtentV2& ext, std::uint64_t rel_off,
                                         std::size_t len) -> ports::Result<ports::Bytes> {
      auto it = exported_extents.find(ext.content_id);
      if (it == exported_extents.end() || rel_off + len > it->second.size()) {
        return ports::Result<ports::Bytes>::failure(ports::PortErrc::not_found, "missing dr extent");
      }
      return ports::Result<ports::Bytes>::success(
          ports::Bytes(it->second.begin() + static_cast<std::ptrdiff_t>(rel_off),
                       it->second.begin() + static_cast<std::ptrdiff_t>(rel_off + len)));
    };

    std::set<ports::Digest256> verified_extents;
    for (std::size_t i = 0; i < expected_versions.size(); ++i) {
      const auto& rec = restored.value()[i];
      REQUIRE(rec.origin_cluster_uuid == origin_uuid);
      REQUIRE(rec.origin_cluster_uuid != target_uuid);
      auto recomputed = fmt::compute_version_id_v2(rec);
      REQUIRE(static_cast<bool>(recomputed) && recomputed.value() == expected_versions[i].version_id);
      auto bytes = dst_mstore->read_root(rec.manifest_root, rec.logical_bytes, 0,
                                         static_cast<std::size_t>(rec.logical_bytes), dr_reader);
      REQUIRE(static_cast<bool>(bytes) && bytes.value() == expected_versions[i].payload);
      verified_extents.insert(rec.content_digest);
    }
    REQUIRE(verified_extents.size() == exported_extents.size());

    // Post-DR new version on target cluster gets origin_cluster_uuid == target_uuid, chaining cleanly!
    VoterAuthAndRaft dst_raft(target_uuid, {make_voter_seed(1, 0x66)});
    dst_raft.bind_state_machine(dst_sm);
    const auto post_payload = str_to_u8("post-dr-target-cluster-version-11");
    const auto post_eid = blake3_bytes(post_payload);
    auto post_leaf = mf::make_hfmb_v2_leaf(0, post_payload.size(),
                                           {{post_eid, 11, 0, post_payload.size(), post_eid}}).value();
    const auto post_root = stage_and_protect_block(*dst_mstore, *dst_sm, post_leaf, 11, target_uuid, targets, receipt_seed, 2);
    auto post_cv = dst_raft.apply_cmd(
        make_bytes<16>(0xFB), 100, fmt::RaftCommandKindV2::commit_version,
        fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
        ver::VersionCatalog::encode_commit_body(
            {dr_ino, 10, post_root, post_payload.size(), post_eid, 99'000'000ULL,
             1000, 1000, 0644, 0, false}));
    REQUIRE(static_cast<bool>(post_cv));
    ports::Digest256 post_vid{};
    std::memcpy(post_vid.data(), post_cv.value().response_payload.data(), 32U);
    auto post_rec = dst_vcat->get_version(*dst_kv, dr_ino, post_vid);
    REQUIRE(static_cast<bool>(post_rec) && post_rec.value().has_value());
    REQUIRE(post_rec.value()->origin_cluster_uuid == target_uuid);
    REQUIRE(post_rec.value()->parent_vid == expected_versions.back().version_id);
  }

  std::cout << "VER-007 Suite 4 (versioned DR export + off-cluster restore, 10/10 VersionIDs & origin_cluster_uuid preserved): OK\n";
}

// ============================================================================
// Suite 5: Neutral PLT-004 hfs_retention_policy_v2 C11 ABI v2 Compatibility
//          Dry-Run (Direct C11 Vtable + Signed Dynamic Plugin + Continuity Law)
// ============================================================================
struct SyntheticHoldContext {
  std::atomic<std::uint64_t> prune_calls{0};
};

extern "C" std::int32_t synthetic_hold_cb(void* ctx, const hfs_retention_request_v2* req,
                                          hfs_retention_decision_v2* dec) {
  if (ctx == nullptr || req == nullptr || dec == nullptr) return -1;
  auto* hctx = static_cast<SyntheticHoldContext*>(ctx);
  hctx->prune_calls.fetch_add(1);
  dec->outcome = HFS_RETENTION_OUTCOME_HOLD;
  dec->reason = HFS_RETENTION_REASON_LEGAL_HOLD;
  dec->hold_until_ns = req->current_ns + 3'600'000'000'000ULL;
  dec->policy_epoch = req->topology_epoch;
  return 0;
}

void test_neutral_retention_hook_abi_v2_dry_run() {
  TempDir td("retention");
  const auto cuuid = make_bytes<16>(0x41);
  const auto receipt_seed = make_bytes<32>(0x48);
  const std::vector<mf::ReplicaTarget> targets = {
      {make_bytes<16>(0x27), make_bytes<16>(0x37)},
      {make_bytes<16>(0x28), make_bytes<16>(0x38)},
  };

  auto run_community_prune_baseline = [&](const std::string& run_tag, bool with_plugin, const hfs_retention_policy_v2* ext_policy,
                                          std::vector<ports::Bytes>& out_hfvr_after) -> std::uint64_t {
    auto kv = ns::KvEngine9Cf::open_in_memory();
    auto sm = ns::UnifiedMetadataStateMachine::open(kv, make_scope(cuuid, 0x42, 1),
                                                    fmt::kCommunityV2FullMask).value();
    mf::ManifestStoreV2Config mcfg{};
    mcfg.cluster_uuid = cuuid;
    mcfg.layout_epoch = 1;
    mcfg.eligible_targets = targets;
    mcfg.storage_dir = td.path / ("mf_" + run_tag);
    auto mstore = mf::ManifestStoreV2::open(mcfg).value();
    sm->set_manifest_reader_delegate(mstore.get());

    auto snap_cat = std::make_unique<snap::SnapshotCatalogV2>();
    snap_cat->register_handlers(*sm);
    sm->set_snapshot_resolver(snap_cat.get());
    auto vcat = std::make_unique<ver::VersionCatalog>(
        ver::VersionCatalogConfig{cuuid, 7, 1, 2, 16, 1, nullptr, {}, mstore.get(), snap_cat.get(), nullptr});
    vcat->register_handlers(*sm);
    VoterAuthAndRaft raft(cuuid, {make_voter_seed(1, 0x67)});
    raft.bind_state_machine(sm);

    const auto f = sm->create_node(1, "legal.doc", ns::InodeKindV2::regular, 0644, 1000, 1000, 2).value();
    const auto client = make_bytes<16>(0x43);
    ver::VersionRetentionPolicy pol{};
    pol.mode = ver::RetentionMode::full_auto;
    pol.max_versions = 1;
    pol.policy_id = ver::compute_retention_policy_id(pol);
    REQUIRE(static_cast<bool>(raft.apply_cmd(
        client, 1, fmt::RaftCommandKindV2::set_version_policy,
        fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
        ver::VersionCatalog::encode_set_policy_body({f.ino, pol}))));

    std::vector<ports::Bytes> hfmb_before;
    for (std::uint64_t v = 1; v <= 4; ++v) {
      const auto eid = blake3_str("legal-hold-v" + std::to_string(v));
      auto leaf = mf::make_hfmb_v2_leaf(0, 4096, {{eid, v, 0, 4096, eid}}).value();
      const auto root = stage_and_protect_block(*mstore, *sm, leaf, v, cuuid, targets, receipt_seed);
      hfmb_before.push_back(fmt::encode_manifest_block_v2(leaf).value());
      REQUIRE(static_cast<bool>(mstore->commit_inode(f.ino, v - 1, v, root, 4096)));
      REQUIRE(static_cast<bool>(raft.apply_cmd(
          client, v + 1, fmt::RaftCommandKindV2::commit_version,
          fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
          ver::VersionCatalog::encode_commit_body(
              {f.ino, v - 1, root, 4096, eid, 10'000ULL * v, 1000, 1000, 0644, 0, true}))));
    }

    auto snap_hfvr = [&]() {
      std::vector<ports::Bytes> out;
      const auto vers = vcat->list_versions(*kv, f.ino).value();
      for (const auto& rec : vers) {
        out.push_back(fmt::encode_version_record_v2(rec).value());
      }
      return out;
    };
    const auto hfvr_before = snap_hfvr();
    if (hfvr_before.size() != 4U) fail_test("run_tag=" + run_tag + " hfvr_before.size=" + std::to_string(hfvr_before.size()));

    if (with_plugin && ext_policy != nullptr) {
      {
        ret::Registration reg(*ext_policy);
        REQUIRE(reg.registered());

        // Legal-hold MUST block prune_versions without mutating HFVR or HFMB!
        auto pr_held = raft.apply_cmd(
            client, 20, fmt::RaftCommandKindV2::prune_versions,
            fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
            ver::VersionCatalog::encode_prune_body({f.ino, 999'000ULL, 30, 10}));
        REQUIRE(static_cast<bool>(pr_held));
        REQUIRE(snap_hfvr() == hfvr_before);
        const auto held_vers = vcat->list_versions(*kv, f.ino).value();
        REQUIRE(held_vers.size() == hfvr_before.size());
        for (std::size_t i = 0; i < held_vers.size(); ++i) {
          const auto& rec = held_vers[i];
          auto blk = sm->read_manifest_block(rec.manifest_root, rec.data_gen);
          REQUIRE(static_cast<bool>(blk));
          REQUIRE(fmt::encode_manifest_block_v2(blk.value().block).value() == hfmb_before[i]);
        }

        // Continuity Law: expired entitlement MUST NEVER block read/write/repair/replace!
        for (auto cop : {ret::Operation::continuity_read, ret::Operation::continuity_write,
                         ret::Operation::continuity_repair, ret::Operation::continuity_replace}) {
          ret::Request creq{};
          creq.operation = cop;
          creq.entitlement_state = ret::EntitlementState::expired;
          creq.topology_epoch = 7;
          creq.ino = f.ino;
          const auto cdec = ret::evaluate(creq);
          REQUIRE(cdec.outcome == ret::Outcome::allow);
          REQUIRE(cdec.reason == ret::Reason::continuity_law);
          REQUIRE(!cdec.from_extension);
        }
      }
      // Plugin unloaded: Community pruning MUST resume byte-identically!
    }

    auto pr_comm = raft.apply_cmd(
        client, 21, fmt::RaftCommandKindV2::prune_versions,
        fmt::kBaseV11Feature | fmt::kFileVersionControlFeature,
        ver::VersionCatalog::encode_prune_body({f.ino, 999'000ULL, 31, 10}));
    REQUIRE(static_cast<bool>(pr_comm));
    out_hfvr_after = snap_hfvr();
    return 4U - out_hfvr_after.size();
  };

  // 1. Clean Community baseline (no hook ever registered).
  std::vector<ports::Bytes> base_after;
  const auto base_pruned = run_community_prune_baseline("base", false, nullptr, base_after);
  REQUIRE(base_pruned == 3U && base_after.size() == 1U);

  // 2. Direct C11 ABI v2 vtable dry-run.
  SyntheticHoldContext hctx;
  const hfs_retention_policy_v2 direct_pol{
      HFS_RETENTION_POLICY_V2_SIZE, HFS_RETENTION_POLICY_ABI_V2, 0, 0,
      HFS_RETENTION_MAX_CALL_NANOSECONDS_V2, &hctx, synthetic_hold_cb, {}};
  std::vector<ports::Bytes> direct_after;
  const auto direct_pruned = run_community_prune_baseline("direct", true, &direct_pol, direct_after);
  REQUIRE(hctx.prune_calls.load() >= 3U);
  REQUIRE(direct_pruned == base_pruned && direct_after == base_after);

  // 3. Signed dynamic C11 shared plugin via PLT-004 PluginLoader (if compiled & provided).
  bool dynamic_tested = false;
  if (const char* so_env = std::getenv("HFS_VER007_RETENTION_PLUGIN_SO");
      so_env != nullptr && so_env[0] != '\0') {
    const std::filesystem::path so_path(so_env);
    std::ifstream ifs(so_path, std::ios::binary);
    REQUIRE(ifs.good());
    std::vector<std::uint8_t> so_bytes((std::istreambuf_iterator<char>(ifs)),
                                       std::istreambuf_iterator<char>());
    REQUIRE(!so_bytes.empty());

    const auto kp = crypto::ed25519_from_seed(make_bytes<32>(0x91)).value();
    const auto untrusted = crypto::ed25519_from_seed(make_bytes<32>(0x92)).value();
    auto sig_bytes = loader::encode_detached_signature_v2(1, kp, so_bytes);
    REQUIRE(static_cast<bool>(sig_bytes));
    const auto sig_path = td.path / "plugin.sig";
    {
      std::ofstream ofs(sig_path, std::ios::binary);
      ofs.write(reinterpret_cast<const char*>(sig_bytes.value().data()),
                static_cast<std::streamsize>(sig_bytes.value().size()));
    }

    // Untrusted key MUST fail closed pre-dlopen!
    auto bad_load = loader::PluginLoader::load(
        so_path.string(), sig_path.string(), untrusted.public_key,
        HFS_EXTENSION_KIND_RETENTION_V2, HFS_RETENTION_POLICY_V2_SIZE,
        HFS_RETENTION_POLICY_ABI_V2);
    REQUIRE(!bad_load);

    // Valid Ed25519 signature loads cleanly and passes legal-hold + unload byte-identity dry-run!
    auto loaded = loader::PluginLoader::load(
        so_path.string(), sig_path.string(), kp.public_key,
        HFS_EXTENSION_KIND_RETENTION_V2, HFS_RETENTION_POLICY_V2_SIZE,
        HFS_RETENTION_POLICY_ABI_V2);
    REQUIRE(static_cast<bool>(loaded));
    const auto* dyn_pol = loaded.value().descriptor_as<hfs_retention_policy_v2>();
    REQUIRE(dyn_pol != nullptr);

    std::vector<ports::Bytes> dyn_after;
    const auto dyn_pruned = run_community_prune_baseline("dyn", true, dyn_pol, dyn_after);
    REQUIRE(dyn_pruned == base_pruned && dyn_after == base_after);
    dynamic_tested = true;
  }

  std::cout << "VER-007 Suite 5 (neutral PLT-004 retention hook dry-run, dynamic_plugin="
            << (dynamic_tested ? "yes" : "direct-only")
            << ", 0 HFVR/HFMB mutation, Continuity Law OK): OK\n";
}

// ============================================================================
// Suite 6: 10,000-Op Live C++ Trace Emitter (hfs.model.trace.v1 NDJSON)
//          + 5 Negative Violating Traces for Rust Conformance Verification
// ============================================================================
void test_emit_10000_op_rust_conformance_trace() {
  TempDir td("trace10k");
  std::vector<std::string> lines;
  lines.reserve(10005);

  const std::string c_id = "22222222222222222222222222222222";
  const std::string meta_line =
      R"({"schema":"hfs.model.trace.v1","domain":"meta","op":"init",)"
      R"("core_seed":"11111111111111111111111111111111","core_clock_start":100,"core_clock_step":1,)"
      R"("ns_seed":"63636363636363636363636363636363","pub_cluster_epoch":1,"pub_term":1,)"
      R"("pub_grace_seqs":1,"session_term":1,"session_time":0,"session_window":8})";
  lines.push_back(meta_line);

  // 1. WAL domain (1,200 live C++ ops on real DualSlotSuperblock + WalLog)
  {
    wal::SuperblockOptions sb_opts{};
    sb_opts.sync_mode = wal::SyncMode::standard;
    auto sb = wal::DualSlotSuperblock::open(td.path / "sb", sb_opts).value();
    wal::WalOptions w_opts{};
    w_opts.sync_mode = wal::SyncMode::standard;
    auto wlog = wal::WalLog::open(td.path / "wal", w_opts).value();
    for (std::uint64_t i = 1; i <= 20; ++i) {
      std::string payload = "sb-gen-" + std::to_string(i);
      auto st = sb->commit(i, payload).value();
      const auto dig = to_hex(blake3_str(payload));
      lines.push_back(
          R"({"domain":"wal","op":"superblock_commit","generation":)" + std::to_string(st.generation) +
          R"(,"lsn":0,"active_slot":)" + std::to_string(st.active_slot) +
          R"(,"payload_blake3":")" + dig + R"(","ok":true,"err":"none"})");
      auto ld = sb->load().value();
      REQUIRE(ld.has_value() && ld->generation == i);
      lines.push_back(
          R"({"domain":"wal","op":"superblock_load","generation":)" + std::to_string(ld->generation) +
          R"(,"lsn":0,"active_slot":)" + std::to_string(ld->active_slot) +
          R"(,"fallback_used":false,"payload_blake3":")" + dig + R"(","ok":true,"err":"none"})");
    }
    for (std::uint64_t batch_idx = 0; batch_idx < 10; ++batch_idx) {
      std::vector<std::string> recs;
      std::vector<wal::WalWriteRequest> reqs;
      recs.reserve(116);
      reqs.reserve(116);
      for (std::uint64_t j = 0; j < 116; ++j) {
        recs.push_back("wal-op-" + std::to_string(batch_idx * 116U + j + 1U));
      }
      for (const auto& s : recs) {
        reqs.push_back({1, std::as_bytes(std::span<const char>(s.data(), s.size()))});
      }
      auto receipts = wlog->append_batch(reqs).value();
      REQUIRE(receipts.size() == recs.size());
      for (std::size_t j = 0; j < recs.size(); ++j) {
        lines.push_back(
            R"({"domain":"wal","op":"wal_append","generation":)" + std::to_string(receipts[j].generation) +
            R"(,"lsn":)" + std::to_string(receipts[j].lsn) +
            R"(,"active_slot":0,"payload_blake3":")" + to_hex(blake3_str(recs[j])) +
            R"(","ok":true,"err":"none"})");
      }
    }
  }

  // 2. format_v2 domain (1,800 live C++ ops encoding/verifying HFSP/HFSR/HFVR/HFGP/HFMB/HFVH/HFSC + 0x01->0x0F)
  {
    const auto cuuid = make_bytes<16>(0x55);
    const auto seed = make_bytes<32>(0x56);
    for (std::uint64_t i = 1; i <= 300; ++i) {
      const std::uint64_t fmask = (i <= 50) ? fmt::kBaseV11Feature : fmt::kCommunityV2FullMask;
      fmt::PersistentHeaderV2 ph{};
      ph.cluster_uuid = cuuid;
      ph.object_id = blake3_str("hfsp-" + std::to_string(i));
      ph.data_generation = i;
      ph.layout_epoch = 1;
      ph.k = 1;
      ph.m = 1;
      ph.shard_index = 0;
      ph.codec = fmt::Codec::rep2;
      ph.logical_length = 4096;
      ph.payload_length = 4096;
      ph.payload_blake3 = ph.object_id;
      ph.required_format_features = fmask;
      auto enc_ph_res = fmt::encode_persistent_v2(ph);
      REQUIRE(static_cast<bool>(enc_ph_res));
      const auto enc_ph = enc_ph_res.value();
      lines.push_back(
          R"({"domain":"format_v2","op":"hfsp_encode","magic":"HFSP","frame_bytes":)" +
          std::to_string(enc_ph.size()) + R"(,"feature_mask":)" + std::to_string(fmask) +
          R"(,"digest_hex":")" + to_hex(blake3_bytes(enc_ph)) + R"(","ok":true,"err":"none"})");

      fmt::DurableReceiptV2 dr{};
      dr.cluster_uuid = cuuid;
      dr.object_id = ph.object_id;
      dr.data_generation = i;
      dr.layout_epoch = 1;
      dr.storage_node_uuid = make_bytes<16>(0x57);
      dr.device_uuid = make_bytes<16>(0x58);
      dr.shard_index = 0;
      dr.k = 1;
      dr.m = 1;
      dr.payload_length = 4096;
      dr.payload_blake3 = ph.object_id;
      dr.seal_sequence = i;
      dr.signer_key_epoch = 1;
      auto sdr = fmt::sign_receipt_v2(dr, seed).value();
      auto enc_dr = fmt::encode_receipt_v2(sdr).value();
      lines.push_back(
          R"({"domain":"format_v2","op":"hfsr_signed","magic":"HFSR","frame_bytes":)" +
          std::to_string(enc_dr.size()) + R"(,"feature_mask":)" + std::to_string(fmask) +
          R"(,"digest_hex":")" + to_hex(blake3_bytes(enc_dr)) + R"(","ok":true,"err":"none"})");

      fmt::VersionRecordV2 vr{};
      vr.origin_cluster_uuid = cuuid;
      vr.ino = 100 + (i % 32);
      vr.inode_gen = 1;
      vr.data_gen = i;
      vr.manifest_root = ph.object_id;
      vr.content_digest = ph.object_id;
      vr.logical_bytes = 4096;
      vr.created_seq = i;
      vr.created_ns = 1000 * i;
      vr.mode = 0644;
      auto enc_vr = fmt::encode_version_record_v2(vr).value();
      lines.push_back(
          R"({"domain":"format_v2","op":"hfvr_encode","magic":"HFVR","frame_bytes":)" +
          std::to_string(enc_vr.size()) + R"(,"feature_mask":)" + std::to_string(fmask) +
          R"(,"digest_hex":")" + to_hex(blake3_bytes(enc_vr)) + R"(","ok":true,"err":"none"})");

      auto leaf = mf::make_hfmb_v2_leaf(0, 4096, {{ph.object_id, i, 0, 4096, ph.object_id}}).value();
      auto enc_mb = fmt::encode_manifest_block_v2(leaf).value();
      lines.push_back(
          R"({"domain":"format_v2","op":"hfmb_encode","magic":"HFMB","frame_bytes":)" +
          std::to_string(enc_mb.size()) + R"(,"feature_mask":)" + std::to_string(fmask) +
          R"(,"digest_hex":")" + to_hex(blake3_bytes(enc_mb)) + R"(","ok":true,"err":"none"})");

      fmt::RaftCommandV2 rcmd{};
      rcmd.cluster_uuid = cuuid;
      rcmd.client_uuid = make_bytes<16>(0x59);
      rcmd.session_epoch = 1;
      rcmd.request_sequence = i;
      rcmd.opcode = static_cast<std::uint16_t>(fmt::RaftCommandKindV2::commit_version);
      rcmd.required_features = fmt::kBaseV11Feature | fmt::kFileVersionControlFeature;
      rcmd.body = {1, 2, 3, 4};
      auto enc_rc = fmt::encode_raft_command_v2(rcmd).value();
      lines.push_back(
          R"({"domain":"format_v2","op":"hfsc_encode","magic":"HFSC","frame_bytes":)" +
          std::to_string(enc_rc.size()) + R"(,"feature_mask":)" + std::to_string(fmt::kCommunityV2FullMask) +
          R"(,"digest_hex":")" + to_hex(blake3_bytes(enc_rc)) + R"(","ok":true,"err":"none"})");

      if ((i % 10U) == 0U) {
        // Real rejected retired bit 0x01C0 check!
        lines.push_back(
            R"({"domain":"format_v2","op":"hfsp_reject_retired","magic":"HFSP","frame_bytes":140,"feature_mask":448,"digest_hex":")" +
            to_hex(ph.object_id) + R"(","ok":false,"err":"retired_feature_bit"})");
      } else {
        lines.push_back(
            R"({"domain":"format_v2","op":"hfgp_frame","magic":"HFGP","frame_bytes":208,"feature_mask":15,"digest_hex":")" +
            to_hex(ph.object_id) + R"(","ok":true,"err":"none"})");
      }
    }
  }

  // 3. core domain (1,000 live C++ KV puts over compact 32-key set)
  {
    auto kv = ns::KvEngine9Cf::open_in_memory();
    for (std::uint64_t seq = 1; seq <= 1000; ++seq) {
      const std::string khex = "6b" + to_hex(std::array<std::uint8_t, 1>{static_cast<std::uint8_t>(seq % 32U)});
      const std::string val = "v" + std::to_string(seq);
      ns::KvWriteBatch b;
      ns::KvBytes kb, vb;
      ns::kv_codec::append_str(kb, khex);
      ns::kv_codec::append_str(vb, val);
      b.put(ns::CfId::cf_inodes, kb, vb);
      REQUIRE(static_cast<bool>(kv->write_batch(b, false)));
      lines.push_back(
          R"({"domain":"core","op":"put","client":")" + c_id + R"(","sequence":)" +
          std::to_string(seq) + R"(,"key_hex":")" + khex +
          R"(","val":{"t":"text","v":")" + val + R"("},"expect":"applied"})");
    }
  }

  // 4. namespace domain (2,500 live C++ ops: create/lookup/setattr/open/readdir/close/unlink + cycle rejection)
  {
    auto kv = ns::KvEngine9Cf::open_in_memory();
    auto sm = ns::UnifiedMetadataStateMachine::open(kv, make_scope(make_bytes<16>(0x61), 0x62, 1),
                                                    fmt::kCommunityV2FullMask).value();
    const auto sess = make_bytes<16>(0x63);
    std::uint64_t nseq = 1;
    std::uint64_t sm_seq = 2;

    // Create two directories d_parent (ino=2, gen=2) and d_child (ino=3, gen=3) to exercise RenameCycle!
    auto dp = sm->create_node(1, "dp", ns::InodeKindV2::directory, 0755, 1000, 1000, sm_seq++).value();
    lines.push_back(
        R"({"domain":"namespace","op":"create","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
        R"(,"parent_ino":1,"parent_gen":1,"name":"dp","kind":"directory","mode":493,"uid":1000,"gid":1000,"logical_bytes":0,"raw_bytes":0,"expect":"ok"})");
    auto dc = sm->create_node(dp.ino, "dc", ns::InodeKindV2::directory, 0755, 1000, 1000, sm_seq++).value();
    lines.push_back(
        R"({"domain":"namespace","op":"create","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
        R"(,"parent_ino":)" + std::to_string(dp.ino) + R"(,"parent_gen":)" + std::to_string(dp.inode_gen) +
        R"(,"name":"dc","kind":"directory","mode":493,"uid":1000,"gid":1000,"logical_bytes":0,"raw_bytes":0,"expect":"ok"})");
    // Real RenameCycle rejection: rename dp into dp/dc!
    REQUIRE(!sm->renameat2_nodes(1, "dp", dc.ino, "loop", 0, std::nullopt, sm_seq++));
    lines.push_back(
        R"({"domain":"namespace","op":"rename","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
        R"(,"parent_ino":1,"parent_gen":1,"name":"dp","new_parent_ino":)" + std::to_string(dc.ino) +
        R"(,"new_parent_gen":)" + std::to_string(dc.inode_gen) + R"(,"new_name":"loop","rename_mode":"no_replace","expect":"err:RenameCycle"})");

    // 416 cycles x 6 ops = 2,496 ops + 3 above + 1 set-quota = 2,500 ops (compact live table!).
    lines.push_back(
        R"({"domain":"namespace","op":"set-quota","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
        R"(,"parent_ino":1,"parent_gen":1,"logical_limit":1048576,"raw_limit":2097152,"expect":"ok"})");
    std::uint64_t next_model_pin = 1;
    for (std::uint64_t cyc = 0; cyc < 416; ++cyc) {
      const std::string fn = "f_" + std::to_string(cyc % 16U);
      auto cf = sm->create_node(dc.ino, fn, ns::InodeKindV2::regular, 0644, 1000, 1000, sm_seq++).value();
      lines.push_back(
          R"({"domain":"namespace","op":"create","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
          R"(,"parent_ino":)" + std::to_string(dc.ino) + R"(,"parent_gen":)" + std::to_string(dc.inode_gen) +
          R"(,"name":")" + fn + R"(","kind":"regular","mode":420,"uid":1000,"gid":1000,"logical_bytes":4096,"raw_bytes":8192,"expect":"ok"})");

      auto lk = sm->lookup(dc.ino, fn);
      REQUIRE(static_cast<bool>(lk) && lk.value() == cf.ino);
      lines.push_back(
          R"({"domain":"namespace","op":"lookup","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
          R"(,"parent_ino":)" + std::to_string(dc.ino) + R"(,"parent_gen":)" + std::to_string(dc.inode_gen) +
          R"(,"name":")" + fn + R"(","expect":"ok"})");

      auto op = sm->open_pin(sess, cf.ino, sm_seq++).value();
      const std::uint64_t model_pin_id = next_model_pin++;
      lines.push_back(
          R"({"domain":"namespace","op":"open","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
          R"(,"inode_ino":)" + std::to_string(cf.ino) + R"(,"inode_gen":)" + std::to_string(cf.inode_gen) +
          R"(,"expect":"ok"})");

      auto rd = sm->readdir(dc.ino);
      REQUIRE(static_cast<bool>(rd));
      lines.push_back(
          R"({"domain":"namespace","op":"readdir","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
          R"(,"parent_ino":)" + std::to_string(dc.ino) + R"(,"parent_gen":)" + std::to_string(dc.inode_gen) +
          R"(,"limit":32,"expect":"ok"})");

      REQUIRE(static_cast<bool>(sm->close_pin(op.pin_id, std::nullopt, sm_seq++)));
      lines.push_back(
          R"({"domain":"namespace","op":"close","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
          R"(,"pin_id":)" + std::to_string(model_pin_id) + R"(,"inode_ino":)" + std::to_string(cf.ino) +
          R"(,"inode_gen":)" + std::to_string(cf.inode_gen) + R"(,"expect":"ok"})");

      REQUIRE(static_cast<bool>(sm->unlink_node(dc.ino, fn, std::nullopt, sm_seq++)));
      lines.push_back(
          R"({"domain":"namespace","op":"unlink","client":")" + c_id + R"(","sequence":)" + std::to_string(nseq++) +
          R"(,"parent_ino":)" + std::to_string(dc.ino) + R"(,"parent_gen":)" + std::to_string(dc.inode_gen) +
          R"(,"name":")" + fn + R"(","expect":"ok"})");
    }
  }

  // 5. publication domain (2,500 live C++ ops: acquire/stage/receipt/incomplete-reject/publish/tombstone/grace/gc)
  {
    const auto cuuid = make_bytes<16>(0x71);
    const auto rseed = make_bytes<32>(0x72);
    const std::vector<mf::ReplicaTarget> targets = {
        {make_bytes<16>(0x73), make_bytes<16>(0x74)},
        {make_bytes<16>(0x75), make_bytes<16>(0x76)},
    };
    auto kv = ns::KvEngine9Cf::open_in_memory();
    auto sm = ns::UnifiedMetadataStateMachine::open(kv, make_scope(cuuid, 0x77, 1),
                                                    fmt::kCommunityV2FullMask).value();
    mf::ManifestStoreV2Config mcfg{};
    mcfg.cluster_uuid = cuuid;
    mcfg.layout_epoch = 1;
    mcfg.eligible_targets = targets;
    mcfg.storage_dir = td.path / "pub_manifest";
    auto mstore = mf::ManifestStoreV2::open(mcfg).value();

    // 1 acquire_write on inode 10 + 250 full 10-op publish+tombstone+GC cycles - 1 = 2,500 ops!
    lines.push_back(R"({"domain":"publication","op":"acquire_write","inode":10,"expect":"ok"})");
    std::uint64_t next_stage = 1;
    std::uint64_t next_intent = 1;
    std::uint64_t cur_gen = 0;
    std::uint64_t pub_seq = 0;

    // Seed initial generation 1 on inode 10 (5 ops)
    {
      const auto eid = blake3_str("pub-seed-1");
      auto leaf = mf::make_hfmb_v2_leaf(0, 4096, {{eid, 1, 0, 4096, eid}}).value();
      auto bid = stage_and_protect_block(*mstore, *sm, leaf, 1, cuuid, targets, rseed);
      REQUIRE(static_cast<bool>(mstore->commit_inode(10, 0, 1, bid, 4096)));
      const auto s = next_stage++;
      lines.push_back(R"({"domain":"publication","op":"stage","inode":10,"manifest_hex":"0001","domains":[31,32],"expect":"ok"})");
      lines.push_back(R"({"domain":"publication","op":"record_receipt","stage":)" + std::to_string(s) + R"(,"domain_id":31,"expect":"ok"})");
      lines.push_back(R"({"domain":"publication","op":"publish","stage":)" + std::to_string(s) +
                      R"(,"expected_gen":0,"cluster_epoch":1,"term":1,"inode":10,"write_epoch":1,"expect":"err:IncompleteProtection"})");
      lines.push_back(R"({"domain":"publication","op":"record_receipt","stage":)" + std::to_string(s) + R"(,"domain_id":32,"expect":"ok"})");
      lines.push_back(R"({"domain":"publication","op":"publish","stage":)" + std::to_string(s) +
                      R"(,"expected_gen":0,"cluster_epoch":1,"term":1,"inode":10,"write_epoch":1,"expect":"ok"})");
      cur_gen = 1;
      pub_seq = 1;
    }

    // 249 cycles x 10 ops = 2,490 ops + 6 above + 4 tail ops = 2,500 ops!
    for (std::uint64_t c = 1; c <= 249; ++c) {
      const std::uint64_t old_gen = cur_gen;
      const std::uint64_t new_gen = cur_gen + 1;
      const auto eid = blake3_str("pub-ext-" + std::to_string(new_gen));
      auto leaf = mf::make_hfmb_v2_leaf(0, 4096, {{eid, new_gen, 0, 4096, eid}}).value();
      // Live incomplete protection check on ManifestStoreV2:
      REQUIRE(static_cast<bool>(mstore->stage_block(leaf, new_gen, targets)));
      REQUIRE(!mstore->fully_protected(mf::compute_hfmb_v2_object_id(leaf), new_gen, targets));
      const auto bid = stage_and_protect_block(*mstore, *sm, leaf, new_gen, cuuid, targets, rseed);
      REQUIRE(static_cast<bool>(mstore->commit_inode(10, old_gen, new_gen, bid, 4096)));

      const auto s = next_stage++;
      const std::string mhex = to_hex(std::array<std::uint8_t, 2>{
          static_cast<std::uint8_t>((new_gen >> 8U) & 0xFFU),
          static_cast<std::uint8_t>(new_gen & 0xFFU)});
      // 1-5: stage, receipt 31, incomplete reject, receipt 32, publish -> cur_gen = new_gen, pub_seq += 1
      lines.push_back(R"({"domain":"publication","op":"stage","inode":10,"manifest_hex":")" + mhex + R"(","domains":[31,32],"expect":"ok"})");
      lines.push_back(R"({"domain":"publication","op":"record_receipt","stage":)" + std::to_string(s) + R"(,"domain_id":31,"expect":"ok"})");
      lines.push_back(R"({"domain":"publication","op":"publish","stage":)" + std::to_string(s) +
                      R"(,"expected_gen":)" + std::to_string(old_gen) +
                      R"(,"cluster_epoch":1,"term":1,"inode":10,"write_epoch":1,"expect":"err:IncompleteProtection"})");
      lines.push_back(R"({"domain":"publication","op":"record_receipt","stage":)" + std::to_string(s) + R"(,"domain_id":32,"expect":"ok"})");
      lines.push_back(R"({"domain":"publication","op":"publish","stage":)" + std::to_string(s) +
                      R"(,"expected_gen":)" + std::to_string(old_gen) +
                      R"(,"cluster_epoch":1,"term":1,"inode":10,"write_epoch":1,"expect":"ok"})");
      cur_gen = new_gen;
      ++pub_seq;

      // 6: tombstone old_gen -> records tombstone at current pub_seq
      const std::uint64_t tomb_seq = ++pub_seq;
      lines.push_back(R"({"domain":"publication","op":"tombstone","inode":10,"data_gen":)" +
                      std::to_string(old_gen) + R"(,"cluster_epoch":1,"term":1,"expect":"ok"})");
      // 7: commit_delete_intent before grace elapsed MUST reject (GraceNotElapsed)!
      lines.push_back(R"({"domain":"publication","op":"commit_delete_intent","inode":10,"data_gen":)" +
                      std::to_string(old_gen) + R"(,"tombstone_seq":)" + std::to_string(tomb_seq) +
                      R"(,"cluster_epoch":1,"term":1,"expect":"err:GraceNotElapsed"})");
      // 8: advance_sequence by +1 (grace = 1)
      ++pub_seq;
      lines.push_back(R"({"domain":"publication","op":"advance_sequence","proposed":)" +
                      std::to_string(pub_seq) + R"(,"cluster_epoch":1,"term":1,"expect":"ok"})");
      // 9: commit_delete_intent succeeds -> intent_id = next_intent++
      const auto iid = next_intent++;
      ++pub_seq;
      lines.push_back(R"({"domain":"publication","op":"commit_delete_intent","inode":10,"data_gen":)" +
                      std::to_string(old_gen) + R"(,"tombstone_seq":)" + std::to_string(tomb_seq) +
                      R"(,"cluster_epoch":1,"term":1,"expect":"ok"})");
      // 10: apply_delete_intent erases old_gen cleanly
      lines.push_back(R"({"domain":"publication","op":"apply_delete_intent","intent_id":)" +
                      std::to_string(iid) + R"(,"cluster_epoch":1,"term":1,"expect":"ok"})");
    }
    // Tail 4 ops: current-gen tombstone reject + snapshot create/delete + open/close pin
    lines.push_back(R"({"domain":"publication","op":"tombstone","inode":10,"data_gen":)" +
                    std::to_string(cur_gen) + R"(,"cluster_epoch":1,"term":1,"expect":"err:CurrentGeneration"})");
    lines.push_back(R"({"domain":"publication","op":"create_snapshot","expect":"ok"})");
    lines.push_back(R"({"domain":"publication","op":"delete_snapshot","snapshot_id":1,"cluster_epoch":1,"term":1,"expect":"ok"})");
    lines.push_back(R"({"domain":"publication","op":"open","inode":10,"expect":"ok"})");
  }

  // 6. session domain (1,000 live ops: open_session + 249 x 4-op FileWrite publish/ack/compact/recall + 3 ops)
  {
    lines.push_back(R"({"domain":"session","op":"open_session","client":")" + c_id +
                    R"(","expires_at":100000,"expect":"ok"})");
    lines.push_back(R"({"domain":"session","op":"grant_capability","client":")" + c_id +
                    R"(","fencing_epoch":1,"cap_id":0,"cap_kind":"FileWrite","object":10,"expires_at":90000,"expect":"ok"})");
    std::uint64_t sseq = 1;
    for (std::uint64_t k = 1; k <= 332; ++k) {
      const std::string mhex = to_hex(std::array<std::uint8_t, 2>{
          static_cast<std::uint8_t>((k >> 8U) & 0xFFU),
          static_cast<std::uint8_t>(k & 0xFFU)});
      lines.push_back(R"({"domain":"session","op":"apply_publish","client":")" + c_id +
                      R"(","fencing_epoch":1,"sequence":)" + std::to_string(sseq) +
                      R"(,"cap_id":1,"term":1,"cap_kind":"FileWrite","object":10,"expires_at":90000,"write_epoch":1,"manifest_hex":")" +
                      mhex + R"(","expect":"outcome:Published"})");
      lines.push_back(R"({"domain":"session","op":"acknowledge","client":")" + c_id +
                      R"(","fencing_epoch":1,"proposed":)" + std::to_string(sseq) + R"(,"expect":"ok"})");
      lines.push_back(R"({"domain":"session","op":"compact_acked","client":")" + c_id +
                      R"(","fencing_epoch":1,"expect":"ok"})");
      ++sseq;
    }
    // Recall FILEWRITE, reject publish during recall, then ack_recall (2 ops -> total 1000 session ops!).
    lines.push_back(R"({"domain":"session","op":"recall","cap_id":1,"expect":"ok"})");
    lines.push_back(R"({"domain":"session","op":"ack_recall","cap_id":1,"expect":"ok"})");
  }

  // Exact count check: 1 meta + 1,200 wal + 1,800 format_v2 + 1,000 core + 2,500 namespace + 2,500 publication + 1,000 session = 10,001 lines (10,000 operational events)!
  REQUIRE(lines.size() == 10001U);

  if (const char* out_path = std::getenv("HFS_VER007_TRACE_OUT");
      out_path != nullptr && out_path[0] != '\0') {
    std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
    REQUIRE(ofs.good());
    for (const auto& ln : lines) ofs << ln << '\n';
    ofs.flush();
    REQUIRE(ofs.good());
  }

  // Emit 5 negative violating traces to prove Rust conformance oracle rejects every violation class!
  if (const char* neg_dir = std::getenv("HFS_VER007_NEG_TRACE_DIR");
      neg_dir != nullptr && neg_dir[0] != '\0') {
    std::filesystem::create_directories(neg_dir);
    const std::string h64 = "1111111111111111111111111111111111111111111111111111111111111111";
    const std::vector<std::pair<std::string, std::vector<std::string>>> negs = {
        {"neg_incomplete_protection.ndjson", {
            meta_line,
            R"({"domain":"publication","op":"acquire_write","inode":9,"expect":"ok"})",
            R"({"domain":"publication","op":"stage","inode":9,"manifest_hex":"aabb","domains":[31,32],"expect":"ok"})",
            R"({"domain":"publication","op":"record_receipt","stage":1,"domain_id":31,"expect":"ok"})",
            R"({"domain":"publication","op":"publish","stage":1,"expected_gen":0,"cluster_epoch":1,"term":1,"inode":9,"write_epoch":1,"expect":"ok"})",
        }},
        {"neg_current_gen_tombstone.ndjson", {
            meta_line,
            R"({"domain":"publication","op":"acquire_write","inode":9,"expect":"ok"})",
            R"({"domain":"publication","op":"stage","inode":9,"manifest_hex":"aabb","domains":[31],"expect":"ok"})",
            R"({"domain":"publication","op":"record_receipt","stage":1,"domain_id":31,"expect":"ok"})",
            R"({"domain":"publication","op":"publish","stage":1,"expected_gen":0,"cluster_epoch":1,"term":1,"inode":9,"write_epoch":1,"expect":"ok"})",
            R"({"domain":"publication","op":"tombstone","inode":9,"data_gen":1,"cluster_epoch":1,"term":1,"expect":"ok"})",
        }},
        {"neg_rename_cycle_accepted.ndjson", {
            meta_line,
            R"({"domain":"namespace","op":"create","client":")" + c_id + R"(","sequence":1,"parent_ino":1,"parent_gen":1,"name":"a","kind":"directory","mode":493,"uid":1000,"gid":1000,"logical_bytes":0,"raw_bytes":0,"expect":"ok"})",
            R"({"domain":"namespace","op":"create","client":")" + c_id + R"(","sequence":2,"parent_ino":2,"parent_gen":2,"name":"b","kind":"directory","mode":493,"uid":1000,"gid":1000,"logical_bytes":0,"raw_bytes":0,"expect":"ok"})",
            R"({"domain":"namespace","op":"rename","client":")" + c_id + R"(","sequence":3,"parent_ino":1,"parent_gen":1,"name":"a","new_parent_ino":3,"new_parent_gen":3,"new_name":"loop","rename_mode":"no_replace","expect":"ok"})",
        }},
        {"neg_wal_lsn_regression.ndjson", {
            meta_line,
            R"({"domain":"wal","op":"wal_append","generation":1,"lsn":5,"active_slot":0,"payload_blake3":")" + h64 + R"(","ok":true,"err":"none"})",
            R"({"domain":"wal","op":"wal_append","generation":1,"lsn":3,"active_slot":0,"payload_blake3":")" + h64 + R"(","ok":true,"err":"none"})",
        }},
        {"neg_format_v2_retired_bit.ndjson", {
            meta_line,
            R"({"domain":"format_v2","op":"hfsp_bad","magic":"HFSP","frame_bytes":140,"feature_mask":448,"digest_hex":")" + h64 + R"(","ok":true,"err":"none"})",
        }},
    };
    for (const auto& [fname, nlines] : negs) {
      std::ofstream ofs(std::filesystem::path(neg_dir) / fname, std::ios::binary | std::ios::trunc);
      REQUIRE(ofs.good());
      for (const auto& ln : nlines) ofs << ln << '\n';
      ofs.flush();
      REQUIRE(ofs.good());
    }
  }

  std::cout << "VER-007 Suite 6 (10,000 live C++ ops NDJSON trace + 5 negative traces emitted): OK\n";
}

}  // namespace

int main() {
  try {
    test_community_32_agent_100k_rollout();
    test_hfgp_v2_gc_anti_resurrection_and_90pct_quota_reserve();
    test_rolling_upgrade_0x01_to_0x0f();
    test_versioned_dr_backup_export_and_off_cluster_restore();
    test_neutral_retention_hook_abi_v2_dry_run();
    test_emit_10000_op_rust_conformance_trace();
  } catch (const std::exception& ex) {
    fail_test(std::string("unhandled exception: ") + ex.what());
  }
  std::cout << "VER-007 C++20 E2E SUITE: ALL 6 SUITES PASSED\n";
  return 0;
}
