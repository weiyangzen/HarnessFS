#include <harnessfs/git/publication/publication.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::git::publication;
using namespace harnessfs::git::tree;
using namespace harnessfs::platform::ports;

bool g_verbose = false;

void check_impl(bool ok, const char* expr, int line) {
  if (!ok) {
    std::cerr << "GIT-002 CHECK FAILED at line " << line << ": " << expr << "\n";
    std::abort();
  }
}

#define HFS_CHECK(expr) check_impl(static_cast<bool>(expr), #expr, __LINE__)

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

Uuid make_uuid(std::uint8_t tag, std::uint64_t lo = 1) {
  Uuid u{};
  u[0] = tag;
  for (std::size_t i = 0; i < 8; ++i) {
    u[8 + i] = static_cast<Byte>((lo >> (i * 8U)) & 0xFFU);
  }
  return u;
}

Digest256 make_digest(std::string_view label) {
  return platform::crypto::blake3_256(label);
}

class FakeCapabilityAuth final : public CapabilityAuthPort {
 public:
  Status register_key_role(const ScopedKeyDescriptor&) override {
    return Status::success();
  }
  Status revoke_issuer(const Digest256&, std::uint64_t) override {
    return Status::success();
  }
  Result<VerifiedCapabilityView> verify_capability(
      std::span<const Byte> token, std::uint64_t now_s,
      const AuthorityScope& expected_scope) override {
    if (token.empty() || token[0] != 0xA5U) {
      return Result<VerifiedCapabilityView>::failure(PortErrc::unauthenticated,
                                                     "bad token");
    }
    VerifiedCapabilityView v;
    v.verified = true;
    v.grant.scope = expected_scope;
    v.grant.operation = CapabilityOperation::write_metadata;
    v.grant.issued_at_s = now_s;
    v.grant.expires_at_s = now_s + 3600ULL;
    return Result<VerifiedCapabilityView>::success(v);
  }
  Status check_and_mark_replay(std::span<const Byte, 16>, std::uint64_t,
                               std::uint64_t) override {
    return Status::success();
  }
  Result<format::DurableReceiptV2> sign_receipt_v2(
      const format::DurableReceiptV2& u) override {
    return Result<format::DurableReceiptV2>::success(u);
  }
  Status verify_receipt_v2(const format::DurableReceiptV2&) const override {
    return Status::success();
  }
  Status verify_quorum_cert_v21(const QuorumCertVerifyInput&) const override {
    return Status::success();
  }
  Status authorize_fenced_action(const VerifiedCapabilityView& cap,
                                 CapabilityOperation required_op,
                                 std::uint64_t current_epoch) const override {
    if (!cap.verified || cap.grant.operation != required_op) {
      return Status::failure(PortErrc::permission_denied, "op denied");
    }
    if (cap.grant.scope.authority_epoch != current_epoch) {
      return Status::failure(PortErrc::stale_epoch, "fenced epoch mismatch");
    }
    return Status::success();
  }
  ReplayLedgerStats replay_stats() const noexcept override { return {}; }
};

class FakeStorageTarget final : public StorageTargetPort {
 public:
  FakeStorageTarget() {
    std::array<Byte, 32> seed{};
    seed.fill(0x42U);
    auto kp = platform::crypto::ed25519_from_seed(seed);
    HFS_CHECK(kp.has_value());
    seed_ = seed;
    pubkey_ = kp.value().public_key;
  }

  Status stage_shard(const StageShardRequest& req) override {
    std::lock_guard<std::mutex> lock(mu_);
    ++stage_calls_;
    if (fail_stage_) return Status::failure(PortErrc::io_error, "disk fault");
    last_payload_ = Bytes(req.payload.begin(), req.payload.end());
    return Status::success();
  }

  Result<SealedShardInfo> seal_shard(const StageShardRequest& req) override {
    std::lock_guard<std::mutex> lock(mu_);
    ++seal_calls_;
    if (fail_stage_) {
      return Result<SealedShardInfo>::failure(PortErrc::io_error, "seal fault");
    }
    format::DurableReceiptV2 rcpt;
    rcpt.cluster_uuid = req.cluster_uuid;
    rcpt.object_id = req.key.content_id;
    rcpt.data_generation = req.key.generation;
    rcpt.extent_index = req.key.extent_index;
    rcpt.layout_epoch = req.layout_epoch;
    rcpt.storage_node_uuid = req.target.node_uuid;
    rcpt.device_uuid = req.target.device_uuid;
    rcpt.shard_index = req.header.shard_index;
    rcpt.k = req.header.k;
    rcpt.m = req.header.m;
    rcpt.payload_length = req.header.payload_length;
    rcpt.payload_blake3 = req.header.payload_blake3;
    rcpt.seal_sequence = ++seal_seq_;
    rcpt.signer_key_epoch = 1ULL;
    auto signed_rcpt = format::sign_receipt_v2(rcpt, seed_);
    HFS_CHECK(signed_rcpt.has_value());

    SealedShardInfo info;
    info.location = req.target;
    info.segment_id = rcpt.seal_sequence;
    info.receipt_v2 = signed_rcpt.value();
    return Result<SealedShardInfo>::success(info);
  }

  Status verify_receipt(const format::DurableReceiptV2& receipt) const override {
    if (!format::verify_receipt_v2_signature(receipt, pubkey_)) {
      return Status::failure(PortErrc::corrupt_data, "bad Ed25519 receipt sig");
    }
    return Status::success();
  }

  Result<ReadShardResult> read_shard(const ReadShardRequest&) const override {
    return Result<ReadShardResult>::failure(PortErrc::not_found);
  }
  Status publish_locator(const LocatorRecord&) override {
    return Status::success();
  }
  Result<LocatorRecord> lookup_locator(const StorageObjectKey&) const override {
    return Result<LocatorRecord>::failure(PortErrc::not_found);
  }
  Status erase(const EraseProofRequest&) override { return Status::success(); }
  Status forget_segment(std::uint64_t) override { return Status::success(); }

  std::size_t stage_calls() const {
    std::lock_guard<std::mutex> lock(mu_);
    return stage_calls_;
  }
  std::size_t seal_calls() const {
    std::lock_guard<std::mutex> lock(mu_);
    return seal_calls_;
  }
  void reset_counters() {
    std::lock_guard<std::mutex> lock(mu_);
    stage_calls_ = 0;
    seal_calls_ = 0;
  }

 private:
  mutable std::mutex mu_;
  std::array<Byte, 32> seed_{};
  Ed25519PublicKey pubkey_{};
  std::uint64_t seal_seq_{0};
  std::size_t stage_calls_{0};
  std::size_t seal_calls_{0};
  bool fail_stage_{false};
  Bytes last_payload_{};
};

class FakeLeaseRecall final : public FileWriteLeaseRecallPort {
 public:
  Status recall_repository_write_leases(
      const Uuid& repo_id, std::span<const Byte> scope_path) override {
    std::lock_guard<std::mutex> lock(mu_);
    ++calls_;
    last_repo_ = repo_id;
    last_scope_.assign(scope_path.begin(), scope_path.end());
    if (should_fail_) {
      return Status::failure(PortErrc::unavailable, "lease holder unresponsive");
    }
    return Status::success();
  }

  bool should_fail_{false};
  std::size_t calls_{0};
  Uuid last_repo_{};
  Bytes last_scope_{};
  std::mutex mu_;
};

// 3-voter loopback Raft harness replicating 0x0100 framed log entries to a live
// follower (zero external storage/DAG access!) and recording raw log commands
// for lagging follower InstallSnapshot + log catch-up.
class LoopbackThreeVoterAuthority final : public w6::CertifiedAuthorityPort {
 public:
  struct LoggedEntry {
    RaftLogIndex index{0};
    RaftTerm term{1};
    AuthorityScope scope{};
    format::RaftCommandV2 cmd{};
    Bytes framed_bytes{};
  };

  LoopbackThreeVoterAuthority(RepositoryTxnStateMachine& leader,
                              RepositoryTxnStateMachine* live_follower = nullptr)
      : leader_(leader), live_follower_(live_follower) {}

  w6::AuthorityGroupKind authority_group_kind() const noexcept override {
    return w6::AuthorityGroupKind::sharded_namespace;
  }
  std::uint16_t configured_voter_count(
      const AuthorityScope&) const noexcept override {
    return 3U;
  }

  Result<CertifiedRootTxnCommitResult> propose_certified_root_txn(
      const AuthorityScope& scope,
      const format::w6::CertifiedRootTxnEntryV22& entry) override {
    std::lock_guard<std::mutex> lock(mu_);
    auto cmd_res = PublicationCoordinatorV2::build_raft_0x0100_command(
        scope.cluster_uuid, entry.header.client_uuid,
        entry.bundle.session_incarnation, entry.header.request_sequence, entry);
    if (!cmd_res) {
      return Result<CertifiedRootTxnCommitResult>::failure(
          PortErrc::invalid_argument, cmd_res.error().detail);
    }
    auto framed = format::encode_raft_command_v2(
        cmd_res.value(), format::w6::kFullV22Mask, format::w6::kFullV22Mask);
    HFS_CHECK(framed.has_value());
    HFS_CHECK(cmd_res.value().body.size() <= format::kMaximumRaftCommandBody);

    const RaftLogIndex idx = next_index_ + 1ULL;
    auto applied = leader_.apply_certified_root_txn(scope, idx, term_, entry);
    if (!applied) {
      return Result<CertifiedRootTxnCommitResult>::failure(applied.error());
    }
    next_index_ = idx;

    // Replicate ONLY the raw framed 0x0100 RaftCommandV2 bytes to live follower!
    if (live_follower_ != nullptr) {
      auto decoded_cmd = format::decode_raft_command_v2(
          framed.value(), format::w6::kFullV22Mask, format::w6::kFullV22Mask);
      HFS_CHECK(decoded_cmd.has_value());
      MetadataApplyRequest areq{scope, idx, term_, decoded_cmd.value()};
      auto f_res = live_follower_->apply_committed(areq);
      HFS_CHECK(f_res.has_value());
    }

    log_.push_back({idx, term_, scope, cmd_res.value(), framed.value()});
    auto res_dec = decode_committed_txn_result(applied.value().response_payload);
    HFS_CHECK(res_dec.has_value());
    return Result<CertifiedRootTxnCommitResult>::success(
        std::move(res_dec.value()));
  }

  Result<RaftProposeResult> propose(const RaftProposeRequest& req) override {
    std::lock_guard<std::mutex> lock(mu_);
    format::RaftCommandV2 cmd;
    cmd.cluster_uuid = req.scope.cluster_uuid;
    cmd.client_uuid = req.client_uuid;
    cmd.session_epoch = req.session_epoch;
    cmd.request_sequence = req.request_sequence;
    cmd.opcode = req.opcode;
    cmd.required_features = req.required_features;
    cmd.body = req.body;
    const RaftLogIndex idx = next_index_ + 1ULL;
    MetadataApplyRequest areq{req.scope, idx, term_, cmd};
    auto applied = leader_.apply_committed(areq);
    if (!applied) {
      return Result<RaftProposeResult>::failure(applied.error());
    }
    next_index_ = idx;
    return Result<RaftProposeResult>::success(
        {idx, term_, std::move(applied.value().response_payload)});
  }

  const std::vector<LoggedEntry>& log() const { return log_; }

  Status verify_read_barrier(const AuthorityScope&,
                             std::uint64_t) const override {
    return Status::success();
  }
  Status verify_quorum_proof(const QuorumProof&, std::uint64_t) const override {
    return Status::success();
  }
  bool is_leader(const AuthorityScope&) const noexcept override { return true; }
  Result<RaftProgressSnapshot> current_progress(
      const AuthorityScope& s) const override {
    return Result<RaftProgressSnapshot>::success(
        {s, RaftRole::leader, term_, next_index_, next_index_, 1ULL, true});
  }
  RaftLogIndex last_applied_index(
      const AuthorityScope&) const noexcept override {
    return next_index_;
  }
  Result<RaftLogIndex> submit_trust_command(
      const AuthorityScope&, std::span<const Byte>) override {
    return Result<RaftLogIndex>::failure(PortErrc::unsupported_feature);
  }
  Result<RaftLogIndex> submit_joint_config(
      const AuthorityScope&, std::span<const Byte>) override {
    return Result<RaftLogIndex>::failure(PortErrc::unsupported_feature);
  }
  Result<format::QuorumCertV21> certify_quorum_cert(
      const AuthorityScope&, const format::QuorumCertV21& c) override {
    return Result<format::QuorumCertV21>::success(c);
  }
  Result<std::uint64_t> propose_feature_activation_cas(
      const AuthorityScope&,
      const format::w6::Wave6FeatureActivationCasV22&) override {
    return Result<std::uint64_t>::failure(PortErrc::unsupported_feature);
  }
  Result<RaftProposeResult> propose_cell_move_commit(
      const AuthorityScope&, const format::w6::ProductTransitionPlanV22&,
      const w6::DestinationReadyCertV22&) override {
    return Result<RaftProposeResult>::failure(PortErrc::unsupported_feature);
  }
  Result<format::QuorumCertV21> certify_purpose_barrier(
      const AuthorityScope&, format::QuorumPurposeTag,
      const Digest256&) override {
    return Result<format::QuorumCertV21>::failure(PortErrc::unsupported_feature);
  }
  Status verify_cross_cell_gc_barrier(
      const w6::CrossCellGcVectorWatermark&, std::uint64_t) const override {
    return Status::success();
  }

 private:
  mutable std::mutex mu_;
  RepositoryTxnStateMachine& leader_;
  RepositoryTxnStateMachine* live_follower_{nullptr};
  RaftLogIndex next_index_{0};
  RaftTerm term_{1};
  std::vector<LoggedEntry> log_;
};

struct TestFixture {
  AuthorityScope scope{make_uuid(0xC1), make_uuid(0xCE), make_digest("scope-A"),
                       7ULL};
  Uuid repo_id{make_uuid(0xB0, 1001)};
  Digest256 policy_root{make_digest("policy-v1")};
  Digest256 security_root{make_digest("security-v1")};
  Digest256 principal_id{make_digest("principal-alice")};
  Uuid client_uuid{make_uuid(0xAA, 1)};
  Bytes token{0xA5U, 0x01U, 0x02U};
  StorageShardTarget shard_target{make_uuid(0xD1, 1), make_uuid(0xD2, 2)};

  FakeCapabilityAuth auth;
  FakeStorageTarget storage;
  FakeLeaseRecall leases;
  HfdtTreeStore tree_store;
  HfcmCommitDag commit_dag;

  StagedBlobObject make_blob(std::string_view content) const {
    Bytes payload = to_bytes(content);
    BlobCidStreamHasher bh(payload.size());
    HFS_CHECK(bh.append_bytes(payload).code == format::FormatErrc::none);
    auto cid = bh.finalize();
    HFS_CHECK(cid.has_value());
    return {cid.value(), 1ULL, std::move(payload), shard_target};
  }

  format::w6::CommitRecordV21 make_repo_commit(
      const Digest256& tree_root, std::vector<Digest256> parents,
      std::string_view msg_tag) const {
    format::w6::CommitRecordV21 c;
    c.repository_id = repo_id;
    c.tree_root = tree_root;
    c.parents = std::move(parents);
    c.scope_kind = format::w6::HfcmScopeKind::repository;
    c.author_record = make_digest("author-alice");
    c.committer_record = make_digest("committer-alice");
    c.authored_s = 1760000000LL;
    c.committed_s = 1760000005LL;
    c.message_object = make_digest(msg_tag);
    return c;
  }

  PublicationRequestV2 base_req(std::uint64_t seq) const {
    PublicationRequestV2 r;
    r.repository_id = repo_id;
    r.authority_scope = scope;
    r.principal_id = principal_id;
    r.session_incarnation = 1ULL;
    r.client_uuid = client_uuid;
    r.request_sequence = seq;
    r.capability_token = token;
    r.now_unix_s = 1760000100ULL;
    r.expected_policy_root = policy_root;
    r.expected_security_root = security_root;
    return r;
  }
};

void test_happy_path_cas_monotonic_gen_and_prefix_conflicts() {
  TestFixture fx;
  RepositoryTxnStateMachine sm(fx.scope, fx.policy_root, fx.security_root);
  LoopbackThreeVoterAuthority raft(sm);
  PublicationCoordinatorV2 coord(fx.auth, fx.storage, sm, raft, fx.tree_store,
                                 fx.commit_dag, &fx.leases);

  // Build tree T1 with README.md
  HfdtTreeStore builder;
  auto blob1 = fx.make_blob("# HarnessFS Monorepo\n");
  auto t1 = builder.upsert_path(
      builder.empty_tree_id(), "README.md",
      {to_bytes("README.md"), format::w6::HfdtEntryKind::file, 0U,
       blob1.blob_cid, {}});
  HFS_CHECK(t1.has_value());
  auto nodes1 = builder.export_reachable_nodes(t1.value());
  HFS_CHECK(nodes1.has_value());

  auto c1 = fx.make_repo_commit(t1.value(), {}, "init-commit");
  auto c1_id = format::w6::compute_hfcm_commit_id_v21(c1);
  HFS_CHECK(c1_id.has_value());

  // 1. Atomic multi-ref CREATE (refs/heads/main + refs/heads/temp + refs/tags/v1)
  auto req1 = fx.base_req(1ULL);
  req1.blobs_to_stage = {blob1};
  req1.hfdt_nodes_to_stage = nodes1.value();
  req1.commits_to_stage = {c1};
  req1.ref_updates = {
      {to_bytes("refs/tags/v1"), format::w6::RefUpdateOp::create, std::nullopt,
       0ULL, c1_id.value(), fx.policy_root},
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c1_id.value(), fx.policy_root},
      {to_bytes("refs/heads/temp"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c1_id.value(), fx.policy_root},
  };
  auto out1 = coord.publish(req1);
  HFS_CHECK(out1.has_value());
  HFS_CHECK(!out1.value().served_from_step0_idempotency);
  HFS_CHECK(out1.value().sealed_receipt_count == 1U);
  HFS_CHECK(out1.value().commit_result.committed_index == 1ULL);
  HFS_CHECK(out1.value().commit_result.ref_generations ==
            (std::vector<std::uint64_t>{1ULL, 1ULL, 1ULL}));
  HFS_CHECK(out1.value().embedded_apply_bundle_bytes <=
            format::w6::kMaxApplyBundleBytes);
  HFS_CHECK(out1.value().framed_raft_command_bytes <
            format::kMaximumRaftCommandBody);

  // Verify D_3 dirty-root GC barrier recorded committed root & commit
  auto safe_check = sm.check_tombstone_safe(c1_id.value(), 1ULL, 7ULL);
  HFS_CHECK(safe_check.has_value() && !safe_check.value());

  // 2. CAS advance refs/heads/main C1 -> C2 (ref_generation 1 -> 2)
  auto blob2 = fx.make_blob("# HarnessFS Monorepo v2\n");
  auto t2 = builder.upsert_path(
      t1.value(), "README.md",
      {to_bytes("README.md"), format::w6::HfdtEntryKind::file, 0U,
       blob2.blob_cid, {}});
  HFS_CHECK(t2.has_value());
  auto nodes2 = builder.export_reachable_nodes(t2.value());
  HFS_CHECK(nodes2.has_value());
  auto c2 = fx.make_repo_commit(t2.value(), {c1_id.value()}, "second-commit");
  auto c2_id = format::w6::compute_hfcm_commit_id_v21(c2);
  HFS_CHECK(c2_id.has_value());

  // Stale expected_ref_gen (99 != 1) fails closed with cas_conflict
  auto bad_cas = fx.base_req(2ULL);
  bad_cas.blobs_to_stage = {blob2};
  bad_cas.hfdt_nodes_to_stage = nodes2.value();
  bad_cas.commits_to_stage = {c2};
  bad_cas.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, c1_id.value(),
       99ULL, c2_id.value(), fx.policy_root}};
  auto bad_cas_out = coord.publish(bad_cas);
  HFS_CHECK(!bad_cas_out &&
            bad_cas_out.error().code == PublicationErrc::cas_conflict);

  auto req2 = bad_cas;
  req2.request_sequence = 3ULL;
  req2.ref_updates[0].expected_ref_gen = 1ULL;
  auto out2 = coord.publish(req2);
  HFS_CHECK(out2.has_value());
  HFS_CHECK(out2.value().commit_result.ref_generations ==
            std::vector<std::uint64_t>{2ULL});
  const auto main_ref = sm.get_ref(fx.repo_id, to_bytes("refs/heads/main"));
  HFS_CHECK(main_ref.has_value() && main_ref->commit_id == c2_id.value() &&
            main_ref->ref_generation == 2ULL);

  // 3. Prefix conflict: creating refs/heads/main/sub while refs/heads/main is
  // live fails closed with ref_prefix_conflict!
  auto pfx_req = fx.base_req(4ULL);
  pfx_req.ref_updates = {
      {to_bytes("refs/heads/main/sub"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c2_id.value(), fx.policy_root}};
  auto pfx_out = coord.publish(pfx_req);
  HFS_CHECK(!pfx_out &&
            pfx_out.error().code == PublicationErrc::ref_prefix_conflict);

  // 4. Delete refs/heads/temp (gen 1 -> tombstone gen 2), then recreate
  // refs/heads/temp and verify ref_generation monotonically advances to 3!
  auto del_req = fx.base_req(5ULL);
  del_req.ref_updates = {
      {to_bytes("refs/heads/temp"), format::w6::RefUpdateOp::delete_ref,
       c1_id.value(), 1ULL, std::nullopt, fx.policy_root}};
  auto del_out = coord.publish(del_req);
  HFS_CHECK(del_out.has_value());
  HFS_CHECK(del_out.value().commit_result.ref_generations ==
            std::vector<std::uint64_t>{2ULL});
  HFS_CHECK(!sm.get_ref(fx.repo_id, to_bytes("refs/heads/temp")).has_value());

  auto rec_req = fx.base_req(6ULL);
  rec_req.ref_updates = {
      {to_bytes("refs/heads/temp"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c2_id.value(), fx.policy_root}};
  auto rec_out = coord.publish(rec_req);
  HFS_CHECK(rec_out.has_value());
  HFS_CHECK(rec_out.value().commit_result.ref_generations ==
            std::vector<std::uint64_t>{3ULL});
}

void test_g03_crash_post_staging_and_closure_tombstone_guards() {
  TestFixture fx;
  RepositoryTxnStateMachine sm(fx.scope, fx.policy_root, fx.security_root);
  LoopbackThreeVoterAuthority raft(sm);
  PublicationCoordinatorV2 coord(fx.auth, fx.storage, sm, raft, fx.tree_store,
                                 fx.commit_dag, &fx.leases);

  const Digest256 initial_state_digest = sm.compute_state_digest();

  HfdtTreeStore builder;
  auto blob = fx.make_blob("staged-before-crash");
  auto t1 = builder.upsert_path(
      builder.empty_tree_id(), "app.cc",
      {to_bytes("app.cc"), format::w6::HfdtEntryKind::file, 0U, blob.blob_cid,
       {}});
  HFS_CHECK(t1.has_value());
  auto nodes = builder.export_reachable_nodes(t1.value());
  HFS_CHECK(nodes.has_value());
  auto c1 = fx.make_repo_commit(t1.value(), {}, "crash-commit");
  auto c1_id = format::w6::compute_hfcm_commit_id_v21(c1);
  HFS_CHECK(c1_id.has_value());

  auto req = fx.base_req(1ULL);
  req.blobs_to_stage = {blob};
  req.hfdt_nodes_to_stage = nodes.value();
  req.commits_to_stage = {c1};
  req.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c1_id.value(), fx.policy_root}};

  // Crash immediately after Step 3 shard/object staging: zero visible refs/KV!
  auto crash1 =
      coord.publish(req, PublicationFaultStage::abort_after_step3_staging);
  HFS_CHECK(!crash1 &&
            crash1.error().code == PublicationErrc::storage_staging_failed);
  HFS_CHECK(fx.storage.seal_calls() == 1U);
  HFS_CHECK(sm.list_refs(fx.repo_id).empty());
  HFS_CHECK(sm.compute_state_digest() == initial_state_digest);

  // Crash immediately before Step 7 Raft proposal: still zero visible refs/KV!
  auto crash2 =
      coord.publish(req, PublicationFaultStage::abort_before_step7_raft_propose);
  HFS_CHECK(!crash2 &&
            crash2.error().code == PublicationErrc::raft_propose_failed);
  HFS_CHECK(sm.list_refs(fx.repo_id).empty());
  HFS_CHECK(sm.compute_state_digest() == initial_state_digest);

  // Incomplete closure (commit referencing missing parent) rejected at Step 4!
  auto orphan_c =
      fx.make_repo_commit(t1.value(), {make_digest("missing-parent")}, "orphan");
  auto orphan_id = format::w6::compute_hfcm_commit_id_v21(orphan_c);
  HFS_CHECK(orphan_id.has_value());
  auto bad_closure = fx.base_req(2ULL);
  bad_closure.commits_to_stage = {orphan_c};
  bad_closure.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, orphan_id.value(), fx.policy_root}};
  auto closure_out = coord.publish(bad_closure);
  HFS_CHECK(!closure_out &&
            closure_out.error().code == PublicationErrc::closure_incomplete);

  // Tombstoned commit rejected at Step 8!
  sm.mark_object_tombstoned(c1_id.value());
  auto tomb_out = coord.publish(req);
  HFS_CHECK(!tomb_out && tomb_out.error().code ==
                             PublicationErrc::tombstoned_object_referenced);
  HFS_CHECK(sm.compute_state_digest() == initial_state_digest);
}

void test_g04_lagging_follower_zero_io_embedded_apply_bundle_and_snapshot() {
  TestFixture fx;
  RepositoryTxnStateMachine leader_sm(fx.scope, fx.policy_root,
                                      fx.security_root);
  RepositoryTxnStateMachine live_follower_sm(fx.scope, fx.policy_root,
                                             fx.security_root);
  RepositoryTxnStateMachine lagging_follower_sm(fx.scope, fx.policy_root,
                                                fx.security_root);

  LoopbackThreeVoterAuthority raft(leader_sm, &live_follower_sm);
  PublicationCoordinatorV2 coord(fx.auth, fx.storage, leader_sm, raft,
                                 fx.tree_store, fx.commit_dag, &fx.leases);

  HfdtTreeStore builder;
  Digest256 prev_tree = builder.empty_tree_id();
  std::optional<Digest256> prev_commit;
  std::optional<Bytes> snap_at_2;

  for (std::uint64_t step = 1; step <= 4; ++step) {
    const std::string fname = "file_" + std::to_string(step) + ".txt";
    auto blob = fx.make_blob("payload-" + std::to_string(step));
    auto next_t = builder.upsert_path(
        prev_tree, fname,
        {to_bytes(fname), format::w6::HfdtEntryKind::file, 0U, blob.blob_cid,
         {}});
    HFS_CHECK(next_t.has_value());
    auto nodes = builder.export_reachable_nodes(next_t.value());
    HFS_CHECK(nodes.has_value());

    std::vector<Digest256> parents;
    if (prev_commit.has_value()) parents.push_back(*prev_commit);
    auto c = fx.make_repo_commit(next_t.value(), parents,
                                 "commit-" + std::to_string(step));
    auto cid = format::w6::compute_hfcm_commit_id_v21(c);
    HFS_CHECK(cid.has_value());

    auto req = fx.base_req(step);
    req.blobs_to_stage = {blob};
    req.hfdt_nodes_to_stage = nodes.value();
    req.commits_to_stage = {c};
    req.extra_kv_deltas = {{kCfVersionRefsId,
                            to_bytes("G" + std::to_string(step)),
                            format::w6::ApplyKvOp::put,
                            to_bytes("meta-" + std::to_string(step))}};
    if (!prev_commit.has_value()) {
      req.ref_updates = {
          {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create,
           std::nullopt, 0ULL, cid.value(), fx.policy_root}};
    } else {
      req.ref_updates = {
          {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas,
           *prev_commit, step - 1ULL, cid.value(), fx.policy_root}};
    }

    auto out = coord.publish(req);
    HFS_CHECK(out.has_value());
    prev_tree = next_t.value();
    prev_commit = cid.value();

    if (step == 2ULL) {
      auto snap = leader_sm.export_install_snapshot();
      HFS_CHECK(snap.has_value());
      snap_at_2 = std::move(snap.value());
    }
  }

  // Live follower applied all 4 Raft-embedded ApplyBundles with 0 external IO!
  HFS_CHECK(leader_sm.compute_state_digest() ==
            live_follower_sm.compute_state_digest());

  // Lagging follower catches up via InstallSnapshot(index=2) + Raft log[3..4]
  // with ZERO external storage/network calls!
  HFS_CHECK(snap_at_2.has_value());
  const auto imp_err = lagging_follower_sm.import_install_snapshot(*snap_at_2);
  HFS_CHECK(imp_err.code == PublicationErrc::none);

  for (const auto& le : raft.log()) {
    if (le.index > 2ULL) {
      auto dec_cmd = format::decode_raft_command_v2(
          le.framed_bytes, format::w6::kFullV22Mask, format::w6::kFullV22Mask);
      HFS_CHECK(dec_cmd.has_value());
      MetadataApplyRequest areq{le.scope, le.index, le.term, dec_cmd.value()};
      auto app = lagging_follower_sm.apply_committed(areq);
      HFS_CHECK(app.has_value());
    }
  }

  HFS_CHECK(lagging_follower_sm.compute_state_digest() ==
            leader_sm.compute_state_digest());
}

void test_batch_ceiling_rejection_pre_staging_and_flush_lease_recall() {
  TestFixture fx;
  RepositoryTxnStateMachine sm(fx.scope, fx.policy_root, fx.security_root);
  LoopbackThreeVoterAuthority raft(sm);
  PublicationCoordinatorV2 coord(fx.auth, fx.storage, sm, raft, fx.tree_store,
                                 fx.commit_dag, &fx.leases);

  auto c0 = fx.make_repo_commit(fx.tree_store.empty_tree_id(), {}, "empty-root");
  auto c0_id = format::w6::compute_hfcm_commit_id_v21(c0);
  HFS_CHECK(c0_id.has_value());
  auto blob = fx.make_blob("must-not-stage-when-oversized");

  // 1. > 256 ref updates -> batch_limit_exceeded with 0 stage_shard calls!
  fx.storage.reset_counters();
  auto over_refs = fx.base_req(1ULL);
  over_refs.blobs_to_stage = {blob};
  over_refs.commits_to_stage = {c0};
  for (std::size_t i = 0; i < 257U; ++i) {
    over_refs.ref_updates.push_back(
        {to_bytes("refs/heads/b-" + std::to_string(i)),
         format::w6::RefUpdateOp::create, std::nullopt, 0ULL, c0_id.value(),
         fx.policy_root});
  }
  auto r_over_refs = coord.publish(over_refs);
  HFS_CHECK(!r_over_refs &&
            r_over_refs.error().code == PublicationErrc::batch_limit_exceeded);
  HFS_CHECK(fx.storage.stage_calls() == 0U && fx.storage.seal_calls() == 0U);

  // 2. > 4096 KV keys -> batch_limit_exceeded with 0 stage_shard calls!
  auto over_kv = fx.base_req(2ULL);
  over_kv.blobs_to_stage = {blob};
  over_kv.commits_to_stage = {c0};
  over_kv.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c0_id.value(), fx.policy_root}};
  for (std::size_t i = 0; i < 4097U; ++i) {
    over_kv.extra_kv_deltas.push_back(
        {kCfVersionRefsId, to_bytes("K" + std::to_string(i)),
         format::w6::ApplyKvOp::put, {0x01U}});
  }
  auto r_over_kv = coord.publish(over_kv);
  HFS_CHECK(!r_over_kv &&
            r_over_kv.error().code == PublicationErrc::batch_limit_exceeded);
  HFS_CHECK(fx.storage.stage_calls() == 0U);

  // 3. > 512 KiB ApplyBundle bytes -> batch_limit_exceeded pre-staging!
  auto over_bytes = fx.base_req(3ULL);
  over_bytes.blobs_to_stage = {blob};
  over_bytes.commits_to_stage = {c0};
  over_bytes.ref_updates = over_kv.ref_updates;
  for (std::size_t i = 0; i < 18U; ++i) {
    over_bytes.extra_kv_deltas.push_back(
        {kCfVersionRefsId, to_bytes("BIG-" + std::to_string(i)),
         format::w6::ApplyKvOp::put, Bytes(32U * 1024U, 0x7AU)});
  }
  auto r_over_bytes = coord.publish(over_bytes);
  HFS_CHECK(!r_over_bytes &&
            r_over_bytes.error().code == PublicationErrc::batch_limit_exceeded);
  HFS_CHECK(fx.storage.stage_calls() == 0U);

  // 4. Duplicate (cf_id, key) in extra_kv_deltas -> fails closed!
  auto dup_kv = fx.base_req(4ULL);
  dup_kv.commits_to_stage = {c0};
  dup_kv.ref_updates = over_kv.ref_updates;
  dup_kv.extra_kv_deltas = {
      {kCfVersionRefsId, to_bytes("DUP"), format::w6::ApplyKvOp::put, {1U}},
      {kCfVersionRefsId, to_bytes("DUP"), format::w6::ApplyKvOp::put, {2U}},
  };
  auto r_dup = coord.publish(dup_kv);
  HFS_CHECK(!r_dup && r_dup.error().code == PublicationErrc::format_invalid);

  // 5. --flush FILEWRITE lease recall enforcement
  fx.leases.should_fail_ = true;
  auto flush_req = fx.base_req(5ULL);
  flush_req.flush_filewrite_leases = true;
  flush_req.blobs_to_stage = {blob};
  flush_req.commits_to_stage = {c0};
  flush_req.ref_updates = over_kv.ref_updates;
  auto flush_fail = coord.publish(flush_req);
  HFS_CHECK(!flush_fail &&
            flush_fail.error().code == PublicationErrc::lease_recall_failed);
  HFS_CHECK(fx.leases.calls_ == 1U && fx.storage.stage_calls() == 0U);

  fx.leases.should_fail_ = false;
  flush_req.request_sequence = 6ULL;
  auto flush_ok = coord.publish(flush_req);
  HFS_CHECK(flush_ok.has_value());
  HFS_CHECK(fx.leases.calls_ == 2U && fx.storage.seal_calls() == 1U);
}

void test_g05_guarded_subtree_auto_rebase_and_fail_closed_conflicts() {
  TestFixture fx;
  RepositoryTxnStateMachine leader_sm(fx.scope, fx.policy_root,
                                      fx.security_root);
  RepositoryTxnStateMachine follower_sm(fx.scope, fx.policy_root,
                                        fx.security_root);
  LoopbackThreeVoterAuthority raft(leader_sm, &follower_sm);
  PublicationCoordinatorV2 coord(fx.auth, fx.storage, leader_sm, raft,
                                 fx.tree_store, fx.commit_dag, &fx.leases);

  // Base tree T0: services/auth/login.cc (v1) + services/billing/invoice.cc (v1)
  auto b_auth_v1 = fx.make_blob("auth-v1");
  auto b_bill_v1 = fx.make_blob("bill-v1");
  Digest256 t0 = fx.tree_store.empty_tree_id();
  t0 = fx.tree_store
           .upsert_path(t0, "services/auth/login.cc",
                        {to_bytes("login.cc"), format::w6::HfdtEntryKind::file,
                         0U, b_auth_v1.blob_cid, {}})
           .value();
  t0 = fx.tree_store
           .upsert_path(t0, "services/billing/invoice.cc",
                        {to_bytes("invoice.cc"),
                         format::w6::HfdtEntryKind::file, 0U,
                         b_bill_v1.blob_cid, {}})
           .value();
  const Digest256 auth_base_sub =
      fx.tree_store.extract_subtree(t0, "services/auth").value();

  auto c0 = fx.make_repo_commit(t0, {}, "c0-base");
  const Digest256 c0_id = format::w6::compute_hfcm_commit_id_v21(c0).value();
  auto req0 = fx.base_req(1ULL);
  req0.commits_to_stage = {c0};
  req0.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c0_id, fx.policy_root}};
  HFS_CHECK(coord.publish(req0).has_value());

  // Concurrent out-of-scope commit C1 edits services/billing/invoice.cc -> v2
  auto b_bill_v2 = fx.make_blob("bill-v2");
  const Digest256 t1 =
      fx.tree_store
          .upsert_path(t0, "services/billing/invoice.cc",
                       {to_bytes("invoice.cc"), format::w6::HfdtEntryKind::file,
                        0U, b_bill_v2.blob_cid, {}})
          .value();
  auto c1 = fx.make_repo_commit(t1, {c0_id}, "c1-billing-update");
  const Digest256 c1_id = format::w6::compute_hfcm_commit_id_v21(c1).value();
  auto req1 = fx.base_req(2ULL);
  req1.commits_to_stage = {c1};
  req1.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, c0_id, 1ULL,
       c1_id, fx.policy_root}};
  HFS_CHECK(coord.publish(req1).has_value());

  // Prepare subtree commit S_auth against base T0 modifying services/auth/login.cc
  auto b_auth_v2 = fx.make_blob("auth-v2");
  const Digest256 t_auth_prop =
      fx.tree_store
          .upsert_path(t0, "services/auth/login.cc",
                       {to_bytes("login.cc"), format::w6::HfdtEntryKind::file,
                        0U, b_auth_v2.blob_cid, {}})
          .value();
  format::w6::CommitRecordV21 sub_c =
      fx.make_repo_commit(t_auth_prop, {c0_id}, "sub-auth-v2");
  sub_c.scope_kind = format::w6::HfcmScopeKind::subtree;
  sub_c.scope_path = to_bytes("services/auth");
  sub_c.base_subtree = auth_base_sub;

  const Digest256 scope_pol_v1 = make_digest("codeowners-services-auth-v1");

  // Guard 3 failure: changed protected-path policy covering services/auth
  auto pol_conflict_req = fx.base_req(3ULL);
  pol_conflict_req.subtree_auto_rebase = SubtreeAutoRebaseSpec{
      to_bytes("refs/heads/main"), 2ULL,   sub_c,
      c0_id,                       c1_id,  t1,
      scope_pol_v1,                make_digest("codeowners-services-auth-v2")};
  auto pol_conflict_out = coord.publish(pol_conflict_req);
  HFS_CHECK(!pol_conflict_out &&
            pol_conflict_out.error().code ==
                PublicationErrc::protected_path_policy_changed);

  // Guarded subtree auto-rebase succeeds when out-of-scope only changed &
  // policy/ancestor invariants hold!
  auto reb_req = fx.base_req(4ULL);
  reb_req.flush_filewrite_leases = true;
  reb_req.subtree_auto_rebase = SubtreeAutoRebaseSpec{
      to_bytes("refs/heads/main"), 2ULL,        sub_c,       c0_id,
      c1_id,                       t1,          scope_pol_v1, scope_pol_v1};
  auto reb_out = coord.publish(reb_req);
  HFS_CHECK(reb_out.has_value());
  HFS_CHECK(reb_out.value().subtree_rebase.has_value());
  HFS_CHECK(fx.leases.last_scope_ == to_bytes("services/auth"));

  const Digest256 t_rebased =
      reb_out.value().subtree_rebase->rebased_repo_tree_root;
  const auto auth_entry =
      fx.tree_store.lookup_path(t_rebased, "services/auth/login.cc");
  const auto bill_entry =
      fx.tree_store.lookup_path(t_rebased, "services/billing/invoice.cc");
  HFS_CHECK(auth_entry.has_value() && auth_entry.value().has_value() &&
            auth_entry.value()->target_digest == b_auth_v2.blob_cid);
  HFS_CHECK(bill_entry.has_value() && bill_entry.value().has_value() &&
            bill_entry.value()->target_digest == b_bill_v2.blob_cid);
  HFS_CHECK(leader_sm.compute_state_digest() ==
            follower_sm.compute_state_digest());

  // Guard 1 failure: concurrent in-scope edit (current tree already has auth-v2,
  // so subtree(T_current, "services/auth") != auth_base_sub) -> cas_conflict!
  const Digest256 c2_id = reb_out.value().subtree_rebase->rebased_commit_id;
  auto inscope_conflict = fx.base_req(5ULL);
  inscope_conflict.subtree_auto_rebase = SubtreeAutoRebaseSpec{
      to_bytes("refs/heads/main"), 3ULL,        sub_c,       c0_id,
      c2_id,                       t_rebased,   scope_pol_v1, scope_pol_v1};
  auto inscope_out = coord.publish(inscope_conflict);
  HFS_CHECK(!inscope_out &&
            inscope_out.error().code == PublicationErrc::cas_conflict);

  // Guard 2 failure: ancestor directory "services" replaced by a SYMLINK!
  const Digest256 t_sym =
      fx.tree_store
          .upsert_entry(fx.tree_store.empty_tree_id(),
                        {to_bytes("services"),
                         format::w6::HfdtEntryKind::symlink, 0U,
                         b_auth_v1.blob_cid, {}})
          .value();
  auto c_sym = fx.make_repo_commit(t_sym, {c2_id}, "c-symlink-replace");
  const Digest256 c_sym_id =
      format::w6::compute_hfcm_commit_id_v21(c_sym).value();
  auto sym_pub = fx.base_req(6ULL);
  sym_pub.commits_to_stage = {c_sym};
  sym_pub.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, c2_id, 3ULL,
       c_sym_id, fx.policy_root}};
  HFS_CHECK(coord.publish(sym_pub).has_value());

  auto anc_conflict = fx.base_req(7ULL);
  anc_conflict.subtree_auto_rebase = SubtreeAutoRebaseSpec{
      to_bytes("refs/heads/main"), 4ULL,        sub_c,       c0_id,
      c_sym_id,                    t_sym,       scope_pol_v1, scope_pol_v1};
  auto anc_out = coord.publish(anc_conflict);
  HFS_CHECK(!anc_out && anc_out.error().code == PublicationErrc::cas_conflict);
}

void test_strict_5key_step0_idempotency_and_concurrency() {
  TestFixture fx;
  RepositoryTxnStateMachine sm(fx.scope, fx.policy_root, fx.security_root);
  LoopbackThreeVoterAuthority raft(sm);
  PublicationCoordinatorV2 coord(fx.auth, fx.storage, sm, raft, fx.tree_store,
                                 fx.commit_dag, &fx.leases);

  auto c1 = fx.make_repo_commit(fx.tree_store.empty_tree_id(), {}, "idem-c1");
  const Digest256 c1_id = format::w6::compute_hfcm_commit_id_v21(c1).value();
  auto c2 = fx.make_repo_commit(fx.tree_store.empty_tree_id(), {c1_id}, "idem-c2");
  const Digest256 c2_id = format::w6::compute_hfcm_commit_id_v21(c2).value();
  auto blob = fx.make_blob("idempotent-blob");

  auto req1 = fx.base_req(42ULL);
  req1.blobs_to_stage = {blob};
  req1.commits_to_stage = {c1};
  req1.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c1_id, fx.policy_root}};

  auto first = coord.publish(req1);
  HFS_CHECK(first.has_value() && !first.value().served_from_step0_idempotency);
  HFS_CHECK(fx.storage.seal_calls() == 1U);

  // Advance refs/heads/main to C2 AND rotate policy_root on state machine so
  // mutable preconditions for req1 would fail if re-evaluated!
  auto req_adv = fx.base_req(43ULL);
  req_adv.commits_to_stage = {c2};
  req_adv.ref_updates = {
      {to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, c1_id, 1ULL,
       c2_id, fx.policy_root}};
  HFS_CHECK(coord.publish(req_adv).has_value());
  sm.set_policy_and_security_roots(make_digest("policy-v2-rotated"),
                                   make_digest("security-v2-rotated"));

  // Identical retry of req1 succeeds via Step-0 5-key idempotency BEFORE
  // mutable preconditions, with 0 storage calls!
  fx.storage.reset_counters();
  auto retry_ok = coord.publish(req1);
  HFS_CHECK(retry_ok.has_value());
  HFS_CHECK(retry_ok.value().served_from_step0_idempotency);
  HFS_CHECK(retry_ok.value().commit_result == first.value().commit_result);
  HFS_CHECK(fx.storage.stage_calls() == 0U && fx.storage.seal_calls() == 0U);

  // Direct Raft apply Step-0 idempotency replay after epoch/policy rotation
  // ALSO returns exact cached result!
  const auto orig_entry =
      format::w6::decode_certified_root_txn_entry_v22(raft.log()[0].cmd.body);
  HFS_CHECK(orig_entry.has_value());
  sm.set_authority_epoch(99ULL);
  auto raft_idem_ok =
      sm.apply_certified_root_txn(fx.scope, 10ULL, 2ULL, orig_entry.value());
  HFS_CHECK(raft_idem_ok.has_value());
  auto raft_idem_dec =
      decode_committed_txn_result(raft_idem_ok.value().response_payload);
  HFS_CHECK(raft_idem_dec.has_value() &&
            raft_idem_dec.value() == first.value().commit_result);
  sm.set_authority_epoch(fx.scope.authority_epoch);

  // Divergent payload under the SAME 5-key fails closed with
  // idempotency_payload_mismatch at ingress Step-0 AND at Raft apply Step-0!
  auto divergent = req1;
  divergent.txn_flags = 0x99U;
  auto div_ingress = coord.publish(divergent);
  HFS_CHECK(!div_ingress && div_ingress.error().code ==
                                PublicationErrc::idempotency_payload_mismatch);

  auto div_entry = orig_entry.value();
  div_entry.header.flags = 0x99U;
  auto div_raft = sm.apply_certified_root_txn(fx.scope, 11ULL, 2ULL, div_entry);
  HFS_CHECK(!div_raft && div_raft.error().code == PortErrc::replay_detected);

  // Distinct session_incarnation with same (client_uuid, request_sequence=42)
  // is a distinct 5-key!
  sm.set_policy_and_security_roots(fx.policy_root, fx.security_root);
  auto next_session = fx.base_req(42ULL);
  next_session.session_incarnation = 2ULL;
  next_session.ref_updates = {
      {to_bytes("refs/heads/session2"), format::w6::RefUpdateOp::create,
       std::nullopt, 0ULL, c2_id, fx.policy_root}};
  auto sess2_out = coord.publish(next_session);
  HFS_CHECK(sess2_out.has_value() &&
            !sess2_out.value().served_from_step0_idempotency);

  // Multi-threaded TSan concurrency stress: 6 threads publishing branches &
  // retrying Step-0 idempotency concurrently.
  std::vector<std::thread> workers;
  std::atomic<std::size_t> ok_count{0};
  for (std::uint64_t tid = 0; tid < 6U; ++tid) {
    workers.emplace_back([&, tid]() {
      auto t_req = fx.base_req(100ULL + tid);
      t_req.client_uuid = make_uuid(0xEE, tid + 1ULL);
      t_req.ref_updates = {
          {to_bytes("refs/heads/worker-" + std::to_string(tid)),
           format::w6::RefUpdateOp::create, std::nullopt, 0ULL, c2_id,
           fx.policy_root}};
      auto r1 = coord.publish(t_req);
      HFS_CHECK(r1.has_value());
      auto r2 = coord.publish(t_req);
      HFS_CHECK(r2.has_value() && r2.value().served_from_step0_idempotency &&
                r2.value().commit_result == r1.value().commit_result);
      ok_count.fetch_add(1U, std::memory_order_relaxed);
    });
  }
  for (auto& th : workers) th.join();
  HFS_CHECK(ok_count.load() == 6U);
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      g_verbose = true;
    } else {
      std::cerr << "git_publication_test: unknown flag '" << arg << "'\n";
      return 2;
    }
  }

  test_happy_path_cas_monotonic_gen_and_prefix_conflicts();
  test_g03_crash_post_staging_and_closure_tombstone_guards();
  test_g04_lagging_follower_zero_io_embedded_apply_bundle_and_snapshot();
  test_batch_ceiling_rejection_pre_staging_and_flush_lease_recall();
  test_g05_guarded_subtree_auto_rebase_and_fail_closed_conflicts();
  test_strict_5key_step0_idempotency_and_concurrency();

  if (g_verbose) {
    std::cout << "git_publication_test: all G-03/G-04/G-05 checks passed\n";
  }
  return 0;
}
