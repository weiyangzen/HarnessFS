#include <harnessfs/git/train/train.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::git::train;
using namespace harnessfs::platform::ports;

bool g_verbose = false;

void check_impl(bool ok, const char* expr, int line) {
  if (!ok) {
    std::cerr << "GIT-013 CHECK FAILED at line " << line << ": " << expr << "\n";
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

class TrainAuthStub final : public CapabilityAuthPort {
 public:
  Status register_key_role(const ScopedKeyDescriptor&) override {
    return Status::success();
  }
  Status revoke_issuer(const Digest256&, std::uint64_t) override {
    return Status::success();
  }
  Result<VerifiedCapabilityView> verify_capability(
      std::span<const Byte> tok, std::uint64_t now_s,
      const AuthorityScope& sc) override {
    if (tok.empty() || tok[0] != 0xA5U) {
      return Result<VerifiedCapabilityView>::failure(PortErrc::unauthenticated);
    }
    VerifiedCapabilityView v;
    v.verified = true;
    v.grant.scope = sc;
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
      const format::DurableReceiptV2& r) override {
    return Result<format::DurableReceiptV2>::success(r);
  }
  Status verify_receipt_v2(const format::DurableReceiptV2&) const override {
    return Status::success();
  }
  Status verify_quorum_cert_v21(const QuorumCertVerifyInput&) const override {
    return Status::success();
  }
  Status authorize_fenced_action(const VerifiedCapabilityView& cap,
                                 CapabilityOperation op,
                                 std::uint64_t ep) const override {
    if (!cap.verified || cap.grant.operation != op ||
        cap.grant.scope.authority_epoch != ep) {
      return Status::failure(PortErrc::permission_denied);
    }
    return Status::success();
  }
  ReplayLedgerStats replay_stats() const noexcept override { return {}; }
};

class TrainStorageStub final : public StorageTargetPort {
 public:
  Status stage_shard(const StageShardRequest&) override {
    return Status::success();
  }
  Result<SealedShardInfo> seal_shard(const StageShardRequest&) override {
    return Result<SealedShardInfo>::failure(PortErrc::unsupported_feature);
  }
  Result<ReadShardResult> read_shard(const ReadShardRequest&) const override {
    return Result<ReadShardResult>::failure(PortErrc::not_found);
  }
  Status verify_receipt(const format::DurableReceiptV2&) const override {
    return Status::success();
  }
  Status publish_locator(const LocatorRecord&) override {
    return Status::success();
  }
  Result<LocatorRecord> lookup_locator(const StorageObjectKey&) const override {
    return Result<LocatorRecord>::failure(PortErrc::not_found);
  }
  Status erase(const EraseProofRequest&) override { return Status::success(); }
  Status forget_segment(std::uint64_t) override { return Status::success(); }
};

class TrainRaftAuthority final : public w6::CertifiedAuthorityPort {
 public:
  explicit TrainRaftAuthority(git::publication::RepositoryTxnStateMachine& sm)
      : sm_(sm) {}

  w6::AuthorityGroupKind authority_group_kind() const noexcept override {
    return w6::AuthorityGroupKind::sharded_namespace;
  }
  std::uint16_t configured_voter_count(
      const AuthorityScope&) const noexcept override {
    return 3U;
  }
  Result<w6::CertifiedRootTxnCommitResult> propose_certified_root_txn(
      const AuthorityScope& scope,
      const format::w6::CertifiedRootTxnEntryV22& entry) override {
    std::lock_guard<std::mutex> lock(mu_);
    const RaftLogIndex idx = ++idx_;
    auto app = sm_.apply_certified_root_txn(scope, idx, 1ULL, entry);
    if (!app) {
      return Result<w6::CertifiedRootTxnCommitResult>::failure(app.error());
    }
    auto dec = git::publication::decode_committed_txn_result(
        app.value().response_payload);
    HFS_CHECK(dec.has_value());
    return Result<w6::CertifiedRootTxnCommitResult>::success(
        std::move(dec.value()));
  }
  Result<RaftProposeResult> propose(const RaftProposeRequest&) override {
    return Result<RaftProposeResult>::failure(PortErrc::unsupported_feature);
  }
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
        {s, RaftRole::leader, 1ULL, idx_, idx_, 1ULL, true});
  }
  RaftLogIndex last_applied_index(
      const AuthorityScope&) const noexcept override {
    return idx_;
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
  std::mutex mu_;
  git::publication::RepositoryTxnStateMachine& sm_;
  RaftLogIndex idx_{0};
};

class SharedBlobCas final : public git::merge::MergeBlobStorePort {
 public:
  Digest256 intern(std::string_view text) {
    return store_merged_blob(to_bytes(text)).value();
  }

  git::merge::MergeResult<Bytes> read_blob(
      const Digest256& cid) const override {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = map_.find(cid);
    if (it == map_.end()) {
      return git::merge::MergeResult<Bytes>::failure(
          git::merge::MergeErrc::missing_blob_payload);
    }
    return git::merge::MergeResult<Bytes>::success(it->second);
  }

  git::merge::MergeResult<Digest256> store_merged_blob(
      std::span<const Byte> bytes) override {
    git::tree::BlobCidStreamHasher bh(bytes.size());
    HFS_CHECK(bh.append_bytes(bytes).code == format::FormatErrc::none);
    const Digest256 cid = bh.finalize().value();
    std::lock_guard<std::mutex> lock(mu_);
    map_[cid].assign(bytes.begin(), bytes.end());
    return git::merge::MergeResult<Digest256>::success(cid);
  }

  git::policy::PolicyResult<Bytes> read_for_policy(const Digest256& cid) const {
    auto r = read_blob(cid);
    if (!r) {
      return git::policy::PolicyResult<Bytes>::failure(
          git::policy::PolicyErrc::missing_codeowners_blob);
    }
    return git::policy::PolicyResult<Bytes>::success(std::move(r.value()));
  }

 private:
  mutable std::mutex mu_;
  std::map<Digest256, Bytes> map_;
};

struct SignerActor {
  Digest256 principal_id{};
  Digest256 key_id{};
  std::array<Byte, 32> seed{};
  Ed25519PublicKey pubkey{};
  ScopedKeyDescriptor descriptor{};
};

SignerActor make_actor(std::string_view name, std::uint8_t seed_b,
                       const AuthorityScope& scope) {
  SignerActor a;
  a.principal_id = make_digest(std::string("p:") + std::string(name));
  a.key_id = make_digest(std::string("k:") + std::string(name));
  a.seed.fill(seed_b);
  auto kp = platform::crypto::ed25519_from_seed(a.seed);
  HFS_CHECK(kp.has_value());
  a.pubkey = kp.value().public_key;
  a.descriptor = {a.key_id, KeyRole::developer_ci, 1ULL, a.pubkey, scope};
  return a;
}

struct TrainHarness {
  AuthorityScope scope{make_uuid(0xC3), make_uuid(0xCE),
                       make_digest("scope-train"), 2ULL};
  Uuid repo_id{make_uuid(0xB3, 303)};
  Bytes main_ref{to_bytes("refs/heads/main")};
  Digest256 policy_root{make_digest("pol-root-v1")};
  Digest256 security_root{make_digest("sec-root-v1")};
  Digest256 pipeline_digest{make_digest("ci-pipeline-v1")};

  SignerActor author{make_actor("dev-author", 0x11U, scope)};
  SignerActor approver{make_actor("lead-owner", 0x22U, scope)};
  SignerActor runner{make_actor("ci-runner", 0x33U, scope)};

  TrainAuthStub auth_port;
  TrainStorageStub storage_port;
  git::tree::HfdtTreeStore tree_store;
  git::tree::HfcmCommitDag commit_dag;
  SharedBlobCas blobs;
  git::policy::ClusterSecurityTrustStore trust_store;
  git::policy::FrozenGroupMembershipSnapshot groups{1ULL};
  git::policy::ProtectedBranchRuleV21 branch_rule;
  git::publication::RepositoryTxnStateMachine sm{scope, policy_root,
                                                 security_root};
  TrainRaftAuthority raft{sm};
  git::publication::PublicationCoordinatorV2 pub_coord{
      auth_port, storage_port, sm, raft, tree_store, commit_dag};
  git::checks::HfgpD4ArtifactPinTracker d4_pins{&sm};
  git::checks::ScopedCiCheckCoordinator ci_coord{scope, trust_store, d4_pins};
  MergeTrainCoordinatorV21 train_coord;
  TrainPublicationCredentials creds;

  Digest256 c0_id{};
  Digest256 t0_id{};
  Digest256 base_policy_hash{};

  TrainHarness()
      : train_coord(
            scope, tree_store, commit_dag, blobs, trust_store,
            [this](const Digest256& cid) { return blobs.read_for_policy(cid); },
            d4_pins, ci_coord, sm, pub_coord) {
    for (const auto* a : {&author, &approver, &runner}) {
      HFS_CHECK(trust_store
                    .register_principal_key(a->principal_id, a->descriptor)
                    .code == git::policy::PolicyErrc::none);
    }
    HFS_CHECK(groups.bind_user_handle("@lead-owner", approver.principal_id)
                  .code == git::policy::PolicyErrc::none);

    branch_rule.branch_pattern = main_ref;
    branch_rule.require_codeowners_approval = true;
    branch_rule.min_total_approvals = 1U;
    branch_rule.prevent_author_self_approval = true;

    creds = {make_digest("train-service"),
             1ULL,
             make_uuid(0xDD, 1),
             Bytes{0xA5U, 1U},
             policy_root,
             security_root};

    // Bootstrap refs/heads/main at C0 with .gitlab/CODEOWNERS -> * @lead-owner
    const Digest256 co_cid = blobs.intern("* @lead-owner\n");
    const Digest256 init_cid = blobs.intern("base\n");
    t0_id = tree_store
                .upsert_path(tree_store.empty_tree_id(), ".gitlab/CODEOWNERS",
                             {to_bytes("CODEOWNERS"),
                              format::w6::HfdtEntryKind::file, 0U, co_cid, {}})
                .value();
    t0_id = tree_store
                .upsert_path(t0_id, "README.md",
                             {to_bytes("README.md"),
                              format::w6::HfdtEntryKind::file, 0U, init_cid,
                              {}})
                .value();

    format::w6::CommitRecordV21 c0;
    c0.repository_id = repo_id;
    c0.tree_root = t0_id;
    c0.author_record = make_digest("init-a");
    c0.committer_record = make_digest("init-c");
    c0.message_object = make_digest("init-m");
    c0_id = commit_dag.ingest_commit(c0, false, &tree_store).value();

    git::publication::PublicationRequestV2 init_pub;
    init_pub.repository_id = repo_id;
    init_pub.authority_scope = scope;
    init_pub.principal_id = creds.principal_id;
    init_pub.session_incarnation = 1ULL;
    init_pub.client_uuid = make_uuid(0xDD, 99);
    init_pub.request_sequence = 1ULL;
    init_pub.capability_token = creds.capability_token;
    init_pub.now_unix_s = 900ULL;
    init_pub.expected_policy_root = policy_root;
    init_pub.expected_security_root = security_root;
    init_pub.hfdt_nodes_to_stage =
        tree_store.export_reachable_nodes(t0_id).value();
    init_pub.commits_to_stage = {c0};
    init_pub.ref_updates = {{main_ref, format::w6::RefUpdateOp::create,
                             std::nullopt, 0ULL, c0_id, policy_root}};
    HFS_CHECK(pub_coord.publish(init_pub).has_value());

    const auto pol_snap = git::policy::build_trusted_policy_snapshot_v21(
        main_ref, c0_id, t0_id, branch_rule, groups, tree_store,
        [this](const Digest256& cid) { return blobs.read_for_policy(cid); });
    HFS_CHECK(pol_snap.has_value());
    base_policy_hash = pol_snap.value().trusted_policy_hash;
  }

  TrainEnqueueRequestV21 make_approved_mr(std::uint64_t mr_num,
                                          std::string_view file_path,
                                          std::string_view content) {
    const Uuid mr_id = make_uuid(0xAA, mr_num);
    const Digest256 bcid = blobs.intern(content);
    const auto slash = file_path.rfind('/');
    const std::string_view leaf =
        slash == std::string_view::npos ? file_path : file_path.substr(slash + 1U);
    const Digest256 cand_t =
        tree_store
            .upsert_path(t0_id, file_path,
                         {to_bytes(leaf), format::w6::HfdtEntryKind::file, 0U,
                          bcid, {}})
            .value();
    format::w6::CommitRecordV21 mc;
    mc.repository_id = repo_id;
    mc.tree_root = cand_t;
    mc.parents = {c0_id};
    mc.author_record = author.principal_id;
    mc.committer_record = author.principal_id;
    mc.message_object = make_digest("mr-" + std::to_string(mr_num));
    const Digest256 head_c =
        commit_dag.ingest_commit(mc, true, &tree_store).value();

    git::policy::ApprovalBindingClaimsV21 ac;
    ac.origin_cluster_uuid = scope.cluster_uuid;
    ac.repository_id = repo_id;
    ac.mr_id = mr_id;
    ac.mr_revision = 1ULL;
    ac.base_commit = c0_id;
    ac.head_commit = head_c;
    ac.candidate_tree = cand_t;
    ac.trusted_policy_hash = base_policy_hash;
    ac.authority_scope = scope.authority_scope_id;
    ac.authority_epoch = scope.authority_epoch;
    ac.approver_principal_id = approver.principal_id;
    ac.signer_key_id = approver.key_id;
    ac.signer_key_epoch = 1ULL;
    ac.issued_unix_s = 950ULL;

    const auto signed_ap = git::policy::sign_approval_attestation_v21(
        ac, format::w6::HfevSigAlg::ed25519, approver.seed, approver.pubkey);
    HFS_CHECK(signed_ap.has_value());

    return {repo_id,  main_ref, mr_id,  1ULL,          author.principal_id,
            c0_id,    head_c,   cand_t, {signed_ap.value()}};
  }

  git::checks::ScopedCiCheckReceiptV21 sign_ci_result(
      const git::checks::RunnerLeaseV21& l, std::int16_t exit_status) const {
    git::checks::ScopedCiCheckClaimsV21 c;
    c.cluster_uuid = l.cluster_uuid;
    c.repository_id = l.repository_id;
    c.authority_scope = l.authority_scope;
    c.authority_epoch = l.authority_epoch;
    c.job_id = l.job_id;
    c.attempt = l.attempt;
    c.candidate_commit = l.candidate_commit;
    c.candidate_tree = l.candidate_tree;
    c.pipeline_definition_digest = l.pipeline_definition_digest;
    c.policy_root = l.policy_root;
    c.train_generation = l.train_generation;
    c.lease_id = l.lease_id;
    c.lease_expiry_unix_s = l.expires_unix_s;
    c.runner_principal_id = runner.principal_id;
    c.runner_key_id = runner.key_id;
    c.runner_key_epoch = 1ULL;
    c.exit_status = exit_status;
    return git::checks::sign_ci_check_receipt_v21(
               c, format::w6::HfevSigAlg::ed25519, runner.seed, runner.pubkey)
        .value();
  }
};

void test_g14_speculative_window_cascade_invalidation_on_predecessor_failure() {
  TrainHarness h;

  // Reject illegal window sizes (W=0, W=2, W=3, W=17)
  MergeTrainConfigV21 bad_w;
  bad_w.window_size_w = 2U;
  HFS_CHECK(h.train_coord
                .register_branch_train(make_uuid(0x90, 1), h.repo_id,
                                       h.main_ref, bad_w, h.branch_rule,
                                       h.groups, h.pipeline_digest,
                                       h.runner.principal_id)
                .code == TrainErrc::invalid_window_size);

  MergeTrainConfigV21 cfg_w4;
  cfg_w4.window_size_w = 4U;
  HFS_CHECK(h.train_coord
                .register_branch_train(make_uuid(0x90, 2), h.repo_id,
                                       h.main_ref, cfg_w4, h.branch_rule,
                                       h.groups, h.pipeline_digest,
                                       h.runner.principal_id)
                .code == TrainErrc::none);

  auto mr1 = h.make_approved_mr(1ULL, "src/m1.txt", "from-mr1\n");
  auto mr2 = h.make_approved_mr(2ULL, "src/m2.txt", "from-mr2\n");
  auto mr3 = h.make_approved_mr(3ULL, "src/m3.txt", "from-mr3\n");

  const auto e1 = h.train_coord.enqueue_merge_request(mr1, h.creds, 1000ULL);
  const auto e2 = h.train_coord.enqueue_merge_request(mr2, h.creds, 1001ULL);
  const auto e3 = h.train_coord.enqueue_merge_request(mr3, h.creds, 1002ULL);
  HFS_CHECK(e1.has_value() && e1.value().issued_leases.size() == 1U);
  HFS_CHECK(e2.has_value() && e2.value().issued_leases.size() == 1U);
  HFS_CHECK(e3.has_value() && e3.value().issued_leases.size() == 1U);

  const auto l1_gen1 = e1.value().issued_leases[0];
  const auto l2_gen1 = e2.value().issued_leases[0];
  const auto l3_gen1 = e3.value().issued_leases[0];
  HFS_CHECK(l1_gen1.train_generation == 1ULL &&
            l2_gen1.train_generation == 1ULL &&
            l3_gen1.train_generation == 1ULL);

  // Speculative C_3 contains m1.txt, m2.txt, AND m3.txt!
  HFS_CHECK(h.tree_store.lookup_path(l3_gen1.candidate_tree, "src/m1.txt")
                .value()
                .has_value());
  HFS_CHECK(h.tree_store.lookup_path(l3_gen1.candidate_tree, "src/m3.txt")
                .value()
                .has_value());

  // Descendants MR2 and MR3 finish CI FIRST (exit_status = 0), while head MR1
  // is still running -> NEITHER MR2 nor MR3 may promote ahead of MR1!
  const auto p2_early = h.train_coord.submit_ci_check_receipt(
      h.repo_id, h.main_ref, h.sign_ci_result(l2_gen1, 0), std::nullopt,
      h.creds, 1010ULL);
  const auto p3_early = h.train_coord.submit_ci_check_receipt(
      h.repo_id, h.main_ref, h.sign_ci_result(l3_gen1, 0), std::nullopt,
      h.creds, 1011ULL);
  HFS_CHECK(p2_early.has_value() && p2_early.value().promotions.empty());
  HFS_CHECK(p3_early.has_value() && p3_early.value().promotions.empty());
  HFS_CHECK(h.sm.get_ref(h.repo_id, h.main_ref)->commit_id == h.c0_id);

  // Now predecessor MR1 FAILS CI (exit_status = 1)!
  // G-14: MR1 is evicted, train_generation advances 1 -> 2, MR2 & MR3 gen=1
  // CI passes are INVALIDATED, and fresh gen=2 speculative commits & leases
  // are built WITHOUT src/m1.txt!
  const auto fail1 = h.train_coord.submit_ci_check_receipt(
      h.repo_id, h.main_ref, h.sign_ci_result(l1_gen1, 1), std::nullopt,
      h.creds, 1020ULL);
  HFS_CHECK(fail1.has_value());
  HFS_CHECK(fail1.value().evictions.size() == 1U &&
            fail1.value().evictions[0].mr_id == mr1.mr_id &&
            fail1.value().evictions[0].reason ==
                TrainEvictionReason::ci_check_failed);
  HFS_CHECK(fail1.value().promotions.empty());
  HFS_CHECK(fail1.value().train_generation == 2ULL);
  HFS_CHECK(fail1.value().issued_leases.size() == 2U);

  const auto l2_gen2 = fail1.value().issued_leases[0];
  const auto l3_gen2 = fail1.value().issued_leases[1];
  HFS_CHECK(l2_gen2.train_generation == 2ULL &&
            l3_gen2.train_generation == 2ULL);
  HFS_CHECK(!h.tree_store.lookup_path(l3_gen2.candidate_tree, "src/m1.txt")
                 .value()
                 .has_value());

  // Complete MR3 (gen=2) first, then MR2 (gen=2): BOTH promote atomically in a
  // single cascade without rebuilding C'_3!
  const auto ok3_g2 = h.train_coord.submit_ci_check_receipt(
      h.repo_id, h.main_ref, h.sign_ci_result(l3_gen2, 0), std::nullopt,
      h.creds, 1030ULL);
  HFS_CHECK(ok3_g2.has_value() && ok3_g2.value().promotions.empty());

  const auto ok2_g2 = h.train_coord.submit_ci_check_receipt(
      h.repo_id, h.main_ref, h.sign_ci_result(l2_gen2, 0), std::nullopt,
      h.creds, 1035ULL);
  HFS_CHECK(ok2_g2.has_value() && ok2_g2.value().promotions.size() == 2U);
  HFS_CHECK(ok2_g2.value().promotions[0].mr_id == mr2.mr_id &&
            ok2_g2.value().promotions[0].new_ref_generation == 2ULL);
  HFS_CHECK(ok2_g2.value().promotions[1].mr_id == mr3.mr_id &&
            ok2_g2.value().promotions[1].new_ref_generation == 3ULL);
  HFS_CHECK(ok2_g2.value().active_queue_depth == 0U);

  const auto final_main = h.sm.get_ref(h.repo_id, h.main_ref);
  HFS_CHECK(final_main.has_value() &&
            final_main->commit_id == l3_gen2.candidate_commit &&
            final_main->ref_generation == 3ULL);
}

void test_g14_hung_head_eviction_conflict_eviction_and_0x46_recovery() {
  TrainHarness h;

  // W=1 default serialized mode with deadline=50s, max_ci_retries=1, backoff=10s
  MergeTrainConfigV21 cfg_w1;
  cfg_w1.window_size_w = 1U;
  cfg_w1.attempt_deadline_s = 50ULL;
  cfg_w1.max_ci_retries = 1U;
  cfg_w1.base_retry_backoff_s = 10ULL;

  HFS_CHECK(h.train_coord
                .register_branch_train(make_uuid(0x91, 1), h.repo_id,
                                       h.main_ref, cfg_w1, h.branch_rule,
                                       h.groups, h.pipeline_digest,
                                       h.runner.principal_id)
                .code == TrainErrc::none);

  auto mr_hung = h.make_approved_mr(10ULL, "src/hung.txt", "hung\n");
  auto mr_clash_a = h.make_approved_mr(11ULL, "src/shared.txt", "version-A\n");
  auto mr_clash_b = h.make_approved_mr(12ULL, "src/shared.txt", "version-B\n");

  // Enqueue all 3 under W=1: ONLY mr_hung gets an initial lease!
  const auto enq_h =
      h.train_coord.enqueue_merge_request(mr_hung, h.creds, 2000ULL);
  const auto enq_a =
      h.train_coord.enqueue_merge_request(mr_clash_a, h.creds, 2001ULL);
  const auto enq_b =
      h.train_coord.enqueue_merge_request(mr_clash_b, h.creds, 2002ULL);
  HFS_CHECK(enq_h.has_value() && enq_h.value().issued_leases.size() == 1U);
  HFS_CHECK(enq_a.has_value() && enq_a.value().issued_leases.empty());
  HFS_CHECK(enq_b.has_value() && enq_b.value().issued_leases.empty());

  // 0x46 durable snapshot & crash-recovery round-trip check
  const auto snap_kv = h.train_coord.snapshot_0x46_kv();
  HFS_CHECK(snap_kv.size() == 1U);
  HFS_CHECK(h.train_coord.recover_from_0x46_kv(snap_kv).code ==
            TrainErrc::none);

  // Attempt 1 expires at 2050 -> tick at 2051 enters 10s retry backoff (2061)
  const auto tick_backoff = h.train_coord.tick_deadlines_and_advance(
      h.repo_id, h.main_ref, h.creds, 2051ULL);
  HFS_CHECK(tick_backoff.has_value() && tick_backoff.value().evictions.empty() &&
            tick_backoff.value().issued_leases.empty());

  // Tick at 2061 dispatches retry attempt 2 (expires at 2111)
  const auto tick_retry = h.train_coord.tick_deadlines_and_advance(
      h.repo_id, h.main_ref, h.creds, 2061ULL);
  HFS_CHECK(tick_retry.has_value() &&
            tick_retry.value().issued_leases.size() == 1U &&
            tick_retry.value().issued_leases[0].attempt == 2U);

  // Runner hangs AGAIN past 2111 -> tick at 2112 EVICTS mr_hung and dispatches
  // mr_clash_a so queue makes forward progress!
  const auto tick_evict = h.train_coord.tick_deadlines_and_advance(
      h.repo_id, h.main_ref, h.creds, 2112ULL);
  HFS_CHECK(tick_evict.has_value() &&
            tick_evict.value().evictions.size() == 1U &&
            tick_evict.value().evictions[0].mr_id == mr_hung.mr_id &&
            tick_evict.value().evictions[0].reason ==
                TrainEvictionReason::hung_runner_deadline_exceeded);
  HFS_CHECK(tick_evict.value().issued_leases.size() == 1U);

  // mr_clash_a passes CI -> promotes to main; then mr_clash_b conflicts with
  // main and is automatically evicted with a durable Conflict MR (0x47)!
  const auto lease_a = tick_evict.value().issued_leases[0];
  const auto pass_a = h.train_coord.submit_ci_check_receipt(
      h.repo_id, h.main_ref, h.sign_ci_result(lease_a, 0), std::nullopt,
      h.creds, 2120ULL);
  HFS_CHECK(pass_a.has_value() && pass_a.value().promotions.size() == 1U &&
            pass_a.value().promotions[0].mr_id == mr_clash_a.mr_id);
  HFS_CHECK(pass_a.value().evictions.size() == 1U &&
            pass_a.value().evictions[0].mr_id == mr_clash_b.mr_id &&
            pass_a.value().evictions[0].reason ==
                TrainEvictionReason::merge_conflict &&
            pass_a.value().evictions[0].conflict_mr.has_value());
  HFS_CHECK(pass_a.value().active_queue_depth == 0U);
}

void test_rebuild_budget_and_concurrent_train_submissions() {
  // 1. Explicit bounded speculative rebuild budget test (max_rebuilds = 1)
  {
    TrainHarness hb;
    MergeTrainConfigV21 bcfg;
    bcfg.window_size_w = 4U;
    bcfg.max_speculative_rebuilds_per_entry = 1U;
    HFS_CHECK(hb.train_coord
                  .register_branch_train(
                      make_uuid(0x93, 1), hb.repo_id, hb.main_ref, bcfg,
                      hb.branch_rule, hb.groups, hb.pipeline_digest,
                      hb.runner.principal_id)
                  .code == TrainErrc::none);
    auto m_bad = hb.make_approved_mr(40ULL, "src/bad.txt", "fail\n");
    auto m_tail = hb.make_approved_mr(41ULL, "src/tail.txt", "tail\n");
    const auto r_bad =
        hb.train_coord.enqueue_merge_request(m_bad, hb.creds, 2500ULL).value();
    const auto r_tail =
        hb.train_coord.enqueue_merge_request(m_tail, hb.creds, 2501ULL).value();
    HFS_CHECK(r_tail.issued_leases.size() == 1U);
    // m_tail used 1 speculative rebuild at i=1; if another MR is in front and
    // m_bad fails, m_tail becomes i=0 (head) and unpauses to promote cleanly!
    const auto after_fail =
        hb.train_coord
            .submit_ci_check_receipt(
                hb.repo_id, hb.main_ref,
                hb.sign_ci_result(r_bad.issued_leases[0], 1), std::nullopt,
                hb.creds, 2510ULL)
            .value();
    HFS_CHECK(after_fail.issued_leases.size() == 1U);
    const auto done_tail =
        hb.train_coord
            .submit_ci_check_receipt(
                hb.repo_id, hb.main_ref,
                hb.sign_ci_result(after_fail.issued_leases[0], 0), std::nullopt,
                hb.creds, 2520ULL)
            .value();
    HFS_CHECK(done_tail.promotions.size() == 1U &&
              done_tail.promotions[0].mr_id == m_tail.mr_id);
  }

  TrainHarness h;
  MergeTrainConfigV21 cfg;
  cfg.window_size_w = 4U;
  cfg.max_speculative_rebuilds_per_entry = 1U;
  HFS_CHECK(h.train_coord
                .register_branch_train(make_uuid(0x92, 1), h.repo_id,
                                       h.main_ref, cfg, h.branch_rule, h.groups,
                                       h.pipeline_digest, h.runner.principal_id)
                .code == TrainErrc::none);

  // Pre-create 4 non-conflicting approved MRs and submit concurrently across
  // 4 threads, verifying linearizable main promotion!
  std::vector<TrainEnqueueRequestV21> mrs;
  for (std::uint64_t i = 0; i < 4U; ++i) {
    mrs.push_back(h.make_approved_mr(
        50ULL + i, "src/conc_" + std::to_string(i) + ".txt", "ok\n"));
  }

  std::mutex lease_mu;
  std::vector<git::checks::RunnerLeaseV21> collected_leases;
  std::vector<std::thread> threads;
  for (std::size_t i = 0; i < 4U; ++i) {
    threads.emplace_back([&, i]() {
      auto r =
          h.train_coord.enqueue_merge_request(mrs[i], h.creds, 3000ULL + i);
      HFS_CHECK(r.has_value());
      std::lock_guard<std::mutex> lk(lease_mu);
      for (const auto& l : r.value().issued_leases) {
        collected_leases.push_back(l);
      }
    });
  }
  for (auto& th : threads) th.join();
  HFS_CHECK(collected_leases.size() == 4U);

  for (const auto& l : collected_leases) {
    auto s = h.train_coord.submit_ci_check_receipt(
        h.repo_id, h.main_ref, h.sign_ci_result(l, 0), std::nullopt, h.creds,
        3050ULL);
    HFS_CHECK(s.has_value());
  }

  const auto final_state = h.train_coord.get_train_state(h.repo_id, h.main_ref);
  HFS_CHECK(final_state.has_value() && final_state->queue.empty());
  const auto main_ref = h.sm.get_ref(h.repo_id, h.main_ref);
  HFS_CHECK(main_ref.has_value() && main_ref->ref_generation == 5ULL);
  for (std::size_t i = 0; i < 4U; ++i) {
    const auto c_rec = h.commit_dag.get_commit(main_ref->commit_id).value();
    HFS_CHECK(h.tree_store
                  .lookup_path(c_rec.tree_root,
                               "src/conc_" + std::to_string(i) + ".txt")
                  .value()
                  .has_value());
  }
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      g_verbose = true;
    } else {
      std::cerr << "git_train_test: unknown flag '" << arg << "'\n";
      return 2;
    }
  }

  test_g14_speculative_window_cascade_invalidation_on_predecessor_failure();
  test_g14_hung_head_eviction_conflict_eviction_and_0x46_recovery();
  test_rebuild_budget_and_concurrent_train_submissions();

  if (g_verbose) {
    std::cout << "git_train_test: all G-14 Merge Train & anti-starvation checks passed\n";
  }
  return 0;
}
