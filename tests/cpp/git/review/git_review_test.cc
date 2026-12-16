#include <harnessfs/git/review/review.hpp>
#include <harnessfs/git/tree/blob_cid.hpp>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::git::review;
using namespace harnessfs::git::tree;
using namespace harnessfs::platform::ports;

bool g_verbose = false;

void check_impl(bool ok, const char* expr, int line) {
  if (!ok) {
    std::cerr << "GIT-009 CHECK FAILED at line " << line << ": " << expr << "\n";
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

struct TestActor {
  Digest256 key_id{};
  std::uint64_t key_epoch{1};
  std::array<Byte, 32> seed{};
  Ed25519PublicKey pubkey{};
  ScopedKeyDescriptor descriptor{};
};

TestActor make_actor(std::string_view name, std::uint8_t seed_byte,
                     std::uint64_t epoch, const AuthorityScope& scope,
                     KeyRole role = KeyRole::developer_ci) {
  TestActor a;
  a.key_id = make_digest(name);
  a.key_epoch = epoch;
  a.seed.fill(seed_byte);
  auto kp = platform::crypto::ed25519_from_seed(a.seed);
  HFS_CHECK(kp.has_value());
  a.pubkey = kp.value().public_key;
  a.descriptor = {a.key_id, role, epoch, a.pubkey, scope};
  return a;
}

format::w6::CollabEventV21 build_signed_event(
    const AuthorityScope& scope, const Uuid& repo_id,
    const Digest256& stream_id, std::uint64_t seq,
    std::optional<Digest256> prev_ev, const TestActor& actor,
    const Digest256& policy_root, std::uint64_t issued_ns,
    const HfevTypedPayloadV21& payload, format::w6::HfevSigAlg alg,
    bool pem_armor_sshsig = false) {
  auto pbytes = encode_typed_hfev_payload(payload);
  HFS_CHECK(pbytes.has_value());
  const auto kind = payload_event_kind(payload);

  format::w6::CollabEventUnsignedV21 body;
  body.event_kind = kind;
  body.schema_version = 2U;
  body.origin_cluster_uuid = scope.cluster_uuid;
  body.repository_id = repo_id;
  body.authority_scope = scope.authority_scope_id;
  body.authority_epoch = scope.authority_epoch;
  body.stream_id = stream_id;
  body.stream_sequence = seq;
  body.previous_event = prev_ev;
  body.actor_key_id = actor.key_id;
  body.actor_key_epoch = actor.key_epoch;
  body.payload_digest =
      format::w6::compute_hfev_payload_digest_v21(kind, pbytes.value());
  body.policy_root = policy_root;
  body.issued_ns = issued_ns;

  if (alg == format::w6::HfevSigAlg::ed25519) {
    auto ev = format::w6::sign_hfev_ed25519_v21(body, actor.seed);
    HFS_CHECK(ev.has_value());
    return std::move(ev.value());
  }
  auto ev =
      sign_hfev_sshsig_v21(body, actor.seed, actor.pubkey, pem_armor_sshsig);
  HFS_CHECK(ev.has_value());
  return std::move(ev.value());
}

void test_algorithm_bound_hfev_signatures_and_adversarial_rejections() {
  const AuthorityScope scope{make_uuid(0xC1), make_uuid(0xCE),
                             make_digest("scope-review"), 3ULL};
  const Uuid repo_id = make_uuid(0xB1, 9);
  const Digest256 stream_id = make_digest("mr-stream-1");
  const Digest256 policy_root = make_digest("policy-root-1");
  const Uuid mr_id = make_uuid(0xA1, 100);

  CollabSignerRegistry reg;
  const auto alice_e1 = make_actor("alice", 0x11U, 1ULL, scope);
  const auto node_rcpt_actor =
      make_actor("storage-node-key", 0x22U, 1ULL, scope, KeyRole::node_receipt);
  HFS_CHECK(reg.register_signer(alice_e1.descriptor).code == ReviewErrc::none);
  HFS_CHECK(reg.register_signer(node_rcpt_actor.descriptor).code ==
            ReviewErrc::none);

  const format::w6::HfevMrCreatedPayload create_p{
      mr_id, to_bytes("refs/heads/feat/x"), to_bytes("refs/heads/main"),
      make_digest("c-head-1"), make_digest("mr-title")};

  // Verify 229 B unsigned body at seq=0 (Ed25519 & SSHSIG binary & SSHSIG PEM)
  const auto ev_ed = build_signed_event(
      scope, repo_id, stream_id, 0ULL, std::nullopt, alice_e1, policy_root,
      1000ULL, create_p, format::w6::HfevSigAlg::ed25519);
  const auto u0 = format::w6::encode_hfev_unsigned_body_v21(ev_ed.body);
  HFS_CHECK(u0.has_value() &&
            u0.value().size() == format::w6::kHfevUnsignedSeq0Size);
  HFS_CHECK(verify_hfev_signature_v21(ev_ed, alice_e1.pubkey).code ==
            ReviewErrc::none);

  const auto ev_ssh_bin = build_signed_event(
      scope, repo_id, stream_id, 0ULL, std::nullopt, alice_e1, policy_root,
      1000ULL, create_p, format::w6::HfevSigAlg::ssh_ed25519_sshsig, false);
  HFS_CHECK(verify_hfev_signature_v21(ev_ssh_bin, alice_e1.pubkey).code ==
            ReviewErrc::none);

  const auto ev_ssh_pem = build_signed_event(
      scope, repo_id, stream_id, 0ULL, std::nullopt, alice_e1, policy_root,
      1000ULL, create_p, format::w6::HfevSigAlg::ssh_ed25519_sshsig, true);
  HFS_CHECK(verify_hfev_signature_v21(ev_ssh_pem, alice_e1.pubkey).code ==
            ReviewErrc::none);

  // 1. Adversarial sig_alg swap: Ed25519 preimage wrapped in SSHSIG envelope!
  const auto ed_digest = format::w6::compute_hfev_signing_digest_v22(
      ev_ed.body, format::w6::HfevSigAlg::ed25519);
  HFS_CHECK(ed_digest.has_value());
  auto forged_sshsig = sign_sshsig_ed25519_v1(
      alice_e1.seed, alice_e1.pubkey, format::w6::kHfevSshSigNamespace,
      std::span<const Byte>(ed_digest.value()));
  HFS_CHECK(forged_sshsig.has_value());
  auto swapped_ev = ev_ed;
  swapped_ev.sig_alg = format::w6::HfevSigAlg::ssh_ed25519_sshsig;
  swapped_ev.signature = forged_sshsig.value();
  HFS_CHECK(verify_hfev_signature_v21(swapped_ev, alice_e1.pubkey).code ==
            ReviewErrc::signature_invalid);

  // 2. Wrong SSHSIG namespace ("git" instead of "hfs-event-v2.1") rejected!
  const auto ssh_digest = format::w6::compute_hfev_signing_digest_v22(
      ev_ssh_bin.body, format::w6::HfevSigAlg::ssh_ed25519_sshsig);
  HFS_CHECK(ssh_digest.has_value());
  auto wrong_ns_sig = sign_sshsig_ed25519_v1(
      alice_e1.seed, alice_e1.pubkey, "git",
      std::span<const Byte>(ssh_digest.value()));
  HFS_CHECK(wrong_ns_sig.has_value());
  auto wrong_ns_ev = ev_ssh_bin;
  wrong_ns_ev.signature = wrong_ns_sig.value();
  HFS_CHECK(verify_hfev_signature_v21(wrong_ns_ev, alice_e1.pubkey).code ==
            ReviewErrc::sshsig_namespace_mismatch);

  // 3. Tampered unsigned body field (policy_root / origin_cluster_uuid) rejected
  auto tampered = ev_ssh_bin;
  tampered.body.policy_root[0] ^= 0xFFU;
  HFS_CHECK(verify_hfev_signature_v21(tampered, alice_e1.pubkey).code ==
            ReviewErrc::signature_invalid);

  HfevEventLogEngine engine(reg, scope);

  // 4. KeyRole isolation: signing HFEV with node_receipt key rejected!
  const auto wrong_role_ev = build_signed_event(
      scope, repo_id, stream_id, 0ULL, std::nullopt, node_rcpt_actor,
      policy_root, 1000ULL, create_p, format::w6::HfevSigAlg::ed25519);
  auto wrong_role_res = engine.append_event(wrong_role_ev, create_p);
  HFS_CHECK(!wrong_role_res &&
            wrong_role_res.error().code == ReviewErrc::key_role_violation);

  // 5. Wrong authority_scope or origin_cluster_uuid rejected!
  AuthorityScope foreign_scope = scope;
  foreign_scope.authority_scope_id = make_digest("foreign-scope");
  const auto foreign_actor = make_actor("foreign", 0x33U, 1ULL, foreign_scope);
  HFS_CHECK(reg.register_signer(foreign_actor.descriptor).code ==
            ReviewErrc::none);
  const auto foreign_ev = build_signed_event(
      foreign_scope, repo_id, stream_id, 0ULL, std::nullopt, foreign_actor,
      policy_root, 1000ULL, create_p, format::w6::HfevSigAlg::ed25519);
  auto foreign_res = engine.append_event(foreign_ev, create_p);
  HFS_CHECK(!foreign_res &&
            foreign_res.error().code == ReviewErrc::authority_scope_mismatch);

  // 6. Payload digest mismatch rejected!
  auto bad_p_bytes = encode_typed_hfev_payload(create_p).value();
  bad_p_bytes.back() ^= 0x01U;
  auto bad_p_res = engine.append_raw_event(ev_ed, bad_p_bytes);
  HFS_CHECK(!bad_p_res &&
            bad_p_res.error().code == ReviewErrc::payload_digest_mismatch);

  // 7. Revoked key rejected!
  CollabSignerRegistry rev_reg;
  HFS_CHECK(rev_reg.register_signer(alice_e1.descriptor).code ==
            ReviewErrc::none);
  HFS_CHECK(rev_reg.revoke_signer_epoch(alice_e1.key_id, 1ULL).code ==
            ReviewErrc::none);
  HfevEventLogEngine rev_engine(rev_reg, scope);
  auto rev_res = rev_engine.append_event(ev_ed, create_p);
  HFS_CHECK(!rev_res &&
            rev_res.error().code == ReviewErrc::key_untrusted_or_revoked);
}

void test_all_8_codecs_sequence_enforcement_and_0x43_dr_replay() {
  const AuthorityScope scope{make_uuid(0xC2), make_uuid(0xCF),
                             make_digest("scope-8codecs"), 5ULL};
  const Uuid repo_id = make_uuid(0xB2, 77);
  const Digest256 stream_id = make_digest("mr-stream-full");
  const Digest256 pol = make_digest("policy-v1");
  const Uuid mr_id = make_uuid(0xA2, 501);

  CollabSignerRegistry reg;
  const auto alice_e1 = make_actor("alice", 0x41U, 1ULL, scope);
  const auto bob_e1 = make_actor("bob", 0x42U, 1ULL, scope);
  const auto bob_e2 = make_actor("bob", 0x43U, 2ULL, scope);  // rotated epoch 2
  HFS_CHECK(reg.register_signer(alice_e1.descriptor).code == ReviewErrc::none);
  HFS_CHECK(reg.register_signer(bob_e1.descriptor).code == ReviewErrc::none);
  HFS_CHECK(reg.register_signer(bob_e2.descriptor).code == ReviewErrc::none);

  HfevEventLogEngine live(reg, scope);
  git::publication::RepositoryTxnStateMachine sm(
      scope, pol, make_digest("security-v1"));

  const Digest256 c_base = make_digest("c-base");
  const Digest256 c_rev1 = make_digest("c-rev1");
  const Digest256 t_rev1 = make_digest("t-rev1");
  const Digest256 c_rev2 = make_digest("c-rev2");
  const Digest256 t_rev2 = make_digest("t-rev2");

  // Non-zero initial stream_sequence (seq=1 on empty stream) rejected!
  const format::w6::HfevMrCreatedPayload p1{
      mr_id, to_bytes("refs/heads/feat/mr"), to_bytes("refs/heads/main"),
      c_rev1, make_digest("Add HFEV engine")};
  const auto bad_seq0 = build_signed_event(
      scope, repo_id, stream_id, 1ULL, make_digest("fake-prev"), alice_e1, pol,
      100ULL, p1, format::w6::HfevSigAlg::ed25519);
  auto bad_seq0_res = live.append_event(bad_seq0, p1);
  HFS_CHECK(!bad_seq0_res && bad_seq0_res.error().code ==
                                 ReviewErrc::stream_sequence_out_of_order);

  // seq 0: kind 1 = MR_CREATED (Ed25519)
  const auto ev0 = build_signed_event(
      scope, repo_id, stream_id, 0ULL, std::nullopt, alice_e1, pol, 100ULL, p1,
      format::w6::HfevSigAlg::ed25519);
  auto r0 = live.append_event(ev0, p1);
  HFS_CHECK(r0.has_value());

  // Duplicate seq 0 rejected (V21-GRILL-R3-C16)!
  auto dup0 = live.append_event(ev0, p1);
  HFS_CHECK(!dup0 &&
            dup0.error().code == ReviewErrc::duplicate_stream_sequence);

  // seq 1: kind 3 = REVIEW_COMMENT (SSHSIG binary, 261 B unsigned body)
  const format::w6::HfevReviewCommentPayload p2{
      mr_id, to_bytes("src/engine.cc"), c_rev1, 42U, make_digest("nit: const")};
  const auto ev1 = build_signed_event(
      scope, repo_id, stream_id, 1ULL, r0.value().event_id, bob_e1, pol, 200ULL,
      p2, format::w6::HfevSigAlg::ssh_ed25519_sshsig, false);
  const auto u1 = format::w6::encode_hfev_unsigned_body_v21(ev1.body);
  HFS_CHECK(u1.has_value() &&
            u1.value().size() == format::w6::kHfevUnsignedSeqNSize);
  auto r1 = live.append_event(ev1, p2);
  HFS_CHECK(r1.has_value());
  const Digest256 comment_ev_id = r1.value().event_id;

  // Gap seq 3 (skipping seq 2) rejected!
  const format::w6::HfevReviewResolvedPayload p_res{mr_id, comment_ev_id, 1U};
  const auto gap_ev = build_signed_event(
      scope, repo_id, stream_id, 3ULL, r1.value().event_id, alice_e1, pol,
      250ULL, p_res, format::w6::HfevSigAlg::ed25519);
  auto gap_out = live.append_event(gap_ev, p_res);
  HFS_CHECK(!gap_out &&
            gap_out.error().code == ReviewErrc::stream_sequence_out_of_order);

  // Wrong previous_event hash link at seq 2 rejected!
  const auto bad_prev_ev = build_signed_event(
      scope, repo_id, stream_id, 2ULL, make_digest("wrong-prev"), alice_e1, pol,
      250ULL, p_res, format::w6::HfevSigAlg::ed25519);
  auto bad_prev_out = live.append_event(bad_prev_ev, p_res);
  HFS_CHECK(!bad_prev_out &&
            bad_prev_out.error().code == ReviewErrc::previous_event_mismatch);

  // seq 2: kind 5 = APPROVAL_GRANTED on rev 1 (SSHSIG PEM)
  const format::w6::HfevApprovalGrantedPayload p3{mr_id, c_rev1, t_rev1, 1ULL};
  const auto ev2 = build_signed_event(
      scope, repo_id, stream_id, 2ULL, r1.value().event_id, bob_e1, pol, 300ULL,
      p3, format::w6::HfevSigAlg::ssh_ed25519_sshsig, true);
  auto r2 = live.append_event(ev2, p3);
  HFS_CHECK(r2.has_value());
  HFS_CHECK(live.get_merge_request(repo_id, mr_id)->active_approval_count ==
            1U);

  // seq 3: kind 2 = MR_UPDATED (rev 1 -> rev 2 invalidates rev 1 approval count!)
  const format::w6::HfevMrUpdatedPayload p4{mr_id, c_rev1, c_rev2, 2ULL};
  const auto ev3 = build_signed_event(
      scope, repo_id, stream_id, 3ULL, r2.value().event_id, alice_e1, pol,
      400ULL, p4, format::w6::HfevSigAlg::ed25519);
  auto r3 = live.append_event(ev3, p4);
  HFS_CHECK(r3.has_value());
  HFS_CHECK(live.get_merge_request(repo_id, mr_id)->active_approval_count ==
            0U);

  // seq 4: kind 4 = REVIEW_RESOLVED
  const auto ev4 = build_signed_event(
      scope, repo_id, stream_id, 4ULL, r3.value().event_id, alice_e1, pol,
      500ULL, p_res, format::w6::HfevSigAlg::ed25519);
  auto r4 = live.append_event(ev4, p_res);
  HFS_CHECK(r4.has_value());

  // seq 5: kind 5 = APPROVAL_GRANTED on rev 2 with rotated key bob_e2 (epoch 2)
  const format::w6::HfevApprovalGrantedPayload p5{mr_id, c_rev2, t_rev2, 2ULL};
  const auto ev5 = build_signed_event(
      scope, repo_id, stream_id, 5ULL, r4.value().event_id, bob_e2, pol, 600ULL,
      p5, format::w6::HfevSigAlg::ssh_ed25519_sshsig, false);
  auto r5 = live.append_event(ev5, p5);
  HFS_CHECK(r5.has_value());
  const Digest256 rev2_app_id = r5.value().event_id;
  HFS_CHECK(live.get_merge_request(repo_id, mr_id)->active_approval_count ==
            1U);

  // seq 6: kind 6 = APPROVAL_REVOKED
  const format::w6::HfevApprovalRevokedPayload p6{mr_id, rev2_app_id, 2U};
  const auto ev6 = build_signed_event(
      scope, repo_id, stream_id, 6ULL, r5.value().event_id, bob_e2, pol, 700ULL,
      p6, format::w6::HfevSigAlg::ed25519);
  auto r6 = live.append_event(ev6, p6);
  HFS_CHECK(r6.has_value());
  HFS_CHECK(live.get_merge_request(repo_id, mr_id)->active_approval_count ==
            0U);

  // seq 7: kind 7 = CHECK_COMPLETED
  const format::w6::HfevCheckCompletedPayload p7{
      make_uuid(0x70, 1), 1U,     c_rev2, t_rev2, make_digest("pipe-v1"),
      1ULL,               make_uuid(0x71, 1), 0,  make_digest("artifacts-1")};
  const auto ev7 = build_signed_event(
      scope, repo_id, stream_id, 7ULL, r6.value().event_id, bob_e2, pol, 800ULL,
      p7, format::w6::HfevSigAlg::ed25519);
  auto r7 = live.append_event(ev7, p7);
  HFS_CHECK(r7.has_value());

  // seq 8: kind 8 = TRAIN_STATE
  const format::w6::HfevTrainStatePayload p8{
      make_uuid(0x80, 1), 1ULL, 2U, mr_id, c_base, make_digest("spec-c1")};
  const auto ev8 = build_signed_event(
      scope, repo_id, stream_id, 8ULL, r7.value().event_id, alice_e1, pol,
      900ULL, p8, format::w6::HfevSigAlg::ssh_ed25519_sshsig, false);
  auto r8 = live.append_event(ev8, p8);
  HFS_CHECK(r8.has_value());

  // Verify materialized MR state
  const auto mr_view = live.get_merge_request(repo_id, mr_id);
  HFS_CHECK(mr_view.has_value());
  HFS_CHECK(mr_view->revision == 2ULL &&
            mr_view->current_head_commit == c_rev2 &&
            mr_view->open_thread_count == 0U &&
            mr_view->resolved_thread_count == 1U &&
            mr_view->active_approval_count == 0U &&
            mr_view->latest_train_state == 2U);
  HFS_CHECK(live.list_review_threads(repo_id, mr_id).size() == 1U);
  HFS_CHECK(live.list_approvals(repo_id, mr_id).size() == 2U);
  HFS_CHECK(live.list_checks(repo_id).size() == 1U);
  HFS_CHECK(live.list_train_records(repo_id, mr_id).size() == 1U);

  // Standalone off-cluster DR replay from ONLY the 0x43 log entries reconstructs
  // byte-identical 0x43..0x45 KV projections and projection digest!
  std::map<Bytes, Bytes> only_0x43;
  for (const auto& [k, v] : live.materialized_cf_kv()) {
    if (!k.empty() && k.front() == kHfevStreamLogPrefix0x43) {
      only_0x43.emplace(k, v);
    }
  }
  HFS_CHECK(only_0x43.size() == 9U);

  HfevEventLogEngine dr_replayed(reg, std::nullopt);
  HFS_CHECK(dr_replayed.replay_from_0x43_kv(only_0x43).code ==
            ReviewErrc::none);
  HFS_CHECK(dr_replayed.compute_projection_digest() ==
            live.compute_projection_digest());
  HFS_CHECK(dr_replayed.materialized_cf_kv() == live.materialized_cf_kv());
  HFS_CHECK(dr_replayed.get_merge_request(repo_id, mr_id) == mr_view);
}

void test_rebase_safe_review_anchor_v2_relocation_and_ambiguity() {
  const Uuid repo_id = make_uuid(0xB3, 1);
  const Uuid mr_id = make_uuid(0xA3, 2);
  const Digest256 ev_id = make_digest("comment-ev-1");
  const Digest256 b_c1 = make_digest("base-c1");
  const Digest256 s_c1 = make_digest("start-c1");
  const Digest256 h_c1 = make_digest("head-c1");
  const Digest256 b_c2 = make_digest("base-c2");
  const Digest256 h_c2 = make_digest("head-c2");

  std::map<Digest256, Bytes> blob_cas;
  auto intern_blob = [&](std::string_view text) -> Digest256 {
    Bytes b = to_bytes(text);
    BlobCidStreamHasher bh(b.size());
    HFS_CHECK(bh.append_bytes(b).code == format::FormatErrc::none);
    const Digest256 cid = bh.finalize().value();
    blob_cas[cid] = std::move(b);
    return cid;
  };
  const LogicalBlobBytesReader reader =
      [&](const Digest256& cid) -> ReviewResult<Bytes> {
    const auto it = blob_cas.find(cid);
    if (it == blob_cas.end()) {
      return ReviewResult<Bytes>::failure(ReviewErrc::unknown_referenced_entity,
                                          "missing blob");
    }
    return ReviewResult<Bytes>::success(it->second);
  };

  const std::string orig_file =
      "line1: header\n"
      "line2: imports\n"
      "line3: ctx-a\n"
      "line4: ctx-b\n"
      "line5: ctx-c\n"
      "line6: TARGET_ALPHA();\n"
      "line7: TARGET_BETA();\n"
      "line8: post-a\n"
      "line9: post-b\n"
      "line10: post-c\n";
  const Digest256 cid_orig = intern_blob(orig_file);

  auto anchor_res = create_review_anchor_v2(
      repo_id, mr_id, ev_id, b_c1, s_c1, h_c1, to_bytes("src/foo.cc"),
      to_bytes("src/foo.cc"), 6U, 7U, std::nullopt, cid_orig,
      blob_cas[cid_orig], 3U);
  HFS_CHECK(anchor_res.has_value());
  const ReviewAnchorV2 orig_anchor = anchor_res.value();

  // Round-trip wire codec
  const auto enc = encode_review_anchor_v2(orig_anchor);
  HFS_CHECK(enc.has_value());
  const auto dec = decode_review_anchor_v2(enc.value());
  HFS_CHECK(dec.has_value() && dec.value() == orig_anchor);

  HfdtTreeStore trees;

  // 1. Unchanged BlobCID -> stays active at [6..7]
  const Digest256 t_unchanged =
      trees
          .upsert_path(trees.empty_tree_id(), "src/foo.cc",
                       {to_bytes("foo.cc"), format::w6::HfdtEntryKind::file, 0U,
                        cid_orig, {}})
          .value();
  auto r_unchanged = relocate_review_anchor_on_rebase(
      orig_anchor, b_c2, h_c2, t_unchanged, trees, reader);
  HFS_CHECK(r_unchanged.has_value() &&
            r_unchanged.value().status == ReviewAnchorStatus::active &&
            !r_unchanged.value().is_outdated() &&
            r_unchanged.value().start_line == 6U &&
            r_unchanged.value().end_line == 7U);

  // 2. Unambiguous rebase inserting 4 lines at top + renaming to src/bar.cc ->
  // relocates [6..7] -> [10..11] active_relocated!
  const std::string shifted_file =
      "new0: license\n"
      "new1: pragma\n"
      "new2: include1\n"
      "new3: include2\n" +
      orig_file + "tail: eof\n";
  const Digest256 cid_shifted = intern_blob(shifted_file);
  const Digest256 t_shifted =
      trees
          .upsert_path(trees.empty_tree_id(), "src/bar.cc",
                       {to_bytes("bar.cc"), format::w6::HfdtEntryKind::file, 0U,
                        cid_shifted, {}})
          .value();
  std::map<Bytes, Bytes> renames{{to_bytes("src/foo.cc"), to_bytes("src/bar.cc")}};
  auto r_shifted = relocate_review_anchor_on_rebase(
      orig_anchor, b_c2, h_c2, t_shifted, trees, reader, renames);
  HFS_CHECK(r_shifted.has_value() &&
            r_shifted.value().status == ReviewAnchorStatus::active_relocated &&
            !r_shifted.value().is_outdated() &&
            r_shifted.value().new_path == to_bytes("src/bar.cc") &&
            r_shifted.value().start_line == 10U &&
            r_shifted.value().end_line == 11U);

  // 3. BOF line-1 anchor with 2 lines prepended above line 1 -> relocates [1..2] -> [3..4]
  auto bof_anchor =
      create_review_anchor_v2(repo_id, mr_id, ev_id, b_c1, s_c1, h_c1,
                              to_bytes("src/foo.cc"), to_bytes("src/foo.cc"),
                              1U, 2U, std::nullopt, cid_orig,
                              blob_cas[cid_orig], 3U)
          .value();
  const Digest256 cid_bof_shift =
      intern_blob("prep1\nprep2\n" + orig_file);
  const Digest256 t_bof_shift =
      trees
          .upsert_path(trees.empty_tree_id(), "src/foo.cc",
                       {to_bytes("foo.cc"), format::w6::HfdtEntryKind::file, 0U,
                        cid_bof_shift, {}})
          .value();
  auto r_bof = relocate_review_anchor_on_rebase(
      bof_anchor, b_c2, h_c2, t_bof_shift, trees, reader);
  HFS_CHECK(r_bof.has_value() &&
            r_bof.value().status == ReviewAnchorStatus::active_relocated &&
            r_bof.value().start_line == 3U && r_bof.value().end_line == 4U);

  // 4. AMBIGUOUS post-rebase hunk (duplicate identical hunk+context) -> marked
  // outdated_ambiguous_match WITHOUT silent relocation!
  const Digest256 cid_ambig = intern_blob(orig_file + orig_file);
  const Digest256 t_ambig =
      trees
          .upsert_path(trees.empty_tree_id(), "src/foo.cc",
                       {to_bytes("foo.cc"), format::w6::HfdtEntryKind::file, 0U,
                        cid_ambig, {}})
          .value();
  auto r_ambig = relocate_review_anchor_on_rebase(
      orig_anchor, b_c2, h_c2, t_ambig, trees, reader);
  HFS_CHECK(r_ambig.has_value() && r_ambig.value().is_outdated() &&
            r_ambig.value().status ==
                ReviewAnchorStatus::outdated_ambiguous_match &&
            r_ambig.value().start_line == 6U);

  // 5. Edited target line during rebase -> outdated_line_edited!
  std::string edited_file = orig_file;
  const auto pos = edited_file.find("TARGET_BETA");
  HFS_CHECK(pos != std::string::npos);
  edited_file.replace(pos, 11U, "TARGET_GAMMA");
  const Digest256 cid_edited = intern_blob(edited_file);
  const Digest256 t_edited =
      trees
          .upsert_path(trees.empty_tree_id(), "src/foo.cc",
                       {to_bytes("foo.cc"), format::w6::HfdtEntryKind::file, 0U,
                        cid_edited, {}})
          .value();
  auto r_edited = relocate_review_anchor_on_rebase(
      orig_anchor, b_c2, h_c2, t_edited, trees, reader);
  HFS_CHECK(r_edited.has_value() && r_edited.value().is_outdated() &&
            r_edited.value().status == ReviewAnchorStatus::outdated_line_edited);

  // 6. Deleted target file during rebase -> outdated_path_missing!
  auto r_missing = relocate_review_anchor_on_rebase(
      orig_anchor, b_c2, h_c2, trees.empty_tree_id(), trees, reader);
  HFS_CHECK(r_missing.has_value() && r_missing.value().is_outdated() &&
            r_missing.value().status ==
                ReviewAnchorStatus::outdated_path_missing);
}

void test_concurrent_multi_stream_hfev_ingestion() {
  const AuthorityScope scope{make_uuid(0xC9), make_uuid(0xCE),
                             make_digest("scope-tsan"), 1ULL};
  const Uuid repo_id = make_uuid(0xB9, 1);
  const Digest256 pol = make_digest("pol-tsan");

  CollabSignerRegistry reg;
  const auto actor = make_actor("tsan-actor", 0x5AU, 1ULL, scope);
  HFS_CHECK(reg.register_signer(actor.descriptor).code == ReviewErrc::none);

  HfevEventLogEngine engine(reg, scope);
  std::vector<std::thread> workers;
  std::atomic<std::size_t> total_events{0};

  for (std::uint64_t tid = 0; tid < 6U; ++tid) {
    workers.emplace_back([&, tid]() {
      const Digest256 stream_id =
          make_digest("stream-" + std::to_string(tid));
      const Uuid mr_id = make_uuid(0xD0, tid + 1ULL);
      const format::w6::HfevMrCreatedPayload cp{
          mr_id, to_bytes("refs/heads/f-" + std::to_string(tid)),
          to_bytes("refs/heads/main"), make_digest("c1"), make_digest("title")};
      const auto alg = (tid % 2U == 0U)
                           ? format::w6::HfevSigAlg::ed25519
                           : format::w6::HfevSigAlg::ssh_ed25519_sshsig;
      const auto e0 = build_signed_event(scope, repo_id, stream_id, 0ULL,
                                         std::nullopt, actor, pol, 1000ULL, cp,
                                         alg);
      auto r0 = engine.append_event(e0, cp);
      HFS_CHECK(r0.has_value());

      const format::w6::HfevReviewCommentPayload rcp{
          mr_id, to_bytes("a.cc"), make_digest("c1"), 10U, make_digest("body")};
      const auto e1 = build_signed_event(scope, repo_id, stream_id, 1ULL,
                                         r0.value().event_id, actor, pol,
                                         2000ULL, rcp, alg);
      auto r1 = engine.append_event(e1, rcp);
      HFS_CHECK(r1.has_value());
      HFS_CHECK(engine.get_merge_request(repo_id, mr_id).has_value());
      (void)engine.compute_projection_digest();
      total_events.fetch_add(2U, std::memory_order_relaxed);
    });
  }
  for (auto& th : workers) th.join();
  HFS_CHECK(total_events.load() == 12U);
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      g_verbose = true;
    } else {
      std::cerr << "git_review_test: unknown flag '" << arg << "'\n";
      return 2;
    }
  }

  test_algorithm_bound_hfev_signatures_and_adversarial_rejections();
  test_all_8_codecs_sequence_enforcement_and_0x43_dr_replay();
  test_rebase_safe_review_anchor_v2_relocation_and_ambiguity();
  test_concurrent_multi_stream_hfev_ingestion();

  if (g_verbose) {
    std::cout << "git_review_test: all HFEV v2.1 & ReviewAnchorV2 checks passed\n";
  }
  return 0;
}
