#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <iostream>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::namespace_core;
using namespace harnessfs::namespace_core::w6;
using platform::ports::AuthorityScope;
using platform::ports::Digest256;
using platform::ports::MetadataApplyRequest;
using platform::ports::Uuid;

#define HFS_CHECK(cond)                                                          \
  do {                                                                           \
    if (!(cond)) {                                                               \
      std::cerr << "VER-009 CHECK FAILED at line " << __LINE__ << ": " << #cond << "\n"; \
      std::abort();                                                              \
    }                                                                            \
  } while (0)

Uuid make_uuid(std::uint8_t tag, std::uint64_t lo = 1) {
  Uuid u{}; u[0] = tag;
  for (int i = 0; i < 8; ++i) u[8 + i] = static_cast<std::uint8_t>((lo >> (i * 8)) & 0xffU);
  return u;
}
Digest256 make_digest(std::string_view label) {
  platform::crypto::Blake3Hasher h; h.update("VER009-TEST-DIGEST"); h.update(label); return h.finalize();
}
format::Bytes to_bytes(std::string_view sv) {
  return {reinterpret_cast<const format::Byte*>(sv.data()), reinterpret_cast<const format::Byte*>(sv.data()) + sv.size()};
}
std::span<const format::Byte> as_u8(std::span<const std::byte> s) {
  return {reinterpret_cast<const format::Byte*>(s.data()), s.size()};
}

void add_hfdt_deltas(const HfdtBuildResultV21& tree, std::vector<format::w6::ApplyKvDeltaV22>& deltas) {
  for (const auto& [nid, n] : tree.nodes) {
    auto enc = format::w6::encode_hfdt_v21(n);
    HFS_CHECK(enc.has_value());
    const KvBytes k = w6_hfdt_node_key(nid);
    const auto ksp = as_u8(k);
    deltas.push_back({static_cast<std::uint8_t>(CfId::cf_version_refs), format::Bytes(ksp.begin(), ksp.end()),
                      format::w6::ApplyKvOp::put, std::move(enc.value())});
  }
}

std::pair<Digest256, format::w6::CommitRecordV21> make_repo_commit(
    const Uuid& repo_id, const Digest256& tree_root, std::vector<Digest256> parents, std::string_view msg_tag,
    std::vector<format::w6::ApplyKvDeltaV22>& deltas) {
  format::w6::CommitRecordV21 c;
  c.required_features = format::w6::kForgeDagMask; c.repository_id = repo_id; c.tree_root = tree_root;
  c.parents = std::move(parents); c.scope_kind = format::w6::HfcmScopeKind::repository;
  c.author_record = make_digest("author"); c.committer_record = make_digest("committer");
  c.authored_s = 1700000000; c.committed_s = 1700000005; c.message_object = make_digest(msg_tag);
  auto cid = format::w6::compute_hfcm_commit_id_v21(c);
  auto enc = format::w6::encode_hfcm_v21(c);
  HFS_CHECK(cid.has_value() && enc.has_value());
  const KvBytes k = w6_hfcm_commit_key(repo_id, cid.value());
  const auto ksp = as_u8(k);
  deltas.push_back({static_cast<std::uint8_t>(CfId::cf_version_refs), format::Bytes(ksp.begin(), ksp.end()),
                    format::w6::ApplyKvOp::put, std::move(enc.value())});
  return {cid.value(), std::move(c)};
}

std::vector<format::w6::ApplyKvDeltaV22> dedup_and_sort_deltas(std::vector<format::w6::ApplyKvDeltaV22> raw) {
  std::map<std::pair<std::uint8_t, format::Bytes>, format::w6::ApplyKvDeltaV22> uniq;
  for (auto& d : raw) uniq[{d.cf_id, d.key}] = d;
  std::vector<format::w6::ApplyKvDeltaV22> vec;
  vec.reserve(uniq.size());
  for (auto& [_, v] : uniq) vec.push_back(std::move(v));
  auto canon = Wave6MetadataStateMachine::canonicalize_apply_kv_deltas(std::move(vec));
  HFS_CHECK(canon.has_value());
  return std::move(canon.value());
}

format::w6::CertifiedRootTxnEntryV22 build_txn_entry(
    const Uuid& repo_id, const Digest256& scope_id, std::uint64_t epoch, const Uuid& client_uuid, std::uint64_t req_seq,
    const Digest256& principal_id, std::uint64_t session_inc, const Digest256& policy_root, const Digest256& security_root,
    std::vector<format::w6::RefUpdateV2> updates, std::vector<format::w6::ApplyKvDeltaV22> kv_deltas,
    std::span<const W6PinDeltaEntryV22> pins = {}, std::span<const W6QuotaDeltaEntryV22> quotas = {}, std::uint32_t flags = 0) {
  format::w6::CertifiedRootTxnEntryV22 e;
  e.bundle.bundle_version = 2; e.bundle.principal_id = principal_id; e.bundle.session_incarnation = session_inc;
  e.bundle.updates = std::move(updates); e.bundle.kv_deltas = std::move(kv_deltas);
  e.bundle.pin_delta_bytes = encode_w6_pin_delta_batch(pins);
  e.bundle.quota_delta_bytes = encode_w6_quota_delta_batch(quotas);
  auto uroot = format::w6::compute_ref_updates_root_v21(e.bundle.updates);
  HFS_CHECK(uroot.has_value());
  e.header.repository_id = repo_id; e.header.authority_scope = scope_id; e.header.authority_epoch = epoch;
  e.header.client_uuid = client_uuid; e.header.request_sequence = req_seq;
  e.header.expected_policy_root = policy_root; e.header.expected_security_root = security_root;
  e.header.updates_root = uroot.value();
  e.header.staged_closure_root = make_digest("closure-" + std::to_string(req_seq));
  e.header.durability_proof_root = make_digest("durability-" + std::to_string(req_seq));
  e.header.root_pin_delta = compute_w6_pin_delta_root(e.bundle.pin_delta_bytes);
  e.header.quota_delta = compute_w6_quota_delta_root(e.bundle.quota_delta_bytes);
  e.header.update_count = static_cast<std::uint32_t>(e.bundle.updates.size());
  e.header.flags = flags;
  return e;
}

void test_hfdt_order_independence_and_ranks() {
  std::vector<HfdtDirEntryInputV21> base_entries;
  for (int i = 0; i < 24; ++i) {
    const auto kind = (i % 5 == 0) ? format::w6::HfdtEntryKind::symlink : format::w6::HfdtEntryKind::file;
    const std::uint8_t exec = (kind == format::w6::HfdtEntryKind::file && (i % 2 == 0)) ? 1U : 0U;
    const std::string nm = "file_" + std::to_string(i) + ".cc";
    base_entries.push_back({nm, kind, exec, make_digest(nm), {}, 0});
  }
  auto canonical = build_canonical_hfdt_directory(base_entries);
  HFS_CHECK(canonical.has_value() && canonical.value().total_subtree_entries == 24ULL);

  std::mt19937_64 rng(0xBEEF2026ULL);
  for (int round = 0; round < 100; ++round) {
    auto perm = base_entries;
    std::shuffle(perm.begin(), perm.end(), rng);
    auto built = build_canonical_hfdt_directory(perm);
    HFS_CHECK(built.has_value() && built.value().root_tree_id == canonical.value().root_tree_id);
  }
  HfdtDirEntryInputV21 bad_exec{"link", format::w6::HfdtEntryKind::symlink, 1U, make_digest("sym"), {}, 0};
  HFS_CHECK(!build_canonical_hfdt_directory(std::span(&bad_exec, 1)));
  for (std::string_view bad_name : {".git", ".hfs", ".", "..", "a/b", ""}) {
    HfdtDirEntryInputV21 bad{std::string(bad_name), format::w6::HfdtEntryKind::file, 0U, make_digest("f"), {}, 0};
    HFS_CHECK(!build_canonical_hfdt_directory(std::span(&bad, 1)));
  }
  HfdtDirEntryInputV21 huge_dir{"giant", format::w6::HfdtEntryKind::dir, 0U, make_digest("giant"), {}, format::w6::kMaxHfdtSubtreeEntries};
  auto ovf = build_canonical_hfdt_directory(std::span(&huge_dir, 1));
  HFS_CHECK(!ovf && ovf.error().sys_errno == EOVERFLOW);
}

void test_step0_5key_idempotency_and_lagging_follower() {
  const Uuid cluster_id = make_uuid(0xAA, 1), cell_a = make_uuid(0xCA, 1), cell_b = make_uuid(0xCB, 2);
  const Digest256 scope_id = make_digest("ns-authority-0");
  const AuthorityScope scope{cluster_id, cell_a, scope_id, 1};
  W6StateMachineConfig cfg{cluster_id, cell_a, scope, format::w6::kFullV22Mask, format::w6::kFullV22Mask, true};

  auto leader = Wave6MetadataStateMachine::open(KvEngine9Cf::open_in_memory(), cfg);
  auto follower = Wave6MetadataStateMachine::open(KvEngine9Cf::open_in_memory(), cfg);
  HFS_CHECK(leader.has_value() && follower.has_value());

  const Uuid repo_id = make_uuid(0x10, 42);
  const Digest256 pol1 = make_digest("policy-v1"), sec1 = make_digest("security-v1");
  W6RepositoryRecordV22 repo{repo_id, scope_id, cell_a, "refs/heads/main", pol1, sec1, 10ULL * 1024ULL * 1024ULL, 0};
  HFS_CHECK(leader.value()->create_repository(scope, repo, 1));
  HFS_CHECK(follower.value()->create_repository(scope, repo, 1));

  HfdtDirEntryInputV21 f1{"README.md", format::w6::HfdtEntryKind::file, 0U, make_digest("readme-blob"), {}, 0};
  auto t1 = build_canonical_hfdt_directory(std::span(&f1, 1));
  HFS_CHECK(t1.has_value());

  std::vector<format::w6::ApplyKvDeltaV22> raw_deltas;
  add_hfdt_deltas(t1.value(), raw_deltas);
  auto [c1_id, c1] = make_repo_commit(repo_id, t1.value().root_tree_id, {}, "initial commit", raw_deltas);
  auto deltas1 = dedup_and_sort_deltas(std::move(raw_deltas));
  format::w6::RefUpdateV2 u1{to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create, std::nullopt, 0, c1_id, pol1};

  const Uuid client_id = make_uuid(0x55, 7);
  const Digest256 principal = make_digest("principal-alice");
  W6QuotaDeltaEntryV22 qd1{repo_id, 4096, 0, 128, {f1.target_digest}};
  W6PinDeltaEntryV22 pd1{W6PinDeltaOp::pin_workspace_root,
                         {repo_id, make_uuid(0x77, 1), 1, 1, c1_id, t1.value().root_tree_id, 0, true}, {}, {}};

  auto entry1 = build_txn_entry(repo_id, scope_id, 1, client_id, 100, principal, 9, pol1, sec1, {u1}, deltas1,
                                std::span(&pd1, 1), std::span(&qd1, 1));
  auto pre = leader.value()->ingress_precheck_certified_root_txn(scope, entry1);
  HFS_CHECK(pre.has_value() && !pre.value().already_committed);

  auto wire1 = format::w6::encode_certified_root_txn_entry_v22(entry1);
  HFS_CHECK(wire1.has_value() && wire1.value().size() <= 520U * 1024U);

  MetadataApplyRequest req1{
      .scope = scope,
      .raft_index = 2,
      .term = 1,
      .command = format::RaftCommandV2{
          .opcode = static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::certified_root_txn),
          .required_features = format::w6::kForgeDagMask,
          .body = wire1.value()}};
  auto l_res = leader.value()->apply_committed(req1);
  auto f_res = follower.value()->apply_committed(req1);
  HFS_CHECK(l_res.has_value() && f_res.has_value());
  HFS_CHECK(l_res.value().state_digest == f_res.value().state_digest);
  HFS_CHECK(l_res.value().response_payload == f_res.value().response_payload);

  auto main_ref = follower.value()->get_ref(repo_id, "refs/heads/main");
  HFS_CHECK(main_ref.has_value() && main_ref.value().commit_id == c1_id && main_ref.value().ref_generation == 1ULL);
  auto rank_readme = follower.value()->resolve_hfdt_occurrence_rank(t1.value().root_tree_id, "README.md");
  HFS_CHECK(rank_readme.has_value() && rank_readme.value() == 1ULL);
  HFS_CHECK(follower.value()->list_active_workspaces(repo_id).value().size() == 1U);
  HFS_CHECK(follower.value()->get_repo_quota_usage(repo_id).value().repo_dedup_raw_bytes == 4096U);

  AuthorityScope wrong_cell_scope = scope; wrong_cell_scope.cell_uuid = cell_b;
  auto xcell = leader.value()->apply_certified_root_txn(wrong_cell_scope, 3, 1, entry1);
  HFS_CHECK(!xcell && xcell.error().code == platform::ports::PortErrc::permission_denied);

  const Digest256 pol2 = make_digest("policy-v2");
  HFS_CHECK(leader.value()->update_repository_policy(scope, repo_id, pol2, sec1, 3));
  HFS_CHECK(leader.value()->advance_authority_epoch(2));
  AuthorityScope scope_ep2 = scope; scope_ep2.authority_epoch = 2;

  auto pre_retry = leader.value()->ingress_precheck_certified_root_txn(scope_ep2, entry1);
  HFS_CHECK(pre_retry.has_value() && pre_retry.value().already_committed);
  HFS_CHECK(pre_retry.value().cached_commit_result.committed_index == 2ULL);
  HFS_CHECK(pre_retry.value().cached_commit_result.commit_ids == std::vector<Digest256>{c1_id});

  auto apply_retry = leader.value()->apply_certified_root_txn(scope_ep2, 99, 2, entry1);
  HFS_CHECK(apply_retry.has_value() && apply_retry.value().applied_index == 2ULL);
  HFS_CHECK(apply_retry.value().response_payload == l_res.value().response_payload);

  auto divergent = entry1; divergent.header.flags ^= 1U;
  HFS_CHECK(!leader.value()->ingress_precheck_certified_root_txn(scope_ep2, divergent));
  auto div_app = leader.value()->apply_certified_root_txn(scope_ep2, 100, 2, divergent);
  HFS_CHECK(!div_app && div_app.error().code == platform::ports::PortErrc::conflict);

  leader.value()->set_active_snapshot_floor_index(1);
  HFS_CHECK(leader.value()->prune_idempotency_up_to_floor(5).value() == 0U);
  auto snap_img = leader.value()->create_snapshot_image();
  HFS_CHECK(snap_img.has_value());
  auto fresh_follower = Wave6MetadataStateMachine::open(KvEngine9Cf::open_in_memory(), cfg);
  HFS_CHECK(fresh_follower.value()->restore_snapshot_image(snap_img.value()));
  auto snap_idemp = fresh_follower.value()->lookup_txn_idempotency_step0(
      format::w6::make_txn_idempotency_key_v22(entry1.header, entry1.bundle));
  HFS_CHECK(snap_idemp.has_value() && snap_idemp.value().exists);

  leader.value()->set_active_snapshot_floor_index(10);
  HFS_CHECK(leader.value()->prune_idempotency_up_to_floor(5).value() == 1U);
  auto below_floor = leader.value()->ingress_precheck_certified_root_txn(scope_ep2, entry1);
  HFS_CHECK(!below_floor && below_floor.error().code == platform::ports::PortErrc::stale_epoch);
}

void test_subtree_auto_rebase_and_atomic_multiref() {
  const Uuid cluster_id = make_uuid(0xBB, 2), cell_a = make_uuid(0xCA, 1), repo_id = make_uuid(0x22, 1);
  const Digest256 scope_id = make_digest("ns-authority-rebase"), pol = make_digest("pol"), sec = make_digest("sec");
  const AuthorityScope scope{cluster_id, cell_a, scope_id, 1};

  auto sm = Wave6MetadataStateMachine::open(
      KvEngine9Cf::open_in_memory(),
      {cluster_id, cell_a, scope, format::w6::kFullV22Mask, format::w6::kFullV22Mask, true});
  HFS_CHECK(sm.has_value());
  HFS_CHECK(sm.value()->create_repository(
      scope, {repo_id, scope_id, cell_a, "refs/heads/main", pol, sec, 1024ULL * 1024ULL, 0}, 1));

  HfdtDirEntryInputV21 auth_f0{"login.cc", format::w6::HfdtEntryKind::file, 0U, make_digest("login-v0"), {}, 0};
  HfdtDirEntryInputV21 bill_f0{"pay.cc", format::w6::HfdtEntryKind::file, 0U, make_digest("pay-v0"), {}, 0};
  auto auth_t0 = build_canonical_hfdt_directory(std::span(&auth_f0, 1));
  auto bill_t0 = build_canonical_hfdt_directory(std::span(&bill_f0, 1));
  HFS_CHECK(auth_t0.has_value() && bill_t0.has_value());

  std::vector<HfdtDirEntryInputV21> svc_entries0{
      {"auth", format::w6::HfdtEntryKind::dir, 0U, auth_t0.value().root_tree_id, {}, auth_t0.value().total_subtree_entries},
      {"billing", format::w6::HfdtEntryKind::dir, 0U, bill_t0.value().root_tree_id, {}, bill_t0.value().total_subtree_entries}};
  auto svc_t0 = build_canonical_hfdt_directory(svc_entries0);
  HfdtDirEntryInputV21 root_svc0{"services", format::w6::HfdtEntryKind::dir, 0U, svc_t0.value().root_tree_id, {}, svc_t0.value().total_subtree_entries};
  auto root_t0 = build_canonical_hfdt_directory(std::span(&root_svc0, 1));
  HFS_CHECK(root_t0.has_value());

  std::vector<format::w6::ApplyKvDeltaV22> d0;
  add_hfdt_deltas(auth_t0.value(), d0); add_hfdt_deltas(bill_t0.value(), d0);
  add_hfdt_deltas(svc_t0.value(), d0); add_hfdt_deltas(root_t0.value(), d0);
  auto [c0_id, c0] = make_repo_commit(repo_id, root_t0.value().root_tree_id, {}, "c0", d0);
  auto e0 = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x31, 1), 1, make_digest("p1"), 1, pol, sec,
                            {{to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create, std::nullopt, 0, c0_id, pol}},
                            dedup_and_sort_deltas(std::move(d0)));
  HFS_CHECK(sm.value()->apply_certified_root_txn(scope, 2, 1, e0).has_value());

  HfdtDirEntryInputV21 auth_f1{"login.cc", format::w6::HfdtEntryKind::file, 0U, make_digest("login-v1"), {}, 0};
  auto auth_s1 = build_canonical_hfdt_directory(std::span(&auth_f1, 1));
  format::w6::CommitRecordV21 tmpl;
  tmpl.required_features = format::w6::kForgeDagMask; tmpl.parents = {c0_id};
  tmpl.author_record = make_digest("agent-a"); tmpl.committer_record = make_digest("agent-a");
  tmpl.authored_s = 1700000100; tmpl.committed_s = 1700000100; tmpl.message_object = make_digest("auth-sub-v1");

  auto prep_stale = sm.value()->prepare_subtree_rebase_commit(
      repo_id, root_t0.value().root_tree_id, "services/auth", auth_t0.value().root_tree_id,
      auth_s1.value().root_tree_id, auth_s1.value().nodes, tmpl);
  HFS_CHECK(prep_stale.has_value());

  HfdtDirEntryInputV21 bill_f1{"pay.cc", format::w6::HfdtEntryKind::file, 0U, make_digest("pay-v1"), {}, 0};
  auto bill_s1 = build_canonical_hfdt_directory(std::span(&bill_f1, 1));
  auto prep_bill = sm.value()->prepare_subtree_rebase_commit(
      repo_id, root_t0.value().root_tree_id, "services/billing", bill_t0.value().root_tree_id,
      bill_s1.value().root_tree_id, bill_s1.value().nodes, tmpl);
  HFS_CHECK(prep_bill.has_value());

  auto e_bill = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x32, 2), 1, make_digest("p2"), 1, pol, sec,
                                {{to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, c0_id, 1, prep_bill.value().commit_id, pol}},
                                prep_bill.value().kv_deltas);
  HFS_CHECK(sm.value()->apply_certified_root_txn(scope, 3, 1, e_bill).has_value());

  auto e_stale_root = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x31, 1), 2, make_digest("p1"), 1, pol, sec,
                                      {{to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, prep_bill.value().commit_id, 2, prep_stale.value().commit_id, pol}},
                                      prep_stale.value().kv_deltas);
  auto stale_res = sm.value()->apply_certified_root_txn(scope, 4, 1, e_stale_root);
  HFS_CHECK(!stale_res && stale_res.error().code == platform::ports::PortErrc::conflict);

  tmpl.parents = {prep_bill.value().commit_id};
  auto prep_rebased = sm.value()->prepare_subtree_rebase_commit(
      repo_id, prep_bill.value().commit.tree_root, "services/auth", auth_t0.value().root_tree_id,
      auth_s1.value().root_tree_id, auth_s1.value().nodes, tmpl);
  HFS_CHECK(prep_rebased.has_value());

  auto e_rebased = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x31, 1), 3, make_digest("p1"), 1, pol, sec,
                                   {{to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, prep_bill.value().commit_id, 2, prep_rebased.value().commit_id, pol}},
                                   prep_rebased.value().kv_deltas);
  HFS_CHECK(sm.value()->apply_certified_root_txn(scope, 4, 1, e_rebased).has_value());

  const Digest256 t2_root = prep_rebased.value().commit.tree_root;
  HFS_CHECK(sm.value()->resolve_hfdt_entry(t2_root, "services/auth/login.cc").value().target_digest == auth_f1.target_digest);
  HFS_CHECK(sm.value()->resolve_hfdt_entry(t2_root, "services/billing/pay.cc").value().target_digest == bill_f1.target_digest);

  auto in_scope_conflict = sm.value()->prepare_subtree_rebase_commit(
      repo_id, t2_root, "services/auth", auth_t0.value().root_tree_id, auth_s1.value().root_tree_id, auth_s1.value().nodes, tmpl);
  HFS_CHECK(!in_scope_conflict && in_scope_conflict.error().code == platform::ports::PortErrc::conflict);

  HfdtDirEntryInputV21 auth_f2{"login.cc", format::w6::HfdtEntryKind::file, 0U, make_digest("login-v2"), {}, 0};
  auto auth_s2 = build_canonical_hfdt_directory(std::span(&auth_f2, 1));
  tmpl.parents = {prep_rebased.value().commit_id};
  auto prep_pol_race = sm.value()->prepare_subtree_rebase_commit(
      repo_id, t2_root, "services/auth", auth_s1.value().root_tree_id, auth_s2.value().root_tree_id, auth_s2.value().nodes, tmpl);
  HFS_CHECK(prep_pol_race.has_value());
  HFS_CHECK(sm.value()->set_scope_policy_digest(scope, repo_id, "services/auth", make_digest("new-codeowners-rule")));
  auto e_pol_race = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x31, 1), 4, make_digest("p1"), 1, pol, sec,
                                    {{to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, prep_rebased.value().commit_id, 3, prep_pol_race.value().commit_id, pol}},
                                    prep_pol_race.value().kv_deltas);
  HFS_CHECK(!sm.value()->apply_certified_root_txn(scope, 5, 1, e_pol_race));

  auto e_torn = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x31, 1), 5, make_digest("p1"), 1, pol, sec,
                                {{to_bytes("refs/heads/dev"), format::w6::RefUpdateOp::create, std::nullopt, 0, prep_rebased.value().commit_id, pol},
                                 {to_bytes("refs/heads/main/nested"), format::w6::RefUpdateOp::create, std::nullopt, 0, prep_rebased.value().commit_id, pol}}, {});
  HFS_CHECK(!sm.value()->apply_certified_root_txn(scope, 6, 1, e_torn));
  HFS_CHECK(!sm.value()->get_ref(repo_id, "refs/heads/dev").has_value());

  auto e_create_tmp = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x31, 1), 6, make_digest("p1"), 1, pol, sec,
                                      {{to_bytes("refs/heads/tmp"), format::w6::RefUpdateOp::create, std::nullopt, 0, prep_rebased.value().commit_id, pol}}, {});
  HFS_CHECK(sm.value()->apply_certified_root_txn(scope, 7, 1, e_create_tmp).has_value());
  HFS_CHECK(sm.value()->get_ref(repo_id, "refs/heads/tmp").value().ref_generation == 1ULL);

  auto e_del_tmp = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x31, 1), 7, make_digest("p1"), 1, pol, sec,
                                   {{to_bytes("refs/heads/tmp"), format::w6::RefUpdateOp::delete_ref, prep_rebased.value().commit_id, 1, std::nullopt, pol}}, {});
  HFS_CHECK(sm.value()->apply_certified_root_txn(scope, 8, 1, e_del_tmp).has_value());

  auto e_recreate_tmp = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x31, 1), 8, make_digest("p1"), 1, pol, sec,
                                        {{to_bytes("refs/heads/tmp"), format::w6::RefUpdateOp::create, std::nullopt, 0, prep_rebased.value().commit_id, pol}}, {});
  HFS_CHECK(sm.value()->apply_certified_root_txn(scope, 9, 1, e_recreate_tmp).has_value());
  HFS_CHECK(sm.value()->get_ref(repo_id, "refs/heads/tmp").value().ref_generation == 3ULL);
}

void test_oversized_batch_projections_and_tsan_concurrency() {
  const Uuid cluster_id = make_uuid(0xCC, 3), cell_a = make_uuid(0xCA, 1), repo_id = make_uuid(0x44, 1);
  const Digest256 scope_id = make_digest("ns-authority-proj"), pol = make_digest("pol"), sec = make_digest("sec");
  const AuthorityScope scope{cluster_id, cell_a, scope_id, 1};

  auto sm = Wave6MetadataStateMachine::open(
      KvEngine9Cf::open_in_memory(),
      {cluster_id, cell_a, scope, format::w6::kFullV22Mask, format::w6::kFullV22Mask, true});
  HFS_CHECK(sm.has_value());
  HFS_CHECK(sm.value()->create_repository(scope, {repo_id, scope_id, cell_a, "refs/heads/main", pol, sec, 8192, 0}, 1));

  format::w6::RefUpdateV2 valid_upd{to_bytes("refs/heads/main"), format::w6::RefUpdateOp::create, std::nullopt, 0, make_digest("c"), pol};
  const KvBytes blob_key = w6_blob_binding_key(make_digest("huge"));
  const auto bk_sp = as_u8(blob_key);
  format::w6::ApplyKvDeltaV22 huge_kv{static_cast<std::uint8_t>(CfId::cf_version_refs),
                                      format::Bytes(bk_sp.begin(), bk_sp.end()), format::w6::ApplyKvOp::put, format::Bytes(530000U, 0x42U)};
  auto huge_entry = build_txn_entry(repo_id, scope_id, 1, make_uuid(0x91, 1), 1, make_digest("p"), 1, pol, sec, {valid_upd}, {huge_kv});
  auto huge_pre = sm.value()->ingress_precheck_certified_root_txn(scope, huge_entry);
  HFS_CHECK(!huge_pre && huge_pre.error().sys_errno == E2BIG);
  HFS_CHECK(!Wave6MetadataStateMachine::canonicalize_apply_kv_deltas({huge_kv, huge_kv}));

  std::array<format::Byte, 32> seed{}; seed[0] = 0x7F;
  format::w6::HfevMrCreatedPayload mr_pl{make_uuid(0x61, 1), to_bytes("refs/heads/feat"), to_bytes("refs/heads/main"),
                                         make_digest("feat-c1"), make_digest("Add Wave-6 engine")};
  auto mr_bytes = format::w6::encode_hfev_payload(mr_pl);
  HFS_CHECK(mr_bytes.has_value());
  format::w6::CollabEventUnsignedV21 ev0_body{
      format::w6::HfevEventKind::mr_created, 2, cluster_id, repo_id, scope_id, 1, make_digest("mr-stream-1"), 0, std::nullopt,
      make_digest("actor-key-1"), 1, format::w6::compute_hfev_payload_digest_v21(format::w6::HfevEventKind::mr_created, mr_bytes.value()),
      pol, 1700000000000ULL};
  auto signed_ev0 = format::w6::sign_hfev_ed25519_v21(ev0_body, seed);
  HFS_CHECK(signed_ev0.has_value());
  HFS_CHECK(sm.value()->append_collab_event(scope, signed_ev0.value(), mr_bytes.value(), 2).has_value());
  HFS_CHECK(sm.value()->list_merge_requests(repo_id).value().size() == 1U);
  HFS_CHECK(sm.value()->list_pending_outbox(repo_id).value().size() == 1U);

  format::w6::ProductRaidGeometryV22 geom;
  geom.required_features = format::w6::kProductOnlyMask; geom.dimensions = 2;
  geom.axis_bits = {2, 2, 0, 0, 0, 0}; geom.axis_parity = {1, 1, 0, 0, 0, 0};
  geom.shard_bytes = 65536; geom.data_positions = 9; geom.total_positions = 16;
  HFS_CHECK(sm.value()->register_product_geometry(scope, geom));
  auto gid = format::w6::compute_hfpr_geometry_id(geom);
  HFS_CHECK(gid.has_value());

  format::w6::ProductStripeLayoutV22 lay;
  lay.required_features = format::w6::kProductOnlyMask; lay.cluster_uuid = cluster_id;
  lay.authority_scope_id = scope_id; lay.cell_uuid = cell_a;
  lay.container_kind = format::w6::HfpxContainerKind::single_object;
  lay.object_or_container_id = make_digest("obj-1"); lay.object_generation = 1; lay.logical_bytes = 65536;
  lay.authority_epoch = 1; lay.allocation_gen = 1; lay.layout_epoch = 1; lay.placement_epoch = 1;
  lay.geometry_id = gid.value(); lay.logical_content_digest = make_digest("data");
  lay.shard_merkle_root = make_digest("shards"); lay.placement_root = make_digest("place"); lay.membership_root = make_digest("roster");
  auto ldigest = format::w6::compute_hfpx_layout_digest(lay);
  HFS_CHECK(ldigest.has_value());
  HFS_CHECK(sm.value()->register_product_locator_root(scope, {lay, ldigest.value(), make_digest("16-receipts"), 16}));

  format::w6::ProductTransitionPlanV22 plan;
  plan.required_features = format::w6::kProductSwitchMask; plan.cluster_uuid = cluster_id;
  plan.authority_scope_id = scope_id; plan.source_cell_uuid = cell_a; plan.target_cell_uuid = cell_a;
  plan.plan_uuid = make_uuid(0x88, 1); plan.operation = format::w6::HfptOperation::restripe;
  plan.phase = format::w6::HfptPhase::planned; plan.reservation_token = 77; plan.directory_epoch = 1;
  plan.source_layout_epoch = 1; plan.target_layout_epoch = 2; plan.base_seq_S0 = 2; plan.revision = 1;
  plan.reserved_bytes = 65536; plan.source_geometry_id = gid.value(); plan.target_geometry_id = gid.value();
  plan.source_manifest_root = make_digest("src-m"); plan.target_manifest_root = make_digest("tgt-m");
  plan.coverage_and_delta_root = make_digest("cov"); plan.target_placement_root = make_digest("tplace");
  auto p0_d = sm.value()->advance_transition_plan_cas(scope, std::nullopt, plan);
  HFS_CHECK(p0_d.has_value());

  auto bad_jump = plan; bad_jump.phase = format::w6::HfptPhase::committed; bad_jump.fenced_seq_S1 = 3;
  bad_jump.revision = 2; bad_jump.previous_plan_digest = p0_d.value();
  HFS_CHECK(!sm.value()->advance_transition_plan_cas(scope, p0_d.value(), bad_jump));

  auto p1 = plan; p1.phase = format::w6::HfptPhase::pinned_and_fenced; p1.revision = 2; p1.previous_plan_digest = p0_d.value();
  HFS_CHECK(sm.value()->advance_transition_plan_cas(scope, p0_d.value(), p1).has_value());

  HFS_CHECK(sm.value()->assign_cell_namespace_range(scope, {"/repos/core", cell_a, scope_id, 1}));
  HFS_CHECK(!sm.value()->assign_cell_namespace_range(scope, {"/repos/core/sub", make_uuid(0xDF, 9), scope_id, 1}));

  std::atomic<bool> stop{false};
  std::vector<std::thread> readers;
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&]() {
      while (!stop.load(std::memory_order_relaxed)) {
        (void)sm.value()->list_merge_requests(repo_id);
        (void)sm.value()->list_product_geometries();
        (void)sm.value()->list_transition_plans();
        (void)sm.value()->w6_super_state();
      }
    });
  }
  for (std::uint64_t s = 10; s < 30; ++s) HFS_CHECK(sm.value()->record_typed_dirty_root(3U, make_digest("dr"), s));
  stop.store(true, std::memory_order_relaxed);
  for (auto& th : readers) th.join();
}

}  // namespace

int main() {
  test_hfdt_order_independence_and_ranks();
  test_step0_5key_idempotency_and_lagging_follower();
  test_subtree_auto_rebase_and_atomic_multiref();
  test_oversized_batch_projections_and_tsan_concurrency();
  std::cout << "VER-009: ALL TESTS PASSED\n";
  return 0;
}
