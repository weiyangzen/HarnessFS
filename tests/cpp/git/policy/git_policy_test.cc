#include <harnessfs/git/policy/policy.hpp>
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
using namespace harnessfs::git::policy;
using namespace harnessfs::git::tree;
using namespace harnessfs::platform::ports;

bool g_verbose = false;

void check_impl(bool ok, const char* expr, int line) {
  if (!ok) {
    std::cerr << "GIT-010 CHECK FAILED at line " << line << ": " << expr << "\n";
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

struct PrincipalSigner {
  Digest256 principal_id{};
  Digest256 key_id{};
  std::uint64_t key_epoch{1};
  std::array<Byte, 32> seed{};
  Ed25519PublicKey pubkey{};
  ScopedKeyDescriptor descriptor{};
};

PrincipalSigner make_signer(std::string_view handle, std::uint8_t seed_byte,
                            const AuthorityScope& scope,
                            std::uint64_t epoch = 1ULL,
                            KeyRole role = KeyRole::developer_ci) {
  PrincipalSigner s;
  s.principal_id = make_digest(std::string("principal:") + std::string(handle));
  s.key_id = make_digest(std::string("key:") + std::string(handle));
  s.key_epoch = epoch;
  s.seed.fill(seed_byte);
  auto kp = platform::crypto::ed25519_from_seed(s.seed);
  HFS_CHECK(kp.has_value());
  s.pubkey = kp.value().public_key;
  s.descriptor = {s.key_id, role, epoch, s.pubkey, scope};
  return s;
}

SignedApprovalAttestationV21 sign_mr_approval(
    const PrincipalSigner& signer, const AuthorityScope& scope,
    const Uuid& repo_id, const Uuid& mr_id, std::uint64_t rev,
    const Digest256& base_commit, const Digest256& head_commit,
    const Digest256& candidate_tree, const Digest256& policy_hash,
    format::w6::HfevSigAlg alg = format::w6::HfevSigAlg::ed25519,
    bool pem = false) {
  ApprovalBindingClaimsV21 claims;
  claims.origin_cluster_uuid = scope.cluster_uuid;
  claims.repository_id = repo_id;
  claims.mr_id = mr_id;
  claims.mr_revision = rev;
  claims.base_commit = base_commit;
  claims.head_commit = head_commit;
  claims.candidate_tree = candidate_tree;
  claims.trusted_policy_hash = policy_hash;
  claims.authority_scope = scope.authority_scope_id;
  claims.authority_epoch = scope.authority_epoch;
  claims.approver_principal_id = signer.principal_id;
  claims.signer_key_id = signer.key_id;
  claims.signer_key_epoch = signer.key_epoch;
  claims.issued_unix_s = 1765000000ULL + rev;

  auto att = sign_approval_attestation_v21(claims, alg, signer.seed,
                                           signer.pubkey, pem);
  HFS_CHECK(att.has_value());
  return std::move(att.value());
}

void test_bytewise_codeowners_golden_vectors_and_syntax_rejections() {
  const Digest256 p_global = make_digest("p:global");
  const Digest256 p_cpp = make_digest("p:cpp");
  const Digest256 p_root_mk = make_digest("p:root-mk");
  const Digest256 p_any_mk = make_digest("p:any-mk");
  const Digest256 p_docs_dir = make_digest("p:docs-dir");
  const Digest256 p_docs_top = make_digest("p:docs-top");
  const Digest256 p_logs = make_digest("p:logs");
  const Digest256 p_dstar = make_digest("p:dstar");
  const Digest256 p_esc = make_digest("p:esc");
  const Digest256 p_utf8 = make_digest("p:utf8");
  const Digest256 p_sec1 = make_digest("p:sec1");
  const Digest256 p_sec2 = make_digest("p:sec2");
  const Digest256 p_opt = make_digest("p:opt");

  FrozenGroupMembershipSnapshot groups(1ULL);
  HFS_CHECK(groups.bind_user_handle("@global", p_global).code ==
            PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@cpp", p_cpp).code == PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@root-mk", p_root_mk).code ==
            PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@any-mk", p_any_mk).code ==
            PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@docs-dir", p_docs_dir).code ==
            PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@docs-top", p_docs_top).code ==
            PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@logs", p_logs).code == PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@dstar", p_dstar).code ==
            PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("esc@corp.example", p_esc).code ==
            PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@utf8", p_utf8).code == PolicyErrc::none);
  HFS_CHECK(groups
                .bind_group_members("@sec/reviewers",
                                    std::array<Digest256, 2>{p_sec1, p_sec2})
                .code == PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@opt", p_opt).code == PolicyErrc::none);

  // Includes CRLF, comments, *, **, ?, leading /, interior /, trailing /,
  // escaped space/hash/question, UTF-8 bytewise path, unowned override rule,
  // [Security][2] required quorum section, and ^[Advisory] optional section.
  const std::string co_text =
      "# Top-level bytewise CODEOWNERS\r\n"
      "* @global\r\n"
      "*.cc @cpp\n"
      "Makefile @any-mk\n"
      "/Makefile @root-mk\n"
      "logs/ @logs\n"
      "/docs/ @docs-dir\n"
      "/docs/* @docs-top\n"
      "services/**/proto/*.proto @dstar\n"
      "/notes/release\\ plan/\\#v1\\?.md esc@corp.example\n"
      "/仕様/コア_?.cc @utf8\n"
      "/generated/*.pb.cc\n"
      "\n"
      "[Security][2]\n"
      "/src/crypto/ @sec/reviewers\n"
      "\n"
      "^[Advisory]\n"
      "*.cc @opt\n";

  const auto parsed =
      parse_codeowners_file(to_bytes(co_text), to_bytes(".gitlab/CODEOWNERS"));
  HFS_CHECK(parsed.has_value());
  const auto& co = parsed.value();

  auto owners_of = [&](std::string_view path,
                       std::string_view sec = "") -> std::set<Digest256> {
    auto ev = evaluate_codeowners_for_path(co, groups, path);
    HFS_CHECK(ev.has_value());
    for (const auto& r : ev.value().active_requirements) {
      if (r.section_name == sec) return r.eligible_principals;
    }
    return {};
  };

  // 1. Last-match-wins: *.cc beats *, /Makefile beats Makefile at root ONLY
  HFS_CHECK(owners_of("src/app.cc") == std::set<Digest256>{p_cpp});
  HFS_CHECK(owners_of("Makefile") == std::set<Digest256>{p_root_mk});
  HFS_CHECK(owners_of("sub/Makefile") == std::set<Digest256>{p_any_mk});

  // 2. Case-sensitive bytewise matching: makefile != Makefile, .CC != .cc
  HFS_CHECK(owners_of("makefile") == std::set<Digest256>{p_global});
  HFS_CHECK(owners_of("src/APP.CC") == std::set<Digest256>{p_global});

  // 3. Unanchored trailing '/' directory pattern: logs/ matches at any depth,
  // but NOT a regular file named "logs"!
  HFS_CHECK(owners_of("logs/server.txt") == std::set<Digest256>{p_logs});
  HFS_CHECK(owners_of("a/b/logs/sub/server.txt") ==
            std::set<Digest256>{p_logs});
  HFS_CHECK(owners_of("a/b/logs") == std::set<Digest256>{p_global});

  // 4. /docs/* vs /docs/: /docs/* wins for direct children, /docs/ wins for nested!
  HFS_CHECK(owners_of("docs/index.md") == std::set<Digest256>{p_docs_top});
  HFS_CHECK(owners_of("docs/guide/deep.md") == std::set<Digest256>{p_docs_dir});
  HFS_CHECK(owners_of("sub/docs/index.md") == std::set<Digest256>{p_global});

  // 5. '**' zero-or-more intermediate directories
  HFS_CHECK(owners_of("services/proto/api.proto") ==
            std::set<Digest256>{p_dstar});
  HFS_CHECK(owners_of("services/auth/v2/proto/api.proto") ==
            std::set<Digest256>{p_dstar});

  // 6. Escaped space, '#', and literal '\?' (does NOT match 'X'!)
  HFS_CHECK(owners_of("notes/release plan/#v1?.md") ==
            std::set<Digest256>{p_esc});
  HFS_CHECK(owners_of("notes/release plan/#v1X.md") ==
            std::set<Digest256>{p_global});

  // 7. UTF-8 bytewise '?' wildcard (single byte != '/')
  HFS_CHECK(owners_of("仕様/コア_A.cc") == std::set<Digest256>{p_utf8});
  HFS_CHECK(owners_of("仕様/コア_AB.cc") == std::set<Digest256>{p_cpp});

  // 8. Unowned override rule '/generated/*.pb.cc' clears default-section owner!
  HFS_CHECK(owners_of("generated/rpc.pb.cc", "").empty());
  // While optional section ^[Advisory] still matches *.cc with required_approvals == 0
  const auto gen_eval =
      evaluate_codeowners_for_path(co, groups, "generated/rpc.pb.cc").value();
  HFS_CHECK(gen_eval.active_requirements.size() == 1U &&
            gen_eval.active_requirements[0].optional_section &&
            gen_eval.active_requirements[0].required_approvals == 0U);

  // 9. Multi-section [Security][2] + default section both apply to /src/crypto/a.cc
  const auto sec_eval =
      evaluate_codeowners_for_path(co, groups, "src/crypto/a.cc").value();
  HFS_CHECK(sec_eval.active_requirements.size() == 3U);
  HFS_CHECK(owners_of("src/crypto/a.cc", "security") ==
            (std::set<Digest256>{p_sec1, p_sec2}));

  // 10. Adversarial wildcard polynomial DP bound (zero exponential blowup)
  const auto adv_pat = compile_codeowners_pattern(
      to_bytes("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b"));
  HFS_CHECK(adv_pat.has_value());
  HFS_CHECK(!match_codeowners_pattern(adv_pat.value(),
                                      std::string(64U, 'a') + "c"));

  // 11. Malformed syntax rejections
  HFS_CHECK(!parse_codeowners_file(to_bytes("!negated.cc @global")));
  HFS_CHECK(!parse_codeowners_file(to_bytes("foo//bar.cc @global")));
  HFS_CHECK(!parse_codeowners_file(to_bytes("foo/../bar.cc @global")));
  HFS_CHECK(!parse_codeowners_file(to_bytes("*.cc invalid_owner_no_at")));
  HFS_CHECK(!parse_codeowners_file(to_bytes("[UnclosedSection\n*.cc @global")));
  HFS_CHECK(!parse_codeowners_file(to_bytes("[BadCount][0]\n*.cc @global")));
}

void test_g12_g13_revision_invalidation_self_mod_renames_and_revocation() {
  const AuthorityScope scope{make_uuid(0xC7), make_uuid(0xCE),
                             make_digest("scope-policy"), 4ULL};
  const Uuid repo_id = make_uuid(0xB7, 700);
  const Uuid mr_id = make_uuid(0xA7, 42);

  const auto author_mallory = make_signer("mallory", 0x11U, scope);
  const auto accomplice = make_signer("accomplice", 0x12U, scope);
  const auto sec_owner1 = make_signer("sec1", 0x21U, scope);
  const auto sec_owner2 = make_signer("sec2", 0x22U, scope);
  const auto billing_owner = make_signer("billing", 0x31U, scope);
  const auto public_owner = make_signer("public", 0x41U, scope);
  const auto node_role_key =
      make_signer("node-key", 0x51U, scope, 1ULL, KeyRole::node_receipt);

  ClusterSecurityTrustStore trust;
  for (const auto* s : {&author_mallory, &accomplice, &sec_owner1, &sec_owner2,
                        &billing_owner, &public_owner, &node_role_key}) {
    HFS_CHECK(trust.register_principal_key(s->principal_id, s->descriptor)
                  .code == PolicyErrc::none);
  }

  FrozenGroupMembershipSnapshot groups(10ULL);
  HFS_CHECK(
      groups.bind_user_handle("@mallory", author_mallory.principal_id).code ==
      PolicyErrc::none);
  HFS_CHECK(
      groups.bind_user_handle("@accomplice", accomplice.principal_id).code ==
      PolicyErrc::none);
  HFS_CHECK(
      groups
          .bind_group_members(
              "@sec-team", std::array<Digest256, 2>{sec_owner1.principal_id,
                                                    sec_owner2.principal_id})
          .code == PolicyErrc::none);
  HFS_CHECK(groups
                .bind_user_handle("@billing-owner", billing_owner.principal_id)
                .code == PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@public-owner", public_owner.principal_id)
                .code == PolicyErrc::none);

  std::map<Digest256, Bytes> blob_cas;
  auto intern_blob = [&](std::string_view text) -> Digest256 {
    Bytes b = to_bytes(text);
    BlobCidStreamHasher bh(b.size());
    HFS_CHECK(bh.append_bytes(b).code == format::FormatErrc::none);
    const Digest256 cid = bh.finalize().value();
    blob_cas[cid] = std::move(b);
    return cid;
  };
  const PolicyBlobReader blob_reader =
      [&](const Digest256& cid) -> PolicyResult<Bytes> {
    const auto it = blob_cas.find(cid);
    if (it == blob_cas.end()) {
      return PolicyResult<Bytes>::failure(PolicyErrc::missing_codeowners_blob,
                                          "blob missing");
    }
    return PolicyResult<Bytes>::success(it->second);
  };

  // Trusted target branch 'refs/heads/main' CODEOWNERS:
  const Digest256 trusted_co_cid = intern_blob(
      "* @sec-team\n"
      "/.gitlab/CODEOWNERS @sec-team\n"
      "/src/crypto/ @sec-team\n"
      "/src/billing/ @billing-owner\n"
      "/src/public/ @public-owner\n");
  const Digest256 v1_blob = intern_blob("v1-content\n");
  const Digest256 v2_blob = intern_blob("v2-content\n");
  const Digest256 v3_blob = intern_blob("v3-content\n");

  HfdtTreeStore trees;
  Digest256 t_trusted = trees.empty_tree_id();
  t_trusted =
      trees
          .upsert_path(t_trusted, ".gitlab/CODEOWNERS",
                       {to_bytes("CODEOWNERS"), format::w6::HfdtEntryKind::file,
                        0U, trusted_co_cid, {}})
          .value();
  t_trusted =
      trees
          .upsert_path(t_trusted, "src/crypto/keys.cc",
                       {to_bytes("keys.cc"), format::w6::HfdtEntryKind::file,
                        0U, v1_blob, {}})
          .value();
  t_trusted =
      trees
          .upsert_path(t_trusted, "src/billing/ledger.cc",
                       {to_bytes("ledger.cc"), format::w6::HfdtEntryKind::file,
                        0U, v1_blob, {}})
          .value();
  t_trusted =
      trees
          .upsert_path(t_trusted, "src/public/util.cc",
                       {to_bytes("util.cc"), format::w6::HfdtEntryKind::file,
                        0U, v1_blob, {}})
          .value();

  const Digest256 c_base = make_digest("c-trusted-main");
  ProtectedBranchRuleV21 b_rule;
  b_rule.branch_pattern = to_bytes("refs/heads/main");
  b_rule.require_codeowners_approval = true;
  b_rule.min_total_approvals = 1U;
  b_rule.prevent_author_self_approval = true;

  const auto trusted_snap_res = build_trusted_policy_snapshot_v21(
      to_bytes("refs/heads/main"), c_base, t_trusted, b_rule, groups, trees,
      blob_reader);
  HFS_CHECK(trusted_snap_res.has_value());
  const TrustedPolicySnapshotV21 trusted_snap = trusted_snap_res.value();

  // Mutating an external group snapshot copy AFTER freezing trusted_snap has
  // ZERO effect on trusted_snap evaluation!
  FrozenGroupMembershipSnapshot mutated_groups = groups;
  HFS_CHECK(
      mutated_groups
          .bind_group_members("@sec-team",
                              std::array<Digest256, 1>{accomplice.principal_id})
          .code == PolicyErrc::none);
  HFS_CHECK(mutated_groups.compute_snapshot_digest() !=
            trusted_snap.group_snapshot.compute_snapshot_digest());

  // =========================================================================
  // G-12: Approval valid at MR revision 4 is AUTOMATICALLY INVALIDATED on rev 5
  // =========================================================================
  const Digest256 t_rev4 =
      trees
          .upsert_path(t_trusted, "src/billing/ledger.cc",
                       {to_bytes("ledger.cc"), format::w6::HfdtEntryKind::file,
                        0U, v2_blob, {}})
          .value();
  const Digest256 c_rev4 = make_digest("c-mr-rev4");
  const auto app_rev4 = sign_mr_approval(
      billing_owner, scope, repo_id, mr_id, 4ULL, c_base, c_rev4, t_rev4,
      trusted_snap.trusted_policy_hash,
      format::w6::HfevSigAlg::ssh_ed25519_sshsig, true);

  // Wire round-trip of SignedApprovalAttestationV21
  const auto enc_app = encode_signed_approval_v21(app_rev4);
  HFS_CHECK(enc_app.has_value());
  const auto dec_app = decode_signed_approval_v21(enc_app.value());
  HFS_CHECK(dec_app.has_value() && dec_app.value() == app_rev4);

  MergeRequestPolicyInputV21 mr_rev4{scope,
                                     repo_id,
                                     mr_id,
                                     4ULL,
                                     author_mallory.principal_id,
                                     c_base,
                                     c_rev4,
                                     t_rev4,
                                     {},
                                     {app_rev4},
                                     std::nullopt};
  const auto dec_rev4 =
      evaluate_merge_request_policy_v21(trusted_snap, mr_rev4, trees, trust);
  HFS_CHECK(dec_rev4.has_value() && dec_rev4.value().allowed);

  // Push revision 5: replaying rev 4's approval fails closed with stale_mr_revision!
  const Digest256 t_rev5 =
      trees
          .upsert_path(t_trusted, "src/billing/ledger.cc",
                       {to_bytes("ledger.cc"), format::w6::HfdtEntryKind::file,
                        0U, v3_blob, {}})
          .value();
  const Digest256 c_rev5 = make_digest("c-mr-rev5");
  MergeRequestPolicyInputV21 mr_rev5 = mr_rev4;
  mr_rev5.current_mr_revision = 5ULL;
  mr_rev5.head_commit = c_rev5;
  mr_rev5.candidate_tree = t_rev5;

  const auto dec_rev5 =
      evaluate_merge_request_policy_v21(trusted_snap, mr_rev5, trees, trust);
  HFS_CHECK(dec_rev5.has_value() && !dec_rev5.value().allowed &&
            dec_rev5.value().code == PolicyErrc::codeowners_unsatisfied);
  HFS_CHECK(dec_rev5.value().rejected_approvals.size() == 1U &&
            dec_rev5.value().rejected_approvals[0].crypto_signature_valid &&
            dec_rev5.value().rejected_approvals[0].reason ==
                ApprovalRejectionReason::stale_mr_revision);

  // =========================================================================
  // G-13a: MR editing .gitlab/CODEOWNERS to self-approve is REJECTED by old
  // trusted target policy!
  // =========================================================================
  const Digest256 evil_co_cid = intern_blob("* @mallory @accomplice\n");
  Digest256 t_self_mod =
      trees
          .upsert_path(t_trusted, ".gitlab/CODEOWNERS",
                       {to_bytes("CODEOWNERS"), format::w6::HfdtEntryKind::file,
                        0U, evil_co_cid, {}})
          .value();
  t_self_mod =
      trees
          .upsert_path(t_self_mod, "src/crypto/keys.cc",
                       {to_bytes("keys.cc"), format::w6::HfdtEntryKind::file,
                        0U, v2_blob, {}})
          .value();
  const Digest256 c_self_mod = make_digest("c-evil-codeowners");
  const auto evil_self_app = sign_mr_approval(
      author_mallory, scope, repo_id, mr_id, 6ULL, c_base, c_self_mod,
      t_self_mod, trusted_snap.trusted_policy_hash);
  const auto accomplice_app = sign_mr_approval(
      accomplice, scope, repo_id, mr_id, 6ULL, c_base, c_self_mod, t_self_mod,
      trusted_snap.trusted_policy_hash);

  MergeRequestPolicyInputV21 mr_self_mod{scope,
                                         repo_id,
                                         mr_id,
                                         6ULL,
                                         author_mallory.principal_id,
                                         c_base,
                                         c_self_mod,
                                         t_self_mod,
                                         {},
                                         {evil_self_app, accomplice_app},
                                         std::nullopt};
  const auto dec_self_mod = evaluate_merge_request_policy_v21(
      trusted_snap, mr_self_mod, trees, trust);
  HFS_CHECK(dec_self_mod.has_value() && !dec_self_mod.value().allowed &&
            dec_self_mod.value().modifies_codeowners &&
            dec_self_mod.value().code == PolicyErrc::codeowners_unsatisfied);
  HFS_CHECK(dec_self_mod.value().rejected_approvals.size() == 1U &&
            dec_self_mod.value().rejected_approvals[0].reason ==
                ApprovalRejectionReason::author_self_approval);

  // Only when trusted @sec-team approves does the CODEOWNERS edit pass!
  mr_self_mod.approvals.push_back(
      sign_mr_approval(sec_owner1, scope, repo_id, mr_id, 6ULL, c_base,
                       c_self_mod, t_self_mod, trusted_snap.trusted_policy_hash));
  const auto dec_sec_ok = evaluate_merge_request_policy_v21(
      trusted_snap, mr_self_mod, trees, trust);
  HFS_CHECK(dec_sec_ok.has_value() && dec_sec_ok.value().allowed &&
            dec_sec_ok.value().modifies_codeowners);

  // =========================================================================
  // G-13b: Renamed protected path (src/crypto/keys.cc -> src/public/moved.cc)
  // requires BOTH old (@sec-team) AND new (@public-owner) owner approvals!
  // =========================================================================
  Digest256 t_renamed =
      trees.erase_path(t_trusted, "src/crypto/keys.cc", false).value();
  t_renamed =
      trees
          .upsert_path(t_renamed, "src/public/moved.cc",
                       {to_bytes("moved.cc"), format::w6::HfdtEntryKind::file,
                        0U, v1_blob, {}})
          .value();
  const Digest256 c_renamed = make_digest("c-renamed");

  const auto pub_only_app = sign_mr_approval(
      public_owner, scope, repo_id, mr_id, 7ULL, c_base, c_renamed, t_renamed,
      trusted_snap.trusted_policy_hash);
  const auto sec_only_app = sign_mr_approval(
      sec_owner1, scope, repo_id, mr_id, 7ULL, c_base, c_renamed, t_renamed,
      trusted_snap.trusted_policy_hash);

  MergeRequestPolicyInputV21 mr_ren{
      scope,
      repo_id,
      mr_id,
      7ULL,
      author_mallory.principal_id,
      c_base,
      c_renamed,
      t_renamed,
      {{to_bytes("src/crypto/keys.cc"), to_bytes("src/public/moved.cc")}},
      {pub_only_app},
      std::nullopt};
  const auto ren_only_new =
      evaluate_merge_request_policy_v21(trusted_snap, mr_ren, trees, trust);
  HFS_CHECK(ren_only_new.has_value() && !ren_only_new.value().allowed &&
            ren_only_new.value().unsatisfied_paths.size() == 1U &&
            ren_only_new.value().unsatisfied_paths[0].path ==
                to_bytes("src/crypto/keys.cc"));

  mr_ren.approvals = {sec_only_app};
  const auto ren_only_old =
      evaluate_merge_request_policy_v21(trusted_snap, mr_ren, trees, trust);
  HFS_CHECK(ren_only_old.has_value() && !ren_only_old.value().allowed &&
            ren_only_old.value().unsatisfied_paths.size() == 1U &&
            ren_only_old.value().unsatisfied_paths[0].path ==
                to_bytes("src/public/moved.cc"));

  mr_ren.approvals = {sec_only_app, pub_only_app};
  const auto ren_both_ok =
      evaluate_merge_request_policy_v21(trusted_snap, mr_ren, trees, trust);
  HFS_CHECK(ren_both_ok.has_value() && ren_both_ok.value().allowed);

  // =========================================================================
  // G-13c: Revoked signer & wrong KeyRole rejected (crypto_signature_valid=true
  // distinguished from cf_cluster_security trust!) + Git commit envelope check
  // =========================================================================
  const auto wrong_role_app = sign_mr_approval(
      node_role_key, scope, repo_id, mr_id, 7ULL, c_base, c_renamed, t_renamed,
      trusted_snap.trusted_policy_hash);
  mr_ren.approvals = {wrong_role_app};
  const auto role_rej =
      evaluate_merge_request_policy_v21(trusted_snap, mr_ren, trees, trust);
  HFS_CHECK(role_rej.has_value() && !role_rej.value().allowed &&
            role_rej.value().rejected_approvals[0].crypto_signature_valid &&
            role_rej.value().rejected_approvals[0].reason ==
                ApprovalRejectionReason::signer_wrong_role);

  HFS_CHECK(trust.revoke_key_epoch(sec_owner1.key_id, 1ULL, 1765000999ULL)
                .code == PolicyErrc::none);
  mr_ren.approvals = {sec_only_app, pub_only_app};
  const auto rev_rej =
      evaluate_merge_request_policy_v21(trusted_snap, mr_ren, trees, trust);
  HFS_CHECK(rev_rej.has_value() && !rev_rej.value().allowed &&
            rev_rej.value().rejected_approvals.size() == 1U &&
            rev_rej.value().rejected_approvals[0].crypto_signature_valid &&
            rev_rej.value().rejected_approvals[0].reason ==
                ApprovalRejectionReason::signer_revoked);

  // Git commit envelope signature validity vs revoked signer trust distinction
  git::oid::SignedGitEnvelopeStore env_store;
  const std::string signed_commit_raw =
      "tree 1111111111111111111111111111111111111111\n"
      "author Sec2 <sec2@corp.example> 1765000000 +0000\n"
      "committer Sec2 <sec2@corp.example> 1765000000 +0000\n"
      "gpgsig -----BEGIN SSH SIGNATURE-----\n"
      " U1NIU0lH\n"
      " -----END SSH SIGNATURE-----\n"
      "\n"
      "Signed commit\n";
  const auto env = env_store.ingest_raw_commit(
      format::w6::GitOidAlg::sha1, to_bytes(signed_commit_raw));
  HFS_CHECK(env.has_value() && env.value().is_signed);

  const Bytes commit_payload = to_bytes("commit-unsigned-payload");
  const auto detached_sshsig = git::review::sign_sshsig_ed25519_v1(
      sec_owner1.seed, sec_owner1.pubkey, "git", commit_payload);
  HFS_CHECK(detached_sshsig.has_value());

  // sec_owner1 is revoked: crypto_signature_valid == true, accepted == false!
  const auto revoked_env_verdict = trust.verify_git_envelope_and_signer_trust(
      env.value(), sec_owner1.principal_id, sec_owner1.key_id, 1ULL, scope,
      commit_payload, detached_sshsig.value(),
      format::w6::HfevSigAlg::ssh_ed25519_sshsig, "git");
  HFS_CHECK(revoked_env_verdict.has_git_signature_envelope &&
            revoked_env_verdict.crypto_signature_valid &&
            revoked_env_verdict.signer_trust ==
                SignerTrustStatus::revoked_key &&
            !revoked_env_verdict.accepted_for_policy);

  // Active sec_owner2: crypto_signature_valid == true, accepted == true!
  const auto active_sshsig = git::review::sign_sshsig_ed25519_v1(
      sec_owner2.seed, sec_owner2.pubkey, "git", commit_payload);
  HFS_CHECK(active_sshsig.has_value());
  const auto active_env_verdict = trust.verify_git_envelope_and_signer_trust(
      env.value(), sec_owner2.principal_id, sec_owner2.key_id, 1ULL, scope,
      commit_payload, active_sshsig.value(),
      format::w6::HfevSigAlg::ssh_ed25519_sshsig, "git");
  HFS_CHECK(active_env_verdict.crypto_signature_valid &&
            active_env_verdict.accepted_for_policy);

  // Protected branch direct push, branch deletion, and non-FF force-push guards
  HfcmCommitDag dag;
  format::w6::CommitRecordV21 c1;
  c1.repository_id = repo_id;
  c1.tree_root = t_trusted;
  c1.author_record = make_digest("a");
  c1.committer_record = make_digest("c");
  c1.message_object = make_digest("m1");
  const Digest256 d_c1 = dag.ingest_commit(c1, false).value();

  format::w6::CommitRecordV21 c_diverged = c1;
  c_diverged.message_object = make_digest("m2-diverged-root");
  const Digest256 d_div = dag.ingest_commit(c_diverged, false).value();

  const format::w6::RefUpdateV2 del_upd{
      to_bytes("refs/heads/main"), format::w6::RefUpdateOp::delete_ref, d_c1,
      1ULL, std::nullopt, make_digest("pol")};
  HFS_CHECK(evaluate_direct_ref_push_policy_v21(b_rule, del_upd, dag).code ==
            PolicyErrc::branch_deletion_prohibited);

  const format::w6::RefUpdateV2 cas_upd{
      to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, d_c1, 1ULL,
      d_div, make_digest("pol")};
  HFS_CHECK(evaluate_direct_ref_push_policy_v21(b_rule, cas_upd, dag).code ==
            PolicyErrc::direct_push_prohibited);

  ProtectedBranchRuleV21 ff_only_rule = b_rule;
  ff_only_rule.allow_direct_push = true;
  ff_only_rule.allow_force_push = false;
  ff_only_rule.require_verified_commit_signature = true;
  HFS_CHECK(evaluate_direct_ref_push_policy_v21(ff_only_rule, cas_upd, dag,
                                                active_env_verdict)
                .code == PolicyErrc::force_push_prohibited);

  format::w6::CommitRecordV21 c_ff = c1;
  c_ff.parents = {d_c1};
  c_ff.message_object = make_digest("m3-ff-child");
  const Digest256 d_ff = dag.ingest_commit(c_ff, true).value();
  const format::w6::RefUpdateV2 ff_upd{
      to_bytes("refs/heads/main"), format::w6::RefUpdateOp::cas, d_c1, 1ULL,
      d_ff, make_digest("pol")};
  HFS_CHECK(evaluate_direct_ref_push_policy_v21(ff_only_rule, ff_upd, dag,
                                                revoked_env_verdict)
                .code == PolicyErrc::unverified_commit_signature);
  HFS_CHECK(evaluate_direct_ref_push_policy_v21(ff_only_rule, ff_upd, dag,
                                                active_env_verdict)
                .code == PolicyErrc::none);

  // Multi-threaded TSan concurrency stress over shared trust store & tree store
  std::vector<std::thread> workers;
  std::atomic<std::size_t> ok_threads{0};
  for (std::uint64_t tid = 0; tid < 6U; ++tid) {
    workers.emplace_back([&, tid]() {
      const auto app_sec2 = sign_mr_approval(
          sec_owner2, scope, repo_id, mr_id, 100ULL + tid, c_base, c_renamed,
          t_renamed, trusted_snap.trusted_policy_hash,
          (tid % 2U == 0U) ? format::w6::HfevSigAlg::ed25519
                           : format::w6::HfevSigAlg::ssh_ed25519_sshsig);
      const auto app_pub = sign_mr_approval(
          public_owner, scope, repo_id, mr_id, 100ULL + tid, c_base, c_renamed,
          t_renamed, trusted_snap.trusted_policy_hash);
      MergeRequestPolicyInputV21 in = mr_ren;
      in.current_mr_revision = 100ULL + tid;
      in.approvals = {app_sec2, app_pub};
      auto res =
          evaluate_merge_request_policy_v21(trusted_snap, in, trees, trust);
      HFS_CHECK(res.has_value() && res.value().allowed);
      ok_threads.fetch_add(1U, std::memory_order_relaxed);
    });
  }
  for (auto& th : workers) th.join();
  HFS_CHECK(ok_threads.load() == 6U);
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      g_verbose = true;
    } else {
      std::cerr << "git_policy_test: unknown flag '" << arg << "'\n";
      return 2;
    }
  }

  test_bytewise_codeowners_golden_vectors_and_syntax_rejections();
  test_g12_g13_revision_invalidation_self_mod_renames_and_revocation();

  if (g_verbose) {
    std::cout << "git_policy_test: all G-12/G-13 CODEOWNERS & approval policy checks passed\n";
  }
  return 0;
}
