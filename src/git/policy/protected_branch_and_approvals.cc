#include <harnessfs/git/policy/protected_branch_and_approvals.hpp>

#include <algorithm>
#include <array>
#include <utility>

namespace harnessfs::git::policy {
namespace {

inline constexpr std::array<Byte, 4> kApprovalMagic{'H', 'F', 'A', 'P'};
inline constexpr std::string_view kTrustedPolicyDomain =
    format::w6::domain_tag("HFS-TRUSTED-POLICY-v2.1");
inline constexpr std::string_view kApprovalSigDomain =
    format::w6::domain_tag("HFS-APPROVAL-SIG-v2.1");

[[nodiscard]] bool validate_approval_claims(
    const ApprovalBindingClaimsV21& c) noexcept {
  return !format::detail::all_zero(c.origin_cluster_uuid) &&
         !format::detail::all_zero(c.repository_id) &&
         !format::detail::all_zero(c.mr_id) && c.mr_revision > 0U &&
         !format::detail::all_zero(c.base_commit) &&
         !format::detail::all_zero(c.head_commit) &&
         !format::detail::all_zero(c.candidate_tree) &&
         !format::detail::all_zero(c.trusted_policy_hash) &&
         !format::detail::all_zero(c.authority_scope) &&
         c.authority_epoch > 0U &&
         !format::detail::all_zero(c.approver_principal_id) &&
         !format::detail::all_zero(c.signer_key_id) &&
         c.signer_key_epoch > 0U && c.issued_unix_s > 0U;
}

void write_approval_claims(format::Writer& w,
                           const ApprovalBindingClaimsV21& c) {
  w.fixed(c.origin_cluster_uuid);
  w.fixed(c.repository_id);
  w.fixed(c.mr_id);
  w.u64(c.mr_revision);
  w.fixed(c.base_commit);
  w.fixed(c.head_commit);
  w.fixed(c.candidate_tree);
  w.fixed(c.trusted_policy_hash);
  w.fixed(c.authority_scope);
  w.u64(c.authority_epoch);
  w.fixed(c.approver_principal_id);
  w.fixed(c.signer_key_id);
  w.u64(c.signer_key_epoch);
  w.u64(c.issued_unix_s);
}

[[nodiscard]] bool read_approval_claims(format::detail::Reader& r,
                                        ApprovalBindingClaimsV21& c) noexcept {
  return r.fixed(c.origin_cluster_uuid) && r.fixed(c.repository_id) &&
         r.fixed(c.mr_id) && r.u64(c.mr_revision) && r.fixed(c.base_commit) &&
         r.fixed(c.head_commit) && r.fixed(c.candidate_tree) &&
         r.fixed(c.trusted_policy_hash) && r.fixed(c.authority_scope) &&
         r.u64(c.authority_epoch) && r.fixed(c.approver_principal_id) &&
         r.fixed(c.signer_key_id) && r.u64(c.signer_key_epoch) &&
         r.u64(c.issued_unix_s);
}

[[nodiscard]] bool verify_detached_sig_raw(
    const Ed25519PublicKey& pubkey, std::span<const Byte> message,
    std::span<const Byte> sig_bytes, format::w6::HfevSigAlg sig_alg,
    std::string_view sshsig_ns) {
  if (sig_alg == format::w6::HfevSigAlg::ed25519) {
    if (sig_bytes.size() != 64U) return false;
    std::array<Byte, 64> sig64{};
    std::copy_n(sig_bytes.begin(), 64U, sig64.begin());
    if (format::detail::all_zero(sig64)) return false;
    return platform::crypto::ed25519_verify(pubkey, message, sig64);
  }
  if (sig_alg == format::w6::HfevSigAlg::ssh_ed25519_sshsig) {
    return review::verify_sshsig_ed25519_v1(sig_bytes, pubkey, sshsig_ns,
                                            message)
               .code == review::ReviewErrc::none;
  }
  return false;
}

}  // namespace

PolicyResult<TrustedPolicySnapshotV21> build_trusted_policy_snapshot_v21(
    std::span<const Byte> target_ref_name,
    const Digest256& trusted_target_commit_id,
    const Digest256& trusted_target_tree_id,
    const ProtectedBranchRuleV21& branch_rule,
    const FrozenGroupMembershipSnapshot& group_snapshot,
    const tree::HfdtTreeStore& tree_store, const PolicyBlobReader& read_blob) {
  if (!format::w6::is_valid_git_ref_name(target_ref_name) ||
      format::detail::all_zero(trusted_target_commit_id) ||
      format::detail::all_zero(trusted_target_tree_id)) {
    return PolicyResult<TrustedPolicySnapshotV21>::failure(
        PolicyErrc::invalid_argument,
        "invalid target_ref_name or zero trusted target commit/tree");
  }

  auto co = load_trusted_target_codeowners(tree_store, trusted_target_tree_id,
                                           read_blob);
  if (!co) {
    return PolicyResult<TrustedPolicySnapshotV21>::failure(
        co.error().code, co.error().detail, co.error().line_number);
  }

  TrustedPolicySnapshotV21 snap;
  snap.target_ref_name.assign(target_ref_name.begin(), target_ref_name.end());
  snap.trusted_target_commit_id = trusted_target_commit_id;
  snap.trusted_target_tree_id = trusted_target_tree_id;
  snap.branch_rule = branch_rule;
  snap.codeowners = std::move(co.value());
  snap.group_snapshot = group_snapshot;

  platform::crypto::Blake3Hasher h;
  h.update(kTrustedPolicyDomain);
  h.update_le16(static_cast<std::uint16_t>(snap.target_ref_name.size()));
  h.update(snap.target_ref_name);
  h.update(snap.trusted_target_commit_id);
  h.update(snap.trusted_target_tree_id);
  h.update_le16(static_cast<std::uint16_t>(branch_rule.branch_pattern.size()));
  h.update(branch_rule.branch_pattern);
  const std::array<Byte, 6> flags{
      static_cast<Byte>(branch_rule.allow_direct_push ? 1U : 0U),
      static_cast<Byte>(branch_rule.allow_force_push ? 1U : 0U),
      static_cast<Byte>(branch_rule.allow_branch_deletion ? 1U : 0U),
      static_cast<Byte>(branch_rule.require_codeowners_approval ? 1U : 0U),
      static_cast<Byte>(branch_rule.prevent_author_self_approval ? 1U : 0U),
      static_cast<Byte>(branch_rule.require_verified_commit_signature ? 1U : 0U),
  };
  h.update(flags);
  h.update_le32(branch_rule.min_total_approvals);

  const Byte has_co = snap.codeowners.has_value() ? 1U : 0U;
  h.update(std::span<const Byte>(&has_co, 1U));
  if (snap.codeowners.has_value()) {
    h.update_le16(static_cast<std::uint16_t>(
        snap.codeowners->canonical_source_path.size()));
    h.update(snap.codeowners->canonical_source_path);
    h.update(snap.codeowners->raw_content_digest);
  }
  h.update(snap.group_snapshot.compute_snapshot_digest());
  snap.trusted_policy_hash = h.finalize();

  return PolicyResult<TrustedPolicySnapshotV21>::success(std::move(snap));
}

PolicyError ClusterSecurityTrustStore::register_principal_key(
    const Digest256& principal_id,
    const platform::ports::ScopedKeyDescriptor& descriptor) {
  if (format::detail::all_zero(principal_id) ||
      format::detail::all_zero(descriptor.key_id) ||
      descriptor.key_epoch == 0U ||
      format::detail::all_zero(descriptor.public_key) ||
      format::detail::all_zero(descriptor.scope.cluster_uuid) ||
      format::detail::all_zero(descriptor.scope.authority_scope_id) ||
      !platform::ports::is_valid_key_role(descriptor.role)) {
    return {PolicyErrc::invalid_argument, 0,
            "invalid principal_id or ScopedKeyDescriptor"};
  }
  std::lock_guard<std::mutex> lock(mu_);
  const auto mk = std::make_pair(descriptor.key_id, descriptor.key_epoch);
  const auto it = records_.find(mk);
  if (it != records_.end() &&
      (it->second.principal_id != principal_id ||
       it->second.descriptor != descriptor)) {
    return {PolicyErrc::invalid_argument, 0,
            "conflicting principal/key binding in ClusterSecurityTrustStore"};
  }
  records_[mk] = {principal_id, descriptor,
                  it != records_.end() ? it->second.revoked : false,
                  it != records_.end() ? it->second.revoked_at_unix_s : 0ULL};
  return {};
}

PolicyError ClusterSecurityTrustStore::revoke_key_epoch(
    const Digest256& key_id, std::uint64_t key_epoch,
    std::uint64_t revoked_at_unix_s) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = records_.find(std::make_pair(key_id, key_epoch));
  if (it == records_.end()) {
    return {PolicyErrc::signer_untrusted, 0, "unknown (key_id, key_epoch)"};
  }
  it->second.revoked = true;
  it->second.revoked_at_unix_s = revoked_at_unix_s;
  return {};
}

PolicyError ClusterSecurityTrustStore::revoke_key_all(
    const Digest256& key_id, std::uint64_t revoked_at_unix_s) {
  std::lock_guard<std::mutex> lock(mu_);
  bool found = false;
  for (auto& [mk, rec] : records_) {
    if (mk.first == key_id) {
      rec.revoked = true;
      rec.revoked_at_unix_s = revoked_at_unix_s;
      found = true;
    }
  }
  if (!found) return {PolicyErrc::signer_untrusted, 0, "unknown key_id"};
  return {};
}

std::optional<Ed25519PublicKey> ClusterSecurityTrustStore::lookup_raw_public_key(
    const Digest256& key_id, std::uint64_t key_epoch) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = records_.find(std::make_pair(key_id, key_epoch));
  if (it == records_.end()) return std::nullopt;
  return it->second.descriptor.public_key;
}

PolicyResult<platform::ports::ScopedKeyDescriptor>
ClusterSecurityTrustStore::verify_signer_trust(
    const Digest256& expected_principal_id, const Digest256& key_id,
    std::uint64_t key_epoch, const AuthorityScope& expected_scope,
    SignerTrustStatus* out_status,
    platform::ports::KeyRole required_role) const {
  auto set_st = [&](SignerTrustStatus s) {
    if (out_status != nullptr) *out_status = s;
  };
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = records_.find(std::make_pair(key_id, key_epoch));
  if (it == records_.end()) {
    set_st(SignerTrustStatus::unknown_key);
    return PolicyResult<platform::ports::ScopedKeyDescriptor>::failure(
        PolicyErrc::signer_untrusted, "signer key not registered");
  }
  const auto& rec = it->second;
  if (rec.revoked) {
    set_st(SignerTrustStatus::revoked_key);
    return PolicyResult<platform::ports::ScopedKeyDescriptor>::failure(
        PolicyErrc::signer_revoked, "signer key revoked in cf_cluster_security");
  }
  if (rec.descriptor.role != required_role) {
    set_st(SignerTrustStatus::wrong_key_role);
    return PolicyResult<platform::ports::ScopedKeyDescriptor>::failure(
        PolicyErrc::signer_role_violation,
        "signer KeyRole violates isolation contract");
  }
  if (rec.descriptor.scope.cluster_uuid != expected_scope.cluster_uuid ||
      rec.descriptor.scope.authority_scope_id !=
          expected_scope.authority_scope_id) {
    set_st(SignerTrustStatus::scope_mismatch);
    return PolicyResult<platform::ports::ScopedKeyDescriptor>::failure(
        PolicyErrc::authority_scope_mismatch, "signer AuthorityScope mismatch");
  }
  if (!format::detail::all_zero(expected_principal_id) &&
      rec.principal_id != expected_principal_id) {
    set_st(SignerTrustStatus::principal_mismatch);
    return PolicyResult<platform::ports::ScopedKeyDescriptor>::failure(
        PolicyErrc::signer_untrusted,
        "signer key bound to different principal_id");
  }
  set_st(SignerTrustStatus::trusted);
  return PolicyResult<platform::ports::ScopedKeyDescriptor>::success(
      rec.descriptor);
}

GitEnvelopeTrustVerdict
ClusterSecurityTrustStore::verify_git_envelope_and_signer_trust(
    const oid::PreservedGitEnvelope& envelope,
    const Digest256& claimed_principal_id, const Digest256& signer_key_id,
    std::uint64_t signer_key_epoch, const AuthorityScope& expected_scope,
    std::span<const Byte> signed_payload,
    std::span<const Byte> detached_ed25519_or_sshsig,
    format::w6::HfevSigAlg sig_alg, std::string_view sshsig_ns) const {
  GitEnvelopeTrustVerdict verdict;
  verdict.has_git_signature_envelope = envelope.is_signed;
  verdict.flavor = envelope.signature_flavor;

  std::optional<Ed25519PublicKey> known_pubkey;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it =
        records_.find(std::make_pair(signer_key_id, signer_key_epoch));
    if (it != records_.end()) {
      known_pubkey = it->second.descriptor.public_key;
    }
  }
  if (known_pubkey.has_value() && envelope.is_signed) {
    verdict.crypto_signature_valid =
        verify_detached_sig_raw(*known_pubkey, signed_payload,
                                detached_ed25519_or_sshsig, sig_alg, sshsig_ns);
  }
  (void)verify_signer_trust(claimed_principal_id, signer_key_id,
                            signer_key_epoch, expected_scope,
                            &verdict.signer_trust,
                            platform::ports::KeyRole::developer_ci);
  verdict.accepted_for_policy =
      verdict.has_git_signature_envelope && verdict.crypto_signature_valid &&
      (verdict.signer_trust == SignerTrustStatus::trusted);
  return verdict;
}

PolicyResult<Digest256> compute_approval_signing_digest_v21(
    const ApprovalBindingClaimsV21& claims, format::w6::HfevSigAlg sig_alg) {
  const auto alg_raw = static_cast<std::uint8_t>(sig_alg);
  if ((alg_raw != 1U && alg_raw != 2U) || !validate_approval_claims(claims)) {
    return PolicyResult<Digest256>::failure(
        PolicyErrc::invalid_argument,
        "invalid ApprovalBindingClaimsV21 or sig_alg");
  }
  format::Writer w(296U);
  write_approval_claims(w, claims);

  platform::crypto::Blake3Hasher h;
  h.update(kApprovalSigDomain);
  h.update(std::span<const Byte>(&alg_raw, 1U));
  h.update(w.bytes());
  return PolicyResult<Digest256>::success(h.finalize());
}

PolicyResult<SignedApprovalAttestationV21> sign_approval_attestation_v21(
    const ApprovalBindingClaimsV21& claims, format::w6::HfevSigAlg sig_alg,
    std::span<const Byte, 32> ed25519_seed, const Ed25519PublicKey& public_key,
    bool pem_armor_sshsig) {
  const auto kp = platform::crypto::ed25519_from_seed(ed25519_seed);
  if (!kp || kp.value().public_key != public_key) {
    return PolicyResult<SignedApprovalAttestationV21>::failure(
        PolicyErrc::invalid_argument, "seed does not match public_key");
  }
  const auto digest = compute_approval_signing_digest_v21(claims, sig_alg);
  if (!digest) {
    return PolicyResult<SignedApprovalAttestationV21>::failure(
        digest.error().code, digest.error().detail);
  }

  SignedApprovalAttestationV21 out;
  out.claims = claims;
  out.sig_alg = sig_alg;
  if (sig_alg == format::w6::HfevSigAlg::ed25519) {
    const auto sig = platform::crypto::ed25519_sign(
        ed25519_seed, std::span<const Byte>(digest.value()));
    if (!sig) {
      return PolicyResult<SignedApprovalAttestationV21>::failure(
          PolicyErrc::signature_invalid, "Ed25519 approval sign failed");
    }
    out.signature.assign(sig.value().begin(), sig.value().end());
    return PolicyResult<SignedApprovalAttestationV21>::success(std::move(out));
  }
  auto sshsig = review::sign_sshsig_ed25519_v1(
      ed25519_seed, public_key, kApprovalSshSigNamespace,
      std::span<const Byte>(digest.value()), pem_armor_sshsig);
  if (!sshsig) {
    return PolicyResult<SignedApprovalAttestationV21>::failure(
        PolicyErrc::signature_invalid, sshsig.error().detail);
  }
  out.signature = std::move(sshsig.value());
  return PolicyResult<SignedApprovalAttestationV21>::success(std::move(out));
}

PolicyError verify_approval_attestation_crypto_v21(
    const SignedApprovalAttestationV21& attestation,
    const Ed25519PublicKey& public_key) {
  const auto digest = compute_approval_signing_digest_v21(
      attestation.claims, attestation.sig_alg);
  if (!digest) return digest.error();
  if (!verify_detached_sig_raw(public_key, std::span<const Byte>(digest.value()),
                               attestation.signature, attestation.sig_alg,
                               kApprovalSshSigNamespace)) {
    return {PolicyErrc::signature_invalid, 0,
            "approval attestation cryptographic signature invalid"};
  }
  return {};
}

PolicyResult<Bytes> encode_signed_approval_v21(
    const SignedApprovalAttestationV21& attestation) {
  const auto alg_raw = static_cast<std::uint8_t>(attestation.sig_alg);
  if (!validate_approval_claims(attestation.claims) ||
      (alg_raw != 1U && alg_raw != 2U) || attestation.signature.empty() ||
      attestation.signature.size() > format::w6::kMaxHfevSignatureBytes ||
      (attestation.sig_alg == format::w6::HfevSigAlg::ed25519 &&
       attestation.signature.size() != 64U)) {
    return PolicyResult<Bytes>::failure(
        PolicyErrc::format_invalid, "invalid SignedApprovalAttestationV21");
  }
  format::Writer w(304U + attestation.signature.size());
  write_approval_claims(w, attestation.claims);
  w.u8(alg_raw);
  w.var16(attestation.signature);
  return PolicyResult<Bytes>::success(format::detail::encode_frame(
      kApprovalMagic, format::w6::kForgeV21Version, w.bytes()));
}

PolicyResult<SignedApprovalAttestationV21> decode_signed_approval_v21(
    std::span<const Byte> bytes) {
  auto frame = format::detail::decode_frame(bytes, kApprovalMagic, {2, 1, 1},
                                            16U * 1024U);
  if (!frame) {
    return PolicyResult<SignedApprovalAttestationV21>::failure(
        PolicyErrc::format_invalid, "bad HFAP approval frame");
  }
  format::detail::Reader r(frame.value().payload);
  SignedApprovalAttestationV21 out;
  Byte alg_raw = 0;
  if (!read_approval_claims(r, out.claims) || !r.u8(alg_raw) ||
      !r.var16(out.signature, format::w6::kMaxHfevSignatureBytes) ||
      r.remaining() != 0U || (alg_raw != 1U && alg_raw != 2U)) {
    return PolicyResult<SignedApprovalAttestationV21>::failure(
        PolicyErrc::format_invalid, "malformed HFAP approval payload");
  }
  out.sig_alg = static_cast<format::w6::HfevSigAlg>(alg_raw);
  if (!encode_signed_approval_v21(out)) {
    return PolicyResult<SignedApprovalAttestationV21>::failure(
        PolicyErrc::format_invalid, "invalid HFAP approval fields");
  }
  return PolicyResult<SignedApprovalAttestationV21>::success(std::move(out));
}

PolicyResult<MergePolicyDecisionV21> evaluate_merge_request_policy_v21(
    const TrustedPolicySnapshotV21& trusted_target_policy,
    const MergeRequestPolicyInputV21& mr_input,
    const tree::HfdtTreeStore& tree_store,
    const ClusterSecurityTrustStore& trust_store,
    const platform::ports::w6::Wave6CapabilityAuthPort* auth_port) {
  if (format::detail::all_zero(trusted_target_policy.trusted_policy_hash) ||
      format::detail::all_zero(mr_input.repository_id) ||
      format::detail::all_zero(mr_input.mr_id) ||
      mr_input.current_mr_revision == 0U ||
      format::detail::all_zero(mr_input.base_commit) ||
      format::detail::all_zero(mr_input.head_commit) ||
      format::detail::all_zero(mr_input.candidate_tree)) {
    return PolicyResult<MergePolicyDecisionV21>::failure(
        PolicyErrc::invalid_argument, "invalid MergeRequestPolicyInputV21");
  }

  const auto& rule = trusted_target_policy.branch_rule;
  MergePolicyDecisionV21 decision;

  if (rule.require_verified_commit_signature &&
      (!mr_input.head_commit_signature_verdict.has_value() ||
       !mr_input.head_commit_signature_verdict->accepted_for_policy)) {
    decision.allowed = false;
    decision.code = PolicyErrc::unverified_commit_signature;
    return PolicyResult<MergePolicyDecisionV21>::success(std::move(decision));
  }

  // Compute all touched paths between TRUSTED target tree and candidate tree,
  // explicitly including BOTH old_path AND new_path on renames (G-12 / G-13)!
  const auto diff_res = tree_store.diff_trees(
      trusted_target_policy.trusted_target_tree_id, mr_input.candidate_tree);
  if (!diff_res) {
    return PolicyResult<MergePolicyDecisionV21>::failure(
        PolicyErrc::format_invalid, "diff_trees failed for MR evaluation");
  }
  std::set<Bytes> touched_paths;
  for (const auto& ch : diff_res.value().changes) {
    touched_paths.insert(ch.path);
  }
  for (const auto& ren : mr_input.explicit_renames) {
    if (!format::w6::is_valid_hfcm_scope_path(ren.old_path) ||
        !format::w6::is_valid_hfcm_scope_path(ren.new_path)) {
      return PolicyResult<MergePolicyDecisionV21>::failure(
          PolicyErrc::invalid_repo_path,
          "invalid explicit rename old_path or new_path");
    }
    touched_paths.insert(ren.old_path);
    touched_paths.insert(ren.new_path);
  }

  for (const auto& p : touched_paths) {
    if (is_canonical_codeowners_location(p)) {
      decision.modifies_codeowners = true;
    }
  }
  decision.evaluated_path_count = touched_paths.size();

  // Evaluate every revision-bound signed approval attestation.
  for (const auto& att : mr_input.approvals) {
    const auto& c = att.claims;
    SignerTrustStatus trust_st = SignerTrustStatus::unknown_key;
    auto key_res = trust_store.verify_signer_trust(
        c.approver_principal_id, c.signer_key_id, c.signer_key_epoch,
        mr_input.expected_scope, &trust_st,
        platform::ports::KeyRole::developer_ci);

    if (!key_res) {
      bool sig_ok = false;
      if (const auto raw_pk = trust_store.lookup_raw_public_key(
              c.signer_key_id, c.signer_key_epoch);
          raw_pk.has_value()) {
        sig_ok = (verify_approval_attestation_crypto_v21(att, *raw_pk).code ==
                  PolicyErrc::none);
      }
      ApprovalRejectionReason rsn = ApprovalRejectionReason::signer_untrusted;
      if (trust_st == SignerTrustStatus::revoked_key) {
        rsn = ApprovalRejectionReason::signer_revoked;
      } else if (trust_st == SignerTrustStatus::wrong_key_role) {
        rsn = ApprovalRejectionReason::signer_wrong_role;
      } else if (trust_st == SignerTrustStatus::scope_mismatch) {
        rsn = ApprovalRejectionReason::scope_or_cluster_mismatch;
      }
      decision.rejected_approvals.push_back(
          {c.signer_key_id, c.approver_principal_id, c.mr_revision, sig_ok,
           rsn});
      continue;
    }

    if (const auto sig_err = verify_approval_attestation_crypto_v21(
            att, key_res.value().public_key);
        sig_err.code != PolicyErrc::none) {
      decision.rejected_approvals.push_back(
          {c.signer_key_id, c.approver_principal_id, c.mr_revision, false,
           ApprovalRejectionReason::crypto_signature_invalid});
      continue;
    }

    if (auth_port != nullptr) {
      if (const auto kr = auth_port->verify_key_role_isolation(
              c.signer_key_id, platform::ports::KeyRole::developer_ci,
              mr_input.expected_scope);
          !kr) {
        const auto rsn =
            kr.error().code == platform::ports::PortErrc::revoked_key
                ? ApprovalRejectionReason::signer_revoked
                : ApprovalRejectionReason::signer_wrong_role;
        decision.rejected_approvals.push_back(
            {c.signer_key_id, c.approver_principal_id, c.mr_revision, true,
             rsn});
        continue;
      }
    }

    auto reject_valid_sig = [&](ApprovalRejectionReason rsn) {
      decision.rejected_approvals.push_back(
          {c.signer_key_id, c.approver_principal_id, c.mr_revision, true, rsn});
    };

    if (c.origin_cluster_uuid != mr_input.expected_scope.cluster_uuid ||
        c.authority_scope != mr_input.expected_scope.authority_scope_id ||
        c.authority_epoch != mr_input.expected_scope.authority_epoch) {
      reject_valid_sig(ApprovalRejectionReason::scope_or_cluster_mismatch);
      continue;
    }
    if (c.repository_id != mr_input.repository_id ||
        c.mr_id != mr_input.mr_id) {
      reject_valid_sig(ApprovalRejectionReason::repository_or_mr_mismatch);
      continue;
    }
    if (c.mr_revision != mr_input.current_mr_revision) {
      reject_valid_sig(ApprovalRejectionReason::stale_mr_revision);
      continue;
    }
    if (c.base_commit != mr_input.base_commit ||
        c.head_commit != mr_input.head_commit) {
      reject_valid_sig(ApprovalRejectionReason::base_or_head_commit_mismatch);
      continue;
    }
    if (c.candidate_tree != mr_input.candidate_tree) {
      reject_valid_sig(ApprovalRejectionReason::candidate_tree_mismatch);
      continue;
    }
    if (c.trusted_policy_hash != trusted_target_policy.trusted_policy_hash) {
      reject_valid_sig(ApprovalRejectionReason::stale_trusted_policy_hash);
      continue;
    }
    if (rule.prevent_author_self_approval &&
        !format::detail::all_zero(mr_input.mr_author_principal_id) &&
        c.approver_principal_id == mr_input.mr_author_principal_id) {
      reject_valid_sig(ApprovalRejectionReason::author_self_approval);
      continue;
    }
    if (!decision.accepted_approvers.insert(c.approver_principal_id).second) {
      reject_valid_sig(ApprovalRejectionReason::duplicate_approver);
      continue;
    }
  }

  // Evaluate CODEOWNERS requirements strictly against TRUSTED target policy
  // (never proposed MR CODEOWNERS!), defeating self-modifying CODEOWNERS MRs.
  if (rule.require_codeowners_approval &&
      trusted_target_policy.codeowners.has_value()) {
    for (const auto& path : touched_paths) {
      const auto path_eval = evaluate_codeowners_for_path(
          *trusted_target_policy.codeowners,
          trusted_target_policy.group_snapshot, path);
      if (!path_eval) {
        return PolicyResult<MergePolicyDecisionV21>::failure(
            path_eval.error().code, path_eval.error().detail);
      }
      for (const auto& req : path_eval.value().active_requirements) {
        if (req.optional_section || req.required_approvals == 0U) continue;
        std::uint32_t sat = 0U;
        for (const auto& approver : decision.accepted_approvers) {
          if (req.eligible_principals.find(approver) !=
              req.eligible_principals.end()) {
            ++sat;
          }
        }
        if (sat < req.required_approvals) {
          decision.unsatisfied_paths.push_back(
              {path, req.section_name, req.required_approvals, sat});
        }
      }
    }
  }

  if (!decision.unsatisfied_paths.empty()) {
    decision.allowed = false;
    decision.code = PolicyErrc::codeowners_unsatisfied;
    return PolicyResult<MergePolicyDecisionV21>::success(std::move(decision));
  }
  if (decision.accepted_approvers.size() < rule.min_total_approvals) {
    decision.allowed = false;
    decision.code = PolicyErrc::insufficient_approvals;
    return PolicyResult<MergePolicyDecisionV21>::success(std::move(decision));
  }

  decision.allowed = true;
  decision.code = PolicyErrc::none;
  return PolicyResult<MergePolicyDecisionV21>::success(std::move(decision));
}

PolicyError evaluate_direct_ref_push_policy_v21(
    const ProtectedBranchRuleV21& rule, const format::w6::RefUpdateV2& update,
    const tree::HfcmCommitDag& commit_dag,
    std::optional<GitEnvelopeTrustVerdict> tip_signature_verdict) {
  if (update.op == format::w6::RefUpdateOp::delete_ref) {
    if (!rule.allow_branch_deletion) {
      return {PolicyErrc::branch_deletion_prohibited, 0,
              "protected branch disallows ref deletion"};
    }
    return {};
  }
  if (!rule.allow_direct_push) {
    return {PolicyErrc::direct_push_prohibited, 0,
            "protected branch requires Merge Request promotion"};
  }
  if (update.op == format::w6::RefUpdateOp::cas && !rule.allow_force_push) {
    if (!update.expected_old_commit.has_value() ||
        !update.new_commit.has_value()) {
      return {PolicyErrc::invalid_argument, 0, "missing CAS commit IDs"};
    }
    const auto anc =
        commit_dag.is_ancestor(*update.expected_old_commit, *update.new_commit);
    if (!anc || !anc.value()) {
      return {PolicyErrc::force_push_prohibited, 0,
              "non-fast-forward force-push prohibited on protected branch"};
    }
  }
  if (rule.require_verified_commit_signature &&
      (!tip_signature_verdict.has_value() ||
       !tip_signature_verdict->accepted_for_policy)) {
    return {PolicyErrc::unverified_commit_signature, 0,
            "protected branch requires verified trusted commit signature"};
  }
  return {};
}

}  // namespace harnessfs::git::policy
