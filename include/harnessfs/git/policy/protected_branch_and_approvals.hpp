#pragma once

#include <harnessfs/git/oid/git_projection.hpp>
#include <harnessfs/git/policy/codeowners_engine.hpp>
#include <harnessfs/git/review/sshsig_and_hfev.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/w6/wave6_capability_auth_port.hpp>

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::policy {

using AuthorityScope = platform::ports::AuthorityScope;
using Ed25519PublicKey = platform::crypto::Ed25519PublicKey;

inline constexpr std::string_view kApprovalSshSigNamespace =
    "hfs-approval-v2.1";

struct ProtectedBranchRuleV21 {
  Bytes branch_pattern{};
  bool allow_direct_push{false};
  bool allow_force_push{false};
  bool allow_branch_deletion{false};
  bool require_codeowners_approval{true};
  std::uint32_t min_total_approvals{1};
  bool prevent_author_self_approval{true};
  bool require_verified_commit_signature{false};

  friend bool operator==(const ProtectedBranchRuleV21&,
                         const ProtectedBranchRuleV21&) = default;
};

struct TrustedPolicySnapshotV21 {
  Bytes target_ref_name{};
  Digest256 trusted_target_commit_id{};
  Digest256 trusted_target_tree_id{};
  ProtectedBranchRuleV21 branch_rule{};
  std::optional<CompiledCodeownersFileV21> codeowners{};
  FrozenGroupMembershipSnapshot group_snapshot{};
  Digest256 trusted_policy_hash{};
};

[[nodiscard]] PolicyResult<TrustedPolicySnapshotV21>
build_trusted_policy_snapshot_v21(
    std::span<const Byte> target_ref_name,
    const Digest256& trusted_target_commit_id,
    const Digest256& trusted_target_tree_id,
    const ProtectedBranchRuleV21& branch_rule,
    const FrozenGroupMembershipSnapshot& group_snapshot,
    const tree::HfdtTreeStore& tree_store, const PolicyBlobReader& read_blob);

enum class SignerTrustStatus : std::uint8_t {
  trusted = 1,
  unknown_key = 2,
  revoked_key = 3,
  wrong_key_role = 4,
  scope_mismatch = 5,
  principal_mismatch = 6,
};

struct GitEnvelopeTrustVerdict {
  bool has_git_signature_envelope{false};
  oid::GitSignatureFlavor flavor{oid::GitSignatureFlavor::none};
  bool crypto_signature_valid{false};
  SignerTrustStatus signer_trust{SignerTrustStatus::unknown_key};
  bool accepted_for_policy{false};
};

// Mirrors cf_cluster_security signer trust, KeyRole::developer_ci isolation,
// principal binding, and revocation lists independently of raw signature math.
class ClusterSecurityTrustStore {
 public:
  [[nodiscard]] PolicyError register_principal_key(
      const Digest256& principal_id,
      const platform::ports::ScopedKeyDescriptor& descriptor);

  [[nodiscard]] PolicyError revoke_key_epoch(const Digest256& key_id,
                                             std::uint64_t key_epoch,
                                             std::uint64_t revoked_at_unix_s);
  [[nodiscard]] PolicyError revoke_key_all(const Digest256& key_id,
                                           std::uint64_t revoked_at_unix_s);

  [[nodiscard]] std::optional<Ed25519PublicKey> lookup_raw_public_key(
      const Digest256& key_id, std::uint64_t key_epoch) const;

  [[nodiscard]] PolicyResult<platform::ports::ScopedKeyDescriptor>
  verify_signer_trust(
      const Digest256& expected_principal_id, const Digest256& key_id,
      std::uint64_t key_epoch, const AuthorityScope& expected_scope,
      SignerTrustStatus* out_status = nullptr,
      platform::ports::KeyRole required_role =
          platform::ports::KeyRole::developer_ci) const;

  // Distinguishes Git commit/tag cryptographic signature validity from
  // cf_cluster_security signer trust & revocation status.
  [[nodiscard]] GitEnvelopeTrustVerdict verify_git_envelope_and_signer_trust(
      const oid::PreservedGitEnvelope& envelope,
      const Digest256& claimed_principal_id, const Digest256& signer_key_id,
      std::uint64_t signer_key_epoch, const AuthorityScope& expected_scope,
      std::span<const Byte> signed_payload,
      std::span<const Byte> detached_ed25519_or_sshsig,
      format::w6::HfevSigAlg sig_alg, std::string_view sshsig_ns = "git") const;

 private:
  struct KeyRecord {
    Digest256 principal_id{};
    platform::ports::ScopedKeyDescriptor descriptor{};
    bool revoked{false};
    std::uint64_t revoked_at_unix_s{0};
  };

  mutable std::mutex mu_;
  std::map<std::pair<Digest256, std::uint64_t>, KeyRecord> records_;
};

// Revision-bound signed approval binding:
// (origin_cluster_uuid, repository_id, mr_id, mr_revision, base_commit,
//  head_commit, candidate_tree, trusted_policy_hash, authority_scope,
//  authority_epoch, approver_principal_id, signer_key_id, signer_key_epoch).
struct ApprovalBindingClaimsV21 {
  Uuid origin_cluster_uuid{};
  Uuid repository_id{};
  Uuid mr_id{};
  std::uint64_t mr_revision{0};
  Digest256 base_commit{};
  Digest256 head_commit{};
  Digest256 candidate_tree{};
  Digest256 trusted_policy_hash{};
  Digest256 authority_scope{};
  std::uint64_t authority_epoch{0};
  Digest256 approver_principal_id{};
  Digest256 signer_key_id{};
  std::uint64_t signer_key_epoch{0};
  std::uint64_t issued_unix_s{0};

  friend bool operator==(const ApprovalBindingClaimsV21&,
                         const ApprovalBindingClaimsV21&) = default;
};

struct SignedApprovalAttestationV21 {
  ApprovalBindingClaimsV21 claims{};
  format::w6::HfevSigAlg sig_alg{format::w6::HfevSigAlg::ed25519};
  Bytes signature{};

  friend bool operator==(const SignedApprovalAttestationV21&,
                         const SignedApprovalAttestationV21&) = default;
};

[[nodiscard]] PolicyResult<Digest256> compute_approval_signing_digest_v21(
    const ApprovalBindingClaimsV21& claims, format::w6::HfevSigAlg sig_alg);

[[nodiscard]] PolicyResult<SignedApprovalAttestationV21>
sign_approval_attestation_v21(const ApprovalBindingClaimsV21& claims,
                              format::w6::HfevSigAlg sig_alg,
                              std::span<const Byte, 32> ed25519_seed,
                              const Ed25519PublicKey& public_key,
                              bool pem_armor_sshsig = false);

[[nodiscard]] PolicyError verify_approval_attestation_crypto_v21(
    const SignedApprovalAttestationV21& attestation,
    const Ed25519PublicKey& public_key);

[[nodiscard]] PolicyResult<Bytes> encode_signed_approval_v21(
    const SignedApprovalAttestationV21& attestation);
[[nodiscard]] PolicyResult<SignedApprovalAttestationV21>
decode_signed_approval_v21(std::span<const Byte> bytes);

enum class ApprovalRejectionReason : std::uint8_t {
  none = 0,
  crypto_signature_invalid = 1,
  signer_untrusted = 2,
  signer_revoked = 3,
  signer_wrong_role = 4,
  scope_or_cluster_mismatch = 5,
  repository_or_mr_mismatch = 6,
  stale_mr_revision = 7,
  base_or_head_commit_mismatch = 8,
  candidate_tree_mismatch = 9,
  stale_trusted_policy_hash = 10,
  author_self_approval = 11,
  duplicate_approver = 12,
};

struct RejectedApprovalReport {
  Digest256 signer_key_id{};
  Digest256 approver_principal_id{};
  std::uint64_t attested_revision{0};
  bool crypto_signature_valid{false};
  ApprovalRejectionReason reason{ApprovalRejectionReason::none};
};

struct ExplicitPathRename {
  Bytes old_path{};
  Bytes new_path{};
};

struct MergeRequestPolicyInputV21 {
  AuthorityScope expected_scope{};
  Uuid repository_id{};
  Uuid mr_id{};
  std::uint64_t current_mr_revision{1};
  Digest256 mr_author_principal_id{};
  Digest256 base_commit{};
  Digest256 head_commit{};
  Digest256 candidate_tree{};
  std::vector<ExplicitPathRename> explicit_renames{};
  std::vector<SignedApprovalAttestationV21> approvals{};
  std::optional<GitEnvelopeTrustVerdict> head_commit_signature_verdict{};
};

struct UnsatisfiedPathReport {
  Bytes path{};
  std::string section_name{};
  std::uint32_t required_approvals{0};
  std::uint32_t satisfied_approvals{0};
};

struct MergePolicyDecisionV21 {
  bool allowed{false};
  PolicyErrc code{PolicyErrc::none};
  bool modifies_codeowners{false};
  std::size_t evaluated_path_count{0};
  std::set<Digest256> accepted_approvers{};
  std::vector<RejectedApprovalReport> rejected_approvals{};
  std::vector<UnsatisfiedPathReport> unsatisfied_paths{};
};

[[nodiscard]] PolicyResult<MergePolicyDecisionV21>
evaluate_merge_request_policy_v21(
    const TrustedPolicySnapshotV21& trusted_target_policy,
    const MergeRequestPolicyInputV21& mr_input,
    const tree::HfdtTreeStore& tree_store,
    const ClusterSecurityTrustStore& trust_store,
    const platform::ports::w6::Wave6CapabilityAuthPort* auth_port = nullptr);

[[nodiscard]] PolicyError evaluate_direct_ref_push_policy_v21(
    const ProtectedBranchRuleV21& rule, const format::w6::RefUpdateV2& update,
    const tree::HfcmCommitDag& commit_dag,
    std::optional<GitEnvelopeTrustVerdict> tip_signature_verdict =
        std::nullopt);

}  // namespace harnessfs::git::policy
