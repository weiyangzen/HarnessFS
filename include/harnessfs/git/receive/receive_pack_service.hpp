#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/ingest/pack_limits.hpp>
#include <harnessfs/git/ingest/pack_quarantine.hpp>
#include <harnessfs/git/oid/git_projection.hpp>
#include <harnessfs/git/oid/object_binding.hpp>
#include <harnessfs/git/policy/codeowners_engine.hpp>
#include <harnessfs/git/policy/protected_branch_and_approvals.hpp>
#include <harnessfs/git/publication/idempotency_and_refs.hpp>
#include <harnessfs/git/publication/publication_coordinator.hpp>
#include <harnessfs/git/receive/ref_validation.hpp>
#include <harnessfs/platform/crypto/hmac.hpp>
#include <harnessfs/platform/crypto/secret_buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::receive {

using Uuid = format::Uuid;
using Digest256 = format::Digest256;
using AuthorityScope = platform::ports::AuthorityScope;

enum class ReceivePackErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  malformed_pkt_stream = 2,
  unauthorized_principal = 3,
  invalid_push_option = 4,
  invalid_or_expired_adv_nonce = 5,
  stale_policy_root_in_nonce = 6,
  aba_generation_mismatch = 7,
  pack_quarantine_rejected = 8,
  all_refs_rejected = 9,
  atomic_batch_aborted = 10,
  publication_txn_failed = 11,
  sink_write_failed = 12,
};

struct PerRefPushStatus {
  std::string ref_name{};
  format::w6::GitOidV21 old_oid{};
  format::w6::GitOidV21 new_oid{};
  bool accepted{false};
  bool forced_update{false};
  std::uint64_t new_ref_generation{0};
  std::string rejection_reason{};
};

struct ReceivePackOutcome {
  ReceivePackErrc code{ReceivePackErrc::none};
  bool unpack_ok{false};
  std::string unpack_message{"ok"};
  bool atomic_requested{false};
  bool report_status_v2{false};
  bool sideband_64k{false};
  std::uint64_t committed_raft_index{0};
  std::vector<std::string> push_options{};
  std::vector<PerRefPushStatus> ref_statuses{};
  Bytes wire_response{};
};

struct ReceiveAdvertisementBundle {
  Bytes wire_advertisement{};
  std::string signed_adv_nonce{};
  Digest256 policy_root{};
  std::map<std::string, std::uint64_t> advertised_ref_generations{};
};

struct ReceivePackContext {
  Uuid repository_id{};
  AuthorityScope authority_scope{};
  Digest256 principal_id{};
  std::uint64_t session_incarnation{1};
  Uuid client_uuid{};
  std::uint64_t next_request_sequence{1};
  Bytes capability_token{};
  std::uint64_t now_unix_s{1700000000ULL};
  format::w6::GitOidAlg oid_alg{format::w6::GitOidAlg::sha1};
  Digest256 expected_policy_root{};
  Digest256 expected_security_root{};
  platform::ports::StorageShardTarget default_shard_target{};

  // Optional verified commit signature verdicts & MR approvals attached by caller/policy context
  std::map<std::string, policy::GitEnvelopeTrustVerdict>
      commit_signature_verdicts_by_oid_hex{};
  std::vector<policy::SignedApprovalAttestationV21> attached_approvals{};
};

// Manages per-repository protected branch rules, per-ref push ACLs, group
// memberships for trusted-target CODEOWNERS, and HMAC-SHA256 advertisement nonces.
class ReceivePolicyRegistry {
 public:
  explicit ReceivePolicyRegistry(std::array<Byte, 32> nonce_hmac_key = {});

  void set_protected_branch_rule(const Uuid& repository_id,
                                 const policy::ProtectedBranchRuleV21& rule);

  void set_group_membership_snapshot(
      const Uuid& repository_id,
      const policy::FrozenGroupMembershipSnapshot& snapshot);

  void restrict_ref_push_to_principals(
      const Uuid& repository_id,
      std::string_view ref_prefix,
      std::span<const Digest256> allowed_principals);

  [[nodiscard]] bool is_principal_allowed_for_ref(
      const Uuid& repository_id,
      std::string_view ref_name,
      const Digest256& principal_id) const;

  [[nodiscard]] std::optional<policy::ProtectedBranchRuleV21>
  match_protected_rule(const Uuid& repository_id,
                       std::string_view ref_name) const;

  [[nodiscard]] policy::FrozenGroupMembershipSnapshot group_snapshot(
      const Uuid& repository_id) const;

  [[nodiscard]] std::string mint_advertisement_nonce(
      const Uuid& repository_id,
      const AuthorityScope& scope,
      const Digest256& policy_root,
      std::uint64_t issued_at_s,
      std::uint64_t ttl_s,
      const std::map<std::string, std::uint64_t>& ref_generations) const;

  [[nodiscard]] ReceivePackErrc verify_advertisement_nonce(
      std::string_view token,
      const Uuid& expected_repository_id,
      const AuthorityScope& expected_scope,
      const Digest256& current_policy_root,
      std::uint64_t now_s,
      std::map<std::string, std::uint64_t>& out_expected_generations) const;

 private:
  std::array<Byte, 32> hmac_key_{};
  mutable std::mutex mu_;
  std::map<Uuid, std::vector<policy::ProtectedBranchRuleV21>> branch_rules_;
  std::map<Uuid, policy::FrozenGroupMembershipSnapshot> groups_;
  std::map<Uuid, std::map<std::string, std::vector<Digest256>>> ref_push_acls_;
};

class ReceivePackService {
 public:
  ReceivePackService(
      ingest::QuarantineAdmissionTracker& quarantine_tracker,
      ingest::QuarantinedRepositoryCasStore& cas_store,
      publication::RepositoryTxnStateMachine& state_machine,
      publication::PublicationCoordinatorV2& publication_coordinator,
      const ReceivePolicyRegistry& policy_registry,
      const policy::ClusterSecurityTrustStore* trust_store = nullptr) noexcept;

  [[nodiscard]] ReceiveAdvertisementBundle advertise_refs(
      const ReceivePackContext& ctx, std::uint64_t nonce_ttl_s = 300ULL) const;

  [[nodiscard]] ReceivePackOutcome handle_receive_pack(
      const ReceivePackContext& ctx, std::span<const Byte> request_wire);

 private:
  ingest::QuarantineAdmissionTracker& quarantine_tracker_;
  ingest::QuarantinedRepositoryCasStore& cas_store_;
  publication::RepositoryTxnStateMachine& state_machine_;
  publication::PublicationCoordinatorV2& publication_coordinator_;
  const ReceivePolicyRegistry& policy_registry_;
  const policy::ClusterSecurityTrustStore* trust_store_{nullptr};
};

struct DecodedReceiveStatusReport {
  std::string unpack_line{};
  std::vector<PerRefPushStatus> ref_results{};
};

[[nodiscard]] std::optional<DecodedReceiveStatusReport>
decode_receive_pack_status_response(std::span<const Byte> wire_response,
                                    bool sideband_64k,
                                    bool report_status_v2);

}  // namespace harnessfs::git::receive
