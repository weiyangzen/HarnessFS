#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/checks/ci_receipts_and_leases.hpp>
#include <harnessfs/git/merge/merkle_tree_merge.hpp>
#include <harnessfs/git/policy/protected_branch_and_approvals.hpp>
#include <harnessfs/git/publication/publication_coordinator.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::git::train {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = format::Digest256;
using AuthorityScope = platform::ports::AuthorityScope;

inline constexpr Byte kMergeTrainPrefix0x46 = 0x46U;

enum class TrainErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  invalid_window_size = 2,
  format_invalid = 3,
  train_not_found = 4,
  queue_full = 5,
  duplicate_mr_in_train = 6,
  target_ref_missing = 7,
  policy_rejected = 8,
  ci_receipt_rejected = 9,
  publication_failed = 10,
};

struct TrainError {
  TrainErrc code{TrainErrc::none};
  std::string detail{};

  friend bool operator==(const TrainError&, const TrainError&) = default;
};

template <class T>
class TrainResult {
 public:
  static TrainResult success(T value) {
    TrainResult r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static TrainResult failure(TrainErrc code, std::string detail = {}) {
    TrainResult r;
    r.error_ = {code, std::move(detail)};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const TrainError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  TrainError error_{};
};

// W=1 default serialized mode; W=4..16 opt-in speculative mode.
[[nodiscard]] constexpr bool is_valid_train_window_w(
    std::uint32_t w) noexcept {
  return w == 1U || (w >= 4U && w <= 16U);
}

struct MergeTrainConfigV21 {
  std::uint32_t window_size_w{1};
  std::uint32_t max_queue_depth{64};
  std::uint64_t attempt_deadline_s{600};
  std::uint32_t max_ci_retries{2};
  std::uint64_t base_retry_backoff_s{15};
  std::uint32_t max_speculative_rebuilds_per_entry{8};

  friend constexpr bool operator==(const MergeTrainConfigV21&,
                                   const MergeTrainConfigV21&) = default;
};

enum class TrainCiStatus : std::uint8_t {
  pending_build = 1,
  waiting_backoff = 2,
  running_lease = 3,
  passed = 4,
  paused_rebuild_budget = 5,
};

enum class TrainEvictionReason : std::uint8_t {
  none = 0,
  merge_conflict = 1,
  ci_check_failed = 2,
  hung_runner_deadline_exceeded = 3,
  policy_or_approval_unsatisfied = 4,
  operator_cancelled = 5,
};

struct MergeTrainEntryV21 {
  Uuid mr_id{};
  std::uint64_t mr_revision{1};
  Digest256 mr_author_principal_id{};
  Digest256 mr_base_commit_id{};
  Digest256 mr_head_commit_id{};
  Digest256 mr_candidate_tree_id{};
  std::vector<policy::SignedApprovalAttestationV21> approvals{};

  std::optional<Digest256> speculative_parent_commit_id{};
  std::optional<Digest256> speculative_commit_id{};
  std::optional<Digest256> speculative_tree_id{};
  std::uint64_t built_train_generation{0};

  TrainCiStatus ci_status{TrainCiStatus::pending_build};
  std::optional<Uuid> active_lease_id{};
  std::uint64_t lease_deadline_unix_s{0};
  std::uint32_t ci_attempts_used{0};
  std::uint64_t next_dispatch_unix_s{0};
  std::uint32_t speculative_rebuilds_used{0};

  friend bool operator==(const MergeTrainEntryV21&,
                         const MergeTrainEntryV21&) = default;
};

struct EvictedTrainEntryReport {
  Uuid mr_id{};
  TrainEvictionReason reason{TrainEvictionReason::none};
  std::optional<merge::ConflictMergeRequestRecordV21> conflict_mr{};
};

struct PromotedTrainEntryReport {
  Uuid mr_id{};
  Digest256 promoted_commit_id{};
  std::uint64_t new_ref_generation{0};
  std::uint64_t committed_raft_index{0};
};

struct DurableMergeTrainStateV21 {
  Uuid train_id{};
  Uuid repository_id{};
  Bytes target_ref_name{};
  MergeTrainConfigV21 config{};
  std::uint64_t train_generation{1};
  Digest256 pinned_target_commit_id{};
  std::uint64_t pinned_target_ref_gen{0};
  Digest256 pipeline_definition_digest{};
  Digest256 runner_principal_id{};
  std::vector<MergeTrainEntryV21> queue{};

  friend bool operator==(const DurableMergeTrainStateV21&,
                         const DurableMergeTrainStateV21&) = default;
};

[[nodiscard]] Bytes make_cf_merge_train_key_0x46(
    const Uuid& repository_id, std::span<const Byte> target_ref_name);
[[nodiscard]] TrainResult<Bytes> encode_merge_train_state_v21(
    const DurableMergeTrainStateV21& state);
[[nodiscard]] TrainResult<DurableMergeTrainStateV21>
decode_merge_train_state_v21(std::span<const Byte> bytes);

struct TrainEnqueueRequestV21 {
  Uuid repository_id{};
  Bytes target_ref_name{};
  Uuid mr_id{};
  std::uint64_t mr_revision{1};
  Digest256 mr_author_principal_id{};
  Digest256 mr_base_commit_id{};
  Digest256 mr_head_commit_id{};
  Digest256 mr_candidate_tree_id{};
  std::vector<policy::SignedApprovalAttestationV21> approvals{};
};

struct TrainPublicationCredentials {
  Digest256 principal_id{};
  std::uint64_t session_incarnation{1};
  Uuid client_uuid{};
  Bytes capability_token{};
  Digest256 expected_policy_root{};
  Digest256 expected_security_root{};
};

struct TrainStepReportV21 {
  std::uint64_t train_generation{1};
  std::size_t active_queue_depth{0};
  std::vector<checks::RunnerLeaseV21> issued_leases{};
  std::vector<PromotedTrainEntryReport> promotions{};
  std::vector<EvictedTrainEntryReport> evictions{};
  format::w6::ApplyKvDeltaV22 kv_delta_0x46{};
};

// Durable serialized (W=1) and speculative (W=4..16) protected-branch Merge
// Train coordinator with cascade invalidation and anti-starvation eviction.
class MergeTrainCoordinatorV21 {
 public:
  MergeTrainCoordinatorV21(
      const AuthorityScope& scope, tree::HfdtTreeStore& tree_store,
      tree::HfcmCommitDag& commit_dag, merge::MergeBlobStorePort& blob_store,
      const policy::ClusterSecurityTrustStore& trust_store,
      const policy::PolicyBlobReader& policy_blob_reader,
      checks::HfgpD4ArtifactPinTracker& d4_pins,
      checks::ScopedCiCheckCoordinator& ci_coordinator,
      publication::RepositoryTxnStateMachine& state_machine,
      publication::PublicationCoordinatorV2& publication_coordinator) noexcept;

  [[nodiscard]] TrainError register_branch_train(
      const Uuid& train_id, const Uuid& repository_id,
      std::span<const Byte> target_ref_name,
      const MergeTrainConfigV21& config,
      const policy::ProtectedBranchRuleV21& branch_rule,
      const policy::FrozenGroupMembershipSnapshot& group_snapshot,
      const Digest256& pipeline_definition_digest,
      const Digest256& runner_principal_id);

  [[nodiscard]] TrainResult<TrainStepReportV21> enqueue_merge_request(
      const TrainEnqueueRequestV21& req,
      const TrainPublicationCredentials& creds, std::uint64_t now_unix_s);

  [[nodiscard]] TrainResult<TrainStepReportV21> submit_ci_check_receipt(
      const Uuid& repository_id, std::span<const Byte> target_ref_name,
      const checks::ScopedCiCheckReceiptV21& receipt,
      const std::optional<checks::CiArtifactManifestV21>& artifact_manifest,
      const TrainPublicationCredentials& creds, std::uint64_t now_unix_s);

  [[nodiscard]] TrainResult<TrainStepReportV21> tick_deadlines_and_advance(
      const Uuid& repository_id, std::span<const Byte> target_ref_name,
      const TrainPublicationCredentials& creds, std::uint64_t now_unix_s);

  [[nodiscard]] std::optional<DurableMergeTrainStateV21> get_train_state(
      const Uuid& repository_id, std::span<const Byte> target_ref_name) const;

  [[nodiscard]] std::map<Bytes, Bytes> snapshot_0x46_kv() const;
  [[nodiscard]] TrainError recover_from_0x46_kv(
      const std::map<Bytes, Bytes>& cf_version_refs_kv);

 private:
  struct BranchContext {
    DurableMergeTrainStateV21 state{};
    policy::ProtectedBranchRuleV21 branch_rule{};
    policy::FrozenGroupMembershipSnapshot group_snapshot{};
    std::uint64_t next_synthetic_id_{1};
  };

  [[nodiscard]] TrainResult<policy::TrustedPolicySnapshotV21>
  load_current_trusted_policy(const BranchContext& ctx) const;

  [[nodiscard]] TrainError drive_window_and_promote_locked(
      BranchContext& ctx, const TrainPublicationCredentials& creds,
      std::uint64_t now_unix_s, TrainStepReportV21& report);

  void invalidate_from_index_locked(BranchContext& ctx, std::size_t start_idx,
                                    bool bump_generation);

  AuthorityScope scope_{};
  tree::HfdtTreeStore& tree_store_;
  tree::HfcmCommitDag& commit_dag_;
  merge::MergeBlobStorePort& blob_store_;
  const policy::ClusterSecurityTrustStore& trust_store_;
  policy::PolicyBlobReader policy_blob_reader_;
  checks::HfgpD4ArtifactPinTracker& d4_pins_;
  checks::ScopedCiCheckCoordinator& ci_coordinator_;
  publication::RepositoryTxnStateMachine& state_machine_;
  publication::PublicationCoordinatorV2& publication_coordinator_;

  mutable std::mutex mu_;
  std::uint64_t pub_request_seq_{1};
  std::map<std::pair<Uuid, Bytes>, BranchContext> trains_;
  std::map<Bytes, Bytes> cf_kv_0x46_;
};

}  // namespace harnessfs::git::train
