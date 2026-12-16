#pragma once

#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/platform/ports/w6/ports_w6.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::namespace_core::w6 {

// Reserved Wave-6 binary projection tags in `cf_version_refs` (0x40..0x48).
inline constexpr std::uint8_t kW6TagRepoCatalogAndPolicy = 0x40;
inline constexpr std::uint8_t kW6TagRepoRefProjection = 0x41;
inline constexpr std::uint8_t kW6TagCommitAndObjectStore = 0x42;
inline constexpr std::uint8_t kW6TagCollabEventStream = 0x43;
inline constexpr std::uint8_t kW6TagMergeRequestProjection = 0x44;
inline constexpr std::uint8_t kW6TagReviewAndApproval = 0x45;
inline constexpr std::uint8_t kW6TagMergeTrainAndCi = 0x46;
inline constexpr std::uint8_t kW6TagWorkspaceAndOutbox = 0x47;
inline constexpr std::uint8_t kW6TagTopologyAndIdempotency = 0x48;

inline constexpr std::uint8_t kW6SubRepoDescriptor = 0x01;
inline constexpr std::uint8_t kW6SubScopePolicyDigest = 0x02;
inline constexpr std::uint8_t kW6SubProtectedRefRule = 0x03;

inline constexpr std::uint8_t kW6SubHfcmCommit = 0x01;
inline constexpr std::uint8_t kW6SubHfdtNode = 0x02;
inline constexpr std::uint8_t kW6SubBlobBinding = 0x03;
inline constexpr std::uint8_t kW6SubGitOidBinding = 0x04;
inline constexpr std::uint8_t kW6SubPendingPubClosure = 0x05;
inline constexpr std::uint8_t kW6SubSubtreeRebaseWitness = 0x06;

inline constexpr std::uint8_t kW6SubReviewThread = 0x01;
inline constexpr std::uint8_t kW6SubApprovalGrant = 0x02;

inline constexpr std::uint8_t kW6SubMergeTrainSlot = 0x01;
inline constexpr std::uint8_t kW6SubCiCheckResult = 0x02;
inline constexpr std::uint8_t kW6SubCiArtifactRoot = 0x03;
inline constexpr std::uint8_t kW6SubCiRunnerLease = 0x04;

inline constexpr std::uint8_t kW6SubWorkspaceByUuid = 0x01;
inline constexpr std::uint8_t kW6SubWorkspaceBySlot = 0x02;
inline constexpr std::uint8_t kW6SubWebhookOutbox = 0x03;

inline constexpr std::uint8_t kW6SubTxnIdempotency5Key = 0x01;
inline constexpr std::uint8_t kW6SubTxnIdempotencyFloor = 0x02;
inline constexpr std::uint8_t kW6SubTxnIdempotencySeqIdx = 0x03;
inline constexpr std::uint8_t kW6SubProductGeometryHfpr = 0x04;
inline constexpr std::uint8_t kW6SubProductLocatorHfpx = 0x05;
inline constexpr std::uint8_t kW6SubTransitionPlanHfpt = 0x06;
inline constexpr std::uint8_t kW6SubCellRangeOwner = 0x07;
inline constexpr std::uint8_t kW6SubAuthoritySuperState = 0x08;
inline constexpr std::uint8_t kW6SubLogicalObjectTombstone = 0x09;
inline constexpr std::uint8_t kW6SubPhysicalLayoutRetire = 0x0A;

inline constexpr std::string_view kW6PinDeltaDomain = format::w6::domain_tag("HFS-PIN-DELTA-v2.2");
inline constexpr std::string_view kW6QuotaDeltaDomain = format::w6::domain_tag("HFS-QUOTA-DELTA-v2.2");

struct W6AuthoritySuperStateV22 {
  platform::ports::Uuid cluster_uuid{};
  platform::ports::CellUuid owner_cell_uuid{};
  platform::ports::Digest256 authority_scope_id{};
  std::uint64_t authority_epoch{1};
  std::uint64_t supported_feature_mask{format::w6::kFullV22Mask};
  std::uint64_t committed_feature_mask{format::w6::kForgeDagMask};
  std::uint64_t activation_epoch{0};
  format::w6::Wave6ActivationState activation_state{format::w6::Wave6ActivationState::activation_committed};
  bool pending_v20_erases_drained{true};
  std::uint64_t last_applied_index{0}, last_applied_term{1};
  std::uint64_t idempotency_retention_floor_index{0}, active_snapshot_floor_index{0};
  platform::ports::Digest256 w6_state_digest{};
  friend bool operator==(const W6AuthoritySuperStateV22&, const W6AuthoritySuperStateV22&) = default;
};

struct W6RepositoryRecordV22 {
  platform::ports::Uuid repository_id{};
  platform::ports::Digest256 authority_scope{};
  platform::ports::CellUuid owner_cell_uuid{};
  std::string default_ref{"refs/heads/main"};
  platform::ports::Digest256 policy_root{}, security_root{};
  std::uint64_t quota_limit_bytes{0}, created_seq{0};
  friend bool operator==(const W6RepositoryRecordV22&, const W6RepositoryRecordV22&) = default;
};

struct W6RefProjectionRecordV22 {
  bool present{false};
  platform::ports::Digest256 commit_id{}, tree_root{};
  std::uint64_t ref_generation{0};
  platform::ports::Digest256 policy_root{};
  std::uint64_t updated_seq{0};
  bool protected_no_delete{false};
  friend bool operator==(const W6RefProjectionRecordV22&, const W6RefProjectionRecordV22&) = default;
};

struct W6BlobBindingV22 {
  platform::ports::Digest256 blob_cid{};
  std::uint64_t logical_bytes{0};
  platform::ports::Digest256 hfmb_manifest_root{};
  std::uint64_t object_generation{1};
  friend bool operator==(const W6BlobBindingV22&, const W6BlobBindingV22&) = default;
};

struct W6SubtreeRebaseWitnessV22 {
  platform::ports::Digest256 commit_id{}, expected_current_root{};
  std::string scope_path{};
  platform::ports::Digest256 expected_base_subtree{}, replacement_subtree{};
  platform::ports::Digest256 rebased_tree_root{}, expected_scope_policy_digest{};
  friend bool operator==(const W6SubtreeRebaseWitnessV22&, const W6SubtreeRebaseWitnessV22&) = default;
};

struct W6WorkspacePinRecordV22 {
  platform::ports::Uuid repository_id{}, workspace_uuid{};
  std::uint32_t overlay_slot_id{0};
  std::uint64_t slot_generation{1};
  platform::ports::Digest256 base_commit_id{}, base_tree_id{};
  std::uint64_t pinned_seq{0};
  bool active{true};
  friend bool operator==(const W6WorkspacePinRecordV22&, const W6WorkspacePinRecordV22&) = default;
};

enum class W6PinDeltaOp : std::uint8_t {
  pin_workspace_root = 1, unpin_workspace_root = 2, stage_pending_closure = 3, clear_pending_closure = 4,
};

struct W6PinDeltaEntryV22 {
  W6PinDeltaOp op{W6PinDeltaOp::pin_workspace_root};
  W6WorkspacePinRecordV22 workspace{};
  platform::ports::Digest256 closure_root{};
  std::vector<platform::ports::Digest256> closure_objects{};
  friend bool operator==(const W6PinDeltaEntryV22&, const W6PinDeltaEntryV22&) = default;
};

struct W6QuotaDeltaEntryV22 {
  platform::ports::Uuid repository_id{};
  std::int64_t repo_dedup_raw_delta_bytes{0}, artifact_dedup_raw_delta_bytes{0}, logical_delta_bytes{0};
  std::vector<platform::ports::Digest256> added_unique_objects{};
  friend bool operator==(const W6QuotaDeltaEntryV22&, const W6QuotaDeltaEntryV22&) = default;
};

struct W6MergeRequestProjectionV22 {
  platform::ports::Uuid repository_id{}, mr_id{};
  std::string src_ref{}, dst_ref{};
  platform::ports::Digest256 head_commit{}, head_tree{}, title_digest{};
  std::uint64_t revision{1};
  bool open{true};
  std::uint32_t valid_approvals{0};
  std::uint64_t updated_seq{0};
  friend bool operator==(const W6MergeRequestProjectionV22&, const W6MergeRequestProjectionV22&) = default;
};

struct W6MergeTrainSlotV22 {
  platform::ports::Uuid repository_id{}, train_id{};
  std::uint64_t train_gen{1};
  std::uint8_t state{1};
  platform::ports::Uuid mr_id{};
  platform::ports::Digest256 base_commit{};
  std::optional<platform::ports::Digest256> spec_commit{};
  std::uint64_t updated_seq{0};
  friend bool operator==(const W6MergeTrainSlotV22&, const W6MergeTrainSlotV22&) = default;
};

struct W6CiCheckProjectionV22 {
  platform::ports::Uuid repository_id{}, job_id{};
  std::uint32_t attempt{1};
  platform::ports::Digest256 candidate_commit{}, candidate_tree{}, pipeline_digest{};
  std::uint64_t train_gen{0};
  platform::ports::Uuid lease_id{};
  std::int16_t exit_status{0};
  std::optional<platform::ports::Digest256> artifact_root{};
  std::uint64_t completed_seq{0};
  friend bool operator==(const W6CiCheckProjectionV22&, const W6CiCheckProjectionV22&) = default;
};

struct W6OutboxRecordV22 {
  platform::ports::Uuid repository_id{};
  std::uint64_t outbox_seq{0};
  platform::ports::Digest256 event_id{}, payload_root{};
  bool delivered{false};
  friend bool operator==(const W6OutboxRecordV22&, const W6OutboxRecordV22&) = default;
};

struct W6StoredIdempotencyValueV22 {
  platform::ports::Digest256 request_digest{};
  std::uint64_t committed_index{0}, committed_term{0};
  platform::ports::Digest256 state_digest{};
  platform::ports::Bytes committed_result_bytes{};
  friend bool operator==(const W6StoredIdempotencyValueV22&, const W6StoredIdempotencyValueV22&) = default;
};

struct W6CellNamespaceRangeV22 {
  std::string path_prefix{};
  platform::ports::CellUuid owner_cell_uuid{};
  platform::ports::Digest256 authority_scope_id{};
  std::uint64_t directory_epoch{1};
  friend bool operator==(const W6CellNamespaceRangeV22&, const W6CellNamespaceRangeV22&) = default;
};

[[nodiscard]] KvBytes w6_authority_super_key();
[[nodiscard]] KvBytes w6_repo_descriptor_key(const platform::ports::Uuid& repo_id);
[[nodiscard]] KvBytes w6_scope_policy_key(const platform::ports::Uuid& repo_id, std::string_view scope_path);
[[nodiscard]] KvBytes w6_ref_key(const platform::ports::Uuid& repo_id, std::string_view ref_name);
[[nodiscard]] KvBytes w6_ref_repo_prefix(const platform::ports::Uuid& repo_id);
[[nodiscard]] KvBytes w6_hfcm_commit_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& commit_id);
[[nodiscard]] KvBytes w6_hfdt_node_key(const platform::ports::Digest256& tree_id);
[[nodiscard]] KvBytes w6_blob_binding_key(const platform::ports::Digest256& blob_cid);
[[nodiscard]] KvBytes w6_pending_closure_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& closure_root);
[[nodiscard]] KvBytes w6_subtree_witness_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& commit_id);
[[nodiscard]] KvBytes w6_collab_event_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& stream_id, std::uint64_t stream_sequence);
[[nodiscard]] KvBytes w6_mr_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& mr_id);
[[nodiscard]] KvBytes w6_mr_repo_prefix(const platform::ports::Uuid& repo_id);
[[nodiscard]] KvBytes w6_approval_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& mr_id, const platform::ports::Digest256& approval_event_id);
[[nodiscard]] KvBytes w6_train_slot_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& train_id, std::uint64_t train_gen);
[[nodiscard]] KvBytes w6_ci_check_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& job_id, std::uint32_t attempt);
[[nodiscard]] KvBytes w6_ci_artifact_key(const platform::ports::Uuid& repo_id, const platform::ports::Digest256& artifact_root);
[[nodiscard]] KvBytes w6_workspace_uuid_key(const platform::ports::Uuid& repo_id, const platform::ports::Uuid& workspace_uuid);
[[nodiscard]] KvBytes w6_workspace_slot_key(std::uint32_t overlay_slot_id);
[[nodiscard]] KvBytes w6_outbox_key(const platform::ports::Uuid& repo_id, std::uint64_t outbox_seq, const platform::ports::Digest256& event_id);
[[nodiscard]] KvBytes w6_idempotency_5key(const format::w6::TxnIdempotencyKeyV22& key);
[[nodiscard]] KvBytes w6_idempotency_client_floor_key(const platform::ports::Digest256& authority_scope, std::uint64_t session_incarnation, const platform::ports::Digest256& principal_id, const platform::ports::Uuid& client_uuid);
[[nodiscard]] KvBytes w6_idempotency_seq_index_key(std::uint64_t committed_raft_index, const format::w6::TxnIdempotencyKeyV22& key);
[[nodiscard]] KvBytes w6_product_geometry_key(const platform::ports::Digest256& geometry_id);
[[nodiscard]] KvBytes w6_product_locator_key(const platform::ports::Digest256& object_or_container_id, std::uint64_t object_generation, std::uint64_t stripe_index);
[[nodiscard]] KvBytes w6_transition_plan_key(const platform::ports::Uuid& plan_uuid);
[[nodiscard]] KvBytes w6_cell_range_owner_key(std::string_view path_prefix);
[[nodiscard]] KvBytes w6_logical_tombstone_key(const platform::ports::Digest256& object_id, std::uint64_t generation);
[[nodiscard]] KvBytes w6_physical_layout_retire_key(const platform::ports::CellUuid& cell_uuid, const platform::ports::Digest256& layout_digest, std::uint64_t layout_epoch);

inline constexpr std::uint8_t kW6TagOpenPinTypedDirtyRoot = 0x40;
[[nodiscard]] KvBytes w6_typed_dirty_root_key(std::uint16_t slot_index_0_to_5, std::uint64_t raft_seq, const platform::ports::Digest256& root_digest);
[[nodiscard]] KvBytes w6_typed_dirty_root_slot_prefix(std::uint16_t slot_index_0_to_5);

[[nodiscard]] bool is_valid_w6_bundle_kv_key(std::uint8_t cf_id, std::span<const format::Byte> key) noexcept;
[[nodiscard]] std::optional<std::string> decode_w6_ref_name_from_key(std::span<const std::byte> key);

[[nodiscard]] KvBytes encode_w6_authority_super(const W6AuthoritySuperStateV22& s);
[[nodiscard]] platform::ports::Result<W6AuthoritySuperStateV22> decode_w6_authority_super(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_repo_record(const W6RepositoryRecordV22& r);
[[nodiscard]] platform::ports::Result<W6RepositoryRecordV22> decode_w6_repo_record(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_ref_record(const W6RefProjectionRecordV22& r);
[[nodiscard]] platform::ports::Result<W6RefProjectionRecordV22> decode_w6_ref_record(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_blob_binding(const W6BlobBindingV22& b);
[[nodiscard]] platform::ports::Result<W6BlobBindingV22> decode_w6_blob_binding(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_subtree_witness(const W6SubtreeRebaseWitnessV22& w);
[[nodiscard]] platform::ports::Result<W6SubtreeRebaseWitnessV22> decode_w6_subtree_witness(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_workspace_pin(const W6WorkspacePinRecordV22& w);
[[nodiscard]] platform::ports::Result<W6WorkspacePinRecordV22> decode_w6_workspace_pin(std::span<const std::byte> in);

[[nodiscard]] platform::ports::Bytes encode_w6_pin_delta_batch(std::span<const W6PinDeltaEntryV22> entries);
[[nodiscard]] platform::ports::Result<std::vector<W6PinDeltaEntryV22>> decode_w6_pin_delta_batch(std::span<const format::Byte> in);
[[nodiscard]] platform::ports::Digest256 compute_w6_pin_delta_root(std::span<const format::Byte> pin_delta_bytes) noexcept;

[[nodiscard]] platform::ports::Bytes encode_w6_quota_delta_batch(std::span<const W6QuotaDeltaEntryV22> entries);
[[nodiscard]] platform::ports::Result<std::vector<W6QuotaDeltaEntryV22>> decode_w6_quota_delta_batch(std::span<const format::Byte> in);
[[nodiscard]] platform::ports::Digest256 compute_w6_quota_delta_root(std::span<const format::Byte> quota_delta_bytes) noexcept;

[[nodiscard]] KvBytes encode_w6_mr_projection(const W6MergeRequestProjectionV22& mr);
[[nodiscard]] platform::ports::Result<W6MergeRequestProjectionV22> decode_w6_mr_projection(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_train_slot(const W6MergeTrainSlotV22& slot);
[[nodiscard]] platform::ports::Result<W6MergeTrainSlotV22> decode_w6_train_slot(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_ci_check(const W6CiCheckProjectionV22& chk);
[[nodiscard]] platform::ports::Result<W6CiCheckProjectionV22> decode_w6_ci_check(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_outbox_record(const W6OutboxRecordV22& rec);
[[nodiscard]] platform::ports::Result<W6OutboxRecordV22> decode_w6_outbox_record(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_idempotency_value(const W6StoredIdempotencyValueV22& val);
[[nodiscard]] platform::ports::Result<W6StoredIdempotencyValueV22> decode_w6_idempotency_value(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_product_locator_root(const platform::ports::w6::ProductLocatorCommitRootV22& loc);
[[nodiscard]] platform::ports::Result<platform::ports::w6::ProductLocatorCommitRootV22> decode_w6_product_locator_root(std::span<const std::byte> in);
[[nodiscard]] KvBytes encode_w6_cell_range(const W6CellNamespaceRangeV22& r);
[[nodiscard]] platform::ports::Result<W6CellNamespaceRangeV22> decode_w6_cell_range(std::span<const std::byte> in);
[[nodiscard]] platform::ports::Bytes encode_certified_txn_commit_result(const platform::ports::w6::CertifiedRootTxnCommitResult& res);
[[nodiscard]] platform::ports::Result<platform::ports::w6::CertifiedRootTxnCommitResult> decode_certified_txn_commit_result(std::span<const format::Byte> in);

}  // namespace harnessfs::namespace_core::w6
