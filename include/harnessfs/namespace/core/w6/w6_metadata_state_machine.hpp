#pragma once

#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/core/w6/hfdt_trie_v21.hpp>
#include <harnessfs/namespace/core/w6/w6_projection_codec.hpp>
#include <harnessfs/platform/ports/w6/ports_w6.hpp>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::namespace_core::w6 {

struct W6StateMachineConfig {
  platform::ports::Uuid cluster_uuid{};
  platform::ports::CellUuid owner_cell_uuid{};
  platform::ports::AuthorityScope authority_scope{};
  std::uint64_t supported_feature_mask{format::w6::kFullV22Mask};
  std::uint64_t initial_committed_feature_mask{format::w6::kForgeDagMask};
  bool initial_pending_v20_erases_drained{true};
};

struct W6IngressPrecheckVerdict {
  bool already_committed{false};
  platform::ports::Digest256 request_digest{};
  platform::ports::w6::CertifiedRootTxnCommitResult cached_commit_result{};
};

struct W6PreparedSubtreeRebase {
  format::w6::CommitRecordV21 commit{};
  platform::ports::Digest256 commit_id{};
  W6SubtreeRebaseWitnessV22 witness{};
  std::vector<format::w6::ApplyKvDeltaV22> kv_deltas{};
};

struct W6RepoQuotaUsageV22 {
  platform::ports::Uuid repository_id{};
  std::uint64_t quota_limit_bytes{0}, repo_dedup_raw_bytes{0}, artifact_dedup_raw_bytes{0}, logical_bytes{0};
  [[nodiscard]] constexpr std::uint64_t total_raw_bytes() const noexcept {
    return repo_dedup_raw_bytes + artifact_dedup_raw_bytes;
  }
  friend bool operator==(const W6RepoQuotaUsageV22&, const W6RepoQuotaUsageV22&) = default;
};

using W6CustomCommandHandlerFn = std::function<platform::ports::Result<platform::ports::Bytes>(
    const platform::ports::MetadataApplyRequest& req, KvEngine9Cf& kv, KvWriteBatch& batch, std::uint64_t committed_mask)>;
using W6ExternalTombstoneCheckFn =
    std::function<bool(const platform::ports::Digest256& object_id, std::uint64_t object_generation)>;

class Wave6MetadataStateMachine final : public platform::ports::w6::Wave6MetadataStateMachinePort {
 public:
  [[nodiscard]] static platform::ports::Result<std::shared_ptr<Wave6MetadataStateMachine>> open(
      std::shared_ptr<KvEngine9Cf> kv, W6StateMachineConfig config);
  [[nodiscard]] static platform::ports::Result<std::shared_ptr<Wave6MetadataStateMachine>> open_path(
      const std::filesystem::path& dir, W6StateMachineConfig config, KvEngineOptions options = {});

  ~Wave6MetadataStateMachine() override = default;
  Wave6MetadataStateMachine(const Wave6MetadataStateMachine&) = delete;
  Wave6MetadataStateMachine& operator=(const Wave6MetadataStateMachine&) = delete;

  // PLT-011 MetadataStateMachinePort & ManifestReader overrides:
  [[nodiscard]] platform::ports::Result<platform::ports::MetadataApplyResult> apply_committed(
      const platform::ports::MetadataApplyRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::InodeId> lookup(
      platform::ports::InodeId parent, std::string_view name) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::InodeMetadataView> getattr(
      platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Status record_dirty_root(const platform::ports::DirtyRootEntry& entry) override;
  [[nodiscard]] platform::ports::Result<bool> check_tombstone_safe(
      const platform::ports::Digest256& object_id, std::uint64_t data_generation, std::uint64_t frozen_seq) const override;
  [[nodiscard]] platform::ports::Status register_locator_epoch(std::uint64_t layout_epoch) override;
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> get_inode_manifest(
      platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::ManifestBlockLookup> read_manifest_block(
      const platform::ports::Digest256& block_id, std::uint64_t expected_gen) const override;
  [[nodiscard]] platform::ports::Result<std::vector<platform::ports::LiveObjectRef>> list_live_extents(
      platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Result<bool> is_object_referenced(
      const platform::ports::Digest256& object_id, std::uint64_t data_generation) const override;
  [[nodiscard]] platform::ports::Result<std::vector<platform::ports::LiveObjectRef>> diff_manifest_roots(
      const platform::ports::Digest256& base_root, const platform::ports::Digest256& target_root) const override;

  // PLT-013 Wave6MetadataStateMachinePort overrides:
  [[nodiscard]] platform::ports::Result<platform::ports::w6::TxnIdempotencyRecordV22> lookup_txn_idempotency_step0(
      const format::w6::TxnIdempotencyKeyV22& key) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::MetadataApplyResult> apply_certified_root_txn(
      const platform::ports::AuthorityScope& scope, platform::ports::RaftLogIndex raft_index,
      platform::ports::RaftTerm term, const format::w6::CertifiedRootTxnEntryV22& entry) override;
  [[nodiscard]] platform::ports::Status register_product_geometry(
      const platform::ports::AuthorityScope& scope, const format::w6::ProductRaidGeometryV22& geometry) override;
  [[nodiscard]] platform::ports::Status register_product_locator_root(
      const platform::ports::AuthorityScope& scope,
      const platform::ports::w6::ProductLocatorCommitRootV22& commit_root) override;
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> advance_transition_plan_cas(
      const platform::ports::AuthorityScope& scope,
      const std::optional<platform::ports::Digest256>& expected_previous_plan_digest,
      const format::w6::ProductTransitionPlanV22& next_plan) override;
  [[nodiscard]] platform::ports::Status record_typed_dirty_root(
      std::uint16_t slot_index_0_to_5, const platform::ports::Digest256& root_digest, std::uint64_t raft_seq) override;
  [[nodiscard]] platform::ports::Result<std::uint64_t> resolve_hfdt_occurrence_rank(
      const platform::ports::Digest256& root_tree_id, std::string_view relative_path) const override;

  [[nodiscard]] platform::ports::Result<W6IngressPrecheckVerdict> ingress_precheck_certified_root_txn(
      const platform::ports::AuthorityScope& scope, const format::w6::CertifiedRootTxnEntryV22& entry) const;
  [[nodiscard]] static platform::ports::Result<std::vector<format::w6::ApplyKvDeltaV22>> canonicalize_apply_kv_deltas(
      std::vector<format::w6::ApplyKvDeltaV22> deltas);
  [[nodiscard]] platform::ports::Result<W6PreparedSubtreeRebase> prepare_subtree_rebase_commit(
      const platform::ports::Uuid& repo_id, const platform::ports::Digest256& expected_current_root,
      std::string_view scope_path, const platform::ports::Digest256& expected_base_subtree,
      const platform::ports::Digest256& replacement_subtree,
      std::span<const std::pair<platform::ports::Digest256, format::w6::HfdtNodeV21>> staged_replacement_nodes,
      format::w6::CommitRecordV21 commit_template) const;

  [[nodiscard]] platform::ports::Status create_repository(
      const platform::ports::AuthorityScope& scope, const W6RepositoryRecordV22& repo, std::uint64_t raft_seq);
  [[nodiscard]] platform::ports::Status update_repository_policy(
      const platform::ports::AuthorityScope& scope, const platform::ports::Uuid& repo_id,
      const platform::ports::Digest256& new_policy_root, const platform::ports::Digest256& new_security_root,
      std::uint64_t raft_seq);
  [[nodiscard]] platform::ports::Status set_scope_policy_digest(
      const platform::ports::AuthorityScope& scope, const platform::ports::Uuid& repo_id,
      std::string_view scope_path, const platform::ports::Digest256& policy_digest);
  [[nodiscard]] platform::ports::Status set_ref_delete_protection(
      const platform::ports::Uuid& repo_id, std::string_view ref_name, bool protected_no_delete);
  [[nodiscard]] platform::ports::Status advance_authority_epoch(std::uint64_t new_authority_epoch);
  [[nodiscard]] platform::ports::Result<std::uint64_t> apply_feature_activation_cas(
      const platform::ports::AuthorityScope& scope, const format::w6::Wave6FeatureActivationCasV22& cas,
      std::uint64_t raft_seq);
  void set_pending_v20_erases_drained(bool drained);
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> append_collab_event(
      const platform::ports::AuthorityScope& scope, const format::w6::CollabEventV21& event,
      std::span<const format::Byte> raw_payload_bytes, std::uint64_t raft_seq);
  [[nodiscard]] platform::ports::Status assign_cell_namespace_range(
      const platform::ports::AuthorityScope& scope, const W6CellNamespaceRangeV22& range);

  void set_active_snapshot_floor_index(std::uint64_t snapshot_floor_index);
  [[nodiscard]] platform::ports::Result<std::size_t> prune_idempotency_up_to_floor(std::uint64_t target_floor_index);
  [[nodiscard]] platform::ports::Result<KvBytes> create_snapshot_image() const;
  [[nodiscard]] platform::ports::Status restore_snapshot_image(std::span<const std::byte> image);

  void register_w6_command_handler(std::uint16_t opcode, W6CustomCommandHandlerFn handler);
  void set_external_tombstone_checker(W6ExternalTombstoneCheckFn fn);
  [[nodiscard]] platform::ports::Status record_logical_tombstone(
      const platform::ports::Digest256& object_id, std::uint64_t generation, std::uint64_t tombstone_seq);

  [[nodiscard]] W6AuthoritySuperStateV22 w6_super_state() const;
  [[nodiscard]] const std::shared_ptr<UnifiedMetadataStateMachine>& base_state_machine() const noexcept { return base_sm_; }
  [[nodiscard]] const std::shared_ptr<KvEngine9Cf>& kv_engine() const noexcept { return kv_; }

  [[nodiscard]] platform::ports::Result<W6RepositoryRecordV22> get_repository(const platform::ports::Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<W6RefProjectionRecordV22> get_ref(
      const platform::ports::Uuid& repo_id, std::string_view ref_name) const;
  [[nodiscard]] platform::ports::Result<std::vector<std::pair<std::string, W6RefProjectionRecordV22>>> list_refs(
      const platform::ports::Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<format::w6::CommitRecordV21> get_commit(
      const platform::ports::Uuid& repo_id, const platform::ports::Digest256& commit_id) const;
  [[nodiscard]] platform::ports::Result<std::vector<std::pair<platform::ports::Digest256, format::w6::CommitRecordV21>>>
  list_commits(const platform::ports::Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<format::w6::HfdtNodeV21> get_hfdt_node(const platform::ports::Digest256& tree_id) const;
  [[nodiscard]] platform::ports::Result<HfdtResolvedPathV21> resolve_hfdt_entry(
      const platform::ports::Digest256& root_tree_id, std::string_view relative_path) const;
  [[nodiscard]] platform::ports::Result<W6BlobBindingV22> get_blob_binding(const platform::ports::Digest256& blob_cid) const;
  [[nodiscard]] platform::ports::Result<std::vector<W6MergeRequestProjectionV22>> list_merge_requests(
      const platform::ports::Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<std::vector<W6MergeTrainSlotV22>> list_merge_train_slots(
      const platform::ports::Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<std::vector<W6CiCheckProjectionV22>> list_ci_checks(
      const platform::ports::Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<std::vector<platform::ports::Digest256>> list_ci_artifact_roots(
      const platform::ports::Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<std::vector<W6OutboxRecordV22>> list_pending_outbox(
      const platform::ports::Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<std::vector<W6WorkspacePinRecordV22>> list_active_workspaces(
      std::optional<platform::ports::Uuid> repo_id = std::nullopt) const;
  [[nodiscard]] platform::ports::Result<std::vector<std::pair<platform::ports::Digest256, format::w6::ProductRaidGeometryV22>>>
  list_product_geometries() const;
  [[nodiscard]] platform::ports::Result<std::vector<platform::ports::w6::ProductLocatorCommitRootV22>>
  list_product_locator_roots() const;
  [[nodiscard]] platform::ports::Result<std::vector<std::pair<platform::ports::Digest256, format::w6::ProductTransitionPlanV22>>>
  list_transition_plans() const;
  [[nodiscard]] platform::ports::Result<std::vector<std::pair<std::uint64_t, platform::ports::Digest256>>>
  list_typed_dirty_roots(std::uint16_t slot_index_0_to_5, std::uint64_t after_seq, std::uint64_t up_to_seq) const;
  [[nodiscard]] platform::ports::Result<W6RepoQuotaUsageV22> get_repo_quota_usage(const platform::ports::Uuid& repo_id) const;

  [[nodiscard]] platform::ports::Status stage_hfdt_nodes(
      std::span<const std::pair<platform::ports::Digest256, format::w6::HfdtNodeV21>> nodes);
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> stage_hfcm_commit(
      const format::w6::CommitRecordV21& commit);
  [[nodiscard]] platform::ports::Status stage_blob_binding(const W6BlobBindingV22& binding);

 private:
  Wave6MetadataStateMachine(std::shared_ptr<KvEngine9Cf> kv,
                            std::shared_ptr<UnifiedMetadataStateMachine> base_sm,
                            W6AuthoritySuperStateV22 super);
  [[nodiscard]] platform::ports::Status verify_scope_locked(const platform::ports::AuthorityScope& scope, bool check_epoch = true) const;
  [[nodiscard]] bool is_object_tombstoned_locked(const platform::ports::Digest256& object_id, std::uint64_t generation = 1) const;
  [[nodiscard]] platform::ports::Result<std::optional<W6StoredIdempotencyValueV22>> load_idempotency_locked(
      const format::w6::TxnIdempotencyKeyV22& key) const;
  [[nodiscard]] platform::ports::Result<std::uint64_t> load_client_idempotency_floor_locked(
      const format::w6::TxnIdempotencyKeyV22& key) const;
  void advance_rolling_digest_locked(std::uint16_t tag, std::uint64_t seq, const platform::ports::Digest256& item, KvWriteBatch& batch);

  std::shared_ptr<KvEngine9Cf> kv_;
  std::shared_ptr<UnifiedMetadataStateMachine> base_sm_;
  W6AuthoritySuperStateV22 super_{};
  std::map<std::uint16_t, W6CustomCommandHandlerFn> custom_handlers_{};
  W6ExternalTombstoneCheckFn external_tombstone_fn_{};
  mutable std::shared_mutex mu_{};
};

}  // namespace harnessfs::namespace_core::w6
