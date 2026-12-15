#pragma once

#include <harnessfs/namespace/core/core.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/overlay_dir.hpp>
#include <harnessfs/namespace/core/ver003_hooks.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::namespace_core {

enum class HfsPreflightStatus : std::uint8_t { pending = 0, clean = 1, conflict_blocked = 2 };

struct HfsConflictEntry {
  platform::ports::InodeId parent_ino{}; std::string name{};
  friend bool operator==(const HfsConflictEntry&, const HfsConflictEntry&) = default;
};

struct HfsPreflightReport {
  HfsPreflightStatus status{HfsPreflightStatus::pending};
  std::vector<HfsConflictEntry> conflicts{};
};

struct NamespaceSuperState {
  platform::ports::ClusterId cluster_uuid{};
  std::uint64_t next_canonical_ino{2}; std::uint64_t next_inode_gen{2};
  std::uint32_t next_overlay_slot{1}; std::uint64_t next_pin_id{1};
  std::uint64_t last_applied_index{0}; std::uint64_t last_applied_term{1};
  platform::ports::Digest256 state_digest{};
  std::uint64_t supported_feature_mask{format::kCommunityV2FullMask};
  std::uint64_t committed_feature_mask{format::kBaseV11Feature};
  HfsPreflightStatus hfs_preflight_status{HfsPreflightStatus::pending};
};

struct TopologyRenameOutcome { InodeHandle inode{}; std::optional<InodeHandle> replaced{}; bool replaced_reclaimed{false}; };
struct TopologyUnlinkOutcome { InodeHandle inode{}; bool reclaimed{false}; };
struct TopologyOpenPinOutcome { std::uint64_t pin_id{}; InodeHandle inode{}; };

class UnifiedMetadataStateMachine final : public platform::ports::MetadataStateMachinePort {
 public:
  [[nodiscard]] static platform::ports::Result<std::shared_ptr<UnifiedMetadataStateMachine>> open(
      std::shared_ptr<KvEngine9Cf> kv, platform::ports::AuthorityScope scope = {},
      std::uint64_t initial_committed_features = format::kCommunityV2FullMask);

  [[nodiscard]] static platform::ports::Result<std::shared_ptr<UnifiedMetadataStateMachine>> open_path(
      const std::filesystem::path& dir, platform::ports::AuthorityScope scope = {},
      KvEngineOptions options = {}, std::uint64_t initial_committed_features = format::kCommunityV2FullMask);

  ~UnifiedMetadataStateMachine() override = default;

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

  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> get_inode_manifest(platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::ManifestBlockLookup> read_manifest_block(
      const platform::ports::Digest256& block_id, std::uint64_t expected_gen) const override;
  [[nodiscard]] platform::ports::Result<std::vector<platform::ports::LiveObjectRef>> list_live_extents(
      platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Result<bool> is_object_referenced(
      const platform::ports::Digest256& object_id, std::uint64_t data_generation) const override;
  [[nodiscard]] platform::ports::Result<std::vector<platform::ports::LiveObjectRef>> diff_manifest_roots(
      const platform::ports::Digest256& base_root, const platform::ports::Digest256& target_root) const override;

  void register_command_handler(std::uint16_t opcode, CommandHandlerFn handler);
  void set_lifecycle_observer(NamespaceLifecycleObserver* observer);
  void set_snapshot_resolver(OverlaySnapshotResolver* resolver);
  void set_file_write_recall_hook(FileWriteRecallHook* hook);
  [[nodiscard]] FileWriteRecallHook* file_write_recall_hook() const noexcept;
  void set_manifest_reader_delegate(platform::ports::ManifestReader* delegate);

  [[nodiscard]] platform::ports::Status set_term(std::uint64_t term);
  [[nodiscard]] platform::ports::Result<platform::ports::InodeId> lookup_at_sequence(
      platform::ports::InodeId parent, std::string_view name, std::uint64_t seq) const;
  [[nodiscard]] platform::ports::Result<InodeRecordV2> getattr_at_sequence(
      platform::ports::InodeId ino, std::uint64_t seq) const;

  [[nodiscard]] platform::ports::Result<HfsPreflightReport> scan_hfs_upgrade_conflicts() const;
  [[nodiscard]] platform::ports::Result<HfsPreflightReport> activate_version_control_feature(std::uint64_t seq);

  [[nodiscard]] platform::ports::Result<InodeRecordV2> create_node(
      platform::ports::InodeId parent_ino, std::string_view name, InodeKindV2 kind,
      std::uint32_t mode, std::uint32_t uid, std::uint32_t gid, std::uint64_t seq, bool sync = false);
  [[nodiscard]] platform::ports::Result<InodeRecordV2> link_node(
      platform::ports::InodeId target_ino, platform::ports::InodeId parent_ino,
      std::string_view name, std::uint64_t seq, bool sync = false);
  [[nodiscard]] platform::ports::Result<TopologyUnlinkOutcome> unlink_node(
      platform::ports::InodeId parent_ino, std::string_view name, std::optional<InodeHandle> expected,
      std::uint64_t seq, bool sync = false);
  [[nodiscard]] platform::ports::Result<TopologyRenameOutcome> renameat2_nodes(
      platform::ports::InodeId old_parent, std::string_view old_name, platform::ports::InodeId new_parent,
      std::string_view new_name, std::uint32_t flags, std::optional<InodeHandle> expected_source,
      std::uint64_t seq, bool sync = false);
  [[nodiscard]] platform::ports::Result<TopologyOpenPinOutcome> open_pin(
      const platform::ports::Uuid& session_id, platform::ports::InodeId ino, std::uint64_t seq, bool sync = false);
  [[nodiscard]] platform::ports::Result<TopologyUnlinkOutcome> close_pin(
      std::uint64_t pin_id, std::optional<InodeHandle> expected_ino, std::uint64_t seq, bool sync = false);
  [[nodiscard]] platform::ports::Result<InodeRecordV2> read_inode(platform::ports::InodeId ino) const;
  [[nodiscard]] platform::ports::Result<std::vector<OverlayDirEntry>> readdir(platform::ports::InodeId dir_ino) const;
  [[nodiscard]] platform::ports::Result<std::uint64_t> open_pin_count(platform::ports::InodeId ino) const;
  [[nodiscard]] platform::ports::Result<bool> is_descendant_or_self(
      platform::ports::InodeId candidate_descendant, platform::ports::InodeId ancestor) const;
  [[nodiscard]] platform::ports::Status validate_topology() const;
  [[nodiscard]] platform::ports::Status put_manifest_block(const platform::ports::ManifestBlockLookup& block);

  [[nodiscard]] platform::ports::Result<OverlayDescriptorV21> create_overlay(
      platform::ports::InodeId lower_root_ino, std::uint64_t base_snapshot_id, std::uint64_t base_snapshot_seq,
      OverlayResolverKind resolver_kind, std::uint64_t lower_identity_count,
      const platform::ports::Digest256& identity_index_root, std::uint64_t seq);
  [[nodiscard]] platform::ports::Status retire_overlay(std::uint32_t slot_id, std::uint64_t grace_seq);
  [[nodiscard]] platform::ports::Result<OverlayDescriptorV21> reuse_overlay_slot(
      std::uint32_t slot_id, platform::ports::InodeId new_lower_root_ino, std::uint64_t base_snapshot_id,
      std::uint64_t base_snapshot_seq, OverlayResolverKind resolver_kind, std::uint64_t lower_identity_count,
      const platform::ports::Digest256& identity_index_root, std::uint64_t current_seq);
  [[nodiscard]] platform::ports::Result<OverlayOpenResult> open_overlay_entry(
      const platform::ports::Uuid& session_id, platform::ports::InodeId exposed_ino,
      bool historical_or_unlink_sensitive, std::uint64_t seq);
  [[nodiscard]] platform::ports::Result<OverlayCopyUpEntry> copy_up_overlay_entry(
      platform::ports::InodeId exposed_ino, std::uint64_t seq);
  [[nodiscard]] platform::ports::Result<OverlayCopyUpEntry> hardlink_overlay_entry(
      platform::ports::InodeId target_exposed_ino, platform::ports::InodeId new_parent_exposed_ino,
      std::string_view new_name, std::uint64_t seq);
  [[nodiscard]] platform::ports::Status rename_overlay_lower_dir(
      platform::ports::InodeId old_parent_exposed_ino, std::string_view old_name,
      platform::ports::InodeId new_parent_exposed_ino, std::string_view new_name, std::uint64_t seq);
  [[nodiscard]] platform::ports::Status verify_overlay_handle(
      platform::ports::InodeId exposed_ino, std::uint64_t handle_generation) const;

  [[nodiscard]] NamespaceSuperState super_state() const;
  [[nodiscard]] const std::shared_ptr<KvEngine9Cf>& kv_engine() const noexcept { return kv_; }
  [[nodiscard]] const OverlayDirManager& overlay_manager() const noexcept { return overlay_; }

  [[nodiscard]] static KvBytes encode_inode(const InodeRecordV2& rec);
  [[nodiscard]] static platform::ports::Result<InodeRecordV2> decode_inode(std::span<const std::byte> data);
  [[nodiscard]] static KvBytes inode_key(platform::ports::InodeId ino);
  [[nodiscard]] static KvBytes parent_backlink_key(platform::ports::InodeId ino);
  [[nodiscard]] static KvBytes dentry_key(platform::ports::InodeId parent, std::string_view name);
  [[nodiscard]] static KvBytes dentry_history_key(platform::ports::InodeId parent, std::uint64_t seq, std::string_view name);

 private:
  UnifiedMetadataStateMachine(std::shared_ptr<KvEngine9Cf> kv, platform::ports::AuthorityScope scope, NamespaceSuperState super);
  platform::ports::Result<InodeRecordV2> load_inode_locked(platform::ports::InodeId ino) const;
  platform::ports::Result<bool> is_descendant_or_self_locked(platform::ports::InodeId candidate, platform::ports::InodeId ancestor) const;
  platform::ports::Status persist_super_locked(const NamespaceSuperState& next, KvWriteBatch& batch) const;
  void collect_extents_locked(const platform::ports::Digest256& root_id, std::vector<platform::ports::LiveObjectRef>& out,
                              std::vector<platform::ports::Digest256>& visited) const;

  std::shared_ptr<KvEngine9Cf> kv_;
  platform::ports::AuthorityScope scope_{};
  NamespaceSuperState super_{};
  OverlayDirManager overlay_{};
  std::unique_ptr<OverlaySnapshotResolver> default_resolver_;
  OverlaySnapshotResolver* resolver_{nullptr};
  NamespaceLifecycleObserver* lifecycle_observer_{nullptr};
  FileWriteRecallHook* recall_hook_{nullptr};
  platform::ports::ManifestReader* manifest_delegate_{nullptr};
  std::map<std::uint16_t, CommandHandlerFn> custom_handlers_{};
  mutable std::shared_mutex mu_{};
};

}  // namespace harnessfs::namespace_core
