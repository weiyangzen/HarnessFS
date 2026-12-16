#pragma once

#include <harnessfs/extensions/retention/dispatcher.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/core/overlay_dir.hpp>
#include <harnessfs/namespace/core/ver003_hooks.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace harnessfs::versioning {

inline constexpr std::size_t kDefaultHotWindowLimit = 16;
inline constexpr std::size_t kMaxOverlayForkBodyBytes = 512;

enum class RetentionMode : std::uint8_t { manual = 0, auto_coalesce = 1, full_auto = 2 };

struct VersionRetentionPolicy {
  platform::ports::Digest256 policy_id{};
  RetentionMode mode{RetentionMode::auto_coalesce};
  std::uint64_t min_interval_ms{0}, max_versions{0}, max_age_seconds{0}, max_retained_bytes{0};
  bool archive_on_unlink{false}, inheritable{true};
  friend bool operator==(const VersionRetentionPolicy&, const VersionRetentionPolicy&) = default;
};

[[nodiscard]] platform::ports::Digest256 compute_retention_policy_id(
    const VersionRetentionPolicy& policy) noexcept;

enum class VersionRefKind : std::uint8_t { tag = 1, branch = 2 };

struct VersionRefInfo {
  platform::ports::InodeId ino{};
  VersionRefKind kind{VersionRefKind::tag};
  std::string name{};
  platform::ports::Digest256 version_id{};
  std::uint64_t updated_seq{}, updated_ns{};
  friend bool operator==(const VersionRefInfo&, const VersionRefInfo&) = default;
};

struct OpenVersionPinInfo {
  std::uint64_t pin_id{};
  platform::ports::Uuid session_id{};
  platform::ports::InodeId ino{};
  platform::ports::Digest256 version_id{};
  std::uint64_t acquired_seq{};
  friend bool operator==(const OpenVersionPinInfo&, const OpenVersionPinInfo&) = default;
};

struct UnlinkArchiveEntry {
  platform::ports::InodeId ino{};
  std::uint64_t inode_gen{};
  namespace_core::InodeKindV2 kind{namespace_core::InodeKindV2::regular};
  std::uint32_t mode{}, uid{}, gid{};
  std::uint64_t size_bytes{};
  platform::ports::Digest256 manifest_root{}, head_version_id{}, history_chain_root{};
  platform::ports::InodeId last_parent{};
  std::uint64_t unlink_seq{};
  std::string name{};
  friend bool operator==(const UnlinkArchiveEntry&, const UnlinkArchiveEntry&) = default;
};

struct CommitVersionCommandV2 {
  platform::ports::InodeId ino{};
  std::uint64_t expected_data_gen{0};
  platform::ports::Digest256 manifest_root{};
  std::uint64_t logical_bytes{};
  platform::ports::Digest256 content_digest{};
  std::uint64_t created_ns{};
  std::uint32_t uid{}, gid{}, mode{0644}, immutable_flags{0};
  bool is_auto_version{false};
};

struct RestoreVersionCommandV2 {
  platform::ports::InodeId target_ino{};
  platform::ports::Digest256 expected_head_vid{}, target_vid{};
  std::uint64_t created_ns{};
};

struct PinVersionCommandV2 {
  platform::ports::InodeId ino{};
  platform::ports::Digest256 version_id{};
};

struct SetVersionRefCommandV2 {
  VersionRefKind kind{VersionRefKind::tag};
  bool checkout{false};
  platform::ports::InodeId ino{};
  platform::ports::Digest256 target_vid{}, expected_old_vid{};
  std::uint64_t created_ns{};
  std::string name{};
};

struct DeleteVersionRefCommandV2 {
  VersionRefKind kind{VersionRefKind::branch};
  bool force_tag_delete{false};
  platform::ports::InodeId ino{};
  platform::ports::Digest256 expected_old_vid{};
  std::string name{};
};

struct SetVersionPolicyCommandV2 {
  platform::ports::InodeId ino{};
  VersionRetentionPolicy policy{};
};

struct PruneVersionsCommandV2 {
  platform::ports::InodeId ino{};
  std::uint64_t current_ns{}, current_seq{}, max_to_prune{0};
};

struct CowForkFileCommandV2 {
  platform::ports::InodeId src_ino{};
  platform::ports::Digest256 src_vid{};
  platform::ports::InodeId dst_ino{};
  std::uint64_t created_ns{};
  bool flush_src{false};
};

struct OverlayForkTreeCommandV2 {
  platform::ports::InodeId lower_root_ino{};
  std::uint64_t base_snapshot_seq{0};
  namespace_core::OverlayResolverKind resolver_kind{
      namespace_core::OverlayResolverKind::native_direct_lt42};
  std::uint64_t lower_identity_count{0};
  platform::ports::Digest256 identity_index_root{};
  std::uint64_t created_ns{};
};

struct OverlayForkTreeResult {
  std::uint32_t slot_id{};
  platform::ports::InodeId overlay_root_ino{};
  std::uint64_t base_snapshot_id{}, base_snapshot_seq{};
  friend bool operator==(const OverlayForkTreeResult&, const OverlayForkTreeResult&) = default;
};

struct OpenVersionPinCommandV2 {
  platform::ports::Uuid session_id{};
  platform::ports::InodeId ino{};
  platform::ports::Digest256 version_id{};
};

struct ReleaseVersionPinCommandV2 {
  platform::ports::Uuid session_id{};
  std::uint64_t pin_id{};
};

class InMemoryColdStorageTarget final : public platform::ports::StorageTargetPort {
 public:
  InMemoryColdStorageTarget() = default;
  ~InMemoryColdStorageTarget() override = default;

  [[nodiscard]] platform::ports::Status stage_shard(const platform::ports::StageShardRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::SealedShardInfo> seal_shard(
      const platform::ports::StageShardRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::ReadShardResult> read_shard(
      const platform::ports::ReadShardRequest& request) const override;
  [[nodiscard]] platform::ports::Status verify_receipt(const format::DurableReceiptV2& receipt) const override;
  [[nodiscard]] platform::ports::Status publish_locator(const platform::ports::LocatorRecord& record) override;
  [[nodiscard]] platform::ports::Result<platform::ports::LocatorRecord> lookup_locator(
      const platform::ports::StorageObjectKey& key) const override;
  [[nodiscard]] platform::ports::Status erase(const platform::ports::EraseProofRequest& request) override;
  [[nodiscard]] platform::ports::Status forget_segment(std::uint64_t segment_id) override;
  [[nodiscard]] std::size_t stored_block_count() const;

 private:
  struct StoredShard {
    format::PersistentHeaderV2 header{};
    platform::ports::Bytes payload{};
    bool sealed{false};
    std::uint64_t segment_id{0};
  };
  mutable std::mutex mutex_;
  std::map<std::array<std::uint8_t, 32>, std::map<std::uint8_t, StoredShard>> shards_;
  std::map<std::array<std::uint8_t, 32>, platform::ports::LocatorRecord> locators_;
  std::uint64_t next_segment_id_{1};
};

struct VersionCatalogConfig {
  platform::ports::Uuid cluster_uuid{};
  std::uint64_t topology_epoch{1}, layout_epoch{1};
  std::uint8_t storage_nodes{2};
  std::size_t hot_window_limit{kDefaultHotWindowLimit};
  std::size_t spill_batch_size{1};
  platform::ports::StorageTargetPort* cold_storage_port{nullptr};
  std::vector<platform::ports::StorageShardTarget> cold_targets{};
  manifest::ManifestStoreV2* manifest_store{nullptr};
  snapshot::SnapshotCatalogV2* snapshot_catalog{nullptr};
  namespace_core::FileWriteRecallHook* recall_hook{nullptr};
};

class VersionCatalog final : public namespace_core::NamespaceLifecycleObserver {
 public:
  explicit VersionCatalog(VersionCatalogConfig config = {});
  ~VersionCatalog() override = default;
  VersionCatalog(const VersionCatalog&) = delete;
  VersionCatalog& operator=(const VersionCatalog&) = delete;

  void register_handlers(namespace_core::UnifiedMetadataStateMachine& sm);
  void set_file_write_recall_hook(namespace_core::FileWriteRecallHook* hook) noexcept {
    recall_hook_ = hook;
  }

  [[nodiscard]] platform::ports::Status on_before_write_or_truncate(
      platform::ports::InodeId ino, std::uint64_t expected_data_gen,
      namespace_core::ScopedKvAccessor& kv, std::uint64_t seq) override;
  [[nodiscard]] platform::ports::Status on_unlink_nlink_zero(
      platform::ports::InodeId ino, platform::ports::InodeId last_parent,
      std::string_view name, std::uint64_t seq, const namespace_core::InodeRecordV2& inode,
      namespace_core::ScopedKvAccessor& kv) override;
  [[nodiscard]] bool can_reclaim_inode(
      platform::ports::InodeId ino, const namespace_core::KvReader& reader) const override;

  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> commit_version(
      const CommitVersionCommandV2& cmd, const platform::ports::Uuid& cluster_uuid,
      namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> restore_version(
      const RestoreVersionCommandV2& cmd, const platform::ports::Uuid& cluster_uuid,
      namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Status pin_version(
      const PinVersionCommandV2& cmd, namespace_core::ScopedKvAccessor& kv);
  [[nodiscard]] platform::ports::Status unpin_version(
      const PinVersionCommandV2& cmd, namespace_core::ScopedKvAccessor& kv);
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> set_version_ref(
      const SetVersionRefCommandV2& cmd, const platform::ports::Uuid& cluster_uuid,
      namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Status delete_version_ref(
      const DeleteVersionRefCommandV2& cmd, namespace_core::ScopedKvAccessor& kv);
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> set_version_policy(
      const SetVersionPolicyCommandV2& cmd, namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Status inherit_parent_policy(
      platform::ports::InodeId child_ino, platform::ports::InodeId parent_ino,
      namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Result<std::uint64_t> prune_versions(
      const PruneVersionsCommandV2& cmd, namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Result<platform::ports::Digest256> cow_fork_file(
      const CowForkFileCommandV2& cmd, const platform::ports::Uuid& cluster_uuid,
      namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Result<OverlayForkTreeResult> overlay_fork_tree(
      const OverlayForkTreeCommandV2& cmd, namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Result<std::uint64_t> open_version_pin(
      const OpenVersionPinCommandV2& cmd, namespace_core::ScopedKvAccessor& kv, std::uint64_t seq);
  [[nodiscard]] platform::ports::Status release_version_pin(
      const ReleaseVersionPinCommandV2& cmd, namespace_core::ScopedKvAccessor& kv);
  [[nodiscard]] platform::ports::Result<std::uint64_t> expire_session_version_pins(
      const platform::ports::Uuid& session_id, namespace_core::ScopedKvAccessor& kv);

  [[nodiscard]] platform::ports::Result<std::optional<format::VersionRecordV2>> get_version(
      const namespace_core::KvReader& reader, platform::ports::InodeId ino,
      const platform::ports::Digest256& version_id) const;
  [[nodiscard]] platform::ports::Result<std::vector<format::VersionRecordV2>> list_hot_versions(
      const namespace_core::KvReader& reader, platform::ports::InodeId ino) const;
  [[nodiscard]] platform::ports::Result<std::vector<format::VersionRecordV2>> list_versions(
      const namespace_core::KvReader& reader, platform::ports::InodeId ino) const;
  [[nodiscard]] platform::ports::Result<std::vector<platform::ports::Digest256>>
  list_cold_history_blocks(const namespace_core::KvReader& reader, platform::ports::InodeId ino) const;
  [[nodiscard]] platform::ports::Result<VersionRefInfo> resolve_ref(
      const namespace_core::KvReader& reader, platform::ports::InodeId ino,
      VersionRefKind kind, std::string_view name) const;
  [[nodiscard]] platform::ports::Result<std::vector<VersionRefInfo>> list_refs(
      const namespace_core::KvReader& reader, platform::ports::InodeId ino) const;
  [[nodiscard]] platform::ports::Result<std::vector<OpenVersionPinInfo>> list_open_version_pins(
      const namespace_core::KvReader& reader,
      std::optional<platform::ports::InodeId> ino = std::nullopt) const;
  [[nodiscard]] platform::ports::Result<std::vector<UnlinkArchiveEntry>> list_archived_unlinks(
      const namespace_core::KvReader& reader, platform::ports::InodeId parent_ino) const;
  [[nodiscard]] platform::ports::Result<std::optional<VersionRetentionPolicy>> get_effective_policy(
      const namespace_core::KvReader& reader, platform::ports::InodeId ino) const;
  [[nodiscard]] platform::ports::Result<bool> is_version_protected(
      const namespace_core::KvReader& reader, platform::ports::InodeId ino,
      const platform::ports::Digest256& version_id) const;

  [[nodiscard]] static platform::ports::Bytes encode_commit_body(const CommitVersionCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<CommitVersionCommandV2> decode_commit_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_restore_body(const RestoreVersionCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<RestoreVersionCommandV2> decode_restore_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_pin_body(const PinVersionCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<PinVersionCommandV2> decode_pin_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_set_ref_body(const SetVersionRefCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<SetVersionRefCommandV2> decode_set_ref_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_delete_ref_body(
      const DeleteVersionRefCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<DeleteVersionRefCommandV2> decode_delete_ref_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_set_policy_body(
      const SetVersionPolicyCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<SetVersionPolicyCommandV2> decode_set_policy_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_prune_body(const PruneVersionsCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<PruneVersionsCommandV2> decode_prune_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_cow_fork_file_body(
      const CowForkFileCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<CowForkFileCommandV2> decode_cow_fork_file_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_overlay_fork_tree_body(
      const OverlayForkTreeCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<OverlayForkTreeCommandV2> decode_overlay_fork_tree_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_open_version_pin_body(
      const OpenVersionPinCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<OpenVersionPinCommandV2> decode_open_version_pin_body(
      std::span<const std::uint8_t> body);
  [[nodiscard]] static platform::ports::Bytes encode_release_version_pin_body(
      const ReleaseVersionPinCommandV2& cmd);
  [[nodiscard]] static platform::ports::Result<ReleaseVersionPinCommandV2>
  decode_release_version_pin_body(std::span<const std::uint8_t> body);
  [[nodiscard]] static OverlayForkTreeResult decode_overlay_fork_tree_result(
      std::span<const std::uint8_t> response);

 private:
  VersionCatalogConfig config_;
  std::unique_ptr<InMemoryColdStorageTarget> owned_cold_storage_;
  platform::ports::StorageTargetPort* cold_storage_{nullptr};
  std::unique_ptr<snapshot::SnapshotCatalogV2> owned_snapshot_catalog_;
  snapshot::SnapshotCatalogV2* snapshot_catalog_{nullptr};
  namespace_core::UnifiedMetadataStateMachine* sm_{nullptr};
  namespace_core::FileWriteRecallHook* recall_hook_{nullptr};
  namespace_core::OverlaySnapshotResolver* snapshot_resolver_{nullptr};
  mutable std::mutex archived_mu_;
  std::unordered_set<platform::ports::InodeId> recently_archived_inodes_;
};

}  // namespace harnessfs::versioning
