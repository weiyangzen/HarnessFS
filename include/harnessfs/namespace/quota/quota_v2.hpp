#pragma once

#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/quota/quota.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/quota/admission/admission.hpp>
#include <harnessfs/quota/reserve/quota_reserve_port_adapter.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/versioning/version_catalog.hpp>

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace harnessfs::namespace_quota {

struct QuotaExtentDescriptorV2 {
  platform::ports::Digest256 content_id{};
  std::uint64_t object_generation{1}, raw_bytes{};
  friend bool operator==(const QuotaExtentDescriptorV2&, const QuotaExtentDescriptorV2&) = default;
};

struct QuotaAccountRecordV2 {
  platform::ports::InodeId quota_dir_ino{};
  std::uint64_t generation{1};
  QuotaLimits limits{};
  std::uint64_t live_logical_bytes{}, live_raw_bytes{}, version_retained_raw_bytes{};

  [[nodiscard]] constexpr std::uint64_t total_raw_bytes() const noexcept {
    return live_raw_bytes + version_retained_raw_bytes;
  }
  friend bool operator==(const QuotaAccountRecordV2&, const QuotaAccountRecordV2&) = default;
};

struct ReclaimBlockerReportV2 {
  bool has_live_links{false}, has_open_fd_pin{false}, has_open_version_pin{false};
  bool has_retained_version{false}, has_snapshot_hold{false}, has_overlay_hold{false}, has_unlink_archive{false};

  [[nodiscard]] constexpr bool blocked() const noexcept {
    return has_live_links || has_open_fd_pin || has_open_version_pin ||
           has_retained_version || has_snapshot_hold || has_overlay_hold || has_unlink_archive;
  }
  friend constexpr bool operator==(const ReclaimBlockerReportV2&, const ReclaimBlockerReportV2&) = default;
};

struct RocksDbQuotaLedgerV2Config {
  std::shared_ptr<namespace_core::KvEngine9Cf> kv{};
  namespace_core::UnifiedMetadataStateMachine* state_machine{nullptr};
  manifest::ManifestStoreV2* manifest_store{nullptr};
  versioning::VersionCatalog* version_catalog{nullptr};
  snapshot::SnapshotCatalogV2* snapshot_catalog{nullptr};
  quota::reserve::QuotaReserveAdapter* device_reserve{nullptr};
  platform::ports::Uuid primary_device_uuid{};
  quota::admission::Coordinator* admission_coordinator{nullptr};
  std::string primary_device_id{};
  platform::ports::InodeId root_dir_ino{1};
};

// RocksDB `cf_quota_ledger`-persisted inode & version-aware quota engine.
class RocksDbQuotaLedgerV2 final : public namespace_core::NamespaceLifecycleObserver {
 public:
  [[nodiscard]] static platform::ports::Result<std::shared_ptr<RocksDbQuotaLedgerV2>>
  open(RocksDbQuotaLedgerV2Config config);

  ~RocksDbQuotaLedgerV2() override = default;
  RocksDbQuotaLedgerV2(const RocksDbQuotaLedgerV2&) = delete;
  RocksDbQuotaLedgerV2& operator=(const RocksDbQuotaLedgerV2&) = delete;

  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> set_quota_limits(
      platform::ports::InodeId quota_dir_ino, QuotaLimits limits, bool allow_below_current_usage = false);
  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> get_quota_account(
      platform::ports::InodeId quota_dir_ino) const;
  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> charge_inode_extents(
      platform::ports::InodeId quota_dir_ino, platform::ports::InodeId ino,
      std::uint64_t logical_bytes, std::span<const QuotaExtentDescriptorV2> extents);
  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> link_inode(
      platform::ports::InodeId quota_dir_ino, platform::ports::InodeId ino);
  [[nodiscard]] platform::ports::Status acquire_open_pin(platform::ports::InodeId ino);
  [[nodiscard]] platform::ports::Status release_open_pin(platform::ports::InodeId ino);
  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> unlink_inode_link(
      platform::ports::InodeId quota_dir_ino, platform::ports::InodeId ino);
  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> charge_cow_file_fork(
      platform::ports::InodeId quota_dir_ino, platform::ports::InodeId src_ino,
      platform::ports::InodeId dst_ino,
      std::span<const QuotaExtentDescriptorV2> new_delta_extents = {},
      std::optional<std::uint64_t> new_logical_bytes = std::nullopt);
  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> charge_cow_workspace_fork(
      platform::ports::InodeId quota_dir_ino, platform::ports::InodeId overlay_root_ino,
      std::span<const QuotaExtentDescriptorV2> delta_meta_extents);
  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> retain_version_extents(
      platform::ports::InodeId quota_dir_ino, platform::ports::InodeId ino,
      const platform::ports::Digest256& version_id, bool is_auto_version,
      std::uint64_t created_seq, std::span<const QuotaExtentDescriptorV2> extents);
  [[nodiscard]] platform::ports::Result<std::uint64_t> prune_retained_version(
      platform::ports::InodeId ino, const platform::ports::Digest256& version_id);
  [[nodiscard]] std::uint64_t shed_oldest_unpinned_auto_versions(std::uint64_t bytes_needed);
  [[nodiscard]] ReclaimBlockerReportV2 inspect_reclaim_blockers(
      platform::ports::InodeId ino, const namespace_core::KvReader* reader_override = nullptr) const;
  [[nodiscard]] platform::ports::Status reclaim_unlinked(platform::ports::InodeId ino);
  [[nodiscard]] quota::admission::QuotaAccount to_admission_account(
      namespace_handles::ClusterId cluster_id, platform::ports::InodeId quota_dir_ino,
      std::uint64_t dir_generation = 1) const;

  [[nodiscard]] platform::ports::Status on_before_write_or_truncate(
      platform::ports::InodeId ino, std::uint64_t expected_data_gen,
      namespace_core::ScopedKvAccessor& kv, std::uint64_t seq) override;
  [[nodiscard]] platform::ports::Status on_unlink_nlink_zero(
      platform::ports::InodeId ino, platform::ports::InodeId last_parent,
      std::string_view name, std::uint64_t seq,
      const namespace_core::InodeRecordV2& inode, namespace_core::ScopedKvAccessor& kv) override;
  [[nodiscard]] bool can_reclaim_inode(
      platform::ports::InodeId ino, const namespace_core::KvReader& reader) const override;

 private:
  explicit RocksDbQuotaLedgerV2(RocksDbQuotaLedgerV2Config config);

  struct InodeLedgerEntry {
    platform::ports::InodeId ino{}, quota_dir_ino{};
    std::uint64_t logical_bytes{}, link_count{1}, open_pins{0};
    bool live_charged{true};
    std::vector<QuotaExtentDescriptorV2> live_extents{};
  };
  struct ExtentRefEntry { std::uint64_t raw_bytes{}, live_refs{}, version_refs{}; };
  struct VersionLedgerEntry {
    platform::ports::InodeId ino{};
    platform::ports::Digest256 version_id{};
    platform::ports::InodeId quota_dir_ino{};
    bool is_auto_version{false};
    std::uint64_t created_seq{};
    std::vector<QuotaExtentDescriptorV2> extents{};
  };

  [[nodiscard]] platform::ports::Result<QuotaAccountRecordV2> load_account_locked(platform::ports::InodeId dir_ino) const;
  [[nodiscard]] platform::ports::Result<std::optional<InodeLedgerEntry>> load_inode_entry_locked(platform::ports::InodeId ino) const;
  [[nodiscard]] platform::ports::Result<std::optional<ExtentRefEntry>> load_extent_ref_locked(
      platform::ports::InodeId dir_ino, const platform::ports::Digest256& cid, std::uint64_t gen) const;
  [[nodiscard]] platform::ports::Result<std::optional<VersionLedgerEntry>> load_version_entry_locked(
      platform::ports::InodeId ino, const platform::ports::Digest256& vid) const;
  [[nodiscard]] bool is_version_pinned_external_locked(
      platform::ports::InodeId ino, const platform::ports::Digest256& vid) const;
  [[nodiscard]] platform::ports::Result<std::uint64_t> prune_version_unlocked_no_shed(
      platform::ports::InodeId ino, const platform::ports::Digest256& vid);

  RocksDbQuotaLedgerV2Config cfg_;
  mutable std::recursive_mutex mu_;
};

}  // namespace harnessfs::namespace_quota
