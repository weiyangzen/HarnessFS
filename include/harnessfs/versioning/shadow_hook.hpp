#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/quota/quota_v2.hpp>
#include <harnessfs/platform/cluster/posix_auth.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/cluster/version_shadow_hook.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/versioning/version_catalog.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace harnessfs::versioning {

inline constexpr std::size_t kDefaultMaxVirtualShadowNodes = 16384;
inline constexpr std::uint64_t kDefaultCloneBlockAlignment = 4096;

enum class InodePartitionKind : std::uint8_t {
  invalid = 0,
  canonical = 1,
  overlay_exposed = 2,
  virtual_shadow = 3,
};

[[nodiscard]] constexpr bool is_canonical(platform::cluster::InodeId ino) noexcept {
  return platform::cluster::is_canonical_inode(ino);
}
[[nodiscard]] constexpr bool is_overlay_exposed(platform::cluster::InodeId ino) noexcept {
  return platform::cluster::is_overlay_exposed_inode(ino);
}
[[nodiscard]] constexpr bool is_virtual(platform::cluster::InodeId ino) noexcept {
  return platform::cluster::is_virtual_inode(ino);
}
[[nodiscard]] constexpr InodePartitionKind classify_inode_partition(
    platform::cluster::InodeId ino) noexcept {
  if (is_virtual(ino)) return InodePartitionKind::virtual_shadow;
  if (is_overlay_exposed(ino)) return InodePartitionKind::overlay_exposed;
  if (is_canonical(ino)) return InodePartitionKind::canonical;
  return InodePartitionKind::invalid;
}

enum class VirtualNodeKind : std::uint8_t {
  hfs_root = 1,
  versions_dir = 2,
  file_versions_dir = 3,
  file_tags_dir = 4,
  file_branches_dir = 5,
  version_file = 6,
  deleted_dir = 7,
  deleted_file = 8,
  snapshots_root = 9,
  snapshot_node = 10,
};

struct VirtualNodeKey {
  VirtualNodeKind kind{VirtualNodeKind::hfs_root};
  platform::cluster::InodeId anchor_dir_ino{};
  platform::cluster::InodeId target_ino{};
  std::uint64_t snapshot_id{};
  std::uint64_t unlink_seq{};
  platform::ports::Digest256 version_id{};
  std::string primary_name{};
  std::string secondary_name{};

  friend bool operator==(const VirtualNodeKey&, const VirtualNodeKey&) = default;
};

struct VirtualTableStats {
  std::size_t capacity{};
  std::size_t active_entries{};
  std::size_t pinned_entries{};
  std::size_t open_handles{};
  std::uint64_t total_evictions{};
  std::uint64_t collision_probes{};
  std::uint64_t next_generation{};
};

struct RangeCloneStats {
  std::uint64_t whole_file_cow_clones{};
  std::uint64_t range_splice_ops{};
  std::uint64_t extents_spliced_zero_copy{};
  std::uint64_t boundary_fallback_extents{};
  std::uint64_t boundary_fallback_bytes_copied{};
  std::uint64_t sparse_hole_bytes_preserved{};
};

using ExtentDataStageFn = std::function<platform::ports::Result<format::ManifestExtentV2>(
    platform::cluster::InodeId dst_ino, std::uint64_t data_generation,
    std::uint64_t logical_offset, std::span<const std::uint8_t> bytes)>;

using ManifestBlockCommitStageFn = std::function<platform::ports::Status(
    const format::ManifestBlockV2& block, std::uint64_t data_generation)>;

struct VersionShadowHookConfig {
  namespace_core::UnifiedMetadataStateMachine* state_machine{nullptr};
  VersionCatalog* version_catalog{nullptr};
  snapshot::SnapshotCatalogV2* snapshot_catalog{nullptr};
  manifest::ManifestStoreV2* manifest_store{nullptr};
  namespace_quota::RocksDbQuotaLedgerV2* quota_ledger{nullptr};
  const platform::cluster::PosixAuthEnforcer* auth_enforcer{nullptr};

  platform::ports::AuthorityScope authority_scope{};
  platform::ports::Uuid session_id{};
  platform::cluster::InodeId mount_root_ino{1};
  platform::cluster::InodeId default_quota_dir_ino{1};
  std::size_t max_virtual_nodes{kDefaultMaxVirtualShadowNodes};
  std::uint64_t virtual_inode_payload_mask{(1ULL << 63) - 1ULL};
  std::uint64_t block_alignment{kDefaultCloneBlockAlignment};

  manifest::ExtentDataReadFn extent_reader{};
  ExtentDataStageFn extent_stager{};
  ManifestBlockCommitStageFn manifest_block_stager{};
  std::vector<manifest::ReplicaTarget> placement_targets{};
  std::optional<std::array<std::uint8_t, 32>> ed25519_receipt_seed{};
  std::uint64_t layout_epoch{1};
  std::uint64_t signer_key_epoch{1};
};

// Concrete PLT-006 VersionShadowHook exposing read-only bit-63 `.hfs/` virtual
// views (`versions/`, `deleted/`, `snapshots/`) via a bounded per-mount
// in-memory virtual-node table (`0` cf_overlays writes on virtual lookups,
// durable OpenVersionPin acquired BEFORE returning historical file handles) and
// whole-file O(1) `ficlone` + aligned `HFMB` v2 range-splicing / bounded
// boundary-copy fallback `copy_file_range` & `ficlone_range`.
class MountVersionShadowHook final : public platform::cluster::VersionShadowHook {
 public:
  [[nodiscard]] static platform::cluster::Result<std::shared_ptr<MountVersionShadowHook>>
  open(VersionShadowHookConfig config);

  ~MountVersionShadowHook() override;
  MountVersionShadowHook(const MountVersionShadowHook&) = delete;
  MountVersionShadowHook& operator=(const MountVersionShadowHook&) = delete;

  // PLT-006 VersionShadowHook interface:
  [[nodiscard]] bool is_shadow_entry_name(std::string_view name) const noexcept override;
  [[nodiscard]] bool handles_inode(platform::cluster::InodeId ino) const noexcept override;

  [[nodiscard]] platform::cluster::Result<platform::cluster::ShadowInodeAttr> lookup(
      const platform::cluster::CallerIdentity& caller,
      platform::cluster::InodeId parent_ino, std::string_view name) override;

  [[nodiscard]] platform::cluster::Result<platform::cluster::ShadowInodeAttr> getattr(
      const platform::cluster::CallerIdentity& caller,
      platform::cluster::InodeId ino) override;

  [[nodiscard]] platform::cluster::Result<platform::cluster::ShadowOpenResult> open(
      const platform::cluster::CallerIdentity& caller,
      platform::cluster::InodeId ino, bool write_requested) override;

  [[nodiscard]] platform::cluster::Result<std::vector<platform::cluster::Byte>> read(
      std::uint64_t handle, std::uint64_t offset, std::size_t size) override;

  [[nodiscard]] platform::cluster::Result<std::vector<platform::cluster::ShadowDirEntry>>
  readdir(const platform::cluster::CallerIdentity& caller,
          platform::cluster::InodeId dir_ino) override;

  [[nodiscard]] platform::cluster::Status release(std::uint64_t handle) override;

  [[nodiscard]] platform::cluster::Status ficlone(
      const platform::cluster::CallerIdentity& caller,
      platform::cluster::InodeId src_ino,
      platform::cluster::InodeId dst_ino) override;

  [[nodiscard]] platform::cluster::Result<std::size_t> copy_file_range(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::CopyFileRangeRequest& req) override;

  // Generation-fenced virtual getattr & strict/fallback FICLONERANGE + EROFS
  // mutation guards:
  [[nodiscard]] platform::cluster::Result<platform::cluster::ShadowInodeAttr>
  getattr_fenced(const platform::cluster::CallerIdentity& caller,
                 platform::cluster::InodeId ino,
                 std::uint64_t expected_generation);

  [[nodiscard]] platform::cluster::Result<std::size_t> ficlone_range(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::CopyFileRangeRequest& req,
      bool allow_boundary_fallback = false);

  [[nodiscard]] platform::cluster::Status reject_mutation_if_virtual(
      platform::cluster::InodeId ino, std::string_view entry_name = {}) const noexcept;
  [[nodiscard]] platform::cluster::Status write(
      std::uint64_t handle, std::uint64_t offset,
      std::span<const std::uint8_t> data) const noexcept;
  [[nodiscard]] platform::cluster::Status setattr(
      platform::cluster::InodeId ino) const noexcept;
  [[nodiscard]] platform::cluster::Status truncate(
      platform::cluster::InodeId ino, std::uint64_t size) const noexcept;
  [[nodiscard]] platform::cluster::Status unlink(
      platform::cluster::InodeId parent_ino, std::string_view name) const noexcept;
  [[nodiscard]] platform::cluster::Status rename(
      platform::cluster::InodeId old_parent, std::string_view old_name,
      platform::cluster::InodeId new_parent, std::string_view new_name) const noexcept;

  [[nodiscard]] VirtualTableStats virtual_table_stats() const;
  [[nodiscard]] RangeCloneStats range_clone_stats() const;
  [[nodiscard]] std::optional<VirtualNodeKey> inspect_virtual_key(
      platform::cluster::InodeId virtual_ino) const;

 private:
  struct Impl;
  explicit MountVersionShadowHook(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::versioning
