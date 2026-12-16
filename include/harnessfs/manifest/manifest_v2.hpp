#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/manifest/manifest.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::manifest {

inline constexpr std::size_t kDefaultMaxCachedBlocksV2 = 4096;
inline constexpr std::uint64_t kDefaultStageLeaseNs = 30'000'000'000ULL;

enum class ManifestDiffKind : std::uint8_t {
  added = 1,
  removed = 2,
  modified = 3,
};

struct ManifestDiffEntry {
  ManifestDiffKind kind{ManifestDiffKind::added};
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t logical_offset{};
  std::uint64_t logical_length{};

  friend bool operator==(const ManifestDiffEntry&,
                         const ManifestDiffEntry&) = default;
};

struct ManifestDiffStats {
  std::size_t blocks_read{};
  std::size_t subtrees_skipped{};
  std::size_t data_bytes_read{};
};

struct ManifestCacheStats {
  std::size_t cache_hits{};
  std::size_t cache_misses{};
  std::size_t decode_and_hash_count{};
  std::size_t cached_entries{};
};

struct BlockProtectionV2 {
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};
  std::uint32_t payload_length{};
  Digest256 payload_blake3{};
  Protection policy{Protection::rep2};
  std::vector<ReplicaTarget> targets;
  std::vector<std::optional<format::DurableReceiptV2>> receipts;

  [[nodiscard]] bool fully_protected() const noexcept;
  [[nodiscard]] std::vector<std::uint8_t> missing_replicas() const;
  friend bool operator==(const BlockProtectionV2&,
                         const BlockProtectionV2&) = default;
};

struct InodeVersionEntry {
  platform::ports::InodeId inode{};
  std::uint64_t data_generation{};
  Digest256 version_id{};
  Digest256 manifest_root{};
  std::uint64_t logical_size{};
  std::uint64_t committed_at_sequence{};

  friend bool operator==(const InodeVersionEntry&,
                         const InodeVersionEntry&) = default;
};

struct CowWritePlan {
  Digest256 new_root{};
  std::vector<format::ManifestBlockV2> created_blocks;
  std::uint64_t new_logical_size{};
};

struct ManifestStoreV2Config {
  Uuid cluster_uuid{};
  std::uint64_t layout_epoch{1};
  std::vector<ReplicaTarget> eligible_targets;
  std::filesystem::path storage_dir;
  std::size_t max_cached_blocks{kDefaultMaxCachedBlocksV2};
  std::size_t maximum_manifest_blocks{1'000'000};
  std::uint64_t default_stage_lease_ns{kDefaultStageLeaseNs};
  std::vector<platform::ports::StorageTargetPort*> storage_targets;
  platform::ports::CapabilityAuthPort* auth_port{nullptr};
};

using ExtentDataReadFn = std::function<platform::ports::Result<Bytes>(
    const format::ManifestExtentV2& extent, std::uint64_t relative_offset,
    std::size_t length)>;

using SliceExtentFn = std::function<Result<format::ManifestExtentV2>(
    const format::ManifestExtentV2& extent, std::uint64_t slice_begin,
    std::uint64_t slice_end)>;

[[nodiscard]] Digest256 compute_hfmb_v2_object_id(
    const format::ManifestBlockV2& block) noexcept;

[[nodiscard]] Digest256 compute_version_id_v2(
    platform::ports::InodeId inode, std::uint64_t data_generation,
    const Digest256& manifest_root) noexcept;

[[nodiscard]] Result<format::ManifestBlockV2> make_hfmb_v2_leaf(
    std::uint64_t logical_begin, std::uint64_t logical_end,
    std::vector<format::ManifestExtentV2> extents);

[[nodiscard]] Result<format::ManifestBlockV2> make_hfmb_v2_branch(
    std::uint8_t height, std::uint64_t logical_begin,
    std::uint64_t logical_end, std::vector<format::ManifestChildRefV2> children);

// Disk-backed HFMB v2 manifest store implementing PLT-011 ManifestReader.
// Supports cross-inode COW forks (strict height <= 16), O(1) indexed receipt
// tracking with Ed25519 HFSR v2 verification, bounded verified-block caching,
// O(log L) binary-search extent lookup, historical reads, and O(changed * log N)
// content-addressed Merkle diffs.
class ManifestStoreV2 final : public platform::ports::ManifestReader {
 public:
  ~ManifestStoreV2() override;
  ManifestStoreV2(const ManifestStoreV2&) = delete;
  ManifestStoreV2& operator=(const ManifestStoreV2&) = delete;
  ManifestStoreV2(ManifestStoreV2&&) noexcept;
  ManifestStoreV2& operator=(ManifestStoreV2&&) noexcept;

  [[nodiscard]] static Result<std::unique_ptr<ManifestStoreV2>> open(
      ManifestStoreV2Config config);

  [[nodiscard]] Protection protection() const noexcept;
  [[nodiscard]] std::size_t required_replicas() const noexcept;

  [[nodiscard]] Result<Digest256> stage_block(
      const format::ManifestBlockV2& block, std::uint64_t data_generation,
      std::span<const ReplicaTarget> placement, std::uint64_t now_ns = 0,
      std::uint64_t lease_ns = 0, std::uint64_t extent_index = 0);

  [[nodiscard]] Result<Digest256> stage_encoded_block(
      std::span<const Byte> bytes, std::uint64_t data_generation,
      std::span<const ReplicaTarget> placement, std::uint64_t now_ns = 0,
      std::uint64_t lease_ns = 0, std::uint64_t extent_index = 0);

  [[nodiscard]] Result<bool> record_receipt_v2(
      const format::DurableReceiptV2& receipt,
      std::span<const ReplicaTarget> placement = {});
  [[nodiscard]] Result<bool> record_receipt_v2(
      std::span<const Byte> encoded_receipt_v2,
      std::span<const ReplicaTarget> placement = {});

  [[nodiscard]] std::optional<BlockProtectionV2> block_state(
      const Digest256& block_id, std::uint64_t data_generation = 0,
      std::span<const ReplicaTarget> placement = {}) const;
  [[nodiscard]] bool fully_protected(
      const Digest256& block_id, std::uint64_t data_generation = 0,
      std::span<const ReplicaTarget> placement = {}) const;
  [[nodiscard]] bool abort_stage(
      const Digest256& block_id, std::uint64_t data_generation = 0,
      std::span<const ReplicaTarget> placement = {});
  [[nodiscard]] std::size_t evict_expired_stages(std::uint64_t now_ns);

  [[nodiscard]] platform::ports::Status authorize_fenced_mutation(
      std::span<const Byte> token,
      std::span<const Byte, 16> replay_token_id, std::uint64_t expires_at_s,
      std::uint64_t now_s, const platform::ports::AuthorityScope& scope,
      platform::ports::CapabilityOperation required_op,
      std::uint64_t current_epoch) const;

  [[nodiscard]] Result<InodeVersionEntry> commit_inode(
      platform::ports::InodeId inode, std::uint64_t expected_generation,
      std::uint64_t new_generation, const Digest256& root_id,
      std::uint64_t logical_size, const Digest256& version_id = {});

  [[nodiscard]] Result<InodeVersionEntry> cow_fork_inode(
      platform::ports::InodeId src_inode, platform::ports::InodeId dst_inode,
      std::uint64_t expected_dst_generation, std::uint64_t new_dst_generation,
      const Digest256& version_id = {});

  [[nodiscard]] Result<CowWritePlan> build_cow_overwrite(
      const Digest256& base_root, std::uint64_t base_logical_size,
      std::uint64_t offset, std::uint64_t length,
      const format::ManifestExtentV2& replacement,
      std::size_t max_branch_fanout = 64,
      const SliceExtentFn& slice_fn = {}) const;

  [[nodiscard]] std::optional<InodeVersionEntry> inode_head(
      platform::ports::InodeId inode) const;
  [[nodiscard]] std::optional<InodeVersionEntry> inode_version(
      platform::ports::InodeId inode, const Digest256& version_id) const;
  [[nodiscard]] std::optional<InodeVersionEntry> inode_generation(
      platform::ports::InodeId inode, std::uint64_t data_generation) const;

  // O(log L) range lookup and sparse-hole-aware historical reads.
  [[nodiscard]] Result<std::vector<format::ManifestExtentV2>>
  find_extents_in_range(const Digest256& root_id, std::uint64_t offset,
                        std::uint64_t length) const;
  [[nodiscard]] platform::ports::Result<Bytes> read_range(
      platform::ports::InodeId inode, std::uint64_t offset,
      std::size_t length, const ExtentDataReadFn& reader) const;
  [[nodiscard]] platform::ports::Result<Bytes> read_version(
      platform::ports::InodeId inode, const Digest256& version_id,
      std::uint64_t offset, std::size_t length,
      const ExtentDataReadFn& reader) const;
  [[nodiscard]] platform::ports::Result<Bytes> read_generation(
      platform::ports::InodeId inode, std::uint64_t data_generation,
      std::uint64_t offset, std::size_t length,
      const ExtentDataReadFn& reader) const;
  [[nodiscard]] platform::ports::Result<Bytes> read_root(
      const Digest256& root_id, std::uint64_t logical_size,
      std::uint64_t offset, std::size_t length,
      const ExtentDataReadFn& reader) const;

  // O(changed * log N) Merkle subtree diff skipping identical object_id nodes.
  [[nodiscard]] platform::ports::Result<std::vector<ManifestDiffEntry>>
  diff_manifests(const Digest256& root_a, const Digest256& root_b,
                 ManifestDiffStats* stats = nullptr) const;

  // platform::ports::ManifestReader overrides:
  [[nodiscard]] platform::ports::Result<Digest256> get_inode_manifest(
      platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Result<platform::ports::ManifestBlockLookup>
  read_manifest_block(const Digest256& block_id,
                      std::uint64_t expected_gen) const override;
  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::LiveObjectRef>>
  list_live_extents(platform::ports::InodeId ino) const override;
  [[nodiscard]] platform::ports::Result<bool> is_object_referenced(
      const Digest256& object_id,
      std::uint64_t data_generation) const override;
  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::LiveObjectRef>>
  diff_manifest_roots(const Digest256& base_root,
                      const Digest256& target_root) const override;

  [[nodiscard]] ManifestCacheStats cache_stats() const noexcept;
  void clear_cache() const noexcept;
  [[nodiscard]] std::uint64_t block_refcount(
      const Digest256& block_id) const noexcept;
  [[nodiscard]] std::uint64_t namespace_sequence() const noexcept;

 private:
  struct Impl;
  explicit ManifestStoreV2(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::manifest
