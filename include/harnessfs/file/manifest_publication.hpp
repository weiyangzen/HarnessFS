#pragma once

#include <harnessfs/file/durability/durability.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace harnessfs::file {

struct FilePublicationConfig {
  manifest::ManifestStoreV2Config store_config{};
  std::uint64_t cluster_epoch{1};
  std::uint64_t term{1};
  std::uint64_t default_stage_lease_ns{manifest::kDefaultStageLeaseNs};
  std::size_t max_branch_fanout{64};
  bool require_capability_tokens{false};
};

struct UnifiedStageRequest {
  mutation::OperationId operation{};
  platform::ports::InodeId inode{};
  core::WriteAuthority authority{};
  std::uint64_t offset{};
  core::Bytes payload;
  bool is_open_truncate{false};
  std::vector<manifest::ReplicaTarget> placement;
  durability::Metadata dirty_metadata{durability::Metadata::data_dependent};
  durability::OpenMode mode{durability::OpenMode::ordinary};
  std::uint64_t now_ns{0};
  std::uint64_t lease_ns{0};
  // Optional capability authorization (validated when require_capability_tokens
  // is true or token is non-empty and auth_port is configured).
  core::Bytes capability_token;
  std::array<core::Byte, 16> replay_token_id{};
  std::uint64_t token_expires_at_s{0};
  std::uint64_t token_now_s{0};
  platform::ports::AuthorityScope authority_scope{};
};

struct UnifiedPrepared {
  mutation::OperationId operation{};
  platform::ports::InodeId inode{};
  std::uint64_t expected_generation{};
  std::uint64_t data_generation{};
  manifest::Digest256 manifest_root{};
  std::uint64_t logical_size{};
  std::vector<manifest::Digest256> staged_block_ids;
  std::vector<format::ManifestExtentV2> staged_extents;
  std::uint64_t lease_expires_at_ns{0};

  friend bool operator==(const UnifiedPrepared&,
                         const UnifiedPrepared&) = default;
};

struct UnifiedCommitResult {
  platform::ports::InodeId inode{};
  std::uint64_t data_generation{};
  manifest::Digest256 version_id{};
  manifest::Digest256 manifest_root{};
  std::uint64_t logical_size{};
  durability::Boundary boundary{durability::Boundary::fsync};
  durability::Metadata committed_metadata{durability::Metadata::none};
  durability::Metadata deferred_metadata{durability::Metadata::none};
  bool data_durable{false};
  bool manifest_root_durable{false};
  bool replayed{false};

  friend bool operator==(const UnifiedCommitResult&,
                         const UnifiedCommitResult&) = default;
};

// Unified HFMB v2 publication coordinator wiring Mutation/Durability semantics
// directly onto disk-backed ManifestStoreV2, StorageTargetPort, and
// CapabilityAuthPort.
class FilePublicationCoordinator final {
 public:
  ~FilePublicationCoordinator();
  FilePublicationCoordinator(const FilePublicationCoordinator&) = delete;
  FilePublicationCoordinator& operator=(const FilePublicationCoordinator&) =
      delete;
  FilePublicationCoordinator(FilePublicationCoordinator&&) noexcept;
  FilePublicationCoordinator& operator=(FilePublicationCoordinator&&) noexcept;

  [[nodiscard]] static durability::Result<
      std::unique_ptr<FilePublicationCoordinator>>
  open(FilePublicationConfig config);

  [[nodiscard]] core::Result<core::WriteAuthority> acquire_write(
      platform::ports::InodeId inode);
  [[nodiscard]] core::Status elect(std::uint64_t proposed_term);
  [[nodiscard]] core::Status recover(std::uint64_t proposed_cluster_epoch);

  [[nodiscard]] durability::Result<UnifiedPrepared> stage_write(
      const UnifiedStageRequest& request);

  [[nodiscard]] durability::Result<bool> submit_receipt_v2(
      const mutation::OperationId& operation,
      const format::DurableReceiptV2& receipt);

  [[nodiscard]] durability::Result<bool> abort(
      const mutation::OperationId& operation);
  [[nodiscard]] std::size_t evict_expired_pending(std::uint64_t now_ns);

  [[nodiscard]] durability::Result<UnifiedCommitResult> complete(
      const mutation::OperationId& operation, durability::Boundary boundary,
      std::uint64_t now_ns = 0);

  [[nodiscard]] durability::Result<manifest::InodeVersionEntry> cow_fork(
      platform::ports::InodeId src_inode, platform::ports::InodeId dst_inode,
      core::WriteAuthority dst_authority);

  [[nodiscard]] platform::ports::Result<core::Bytes> read(
      platform::ports::InodeId inode, std::uint64_t offset,
      std::size_t length) const;
  [[nodiscard]] platform::ports::Result<core::Bytes> read_version(
      platform::ports::InodeId inode, const manifest::Digest256& version_id,
      std::uint64_t offset, std::size_t length) const;
  [[nodiscard]] platform::ports::Result<core::Bytes> read_generation(
      platform::ports::InodeId inode, std::uint64_t data_generation,
      std::uint64_t offset, std::size_t length) const;

  [[nodiscard]] platform::ports::Result<
      std::vector<manifest::ManifestDiffEntry>>
  diff_manifests(const manifest::Digest256& root_a,
                 const manifest::Digest256& root_b,
                 manifest::ManifestDiffStats* stats = nullptr) const;

  [[nodiscard]] bool has_pending_inode(platform::ports::InodeId inode) const;
  [[nodiscard]] platform::ports::ManifestReader* manifest_reader() noexcept;
  [[nodiscard]] manifest::ManifestStoreV2* manifest_store() noexcept;

 private:
  struct Impl;
  explicit FilePublicationCoordinator(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::file
