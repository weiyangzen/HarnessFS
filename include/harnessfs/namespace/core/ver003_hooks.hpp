#pragma once

#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::namespace_core {

enum class InodeKindV2 : std::uint8_t {
  regular = 1,
  directory = 2,
  symlink = 3,
};

struct InodeRecordV2 {
  platform::ports::InodeId ino{};
  std::uint64_t inode_gen{};
  InodeKindV2 kind{InodeKindV2::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint64_t nlink{};
  std::uint64_t size_bytes{};
  std::uint64_t raw_bytes{};
  std::uint64_t data_generation{1};
  std::uint64_t attribute_generation{1};
  std::uint64_t directory_generation{};
  std::uint64_t changed_seq{};
  std::int64_t atime_ns{};
  std::int64_t mtime_ns{};
  std::int64_t ctime_ns{};
  std::int64_t crtime_ns{};
  platform::ports::Digest256 manifest_root{};
  platform::ports::Digest256 head_version_id{};
  platform::ports::Digest256 history_chain_root{};
  platform::ports::Digest256 retention_policy_id{};
  std::uint64_t retained_version_count{};
  std::string symlink_target{};
  std::vector<std::pair<std::string, KvBytes>> xattrs{};
  KvBytes access_acl{};
  KvBytes default_acl{};

  friend bool operator==(const InodeRecordV2&, const InodeRecordV2&) = default;
};

struct InodeVersionFieldsUpdate {
  std::optional<platform::ports::Digest256> manifest_root{};
  std::optional<platform::ports::Digest256> head_version_id{};
  std::optional<platform::ports::Digest256> history_chain_root{};
  std::optional<platform::ports::Digest256> retention_policy_id{};
  std::optional<std::uint64_t> retained_version_count{};
  std::optional<std::uint64_t> data_generation{};
  std::optional<std::uint64_t> size_bytes{};
  std::optional<std::uint64_t> raw_bytes{};
  std::optional<std::uint32_t> mode{};
  std::optional<std::uint32_t> uid{};
  std::optional<std::uint32_t> gid{};
};

class ScopedKvAccessor {
 public:
  virtual ~ScopedKvAccessor() = default;

  [[nodiscard]] virtual const KvReader& reader() const noexcept = 0;

  [[nodiscard]] virtual platform::ports::Status put_versioning_cf(
      CfId cf, std::span<const std::byte> key,
      std::span<const std::byte> value) = 0;

  [[nodiscard]] virtual platform::ports::Status del_versioning_cf(
      CfId cf, std::span<const std::byte> key) = 0;

  [[nodiscard]] virtual platform::ports::Status put_overlay_cf(
      std::span<const std::byte> key, std::span<const std::byte> value) = 0;

  [[nodiscard]] virtual platform::ports::Status del_overlay_cf(
      std::span<const std::byte> key) = 0;

  [[nodiscard]] virtual platform::ports::Status update_inode_version_fields(
      platform::ports::InodeId ino, const InodeVersionFieldsUpdate& update,
      std::uint64_t seq) = 0;

  [[nodiscard]] virtual platform::ports::Result<InodeRecordV2> read_inode(
      platform::ports::InodeId ino) const = 0;
};

using CommandHandlerFn = std::function<platform::ports::Result<platform::ports::Bytes>(
    const platform::ports::MetadataApplyRequest&, ScopedKvAccessor&,
    std::uint64_t seq)>;

class NamespaceLifecycleObserver {
 public:
  virtual ~NamespaceLifecycleObserver() = default;

  [[nodiscard]] virtual platform::ports::Status on_before_write_or_truncate(
      platform::ports::InodeId ino, std::uint64_t expected_data_gen,
      ScopedKvAccessor& kv, std::uint64_t seq) = 0;

  [[nodiscard]] virtual platform::ports::Status on_unlink_nlink_zero(
      platform::ports::InodeId ino, platform::ports::InodeId last_parent,
      std::string_view name, std::uint64_t seq, const InodeRecordV2& inode,
      ScopedKvAccessor& kv) = 0;

  [[nodiscard]] virtual bool can_reclaim_inode(platform::ports::InodeId ino,
                                               const KvReader& reader) const = 0;
};

class OverlaySnapshotResolver {
 public:
  virtual ~OverlaySnapshotResolver() = default;

  [[nodiscard]] virtual platform::ports::Result<std::uint64_t>
  pin_internal_snapshot(std::uint64_t namespace_seq, ScopedKvAccessor& kv) = 0;

  [[nodiscard]] virtual platform::ports::Status unpin_internal_snapshot(
      std::uint64_t snapshot_id, ScopedKvAccessor& kv) = 0;

  [[nodiscard]] virtual platform::ports::Result<platform::ports::InodeId>
  lookup_at_snapshot(std::uint64_t snapshot_id, std::uint64_t snapshot_seq,
                     platform::ports::InodeId parent, std::string_view name,
                     const KvReader& reader) const = 0;

  [[nodiscard]] virtual platform::ports::Result<InodeRecordV2>
  getattr_at_snapshot(std::uint64_t snapshot_id, std::uint64_t snapshot_seq,
                      platform::ports::InodeId ino,
                      const KvReader& reader) const = 0;

  [[nodiscard]] virtual bool is_snapshot_alive(
      std::uint64_t snapshot_id, const KvReader& reader) const = 0;
};

struct RecallResult {
  platform::ports::Status status{platform::ports::Status::success()};
  std::uint64_t fenced_epoch{0};
};

class FileWriteRecallHook {
 public:
  virtual ~FileWriteRecallHook() = default;

  [[nodiscard]] virtual RecallResult recall_and_invalidate(
      platform::ports::InodeId target_ino, bool recall_children_if_dir,
      bool flush_dirty_data) = 0;
};

}  // namespace harnessfs::namespace_core
