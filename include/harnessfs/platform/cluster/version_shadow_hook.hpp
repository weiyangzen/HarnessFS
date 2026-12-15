#pragma once

#include "harnessfs/platform/cluster/posix_auth.hpp"
#include "harnessfs/platform/cluster/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::platform::cluster {

inline constexpr std::string_view kShadowDirectoryName = ".hfs";

struct ShadowInodeAttr {
  InodeId ino{};
  std::uint64_t generation{};
  std::uint64_t size{};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint32_t links{1};
  std::int64_t atime_ns{};
  std::int64_t mtime_ns{};
  std::int64_t ctime_ns{};

  friend bool operator==(const ShadowInodeAttr&,
                         const ShadowInodeAttr&) = default;
};

struct ShadowOpenResult {
  std::uint64_t handle{};
  std::uint64_t pin_id{};
  bool read_only{true};

  friend constexpr bool operator==(const ShadowOpenResult&,
                                   const ShadowOpenResult&) = default;
};

struct ShadowDirEntry {
  std::string name{};
  ShadowInodeAttr attr{};

  friend bool operator==(const ShadowDirEntry&,
                         const ShadowDirEntry&) = default;
};

struct CopyFileRangeRequest {
  InodeId src_ino{};
  std::uint64_t src_offset{};
  InodeId dst_ino{};
  std::uint64_t dst_offset{};
  std::size_t length{};
  std::uint32_t flags{};

  friend constexpr bool operator==(const CopyFileRangeRequest&,
                                   const CopyFileRangeRequest&) = default;
};

class VersionShadowHook {
 public:
  virtual ~VersionShadowHook() = default;

  [[nodiscard]] virtual bool is_shadow_entry_name(
      std::string_view name) const noexcept = 0;

  [[nodiscard]] virtual bool handles_inode(InodeId ino) const noexcept = 0;

  [[nodiscard]] virtual Result<ShadowInodeAttr> lookup(
      const CallerIdentity& caller, InodeId parent_ino,
      std::string_view name) = 0;

  [[nodiscard]] virtual Result<ShadowInodeAttr> getattr(
      const CallerIdentity& caller, InodeId ino) = 0;

  [[nodiscard]] virtual Result<ShadowOpenResult> open(
      const CallerIdentity& caller, InodeId ino, bool write_requested) = 0;

  [[nodiscard]] virtual Result<std::vector<Byte>> read(
      std::uint64_t handle, std::uint64_t offset, std::size_t size) = 0;

  [[nodiscard]] virtual Result<std::vector<ShadowDirEntry>> readdir(
      const CallerIdentity& caller, InodeId dir_ino) = 0;

  [[nodiscard]] virtual Status release(std::uint64_t handle) = 0;

  [[nodiscard]] virtual Status ficlone(const CallerIdentity& caller,
                                       InodeId src_ino, InodeId dst_ino) = 0;

  [[nodiscard]] virtual Result<std::size_t> copy_file_range(
      const CallerIdentity& caller, const CopyFileRangeRequest& req) = 0;
};

class NoopVersionShadowHook final : public VersionShadowHook {
 public:
  [[nodiscard]] bool is_shadow_entry_name(
      std::string_view name) const noexcept override;

  [[nodiscard]] bool handles_inode(InodeId ino) const noexcept override;

  [[nodiscard]] Result<ShadowInodeAttr> lookup(
      const CallerIdentity& caller, InodeId parent_ino,
      std::string_view name) override;

  [[nodiscard]] Result<ShadowInodeAttr> getattr(
      const CallerIdentity& caller, InodeId ino) override;

  [[nodiscard]] Result<ShadowOpenResult> open(
      const CallerIdentity& caller, InodeId ino,
      bool write_requested) override;

  [[nodiscard]] Result<std::vector<Byte>> read(std::uint64_t handle,
                                               std::uint64_t offset,
                                               std::size_t size) override;

  [[nodiscard]] Result<std::vector<ShadowDirEntry>> readdir(
      const CallerIdentity& caller, InodeId dir_ino) override;

  [[nodiscard]] Status release(std::uint64_t handle) override;

  [[nodiscard]] Status ficlone(const CallerIdentity& caller, InodeId src_ino,
                               InodeId dst_ino) override;

  [[nodiscard]] Result<std::size_t> copy_file_range(
      const CallerIdentity& caller, const CopyFileRangeRequest& req) override;
};

}  // namespace harnessfs::platform::cluster
