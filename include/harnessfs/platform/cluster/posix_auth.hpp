#pragma once

#include "harnessfs/platform/cluster/types.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::platform::cluster {

inline constexpr std::uint32_t kInvalidUnixId =
    std::numeric_limits<std::uint32_t>::max();
inline constexpr std::uint32_t kRootUid = 0U;
inline constexpr std::uint32_t kRootGid = 0U;
inline constexpr std::uint32_t kDefaultSquashId = 65534U;
inline constexpr std::uint32_t kModeSetUidBit = 04000U;
inline constexpr std::uint32_t kModeSetGidBit = 02000U;
inline constexpr std::uint32_t kModeStickyBit = 01000U;
inline constexpr std::uint32_t kModePermMask = 07777U;
inline constexpr std::size_t kMaxSupplementaryGroups = 65536U;
inline constexpr std::size_t kMaxAclEntries = 64U;
inline constexpr std::size_t kMaxXattrNameBytes = 255U;
inline constexpr std::size_t kMaxXattrValueBytes = 64U * 1024U;
inline constexpr std::size_t kMaxXattrCountPerInode = 1024U;
inline constexpr std::size_t kMaxXattrBytesPerInode = 256U * 1024U;

struct CallerIdentity {
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::vector<std::uint32_t> supplementary_groups{};

  [[nodiscard]] bool in_group(std::uint32_t target_gid) const noexcept;

  friend bool operator==(const CallerIdentity&,
                         const CallerIdentity&) = default;
};

struct RootSquashPolicy {
  bool enabled{false};
  std::uint32_t squash_uid{kDefaultSquashId};
  std::uint32_t squash_gid{kDefaultSquashId};

  friend constexpr bool operator==(const RootSquashPolicy&,
                                   const RootSquashPolicy&) = default;
};

[[nodiscard]] Result<CallerIdentity> canonicalize_caller_identity(
    CallerIdentity input, const RootSquashPolicy& squash = {}) noexcept;

enum class AccessMask : std::uint8_t {
  none = 0,
  execute = 1,
  write = 2,
  read = 4,
};

[[nodiscard]] constexpr AccessMask operator|(AccessMask a,
                                             AccessMask b) noexcept {
  return static_cast<AccessMask>(static_cast<std::uint8_t>(a) |
                                 static_cast<std::uint8_t>(b));
}

[[nodiscard]] constexpr AccessMask operator&(AccessMask a,
                                             AccessMask b) noexcept {
  return static_cast<AccessMask>(static_cast<std::uint8_t>(a) &
                                 static_cast<std::uint8_t>(b));
}

[[nodiscard]] constexpr bool has_access(AccessMask mask,
                                        AccessMask bit) noexcept {
  return (mask & bit) != AccessMask::none;
}

enum class InodeKind : std::uint8_t {
  regular = 1,
  directory = 2,
  symlink = 3,
};

enum class PosixAclTag : std::uint8_t {
  user_obj = 1,
  user = 2,
  group_obj = 3,
  group = 4,
  mask = 5,
  other = 6,
};

enum class AclType : std::uint8_t {
  access = 1,
  default_acl = 2,
};

struct PosixAclEntry {
  PosixAclTag tag{PosixAclTag::user_obj};
  std::optional<std::uint32_t> qualifier{};
  std::uint8_t permissions{};

  friend constexpr bool operator==(const PosixAclEntry&,
                                   const PosixAclEntry&) = default;
};

struct InodeAuthMetadata {
  InodeId ino{};
  InodeKind kind{InodeKind::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::span<const PosixAclEntry> access_acl{};
};

class PosixAuthEnforcer {
 public:
  virtual ~PosixAuthEnforcer() = default;

  [[nodiscard]] virtual Status check_access(
      const CallerIdentity& caller, const InodeAuthMetadata& inode,
      AccessMask requested) const noexcept = 0;

  [[nodiscard]] virtual Result<std::pair<std::uint32_t, std::uint32_t>>
  resolve_create_mode_and_gid(const CallerIdentity& caller,
                              const InodeAuthMetadata& parent_dir,
                              InodeKind child_kind,
                              std::uint32_t requested_mode) const noexcept = 0;

  [[nodiscard]] virtual Status check_chmod(
      const CallerIdentity& caller, const InodeAuthMetadata& inode,
      std::uint32_t& in_out_mode) const noexcept = 0;

  [[nodiscard]] virtual Status check_chown(
      const CallerIdentity& caller, const InodeAuthMetadata& inode,
      std::optional<std::uint32_t> new_uid, std::optional<std::uint32_t> new_gid,
      std::uint32_t& in_out_mode) const noexcept = 0;

  [[nodiscard]] virtual Status check_sticky_remove(
      const CallerIdentity& caller, const InodeAuthMetadata& parent_dir,
      const InodeAuthMetadata& target) const noexcept = 0;

  [[nodiscard]] virtual Status check_xattr_set(
      const CallerIdentity& caller, const InodeAuthMetadata& inode,
      std::string_view name, std::size_t value_size,
      std::size_t existing_entry_bytes, std::size_t current_inode_xattr_bytes,
      std::size_t current_inode_xattr_count,
      bool is_replace) const noexcept = 0;

  [[nodiscard]] virtual Status validate_acl(
      InodeKind kind, AclType type,
      std::span<const PosixAclEntry> acl) const noexcept = 0;
};

class StandardPosixAuthEnforcer final : public PosixAuthEnforcer {
 public:
  [[nodiscard]] Status check_access(const CallerIdentity& caller,
                                    const InodeAuthMetadata& inode,
                                    AccessMask requested) const noexcept override;

  [[nodiscard]] Result<std::pair<std::uint32_t, std::uint32_t>>
  resolve_create_mode_and_gid(
      const CallerIdentity& caller, const InodeAuthMetadata& parent_dir,
      InodeKind child_kind,
      std::uint32_t requested_mode) const noexcept override;

  [[nodiscard]] Status check_chmod(
      const CallerIdentity& caller, const InodeAuthMetadata& inode,
      std::uint32_t& in_out_mode) const noexcept override;

  [[nodiscard]] Status check_chown(
      const CallerIdentity& caller, const InodeAuthMetadata& inode,
      std::optional<std::uint32_t> new_uid, std::optional<std::uint32_t> new_gid,
      std::uint32_t& in_out_mode) const noexcept override;

  [[nodiscard]] Status check_sticky_remove(
      const CallerIdentity& caller, const InodeAuthMetadata& parent_dir,
      const InodeAuthMetadata& target) const noexcept override;

  [[nodiscard]] Status check_xattr_set(
      const CallerIdentity& caller, const InodeAuthMetadata& inode,
      std::string_view name, std::size_t value_size,
      std::size_t existing_entry_bytes, std::size_t current_inode_xattr_bytes,
      std::size_t current_inode_xattr_count,
      bool is_replace) const noexcept override;

  [[nodiscard]] Status validate_acl(
      InodeKind kind, AclType type,
      std::span<const PosixAclEntry> acl) const noexcept override;
};

}  // namespace harnessfs::platform::cluster
