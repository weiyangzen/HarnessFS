#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <harnessfs/platform/cluster/posix_auth.hpp>
#include <harnessfs/platform/cluster/types.hpp>

namespace harnessfs::client::security {

using Bytes = std::vector<std::byte>;

struct Error {
  int number{};
  [[nodiscard]] explicit operator bool() const noexcept { return number != 0; }
  friend constexpr bool operator==(const Error&, const Error&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) noexcept(
      std::is_nothrow_move_constructible_v<T>) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(int error) noexcept {
    Result result;
    result.error_ = {error};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & noexcept { return *value_; }
  [[nodiscard]] const T& value() const& noexcept { return *value_; }
  [[nodiscard]] T&& value() && noexcept { return std::move(*value_); }
  [[nodiscard]] Error error() const noexcept { return error_; }

 private:
  std::optional<T> value_{};
  Error error_{};
};

struct InodeHandle {
  std::uint64_t inode{};
  std::uint64_t generation{};
  friend constexpr bool operator==(const InodeHandle&, const InodeHandle&) =
      default;
};

enum class NodeKind {
  regular,
  directory,
  symlink,
};

inline constexpr std::string_view kSystemPosixAclAccess =
    "system.posix_acl_access";
inline constexpr std::string_view kSystemPosixAclDefault =
    "system.posix_acl_default";
inline constexpr std::size_t kMaximumCallerSupplementaryGroups =
    platform::cluster::kMaxSupplementaryGroups;
inline constexpr std::size_t kMaximumXattrNameBytes =
    platform::cluster::kMaxXattrNameBytes;
inline constexpr std::size_t kMaximumXattrValueBytes =
    platform::cluster::kMaxXattrValueBytes;
inline constexpr std::size_t kMaximumXattrCountPerInode =
    platform::cluster::kMaxXattrCountPerInode;
inline constexpr std::size_t kMaximumXattrBytesPerInode =
    platform::cluster::kMaxXattrBytesPerInode;
inline constexpr std::size_t kMaximumAclEntries =
    platform::cluster::kMaxAclEntries;

// Numeric identities are accepted only after an authenticated credential has
// been mapped. Supplementary groups are canonicalized when a mapping is
// installed and are bounded to 64 entries.
struct NumericIdentity {
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::vector<std::uint32_t> supplementary_groups;
  friend bool operator==(const NumericIdentity&, const NumericIdentity&) =
      default;
};

class AuthenticatedIdentity final {
 public:
  AuthenticatedIdentity() = default;

  [[nodiscard]] const NumericIdentity& numeric() const noexcept;
  [[nodiscard]] std::string_view credential() const noexcept;
  [[nodiscard]] bool authenticated() const noexcept;

 private:
  friend class MemoryIdentityMap;
  AuthenticatedIdentity(std::string credential, NumericIdentity numeric,
                        std::uint64_t revision,
                        std::shared_ptr<const void> authority);

  std::string credential_;
  NumericIdentity numeric_;
  std::uint64_t revision_{};
  std::shared_ptr<const void> authority_;
};

// This deterministic mapper models the client-side result of authenticating a
// credential. Reinstalling or removing a credential revokes all identities
// previously issued for it. Such an identity returns ESTALE; a never-issued,
// foreign, or unknown identity returns EACCES.
class MemoryIdentityMap final {
 public:
  MemoryIdentityMap();
  ~MemoryIdentityMap();
  MemoryIdentityMap(MemoryIdentityMap&&) noexcept;
  MemoryIdentityMap& operator=(MemoryIdentityMap&&) noexcept;
  MemoryIdentityMap(const MemoryIdentityMap&) = delete;
  MemoryIdentityMap& operator=(const MemoryIdentityMap&) = delete;

  [[nodiscard]] Error install(std::string_view credential,
                              NumericIdentity identity);
  [[nodiscard]] Error remove(std::string_view credential);
  [[nodiscard]] Result<AuthenticatedIdentity> authenticate(
      std::string_view credential) const;
  [[nodiscard]] Result<NumericIdentity> verify(
      const AuthenticatedIdentity& identity) const;
  [[nodiscard]] bool knows_uid(std::uint32_t uid) const;
  [[nodiscard]] bool knows_gid(std::uint32_t gid) const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

enum class Access : std::uint8_t {
  none = 0,
  execute = 1,
  write = 2,
  read = 4,
};

[[nodiscard]] constexpr Access operator|(Access left, Access right) noexcept {
  return static_cast<Access>(static_cast<std::uint8_t>(left) |
                             static_cast<std::uint8_t>(right));
}

[[nodiscard]] constexpr Access operator&(Access left, Access right) noexcept {
  return static_cast<Access>(static_cast<std::uint8_t>(left) &
                             static_cast<std::uint8_t>(right));
}

enum class OpenMode : std::uint8_t {
  read_only = 0,
  write_only = 1,
  read_write = 2,
  exec_only = 3,
};

struct OpenRequest {
  OpenMode mode{OpenMode::read_only};
  bool truncate{false};
  bool directory_required{false};
  friend constexpr bool operator==(const OpenRequest&, const OpenRequest&) =
      default;
};

struct SetattrRequest {
  std::optional<std::uint32_t> mode{};
  std::optional<std::uint32_t> uid{};
  std::optional<std::uint32_t> gid{};
  std::optional<std::uint64_t> size{};
  bool set_atime{false};
  bool set_mtime{false};
  bool atime_now{false};
  bool mtime_now{false};
  friend constexpr bool operator==(const SetattrRequest&,
                                   const SetattrRequest&) = default;
};

enum class XattrSetMode {
  upsert,
  create_only,
  replace_only,
};

enum class AclType {
  access,
  default_acl,
};

enum class AclEntryTag {
  user_obj,
  user,
  group_obj,
  group,
  mask,
  other,
};

struct AclEntry {
  AclEntryTag tag{AclEntryTag::user_obj};
  std::optional<std::uint32_t> qualifier;
  std::uint8_t permissions{};
  friend bool operator==(const AclEntry&, const AclEntry&) = default;
};

struct PosixAcl {
  std::vector<AclEntry> entries;
  friend bool operator==(const PosixAcl&, const PosixAcl&) = default;
};

struct SecurityAttributes {
  InodeHandle handle{};
  NodeKind kind{NodeKind::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint64_t attribute_generation{};
  friend bool operator==(const SecurityAttributes&,
                         const SecurityAttributes&) = default;
};

// Converts raw FUSE caller fields (uid, gid, supplementary_groups from
// fuse_req_getgroups()) into a canonical CallerIdentity without coupling to
// mount.hpp. Enforces kMaxSupplementaryGroups (65,536) and RootSquashPolicy.
[[nodiscard]] Result<platform::cluster::CallerIdentity> make_fuse_caller_identity(
    std::uint32_t uid, std::uint32_t gid,
    std::span<const std::uint32_t> supplementary_groups,
    const platform::cluster::RootSquashPolicy& squash = {});

// Linux VFS posix_acl_xattr v2 binary codec (little-endian: u32 version=2,
// followed by N * {u16 tag, u16 perm, u32 id}).
[[nodiscard]] Result<Bytes> encode_posix_acl_xattr(const PosixAcl& acl);
[[nodiscard]] Result<PosixAcl> decode_posix_acl_xattr(
    std::span<const std::byte> encoded);

// Production client-side PosixAuthEnforcer implementation over full
// CallerIdentity (up to 65,536 supplementary groups) and RootSquashPolicy.
class ClientPosixAuthEnforcer final
    : public platform::cluster::PosixAuthEnforcer {
 public:
  ClientPosixAuthEnforcer() = default;
  explicit ClientPosixAuthEnforcer(
      platform::cluster::RootSquashPolicy root_squash) noexcept;

  [[nodiscard]] const platform::cluster::RootSquashPolicy& root_squash()
      const noexcept;

  [[nodiscard]] platform::cluster::Status check_access(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::InodeAuthMetadata& inode,
      platform::cluster::AccessMask requested) const noexcept override;

  [[nodiscard]] platform::cluster::Result<
      std::pair<std::uint32_t, std::uint32_t>>
  resolve_create_mode_and_gid(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::InodeAuthMetadata& parent_dir,
      platform::cluster::InodeKind child_kind,
      std::uint32_t requested_mode) const noexcept override;

  [[nodiscard]] platform::cluster::Status check_chmod(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::InodeAuthMetadata& inode,
      std::uint32_t& in_out_mode) const noexcept override;

  [[nodiscard]] platform::cluster::Status check_chown(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::InodeAuthMetadata& inode,
      std::optional<std::uint32_t> new_uid,
      std::optional<std::uint32_t> new_gid,
      std::uint32_t& in_out_mode) const noexcept override;

  [[nodiscard]] platform::cluster::Status check_sticky_remove(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::InodeAuthMetadata& parent_dir,
      const platform::cluster::InodeAuthMetadata& target)
      const noexcept override;

  [[nodiscard]] platform::cluster::Status check_xattr_set(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::InodeAuthMetadata& inode,
      std::string_view name, std::size_t value_size,
      std::size_t existing_entry_bytes, std::size_t current_inode_xattr_bytes,
      std::size_t current_inode_xattr_count,
      bool is_replace) const noexcept override;

  [[nodiscard]] platform::cluster::Status validate_acl(
      platform::cluster::InodeKind kind, platform::cluster::AclType type,
      std::span<const platform::cluster::PosixAclEntry> acl)
      const noexcept override;

  [[nodiscard]] platform::cluster::Status check_open(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::InodeAuthMetadata& inode,
      const OpenRequest& request) const noexcept;

  [[nodiscard]] platform::cluster::Status check_data_write(
      const platform::cluster::CallerIdentity& caller,
      const platform::cluster::InodeAuthMetadata& inode,
      std::uint32_t& in_out_mode) const noexcept;

 private:
  platform::cluster::RootSquashPolicy root_squash_{};
  platform::cluster::StandardPosixAuthEnforcer standard_{};
};

// MemorySecurity is the metadata-security authorization engine used by the
// low-level client. Operations support both revision-bound AuthenticatedIdentity
// credentials and live FUSE CallerIdentity{uid, gid, supplementary_groups}.
// Mode accepts only 07777 bits. Failed operations are atomic and never
// increment attribute_generation.
//
// Xattr results follow Linux errno conventions used by this surface:
//   malformed name EINVAL, name longer than 255 bytes ERANGE,
//   unsupported namespace EOPNOTSUPP, value longer than 64 KiB E2BIG,
//   absent attribute ENODATA, and per-inode storage/count exhaustion ENOSPC
//   (256 KiB over name.size()+value.size(), max 1,024 entries).
// user.* xattrs on symlinks return EPERM; system.posix_acl_{access,default}
// routes to ACL operations.
//
// ACLs contain exactly one USER_OBJ, GROUP_OBJ, and OTHER entry. Named entries
// require a unique numeric qualifier and a MASK. ACLs are bounded to 64
// entries. Malformed ACLs return EINVAL, oversized ACLs return E2BIG, and
// AclType::access on symlinks returns EOPNOTSUPP.
class MemorySecurity final {
 public:
  MemorySecurity(
      std::shared_ptr<MemoryIdentityMap> identities, InodeHandle root,
      std::uint32_t root_mode = 0755, std::uint32_t root_uid = 0,
      std::uint32_t root_gid = 0,
      platform::cluster::RootSquashPolicy root_squash = {},
      std::shared_ptr<const platform::cluster::PosixAuthEnforcer> enforcer =
          {});
  explicit MemorySecurity(
      InodeHandle root, std::uint32_t root_mode = 0755,
      std::uint32_t root_uid = 0, std::uint32_t root_gid = 0,
      platform::cluster::RootSquashPolicy root_squash = {},
      std::shared_ptr<const platform::cluster::PosixAuthEnforcer> enforcer =
          {});
  ~MemorySecurity();
  MemorySecurity(MemorySecurity&&) noexcept;
  MemorySecurity& operator=(MemorySecurity&&) noexcept;
  MemorySecurity(const MemorySecurity&) = delete;
  MemorySecurity& operator=(const MemorySecurity&) = delete;

  // AuthenticatedIdentity surface (revision-fenced via MemoryIdentityMap).
  [[nodiscard]] Result<SecurityAttributes> getattr(
      const AuthenticatedIdentity& identity, InodeHandle inode) const;
  [[nodiscard]] Error check_access(const AuthenticatedIdentity& identity,
                                   InodeHandle inode, Access requested) const;
  [[nodiscard]] Error access(const AuthenticatedIdentity& identity,
                             InodeHandle inode, Access requested) const;
  [[nodiscard]] Result<SecurityAttributes> open(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      const OpenRequest& request);
  [[nodiscard]] Result<SecurityAttributes> setattr(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      const SetattrRequest& request);
  [[nodiscard]] Result<SecurityAttributes> on_data_write(
      const AuthenticatedIdentity& identity, InodeHandle inode);
  [[nodiscard]] Result<SecurityAttributes> create(
      const AuthenticatedIdentity& identity, InodeHandle parent,
      InodeHandle inode, NodeKind kind, std::uint32_t requested_mode);
  [[nodiscard]] Result<SecurityAttributes> chmod(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      std::uint32_t mode);
  [[nodiscard]] Result<SecurityAttributes> chown(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      std::optional<std::uint32_t> uid, std::optional<std::uint32_t> gid);
  [[nodiscard]] Error unlink(const AuthenticatedIdentity& identity,
                             InodeHandle parent, InodeHandle target);
  [[nodiscard]] Error rmdir(const AuthenticatedIdentity& identity,
                            InodeHandle parent, InodeHandle target);
  [[nodiscard]] Error rename(const AuthenticatedIdentity& identity,
                             InodeHandle old_parent, InodeHandle src,
                             InodeHandle new_parent,
                             std::optional<InodeHandle> dst = std::nullopt);
  [[nodiscard]] Result<SecurityAttributes> link(
      const AuthenticatedIdentity& identity, InodeHandle existing,
      InodeHandle new_parent);
  [[nodiscard]] Error set_xattr(const AuthenticatedIdentity& identity,
                                InodeHandle inode, std::string_view name,
                                std::span<const std::byte> value,
                                XattrSetMode mode = XattrSetMode::upsert);
  [[nodiscard]] Result<Bytes> get_xattr(const AuthenticatedIdentity& identity,
                                        InodeHandle inode,
                                        std::string_view name) const;
  [[nodiscard]] Result<std::vector<std::string>> list_xattrs(
      const AuthenticatedIdentity& identity, InodeHandle inode) const;
  [[nodiscard]] Error remove_xattr(const AuthenticatedIdentity& identity,
                                   InodeHandle inode, std::string_view name);
  [[nodiscard]] Error set_acl(const AuthenticatedIdentity& identity,
                              InodeHandle inode, AclType type,
                              const PosixAcl& acl);
  [[nodiscard]] Result<PosixAcl> get_acl(const AuthenticatedIdentity& identity,
                                         InodeHandle inode, AclType type) const;
  [[nodiscard]] Error remove_acl(const AuthenticatedIdentity& identity,
                                 InodeHandle inode, AclType type);

  // Live FUSE CallerIdentity surface (uid, gid, up to 65,536 supplementary
  // groups + RootSquashPolicy).
  [[nodiscard]] Result<SecurityAttributes> getattr(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode) const;
  [[nodiscard]] Error check_access(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      Access requested) const;
  [[nodiscard]] Error access(const platform::cluster::CallerIdentity& caller,
                             InodeHandle inode, Access requested) const;
  [[nodiscard]] Result<SecurityAttributes> open(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      const OpenRequest& request);
  [[nodiscard]] Result<SecurityAttributes> setattr(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      const SetattrRequest& request);
  [[nodiscard]] Result<SecurityAttributes> on_data_write(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode);
  [[nodiscard]] Result<SecurityAttributes> create(
      const platform::cluster::CallerIdentity& caller, InodeHandle parent,
      InodeHandle inode, NodeKind kind, std::uint32_t requested_mode);
  [[nodiscard]] Result<SecurityAttributes> chmod(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      std::uint32_t mode);
  [[nodiscard]] Result<SecurityAttributes> chown(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      std::optional<std::uint32_t> uid, std::optional<std::uint32_t> gid);
  [[nodiscard]] Error unlink(const platform::cluster::CallerIdentity& caller,
                             InodeHandle parent, InodeHandle target);
  [[nodiscard]] Error rmdir(const platform::cluster::CallerIdentity& caller,
                            InodeHandle parent, InodeHandle target);
  [[nodiscard]] Error rename(const platform::cluster::CallerIdentity& caller,
                             InodeHandle old_parent, InodeHandle src,
                             InodeHandle new_parent,
                             std::optional<InodeHandle> dst = std::nullopt);
  [[nodiscard]] Result<SecurityAttributes> link(
      const platform::cluster::CallerIdentity& caller, InodeHandle existing,
      InodeHandle new_parent);
  [[nodiscard]] Error set_xattr(const platform::cluster::CallerIdentity& caller,
                                InodeHandle inode, std::string_view name,
                                std::span<const std::byte> value,
                                XattrSetMode mode = XattrSetMode::upsert);
  [[nodiscard]] Result<Bytes> get_xattr(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      std::string_view name) const;
  [[nodiscard]] Result<std::vector<std::string>> list_xattrs(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode) const;
  [[nodiscard]] Error remove_xattr(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      std::string_view name);
  [[nodiscard]] Error set_acl(const platform::cluster::CallerIdentity& caller,
                              InodeHandle inode, AclType type,
                              const PosixAcl& acl);
  [[nodiscard]] Result<PosixAcl> get_acl(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      AclType type) const;
  [[nodiscard]] Error remove_acl(
      const platform::cluster::CallerIdentity& caller, InodeHandle inode,
      AclType type);

  [[nodiscard]] std::size_t inode_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::security
