#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/client/core/core.hpp>
#include <harnessfs/client/namespace_ops/namespace_ops.hpp>

namespace harnessfs::client::security {

using InodeHandle = namespace_ops::InodeHandle;
using NodeKind = namespace_ops::NodeKind;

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

  [[nodiscard]] core::Error install(std::string_view credential,
                                    NumericIdentity identity);
  [[nodiscard]] core::Error remove(std::string_view credential);
  [[nodiscard]] core::Result<AuthenticatedIdentity> authenticate(
      std::string_view credential) const;
  [[nodiscard]] core::Result<NumericIdentity> verify(
      const AuthenticatedIdentity& identity) const;
  [[nodiscard]] bool knows_uid(std::uint32_t uid) const;
  [[nodiscard]] bool knows_gid(std::uint32_t gid) const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

enum class Access : std::uint8_t {
  execute = 1,
  write = 2,
  read = 4,
};

[[nodiscard]] constexpr Access operator|(Access left, Access right) noexcept {
  return static_cast<Access>(static_cast<std::uint8_t>(left) |
                             static_cast<std::uint8_t>(right));
}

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

// MemorySecurity is the metadata-security boundary used by the low-level
// client. All operations first verify the revision-bound identity and the full
// inode handle. Mode accepts only 07777 bits. Failed operations are atomic and
// never increment attribute_generation.
//
// Xattr results follow Linux errno conventions used by this surface:
//   malformed name EINVAL, name longer than 255 bytes ERANGE,
//   unsupported namespace EOPNOTSUPP, value longer than 64 KiB E2BIG,
//   absent attribute ENODATA, and per-inode storage exhaustion ENOSPC.
// Only user.* is supported, and user xattrs on symlinks return EPERM.
//
// ACLs contain exactly one USER_OBJ, GROUP_OBJ, and OTHER entry. Named entries
// require a unique known numeric qualifier and a MASK. ACLs are bounded to 64
// entries. Malformed ACLs return EINVAL and oversized ACLs return E2BIG.
class MemorySecurity final {
 public:
  MemorySecurity(std::shared_ptr<MemoryIdentityMap> identities,
                 InodeHandle root, std::uint32_t root_mode = 0755,
                 std::uint32_t root_uid = 0, std::uint32_t root_gid = 0);
  ~MemorySecurity();
  MemorySecurity(MemorySecurity&&) noexcept;
  MemorySecurity& operator=(MemorySecurity&&) noexcept;
  MemorySecurity(const MemorySecurity&) = delete;
  MemorySecurity& operator=(const MemorySecurity&) = delete;

  [[nodiscard]] core::Result<SecurityAttributes> getattr(
      const AuthenticatedIdentity& identity, InodeHandle inode) const;
  [[nodiscard]] core::Error check_access(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      Access requested) const;

  // Creation requires write+execute on a directory parent. The caller becomes
  // owner. The parent's setgid bit controls the new gid, and its default ACL is
  // inherited without granting permissions excluded by requested_mode.
  [[nodiscard]] core::Result<SecurityAttributes> create(
      const AuthenticatedIdentity& identity, InodeHandle parent,
      InodeHandle inode, NodeKind kind, std::uint32_t requested_mode);

  [[nodiscard]] core::Result<SecurityAttributes> chmod(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      std::uint32_t mode);
  [[nodiscard]] core::Result<SecurityAttributes> chown(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      std::optional<std::uint32_t> uid, std::optional<std::uint32_t> gid);

  [[nodiscard]] core::Error set_xattr(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      std::string_view name, std::span<const std::byte> value,
      XattrSetMode mode = XattrSetMode::upsert);
  [[nodiscard]] core::Result<core::Bytes> get_xattr(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      std::string_view name) const;
  [[nodiscard]] core::Result<std::vector<std::string>> list_xattrs(
      const AuthenticatedIdentity& identity, InodeHandle inode) const;
  [[nodiscard]] core::Error remove_xattr(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      std::string_view name);

  [[nodiscard]] core::Error set_acl(
      const AuthenticatedIdentity& identity, InodeHandle inode, AclType type,
      const PosixAcl& acl);
  [[nodiscard]] core::Result<PosixAcl> get_acl(
      const AuthenticatedIdentity& identity, InodeHandle inode,
      AclType type) const;
  [[nodiscard]] core::Error remove_acl(
      const AuthenticatedIdentity& identity, InodeHandle inode, AclType type);

  [[nodiscard]] std::size_t inode_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::security
