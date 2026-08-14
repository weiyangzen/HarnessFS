#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/namespace/core/core.hpp>
#include <harnessfs/namespace/handles/handles.hpp>

namespace harnessfs::namespace_attributes {

using Bytes = namespace_core::Bytes;
using FileHandle = namespace_handles::FileHandle;
using NamespaceSequence = namespace_core::RaftSequence;

enum class InodeKind : std::uint8_t {
  regular,
  directory,
  symlink,
};

enum class AclTag : std::uint8_t {
  user_object,
  named_user,
  group_object,
  named_group,
  mask,
  other,
};

struct AclEntry {
  AclTag tag{AclTag::user_object};
  std::optional<std::uint32_t> qualifier;
  std::uint8_t permissions{};
  friend bool operator==(const AclEntry&, const AclEntry&) = default;
};

struct AccessControlList {
  std::vector<AclEntry> entries;
  friend bool operator==(const AccessControlList&,
                         const AccessControlList&) = default;
};

enum class AclAction : std::uint8_t {
  retain,
  replace,
  clear,
};

struct AclChange {
  AclAction action{AclAction::retain};
  AccessControlList value;
};

struct XattrChange {
  std::string name;
  // A value installs/replaces the xattr; nullopt removes it.
  std::optional<Bytes> value;
};

struct AttributeRecord {
  FileHandle handle{};
  InodeKind kind{InodeKind::regular};
  std::uint32_t mode{};
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::uint64_t nlink{};
  std::uint64_t logical_bytes{};
  std::uint64_t raw_bytes{};
  std::uint64_t attribute_generation{1};
  std::uint64_t directory_generation{};
  NamespaceSequence changed_sequence{};
  std::uint64_t open_pins{};
  std::map<std::string, Bytes> xattrs;
  std::optional<AccessControlList> access_acl;
  std::optional<AccessControlList> default_acl;
  friend bool operator==(const AttributeRecord&, const AttributeRecord&) =
      default;
};

struct AttributeChange {
  std::optional<std::uint32_t> mode;
  std::optional<std::uint32_t> uid;
  std::optional<std::uint32_t> gid;
  std::optional<std::uint64_t> logical_bytes;
  std::optional<std::uint64_t> raw_bytes;
  std::vector<XattrChange> xattrs;
  AclChange access_acl;
  AclChange default_acl;

  [[nodiscard]] bool empty() const noexcept;
};

inline constexpr std::size_t kMaximumXattrNameBytes = 255;
inline constexpr std::size_t kMaximumXattrValueBytes = 64U * 1024U;

[[nodiscard]] int validate_acl(const AccessControlList& acl) noexcept;
[[nodiscard]] int validate_xattr_name(std::string_view name) noexcept;

// Applies a complete attribute mutation to a copy. On error, `record` is
// unchanged. Quota admission is deliberately performed by NamespaceLedger
// before this record is published.
[[nodiscard]] namespace_core::Result<AttributeRecord> apply_change(
    const AttributeRecord& record, const AttributeChange& change,
    NamespaceSequence sequence);

}  // namespace harnessfs::namespace_attributes
