#include <harnessfs/namespace/attributes/attributes.hpp>

#include <array>
#include <cerrno>
#include <set>
#include <utility>

namespace harnessfs::namespace_attributes {
namespace {

bool changes_acl(const AclChange& change) {
  return change.action != AclAction::retain;
}

int apply_acl(std::optional<AccessControlList>& target,
              const AclChange& change) {
  switch (change.action) {
    case AclAction::retain:
      return 0;
    case AclAction::clear:
      target.reset();
      return 0;
    case AclAction::replace:
      if (const int error = validate_acl(change.value); error != 0) {
        return error;
      }
      target = change.value;
      return 0;
  }
  return EINVAL;
}

}  // namespace

bool AttributeChange::empty() const noexcept {
  return !mode && !uid && !gid && !logical_bytes && !raw_bytes &&
         xattrs.empty() && !changes_acl(access_acl) &&
         !changes_acl(default_acl);
}

int validate_acl(const AccessControlList& acl) noexcept {
  std::array<unsigned, 6> counts{};
  std::set<std::pair<AclTag, std::uint32_t>> named;
  for (const AclEntry& entry : acl.entries) {
    const auto index = static_cast<std::size_t>(entry.tag);
    if (index >= counts.size() || entry.permissions > 7) return EINVAL;
    ++counts[index];
    const bool is_named = entry.tag == AclTag::named_user ||
                          entry.tag == AclTag::named_group;
    if (is_named != entry.qualifier.has_value()) return EINVAL;
    if (entry.qualifier && !named.emplace(entry.tag, *entry.qualifier).second) {
      return EINVAL;
    }
  }
  if (counts[static_cast<std::size_t>(AclTag::user_object)] != 1 ||
      counts[static_cast<std::size_t>(AclTag::group_object)] != 1 ||
      counts[static_cast<std::size_t>(AclTag::other)] != 1 ||
      counts[static_cast<std::size_t>(AclTag::mask)] > 1) {
    return EINVAL;
  }
  const bool has_named =
      counts[static_cast<std::size_t>(AclTag::named_user)] != 0 ||
      counts[static_cast<std::size_t>(AclTag::named_group)] != 0;
  if (has_named && counts[static_cast<std::size_t>(AclTag::mask)] != 1) {
    return EINVAL;
  }
  return 0;
}

int validate_xattr_name(std::string_view name) noexcept {
  if (name.empty() || name.size() > kMaximumXattrNameBytes ||
      name.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  if (!name.starts_with("user.") || name.size() == 5) return EOPNOTSUPP;
  return 0;
}

namespace_core::Result<AttributeRecord> apply_change(
    const AttributeRecord& record, const AttributeChange& change,
    NamespaceSequence sequence) {
  if (change.empty() || sequence == 0 ||
      sequence <= record.changed_sequence) {
    return namespace_core::Result<AttributeRecord>::failure(EINVAL);
  }
  if (record.kind == InodeKind::directory &&
      (change.logical_bytes || change.raw_bytes)) {
    return namespace_core::Result<AttributeRecord>::failure(EISDIR);
  }

  AttributeRecord next = record;
  if (change.mode) next.mode = *change.mode;
  if (change.uid) next.uid = *change.uid;
  if (change.gid) next.gid = *change.gid;
  if (change.logical_bytes) next.logical_bytes = *change.logical_bytes;
  if (change.raw_bytes) next.raw_bytes = *change.raw_bytes;
  for (const XattrChange& mutation : change.xattrs) {
    if (const int error = validate_xattr_name(mutation.name); error != 0) {
      return namespace_core::Result<AttributeRecord>::failure(error);
    }
    if (mutation.name == "user.hfs.version" ||
        mutation.name.starts_with("user.hfs.version.")) {
      return namespace_core::Result<AttributeRecord>::failure(EROFS);
    }
    if (mutation.value) {
      if (mutation.value->size() > kMaximumXattrValueBytes) {
        return namespace_core::Result<AttributeRecord>::failure(E2BIG);
      }
      next.xattrs[mutation.name] = *mutation.value;
    } else if (next.xattrs.erase(mutation.name) == 0) {
      return namespace_core::Result<AttributeRecord>::failure(ENODATA);
    }
  }
  if (const int error = apply_acl(next.access_acl, change.access_acl);
      error != 0) {
    return namespace_core::Result<AttributeRecord>::failure(error);
  }
  if (changes_acl(change.default_acl) &&
      record.kind != InodeKind::directory) {
    return namespace_core::Result<AttributeRecord>::failure(ENOTDIR);
  }
  if (const int error = apply_acl(next.default_acl, change.default_acl);
      error != 0) {
    return namespace_core::Result<AttributeRecord>::failure(error);
  }
  if (next.attribute_generation == UINT64_MAX) {
    return namespace_core::Result<AttributeRecord>::failure(EOVERFLOW);
  }
  ++next.attribute_generation;
  next.changed_sequence = sequence;
  return namespace_core::Result<AttributeRecord>::success(std::move(next));
}

}  // namespace harnessfs::namespace_attributes
