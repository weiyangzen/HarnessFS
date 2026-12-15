#include "harnessfs/platform/cluster/posix_auth.hpp"

#include <algorithm>
#include <set>
#include <utility>

namespace harnessfs::platform::cluster {
namespace {

constexpr std::uint8_t kAclReadBit = 04U;
constexpr std::uint8_t kAclWriteBit = 02U;
constexpr std::uint8_t kAclExecBit = 01U;
constexpr std::uint8_t kAclPermMask = 07U;

[[nodiscard]] std::uint8_t to_perm_bits(AccessMask requested) noexcept {
  std::uint8_t bits = 0;
  if (has_access(requested, AccessMask::read)) {
    bits |= kAclReadBit;
  }
  if (has_access(requested, AccessMask::write)) {
    bits |= kAclWriteBit;
  }
  if (has_access(requested, AccessMask::execute)) {
    bits |= kAclExecBit;
  }
  return bits;
}

[[nodiscard]] bool validate_xattr_name(std::string_view name) noexcept {
  if (name.empty() || name.size() > kMaxXattrNameBytes) {
    return false;
  }
  if (name.find('\0') != std::string_view::npos) {
    return false;
  }
  constexpr std::string_view kUserPrefix = "user.";
  return name.size() > kUserPrefix.size() && name.starts_with(kUserPrefix);
}

}  // namespace

bool CallerIdentity::in_group(std::uint32_t target_gid) const noexcept {
  if (gid == target_gid) {
    return true;
  }
  return std::find(supplementary_groups.begin(), supplementary_groups.end(),
                   target_gid) != supplementary_groups.end();
}

Result<CallerIdentity> canonicalize_caller_identity(
    CallerIdentity input, const RootSquashPolicy& squash) noexcept {
  if (input.uid == kInvalidUnixId || input.gid == kInvalidUnixId) {
    return Result<CallerIdentity>::failure(ClusterErrc::access_denied,
                                           "invalid caller uid or gid");
  }
  if (input.supplementary_groups.size() > kMaxSupplementaryGroups) {
    return Result<CallerIdentity>::failure(
        ClusterErrc::too_big, "supplementary_groups exceeds maximum count");
  }
  for (const std::uint32_t group_id : input.supplementary_groups) {
    if (group_id == kInvalidUnixId) {
      return Result<CallerIdentity>::failure(
          ClusterErrc::access_denied, "invalid supplementary group id");
    }
  }
  if (squash.enabled) {
    if (squash.squash_uid == kRootUid || squash.squash_gid == kRootGid ||
        squash.squash_uid == kInvalidUnixId ||
        squash.squash_gid == kInvalidUnixId) {
      return Result<CallerIdentity>::failure(
          ClusterErrc::invalid_argument,
          "root_squash targets must be valid non-root IDs");
    }
    if (input.uid == kRootUid) {
      input.uid = squash.squash_uid;
    }
    if (input.gid == kRootGid) {
      input.gid = squash.squash_gid;
    }
    for (std::uint32_t& group_id : input.supplementary_groups) {
      if (group_id == kRootGid) {
        group_id = squash.squash_gid;
      }
    }
  }

  std::sort(input.supplementary_groups.begin(),
            input.supplementary_groups.end());
  input.supplementary_groups.erase(
      std::unique(input.supplementary_groups.begin(),
                  input.supplementary_groups.end()),
      input.supplementary_groups.end());
  return Result<CallerIdentity>::success(std::move(input));
}

Status StandardPosixAuthEnforcer::validate_acl(
    InodeKind kind, AclType type,
    std::span<const PosixAclEntry> acl) const noexcept {
  if (kind == InodeKind::symlink && type == AclType::access) {
    return Status::failure(ClusterErrc::not_supported,
                           "symlinks do not support access ACLs");
  }
  if (kind != InodeKind::directory && type == AclType::default_acl) {
    return Status::failure(ClusterErrc::not_a_directory,
                           "default ACL requires a directory");
  }
  if (acl.empty() || acl.size() > kMaxAclEntries) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "ACL entry count out of range");
  }

  std::size_t user_obj_count = 0;
  std::size_t group_obj_count = 0;
  std::size_t other_count = 0;
  std::size_t mask_count = 0;
  std::size_t named_count = 0;
  std::set<std::uint32_t> seen_users;
  std::set<std::uint32_t> seen_groups;

  for (const auto& entry : acl) {
    if ((entry.permissions & ~kAclPermMask) != 0U) {
      return Status::failure(ClusterErrc::invalid_argument,
                             "ACL permissions out of range");
    }
    switch (entry.tag) {
      case PosixAclTag::user_obj:
        if (entry.qualifier.has_value()) {
          return Status::failure(ClusterErrc::invalid_argument,
                                 "user_obj cannot carry qualifier");
        }
        ++user_obj_count;
        break;
      case PosixAclTag::group_obj:
        if (entry.qualifier.has_value()) {
          return Status::failure(ClusterErrc::invalid_argument,
                                 "group_obj cannot carry qualifier");
        }
        ++group_obj_count;
        break;
      case PosixAclTag::other:
        if (entry.qualifier.has_value()) {
          return Status::failure(ClusterErrc::invalid_argument,
                                 "other cannot carry qualifier");
        }
        ++other_count;
        break;
      case PosixAclTag::mask:
        if (entry.qualifier.has_value()) {
          return Status::failure(ClusterErrc::invalid_argument,
                                 "mask cannot carry qualifier");
        }
        ++mask_count;
        break;
      case PosixAclTag::user:
        if (!entry.qualifier.has_value() ||
            *entry.qualifier == kInvalidUnixId ||
            !seen_users.insert(*entry.qualifier).second) {
          return Status::failure(ClusterErrc::invalid_argument,
                                 "invalid or duplicate ACL user qualifier");
        }
        ++named_count;
        break;
      case PosixAclTag::group:
        if (!entry.qualifier.has_value() ||
            *entry.qualifier == kInvalidUnixId ||
            !seen_groups.insert(*entry.qualifier).second) {
          return Status::failure(ClusterErrc::invalid_argument,
                                 "invalid or duplicate ACL group qualifier");
        }
        ++named_count;
        break;
      default:
        return Status::failure(ClusterErrc::invalid_argument,
                               "unknown ACL tag");
    }
  }

  if (user_obj_count != 1U || group_obj_count != 1U || other_count != 1U ||
      mask_count > 1U) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "ACL missing required base entries");
  }
  if (named_count > 0U && mask_count != 1U) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "extended ACL requires a mask entry");
  }
  return Status::success();
}

Status StandardPosixAuthEnforcer::check_access(
    const CallerIdentity& caller, const InodeAuthMetadata& inode,
    AccessMask requested) const noexcept {
  if (caller.uid == kInvalidUnixId || caller.gid == kInvalidUnixId) {
    return Status::failure(ClusterErrc::access_denied,
                           "invalid caller identity");
  }
  if ((static_cast<std::uint8_t>(requested) & ~kAclPermMask) != 0U) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "invalid access mask bits");
  }
  const std::uint8_t req_bits = to_perm_bits(requested);
  if (req_bits == 0U) {
    return Status::success();
  }

  if (!inode.access_acl.empty()) {
    const Status acl_status =
        validate_acl(inode.kind, AclType::access, inode.access_acl);
    if (!acl_status) {
      return acl_status;
    }
  }

  if (caller.uid == kRootUid) {
    if (inode.kind == InodeKind::regular &&
        (req_bits & kAclExecBit) != 0U) {
      bool any_exec = false;
      if (inode.access_acl.empty()) {
        any_exec = (inode.mode & 0111U) != 0U;
      } else {
        std::uint8_t mask_perms = kAclPermMask;
        bool has_mask = false;
        for (const auto& entry : inode.access_acl) {
          if (entry.tag == PosixAclTag::mask) {
            mask_perms = entry.permissions;
            has_mask = true;
            break;
          }
        }
        for (const auto& entry : inode.access_acl) {
          std::uint8_t eff = entry.permissions;
          if (has_mask && (entry.tag == PosixAclTag::user ||
                           entry.tag == PosixAclTag::group_obj ||
                           entry.tag == PosixAclTag::group)) {
            eff &= mask_perms;
          }
          if ((eff & kAclExecBit) != 0U) {
            any_exec = true;
            break;
          }
        }
      }
      if (!any_exec) {
        return Status::failure(ClusterErrc::access_denied,
                               "regular file has no execute bit for root");
      }
    }
    return Status::success();
  }

  if (inode.access_acl.empty()) {
    std::uint32_t granted = 0;
    if (caller.uid == inode.uid) {
      granted = (inode.mode >> 6U) & kAclPermMask;
    } else if (caller.in_group(inode.gid)) {
      granted = (inode.mode >> 3U) & kAclPermMask;
    } else {
      granted = inode.mode & kAclPermMask;
    }
    if ((granted & req_bits) != req_bits) {
      return Status::failure(ClusterErrc::access_denied,
                             "POSIX mode access denied");
    }
    return Status::success();
  }

  std::uint8_t user_obj_perms = 0;
  std::uint8_t group_obj_perms = 0;
  std::uint8_t other_perms = 0;
  std::uint8_t mask_perms = kAclPermMask;
  bool has_mask = false;
  std::optional<std::uint8_t> matched_named_user;
  bool matched_group_class = caller.in_group(inode.gid);
  std::uint8_t combined_group_perms = 0;

  for (const auto& entry : inode.access_acl) {
    switch (entry.tag) {
      case PosixAclTag::user_obj:
        user_obj_perms = entry.permissions;
        break;
      case PosixAclTag::user:
        if (entry.qualifier == caller.uid) {
          matched_named_user = entry.permissions;
        }
        break;
      case PosixAclTag::group_obj:
        group_obj_perms = entry.permissions;
        break;
      case PosixAclTag::group:
        if (entry.qualifier.has_value() &&
            caller.in_group(*entry.qualifier)) {
          matched_group_class = true;
          combined_group_perms |= entry.permissions;
        }
        break;
      case PosixAclTag::mask:
        mask_perms = entry.permissions;
        has_mask = true;
        break;
      case PosixAclTag::other:
        other_perms = entry.permissions;
        break;
    }
  }

  std::uint8_t granted = 0;
  if (caller.uid == inode.uid) {
    granted = user_obj_perms;
  } else if (matched_named_user.has_value()) {
    granted = has_mask ? (*matched_named_user & mask_perms) : *matched_named_user;
  } else if (matched_group_class) {
    if (caller.in_group(inode.gid)) {
      combined_group_perms |= group_obj_perms;
    }
    granted = has_mask ? (combined_group_perms & mask_perms)
                       : combined_group_perms;
  } else {
    granted = other_perms;
  }

  if ((granted & req_bits) != req_bits) {
    return Status::failure(ClusterErrc::access_denied,
                           "POSIX ACL access denied");
  }
  return Status::success();
}

Result<std::pair<std::uint32_t, std::uint32_t>>
StandardPosixAuthEnforcer::resolve_create_mode_and_gid(
    const CallerIdentity& caller, const InodeAuthMetadata& parent_dir,
    InodeKind child_kind, std::uint32_t requested_mode) const noexcept {
  if (parent_dir.kind != InodeKind::directory) {
    return Result<std::pair<std::uint32_t, std::uint32_t>>::failure(
        ClusterErrc::not_a_directory, "parent inode is not a directory");
  }
  if ((requested_mode & ~kModePermMask) != 0U) {
    return Result<std::pair<std::uint32_t, std::uint32_t>>::failure(
        ClusterErrc::invalid_argument, "requested_mode has non-permission bits");
  }
  const Status parent_access = check_access(
      caller, parent_dir, AccessMask::write | AccessMask::execute);
  if (!parent_access) {
    return Result<std::pair<std::uint32_t, std::uint32_t>>::failure(
        parent_access.error());
  }

  const bool inherit_gid = (parent_dir.mode & kModeSetGidBit) != 0U;
  const std::uint32_t new_gid = inherit_gid ? parent_dir.gid : caller.gid;
  std::uint32_t new_mode = requested_mode & kModePermMask;
  if (inherit_gid && child_kind == InodeKind::directory) {
    new_mode |= kModeSetGidBit;
  }
  if ((new_mode & kModeSetGidBit) != 0U && caller.uid != kRootUid &&
      !caller.in_group(new_gid)) {
    new_mode &= ~kModeSetGidBit;
  }
  return Result<std::pair<std::uint32_t, std::uint32_t>>::success(
      {new_mode, new_gid});
}

Status StandardPosixAuthEnforcer::check_chmod(
    const CallerIdentity& caller, const InodeAuthMetadata& inode,
    std::uint32_t& in_out_mode) const noexcept {
  if (caller.uid == kInvalidUnixId || caller.gid == kInvalidUnixId) {
    return Status::failure(ClusterErrc::access_denied,
                           "invalid caller identity");
  }
  if ((in_out_mode & ~kModePermMask) != 0U) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "chmod mode has non-permission bits");
  }
  if (inode.kind == InodeKind::symlink) {
    return Status::failure(ClusterErrc::not_supported,
                           "chmod is not supported on symlinks");
  }
  if (caller.uid != kRootUid && caller.uid != inode.uid) {
    return Status::failure(ClusterErrc::permission_denied,
                           "chmod requires root or inode owner");
  }
  if (caller.uid != kRootUid && (in_out_mode & kModeSetGidBit) != 0U &&
      !caller.in_group(inode.gid)) {
    in_out_mode &= ~kModeSetGidBit;
  }
  return Status::success();
}

Status StandardPosixAuthEnforcer::check_chown(
    const CallerIdentity& caller, const InodeAuthMetadata& inode,
    std::optional<std::uint32_t> new_uid, std::optional<std::uint32_t> new_gid,
    std::uint32_t& in_out_mode) const noexcept {
  if (caller.uid == kInvalidUnixId || caller.gid == kInvalidUnixId) {
    return Status::failure(ClusterErrc::access_denied,
                           "invalid caller identity");
  }
  if (!new_uid.has_value() && !new_gid.has_value()) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "chown requires uid or gid");
  }
  if ((new_uid.has_value() && *new_uid == kInvalidUnixId) ||
      (new_gid.has_value() && *new_gid == kInvalidUnixId)) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "invalid target uid or gid");
  }
  if (caller.uid != kRootUid && caller.uid != inode.uid) {
    return Status::failure(ClusterErrc::permission_denied,
                           "chown requires root or inode owner");
  }

  const std::uint32_t target_uid = new_uid.value_or(inode.uid);
  const std::uint32_t target_gid = new_gid.value_or(inode.gid);
  if (caller.uid != kRootUid &&
      (target_uid != inode.uid || !caller.in_group(target_gid))) {
    return Status::failure(ClusterErrc::permission_denied,
                           "non-root chown cannot transfer uid or outside gid");
  }
  if (target_uid != inode.uid || target_gid != inode.gid) {
    in_out_mode &= ~(kModeSetUidBit | kModeSetGidBit);
  }
  return Status::success();
}

Status StandardPosixAuthEnforcer::check_sticky_remove(
    const CallerIdentity& caller, const InodeAuthMetadata& parent_dir,
    const InodeAuthMetadata& target) const noexcept {
  if (parent_dir.kind != InodeKind::directory) {
    return Status::failure(ClusterErrc::not_a_directory,
                           "parent inode is not a directory");
  }
  const Status parent_access = check_access(
      caller, parent_dir, AccessMask::write | AccessMask::execute);
  if (!parent_access) {
    return parent_access;
  }
  if ((parent_dir.mode & kModeStickyBit) != 0U && caller.uid != kRootUid) {
    if (caller.uid != target.uid && caller.uid != parent_dir.uid) {
      return Status::failure(ClusterErrc::permission_denied,
                             "sticky bit prevents removal by non-owner");
    }
  }
  return Status::success();
}

Status StandardPosixAuthEnforcer::check_xattr_set(
    const CallerIdentity& caller, const InodeAuthMetadata& inode,
    std::string_view name, std::size_t value_size,
    std::size_t existing_entry_bytes, std::size_t current_inode_xattr_bytes,
    std::size_t current_inode_xattr_count, bool is_replace) const noexcept {
  if (!validate_xattr_name(name)) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "xattr name must be valid user.* attribute");
  }
  if (value_size > kMaxXattrValueBytes) {
    return Status::failure(ClusterErrc::too_big,
                           "xattr value exceeds maximum size");
  }
  if (inode.kind == InodeKind::symlink) {
    return Status::failure(ClusterErrc::permission_denied,
                           "user.* xattrs are forbidden on symlinks");
  }
  const Status write_access = check_access(caller, inode, AccessMask::write);
  if (!write_access) {
    return write_access;
  }
  if (current_inode_xattr_bytes < existing_entry_bytes) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "existing_entry_bytes exceeds current total");
  }
  const std::size_t new_entry_bytes = name.size() + value_size;
  const std::size_t retained_bytes =
      current_inode_xattr_bytes - existing_entry_bytes;
  if (retained_bytes > kMaxXattrBytesPerInode ||
      new_entry_bytes > kMaxXattrBytesPerInode - retained_bytes) {
    return Status::failure(ClusterErrc::no_space,
                           "inode xattr byte quota exceeded");
  }
  if (!is_replace && current_inode_xattr_count >= kMaxXattrCountPerInode) {
    return Status::failure(ClusterErrc::no_space,
                           "inode xattr entry count quota exceeded");
  }
  return Status::success();
}

}  // namespace harnessfs::platform::cluster
