#include <harnessfs/client/security/security.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <tuple>
#include <utility>

namespace harnessfs::client::security {
namespace {

constexpr std::size_t kMaximumCredentialBytes = 255;
constexpr std::size_t kMaximumMapSupplementaryGroups = 64;
constexpr std::uint32_t kModeMask = platform::cluster::kModePermMask;
constexpr std::uint32_t kSgidBit = platform::cluster::kModeSetGidBit;
constexpr std::uint32_t kStickyBit = platform::cluster::kModeStickyBit;
constexpr std::uint32_t kSuidSgidMask =
    platform::cluster::kModeSetUidBit | platform::cluster::kModeSetGidBit;
constexpr std::uint32_t kPosixAclXattrVersion = 2U;
constexpr std::uint32_t kPosixAclUndefinedId = 0xFFFFFFFFU;

template <class T>
Result<T> failure(int error) noexcept {
  return Result<T>::failure(error);
}

int to_sys_errno(const platform::cluster::ClusterError& error) noexcept {
  if (error.sys_errno != 0) return error.sys_errno;
  const int mapped = platform::cluster::to_errno(error.code);
  return mapped != 0 ? mapped : EINVAL;
}

int to_sys_errno(const platform::cluster::Status& status) noexcept {
  return to_sys_errno(status.error());
}

platform::cluster::InodeKind to_cluster_kind(NodeKind kind) noexcept {
  switch (kind) {
    case NodeKind::regular: return platform::cluster::InodeKind::regular;
    case NodeKind::directory: return platform::cluster::InodeKind::directory;
    case NodeKind::symlink: return platform::cluster::InodeKind::symlink;
  }
  return platform::cluster::InodeKind::regular;
}

platform::cluster::AclType to_cluster_acl_type(AclType type) noexcept {
  return type == AclType::default_acl
             ? platform::cluster::AclType::default_acl
             : platform::cluster::AclType::access;
}

platform::cluster::PosixAclTag to_cluster_acl_tag(AclEntryTag tag) noexcept {
  switch (tag) {
    case AclEntryTag::user_obj: return platform::cluster::PosixAclTag::user_obj;
    case AclEntryTag::user: return platform::cluster::PosixAclTag::user;
    case AclEntryTag::group_obj:
      return platform::cluster::PosixAclTag::group_obj;
    case AclEntryTag::group: return platform::cluster::PosixAclTag::group;
    case AclEntryTag::mask: return platform::cluster::PosixAclTag::mask;
    case AclEntryTag::other: return platform::cluster::PosixAclTag::other;
  }
  return platform::cluster::PosixAclTag::other;
}

int validate_credential(std::string_view credential) noexcept {
  if (credential.size() > kMaximumCredentialBytes) return ERANGE;
  if (credential.empty() || credential.find('\0') != std::string_view::npos) {
    return EINVAL;
  }
  return 0;
}

bool is_posix_acl_xattr(std::string_view name) noexcept {
  return name == kSystemPosixAclAccess || name == kSystemPosixAclDefault;
}

int validate_user_xattr_name(std::string_view name) noexcept {
  if (name.size() > kMaximumXattrNameBytes) return ERANGE;
  if (name.empty() || name.find('\0') != std::string_view::npos) return EINVAL;
  constexpr std::string_view prefix = "user.";
  if (!name.starts_with(prefix)) {
    return name.find('.') == std::string_view::npos ? EINVAL : EOPNOTSUPP;
  }
  return name.size() == prefix.size() ? EINVAL : 0;
}

bool is_member(const platform::cluster::CallerIdentity& caller,
               std::uint32_t gid) noexcept {
  return caller.gid == gid ||
         std::binary_search(caller.supplementary_groups.begin(),
                            caller.supplementary_groups.end(), gid);
}

bool is_member_numeric(const NumericIdentity& identity,
                       std::uint32_t gid) noexcept {
  return identity.gid == gid ||
         std::binary_search(identity.supplementary_groups.begin(),
                            identity.supplementary_groups.end(), gid);
}

struct EffectiveCaller {
  std::uint32_t uid{};
  std::uint32_t gid{};
  std::span<const std::uint32_t> supplementary_groups{};
  bool squash_zero{false};
  std::uint32_t squash_gid{platform::cluster::kDefaultSquashId};

  [[nodiscard]] bool in_group(std::uint32_t target_gid) const noexcept {
    if (gid == target_gid) return true;
    for (const std::uint32_t raw_gid : supplementary_groups) {
      const std::uint32_t eff =
          (squash_zero && raw_gid == 0U) ? squash_gid : raw_gid;
      if (eff == target_gid) return true;
    }
    return false;
  }
};

platform::cluster::Result<EffectiveCaller> make_effective_caller(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::RootSquashPolicy& squash) noexcept {
  if (caller.uid == platform::cluster::kInvalidUnixId ||
      caller.gid == platform::cluster::kInvalidUnixId) {
    return platform::cluster::Result<EffectiveCaller>::failure(
        platform::cluster::ClusterErrc::access_denied, EACCES,
        "invalid caller uid or gid");
  }
  if (caller.supplementary_groups.size() > kMaximumCallerSupplementaryGroups) {
    return platform::cluster::Result<EffectiveCaller>::failure(
        platform::cluster::ClusterErrc::too_big, E2BIG,
        "supplementary_groups exceeds maximum count");
  }
  for (const std::uint32_t group_id : caller.supplementary_groups) {
    if (group_id == platform::cluster::kInvalidUnixId) {
      return platform::cluster::Result<EffectiveCaller>::failure(
          platform::cluster::ClusterErrc::access_denied, EACCES,
          "invalid supplementary group id");
    }
  }
  EffectiveCaller eff{caller.uid, caller.gid, caller.supplementary_groups,
                      false, squash.squash_gid};
  if (squash.enabled) {
    if (squash.squash_uid == platform::cluster::kRootUid ||
        squash.squash_gid == platform::cluster::kRootGid ||
        squash.squash_uid == platform::cluster::kInvalidUnixId ||
        squash.squash_gid == platform::cluster::kInvalidUnixId) {
      return platform::cluster::Result<EffectiveCaller>::failure(
          platform::cluster::ClusterErrc::invalid_argument, EINVAL,
          "root_squash targets must be valid non-root IDs");
    }
    if (eff.uid == platform::cluster::kRootUid) eff.uid = squash.squash_uid;
    if (eff.gid == platform::cluster::kRootGid) eff.gid = squash.squash_gid;
    eff.squash_zero = true;
  }
  return platform::cluster::Result<EffectiveCaller>::success(eff);
}

platform::cluster::Status check_access_effective(
    const EffectiveCaller& caller,
    const platform::cluster::InodeAuthMetadata& inode,
    platform::cluster::AccessMask requested,
    const platform::cluster::PosixAuthEnforcer& validator) noexcept {
  const auto req_bits = static_cast<std::uint8_t>(requested);
  if ((req_bits & ~7U) != 0U) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::invalid_argument, EINVAL,
        "invalid access mask bits");
  }
  if (req_bits == 0U) return platform::cluster::Status::success();
  if (!inode.access_acl.empty()) {
    const auto acl_status = validator.validate_acl(
        inode.kind, platform::cluster::AclType::access, inode.access_acl);
    if (!acl_status) return acl_status;
  }

  if (caller.uid == platform::cluster::kRootUid) {
    if (inode.kind == platform::cluster::InodeKind::regular &&
        (req_bits & 1U) != 0U) {
      bool any_exec = false;
      if (inode.access_acl.empty()) {
        any_exec = (inode.mode & 0111U) != 0U;
      } else {
        std::uint8_t mask_perms = 7U;
        bool has_mask = false;
        for (const auto& entry : inode.access_acl) {
          if (entry.tag == platform::cluster::PosixAclTag::mask) {
            mask_perms = entry.permissions;
            has_mask = true;
            break;
          }
        }
        for (const auto& entry : inode.access_acl) {
          std::uint8_t eff = entry.permissions;
          if (has_mask &&
              (entry.tag == platform::cluster::PosixAclTag::user ||
               entry.tag == platform::cluster::PosixAclTag::group_obj ||
               entry.tag == platform::cluster::PosixAclTag::group)) {
            eff &= mask_perms;
          }
          if ((eff & 1U) != 0U) {
            any_exec = true;
            break;
          }
        }
      }
      if (!any_exec) {
        return platform::cluster::Status::failure(
            platform::cluster::ClusterErrc::access_denied, EACCES,
            "regular file has no execute bit for root");
      }
    }
    return platform::cluster::Status::success();
  }

  if (inode.access_acl.empty()) {
    const std::uint32_t granted =
        caller.uid == inode.uid
            ? ((inode.mode >> 6U) & 7U)
            : (caller.in_group(inode.gid) ? ((inode.mode >> 3U) & 7U)
                                          : (inode.mode & 7U));
    if ((granted & req_bits) != req_bits) {
      return platform::cluster::Status::failure(
          platform::cluster::ClusterErrc::access_denied, EACCES,
          "POSIX mode access denied");
    }
    return platform::cluster::Status::success();
  }

  std::uint8_t user_obj_perms = 0, group_obj_perms = 0, other_perms = 0;
  std::uint8_t mask_perms = 7U, combined_group_perms = 0;
  bool has_mask = false;
  std::optional<std::uint8_t> matched_named_user;
  bool matched_group_class = caller.in_group(inode.gid);

  for (const auto& entry : inode.access_acl) {
    switch (entry.tag) {
      case platform::cluster::PosixAclTag::user_obj:
        user_obj_perms = entry.permissions;
        break;
      case platform::cluster::PosixAclTag::user:
        if (entry.qualifier == caller.uid) {
          matched_named_user = entry.permissions;
        }
        break;
      case platform::cluster::PosixAclTag::group_obj:
        group_obj_perms = entry.permissions;
        break;
      case platform::cluster::PosixAclTag::group:
        if (entry.qualifier.has_value() &&
            caller.in_group(*entry.qualifier)) {
          matched_group_class = true;
          combined_group_perms |= entry.permissions;
        }
        break;
      case platform::cluster::PosixAclTag::mask:
        mask_perms = entry.permissions;
        has_mask = true;
        break;
      case platform::cluster::PosixAclTag::other:
        other_perms = entry.permissions;
        break;
    }
  }

  std::uint8_t granted = 0;
  if (caller.uid == inode.uid) {
    granted = user_obj_perms;
  } else if (matched_named_user.has_value()) {
    granted = has_mask ? (*matched_named_user & mask_perms)
                       : *matched_named_user;
  } else if (matched_group_class) {
    if (caller.in_group(inode.gid)) combined_group_perms |= group_obj_perms;
    granted = has_mask ? (combined_group_perms & mask_perms)
                       : combined_group_perms;
  } else {
    granted = other_perms;
  }
  if ((granted & req_bits) != req_bits) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::access_denied, EACCES,
        "POSIX ACL access denied");
  }
  return platform::cluster::Status::success();
}

const AclEntry* find_acl_entry(
    const PosixAcl& acl, AclEntryTag tag,
    std::optional<std::uint32_t> qualifier = std::nullopt) {
  const auto found = std::find_if(
      acl.entries.begin(), acl.entries.end(), [&](const AclEntry& entry) {
        return entry.tag == tag && entry.qualifier == qualifier;
      });
  return found == acl.entries.end() ? nullptr : &*found;
}

AclEntry* find_acl_entry(PosixAcl& acl, AclEntryTag tag) {
  const auto found = std::find_if(
      acl.entries.begin(), acl.entries.end(),
      [tag](const AclEntry& entry) { return entry.tag == tag; });
  return found == acl.entries.end() ? nullptr : &*found;
}

PosixAcl minimal_acl(std::uint32_t mode) {
  return {{{AclEntryTag::user_obj, std::nullopt,
            static_cast<std::uint8_t>((mode >> 6U) & 7U)},
           {AclEntryTag::group_obj, std::nullopt,
            static_cast<std::uint8_t>((mode >> 3U) & 7U)},
           {AclEntryTag::other, std::nullopt,
            static_cast<std::uint8_t>(mode & 7U)}}};
}

std::uint32_t mode_permissions(const PosixAcl& acl) {
  const AclEntry* owner = find_acl_entry(acl, AclEntryTag::user_obj);
  const AclEntry* group = find_acl_entry(acl, AclEntryTag::group_obj);
  const AclEntry* mask = find_acl_entry(acl, AclEntryTag::mask);
  const AclEntry* other = find_acl_entry(acl, AclEntryTag::other);
  return (static_cast<std::uint32_t>(owner->permissions) << 6U) |
         (static_cast<std::uint32_t>(
              (mask == nullptr ? group : mask)->permissions)
          << 3U) |
         static_cast<std::uint32_t>(other->permissions);
}

void apply_mode_to_acl(PosixAcl& acl, std::uint32_t mode) {
  find_acl_entry(acl, AclEntryTag::user_obj)->permissions =
      static_cast<std::uint8_t>((mode >> 6U) & 7U);
  AclEntry* mask = find_acl_entry(acl, AclEntryTag::mask);
  (mask == nullptr ? find_acl_entry(acl, AclEntryTag::group_obj) : mask)
      ->permissions = static_cast<std::uint8_t>((mode >> 3U) & 7U);
  find_acl_entry(acl, AclEntryTag::other)->permissions =
      static_cast<std::uint8_t>(mode & 7U);
}

void restrict_inherited_acl(PosixAcl& acl, std::uint32_t requested_mode) {
  find_acl_entry(acl, AclEntryTag::user_obj)->permissions &=
      static_cast<std::uint8_t>((requested_mode >> 6U) & 7U);
  AclEntry* mask = find_acl_entry(acl, AclEntryTag::mask);
  (mask == nullptr ? find_acl_entry(acl, AclEntryTag::group_obj) : mask)
      ->permissions &= static_cast<std::uint8_t>((requested_mode >> 3U) & 7U);
  find_acl_entry(acl, AclEntryTag::other)->permissions &=
      static_cast<std::uint8_t>(requested_mode & 7U);
}

int acl_tag_rank(AclEntryTag tag) noexcept {
  switch (tag) {
    case AclEntryTag::user_obj: return 0;
    case AclEntryTag::user: return 1;
    case AclEntryTag::group_obj: return 2;
    case AclEntryTag::group: return 3;
    case AclEntryTag::mask: return 4;
    case AclEntryTag::other: return 5;
  }
  return 6;
}

std::uint16_t acl_tag_to_wire(AclEntryTag tag) noexcept {
  switch (tag) {
    case AclEntryTag::user_obj: return 0x0001U;
    case AclEntryTag::user: return 0x0002U;
    case AclEntryTag::group_obj: return 0x0004U;
    case AclEntryTag::group: return 0x0008U;
    case AclEntryTag::mask: return 0x0010U;
    case AclEntryTag::other: return 0x0020U;
  }
  return 0U;
}

std::optional<AclEntryTag> wire_to_acl_tag(std::uint16_t raw) noexcept {
  switch (raw) {
    case 0x0001U: return AclEntryTag::user_obj;
    case 0x0002U: return AclEntryTag::user;
    case 0x0004U: return AclEntryTag::group_obj;
    case 0x0008U: return AclEntryTag::group;
    case 0x0010U: return AclEntryTag::mask;
    case 0x0020U: return AclEntryTag::other;
    default: return std::nullopt;
  }
}

void write_le16(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<std::byte>(v & 0xFFU));
  out.push_back(static_cast<std::byte>((v >> 8U) & 0xFFU));
}

void write_le32(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<std::byte>(v & 0xFFU));
  out.push_back(static_cast<std::byte>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<std::byte>((v >> 16U) & 0xFFU));
  out.push_back(static_cast<std::byte>((v >> 24U) & 0xFFU));
}

std::uint16_t read_le16(std::span<const std::byte> in, std::size_t off) noexcept {
  return static_cast<std::uint16_t>(
      std::to_integer<std::uint16_t>(in[off]) |
      (std::to_integer<std::uint16_t>(in[off + 1]) << 8U));
}

std::uint32_t read_le32(std::span<const std::byte> in, std::size_t off) noexcept {
  return std::to_integer<std::uint32_t>(in[off]) |
         (std::to_integer<std::uint32_t>(in[off + 1]) << 8U) |
         (std::to_integer<std::uint32_t>(in[off + 2]) << 16U) |
         (std::to_integer<std::uint32_t>(in[off + 3]) << 24U);
}

std::vector<platform::cluster::PosixAclEntry> to_cluster_acl(
    const PosixAcl& acl) {
  std::vector<platform::cluster::PosixAclEntry> out;
  out.reserve(acl.entries.size());
  for (const AclEntry& entry : acl.entries) {
    out.push_back({to_cluster_acl_tag(entry.tag), entry.qualifier,
                   entry.permissions});
  }
  return out;
}

Result<PosixAcl> normalize_acl(const PosixAcl& input,
                               const MemoryIdentityMap* known_identities) {
  if (input.entries.size() > kMaximumAclEntries) return failure<PosixAcl>(E2BIG);
  if (input.entries.empty()) return failure<PosixAcl>(EINVAL);

  std::array<unsigned int, 6> counts{};
  bool has_named = false;
  PosixAcl normalized = input;
  for (const AclEntry& entry : normalized.entries) {
    const int rank = acl_tag_rank(entry.tag);
    if (rank < 0 || rank >= static_cast<int>(counts.size()) ||
        entry.permissions > 7) {
      return failure<PosixAcl>(EINVAL);
    }
    ++counts[static_cast<std::size_t>(rank)];
    const bool named =
        entry.tag == AclEntryTag::user || entry.tag == AclEntryTag::group;
    if (named != entry.qualifier.has_value()) return failure<PosixAcl>(EINVAL);
    if (named && *entry.qualifier == platform::cluster::kInvalidUnixId) {
      return failure<PosixAcl>(EINVAL);
    }
    if (known_identities != nullptr) {
      if ((entry.tag == AclEntryTag::user &&
           !known_identities->knows_uid(*entry.qualifier)) ||
          (entry.tag == AclEntryTag::group &&
           !known_identities->knows_gid(*entry.qualifier))) {
        return failure<PosixAcl>(EINVAL);
      }
    }
    has_named = has_named || named;
  }
  if (counts[0] != 1 || counts[2] != 1 || counts[5] != 1 || counts[4] > 1 ||
      (has_named && counts[4] != 1)) {
    return failure<PosixAcl>(EINVAL);
  }

  std::sort(normalized.entries.begin(), normalized.entries.end(),
            [](const AclEntry& left, const AclEntry& right) {
              return std::tuple{acl_tag_rank(left.tag), left.qualifier} <
                     std::tuple{acl_tag_rank(right.tag), right.qualifier};
            });
  if (std::adjacent_find(
          normalized.entries.begin(), normalized.entries.end(),
          [](const AclEntry& left, const AclEntry& right) {
            return left.tag == right.tag && left.qualifier == right.qualifier;
          }) != normalized.entries.end()) {
    return failure<PosixAcl>(EINVAL);
  }
  return Result<PosixAcl>::success(std::move(normalized));
}

}  // namespace

Result<platform::cluster::CallerIdentity> make_fuse_caller_identity(
    std::uint32_t uid, std::uint32_t gid,
    std::span<const std::uint32_t> supplementary_groups,
    const platform::cluster::RootSquashPolicy& squash) {
  if (supplementary_groups.size() > kMaximumCallerSupplementaryGroups) {
    return failure<platform::cluster::CallerIdentity>(E2BIG);
  }
  platform::cluster::CallerIdentity raw{
      uid, gid,
      std::vector<std::uint32_t>(supplementary_groups.begin(),
                                 supplementary_groups.end())};
  const auto canonical =
      platform::cluster::canonicalize_caller_identity(std::move(raw), squash);
  if (!canonical) {
    return failure<platform::cluster::CallerIdentity>(
        to_sys_errno(canonical.error()));
  }
  return Result<platform::cluster::CallerIdentity>::success(canonical.value());
}

Result<Bytes> encode_posix_acl_xattr(const PosixAcl& acl) {
  auto normalized = normalize_acl(acl, nullptr);
  if (!normalized) return failure<Bytes>(normalized.error().number);
  Bytes out;
  out.reserve(4U + normalized.value().entries.size() * 8U);
  write_le32(out, kPosixAclXattrVersion);
  for (const AclEntry& entry : normalized.value().entries) {
    write_le16(out, acl_tag_to_wire(entry.tag));
    write_le16(out, static_cast<std::uint16_t>(entry.permissions));
    write_le32(out, entry.qualifier.value_or(kPosixAclUndefinedId));
  }
  return Result<Bytes>::success(std::move(out));
}

Result<PosixAcl> decode_posix_acl_xattr(std::span<const std::byte> encoded) {
  if (encoded.size() < 4U || ((encoded.size() - 4U) % 8U) != 0U) {
    return failure<PosixAcl>(EINVAL);
  }
  if (read_le32(encoded, 0U) != kPosixAclXattrVersion) {
    return failure<PosixAcl>(EOPNOTSUPP);
  }
  const std::size_t count = (encoded.size() - 4U) / 8U;
  if (count == 0U) return failure<PosixAcl>(EINVAL);
  if (count > kMaximumAclEntries) return failure<PosixAcl>(E2BIG);

  PosixAcl acl;
  acl.entries.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    const std::size_t off = 4U + i * 8U;
    const auto tag = wire_to_acl_tag(read_le16(encoded, off));
    const std::uint16_t perm = read_le16(encoded, off + 2U);
    const std::uint32_t id = read_le32(encoded, off + 4U);
    if (!tag.has_value() || perm > 7U) return failure<PosixAcl>(EINVAL);
    const bool named = *tag == AclEntryTag::user || *tag == AclEntryTag::group;
    if (named && id == kPosixAclUndefinedId) return failure<PosixAcl>(EINVAL);
    acl.entries.push_back({*tag,
                           named ? std::optional<std::uint32_t>{id}
                                 : std::nullopt,
                           static_cast<std::uint8_t>(perm)});
  }
  return normalize_acl(acl, nullptr);
}

ClientPosixAuthEnforcer::ClientPosixAuthEnforcer(
    platform::cluster::RootSquashPolicy root_squash) noexcept
    : root_squash_(root_squash) {}

const platform::cluster::RootSquashPolicy& ClientPosixAuthEnforcer::root_squash()
    const noexcept {
  return root_squash_;
}

platform::cluster::Status ClientPosixAuthEnforcer::check_access(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::InodeAuthMetadata& inode,
    platform::cluster::AccessMask requested) const noexcept {
  const auto eff = make_effective_caller(caller, root_squash_);
  if (!eff) return platform::cluster::Status::failure(eff.error());
  return check_access_effective(eff.value(), inode, requested, *this);
}

platform::cluster::Result<std::pair<std::uint32_t, std::uint32_t>>
ClientPosixAuthEnforcer::resolve_create_mode_and_gid(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::InodeAuthMetadata& parent_dir,
    platform::cluster::InodeKind child_kind,
    std::uint32_t requested_mode) const noexcept {
  const auto eff = make_effective_caller(caller, root_squash_);
  if (!eff) {
    return platform::cluster::Result<
        std::pair<std::uint32_t, std::uint32_t>>::failure(eff.error());
  }
  if (parent_dir.kind != platform::cluster::InodeKind::directory) {
    return platform::cluster::Result<std::pair<std::uint32_t, std::uint32_t>>::
        failure(platform::cluster::ClusterErrc::not_a_directory, ENOTDIR,
                "parent inode is not a directory");
  }
  if ((requested_mode & ~kModeMask) != 0U) {
    return platform::cluster::Result<std::pair<std::uint32_t, std::uint32_t>>::
        failure(platform::cluster::ClusterErrc::invalid_argument, EINVAL,
                "requested_mode has non-permission bits");
  }
  const auto parent_access = check_access_effective(
      eff.value(), parent_dir,
      platform::cluster::AccessMask::write |
          platform::cluster::AccessMask::execute,
      *this);
  if (!parent_access) {
    return platform::cluster::Result<
        std::pair<std::uint32_t, std::uint32_t>>::failure(parent_access
                                                              .error());
  }
  const bool inherit_gid = (parent_dir.mode & kSgidBit) != 0U;
  const std::uint32_t new_gid = inherit_gid ? parent_dir.gid : eff.value().gid;
  std::uint32_t new_mode = requested_mode & kModeMask;
  if (inherit_gid && child_kind == platform::cluster::InodeKind::directory) {
    new_mode |= kSgidBit;
  }
  if ((new_mode & kSgidBit) != 0U &&
      eff.value().uid != platform::cluster::kRootUid &&
      !eff.value().in_group(new_gid)) {
    new_mode &= ~kSgidBit;
  }
  return platform::cluster::Result<
      std::pair<std::uint32_t, std::uint32_t>>::success({new_mode, new_gid});
}

platform::cluster::Status ClientPosixAuthEnforcer::check_chmod(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::InodeAuthMetadata& inode,
    std::uint32_t& in_out_mode) const noexcept {
  const auto eff = make_effective_caller(caller, root_squash_);
  if (!eff) return platform::cluster::Status::failure(eff.error());
  if ((in_out_mode & ~kModeMask) != 0U) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::invalid_argument, EINVAL,
        "chmod mode has non-permission bits");
  }
  if (inode.kind == platform::cluster::InodeKind::symlink) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::not_supported, EOPNOTSUPP,
        "chmod is not supported on symlinks");
  }
  if (eff.value().uid != platform::cluster::kRootUid &&
      eff.value().uid != inode.uid) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::permission_denied, EPERM,
        "chmod requires root or inode owner");
  }
  if (eff.value().uid != platform::cluster::kRootUid &&
      (in_out_mode & kSgidBit) != 0U && !eff.value().in_group(inode.gid)) {
    in_out_mode &= ~kSgidBit;
  }
  return platform::cluster::Status::success();
}

platform::cluster::Status ClientPosixAuthEnforcer::check_chown(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::InodeAuthMetadata& inode,
    std::optional<std::uint32_t> new_uid, std::optional<std::uint32_t> new_gid,
    std::uint32_t& in_out_mode) const noexcept {
  const auto eff = make_effective_caller(caller, root_squash_);
  if (!eff) return platform::cluster::Status::failure(eff.error());
  if (!new_uid.has_value() && !new_gid.has_value()) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::invalid_argument, EINVAL,
        "chown requires uid or gid");
  }
  if ((new_uid.has_value() && *new_uid == platform::cluster::kInvalidUnixId) ||
      (new_gid.has_value() && *new_gid == platform::cluster::kInvalidUnixId)) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::invalid_argument, EINVAL,
        "invalid target uid or gid");
  }
  if (eff.value().uid != platform::cluster::kRootUid &&
      eff.value().uid != inode.uid) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::permission_denied, EPERM,
        "chown requires root or inode owner");
  }
  const std::uint32_t target_uid = new_uid.value_or(inode.uid);
  const std::uint32_t target_gid = new_gid.value_or(inode.gid);
  if (eff.value().uid != platform::cluster::kRootUid &&
      (target_uid != inode.uid || !eff.value().in_group(target_gid))) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::permission_denied, EPERM,
        "non-root chown cannot transfer uid or outside gid");
  }
  if (target_uid != inode.uid || target_gid != inode.gid ||
      (eff.value().uid != platform::cluster::kRootUid &&
       inode.kind == platform::cluster::InodeKind::regular)) {
    in_out_mode &= ~kSuidSgidMask;
  }
  return platform::cluster::Status::success();
}

platform::cluster::Status ClientPosixAuthEnforcer::check_sticky_remove(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::InodeAuthMetadata& parent_dir,
    const platform::cluster::InodeAuthMetadata& target) const noexcept {
  const auto eff = make_effective_caller(caller, root_squash_);
  if (!eff) return platform::cluster::Status::failure(eff.error());
  if (parent_dir.kind != platform::cluster::InodeKind::directory) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::not_a_directory, ENOTDIR,
        "parent inode is not a directory");
  }
  const auto parent_access = check_access_effective(
      eff.value(), parent_dir,
      platform::cluster::AccessMask::write |
          platform::cluster::AccessMask::execute,
      *this);
  if (!parent_access) return parent_access;
  if ((parent_dir.mode & kStickyBit) != 0U &&
      eff.value().uid != platform::cluster::kRootUid &&
      eff.value().uid != target.uid && eff.value().uid != parent_dir.uid) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::permission_denied, EPERM,
        "sticky bit prevents removal by non-owner");
  }
  return platform::cluster::Status::success();
}

platform::cluster::Status ClientPosixAuthEnforcer::check_xattr_set(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::InodeAuthMetadata& inode, std::string_view name,
    std::size_t value_size, std::size_t existing_entry_bytes,
    std::size_t current_inode_xattr_bytes,
    std::size_t current_inode_xattr_count, bool is_replace) const noexcept {
  const auto eff = make_effective_caller(caller, root_squash_);
  if (!eff) return platform::cluster::Status::failure(eff.error());
  const int name_err = validate_user_xattr_name(name);
  if (name_err == ERANGE) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::name_too_long, ERANGE,
        "xattr name exceeds maximum length");
  }
  if (name_err == EOPNOTSUPP) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::not_supported, EOPNOTSUPP,
        "unsupported xattr namespace");
  }
  if (name_err != 0) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::invalid_argument, EINVAL,
        "invalid xattr name");
  }
  if (value_size > kMaximumXattrValueBytes) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::too_big, E2BIG,
        "xattr value exceeds maximum size");
  }
  if (inode.kind == platform::cluster::InodeKind::symlink) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::permission_denied, EPERM,
        "user.* xattrs are forbidden on symlinks");
  }
  const auto write_access = check_access_effective(
      eff.value(), inode, platform::cluster::AccessMask::write, *this);
  if (!write_access) return write_access;
  if (current_inode_xattr_bytes < existing_entry_bytes) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::invalid_argument, EINVAL,
        "existing_entry_bytes exceeds current total");
  }
  const std::size_t new_entry_bytes = name.size() + value_size;
  const std::size_t retained_bytes =
      current_inode_xattr_bytes - existing_entry_bytes;
  if (retained_bytes > kMaximumXattrBytesPerInode ||
      new_entry_bytes > kMaximumXattrBytesPerInode - retained_bytes) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::no_space, ENOSPC,
        "inode xattr byte quota exceeded");
  }
  if (!is_replace && current_inode_xattr_count >= kMaximumXattrCountPerInode) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::no_space, ENOSPC,
        "inode xattr entry count quota exceeded");
  }
  return platform::cluster::Status::success();
}

platform::cluster::Status ClientPosixAuthEnforcer::validate_acl(
    platform::cluster::InodeKind kind, platform::cluster::AclType type,
    std::span<const platform::cluster::PosixAclEntry> acl) const noexcept {
  if (kind == platform::cluster::InodeKind::symlink &&
      type == platform::cluster::AclType::access) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::not_supported, EOPNOTSUPP,
        "symlinks do not support access ACLs");
  }
  if (kind != platform::cluster::InodeKind::directory &&
      type == platform::cluster::AclType::default_acl) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::not_a_directory, ENOTDIR,
        "default ACL requires a directory");
  }
  if (acl.size() > kMaximumAclEntries) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::too_big, E2BIG,
        "ACL entry count exceeds maximum");
  }
  return standard_.validate_acl(kind, type, acl);
}

platform::cluster::Status ClientPosixAuthEnforcer::check_open(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::InodeAuthMetadata& inode,
    const OpenRequest& request) const noexcept {
  const auto eff = make_effective_caller(caller, root_squash_);
  if (!eff) return platform::cluster::Status::failure(eff.error());
  if (request.directory_required &&
      inode.kind != platform::cluster::InodeKind::directory) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::not_a_directory, ENOTDIR,
        "O_DIRECTORY requested on non-directory");
  }
  platform::cluster::AccessMask requested_mask =
      platform::cluster::AccessMask::none;
  switch (request.mode) {
    case OpenMode::read_only:
      requested_mask = platform::cluster::AccessMask::read;
      break;
    case OpenMode::write_only:
      requested_mask = platform::cluster::AccessMask::write;
      break;
    case OpenMode::read_write:
      requested_mask = platform::cluster::AccessMask::read |
                       platform::cluster::AccessMask::write;
      break;
    case OpenMode::exec_only:
      requested_mask = platform::cluster::AccessMask::execute;
      break;
    default:
      return platform::cluster::Status::failure(
          platform::cluster::ClusterErrc::invalid_argument, EINVAL,
          "invalid open mode");
  }
  if (inode.kind == platform::cluster::InodeKind::symlink) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::invalid_argument, ELOOP,
        "cannot open symlink inode");
  }
  if (inode.kind == platform::cluster::InodeKind::directory &&
      (request.mode == OpenMode::write_only ||
       request.mode == OpenMode::read_write || request.truncate)) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::is_a_directory, EISDIR,
        "cannot open directory for writing");
  }
  if (request.truncate) {
    requested_mask = requested_mask | platform::cluster::AccessMask::write;
  }
  return check_access_effective(eff.value(), inode, requested_mask, *this);
}

platform::cluster::Status ClientPosixAuthEnforcer::check_data_write(
    const platform::cluster::CallerIdentity& caller,
    const platform::cluster::InodeAuthMetadata& inode,
    std::uint32_t& in_out_mode) const noexcept {
  const auto eff = make_effective_caller(caller, root_squash_);
  if (!eff) return platform::cluster::Status::failure(eff.error());
  if (inode.kind == platform::cluster::InodeKind::directory) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::is_a_directory, EISDIR,
        "cannot write data to directory");
  }
  if (inode.kind != platform::cluster::InodeKind::regular) {
    return platform::cluster::Status::failure(
        platform::cluster::ClusterErrc::invalid_argument, EINVAL,
        "data write requires regular file");
  }
  const auto access_status = check_access_effective(
      eff.value(), inode, platform::cluster::AccessMask::write, *this);
  if (!access_status) return access_status;
  if (eff.value().uid != platform::cluster::kRootUid) {
    in_out_mode &= ~kSuidSgidMask;
  }
  return platform::cluster::Status::success();
}

AuthenticatedIdentity::AuthenticatedIdentity(
    std::string credential, NumericIdentity numeric, std::uint64_t revision,
    std::shared_ptr<const void> authority)
    : credential_(std::move(credential)),
      numeric_(std::move(numeric)),
      revision_(revision),
      authority_(std::move(authority)) {}

const NumericIdentity& AuthenticatedIdentity::numeric() const noexcept {
  return numeric_;
}
std::string_view AuthenticatedIdentity::credential() const noexcept {
  return credential_;
}
bool AuthenticatedIdentity::authenticated() const noexcept {
  return revision_ != 0 && authority_ != nullptr;
}

struct MemoryIdentityMap::Impl {
  struct Entry {
    NumericIdentity identity;
    std::uint64_t revision{};
  };
  mutable std::mutex mutex;
  std::map<std::string, Entry, std::less<>> entries;
  std::uint64_t next_revision{1};
  std::shared_ptr<const void> authority = std::make_shared<const int>(0);
};

MemoryIdentityMap::MemoryIdentityMap() : impl_(std::make_unique<Impl>()) {}
MemoryIdentityMap::~MemoryIdentityMap() = default;
MemoryIdentityMap::MemoryIdentityMap(MemoryIdentityMap&&) noexcept = default;
MemoryIdentityMap& MemoryIdentityMap::operator=(MemoryIdentityMap&&) noexcept =
    default;

Error MemoryIdentityMap::install(std::string_view credential,
                                 NumericIdentity identity) {
  const int credential_error = validate_credential(credential);
  if (credential_error != 0) return {credential_error};
  if (identity.supplementary_groups.size() > kMaximumMapSupplementaryGroups) {
    return {E2BIG};
  }
  std::sort(identity.supplementary_groups.begin(),
            identity.supplementary_groups.end());
  identity.supplementary_groups.erase(
      std::unique(identity.supplementary_groups.begin(),
                  identity.supplementary_groups.end()),
      identity.supplementary_groups.end());

  std::lock_guard lock(impl_->mutex);
  if (impl_->next_revision == std::numeric_limits<std::uint64_t>::max()) {
    return {EOVERFLOW};
  }
  impl_->entries.insert_or_assign(
      std::string(credential),
      Impl::Entry{std::move(identity), impl_->next_revision++});
  return {};
}

Error MemoryIdentityMap::remove(std::string_view credential) {
  const int credential_error = validate_credential(credential);
  if (credential_error != 0) return {credential_error};
  std::lock_guard lock(impl_->mutex);
  if (impl_->entries.erase(std::string(credential)) == 0) return {ENOENT};
  return {};
}

Result<AuthenticatedIdentity> MemoryIdentityMap::authenticate(
    std::string_view credential) const {
  const int credential_error = validate_credential(credential);
  if (credential_error != 0) {
    return failure<AuthenticatedIdentity>(credential_error);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->entries.find(credential);
  if (found == impl_->entries.end()) {
    return failure<AuthenticatedIdentity>(EACCES);
  }
  return Result<AuthenticatedIdentity>::success(AuthenticatedIdentity(
      std::string(credential), found->second.identity, found->second.revision,
      impl_->authority));
}

Result<NumericIdentity> MemoryIdentityMap::verify(
    const AuthenticatedIdentity& identity) const {
  std::lock_guard lock(impl_->mutex);
  if (!identity.authenticated() ||
      identity.authority_.get() != impl_->authority.get()) {
    return failure<NumericIdentity>(EACCES);
  }
  const auto found = impl_->entries.find(identity.credential_);
  if (found == impl_->entries.end() ||
      found->second.revision != identity.revision_ ||
      found->second.identity != identity.numeric_) {
    return failure<NumericIdentity>(ESTALE);
  }
  return Result<NumericIdentity>::success(found->second.identity);
}

bool MemoryIdentityMap::knows_uid(std::uint32_t uid) const {
  std::lock_guard lock(impl_->mutex);
  return std::any_of(impl_->entries.begin(), impl_->entries.end(),
                     [uid](const auto& item) {
                       return item.second.identity.uid == uid;
                     });
}

bool MemoryIdentityMap::knows_gid(std::uint32_t gid) const {
  std::lock_guard lock(impl_->mutex);
  return std::any_of(impl_->entries.begin(), impl_->entries.end(),
                     [gid](const auto& item) {
                       return is_member_numeric(item.second.identity, gid);
                     });
}

struct MemorySecurity::Impl {
  struct Record {
    SecurityAttributes attributes;
    PosixAcl access_acl;
    std::optional<PosixAcl> default_acl;
    std::map<std::string, Bytes, std::less<>> xattrs;
    std::size_t xattr_bytes{};
  };

  struct ResolvedCaller {
    platform::cluster::CallerIdentity identity;
    bool require_known_ids{false};
  };

  Impl(std::shared_ptr<MemoryIdentityMap> identity_map, InodeHandle root,
       std::uint32_t root_mode, std::uint32_t root_uid,
       std::uint32_t root_gid, platform::cluster::RootSquashPolicy squash,
       std::shared_ptr<const platform::cluster::PosixAuthEnforcer> auth)
      : identities(std::move(identity_map)),
        root_handle(root),
        root_squash(squash),
        enforcer(std::move(auth)) {
    if (enforcer == nullptr) {
      enforcer = std::make_shared<ClientPosixAuthEnforcer>(root_squash);
    }
    root_mode &= kModeMask;
    SecurityAttributes attributes{root, NodeKind::directory, root_mode,
                                  root_uid, root_gid, 1};
    records.emplace(root.inode,
                    Record{attributes, minimal_acl(root_mode), std::nullopt,
                           {}, 0});
  }

  Result<ResolvedCaller> resolve(const AuthenticatedIdentity& identity) const {
    if (identities == nullptr) return failure<ResolvedCaller>(EACCES);
    const auto verified = identities->verify(identity);
    if (!verified) return failure<ResolvedCaller>(verified.error().number);
    platform::cluster::CallerIdentity raw{
        verified.value().uid, verified.value().gid,
        verified.value().supplementary_groups};
    const auto canonical =
        platform::cluster::canonicalize_caller_identity(std::move(raw),
                                                        root_squash);
    if (!canonical) {
      return failure<ResolvedCaller>(to_sys_errno(canonical.error()));
    }
    return Result<ResolvedCaller>::success(
        ResolvedCaller{canonical.value(), true});
  }

  Result<ResolvedCaller> resolve(
      const platform::cluster::CallerIdentity& caller) const {
    if (caller.supplementary_groups.size() >
        kMaximumCallerSupplementaryGroups) {
      return failure<ResolvedCaller>(E2BIG);
    }
    const auto canonical =
        platform::cluster::canonicalize_caller_identity(caller, root_squash);
    if (!canonical) {
      return failure<ResolvedCaller>(to_sys_errno(canonical.error()));
    }
    return Result<ResolvedCaller>::success(
        ResolvedCaller{canonical.value(), false});
  }

  Record* find(InodeHandle handle) {
    const auto found = records.find(handle.inode);
    return (found == records.end() || found->second.attributes.handle != handle)
               ? nullptr
               : &found->second;
  }

  const Record* find(InodeHandle handle) const {
    const auto found = records.find(handle.inode);
    return (found == records.end() || found->second.attributes.handle != handle)
               ? nullptr
               : &found->second;
  }

  static platform::cluster::InodeAuthMetadata to_auth_meta(
      const Record& record,
      std::vector<platform::cluster::PosixAclEntry>& acl_scratch) {
    acl_scratch = to_cluster_acl(record.access_acl);
    std::span<const platform::cluster::PosixAclEntry> acl_span{};
    if (record.attributes.kind != NodeKind::symlink) acl_span = acl_scratch;
    return {record.attributes.handle.inode,
            to_cluster_kind(record.attributes.kind),
            record.attributes.mode,
            record.attributes.uid,
            record.attributes.gid,
            acl_span};
  }

  static bool can_touch(const Record& record) noexcept {
    return record.attributes.attribute_generation !=
           std::numeric_limits<std::uint64_t>::max();
  }

  static bool can_administer(const platform::cluster::CallerIdentity& caller,
                             const Record& record) noexcept {
    return caller.uid == platform::cluster::kRootUid ||
           caller.uid == record.attributes.uid;
  }

  Result<SecurityAttributes> getattr_impl(const ResolvedCaller&,
                                          InodeHandle inode) const {
    std::lock_guard lock(mutex);
    const Record* record = find(inode);
    if (record == nullptr) return failure<SecurityAttributes>(ESTALE);
    return Result<SecurityAttributes>::success(record->attributes);
  }

  Error check_access_impl(const ResolvedCaller& caller, InodeHandle inode,
                          Access requested) const {
    const auto bits = static_cast<std::uint8_t>(requested);
    if ((bits & ~7U) != 0U) return {EINVAL};
    std::lock_guard lock(mutex);
    const Record* record = find(inode);
    if (record == nullptr) return {ESTALE};
    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto st = enforcer->check_access(
        caller.identity, to_auth_meta(*record, scratch),
        static_cast<platform::cluster::AccessMask>(bits));
    return st ? Error{} : Error{to_sys_errno(st)};
  }

  Result<SecurityAttributes> open_impl(const ResolvedCaller& caller,
                                       InodeHandle inode,
                                       const OpenRequest& request) {
    std::lock_guard lock(mutex);
    Record* record = find(inode);
    if (record == nullptr) return failure<SecurityAttributes>(ESTALE);
    if (request.directory_required &&
        record->attributes.kind != NodeKind::directory) {
      return failure<SecurityAttributes>(ENOTDIR);
    }
    std::uint8_t mask_bits = 0;
    switch (request.mode) {
      case OpenMode::read_only:
        mask_bits = static_cast<std::uint8_t>(Access::read);
        break;
      case OpenMode::write_only:
        mask_bits = static_cast<std::uint8_t>(Access::write);
        break;
      case OpenMode::read_write:
        mask_bits = static_cast<std::uint8_t>(Access::read) |
                    static_cast<std::uint8_t>(Access::write);
        break;
      case OpenMode::exec_only:
        mask_bits = static_cast<std::uint8_t>(Access::execute);
        break;
      default:
        return failure<SecurityAttributes>(EINVAL);
    }
    if (record->attributes.kind == NodeKind::symlink) {
      return failure<SecurityAttributes>(ELOOP);
    }
    if (record->attributes.kind == NodeKind::directory &&
        (request.mode == OpenMode::write_only ||
         request.mode == OpenMode::read_write || request.truncate)) {
      return failure<SecurityAttributes>(EISDIR);
    }
    if (request.truncate) {
      mask_bits |= static_cast<std::uint8_t>(Access::write);
    }
    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto st = enforcer->check_access(
        caller.identity, to_auth_meta(*record, scratch),
        static_cast<platform::cluster::AccessMask>(mask_bits));
    if (!st) return failure<SecurityAttributes>(to_sys_errno(st));
    if (request.truncate && record->attributes.kind == NodeKind::regular &&
        caller.identity.uid != platform::cluster::kRootUid &&
        (record->attributes.mode & kSuidSgidMask) != 0U) {
      if (!can_touch(*record)) return failure<SecurityAttributes>(EOVERFLOW);
      record->attributes.mode &= ~kSuidSgidMask;
      ++record->attributes.attribute_generation;
    }
    return Result<SecurityAttributes>::success(record->attributes);
  }

  Result<SecurityAttributes> setattr_impl(const ResolvedCaller& caller,
                                          InodeHandle inode,
                                          const SetattrRequest& request) {
    if (request.mode.has_value() && (*request.mode & ~kModeMask) != 0U) {
      return failure<SecurityAttributes>(EINVAL);
    }
    if ((request.uid.has_value() &&
         *request.uid == platform::cluster::kInvalidUnixId) ||
        (request.gid.has_value() &&
         *request.gid == platform::cluster::kInvalidUnixId)) {
      return failure<SecurityAttributes>(EINVAL);
    }
    if (caller.require_known_ids && identities != nullptr) {
      if ((request.uid.has_value() && !identities->knows_uid(*request.uid)) ||
          (request.gid.has_value() && !identities->knows_gid(*request.gid))) {
        return failure<SecurityAttributes>(EINVAL);
      }
    }

    std::lock_guard lock(mutex);
    Record* record = find(inode);
    if (record == nullptr) return failure<SecurityAttributes>(ESTALE);

    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto meta = to_auth_meta(*record, scratch);
    std::uint32_t next_mode = record->attributes.mode;
    std::uint32_t next_uid = record->attributes.uid;
    std::uint32_t next_gid = record->attributes.gid;
    bool mode_changed = false;

    if (request.mode.has_value()) {
      next_mode = *request.mode;
      const auto st = enforcer->check_chmod(caller.identity, meta, next_mode);
      if (!st) return failure<SecurityAttributes>(to_sys_errno(st));
      mode_changed = true;
    }
    if (request.uid.has_value() || request.gid.has_value()) {
      const auto st = enforcer->check_chown(caller.identity, meta, request.uid,
                                            request.gid, next_mode);
      if (!st) return failure<SecurityAttributes>(to_sys_errno(st));
      next_uid = request.uid.value_or(next_uid);
      next_gid = request.gid.value_or(next_gid);
      if (caller.identity.uid != platform::cluster::kRootUid &&
          record->attributes.kind == NodeKind::regular) {
        next_mode &= ~kSuidSgidMask;
      }
    }
    if (request.size.has_value()) {
      if (record->attributes.kind == NodeKind::directory) {
        return failure<SecurityAttributes>(EISDIR);
      }
      if (record->attributes.kind != NodeKind::regular) {
        return failure<SecurityAttributes>(EINVAL);
      }
      const auto st = enforcer->check_access(
          caller.identity, meta, platform::cluster::AccessMask::write);
      if (!st) return failure<SecurityAttributes>(to_sys_errno(st));
      if (caller.identity.uid != platform::cluster::kRootUid) {
        next_mode &= ~kSuidSgidMask;
      }
    }
    const bool explicit_time = (request.set_atime && !request.atime_now) ||
                               (request.set_mtime && !request.mtime_now);
    const bool now_time = request.atime_now || request.mtime_now;
    if (explicit_time) {
      if (!can_administer(caller.identity, *record)) {
        return failure<SecurityAttributes>(EPERM);
      }
    } else if (now_time && !can_administer(caller.identity, *record)) {
      const auto st = enforcer->check_access(
          caller.identity, meta, platform::cluster::AccessMask::write);
      if (!st) return failure<SecurityAttributes>(to_sys_errno(st));
    }
    if (!(request.mode.has_value() || request.uid.has_value() ||
          request.gid.has_value() || request.size.has_value() ||
          explicit_time || now_time)) {
      return Result<SecurityAttributes>::success(record->attributes);
    }
    if (!can_touch(*record)) return failure<SecurityAttributes>(EOVERFLOW);

    record->attributes.mode = next_mode;
    record->attributes.uid = next_uid;
    record->attributes.gid = next_gid;
    if (mode_changed) apply_mode_to_acl(record->access_acl, next_mode);
    ++record->attributes.attribute_generation;
    return Result<SecurityAttributes>::success(record->attributes);
  }

  Result<SecurityAttributes> on_data_write_impl(const ResolvedCaller& caller,
                                                InodeHandle inode) {
    std::lock_guard lock(mutex);
    Record* record = find(inode);
    if (record == nullptr) return failure<SecurityAttributes>(ESTALE);
    if (record->attributes.kind == NodeKind::directory) {
      return failure<SecurityAttributes>(EISDIR);
    }
    if (record->attributes.kind != NodeKind::regular) {
      return failure<SecurityAttributes>(EINVAL);
    }
    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto st = enforcer->check_access(
        caller.identity, to_auth_meta(*record, scratch),
        platform::cluster::AccessMask::write);
    if (!st) return failure<SecurityAttributes>(to_sys_errno(st));
    if (caller.identity.uid != platform::cluster::kRootUid &&
        (record->attributes.mode & kSuidSgidMask) != 0U) {
      if (!can_touch(*record)) return failure<SecurityAttributes>(EOVERFLOW);
      record->attributes.mode &= ~kSuidSgidMask;
      ++record->attributes.attribute_generation;
    }
    return Result<SecurityAttributes>::success(record->attributes);
  }

  Result<SecurityAttributes> create_impl(const ResolvedCaller& caller,
                                         InodeHandle parent, InodeHandle inode,
                                         NodeKind kind,
                                         std::uint32_t requested_mode) {
    if ((requested_mode & ~kModeMask) != 0U || inode.inode == 0 ||
        inode.generation == 0 ||
        (kind != NodeKind::regular && kind != NodeKind::directory &&
         kind != NodeKind::symlink)) {
      return failure<SecurityAttributes>(EINVAL);
    }
    std::lock_guard lock(mutex);
    const Record* parent_record = find(parent);
    if (parent_record == nullptr) return failure<SecurityAttributes>(ESTALE);
    if (parent_record->attributes.kind != NodeKind::directory) {
      return failure<SecurityAttributes>(ENOTDIR);
    }
    if (records.contains(inode.inode)) {
      return failure<SecurityAttributes>(EEXIST);
    }

    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto resolved = enforcer->resolve_create_mode_and_gid(
        caller.identity, to_auth_meta(*parent_record, scratch),
        to_cluster_kind(kind), requested_mode);
    if (!resolved) {
      return failure<SecurityAttributes>(to_sys_errno(resolved.error()));
    }

    std::uint32_t mode = resolved.value().first;
    const std::uint32_t gid = resolved.value().second;
    if ((mode & kSgidBit) != 0U &&
        caller.identity.uid != platform::cluster::kRootUid &&
        !is_member(caller.identity, gid)) {
      mode &= ~kSgidBit;
    }

    PosixAcl access_acl;
    std::optional<PosixAcl> default_acl;
    if (parent_record->default_acl && kind != NodeKind::symlink) {
      access_acl = *parent_record->default_acl;
      restrict_inherited_acl(access_acl, mode);
      mode = (mode & 07000U) | mode_permissions(access_acl);
      if (kind == NodeKind::directory) default_acl = parent_record->default_acl;
    } else {
      access_acl = minimal_acl(mode);
    }

    SecurityAttributes attributes{inode, kind, mode, caller.identity.uid, gid,
                                  1};
    records.emplace(inode.inode,
                    Record{attributes, std::move(access_acl),
                           std::move(default_acl), {}, 0});
    return Result<SecurityAttributes>::success(std::move(attributes));
  }

  Error remove_impl(const ResolvedCaller& caller, InodeHandle parent,
                    InodeHandle target, bool is_rmdir) {
    std::lock_guard lock(mutex);
    Record* parent_record = find(parent);
    if (parent_record == nullptr) return {ESTALE};
    if (parent_record->attributes.kind != NodeKind::directory) return {ENOTDIR};
    const Record* target_record = find(target);
    if (target_record == nullptr) return {ESTALE};
    if (target.inode == root_handle.inode) return {EBUSY};
    if (target.inode == parent.inode) return {EINVAL};
    if (is_rmdir && target_record->attributes.kind != NodeKind::directory) {
      return {ENOTDIR};
    }
    if (!is_rmdir && target_record->attributes.kind == NodeKind::directory) {
      return {EISDIR};
    }

    std::vector<platform::cluster::PosixAclEntry> p_scratch, t_scratch;
    const auto st = enforcer->check_sticky_remove(
        caller.identity, to_auth_meta(*parent_record, p_scratch),
        to_auth_meta(*target_record, t_scratch));
    if (!st) return {to_sys_errno(st)};
    if (!can_touch(*parent_record)) return {EOVERFLOW};
    records.erase(target.inode);
    ++parent_record->attributes.attribute_generation;
    return {};
  }

  Error rename_impl(const ResolvedCaller& caller, InodeHandle old_parent,
                    InodeHandle src, InodeHandle new_parent,
                    std::optional<InodeHandle> dst) {
    std::lock_guard lock(mutex);
    Record* old_p = find(old_parent);
    Record* new_p = find(new_parent);
    const Record* src_rec = find(src);
    if (old_p == nullptr || new_p == nullptr || src_rec == nullptr) {
      return {ESTALE};
    }
    if (old_p->attributes.kind != NodeKind::directory ||
        new_p->attributes.kind != NodeKind::directory) {
      return {ENOTDIR};
    }
    if (src.inode == root_handle.inode) return {EBUSY};
    if (src.inode == old_parent.inode || src.inode == new_parent.inode) {
      return {EINVAL};
    }

    const Record* dst_rec = nullptr;
    if (dst.has_value()) {
      dst_rec = find(*dst);
      if (dst_rec == nullptr) return {ESTALE};
      if (dst->inode == root_handle.inode) return {EBUSY};
      if (dst->inode == old_parent.inode || dst->inode == new_parent.inode) {
        return {EINVAL};
      }
    }

    std::vector<platform::cluster::PosixAclEntry> old_s, new_s, src_s;
    const auto old_meta = to_auth_meta(*old_p, old_s);
    const auto new_meta = to_auth_meta(*new_p, new_s);
    const auto src_meta = to_auth_meta(*src_rec, src_s);

    auto st = enforcer->check_sticky_remove(caller.identity, old_meta, src_meta);
    if (!st) return {to_sys_errno(st)};
    st = enforcer->check_access(caller.identity, new_meta,
                                platform::cluster::AccessMask::write |
                                    platform::cluster::AccessMask::execute);
    if (!st) return {to_sys_errno(st)};
    if (dst_rec != nullptr) {
      std::vector<platform::cluster::PosixAclEntry> dst_s;
      st = enforcer->check_sticky_remove(caller.identity, new_meta,
                                         to_auth_meta(*dst_rec, dst_s));
      if (!st) return {to_sys_errno(st)};
      if (src_rec->attributes.kind == NodeKind::directory &&
          dst_rec->attributes.kind != NodeKind::directory) {
        return {ENOTDIR};
      }
      if (src_rec->attributes.kind != NodeKind::directory &&
          dst_rec->attributes.kind == NodeKind::directory) {
        return {EISDIR};
      }
    }
    if (src_rec->attributes.kind == NodeKind::directory &&
        old_parent.inode != new_parent.inode) {
      st = enforcer->check_access(caller.identity, src_meta,
                                  platform::cluster::AccessMask::write);
      if (!st) return {to_sys_errno(st)};
    }
    if (!can_touch(*old_p) || !can_touch(*new_p)) return {EOVERFLOW};
    if (dst.has_value() && dst->inode != src.inode) records.erase(dst->inode);
    ++old_p->attributes.attribute_generation;
    if (new_parent.inode != old_parent.inode) {
      ++new_p->attributes.attribute_generation;
    }
    return {};
  }

  Result<SecurityAttributes> link_impl(const ResolvedCaller& caller,
                                       InodeHandle existing,
                                       InodeHandle new_parent) {
    std::lock_guard lock(mutex);
    Record* existing_rec = find(existing);
    Record* parent_rec = find(new_parent);
    if (existing_rec == nullptr || parent_rec == nullptr) {
      return failure<SecurityAttributes>(ESTALE);
    }
    if (parent_rec->attributes.kind != NodeKind::directory) {
      return failure<SecurityAttributes>(ENOTDIR);
    }
    if (existing_rec->attributes.kind == NodeKind::directory) {
      return failure<SecurityAttributes>(EPERM);
    }
    std::vector<platform::cluster::PosixAclEntry> p_scratch;
    const auto st = enforcer->check_access(
        caller.identity, to_auth_meta(*parent_rec, p_scratch),
        platform::cluster::AccessMask::write |
            platform::cluster::AccessMask::execute);
    if (!st) return failure<SecurityAttributes>(to_sys_errno(st));
    if (!can_touch(*existing_rec) || !can_touch(*parent_rec)) {
      return failure<SecurityAttributes>(EOVERFLOW);
    }
    ++existing_rec->attributes.attribute_generation;
    if (new_parent.inode != existing.inode) {
      ++parent_rec->attributes.attribute_generation;
    }
    return Result<SecurityAttributes>::success(existing_rec->attributes);
  }

  Error set_xattr_impl(const ResolvedCaller& caller, InodeHandle inode,
                       std::string_view name, std::span<const std::byte> value,
                       XattrSetMode mode) {
    if (mode != XattrSetMode::upsert && mode != XattrSetMode::create_only &&
        mode != XattrSetMode::replace_only) {
      return {EINVAL};
    }
    if (is_posix_acl_xattr(name)) {
      const AclType type = name == kSystemPosixAclAccess
                               ? AclType::access
                               : AclType::default_acl;
      {
        std::lock_guard lock(mutex);
        const Record* record = find(inode);
        if (record == nullptr) return {ESTALE};
        if (type == AclType::access &&
            record->attributes.kind == NodeKind::symlink) {
          return {EOPNOTSUPP};
        }
        if (type == AclType::default_acl &&
            record->attributes.kind != NodeKind::directory) {
          return {ENOTDIR};
        }
      }
      const auto decoded = decode_posix_acl_xattr(value);
      if (!decoded) return decoded.error();
      return set_acl_impl(caller, inode, type, decoded.value(), mode);
    }
    const int name_error = validate_user_xattr_name(name);
    if (name_error != 0) return {name_error};
    if (value.size() > kMaximumXattrValueBytes) return {E2BIG};

    std::lock_guard lock(mutex);
    Record* record = find(inode);
    if (record == nullptr) return {ESTALE};
    if (record->attributes.kind == NodeKind::symlink) return {EPERM};

    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto meta = to_auth_meta(*record, scratch);
    const auto access_st = enforcer->check_access(
        caller.identity, meta, platform::cluster::AccessMask::write);
    if (!access_st) return {to_sys_errno(access_st)};

    const auto found = record->xattrs.find(name);
    const bool is_replace = found != record->xattrs.end();
    if (mode == XattrSetMode::create_only && is_replace) return {EEXIST};
    if (mode == XattrSetMode::replace_only && !is_replace) return {ENODATA};

    const std::size_t existing_bytes =
        is_replace ? (found->first.size() + found->second.size()) : 0U;
    const auto st = enforcer->check_xattr_set(
        caller.identity, meta, name, value.size(), existing_bytes,
        record->xattr_bytes, record->xattrs.size(), is_replace);
    if (!st) return {to_sys_errno(st)};

    const std::size_t new_bytes = name.size() + value.size();
    const std::size_t retained = record->xattr_bytes - existing_bytes;
    if (retained > kMaximumXattrBytesPerInode ||
        new_bytes > kMaximumXattrBytesPerInode - retained ||
        (!is_replace && record->xattrs.size() >= kMaximumXattrCountPerInode)) {
      return {ENOSPC};
    }
    if (!can_touch(*record)) return {EOVERFLOW};
    record->xattrs.insert_or_assign(std::string(name),
                                    Bytes(value.begin(), value.end()));
    record->xattr_bytes = retained + new_bytes;
    ++record->attributes.attribute_generation;
    return {};
  }

  Result<Bytes> get_xattr_impl(const ResolvedCaller& caller, InodeHandle inode,
                               std::string_view name) const {
    if (is_posix_acl_xattr(name)) {
      const auto acl = get_acl_impl(
          caller, inode,
          name == kSystemPosixAclAccess ? AclType::access
                                        : AclType::default_acl);
      if (!acl) return failure<Bytes>(acl.error().number);
      return encode_posix_acl_xattr(acl.value());
    }
    const int name_error = validate_user_xattr_name(name);
    if (name_error != 0) return failure<Bytes>(name_error);
    std::lock_guard lock(mutex);
    const Record* record = find(inode);
    if (record == nullptr) return failure<Bytes>(ESTALE);
    if (record->attributes.kind == NodeKind::symlink) {
      return failure<Bytes>(EPERM);
    }
    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto st = enforcer->check_access(
        caller.identity, to_auth_meta(*record, scratch),
        platform::cluster::AccessMask::read);
    if (!st) return failure<Bytes>(to_sys_errno(st));
    const auto found = record->xattrs.find(name);
    if (found == record->xattrs.end()) return failure<Bytes>(ENODATA);
    return Result<Bytes>::success(found->second);
  }

  Result<std::vector<std::string>> list_xattrs_impl(
      const ResolvedCaller& caller, InodeHandle inode) const {
    std::lock_guard lock(mutex);
    const Record* record = find(inode);
    if (record == nullptr) return failure<std::vector<std::string>>(ESTALE);
    if (record->attributes.kind == NodeKind::symlink) {
      return failure<std::vector<std::string>>(EPERM);
    }
    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto st = enforcer->check_access(
        caller.identity, to_auth_meta(*record, scratch),
        platform::cluster::AccessMask::read);
    if (!st) return failure<std::vector<std::string>>(to_sys_errno(st));

    std::vector<std::string> names;
    names.reserve(record->xattrs.size() + 2U);
    if (record->access_acl.entries.size() > 3U) {
      names.emplace_back(kSystemPosixAclAccess);
    }
    if (record->default_acl.has_value()) {
      names.emplace_back(kSystemPosixAclDefault);
    }
    for (const auto& item : record->xattrs) names.push_back(item.first);
    std::sort(names.begin(), names.end());
    return Result<std::vector<std::string>>::success(std::move(names));
  }

  Error remove_xattr_impl(const ResolvedCaller& caller, InodeHandle inode,
                          std::string_view name) {
    if (is_posix_acl_xattr(name)) {
      return remove_acl_impl(caller, inode,
                             name == kSystemPosixAclAccess
                                 ? AclType::access
                                 : AclType::default_acl);
    }
    const int name_error = validate_user_xattr_name(name);
    if (name_error != 0) return {name_error};
    std::lock_guard lock(mutex);
    Record* record = find(inode);
    if (record == nullptr) return {ESTALE};
    if (record->attributes.kind == NodeKind::symlink) return {EPERM};
    std::vector<platform::cluster::PosixAclEntry> scratch;
    const auto st = enforcer->check_access(
        caller.identity, to_auth_meta(*record, scratch),
        platform::cluster::AccessMask::write);
    if (!st) return {to_sys_errno(st)};
    const auto found = record->xattrs.find(name);
    if (found == record->xattrs.end()) return {ENODATA};
    if (!can_touch(*record)) return {EOVERFLOW};
    const std::size_t removed_bytes = found->first.size() + found->second.size();
    record->xattr_bytes = record->xattr_bytes >= removed_bytes
                              ? (record->xattr_bytes - removed_bytes)
                              : 0U;
    record->xattrs.erase(found);
    ++record->attributes.attribute_generation;
    return {};
  }

  Error set_acl_impl(const ResolvedCaller& caller, InodeHandle inode,
                     AclType type, const PosixAcl& acl,
                     std::optional<XattrSetMode> xattr_mode = std::nullopt) {
    if (type != AclType::access && type != AclType::default_acl) {
      return {EINVAL};
    }
    auto normalized = normalize_acl(
        acl, caller.require_known_ids ? identities.get() : nullptr);
    if (!normalized) return normalized.error();
    const auto cluster_acl = to_cluster_acl(normalized.value());

    std::lock_guard lock(mutex);
    Record* record = find(inode);
    if (record == nullptr) return {ESTALE};
    if (type == AclType::access &&
        record->attributes.kind == NodeKind::symlink) {
      return {EOPNOTSUPP};
    }
    if (type == AclType::default_acl &&
        record->attributes.kind != NodeKind::directory) {
      return {ENOTDIR};
    }
    const auto valid_st = enforcer->validate_acl(
        to_cluster_kind(record->attributes.kind), to_cluster_acl_type(type),
        cluster_acl);
    if (!valid_st) return {to_sys_errno(valid_st)};
    if (!can_administer(caller.identity, *record)) return {EPERM};
    if (xattr_mode.has_value()) {
      const bool exists = (type == AclType::access)
                              ? (record->access_acl.entries.size() > 3U)
                              : record->default_acl.has_value();
      if (*xattr_mode == XattrSetMode::create_only && exists) return {EEXIST};
      if (*xattr_mode == XattrSetMode::replace_only && !exists) {
        return {ENODATA};
      }
    }
    if (!can_touch(*record)) return {EOVERFLOW};
    if (type == AclType::access) {
      record->access_acl = std::move(normalized).value();
      record->attributes.mode = (record->attributes.mode & 07000U) |
                                mode_permissions(record->access_acl);
    } else {
      record->default_acl = std::move(normalized).value();
    }
    ++record->attributes.attribute_generation;
    return {};
  }

  Result<PosixAcl> get_acl_impl(const ResolvedCaller&, InodeHandle inode,
                                AclType type) const {
    if (type != AclType::access && type != AclType::default_acl) {
      return failure<PosixAcl>(EINVAL);
    }
    std::lock_guard lock(mutex);
    const Record* record = find(inode);
    if (record == nullptr) return failure<PosixAcl>(ESTALE);
    if (type == AclType::access &&
        record->attributes.kind == NodeKind::symlink) {
      return failure<PosixAcl>(EOPNOTSUPP);
    }
    if (type == AclType::default_acl) {
      if (record->attributes.kind != NodeKind::directory) {
        return failure<PosixAcl>(ENOTDIR);
      }
      if (!record->default_acl) return failure<PosixAcl>(ENODATA);
      return Result<PosixAcl>::success(*record->default_acl);
    }
    return Result<PosixAcl>::success(record->access_acl);
  }

  Error remove_acl_impl(const ResolvedCaller& caller, InodeHandle inode,
                        AclType type) {
    if (type != AclType::access && type != AclType::default_acl) {
      return {EINVAL};
    }
    std::lock_guard lock(mutex);
    Record* record = find(inode);
    if (record == nullptr) return {ESTALE};
    if (type == AclType::access &&
        record->attributes.kind == NodeKind::symlink) {
      return {EOPNOTSUPP};
    }
    if (type == AclType::default_acl &&
        record->attributes.kind != NodeKind::directory) {
      return {ENOTDIR};
    }
    if (!can_administer(caller.identity, *record)) return {EPERM};
    if (type == AclType::default_acl && !record->default_acl) return {ENODATA};
    if (!can_touch(*record)) return {EOVERFLOW};
    if (type == AclType::access) {
      record->access_acl = minimal_acl(record->attributes.mode);
    } else {
      record->default_acl.reset();
    }
    ++record->attributes.attribute_generation;
    return {};
  }

  template <class CallerT, class Fn>
  Error dispatch_err(const CallerT& caller, Fn&& fn) const {
    const auto resolved = resolve(caller);
    return resolved ? fn(resolved.value()) : resolved.error();
  }

  template <class RetT, class CallerT, class Fn>
  Result<RetT> dispatch_res(const CallerT& caller, Fn&& fn) const {
    const auto resolved = resolve(caller);
    return resolved ? fn(resolved.value())
                    : failure<RetT>(resolved.error().number);
  }

  std::shared_ptr<MemoryIdentityMap> identities;
  InodeHandle root_handle{};
  platform::cluster::RootSquashPolicy root_squash{};
  std::shared_ptr<const platform::cluster::PosixAuthEnforcer> enforcer;
  mutable std::mutex mutex;
  std::map<std::uint64_t, Record> records;
};

MemorySecurity::MemorySecurity(
    std::shared_ptr<MemoryIdentityMap> identities, InodeHandle root,
    std::uint32_t root_mode, std::uint32_t root_uid, std::uint32_t root_gid,
    platform::cluster::RootSquashPolicy root_squash,
    std::shared_ptr<const platform::cluster::PosixAuthEnforcer> enforcer)
    : impl_(std::make_unique<Impl>(
          identities ? std::move(identities)
                     : std::make_shared<MemoryIdentityMap>(),
          root, root_mode, root_uid, root_gid, root_squash,
          std::move(enforcer))) {}

MemorySecurity::MemorySecurity(
    InodeHandle root, std::uint32_t root_mode, std::uint32_t root_uid,
    std::uint32_t root_gid, platform::cluster::RootSquashPolicy root_squash,
    std::shared_ptr<const platform::cluster::PosixAuthEnforcer> enforcer)
    : impl_(std::make_unique<Impl>(nullptr, root, root_mode, root_uid, root_gid,
                                   root_squash, std::move(enforcer))) {}

MemorySecurity::~MemorySecurity() = default;
MemorySecurity::MemorySecurity(MemorySecurity&&) noexcept = default;
MemorySecurity& MemorySecurity::operator=(MemorySecurity&&) noexcept = default;

#define HFS_SEC_FORWARD(CALLER_TYPE)                                           \
  Result<SecurityAttributes> MemorySecurity::getattr(                          \
      const CALLER_TYPE& c, InodeHandle i) const {                             \
    return impl_->dispatch_res<SecurityAttributes>(                            \
        c, [&](const auto& rc) { return impl_->getattr_impl(rc, i); });        \
  }                                                                            \
  Error MemorySecurity::check_access(const CALLER_TYPE& c, InodeHandle i,      \
                                     Access req) const {                       \
    return impl_->dispatch_err(                                                \
        c, [&](const auto& rc) { return impl_->check_access_impl(rc, i, req); }); \
  }                                                                            \
  Error MemorySecurity::access(const CALLER_TYPE& c, InodeHandle i,            \
                               Access req) const {                             \
    return check_access(c, i, req);                                            \
  }                                                                            \
  Result<SecurityAttributes> MemorySecurity::open(                             \
      const CALLER_TYPE& c, InodeHandle i, const OpenRequest& req) {           \
    return impl_->dispatch_res<SecurityAttributes>(                            \
        c, [&](const auto& rc) { return impl_->open_impl(rc, i, req); });      \
  }                                                                            \
  Result<SecurityAttributes> MemorySecurity::setattr(                          \
      const CALLER_TYPE& c, InodeHandle i, const SetattrRequest& req) {        \
    return impl_->dispatch_res<SecurityAttributes>(                            \
        c, [&](const auto& rc) { return impl_->setattr_impl(rc, i, req); });   \
  }                                                                            \
  Result<SecurityAttributes> MemorySecurity::on_data_write(                    \
      const CALLER_TYPE& c, InodeHandle i) {                                   \
    return impl_->dispatch_res<SecurityAttributes>(                            \
        c, [&](const auto& rc) { return impl_->on_data_write_impl(rc, i); });  \
  }                                                                            \
  Result<SecurityAttributes> MemorySecurity::create(                           \
      const CALLER_TYPE& c, InodeHandle p, InodeHandle i, NodeKind k,          \
      std::uint32_t m) {                                                       \
    return impl_->dispatch_res<SecurityAttributes>(                            \
        c, [&](const auto& rc) { return impl_->create_impl(rc, p, i, k, m); }); \
  }                                                                            \
  Result<SecurityAttributes> MemorySecurity::chmod(                            \
      const CALLER_TYPE& c, InodeHandle i, std::uint32_t m) {                  \
    SetattrRequest req;                                                        \
    req.mode = m;                                                              \
    return setattr(c, i, req);                                                 \
  }                                                                            \
  Result<SecurityAttributes> MemorySecurity::chown(                            \
      const CALLER_TYPE& c, InodeHandle i, std::optional<std::uint32_t> u,     \
      std::optional<std::uint32_t> g) {                                        \
    if (!u && !g) return failure<SecurityAttributes>(EINVAL);                  \
    SetattrRequest req;                                                        \
    req.uid = u;                                                               \
    req.gid = g;                                                               \
    return setattr(c, i, req);                                                 \
  }                                                                            \
  Error MemorySecurity::unlink(const CALLER_TYPE& c, InodeHandle p,            \
                               InodeHandle t) {                                \
    return impl_->dispatch_err(                                                \
        c, [&](const auto& rc) { return impl_->remove_impl(rc, p, t, false); }); \
  }                                                                            \
  Error MemorySecurity::rmdir(const CALLER_TYPE& c, InodeHandle p,             \
                              InodeHandle t) {                                 \
    return impl_->dispatch_err(                                                \
        c, [&](const auto& rc) { return impl_->remove_impl(rc, p, t, true); }); \
  }                                                                            \
  Error MemorySecurity::rename(const CALLER_TYPE& c, InodeHandle op,           \
                               InodeHandle s, InodeHandle np,                  \
                               std::optional<InodeHandle> d) {                 \
    return impl_->dispatch_err(c, [&](const auto& rc) {                        \
      return impl_->rename_impl(rc, op, s, np, d);                             \
    });                                                                        \
  }                                                                            \
  Result<SecurityAttributes> MemorySecurity::link(                             \
      const CALLER_TYPE& c, InodeHandle e, InodeHandle np) {                   \
    return impl_->dispatch_res<SecurityAttributes>(                            \
        c, [&](const auto& rc) { return impl_->link_impl(rc, e, np); });       \
  }                                                                            \
  Error MemorySecurity::set_xattr(const CALLER_TYPE& c, InodeHandle i,         \
                                  std::string_view n,                          \
                                  std::span<const std::byte> v,                \
                                  XattrSetMode m) {                            \
    return impl_->dispatch_err(c, [&](const auto& rc) {                        \
      return impl_->set_xattr_impl(rc, i, n, v, m);                            \
    });                                                                        \
  }                                                                            \
  Result<Bytes> MemorySecurity::get_xattr(                                     \
      const CALLER_TYPE& c, InodeHandle i, std::string_view n) const {         \
    return impl_->dispatch_res<Bytes>(                                         \
        c, [&](const auto& rc) { return impl_->get_xattr_impl(rc, i, n); });   \
  }                                                                            \
  Result<std::vector<std::string>> MemorySecurity::list_xattrs(                \
      const CALLER_TYPE& c, InodeHandle i) const {                             \
    return impl_->dispatch_res<std::vector<std::string>>(                      \
        c, [&](const auto& rc) { return impl_->list_xattrs_impl(rc, i); });    \
  }                                                                            \
  Error MemorySecurity::remove_xattr(const CALLER_TYPE& c, InodeHandle i,      \
                                     std::string_view n) {                     \
    return impl_->dispatch_err(                                                \
        c, [&](const auto& rc) { return impl_->remove_xattr_impl(rc, i, n); }); \
  }                                                                            \
  Error MemorySecurity::set_acl(const CALLER_TYPE& c, InodeHandle i,           \
                                AclType t, const PosixAcl& a) {                \
    return impl_->dispatch_err(                                                \
        c, [&](const auto& rc) { return impl_->set_acl_impl(rc, i, t, a); });  \
  }                                                                            \
  Result<PosixAcl> MemorySecurity::get_acl(                                    \
      const CALLER_TYPE& c, InodeHandle i, AclType t) const {                  \
    return impl_->dispatch_res<PosixAcl>(                                      \
        c, [&](const auto& rc) { return impl_->get_acl_impl(rc, i, t); });     \
  }                                                                            \
  Error MemorySecurity::remove_acl(const CALLER_TYPE& c, InodeHandle i,        \
                                   AclType t) {                                \
    return impl_->dispatch_err(                                                \
        c, [&](const auto& rc) { return impl_->remove_acl_impl(rc, i, t); });  \
  }

HFS_SEC_FORWARD(AuthenticatedIdentity)
HFS_SEC_FORWARD(platform::cluster::CallerIdentity)
#undef HFS_SEC_FORWARD

std::size_t MemorySecurity::inode_count() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->records.size();
}

}  // namespace harnessfs::client::security
