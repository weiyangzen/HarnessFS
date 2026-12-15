#include <harnessfs/namespace/attributes/attributes_v2.hpp>

#include <harnessfs/format/v2.hpp>
#include <harnessfs/namespace/core/overlay_dir.hpp>
#include <harnessfs/platform/cluster/types.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <limits>
#include <set>
#include <string>
#include <utility>

namespace harnessfs::namespace_attributes {
namespace {

namespace ports = platform::ports;
namespace cluster = platform::cluster;
namespace core = namespace_core;

template <class T>
core::Result<T> failure(int err) { return core::Result<T>::failure(err); }

bool valid_xattr_shape(std::string_view name) noexcept {
  return !name.empty() && name.size() <= kMaximumXattrNameBytes &&
         name.find('\0') == std::string_view::npos;
}

bool is_user_xattr(std::string_view name) noexcept {
  return name.starts_with("user.") && name.size() > 5U;
}

std::uint16_t read_le16(std::span<const std::byte> in, std::size_t off) noexcept {
  return static_cast<std::uint16_t>(
      std::to_integer<std::uint16_t>(in[off]) |
      (static_cast<std::uint16_t>(std::to_integer<std::uint16_t>(in[off + 1U])) << 8U));
}

std::uint32_t read_le32(std::span<const std::byte> in, std::size_t off) noexcept {
  return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[off])) |
         (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[off + 1U])) << 8U) |
         (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[off + 2U])) << 16U) |
         (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[off + 3U])) << 24U);
}

void write_le16(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<std::byte>(v & 0xffU));
  out.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
}

void write_le32(Bytes& out, std::uint32_t v) {
  for (int sh = 0; sh < 32; sh += 8) out.push_back(static_cast<std::byte>((v >> sh) & 0xffU));
}

std::uint16_t acl_tag_to_wire(AclTag tag) noexcept {
  switch (tag) {
    case AclTag::user_object: return 0x0001U;
    case AclTag::named_user: return 0x0002U;
    case AclTag::group_object: return 0x0004U;
    case AclTag::named_group: return 0x0008U;
    case AclTag::mask: return 0x0010U;
    case AclTag::other: return 0x0020U;
  }
  return 0U;
}

std::optional<AclTag> wire_to_acl_tag(std::uint16_t wire) noexcept {
  switch (wire) {
    case 0x0001U: return AclTag::user_object;
    case 0x0002U: return AclTag::named_user;
    case 0x0004U: return AclTag::group_object;
    case 0x0008U: return AclTag::named_group;
    case 0x0010U: return AclTag::mask;
    case 0x0020U: return AclTag::other;
    default: return std::nullopt;
  }
}

cluster::InodeKind to_cluster_kind(core::InodeKindV2 kind) noexcept {
  if (kind == core::InodeKindV2::directory) return cluster::InodeKind::directory;
  if (kind == core::InodeKindV2::symlink) return cluster::InodeKind::symlink;
  return cluster::InodeKind::regular;
}

std::string hex_digest_or_none(const ports::Digest256& digest) {
  if (cluster::is_all_zero(digest)) return "none";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64U);
  for (const std::uint8_t byte : digest) {
    out.push_back(kHex[(byte >> 4U) & 0x0fU]);
    out.push_back(kHex[byte & 0x0fU]);
  }
  return out;
}

Bytes str_to_bytes(std::string_view sv) {
  Bytes out;
  out.reserve(sv.size());
  for (const unsigned char ch : sv) out.push_back(static_cast<std::byte>(ch));
  return out;
}

std::optional<format::VersionRecordV2> lookup_hot_version(
    const core::KvReader& reader, ports::InodeId ino,
    const ports::Digest256& vid) {
  std::array<std::byte, 32> raw_vid{};
  for (std::size_t i = 0; i < 32U; ++i) raw_vid[i] = static_cast<std::byte>(vid[i]);

  core::KvBytes k1(raw_vid.begin(), raw_vid.end());
  core::KvBytes k2;
  core::kv_codec::append_u8(k2, 0x01);
  core::kv_codec::append_raw(k2, raw_vid);
  core::KvBytes k3;
  core::kv_codec::append_u8(k3, 0x01);
  core::kv_codec::append_be64(k3, ino);
  core::kv_codec::append_raw(k3, raw_vid);

  for (const auto& key : {k1, k2, k3}) {
    if (auto r = reader.get(core::CfId::cf_versions_hot, key); r && r.value().has_value()) {
      if (auto dec = format::decode_version_record_v2(platform::crypto::as_bytes(*r.value()))) {
        return dec.value();
      }
    }
  }
  return std::nullopt;
}

int to_sys_errno(const cluster::ClusterError& err) noexcept {
  if (err.sys_errno != 0) return err.sys_errno;
  switch (err.code) {
    case cluster::ClusterErrc::invalid_argument: return EINVAL;
    case cluster::ClusterErrc::permission_denied: return EPERM;
    case cluster::ClusterErrc::access_denied: return EACCES;
    case cluster::ClusterErrc::too_big: return E2BIG;
    case cluster::ClusterErrc::no_space: return ENOSPC;
    case cluster::ClusterErrc::not_a_directory: return ENOTDIR;
    case cluster::ClusterErrc::not_supported: return EOPNOTSUPP;
    default: return EIO;
  }
}

std::vector<cluster::PosixAclEntry> load_access_entries(const core::InodeRecordV2& inode) {
  if (!inode.access_acl.empty()) {
    if (auto acl = decode_posix_acl_xattr(inode.access_acl)) {
      return to_platform_posix_acl(acl.value());
    }
  }
  return {};
}

}  // namespace

bool is_virtual_version_xattr(std::string_view name) noexcept {
  return name == kVersionXattrRoot || name.starts_with(kVersionXattrPrefix);
}

bool is_known_virtual_version_xattr(std::string_view name) noexcept {
  return name == kVersionHeadXattr || name == kVersionParentXattr ||
         name == kVersionOriginXattr || name == kVersionCountXattr ||
         name == kVersionPolicyXattr || name == kVersionTagsXattr;
}

core::KvBytes make_version_ref_tag_key(ports::InodeId ino, std::string_view tag_name) {
  core::KvBytes key;
  core::kv_codec::append_u8(key, kVersionRefTagName);
  core::kv_codec::append_be64(key, ino);
  core::kv_codec::append_str(key, tag_name);
  return key;
}

ports::Result<VersionXattrMetadata> DefaultVersionMetadataReader::read_version_metadata(
    const core::InodeRecordV2& inode, const core::KvReader* reader) const {
  VersionXattrMetadata meta;
  meta.head_version_id = inode.head_version_id;
  meta.retained_version_count = inode.retained_version_count;
  meta.retention_policy_id = inode.retention_policy_id;

  if (reader != nullptr) {
    ports::InodeId target_ino = inode.ino;
    std::optional<ports::InodeId> fallback_lower_ino;
    if (cluster::is_overlay_exposed_inode(inode.ino)) {
      if (auto parts = cluster::decode_overlay_exposed_inode(inode.ino)) {
        target_ino = parts.value().lower_identity;
        auto desc_raw = reader->get(
            core::CfId::cf_overlays,
            core::OverlayDirManager::descriptor_key(parts.value().slot));
        if (!desc_raw) {
          return ports::Result<VersionXattrMetadata>::failure(desc_raw.error());
        }
        if (desc_raw.value().has_value()) {
          auto desc = core::OverlayDirManager::decode_descriptor(*desc_raw.value());
          if (!desc) {
            return ports::Result<VersionXattrMetadata>::failure(desc.error());
          }
          if (desc.value().state == core::OverlayState::active) {
            auto cu_raw = reader->get(
                core::CfId::cf_overlays,
                core::OverlayDirManager::copy_up_key(
                    desc.value().slot_id, desc.value().slot_generation,
                    parts.value().lower_identity));
            if (!cu_raw) {
              return ports::Result<VersionXattrMetadata>::failure(cu_raw.error());
            }
            if (cu_raw.value().has_value()) {
              auto cu = core::OverlayDirManager::decode_copy_up(*cu_raw.value());
              if (!cu) {
                return ports::Result<VersionXattrMetadata>::failure(cu.error());
              }
              if (cu.value().backing_ino != 0 &&
                  cu.value().backing_ino != parts.value().lower_identity) {
                fallback_lower_ino = parts.value().lower_identity;
                target_ino = cu.value().backing_ino;
              }
            }
          }
        }
      }
    }

    if (!cluster::is_all_zero(inode.head_version_id)) {
      auto vr = lookup_hot_version(*reader, target_ino, inode.head_version_id);
      if (!vr && fallback_lower_ino.has_value()) {
        vr = lookup_hot_version(*reader, *fallback_lower_ino, inode.head_version_id);
      }
      if (vr) {
        meta.parent_version_id = vr->parent_vid;
        meta.origin_version_id = vr->origin_vid;
      }
    }

    std::set<std::string> sorted_tags;
    auto scan_tags_for = [&](ports::InodeId scan_ino) -> ports::Status {
      core::KvBytes prefix;
      core::kv_codec::append_u8(prefix, kVersionRefTagName);
      core::kv_codec::append_be64(prefix, scan_ino);
      return reader->scan_prefix(
          core::CfId::cf_version_refs, prefix,
          [&](std::span<const std::byte> key, std::span<const std::byte>) {
            if (key.empty()) return true;
            const std::uint8_t tag = std::to_integer<std::uint8_t>(key[0]);
            if (tag >= core::kWave6VersionRefsTagMin &&
                tag <= core::kWave6VersionRefsTagMax) {
              return true;
            }
            if (tag == kVersionRefTagName && key.size() > 9U) {
              std::size_t off = 1U;
              ports::InodeId key_ino = 0;
              if (core::kv_codec::read_be64(key, off, key_ino) &&
                  key_ino == scan_ino) {
                sorted_tags.emplace(
                    reinterpret_cast<const char*>(key.data() + off),
                    key.size() - off);
              }
            }
            return true;
          });
    };
    if (auto st = scan_tags_for(target_ino); !st) {
      return ports::Result<VersionXattrMetadata>::failure(st.error());
    }
    if (sorted_tags.empty() && fallback_lower_ino.has_value()) {
      if (auto st = scan_tags_for(*fallback_lower_ino); !st) {
        return ports::Result<VersionXattrMetadata>::failure(st.error());
      }
    }
    meta.tags.assign(sorted_tags.begin(), sorted_tags.end());
  }

  meta.has_version_metadata =
      meta.retained_version_count > 0 || !cluster::is_all_zero(meta.head_version_id) ||
      !cluster::is_all_zero(inode.history_chain_root) ||
      !cluster::is_all_zero(meta.retention_policy_id) || !meta.tags.empty();

  return ports::Result<VersionXattrMetadata>::success(std::move(meta));
}

core::Result<Bytes> encode_posix_acl_xattr(const AccessControlList& acl) {
  if (acl.entries.empty()) return failure<Bytes>(EINVAL);
  if (acl.entries.size() > kMaxPosixAclEntries) return failure<Bytes>(E2BIG);
  if (const int err = validate_acl(acl); err != 0) return failure<Bytes>(err);
  auto sorted = acl.entries;
  std::sort(sorted.begin(), sorted.end(), [](const AclEntry& a, const AclEntry& b) {
    return a.tag != b.tag
               ? static_cast<std::uint8_t>(a.tag) < static_cast<std::uint8_t>(b.tag)
               : a.qualifier.value_or(0U) < b.qualifier.value_or(0U);
  });
  Bytes out;
  out.reserve(4U + sorted.size() * 8U);
  write_le32(out, kPosixAclXattrVersion);
  for (const AclEntry& entry : sorted) {
    write_le16(out, acl_tag_to_wire(entry.tag));
    write_le16(out, static_cast<std::uint16_t>(entry.permissions));
    write_le32(out, entry.qualifier.value_or(kPosixAclUndefinedId));
  }
  return core::Result<Bytes>::success(std::move(out));
}

core::Result<AccessControlList> decode_posix_acl_xattr(std::span<const std::byte> encoded) {
  if (encoded.size() < 4U || ((encoded.size() - 4U) % 8U) != 0U) return failure<AccessControlList>(EINVAL);
  if (read_le32(encoded, 0U) != kPosixAclXattrVersion) return failure<AccessControlList>(EOPNOTSUPP);
  const std::size_t count = (encoded.size() - 4U) / 8U;
  if (count == 0U) return failure<AccessControlList>(EINVAL);
  if (count > kMaxPosixAclEntries) return failure<AccessControlList>(E2BIG);

  AccessControlList acl;
  acl.entries.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    const std::size_t off = 4U + i * 8U;
    const auto tag = wire_to_acl_tag(read_le16(encoded, off));
    const std::uint16_t perm = read_le16(encoded, off + 2U);
    const std::uint32_t id = read_le32(encoded, off + 4U);
    if (!tag.has_value() || perm > 7U) return failure<AccessControlList>(EINVAL);
    const bool named = *tag == AclTag::named_user || *tag == AclTag::named_group;
    if (named && id == kPosixAclUndefinedId) return failure<AccessControlList>(EINVAL);
    acl.entries.push_back(AclEntry{*tag, named ? std::optional<std::uint32_t>{id} : std::nullopt,
                                   static_cast<std::uint8_t>(perm)});
  }
  if (const int err = validate_acl(acl); err != 0) return failure<AccessControlList>(err);
  return core::Result<AccessControlList>::success(std::move(acl));
}

std::vector<cluster::PosixAclEntry> to_platform_posix_acl(const AccessControlList& acl) {
  std::vector<cluster::PosixAclEntry> out;
  out.reserve(acl.entries.size());
  for (const AclEntry& e : acl.entries) {
    out.push_back({static_cast<cluster::PosixAclTag>(static_cast<std::uint8_t>(e.tag) + 1U),
                   e.qualifier, e.permissions});
  }
  return out;
}

AccessControlList from_platform_posix_acl(std::span<const cluster::PosixAclEntry> entries) {
  AccessControlList out;
  out.entries.reserve(entries.size());
  for (const auto& e : entries) {
    out.entries.push_back({static_cast<AclTag>(static_cast<std::uint8_t>(e.tag) - 1U),
                           e.qualifier, e.permissions});
  }
  return out;
}

core::Result<Bytes> get_xattr(const core::InodeRecordV2& inode, std::string_view name,
                              const core::KvReader* reader,
                              const VersionMetadataReader* version_reader) {
  if (!valid_xattr_shape(name)) return failure<Bytes>(EINVAL);

  if (is_virtual_version_xattr(name)) {
    if (!is_known_virtual_version_xattr(name)) return failure<Bytes>(ENODATA);
    DefaultVersionMetadataReader default_reader;
    const VersionMetadataReader* vr = version_reader != nullptr ? version_reader : &default_reader;
    auto meta_res = vr->read_version_metadata(inode, reader);
    if (!meta_res) {
      return failure<Bytes>(meta_res.error().sys_errno != 0 ? meta_res.error().sys_errno : EIO);
    }
    const auto& meta = meta_res.value();
    if (!meta.has_version_metadata) return failure<Bytes>(ENODATA);
    if (name == kVersionHeadXattr) return core::Result<Bytes>::success(str_to_bytes(hex_digest_or_none(meta.head_version_id)));
    if (name == kVersionParentXattr) return core::Result<Bytes>::success(str_to_bytes(hex_digest_or_none(meta.parent_version_id)));
    if (name == kVersionOriginXattr) return core::Result<Bytes>::success(str_to_bytes(hex_digest_or_none(meta.origin_version_id)));
    if (name == kVersionCountXattr) return core::Result<Bytes>::success(str_to_bytes(std::to_string(meta.retained_version_count)));
    if (name == kVersionPolicyXattr) return core::Result<Bytes>::success(str_to_bytes(hex_digest_or_none(meta.retention_policy_id)));
    std::string joined;
    for (std::size_t i = 0; i < meta.tags.size(); ++i) {
      if (i > 0) joined.push_back(',');
      joined += meta.tags[i];
    }
    return core::Result<Bytes>::success(str_to_bytes(joined));
  }

  if (name == kPosixAclAccessXattr) {
    if (inode.kind == core::InodeKindV2::symlink) return failure<Bytes>(EOPNOTSUPP);
    return inode.access_acl.empty() ? failure<Bytes>(ENODATA) : core::Result<Bytes>::success(inode.access_acl);
  }
  if (name == kPosixAclDefaultXattr) {
    if (inode.kind != core::InodeKindV2::directory) return failure<Bytes>(ENOTDIR);
    return inode.default_acl.empty() ? failure<Bytes>(ENODATA) : core::Result<Bytes>::success(inode.default_acl);
  }
  if (!is_user_xattr(name)) return failure<Bytes>(EOPNOTSUPP);
  for (const auto& [k, v] : inode.xattrs) {
    if (k == name) return core::Result<Bytes>::success(v);
  }
  return failure<Bytes>(ENODATA);
}

core::Result<Bytes> get_xattr(const core::UnifiedMetadataStateMachine& sm, ports::InodeId ino,
                              std::string_view name, const VersionMetadataReader* version_reader) {
  auto inode_res = sm.read_inode(ino);
  if (!inode_res) return failure<Bytes>(inode_res.error().sys_errno != 0 ? inode_res.error().sys_errno : ENOENT);
  return get_xattr(inode_res.value(), name, sm.kv_engine().get(), version_reader);
}

int set_xattr(core::InodeRecordV2& inode, std::string_view name, std::span<const std::byte> value,
              XattrSetMode mode, const cluster::CallerIdentity* caller) {
  if (!valid_xattr_shape(name)) return EINVAL;
  if (is_virtual_version_xattr(name)) return EROFS;

  if (name == kPosixAclAccessXattr || name == kPosixAclDefaultXattr) {
    const bool is_default = (name == kPosixAclDefaultXattr);
    if (!is_default && inode.kind == core::InodeKindV2::symlink) return EOPNOTSUPP;
    if (is_default && inode.kind != core::InodeKindV2::directory) return ENOTDIR;
    if (caller != nullptr && caller->uid != cluster::kRootUid &&
        (caller->uid == cluster::kInvalidUnixId || caller->uid != inode.uid)) {
      return EPERM;
    }
    auto decoded = decode_posix_acl_xattr(value);
    if (!decoded) return decoded.error();

    const auto plat_acl = to_platform_posix_acl(decoded.value());
    cluster::StandardPosixAuthEnforcer enforcer;
    if (auto st = enforcer.validate_acl(
            to_cluster_kind(inode.kind),
            is_default ? cluster::AclType::default_acl : cluster::AclType::access, plat_acl);
        !st) {
      return to_sys_errno(st.error());
    }
    auto canonical = encode_posix_acl_xattr(decoded.value());
    if (!canonical) return canonical.error();

    core::KvBytes& target = is_default ? inode.default_acl : inode.access_acl;
    const bool exists = !target.empty();
    if (mode == XattrSetMode::create_only && exists) return EEXIST;
    if (mode == XattrSetMode::replace_only && !exists) return ENODATA;
    if (inode.attribute_generation == std::numeric_limits<std::uint64_t>::max()) return EOVERFLOW;
    target = std::move(canonical.value());
    ++inode.attribute_generation;
    return 0;
  }

  if (!is_user_xattr(name)) return EOPNOTSUPP;
  if (value.size() > kMaximumXattrValueBytes) return E2BIG;
  if (inode.kind == core::InodeKindV2::symlink) return EPERM;

  auto it = std::find_if(inode.xattrs.begin(), inode.xattrs.end(),
                         [&](const auto& entry) { return entry.first == name; });
  const bool exists = (it != inode.xattrs.end());
  const std::size_t existing_entry_bytes = exists ? (it->first.size() + it->second.size()) : 0U;
  std::size_t current_total_bytes = 0;
  for (const auto& [k, v] : inode.xattrs) current_total_bytes += k.size() + v.size();

  if (caller != nullptr) {
    const auto access_entries = load_access_entries(inode);
    cluster::InodeAuthMetadata auth{inode.ino, to_cluster_kind(inode.kind), inode.mode, inode.uid, inode.gid, access_entries};
    cluster::StandardPosixAuthEnforcer enforcer;
    if (auto access_st = enforcer.check_access(*caller, auth, cluster::AccessMask::write); !access_st) {
      return to_sys_errno(access_st.error());
    }
    if (mode == XattrSetMode::create_only && exists) return EEXIST;
    if (mode == XattrSetMode::replace_only && !exists) return ENODATA;
    if (auto st = enforcer.check_xattr_set(*caller, auth, name, value.size(), existing_entry_bytes,
                                           current_total_bytes, inode.xattrs.size(), exists);
        !st) {
      return to_sys_errno(st.error());
    }
  } else {
    if (mode == XattrSetMode::create_only && exists) return EEXIST;
    if (mode == XattrSetMode::replace_only && !exists) return ENODATA;
    const std::size_t new_entry_bytes = name.size() + value.size();
    const std::size_t retained = current_total_bytes - existing_entry_bytes;
    if (retained > kMaxXattrBytesPerInode || new_entry_bytes > kMaxXattrBytesPerInode - retained) return ENOSPC;
    if (!exists && inode.xattrs.size() >= kMaxXattrCountPerInode) return ENOSPC;
  }

  if (inode.attribute_generation == std::numeric_limits<std::uint64_t>::max()) return EOVERFLOW;
  Bytes copied(value.begin(), value.end());
  if (exists) it->second = std::move(copied);
  else inode.xattrs.emplace_back(std::string(name), std::move(copied));
  ++inode.attribute_generation;
  return 0;
}

int remove_xattr(core::InodeRecordV2& inode, std::string_view name,
                 const cluster::CallerIdentity* caller) {
  if (!valid_xattr_shape(name)) return EINVAL;
  if (is_virtual_version_xattr(name)) return EROFS;

  if (name == kPosixAclAccessXattr || name == kPosixAclDefaultXattr) {
    const bool is_default = (name == kPosixAclDefaultXattr);
    if (!is_default && inode.kind == core::InodeKindV2::symlink) return EOPNOTSUPP;
    if (is_default && inode.kind != core::InodeKindV2::directory) return ENOTDIR;
    if (caller != nullptr && caller->uid != cluster::kRootUid &&
        (caller->uid == cluster::kInvalidUnixId || caller->uid != inode.uid)) {
      return EPERM;
    }
    core::KvBytes& target = is_default ? inode.default_acl : inode.access_acl;
    if (target.empty()) return ENODATA;
    if (inode.attribute_generation == std::numeric_limits<std::uint64_t>::max()) return EOVERFLOW;
    target.clear();
    ++inode.attribute_generation;
    return 0;
  }

  if (!is_user_xattr(name)) return EOPNOTSUPP;
  if (inode.kind == core::InodeKindV2::symlink) return EPERM;

  if (caller != nullptr) {
    const auto access_entries = load_access_entries(inode);
    cluster::InodeAuthMetadata auth{inode.ino, to_cluster_kind(inode.kind), inode.mode, inode.uid, inode.gid, access_entries};
    cluster::StandardPosixAuthEnforcer enforcer;
    if (auto st = enforcer.check_access(*caller, auth, cluster::AccessMask::write); !st) {
      return to_sys_errno(st.error());
    }
  }

  auto it = std::find_if(inode.xattrs.begin(), inode.xattrs.end(),
                         [&](const auto& entry) { return entry.first == name; });
  if (it == inode.xattrs.end()) return ENODATA;
  if (inode.attribute_generation == std::numeric_limits<std::uint64_t>::max()) return EOVERFLOW;
  inode.xattrs.erase(it);
  ++inode.attribute_generation;
  return 0;
}

core::Result<std::vector<std::string>> list_xattrs(
    const core::InodeRecordV2& inode, const core::KvReader* reader,
    const VersionMetadataReader* version_reader) {
  std::set<std::string> names;
  for (const auto& [k, v] : inode.xattrs) {
    (void)v;
    if (!is_virtual_version_xattr(k)) names.insert(k);
  }
  if (inode.kind != core::InodeKindV2::symlink && !inode.access_acl.empty()) {
    names.emplace(kPosixAclAccessXattr);
  }
  if (inode.kind == core::InodeKindV2::directory && !inode.default_acl.empty()) {
    names.emplace(kPosixAclDefaultXattr);
  }
  DefaultVersionMetadataReader default_reader;
  const VersionMetadataReader* vr = version_reader != nullptr ? version_reader : &default_reader;
  auto meta_res = vr->read_version_metadata(inode, reader);
  if (!meta_res) {
    return failure<std::vector<std::string>>(meta_res.error().sys_errno != 0 ? meta_res.error().sys_errno : EIO);
  }
  if (meta_res.value().has_version_metadata) {
    names.emplace(kVersionHeadXattr);
    names.emplace(kVersionParentXattr);
    names.emplace(kVersionOriginXattr);
    names.emplace(kVersionCountXattr);
    names.emplace(kVersionPolicyXattr);
    names.emplace(kVersionTagsXattr);
  }
  return core::Result<std::vector<std::string>>::success(
      std::vector<std::string>(names.begin(), names.end()));
}

core::Result<std::vector<std::string>> list_xattrs(
    const core::UnifiedMetadataStateMachine& sm, ports::InodeId ino,
    const VersionMetadataReader* version_reader) {
  auto inode_res = sm.read_inode(ino);
  if (!inode_res) {
    return failure<std::vector<std::string>>(inode_res.error().sys_errno != 0 ? inode_res.error().sys_errno : ENOENT);
  }
  return list_xattrs(inode_res.value(), sm.kv_engine().get(), version_reader);
}

}  // namespace harnessfs::namespace_attributes
