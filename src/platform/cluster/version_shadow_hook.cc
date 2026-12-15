#include "harnessfs/platform/cluster/version_shadow_hook.hpp"

#include <cerrno>

namespace harnessfs::platform::cluster {

int to_errno(ClusterErrc code) noexcept {
  switch (code) {
    case ClusterErrc::none:
      return 0;
    case ClusterErrc::invalid_argument:
      return EINVAL;
    case ClusterErrc::permission_denied:
      return EPERM;
    case ClusterErrc::access_denied:
      return EACCES;
    case ClusterErrc::stale_handle:
    case ClusterErrc::stale_epoch:
      return ESTALE;
    case ClusterErrc::not_found:
      return ENOENT;
    case ClusterErrc::already_exists:
    case ClusterErrc::conflict:
      return EEXIST;
    case ClusterErrc::not_a_directory:
      return ENOTDIR;
    case ClusterErrc::is_a_directory:
      return EISDIR;
    case ClusterErrc::read_only_fs:
      return EROFS;
    case ClusterErrc::overflow:
      return EOVERFLOW;
    case ClusterErrc::no_space:
      return ENOSPC;
    case ClusterErrc::name_too_long:
      return ENAMETOOLONG;
    case ClusterErrc::too_big:
      return E2BIG;
    case ClusterErrc::no_data:
      return ENODATA;
    case ClusterErrc::not_supported:
      return EOPNOTSUPP;
    case ClusterErrc::busy:
      return EBUSY;
    case ClusterErrc::io_error:
    case ClusterErrc::crypto_error:
      return EIO;
    case ClusterErrc::unavailable:
      return EAGAIN;
    case ClusterErrc::unauthenticated:
      return EACCES;
  }
  return EIO;
}

Result<InodeId> encode_overlay_exposed_inode(
    std::uint32_t slot, std::uint64_t lower_identity) noexcept {
  if (slot == 0U || slot > kMaxOverlaySlots) {
    return Result<InodeId>::failure(
        ClusterErrc::invalid_argument,
        "overlay slot must be within 20-bit non-zero range");
  }
  if (lower_identity > kMaxLowerIdentity) {
    return Result<InodeId>::failure(
        ClusterErrc::invalid_argument,
        "lower_identity must fit within 42-bit range");
  }
  const InodeId encoded = kOverlayExposedBit |
                          (static_cast<std::uint64_t>(slot) << 42U) |
                          lower_identity;
  return Result<InodeId>::success(encoded);
}

Result<OverlayInodeParts> decode_overlay_exposed_inode(InodeId ino) noexcept {
  if (!is_overlay_exposed_inode(ino)) {
    return Result<OverlayInodeParts>::failure(
        ClusterErrc::invalid_argument,
        "inode is not in overlay-exposed partition");
  }
  const std::uint32_t slot =
      static_cast<std::uint32_t>((ino >> 42U) & kMaxOverlaySlots);
  if (slot == 0U) {
    return Result<OverlayInodeParts>::failure(
        ClusterErrc::invalid_argument, "overlay slot cannot be zero");
  }
  const std::uint64_t lower_identity = ino & kMaxLowerIdentity;
  return Result<OverlayInodeParts>::success(
      OverlayInodeParts{slot, lower_identity});
}

bool NoopVersionShadowHook::is_shadow_entry_name(
    std::string_view name) const noexcept {
  return name == kShadowDirectoryName;
}

bool NoopVersionShadowHook::handles_inode(InodeId ino) const noexcept {
  return is_virtual_inode(ino);
}

Result<ShadowInodeAttr> NoopVersionShadowHook::lookup(
    const CallerIdentity& /*caller*/, InodeId /*parent_ino*/,
    std::string_view /*name*/) {
  return Result<ShadowInodeAttr>::failure(
      ClusterErrc::not_found, "version shadow tree is not attached");
}

Result<ShadowInodeAttr> NoopVersionShadowHook::getattr(
    const CallerIdentity& /*caller*/, InodeId ino) {
  return Result<ShadowInodeAttr>::failure(
      is_virtual_inode(ino) ? ClusterErrc::not_found : ClusterErrc::invalid_argument,
      "version shadow inode unavailable");
}

Result<ShadowOpenResult> NoopVersionShadowHook::open(
    const CallerIdentity& /*caller*/, InodeId /*ino*/, bool write_requested) {
  if (write_requested) {
    return Result<ShadowOpenResult>::failure(
        ClusterErrc::read_only_fs, "version shadow namespace is read-only");
  }
  return Result<ShadowOpenResult>::failure(
      ClusterErrc::not_found, "version shadow tree is not attached");
}

Result<std::vector<Byte>> NoopVersionShadowHook::read(std::uint64_t /*handle*/,
                                                      std::uint64_t /*offset*/,
                                                      std::size_t /*size*/) {
  return Result<std::vector<Byte>>::failure(
      ClusterErrc::not_found, "version shadow handle not found");
}

Result<std::vector<ShadowDirEntry>> NoopVersionShadowHook::readdir(
    const CallerIdentity& /*caller*/, InodeId /*dir_ino*/) {
  return Result<std::vector<ShadowDirEntry>>::failure(
      ClusterErrc::not_found, "version shadow directory unavailable");
}

Status NoopVersionShadowHook::release(std::uint64_t /*handle*/) {
  return Status::failure(ClusterErrc::not_found,
                         "version shadow handle not found");
}

Status NoopVersionShadowHook::ficlone(const CallerIdentity& /*caller*/,
                                      InodeId /*src_ino*/,
                                      InodeId /*dst_ino*/) {
  return Status::failure(ClusterErrc::not_supported,
                         "version shadow ficlone not enabled");
}

Result<std::size_t> NoopVersionShadowHook::copy_file_range(
    const CallerIdentity& /*caller*/, const CopyFileRangeRequest& /*req*/) {
  return Result<std::size_t>::failure(
      ClusterErrc::not_supported,
      "version shadow copy_file_range not enabled");
}

}  // namespace harnessfs::platform::cluster
