#include <harnessfs/topology/device/block_device.hpp>

#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace harnessfs::topology::device {
namespace {

#if defined(__linux__)
std::string trim_ascii(std::string_view text) {
  std::size_t b = 0, e = text.size();
  while (b < e && (text[b] == ' ' || text[b] == '\t' || text[b] == '\r' || text[b] == '\n')) ++b;
  while (e > b && (text[e - 1] == ' ' || text[e - 1] == '\t' || text[e - 1] == '\r' ||
                   text[e - 1] == '\n' || text[e - 1] == '\0')) --e;
  return std::string(text.substr(b, e - b));
}

std::string read_sysfs_attr_bounded(int base_dir_fd, const char* subdir,
                                    const char* attr_name) {
  platform::wal::UniqueFd sub_fd;
  int dir_fd = base_dir_fd;
  if (subdir != nullptr) {
    int raw = -1;
    while ((raw = ::openat(base_dir_fd, subdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0 &&
           errno == EINTR) {}
    if (raw < 0) return {};
    sub_fd.reset(raw);
    dir_fd = sub_fd.get();
  }
  int raw_attr = -1;
  while ((raw_attr = ::openat(dir_fd, attr_name,
                              O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)) < 0 &&
         errno == EINTR) {}
  if (raw_attr < 0) return {};
  platform::wal::UniqueFd attr_fd(raw_attr);
  struct stat st{};
  if (::fstat(attr_fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) return {};
  std::array<std::byte, 4096> buf{};
  const auto res = platform::wal::pread_up_to(attr_fd.get(), buf, 0);
  if (!res || res.value() == 0) return {};
  return trim_ascii(std::string_view(reinterpret_cast<const char*>(buf.data()), res.value()));
}

std::string resolve_linux_stable_id(dev_t rdev) {
  const std::string path = "/sys/dev/block/" + std::to_string(major(rdev)) + ":" +
                           std::to_string(minor(rdev));
  int raw = -1;
  while ((raw = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0 &&
         errno == EINTR) {}
  if (raw < 0) return {};
  platform::wal::UniqueFd dir_fd(raw);
  static constexpr std::array<std::pair<const char*, const char*>, 4> kAttrs{{
      {nullptr, "wwid"}, {"device", "wwid"}, {"device", "serial"}, {"md", "uuid"},
  }};
  for (const auto& [sub, attr] : kAttrs) {
    auto v = read_sysfs_attr_bounded(dir_fd.get(), sub, attr);
    if (!v.empty()) return v;
  }
  return {};
}
#endif

class ProductionBlockProbeOps final : public DeviceProbeOps {
 public:
  DeviceOpenStatus inspect_open_fd(int fd, const struct stat& st,
                                   FdProbeInfo& out) const override {
    if (!S_ISBLK(st.st_mode)) {
      return {DeviceOpenErrc::not_a_block_device, EINVAL, "target is not a block device"};
    }
    out.is_block_device = true;
#if defined(__linux__)
    std::uint64_t cap = 0;
    if (::ioctl(fd, BLKGETSIZE64, &cap) != 0) {
      const int err = errno;
      return {DeviceOpenErrc::io_error, err,
              "BLKGETSIZE64 failed: " + std::string(std::strerror(err))};
    }
    if (cap == 0) return {DeviceOpenErrc::zero_capacity, EINVAL, "zero capacity"};
    std::string stable = resolve_linux_stable_id(st.st_rdev);
    if (stable.empty()) {
      return {DeviceOpenErrc::stable_identity_unavailable, ENODEV,
              "unable to resolve stable serial/WWN for block device"};
    }
    out.capacity_bytes = cap;
    out.stable_id = std::move(stable);
    return {};
#else
    (void)fd;
    return {DeviceOpenErrc::stable_identity_unavailable, ENOTSUP,
            "block device sysfs identity unavailable on non-Linux host"};
#endif
  }
};

DeviceOpenStatus map_open_failure(int err) {
  switch (err) {
    case ELOOP:
      return {DeviceOpenErrc::symlink_rejected, ELOOP, "device path must not be a symlink"};
    case ENOENT:
      return {DeviceOpenErrc::not_found, ENOENT, "device path does not exist"};
    case ENXIO:
    case EISDIR:
    case ENOTDIR:
      return {DeviceOpenErrc::not_a_block_device, err, "target path is not a block device"};
    default:
      return {DeviceOpenErrc::io_error, err,
              "unable to open device path: " + std::string(std::strerror(err))};
  }
}

bool has_legacy_v01_magic(std::span<const std::byte> data) noexcept {
  return data.size() >= kLegacyV01OneHostMagic.size() &&
         std::memcmp(data.data(), kLegacyV01OneHostMagic.data(),
                     kLegacyV01OneHostMagic.size()) == 0;
}

}  // namespace

const char* to_string(DeviceOpenErrc error) noexcept {
  switch (error) {
    case DeviceOpenErrc::none: return "none";
    case DeviceOpenErrc::invalid_argument: return "invalid_argument";
    case DeviceOpenErrc::not_found: return "not_found";
    case DeviceOpenErrc::symlink_rejected: return "symlink_rejected";
    case DeviceOpenErrc::not_a_block_device: return "not_a_block_device";
    case DeviceOpenErrc::stable_identity_unavailable: return "stable_identity_unavailable";
    case DeviceOpenErrc::zero_capacity: return "zero_capacity";
    case DeviceOpenErrc::legacy_v01_one_host_format_detected:
      return "legacy_v01_one_host_format_detected";
    case DeviceOpenErrc::existing_signatures_detected: return "existing_signatures_detected";
    case DeviceOpenErrc::busy: return "busy";
    case DeviceOpenErrc::io_error: return "io_error";
  }
  return "unknown";
}

const DeviceProbeOps& default_device_probe_ops() noexcept {
  static const ProductionBlockProbeOps instance;
  return instance;
}

DeviceOpenStatus ValidatedDevice::sync_and_close(platform::wal::SyncMode mode) noexcept {
  if (!fd_.valid()) return {};
  if (!read_only_) {
    const auto st = platform::wal::sync_file(fd_.get(), mode);
    if (!st) return {DeviceOpenErrc::io_error, st.error().sys_errno, st.error().message};
  }
  const auto cl = fd_.close_checked();
  return cl ? DeviceOpenStatus{}
            : DeviceOpenStatus{DeviceOpenErrc::io_error, cl.error().sys_errno, cl.error().message};
}

DeviceOpenResult open_and_probe_device(std::string_view device_path,
                                       const DeviceOpenOptions& options,
                                       const DeviceProbeOps& probe_ops) {
  DeviceOpenResult result;
  if (device_path.empty() || device_path.find('\0') != std::string_view::npos) {
    result.status = {DeviceOpenErrc::invalid_argument, EINVAL, "invalid device path"};
    return result;
  }
  const std::string path_str(device_path);
  const int flags = (options.read_only ? O_RDONLY : O_RDWR) | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
  int raw_fd = -1;
  while ((raw_fd = ::open(path_str.c_str(), flags)) < 0 && errno == EINTR) {}
  if (raw_fd < 0) {
    result.status = map_open_failure(errno);
    return result;
  }
  platform::wal::UniqueFd fd(raw_fd);
  struct stat st{};
  if (::fstat(fd.get(), &st) != 0) {
    const int err = errno;
    result.status = {DeviceOpenErrc::io_error, err, std::strerror(err)};
    return result;
  }
  FdProbeInfo probe;
  result.status = probe_ops.inspect_open_fd(fd.get(), st, probe);
  if (!result.status.ok()) return result;
  if (probe.capacity_bytes == 0) {
    result.status = {DeviceOpenErrc::zero_capacity, EINVAL, "zero capacity"};
    return result;
  }
  if (probe.stable_id.empty()) {
    result.status = {DeviceOpenErrc::stable_identity_unavailable, ENODEV, "missing serial/WWN"};
    return result;
  }
  const int cur = ::fcntl(fd.get(), F_GETFL, 0);
  if (cur < 0 || ((cur & O_NONBLOCK) != 0 && ::fcntl(fd.get(), F_SETFL, cur & ~O_NONBLOCK) != 0)) {
    const int err = errno;
    result.status = {DeviceOpenErrc::io_error, err, std::strerror(err)};
    return result;
  }
  if (options.lock_exclusive) {
    while (::flock(fd.get(), LOCK_EX | LOCK_NB) != 0) {
      const int err = errno;
      if (err == EINTR) continue;
      result.status = (err == EWOULDBLOCK || err == EAGAIN)
                          ? DeviceOpenStatus{DeviceOpenErrc::busy, err, "device locked"}
                          : DeviceOpenStatus{DeviceOpenErrc::io_error, err, std::strerror(err)};
      return result;
    }
  }
  std::array<std::byte, kLeadingSignatureWindowBytes> lead_buf{};
  const auto lead_res = platform::wal::pread_up_to(fd.get(), lead_buf, 0);
  if (!lead_res) {
    result.status = {DeviceOpenErrc::io_error, lead_res.error().sys_errno, lead_res.error().message};
    return result;
  }
  const std::size_t lead_n = lead_res.value();
  if (has_legacy_v01_magic(std::span<const std::byte>(lead_buf.data(), lead_n))) {
    result.status = {DeviceOpenErrc::legacy_v01_one_host_format_detected, EEXIST,
                     "legacy_v01_one_host_format_detected at offset 0"};
    return result;
  }
  for (const std::uint64_t off : {kLegacyV01FirstSlotOffset, kLegacyV01SecondSlotOffset}) {
    std::array<std::byte, kLegacyV01OneHostMagic.size()> slot_buf{};
    const auto sres = platform::wal::pread_up_to(fd.get(), slot_buf, off);
    if (!sres) {
      result.status = {DeviceOpenErrc::io_error, sres.error().sys_errno, sres.error().message};
      return result;
    }
    if (has_legacy_v01_magic(std::span<const std::byte>(slot_buf.data(), sres.value()))) {
      result.status = {DeviceOpenErrc::legacy_v01_one_host_format_detected, EEXIST,
                       "legacy_v01_one_host_format_detected at offset " + std::to_string(off)};
      return result;
    }
  }
  DeviceMetadata meta;
  meta.path = path_str;
  meta.stable_id = std::move(probe.stable_id);
  meta.capacity_bytes = probe.capacity_bytes;
  meta.st_dev = static_cast<std::uint64_t>(st.st_dev);
  meta.st_ino = static_cast<std::uint64_t>(st.st_ino);
  meta.st_rdev = static_cast<std::uint64_t>(st.st_rdev);
  meta.is_block_device = probe.is_block_device;
  const bool nonzero = std::any_of(lead_buf.begin(), lead_buf.begin() + static_cast<std::ptrdiff_t>(lead_n),
                                   [](std::byte b) { return b != std::byte{0}; });
  if (nonzero) {
    meta.existing_signatures.emplace_back("nonzero-leading-4KiB");
    if (!options.allow_existing_signatures) {
      result.status = {DeviceOpenErrc::existing_signatures_detected, EEXIST,
                       "existing signatures detected in leading 4 KiB"};
      return result;
    }
  }
  result.device.emplace(std::move(fd), std::move(meta), options.read_only);
  result.status = {};
  return result;
}

}  // namespace harnessfs::topology::device
