#pragma once

#include <harnessfs/platform/wal/posix_io.hpp>

#include <sys/stat.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::topology::device {

inline constexpr std::array<std::byte, 16> kLegacyV01OneHostMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'S'}, std::byte{'1'},
    std::byte{'H'}, std::byte{'O'}, std::byte{'S'}, std::byte{'T'},
    std::byte{'S'}, std::byte{'N'}, std::byte{'A'}, std::byte{'P'},
    std::byte{'0'}, std::byte{'0'}, std::byte{'0'}, std::byte{'1'},
};
inline constexpr std::uint64_t kLegacyV01FirstSlotOffset = 1024ULL * 1024ULL;
inline constexpr std::uint64_t kLegacyV01SecondSlotOffset = 129ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t kLeadingSignatureWindowBytes = 4096;

enum class DeviceOpenErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  not_found,
  symlink_rejected,
  not_a_block_device,
  stable_identity_unavailable,
  zero_capacity,
  legacy_v01_one_host_format_detected,
  existing_signatures_detected,
  busy,
  io_error,
};

[[nodiscard]] const char* to_string(DeviceOpenErrc error) noexcept;

struct DeviceOpenOptions {
  bool read_only{true};
  bool allow_existing_signatures{false};
  bool lock_exclusive{true};
};

struct DeviceMetadata {
  std::string path;
  std::string stable_id;
  std::uint64_t capacity_bytes{};
  std::uint64_t st_dev{};
  std::uint64_t st_ino{};
  std::uint64_t st_rdev{};
  bool is_block_device{false};
  std::vector<std::string> existing_signatures;
  friend bool operator==(const DeviceMetadata&, const DeviceMetadata&) = default;
};

struct DeviceOpenStatus {
  DeviceOpenErrc error{DeviceOpenErrc::none};
  int sys_errno{};
  std::string detail;
  [[nodiscard]] bool ok() const noexcept { return error == DeviceOpenErrc::none; }
  [[nodiscard]] explicit operator bool() const noexcept { return ok(); }
};

struct FdProbeInfo {
  std::string stable_id;
  std::uint64_t capacity_bytes{};
  bool is_block_device{false};
};

// Production uses default_device_probe_ops() which strictly enforces S_ISBLK.
class DeviceProbeOps {
 public:
  virtual ~DeviceProbeOps() = default;
  [[nodiscard]] virtual DeviceOpenStatus inspect_open_fd(
      int fd, const struct stat& st, FdProbeInfo& out) const = 0;
};

[[nodiscard]] const DeviceProbeOps& default_device_probe_ops() noexcept;

class ValidatedDevice {
 public:
  ValidatedDevice() noexcept = default;
  ValidatedDevice(platform::wal::UniqueFd fd, DeviceMetadata metadata,
                  bool read_only) noexcept
      : fd_(std::move(fd)), metadata_(std::move(metadata)), read_only_(read_only) {}
  ValidatedDevice(const ValidatedDevice&) = delete;
  ValidatedDevice& operator=(const ValidatedDevice&) = delete;
  ValidatedDevice(ValidatedDevice&&) noexcept = default;
  ValidatedDevice& operator=(ValidatedDevice&&) noexcept = default;
  ~ValidatedDevice() = default;

  [[nodiscard]] int fd() const noexcept { return fd_.get(); }
  [[nodiscard]] bool valid() const noexcept { return fd_.valid(); }
  [[nodiscard]] explicit operator bool() const noexcept { return valid(); }
  [[nodiscard]] bool read_only() const noexcept { return read_only_; }
  [[nodiscard]] const DeviceMetadata& metadata() const noexcept { return metadata_; }
  [[nodiscard]] platform::wal::UniqueFd take_fd() noexcept { return std::move(fd_); }
  [[nodiscard]] DeviceOpenStatus sync_and_close(
      platform::wal::SyncMode mode = platform::wal::SyncMode::full_barrier) noexcept;

 private:
  platform::wal::UniqueFd fd_{};
  DeviceMetadata metadata_{};
  bool read_only_{true};
};

struct DeviceOpenResult {
  std::optional<ValidatedDevice> device;
  DeviceOpenStatus status;
  [[nodiscard]] explicit operator bool() const noexcept {
    return device.has_value() && status.ok();
  }
};

// Opens device_path ONCE with O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, checks
// fstat(fd) + probe_ops, probes {0, 1 MiB, 129 MiB} for HFS1HOSTSNAP0001, and
// returns ValidatedDevice holding UniqueFd for direct formatting without re-open.
[[nodiscard]] DeviceOpenResult open_and_probe_device(
    std::string_view device_path, const DeviceOpenOptions& options = {},
    const DeviceProbeOps& probe_ops = default_device_probe_ops());

template <class FormatFn>
[[nodiscard]] DeviceOpenStatus format_validated_device(
    ValidatedDevice&& device, FormatFn&& fn) {
  if (!device.valid()) {
    return {DeviceOpenErrc::invalid_argument, EBADF, "device fd is not open"};
  }
  if (device.read_only()) {
    return {DeviceOpenErrc::invalid_argument, EACCES, "device opened read-only"};
  }
  DeviceOpenStatus status = fn(device.fd(), device.metadata());
  if (!status.ok()) return status;
  return device.sync_and_close(platform::wal::SyncMode::full_barrier);
}

}  // namespace harnessfs::topology::device
