#pragma once

#include "harnessfs/platform/wal/types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>

namespace harnessfs::platform::wal {

inline constexpr std::size_t kMaxIoChunkBytes = 1ull << 30;  // 1 GiB

class UniqueFd {
 public:
  UniqueFd() noexcept = default;
  explicit UniqueFd(int fd) noexcept : fd_(fd) {}
  ~UniqueFd() { reset(); }

  UniqueFd(const UniqueFd&) = delete;
  UniqueFd& operator=(const UniqueFd&) = delete;

  UniqueFd(UniqueFd&& other) noexcept : fd_(other.release()) {}
  UniqueFd& operator=(UniqueFd&& other) noexcept {
    if (this != &other) {
      reset(other.release());
    }
    return *this;
  }

  [[nodiscard]] int get() const noexcept { return fd_; }
  [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
  [[nodiscard]] explicit operator bool() const noexcept { return valid(); }

  [[nodiscard]] int release() noexcept {
    const int old = fd_;
    fd_ = -1;
    return old;
  }

  void reset(int new_fd = -1) noexcept;
  [[nodiscard]] Status close_checked() noexcept;

 private:
  int fd_{-1};
};

class FileLock {
 public:
  FileLock() noexcept = default;
  ~FileLock();

  FileLock(const FileLock&) = delete;
  FileLock& operator=(const FileLock&) = delete;

  FileLock(FileLock&& other) noexcept;
  FileLock& operator=(FileLock&& other) noexcept;

  [[nodiscard]] static Result<FileLock> acquire(int dir_fd,
                                                std::string_view lock_filename,
                                                LockMode mode);

  [[nodiscard]] bool valid() const noexcept { return fd_.valid(); }
  [[nodiscard]] int fd() const noexcept { return fd_.get(); }
  [[nodiscard]] LockMode mode() const noexcept { return mode_; }
  Status release() noexcept;

 private:
  FileLock(UniqueFd fd, LockMode mode) noexcept
      : fd_(std::move(fd)), mode_(mode) {}

  UniqueFd fd_{};
  LockMode mode_{LockMode::exclusive_nonblocking};
};

[[nodiscard]] std::string normalize_dir_path(std::string_view path);
[[nodiscard]] bool is_valid_entry_name(std::string_view name) noexcept;

[[nodiscard]] Result<UniqueFd> open_directory_nofollow(
    const std::filesystem::path& dir, bool create_if_missing,
    SyncMode mode = SyncMode::standard);

[[nodiscard]] Result<UniqueFd> openat_regular_nofollow(
    int dir_fd, std::string_view name, int open_flags,
    std::uint32_t create_mode = 0600);

[[nodiscard]] Result<UniqueFd> openat_rw_create_nofollow(
    int dir_fd, std::string_view name, std::uint32_t create_mode = 0600);

[[nodiscard]] Result<UniqueFd> openat_readonly_nofollow(int dir_fd,
                                                        std::string_view name);

[[nodiscard]] Result<std::uint64_t> regular_file_size(int fd);

[[nodiscard]] Status pread_all(int fd, std::span<std::byte> dst,
                               std::uint64_t offset);

[[nodiscard]] Result<std::size_t> pread_up_to(int fd, std::span<std::byte> dst,
                                              std::uint64_t offset);

[[nodiscard]] Status pwrite_all(int fd, std::span<const std::byte> src,
                                std::uint64_t offset);

[[nodiscard]] Status read_all(int fd, std::span<std::byte> dst);
[[nodiscard]] Status write_all(int fd, std::span<const std::byte> src);

[[nodiscard]] Status sync_file(int fd, SyncMode mode = SyncMode::standard);
[[nodiscard]] Status sync_dir(int dir_fd, SyncMode mode = SyncMode::standard);
[[nodiscard]] Status truncate_file(int fd, std::uint64_t new_size);

[[nodiscard]] Result<std::string> csprng_temp_name(std::string_view tag);

[[nodiscard]] Status write_atomic_file(int dir_fd,
                                       std::string_view target_name,
                                       std::span<const std::byte> data,
                                       std::string_view temp_tag,
                                       SyncMode mode = SyncMode::standard);

[[nodiscard]] Result<std::size_t> sweep_temp_orphans(
    int dir_fd, SyncMode mode = SyncMode::standard);

inline void encode_le16(std::span<std::byte> out, std::size_t offset,
                        std::uint16_t value) noexcept {
  out[offset + 0] = static_cast<std::byte>(value & 0xffu);
  out[offset + 1] = static_cast<std::byte>((value >> 8u) & 0xffu);
}

inline void encode_le32(std::span<std::byte> out, std::size_t offset,
                        std::uint32_t value) noexcept {
  out[offset + 0] = static_cast<std::byte>(value & 0xffu);
  out[offset + 1] = static_cast<std::byte>((value >> 8u) & 0xffu);
  out[offset + 2] = static_cast<std::byte>((value >> 16u) & 0xffu);
  out[offset + 3] = static_cast<std::byte>((value >> 24u) & 0xffu);
}

inline void encode_le64(std::span<std::byte> out, std::size_t offset,
                        std::uint64_t value) noexcept {
  out[offset + 0] = static_cast<std::byte>(value & 0xffu);
  out[offset + 1] = static_cast<std::byte>((value >> 8u) & 0xffu);
  out[offset + 2] = static_cast<std::byte>((value >> 16u) & 0xffu);
  out[offset + 3] = static_cast<std::byte>((value >> 24u) & 0xffu);
  out[offset + 4] = static_cast<std::byte>((value >> 32u) & 0xffu);
  out[offset + 5] = static_cast<std::byte>((value >> 40u) & 0xffu);
  out[offset + 6] = static_cast<std::byte>((value >> 48u) & 0xffu);
  out[offset + 7] = static_cast<std::byte>((value >> 56u) & 0xffu);
}

[[nodiscard]] inline std::uint16_t decode_le16(
    std::span<const std::byte> in, std::size_t offset) noexcept {
  return static_cast<std::uint16_t>(
      static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(in[offset + 0])) |
      (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(in[offset + 1]))
       << 8u));
}

[[nodiscard]] inline std::uint32_t decode_le32(
    std::span<const std::byte> in, std::size_t offset) noexcept {
  return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[offset + 0])) |
         (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[offset + 1]))
          << 8u) |
         (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[offset + 2]))
          << 16u) |
         (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(in[offset + 3]))
          << 24u);
}

[[nodiscard]] inline std::uint64_t decode_le64(
    std::span<const std::byte> in, std::size_t offset) noexcept {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    value |= static_cast<std::uint64_t>(
                 std::to_integer<std::uint8_t>(in[offset + i]))
             << (i * 8u);
  }
  return value;
}

}  // namespace harnessfs::platform::wal
