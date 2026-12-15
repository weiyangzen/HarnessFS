#pragma once

#include "harnessfs/platform/crypto/types.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace harnessfs::platform::wal {

using Byte = harnessfs::platform::crypto::Byte;
using Digest256 = harnessfs::platform::crypto::Digest256;

inline constexpr std::uint32_t kDefaultMaxRecordBytes = 64u * 1024u * 1024u;
inline constexpr std::uint32_t kDefaultMaxSuperblockBytes = 1u * 1024u * 1024u;
inline constexpr std::uint64_t kDefaultMaxCheckpointBytes =
    256ull * 1024ull * 1024ull;

enum class WalErrc : std::uint16_t {
  none = 0,
  invalid_argument,
  io_error,
  not_found,
  already_exists,
  lock_busy,
  symlink_rejected,
  not_a_regular_file,
  not_a_directory,
  unexpected_eof,
  short_write,
  corrupt_wal,
  corrupt_superblock,
  corrupt_checkpoint,
  stale_generation,
  record_too_large,
  wal_poisoned,
  closed,
  crypto_error,
};

[[nodiscard]] constexpr std::string_view to_string(WalErrc code) noexcept {
  switch (code) {
    case WalErrc::none:
      return "none";
    case WalErrc::invalid_argument:
      return "invalid_argument";
    case WalErrc::io_error:
      return "io_error";
    case WalErrc::not_found:
      return "not_found";
    case WalErrc::already_exists:
      return "already_exists";
    case WalErrc::lock_busy:
      return "lock_busy";
    case WalErrc::symlink_rejected:
      return "symlink_rejected";
    case WalErrc::not_a_regular_file:
      return "not_a_regular_file";
    case WalErrc::not_a_directory:
      return "not_a_directory";
    case WalErrc::unexpected_eof:
      return "unexpected_eof";
    case WalErrc::short_write:
      return "short_write";
    case WalErrc::corrupt_wal:
      return "corrupt_wal";
    case WalErrc::corrupt_superblock:
      return "corrupt_superblock";
    case WalErrc::corrupt_checkpoint:
      return "corrupt_checkpoint";
    case WalErrc::stale_generation:
      return "stale_generation";
    case WalErrc::record_too_large:
      return "record_too_large";
    case WalErrc::wal_poisoned:
      return "wal_poisoned";
    case WalErrc::closed:
      return "closed";
    case WalErrc::crypto_error:
      return "crypto_error";
  }
  return "unknown";
}

struct WalError {
  WalErrc code{WalErrc::none};
  int sys_errno{0};
  std::string message{};

  friend bool operator==(const WalError&, const WalError&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) noexcept(
      std::is_nothrow_move_constructible_v<T>) {
    Result r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static Result failure(WalErrc code, int sys_errno = 0,
                        std::string message = {}) {
    Result r;
    r.error_ = WalError{code, sys_errno, std::move(message)};
    return r;
  }

  static Result failure(WalError error) {
    Result r;
    r.error_ = std::move(error);
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const WalError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  WalError error_{};
};

class Status {
 public:
  static Status success() noexcept { return Status{}; }

  static Status failure(WalErrc code, int sys_errno = 0,
                        std::string message = {}) {
    Status s;
    s.error_ = WalError{code, sys_errno, std::move(message)};
    return s;
  }

  static Status failure(WalError error) {
    Status s;
    s.error_ = std::move(error);
    return s;
  }

  [[nodiscard]] bool ok() const noexcept {
    return error_.code == WalErrc::none;
  }
  [[nodiscard]] explicit operator bool() const noexcept { return ok(); }
  [[nodiscard]] const WalError& error() const noexcept { return error_; }

 private:
  WalError error_{};
};

enum class SyncMode : std::uint8_t {
  standard = 0,
  full_barrier = 1,
};

enum class LockMode : std::uint8_t {
  exclusive_nonblocking = 0,
  exclusive_blocking = 1,
  shared_nonblocking = 2,
  shared_blocking = 3,
};

enum class RecoveryPolicy : std::uint8_t {
  strict_structural_tail = 0,
  salvage_corrupt_tail = 1,
};

enum class CoalesceMode : std::uint8_t {
  adaptive = 0,
  always_wait_window = 1,
  immediate = 2,
};

}  // namespace harnessfs::platform::wal
