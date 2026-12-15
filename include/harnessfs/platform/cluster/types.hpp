#pragma once

#include "harnessfs/platform/crypto/types.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace harnessfs::platform::cluster {

using Byte = harnessfs::platform::crypto::Byte;
using Digest256 = harnessfs::platform::crypto::Digest256;
using ClusterId = std::array<Byte, 16>;
using KeyEpoch = std::uint64_t;
using InodeId = std::uint64_t;

inline constexpr std::uint64_t kCanonicalInodeMax = (1ULL << 62U) - 1ULL;
inline constexpr std::uint64_t kOverlayExposedBit = (1ULL << 62U);
inline constexpr std::uint64_t kVirtualInodeBit = (1ULL << 63U);
inline constexpr std::uint32_t kMaxOverlaySlots = (1U << 20U) - 1U;
inline constexpr std::uint64_t kMaxLowerIdentity = (1ULL << 42U) - 1ULL;

enum class ClusterErrc : std::uint16_t {
  none = 0,
  invalid_argument,
  permission_denied,
  access_denied,
  stale_handle,
  stale_epoch,
  not_found,
  already_exists,
  not_a_directory,
  is_a_directory,
  read_only_fs,
  overflow,
  no_space,
  name_too_long,
  too_big,
  no_data,
  not_supported,
  busy,
  io_error,
  unavailable,
  crypto_error,
  unauthenticated,
  conflict,
};

[[nodiscard]] constexpr std::string_view to_string(ClusterErrc code) noexcept {
  switch (code) {
    case ClusterErrc::none:
      return "none";
    case ClusterErrc::invalid_argument:
      return "invalid_argument";
    case ClusterErrc::permission_denied:
      return "permission_denied";
    case ClusterErrc::access_denied:
      return "access_denied";
    case ClusterErrc::stale_handle:
      return "stale_handle";
    case ClusterErrc::stale_epoch:
      return "stale_epoch";
    case ClusterErrc::not_found:
      return "not_found";
    case ClusterErrc::already_exists:
      return "already_exists";
    case ClusterErrc::not_a_directory:
      return "not_a_directory";
    case ClusterErrc::is_a_directory:
      return "is_a_directory";
    case ClusterErrc::read_only_fs:
      return "read_only_fs";
    case ClusterErrc::overflow:
      return "overflow";
    case ClusterErrc::no_space:
      return "no_space";
    case ClusterErrc::name_too_long:
      return "name_too_long";
    case ClusterErrc::too_big:
      return "too_big";
    case ClusterErrc::no_data:
      return "no_data";
    case ClusterErrc::not_supported:
      return "not_supported";
    case ClusterErrc::busy:
      return "busy";
    case ClusterErrc::io_error:
      return "io_error";
    case ClusterErrc::unavailable:
      return "unavailable";
    case ClusterErrc::crypto_error:
      return "crypto_error";
    case ClusterErrc::unauthenticated:
      return "unauthenticated";
    case ClusterErrc::conflict:
      return "conflict";
  }
  return "unknown";
}

[[nodiscard]] int to_errno(ClusterErrc code) noexcept;

struct ClusterError {
  ClusterErrc code{ClusterErrc::none};
  int sys_errno{0};
  std::string message{};

  friend bool operator==(const ClusterError&, const ClusterError&) = default;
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

  static Result failure(ClusterErrc code, std::string message = {}) {
    Result r;
    r.error_ = ClusterError{code, to_errno(code), std::move(message)};
    return r;
  }

  static Result failure(ClusterErrc code, int sys_errno,
                        std::string message = {}) {
    Result r;
    r.error_ = ClusterError{code, sys_errno, std::move(message)};
    return r;
  }

  static Result failure(ClusterError error) {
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
  [[nodiscard]] const ClusterError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  ClusterError error_{};
};

class Status {
 public:
  static Status success() noexcept { return Status{}; }

  static Status failure(ClusterErrc code, std::string message = {}) {
    Status s;
    s.error_ = ClusterError{code, to_errno(code), std::move(message)};
    return s;
  }

  static Status failure(ClusterErrc code, int sys_errno,
                        std::string message = {}) {
    Status s;
    s.error_ = ClusterError{code, sys_errno, std::move(message)};
    return s;
  }

  static Status failure(ClusterError error) {
    Status s;
    s.error_ = std::move(error);
    return s;
  }

  [[nodiscard]] bool ok() const noexcept {
    return error_.code == ClusterErrc::none;
  }
  [[nodiscard]] explicit operator bool() const noexcept { return ok(); }
  [[nodiscard]] const ClusterError& error() const noexcept { return error_; }

 private:
  ClusterError error_{};
};

[[nodiscard]] inline bool is_all_zero(std::span<const Byte> bytes) noexcept {
  Byte acc = 0;
  for (const Byte b : bytes) {
    acc |= b;
  }
  return acc == 0;
}

[[nodiscard]] constexpr bool is_canonical_inode(InodeId ino) noexcept {
  return ino >= 1ULL && ino <= kCanonicalInodeMax;
}

[[nodiscard]] constexpr bool is_overlay_exposed_inode(InodeId ino) noexcept {
  return (ino >> 62U) == 1ULL;
}

[[nodiscard]] constexpr bool is_virtual_inode(InodeId ino) noexcept {
  return (ino >> 63U) == 1ULL;
}

struct OverlayInodeParts {
  std::uint32_t slot{};
  std::uint64_t lower_identity{};

  friend constexpr bool operator==(const OverlayInodeParts&,
                                   const OverlayInodeParts&) = default;
};

[[nodiscard]] Result<InodeId> encode_overlay_exposed_inode(
    std::uint32_t slot, std::uint64_t lower_identity) noexcept;

[[nodiscard]] Result<OverlayInodeParts> decode_overlay_exposed_inode(
    InodeId ino) noexcept;

}  // namespace harnessfs::platform::cluster
