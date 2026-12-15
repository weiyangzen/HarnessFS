#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace harnessfs::platform::crypto {

using Byte = std::uint8_t;
using Digest256 = std::array<Byte, 32>;
using Ed25519PublicKey = std::array<Byte, 32>;
using Ed25519Seed = std::array<Byte, 32>;
using Ed25519Signature = std::array<Byte, 64>;

enum class CryptoErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  invalid_length,
  invalid_key,
  invalid_signature,
  rng_failure,
  crypto_backend_error,
  allocation_failed,
};

constexpr std::string_view to_string(CryptoErrc code) noexcept {
  switch (code) {
    case CryptoErrc::none:
      return "none";
    case CryptoErrc::invalid_argument:
      return "invalid_argument";
    case CryptoErrc::invalid_length:
      return "invalid_length";
    case CryptoErrc::invalid_key:
      return "invalid_key";
    case CryptoErrc::invalid_signature:
      return "invalid_signature";
    case CryptoErrc::rng_failure:
      return "rng_failure";
    case CryptoErrc::crypto_backend_error:
      return "crypto_backend_error";
    case CryptoErrc::allocation_failed:
      return "allocation_failed";
  }
  return "unknown";
}

struct CryptoError {
  CryptoErrc code{CryptoErrc::none};
  std::size_t detail{0};

  friend constexpr bool operator==(const CryptoError&,
                                   const CryptoError&) = default;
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

  static Result failure(CryptoErrc code, std::size_t detail = 0) noexcept {
    Result r;
    r.error_ = CryptoError{code, detail};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const CryptoError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  CryptoError error_{};
};

class Status {
 public:
  static constexpr Status success() noexcept { return Status{}; }
  static constexpr Status failure(CryptoErrc code,
                                  std::size_t detail = 0) noexcept {
    Status s;
    s.error_ = CryptoError{code, detail};
    return s;
  }

  [[nodiscard]] constexpr bool ok() const noexcept {
    return error_.code == CryptoErrc::none;
  }
  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return ok();
  }
  [[nodiscard]] constexpr const CryptoError& error() const noexcept {
    return error_;
  }

 private:
  CryptoError error_{};
};

[[nodiscard]] inline std::span<const Byte> as_bytes(
    std::span<const Byte> data) noexcept {
  return data;
}

[[nodiscard]] inline std::span<const Byte> as_bytes(
    std::span<const std::byte> data) noexcept {
  return {reinterpret_cast<const Byte*>(data.data()), data.size()};
}

[[nodiscard]] inline std::span<const Byte> as_bytes(
    std::string_view text) noexcept {
  return {reinterpret_cast<const Byte*>(text.data()), text.size()};
}

[[nodiscard]] inline std::span<Byte> as_writable_bytes(
    std::span<std::byte> data) noexcept {
  return {reinterpret_cast<Byte*>(data.data()), data.size()};
}

void cleanse_memory(void* ptr, std::size_t len) noexcept;

[[nodiscard]] bool constant_time_equal(std::span<const Byte> a,
                                       std::span<const Byte> b) noexcept;

[[nodiscard]] inline bool constant_time_equal(
    std::span<const std::byte> a, std::span<const std::byte> b) noexcept {
  return constant_time_equal(as_bytes(a), as_bytes(b));
}

[[nodiscard]] inline bool constant_time_equal(std::string_view a,
                                              std::string_view b) noexcept {
  return constant_time_equal(as_bytes(a), as_bytes(b));
}

}  // namespace harnessfs::platform::crypto
