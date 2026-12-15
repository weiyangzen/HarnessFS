#pragma once

#include "harnessfs/platform/crypto/types.hpp"

#include <span>
#include <string_view>

namespace harnessfs::platform::crypto {

[[nodiscard]] Result<Digest256> sha256(std::span<const Byte> data) noexcept;

[[nodiscard]] inline Result<Digest256> sha256(
    std::span<const std::byte> data) noexcept {
  return sha256(as_bytes(data));
}

[[nodiscard]] inline Result<Digest256> sha256(std::string_view text) noexcept {
  return sha256(as_bytes(text));
}

class Sha256Hasher {
 public:
  Sha256Hasher() noexcept = default;
  ~Sha256Hasher();

  Sha256Hasher(const Sha256Hasher&) = delete;
  Sha256Hasher& operator=(const Sha256Hasher&) = delete;

  Sha256Hasher(Sha256Hasher&& other) noexcept : ctx_(other.ctx_) {
    other.ctx_ = nullptr;
  }

  Sha256Hasher& operator=(Sha256Hasher&& other) noexcept;

  [[nodiscard]] static Result<Sha256Hasher> create() noexcept;

  [[nodiscard]] Status init() noexcept;
  [[nodiscard]] Status update(std::span<const Byte> data) noexcept;
  [[nodiscard]] Status update(std::span<const std::byte> data) noexcept {
    return update(as_bytes(data));
  }
  [[nodiscard]] Status update(std::string_view text) noexcept {
    return update(as_bytes(text));
  }
  [[nodiscard]] Result<Digest256> finalize() noexcept;

 private:
  void* ctx_{nullptr};
};

}  // namespace harnessfs::platform::crypto
