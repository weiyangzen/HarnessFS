#pragma once

#include "harnessfs/platform/crypto/secret_buffer.hpp"
#include "harnessfs/platform/crypto/types.hpp"

#include <span>
#include <string_view>

namespace harnessfs::platform::crypto {

[[nodiscard]] Result<Digest256> hmac_sha256(
    std::span<const Byte> key, std::span<const Byte> data) noexcept;

[[nodiscard]] inline Result<Digest256> hmac_sha256(
    const SecretBuffer& key, std::span<const Byte> data) noexcept {
  return hmac_sha256(key.view(), data);
}

[[nodiscard]] inline Result<Digest256> hmac_sha256(
    std::span<const Byte> key, std::span<const std::byte> data) noexcept {
  return hmac_sha256(key, as_bytes(data));
}

[[nodiscard]] inline Result<Digest256> hmac_sha256(
    std::span<const Byte> key, std::string_view text) noexcept {
  return hmac_sha256(key, as_bytes(text));
}

[[nodiscard]] inline Result<Digest256> hmac_sha256(
    const SecretBuffer& key, std::span<const std::byte> data) noexcept {
  return hmac_sha256(key.view(), as_bytes(data));
}

[[nodiscard]] inline Result<Digest256> hmac_sha256(
    const SecretBuffer& key, std::string_view text) noexcept {
  return hmac_sha256(key.view(), as_bytes(text));
}

class HmacSha256 {
 public:
  HmacSha256() noexcept = default;
  ~HmacSha256();

  HmacSha256(const HmacSha256&) = delete;
  HmacSha256& operator=(const HmacSha256&) = delete;

  HmacSha256(HmacSha256&& other) noexcept : ctx_(other.ctx_) {
    other.ctx_ = nullptr;
  }

  HmacSha256& operator=(HmacSha256&& other) noexcept;

  [[nodiscard]] Status init(std::span<const Byte> key) noexcept;
  [[nodiscard]] Status init(const SecretBuffer& key) noexcept {
    return init(key.view());
  }
  [[nodiscard]] Status init(std::span<const std::byte> key) noexcept {
    return init(as_bytes(key));
  }
  [[nodiscard]] Status init(std::string_view key) noexcept {
    return init(as_bytes(key));
  }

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
