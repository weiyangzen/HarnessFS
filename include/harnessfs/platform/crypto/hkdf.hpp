#pragma once

#include "harnessfs/platform/crypto/secret_buffer.hpp"
#include "harnessfs/platform/crypto/types.hpp"

#include <cstddef>
#include <span>
#include <string_view>

namespace harnessfs::platform::crypto {

[[nodiscard]] Result<Digest256> hkdf_sha256_extract(
    std::span<const Byte> salt, std::span<const Byte> ikm) noexcept;

[[nodiscard]] Result<SecretBuffer> hkdf_sha256_expand(
    std::span<const Byte> prk, std::span<const Byte> info,
    std::size_t out_len) noexcept;

[[nodiscard]] Status hkdf_sha256_expand_into(std::span<const Byte> prk,
                                             std::span<const Byte> info,
                                             std::span<Byte> out) noexcept;

[[nodiscard]] Result<SecretBuffer> hkdf_sha256(std::span<const Byte> salt,
                                               std::span<const Byte> ikm,
                                               std::span<const Byte> info,
                                               std::size_t out_len) noexcept;

[[nodiscard]] inline Result<Digest256> hkdf_sha256_extract(
    std::span<const Byte> salt, const SecretBuffer& ikm) noexcept {
  return hkdf_sha256_extract(salt, ikm.view());
}

[[nodiscard]] inline Result<SecretBuffer> hkdf_sha256_expand(
    std::span<const Byte> prk, std::string_view info,
    std::size_t out_len) noexcept {
  return hkdf_sha256_expand(prk, as_bytes(info), out_len);
}

[[nodiscard]] inline Status hkdf_sha256_expand_into(
    std::span<const Byte> prk, std::string_view info,
    std::span<Byte> out) noexcept {
  return hkdf_sha256_expand_into(prk, as_bytes(info), out);
}

[[nodiscard]] inline Result<SecretBuffer> hkdf_sha256(
    std::span<const Byte> salt, std::span<const Byte> ikm,
    std::string_view info, std::size_t out_len) noexcept {
  return hkdf_sha256(salt, ikm, as_bytes(info), out_len);
}

[[nodiscard]] inline Result<SecretBuffer> hkdf_sha256(
    std::span<const Byte> salt, const SecretBuffer& ikm, std::string_view info,
    std::size_t out_len) noexcept {
  return hkdf_sha256(salt, ikm.view(), as_bytes(info), out_len);
}

}  // namespace harnessfs::platform::crypto
