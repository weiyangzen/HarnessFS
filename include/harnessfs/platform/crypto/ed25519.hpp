#pragma once

#include "harnessfs/platform/crypto/secret_buffer.hpp"
#include "harnessfs/platform/crypto/types.hpp"

#include <span>
#include <string_view>

namespace harnessfs::platform::crypto {

struct Ed25519KeyPair {
  Ed25519PublicKey public_key{};
  FixedSecret<32> seed{};
};

[[nodiscard]] Result<Ed25519KeyPair> ed25519_generate() noexcept;

[[nodiscard]] Result<Ed25519KeyPair> ed25519_from_seed(
    std::span<const Byte, 32> seed) noexcept;

[[nodiscard]] Result<Ed25519Signature> ed25519_sign(
    std::span<const Byte, 32> seed, std::span<const Byte> message) noexcept;

[[nodiscard]] bool ed25519_verify(
    std::span<const Byte, 32> public_key, std::span<const Byte> message,
    std::span<const Byte, 64> signature) noexcept;

[[nodiscard]] inline Result<Ed25519KeyPair> ed25519_from_seed(
    const FixedSecret<32>& seed) noexcept {
  return ed25519_from_seed(seed.view());
}

[[nodiscard]] inline Result<Ed25519Signature> ed25519_sign(
    const FixedSecret<32>& seed, std::span<const Byte> message) noexcept {
  return ed25519_sign(seed.view(), message);
}

[[nodiscard]] inline Result<Ed25519Signature> ed25519_sign(
    const FixedSecret<32>& seed, std::span<const std::byte> message) noexcept {
  return ed25519_sign(seed.view(), as_bytes(message));
}

[[nodiscard]] inline Result<Ed25519Signature> ed25519_sign(
    const FixedSecret<32>& seed, std::string_view message) noexcept {
  return ed25519_sign(seed.view(), as_bytes(message));
}

[[nodiscard]] inline Result<Ed25519Signature> ed25519_sign(
    std::span<const Byte, 32> seed, std::span<const std::byte> message) noexcept {
  return ed25519_sign(seed, as_bytes(message));
}

[[nodiscard]] inline Result<Ed25519Signature> ed25519_sign(
    std::span<const Byte, 32> seed, std::string_view message) noexcept {
  return ed25519_sign(seed, as_bytes(message));
}

[[nodiscard]] inline bool ed25519_verify(
    std::span<const Byte, 32> public_key, std::span<const std::byte> message,
    std::span<const Byte, 64> signature) noexcept {
  return ed25519_verify(public_key, as_bytes(message), signature);
}

[[nodiscard]] inline bool ed25519_verify(
    std::span<const Byte, 32> public_key, std::string_view message,
    std::span<const Byte, 64> signature) noexcept {
  return ed25519_verify(public_key, as_bytes(message), signature);
}

}  // namespace harnessfs::platform::crypto
