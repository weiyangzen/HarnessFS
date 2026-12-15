#pragma once

#include "harnessfs/platform/crypto/secret_buffer.hpp"
#include "harnessfs/platform/crypto/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace harnessfs::platform::crypto {

[[nodiscard]] Status random_bytes(std::span<Byte> out) noexcept;

[[nodiscard]] inline Status random_bytes(std::span<std::byte> out) noexcept {
  return random_bytes(as_writable_bytes(out));
}

[[nodiscard]] Result<SecretBuffer> random_secret(std::size_t size) noexcept;

template <std::size_t N>
[[nodiscard]] Result<std::array<Byte, N>> random_array() noexcept {
  std::array<Byte, N> out{};
  const Status st = random_bytes(out);
  if (!st) {
    cleanse_memory(out.data(), out.size());
    return Result<std::array<Byte, N>>::failure(st.error().code,
                                                st.error().detail);
  }
  return Result<std::array<Byte, N>>::success(out);
}

[[nodiscard]] Result<std::uint64_t> random_u64() noexcept;

}  // namespace harnessfs::platform::crypto
