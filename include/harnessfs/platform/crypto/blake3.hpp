#pragma once

#include "harnessfs/platform/crypto/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace harnessfs::platform::crypto {

inline constexpr std::size_t kBlake3KeyLen = 32;
inline constexpr std::size_t kBlake3OutLen = 32;

[[nodiscard]] Digest256 blake3_256(std::span<const Byte> data) noexcept;

[[nodiscard]] Digest256 blake3_keyed(std::span<const Byte, 32> key,
                                     std::span<const Byte> data) noexcept;

[[nodiscard]] Digest256 blake3_derive_key(
    std::string_view context, std::span<const Byte> material) noexcept;

[[nodiscard]] const char* blake3_backend_name() noexcept;

[[nodiscard]] inline Digest256 blake3_256(
    std::span<const std::byte> data) noexcept {
  return blake3_256(as_bytes(data));
}

[[nodiscard]] inline Digest256 blake3_256(std::string_view text) noexcept {
  return blake3_256(as_bytes(text));
}

[[nodiscard]] inline Digest256 blake3_keyed(
    std::span<const Byte, 32> key, std::span<const std::byte> data) noexcept {
  return blake3_keyed(key, as_bytes(data));
}

[[nodiscard]] inline Digest256 blake3_keyed(std::span<const Byte, 32> key,
                                            std::string_view text) noexcept {
  return blake3_keyed(key, as_bytes(text));
}

[[nodiscard]] inline Digest256 blake3_derive_key(
    std::string_view context, std::span<const std::byte> material) noexcept {
  return blake3_derive_key(context, as_bytes(material));
}

[[nodiscard]] inline Digest256 blake3_derive_key(
    std::string_view context, std::string_view material) noexcept {
  return blake3_derive_key(context, as_bytes(material));
}

class Blake3Hasher {
 public:
  Blake3Hasher() noexcept;
  ~Blake3Hasher();

  Blake3Hasher(const Blake3Hasher&) = default;
  Blake3Hasher& operator=(const Blake3Hasher&) = default;
  Blake3Hasher(Blake3Hasher&&) noexcept = default;
  Blake3Hasher& operator=(Blake3Hasher&&) noexcept = default;

  [[nodiscard]] static Blake3Hasher keyed(
      std::span<const Byte, 32> key) noexcept;
  [[nodiscard]] static Blake3Hasher derive_key(
      std::string_view context) noexcept;

  void update(std::span<const Byte> data) noexcept;
  void update(std::span<const std::byte> data) noexcept {
    update(as_bytes(data));
  }
  void update(std::string_view text) noexcept { update(as_bytes(text)); }

  void update_le16(std::uint16_t value) noexcept {
    const std::array<Byte, 2> buf{
        static_cast<Byte>(value & 0xffU),
        static_cast<Byte>((value >> 8U) & 0xffU),
    };
    update(buf);
  }

  void update_le32(std::uint32_t value) noexcept {
    const std::array<Byte, 4> buf{
        static_cast<Byte>(value & 0xffU),
        static_cast<Byte>((value >> 8U) & 0xffU),
        static_cast<Byte>((value >> 16U) & 0xffU),
        static_cast<Byte>((value >> 24U) & 0xffU),
    };
    update(buf);
  }

  void update_le64(std::uint64_t value) noexcept {
    const std::array<Byte, 8> buf{
        static_cast<Byte>(value & 0xffU),
        static_cast<Byte>((value >> 8U) & 0xffU),
        static_cast<Byte>((value >> 16U) & 0xffU),
        static_cast<Byte>((value >> 24U) & 0xffU),
        static_cast<Byte>((value >> 32U) & 0xffU),
        static_cast<Byte>((value >> 40U) & 0xffU),
        static_cast<Byte>((value >> 48U) & 0xffU),
        static_cast<Byte>((value >> 56U) & 0xffU),
    };
    update(buf);
  }

  [[nodiscard]] Digest256 finalize() const noexcept;
  void reset() noexcept;

 private:
  struct DeriveTag {};
  explicit Blake3Hasher(std::span<const Byte, 32> key) noexcept;
  Blake3Hasher(DeriveTag, std::string_view context) noexcept;

  alignas(64) std::byte storage_[2048]{};
};

}  // namespace harnessfs::platform::crypto
