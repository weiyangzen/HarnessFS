#pragma once

#include "harnessfs/platform/crypto/types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace harnessfs::platform::crypto {

[[nodiscard]] std::uint32_t crc32c(std::span<const Byte> data) noexcept;

[[nodiscard]] std::uint32_t crc32c_extend(
    std::uint32_t initial_crc, std::span<const Byte> data) noexcept;

[[nodiscard]] std::uint32_t crc32c_combine(std::uint32_t crc1,
                                           std::uint32_t crc2,
                                           std::size_t len2) noexcept;

[[nodiscard]] const char* crc32c_backend_name() noexcept;

[[nodiscard]] inline std::uint32_t crc32c(
    std::span<const std::byte> data) noexcept {
  return crc32c(as_bytes(data));
}

[[nodiscard]] inline std::uint32_t crc32c(std::string_view text) noexcept {
  return crc32c(as_bytes(text));
}

[[nodiscard]] inline std::uint32_t crc32c_extend(
    std::uint32_t initial_crc, std::span<const std::byte> data) noexcept {
  return crc32c_extend(initial_crc, as_bytes(data));
}

[[nodiscard]] inline std::uint32_t crc32c_extend(
    std::uint32_t initial_crc, std::string_view text) noexcept {
  return crc32c_extend(initial_crc, as_bytes(text));
}

class Crc32cHasher {
 public:
  explicit Crc32cHasher(std::uint32_t seed = 0) noexcept : crc_(seed) {}

  void update(std::span<const Byte> data) noexcept {
    crc_ = crc32c_extend(crc_, data);
  }
  void update(std::span<const std::byte> data) noexcept {
    crc_ = crc32c_extend(crc_, as_bytes(data));
  }
  void update(std::string_view text) noexcept {
    crc_ = crc32c_extend(crc_, as_bytes(text));
  }

  [[nodiscard]] std::uint32_t finalize() const noexcept { return crc_; }
  void reset(std::uint32_t seed = 0) noexcept { crc_ = seed; }

 private:
  std::uint32_t crc_{0};
};

}  // namespace harnessfs::platform::crypto
