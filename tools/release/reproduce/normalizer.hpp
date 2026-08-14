#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::release {

struct NormalizedImage {
  std::vector<std::uint8_t> bytes;
  std::vector<std::string> cleared_sections;
};

// Returns a canonical image. Ordinary files are preserved byte-for-byte. For
// ELF64 little-endian images, only explicitly non-semantic producer metadata
// is cleared; malformed ELF metadata fails closed.
NormalizedImage normalize_image(std::span<const std::uint8_t> input);

}  // namespace harnessfs::release
