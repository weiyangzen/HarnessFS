#include "normalizer.hpp"

#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

void put16(std::vector<std::uint8_t>& out, std::size_t at, std::uint16_t value) {
  out[at] = value & 0xffU;
  out[at + 1] = value >> 8U;
}

void put32(std::vector<std::uint8_t>& out, std::size_t at, std::uint32_t value) {
  for (std::size_t index = 0; index < 4; ++index) {
    out[at + index] = (value >> (index * 8U)) & 0xffU;
  }
}

void put64(std::vector<std::uint8_t>& out, std::size_t at, std::uint64_t value) {
  for (std::size_t index = 0; index < 8; ++index) {
    out[at + index] = (value >> (index * 8U)) & 0xffU;
  }
}

std::vector<std::uint8_t> elf(std::uint8_t comment, std::uint8_t payload) {
  constexpr std::size_t shoff = 128;
  constexpr std::size_t names = 320;
  constexpr std::size_t comment_offset = 360;
  constexpr std::size_t payload_offset = 368;
  std::vector<std::uint8_t> out(376);
  out[0] = 0x7f;
  out[1] = 'E';
  out[2] = 'L';
  out[3] = 'F';
  out[4] = 2;
  out[5] = 1;
  out[6] = 1;
  put64(out, 40, shoff);
  put16(out, 52, 64);
  put16(out, 58, 64);
  put16(out, 60, 3);
  put16(out, 62, 1);
  const std::string strings("\0.shstrtab\0.comment\0.payload\0", 31);
  std::copy(strings.begin(), strings.end(), out.begin() + names);
  put32(out, shoff + 64, 1);
  put64(out, shoff + 64 + 24, names);
  put64(out, shoff + 64 + 32, strings.size());
  put32(out, shoff + 128, 11);
  put64(out, shoff + 128 + 24, comment_offset);
  put64(out, shoff + 128 + 32, 4);
  std::fill(out.begin() + comment_offset, out.begin() + comment_offset + 4,
            comment);
  out[payload_offset] = payload;
  return out;
}

bool throws(std::span<const std::uint8_t> image) {
  try {
    (void)harnessfs::release::normalize_image(image);
  } catch (const std::exception&) {
    return true;
  }
  return false;
}

}  // namespace

int main() {
  const auto first = harnessfs::release::normalize_image(elf(0x41, 0x7a));
  const auto second = harnessfs::release::normalize_image(elf(0x99, 0x7a));
  const auto changed = harnessfs::release::normalize_image(elf(0x41, 0x7b));
  if (first.bytes != second.bytes || first.bytes == changed.bytes ||
      first.cleared_sections != std::vector<std::string>{".comment"}) {
    std::cerr << "normalization contract failed\n";
    return 1;
  }
  auto malformed = elf(0x41, 0x7a);
  put64(malformed, 40, 9999);
  if (!throws(malformed)) {
    std::cerr << "malformed ELF was accepted\n";
    return 1;
  }
  const std::array<std::uint8_t, 3> ordinary{1, 2, 3};
  if (harnessfs::release::normalize_image(ordinary).bytes !=
      std::vector<std::uint8_t>(ordinary.begin(), ordinary.end())) {
    std::cerr << "ordinary bytes changed\n";
    return 1;
  }
  return 0;
}
