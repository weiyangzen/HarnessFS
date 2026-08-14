#include "normalizer.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <string_view>

namespace harnessfs::release {
namespace {

constexpr std::array<std::uint8_t, 4> kElfMagic{0x7f, 'E', 'L', 'F'};
constexpr std::size_t kElf64HeaderSize = 64;
constexpr std::size_t kSection64Size = 64;

std::uint16_t u16(std::span<const std::uint8_t> data, std::size_t offset) {
  if (offset > data.size() || data.size() - offset < 2) {
    throw std::runtime_error("truncated ELF16 field");
  }
  return static_cast<std::uint16_t>(data[offset]) |
         (static_cast<std::uint16_t>(data[offset + 1]) << 8U);
}

std::uint32_t u32(std::span<const std::uint8_t> data, std::size_t offset) {
  if (offset > data.size() || data.size() - offset < 4) {
    throw std::runtime_error("truncated ELF32 field");
  }
  std::uint32_t value = 0;
  for (std::size_t index = 0; index < 4; ++index) {
    value |= static_cast<std::uint32_t>(data[offset + index]) << (index * 8U);
  }
  return value;
}

std::uint64_t u64(std::span<const std::uint8_t> data, std::size_t offset) {
  if (offset > data.size() || data.size() - offset < 8) {
    throw std::runtime_error("truncated ELF64 field");
  }
  std::uint64_t value = 0;
  for (std::size_t index = 0; index < 8; ++index) {
    value |= static_cast<std::uint64_t>(data[offset + index]) << (index * 8U);
  }
  return value;
}

std::size_t bounded(std::uint64_t value, std::size_t length,
                    std::string_view field) {
  if (value > length) {
    throw std::runtime_error(std::string(field) + " is outside the ELF image");
  }
  return static_cast<std::size_t>(value);
}

std::string section_name(std::span<const std::uint8_t> names,
                         std::uint32_t offset) {
  if (offset >= names.size()) {
    throw std::runtime_error("ELF section-name offset is outside shstrtab");
  }
  const auto begin = names.begin() + offset;
  const auto end = std::find(begin, names.end(), std::uint8_t{0});
  if (end == names.end()) {
    throw std::runtime_error("unterminated ELF section name");
  }
  return std::string(begin, end);
}

bool is_normalized_section(std::string_view name) {
  return name == ".comment" || name == ".note.gnu.build-id" ||
         name == ".gnu_debuglink";
}

}  // namespace

NormalizedImage normalize_image(std::span<const std::uint8_t> input) {
  NormalizedImage result{std::vector<std::uint8_t>(input.begin(), input.end()), {}};
  if (input.size() < kElfMagic.size() ||
      !std::equal(kElfMagic.begin(), kElfMagic.end(), input.begin())) {
    return result;
  }
  if (input.size() < kElf64HeaderSize) {
    throw std::runtime_error("truncated ELF header");
  }
  // EI_CLASS=ELFCLASS64, EI_DATA=ELFDATA2LSB, EI_VERSION=EV_CURRENT.
  if (input[4] != 2 || input[5] != 1 || input[6] != 1) {
    throw std::runtime_error("only ELF64 little-endian version 1 is supported");
  }
  const auto header_size = u16(input, 52);
  const auto section_offset = bounded(u64(input, 40), input.size(), "e_shoff");
  const auto section_size = u16(input, 58);
  const auto section_count = u16(input, 60);
  const auto names_index = u16(input, 62);
  if (header_size != kElf64HeaderSize || section_size != kSection64Size ||
      section_count == 0 || names_index >= section_count) {
    throw std::runtime_error("unsupported or inconsistent ELF section table");
  }
  if (section_count > (input.size() - section_offset) / section_size) {
    throw std::runtime_error("ELF section table is truncated");
  }

  const auto names_header = section_offset + names_index * section_size;
  const auto names_offset = bounded(u64(input, names_header + 24), input.size(),
                                    "shstrtab offset");
  const auto names_size = bounded(u64(input, names_header + 32), input.size(),
                                  "shstrtab size");
  if (names_size > input.size() - names_offset) {
    throw std::runtime_error("ELF shstrtab is truncated");
  }
  const auto names = input.subspan(names_offset, names_size);

  for (std::size_t index = 0; index < section_count; ++index) {
    const auto header = section_offset + index * section_size;
    const auto name = section_name(names, u32(input, header));
    if (!is_normalized_section(name)) {
      continue;
    }
    const auto offset = bounded(u64(input, header + 24), input.size(),
                                "section offset");
    const auto size = bounded(u64(input, header + 32), input.size(),
                              "section size");
    if (size > input.size() - offset) {
      throw std::runtime_error("ELF metadata section is truncated");
    }
    std::fill(result.bytes.begin() + offset, result.bytes.begin() + offset + size,
              std::uint8_t{0});
    result.cleared_sections.push_back(name);
  }
  return result;
}

}  // namespace harnessfs::release
