#include "normalizer.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::release {
namespace {

constexpr std::array<std::uint8_t, 4> kElfMagic{0x7f, 'E', 'L', 'F'};
constexpr std::size_t kElf64HeaderSize = 64;
constexpr std::size_t kPhdr64Size = 56;
constexpr std::size_t kSection64Size = 64;
constexpr std::uint16_t kPnXnum = 0xffffU;
constexpr std::uint16_t kShnXindex = 0xffffU;
constexpr std::uint32_t kPtLoad = 1U;
constexpr std::uint32_t kShtNobits = 8U;
constexpr std::uint64_t kShfAlloc = 0x2ULL;
constexpr std::uint64_t kShfExecInstr = 0x4ULL;

struct ByteRange {
  std::size_t begin{};
  std::size_t end{};
};

std::uint16_t u16(std::span<const std::uint8_t> data, std::size_t offset) {
  if (offset > data.size() || data.size() - offset < 2) {
    throw std::runtime_error("truncated ELF16 field");
  }
  return static_cast<std::uint16_t>(data[offset]) |
         static_cast<std::uint16_t>(
             static_cast<std::uint16_t>(data[offset + 1]) << 8U);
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

ByteRange checked_range(std::uint64_t offset, std::uint64_t size,
                        std::size_t image_size, std::string_view label) {
  const auto limit = static_cast<std::uint64_t>(image_size);
  if (offset > limit || size > limit - offset) {
    throw std::runtime_error(std::string(label) + " exceeds ELF image bounds");
  }
  const auto start = static_cast<std::size_t>(offset);
  return ByteRange{start, start + static_cast<std::size_t>(size)};
}

ByteRange checked_table_range(std::uint64_t offset, std::uint64_t count,
                              std::size_t entry_size, std::size_t image_size,
                              std::string_view label) {
  if (entry_size == 0) {
    throw std::runtime_error(std::string(label) + " has zero entry size");
  }
  if (count > std::numeric_limits<std::uint64_t>::max() / entry_size) {
    throw std::runtime_error(std::string(label) + " size overflows 64 bits");
  }
  return checked_range(offset, count * static_cast<std::uint64_t>(entry_size),
                       image_size, label);
}

bool ranges_overlap(ByteRange candidate, ByteRange protected_region) noexcept {
  if (protected_region.begin >= protected_region.end) {
    return false;
  }
  if (candidate.begin == candidate.end) {
    return candidate.begin > protected_region.begin &&
           candidate.begin < protected_region.end;
  }
  return candidate.begin < protected_region.end &&
         protected_region.begin < candidate.end;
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

bool is_normalized_section(std::string_view name) noexcept {
  return name == ".comment" || name == ".note.gnu.build-id" ||
         name == ".gnu_debuglink";
}

}  // namespace

NormalizedImage normalize_image(std::span<const std::uint8_t> input) {
  NormalizedImage result{std::vector<std::uint8_t>(input.begin(), input.end()),
                         {}};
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

  const auto phoff_raw = u64(input, 32);
  const auto shoff_raw = u64(input, 40);
  const auto header_size = u16(input, 52);
  const auto phentsize = u16(input, 54);
  const auto phnum_raw = u16(input, 56);
  const auto section_size = u16(input, 58);
  const auto shnum_raw = u16(input, 60);
  const auto shstrndx_raw = u16(input, 62);

  if (header_size != kElf64HeaderSize || section_size != kSection64Size ||
      shoff_raw == 0) {
    throw std::runtime_error("unsupported or inconsistent ELF section table");
  }

  // Validate section header 0 first so extended numbering (e_shnum==0,
  // PN_XNUM, SHN_XINDEX) is decoded safely without overflow.
  const auto shdr0 =
      checked_range(shoff_raw, kSection64Size, input.size(), "ELF shdr[0]");
  const std::uint64_t section_count_u64 =
      (shnum_raw == 0) ? u64(input, shdr0.begin + 32) : shnum_raw;
  if (section_count_u64 == 0) {
    throw std::runtime_error("ELF section table is empty");
  }
  const auto shdr_table = checked_table_range(
      shoff_raw, section_count_u64, kSection64Size, input.size(), "e_shoff");
  const auto section_offset = shdr_table.begin;
  const auto section_count = static_cast<std::size_t>(section_count_u64);

  const std::uint64_t names_index_u64 =
      (shstrndx_raw == kShnXindex) ? u32(input, shdr0.begin + 40)
                                   : shstrndx_raw;
  if (names_index_u64 >= section_count_u64) {
    throw std::runtime_error("ELF shstrtab index is out of bounds");
  }
  const auto names_index = static_cast<std::size_t>(names_index_u64);

  const std::uint64_t ph_count_u64 =
      (phnum_raw == kPnXnum) ? u32(input, shdr0.begin + 44) : phnum_raw;

  std::vector<ByteRange> protected_regions;
  protected_regions.push_back(ByteRange{0, kElf64HeaderSize});
  protected_regions.push_back(shdr_table);

  if (ph_count_u64 > 0) {
    if (phentsize != kPhdr64Size) {
      throw std::runtime_error("unsupported ELF64 program header entry size");
    }
    const auto phdr_table = checked_table_range(
        phoff_raw, ph_count_u64, kPhdr64Size, input.size(), "e_phoff");
    protected_regions.push_back(phdr_table);
    const auto ph_count = static_cast<std::size_t>(ph_count_u64);
    for (std::size_t idx = 0; idx < ph_count; ++idx) {
      const auto ph = phdr_table.begin + idx * kPhdr64Size;
      const auto p_type = u32(input, ph);
      const auto p_offset = u64(input, ph + 8);
      const auto p_filesz = u64(input, ph + 32);
      const auto seg_range =
          checked_range(p_offset, p_filesz, input.size(), "program segment");
      if (p_type == kPtLoad) {
        protected_regions.push_back(seg_range);
      }
    }
  } else if (phoff_raw != 0) {
    (void)checked_range(phoff_raw, 0, input.size(), "e_phoff");
  }

  const auto names_header = section_offset + names_index * kSection64Size;
  const auto names_range = checked_range(u64(input, names_header + 24),
                                         u64(input, names_header + 32),
                                         input.size(), "ELF shstrtab");
  protected_regions.push_back(names_range);
  const auto names =
      input.subspan(names_range.begin, names_range.end - names_range.begin);

  struct ClearCandidate {
    std::string name;
    ByteRange range;
  };
  std::vector<ClearCandidate> candidates;

  for (std::size_t index = 0; index < section_count; ++index) {
    const auto header = section_offset + index * kSection64Size;
    const auto name = section_name(names, u32(input, header));
    const auto sh_type = u32(input, header + 4);
    const auto sh_flags = u64(input, header + 8);
    const auto sh_offset = u64(input, header + 24);
    const auto sh_size = u64(input, header + 32);

    if (index == 0 && sh_type == 0) {
      continue;
    }

    if (sh_type == kShtNobits) {
      (void)checked_range(sh_offset, 0, input.size(), "NOBITS section offset");
      if (is_normalized_section(name)) {
        throw std::runtime_error("ELF normalized metadata section cannot be NOBITS");
      }
      continue;
    }

    const auto sec_range =
        checked_range(sh_offset, sh_size, input.size(), "section range");
    if ((sh_flags & (kShfAlloc | kShfExecInstr)) != 0) {
      if (is_normalized_section(name)) {
        throw std::runtime_error(
            "ELF normalized metadata section cannot carry SHF_ALLOC/SHF_EXECINSTR");
      }
      protected_regions.push_back(sec_range);
      continue;
    }

    if (is_normalized_section(name)) {
      candidates.push_back(ClearCandidate{name, sec_range});
    }
  }

  for (const auto& candidate : candidates) {
    for (const auto& protected_region : protected_regions) {
      if (ranges_overlap(candidate.range, protected_region)) {
        throw std::runtime_error(
            "ELF normalized metadata section overlaps protected image region: " +
            candidate.name);
      }
    }
  }

  for (const auto& candidate : candidates) {
    std::fill(result.bytes.begin() + static_cast<std::ptrdiff_t>(candidate.range.begin),
              result.bytes.begin() + static_cast<std::ptrdiff_t>(candidate.range.end),
              std::uint8_t{0});
    result.cleared_sections.push_back(candidate.name);
  }
  return result;
}

}  // namespace harnessfs::release
