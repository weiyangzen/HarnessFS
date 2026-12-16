#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::merge {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = format::Digest256;

inline constexpr std::size_t kDefaultMaxDiff3TextBlobBytes = 8U * 1024U * 1024U;

struct Diff3ConflictHunk {
  std::uint32_t base_start_line{1};
  std::uint32_t base_line_count{0};
  std::uint32_t left_start_line{1};
  std::uint32_t left_line_count{0};
  std::uint32_t right_start_line{1};
  std::uint32_t right_line_count{0};
  Bytes base_bytes{};
  Bytes left_bytes{};
  Bytes right_bytes{};

  friend bool operator==(const Diff3ConflictHunk&,
                         const Diff3ConflictHunk&) = default;
};

struct Diff3TextMergeOutput {
  bool has_conflicts{false};
  Bytes merged_bytes{};
  std::vector<Diff3ConflictHunk> conflict_hunks{};

  friend bool operator==(const Diff3TextMergeOutput&,
                         const Diff3TextMergeOutput&) = default;
};

// Strictly classifies whether logical bytes are eligible for deterministic
// line-based diff3 merging (valid UTF-8/ASCII, zero NUL bytes, <= size cap).
[[nodiscard]] bool is_eligible_diff3_text_blob(
    std::span<const Byte> blob_bytes,
    std::size_t max_bytes = kDefaultMaxDiff3TextBlobBytes) noexcept;

// Pinned cross-architecture (x86_64 / arm64) deterministic Myers + diff3
// 3-way text merger. Zero repository .gitattributes merge drivers are ever run.
[[nodiscard]] Diff3TextMergeOutput diff3_merge_text_v21(
    std::span<const Byte> base_bytes, std::span<const Byte> left_bytes,
    std::span<const Byte> right_bytes, std::string_view left_label = "ours",
    std::string_view base_label = "base",
    std::string_view right_label = "theirs");

}  // namespace harnessfs::git::merge
