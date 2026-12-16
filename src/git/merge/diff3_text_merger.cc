#include <harnessfs/git/merge/diff3_text_merger.hpp>

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::git::merge {
namespace {

[[nodiscard]] bool is_valid_utf8_no_nul(std::span<const Byte> data) noexcept {
  std::size_t i = 0;
  const std::size_t n = data.size();
  while (i < n) {
    const Byte b0 = data[i];
    if (b0 == 0x00U) return false;
    if (b0 <= 0x7FU) {
      ++i;
      continue;
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
      if (i + 1U >= n || (data[i + 1U] & 0xC0U) != 0x80U) return false;
      i += 2U;
      continue;
    }
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
      if (i + 2U >= n) return false;
      const Byte b1 = data[i + 1U];
      const Byte b2 = data[i + 2U];
      if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) return false;
      if (b0 == 0xE0U && b1 < 0xA0U) return false;
      if (b0 == 0xEDU && b1 >= 0xA0U) return false;
      i += 3U;
      continue;
    }
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
      if (i + 3U >= n) return false;
      const Byte b1 = data[i + 1U];
      const Byte b2 = data[i + 2U];
      const Byte b3 = data[i + 3U];
      if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U ||
          (b3 & 0xC0U) != 0x80U) {
        return false;
      }
      if (b0 == 0xF0U && b1 < 0x90U) return false;
      if (b0 == 0xF4U && b1 >= 0x90U) return false;
      i += 4U;
      continue;
    }
    return false;
  }
  return true;
}

[[nodiscard]] std::vector<std::span<const Byte>> split_lines_exact(
    std::span<const Byte> bytes) {
  std::vector<std::span<const Byte>> out;
  if (bytes.empty()) return out;
  std::size_t start = 0;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    if (bytes[i] == static_cast<Byte>('\n')) {
      out.push_back(bytes.subspan(start, i - start + 1U));
      start = i + 1U;
    }
  }
  if (start < bytes.size()) {
    out.push_back(bytes.subspan(start));
  }
  return out;
}

struct EditHunk {
  std::size_t b0{0};
  std::size_t b1{0};
  std::size_t s0{0};
  std::size_t s1{0};
};

// Pinned Eugene Myers 1986 forward SES with deterministic delete-before-insert
// tie-breaking across all architectures (x86_64 / arm64).
[[nodiscard]] std::vector<EditHunk> compute_myers_hunks(
    std::span<const std::uint32_t> base_ids,
    std::span<const std::uint32_t> side_ids) {
  const std::size_t N = base_ids.size();
  const std::size_t M = side_ids.size();
  if (N == 0U && M == 0U) return {};
  if (N == 0U) return {{0U, 0U, 0U, M}};
  if (M == 0U) return {{0U, N, 0U, 0U}};

  std::size_t prefix = 0U;
  while (prefix < N && prefix < M && base_ids[prefix] == side_ids[prefix]) {
    ++prefix;
  }
  std::size_t suffix = 0U;
  while (prefix + suffix < N && prefix + suffix < M &&
         base_ids[N - 1U - suffix] == side_ids[M - 1U - suffix]) {
    ++suffix;
  }

  const std::size_t n = N - prefix - suffix;
  const std::size_t m = M - prefix - suffix;
  if (n == 0U && m == 0U) return {};
  if (n == 0U) return {{prefix, prefix, prefix, prefix + m}};
  if (m == 0U) return {{prefix, prefix + n, prefix, prefix}};

  const auto A = base_ids.subspan(prefix, n);
  const auto B = side_ids.subspan(prefix, m);
  const int ni = static_cast<int>(n);
  const int mi = static_cast<int>(m);
  const int max_d = ni + mi;
  const int off = max_d;

  std::vector<int> v(static_cast<std::size_t>(2 * max_d + 1), 0);
  std::vector<std::vector<int>> trace;
  trace.reserve(static_cast<std::size_t>(max_d + 1));

  int found_d = max_d;
  bool done = false;
  for (int d = 0; d <= max_d && !done; ++d) {
    trace.push_back(v);
    for (int k = -d; k <= d; k += 2) {
      int x = 0;
      if (k == -d ||
          (k != d && v[static_cast<std::size_t>(off + k - 1)] <
                         v[static_cast<std::size_t>(off + k + 1)])) {
        x = v[static_cast<std::size_t>(off + k + 1)];
      } else {
        x = v[static_cast<std::size_t>(off + k - 1)] + 1;
      }
      int y = x - k;
      while (x < ni && y < mi &&
             A[static_cast<std::size_t>(x)] == B[static_cast<std::size_t>(y)]) {
        ++x;
        ++y;
      }
      v[static_cast<std::size_t>(off + k)] = x;
      if (x >= ni && y >= mi) {
        found_d = d;
        done = true;
        break;
      }
    }
  }

  std::vector<std::pair<std::size_t, std::size_t>> interior_matches;
  int x = ni;
  int y = mi;
  for (int d = found_d; d > 0; --d) {
    const auto& vp = trace[static_cast<std::size_t>(d)];
    const int k = x - y;
    int prev_k = 0;
    if (k == -d ||
        (k != d && vp[static_cast<std::size_t>(off + k - 1)] <
                       vp[static_cast<std::size_t>(off + k + 1)])) {
      prev_k = k + 1;
    } else {
      prev_k = k - 1;
    }
    const int prev_x = vp[static_cast<std::size_t>(off + prev_k)];
    const int prev_y = prev_x - prev_k;
    while (x > prev_x && y > prev_y) {
      --x;
      --y;
      interior_matches.emplace_back(prefix + static_cast<std::size_t>(x),
                                    prefix + static_cast<std::size_t>(y));
    }
    x = prev_x;
    y = prev_y;
  }
  while (x > 0 && y > 0) {
    --x;
    --y;
    interior_matches.emplace_back(prefix + static_cast<std::size_t>(x),
                                  prefix + static_cast<std::size_t>(y));
  }
  std::reverse(interior_matches.begin(), interior_matches.end());

  std::vector<EditHunk> hunks;
  std::size_t prev_b = prefix;
  std::size_t prev_s = prefix;
  for (const auto& [mb, ms] : interior_matches) {
    if (mb > prev_b || ms > prev_s) {
      hunks.push_back({prev_b, mb, prev_s, ms});
    }
    prev_b = mb + 1U;
    prev_s = ms + 1U;
  }
  if (prefix + n > prev_b || prefix + m > prev_s) {
    hunks.push_back({prev_b, prefix + n, prev_s, prefix + m});
  }
  return hunks;
}

[[nodiscard]] Bytes concat_lines(
    std::span<const std::span<const Byte>> lines, std::size_t begin,
    std::size_t end) {
  std::size_t total = 0U;
  for (std::size_t i = begin; i < end; ++i) total += lines[i].size();
  Bytes out;
  out.reserve(total);
  for (std::size_t i = begin; i < end; ++i) {
    out.insert(out.end(), lines[i].begin(), lines[i].end());
  }
  return out;
}

void append_bytes(Bytes& dst, std::span<const Byte> src) {
  dst.insert(dst.end(), src.begin(), src.end());
}

void append_sv(Bytes& dst, std::string_view sv) {
  dst.insert(dst.end(), reinterpret_cast<const Byte*>(sv.data()),
             reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

void ensure_trailing_lf_before_marker(Bytes& dst,
                                      std::span<const Byte> hunk_bytes) {
  if (!hunk_bytes.empty() && hunk_bytes.back() != static_cast<Byte>('\n')) {
    dst.push_back(static_cast<Byte>('\n'));
  }
}

}  // namespace

bool is_eligible_diff3_text_blob(std::span<const Byte> blob_bytes,
                                 std::size_t max_bytes) noexcept {
  if (blob_bytes.size() > max_bytes) return false;
  return is_valid_utf8_no_nul(blob_bytes);
}

Diff3TextMergeOutput diff3_merge_text_v21(std::span<const Byte> base_bytes,
                                          std::span<const Byte> left_bytes,
                                          std::span<const Byte> right_bytes,
                                          std::string_view left_label,
                                          std::string_view base_label,
                                          std::string_view right_label) {
  Diff3TextMergeOutput out;
  if (std::equal(left_bytes.begin(), left_bytes.end(), right_bytes.begin(),
                 right_bytes.end())) {
    out.merged_bytes.assign(left_bytes.begin(), left_bytes.end());
    return out;
  }
  if (std::equal(left_bytes.begin(), left_bytes.end(), base_bytes.begin(),
                 base_bytes.end())) {
    out.merged_bytes.assign(right_bytes.begin(), right_bytes.end());
    return out;
  }
  if (std::equal(right_bytes.begin(), right_bytes.end(), base_bytes.begin(),
                 base_bytes.end())) {
    out.merged_bytes.assign(left_bytes.begin(), left_bytes.end());
    return out;
  }

  const auto b_lines = split_lines_exact(base_bytes);
  const auto l_lines = split_lines_exact(left_bytes);
  const auto r_lines = split_lines_exact(right_bytes);

  std::map<std::string_view, std::uint32_t> dict;
  auto intern_all = [&](std::span<const std::span<const Byte>> lines) {
    std::vector<std::uint32_t> ids;
    ids.reserve(lines.size());
    for (const auto sp : lines) {
      const std::string_view sv(reinterpret_cast<const char*>(sp.data()),
                                sp.size());
      auto [it, inserted] =
          dict.emplace(sv, static_cast<std::uint32_t>(dict.size() + 1U));
      (void)inserted;
      ids.push_back(it->second);
    }
    return ids;
  };

  const auto b_ids = intern_all(b_lines);
  const auto l_ids = intern_all(l_lines);
  const auto r_ids = intern_all(r_lines);

  const auto l_hunks = compute_myers_hunks(b_ids, l_ids);
  const auto r_hunks = compute_myers_hunks(b_ids, r_ids);

  std::size_t base_pos = 0U;
  std::size_t il = 0U;
  std::size_t ir = 0U;
  std::ptrdiff_t l_off = 0;
  std::ptrdiff_t r_off = 0;

  while (il < l_hunks.size() || ir < r_hunks.size()) {
    const std::size_t next_l =
        il < l_hunks.size() ? l_hunks[il].b0 : b_lines.size();
    const std::size_t next_r =
        ir < r_hunks.size() ? r_hunks[ir].b0 : b_lines.size();
    const std::size_t reg_b0 = std::min(next_l, next_r);

    for (std::size_t b = base_pos; b < reg_b0; ++b) {
      append_bytes(out.merged_bytes, b_lines[b]);
    }
    base_pos = reg_b0;

    std::size_t reg_b1 = reg_b0;
    const std::size_t il_start = il;
    const std::size_t ir_start = ir;

    if (il < l_hunks.size() && l_hunks[il].b0 == reg_b0) {
      reg_b1 = std::max(reg_b1, l_hunks[il].b1);
      ++il;
    }
    if (ir < r_hunks.size() && r_hunks[ir].b0 == reg_b0) {
      reg_b1 = std::max(reg_b1, r_hunks[ir].b1);
      ++ir;
    }

    bool grew = true;
    while (grew) {
      grew = false;
      while (il < l_hunks.size() &&
             (l_hunks[il].b0 < reg_b1 ||
              (l_hunks[il].b0 == reg_b1 &&
               (l_hunks[il].b0 == l_hunks[il].b1 || reg_b0 == reg_b1)))) {
        reg_b1 = std::max(reg_b1, l_hunks[il].b1);
        ++il;
        grew = true;
      }
      while (ir < r_hunks.size() &&
             (r_hunks[ir].b0 < reg_b1 ||
              (r_hunks[ir].b0 == reg_b1 &&
               (r_hunks[ir].b0 == r_hunks[ir].b1 || reg_b0 == reg_b1)))) {
        reg_b1 = std::max(reg_b1, r_hunks[ir].b1);
        ++ir;
        grew = true;
      }
    }

    const std::size_t reg_l0 = static_cast<std::size_t>(
        static_cast<std::ptrdiff_t>(reg_b0) + l_off);
    for (std::size_t k = il_start; k < il; ++k) {
      l_off = static_cast<std::ptrdiff_t>(l_hunks[k].s1) -
              static_cast<std::ptrdiff_t>(l_hunks[k].b1);
    }
    const std::size_t reg_l1 = static_cast<std::size_t>(
        static_cast<std::ptrdiff_t>(reg_b1) + l_off);

    const std::size_t reg_r0 = static_cast<std::size_t>(
        static_cast<std::ptrdiff_t>(reg_b0) + r_off);
    for (std::size_t k = ir_start; k < ir; ++k) {
      r_off = static_cast<std::ptrdiff_t>(r_hunks[k].s1) -
              static_cast<std::ptrdiff_t>(r_hunks[k].b1);
    }
    const std::size_t reg_r1 = static_cast<std::size_t>(
        static_cast<std::ptrdiff_t>(reg_b1) + r_off);

    const bool l_changed = (il > il_start);
    const bool r_changed = (ir > ir_start);

    if (!l_changed) {
      for (std::size_t s = reg_r0; s < reg_r1; ++s) {
        append_bytes(out.merged_bytes, r_lines[s]);
      }
    } else if (!r_changed) {
      for (std::size_t s = reg_l0; s < reg_l1; ++s) {
        append_bytes(out.merged_bytes, l_lines[s]);
      }
    } else {
      const bool identical_ids =
          (reg_l1 - reg_l0 == reg_r1 - reg_r0) &&
          std::equal(l_ids.begin() + static_cast<std::ptrdiff_t>(reg_l0),
                     l_ids.begin() + static_cast<std::ptrdiff_t>(reg_l1),
                     r_ids.begin() + static_cast<std::ptrdiff_t>(reg_r0));
      if (identical_ids) {
        for (std::size_t s = reg_l0; s < reg_l1; ++s) {
          append_bytes(out.merged_bytes, l_lines[s]);
        }
      } else {
        out.has_conflicts = true;
        Diff3ConflictHunk ch;
        ch.base_start_line = static_cast<std::uint32_t>(reg_b0 + 1U);
        ch.base_line_count = static_cast<std::uint32_t>(reg_b1 - reg_b0);
        ch.left_start_line = static_cast<std::uint32_t>(reg_l0 + 1U);
        ch.left_line_count = static_cast<std::uint32_t>(reg_l1 - reg_l0);
        ch.right_start_line = static_cast<std::uint32_t>(reg_r0 + 1U);
        ch.right_line_count = static_cast<std::uint32_t>(reg_r1 - reg_r0);
        ch.base_bytes = concat_lines(b_lines, reg_b0, reg_b1);
        ch.left_bytes = concat_lines(l_lines, reg_l0, reg_l1);
        ch.right_bytes = concat_lines(r_lines, reg_r0, reg_r1);

        append_sv(out.merged_bytes, "<<<<<<< ");
        append_sv(out.merged_bytes, left_label);
        append_sv(out.merged_bytes, "\n");
        append_bytes(out.merged_bytes, ch.left_bytes);
        ensure_trailing_lf_before_marker(out.merged_bytes, ch.left_bytes);

        append_sv(out.merged_bytes, "||||||| ");
        append_sv(out.merged_bytes, base_label);
        append_sv(out.merged_bytes, "\n");
        append_bytes(out.merged_bytes, ch.base_bytes);
        ensure_trailing_lf_before_marker(out.merged_bytes, ch.base_bytes);

        append_sv(out.merged_bytes, "=======\n");
        append_bytes(out.merged_bytes, ch.right_bytes);
        ensure_trailing_lf_before_marker(out.merged_bytes, ch.right_bytes);

        append_sv(out.merged_bytes, ">>>>>>> ");
        append_sv(out.merged_bytes, right_label);
        append_sv(out.merged_bytes, "\n");

        out.conflict_hunks.push_back(std::move(ch));
      }
    }

    base_pos = reg_b1;
  }

  for (std::size_t b = base_pos; b < b_lines.size(); ++b) {
    append_bytes(out.merged_bytes, b_lines[b]);
  }
  return out;
}

}  // namespace harnessfs::git::merge
