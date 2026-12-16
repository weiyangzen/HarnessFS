#include <harnessfs/git/review/review_anchor.hpp>

#include <algorithm>
#include <array>
#include <utility>

namespace harnessfs::git::review {
namespace {

inline constexpr std::array<Byte, 4> kAnchorMagic{'H', 'F', 'R', 'A'};
inline constexpr std::uint32_t kMaxAnchorContextRadius = 32U;
inline constexpr std::string_view kAnchorTargetDomain =
    format::w6::domain_tag("HFS-REVIEW-TGT-v2.1");
inline constexpr std::string_view kAnchorContextDomain =
    format::w6::domain_tag("HFS-REVIEW-CTX-v2.1");

[[nodiscard]] std::vector<std::span<const Byte>> split_logical_lines(
    std::span<const Byte> blob_bytes) {
  std::vector<std::span<const Byte>> lines;
  if (blob_bytes.empty()) return lines;
  std::size_t line_start = 0;
  for (std::size_t i = 0; i < blob_bytes.size(); ++i) {
    if (blob_bytes[i] == static_cast<Byte>('\n')) {
      lines.push_back(blob_bytes.subspan(line_start, i - line_start + 1U));
      line_start = i + 1U;
    }
  }
  if (line_start < blob_bytes.size()) {
    lines.push_back(blob_bytes.subspan(line_start));
  }
  return lines;
}

[[nodiscard]] Digest256 compute_target_window_digest(
    std::span<const std::span<const Byte>> lines, std::uint32_t start_1based,
    std::uint32_t end_1based) {
  platform::crypto::Blake3Hasher h;
  h.update(kAnchorTargetDomain);
  const std::uint32_t count = end_1based - start_1based + 1U;
  h.update_le32(count);
  for (std::uint32_t ln = start_1based; ln <= end_1based; ++ln) {
    const auto slice = lines[ln - 1U];
    h.update_le32(static_cast<std::uint32_t>(slice.size()));
    h.update(slice);
  }
  return h.finalize();
}

[[nodiscard]] Digest256 compute_context_window_digest(
    std::span<const std::span<const Byte>> lines, std::uint32_t start_1based,
    std::uint32_t end_1based, std::uint32_t pre_count,
    std::uint32_t post_count) {
  platform::crypto::Blake3Hasher h;
  h.update(kAnchorContextDomain);
  h.update_le32(pre_count);
  for (std::uint32_t ln = start_1based - pre_count; ln < start_1based; ++ln) {
    const auto slice = lines[ln - 1U];
    h.update_le32(static_cast<std::uint32_t>(slice.size()));
    h.update(slice);
  }
  const std::uint32_t target_count = end_1based - start_1based + 1U;
  h.update_le32(target_count);
  for (std::uint32_t ln = start_1based; ln <= end_1based; ++ln) {
    const auto slice = lines[ln - 1U];
    h.update_le32(static_cast<std::uint32_t>(slice.size()));
    h.update(slice);
  }
  h.update_le32(post_count);
  for (std::uint32_t ln = end_1based + 1U; ln <= end_1based + post_count;
       ++ln) {
    const auto slice = lines[ln - 1U];
    h.update_le32(static_cast<std::uint32_t>(slice.size()));
    h.update(slice);
  }
  return h.finalize();
}

[[nodiscard]] bool is_valid_anchor_status(ReviewAnchorStatus s) noexcept {
  const auto v = static_cast<std::uint8_t>(s);
  return v >= 1U && v <= 5U;
}

[[nodiscard]] bool validate_anchor_fields(const ReviewAnchorV2& a) noexcept {
  if (format::detail::all_zero(a.repository_id) ||
      format::detail::all_zero(a.mr_id) ||
      format::detail::all_zero(a.comment_event_id) ||
      format::detail::all_zero(a.base_commit) ||
      format::detail::all_zero(a.start_commit) ||
      format::detail::all_zero(a.head_commit) ||
      !format::w6::is_valid_hfcm_scope_path(a.old_path) ||
      !format::w6::is_valid_hfcm_scope_path(a.new_path) || a.start_line == 0U ||
      a.end_line < a.start_line ||
      (a.old_blob_cid.has_value() &&
       format::detail::all_zero(*a.old_blob_cid)) ||
      format::detail::all_zero(a.new_blob_cid) ||
      a.context_radius > kMaxAnchorContextRadius ||
      format::detail::all_zero(a.target_lines_digest) ||
      format::detail::all_zero(a.context_digest) ||
      !is_valid_anchor_status(a.status)) {
    return false;
  }
  return true;
}

}  // namespace

ReviewResult<ReviewAnchorV2> create_review_anchor_v2(
    const Uuid& repository_id, const Uuid& mr_id,
    const Digest256& comment_event_id, const Digest256& base_commit,
    const Digest256& start_commit, const Digest256& head_commit,
    std::span<const Byte> old_path, std::span<const Byte> new_path,
    std::uint32_t start_line_1based, std::uint32_t end_line_1based,
    std::optional<Digest256> old_blob_cid, const Digest256& new_blob_cid,
    std::span<const Byte> new_blob_bytes, std::uint32_t context_radius) {
  if (context_radius > kMaxAnchorContextRadius || start_line_1based == 0U ||
      end_line_1based < start_line_1based) {
    return ReviewResult<ReviewAnchorV2>::failure(
        ReviewErrc::invalid_argument, "invalid line range or context_radius");
  }
  const auto lines = split_logical_lines(new_blob_bytes);
  if (end_line_1based > lines.size()) {
    return ReviewResult<ReviewAnchorV2>::failure(
        ReviewErrc::invalid_argument, "anchor end_line exceeds blob line count");
  }

  const std::uint32_t total_lines = static_cast<std::uint32_t>(lines.size());
  const std::uint32_t pre_cnt =
      std::min<std::uint32_t>(context_radius, start_line_1based - 1U);
  const std::uint32_t post_cnt =
      std::min<std::uint32_t>(context_radius, total_lines - end_line_1based);

  ReviewAnchorV2 out;
  out.repository_id = repository_id;
  out.mr_id = mr_id;
  out.comment_event_id = comment_event_id;
  out.base_commit = base_commit;
  out.start_commit = start_commit;
  out.head_commit = head_commit;
  out.old_path.assign(old_path.begin(), old_path.end());
  out.new_path.assign(new_path.begin(), new_path.end());
  out.start_line = start_line_1based;
  out.end_line = end_line_1based;
  out.old_blob_cid = old_blob_cid;
  out.new_blob_cid = new_blob_cid;
  out.context_radius = context_radius;
  out.target_lines_digest =
      compute_target_window_digest(lines, start_line_1based, end_line_1based);
  out.context_digest = compute_context_window_digest(
      lines, start_line_1based, end_line_1based, pre_cnt, post_cnt);
  out.status = ReviewAnchorStatus::active;

  if (!validate_anchor_fields(out)) {
    return ReviewResult<ReviewAnchorV2>::failure(
        ReviewErrc::invalid_argument, "invalid ReviewAnchorV2 fields");
  }
  return ReviewResult<ReviewAnchorV2>::success(std::move(out));
}

ReviewResult<Bytes> encode_review_anchor_v2(const ReviewAnchorV2& anchor) {
  if (!validate_anchor_fields(anchor)) {
    return ReviewResult<Bytes>::failure(ReviewErrc::invalid_argument,
                                        "invalid ReviewAnchorV2");
  }
  format::Writer w(300U + anchor.old_path.size() + anchor.new_path.size());
  w.fixed(anchor.repository_id);
  w.fixed(anchor.mr_id);
  w.fixed(anchor.comment_event_id);
  w.fixed(anchor.base_commit);
  w.fixed(anchor.start_commit);
  w.fixed(anchor.head_commit);
  w.var16(anchor.old_path);
  w.var16(anchor.new_path);
  w.u32(anchor.start_line);
  w.u32(anchor.end_line);
  w.opt_d32(anchor.old_blob_cid);
  w.fixed(anchor.new_blob_cid);
  w.u32(anchor.context_radius);
  w.fixed(anchor.target_lines_digest);
  w.fixed(anchor.context_digest);
  w.u8(static_cast<Byte>(anchor.status));
  return ReviewResult<Bytes>::success(format::detail::encode_frame(
      kAnchorMagic, format::w6::kForgeV21Version, w.bytes()));
}

ReviewResult<ReviewAnchorV2> decode_review_anchor_v2(
    std::span<const Byte> bytes) {
  auto frame = format::detail::decode_frame(bytes, kAnchorMagic, {2, 1, 1},
                                            32U * 1024U);
  if (!frame) {
    return ReviewResult<ReviewAnchorV2>::failure(
        ReviewErrc::format_invalid, "bad HFRA frame", frame.error());
  }
  format::detail::Reader r(frame.value().payload);
  ReviewAnchorV2 a;
  bool noncanon = false;
  Byte st = 0;
  if (!r.fixed(a.repository_id) || !r.fixed(a.mr_id) ||
      !r.fixed(a.comment_event_id) || !r.fixed(a.base_commit) ||
      !r.fixed(a.start_commit) || !r.fixed(a.head_commit) ||
      !r.var16(a.old_path, format::w6::kMaxHfcmScopePathBytes) ||
      !r.var16(a.new_path, format::w6::kMaxHfcmScopePathBytes) ||
      !r.u32(a.start_line) || !r.u32(a.end_line) ||
      !r.opt_d32(a.old_blob_cid, noncanon) || !r.fixed(a.new_blob_cid) ||
      !r.u32(a.context_radius) || !r.fixed(a.target_lines_digest) ||
      !r.fixed(a.context_digest) || !r.u8(st) || r.remaining() != 0U) {
    return ReviewResult<ReviewAnchorV2>::failure(
        ReviewErrc::format_invalid, "malformed ReviewAnchorV2 payload");
  }
  a.status = static_cast<ReviewAnchorStatus>(st);
  if (!validate_anchor_fields(a)) {
    return ReviewResult<ReviewAnchorV2>::failure(
        ReviewErrc::format_invalid, "invalid ReviewAnchorV2 field values");
  }
  return ReviewResult<ReviewAnchorV2>::success(std::move(a));
}

ReviewResult<ReviewAnchorV2> relocate_review_anchor_on_rebase(
    const ReviewAnchorV2& anchor, const Digest256& post_rebase_base_commit,
    const Digest256& post_rebase_head_commit,
    const Digest256& post_rebase_head_tree_id,
    const tree::HfdtTreeStore& tree_store,
    const LogicalBlobBytesReader& read_blob,
    const std::map<Bytes, Bytes>& explicit_rename_map) {
  if (!validate_anchor_fields(anchor) ||
      format::detail::all_zero(post_rebase_base_commit) ||
      format::detail::all_zero(post_rebase_head_commit) ||
      format::detail::all_zero(post_rebase_head_tree_id) || !read_blob) {
    return ReviewResult<ReviewAnchorV2>::failure(
        ReviewErrc::invalid_argument, "invalid rebase relocation inputs");
  }
  if (anchor.is_outdated()) {
    return ReviewResult<ReviewAnchorV2>::success(anchor);
  }

  ReviewAnchorV2 next = anchor;
  next.base_commit = post_rebase_base_commit;
  next.head_commit = post_rebase_head_commit;

  bool path_renamed = false;
  if (const auto r_it = explicit_rename_map.find(anchor.new_path);
      r_it != explicit_rename_map.end()) {
    if (!format::w6::is_valid_hfcm_scope_path(r_it->second)) {
      return ReviewResult<ReviewAnchorV2>::failure(
          ReviewErrc::invalid_argument, "invalid target path in rename map");
    }
    if (r_it->second != next.new_path) {
      next.new_path = r_it->second;
      path_renamed = true;
    }
  }

  const auto entry_res =
      tree_store.lookup_path(post_rebase_head_tree_id, next.new_path);
  if (!entry_res || !entry_res.value().has_value() ||
      entry_res.value()->entry_kind != format::w6::HfdtEntryKind::file) {
    next.status = ReviewAnchorStatus::outdated_path_missing;
    return ReviewResult<ReviewAnchorV2>::success(std::move(next));
  }
  const Digest256 candidate_blob_cid = entry_res.value()->target_digest;

  // Fast path: O(1) BlobCID equality means file content is 100% unchanged!
  if (candidate_blob_cid == anchor.new_blob_cid) {
    next.status = path_renamed ? ReviewAnchorStatus::active_relocated
                               : ReviewAnchorStatus::active;
    return ReviewResult<ReviewAnchorV2>::success(std::move(next));
  }

  auto blob_res = read_blob(candidate_blob_cid);
  if (!blob_res) {
    return ReviewResult<ReviewAnchorV2>::failure(blob_res.error().code,
                                                 blob_res.error().detail);
  }
  const auto lines = split_logical_lines(blob_res.value());
  const std::uint32_t span_len = anchor.end_line - anchor.start_line + 1U;
  if (lines.size() < span_len) {
    next.status = ReviewAnchorStatus::outdated_line_edited;
    return ReviewResult<ReviewAnchorV2>::success(std::move(next));
  }

  const std::uint32_t total_lines = static_cast<std::uint32_t>(lines.size());
  std::vector<std::uint32_t> full_context_matches;
  std::uint32_t target_only_matches = 0U;

  for (std::uint32_t cand_start = 1U;
       cand_start + span_len - 1U <= total_lines; ++cand_start) {
    const std::uint32_t cand_end = cand_start + span_len - 1U;
    if (compute_target_window_digest(lines, cand_start, cand_end) !=
        anchor.target_lines_digest) {
      continue;
    }
    ++target_only_matches;

    const std::uint32_t max_pre =
        std::min<std::uint32_t>(anchor.context_radius, cand_start - 1U);
    const std::uint32_t max_post =
        std::min<std::uint32_t>(anchor.context_radius, total_lines - cand_end);

    bool matched_here = false;
    for (std::uint32_t pre = 0U; pre <= max_pre && !matched_here; ++pre) {
      for (std::uint32_t post = 0U; post <= max_post; ++post) {
        if (compute_context_window_digest(lines, cand_start, cand_end, pre,
                                          post) == anchor.context_digest) {
          matched_here = true;
          break;
        }
      }
    }
    if (matched_here) {
      full_context_matches.push_back(cand_start);
    }
  }

  if (full_context_matches.size() == 1U) {
    const std::uint32_t relocated_start = full_context_matches.front();
    next.start_line = relocated_start;
    next.end_line = relocated_start + span_len - 1U;
    next.new_blob_cid = candidate_blob_cid;
    next.status = (relocated_start == anchor.start_line && !path_renamed)
                      ? ReviewAnchorStatus::active
                      : ReviewAnchorStatus::active_relocated;
    return ReviewResult<ReviewAnchorV2>::success(std::move(next));
  }

  if (full_context_matches.size() >= 2U || target_only_matches >= 2U) {
    // Ambiguous post-rebase hunk: mark outdated without silent relocation!
    next.status = ReviewAnchorStatus::outdated_ambiguous_match;
    return ReviewResult<ReviewAnchorV2>::success(std::move(next));
  }

  next.status = ReviewAnchorStatus::outdated_line_edited;
  return ReviewResult<ReviewAnchorV2>::success(std::move(next));
}

}  // namespace harnessfs::git::review
