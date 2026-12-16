#include <harnessfs/git/tree/blob_cid.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <string_view>

namespace harnessfs::git::tree {
namespace {

inline constexpr std::size_t kZeroChunkBytes = 65536U;
inline constexpr std::array<Byte, kZeroChunkBytes> kCanonicalZeroChunk{};

inline constexpr std::string_view kBlobSubtreeEmptyDomain = format::w6::domain_tag("HFS-BLOB-SUBTREE-EMPTY-v2.1");
inline constexpr std::string_view kBlobSubtreeLeafDomain = format::w6::domain_tag("HFS-BLOB-SUBTREE-LEAF-v2.1");
inline constexpr std::string_view kBlobSubtreeNodeDomain = format::w6::domain_tag("HFS-BLOB-SUBTREE-NODE-v2.1");

[[nodiscard]] constexpr bool is_power_of_two_u64(std::uint64_t v) noexcept {
  return v != 0ULL && (v & (v - 1ULL)) == 0ULL;
}

[[nodiscard]] constexpr bool add_overflows_u64(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
  if (a > std::numeric_limits<std::uint64_t>::max() - b) return true;
  out = a + b;
  return false;
}

[[nodiscard]] Digest256 compute_aligned_leaf_digest(
    std::uint64_t block_index, std::span<const Byte> block_bytes) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kBlobSubtreeLeafDomain);
  h.update_le64(block_index);
  h.update_le32(static_cast<std::uint32_t>(block_bytes.size()));
  h.update(block_bytes);
  return h.finalize();
}

[[nodiscard]] Digest256 compute_subtree_merkle_root(std::span<const Digest256> leaves) {
  if (leaves.empty()) {
    platform::crypto::Blake3Hasher h;
    h.update(kBlobSubtreeEmptyDomain);
    return h.finalize();
  }
  std::vector<Digest256> level(leaves.begin(), leaves.end());
  std::uint16_t height = 1;
  while (level.size() > 1U) {
    std::vector<Digest256> next;
    next.reserve((level.size() + 1U) / 2U);
    for (std::size_t i = 0; i < level.size(); i += 2U) {
      if (i + 1U < level.size()) {
        platform::crypto::Blake3Hasher h;
        h.update(kBlobSubtreeNodeDomain);
        h.update_le16(height);
        h.update(level[i]);
        h.update(level[i + 1U]);
        next.push_back(h.finalize());
      } else {
        next.push_back(level[i]);
      }
    }
    level = std::move(next);
    ++height;
  }
  return level.front();
}

void read_logical_window(std::span<const LogicalExtentSlice> extents, std::uint64_t window_offset,
                         std::span<Byte> out_buffer) noexcept {
  std::fill(out_buffer.begin(), out_buffer.end(), static_cast<Byte>(0));
  if (out_buffer.empty() || extents.empty()) return;
  const std::uint64_t window_end = window_offset + out_buffer.size();
  auto it = std::lower_bound(extents.begin(), extents.end(), window_offset,
      [](const LogicalExtentSlice& e, std::uint64_t target_off) {
        return e.logical_offset + e.logical_length <= target_off;
      });
  for (; it != extents.end(); ++it) {
    if (it->logical_offset >= window_end) break;
    if (it->kind != LogicalExtentKind::data) continue;
    const std::uint64_t ext_end = it->logical_offset + it->logical_length;
    const std::uint64_t copy_begin = std::max(window_offset, it->logical_offset);
    const std::uint64_t copy_end = std::min(window_end, ext_end);
    if (copy_end > copy_begin) {
      const auto src_off = static_cast<std::size_t>(copy_begin - it->logical_offset);
      const auto dst_off = static_cast<std::size_t>(copy_begin - window_offset);
      const auto len = static_cast<std::size_t>(copy_end - copy_begin);
      std::memcpy(out_buffer.data() + dst_off, it->bytes.data() + src_off, len);
    }
  }
}

format::FormatError stream_manifest_block_recursive(const format::ManifestBlockV2& block,
    const ManifestBlockResolver& resolve_block, const ExtentPayloadReader& read_extent, BlobCidStreamHasher& streamer,
    std::uint8_t max_allowed_height) {
  const auto encoded = format::encode_manifest_block_v2(block);
  if (!encoded) return encoded.error();
  if (block.height > max_allowed_height) {
    return {format::FormatErrc::invalid_field, 1, block.height};
  }
  if (streamer.consumed_logical_bytes() < block.logical_begin) {
    const auto err = streamer.append_zeros(block.logical_begin -
                                           streamer.consumed_logical_bytes());
    if (err.code != format::FormatErrc::none) return err;
  } else if (streamer.consumed_logical_bytes() > block.logical_begin) {
    return {format::FormatErrc::noncanonical, 0, block.logical_begin};
  }

  if (block.kind == format::ManifestBlockKindV2::leaf) {
    for (const auto& ext : block.extents) {
      if (streamer.consumed_logical_bytes() < ext.logical_offset) {
        const auto gap_err = streamer.append_zeros(ext.logical_offset - streamer.consumed_logical_bytes());
        if (gap_err.code != format::FormatErrc::none) return gap_err;
      }
      auto payload = read_extent(ext);
      if (!payload) return payload.error();
      if (payload.value().size() != ext.logical_length) {
        return {format::FormatErrc::length_mismatch, 0, payload.value().size()};
      }
      const auto data_err = streamer.append_bytes(payload.value());
      if (data_err.code != format::FormatErrc::none) return data_err;
    }
  } else {
    for (const auto& child_ref : block.children) {
      if (child_ref.height >= block.height) {
        return {format::FormatErrc::invalid_field, 0, child_ref.height};
      }
      auto child_blk = resolve_block(child_ref.object_id);
      if (!child_blk) return child_blk.error();
      if (child_blk.value().object_id != child_ref.object_id || child_blk.value().height != child_ref.height ||
          child_blk.value().logical_begin != child_ref.logical_begin ||
          child_blk.value().logical_end != child_ref.logical_end) {
        return {format::FormatErrc::invalid_field, 0, child_ref.height};
      }
      const auto child_err = stream_manifest_block_recursive(child_blk.value(), resolve_block, read_extent, streamer,
          static_cast<std::uint8_t>(block.height - 1U));
      if (child_err.code != format::FormatErrc::none) return child_err;
    }
  }

  if (streamer.consumed_logical_bytes() < block.logical_end) {
    const auto tail_err = streamer.append_zeros(block.logical_end - streamer.consumed_logical_bytes());
    if (tail_err.code != format::FormatErrc::none) return tail_err;
  }
  return {};
}

}  // namespace

BlobCidStreamHasher::BlobCidStreamHasher(std::uint64_t expected_logical_bytes) noexcept
    : expected_logical_bytes_(expected_logical_bytes) {
  hasher_.update(format::w6::kHfsBlobV2Domain);
  hasher_.update_le64(expected_logical_bytes_);
}

format::FormatError BlobCidStreamHasher::append_bytes(std::span<const Byte> chunk) noexcept {
  std::uint64_t next_total = 0;
  if (add_overflows_u64(consumed_logical_bytes_, chunk.size(), next_total) || next_total > expected_logical_bytes_) {
    return {format::FormatErrc::size_limit, static_cast<std::size_t>(consumed_logical_bytes_), chunk.size()};
  }
  if (!chunk.empty()) {
    hasher_.update(chunk);
    consumed_logical_bytes_ = next_total;
  }
  return {};
}

format::FormatError BlobCidStreamHasher::append_zeros(std::uint64_t zero_length) noexcept {
  std::uint64_t next_total = 0;
  if (add_overflows_u64(consumed_logical_bytes_, zero_length, next_total) || next_total > expected_logical_bytes_) {
    return {format::FormatErrc::size_limit, static_cast<std::size_t>(consumed_logical_bytes_), zero_length};
  }
  std::uint64_t remaining = zero_length;
  while (remaining != 0ULL) {
    const auto step = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, kCanonicalZeroChunk.size()));
    hasher_.update(std::span<const Byte>(kCanonicalZeroChunk.data(), step));
    remaining -= step;
  }
  consumed_logical_bytes_ = next_total;
  zero_expanded_bytes_ += zero_length;
  return {};
}

format::Result<Digest256> BlobCidStreamHasher::finalize() const noexcept {
  if (consumed_logical_bytes_ != expected_logical_bytes_) {
    return format::Result<Digest256>::failure(format::FormatErrc::length_mismatch,
        static_cast<std::size_t>(consumed_logical_bytes_), expected_logical_bytes_);
  }
  return format::Result<Digest256>::success(hasher_.finalize());
}

format::FormatError validate_logical_extent_layout(std::uint64_t logical_bytes,
    std::span<const LogicalExtentSlice> extents) noexcept {
  std::uint64_t prev_end = 0;
  for (std::size_t i = 0; i != extents.size(); ++i) {
    const auto& ext = extents[i];
    if (ext.logical_length == 0ULL) {
      return {format::FormatErrc::invalid_field, i, 0};
    }
    std::uint64_t ext_end = 0;
    if (add_overflows_u64(ext.logical_offset, ext.logical_length, ext_end) || ext_end > logical_bytes) {
      return {format::FormatErrc::size_limit, i, ext.logical_offset};
    }
    if (i != 0U && ext.logical_offset < prev_end) {
      return {format::FormatErrc::noncanonical, i, ext.logical_offset};
    }
    const auto kind_raw = static_cast<std::uint8_t>(ext.kind);
    if (kind_raw != 1U && kind_raw != 2U) {
      return {format::FormatErrc::invalid_field, i, kind_raw};
    }
    if (ext.kind == LogicalExtentKind::data) {
      if (ext.bytes.size() != ext.logical_length) {
        return {format::FormatErrc::length_mismatch, i, ext.bytes.size()};
      }
    } else if (!ext.bytes.empty()) {
      return {format::FormatErrc::noncanonical, i, ext.bytes.size()};
    }
    prev_end = ext_end;
  }
  return {};
}

format::Result<BlobCidEvaluationReport> compute_blob_cid_from_extents(std::uint64_t logical_bytes,
    std::span<const LogicalExtentSlice> extents) noexcept {
  if (const auto err = validate_logical_extent_layout(logical_bytes, extents);
      err.code != format::FormatErrc::none) {
    return format::Result<BlobCidEvaluationReport>::failure( err.code, err.offset, err.context);
  }
  BlobCidStreamHasher streamer(logical_bytes);
  for (const auto& ext : extents) {
    if (streamer.consumed_logical_bytes() < ext.logical_offset) {
      const auto gap_err = streamer.append_zeros(ext.logical_offset - streamer.consumed_logical_bytes());
      if (gap_err.code != format::FormatErrc::none) {
        return format::Result<BlobCidEvaluationReport>::failure( gap_err.code, gap_err.offset, gap_err.context);
      }
    }
    if (ext.kind == LogicalExtentKind::data) {
      const auto data_err = streamer.append_bytes(ext.bytes);
      if (data_err.code != format::FormatErrc::none) {
        return format::Result<BlobCidEvaluationReport>::failure( data_err.code, data_err.offset, data_err.context);
      }
    } else {
      const auto zero_err = streamer.append_zeros(ext.logical_length);
      if (zero_err.code != format::FormatErrc::none) {
        return format::Result<BlobCidEvaluationReport>::failure( zero_err.code, zero_err.offset, zero_err.context);
      }
    }
  }
  if (streamer.consumed_logical_bytes() < logical_bytes) {
    const auto tail_err = streamer.append_zeros(logical_bytes - streamer.consumed_logical_bytes());
    if (tail_err.code != format::FormatErrc::none) {
      return format::Result<BlobCidEvaluationReport>::failure( tail_err.code, tail_err.offset, tail_err.context);
    }
  }
  auto cid = streamer.finalize();
  if (!cid) {
    return format::Result<BlobCidEvaluationReport>::failure(
        cid.error().code, cid.error().offset, cid.error().context);
  }
  BlobCidEvaluationReport report;
  report.blob_cid = cid.value();
  report.logical_bytes = logical_bytes;
  report.hashed_bytes = logical_bytes;
  report.zero_expanded_bytes = streamer.zero_expanded_bytes();
  report.mode = BlobCidEvalMode::full_logical_rehash;
  return format::Result<BlobCidEvaluationReport>::success(report);
}

format::Result<BlobCidEvaluationReport> compute_blob_cid_from_manifest(const format::ManifestBlockV2& root_block,
    const ManifestBlockResolver& resolve_block, const ExtentPayloadReader& read_extent) {
  if (root_block.logical_begin != 0ULL) {
    return format::Result<BlobCidEvaluationReport>::failure(
        format::FormatErrc::noncanonical, 0, root_block.logical_begin);
  }
  if (!read_extent || (root_block.kind == format::ManifestBlockKindV2::branch && !resolve_block)) {
    return format::Result<BlobCidEvaluationReport>::failure( format::FormatErrc::invalid_field);
  }
  BlobCidStreamHasher streamer(root_block.logical_end);
  const auto err = stream_manifest_block_recursive(root_block, resolve_block, read_extent, streamer,
      format::kMaximumManifestHeight);
  if (err.code != format::FormatErrc::none) {
    return format::Result<BlobCidEvaluationReport>::failure( err.code, err.offset, err.context);
  }
  auto cid = streamer.finalize();
  if (!cid) {
    return format::Result<BlobCidEvaluationReport>::failure(
        cid.error().code, cid.error().offset, cid.error().context);
  }
  BlobCidEvaluationReport report;
  report.blob_cid = cid.value();
  report.logical_bytes = root_block.logical_end;
  report.hashed_bytes = root_block.logical_end;
  report.zero_expanded_bytes = streamer.zero_expanded_bytes();
  report.mode = BlobCidEvalMode::full_logical_rehash;
  return format::Result<BlobCidEvaluationReport>::success(report);
}

format::Result<BlobBindingV21> make_verified_blob_binding(
    std::uint64_t logical_bytes, std::span<const LogicalExtentSlice> extents,
    const Digest256& hfmb_manifest_root, std::uint64_t object_generation) noexcept {
  if (format::detail::all_zero(hfmb_manifest_root) || object_generation == 0U) {
    return format::Result<BlobBindingV21>::failure( format::FormatErrc::invalid_field);
  }
  auto report = compute_blob_cid_from_extents(logical_bytes, extents);
  if (!report) {
    return format::Result<BlobBindingV21>::failure(
        report.error().code, report.error().offset, report.error().context);
  }
  BlobBindingV21 binding;
  binding.logical_bytes = logical_bytes;
  binding.verified_content_digest = report.value().blob_cid;
  binding.hfmb_manifest_root = hfmb_manifest_root;
  binding.object_generation = object_generation;
  return format::Result<BlobBindingV21>::success(binding);
}

format::Result<AlignedBlake3SubtreeState> build_aligned_blake3_subtree_state(
    std::uint64_t logical_bytes, std::span<const LogicalExtentSlice> extents,
    std::uint64_t block_bytes, std::uint64_t checkpoint_stride_bytes) {
  if (!is_power_of_two_u64(block_bytes) || block_bytes < 1024ULL || block_bytes > (16ULL * 1024ULL * 1024ULL) ||
      !is_power_of_two_u64(checkpoint_stride_bytes) || checkpoint_stride_bytes < block_bytes) {
    return format::Result<AlignedBlake3SubtreeState>::failure( format::FormatErrc::invalid_field);
  }
  if (const auto err = validate_logical_extent_layout(logical_bytes, extents);
      err.code != format::FormatErrc::none) {
    return format::Result<AlignedBlake3SubtreeState>::failure( err.code, err.offset, err.context);
  }

  AlignedBlake3SubtreeState state;
  state.logical_bytes = logical_bytes;
  state.block_bytes = block_bytes;
  state.checkpoint_stride_bytes = checkpoint_stride_bytes;

  const std::uint64_t num_blocks = logical_bytes == 0ULL ? 0ULL
                            : ((logical_bytes - 1ULL) / block_bytes + 1ULL);
  state.aligned_block_digests.reserve(static_cast<std::size_t>(num_blocks));

  platform::crypto::Blake3Hasher outer_hasher;
  outer_hasher.update(format::w6::kHfsBlobV2Domain);
  outer_hasher.update_le64(logical_bytes);

  state.prefix_checkpoints.push_back({0ULL, outer_hasher});

  Bytes window_buf(static_cast<std::size_t>(block_bytes), 0U);
  for (std::uint64_t blk = 0; blk != num_blocks; ++blk) {
    const std::uint64_t blk_off = blk * block_bytes;
    const auto win_len = static_cast<std::size_t>(std::min<std::uint64_t>(block_bytes, logical_bytes - blk_off));
    auto win_span = std::span<Byte>(window_buf.data(), win_len);
    read_logical_window(extents, blk_off, win_span);
    state.aligned_block_digests.push_back(compute_aligned_leaf_digest(blk, win_span));
    outer_hasher.update(win_span);

    const std::uint64_t after_off = blk_off + win_len;
    if (after_off < logical_bytes && (after_off % checkpoint_stride_bytes) == 0ULL) {
      state.prefix_checkpoints.push_back({after_off, outer_hasher});
    }
  }

  state.subtree_merkle_root = compute_subtree_merkle_root(state.aligned_block_digests);
  state.blob_cid = outer_hasher.finalize();
  return format::Result<AlignedBlake3SubtreeState>::success(std::move(state));
}

format::Result<BlobCidEvaluationReport> update_aligned_blake3_subtree_edit(
    AlignedBlake3SubtreeState& state, std::uint64_t edit_offset,
    std::span<const Byte> replacement_bytes, std::span<const LogicalExtentSlice> post_edit_extents) {
  if (!is_power_of_two_u64(state.block_bytes) || state.block_bytes < 1024ULL ||
      !is_power_of_two_u64(state.checkpoint_stride_bytes) ||
      state.checkpoint_stride_bytes < state.block_bytes || state.prefix_checkpoints.empty() ||
      state.prefix_checkpoints.front().logical_offset != 0ULL) {
    return format::Result<BlobCidEvaluationReport>::failure( format::FormatErrc::invalid_field);
  }
  std::uint64_t edit_end = 0;
  if (add_overflows_u64(edit_offset, replacement_bytes.size(), edit_end) || edit_end > state.logical_bytes) {
    return format::Result<BlobCidEvaluationReport>::failure(
        format::FormatErrc::size_limit, static_cast<std::size_t>(edit_offset),
        replacement_bytes.size());
  }
  if (const auto err = validate_logical_extent_layout(state.logical_bytes, post_edit_extents);
      err.code != format::FormatErrc::none) {
    return format::Result<BlobCidEvaluationReport>::failure( err.code, err.offset, err.context);
  }

  if (replacement_bytes.empty()) {
    BlobCidEvaluationReport noop;
    noop.blob_cid = state.blob_cid;
    noop.logical_bytes = state.logical_bytes;
    noop.hashed_bytes = 0ULL;
    noop.mode = BlobCidEvalMode::noop_identical_block;
    return format::Result<BlobCidEvaluationReport>::success(noop);
  }

  const std::uint64_t first_blk = edit_offset / state.block_bytes;
  const std::uint64_t last_blk = (edit_end - 1ULL) / state.block_bytes;
  if (last_blk >= state.aligned_block_digests.size()) {
    return format::Result<BlobCidEvaluationReport>::failure( format::FormatErrc::invalid_field);
  }

  Bytes window_buf(static_cast<std::size_t>(state.block_bytes), 0U);
  bool any_changed = false;
  std::uint64_t checked_bytes = 0ULL;

  for (std::uint64_t blk = first_blk; blk <= last_blk; ++blk) {
    const std::uint64_t blk_off = blk * state.block_bytes;
    const auto win_len = static_cast<std::size_t>(std::min<std::uint64_t>(
        state.block_bytes, state.logical_bytes - blk_off));
    auto win_span = std::span<Byte>(window_buf.data(), win_len);
    read_logical_window(post_edit_extents, blk_off, win_span);
    checked_bytes += win_len;
    const Digest256 updated_leaf = compute_aligned_leaf_digest(blk, win_span);
    if (updated_leaf != state.aligned_block_digests[static_cast<std::size_t>(blk)]) {
      state.aligned_block_digests[static_cast<std::size_t>(blk)] = updated_leaf;
      any_changed = true;
    }
  }

  if (!any_changed) {
    BlobCidEvaluationReport noop;
    noop.blob_cid = state.blob_cid;
    noop.logical_bytes = state.logical_bytes;
    noop.hashed_bytes = checked_bytes;
    noop.mode = BlobCidEvalMode::noop_identical_block;
    return format::Result<BlobCidEvaluationReport>::success(noop);
  }

  state.subtree_merkle_root = compute_subtree_merkle_root(state.aligned_block_digests);

  const std::uint64_t target_resume_off = first_blk * state.block_bytes;
  std::size_t ckpt_idx = 0;
  for (std::size_t i = 0; i != state.prefix_checkpoints.size(); ++i) {
    if (state.prefix_checkpoints[i].logical_offset <= target_resume_off) {
      ckpt_idx = i;
    } else {
      break;
    }
  }

  const std::uint64_t resume_off = state.prefix_checkpoints[ckpt_idx].logical_offset;
  platform::crypto::Blake3Hasher resumed = state.prefix_checkpoints[ckpt_idx].hasher_state;
  state.prefix_checkpoints.resize(ckpt_idx + 1U);

  const std::uint64_t total_blocks = state.aligned_block_digests.size();
  for (std::uint64_t blk = resume_off / state.block_bytes; blk != total_blocks;
       ++blk) {
    const std::uint64_t blk_off = blk * state.block_bytes;
    const auto win_len = static_cast<std::size_t>(std::min<std::uint64_t>(
        state.block_bytes, state.logical_bytes - blk_off));
    auto win_span = std::span<Byte>(window_buf.data(), win_len);
    read_logical_window(post_edit_extents, blk_off, win_span);
    resumed.update(win_span);

    const std::uint64_t after_off = blk_off + win_len;
    if (after_off < state.logical_bytes && (after_off % state.checkpoint_stride_bytes) == 0ULL) {
      state.prefix_checkpoints.push_back({after_off, resumed});
    }
  }

  state.blob_cid = resumed.finalize();

  BlobCidEvaluationReport report;
  report.blob_cid = state.blob_cid;
  report.logical_bytes = state.logical_bytes;
  report.hashed_bytes = state.logical_bytes - resume_off;
  report.mode = resume_off > 0ULL ? BlobCidEvalMode::incremental_prefix_resume
                                  : BlobCidEvalMode::full_logical_rehash;
  return format::Result<BlobCidEvaluationReport>::success(report);
}

}  // namespace harnessfs::git::tree
