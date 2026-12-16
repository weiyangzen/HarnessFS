#pragma once

#include <harnessfs/git/review/sshsig_and_hfev.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::git::review {

enum class ReviewAnchorStatus : std::uint8_t {
  active = 1,
  active_relocated = 2,
  outdated_line_edited = 3,
  outdated_ambiguous_match = 4,
  outdated_path_missing = 5,
};

struct ReviewAnchorV2 {
  Uuid repository_id{};
  Uuid mr_id{};
  Digest256 comment_event_id{};
  Digest256 base_commit{};
  Digest256 start_commit{};
  Digest256 head_commit{};
  Bytes old_path{};
  Bytes new_path{};
  std::uint32_t start_line{0};
  std::uint32_t end_line{0};
  std::optional<Digest256> old_blob_cid{};
  Digest256 new_blob_cid{};
  std::uint32_t context_radius{3};
  Digest256 target_lines_digest{};
  Digest256 context_digest{};
  ReviewAnchorStatus status{ReviewAnchorStatus::active};

  [[nodiscard]] constexpr bool is_outdated() const noexcept {
    return status == ReviewAnchorStatus::outdated_line_edited ||
           status == ReviewAnchorStatus::outdated_ambiguous_match ||
           status == ReviewAnchorStatus::outdated_path_missing;
  }

  friend bool operator==(const ReviewAnchorV2&,
                         const ReviewAnchorV2&) = default;
};

using LogicalBlobBytesReader =
    std::function<ReviewResult<Bytes>(const Digest256& blob_cid)>;

[[nodiscard]] ReviewResult<ReviewAnchorV2> create_review_anchor_v2(
    const Uuid& repository_id, const Uuid& mr_id,
    const Digest256& comment_event_id, const Digest256& base_commit,
    const Digest256& start_commit, const Digest256& head_commit,
    std::span<const Byte> old_path, std::span<const Byte> new_path,
    std::uint32_t start_line_1based, std::uint32_t end_line_1based,
    std::optional<Digest256> old_blob_cid, const Digest256& new_blob_cid,
    std::span<const Byte> new_blob_bytes, std::uint32_t context_radius = 3U);

[[nodiscard]] ReviewResult<Bytes> encode_review_anchor_v2(
    const ReviewAnchorV2& anchor);
[[nodiscard]] ReviewResult<ReviewAnchorV2> decode_review_anchor_v2(
    std::span<const Byte> bytes);

[[nodiscard]] ReviewResult<ReviewAnchorV2> relocate_review_anchor_on_rebase(
    const ReviewAnchorV2& anchor, const Digest256& post_rebase_base_commit,
    const Digest256& post_rebase_head_commit,
    const Digest256& post_rebase_head_tree_id,
    const tree::HfdtTreeStore& tree_store,
    const LogicalBlobBytesReader& read_blob,
    const std::map<Bytes, Bytes>& explicit_rename_map = {});

}  // namespace harnessfs::git::review
