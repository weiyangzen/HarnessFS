#pragma once

#include <harnessfs/git/merge/diff3_text_merger.hpp>
#include <harnessfs/git/publication/idempotency_and_refs.hpp>
#include <harnessfs/git/review/sshsig_and_hfev.hpp>
#include <harnessfs/git/tree/blob_cid.hpp>
#include <harnessfs/git/tree/hfcm_dag.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::git::merge {

inline constexpr Byte kMergeConflictPrefix0x47 = 0x47U;

enum class MergeErrc : std::uint8_t {
  none = 0,
  invalid_argument = 1,
  format_invalid = 2,
  missing_tree_or_commit = 3,
  missing_blob_payload = 4,
  unrelated_histories_disallowed = 5,
};

struct MergeError {
  MergeErrc code{MergeErrc::none};
  std::string detail{};

  friend bool operator==(const MergeError&, const MergeError&) = default;
};

template <class T>
class MergeResult {
 public:
  static MergeResult success(T value) {
    MergeResult r;
    r.value_.emplace(std::move(value));
    return r;
  }

  static MergeResult failure(MergeErrc code, std::string detail = {}) {
    MergeResult r;
    r.error_ = {code, std::move(detail)};
    return r;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const MergeError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  MergeError error_{};
};

enum class MergeConflictKind : std::uint8_t {
  text_hunk_overlap = 1,
  binary_content = 2,
  delete_modify = 3,
  add_add_divergent = 4,
  mode_or_kind_mismatch = 5,
  directory_file = 6,
  rename_conflict = 7,
  criss_cross_ambiguous_lca = 8,
};

struct MergeConflictEntryV2 {
  MergeConflictKind kind{MergeConflictKind::text_hunk_overlap};
  Bytes primary_path{};
  std::optional<Bytes> secondary_path{};
  std::optional<tree::HfdtEntryView> base_entry{};
  std::optional<tree::HfdtEntryView> left_entry{};
  std::optional<tree::HfdtEntryView> right_entry{};
  std::vector<Diff3ConflictHunk> text_hunks{};
  Bytes conflict_marker_preview{};

  friend bool operator==(const MergeConflictEntryV2&,
                         const MergeConflictEntryV2&) = default;
};

struct MergeConflictV2 {
  Uuid repository_id{};
  Digest256 base_tree_id{};
  Digest256 left_tree_id{};
  Digest256 right_tree_id{};
  std::optional<Digest256> base_commit_id{};
  std::optional<Digest256> left_commit_id{};
  std::optional<Digest256> right_commit_id{};
  std::vector<MergeConflictEntryV2> conflicts{};
  Digest256 conflict_digest{};

  friend bool operator==(const MergeConflictV2&,
                         const MergeConflictV2&) = default;
};

[[nodiscard]] Digest256 compute_merge_conflict_v2_digest(
    const MergeConflictV2& conflict);
[[nodiscard]] MergeResult<Bytes> encode_merge_conflict_v2(
    const MergeConflictV2& conflict);
[[nodiscard]] MergeResult<MergeConflictV2> decode_merge_conflict_v2(
    std::span<const Byte> bytes);

struct ConflictMergeRequestRecordV21 {
  Uuid conflict_mr_id{};
  Bytes conflict_source_ref{};
  Bytes target_ref{};
  MergeConflictV2 durable_conflict{};
  format::w6::HfevMrCreatedPayload mr_created_payload{};
  format::w6::ApplyKvDeltaV22 kv_delta_0x47{};
};

[[nodiscard]] Bytes make_cf_merge_conflict_key_0x47(
    const Uuid& repository_id, const Digest256& conflict_digest);

[[nodiscard]] MergeResult<ConflictMergeRequestRecordV21>
build_conflict_mr_record_v21(const Uuid& conflict_mr_id,
                             std::span<const Byte> conflict_source_ref,
                             std::span<const Byte> target_ref,
                             const Digest256& left_or_right_head_commit,
                             const MergeConflictV2& conflict);

class MergeBlobStorePort {
 public:
  virtual ~MergeBlobStorePort() = default;
  [[nodiscard]] virtual MergeResult<Bytes> read_blob(
      const Digest256& blob_cid) const = 0;
  [[nodiscard]] virtual MergeResult<Digest256> store_merged_blob(
      std::span<const Byte> logical_bytes) = 0;
};

enum class CrissCrossMergePolicy : std::uint8_t {
  bounded_virtual_merge_base = 1,
  fail_closed_conflict_mr = 2,
};

struct TreeMergeOptionsV21 {
  Uuid repository_id{};
  std::size_t max_diff3_text_bytes{kDefaultMaxDiff3TextBlobBytes};
  CrissCrossMergePolicy criss_cross_policy{
      CrissCrossMergePolicy::bounded_virtual_merge_base};
  std::uint32_t max_virtual_lca_depth{4};
  bool allow_unrelated_histories{false};
  std::map<Bytes, Bytes> left_renames{};
  std::map<Bytes, Bytes> right_renames{};
};

struct TreeMergeOutcomeV21 {
  bool clean{false};
  Digest256 merged_tree_id{};
  Digest256 effective_base_tree_id{};
  std::size_t skipped_identical_subtrees{0};
  std::size_t diff3_merged_files{0};
  std::size_t virtual_lca_merges{0};
  std::optional<MergeConflictV2> conflict{};
};

[[nodiscard]] MergeResult<TreeMergeOutcomeV21> merge_hfdt_trees_3way_v21(
    tree::HfdtTreeStore& tree_store, MergeBlobStorePort& blob_store,
    const Digest256& base_tree_id, const Digest256& left_tree_id,
    const Digest256& right_tree_id, const TreeMergeOptionsV21& options);

[[nodiscard]] MergeResult<TreeMergeOutcomeV21> merge_hfcm_commits_3way_v21(
    tree::HfdtTreeStore& tree_store, const tree::HfcmCommitDag& commit_dag,
    MergeBlobStorePort& blob_store, const Digest256& left_commit_id,
    const Digest256& right_commit_id, const TreeMergeOptionsV21& options);

}  // namespace harnessfs::git::merge
