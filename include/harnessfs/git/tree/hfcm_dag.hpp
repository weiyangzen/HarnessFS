#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/tree/hfdt_trie.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace harnessfs::git::tree {

enum class HfcmDagErrc : std::uint8_t {
  none = 0, format_invalid = 1, noncanonical_wire = 2, self_parent_cycle = 3,
  ancestor_cycle = 4, missing_parent = 5, repository_mismatch = 6, conflicting_commit_record = 7,
  missing_tree_root = 8, invalid_scope_path = 9, cas_conflict = 10, missing_commit = 11,
};

struct HfcmDagError {
  HfcmDagErrc code{HfcmDagErrc::none};
  format::FormatError format_error{};

  friend constexpr bool operator==(const HfcmDagError&, const HfcmDagError&) = default;
};

template <class T>
class DagResult {
 public:
  static DagResult success(T value) {
    DagResult out;
    out.value_.emplace(std::move(value));
    return out;
  }

  static DagResult failure(HfcmDagErrc code, format::FormatError fmt_err = {}) {
    DagResult out;
    out.error_ = {code, fmt_err};
    return out;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const HfcmDagError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  HfcmDagError error_{};
};

[[nodiscard]] bool is_valid_strict_hfcm_scope_path(std::span<const Byte> scope_path) noexcept;

struct SubtreeRebaseOutcome {
  Digest256 rebased_repo_tree_root{};
  Digest256 replaced_subtree_root{};
  format::w6::CommitRecordV21 rebased_commit{};
  Digest256 rebased_commit_id{};
};

class HfcmCommitDag {
 public:
  HfcmCommitDag() = default;

  [[nodiscard]] std::size_t commit_count() const noexcept;
  [[nodiscard]] bool contains(const Digest256& commit_id) const noexcept;
  [[nodiscard]] DagResult<format::w6::CommitRecordV21> get_commit(const Digest256& commit_id) const;

  [[nodiscard]] DagResult<Digest256> ingest_commit(const format::w6::CommitRecordV21& record,
      bool require_known_parents = true, const HfdtTreeStore* verify_trees = nullptr,
      std::uint64_t supported_mask = format::w6::kFullV22Mask,
      std::uint64_t committed_mask = format::w6::kFullV22Mask);

  [[nodiscard]] DagResult<Digest256> ingest_wire_commit(
      std::span<const Byte> framed_hfcm, bool require_known_parents = true,
      const HfdtTreeStore* verify_trees = nullptr, std::uint64_t supported_mask = format::w6::kFullV22Mask,
      std::uint64_t committed_mask = format::w6::kFullV22Mask);

  void insert_unchecked_for_adversarial_test(const Digest256& commit_id, const format::w6::CommitRecordV21& record);

  [[nodiscard]] HfcmDagError verify_dag_closure(const Digest256& head_commit_id,
      const HfdtTreeStore* verify_trees = nullptr) const;

  [[nodiscard]] DagResult<bool> is_ancestor(const Digest256& candidate_ancestor,
      const Digest256& descendant_id) const;

  [[nodiscard]] DagResult<std::vector<Digest256>> topological_ancestors(const Digest256& tip_commit_id) const;

  [[nodiscard]] DagResult<std::vector<Digest256>> find_merge_bases(
      const Digest256& commit_a, const Digest256& commit_b) const;

  [[nodiscard]] DagResult<SubtreeRebaseOutcome> rebase_subtree_commit(
      const format::w6::CommitRecordV21& subtree_commit,
      const Digest256& expected_current_head_commit,
      const Digest256& current_head_tree_root, HfdtTreeStore& tree_store,
      bool ingest_rebased_commit = true);

 private:
  [[nodiscard]] HfcmDagError validate_record_strict(const format::w6::CommitRecordV21& record,
      std::uint64_t supported_mask, std::uint64_t committed_mask) const;

  mutable std::mutex mu_;
  std::unordered_map<Digest256, format::w6::CommitRecordV21, Digest256Hash>
      commits_;
};

}  // namespace harnessfs::git::tree
