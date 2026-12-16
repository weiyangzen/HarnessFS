#include <harnessfs/git/tree/hfcm_dag.hpp>

#include <algorithm>
#include <functional>
#include <unordered_set>
#include <utility>

namespace harnessfs::git::tree {

bool is_valid_strict_hfcm_scope_path(std::span<const Byte> scope_path) noexcept {
  return format::w6::is_valid_hfcm_scope_path(scope_path) && is_safe_repo_relative_path(scope_path);
}

std::size_t HfcmCommitDag::commit_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return commits_.size();
}

bool HfcmCommitDag::contains(const Digest256& commit_id) const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return commits_.find(commit_id) != commits_.end();
}

DagResult<format::w6::CommitRecordV21> HfcmCommitDag::get_commit(const Digest256& commit_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = commits_.find(commit_id);
  if (it == commits_.end()) return DagResult<format::w6::CommitRecordV21>::failure( HfcmDagErrc::missing_commit);
  return DagResult<format::w6::CommitRecordV21>::success(it->second);
}

HfcmDagError HfcmCommitDag::validate_record_strict(
    const format::w6::CommitRecordV21& record, std::uint64_t supported_mask,
    std::uint64_t committed_mask) const {
  if (const auto err = format::w6::validate_hfcm_v21(record, supported_mask, committed_mask, 0);
      err.code != format::FormatErrc::none) {
    return {HfcmDagErrc::format_invalid, err};
  }
  if (record.scope_kind == format::w6::HfcmScopeKind::subtree &&
      !is_valid_strict_hfcm_scope_path(record.scope_path)) {
    return {HfcmDagErrc::invalid_scope_path, {format::FormatErrc::invalid_field, 0, 0}};
  }
  const auto payload = format::w6::encode_hfcm_payload_v21(record, supported_mask, committed_mask);
  if (!payload) {
    return {HfcmDagErrc::format_invalid, payload.error()};
  }
  return {};
}

DagResult<Digest256> HfcmCommitDag::ingest_commit(
    const format::w6::CommitRecordV21& record, bool require_known_parents,
    const HfdtTreeStore* verify_trees, std::uint64_t supported_mask, std::uint64_t committed_mask) {
  if (const auto err = validate_record_strict(record, supported_mask, committed_mask);
      err.code != HfcmDagErrc::none) {
    return DagResult<Digest256>::failure(err.code, err.format_error);
  }
  const auto id_res = format::w6::compute_hfcm_commit_id_v21(record);
  if (!id_res) return DagResult<Digest256>::failure(HfcmDagErrc::format_invalid, id_res.error());
  const Digest256 commit_id = id_res.value();

  for (const auto& p : record.parents) {
    if (p == commit_id) return DagResult<Digest256>::failure(HfcmDagErrc::self_parent_cycle);
  }

  if (verify_trees != nullptr) {
    if (!verify_trees->contains(record.tree_root) ||
        verify_trees->validate_directory_trie(record.tree_root, true).code !=
            format::FormatErrc::none) {
      return DagResult<Digest256>::failure(HfcmDagErrc::missing_tree_root);
    }
    if (record.scope_kind == format::w6::HfcmScopeKind::subtree) {
      const auto sub = verify_trees->extract_subtree(record.tree_root, record.scope_path);
      if (!sub) return DagResult<Digest256>::failure(HfcmDagErrc::invalid_scope_path, sub.error());
      if (record.base_subtree.has_value()) {
        if (!verify_trees->contains(*record.base_subtree) || verify_trees
                    ->validate_directory_trie(*record.base_subtree, true)
                    .code != format::FormatErrc::none) {
          return DagResult<Digest256>::failure(HfcmDagErrc::missing_tree_root);
        }
      }
    }
  }

  std::lock_guard<std::mutex> lock(mu_);
  const auto existing = commits_.find(commit_id);
  if (existing != commits_.end()) {
    if (!(existing->second == record)) return DagResult<Digest256>::failure( HfcmDagErrc::conflicting_commit_record);
  }

  for (const auto& p : record.parents) {
    const auto pit = commits_.find(p);
    if (pit == commits_.end()) {
      if (require_known_parents) return DagResult<Digest256>::failure(HfcmDagErrc::missing_parent);
      continue;
    }
    if (pit->second.repository_id != record.repository_id) {
      return DagResult<Digest256>::failure(HfcmDagErrc::repository_mismatch);
    }
  }

  // Check whether commit_id is reachable from any of its parents (cycle check
  // when out-of-order staged commits already reference commit_id).
  std::unordered_set<Digest256, Digest256Hash> visited;
  std::vector<Digest256> stack(record.parents.begin(), record.parents.end());
  while (!stack.empty()) {
    const Digest256 cur = stack.back();
    stack.pop_back();
    if (cur == commit_id) return DagResult<Digest256>::failure(HfcmDagErrc::ancestor_cycle);
    if (!visited.insert(cur).second) continue;
    const auto it = commits_.find(cur);
    if (it != commits_.end()) {
      for (const auto& gp : it->second.parents) {
        stack.push_back(gp);
      }
    }
  }

  // Also check any already-ingested children pointing to commit_id match repo.
  for (const auto& [other_id, other_rec] : commits_) {
    (void)other_id;
    for (const auto& op : other_rec.parents) {
      if (op == commit_id && other_rec.repository_id != record.repository_id) {
        return DagResult<Digest256>::failure(HfcmDagErrc::repository_mismatch);
      }
    }
  }

  commits_[commit_id] = record;
  return DagResult<Digest256>::success(commit_id);
}

DagResult<Digest256> HfcmCommitDag::ingest_wire_commit(std::span<const Byte> framed_hfcm, bool require_known_parents,
    const HfdtTreeStore* verify_trees, std::uint64_t supported_mask, std::uint64_t committed_mask) {
  auto decoded = format::w6::decode_hfcm_v21(framed_hfcm, supported_mask, committed_mask);
  if (!decoded) return DagResult<Digest256>::failure(HfcmDagErrc::format_invalid, decoded.error());
  auto reencoded = format::w6::encode_hfcm_v21(decoded.value(), supported_mask, committed_mask);
  if (!reencoded || reencoded.value().size() != framed_hfcm.size() ||
      !std::equal(reencoded.value().begin(), reencoded.value().end(),
                  framed_hfcm.begin())) {
    return DagResult<Digest256>::failure(HfcmDagErrc::noncanonical_wire, {format::FormatErrc::noncanonical, 0, 0});
  }
  return ingest_commit(decoded.value(), require_known_parents, verify_trees, supported_mask, committed_mask);
}

void HfcmCommitDag::insert_unchecked_for_adversarial_test(
    const Digest256& commit_id, const format::w6::CommitRecordV21& record) {
  std::lock_guard<std::mutex> lock(mu_);
  commits_[commit_id] = record;
}

HfcmDagError HfcmCommitDag::verify_dag_closure(const Digest256& head_commit_id,
    const HfdtTreeStore* verify_trees) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto head_it = commits_.find(head_commit_id);
  if (head_it == commits_.end()) {
    return {HfcmDagErrc::missing_commit, {}};
  }
  const auto expected_repo = head_it->second.repository_id;

  // 0 = unvisited, 1 = visiting (on active stack), 2 = verified
  std::unordered_map<Digest256, std::uint8_t, Digest256Hash> color;

  std::function<HfcmDagError(const Digest256&, bool)> dfs = [&](const Digest256& cid, bool is_head) -> HfcmDagError {
    const auto cit = color.find(cid);
    if (cit != color.end()) {
      if (cit->second == 1U) {
        return {HfcmDagErrc::ancestor_cycle, {}};
      }
      return {};
    }
    const auto rec_it = commits_.find(cid);
    if (rec_it == commits_.end()) {
      return {is_head ? HfcmDagErrc::missing_commit
                      : HfcmDagErrc::missing_parent, {}};
    }
    const auto& rec = rec_it->second;
    if (const auto err = validate_record_strict(rec, format::w6::kFullV22Mask, format::w6::kFullV22Mask);
        err.code != HfcmDagErrc::none) {
      return err;
    }
    const auto recomputed = format::w6::compute_hfcm_commit_id_v21(rec);
    if (!recomputed || recomputed.value() != cid) {
      return {HfcmDagErrc::conflicting_commit_record, {format::FormatErrc::checksum_mismatch, 0, 0}};
    }
    if (rec.repository_id != expected_repo) {
      return {HfcmDagErrc::repository_mismatch, {}};
    }
    if (verify_trees != nullptr) {
      if (!verify_trees->contains(rec.tree_root) || verify_trees->validate_directory_trie(rec.tree_root, true).code !=
              format::FormatErrc::none) {
        return {HfcmDagErrc::missing_tree_root, {}};
      }
      if (rec.scope_kind == format::w6::HfcmScopeKind::subtree) {
        if (!verify_trees->extract_subtree(rec.tree_root, rec.scope_path)) {
          return {HfcmDagErrc::invalid_scope_path, {}};
        }
        if (rec.base_subtree.has_value() && (!verify_trees->contains(*rec.base_subtree) || verify_trees
                     ->validate_directory_trie(*rec.base_subtree, true)
                     .code != format::FormatErrc::none)) {
          return {HfcmDagErrc::missing_tree_root, {}};
        }
      }
    }

    color[cid] = 1U;
    for (const auto& p : rec.parents) {
      if (p == cid) {
        return {HfcmDagErrc::self_parent_cycle, {}};
      }
      if (const auto err = dfs(p, false); err.code != HfcmDagErrc::none) {
        return err;
      }
    }
    color[cid] = 2U;
    return {};
  };

  return dfs(head_commit_id, true);
}

DagResult<bool> HfcmCommitDag::is_ancestor(const Digest256& candidate_ancestor,
    const Digest256& descendant_id) const {
  if (const auto err = verify_dag_closure(descendant_id, nullptr);
      err.code != HfcmDagErrc::none) {
    return DagResult<bool>::failure(err.code, err.format_error);
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (commits_.find(candidate_ancestor) == commits_.end()) {
    return DagResult<bool>::failure(HfcmDagErrc::missing_commit);
  }
  if (candidate_ancestor == descendant_id) return DagResult<bool>::success(true);
  std::unordered_set<Digest256, Digest256Hash> visited;
  std::vector<Digest256> stack{descendant_id};
  while (!stack.empty()) {
    const Digest256 cur = stack.back();
    stack.pop_back();
    if (cur == candidate_ancestor) return DagResult<bool>::success(true);
    if (!visited.insert(cur).second) continue;
    const auto it = commits_.find(cur);
    if (it != commits_.end()) {
      for (const auto& p : it->second.parents) {
        stack.push_back(p);
      }
    }
  }
  return DagResult<bool>::success(false);
}

DagResult<std::vector<Digest256>> HfcmCommitDag::topological_ancestors(const Digest256& tip_commit_id) const {
  if (const auto err = verify_dag_closure(tip_commit_id, nullptr);
      err.code != HfcmDagErrc::none) {
    return DagResult<std::vector<Digest256>>::failure(err.code, err.format_error);
  }
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<Digest256> order;
  std::unordered_set<Digest256, Digest256Hash> done;

  std::function<void(const Digest256&)> postorder = [&](const Digest256& cid) {
    if (!done.insert(cid).second) return;
    const auto it = commits_.find(cid);
    if (it != commits_.end()) {
      for (const auto& p : it->second.parents) {
        postorder(p);
      }
    }
    order.push_back(cid);
  };

  postorder(tip_commit_id);
  return DagResult<std::vector<Digest256>>::success(std::move(order));
}

DagResult<std::vector<Digest256>> HfcmCommitDag::find_merge_bases(
    const Digest256& commit_a, const Digest256& commit_b) const {
  auto anc_a_res = topological_ancestors(commit_a);
  if (!anc_a_res) return anc_a_res;
  auto anc_b_res = topological_ancestors(commit_b);
  if (!anc_b_res) return anc_b_res;

  std::unordered_set<Digest256, Digest256Hash> set_b(anc_b_res.value().begin(), anc_b_res.value().end());
  std::vector<Digest256> common;
  for (const auto& cid : anc_a_res.value()) {
    if (set_b.find(cid) != set_b.end()) {
      common.push_back(cid);
    }
  }
  if (common.size() <= 1U) return DagResult<std::vector<Digest256>>::success(std::move(common));

  // Filter out any common ancestor x that is a strict ancestor of another
  // common ancestor y.
  std::lock_guard<std::mutex> lock(mu_);
  std::unordered_set<Digest256, Digest256Hash> dominated;
  for (const auto& y : common) {
    const auto y_it = commits_.find(y);
    if (y_it == commits_.end()) continue;
    std::vector<Digest256> stack(y_it->second.parents.begin(), y_it->second.parents.end());
    std::unordered_set<Digest256, Digest256Hash> seen;
    while (!stack.empty()) {
      const Digest256 cur = stack.back();
      stack.pop_back();
      if (!seen.insert(cur).second) continue;
      dominated.insert(cur);
      const auto it = commits_.find(cur);
      if (it != commits_.end()) {
        for (const auto& p : it->second.parents) {
          stack.push_back(p);
        }
      }
    }
  }

  std::vector<Digest256> bases;
  for (const auto& cid : common) {
    if (dominated.find(cid) == dominated.end()) {
      bases.push_back(cid);
    }
  }
  return DagResult<std::vector<Digest256>>::success(std::move(bases));
}

DagResult<SubtreeRebaseOutcome> HfcmCommitDag::rebase_subtree_commit(
    const format::w6::CommitRecordV21& subtree_commit,
    const Digest256& expected_current_head_commit, const Digest256& current_head_tree_root, HfdtTreeStore& tree_store,
    bool ingest_rebased_commit) {
  if (const auto err = validate_record_strict(subtree_commit, format::w6::kFullV22Mask, format::w6::kFullV22Mask);
      err.code != HfcmDagErrc::none) {
    return DagResult<SubtreeRebaseOutcome>::failure(err.code, err.format_error);
  }
  if (subtree_commit.scope_kind != format::w6::HfcmScopeKind::subtree || !subtree_commit.base_subtree.has_value()) {
    return DagResult<SubtreeRebaseOutcome>::failure( HfcmDagErrc::invalid_scope_path);
  }
  if (format::detail::all_zero(expected_current_head_commit)) {
    return DagResult<SubtreeRebaseOutcome>::failure(HfcmDagErrc::missing_parent);
  }

  // Verify expected_current_head_commit matches current_head_tree_root if
  // already present in the DAG.
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto head_it = commits_.find(expected_current_head_commit);
    if (head_it != commits_.end()) {
      if (head_it->second.repository_id != subtree_commit.repository_id) {
        return DagResult<SubtreeRebaseOutcome>::failure( HfcmDagErrc::repository_mismatch);
      }
      if (head_it->second.tree_root != current_head_tree_root) {
        return DagResult<SubtreeRebaseOutcome>::failure( HfcmDagErrc::cas_conflict);
      }
    }
  }

  auto s1_res = tree_store.extract_subtree(subtree_commit.tree_root, subtree_commit.scope_path);
  if (!s1_res) return DagResult<SubtreeRebaseOutcome>::failure( HfcmDagErrc::invalid_scope_path, s1_res.error());

  auto current_sub = tree_store.extract_subtree(current_head_tree_root, subtree_commit.scope_path);
  if (!current_sub || current_sub.value() != *subtree_commit.base_subtree) {
    return DagResult<SubtreeRebaseOutcome>::failure(HfcmDagErrc::cas_conflict);
  }

  auto rebased_tree = tree_store.replace_subtree(current_head_tree_root, subtree_commit.scope_path, s1_res.value(),
      subtree_commit.base_subtree);
  if (!rebased_tree) {
    return DagResult<SubtreeRebaseOutcome>::failure( HfcmDagErrc::cas_conflict, rebased_tree.error());
  }

  format::w6::CommitRecordV21 rebased = subtree_commit;
  rebased.tree_root = rebased_tree.value();
  rebased.parents = {expected_current_head_commit};

  auto rebased_id = format::w6::compute_hfcm_commit_id_v21(rebased);
  if (!rebased_id) return DagResult<SubtreeRebaseOutcome>::failure( HfcmDagErrc::format_invalid, rebased_id.error());

  if (ingest_rebased_commit) {
    const bool parent_known = contains(expected_current_head_commit);
    auto ing = ingest_commit(rebased, parent_known, &tree_store);
    if (!ing) return DagResult<SubtreeRebaseOutcome>::failure(ing.error().code, ing.error().format_error);
  }

  SubtreeRebaseOutcome out;
  out.rebased_repo_tree_root = rebased_tree.value();
  out.replaced_subtree_root = s1_res.value();
  out.rebased_commit = std::move(rebased);
  out.rebased_commit_id = rebased_id.value();
  return DagResult<SubtreeRebaseOutcome>::success(std::move(out));
}

}  // namespace harnessfs::git::tree
