#include <harnessfs/namespace/core/w6/hfdt_trie_v21.hpp>

#include <algorithm>
#include <cerrno>
#include <limits>

namespace harnessfs::namespace_core::w6 {
namespace {

using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using format::w6::HfdtEntryKind;
using format::w6::HfdtMsb9Key;
using format::w6::HfdtNodeKind;
using format::w6::HfdtNodeV21;
using format::w6::kMaxHfdtMsb9Bits;
using format::w6::kMaxHfdtSubtreeEntries;
using platform::ports::Digest256;

constexpr std::size_t kMaxTrieRecursionDepth = 2400;
constexpr std::size_t kMaxPathDepth = 256;

template <class T>
PR<T> fail_err(PE code, int err_no, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err_no));
  pe.sys_errno = err_no;
  return PR<T>::failure(std::move(pe));
}

[[nodiscard]] bool msb9_less(const HfdtMsb9Key& a, const HfdtMsb9Key& b) noexcept {
  const auto diff = format::w6::hfdt_first_differing_bit(a, b);
  return diff.has_value() && a.bit_at(*diff) < b.bit_at(*diff);
}

struct PreparedLeaf {
  HfdtMsb9Key key{};
  Digest256 node_id{};
  HfdtNodeV21 node{};
};

PR<std::pair<Digest256, std::uint64_t>> build_radix_range(
    std::span<const PreparedLeaf> sorted_leaves, std::optional<std::uint16_t> parent_split,
    std::vector<std::pair<Digest256, HfdtNodeV21>>& out_nodes) {
  if (sorted_leaves.empty()) {
    return fail_err<std::pair<Digest256, std::uint64_t>>(PE::invalid_argument, EINVAL, "empty radix slice");
  }
  if (sorted_leaves.size() == 1U) {
    out_nodes.emplace_back(sorted_leaves[0].node_id, sorted_leaves[0].node);
    return PR<std::pair<Digest256, std::uint64_t>>::success(
        {sorted_leaves[0].node_id, sorted_leaves[0].node.subtree_entries});
  }
  const auto diff = format::w6::hfdt_first_differing_bit(sorted_leaves.front().key, sorted_leaves.back().key);
  if (!diff.has_value() || *diff >= kMaxHfdtMsb9Bits || (parent_split.has_value() && *diff <= *parent_split)) {
    return fail_err<std::pair<Digest256, std::uint64_t>>(PE::invalid_argument, EINVAL, "bad HFDT split_bit");
  }
  const std::uint16_t sb = *diff;
  std::size_t mid = 0;
  while (mid < sorted_leaves.size() && sorted_leaves[mid].key.bit_at(sb) == 0U) ++mid;
  if (mid == 0U || mid == sorted_leaves.size()) {
    return fail_err<std::pair<Digest256, std::uint64_t>>(PE::invalid_argument, EINVAL, "degenerate HFDT split");
  }
  for (std::size_t i = mid; i < sorted_leaves.size(); ++i) {
    if (sorted_leaves[i].key.bit_at(sb) != 1U) {
      return fail_err<std::pair<Digest256, std::uint64_t>>(PE::invalid_argument, EINVAL, "unsorted HFDT partition");
    }
  }
  auto left_res = build_radix_range(sorted_leaves.first(mid), sb, out_nodes);
  if (!left_res) return left_res;
  auto right_res = build_radix_range(sorted_leaves.subspan(mid), sb, out_nodes);
  if (!right_res) return right_res;

  const std::uint64_t l_cnt = left_res.value().second, r_cnt = right_res.value().second;
  if (l_cnt > kMaxHfdtSubtreeEntries || r_cnt > kMaxHfdtSubtreeEntries - l_cnt) {
    return fail_err<std::pair<Digest256, std::uint64_t>>(PE::no_space, EOVERFLOW, "HFDT rank > 2^42 - 1");
  }
  HfdtNodeV21 br;
  br.kind = HfdtNodeKind::branch;
  br.subtree_entries = l_cnt + r_cnt;
  br.split_bit = sb;
  br.left_id = left_res.value().first;
  br.right_id = right_res.value().first;
  auto tid = format::w6::compute_hfdt_tree_id_v21(br);
  if (!tid) return fail_err<std::pair<Digest256, std::uint64_t>>(PE::invalid_argument, EINVAL, "HFDT hash fail");
  out_nodes.emplace_back(tid.value(), std::move(br));
  return PR<std::pair<Digest256, std::uint64_t>>::success({tid.value(), l_cnt + r_cnt});
}

PR<HfdtNodeV21> fetch_verified_node(const Digest256& id, const HfdtNodeLookupFn& lookup_fn) {
  auto res = lookup_fn(id);
  if (!res) return res;
  const auto& n = res.value();
  if (n.subtree_entries > kMaxHfdtSubtreeEntries) {
    return fail_err<HfdtNodeV21>(PE::no_space, EOVERFLOW, "HFDT node exceeds 42-bit rank limit");
  }
  if (const auto err = format::w6::validate_hfdt_node_v21(n); err.code != format::FormatErrc::none) {
    return fail_err<HfdtNodeV21>(
        err.code == format::FormatErrc::size_limit ? PE::no_space : PE::corrupt_data,
        err.code == format::FormatErrc::size_limit ? EOVERFLOW : EINVAL, "invalid HFDT node");
  }
  auto computed = format::w6::compute_hfdt_tree_id_v21(n);
  if (!computed || computed.value() != id) {
    return fail_err<HfdtNodeV21>(PE::corrupt_data, EIO, "HFDT node digest mismatch");
  }
  return res;
}

PR<void*> collect_entries_preorder(
    const Digest256& node_id, std::optional<std::uint16_t> parent_split, std::uint8_t required_bit_val,
    bool check_bit, std::size_t depth, const HfdtNodeLookupFn& lookup_fn, std::vector<HfdtNodeV21>& out) {
  if (depth > kMaxTrieRecursionDepth) return fail_err<void*>(PE::corrupt_data, ELOOP, "HFDT trie cycle");
  auto nres = fetch_verified_node(node_id, lookup_fn);
  if (!nres) return PR<void*>::failure(nres.error());
  const auto& n = nres.value();
  if (n.kind == HfdtNodeKind::empty) {
    return depth == 0U ? PR<void*>::success(nullptr)
                       : fail_err<void*>(PE::corrupt_data, EINVAL, "empty child inside HFDT branch");
  }
  if (n.kind == HfdtNodeKind::entry) {
    auto kr = format::w6::encode_hfdt_msb9_key(n.name);
    if (!kr || (check_bit && parent_split.has_value() && kr.value().bit_at(*parent_split) != required_bit_val)) {
      return fail_err<void*>(PE::corrupt_data, EINVAL, "HFDT entry violates parent split_bit");
    }
    out.push_back(n);
    return PR<void*>::success(nullptr);
  }
  if (parent_split.has_value() && n.split_bit <= *parent_split) {
    return fail_err<void*>(PE::corrupt_data, EINVAL, "HFDT split_bit not strictly increasing");
  }
  const std::size_t before_left = out.size();
  if (auto l = collect_entries_preorder(n.left_id, n.split_bit, 0U, true, depth + 1U, lookup_fn, out); !l) return l;
  const std::size_t after_left = out.size();
  if (auto r = collect_entries_preorder(n.right_id, n.split_bit, 1U, true, depth + 1U, lookup_fn, out); !r) return r;
  if (after_left == before_left || out.size() == after_left) {
    return fail_err<void*>(PE::corrupt_data, EINVAL, "empty HFDT branch side");
  }
  std::uint64_t sum = 0;
  for (std::size_t i = before_left; i != out.size(); ++i) {
    if (out[i].subtree_entries > kMaxHfdtSubtreeEntries - sum) {
      return fail_err<void*>(PE::no_space, EOVERFLOW, "HFDT directory sum overflow");
    }
    sum += out[i].subtree_entries;
    if (check_bit && parent_split.has_value()) {
      auto kr = format::w6::encode_hfdt_msb9_key(out[i].name);
      if (!kr || kr.value().bit_at(*parent_split) != required_bit_val) {
        return fail_err<void*>(PE::corrupt_data, EINVAL, "HFDT descendant violates ancestor split_bit");
      }
    }
  }
  return sum == n.subtree_entries ? PR<void*>::success(nullptr)
                                  : fail_err<void*>(PE::corrupt_data, EINVAL, "HFDT subtree_entries mismatch");
}

PR<std::vector<std::string_view>> split_relative_path(std::string_view p, bool allow_empty_root) {
  while (!p.empty() && p.front() == '/') p.remove_prefix(1U);
  while (!p.empty() && p.back() == '/') p.remove_suffix(1U);
  if (p.empty() || p == ".") {
    return allow_empty_root ? PR<std::vector<std::string_view>>::success({})
                            : fail_err<std::vector<std::string_view>>(PE::invalid_argument, EINVAL, "empty path");
  }
  std::vector<std::string_view> segs;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= p.size(); ++i) {
    if (i == p.size() || p[i] == '/') {
      const std::size_t len = i - start;
      const std::string_view seg = p.substr(start, len);
      const std::span<const format::Byte> sb(reinterpret_cast<const format::Byte*>(seg.data()), seg.size());
      if (len == 0U || !format::w6::is_safe_hfdt_filename(sb)) {
        return fail_err<std::vector<std::string_view>>(PE::invalid_argument, EINVAL, "unsafe HFDT path segment");
      }
      segs.push_back(seg);
      if (segs.size() > kMaxPathDepth) {
        return fail_err<std::vector<std::string_view>>(PE::invalid_argument, ELOOP, "HFDT path depth exceeded");
      }
      start = i + 1U;
    }
  }
  return PR<std::vector<std::string_view>>::success(std::move(segs));
}

struct DirStepLookup {
  HfdtNodeV21 entry{};
  std::uint64_t preceding_entries_in_dir{0};
};

PR<DirStepLookup> find_entry_in_dir_trie(
    const Digest256& dir_tree_id, std::string_view seg_name, const HfdtNodeLookupFn& lookup_fn) {
  const std::span<const format::Byte> sb(reinterpret_cast<const format::Byte*>(seg_name.data()), seg_name.size());
  auto kres = format::w6::encode_hfdt_msb9_key(sb);
  if (!kres) return fail_err<DirStepLookup>(PE::invalid_argument, EINVAL, "invalid HFDT filename");
  Digest256 cur_id = dir_tree_id;
  std::optional<std::uint16_t> prev_split{};
  std::uint64_t rank_offset = 0;
  for (std::size_t depth = 0; depth <= kMaxTrieRecursionDepth; ++depth) {
    auto nres = fetch_verified_node(cur_id, lookup_fn);
    if (!nres) return PR<DirStepLookup>::failure(nres.error());
    const auto& n = nres.value();
    if (n.kind == HfdtNodeKind::empty) return fail_err<DirStepLookup>(PE::not_found, ENOENT, "empty HFDT dir");
    if (n.kind == HfdtNodeKind::entry) {
      const std::string_view ename(reinterpret_cast<const char*>(n.name.data()), n.name.size());
      return ename == seg_name ? PR<DirStepLookup>::success({n, rank_offset})
                               : fail_err<DirStepLookup>(PE::not_found, ENOENT, "HFDT entry not found");
    }
    if (prev_split.has_value() && n.split_bit <= *prev_split) {
      return fail_err<DirStepLookup>(PE::corrupt_data, EINVAL, "non-increasing split_bit");
    }
    prev_split = n.split_bit;
    if (kres.value().bit_at(n.split_bit) == 0U) {
      cur_id = n.left_id;
    } else {
      auto left_node = fetch_verified_node(n.left_id, lookup_fn);
      if (!left_node) return PR<DirStepLookup>::failure(left_node.error());
      const std::uint64_t l_entries = left_node.value().subtree_entries;
      if (l_entries > kMaxHfdtSubtreeEntries - rank_offset) {
        return fail_err<DirStepLookup>(PE::no_space, EOVERFLOW, "HFDT rank overflow");
      }
      rank_offset += l_entries;
      cur_id = n.right_id;
    }
  }
  return fail_err<DirStepLookup>(PE::corrupt_data, ELOOP, "HFDT lookup exceeded trie depth");
}

}  // namespace

PR<Digest256> empty_hfdt_tree_id_v21() {
  HfdtNodeV21 empty_node;
  empty_node.kind = HfdtNodeKind::empty;
  auto id = format::w6::compute_hfdt_tree_id_v21(empty_node);
  return id ? PR<Digest256>::success(id.value())
            : fail_err<Digest256>(PE::internal_error, EINVAL, "empty HFDT hash failed");
}

PR<HfdtBuildResultV21> build_canonical_hfdt_directory(std::span<const HfdtDirEntryInputV21> entries) {
  HfdtBuildResultV21 out;
  if (entries.empty()) {
    HfdtNodeV21 empty_node;
    empty_node.kind = HfdtNodeKind::empty;
    auto id = format::w6::compute_hfdt_tree_id_v21(empty_node);
    if (!id) return fail_err<HfdtBuildResultV21>(PE::invalid_argument, EINVAL, "empty HFDT encode fail");
    out.root_tree_id = id.value();
    out.nodes.emplace_back(id.value(), std::move(empty_node));
    return PR<HfdtBuildResultV21>::success(std::move(out));
  }
  std::vector<PreparedLeaf> leaves;
  leaves.reserve(entries.size());
  for (const auto& in : entries) {
    const std::span<const format::Byte> nb(reinterpret_cast<const format::Byte*>(in.name.data()), in.name.size());
    auto kres = format::w6::encode_hfdt_msb9_key(nb);
    if (!kres || in.executable > 1U || (in.entry_kind != HfdtEntryKind::file && in.executable != 0U)) {
      return fail_err<HfdtBuildResultV21>(PE::invalid_argument, EINVAL, "invalid HFDT entry filename/executable");
    }
    std::uint64_t sub_count = 1ULL;
    if (in.entry_kind == HfdtEntryKind::dir) {
      if (in.child_dir_subtree_entries > kMaxHfdtSubtreeEntries - 1ULL) {
        return fail_err<HfdtBuildResultV21>(PE::no_space, EOVERFLOW, "HFDT subtree_entries > 2^42 - 1");
      }
      sub_count = 1ULL + in.child_dir_subtree_entries;
    } else if (in.child_dir_subtree_entries != 0ULL) {
      return fail_err<HfdtBuildResultV21>(PE::invalid_argument, EINVAL, "non-DIR child_dir_subtree_entries != 0");
    }
    HfdtNodeV21 leaf;
    leaf.kind = HfdtNodeKind::entry;
    leaf.subtree_entries = sub_count;
    leaf.name.assign(nb.begin(), nb.end());
    leaf.entry_kind = in.entry_kind;
    leaf.executable = in.executable;
    leaf.target_digest = in.target_digest;
    leaf.target_gitlink = in.target_gitlink;
    if (format::w6::validate_hfdt_node_v21(leaf).code != format::FormatErrc::none) {
      return fail_err<HfdtBuildResultV21>(PE::invalid_argument, EINVAL, "invalid HFDT leaf");
    }
    auto tid = format::w6::compute_hfdt_tree_id_v21(leaf);
    if (!tid) return fail_err<HfdtBuildResultV21>(PE::invalid_argument, EINVAL, "HFDT leaf hash failed");
    leaves.push_back({kres.value(), tid.value(), std::move(leaf)});
  }
  std::sort(leaves.begin(), leaves.end(),
            [](const PreparedLeaf& a, const PreparedLeaf& b) { return msb9_less(a.key, b.key); });
  for (std::size_t i = 1; i < leaves.size(); ++i) {
    if (leaves[i - 1].node.name == leaves[i].node.name) {
      return fail_err<HfdtBuildResultV21>(PE::already_exists, EEXIST, "duplicate filename in HFDT dir");
    }
  }
  auto root_res = build_radix_range(leaves, std::nullopt, out.nodes);
  if (!root_res) return PR<HfdtBuildResultV21>::failure(root_res.error());
  out.root_tree_id = root_res.value().first;
  out.total_subtree_entries = root_res.value().second;
  return PR<HfdtBuildResultV21>::success(std::move(out));
}

PR<std::vector<HfdtNodeV21>> list_hfdt_directory_entries(
    const Digest256& dir_tree_id, const HfdtNodeLookupFn& lookup_fn) {
  std::vector<HfdtNodeV21> entries;
  auto st = collect_entries_preorder(dir_tree_id, std::nullopt, 0U, false, 0U, lookup_fn, entries);
  return st ? PR<std::vector<HfdtNodeV21>>::success(std::move(entries))
            : PR<std::vector<HfdtNodeV21>>::failure(st.error());
}

PR<HfdtResolvedPathV21> resolve_hfdt_path_and_rank(
    const Digest256& root_tree_id, std::string_view relative_path, const HfdtNodeLookupFn& lookup_fn) {
  auto root_node = fetch_verified_node(root_tree_id, lookup_fn);
  if (!root_node) return PR<HfdtResolvedPathV21>::failure(root_node.error());
  auto segs_res = split_relative_path(relative_path, true);
  if (!segs_res) return PR<HfdtResolvedPathV21>::failure(segs_res.error());
  const auto& segs = segs_res.value();
  if (segs.empty()) {
    return PR<HfdtResolvedPathV21>::success(
        {0ULL, true, HfdtEntryKind::dir, 0U, root_tree_id, {}, root_node.value().subtree_entries});
  }
  Digest256 cur_dir_id = root_tree_id;
  std::uint64_t acc_rank = 1ULL;
  for (std::size_t i = 0; i != segs.size(); ++i) {
    auto step = find_entry_in_dir_trie(cur_dir_id, segs[i], lookup_fn);
    if (!step) return PR<HfdtResolvedPathV21>::failure(step.error());
    const auto& entry = step.value().entry;
    if (step.value().preceding_entries_in_dir > kMaxHfdtSubtreeEntries - acc_rank) {
      return fail_err<HfdtResolvedPathV21>(PE::no_space, EOVERFLOW, "HFDT pre-order rank > 2^42 - 1");
    }
    acc_rank += step.value().preceding_entries_in_dir;
    if (i + 1U == segs.size()) {
      std::uint64_t child_entries = 0ULL;
      if (entry.entry_kind == HfdtEntryKind::dir) {
        auto cd = fetch_verified_node(entry.target_digest, lookup_fn);
        if (!cd) return PR<HfdtResolvedPathV21>::failure(cd.error());
        if (entry.subtree_entries != 1ULL + cd.value().subtree_entries) {
          return fail_err<HfdtResolvedPathV21>(PE::corrupt_data, EINVAL, "HFDT DIR subtree_entries mismatch");
        }
        child_entries = cd.value().subtree_entries;
      }
      return PR<HfdtResolvedPathV21>::success(
          {acc_rank, false, entry.entry_kind, entry.executable, entry.target_digest, entry.target_gitlink, child_entries});
    }
    if (entry.entry_kind != HfdtEntryKind::dir || entry.executable != 0U) {
      return fail_err<HfdtResolvedPathV21>(PE::invalid_argument, ENOTDIR, "non-DIR ancestor along HFDT path");
    }
    auto cd = fetch_verified_node(entry.target_digest, lookup_fn);
    if (!cd) return PR<HfdtResolvedPathV21>::failure(cd.error());
    if (entry.subtree_entries != 1ULL + cd.value().subtree_entries) {
      return fail_err<HfdtResolvedPathV21>(PE::corrupt_data, EINVAL, "HFDT ancestor DIR count mismatch");
    }
    if (acc_rank >= kMaxHfdtSubtreeEntries) {
      return fail_err<HfdtResolvedPathV21>(PE::no_space, EOVERFLOW, "HFDT rank overflow descending DIR");
    }
    acc_rank += 1ULL;
    cur_dir_id = entry.target_digest;
  }
  return fail_err<HfdtResolvedPathV21>(PE::internal_error, EINVAL, "unreachable HFDT traversal");
}

PR<HfdtSubtreeReplaceResultV21> replace_hfdt_subtree_zero_io(
    const Digest256& current_root_id, std::string_view scope_path,
    const std::optional<Digest256>& expected_base_subtree, const Digest256& replacement_subtree_id,
    const HfdtNodeLookupFn& lookup_fn) {
  auto segs_res = split_relative_path(scope_path, false);
  if (!segs_res) return PR<HfdtSubtreeReplaceResultV21>::failure(segs_res.error());
  const auto& segs = segs_res.value();
  auto repl_root = fetch_verified_node(replacement_subtree_id, lookup_fn);
  if (!repl_root) return PR<HfdtSubtreeReplaceResultV21>::failure(repl_root.error());

  std::vector<Digest256> dir_chain;
  dir_chain.reserve(segs.size());
  Digest256 cur_dir = current_root_id;
  for (std::size_t i = 0; i != segs.size(); ++i) {
    dir_chain.push_back(cur_dir);
    auto step = find_entry_in_dir_trie(cur_dir, segs[i], lookup_fn);
    if (!step) {
      return fail_err<HfdtSubtreeReplaceResultV21>(PE::conflict, EAGAIN, "CAS_CONFLICT: scope_path missing");
    }
    const auto& entry = step.value().entry;
    if (entry.entry_kind != HfdtEntryKind::dir || entry.executable != 0U) {
      return fail_err<HfdtSubtreeReplaceResultV21>(PE::conflict, ENOTDIR, "CAS_CONFLICT: non-DIR ancestor/scope");
    }
    auto cn = fetch_verified_node(entry.target_digest, lookup_fn);
    if (!cn || entry.subtree_entries != 1ULL + cn.value().subtree_entries) {
      return fail_err<HfdtSubtreeReplaceResultV21>(PE::corrupt_data, EINVAL, "HFDT DIR count mismatch");
    }
    if (i + 1U == segs.size()) {
      if (expected_base_subtree.has_value() && entry.target_digest != *expected_base_subtree) {
        return fail_err<HfdtSubtreeReplaceResultV21>(PE::conflict, EAGAIN, "CAS_CONFLICT: base_subtree mismatch");
      }
    } else {
      cur_dir = entry.target_digest;
    }
  }

  HfdtSubtreeReplaceResultV21 result;
  Digest256 child_id = replacement_subtree_id;
  std::uint64_t child_count = repl_root.value().subtree_entries;
  for (std::size_t rev = segs.size(); rev != 0U; --rev) {
    const std::size_t idx = rev - 1U;
    auto entries_res = list_hfdt_directory_entries(dir_chain[idx], lookup_fn);
    if (!entries_res) return PR<HfdtSubtreeReplaceResultV21>::failure(entries_res.error());
    std::vector<HfdtDirEntryInputV21> rebuilt;
    rebuilt.reserve(entries_res.value().size());
    for (const auto& e : entries_res.value()) {
      const std::string ename(reinterpret_cast<const char*>(e.name.data()), e.name.size());
      if (ename == segs[idx]) {
        rebuilt.push_back({ename, HfdtEntryKind::dir, 0U, child_id, {}, child_count});
      } else {
        rebuilt.push_back({ename, e.entry_kind, e.executable, e.target_digest, e.target_gitlink,
                           e.entry_kind == HfdtEntryKind::dir ? (e.subtree_entries - 1ULL) : 0ULL});
      }
    }
    auto bres = build_canonical_hfdt_directory(rebuilt);
    if (!bres) return PR<HfdtSubtreeReplaceResultV21>::failure(bres.error());
    for (auto& kv : bres.value().nodes) result.new_spine_nodes.push_back(std::move(kv));
    child_id = bres.value().root_tree_id;
    child_count = bres.value().total_subtree_entries;
  }
  result.new_root_tree_id = child_id;
  result.new_root_subtree_entries = child_count;
  return PR<HfdtSubtreeReplaceResultV21>::success(std::move(result));
}

}  // namespace harnessfs::namespace_core::w6
