#include <harnessfs/git/tree/hfdt_trie.hpp>

#include <algorithm>
#include <cstring>
#include <functional>
#include <limits>
#include <unordered_set>
#include <utility>

namespace harnessfs::git::tree {
namespace {

using format::FormatErrc;
using format::FormatError;
using format::Result;
using format::w6::HfdtEntryKind;
using format::w6::HfdtMsb9Key;
using format::w6::HfdtNodeKind;
using format::w6::HfdtNodeV21;

template <class T>
[[nodiscard]] Result<T> ok_res(T val) {
  return Result<T>::success(std::move(val));
}

template <class T>
[[nodiscard]] Result<T> err_res(FormatErrc c, std::size_t off = 0, std::uint64_t ctx = 0) {
  return Result<T>::failure(c, off, ctx);
}

template <class T>
[[nodiscard]] Result<T> err_res(const FormatError& e) {
  return Result<T>::failure(e.code, e.offset, e.context);
}

[[nodiscard]] constexpr char ascii_lower(Byte b) noexcept {
  return (b >= static_cast<Byte>('A') && b <= static_cast<Byte>('Z'))
             ? static_cast<char>(b + 32U)
             : static_cast<char>(b);
}

[[nodiscard]] std::size_t hfsplus_ignorable_utf8_len(std::span<const Byte> tail) noexcept {
  if (tail.size() < 3U) return 0U;
  const Byte b0 = tail[0];
  const Byte b1 = tail[1];
  const Byte b2 = tail[2];
  if (b0 == 0xE2U && b1 == 0x80U && ((b2 >= 0x8BU && b2 <= 0x8FU) || (b2 >= 0xAAU && b2 <= 0xAEU))) return 3U;
  if (b0 == 0xE2U && b1 == 0x81U && (b2 >= 0xA0U && b2 <= 0xAFU)) return 3U;
  if (b0 == 0xEFU && b1 == 0xBBU && b2 == 0xBFU) return 3U;
  if (b0 == 0xEFU && b1 == 0xB8U && (b2 >= 0x80U && b2 <= 0x8FU)) return 3U;
  return 0U;
}

[[nodiscard]] bool matches_reserved_dot_alias(std::string_view lowered) noexcept {
  if (lowered == "." || lowered == ".." || lowered == ".git" ||
      lowered == ".hfs" || lowered == "git~1" || lowered == "hfs~1") {
    return true;
  }
  const auto has_only_dots_or_spaces = [](std::string_view suffix) noexcept {
    return !suffix.empty() && std::all_of(suffix.begin(), suffix.end(), [](char c) { return c == '.' || c == ' '; });
  };
  return (lowered.size() > 4U && lowered.starts_with(".git") && has_only_dots_or_spaces(lowered.substr(4U))) ||
         (lowered.size() > 4U && lowered.starts_with(".hfs") && has_only_dots_or_spaces(lowered.substr(4U)));
}

[[nodiscard]] HfdtEntryView to_entry_view(const Digest256& node_id, const HfdtNodeV21& n) {
  return {node_id,        n.name,          n.entry_kind,    n.executable,
          n.subtree_entries, n.target_digest, n.target_gitlink};
}

[[nodiscard]] bool same_entry_semantics(const HfdtEntryView& a, const HfdtEntryView& b) noexcept {
  return a.entry_kind == b.entry_kind && a.executable == b.executable && a.target_digest == b.target_digest &&
         a.target_gitlink == b.target_gitlink;
}

[[nodiscard]] Bytes join_repo_path(std::span<const Byte> prefix, std::span<const Byte> leaf) {
  if (prefix.empty()) return Bytes(leaf.begin(), leaf.end());
  Bytes out;
  out.reserve(prefix.size() + 1U + leaf.size());
  out.insert(out.end(), prefix.begin(), prefix.end());
  out.push_back(static_cast<Byte>('/'));
  out.insert(out.end(), leaf.begin(), leaf.end());
  return out;
}

[[nodiscard]] std::vector<std::span<const Byte>> split_path_segments(std::span<const Byte> path) {
  std::vector<std::span<const Byte>> segments;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= path.size(); ++i) {
    if (i == path.size() || path[i] == static_cast<Byte>('/')) {
      segments.push_back(path.subspan(start, i - start));
      start = i + 1U;
    }
  }
  return segments;
}

}  // namespace

std::size_t Digest256Hash::operator()(const Digest256& d) const noexcept {
  std::size_t h = 0;
  std::memcpy(&h, d.data(), sizeof(h));
  return h;
}

bool is_safe_repo_entry_name(std::span<const Byte> name) noexcept {
  if (!format::w6::is_safe_hfdt_filename(name)) return false;
  std::string raw_lower;
  raw_lower.reserve(name.size());
  for (const Byte b : name) {
    raw_lower.push_back(ascii_lower(b));
  }
  if (matches_reserved_dot_alias(raw_lower)) return false;

  std::string stripped_lower;
  stripped_lower.reserve(name.size());
  for (std::size_t i = 0; i < name.size();) {
    const std::size_t skip = hfsplus_ignorable_utf8_len(name.subspan(i));
    if (skip != 0U) {
      i += skip;
      continue;
    }
    stripped_lower.push_back(ascii_lower(name[i]));
    ++i;
  }
  return !stripped_lower.empty() && !matches_reserved_dot_alias(stripped_lower);
}

bool is_safe_repo_relative_path(std::span<const Byte> path) noexcept {
  if (!format::w6::is_valid_hfcm_scope_path(path)) return false;
  std::size_t seg_start = 0;
  for (std::size_t i = 0; i <= path.size(); ++i) {
    if (i == path.size() || path[i] == static_cast<Byte>('/')) {
      if (!is_safe_repo_entry_name(path.subspan(seg_start, i - seg_start))) return false;
      seg_start = i + 1U;
    }
  }
  return true;
}

Result<std::vector<Bytes>> pack_hfdt_nodes_into_pages(
    std::span<const HfdtNodeV21> nodes, std::size_t max_page_bytes) {
  if (max_page_bytes < kMinHfdtPhysicalPageBytes || max_page_bytes > kMaxHfdtPhysicalPageBytes) {
    return err_res<std::vector<Bytes>>(FormatErrc::invalid_field, 0, max_page_bytes);
  }
  const std::size_t max_payload_bytes = max_page_bytes - format::detail::kFramePrefixSize -
      format::detail::kFrameChecksumSize;

  std::vector<Bytes> encoded_nodes;
  encoded_nodes.reserve(nodes.size());
  for (std::size_t i = 0; i != nodes.size(); ++i) {
    if (nodes[i].kind == HfdtNodeKind::entry && !is_safe_repo_entry_name(nodes[i].name)) {
      return err_res<std::vector<Bytes>>(FormatErrc::invalid_field, i);
    }
    auto enc = format::w6::encode_hfdt_node_payload_v21(nodes[i]);
    if (!enc) return err_res<std::vector<Bytes>>(enc.error());
    encoded_nodes.push_back(std::move(enc.value()));
  }

  std::vector<Bytes> pages;
  std::size_t idx = 0;
  while (idx < encoded_nodes.size() || (nodes.empty() && pages.empty())) {
    std::size_t batch_end = idx;
    std::size_t used_payload = 2U;
    while (batch_end < encoded_nodes.size() && (batch_end - idx) < std::numeric_limits<std::uint16_t>::max()) {
      const std::size_t need = 2U + encoded_nodes[batch_end].size();
      if (used_payload + need > max_payload_bytes) break;
      used_payload += need;
      ++batch_end;
    }
    format::Writer w(used_payload);
    w.u16(static_cast<std::uint16_t>(batch_end - idx));
    for (std::size_t j = idx; j != batch_end; ++j) {
      w.var16(encoded_nodes[j]);
    }
    pages.push_back(format::detail::encode_frame(kHfdpPackedPageMagic, format::w6::kForgeV21Version, w.bytes()));
    if (nodes.empty()) break;
    idx = batch_end;
  }
  return ok_res(std::move(pages));
}

Result<std::vector<HfdtNodeV21>> unpack_hfdt_nodes_from_pages(std::span<const Bytes> pages) {
  std::vector<HfdtNodeV21> out;
  const std::size_t max_payload = kMaxHfdtPhysicalPageBytes -
                                  format::detail::kFramePrefixSize -
                                  format::detail::kFrameChecksumSize;
  for (std::size_t p = 0; p != pages.size(); ++p) {
    if (pages[p].size() > kMaxHfdtPhysicalPageBytes) {
      return err_res<std::vector<HfdtNodeV21>>(FormatErrc::size_limit, p, pages[p].size());
    }
    auto frame = format::detail::decode_frame(pages[p], kHfdpPackedPageMagic, {2, 1, 1}, max_payload);
    if (!frame) return err_res<std::vector<HfdtNodeV21>>(frame.error());
    format::detail::Reader r(frame.value().payload);
    std::uint16_t count = 0;
    if (!r.u16(count)) {
      return err_res<std::vector<HfdtNodeV21>>( FormatErrc::truncated, format::detail::kFramePrefixSize);
    }
    for (std::uint16_t i = 0; i != count; ++i) {
      Bytes rec_bytes;
      if (!r.var16(rec_bytes, format::w6::kMaxHfdtEntryPayloadBytes)) {
        return err_res<std::vector<HfdtNodeV21>>(FormatErrc::truncated,
            format::detail::kFramePrefixSize + r.position());
      }
      auto node = format::w6::decode_hfdt_node_payload_v21(rec_bytes);
      if (!node) return err_res<std::vector<HfdtNodeV21>>(node.error());
      if (node.value().kind == HfdtNodeKind::entry && !is_safe_repo_entry_name(node.value().name)) {
        return err_res<std::vector<HfdtNodeV21>>(FormatErrc::invalid_field, p, i);
      }
      out.push_back(std::move(node.value()));
    }
    if (r.remaining() != 0U) {
      return err_res<std::vector<HfdtNodeV21>>(FormatErrc::trailing_bytes,
          format::detail::kFramePrefixSize + r.position(), r.remaining());
    }
  }
  return ok_res(std::move(out));
}

HfdtTreeStore::HfdtTreeStore() {
  HfdtNodeV21 empty_node;
  empty_node.kind = HfdtNodeKind::empty;
  empty_node.subtree_entries = 0ULL;
  empty_tree_id_ = format::w6::compute_hfdt_tree_id_v21(empty_node).value();
  nodes_.emplace(empty_tree_id_, std::move(empty_node));
}

std::size_t HfdtTreeStore::node_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return nodes_.size();
}

bool HfdtTreeStore::contains(const Digest256& node_id) const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return nodes_.find(node_id) != nodes_.end();
}

Result<HfdtNodeV21> HfdtTreeStore::get_node(const Digest256& node_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  return get_node_locked(node_id);
}

Result<HfdtNodeV21> HfdtTreeStore::get_node_locked(const Digest256& node_id) const {
  const auto it = nodes_.find(node_id);
  return it == nodes_.end() ? err_res<HfdtNodeV21>(FormatErrc::invalid_field) : ok_res(it->second);
}

Result<Digest256> HfdtTreeStore::store_node_locked(const HfdtNodeV21& node) {
  if (node.kind == HfdtNodeKind::entry && !is_safe_repo_entry_name(node.name)) {
    return err_res<Digest256>(FormatErrc::invalid_field);
  }
  auto id_res = format::w6::compute_hfdt_tree_id_v21(node);
  if (id_res) {
    nodes_.emplace(id_res.value(), node);
  }
  return id_res;
}

Result<Digest256> HfdtTreeStore::ingest_node(const HfdtNodeV21& node) {
  std::lock_guard<std::mutex> lock(mu_);
  return store_node_locked(node);
}

Result<Digest256> HfdtTreeStore::ingest_wire_node(std::span<const Byte> framed_hfdt) {
  auto decoded = format::w6::decode_hfdt_v21(framed_hfdt);
  if (!decoded) return err_res<Digest256>(decoded.error());
  auto reencoded = format::w6::encode_hfdt_v21(decoded.value());
  if (!reencoded || reencoded.value().size() != framed_hfdt.size() ||
      !std::equal(reencoded.value().begin(), reencoded.value().end(),
                  framed_hfdt.begin())) {
    return err_res<Digest256>(FormatErrc::noncanonical);
  }
  return ingest_node(decoded.value());
}

void HfdtTreeStore::insert_unchecked_for_adversarial_test(const Digest256& claimed_id, const HfdtNodeV21& node) {
  std::lock_guard<std::mutex> lock(mu_);
  nodes_[claimed_id] = node;
}

FormatError HfdtTreeStore::validate_directory_trie(const Digest256& dir_root, bool validate_nested_dirs) const {
  std::lock_guard<std::mutex> lock(mu_);

  struct ValidatedTrieInfo {
    HfdtNodeKind kind{HfdtNodeKind::empty};
    std::uint16_t split_bit{0};
    std::uint64_t subtree_entries{0};
    HfdtMsb9Key rep_key{};
  };

  std::unordered_map<Digest256, ValidatedTrieInfo, Digest256Hash> memo;
  std::unordered_set<Digest256, Digest256Hash> active_trie_stack;
  std::unordered_set<Digest256, Digest256Hash> active_dir_stack;
  std::unordered_set<Digest256, Digest256Hash> verified_dirs;

  std::function<FormatError(const Digest256&)> check_dir;

  std::function<Result<ValidatedTrieInfo>(const Digest256&, bool)>
      check_trie_node = [&](const Digest256& id, bool is_root) -> Result<ValidatedTrieInfo> {
    if (active_trie_stack.find(id) != active_trie_stack.end()) {
      return err_res<ValidatedTrieInfo>(FormatErrc::noncanonical, 0, 1);
    }
    if (const auto memo_it = memo.find(id); memo_it != memo.end()) {
      if (!is_root && memo_it->second.kind == HfdtNodeKind::empty) {
        return err_res<ValidatedTrieInfo>(FormatErrc::noncanonical, 0, 0);
      }
      return ok_res(memo_it->second);
    }

    const auto node_it = nodes_.find(id);
    if (node_it == nodes_.end()) return err_res<ValidatedTrieInfo>(FormatErrc::invalid_field);
    const auto& n = node_it->second;
    if (const auto base_err = format::w6::validate_hfdt_node_v21(n, 0);
        base_err.code != FormatErrc::none) {
      return err_res<ValidatedTrieInfo>(base_err);
    }
    const auto expected_id = format::w6::compute_hfdt_tree_id_v21(n);
    if (!expected_id || expected_id.value() != id) return err_res<ValidatedTrieInfo>(FormatErrc::checksum_mismatch);

    if (n.kind == HfdtNodeKind::empty) {
      if (!is_root) return err_res<ValidatedTrieInfo>(FormatErrc::noncanonical, 0, 0);
      ValidatedTrieInfo info{n.kind, 0, 0, {}};
      memo.emplace(id, info);
      return ok_res(info);
    }

    active_trie_stack.insert(id);
    if (n.kind == HfdtNodeKind::entry) {
      if (!is_safe_repo_entry_name(n.name)) {
        active_trie_stack.erase(id);
        return err_res<ValidatedTrieInfo>(FormatErrc::invalid_field, 12);
      }
      auto key_res = format::w6::encode_hfdt_msb9_key(n.name);
      if (!key_res) {
        active_trie_stack.erase(id);
        return err_res<ValidatedTrieInfo>(key_res.error());
      }
      if (n.entry_kind == HfdtEntryKind::dir && validate_nested_dirs) {
        const auto child_it = nodes_.find(n.target_digest);
        if (child_it == nodes_.end()) {
          active_trie_stack.erase(id);
          return err_res<ValidatedTrieInfo>(FormatErrc::invalid_field, 18 + n.name.size());
        }
        if (const auto child_err = check_dir(n.target_digest);
            child_err.code != FormatErrc::none) {
          active_trie_stack.erase(id);
          return err_res<ValidatedTrieInfo>(child_err);
        }
        const std::uint64_t child_count = child_it->second.subtree_entries;
        if (child_count >= format::w6::kMaxHfdtSubtreeEntries || n.subtree_entries != 1ULL + child_count) {
          active_trie_stack.erase(id);
          return err_res<ValidatedTrieInfo>(child_count >= format::w6::kMaxHfdtSubtreeEntries
                  ? FormatErrc::size_limit
                  : FormatErrc::noncanonical, 4, n.subtree_entries);
        }
      }
      active_trie_stack.erase(id);
      ValidatedTrieInfo info{n.kind, 0, n.subtree_entries, key_res.value()};
      memo.emplace(id, info);
      return ok_res(info);
    }

    auto left_res = check_trie_node(n.left_id, false);
    if (!left_res) {
      active_trie_stack.erase(id);
      return left_res;
    }
    auto right_res = check_trie_node(n.right_id, false);
    active_trie_stack.erase(id);
    if (!right_res) return right_res;

    const auto& left_info = left_res.value();
    const auto& right_info = right_res.value();
    if ((left_info.kind == HfdtNodeKind::branch && left_info.split_bit <= n.split_bit) ||
        (right_info.kind == HfdtNodeKind::branch && right_info.split_bit <= n.split_bit)) {
      return err_res<ValidatedTrieInfo>(FormatErrc::noncanonical, 12, n.split_bit);
    }

    const auto first_diff = format::w6::hfdt_first_differing_bit(left_info.rep_key, right_info.rep_key);
    if (!first_diff.has_value() || *first_diff != n.split_bit || left_info.rep_key.bit_at(n.split_bit) != 0U ||
        right_info.rep_key.bit_at(n.split_bit) != 1U) {
      return err_res<ValidatedTrieInfo>(FormatErrc::noncanonical, 12, n.split_bit);
    }

    if (left_info.subtree_entries >
        format::w6::kMaxHfdtSubtreeEntries - right_info.subtree_entries) {
      return err_res<ValidatedTrieInfo>(FormatErrc::size_limit, 4, n.subtree_entries);
    }
    if (n.subtree_entries != left_info.subtree_entries + right_info.subtree_entries) {
      return err_res<ValidatedTrieInfo>(FormatErrc::noncanonical, 4, n.subtree_entries);
    }

    ValidatedTrieInfo info{n.kind, n.split_bit, n.subtree_entries, left_info.rep_key};
    memo.emplace(id, info);
    return ok_res(info);
  };

  check_dir = [&](const Digest256& d_id) -> FormatError {
    if (verified_dirs.find(d_id) != verified_dirs.end()) {
      return {};
    }
    if (!active_dir_stack.insert(d_id).second) {
      return {FormatErrc::noncanonical, 0, 2};
    }
    const auto res = check_trie_node(d_id, true);
    active_dir_stack.erase(d_id);
    if (!res) return res.error();
    verified_dirs.insert(d_id);
    return {};
  };

  return check_dir(dir_root);
}

Result<HfdtMsb9Key> HfdtTreeStore::representative_key_locked(const Digest256& node_id) const {
  Digest256 cur = node_id;
  for (std::size_t depth = 0; depth <= format::w6::kMaxHfdtMsb9Bits; ++depth) {
    auto node_res = get_node_locked(cur);
    if (!node_res) return err_res<HfdtMsb9Key>(node_res.error());
    const auto& n = node_res.value();
    if (n.kind == HfdtNodeKind::entry) return format::w6::encode_hfdt_msb9_key(n.name);
    if (n.kind != HfdtNodeKind::branch) return err_res<HfdtMsb9Key>(FormatErrc::invalid_field);
    cur = n.left_id;
  }
  return err_res<HfdtMsb9Key>(FormatErrc::noncanonical);
}

Result<Digest256> HfdtTreeStore::make_branch_locked(std::uint16_t split_bit, const Digest256& left_id,
    const Digest256& right_id) {
  auto left_res = get_node_locked(left_id);
  if (!left_res) return err_res<Digest256>(left_res.error());
  auto right_res = get_node_locked(right_id);
  if (!right_res) return err_res<Digest256>(right_res.error());
  const std::uint64_t l_cnt = left_res.value().subtree_entries;
  const std::uint64_t r_cnt = right_res.value().subtree_entries;
  if (l_cnt == 0ULL || r_cnt == 0ULL) return err_res<Digest256>(FormatErrc::invalid_field);
  if (l_cnt > format::w6::kMaxHfdtSubtreeEntries - r_cnt) return err_res<Digest256>(FormatErrc::size_limit, 4, l_cnt);
  HfdtNodeV21 branch;
  branch.kind = HfdtNodeKind::branch;
  branch.split_bit = split_bit;
  branch.left_id = left_id;
  branch.right_id = right_id;
  branch.subtree_entries = l_cnt + r_cnt;
  return store_node_locked(branch);
}

Result<Digest256> HfdtTreeStore::upsert_node_locked(const Digest256& node_id, const HfdtNodeV21& entry_node,
    const HfdtMsb9Key& entry_key) {
  auto cur_res = get_node_locked(node_id);
  if (!cur_res) return err_res<Digest256>(cur_res.error());
  const auto& cur = cur_res.value();
  if (cur.kind == HfdtNodeKind::empty) return store_node_locked(entry_node);
  if (cur.kind == HfdtNodeKind::entry) {
    if (cur.name == entry_node.name) return store_node_locked(entry_node);
    auto cur_key = format::w6::encode_hfdt_msb9_key(cur.name);
    if (!cur_key) return err_res<Digest256>(cur_key.error());
    const auto diff_bit = format::w6::hfdt_first_differing_bit(cur_key.value(), entry_key);
    if (!diff_bit.has_value()) return err_res<Digest256>(FormatErrc::noncanonical);
    auto new_leaf_id = store_node_locked(entry_node);
    if (!new_leaf_id) return new_leaf_id;
    return entry_key.bit_at(*diff_bit) == 0U
               ? make_branch_locked(*diff_bit, new_leaf_id.value(), node_id)
               : make_branch_locked(*diff_bit, node_id, new_leaf_id.value());
  }

  auto rep_key = representative_key_locked(node_id);
  if (!rep_key) return err_res<Digest256>(rep_key.error());
  const auto diff_bit = format::w6::hfdt_first_differing_bit(rep_key.value(), entry_key);
  if (diff_bit.has_value() && *diff_bit < cur.split_bit) {
    auto new_leaf_id = store_node_locked(entry_node);
    if (!new_leaf_id) return new_leaf_id;
    return entry_key.bit_at(*diff_bit) == 0U
               ? make_branch_locked(*diff_bit, new_leaf_id.value(), node_id)
               : make_branch_locked(*diff_bit, node_id, new_leaf_id.value());
  }

  if (entry_key.bit_at(cur.split_bit) == 0U) {
    auto new_left = upsert_node_locked(cur.left_id, entry_node, entry_key);
    if (!new_left) return new_left;
    return new_left.value() == cur.left_id
               ? ok_res(node_id)
               : make_branch_locked(cur.split_bit, new_left.value(), cur.right_id);
  }

  auto new_right = upsert_node_locked(cur.right_id, entry_node, entry_key);
  if (!new_right) return new_right;
  return new_right.value() == cur.right_id
             ? ok_res(node_id)
             : make_branch_locked(cur.split_bit, cur.left_id, new_right.value());
}

Result<Digest256> HfdtTreeStore::erase_node_locked(const Digest256& node_id, std::span<const Byte> target_name,
    const HfdtMsb9Key& target_key) {
  auto cur_res = get_node_locked(node_id);
  if (!cur_res) return err_res<Digest256>(cur_res.error());
  const auto& cur = cur_res.value();
  if (cur.kind == HfdtNodeKind::empty) return ok_res(empty_tree_id_);
  if (cur.kind == HfdtNodeKind::entry) {
    return (cur.name.size() == target_name.size() &&
            std::equal(cur.name.begin(), cur.name.end(), target_name.begin()))
               ? ok_res(empty_tree_id_)
               : ok_res(node_id);
  }

  auto rep_key = representative_key_locked(node_id);
  if (!rep_key) return err_res<Digest256>(rep_key.error());
  const auto diff_bit = format::w6::hfdt_first_differing_bit(rep_key.value(), target_key);
  if (diff_bit.has_value() && *diff_bit < cur.split_bit) return ok_res(node_id);

  if (target_key.bit_at(cur.split_bit) == 0U) {
    auto new_left = erase_node_locked(cur.left_id, target_name, target_key);
    if (!new_left || new_left.value() == cur.left_id) return new_left ? ok_res(node_id) : new_left;
    return new_left.value() == empty_tree_id_
               ? ok_res(cur.right_id)
               : make_branch_locked(cur.split_bit, new_left.value(), cur.right_id);
  }

  auto new_right = erase_node_locked(cur.right_id, target_name, target_key);
  if (!new_right || new_right.value() == cur.right_id) return new_right ? ok_res(node_id) : new_right;
  return new_right.value() == empty_tree_id_
             ? ok_res(cur.left_id)
             : make_branch_locked(cur.split_bit, cur.left_id, new_right.value());
}

Result<std::optional<HfdtEntryView>> HfdtTreeStore::lookup_entry(
    const Digest256& dir_root, std::span<const Byte> name) const {
  if (!is_safe_repo_entry_name(name)) return err_res<std::optional<HfdtEntryView>>(FormatErrc::invalid_field);
  auto key_res = format::w6::encode_hfdt_msb9_key(name);
  if (!key_res) return err_res<std::optional<HfdtEntryView>>(key_res.error());

  std::lock_guard<std::mutex> lock(mu_);
  Digest256 cur_id = dir_root;
  std::int32_t prev_split = -1;
  for (std::size_t depth = 0; depth <= format::w6::kMaxHfdtMsb9Bits; ++depth) {
    auto node_res = get_node_locked(cur_id);
    if (!node_res) return err_res<std::optional<HfdtEntryView>>(node_res.error());
    const auto& n = node_res.value();
    if (n.kind == HfdtNodeKind::empty) return ok_res<std::optional<HfdtEntryView>>(std::nullopt);
    if (n.kind == HfdtNodeKind::entry) {
      if (n.name.size() == name.size() && std::equal(n.name.begin(), n.name.end(), name.begin())) {
        return ok_res<std::optional<HfdtEntryView>>(to_entry_view(cur_id, n));
      }
      return ok_res<std::optional<HfdtEntryView>>(std::nullopt);
    }
    if (static_cast<std::int32_t>(n.split_bit) <= prev_split) {
      return err_res<std::optional<HfdtEntryView>>(FormatErrc::noncanonical);
    }
    prev_split = static_cast<std::int32_t>(n.split_bit);
    cur_id = (key_res.value().bit_at(n.split_bit) == 0U) ? n.left_id : n.right_id;
  }
  return err_res<std::optional<HfdtEntryView>>(FormatErrc::noncanonical);
}

Result<Digest256> HfdtTreeStore::upsert_entry(const Digest256& dir_root, const HfdtEntrySpec& spec) {
  if (!is_safe_repo_entry_name(spec.name)) return err_res<Digest256>(FormatErrc::invalid_field);
  auto key_res = format::w6::encode_hfdt_msb9_key(spec.name);
  if (!key_res) return err_res<Digest256>(key_res.error());

  std::lock_guard<std::mutex> lock(mu_);
  HfdtNodeV21 entry;
  entry.kind = HfdtNodeKind::entry;
  entry.name = spec.name;
  entry.entry_kind = spec.entry_kind;
  entry.executable = spec.executable;
  if (spec.entry_kind == HfdtEntryKind::dir) {
    auto child_dir = get_node_locked(spec.target_digest);
    if (!child_dir) return err_res<Digest256>(FormatErrc::invalid_field);
    if (child_dir.value().subtree_entries >= format::w6::kMaxHfdtSubtreeEntries) {
      return err_res<Digest256>(FormatErrc::size_limit, 4, child_dir.value().subtree_entries);
    }
    entry.subtree_entries = 1ULL + child_dir.value().subtree_entries;
    entry.target_digest = spec.target_digest;
  } else if (spec.entry_kind == HfdtEntryKind::gitlink) {
    entry.subtree_entries = 1ULL;
    entry.target_gitlink = spec.target_gitlink;
  } else {
    entry.subtree_entries = 1ULL;
    entry.target_digest = spec.target_digest;
  }

  if (const auto err = format::w6::validate_hfdt_node_v21(entry, 0);
      err.code != FormatErrc::none) {
    return err_res<Digest256>(err);
  }
  return upsert_node_locked(dir_root, entry, key_res.value());
}

Result<Digest256> HfdtTreeStore::erase_entry(const Digest256& dir_root, std::span<const Byte> name) {
  if (!is_safe_repo_entry_name(name)) return err_res<Digest256>(FormatErrc::invalid_field);
  auto key_res = format::w6::encode_hfdt_msb9_key(name);
  if (!key_res) return err_res<Digest256>(key_res.error());
  std::lock_guard<std::mutex> lock(mu_);
  return erase_node_locked(dir_root, name, key_res.value());
}

Result<std::vector<HfdtEntryView>> HfdtTreeStore::list_entries(const Digest256& dir_root) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<HfdtEntryView> out;

  std::function<FormatError(const Digest256&, std::int32_t)> visit =
      [&](const Digest256& id, std::int32_t min_split) -> FormatError {
    auto n_res = get_node_locked(id);
    if (!n_res) return n_res.error();
    const auto& n = n_res.value();
    if (n.kind == HfdtNodeKind::empty) {
      return {};
    }
    if (n.kind == HfdtNodeKind::entry) {
      out.push_back(to_entry_view(id, n));
      return {};
    }
    if (static_cast<std::int32_t>(n.split_bit) <= min_split) {
      return {FormatErrc::noncanonical, 12, n.split_bit};
    }
    const auto err = visit(n.left_id, n.split_bit);
    return err.code != FormatErrc::none ? err : visit(n.right_id, n.split_bit);
  };

  const auto err = visit(dir_root, -1);
  return err.code != FormatErrc::none
             ? err_res<std::vector<HfdtEntryView>>(err)
             : ok_res(std::move(out));
}

Result<std::vector<HfdtNodeV21>> HfdtTreeStore::export_reachable_nodes(
    const Digest256& root_id, bool include_nested_dirs) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<HfdtNodeV21> out;
  std::unordered_set<Digest256, Digest256Hash> seen;

  std::function<FormatError(const Digest256&)> dfs = [&](const Digest256& id) -> FormatError {
    if (!seen.insert(id).second) {
      return {};
    }
    auto n_res = get_node_locked(id);
    if (!n_res) return n_res.error();
    const auto& n = n_res.value();
    out.push_back(n);
    if (n.kind == HfdtNodeKind::branch) {
      const auto err = dfs(n.left_id);
      return err.code != FormatErrc::none ? err : dfs(n.right_id);
    }
    if (n.kind == HfdtNodeKind::entry && n.entry_kind == HfdtEntryKind::dir && include_nested_dirs) {
      return dfs(n.target_digest);
    }
    return {};
  };

  const auto err = dfs(root_id);
  return err.code != FormatErrc::none ? err_res<std::vector<HfdtNodeV21>>(err) : ok_res(std::move(out));
}

Result<HfdtDiffReport> HfdtTreeStore::diff_directories(const Digest256& old_dir, const Digest256& new_dir) const {
  std::lock_guard<std::mutex> lock(mu_);
  HfdtDiffReport report;

  std::function<FormatError(const Digest256&, HfdtDiffKind)> emit_all_entries =
      [&](const Digest256& sub_id, HfdtDiffKind kind) -> FormatError {
    auto n_res = get_node_locked(sub_id);
    if (!n_res) return n_res.error();
    ++report.visited_nodes;
    const auto& n = n_res.value();
    if (n.kind == HfdtNodeKind::empty) {
      return {};
    }
    if (n.kind == HfdtNodeKind::entry) {
      HfdtDiffChange ch{kind, n.name, std::nullopt, std::nullopt};
      if (kind == HfdtDiffKind::removed) {
        ch.old_entry = to_entry_view(sub_id, n);
      } else {
        ch.new_entry = to_entry_view(sub_id, n);
      }
      report.changes.push_back(std::move(ch));
      return {};
    }
    const auto err = emit_all_entries(n.left_id, kind);
    return err.code != FormatErrc::none ? err : emit_all_entries(n.right_id, kind);
  };

  std::function<FormatError(const Digest256&, const Digest256&)> diff_subtrie =
      [&](const Digest256& lhs_id, const Digest256& rhs_id) -> FormatError {
    if (lhs_id == rhs_id) {
      ++report.skipped_identical_subtrees;
      return {};
    }
    auto lhs_res = get_node_locked(lhs_id);
    auto rhs_res = get_node_locked(rhs_id);
    if (!lhs_res || !rhs_res) return lhs_res ? rhs_res.error() : lhs_res.error();
    ++report.visited_nodes;
    const auto& lhs = lhs_res.value();
    const auto& rhs = rhs_res.value();

    if (lhs.kind == HfdtNodeKind::empty) return emit_all_entries(rhs_id, HfdtDiffKind::added);
    if (rhs.kind == HfdtNodeKind::empty) return emit_all_entries(lhs_id, HfdtDiffKind::removed);

    if (lhs.kind == HfdtNodeKind::entry && rhs.kind == HfdtNodeKind::entry) {
      const auto lhs_view = to_entry_view(lhs_id, lhs);
      const auto rhs_view = to_entry_view(rhs_id, rhs);
      if (lhs.name == rhs.name) {
        if (!same_entry_semantics(lhs_view, rhs_view)) {
          report.changes.push_back({HfdtDiffKind::modified, lhs.name, lhs_view, rhs_view});
        }
        return {};
      }
      if (std::lexicographical_compare(lhs.name.begin(), lhs.name.end(), rhs.name.begin(), rhs.name.end())) {
        report.changes.push_back({HfdtDiffKind::removed, lhs.name, lhs_view, std::nullopt});
        report.changes.push_back({HfdtDiffKind::added, rhs.name, std::nullopt, rhs_view});
      } else {
        report.changes.push_back({HfdtDiffKind::added, rhs.name, std::nullopt, rhs_view});
        report.changes.push_back({HfdtDiffKind::removed, lhs.name, lhs_view, std::nullopt});
      }
      return {};
    }

    auto lhs_rep = representative_key_locked(lhs_id);
    auto rhs_rep = representative_key_locked(rhs_id);
    if (!lhs_rep || !rhs_rep) {
      return {FormatErrc::invalid_field};
    }
    const auto rep_diff = format::w6::hfdt_first_differing_bit(lhs_rep.value(), rhs_rep.value());
    const std::uint16_t lhs_split = lhs.kind == HfdtNodeKind::branch
            ? lhs.split_bit
            : std::numeric_limits<std::uint16_t>::max();
    const std::uint16_t rhs_split = rhs.kind == HfdtNodeKind::branch
            ? rhs.split_bit
            : std::numeric_limits<std::uint16_t>::max();

    if (rep_diff.has_value() && *rep_diff < std::min(lhs_split, rhs_split)) {
      if (lhs_rep.value().bit_at(*rep_diff) == 0U) {
        const auto err = emit_all_entries(lhs_id, HfdtDiffKind::removed);
        return err.code != FormatErrc::none
                   ? err
                   : emit_all_entries(rhs_id, HfdtDiffKind::added);
      }
      const auto err = emit_all_entries(rhs_id, HfdtDiffKind::added);
      return err.code != FormatErrc::none
                 ? err
                 : emit_all_entries(lhs_id, HfdtDiffKind::removed);
    }

    if (lhs_split == rhs_split) {
      const auto err = diff_subtrie(lhs.left_id, rhs.left_id);
      return err.code != FormatErrc::none
                 ? err
                 : diff_subtrie(lhs.right_id, rhs.right_id);
    }
    if (lhs_split < rhs_split) {
      if (rhs_rep.value().bit_at(lhs.split_bit) == 0U) {
        const auto err = diff_subtrie(lhs.left_id, rhs_id);
        return err.code != FormatErrc::none
                   ? err
                   : emit_all_entries(lhs.right_id, HfdtDiffKind::removed);
      }
      const auto err = emit_all_entries(lhs.left_id, HfdtDiffKind::removed);
      return err.code != FormatErrc::none
                 ? err
                 : diff_subtrie(lhs.right_id, rhs_id);
    }
    if (lhs_rep.value().bit_at(rhs.split_bit) == 0U) {
      const auto err = diff_subtrie(lhs_id, rhs.left_id);
      return err.code != FormatErrc::none
                 ? err
                 : emit_all_entries(rhs.right_id, HfdtDiffKind::added);
    }
    const auto err = emit_all_entries(rhs.left_id, HfdtDiffKind::added);
    return err.code != FormatErrc::none ? err : diff_subtrie(lhs_id, rhs.right_id);
  };

  const auto err = diff_subtrie(old_dir, new_dir);
  return err.code != FormatErrc::none ? err_res<HfdtDiffReport>(err) : ok_res(std::move(report));
}

Result<std::optional<HfdtEntryView>> HfdtTreeStore::lookup_path(
    const Digest256& repo_root, std::span<const Byte> repo_path) const {
  if (!is_safe_repo_relative_path(repo_path)) return err_res<std::optional<HfdtEntryView>>(FormatErrc::invalid_field);
  const auto segments = split_path_segments(repo_path);
  Digest256 cur_dir = repo_root;
  for (std::size_t i = 0; i != segments.size(); ++i) {
    auto found = lookup_entry(cur_dir, segments[i]);
    if (!found || !found.value().has_value() || i + 1U == segments.size()) return found;
    if (found.value()->entry_kind != HfdtEntryKind::dir) return ok_res<std::optional<HfdtEntryView>>(std::nullopt);
    cur_dir = found.value()->target_digest;
  }
  return ok_res<std::optional<HfdtEntryView>>(std::nullopt);
}

Result<Digest256> HfdtTreeStore::upsert_path(const Digest256& repo_root, std::span<const Byte> repo_path,
                                             const HfdtEntrySpec& leaf_spec) {
  if (!is_safe_repo_relative_path(repo_path)) return err_res<Digest256>(FormatErrc::invalid_field);
  const auto segments = split_path_segments(repo_path);
  if (!leaf_spec.name.empty() && (leaf_spec.name.size() != segments.back().size() ||
       !std::equal(leaf_spec.name.begin(), leaf_spec.name.end(), segments.back().begin()))) {
    return err_res<Digest256>(FormatErrc::invalid_field);
  }

  std::vector<Digest256> dir_chain{repo_root};
  dir_chain.reserve(segments.size());
  for (std::size_t i = 0; i + 1U < segments.size(); ++i) {
    auto found = lookup_entry(dir_chain.back(), segments[i]);
    if (!found) return err_res<Digest256>(found.error());
    if (!found.value().has_value()) {
      dir_chain.push_back(empty_tree_id_);
    } else if (found.value()->entry_kind == HfdtEntryKind::dir) {
      dir_chain.push_back(found.value()->target_digest);
    } else {
      return err_res<Digest256>(FormatErrc::invalid_field, i);
    }
  }

  HfdtEntrySpec resolved_leaf = leaf_spec;
  resolved_leaf.name.assign(segments.back().begin(), segments.back().end());
  auto cur_root = upsert_entry(dir_chain.back(), resolved_leaf);
  for (std::size_t i = segments.size() - 1U; cur_root && i > 0U; --i) {
    HfdtEntrySpec dir_spec{
        Bytes(segments[i - 1U].begin(), segments[i - 1U].end()), HfdtEntryKind::dir, 0U, cur_root.value(), {}};
    cur_root = upsert_entry(dir_chain[i - 1U], dir_spec);
  }
  return cur_root;
}

Result<Digest256> HfdtTreeStore::erase_path(const Digest256& repo_root, std::span<const Byte> repo_path,
                                            bool prune_empty_ancestors) {
  if (!is_safe_repo_relative_path(repo_path)) return err_res<Digest256>(FormatErrc::invalid_field);
  const auto segments = split_path_segments(repo_path);
  std::vector<Digest256> dir_chain{repo_root};
  dir_chain.reserve(segments.size());

  for (std::size_t i = 0; i + 1U < segments.size(); ++i) {
    auto found = lookup_entry(dir_chain.back(), segments[i]);
    if (!found) return err_res<Digest256>(found.error());
    if (!found.value().has_value() || found.value()->entry_kind != HfdtEntryKind::dir) return ok_res(repo_root);
    dir_chain.push_back(found.value()->target_digest);
  }

  auto updated = erase_entry(dir_chain.back(), segments.back());
  if (!updated || updated.value() == dir_chain.back()) return updated ? ok_res(repo_root) : updated;

  Digest256 cur_child = updated.value();
  for (std::size_t i = segments.size() - 1U; i > 0U; --i) {
    auto next = (prune_empty_ancestors && cur_child == empty_tree_id_)
            ? erase_entry(dir_chain[i - 1U], segments[i - 1U])
            : upsert_entry(dir_chain[i - 1U],
                  {Bytes(segments[i - 1U].begin(), segments[i - 1U].end()), HfdtEntryKind::dir,
                   0U, cur_child, {}});
    if (!next) return next;
    cur_child = next.value();
  }
  return ok_res(cur_child);
}

Result<Digest256> HfdtTreeStore::extract_subtree(const Digest256& repo_root, std::span<const Byte> scope_path) const {
  if (!is_safe_repo_relative_path(scope_path)) return err_res<Digest256>(FormatErrc::invalid_field);
  const auto segments = split_path_segments(scope_path);
  Digest256 cur_dir = repo_root;
  for (std::size_t i = 0; i != segments.size(); ++i) {
    auto found = lookup_entry(cur_dir, segments[i]);
    if (!found) return err_res<Digest256>(found.error());
    if (!found.value().has_value() || found.value()->entry_kind != HfdtEntryKind::dir) {
      return err_res<Digest256>(FormatErrc::invalid_field, i);
    }
    cur_dir = found.value()->target_digest;
  }
  return ok_res(cur_dir);
}

Result<Digest256> HfdtTreeStore::replace_subtree(const Digest256& repo_root, std::span<const Byte> scope_path,
    const Digest256& new_subtree_root, std::optional<Digest256> expected_base_subtree) {
  if (!is_safe_repo_relative_path(scope_path) || !contains(new_subtree_root)) {
    return err_res<Digest256>(FormatErrc::invalid_field);
  }
  if (const auto err = validate_directory_trie(new_subtree_root, true);
      err.code != FormatErrc::none) {
    return err_res<Digest256>(err);
  }

  const auto segments = split_path_segments(scope_path);
  std::vector<Digest256> dir_chain{repo_root};
  dir_chain.reserve(segments.size() + 1U);

  for (std::size_t i = 0; i != segments.size(); ++i) {
    auto found = lookup_entry(dir_chain.back(), segments[i]);
    if (!found) return err_res<Digest256>(found.error());
    if (!found.value().has_value()) {
      if (i + 1U == segments.size() && !expected_base_subtree.has_value()) {
        dir_chain.push_back(empty_tree_id_);
        break;
      }
      return err_res<Digest256>(FormatErrc::invalid_field, i);
    }
    if (found.value()->entry_kind != HfdtEntryKind::dir) return err_res<Digest256>(FormatErrc::invalid_field, i);
    dir_chain.push_back(found.value()->target_digest);
  }

  if (expected_base_subtree.has_value() && dir_chain.back() != *expected_base_subtree) {
    return err_res<Digest256>(FormatErrc::noncanonical);
  }

  Digest256 cur_child = new_subtree_root;
  for (std::size_t i = segments.size(); i > 0U; --i) {
    auto next = upsert_entry(dir_chain[i - 1U],
        {Bytes(segments[i - 1U].begin(), segments[i - 1U].end()), HfdtEntryKind::dir,
         0U, cur_child, {}});
    if (!next) return next;
    cur_child = next.value();
  }
  return ok_res(cur_child);
}

Result<HfdtDiffReport> HfdtTreeStore::diff_trees(
    const Digest256& old_repo_root, const Digest256& new_repo_root) const {
  HfdtDiffReport aggregate;

  std::function<FormatError(const Digest256&, const Digest256&, std::span<const Byte>)>
      walk = [&](const Digest256& old_dir, const Digest256& new_dir, std::span<const Byte> prefix) -> FormatError {
    if (old_dir == new_dir) {
      ++aggregate.skipped_identical_subtrees;
      return {};
    }
    auto dir_diff = diff_directories(old_dir, new_dir);
    if (!dir_diff) return dir_diff.error();
    aggregate.visited_nodes += dir_diff.value().visited_nodes;
    aggregate.skipped_identical_subtrees += dir_diff.value().skipped_identical_subtrees;

    for (auto& ch : dir_diff.value().changes) {
      const Bytes full_path = join_repo_path(prefix, ch.path);
      if (ch.kind == HfdtDiffKind::modified && ch.old_entry->entry_kind == HfdtEntryKind::dir &&
          ch.new_entry->entry_kind == HfdtEntryKind::dir) {
        if (const auto err = walk(ch.old_entry->target_digest, ch.new_entry->target_digest, full_path);
            err.code != FormatErrc::none) {
          return err;
        }
        continue;
      }
      ch.path = full_path;
      aggregate.changes.push_back(ch);
      if (ch.kind == HfdtDiffKind::added && ch.new_entry->entry_kind == HfdtEntryKind::dir) {
        if (const auto err = walk(empty_tree_id_, ch.new_entry->target_digest, full_path);
            err.code != FormatErrc::none) {
          return err;
        }
      } else if (ch.kind == HfdtDiffKind::removed && ch.old_entry->entry_kind == HfdtEntryKind::dir) {
        if (const auto err = walk(ch.old_entry->target_digest, empty_tree_id_, full_path);
            err.code != FormatErrc::none) {
          return err;
        }
      }
    }
    return {};
  };

  const auto err = walk(old_repo_root, new_repo_root, {});
  return err.code != FormatErrc::none ? err_res<HfdtDiffReport>(err) : ok_res(std::move(aggregate));
}

Result<std::uint64_t> HfdtTreeStore::resolve_preorder_rank(
    const Digest256& repo_root, std::span<const Byte> repo_path) const {
  if (!is_safe_repo_relative_path(repo_path)) return err_res<std::uint64_t>(FormatErrc::invalid_field);
  const auto segments = split_path_segments(repo_path);
  std::lock_guard<std::mutex> lock(mu_);

  std::uint64_t rank = 0ULL;
  Digest256 cur_dir = repo_root;
  for (std::size_t seg_idx = 0; seg_idx != segments.size(); ++seg_idx) {
    const auto seg = segments[seg_idx];
    auto key_res = format::w6::encode_hfdt_msb9_key(seg);
    if (!key_res) return err_res<std::uint64_t>(key_res.error());
    Digest256 cur_node_id = cur_dir;
    std::int32_t prev_split = -1;
    bool matched = false;
    for (std::size_t depth = 0; depth <= format::w6::kMaxHfdtMsb9Bits;
         ++depth) {
      auto n_res = get_node_locked(cur_node_id);
      if (!n_res) return err_res<std::uint64_t>(n_res.error());
      const auto& n = n_res.value();
      if (n.kind == HfdtNodeKind::empty) return err_res<std::uint64_t>(FormatErrc::invalid_field, seg_idx);
      if (n.kind == HfdtNodeKind::entry) {
        if (n.name.size() != seg.size() || !std::equal(n.name.begin(), n.name.end(), seg.begin())) {
          return err_res<std::uint64_t>(FormatErrc::invalid_field, seg_idx);
        }
        if (rank >= format::w6::kMaxHfdtSubtreeEntries) {
          return err_res<std::uint64_t>(FormatErrc::size_limit, seg_idx, rank);
        }
        rank += 1ULL;
        if (seg_idx + 1U < segments.size()) {
          if (n.entry_kind != HfdtEntryKind::dir) return err_res<std::uint64_t>(FormatErrc::invalid_field, seg_idx);
          cur_dir = n.target_digest;
        }
        matched = true;
        break;
      }
      if (static_cast<std::int32_t>(n.split_bit) <= prev_split) {
        return err_res<std::uint64_t>(FormatErrc::noncanonical);
      }
      prev_split = static_cast<std::int32_t>(n.split_bit);
      if (key_res.value().bit_at(n.split_bit) == 0U) {
        cur_node_id = n.left_id;
      } else {
        auto left_res = get_node_locked(n.left_id);
        if (!left_res) return err_res<std::uint64_t>(left_res.error());
        if (rank > format::w6::kMaxHfdtSubtreeEntries -
                       left_res.value().subtree_entries) {
          return err_res<std::uint64_t>(FormatErrc::size_limit, seg_idx, rank);
        }
        rank += left_res.value().subtree_entries;
        cur_node_id = n.right_id;
      }
    }
    if (!matched) return err_res<std::uint64_t>(FormatErrc::noncanonical);
  }
  return ok_res(rank);
}

}  // namespace harnessfs::git::tree
