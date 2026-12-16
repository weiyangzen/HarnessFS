#pragma once

#include <harnessfs/format/codec.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace harnessfs::git::tree {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = platform::crypto::Digest256;

inline constexpr std::array<Byte, 4> kHfdpPackedPageMagic{'H', 'F', 'D', 'P'};
inline constexpr std::size_t kMinHfdtPhysicalPageBytes = 16U * 1024U;
inline constexpr std::size_t kMaxHfdtPhysicalPageBytes = 64U * 1024U;

struct Digest256Hash {
  [[nodiscard]] std::size_t operator()(const Digest256& d) const noexcept;
};

[[nodiscard]] bool is_safe_repo_entry_name(std::span<const Byte> name) noexcept;
[[nodiscard]] inline bool is_safe_repo_entry_name(std::string_view name) noexcept {
  return is_safe_repo_entry_name(std::span<const Byte>(reinterpret_cast<const Byte*>(name.data()), name.size()));
}

[[nodiscard]] bool is_safe_repo_relative_path(std::span<const Byte> path) noexcept;
[[nodiscard]] inline bool is_safe_repo_relative_path(std::string_view path) noexcept {
  return is_safe_repo_relative_path(std::span<const Byte>(reinterpret_cast<const Byte*>(path.data()), path.size()));
}

struct HfdtEntrySpec {
  Bytes name{};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::file};
  std::uint8_t executable{0};
  Digest256 target_digest{};
  format::w6::GitOidV21 target_gitlink{};

  friend bool operator==(const HfdtEntrySpec&, const HfdtEntrySpec&) = default;
};

struct HfdtEntryView {
  Digest256 node_id{};
  Bytes name{};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::file};
  std::uint8_t executable{0};
  std::uint64_t subtree_entries{0};
  Digest256 target_digest{};
  format::w6::GitOidV21 target_gitlink{};

  friend bool operator==(const HfdtEntryView&, const HfdtEntryView&) = default;
};

enum class HfdtDiffKind : std::uint8_t {
  added = 1, removed = 2, modified = 3,
};

struct HfdtDiffChange {
  HfdtDiffKind kind{HfdtDiffKind::modified};
  Bytes path{};
  std::optional<HfdtEntryView> old_entry{};
  std::optional<HfdtEntryView> new_entry{};
};

struct HfdtDiffReport {
  std::vector<HfdtDiffChange> changes{};
  std::size_t visited_nodes{0};
  std::size_t skipped_identical_subtrees{0};
};

[[nodiscard]] format::Result<std::vector<Bytes>> pack_hfdt_nodes_into_pages(
    std::span<const format::w6::HfdtNodeV21> nodes,
    std::size_t max_page_bytes = 32U * 1024U);

[[nodiscard]] format::Result<std::vector<format::w6::HfdtNodeV21>>
unpack_hfdt_nodes_from_pages(std::span<const Bytes> pages);

class HfdtTreeStore {
 public:
  HfdtTreeStore();

  [[nodiscard]] Digest256 empty_tree_id() const noexcept {
    return empty_tree_id_;
  }

  [[nodiscard]] std::size_t node_count() const noexcept;
  [[nodiscard]] bool contains(const Digest256& node_id) const noexcept;
  [[nodiscard]] format::Result<format::w6::HfdtNodeV21> get_node(const Digest256& node_id) const;

  [[nodiscard]] format::Result<Digest256> ingest_node(const format::w6::HfdtNodeV21& node);
  [[nodiscard]] format::Result<Digest256> ingest_wire_node(std::span<const Byte> framed_hfdt);
  void insert_unchecked_for_adversarial_test(const Digest256& claimed_id, const format::w6::HfdtNodeV21& node);

  [[nodiscard]] format::FormatError validate_directory_trie(
      const Digest256& dir_root, bool validate_nested_dirs = true) const;

  [[nodiscard]] format::Result<std::optional<HfdtEntryView>> lookup_entry(
      const Digest256& dir_root, std::span<const Byte> name) const;
  [[nodiscard]] format::Result<std::optional<HfdtEntryView>> lookup_entry(
      const Digest256& dir_root, std::string_view name) const {
    return lookup_entry(dir_root, std::span<const Byte>(reinterpret_cast<const Byte*>(name.data()), name.size()));
  }

  [[nodiscard]] format::Result<Digest256> upsert_entry(const Digest256& dir_root, const HfdtEntrySpec& spec);

  [[nodiscard]] format::Result<Digest256> erase_entry(const Digest256& dir_root, std::span<const Byte> name);
  [[nodiscard]] format::Result<Digest256> erase_entry(const Digest256& dir_root, std::string_view name) {
    return erase_entry(dir_root, std::span<const Byte>(reinterpret_cast<const Byte*>(name.data()), name.size()));
  }

  [[nodiscard]] format::Result<std::vector<HfdtEntryView>> list_entries(const Digest256& dir_root) const;

  [[nodiscard]] format::Result<std::vector<format::w6::HfdtNodeV21>>
  export_reachable_nodes(const Digest256& root_id, bool include_nested_dirs = true) const;

  [[nodiscard]] format::Result<HfdtDiffReport> diff_directories(
      const Digest256& old_dir, const Digest256& new_dir) const;

  [[nodiscard]] format::Result<std::optional<HfdtEntryView>> lookup_path(
      const Digest256& repo_root, std::span<const Byte> repo_path) const;
  [[nodiscard]] format::Result<std::optional<HfdtEntryView>> lookup_path(
      const Digest256& repo_root, std::string_view repo_path) const {
    return lookup_path(repo_root, std::span<const Byte>(
                           reinterpret_cast<const Byte*>(repo_path.data()), repo_path.size()));
  }

  [[nodiscard]] format::Result<Digest256> upsert_path(const Digest256& repo_root, std::span<const Byte> repo_path,
      const HfdtEntrySpec& leaf_spec);
  [[nodiscard]] format::Result<Digest256> upsert_path(const Digest256& repo_root, std::string_view repo_path,
      const HfdtEntrySpec& leaf_spec) {
    return upsert_path(repo_root, std::span<const Byte>(
                           reinterpret_cast<const Byte*>(repo_path.data()), repo_path.size()),
                       leaf_spec);
  }

  [[nodiscard]] format::Result<Digest256> erase_path(const Digest256& repo_root, std::span<const Byte> repo_path,
      bool prune_empty_ancestors = false);
  [[nodiscard]] format::Result<Digest256> erase_path(const Digest256& repo_root, std::string_view repo_path,
      bool prune_empty_ancestors = false) {
    return erase_path(repo_root, std::span<const Byte>(
                          reinterpret_cast<const Byte*>(repo_path.data()), repo_path.size()),
                      prune_empty_ancestors);
  }

  [[nodiscard]] format::Result<Digest256> extract_subtree(
      const Digest256& repo_root, std::span<const Byte> scope_path) const;
  [[nodiscard]] format::Result<Digest256> extract_subtree(
      const Digest256& repo_root, std::string_view scope_path) const {
    return extract_subtree(repo_root, std::span<const Byte>(
                               reinterpret_cast<const Byte*>(scope_path.data()), scope_path.size()));
  }

  [[nodiscard]] format::Result<Digest256> replace_subtree(
      const Digest256& repo_root, std::span<const Byte> scope_path,
      const Digest256& new_subtree_root, std::optional<Digest256> expected_base_subtree = std::nullopt);
  [[nodiscard]] format::Result<Digest256> replace_subtree(const Digest256& repo_root, std::string_view scope_path,
      const Digest256& new_subtree_root, std::optional<Digest256> expected_base_subtree = std::nullopt) {
    return replace_subtree(repo_root, std::span<const Byte>(
                               reinterpret_cast<const Byte*>(scope_path.data()), scope_path.size()),
                           new_subtree_root, expected_base_subtree);
  }

  [[nodiscard]] format::Result<HfdtDiffReport> diff_trees(
      const Digest256& old_repo_root, const Digest256& new_repo_root) const;

  [[nodiscard]] format::Result<std::uint64_t> resolve_preorder_rank(
      const Digest256& repo_root, std::span<const Byte> repo_path) const;
  [[nodiscard]] format::Result<std::uint64_t> resolve_preorder_rank(
      const Digest256& repo_root, std::string_view repo_path) const {
    return resolve_preorder_rank(repo_root, std::span<const Byte>(
                       reinterpret_cast<const Byte*>(repo_path.data()), repo_path.size()));
  }

 private:
  [[nodiscard]] format::Result<format::w6::HfdtNodeV21> get_node_locked(const Digest256& node_id) const;
  [[nodiscard]] format::Result<Digest256> store_node_locked(const format::w6::HfdtNodeV21& node);
  [[nodiscard]] format::Result<format::w6::HfdtMsb9Key> representative_key_locked(const Digest256& node_id) const;
  [[nodiscard]] format::Result<Digest256> make_branch_locked(std::uint16_t split_bit, const Digest256& left_id,
      const Digest256& right_id);
  [[nodiscard]] format::Result<Digest256> upsert_node_locked(
      const Digest256& node_id, const format::w6::HfdtNodeV21& entry_node,
      const format::w6::HfdtMsb9Key& entry_key);
  [[nodiscard]] format::Result<Digest256> erase_node_locked(
      const Digest256& node_id, std::span<const Byte> target_name,
      const format::w6::HfdtMsb9Key& target_key);

  mutable std::mutex mu_;
  Digest256 empty_tree_id_{};
  std::unordered_map<Digest256, format::w6::HfdtNodeV21, Digest256Hash> nodes_;
};

}  // namespace harnessfs::git::tree
