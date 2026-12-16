#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::namespace_core::w6 {

struct HfdtDirEntryInputV21 {
  std::string name{};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::file};
  std::uint8_t executable{0};
  platform::ports::Digest256 target_digest{};
  format::w6::GitOidV21 target_gitlink{};
  std::uint64_t child_dir_subtree_entries{0};
};

struct HfdtBuildResultV21 {
  platform::ports::Digest256 root_tree_id{};
  std::uint64_t total_subtree_entries{0};
  std::vector<std::pair<platform::ports::Digest256, format::w6::HfdtNodeV21>> nodes{};
};

struct HfdtResolvedPathV21 {
  std::uint64_t preorder_occurrence_rank{0};  // 0 for root "", 1..2^42-1 for entries
  bool is_root_dir{false};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::dir};
  std::uint8_t executable{0};
  platform::ports::Digest256 target_digest{};
  format::w6::GitOidV21 target_gitlink{};
  std::uint64_t subtree_entries{0};
};

struct HfdtSubtreeReplaceResultV21 {
  platform::ports::Digest256 new_root_tree_id{};
  std::uint64_t new_root_subtree_entries{0};
  std::vector<std::pair<platform::ports::Digest256, format::w6::HfdtNodeV21>> new_spine_nodes{};
};

using HfdtNodeLookupFn =
    std::function<platform::ports::Result<format::w6::HfdtNodeV21>(const platform::ports::Digest256& tree_id)>;

[[nodiscard]] platform::ports::Result<platform::ports::Digest256> empty_hfdt_tree_id_v21();
[[nodiscard]] platform::ports::Result<HfdtBuildResultV21> build_canonical_hfdt_directory(
    std::span<const HfdtDirEntryInputV21> entries);
[[nodiscard]] platform::ports::Result<std::vector<format::w6::HfdtNodeV21>> list_hfdt_directory_entries(
    const platform::ports::Digest256& dir_tree_id, const HfdtNodeLookupFn& lookup_fn);
[[nodiscard]] platform::ports::Result<HfdtResolvedPathV21> resolve_hfdt_path_and_rank(
    const platform::ports::Digest256& root_tree_id, std::string_view relative_path, const HfdtNodeLookupFn& lookup_fn);
[[nodiscard]] platform::ports::Result<HfdtSubtreeReplaceResultV21> replace_hfdt_subtree_zero_io(
    const platform::ports::Digest256& current_root_id, std::string_view scope_path,
    const std::optional<platform::ports::Digest256>& expected_base_subtree,
    const platform::ports::Digest256& replacement_subtree_id, const HfdtNodeLookupFn& lookup_fn);

}  // namespace harnessfs::namespace_core::w6
