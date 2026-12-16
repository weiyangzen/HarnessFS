#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/namespace/core/w6/hfdt_trie_v21.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::versioning::w6 {

using Digest256 = platform::ports::Digest256;
using HfdtNodeLookupFn = namespace_core::w6::HfdtNodeLookupFn;

inline constexpr std::uint64_t kMaxHfdtOccurrenceRank = platform::cluster::kMaxLowerIdentity;  // 2^42 - 1

// Optional authenticated native hardlink alias-group sidecar.
// Git-imported entries remain independent occurrences by default; when this
// authenticated sidecar is present, aliased FILE occurrences map to the same
// canonical_group_rank (min occurrence rank in the hardlink group).
struct NativeHardlinkAliasEntryV21 {
  std::uint64_t occurrence_rank{};
  std::uint64_t canonical_group_rank{};
  friend bool operator==(const NativeHardlinkAliasEntryV21&, const NativeHardlinkAliasEntryV21&) = default;
};

struct NativeHardlinkAliasSidecarV21 {
  Digest256 tree_root{};
  std::vector<NativeHardlinkAliasEntryV21> aliases{};
  Digest256 sidecar_digest{};
  friend bool operator==(const NativeHardlinkAliasSidecarV21&, const NativeHardlinkAliasSidecarV21&) = default;
};

[[nodiscard]] Digest256 compute_hardlink_sidecar_digest_v21(
    const Digest256& tree_root, std::span<const NativeHardlinkAliasEntryV21> aliases) noexcept;

[[nodiscard]] platform::ports::Result<format::Bytes> encode_hardlink_sidecar_v21(
    const NativeHardlinkAliasSidecarV21& sidecar);

[[nodiscard]] platform::ports::Result<NativeHardlinkAliasSidecarV21> decode_and_verify_hardlink_sidecar_v21(
    std::span<const format::Byte> bytes, const Digest256& expected_tree_root,
    const Digest256& expected_sidecar_digest);

struct HfdtResolvedIdentityV21 {
  std::uint64_t occurrence_rank{};   // Raw pre-order occurrence rank (0 for root, 1..2^42-1 for entries)
  std::uint64_t lower_identity{};    // Resolved 42-bit lower_identity (equals occurrence_rank unless hardlink aliased)
  std::uint32_t link_count{1};       // 1 for Git independent entries; group size for native hardlinks; >=2 for DIR
  bool is_root_dir{false};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::dir};
  std::uint8_t executable{0};
  Digest256 target_digest{};
  format::w6::GitOidV21 target_gitlink{};
  std::uint64_t subtree_entries{0};
  friend bool operator==(const HfdtResolvedIdentityV21&, const HfdtResolvedIdentityV21&) = default;
};

struct HfdtDirChildIdentityV21 {
  std::string name{};
  HfdtResolvedIdentityV21 identity{};
  friend bool operator==(const HfdtDirChildIdentityV21&, const HfdtDirChildIdentityV21&) = default;
};

struct HfdtDagValidationReportV21 {
  Digest256 root_tree_id{};
  std::uint64_t total_occurrences{};
  std::size_t unique_nodes_checked{};
  friend bool operator==(const HfdtDagValidationReportV21&, const HfdtDagValidationReportV21&) = default;
};

// Pre-publication checked <= 2^42-1 HFDT cardinality validator (memoized over
// unique TreeIDs so compact shared 10M+ entry DAGs validate in milliseconds
// while rejecting any DAG exceeding 2^42-1 with EOVERFLOW!).
[[nodiscard]] platform::ports::Result<HfdtDagValidationReportV21> validate_hfdt_dag_cardinality_pre_publication(
    const Digest256& root_tree_id, const HfdtNodeLookupFn& lookup_fn,
    const NativeHardlinkAliasSidecarV21* opt_sidecar = nullptr);

// O(path_depth * log(dir_fanout)) zero-write lower-tree 42-bit identity resolver.
[[nodiscard]] platform::ports::Result<HfdtResolvedIdentityV21> resolve_hfdt_lower_identity_v21(
    const Digest256& root_tree_id, std::string_view relative_path, const HfdtNodeLookupFn& lookup_fn,
    const NativeHardlinkAliasSidecarV21* opt_sidecar = nullptr);

// Zero-write deterministic directory listing with exact 42-bit lower identities.
[[nodiscard]] platform::ports::Result<std::vector<HfdtDirChildIdentityV21>> list_hfdt_dir_identities_v21(
    const Digest256& root_tree_id, std::string_view dir_relative_path, const HfdtNodeLookupFn& lookup_fn,
    const NativeHardlinkAliasSidecarV21* opt_sidecar = nullptr);

}  // namespace harnessfs::versioning::w6
