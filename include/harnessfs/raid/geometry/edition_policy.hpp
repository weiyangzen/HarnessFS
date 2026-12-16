#pragma once

#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::raid::geometry {

enum class EditionKind : std::uint8_t {
  community = 1,
  enterprise = 2,
};

enum class ProtectionLineageTier : std::uint8_t {
  community_rep2 = 1,
  community_plain_raid5_1d = 2,
  community_legacy_hfsp_compat = 3,
  enterprise_legacy_1d_ec = 4,
  enterprise_single_cell_product_raid = 5,
  enterprise_federated_product_raid = 6,
};

struct CommunityDefaultProtection {
  std::uint32_t storage_nodes{0};
  std::uint32_t drives_per_node{1};
  std::uint32_t independent_host_domains{0};
  ProtectionLineageTier tier{ProtectionLineageTier::community_plain_raid5_1d};
  std::uint16_t k_data{0};
  std::uint16_t m_parity{0};
  std::uint16_t raft_voters{3};
  std::uint16_t witness_voters{0};
  std::uint16_t non_voting_storage_nodes{0};
  std::uint16_t hot_replication{2};
  std::uint64_t required_feature_mask{format::w6::kCommunityMask};
  ExactRatioU64 eta_exact{};
  ExactRatioU64 wa_cold_exact{};
  std::uint32_t d_min{2};
  std::uint32_t f_any{1};
  std::uint16_t r_repair{1};
  std::string protection_label{};

  friend bool operator==(const CommunityDefaultProtection&,
                         const CommunityDefaultProtection&) = default;
};

struct LegacyEnterprise1dOption {
  std::uint32_t storage_nodes{0};
  std::uint16_t active_width_s{0};
  std::uint16_t k_data{0};
  std::uint16_t m_parity{0};
  std::uint32_t spare_nodes{0};
  std::uint16_t raft_voters{3};
  std::uint64_t required_feature_mask{format::w6::kCommunityMask};
  ExactRatioU64 cell_eta_exact{};
  ExactRatioU64 fleet_eta_exact{};
  ExactRatioU64 wa_cold_exact{};
  std::uint32_t d_min{0};
  std::uint32_t f_any{0};
  std::uint16_t r_repair{0};
  std::string continuity_note{};

  friend bool operator==(const LegacyEnterprise1dOption&,
                         const LegacyEnterprise1dOption&) = default;
};

struct EditionGeometryPolicyInput {
  EditionKind edition{EditionKind::enterprise};
  std::uint64_t storage_nodes{0};
  std::uint32_t drives_per_node{1};
  bool node_failure_profile{true};
  bool allow_node_colocation{false};
  bool allow_legacy_1d{false};
  std::optional<std::uint16_t> explicit_legacy_hfsp_parity{};
  std::optional<std::uint16_t> raft_voters{};
  bool has_monorepo_forge{false};
  bool has_online_switch{false};
  bool has_cell_move{false};
  std::optional<std::uint64_t> validated_scale_ceiling{};
  bool require_validated_ceiling{false};
  std::optional<ProductGeometryDescriptor> requested_cell_geometry{};
  std::uint64_t requested_cell_count{1};
};

struct EditionGeometryPolicyVerdict {
  ProtectionLineageTier tier{
      ProtectionLineageTier::enterprise_single_cell_product_raid};
  std::uint64_t storage_nodes{0};
  std::uint64_t independent_host_domains{0};
  std::uint64_t active_cells{1};
  std::uint32_t cell_nodes{0};
  std::uint64_t spare_nodes{0};
  std::uint16_t raft_voters_per_group{3};
  std::uint64_t required_feature_mask{format::w6::kCommunityMask};
  bool uses_hfpr_v22{false};
  bool cross_cell_failure_durability{false};
  std::optional<CommunityDefaultProtection> community_plan{};
  std::vector<LegacyEnterprise1dOption> legacy_enterprise_options{};
  std::optional<ProductGeometryDescriptor> product_cell_geometry{};
  std::string policy_note{};

  friend bool operator==(const EditionGeometryPolicyVerdict&,
                         const EditionGeometryPolicyVerdict&) = default;
};

// Community 2..4-node plain 1D RAID-5 policy (V22-GRILL-R2-63, R-08):
//   2 nodes -> REP2 (2 storage + 1 witness Raft voter)
//   3 nodes -> Plain 1D RAID-5 2+1 (3-voter Raft)
//   4 nodes -> Plain 1D RAID-5 3+1 (3-voter Raft + 1 non-voting storage node)
// Preserves HFS-C-0060 read/compat for pre-existing explicit HFSP v2.0 RAID-6.
[[nodiscard]] GeometryResult<CommunityDefaultProtection>
resolve_community_protection(
    std::uint64_t storage_nodes, std::uint32_t drives_per_node = 1,
    bool node_failure_profile = true, bool allow_node_colocation = false,
    std::optional<std::uint16_t> explicit_legacy_hfsp_parity = std::nullopt,
    std::optional<std::uint16_t> raft_voters = std::nullopt);

// Legacy Enterprise 5..7-node 1D EC continuity (V22-GRILL-R2-65, R-08):
// Admits HFSP v2.0 4+1 (RAID-5) and 4+2 (RAID-6 on 6..7 nodes) + spares,
// cleanly migratable online via HFPT RESTRIPE to >= 8-node Product RAID.
[[nodiscard]] GeometryResult<std::vector<LegacyEnterprise1dOption>>
resolve_legacy_enterprise_1d_continuity(
    std::uint64_t storage_nodes, bool has_monorepo_forge = false,
    std::optional<std::uint16_t> raft_voters = std::nullopt);

// Validates that a ProductGeometryDescriptor is admissible as an Enterprise
// single-cell Product RAID topology (3 <= B <= 16, 8 <= N_c <= 65,536, plus
// optional M-055 signed N_validated ceiling check).
[[nodiscard]] GeometryError validate_enterprise_product_cell(
    const ProductGeometryDescriptor& geometry,
    std::optional<std::uint64_t> validated_scale_ceiling = std::nullopt,
    bool require_validated_ceiling = false);

// Full edition + scale + Raft voter + feature mask boundary evaluation.
[[nodiscard]] GeometryResult<EditionGeometryPolicyVerdict>
evaluate_edition_geometry_policy(const EditionGeometryPolicyInput& input);

}  // namespace harnessfs::raid::geometry
