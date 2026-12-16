#pragma once

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/geometry/edition_policy.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>
#include <harnessfs/raid/repair/peeling_and_residual_decoder.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::raid::placement {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using Uuid = format::Uuid;
using TopologyRejectionCode = platform::ports::w6::TopologyRejectionCode;

enum class FaultDomainAxisKind : std::uint8_t {
  node = 1,
  rack = 2,
  power = 3,
  az = 4,
  tor = 5,
};

[[nodiscard]] std::string_view to_domain_kind_name(
    FaultDomainAxisKind kind) noexcept;

struct PhysicalDeviceInventoryEntry {
  std::uint64_t cell_scoped_device_id{0ULL};
  std::uint64_t node_id{0ULL};
  Uuid device_uuid{};
  Uuid device_incarnation{};
  std::uint64_t key_epoch{1ULL};
  std::string az_id{};
  std::string rack_id{};
  std::string power_id{};
  std::string tor_id{};
  std::uint64_t capacity_bytes{0ULL};
  std::uint64_t free_bytes{0ULL};

  [[nodiscard]] std::string domain_value(FaultDomainAxisKind kind) const;
  [[nodiscard]] Digest256 canonical_domain_path_digest() const;

  friend bool operator==(const PhysicalDeviceInventoryEntry&,
                         const PhysicalDeviceInventoryEntry&) = default;
};

struct DomainFailureRequirement {
  FaultDomainAxisKind kind{FaultDomainAxisKind::rack};
  std::uint16_t domain_count_q{0U};
  std::uint16_t required_failures_f{0U};
  // Optional actual node counts per domain (never fabricated as uniform when
  // uneven occupancy exists, V22-GRILL-R2-42).
  std::vector<std::uint32_t> actual_node_occupancy{};

  friend bool operator==(const DomainFailureRequirement&,
                         const DomainFailureRequirement&) = default;
};

struct AxisActualOccupancyEvaluation {
  bool survives{false};
  TopologyRejectionCode rejection_code{TopologyRejectionCode::none};
  std::uint16_t worst_lost_slices{0U};
  std::vector<std::uint32_t> per_cell_projection{};

  friend bool operator==(const AxisActualOccupancyEvaluation&,
                         const AxisActualOccupancyEvaluation&) = default;
};

struct AxisDomainAssignmentProof {
  FaultDomainAxisKind domain_kind{FaultDomainAxisKind::rack};
  std::uint8_t assigned_axis{0U};
  std::uint16_t axis_width_s_i{0U};
  std::uint8_t axis_parity_p_i{0U};
  std::uint16_t required_failures_f{0U};
  std::uint16_t worst_lost_slices{0U};
  bool survives{false};

  friend bool operator==(const AxisDomainAssignmentProof&,
                         const AxisDomainAssignmentProof&) = default;
};

struct DomainSurvivalAuditResult {
  bool survives{false};
  TopologyRejectionCode rejection_code{TopologyRejectionCode::none};
  std::vector<AxisDomainAssignmentProof> axis_assignments{};
  std::string detail{};
};

struct RaftVoterDomainLocation {
  std::uint64_t voter_node_id{0ULL};
  bool is_witness{false};
  std::string az_id{};
  std::string rack_id{};
  std::string power_id{};
  std::string tor_id{};

  [[nodiscard]] std::string domain_value(FaultDomainAxisKind kind) const;

  friend bool operator==(const RaftVoterDomainLocation&,
                         const RaftVoterDomainLocation&) = default;
};

struct FailureScenarioSpec {
  std::vector<std::string> failed_az_ids{};
  std::vector<std::string> failed_rack_ids{};
  std::vector<std::string> failed_power_ids{};
  std::vector<std::string> failed_tor_ids{};
  std::vector<std::uint64_t> failed_node_ids{};
  std::vector<std::uint32_t> failed_flat_indices{};
};

// 1. Orthogonal whole-domain slice survival theorem:
//    E = union_i {y : y_i in A_i} is recoverable iff |A_i| <= p_i for ALL i.
[[nodiscard]] TopologyRejectionCode verify_whole_domain_slice_losses(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const std::uint16_t> lost_slices_per_axis) noexcept;

// 2. Actual-occupancy uneven slice bound (V22-GRILL-R2-42):
//    Given actual descending slice counts c_1 >= c_2 >= ... >= c_q (sum c_j = s_i),
//    survives f domain failures iff sum_{j=1}^f c_j <= p_i.
[[nodiscard]] TopologyRejectionCode verify_axis_slice_occupancy_bound(
    const platform::ports::w6::AxisDomainOccupancyCheck& check) noexcept;

// 3. Exact capacity-bounded constructive bin-packing & water-level spare
//    trimming (V22-GRILL-R3-02, matching advisor_query.py 100%).
[[nodiscard]] bool can_pack_domains_no_split(
    std::span<const std::uint32_t> items_desc, std::uint32_t num_bins,
    std::uint32_t bin_cap);

[[nodiscard]] std::vector<std::uint32_t> trim_spares_waterlevel(
    std::span<const std::uint32_t> positive_occupancy,
    std::uint32_t spare_nodes);

[[nodiscard]] bool can_pack_domains_multicell_exact(
    std::span<const std::uint32_t> items_desc, std::uint32_t cells,
    std::uint32_t num_slices, std::uint32_t slice_cap,
    std::uint32_t max_slices_per_cell);

[[nodiscard]] AxisActualOccupancyEvaluation evaluate_axis_actual_node_occupancy(
    std::span<const std::uint32_t> actual_node_occupancy, std::uint16_t s_ax,
    std::uint8_t p_ax, std::uint16_t required_failures_f,
    std::uint32_t cell_nodes, std::uint32_t cells = 1U,
    std::uint32_t spare_nodes = 0U);

// Searches all P(d, |domain_reqs|) orthogonal axis assignments across BOTH
// Community and Enterprise (V22-GRILL-R2-41/42).
[[nodiscard]] DomainSurvivalAuditResult verify_geometry_domain_requirements(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const DomainFailureRequirement> domain_reqs,
    std::uint32_t cell_nodes, std::uint32_t cells = 1U,
    std::uint32_t spare_nodes = 0U);

// 4. Same-host anti-colocation (E_NODE_COLOCATION) & correlated rack/ToR/PDU
//    domain alias detection (E_DOMAIN_ALIAS).
[[nodiscard]] TopologyRejectionCode verify_stripe_anti_colocation(
    std::span<const platform::ports::w6::ProductShardPlacementTargetV22> targets,
    bool enforce_distinct_hosts = true) noexcept;

[[nodiscard]] TopologyRejectionCode detect_correlated_domain_alias(
    std::span<const PhysicalDeviceInventoryEntry> devices,
    bool check_rack_tor_alias = true,
    bool check_rack_power_alias = false);

// 5. Actual Raft voter-group quorum survival across BOTH old_voters and
//    optional joint_new_voters under every required domain outage
//    (E_QUORUM_UNAVAILABLE, V22-GRILL-R2-44).
[[nodiscard]] TopologyRejectionCode verify_raft_voter_quorum_survival(
    geometry::EditionKind edition,
    std::span<const RaftVoterDomainLocation> old_voters,
    std::span<const RaftVoterDomainLocation> joint_new_voters,
    std::span<const DomainFailureRequirement> domain_reqs,
    std::uint16_t required_arbitrary_voter_losses = 0U);

// Unified 1D domain + Raft voter survival check covering Community 2..4-node
// (including 3-node 2+1 plain RAID-5) and legacy Enterprise 5..7-node 1D EC
// (V22-GRILL-R2-41).
[[nodiscard]] TopologyRejectionCode verify_1d_stripe_and_quorum_survival(
    geometry::EditionKind edition, std::uint16_t stripe_width_s,
    std::uint8_t parity_p,
    std::span<const DomainFailureRequirement> domain_reqs,
    std::span<const RaftVoterDomainLocation> old_voters,
    std::span<const RaftVoterDomainLocation> joint_new_voters = {},
    std::uint32_t spare_nodes = 0U);

// 6. Evaluates any separable OR nonseparable failure scenario strictly against
//    the deployed HRAID-003 decoder profile (V22-GRILL-R2-04).
[[nodiscard]] platform::ports::Result<repair::MaskRecoverabilityReport>
evaluate_scenario_against_deployed_decoder(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const PhysicalDeviceInventoryEntry> devices_by_flat_index,
    const FailureScenarioSpec& scenario,
    const repair::DeployedDecoderProfile& deployed_profile = {});

}  // namespace harnessfs::raid::placement
