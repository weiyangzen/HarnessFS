#pragma once

#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/geometry/edition_policy.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>
#include <harnessfs/raid/layout/merkle_trees.hpp>
#include <harnessfs/raid/placement/domain_occupancy_verifier.hpp>

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

namespace harnessfs::raid::placement {

struct CellPlacementConfigV22 {
  Uuid cell_uuid{};
  geometry::EditionKind edition{geometry::EditionKind::enterprise};
  format::w6::ProductRaidGeometryV22 geometry{};
  // Optional per-axis domain binding (length <= d); coordinates along axis i
  // map to disjoint values of axis_domain_kinds[i].
  std::vector<FaultDomainAxisKind> axis_domain_kinds{};
  std::uint64_t placement_epoch{1ULL};
  std::uint64_t roster_epoch{1ULL};
  std::uint64_t federated_cell_count{1ULL};
  bool enforce_distinct_hosts{true};
  bool check_rack_tor_alias{false};
  bool check_rack_power_alias{false};
  repair::DeployedDecoderProfile deployed_decoder_profile{};
  // Ordered or unordered physical inventory (>= N_c active devices, plus optional
  // spare devices for disk replacement).
  std::vector<PhysicalDeviceInventoryEntry> active_grid_devices{};
  std::vector<DomainFailureRequirement> domain_requirements{};
  std::vector<RaftVoterDomainLocation> old_voters{};
  std::vector<RaftVoterDomainLocation> joint_new_voters{};
};

struct RegisteredCellPlacementSummary {
  Uuid cell_uuid{};
  std::uint64_t placement_epoch{0ULL};
  std::uint64_t roster_epoch{0ULL};
  Digest256 placement_root_pg0{};
  Digest256 membership_root{};
  std::vector<platform::ports::w6::ProductShardPlacementTargetV22> pg0_targets{};
};

// Orthogonal Fault-Domain Axis Mapper & Actual-Occupancy Survival Verifier
// implementing Wave-6 ProductPlacementResolverPort (PLT-013) across BOTH
// Community (2..4 nodes) and Enterprise (8..65536 Product RAID).
class OrthogonalDomainPlacementResolverV22 final
    : public platform::ports::w6::ProductPlacementResolverPort {
 public:
  OrthogonalDomainPlacementResolverV22() = default;

  // Binds, validates (anti-colocation, domain alias, actual occupancy,
  // constructive packing, Raft voter quorum survival, and deployed-decoder
  // orthogonal slice-loss checks), and installs a cell placement configuration.
  [[nodiscard]] platform::ports::Result<RegisteredCellPlacementSummary>
  bind_and_register_cell(const CellPlacementConfigV22& config);

  // Replaces a failed device (by device_uuid or flat_index) with a replacement
  // PhysicalDeviceInventoryEntry (bumping placement_epoch & roster_epoch),
  // re-validates anti-colocation, domain alias, actual occupancy, and Raft
  // voter quorum survival fail-closed before committing!
  [[nodiscard]] platform::ports::Result<RegisteredCellPlacementSummary>
  replace_device_and_revalidate(
      const Uuid& cell_uuid, const Uuid& failed_device_uuid,
      const PhysicalDeviceInventoryEntry& replacement_device);

  // Evaluates a failure scenario on a registered cell strictly against the
  // cell's deployed HRAID-003 decoder profile (V22-GRILL-R2-04).
  [[nodiscard]] platform::ports::Result<repair::MaskRecoverabilityReport>
  evaluate_cell_failure_scenario(const Uuid& cell_uuid,
                                 const FailureScenarioSpec& scenario) const;

  // Registers a v2.0 1D PlacementTableSpec for base PlacementResolverPort
  // compatibility (Community 2..4 & legacy Enterprise 5..7 1D tables).
  [[nodiscard]] platform::ports::Status install_legacy_1d_table(
      const platform::ports::PlacementTableSpec& spec);

  // --- Wave-6 ProductPlacementResolverPort ---
  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::w6::ProductShardPlacementTargetV22>>
  resolve_product_stripe_targets(
      const platform::ports::CellUuid& cell_uuid,
      const format::w6::ProductRaidGeometryV22& geometry,
      std::uint64_t placement_epoch, std::uint32_t pg_index) const override;

  [[nodiscard]] platform::ports::Result<TopologyRejectionCode>
  verify_product_domain_survival(
      const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const platform::ports::w6::ProductShardPlacementTargetV22>
          targets,
      std::span<const platform::ports::w6::AxisDomainOccupancyCheck>
          axis_occupancy_checks,
      bool raft_voter_quorum_survives) const override;

  [[nodiscard]] platform::ports::Result<
      std::pair<platform::ports::w6::ProductShardPlacementTargetV22,
                platform::ports::w6::RosterLookupTelemetry>>
  lookup_paged_roster_device(const platform::ports::CellUuid& cell_uuid,
                             std::uint64_t roster_epoch,
                             std::uint64_t cell_scoped_device_id,
                             bool allow_warm_digest_cache) const override;

  // --- Base PlacementResolverPort (PLT-011) ---
  [[nodiscard]] platform::ports::Result<platform::ports::PlacementDecision>
  lookup_pg(const platform::ports::PlacementTableView& table,
            std::uint32_t pg_index, std::uint64_t map_generation,
            const Digest256& map_identity) const override;

  [[nodiscard]] platform::ports::Result<platform::ports::PlacementDecision>
  lookup_pg(std::uint32_t pg_index, std::uint64_t map_generation,
            const Digest256& map_identity) const override;

  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::PlacementTarget>>
  resolve_object_targets(const Digest256& object_id,
                         std::uint64_t epoch) const override;

  [[nodiscard]] platform::ports::Status validate_table(
      const platform::ports::PlacementTableSpec& spec) const override;

  [[nodiscard]] platform::ports::Status verify_domain_isolation(
      const platform::ports::FailureDomainCheckRequest& request) const override;

 private:
  struct CellState {
    CellPlacementConfigV22 config{};
    geometry::ProductGeometryDescriptor descriptor{};
    Digest256 membership_root{};
    Digest256 pg0_placement_root{};
  };

  using RosterCacheKey = std::tuple<Uuid, std::uint64_t, std::uint64_t>;

  [[nodiscard]] platform::ports::Result<std::pair<CellState, RegisteredCellPlacementSummary>>
  validate_and_build_cell_state(const CellPlacementConfigV22& config) const;

  mutable std::mutex mu_{};
  std::map<Uuid, CellState> cells_{};
  mutable std::map<RosterCacheKey,
                   platform::ports::w6::ProductShardPlacementTargetV22>
      warm_roster_cache_{};
  std::optional<platform::ports::PlacementTableSpec> legacy_table_{};
};

}  // namespace harnessfs::raid::placement
