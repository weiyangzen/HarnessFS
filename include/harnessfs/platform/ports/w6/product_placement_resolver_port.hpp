#pragma once

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/placement_resolver_port.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace harnessfs::platform::ports::w6 {

inline constexpr std::size_t kMaxRosterPageBytes = 65536U;
inline constexpr std::size_t kMaxRosterPageFanout = 256U;

enum class TopologyRejectionCode : std::uint16_t {
  none = 0, e_empty_axis = 1, e_domain_overload = 2, e_node_colocation = 3, e_domain_alias = 4,
  e_quorum_unavailable = 5, e_hot_weaker_than_sla = 6, e_migration_enospc = 7, e_append_q_ineligible = 8,
  e_repair_window_infeasible = 9, e_unvalidated_scale = 10, e_edition_limit = 11,
  e_entitlement_expansion_denied = 12, e_unequal_waterline_insufficient = 13, e_needs_input = 14,
};

struct RosterLookupTelemetry {
  std::uint8_t cold_uncached_page_hops{}, warm_cached_page_hops{};
  std::uint64_t federated_cell_count{}, cell_scoped_device_count{};
  Digest256 membership_root{};
  friend bool operator==(const RosterLookupTelemetry&, const RosterLookupTelemetry&) = default;
};

[[nodiscard]] inline constexpr std::uint8_t compute_cold_roster_page_hops(std::uint64_t cell_count_m) noexcept {
  std::uint8_t ceil_log256 = 0U;
  std::uint64_t cap = 1U;
  const std::uint64_t m = cell_count_m == 0U ? 1U : cell_count_m;
  while (cap < m && ceil_log256 < 8U) {
    ++ceil_log256;
    if (cap > (UINT64_MAX >> 8U)) break;
    cap <<= 8U;
  }
  return static_cast<std::uint8_t>(4U + ceil_log256);
}

struct ProductShardPlacementTargetV22 {
  std::uint32_t flat_index{};
  std::array<std::uint16_t, format::w6::kMaxProductDimensions> axis_coordinates{};
  std::uint64_t node_id{};
  Uuid device_uuid{}, device_incarnation{};
  std::uint64_t key_epoch{};
  Digest256 domain_path_digest{};
  std::uint64_t capacity_bytes{}, free_bytes{};
  friend bool operator==(const ProductShardPlacementTargetV22&, const ProductShardPlacementTargetV22&) = default;
};

struct AxisDomainOccupancyCheck {
  std::uint8_t axis_index{};
  std::uint16_t axis_width_s_i{};
  std::uint8_t axis_parity_p_i{};
  std::uint16_t required_domain_failures{};
  std::vector<std::uint16_t> descending_domain_slice_counts{};
  friend bool operator==(const AxisDomainOccupancyCheck&, const AxisDomainOccupancyCheck&) = default;
};

[[nodiscard]] inline TopologyRejectionCode verify_actual_domain_occupancy_bound(const AxisDomainOccupancyCheck& check) noexcept {
  if (check.axis_width_s_i <= check.axis_parity_p_i) return TopologyRejectionCode::e_empty_axis;
  if (check.required_domain_failures == 0U) return TopologyRejectionCode::none;
  if (check.descending_domain_slice_counts.size() < check.required_domain_failures) return TopologyRejectionCode::e_domain_overload;
  std::uint32_t total_slices = 0, worst_f_sum = 0;
  for (std::size_t j = 0; j != check.descending_domain_slice_counts.size(); ++j) {
    const auto c_j = check.descending_domain_slice_counts[j];
    if (c_j == 0U || (j != 0 && c_j > check.descending_domain_slice_counts[j - 1])) return TopologyRejectionCode::e_needs_input;
    total_slices += c_j;
    if (j < check.required_domain_failures) worst_f_sum += c_j;
  }
  if (total_slices != check.axis_width_s_i) return TopologyRejectionCode::e_needs_input;
  return worst_f_sum > check.axis_parity_p_i ? TopologyRejectionCode::e_domain_overload : TopologyRejectionCode::none;
}

class ProductPlacementResolverPort : public PlacementResolverPort {
 public:
  ~ProductPlacementResolverPort() override = default;
  [[nodiscard]] virtual Result<std::vector<ProductShardPlacementTargetV22>> resolve_product_stripe_targets(
      const CellUuid& cell_uuid, const format::w6::ProductRaidGeometryV22& geometry,
      std::uint64_t placement_epoch, std::uint32_t pg_index) const = 0;
  [[nodiscard]] virtual Result<TopologyRejectionCode> verify_product_domain_survival(
      const format::w6::ProductRaidGeometryV22& geometry,
      std::span<const ProductShardPlacementTargetV22> targets,
      std::span<const AxisDomainOccupancyCheck> axis_occupancy_checks,
      bool raft_voter_quorum_survives) const = 0;
  [[nodiscard]] virtual Result<std::pair<ProductShardPlacementTargetV22, RosterLookupTelemetry>> lookup_paged_roster_device(
      const CellUuid& cell_uuid, std::uint64_t roster_epoch, std::uint64_t cell_scoped_device_id,
      bool allow_warm_digest_cache) const = 0;
};

}  // namespace harnessfs::platform::ports::w6
