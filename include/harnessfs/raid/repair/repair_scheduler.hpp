#pragma once

#include <harnessfs/platform/ports/w6/product_erasure_codec_port.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/codec/product_codec.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::raid::repair {

struct AxisRepairLocalityCost {
  std::uint8_t axis_index{0U};
  // Lower tier means closer physical locality (e.g. 0 = intra-rack, 1 = cross-rack,
  // 2 = cross-AZ / WAN).
  std::uint16_t locality_tier{0U};
  // Fraction in [0.0, 1.0] of helper reads on this axis that traverse the
  // bottleneck network cut (defaults to 1.0 when crossing cut).
  double cross_cut_helper_fraction{1.0};

  friend constexpr bool operator==(const AxisRepairLocalityCost&,
                                   const AxisRepairLocalityCost&) = default;
};

struct RepairBandwidthModel {
  std::uint64_t live_bytes_per_drive{0ULL};
  double bw_read_agg_bps{0.0};
  double bw_write_dst_bps{0.0};
  double bw_cut_bps{0.0};
  double bw_decode_bps{0.0};
  double bg_share{0.5};
  // Optional explicit bottleneck network-cut bytes; if nullopt, defaults to
  // cross_cut_helper_fraction * r_selected_axis * live_bytes_per_drive.
  std::optional<double> explicit_bytes_cut{};
  std::optional<double> target_repair_window_sec{};
};

struct ScopedSingleSymbolRepairPlan {
  platform::ports::w6::ProductRepairReadReport report{};
  std::uint16_t selected_axis_locality_tier{0U};
  std::vector<std::uint32_t> helper_flat_indices{};
  bool repair_window_feasible{true};
  platform::ports::w6::TopologyRejectionCode rejection{
      platform::ports::w6::TopologyRejectionCode::none};

  friend bool operator==(const ScopedSingleSymbolRepairPlan&,
                         const ScopedSingleSymbolRepairPlan&) = default;
};

// Exact repair-time feasibility lower bound (V22-GRILL-R2-09):
//   T_repair_min = max(R_sel * S_live / BW_read,
//                      S_live / BW_write,
//                      Bytes_cut / BW_cut,
//                      S_live / BW_decode) / bg_share
[[nodiscard]] platform::ports::Result<double>
compute_repair_time_lower_bound_sec(
    std::uint16_t r_selected_axis, const RepairBandwidthModel& model,
    double cross_cut_helper_fraction = 1.0);

class ScopedMinimumReadRepairScheduler final {
 public:
  explicit ScopedMinimumReadRepairScheduler(
      codec::ProductCodecBackendMode backend_mode =
          codec::ProductCodecBackendMode::simd_or_isal) noexcept
      : backend_mode_(backend_mode) {}

  // Plans single-symbol repair reporting (R_theoretical_min, R_selected_axis,
  // actual_io_reads) separately (V22-GRILL-R2-08) plus optional T_repair_min
  // lower-bound check (V22-GRILL-R2-09).
  [[nodiscard]] platform::ports::Result<ScopedSingleSymbolRepairPlan>
  plan_single_symbol_repair(
      const geometry::ProductGeometryDescriptor& geometry,
      std::uint32_t erased_flat_index,
      std::span<const std::uint8_t> surviving_flat_bitmap,
      bool known_zero_padded_tail = false,
      std::span<const AxisRepairLocalityCost> axis_locality_costs = {},
      std::optional<RepairBandwidthModel> bandwidth_model =
          std::nullopt) const;

  // Executes single-symbol repair along the scheduled axis fiber reading ONLY
  // the `actual_io_reads` scheduled helper shards (0 reads if known zero tail).
  [[nodiscard]] platform::ports::Result<format::Bytes>
  execute_single_symbol_repair(
      const geometry::ProductGeometryDescriptor& geometry,
      std::uint32_t erased_flat_index,
      std::span<const std::optional<format::Bytes>> available_shards,
      bool known_zero_padded_tail = false,
      std::span<const AxisRepairLocalityCost> axis_locality_costs = {},
      std::optional<format::Digest256> expected_erased_shard_leaf =
          std::nullopt) const;

 private:
  codec::ProductCodecBackendMode backend_mode_{
      codec::ProductCodecBackendMode::simd_or_isal};
};

}  // namespace harnessfs::raid::repair
