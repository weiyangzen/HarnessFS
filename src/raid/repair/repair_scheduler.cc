#include <harnessfs/raid/repair/repair_scheduler.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <vector>

namespace harnessfs::raid::repair {

namespace {

using format::Byte;
using format::Bytes;
using format::Digest256;
using geometry::Coord6;
using geometry::ProductGeometryDescriptor;
using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::w6::TopologyRejectionCode;

bool is_positive_finite(double v) noexcept {
  return std::isfinite(v) && v > 0.0;
}

}  // namespace

Result<double> compute_repair_time_lower_bound_sec(
    std::uint16_t r_selected_axis, const RepairBandwidthModel& model,
    double cross_cut_helper_fraction) {
  if (!is_positive_finite(model.bw_read_agg_bps) ||
      !is_positive_finite(model.bw_write_dst_bps) ||
      !is_positive_finite(model.bw_cut_bps) ||
      !is_positive_finite(model.bw_decode_bps) ||
      !is_positive_finite(model.bg_share) || model.bg_share > 1.0 ||
      !std::isfinite(cross_cut_helper_fraction) ||
      cross_cut_helper_fraction < 0.0 || cross_cut_helper_fraction > 1.0) {
    return Result<double>::failure(
        PortErrc::invalid_argument,
        "repair bandwidth model requires finite positive bandwidths and bg_share in (0, 1]");
  }
  if (model.explicit_bytes_cut.has_value() &&
      (!std::isfinite(*model.explicit_bytes_cut) ||
       *model.explicit_bytes_cut < 0.0)) {
    return Result<double>::failure(PortErrc::invalid_argument,
                                   "explicit_bytes_cut must be finite >= 0");
  }
  if (model.target_repair_window_sec.has_value() &&
      !is_positive_finite(*model.target_repair_window_sec)) {
    return Result<double>::failure(
        PortErrc::invalid_argument,
        "target_repair_window_sec must be finite > 0");
  }

  const double s_live = static_cast<double>(model.live_bytes_per_drive);
  const double r_sel = static_cast<double>(r_selected_axis);
  const double bytes_cut = model.explicit_bytes_cut.value_or(
      cross_cut_helper_fraction * r_sel * s_live);

  const double t_read = (r_sel * s_live) / model.bw_read_agg_bps;
  const double t_write = s_live / model.bw_write_dst_bps;
  const double t_cut = bytes_cut / model.bw_cut_bps;
  const double t_decode = s_live / model.bw_decode_bps;

  const double bottleneck = std::max({t_read, t_write, t_cut, t_decode});
  return Result<double>::success(bottleneck / model.bg_share);
}

Result<ScopedSingleSymbolRepairPlan>
ScopedMinimumReadRepairScheduler::plan_single_symbol_repair(
    const ProductGeometryDescriptor& geometry, std::uint32_t erased_flat_index,
    std::span<const std::uint8_t> surviving_flat_bitmap,
    bool known_zero_padded_tail,
    std::span<const AxisRepairLocalityCost> axis_locality_costs,
    std::optional<RepairBandwidthModel> bandwidth_model) const {
  const std::uint32_t n_c = geometry.total_positions();
  if (erased_flat_index >= n_c || surviving_flat_bitmap.size() != n_c) {
    return Result<ScopedSingleSymbolRepairPlan>::failure(
        PortErrc::invalid_argument,
        "erased_flat_index or surviving_flat_bitmap out of range");
  }

  const std::uint8_t dims = geometry.dimensions();
  std::array<std::uint16_t, format::w6::kMaxProductDimensions> tier_by_axis{};
  std::array<double, format::w6::kMaxProductDimensions> cut_frac_by_axis{};
  cut_frac_by_axis.fill(1.0);
  for (const auto& loc : axis_locality_costs) {
    if (loc.axis_index >= dims || !std::isfinite(loc.cross_cut_helper_fraction) ||
        loc.cross_cut_helper_fraction < 0.0 ||
        loc.cross_cut_helper_fraction > 1.0) {
      return Result<ScopedSingleSymbolRepairPlan>::failure(
          PortErrc::invalid_argument, "invalid AxisRepairLocalityCost");
    }
    tier_by_axis[loc.axis_index] = loc.locality_tier;
    cut_frac_by_axis[loc.axis_index] = loc.cross_cut_helper_fraction;
  }

  const Coord6 erased_coord =
      geometry.coord_from_flat_index(erased_flat_index).value();
  if (known_zero_padded_tail && !geometry.is_data_coord(erased_coord).value()) {
    return Result<ScopedSingleSymbolRepairPlan>::failure(
        PortErrc::invalid_argument,
        "known_zero_padded_tail is only valid for systematic data positions");
  }

  bool found = false;
  std::uint8_t best_axis = 0U;
  std::uint16_t best_tier = std::numeric_limits<std::uint16_t>::max();
  std::uint16_t best_reads = std::numeric_limits<std::uint16_t>::max();
  std::vector<std::uint32_t> best_helpers;

  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    const auto& ax_d = geometry.axis(ax);
    const auto line =
        geometry.axis_line_flat_indices(ax, erased_coord).value();
    std::size_t missing = 0U;
    for (const std::uint32_t fidx : line) {
      if (fidx == erased_flat_index || surviving_flat_bitmap[fidx] == 0U) {
        ++missing;
      }
    }
    if (missing == 0U || missing > ax_d.parity_p) {
      continue;
    }

    // Select exact k_{ax} surviving helper indices along `line`:
    //   - If P (k_ax) and all other data shards survive (or erased is P), pick
    //     the k_ax XOR helpers (data_0..data_{k-1} U {P}) \ {erased}.
    //   - Otherwise (2 missing on RAID-6, or P missing on RAID-6), pick the
    //     first k_ax surviving positions along `line`.
    std::vector<std::uint32_t> helpers;
    helpers.reserve(ax_d.data_k);
    const std::uint16_t erased_pos = erased_coord[ax];
    bool can_use_pure_xor = false;
    if (erased_pos <= ax_d.data_k) {
      can_use_pure_xor = true;
      for (std::uint16_t t = 0U; t <= ax_d.data_k; ++t) {
        if (t == erased_pos) continue;
        if (surviving_flat_bitmap[line[t]] == 0U) {
          can_use_pure_xor = false;
          break;
        }
      }
    }
    if (can_use_pure_xor) {
      for (std::uint16_t t = 0U; t <= ax_d.data_k; ++t) {
        if (t != erased_pos) helpers.push_back(line[t]);
      }
    } else {
      for (std::uint16_t t = 0U;
           t != ax_d.width_s && helpers.size() < ax_d.data_k; ++t) {
        if (line[t] != erased_flat_index &&
            surviving_flat_bitmap[line[t]] != 0U) {
          helpers.push_back(line[t]);
        }
      }
    }
    if (helpers.size() != ax_d.data_k) continue;

    const std::uint16_t cand_tier = tier_by_axis[ax];
    const std::uint16_t cand_reads = ax_d.data_k;
    if (!found || cand_tier < best_tier ||
        (cand_tier == best_tier && cand_reads < best_reads)) {
      found = true;
      best_axis = ax;
      best_tier = cand_tier;
      best_reads = cand_reads;
      best_helpers = std::move(helpers);
    }
  }

  if (!found) {
    return Result<ScopedSingleSymbolRepairPlan>::failure(
        PortErrc::insufficient_shards,
        "no intact axis fiber has >= k_i surviving helper shards");
  }

  ScopedSingleSymbolRepairPlan plan{};
  plan.report.r_theoretical_min = geometry.metrics().r_repair;
  plan.report.r_selected_axis = best_reads;
  plan.report.actual_io_reads = known_zero_padded_tail ? 0U : best_reads;
  plan.report.selected_axis = best_axis;
  plan.selected_axis_locality_tier = best_tier;
  if (!known_zero_padded_tail) {
    plan.helper_flat_indices = std::move(best_helpers);
  }

  if (bandwidth_model.has_value()) {
    const auto t_min = compute_repair_time_lower_bound_sec(
        best_reads, *bandwidth_model, cut_frac_by_axis[best_axis]);
    if (!t_min) {
      return Result<ScopedSingleSymbolRepairPlan>::failure(t_min.error());
    }
    plan.report.t_repair_min_sec = t_min.value();
    if (bandwidth_model->target_repair_window_sec.has_value() &&
        t_min.value() > *bandwidth_model->target_repair_window_sec) {
      plan.repair_window_feasible = false;
      plan.rejection = TopologyRejectionCode::e_repair_window_infeasible;
    }
  }

  return Result<ScopedSingleSymbolRepairPlan>::success(std::move(plan));
}

Result<Bytes> ScopedMinimumReadRepairScheduler::execute_single_symbol_repair(
    const ProductGeometryDescriptor& geometry, std::uint32_t erased_flat_index,
    std::span<const std::optional<Bytes>> available_shards,
    bool known_zero_padded_tail,
    std::span<const AxisRepairLocalityCost> axis_locality_costs,
    std::optional<Digest256> expected_erased_shard_leaf) const {
  const std::uint32_t n_c = geometry.total_positions();
  const std::uint32_t b_shard = geometry.shard_bytes();
  if (available_shards.size() != n_c || erased_flat_index >= n_c) {
    return Result<Bytes>::failure(PortErrc::invalid_argument,
                                  "invalid available_shards or erased_flat_index");
  }

  std::vector<std::uint8_t> bmp(n_c, 0U);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    if (f != erased_flat_index && available_shards[f].has_value()) {
      if (available_shards[f]->size() != b_shard) {
        return Result<Bytes>::failure(PortErrc::invalid_argument,
                                      "helper shard size != B_shard");
      }
      bmp[f] = 1U;
    }
  }

  const auto plan_res = plan_single_symbol_repair(
      geometry, erased_flat_index, bmp, known_zero_padded_tail,
      axis_locality_costs);
  if (!plan_res) {
    return Result<Bytes>::failure(plan_res.error());
  }
  const auto& plan = plan_res.value();

  Bytes recovered(b_shard, 0U);
  if (!known_zero_padded_tail) {
    const std::uint8_t ax = plan.report.selected_axis;
    const auto& ax_d = geometry.axis(ax);
    const Coord6 erased_coord =
        geometry.coord_from_flat_index(erased_flat_index).value();
    const auto line =
        geometry.axis_line_flat_indices(ax, erased_coord).value();

    std::vector<Bytes> line_bufs(ax_d.width_s, Bytes(b_shard, 0U));
    std::array<Byte*, codec::kMaxAxisWidthV22> line_ptrs{};
    std::array<std::uint8_t, codec::kMaxAxisWidthV22> line_pres{};
    for (std::uint16_t t = 0U; t != ax_d.width_s; ++t) {
      const bool is_scheduled_helper =
          std::find(plan.helper_flat_indices.begin(),
                    plan.helper_flat_indices.end(),
                    line[t]) != plan.helper_flat_indices.end();
      if (is_scheduled_helper) {
        line_bufs[t] = *available_shards[line[t]];
        line_pres[t] = 1U;
      } else {
        line_pres[t] = 0U;
      }
      line_ptrs[t] = line_bufs[t].data();
    }

    const auto* tbl =
        codec::lookup_cached_axis_tables_v22(1U, ax_d.data_k, ax_d.parity_p)
            .value();
    codec::BoundedAxisDecodeScratchV22 scratch{};
    const auto st = codec::reconstruct_axis_fiber_v22(
        *tbl, std::span<Byte* const>(line_ptrs.data(), ax_d.width_s),
        std::span<const std::uint8_t>(line_pres.data(), ax_d.width_s), b_shard,
        scratch, backend_mode_);
    if (!st.ok()) return Result<Bytes>::failure(st.error());
    recovered = std::move(line_bufs[erased_coord[ax]]);
  }

  if (expected_erased_shard_leaf.has_value() &&
      format::w6::compute_hfpx_shard_leaf(erased_flat_index, recovered) !=
          *expected_erased_shard_leaf) {
    return Result<Bytes>::failure(PortErrc::checksum_mismatch,
                                  "reconstructed shard failed Merkle leaf digest");
  }
  return Result<Bytes>::success(std::move(recovered));
}

}  // namespace harnessfs::raid::repair
