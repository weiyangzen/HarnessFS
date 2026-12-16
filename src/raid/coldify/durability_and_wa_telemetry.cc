#include <harnessfs/raid/coldify/durability_and_wa_telemetry.hpp>

#include <harnessfs/raid/geometry/checked_math.hpp>

#include <algorithm>
#include <string>

namespace harnessfs::raid::coldify {

platform::ports::Result<LifecycleWaReport> compute_disjoint_lifecycle_wa(
    const geometry::ProductGeometryDescriptor& geometry,
    std::uint16_t hot_replication_r, const LifecycleWaCounters& counters) {
  using platform::ports::PortErrc;
  using platform::ports::Result;

  if (counters.foreground_product_rmw_ops != 0ULL) {
    return Result<LifecycleWaReport>::failure(
        PortErrc::corrupt_data,
        "foreground in-place product RMW violation (must be 0)");
  }
  if (counters.coldified_from_hot_logical_bytes >
      counters.hot_ingested_logical_bytes) {
    return Result<LifecycleWaReport>::failure(
        PortErrc::invalid_argument,
        "coldified_from_hot_logical_bytes cannot exceed hot_ingested_logical_bytes");
  }
  if (counters.direct_cold_bypass_logical_bytes >
          counters.direct_cold_bypass_capacity_bytes ||
      counters.coldified_from_hot_logical_bytes >
          counters.coldified_stripe_capacity_bytes) {
    return Result<LifecycleWaReport>::failure(
        PortErrc::invalid_argument,
        "logical COLD bytes cannot exceed allocated COLD stripe capacity");
  }

  const auto total_opt = geometry::checked_add_u64(
      counters.hot_ingested_logical_bytes,
      counters.direct_cold_bypass_logical_bytes);
  if (!total_opt || *total_opt == 0ULL) {
    return Result<LifecycleWaReport>::failure(
        PortErrc::invalid_argument,
        "total ingested logical bytes must be > 0 and non-overflowing");
  }
  const std::uint64_t total = *total_opt;
  const double d_total = static_cast<double>(total);

  LifecycleWaReport rep{};
  rep.total_ingested_logical_bytes = total;
  rep.h_hot_ingested_fraction =
      static_cast<double>(counters.hot_ingested_logical_bytes) / d_total;
  rep.b_direct_cold_bypass_fraction =
      static_cast<double>(counters.direct_cold_bypass_logical_bytes) / d_total;
  rep.c_coldified_fraction =
      static_cast<double>(counters.coldified_from_hot_logical_bytes) / d_total;
  rep.h_hot_only_disjoint_fraction =
      static_cast<double>(counters.hot_ingested_logical_bytes -
                          counters.coldified_from_hot_logical_bytes) /
      d_total;

  rep.u_b_bypass_fill =
      (counters.direct_cold_bypass_logical_bytes == 0ULL)
          ? 1.0
          : (static_cast<double>(counters.direct_cold_bypass_logical_bytes) /
             static_cast<double>(counters.direct_cold_bypass_capacity_bytes));
  rep.u_c_coldify_fill =
      (counters.coldified_from_hot_logical_bytes == 0ULL)
          ? 1.0
          : (static_cast<double>(counters.coldified_from_hot_logical_bytes) /
             static_cast<double>(counters.coldified_stripe_capacity_bytes));

  rep.wa_cold_full_stripe_ratio = geometry.metrics().wa_cold;
  rep.wa_hot_component =
      rep.h_hot_ingested_fraction * static_cast<double>(hot_replication_r);
  rep.wa_direct_cold_component =
      (counters.direct_cold_bypass_logical_bytes == 0ULL)
          ? 0.0
          : ((rep.b_direct_cold_bypass_fraction / rep.u_b_bypass_fill) *
             rep.wa_cold_full_stripe_ratio);
  rep.wa_coldify_component =
      (counters.coldified_from_hot_logical_bytes == 0ULL)
          ? 0.0
          : ((rep.c_coldified_fraction / rep.u_c_coldify_fill) *
             rep.wa_cold_full_stripe_ratio);

  rep.wa_data_path_only = rep.wa_hot_component + rep.wa_direct_cold_component +
                          rep.wa_coldify_component;
  rep.wa_gc_measured =
      static_cast<double>(counters.gc_reclaim_rewrite_physical_bytes) / d_total;
  rep.wa_meta_measured =
      static_cast<double>(counters.metadata_and_receipt_physical_bytes) /
      d_total;
  rep.wa_lifecycle_total =
      rep.wa_data_path_only + rep.wa_gc_measured + rep.wa_meta_measured;
  rep.foreground_product_rmw_ops = counters.foreground_product_rmw_ops;
  return Result<LifecycleWaReport>::success(rep);
}

ThreeLayerDurabilityVerdict evaluate_three_layer_durability(
    const geometry::ProductGeometryDescriptor& geometry,
    const ThreeLayerDurabilityInput& input) {
  ThreeLayerDurabilityVerdict v{};
  v.f_cold_shard_tolerance = geometry.metrics().f_any;

  if (input.manifest_and_history_replication == 0U ||
      input.locator_metadata_replication == 0U || input.raft_voter_count < 3U ||
      (input.raft_voter_count != 3U && input.raft_voter_count != 5U)) {
    v.admitted = false;
    v.rejection_code = TopologyRejectionCode::e_quorum_unavailable;
    v.honesty_disclosures.emplace_back(
        "Metadata/manifest replication must be >= 1 and Raft voters in {3, 5}.");
    return v;
  }

  v.f_manifest_history_tolerance =
      static_cast<std::uint32_t>(input.manifest_and_history_replication - 1U);
  v.f_locator_metadata_tolerance =
      static_cast<std::uint32_t>(input.locator_metadata_replication - 1U);
  v.f_online_write_availability =
      static_cast<std::uint32_t>(input.raft_voter_count / 2U);

  if (input.sync_coded_staging) {
    v.f_hot_tier_tolerance = (input.sync_coded_staging_f_any > 0U)
                                 ? input.sync_coded_staging_f_any
                                 : v.f_cold_shard_tolerance;
  } else if (input.hot_replication_r == 0U) {
    v.f_hot_tier_tolerance = 0U;
  } else {
    v.f_hot_tier_tolerance =
        static_cast<std::uint32_t>(input.hot_replication_r - 1U);
  }

  v.f_end_to_end_object_durability = std::min(
      {v.f_cold_shard_tolerance, v.f_manifest_history_tolerance,
       v.f_locator_metadata_tolerance});
  if (input.has_unflushed_hot_data) {
    v.f_end_to_end_object_durability =
        std::min(v.f_end_to_end_object_durability, v.f_hot_tier_tolerance);
  }

  v.exposes_separate_hot_and_cold_classes = !input.claim_unified_sla;

  // V22-GRILL-R2-10: Enforce HOT-vs-COLD SLA gate (E_HOT_WEAKER_THAN_SLA).
  if (input.claim_unified_sla) {
    if (input.hot_replication_r == 0U && !input.sync_coded_staging) {
      v.admitted = false;
      v.rejection_code = TopologyRejectionCode::e_hot_weaker_than_sla;
      v.honesty_disclosures.emplace_back(
          "E_HOT_WEAKER_THAN_SLA: hot_replication=0 without synchronous coded staging leaves unaligned tails unprotected.");
      return v;
    }
    if (v.f_hot_tier_tolerance < input.required_arbitrary_failures_sla ||
        v.f_cold_shard_tolerance < input.required_arbitrary_failures_sla) {
      v.admitted = false;
      v.rejection_code = TopologyRejectionCode::e_hot_weaker_than_sla;
      v.honesty_disclosures.emplace_back(
          "E_HOT_WEAKER_THAN_SLA: HOT tier or COLD stripe cannot satisfy claimed unified failure SLA.");
      return v;
    }
  } else if (v.f_hot_tier_tolerance < v.f_cold_shard_tolerance) {
    v.honesty_disclosures.push_back(
        "Separate HOT/COLD classes: newly ACKed HOT writes tolerate F_hot=" +
        std::to_string(v.f_hot_tier_tolerance) +
        " failures until coldified to F_cold=" +
        std::to_string(v.f_cold_shard_tolerance) + ".");
  }

  if (std::min(v.f_manifest_history_tolerance, v.f_locator_metadata_tolerance) <
      v.f_cold_shard_tolerance) {
    v.honesty_disclosures.push_back(
        "End-to-end recoverable object durability is capped at F_e2e=" +
        std::to_string(v.f_end_to_end_object_durability) +
        " by manifest/locator metadata tolerance.");
  }

  v.admitted = true;
  v.rejection_code = TopologyRejectionCode::none;
  return v;
}

}  // namespace harnessfs::raid::coldify
