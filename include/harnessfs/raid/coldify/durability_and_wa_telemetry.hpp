#pragma once

#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace harnessfs::raid::coldify {

using TopologyRejectionCode = platform::ports::w6::TopologyRejectionCode;

// 1. Disjoint-Fraction Lifecycle Write Amplification Telemetry (V22-GRILL-R2-11)
//    Let Total = HotIngested + DirectColdBypass:
//      h_ingested = HotIngested / Total,  b = DirectColdBypass / Total  (h_ingested + b == 1)
//      c = ColdifiedFromHot / Total <= h_ingested,  h_unflushed_or_overwritten = h_ingested - c
//      => h_unflushed_or_overwritten + c + b == 1 (exact disjoint partition, zero double-counting!)
//    WA_lifecycle = h_ingested * r + (b / u_b + c / u_c) * (N_c / D) + WA_GC + WA_meta
struct LifecycleWaCounters {
  std::uint64_t hot_ingested_logical_bytes{0ULL};
  std::uint64_t direct_cold_bypass_logical_bytes{0ULL};
  std::uint64_t coldified_from_hot_logical_bytes{0ULL};

  std::uint64_t direct_cold_bypass_capacity_bytes{0ULL};
  std::uint64_t coldified_stripe_capacity_bytes{0ULL};

  std::uint64_t gc_reclaim_rewrite_physical_bytes{0ULL};
  std::uint64_t metadata_and_receipt_physical_bytes{0ULL};

  std::uint64_t foreground_hot_append_ops{0ULL};
  std::uint64_t foreground_direct_cold_full_stripes{0ULL};
  std::uint64_t foreground_product_rmw_ops{0ULL};  // MUST remain 0!
  std::uint64_t background_coldified_stripes{0ULL};
};

struct LifecycleWaReport {
  std::uint64_t total_ingested_logical_bytes{0ULL};
  double h_hot_ingested_fraction{0.0};
  double h_hot_only_disjoint_fraction{0.0};  // h_ingested - c
  double b_direct_cold_bypass_fraction{0.0};
  double c_coldified_fraction{0.0};
  // Invariant: h_hot_only_disjoint_fraction + b_direct_cold_bypass_fraction + c_coldified_fraction == 1.0
  // Invariant: h_hot_ingested_fraction + b_direct_cold_bypass_fraction == 1.0

  double u_b_bypass_fill{1.0};
  double u_c_coldify_fill{1.0};
  double wa_cold_full_stripe_ratio{1.0};  // N_c / D

  double wa_hot_component{0.0};
  double wa_direct_cold_component{0.0};
  double wa_coldify_component{0.0};
  double wa_data_path_only{0.0};
  double wa_gc_measured{0.0};
  double wa_meta_measured{0.0};
  double wa_lifecycle_total{0.0};

  std::uint64_t foreground_product_rmw_ops{0ULL};
};

[[nodiscard]] platform::ports::Result<LifecycleWaReport>
compute_disjoint_lifecycle_wa(
    const geometry::ProductGeometryDescriptor& geometry,
    std::uint16_t hot_replication_r, const LifecycleWaCounters& counters);

// 2. Three-Layer End-to-End Durability Honesty & HOT-vs-COLD SLA Gate
//    (V22-GRILL-R2-10, E_HOT_WEAKER_THAN_SLA)
struct ThreeLayerDurabilityInput {
  std::uint16_t hot_replication_r{2U};
  bool sync_coded_staging{false};
  std::uint32_t sync_coded_staging_f_any{0U};
  std::uint16_t manifest_and_history_replication{3U};
  std::uint16_t locator_metadata_replication{3U};
  std::uint16_t raft_voter_count{3U};
  bool has_unflushed_hot_data{true};
  bool claim_unified_sla{false};
  std::uint32_t required_arbitrary_failures_sla{1U};
};

struct ThreeLayerDurabilityVerdict {
  bool admitted{false};
  TopologyRejectionCode rejection_code{TopologyRejectionCode::none};
  // Layer 1: Cold Product-RAID shard tolerance (d_min - 1)
  std::uint32_t f_cold_shard_tolerance{0U};
  // Component tolerances feeding Layer 2
  std::uint32_t f_hot_tier_tolerance{0U};
  std::uint32_t f_manifest_history_tolerance{0U};
  std::uint32_t f_locator_metadata_tolerance{0U};
  // Layer 2: End-to-end recoverable object durability
  // min(F_cold, F_manifest_history, F_locator_metadata, F_hot_if_unflushed)
  std::uint32_t f_end_to_end_object_durability{0U};
  // Layer 3: Online write availability (Raft voter quorum floor(|V|/2))
  std::uint32_t f_online_write_availability{0U};
  bool exposes_separate_hot_and_cold_classes{true};
  std::vector<std::string> honesty_disclosures{};
};

[[nodiscard]] ThreeLayerDurabilityVerdict evaluate_three_layer_durability(
    const geometry::ProductGeometryDescriptor& geometry,
    const ThreeLayerDurabilityInput& input);

}  // namespace harnessfs::raid::coldify
