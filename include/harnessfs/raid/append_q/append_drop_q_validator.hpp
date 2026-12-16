#pragma once

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>
#include <harnessfs/raid/layout/layout.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::raid::append_q {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using HfptOperation = format::w6::HfptOperation;
using TopologyRejectionCode = platform::ports::w6::TopologyRejectionCode;

enum class TargetSlotTransformKind : std::uint8_t {
  stationary_systematic_data = 1,
  relocated_p_or_pp_parity = 2,
  newly_computed_q_or_intersection = 3,
  synthesized_canonical_zero_data = 4,
};

struct TargetSlotRelocationEntryV22 {
  std::uint32_t target_flat_index{0U};
  geometry::Coord6 target_coord{};
  TargetSlotTransformKind kind{
      TargetSlotTransformKind::stationary_systematic_data};
  // Populated for stationary_systematic_data and relocated_p_or_pp_parity:
  std::optional<std::uint32_t> source_flat_index{};
  std::optional<geometry::Coord6> source_coord{};
  bool requires_physical_shard_allocation{false};

  friend bool operator==(const TargetSlotRelocationEntryV22&,
                         const TargetSlotRelocationEntryV22&) = default;
};

struct AppendDropQValidationInputV22 {
  geometry::ProductGeometryDescriptor source_geometry{};
  geometry::ProductGeometryDescriptor target_geometry{};
  std::uint64_t live_logical_bytes{0ULL};
  // Optional verified sourcestripe state for full 6-condition stripe proof:
  std::optional<format::w6::ProductStripeLayoutV22> source_layout{};
  std::span<const Bytes> source_shards{};
  std::span<const layout::MerkleInclusionProofV22> source_shard_proofs{};
  // Target placement & headroom checks:
  bool target_domain_survival_verified{true};
  std::optional<std::uint64_t> min_target_device_free_bytes{};
  std::optional<std::uint64_t> aggregate_target_free_bytes{};
  // If explicitly requested ("APPEND_Q" or "DROP_Q"), ineligibility returns
  // REJECTED with E_APPEND_Q_INELIGIBLE (plus RESTRIPE fallback metrics).
  std::optional<HfptOperation> explicitly_requested_fast_path{};
};

struct AppendDropQRelocationPlanV22 {
  bool eligible_for_fast_path{false};
  bool all_six_conditions_certified{false};
  TopologyRejectionCode rejection_code{TopologyRejectionCode::none};
  HfptOperation selected_operation{HfptOperation::restripe};
  HfptOperation fallback_operation{HfptOperation::restripe};

  std::vector<std::uint8_t> upgraded_axes{};
  std::vector<std::uint8_t> downgraded_axes{};
  std::vector<std::uint32_t> removed_systematic_source_flats{};

  // Per-condition audit flags (1..6):
  bool cond1_compact_stride_and_zero_tail_ok{false};
  bool cond2_gf256_p_coefficient_compatible{false};
  bool cond3_source_shards_merkle_verified{false};
  bool cond4_injective_relocation_and_budget_ok{false};
  bool cond5_target_domain_survival_ok{false};
  bool cond6_fresh_target_merkle_and_hfwr_required{true};

  std::vector<TargetSlotRelocationEntryV22> target_slot_map{};
  std::uint32_t stationary_data_shards{0U};
  std::uint32_t relocated_p_or_pp_shards{0U};
  std::uint32_t newly_computed_q_shards{0U};
  std::uint32_t synthesized_zero_data_shards{0U};
  std::uint32_t newly_written_or_relocated_shards{0U};

  std::uint64_t fast_path_extra_physical_bytes{0ULL};
  std::uint64_t fast_path_per_device_bytes{0ULL};
  std::uint64_t restripe_target_capacity_bytes{0ULL};
  std::uint64_t restripe_per_device_bytes{0ULL};
  std::string diagnostic_detail{};
};

// Evaluates the strict 6-condition APPEND_Q / DROP_Q mathematical & physical
// compatibility contract (V22-GRILL-R2-14/15/16 & V22-GRILL-R3-03):
//   1. Compact-stride logical-index equivalence (L <= min(D_s, D_t) * B_shard,
//      identical (x_0..x_{d-1}) coordinate for every occupied data chunk, and
//      distinguishing unused tail padding from genuine all-zero user bytes!)
//   2. GF(2^8) 0x11D (alpha=0x02) P/PP XOR coefficient invariance
//   3. Independent BLAKE3 shard_leaf Merkle verification + zero-plane check on
//      all retained, relocated, and removed source shards
//   4. Exact injective source_flat -> target_flat relocation map & checked
//      integer physical allocation budget (counting relocated P/PP + new Q/Q-Q
//      + DROP_Q synthesized canonical zero shards!)
//   5. Target placement domain survival check
//   6. Mandate for fresh index-bound shard_leaf Merkle root, bumped
//      allocation_gen, and all N_c fresh target-bound HFWR v2.2 receipts
[[nodiscard]] AppendDropQRelocationPlanV22
evaluate_append_or_drop_q_6conditions(
    const AppendDropQValidationInputV22& input);

}  // namespace harnessfs::raid::append_q
