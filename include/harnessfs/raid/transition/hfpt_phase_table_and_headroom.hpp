#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <cstdint>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::raid::transition {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using Uuid = format::Uuid;
using HfptOperation = format::w6::HfptOperation;
using HfptPhase = format::w6::HfptPhase;
using TopologyRejectionCode = platform::ports::w6::TopologyRejectionCode;

// 1. Explicit 9-Phase HFPT State-Property & Legal-Transition Lookup Table
//    (V22-GRILL-R2-19: ZERO relational `<, <=, >, >=` checks on HfptPhase so
//    terminal 8:ABORTED can NEVER satisfy a numeric `>= 5` post-commit check!).
struct HfptPhaseSemanticsRow {
  HfptPhase phase{HfptPhase::planned};
  std::string_view phase_name{};
  bool is_valid_known_phase{false};
  bool pre_commit_abortable{false};
  bool target_is_authoritative{false};
  bool is_terminal{false};
  bool holds_range_reservation{false};
  bool holds_s0_log_compaction_pin{false};
  bool range_writers_fenced{false};
};

[[nodiscard]] HfptPhaseSemanticsRow lookup_hfpt_phase_semantics(
    HfptPhase phase) noexcept;

[[nodiscard]] bool can_transition_hfpt_phase(HfptPhase from,
                                             HfptPhase to) noexcept;

// 2. Exact Checked-Integer Per-Device & Aggregate Migration Headroom
//    (V22-GRILL-R2-52: stripes_t = (L + D_t*B_shard - 1) // (D_t*B_shard)
//    using exact 64/128-bit integer math — ZERO floating-point std::ceil!).
struct MigrationHeadroomEvaluation {
  bool sufficient{false};
  TopologyRejectionCode rejection_code{TopologyRejectionCode::none};
  std::uint64_t target_stripe_count{0ULL};
  std::uint64_t required_per_device_bytes{0ULL};
  std::uint64_t required_aggregate_bytes{0ULL};
  std::uint64_t min_observed_device_free_bytes{0ULL};
  std::uint64_t observed_aggregate_free_bytes{0ULL};
};

[[nodiscard]] platform::ports::Result<MigrationHeadroomEvaluation>
evaluate_checked_migration_headroom(
    std::uint64_t logical_bytes,
    const geometry::ProductGeometryDescriptor& target_geometry,
    std::span<const std::uint64_t> target_device_free_bytes,
    std::uint64_t per_device_hot_delta_repair_reserve_bytes = 0ULL);

// 3. Raft-Persisted Non-Overlapping Range Reservation Table (V22-GRILL-R2-20)
struct RangeReservationLeaseV22 {
  std::uint64_t reservation_token{0ULL};
  Uuid plan_uuid{};
  std::string start_key{};
  std::string end_key{};
  std::uint64_t created_at_epoch{0ULL};
};

class RangeReservationTableV22 final {
 public:
  RangeReservationTableV22() = default;

  [[nodiscard]] platform::ports::Result<RangeReservationLeaseV22>
  acquire_disjoint_range(const Uuid& plan_uuid, const std::string& start_key,
                         const std::string& end_key, std::uint64_t epoch);

  [[nodiscard]] platform::ports::Status verify_active_token(
      std::uint64_t reservation_token, const Uuid& expected_plan_uuid,
      const std::string& start_key, const std::string& end_key) const;

  [[nodiscard]] platform::ports::Status release_token(
      std::uint64_t reservation_token, const Uuid& plan_uuid);

  [[nodiscard]] std::size_t active_reservation_count() const noexcept;

 private:
  mutable std::mutex mu_{};
  std::uint64_t next_token_{1ULL};
  std::map<std::uint64_t, RangeReservationLeaseV22> active_by_token_{};
};

// 4. Forge Logical Object Identity Bundle (R-12):
//    Proves BlobCID, VersionID, TreeID (HFDT v2.1), and CommitID (HFCM v2.1)
//    remain 100% byte-identical across online RESTRIPE and CELL_MOVE!
struct ForgeLogicalIdentityWitnessV22 {
  Digest256 blob_cid{};
  Digest256 version_id{};
  Digest256 tree_id{};
  Digest256 commit_id{};

  friend bool operator==(const ForgeLogicalIdentityWitnessV22&,
                         const ForgeLogicalIdentityWitnessV22&) = default;
};

[[nodiscard]] platform::ports::Result<ForgeLogicalIdentityWitnessV22>
compute_forge_logical_identity_witness(
    const Uuid& repository_id, const Digest256& object_id,
    std::uint64_t version_sequence, std::string_view entry_filename,
    std::span<const Byte> logical_object_bytes);

}  // namespace harnessfs::raid::transition
