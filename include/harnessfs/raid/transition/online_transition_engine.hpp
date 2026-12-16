#pragma once

#include <harnessfs/format/w6/hfgp_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/raid/codec/product_erasure_codec.hpp>
#include <harnessfs/raid/federation/federation.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>
#include <harnessfs/raid/layout/layout.hpp>
#include <harnessfs/raid/placement/product_placement.hpp>
#include <harnessfs/raid/repair/peeling_and_residual_decoder.hpp>
#include <harnessfs/raid/transition/hfpt_phase_table_and_headroom.hpp>

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::raid::transition {

struct TransitionCellRuntimeV22 {
  Uuid cell_uuid{};
  geometry::ProductGeometryDescriptor geometry{};
  platform::ports::AuthorityScope authority_scope{};
  federation::SmallRaftAuthorityGroupV22* authority{nullptr};
  placement::OrthogonalDomainPlacementResolverV22* placement{nullptr};
  layout::NodeReceiptSignerRegistry* signers{nullptr};
  layout::PagedProductLayoutStoreV22* store{nullptr};
  std::uint64_t placement_epoch{1ULL};
  std::uint64_t allocation_gen{1ULL};
  Digest256 membership_root{};
  std::vector<std::uint64_t> per_device_free_bytes{};
};

struct TransitionPlanCreateRequestV22 {
  Uuid cluster_uuid{};
  Digest256 authority_scope_id{};
  Uuid plan_uuid{};
  HfptOperation operation{HfptOperation::restripe};
  std::string range_start_key{};
  std::string range_end_key{};
  std::uint64_t source_layout_epoch{1ULL};
  std::uint64_t target_layout_epoch{2ULL};
  std::uint64_t per_device_reserve_bytes{0ULL};
};

// Crash-Safe Online Geometry Transition & CELL_MOVE Engine (HRAID-008):
//   - HFPT v2.2 (400 B payload / 416 B framed) explicit 9-phase transition table
//   - Range reservation serialization (reservation_token)
//   - Atomic S0 pin + S0+1 delta capture fence + Raft compaction pin in 1 commit
//   - Unreferenced staging copy while live writes stay on authoritative source
//   - Mandatory writer fence & (S0..S1] delta replay BEFORE VERIFIED_FINAL
//   - Intra-cell 0x0304 atomic cutover CAS & cross-cell Federation Directory
//     0x0323 cell_move_commit linearization (with DestinationReadyCertV22)
//   - Uncertain Raft CAS crash reconciliation
//   - HFGP v2.1 purpose_tag=6 physical-layout retirement (zero premature delete!)
class OnlineTransitionEngineV22 final {
 public:
  OnlineTransitionEngineV22(
      RangeReservationTableV22& reservations,
      federation::MultiCellFederationCoordinatorV22* federation_coord = nullptr);

  void register_cell_runtime(const TransitionCellRuntimeV22& cell_rt);

  // Writes or updates an authoritative logical object on its current owner cell
  // (or records delta mutation (S0..S1] if an active transition is in phases
  // 1:PINNED_AND_FENCED or 2:COPYING; rejects with unavailable while range
  // writers are fenced in phases 3:DRAIN_AND_REPLAY or 4:VERIFIED_FINAL!).
  [[nodiscard]] platform::ports::Status write_authoritative_object(
      const std::string& object_key, const Digest256& object_id,
      std::uint64_t object_generation, std::span<const Byte> logical_bytes);

  // Reads an authoritative logical object (supporting mixed-geometry reads
  // across active vs already-cutover ranges and verifying shard leaves +
  // logical_content_digest!).
  [[nodiscard]] platform::ports::Result<Bytes> read_authoritative_object(
      const std::string& object_key) const;

  // Acquires/releases a historical snapshot reader pin on source physical
  // layouts (blocking 6:RETIRING -> 7:DONE premature source erasure!).
  [[nodiscard]] platform::ports::Status pin_source_snapshot_reader(
      const Uuid& plan_uuid);
  [[nodiscard]] platform::ports::Status unpin_source_snapshot_reader(
      const Uuid& plan_uuid);

  // Checks whether Raft log compaction up to `compact_through_seq` is permitted
  // on `cell_uuid` (prohibited at or past `base_seq_S0` while pinned!).
  [[nodiscard]] platform::ports::Status verify_raft_compaction_allowed(
      const Uuid& cell_uuid, std::uint64_t compact_through_seq) const;

  // Phase 0: PLANNED (0x0302 transition_plan_create)
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  create_plan(const Uuid& source_cell_uuid, const Uuid& target_cell_uuid,
              const TransitionPlanCreateRequestV22& req);

  // Phase 0 -> 1: PINNED_AND_FENCED (0x0303: atomic S0 pin + delta fence!)
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  advance_to_pinned_and_fenced(const Uuid& plan_uuid);

  // Phase 1 -> 2: COPYING (0x0303: decode/verify source -> stage target stripes)
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  advance_to_copying_and_stage_base(const Uuid& plan_uuid);

  // Mid-copy target disk replacement handler: updates target cell epoch &
  // placement_root, re-stages target shards with fresh receipts, bumps revision.
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  handle_mid_copy_target_disk_replacement(
      const Uuid& plan_uuid, const Uuid& failed_device_uuid,
      const placement::PhysicalDeviceInventoryEntry& replacement_device,
      std::uint32_t replaced_flat_index,
      const layout::PagedProductLayoutStoreV22::NodeSealCredential& new_cred);

  // Phase 2 -> 3: DRAIN_AND_REPLAY (0x0303: fence writers + replay (S0..S1]!)
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  advance_to_drain_and_replay(const Uuid& plan_uuid,
                              bool skip_replay_for_negative_test = false);

  // Phase 3 -> 4: VERIFIED_FINAL (0x0303: post-replay digest + N_c fresh HFWRs
  // + DestinationReadyCertV22 for CELL_MOVE!)
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  advance_to_verified_final(const Uuid& plan_uuid);

  // Phase 4 -> 5: COMMITTED (0x0304 intra-cell CAS or 0x0323 Federation
  // Directory cell_move_commit CAS!). When simulate_uncertain_cas_crash == true,
  // commits the authoritative cutover in Raft/Directory and simulates a
  // coordinator crash BEFORE updating the local HFPT phase cache so
  // recover_plan_after_crash() proves idempotent post-commit reconciliation!
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  commit_cutover_cas(const Uuid& plan_uuid,
                     bool simulate_uncertain_cas_crash = false,
                     bool force_bypass_directory_for_negative_test = false);

  // Phase 5 -> 6: RETIRING (0x0305)
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  advance_to_retiring(const Uuid& plan_uuid);

  // Phase 6 -> 7: DONE (0x0305: drains readers + vector GC barrier + retires
  // source physical layouts strictly via HFGP v2.1 purpose_tag=6!)
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  complete_retirement_to_done(
      const Uuid& plan_uuid,
      bool use_wrong_logical_tag2_for_negative_test = false);

  // Phase 0..4 -> 8: ABORTED (0x0305: lossless pre-commit abort + retires
  // unreferenced staging layouts via HFGP v2.1 purpose_tag=6!)
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  abort_pre_commit_plan(const Uuid& plan_uuid);

  // Reconciles and resumes/recovers an interrupted plan after a coordinator
  // crash at any cutpoint 0..7 (including uncertain Raft CAS!).
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  recover_plan_after_crash(const Uuid& plan_uuid);

  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22>
  get_plan(const Uuid& plan_uuid) const;

  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::DestinationReadyCertV22>
  get_destination_ready_cert(const Uuid& plan_uuid) const;

 private:
  struct ObjectRecord {
    std::string object_key{};
    Digest256 object_id{};
    std::uint64_t object_generation{0ULL};
    Uuid authoritative_cell_uuid{};
    Digest256 layout_digest{};
    std::uint64_t committed_seq{0ULL};
    Bytes logical_mirror_for_digest_check{};
  };

  struct DeltaMutationEntry {
    std::uint64_t source_seq{0ULL};
    std::string object_key{};
    Digest256 object_id{};
    std::uint64_t object_generation{0ULL};
    Bytes payload{};
  };

  struct StagedTargetObject {
    std::string object_key{};
    Digest256 object_id{};
    std::uint64_t object_generation{0ULL};
    format::w6::ProductStripeLayoutV22 layout{};
    Digest256 layout_digest{};
    Digest256 receipt_merkle_root{};
    std::vector<format::w6::ProductWriteReceiptV22> full_receipts{};
    std::uint64_t allocation_gen{0ULL};
  };

  struct ManagedPlanState {
    format::w6::ProductTransitionPlanV22 plan{};
    Bytes latest_framed_hfpt{};
    std::string range_start_key{};
    std::string range_end_key{};
    std::map<std::string, ObjectRecord> pinned_s0_objects{};
    std::vector<DeltaMutationEntry> delta_log{};
    bool deltas_replayed_through_s1{false};
    std::map<std::string, StagedTargetObject> staged_targets{};
    std::optional<platform::ports::w6::DestinationReadyCertV22>
        destination_ready_cert{};
    bool authoritative_cutover_applied{false};
    std::uint32_t active_source_snapshot_readers{0U};
  };

  [[nodiscard]] platform::ports::Result<StagedTargetObject>
  stage_and_seal_on_cell(TransitionCellRuntimeV22& target_rt,
                         const Uuid& cluster_uuid,
                         const Digest256& authority_scope_id,
                         const Digest256& object_id,
                         std::uint64_t object_generation,
                         std::uint64_t layout_epoch,
                         std::span<const Byte> payload);

  [[nodiscard]] platform::ports::Result<Bytes> decode_verified_from_cell(
      const TransitionCellRuntimeV22& rt, const Digest256& object_id,
      std::uint64_t object_generation) const;

  [[nodiscard]] platform::ports::Status erase_layout_shards_with_hfgp(
      TransitionCellRuntimeV22& rt, const Uuid& cluster_uuid,
      const Digest256& layout_digest, std::uint64_t layout_epoch,
      std::uint64_t placement_epoch, std::uint64_t allocation_gen,
      bool physical_tag6);

  [[nodiscard]] Digest256 compute_manifest_root_for_range(
      const std::string& start_key, const std::string& end_key,
      const Uuid& cell_uuid) const;

  [[nodiscard]] platform::ports::Status advance_plan_revision(
      ManagedPlanState& st, HfptPhase next_phase);

  mutable std::mutex mu_{};
  RangeReservationTableV22& reservations_;
  federation::MultiCellFederationCoordinatorV22* federation_coord_{nullptr};
  codec::ProductErasureCodecV22 codec_{};
  repair::PeelingAndResidualDecoder decoder_{};
  std::map<Uuid, TransitionCellRuntimeV22> cells_{};
  std::map<std::string, ObjectRecord> authoritative_objects_{};
  std::map<Uuid, ManagedPlanState> plans_{};
};

}  // namespace harnessfs::raid::transition
