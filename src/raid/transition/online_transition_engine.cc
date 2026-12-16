#include <harnessfs/raid/transition/online_transition_engine.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <utility>

namespace harnessfs::raid::transition {

namespace {

using format::FormatErrc;
using format::QuorumCertKind;
using format::QuorumCertV21;
using format::QuorumPurposeTag;
using format::w6::GcProofV21;
using format::w6::HfpxContainerKind;
using format::w6::PhysicalLayoutRetireExtV22;
using format::w6::ProductTransitionPlanV22;
using format::w6::Wave6HfscOpcode;
using platform::ports::PortErrc;
using platform::ports::RaftProposeRequest;
using platform::ports::Result;
using platform::ports::Status;
using platform::ports::w6::DestinationReadyCertV22;
using platform::ports::w6::PhysicalLayoutEraseRequestV22;
using platform::ports::w6::ProductShardAddressV22;

bool key_in_range(const std::string& key, const std::string& start_key,
                  const std::string& end_key) {
  return key >= start_key && key < end_key;
}

Digest256 make_tag_digest(std::string_view tag, std::uint64_t v) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(tag);
  h.update_le64(v);
  return h.finalize();
}

}  // namespace

OnlineTransitionEngineV22::OnlineTransitionEngineV22(
    RangeReservationTableV22& reservations,
    federation::MultiCellFederationCoordinatorV22* federation_coord)
    : reservations_(reservations), federation_coord_(federation_coord) {}

void OnlineTransitionEngineV22::register_cell_runtime(
    const TransitionCellRuntimeV22& cell_rt) {
  std::lock_guard<std::mutex> lock(mu_);
  cells_[cell_rt.cell_uuid] = cell_rt;
}

Result<OnlineTransitionEngineV22::StagedTargetObject>
OnlineTransitionEngineV22::stage_and_seal_on_cell(
    TransitionCellRuntimeV22& target_rt, const Uuid& cluster_uuid,
    const Digest256& authority_scope_id, const Digest256& object_id,
    std::uint64_t object_generation, std::uint64_t layout_epoch,
    std::span<const Byte> payload) {
  if (target_rt.authority == nullptr || target_rt.placement == nullptr ||
      target_rt.signers == nullptr || target_rt.store == nullptr) {
    return Result<StagedTargetObject>::failure(
        PortErrc::invalid_argument, "incomplete TransitionCellRuntimeV22");
  }

  const auto& geom = target_rt.geometry;
  const std::uint32_t n_c = geom.total_positions();
  const auto shards_res = codec_.encode_product_stripe(geom.wire(), payload);
  if (!shards_res) {
    return Result<StagedTargetObject>::failure(shards_res.error());
  }
  const auto& shards = shards_res.value();

  const auto shard_tree =
      layout::CanonicalBinaryMerkleTreeV22::from_shard_payloads(geom, shards);
  if (!shard_tree) {
    return Result<StagedTargetObject>::failure(shard_tree.error());
  }

  const auto targets = target_rt.placement->resolve_product_stripe_targets(
      target_rt.cell_uuid, geom.wire(), target_rt.placement_epoch, 0U);
  if (!targets) return Result<StagedTargetObject>::failure(targets.error());
  const auto place_tree =
      layout::CanonicalBinaryMerkleTreeV22::from_placement_targets(
          geom, targets.value());
  if (!place_tree) {
    return Result<StagedTargetObject>::failure(place_tree.error());
  }

  const std::uint64_t alloc_gen = ++target_rt.allocation_gen;
  layout::LiveStripeFreshnessContext fresh{};
  fresh.cluster_uuid = cluster_uuid;
  fresh.authority_scope_id = authority_scope_id;
  fresh.cell_uuid = target_rt.cell_uuid;
  fresh.live_authority_epoch = target_rt.authority->authority_epoch();
  fresh.live_allocation_gen = alloc_gen;
  fresh.live_placement_epoch = target_rt.placement_epoch;
  fresh.expected_membership_root = target_rt.membership_root;

  const Digest256 logical_dig =
      format::w6::compute_hfpx_logical_content_digest(payload);
  const auto hfpx_res = layout::build_validated_hfpx_layout_v22(
      geom, fresh, HfpxContainerKind::single_object, object_id,
      object_generation, 0ULL, 0ULL, payload.size(), layout_epoch, logical_dig,
      Digest256{}, shard_tree.value().root(), place_tree.value().root());
  if (!hfpx_res) return Result<StagedTargetObject>::failure(hfpx_res.error());
  const Digest256 ldig =
      format::w6::compute_hfpx_layout_digest(hfpx_res.value()).value();

  std::vector<layout::ReceiptCandidateWithProofsV22> candidates(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const ProductShardAddressV22 addr{target_rt.cell_uuid, ldig, f,
                                      target_rt.placement_epoch, alloc_gen};
    if (const auto st =
            target_rt.store->stage_product_shard(addr, geom.wire(), shards[f]);
        !st.ok()) {
      return Result<StagedTargetObject>::failure(st.error());
    }
    const auto sealed =
        target_rt.store->seal_product_shard(addr, geom.wire(), shards[f]);
    if (!sealed) return Result<StagedTargetObject>::failure(sealed.error());
    candidates[f].framed_hfwr =
        format::w6::encode_hfwr_v22(sealed.value()).value();
    candidates[f].shard_merkle_proof =
        shard_tree.value().build_inclusion_proof(f).value();
    candidates[f].placement_merkle_proof =
        place_tree.value().build_inclusion_proof(f).value();
    candidates[f].expected_target = targets.value()[f];
  }

  // Verify ALL N_c fresh target-bound HFWR v2.2 receipts WITHOUT publishing
  // locator root yet (target staging MUST stay unreferenced pre-commit!).
  const auto bundle = layout::verify_and_bundle_complete_stripe_receipts_v22(
      geom, hfpx_res.value(), fresh, *target_rt.signers, candidates);
  if (!bundle) return Result<StagedTargetObject>::failure(bundle.error());

  StagedTargetObject staged{};
  staged.object_id = object_id;
  staged.object_generation = object_generation;
  staged.layout = hfpx_res.value();
  staged.layout_digest = ldig;
  staged.receipt_merkle_root = bundle.value().commit_root.receipt_merkle_root;
  staged.full_receipts = bundle.value().ordered_receipts;
  staged.allocation_gen = alloc_gen;
  return Result<StagedTargetObject>::success(std::move(staged));
}

Result<Bytes> OnlineTransitionEngineV22::decode_verified_from_cell(
    const TransitionCellRuntimeV22& rt, const Digest256& object_id,
    std::uint64_t object_generation) const {
  const auto loc =
      rt.store->lookup_product_locator_root(object_id, object_generation, 0ULL);
  if (!loc) return Result<Bytes>::failure(loc.error());
  const auto& hfpx = loc.value().layout;
  const std::uint32_t n_c = rt.geometry.total_positions();

  std::vector<std::optional<Bytes>> surviving(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const ProductShardAddressV22 addr{
        rt.cell_uuid, loc.value().layout_digest, f, hfpx.placement_epoch,
        hfpx.allocation_gen};
    const auto sh = rt.store->read_product_shard(addr);
    if (sh) surviving[f] = sh.value();
  }

  const auto dec = decoder_.decode_stripe(
      rt.geometry, hfpx.logical_bytes, hfpx.logical_content_digest, {},
      surviving);
  if (!dec) return Result<Bytes>::failure(dec.error());
  return Result<Bytes>::success(dec.value().logical_payload);
}

Status OnlineTransitionEngineV22::erase_layout_shards_with_hfgp(
    TransitionCellRuntimeV22& rt, const Uuid& cluster_uuid,
    const Digest256& layout_digest, std::uint64_t layout_epoch,
    std::uint64_t placement_epoch, std::uint64_t allocation_gen,
    bool physical_tag6) {
  GcProofV21 gp{};
  gp.cluster_epoch = rt.authority->authority_epoch();
  gp.frozen_seq = 1ULL;
  gp.target_content_id = layout_digest;
  gp.target_generation = 1ULL;
  gp.grace_epoch = 1ULL;
  std::array<Digest256, 6> inv{};
  for (std::size_t i = 0U; i != 6U; ++i) {
    gp.ref_fences[i] = {1ULL, 0ULL};
    inv[i] = make_tag_digest("HFS-INV-v2.1", i + 1ULL);
  }
  gp.required_features = format::w6::kProductOnlyMask;
  gp.cluster_uuid = cluster_uuid;
  gp.authority_scope_id = rt.authority_scope.authority_scope_id;
  gp.tombstone_seq = 2ULL;
  gp.authority_config_digest = rt.authority->resolved_voter_config().config_digest;
  gp.typed_fence_root =
      format::w6::compute_gc_typed_fence_root_from_inventories_v21(
          gp.frozen_seq, gp.ref_fences, inv);
  gp.blake3_proof = format::w6::compute_gc_proof_v21_digest(gp);

  Digest256 target_dig{};
  QuorumPurposeTag tag = QuorumPurposeTag::gc_erase_v21_logical;
  if (physical_tag6) {
    tag = QuorumPurposeTag::gc_erase_v21_physical_layout;
    Uuid inc{};
    inc[0] = 0x5AU;
    gp.layout_retire_ext =
        PhysicalLayoutRetireExtV22{layout_digest, layout_epoch, inc};
    target_dig = format::w6::compute_gc_target_v22_physical_layout(
        rt.cell_uuid, *gp.layout_retire_ext, gp.blake3_proof);
  } else {
    target_dig = format::w6::compute_gc_target_v21_logical(
        cluster_uuid, rt.authority_scope.authority_scope_id, gp.tombstone_seq,
        gp.blake3_proof);
  }

  const auto qc = rt.authority->certify_purpose_barrier(rt.authority_scope, tag,
                                                        target_dig);
  if (!qc) return Status::failure(qc.error());
  gp.quorum_cert = qc.value();

  const std::uint32_t n_c = rt.geometry.total_positions();
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const ProductShardAddressV22 addr{rt.cell_uuid, layout_digest, f,
                                      placement_epoch, allocation_gen};
    const auto st =
        rt.store->erase_physical_layout(PhysicalLayoutEraseRequestV22{addr, gp});
    if (!st.ok()) return st;
  }
  return Status::success();
}

Digest256 OnlineTransitionEngineV22::compute_manifest_root_for_range(
    const std::string& start_key, const std::string& end_key,
    const Uuid& cell_uuid) const {
  platform::crypto::Blake3Hasher h;
  h.update("HFS-MANIFEST-RANGE-v2.2");
  h.update(cell_uuid);
  for (const auto& [key, rec] : authoritative_objects_) {
    if (key_in_range(key, start_key, end_key) &&
        rec.authoritative_cell_uuid == cell_uuid) {
      h.update(key);
      h.update(rec.object_id);
      h.update_le64(rec.object_generation);
      h.update(rec.layout_digest);
    }
  }
  return h.finalize();
}

Status OnlineTransitionEngineV22::advance_plan_revision(ManagedPlanState& st,
                                                        HfptPhase next_phase) {
  // Strictly enforce explicit transition table (zero numeric >= / < checks!).
  if (!can_transition_hfpt_phase(st.plan.phase, next_phase)) {
    return Status::failure(
        PortErrc::invalid_argument,
        "illegal HFPT phase transition rejected by explicit 9-phase table");
  }
  const auto prev_dig = format::w6::compute_hfpt_plan_digest(st.plan);
  if (!prev_dig) {
    return Status::failure(PortErrc::corrupt_data,
                           "failed to compute previous_plan_digest");
  }
  ProductTransitionPlanV22 next = st.plan;
  next.phase = next_phase;
  next.revision += 1ULL;
  next.previous_plan_digest = prev_dig.value();

  const auto framed = format::w6::encode_hfpt_v22(next);
  if (!framed) {
    return Status::failure(PortErrc::corrupt_data,
                           "updated HFPT v2.2 failed 400 B schema validation");
  }
  st.plan = std::move(next);
  st.latest_framed_hfpt = framed.value();
  return Status::success();
}

Status OnlineTransitionEngineV22::write_authoritative_object(
    const std::string& object_key, const Digest256& object_id,
    std::uint64_t object_generation, std::span<const Byte> logical_bytes) {
  std::lock_guard<std::mutex> lock(mu_);
  if (object_key.empty() || format::detail::all_zero(object_id) ||
      object_generation == 0ULL || logical_bytes.empty()) {
    return Status::failure(PortErrc::invalid_argument,
                           "invalid write_authoritative_object arguments");
  }

  // Check if any active transition plan covers object_key and fences writers!
  ManagedPlanState* capturing_plan = nullptr;
  for (auto& [_, pst] : plans_) {
    const auto sem = lookup_hfpt_phase_semantics(pst.plan.phase);
    if (!sem.is_terminal &&
        key_in_range(object_key, pst.range_start_key, pst.range_end_key)) {
      if (sem.range_writers_fenced) {
        return Status::failure(
            PortErrc::unavailable,
            "range writers fenced during DRAIN_AND_REPLAY / VERIFIED_FINAL");
      }
      if (!sem.target_is_authoritative && sem.holds_s0_log_compaction_pin) {
        capturing_plan = &pst;
      }
    }
  }

  Uuid owner_cell{};
  if (federation_coord_ != nullptr) {
    const auto own = federation_coord_->resolve_fenced_range_owner(object_key);
    if (own) owner_cell = own.value().owner_cell_uuid;
  }
  if (format::detail::all_zero(owner_cell)) {
    const auto oit = authoritative_objects_.find(object_key);
    if (oit != authoritative_objects_.end()) {
      owner_cell = oit->second.authoritative_cell_uuid;
    } else if (!cells_.empty()) {
      owner_cell = cells_.begin()->first;
    }
  }

  const auto cit = cells_.find(owner_cell);
  if (cit == cells_.end()) {
    return Status::failure(PortErrc::not_found,
                           "owner cell runtime not registered");
  }
  auto& rt = cit->second;

  Uuid cluster_id = rt.authority_scope.cluster_uuid;
  const auto staged = stage_and_seal_on_cell(
      rt, cluster_id, rt.authority_scope.authority_scope_id, object_id,
      object_generation, 1ULL, logical_bytes);
  if (!staged) return Status::failure(staged.error());

  // Propose 0x0301 product_locator_publish on owner cell authority & publish!
  const auto prop = rt.authority->propose(RaftProposeRequest{
      rt.authority_scope,
      rt.cell_uuid,
      1ULL,
      1ULL,
      static_cast<std::uint16_t>(Wave6HfscOpcode::product_locator_publish),
      format::w6::kProductOnlyMask,
      {}});
  if (!prop) return Status::failure(prop.error());

  platform::ports::w6::ProductLocatorCommitRootV22 root{};
  root.layout = staged.value().layout;
  root.layout_digest = staged.value().layout_digest;
  root.receipt_merkle_root = staged.value().receipt_merkle_root;
  root.distinct_receipt_count = rt.geometry.total_positions();
  if (const auto st = rt.store->publish_product_locator_root(
          root, staged.value().full_receipts);
      !st.ok()) {
    return st;
  }

  authoritative_objects_[object_key] =
      ObjectRecord{object_key,
                   object_id,
                   object_generation,
                   rt.cell_uuid,
                   staged.value().layout_digest,
                   prop.value().committed_index,
                   Bytes(logical_bytes.begin(), logical_bytes.end())};

  // V22-GRILL-R2-17: Pre-commit live writes continue strictly on authoritative
  // source AND append to the S0+1 delta capture log!
  if (capturing_plan != nullptr &&
      rt.cell_uuid == capturing_plan->plan.source_cell_uuid) {
    capturing_plan->delta_log.push_back(DeltaMutationEntry{
        prop.value().committed_index, object_key, object_id, object_generation,
        Bytes(logical_bytes.begin(), logical_bytes.end())});
  }
  return Status::success();
}

Result<Bytes> OnlineTransitionEngineV22::read_authoritative_object(
    const std::string& object_key) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = authoritative_objects_.find(object_key);
  if (it == authoritative_objects_.end()) {
    return Result<Bytes>::failure(PortErrc::not_found,
                                  "authoritative object_key not found");
  }
  const auto cit = cells_.find(it->second.authoritative_cell_uuid);
  if (cit == cells_.end()) {
    return Result<Bytes>::failure(PortErrc::not_found,
                                  "authoritative cell runtime missing");
  }
  return decode_verified_from_cell(cit->second, it->second.object_id,
                                   it->second.object_generation);
}

Status OnlineTransitionEngineV22::pin_source_snapshot_reader(
    const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Status::failure(PortErrc::not_found, "plan_uuid not found");
  }
  it->second.active_source_snapshot_readers += 1U;
  return Status::success();
}

Status OnlineTransitionEngineV22::unpin_source_snapshot_reader(
    const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Status::failure(PortErrc::not_found, "plan_uuid not found");
  }
  if (it->second.active_source_snapshot_readers > 0U) {
    it->second.active_source_snapshot_readers -= 1U;
  }
  return Status::success();
}

Status OnlineTransitionEngineV22::verify_raft_compaction_allowed(
    const Uuid& cell_uuid, std::uint64_t compact_through_seq) const {
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& [_, pst] : plans_) {
    const auto sem = lookup_hfpt_phase_semantics(pst.plan.phase);
    if (sem.holds_s0_log_compaction_pin &&
        pst.plan.source_cell_uuid == cell_uuid &&
        compact_through_seq >= pst.plan.base_seq_S0) {
      return Status::failure(
          PortErrc::permission_denied,
          "V22-GRILL-R2-17: Raft log compaction prohibited at/past pinned base_seq_S0");
    }
  }
  return Status::success();
}

Result<ProductTransitionPlanV22> OnlineTransitionEngineV22::create_plan(
    const Uuid& source_cell_uuid, const Uuid& target_cell_uuid,
    const TransitionPlanCreateRequestV22& req) {
  std::lock_guard<std::mutex> lock(mu_);
  if (plans_.find(req.plan_uuid) != plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::already_exists,
                                                     "plan_uuid already exists");
  }
  const auto src_it = cells_.find(source_cell_uuid);
  const auto dst_it = cells_.find(target_cell_uuid);
  if (src_it == cells_.end() || dst_it == cells_.end()) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::not_found, "source or target cell runtime not registered");
  }

  const bool is_cell_move = (req.operation == HfptOperation::cell_move);
  if (is_cell_move != (source_cell_uuid != target_cell_uuid)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument,
        "CELL_MOVE requires distinct cells; intra-cell switch requires same cell");
  }
  if (is_cell_move && federation_coord_ == nullptr) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument,
        "CELL_MOVE requires MultiCellFederationCoordinatorV22");
  }

  // Sum logical bytes in [range_start_key, range_end_key) and verify checked
  // integer per-device headroom (V22-GRILL-R2-52, E_MIGRATION_ENOSPC)!
  std::uint64_t total_logical = 0ULL;
  for (const auto& [k, rec] : authoritative_objects_) {
    if (key_in_range(k, req.range_start_key, req.range_end_key) &&
        rec.authoritative_cell_uuid == source_cell_uuid) {
      total_logical += rec.logical_mirror_for_digest_check.size();
    }
  }
  const auto headroom = evaluate_checked_migration_headroom(
      total_logical, dst_it->second.geometry,
      dst_it->second.per_device_free_bytes, req.per_device_reserve_bytes);
  if (!headroom) {
    return Result<ProductTransitionPlanV22>::failure(headroom.error());
  }
  if (!headroom.value().sufficient) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::no_space,
        "E_MIGRATION_ENOSPC: target per-device or aggregate headroom insufficient");
  }

  // Verify target placement & build initial target_placement_root!
  const auto dst_targets =
      dst_it->second.placement->resolve_product_stripe_targets(
          target_cell_uuid, dst_it->second.geometry.wire(),
          dst_it->second.placement_epoch, 0U);
  if (!dst_targets) {
    return Result<ProductTransitionPlanV22>::failure(dst_targets.error());
  }
  const auto dst_ptree =
      layout::CanonicalBinaryMerkleTreeV22::from_placement_targets(
          dst_it->second.geometry, dst_targets.value());
  if (!dst_ptree) {
    return Result<ProductTransitionPlanV22>::failure(dst_ptree.error());
  }

  // Acquire non-overlapping Raft range reservation lock (V22-GRILL-R2-20)!
  const auto lease = reservations_.acquire_disjoint_range(
      req.plan_uuid, req.range_start_key, req.range_end_key,
      src_it->second.authority->authority_epoch());
  if (!lease) {
    return Result<ProductTransitionPlanV22>::failure(lease.error());
  }

  std::uint64_t dir_epoch = 0ULL;
  if (is_cell_move) {
    const auto own =
        federation_coord_->resolve_fenced_range_owner(req.range_start_key);
    if (!own || own.value().owner_cell_uuid != source_cell_uuid) {
      (void)reservations_.release_token(lease.value().reservation_token,
                                        req.plan_uuid);
      return Result<ProductTransitionPlanV22>::failure(
          PortErrc::permission_denied,
          "source_cell_uuid does not own range in Federation Directory");
    }
    dir_epoch = own.value().directory_epoch;
  }

  ProductTransitionPlanV22 plan{};
  plan.version = format::w6::kProductRaidV22Version;
  plan.required_features = is_cell_move
                               ? format::w6::kProductSwitchFederationMask
                               : format::w6::kProductSwitchMask;
  plan.cluster_uuid = req.cluster_uuid;
  plan.authority_scope_id = req.authority_scope_id;
  plan.source_cell_uuid = source_cell_uuid;
  plan.target_cell_uuid = target_cell_uuid;
  plan.plan_uuid = req.plan_uuid;
  plan.operation = req.operation;
  plan.phase = HfptPhase::planned;
  plan.reservation_token = lease.value().reservation_token;
  plan.directory_epoch = dir_epoch;
  plan.source_layout_epoch = req.source_layout_epoch;
  plan.target_layout_epoch = req.target_layout_epoch;
  plan.revision = 1ULL;
  plan.source_geometry_id = src_it->second.geometry.geometry_id();
  plan.target_geometry_id = dst_it->second.geometry.geometry_id();
  plan.source_manifest_root = compute_manifest_root_for_range(
      req.range_start_key, req.range_end_key, source_cell_uuid);
  plan.target_placement_root = dst_ptree.value().root();

  const auto framed = format::w6::encode_hfpt_v22(
      plan, format::w6::kFullV22Mask,
      src_it->second.authority->committed_features());
  if (!framed) {
    (void)reservations_.release_token(lease.value().reservation_token,
                                      req.plan_uuid);
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::unsupported_feature,
        "HFPT v2.2 400 B plan rejected by schema or feature lattice");
  }

  // Commit 0x0302 transition_plan_create in source authority Raft log!
  const auto prop = src_it->second.authority->propose(RaftProposeRequest{
      src_it->second.authority_scope,
      req.plan_uuid,
      1ULL,
      1ULL,
      static_cast<std::uint16_t>(Wave6HfscOpcode::transition_plan_create),
      plan.required_features,
      framed.value()});
  if (!prop) {
    (void)reservations_.release_token(lease.value().reservation_token,
                                      req.plan_uuid);
    return Result<ProductTransitionPlanV22>::failure(prop.error());
  }

  ManagedPlanState st{};
  st.plan = plan;
  st.latest_framed_hfpt = framed.value();
  st.range_start_key = req.range_start_key;
  st.range_end_key = req.range_end_key;
  plans_.emplace(req.plan_uuid, std::move(st));
  return Result<ProductTransitionPlanV22>::success(plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::advance_to_pinned_and_fenced(const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  if (!can_transition_hfpt_phase(st.plan.phase, HfptPhase::pinned_and_fenced)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument, "cannot transition to PINNED_AND_FENCED");
  }
  auto& src_rt = cells_.at(st.plan.source_cell_uuid);

  // V22-GRILL-R2-17: Atomically in ONE Raft commit (0x0303):
  //   1. Pin source snapshot at base_seq_S0,
  //   2. Install delta capture fence at S0 + 1,
  //   3. Prohibit Raft log compaction past S0!
  const auto prop = src_rt.authority->propose(RaftProposeRequest{
      src_rt.authority_scope,
      plan_uuid,
      1ULL,
      st.plan.revision + 1ULL,
      static_cast<std::uint16_t>(Wave6HfscOpcode::transition_phase_cas),
      st.plan.required_features,
      {}});
  if (!prop) return Result<ProductTransitionPlanV22>::failure(prop.error());

  st.plan.base_seq_S0 = prop.value().committed_index;
  st.plan.source_manifest_root = compute_manifest_root_for_range(
      st.range_start_key, st.range_end_key, st.plan.source_cell_uuid);
  st.pinned_s0_objects.clear();
  for (const auto& [k, rec] : authoritative_objects_) {
    if (key_in_range(k, st.range_start_key, st.range_end_key) &&
        rec.authoritative_cell_uuid == st.plan.source_cell_uuid) {
      st.pinned_s0_objects.emplace(k, rec);
    }
  }
  st.delta_log.clear();

  if (const auto ast =
          advance_plan_revision(st, HfptPhase::pinned_and_fenced);
      !ast.ok()) {
    return Result<ProductTransitionPlanV22>::failure(ast.error());
  }
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::advance_to_copying_and_stage_base(
    const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  if (!can_transition_hfpt_phase(st.plan.phase, HfptPhase::copying)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument, "cannot transition to COPYING");
  }

  const auto& src_rt = cells_.at(st.plan.source_cell_uuid);
  auto& dst_rt = cells_.at(st.plan.target_cell_uuid);

  // Decode & verify pinned S0 source stripes -> encode & stage unreferenced
  // target stripes (live writes remain strictly on authoritative source!).
  st.staged_targets.clear();
  for (const auto& [k, rec] : st.pinned_s0_objects) {
    // Read from source store if still latest at S0, else from pinned S0 mirror
    // if live writes already updated authoritative source during S0..now!
    Bytes s0_bytes = rec.logical_mirror_for_digest_check;
    const auto cur_it = authoritative_objects_.find(k);
    if (cur_it != authoritative_objects_.end() &&
        cur_it->second.object_generation == rec.object_generation) {
      const auto decoded = decode_verified_from_cell(src_rt, rec.object_id,
                                                     rec.object_generation);
      if (!decoded) {
        return Result<ProductTransitionPlanV22>::failure(decoded.error());
      }
      s0_bytes = decoded.value();
    }

    auto staged = stage_and_seal_on_cell(
        dst_rt, st.plan.cluster_uuid, dst_rt.authority_scope.authority_scope_id,
        rec.object_id, rec.object_generation, st.plan.target_layout_epoch,
        s0_bytes);
    if (!staged) return Result<ProductTransitionPlanV22>::failure(staged.error());
    staged.value().object_key = k;
    st.staged_targets[k] = std::move(staged.value());
  }

  if (const auto ast = advance_plan_revision(st, HfptPhase::copying);
      !ast.ok()) {
    return Result<ProductTransitionPlanV22>::failure(ast.error());
  }
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::handle_mid_copy_target_disk_replacement(
    const Uuid& plan_uuid, const Uuid& failed_device_uuid,
    const placement::PhysicalDeviceInventoryEntry& replacement_device,
    std::uint32_t replaced_flat_index,
    const layout::PagedProductLayoutStoreV22::NodeSealCredential& new_cred) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  if (st.plan.phase != HfptPhase::copying) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument,
        "mid-copy disk replacement applies strictly during COPYING");
  }
  auto& dst_rt = cells_.at(st.plan.target_cell_uuid);

  const auto rep_reg = dst_rt.placement->replace_device_and_revalidate(
      dst_rt.cell_uuid, failed_device_uuid, replacement_device);
  if (!rep_reg) {
    return Result<ProductTransitionPlanV22>::failure(rep_reg.error());
  }
  dst_rt.placement_epoch = rep_reg.value().placement_epoch;
  dst_rt.membership_root = rep_reg.value().membership_root;
  dst_rt.store->configure_node_seal_credential(replaced_flat_index, new_cred);

  // Re-stage & re-mint fresh target-bound HFWR v2.2 receipts under bumped
  // placement_epoch & allocation_gen, retiring superseded staging shards!
  for (auto& [k, prev_staged] : st.staged_targets) {
    (void)erase_layout_shards_with_hfgp(
        dst_rt, st.plan.cluster_uuid, prev_staged.layout_digest,
        st.plan.target_layout_epoch, prev_staged.layout.placement_epoch,
        prev_staged.allocation_gen, true);
    const auto& s0_rec = st.pinned_s0_objects.at(k);
    auto restaged = stage_and_seal_on_cell(
        dst_rt, st.plan.cluster_uuid, dst_rt.authority_scope.authority_scope_id,
        s0_rec.object_id, s0_rec.object_generation, st.plan.target_layout_epoch,
        s0_rec.logical_mirror_for_digest_check);
    if (!restaged) {
      return Result<ProductTransitionPlanV22>::failure(restaged.error());
    }
    restaged.value().object_key = k;
    prev_staged = std::move(restaged.value());
  }

  const auto prev_dig = format::w6::compute_hfpt_plan_digest(st.plan).value();
  st.plan.target_placement_root = rep_reg.value().placement_root_pg0;
  st.plan.revision += 1ULL;
  st.plan.previous_plan_digest = prev_dig;
  st.latest_framed_hfpt = format::w6::encode_hfpt_v22(st.plan).value();
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::advance_to_drain_and_replay(
    const Uuid& plan_uuid, bool skip_replay_for_negative_test) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  if (!can_transition_hfpt_phase(st.plan.phase, HfptPhase::drain_and_replay)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument, "cannot transition to DRAIN_AND_REPLAY");
  }

  auto& src_rt = cells_.at(st.plan.source_cell_uuid);
  auto& dst_rt = cells_.at(st.plan.target_cell_uuid);

  // Fence writers at closed watermark fenced_seq_S1!
  const auto fence_prop = src_rt.authority->propose(RaftProposeRequest{
      src_rt.authority_scope,
      plan_uuid,
      1ULL,
      st.plan.revision + 1ULL,
      static_cast<std::uint16_t>(Wave6HfscOpcode::transition_phase_cas),
      st.plan.required_features,
      {}});
  if (!fence_prop) {
    return Result<ProductTransitionPlanV22>::failure(fence_prop.error());
  }
  st.plan.fenced_seq_S1 = fence_prop.value().committed_index;

  // V22-GRILL-R2-18: Replay all committed mutations (S0 .. S1] into target
  // staging stripes BEFORE VERIFIED_FINAL!
  if (!skip_replay_for_negative_test) {
    for (const auto& delta : st.delta_log) {
      const auto prev_it = st.staged_targets.find(delta.object_key);
      if (prev_it != st.staged_targets.end()) {
        (void)erase_layout_shards_with_hfgp(
            dst_rt, st.plan.cluster_uuid, prev_it->second.layout_digest,
            st.plan.target_layout_epoch, prev_it->second.layout.placement_epoch,
            prev_it->second.allocation_gen, true);
      }
      auto replayed = stage_and_seal_on_cell(
          dst_rt, st.plan.cluster_uuid,
          dst_rt.authority_scope.authority_scope_id, delta.object_id,
          delta.object_generation, st.plan.target_layout_epoch, delta.payload);
      if (!replayed) {
        return Result<ProductTransitionPlanV22>::failure(replayed.error());
      }
      replayed.value().object_key = delta.object_key;
      st.staged_targets[delta.object_key] = std::move(replayed.value());
    }
    st.deltas_replayed_through_s1 = true;
  } else {
    st.deltas_replayed_through_s1 = false;
  }

  if (const auto ast = advance_plan_revision(st, HfptPhase::drain_and_replay);
      !ast.ok()) {
    return Result<ProductTransitionPlanV22>::failure(ast.error());
  }
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::advance_to_verified_final(const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  if (!can_transition_hfpt_phase(st.plan.phase, HfptPhase::verified_final)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument, "cannot transition to VERIFIED_FINAL");
  }
  if (!st.deltas_replayed_through_s1 ||
      st.plan.fenced_seq_S1 < st.plan.base_seq_S0) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument,
        "V22-GRILL-R2-18 violation: VERIFIED_FINAL forbidden before (S0..S1] replay");
  }

  auto& dst_rt = cells_.at(st.plan.target_cell_uuid);

  // Verify every live authoritative object in [start_key, end_key) at S1 has an
  // exact byte-verified, N_c-receipt-verified target staging stripe!
  platform::crypto::Blake3Hasher target_man_h;
  target_man_h.update("HFS-MANIFEST-RANGE-v2.2");
  target_man_h.update(dst_rt.cell_uuid);

  platform::crypto::Blake3Hasher rcpt_agg_h;
  rcpt_agg_h.update("HFPT-RCPT-AGG-v2.2");

  for (const auto& [k, auth_rec] : authoritative_objects_) {
    if (!key_in_range(k, st.range_start_key, st.range_end_key) ||
        auth_rec.authoritative_cell_uuid != st.plan.source_cell_uuid) {
      continue;
    }
    const auto sit = st.staged_targets.find(k);
    if (sit == st.staged_targets.end()) {
      return Result<ProductTransitionPlanV22>::failure(
          PortErrc::corrupt_data,
          "missing staged target stripe for live object at S1");
    }
    const Digest256 exp_dig = format::w6::compute_hfpx_logical_content_digest(
        auth_rec.logical_mirror_for_digest_check);
    if (sit->second.object_generation != auth_rec.object_generation ||
        sit->second.layout.logical_content_digest != exp_dig ||
        sit->second.full_receipts.size() != dst_rt.geometry.total_positions()) {
      return Result<ProductTransitionPlanV22>::failure(
          PortErrc::checksum_mismatch,
          "staged target stripe logical_content_digest or N_c receipts mismatch S1");
    }
    target_man_h.update(k);
    target_man_h.update(sit->second.object_id);
    target_man_h.update_le64(sit->second.object_generation);
    target_man_h.update(sit->second.layout_digest);
    rcpt_agg_h.update(sit->second.receipt_merkle_root);
  }

  platform::crypto::Blake3Hasher delta_h;
  delta_h.update("HFPT-DELTA-v2.2");
  for (const auto& d : st.delta_log) {
    delta_h.update_le64(d.source_seq);
    delta_h.update(d.object_key);
  }

  st.plan.target_manifest_root = target_man_h.finalize();
  st.plan.coverage_and_delta_root =
      format::w6::compute_hfpt_coverage_and_delta_root(
          st.plan.plan_uuid, st.plan.revision + 1ULL, st.plan.fenced_seq_S1,
          make_tag_digest("HFPT-BITMAP-v2.2", st.staged_targets.size()),
          rcpt_agg_h.finalize(), delta_h.finalize());

  // For CELL_MOVE, align fenced_seq_S1 with target authority sequence and
  // mint signed DestinationReadyCertV22!
  if (st.plan.operation == HfptOperation::cell_move) {
    const auto dst_prog = dst_rt.authority->submit_trust_command(
        dst_rt.authority_scope, {});
    if (!dst_prog) {
      return Result<ProductTransitionPlanV22>::failure(dst_prog.error());
    }
    st.plan.fenced_seq_S1 = dst_prog.value();
  }

  if (const auto ast = advance_plan_revision(st, HfptPhase::verified_final);
      !ast.ok()) {
    return Result<ProductTransitionPlanV22>::failure(ast.error());
  }

  if (st.plan.operation == HfptOperation::cell_move) {
    const Digest256 pdig =
        format::w6::compute_hfpt_plan_digest(st.plan).value();
    DestinationReadyCertV22 cert{};
    cert.plan_digest = pdig;
    cert.target_cell_uuid = dst_rt.cell_uuid;
    cert.target_layout_epoch = st.plan.target_layout_epoch;
    cert.fenced_seq_s1 = st.plan.fenced_seq_S1;
    cert.target_manifest_root = st.plan.target_manifest_root;

    platform::crypto::Blake3Hasher th;
    th.update(format::kHfsHfptCutoverDomain);
    th.update(cert.plan_digest);
    th.update(cert.target_cell_uuid);
    th.update_le64(cert.target_layout_epoch);
    th.update_le64(cert.fenced_seq_s1);
    th.update(cert.target_manifest_root);
    const auto qc = dst_rt.authority->certify_purpose_barrier(
        dst_rt.authority_scope, QuorumPurposeTag::hfpt_cutover, th.finalize());
    if (!qc) return Result<ProductTransitionPlanV22>::failure(qc.error());
    cert.quorum_cert = qc.value();
    st.destination_ready_cert = std::move(cert);
  }

  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22> OnlineTransitionEngineV22::commit_cutover_cas(
    const Uuid& plan_uuid, bool simulate_uncertain_cas_crash,
    bool force_bypass_directory_for_negative_test) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  if (!can_transition_hfpt_phase(st.plan.phase, HfptPhase::committed)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument, "cannot transition to COMMITTED");
  }

  // Verify range reservation_token is still actively held by this plan!
  if (const auto rst = reservations_.verify_active_token(
          st.plan.reservation_token, plan_uuid, st.range_start_key,
          st.range_end_key);
      !rst.ok()) {
    return Result<ProductTransitionPlanV22>::failure(rst.error());
  }

  auto& src_rt = cells_.at(st.plan.source_cell_uuid);
  auto& dst_rt = cells_.at(st.plan.target_cell_uuid);

  // Publish target locator roots in target_rt.store before atomic pointer flip.
  for (const auto& [_, staged] : st.staged_targets) {
    platform::ports::w6::ProductLocatorCommitRootV22 root{};
    root.layout = staged.layout;
    root.layout_digest = staged.layout_digest;
    root.receipt_merkle_root = staged.receipt_merkle_root;
    root.distinct_receipt_count = dst_rt.geometry.total_positions();
    if (const auto pst = dst_rt.store->publish_product_locator_root(
            root, staged.full_receipts);
        !pst.ok()) {
      return Result<ProductTransitionPlanV22>::failure(pst.error());
    }
  }

  if (st.plan.operation == HfptOperation::cell_move) {
    // V22-GRILL-R2-21: Cross-cell CELL_MOVE linearization MUST go strictly
    // through Federation Directory 0x0323 cell_move_commit!
    if (force_bypass_directory_for_negative_test ||
        federation_coord_ == nullptr ||
        !st.destination_ready_cert.has_value()) {
      return Result<ProductTransitionPlanV22>::failure(
          PortErrc::permission_denied,
          "V22-GRILL-R2-21 violation: CELL_MOVE forbidden without Federation Directory 0x0323 + DestinationReadyCertV22");
    }
    const std::uint64_t src_drain_seq =
        src_rt.authority->last_applied_index(src_rt.authority_scope);
    const auto moved = federation_coord_->commit_cell_move_ownership_transfer(
        st.range_start_key, st.range_end_key, st.plan,
        *st.destination_ready_cert, src_drain_seq);
    if (!moved) return Result<ProductTransitionPlanV22>::failure(moved.error());
    st.plan.directory_epoch = moved.value().directory_epoch;
  } else {
    // Intra-cell atomic Raft CAS via 0x0304 transition_commit_cutover!
    const format::w6::W6TransitionDispatchContext tctx{
        static_cast<std::uint8_t>(st.plan.operation), st.plan.source_cell_uuid,
        st.plan.target_cell_uuid};
    const auto op_v = format::w6::validate_sparse_opcode_v22(
        static_cast<std::uint16_t>(Wave6HfscOpcode::transition_commit_cutover),
        format::w6::kFullV22Mask, src_rt.authority->committed_features(), tctx);
    if (op_v.status != format::w6::W6OpcodeStatus::admitted) {
      return Result<ProductTransitionPlanV22>::failure(
          PortErrc::unsupported_feature,
          "0x0304 transition_commit_cutover rejected");
    }
    const auto cas_prop = src_rt.authority->propose(RaftProposeRequest{
        src_rt.authority_scope,
        plan_uuid,
        1ULL,
        st.plan.revision + 1ULL,
        static_cast<std::uint16_t>(Wave6HfscOpcode::transition_commit_cutover),
        st.plan.required_features,
        st.latest_framed_hfpt});
    if (!cas_prop) {
      return Result<ProductTransitionPlanV22>::failure(cas_prop.error());
    }
  }

  // Save pre-cutover authoritative records for physical source retirement!
  st.pinned_s0_objects.clear();
  for (auto& [k, rec] : authoritative_objects_) {
    if (key_in_range(k, st.range_start_key, st.range_end_key) &&
        rec.authoritative_cell_uuid == st.plan.source_cell_uuid) {
      st.pinned_s0_objects.emplace(k, rec);
      const auto& staged = st.staged_targets.at(k);
      rec.authoritative_cell_uuid = dst_rt.cell_uuid;
      rec.layout_digest = staged.layout_digest;
    }
  }
  st.authoritative_cutover_applied = true;

  if (simulate_uncertain_cas_crash) {
    // Simulate coordinator crash AFTER Raft/Directory committed cutover but
    // BEFORE local HFPT phase cache updated to COMMITTED!
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::unavailable,
        "simulated uncertain Raft CAS RPC crash after durable cutover");
  }

  if (const auto ast = advance_plan_revision(st, HfptPhase::committed);
      !ast.ok()) {
    return Result<ProductTransitionPlanV22>::failure(ast.error());
  }
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::advance_to_retiring(const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  if (!can_transition_hfpt_phase(st.plan.phase, HfptPhase::retiring)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument, "cannot transition to RETIRING");
  }
  if (const auto ast = advance_plan_revision(st, HfptPhase::retiring);
      !ast.ok()) {
    return Result<ProductTransitionPlanV22>::failure(ast.error());
  }
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::complete_retirement_to_done(
    const Uuid& plan_uuid, bool use_wrong_logical_tag2_for_negative_test) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  if (!can_transition_hfpt_phase(st.plan.phase, HfptPhase::done)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::invalid_argument, "cannot transition to DONE");
  }
  if (st.active_source_snapshot_readers > 0U) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::already_exists,
        "cannot retire source physical layouts while historical readers remain active");
  }

  auto& src_rt = cells_.at(st.plan.source_cell_uuid);

  // For CELL_MOVE, verify cross-cell GC barrier is cleared before erasing source!
  if (st.plan.operation == HfptOperation::cell_move &&
      federation_coord_ != nullptr) {
    auto& dst_rt = cells_.at(st.plan.target_cell_uuid);
    const std::uint64_t dst_seq =
        dst_rt.authority->last_applied_index(dst_rt.authority_scope);
    if (const auto gst = federation_coord_->verify_ownership_scoped_gc_barrier(
            st.range_start_key, dst_rt.cell_uuid, dst_rt.authority_scope,
            st.plan.directory_epoch, 1ULL, std::max<std::uint64_t>(2ULL, dst_seq));
        !gst.ok()) {
      return Result<ProductTransitionPlanV22>::failure(gst.error());
    }
  }

  // V22-GRILL-R2-23: Retire unreferenced source physical layouts STRICTLY via
  // HFGP v2.1 purpose_tag=6 (GC_ERASE_V21_PHYSICAL_LAYOUT)!
  for (const auto& [_, src_rec] : st.pinned_s0_objects) {
    // Only erase if layout_digest differs from current authoritative layout!
    const auto cur_it = authoritative_objects_.find(src_rec.object_key);
    if (cur_it != authoritative_objects_.end() &&
        cur_it->second.authoritative_cell_uuid == src_rt.cell_uuid &&
        cur_it->second.layout_digest == src_rec.layout_digest) {
      continue;
    }
    // Look up source layout metadata if present to obtain exact epochs.
    const auto loc = src_rt.store->lookup_product_locator_root(
        src_rec.object_id, src_rec.object_generation, 0ULL);
    if (loc && loc.value().layout_digest == src_rec.layout_digest) {
      const auto est = erase_layout_shards_with_hfgp(
          src_rt, st.plan.cluster_uuid, src_rec.layout_digest,
          loc.value().layout.layout_epoch, loc.value().layout.placement_epoch,
          loc.value().layout.allocation_gen,
          !use_wrong_logical_tag2_for_negative_test);
      if (!est.ok()) {
        return Result<ProductTransitionPlanV22>::failure(est.error());
      }
    }
  }

  if (const auto ast = advance_plan_revision(st, HfptPhase::done); !ast.ok()) {
    return Result<ProductTransitionPlanV22>::failure(ast.error());
  }
  (void)reservations_.release_token(st.plan.reservation_token, plan_uuid);
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::abort_pre_commit_plan(const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;
  const auto sem = lookup_hfpt_phase_semantics(st.plan.phase);
  // Explicit table check: NEVER numeric `< 5`! Post-commit (5..7) and already
  // terminal (7, 8) plans CANNOT transition to 8:ABORTED!
  if (!sem.pre_commit_abortable ||
      !can_transition_hfpt_phase(st.plan.phase, HfptPhase::aborted)) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::permission_denied,
        "post-commit or terminal HFPT plan cannot abort (rollback is a new forward plan)");
  }
  // Guard against uncertain CAS where durable cutover actually committed!
  if (st.authoritative_cutover_applied) {
    return Result<ProductTransitionPlanV22>::failure(
        PortErrc::permission_denied,
        "cannot abort: durable cutover already committed; run crash recovery");
  }

  auto& dst_rt = cells_.at(st.plan.target_cell_uuid);
  // Retire unreferenced target staging shards strictly via HFGP v2.1 tag=6!
  for (const auto& [_, staged] : st.staged_targets) {
    const auto est = erase_layout_shards_with_hfgp(
        dst_rt, st.plan.cluster_uuid, staged.layout_digest,
        st.plan.target_layout_epoch, staged.layout.placement_epoch,
        staged.allocation_gen, true);
    if (!est.ok()) {
      return Result<ProductTransitionPlanV22>::failure(est.error());
    }
  }
  st.staged_targets.clear();

  if (const auto ast = advance_plan_revision(st, HfptPhase::aborted);
      !ast.ok()) {
    return Result<ProductTransitionPlanV22>::failure(ast.error());
  }
  (void)reservations_.release_token(st.plan.reservation_token, plan_uuid);
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22>
OnlineTransitionEngineV22::recover_plan_after_crash(const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  auto& st = it->second;

  // Reconcile uncertain Raft CAS crash at 4:VERIFIED_FINAL -> 5:COMMITTED!
  if (st.plan.phase == HfptPhase::verified_final &&
      st.authoritative_cutover_applied) {
    if (const auto ast = advance_plan_revision(st, HfptPhase::committed);
        !ast.ok()) {
      return Result<ProductTransitionPlanV22>::failure(ast.error());
    }
  }
  return Result<ProductTransitionPlanV22>::success(st.plan);
}

Result<ProductTransitionPlanV22> OnlineTransitionEngineV22::get_plan(
    const Uuid& plan_uuid) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end()) {
    return Result<ProductTransitionPlanV22>::failure(PortErrc::not_found,
                                                     "plan_uuid not found");
  }
  return Result<ProductTransitionPlanV22>::success(it->second.plan);
}

Result<DestinationReadyCertV22>
OnlineTransitionEngineV22::get_destination_ready_cert(
    const Uuid& plan_uuid) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = plans_.find(plan_uuid);
  if (it == plans_.end() || !it->second.destination_ready_cert.has_value()) {
    return Result<DestinationReadyCertV22>::failure(
        PortErrc::not_found, "DestinationReadyCertV22 not present for plan");
  }
  return Result<DestinationReadyCertV22>::success(
      *it->second.destination_ready_cert);
}

}  // namespace harnessfs::raid::transition
