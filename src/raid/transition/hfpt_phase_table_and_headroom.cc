#include <harnessfs/raid/transition/hfpt_phase_table_and_headroom.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/raid/geometry/checked_math.hpp>

#include <algorithm>
#include <limits>
#include <utility>

namespace harnessfs::raid::transition {

namespace {

using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::Status;

bool key_ranges_overlap(const std::string& a0, const std::string& a1,
                        const std::string& b0, const std::string& b1) {
  return a0 < b1 && b0 < a1;
}

Digest256 make_deterministic_meta_digest(std::string_view tag,
                                         const Uuid& repo_id) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(tag);
  h.update(repo_id);
  return h.finalize();
}

}  // namespace

HfptPhaseSemanticsRow lookup_hfpt_phase_semantics(HfptPhase phase) noexcept {
  // Explicit 9-phase table dispatch — ZERO numeric `<, <=, >, >=` checks on
  // HfptPhase so terminal 8:ABORTED can NEVER pass a `>= 5` check!
  switch (phase) {
    case HfptPhase::planned:
      return {HfptPhase::planned, "PLANNED", true, true, false, false, true,
              false, false};
    case HfptPhase::pinned_and_fenced:
      return {HfptPhase::pinned_and_fenced, "PINNED_AND_FENCED", true, true,
              false, false, true, true, false};
    case HfptPhase::copying:
      return {HfptPhase::copying, "COPYING", true, true, false, false, true,
              true, false};
    case HfptPhase::drain_and_replay:
      return {HfptPhase::drain_and_replay, "DRAIN_AND_REPLAY", true, true,
              false, false, true, true, true};
    case HfptPhase::verified_final:
      return {HfptPhase::verified_final, "VERIFIED_FINAL", true, true, false,
              false, true, true, true};
    case HfptPhase::committed:
      return {HfptPhase::committed, "COMMITTED", true, false, true, false, true,
              true, false};
    case HfptPhase::retiring:
      return {HfptPhase::retiring, "RETIRING", true, false, true, false, true,
              false, false};
    case HfptPhase::done:
      return {HfptPhase::done, "DONE", true, false, true, true, false, false,
              false};
    case HfptPhase::aborted:
      return {HfptPhase::aborted, "ABORTED", true, false, false, true, false,
              false, false};
  }
  return {phase, "UNKNOWN", false, false, false, false, false, false, false};
}

bool can_transition_hfpt_phase(HfptPhase from, HfptPhase to) noexcept {
  if (!lookup_hfpt_phase_semantics(from).is_valid_known_phase ||
      !lookup_hfpt_phase_semantics(to).is_valid_known_phase) {
    return false;
  }
  switch (from) {
    case HfptPhase::planned:
      return to == HfptPhase::pinned_and_fenced || to == HfptPhase::aborted;
    case HfptPhase::pinned_and_fenced:
      return to == HfptPhase::copying || to == HfptPhase::aborted;
    case HfptPhase::copying:
      return to == HfptPhase::drain_and_replay || to == HfptPhase::aborted;
    case HfptPhase::drain_and_replay:
      return to == HfptPhase::verified_final || to == HfptPhase::aborted;
    case HfptPhase::verified_final:
      return to == HfptPhase::committed || to == HfptPhase::aborted;
    case HfptPhase::committed:
      return to == HfptPhase::retiring;
    case HfptPhase::retiring:
      return to == HfptPhase::done;
    case HfptPhase::done:
    case HfptPhase::aborted:
      return false;
  }
  return false;
}

Result<MigrationHeadroomEvaluation> evaluate_checked_migration_headroom(
    std::uint64_t logical_bytes,
    const geometry::ProductGeometryDescriptor& target_geometry,
    std::span<const std::uint64_t> target_device_free_bytes,
    std::uint64_t per_device_hot_delta_repair_reserve_bytes) {
  const std::uint32_t n_t = target_geometry.total_positions();
  const std::uint32_t b_shard = target_geometry.shard_bytes();
  const std::uint64_t stripe_data_t =
      target_geometry.metrics().stripe_data_bytes;
  if (n_t == 0U || stripe_data_t == 0ULL ||
      target_device_free_bytes.size() != n_t) {
    return Result<MigrationHeadroomEvaluation>::failure(
        PortErrc::invalid_argument,
        "target_device_free_bytes count must equal target N_t");
  }

  // Exact checked integer ceiling: stripes_t = (L + D_t*B - 1) // (D_t*B),
  // written overflow-safely without floating-point ceil (V22-GRILL-R2-52)!
  const std::uint64_t stripes_t =
      (logical_bytes == 0ULL)
          ? 0ULL
          : (((logical_bytes - 1ULL) / stripe_data_t) + 1ULL);

  const auto per_dev_data = geometry::checked_mul_u64(stripes_t, b_shard);
  if (!per_dev_data) {
    return Result<MigrationHeadroomEvaluation>::failure(
        PortErrc::no_space, "per-device target byte requirement overflowed u64");
  }
  const auto req_per_dev = geometry::checked_add_u64(
      *per_dev_data, per_device_hot_delta_repair_reserve_bytes);
  if (!req_per_dev) {
    return Result<MigrationHeadroomEvaluation>::failure(
        PortErrc::no_space, "per-device target + reserve overflowed u64");
  }
  const auto req_agg = geometry::checked_mul_u64(*req_per_dev, n_t);
  if (!req_agg) {
    return Result<MigrationHeadroomEvaluation>::failure(
        PortErrc::no_space, "aggregate target byte requirement overflowed u64");
  }

  std::uint64_t min_free = std::numeric_limits<std::uint64_t>::max();
  std::uint64_t agg_free = 0ULL;
  for (const std::uint64_t fb : target_device_free_bytes) {
    min_free = std::min(min_free, fb);
    if (const auto nxt = geometry::checked_add_u64(agg_free, fb)) {
      agg_free = *nxt;
    } else {
      agg_free = std::numeric_limits<std::uint64_t>::max();
    }
  }

  MigrationHeadroomEvaluation out{};
  out.target_stripe_count = stripes_t;
  out.required_per_device_bytes = *req_per_dev;
  out.required_aggregate_bytes = *req_agg;
  out.min_observed_device_free_bytes = min_free;
  out.observed_aggregate_free_bytes = agg_free;
  out.sufficient = (min_free >= *req_per_dev) && (agg_free >= *req_agg);
  out.rejection_code = out.sufficient
                           ? TopologyRejectionCode::none
                           : TopologyRejectionCode::e_migration_enospc;
  return Result<MigrationHeadroomEvaluation>::success(out);
}

// --- RangeReservationTableV22 ---

Result<RangeReservationLeaseV22>
RangeReservationTableV22::acquire_disjoint_range(const Uuid& plan_uuid,
                                                 const std::string& start_key,
                                                 const std::string& end_key,
                                                 std::uint64_t epoch) {
  if (format::detail::all_zero(plan_uuid) || start_key.empty() ||
      start_key >= end_key || epoch == 0ULL) {
    return Result<RangeReservationLeaseV22>::failure(
        PortErrc::invalid_argument, "invalid range reservation parameters");
  }

  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& [_, existing] : active_by_token_) {
    if (key_ranges_overlap(start_key, end_key, existing.start_key,
                           existing.end_key)) {
      return Result<RangeReservationLeaseV22>::failure(
          PortErrc::already_exists,
          "competing HFPT transition holds overlapping range reservation");
    }
  }

  const std::uint64_t tok = next_token_++;
  RangeReservationLeaseV22 lease{tok, plan_uuid, start_key, end_key, epoch};
  active_by_token_.emplace(tok, lease);
  return Result<RangeReservationLeaseV22>::success(std::move(lease));
}

Status RangeReservationTableV22::verify_active_token(
    std::uint64_t reservation_token, const Uuid& expected_plan_uuid,
    const std::string& start_key, const std::string& end_key) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = active_by_token_.find(reservation_token);
  if (it == active_by_token_.end()) {
    return Status::failure(PortErrc::not_found,
                           "range reservation_token not active");
  }
  if (it->second.plan_uuid != expected_plan_uuid ||
      it->second.start_key != start_key || it->second.end_key != end_key) {
    return Status::failure(PortErrc::permission_denied,
                           "range reservation_token bound to different plan");
  }
  return Status::success();
}

Status RangeReservationTableV22::release_token(std::uint64_t reservation_token,
                                               const Uuid& plan_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = active_by_token_.find(reservation_token);
  if (it == active_by_token_.end()) {
    return Status::success();  // Idempotent release on crash recovery.
  }
  if (it->second.plan_uuid != plan_uuid) {
    return Status::failure(PortErrc::permission_denied,
                           "cannot release another plan's reservation_token");
  }
  active_by_token_.erase(it);
  return Status::success();
}

std::size_t RangeReservationTableV22::active_reservation_count()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return active_by_token_.size();
}

// --- ForgeLogicalIdentityWitnessV22 ---

Result<ForgeLogicalIdentityWitnessV22> compute_forge_logical_identity_witness(
    const Uuid& repository_id, const Digest256& object_id,
    std::uint64_t version_sequence, std::string_view entry_filename,
    std::span<const Byte> logical_object_bytes) {
  if (format::detail::all_zero(repository_id) ||
      format::detail::all_zero(object_id) || version_sequence == 0ULL ||
      entry_filename.empty()) {
    return Result<ForgeLogicalIdentityWitnessV22>::failure(
        PortErrc::invalid_argument, "invalid Forge logical witness input");
  }

  ForgeLogicalIdentityWitnessV22 out{};
  out.blob_cid = format::w6::compute_blob_cid_v2(logical_object_bytes);

  {
    platform::crypto::Blake3Hasher vh;
    vh.update("HFS-VERSION-ID-v2.2");
    vh.update(object_id);
    vh.update_le64(version_sequence);
    vh.update(out.blob_cid);
    out.version_id = vh.finalize();
  }

  format::w6::HfdtNodeV21 leaf{};
  leaf.kind = format::w6::HfdtNodeKind::entry;
  leaf.subtree_entries = 1ULL;
  leaf.name = Bytes(reinterpret_cast<const Byte*>(entry_filename.data()),
                    reinterpret_cast<const Byte*>(entry_filename.data()) +
                        entry_filename.size());
  leaf.entry_kind = format::w6::HfdtEntryKind::file;
  leaf.target_digest = out.blob_cid;
  const auto tree_res = format::w6::compute_hfdt_tree_id_v21(leaf);
  if (!tree_res) {
    return Result<ForgeLogicalIdentityWitnessV22>::failure(
        PortErrc::invalid_argument, "invalid HFDT v2.1 entry filename");
  }
  out.tree_id = tree_res.value();

  format::w6::CommitRecordV21 commit{};
  commit.repository_id = repository_id;
  commit.tree_root = out.tree_id;
  commit.author_record =
      make_deterministic_meta_digest("HFS-AUTHOR-v2.1", repository_id);
  commit.committer_record =
      make_deterministic_meta_digest("HFS-COMMITTER-v2.1", repository_id);
  commit.authored_s = 1797465600LL;
  commit.committed_s = 1797465600LL;
  commit.message_object =
      make_deterministic_meta_digest("HFS-MSG-v2.1", repository_id);
  const auto cid_res = format::w6::compute_hfcm_commit_id_v21(commit);
  if (!cid_res) {
    return Result<ForgeLogicalIdentityWitnessV22>::failure(
        PortErrc::corrupt_data, "failed to compute HFCM v2.1 CommitID");
  }
  out.commit_id = cid_res.value();
  return Result<ForgeLogicalIdentityWitnessV22>::success(out);
}

}  // namespace harnessfs::raid::transition
