#include <harnessfs/gc/proof/w6/hfgp_v21_coordinator.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace harnessfs::gc::proof::w6 {
namespace {

using CfId = namespace_core::CfId;
using KvBytes = namespace_core::KvBytes;
using PE = platform::ports::PortErrc;
using PS = platform::ports::Status;
template <class T>
using PR = platform::ports::Result<T>;

[[nodiscard]] bool is_nonzero(const Digest256& d) noexcept {
  return !format::detail::all_zero(d);
}
[[nodiscard]] bool is_nonzero(const Uuid& u) noexcept {
  return !format::detail::all_zero(u);
}

[[nodiscard]] std::uint64_t scan_max_dirty_root_seq_direct(const namespace_core::KvEngine9Cf& kv) {
  std::uint64_t max_seq = 0;
  for (std::uint16_t slot = 0; slot != kW6GcRootSlotCount; ++slot) {
    const auto pfx = namespace_core::w6::w6_typed_dirty_root_slot_prefix(slot);
    (void)kv.scan_prefix(CfId::cf_open_pins, pfx, [&](std::span<const std::byte> k, std::span<const std::byte>) {
      if (k.size() >= pfx.size() + 8U) {
        std::size_t off = pfx.size();
        std::uint64_t seq = 0;
        if (namespace_core::kv_codec::read_be64(k, off, seq)) {
          max_seq = std::max(max_seq, seq);
        }
      }
      return true;
    });
  }
  return max_seq;
}

void write_opt_watermark(format::Writer& w, const std::optional<platform::ports::w6::CrossCellGcVectorWatermark>& wm) {
  if (!wm.has_value()) {
    w.u8(0);
    return;
  }
  w.u8(1);
  w.u64(wm->directory_epoch);
  w.fixed(wm->source_cell_uuid);
  w.u64(wm->source_watermark_seq);
  w.fixed(wm->target_cell_uuid);
  w.u64(wm->target_watermark_seq);
}

bool read_opt_watermark(
    format::detail::Reader& r, std::optional<platform::ports::w6::CrossCellGcVectorWatermark>& out) {
  format::Byte present = 0;
  if (!r.u8(present) || present > 1U) return false;
  if (present == 0U) {
    out.reset();
    return true;
  }
  platform::ports::w6::CrossCellGcVectorWatermark wm{};
  if (!r.u64(wm.directory_epoch) || !r.fixed(wm.source_cell_uuid) || !r.u64(wm.source_watermark_seq) ||
      !r.fixed(wm.target_cell_uuid) || !r.u64(wm.target_watermark_seq)) {
    return false;
  }
  out = wm;
  return true;
}

[[nodiscard]] W6GcErrc map_port_errc(PE code) noexcept {
  switch (code) {
    case PE::none: return W6GcErrc::none;
    case PE::unsupported_feature: return W6GcErrc::unsupported_feature;
    case PE::invalid_argument: return W6GcErrc::invalid_argument;
    case PE::stale_epoch:
    case PE::permission_denied: return W6GcErrc::authority_scope_mismatch;
    case PE::conflict: return W6GcErrc::conflict;
    case PE::not_found: return W6GcErrc::not_found;
    default: return W6GcErrc::io_error;
  }
}

[[nodiscard]] W6GcErrc map_format_errc(format::FormatErrc code) noexcept {
  switch (code) {
    case format::FormatErrc::none: return W6GcErrc::none;
    case format::FormatErrc::unsupported_feature: return W6GcErrc::unsupported_feature;
    case format::FormatErrc::unsupported_version: return W6GcErrc::v20_proof_rejected_post_activation;
    case format::FormatErrc::invalid_field:
    case format::FormatErrc::checksum_mismatch:
    case format::FormatErrc::noncanonical:
    case format::FormatErrc::length_mismatch:
    case format::FormatErrc::truncated:
    case format::FormatErrc::trailing_bytes: return W6GcErrc::quorum_cert_rejected;
    default: return W6GcErrc::invalid_argument;
  }
}

}  // namespace

format::Bytes encode_gc_freeze_barrier_cmd(const W6GcFreezeBarrierCmd& cmd) {
  format::Writer w(8 + 8 + 32 + kW6GcRootSlotCount * (16 + 32));
  w.u64(cmd.frozen_seq);
  w.u64(cmd.cluster_epoch);
  w.fixed(cmd.typed_fence_root);
  for (const auto& f : cmd.ref_fences) {
    w.u64(f.checked_at_sequence);
    w.u64(f.references);
  }
  for (const auto& r : cmd.inv_merkle_roots) w.fixed(r);
  return std::move(w).take();
}

W6GcResult<W6GcFreezeBarrierCmd> decode_gc_freeze_barrier_cmd(std::span<const format::Byte> in) {
  constexpr std::size_t kExpected = 8 + 8 + 32 + kW6GcRootSlotCount * (16 + 32);
  if (in.size() != kExpected) {
    return W6GcResult<W6GcFreezeBarrierCmd>::failure(W6GcErrc::invalid_argument, "0x0080 length mismatch");
  }
  format::detail::Reader r(in);
  W6GcFreezeBarrierCmd out{};
  if (!r.u64(out.frozen_seq) || !r.u64(out.cluster_epoch) || !r.fixed(out.typed_fence_root)) {
    return W6GcResult<W6GcFreezeBarrierCmd>::failure(W6GcErrc::invalid_argument, "0x0080 truncated");
  }
  for (auto& f : out.ref_fences) {
    if (!r.u64(f.checked_at_sequence) || !r.u64(f.references)) {
      return W6GcResult<W6GcFreezeBarrierCmd>::failure(W6GcErrc::invalid_argument, "0x0080 fence truncated");
    }
  }
  for (auto& mr : out.inv_merkle_roots) {
    if (!r.fixed(mr)) {
      return W6GcResult<W6GcFreezeBarrierCmd>::failure(W6GcErrc::invalid_argument, "0x0080 root truncated");
    }
  }
  if (out.frozen_seq == 0ULL || out.cluster_epoch == 0ULL || !is_nonzero(out.typed_fence_root) || r.remaining() != 0U) {
    return W6GcResult<W6GcFreezeBarrierCmd>::failure(W6GcErrc::invalid_argument, "0x0080 invalid field");
  }
  return W6GcResult<W6GcFreezeBarrierCmd>::success(out);
}

format::Bytes encode_gc_logical_tombstone_cmd(const W6GcLogicalTombstoneCmd& cmd) {
  format::Writer w(144);
  w.fixed(cmd.target.content_id);
  w.u64(cmd.target.generation);
  w.u64(cmd.frozen_seq);
  w.u64(cmd.barrier_seq);
  w.u64(cmd.cluster_epoch);
  w.u64(cmd.grace_epoch);
  write_opt_watermark(w, cmd.cross_cell_watermark);
  return std::move(w).take();
}

W6GcResult<W6GcLogicalTombstoneCmd> decode_gc_logical_tombstone_cmd(std::span<const format::Byte> in) {
  format::detail::Reader r(in);
  W6GcLogicalTombstoneCmd out{};
  if (!r.fixed(out.target.content_id) || !r.u64(out.target.generation) || !r.u64(out.frozen_seq) ||
      !r.u64(out.barrier_seq) || !r.u64(out.cluster_epoch) || !r.u64(out.grace_epoch) ||
      !read_opt_watermark(r, out.cross_cell_watermark) || r.remaining() != 0U) {
    return W6GcResult<W6GcLogicalTombstoneCmd>::failure(W6GcErrc::invalid_argument, "0x0081 malformed");
  }
  if (!is_nonzero(out.target.content_id) || out.target.generation == 0ULL || out.frozen_seq == 0ULL ||
      out.barrier_seq < out.frozen_seq || out.cluster_epoch == 0ULL) {
    return W6GcResult<W6GcLogicalTombstoneCmd>::failure(W6GcErrc::invalid_argument, "0x0081 invalid field");
  }
  return W6GcResult<W6GcLogicalTombstoneCmd>::success(out);
}

format::Bytes encode_gc_physical_layout_retire_cmd(const W6GcPhysicalLayoutRetireCmd& cmd) {
  format::Writer w(224);
  w.fixed(cmd.layout_key.cell_uuid);
  w.fixed(cmd.layout_key.layout_digest);
  w.u64(cmd.layout_key.layout_epoch);
  w.fixed(cmd.layout_key.device_incarnation);
  w.fixed(cmd.logical_target.content_id);
  w.u64(cmd.logical_target.generation);
  w.u64(cmd.frozen_seq);
  w.u64(cmd.barrier_seq);
  w.u64(cmd.cluster_epoch);
  w.u64(cmd.grace_epoch);
  write_opt_watermark(w, cmd.cross_cell_watermark);
  return std::move(w).take();
}

W6GcResult<W6GcPhysicalLayoutRetireCmd> decode_gc_physical_layout_retire_cmd(std::span<const format::Byte> in) {
  format::detail::Reader r(in);
  W6GcPhysicalLayoutRetireCmd out{};
  if (!r.fixed(out.layout_key.cell_uuid) || !r.fixed(out.layout_key.layout_digest) ||
      !r.u64(out.layout_key.layout_epoch) || !r.fixed(out.layout_key.device_incarnation) ||
      !r.fixed(out.logical_target.content_id) || !r.u64(out.logical_target.generation) ||
      !r.u64(out.frozen_seq) || !r.u64(out.barrier_seq) || !r.u64(out.cluster_epoch) ||
      !r.u64(out.grace_epoch) || !read_opt_watermark(r, out.cross_cell_watermark) || r.remaining() != 0U) {
    return W6GcResult<W6GcPhysicalLayoutRetireCmd>::failure(W6GcErrc::invalid_argument, "0x0082 malformed");
  }
  if (!is_nonzero(out.layout_key.cell_uuid) || !is_nonzero(out.layout_key.layout_digest) ||
      out.layout_key.layout_epoch == 0ULL || !is_nonzero(out.layout_key.device_incarnation) ||
      !is_nonzero(out.logical_target.content_id) || out.logical_target.generation == 0ULL ||
      out.frozen_seq == 0ULL || out.barrier_seq < out.frozen_seq || out.cluster_epoch == 0ULL) {
    return W6GcResult<W6GcPhysicalLayoutRetireCmd>::failure(W6GcErrc::invalid_argument, "0x0082 invalid field");
  }
  return W6GcResult<W6GcPhysicalLayoutRetireCmd>::success(out);
}

// ============================================================================
// W6HfgpV21EraseVerifier
// ============================================================================

W6HfgpV21EraseVerifier::W6HfgpV21EraseVerifier(
    std::uint64_t supported_mask, std::uint64_t committed_mask, std::uint64_t min_activation_epoch)
    : supported_mask_(supported_mask), committed_mask_(committed_mask), min_activation_epoch_(min_activation_epoch) {}

void W6HfgpV21EraseVerifier::update_activation_state(
    std::uint64_t committed_mask, std::uint64_t activation_epoch) noexcept {
  std::lock_guard lk(mu_);
  committed_mask_ = committed_mask;
  if (activation_epoch > min_activation_epoch_) min_activation_epoch_ = activation_epoch;
}

std::uint64_t W6HfgpV21EraseVerifier::committed_mask() const noexcept {
  std::lock_guard lk(mu_);
  return committed_mask_;
}

std::uint64_t W6HfgpV21EraseVerifier::min_activation_epoch() const noexcept {
  std::lock_guard lk(mu_);
  return min_activation_epoch_;
}

W6GcStatus W6HfgpV21EraseVerifier::check_wire_version_and_epoch(
    std::span<const format::Byte> proof_wire, std::uint64_t proof_activation_epoch) const {
  std::uint64_t sup = 0, com = 0, min_ep = 0;
  {
    std::lock_guard lk(mu_);
    sup = supported_mask_;
    com = committed_mask_;
    min_ep = min_activation_epoch_;
  }
  if (((sup | com) & format::w6::kRetiredFeatureMask) != 0ULL) {
    return W6GcStatus::failure(W6GcErrc::retired_feature_bits, "retired feature bits set", (sup | com));
  }
  if (!format::w6::is_hfgp_v21_mandated(com)) {
    return W6GcStatus::failure(W6GcErrc::unsupported_feature, "Wave-6 HFGP v2.1 not activated", com);
  }
  if (proof_activation_epoch < min_ep) {
    return W6GcStatus::failure(W6GcErrc::stale_activation_epoch, "stale activation_epoch fenced", min_ep);
  }
  if (proof_wire.size() >= 6U && std::memcmp(proof_wire.data(), "HFSGCP", 6U) == 0) {
    return W6GcStatus::failure(W6GcErrc::v20_proof_rejected_post_activation, "HFGP v1 rejected post-activation");
  }
  if (proof_wire.size() >= 8U && std::memcmp(proof_wire.data(), "HFGP", 4U) == 0) {
    const std::uint16_t major = static_cast<std::uint16_t>(proof_wire[4]) |
                                (static_cast<std::uint16_t>(proof_wire[5]) << 8U);
    const std::uint16_t minor = static_cast<std::uint16_t>(proof_wire[6]) |
                                (static_cast<std::uint16_t>(proof_wire[7]) << 8U);
    if (major == 2U && minor == 0U) {
      return W6GcStatus::failure(W6GcErrc::v20_proof_rejected_post_activation, "HFGP v2.0 rejected post-activation");
    }
  }
  return W6GcStatus::success();
}

W6GcResult<format::w6::GcProofV21> W6HfgpV21EraseVerifier::verify_logical_erase_wire(
    std::span<const format::Byte> proof_wire,
    std::uint64_t proof_activation_epoch,
    const Uuid& expected_cluster_uuid,
    const Digest256& expected_authority_scope,
    const ObjectGeneration& expected_target,
    const format::ResolvedVoterConfig& old_cfg,
    const std::optional<format::ResolvedVoterConfig>& new_cfg) const {
  if (auto st = check_wire_version_and_epoch(proof_wire, proof_activation_epoch); !st) {
    return W6GcResult<format::w6::GcProofV21>::failure(st.error.code, st.error.message, st.error.detail);
  }
  std::uint64_t sup = 0, com = 0;
  {
    std::lock_guard lk(mu_);
    sup = supported_mask_;
    com = committed_mask_;
  }
  auto dec = format::w6::decode_and_verify_gc_proof_v21(proof_wire, old_cfg, new_cfg, sup, com);
  if (!dec) {
    return W6GcResult<format::w6::GcProofV21>::failure(
        map_format_errc(dec.error().code), "HFGP v2.1 logical decode/QC verify failed", dec.error().offset);
  }
  const auto& p = dec.value();
  if (p.quorum_cert.purpose_tag != format::QuorumPurposeTag::gc_erase_v21_logical || p.layout_retire_ext.has_value()) {
    return W6GcResult<format::w6::GcProofV21>::failure(
        W6GcErrc::purpose_tag_mismatch, "logical erase requires purpose_tag=2 without layout ext");
  }
  if (p.cluster_uuid != expected_cluster_uuid || p.authority_scope_id != expected_authority_scope) {
    return W6GcResult<format::w6::GcProofV21>::failure(
        W6GcErrc::authority_scope_mismatch, "cluster_uuid or authority_scope_id mismatch");
  }
  if (p.target_content_id != expected_target.content_id || p.target_generation != expected_target.generation) {
    return W6GcResult<format::w6::GcProofV21>::failure(
        W6GcErrc::invalid_argument, "target object/generation mismatch");
  }
  return W6GcResult<format::w6::GcProofV21>::success(std::move(dec.value()));
}

W6GcResult<format::w6::GcProofV21> W6HfgpV21EraseVerifier::verify_physical_layout_erase_wire(
    std::span<const format::Byte> proof_wire,
    std::uint64_t proof_activation_epoch,
    const Uuid& expected_cluster_uuid,
    const Digest256& expected_authority_scope,
    const PhysicalLayoutKeyV22& expected_layout,
    const format::ResolvedVoterConfig& old_cfg,
    const std::optional<format::ResolvedVoterConfig>& new_cfg) const {
  if (auto st = check_wire_version_and_epoch(proof_wire, proof_activation_epoch); !st) {
    return W6GcResult<format::w6::GcProofV21>::failure(st.error.code, st.error.message, st.error.detail);
  }
  std::uint64_t sup = 0, com = 0;
  {
    std::lock_guard lk(mu_);
    sup = supported_mask_;
    com = committed_mask_;
  }
  auto dec = format::w6::decode_and_verify_gc_proof_v21(proof_wire, old_cfg, new_cfg, sup, com);
  if (!dec) {
    return W6GcResult<format::w6::GcProofV21>::failure(
        map_format_errc(dec.error().code), "HFGP v2.1 physical decode/QC verify failed", dec.error().offset);
  }
  const auto& p = dec.value();
  if (p.quorum_cert.purpose_tag != format::QuorumPurposeTag::gc_erase_v21_physical_layout ||
      !p.layout_retire_ext.has_value()) {
    return W6GcResult<format::w6::GcProofV21>::failure(
        W6GcErrc::purpose_tag_mismatch, "physical layout retire requires purpose_tag=6 + 56B ext");
  }
  if (p.cluster_uuid != expected_cluster_uuid || p.authority_scope_id != expected_authority_scope) {
    return W6GcResult<format::w6::GcProofV21>::failure(
        W6GcErrc::authority_scope_mismatch, "cluster_uuid or authority_scope_id mismatch");
  }
  const auto& ext = *p.layout_retire_ext;
  if (p.quorum_cert.cell_uuid != expected_layout.cell_uuid ||
      ext.layout_digest != expected_layout.layout_digest ||
      ext.layout_epoch != expected_layout.layout_epoch ||
      ext.device_incarnation != expected_layout.device_incarnation) {
    return W6GcResult<format::w6::GcProofV21>::failure(
        W6GcErrc::invalid_argument, "PhysicalLayoutRetireExt mismatch");
  }
  return W6GcResult<format::w6::GcProofV21>::success(std::move(dec.value()));
}

// ============================================================================
// W6ActivationDrainController
// ============================================================================

W6ActivationDrainController::W6ActivationDrainController(
    std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm)
    : w6_sm_(std::move(w6_sm)) {
  if (w6_sm_) {
    const auto st = w6_sm_->w6_super_state();
    state_ = st.activation_state;
    activation_epoch_ = st.activation_epoch;
  }
}

W6GcStatus W6ActivationDrainController::enqueue_v20_delete_intent(
    const gc::proof::IntentId& intent_id, const ObjectGeneration& target, std::uint64_t cluster_epoch) {
  if (!is_nonzero(intent_id) || !is_nonzero(target.content_id) || target.generation == 0ULL) {
    return W6GcStatus::failure(W6GcErrc::invalid_argument, "invalid v2.0 delete intent");
  }
  std::lock_guard lk(mu_);
  if (w6_sm_ && format::w6::is_hfgp_v21_mandated(w6_sm_->w6_super_state().committed_feature_mask)) {
    return W6GcStatus::failure(W6GcErrc::v20_proof_rejected_post_activation, "v2.0 intents closed post-activation");
  }
  if (state_ == format::w6::Wave6ActivationState::activation_preparing ||
      state_ == format::w6::Wave6ActivationState::draining_pending_v20_erases) {
    return W6GcStatus::failure(W6GcErrc::activation_draining, "cannot enqueue v2.0 intent during drain");
  }
  if (v20_intents_.contains(intent_id)) {
    return W6GcStatus::failure(W6GcErrc::conflict, "duplicate v2.0 intent id");
  }
  v20_intents_.emplace(intent_id, W6PendingV20DeleteIntent{intent_id, target, cluster_epoch, W6V20IntentDrainState::pending});
  if (w6_sm_) w6_sm_->set_pending_v20_erases_drained(false);
  return W6GcStatus::success();
}

std::size_t W6ActivationDrainController::pending_v20_intent_count() const noexcept {
  std::lock_guard lk(mu_);
  std::size_t count = 0;
  for (const auto& [id, rec] : v20_intents_) {
    (void)id;
    if (rec.state == W6V20IntentDrainState::pending) ++count;
  }
  return count;
}

format::w6::Wave6ActivationState W6ActivationDrainController::activation_state() const noexcept {
  std::lock_guard lk(mu_);
  return state_;
}

std::uint64_t W6ActivationDrainController::activation_epoch() const noexcept {
  std::lock_guard lk(mu_);
  return activation_epoch_;
}

W6GcStatus W6ActivationDrainController::begin_activation_drain(
    const platform::ports::AuthorityScope& scope, std::uint64_t delta_bits, std::uint64_t raft_seq) {
  if (!w6_sm_ || delta_bits == 0ULL) {
    return W6GcStatus::failure(W6GcErrc::invalid_argument, "invalid begin_activation_drain");
  }
  if ((delta_bits & format::w6::kRetiredFeatureMask) != 0ULL) {
    return W6GcStatus::failure(W6GcErrc::retired_feature_bits, "retired feature bits rejected", delta_bits);
  }
  std::lock_guard lk(mu_);
  const auto super = w6_sm_->w6_super_state();
  const bool drained = std::none_of(v20_intents_.begin(), v20_intents_.end(), [](const auto& kv) {
    return kv.second.state == W6V20IntentDrainState::pending;
  });
  w6_sm_->set_pending_v20_erases_drained(drained);

  // Transition IDLE -> ACTIVATION_PREPARING -> DRAINING_PENDING_V20_ERASES, bumping activation_epoch.
  const std::uint64_t next_ep = std::max(activation_epoch_, super.activation_epoch) + 1ULL;
  state_ = format::w6::Wave6ActivationState::activation_preparing;
  if (drained) {
    // Still drive the explicit preparing/draining state step via 0x0083 with state=draining.
    format::w6::Wave6FeatureActivationCasV22 cas{};
    cas.expected_committed_mask = super.committed_feature_mask;
    cas.delta_bits = delta_bits;
    cas.activation_epoch = next_ep;
    cas.state = format::w6::Wave6ActivationState::draining_pending_v20_erases;
    cas.pending_v20_erases_drained = true;
    auto res = w6_sm_->apply_feature_activation_cas(scope, cas, raft_seq);
    if (!res) {
      return W6GcStatus::failure(map_port_errc(res.error().code), res.error().message);
    }
  }
  activation_epoch_ = next_ep;
  state_ = format::w6::Wave6ActivationState::draining_pending_v20_erases;
  return W6GcStatus::success();
}

W6GcStatus W6ActivationDrainController::complete_v20_intent(const gc::proof::IntentId& intent_id) {
  std::lock_guard lk(mu_);
  auto it = v20_intents_.find(intent_id);
  if (it == v20_intents_.end()) return W6GcStatus::failure(W6GcErrc::not_found, "v2.0 intent not found");
  it->second.state = W6V20IntentDrainState::completed;
  const bool drained = std::none_of(v20_intents_.begin(), v20_intents_.end(), [](const auto& kv) {
    return kv.second.state == W6V20IntentDrainState::pending;
  });
  if (w6_sm_ && drained) w6_sm_->set_pending_v20_erases_drained(true);
  return W6GcStatus::success();
}

W6GcStatus W6ActivationDrainController::cancel_v20_intent(const gc::proof::IntentId& intent_id) {
  std::lock_guard lk(mu_);
  auto it = v20_intents_.find(intent_id);
  if (it == v20_intents_.end()) return W6GcStatus::failure(W6GcErrc::not_found, "v2.0 intent not found");
  it->second.state = W6V20IntentDrainState::cancelled;
  const bool drained = std::none_of(v20_intents_.begin(), v20_intents_.end(), [](const auto& kv) {
    return kv.second.state == W6V20IntentDrainState::pending;
  });
  if (w6_sm_ && drained) w6_sm_->set_pending_v20_erases_drained(true);
  return W6GcStatus::success();
}

W6GcStatus W6ActivationDrainController::mark_recertified_to_v21(const gc::proof::IntentId& intent_id) {
  std::lock_guard lk(mu_);
  auto it = v20_intents_.find(intent_id);
  if (it == v20_intents_.end()) return W6GcStatus::failure(W6GcErrc::not_found, "v2.0 intent not found");
  it->second.state = W6V20IntentDrainState::recertified_v21;
  recertify_targets_.push_back(it->second.target);
  const bool drained = std::none_of(v20_intents_.begin(), v20_intents_.end(), [](const auto& kv) {
    return kv.second.state == W6V20IntentDrainState::pending;
  });
  if (w6_sm_ && drained) w6_sm_->set_pending_v20_erases_drained(true);
  return W6GcStatus::success();
}

W6GcResult<std::uint64_t> W6ActivationDrainController::commit_wave6_activation_cas(
    const platform::ports::AuthorityScope& scope, std::uint64_t delta_bits, std::uint64_t raft_seq) {
  if (!w6_sm_ || delta_bits == 0ULL) {
    return W6GcResult<std::uint64_t>::failure(W6GcErrc::invalid_argument, "invalid activation commit");
  }
  if ((delta_bits & format::w6::kRetiredFeatureMask) != 0ULL) {
    return W6GcResult<std::uint64_t>::failure(W6GcErrc::retired_feature_bits, "retired feature bits rejected", delta_bits);
  }
  std::lock_guard lk(mu_);
  std::size_t pending = 0;
  for (const auto& [id, rec] : v20_intents_) {
    (void)id;
    if (rec.state == W6V20IntentDrainState::pending) ++pending;
  }
  if ((delta_bits & format::w6::kWave6GcMandateMask) != 0ULL && pending > 0U) {
    w6_sm_->set_pending_v20_erases_drained(false);
    return W6GcResult<std::uint64_t>::failure(
        W6GcErrc::activation_draining, "pending v2.0 delete intents must be drained before Wave-6 activation", pending);
  }
  w6_sm_->set_pending_v20_erases_drained(true);
  const auto super = w6_sm_->w6_super_state();
  const std::uint64_t commit_ep = std::max(activation_epoch_, super.activation_epoch) + 1ULL;
  format::w6::Wave6FeatureActivationCasV22 cas{};
  cas.expected_committed_mask = super.committed_feature_mask;
  cas.delta_bits = delta_bits;
  cas.activation_epoch = commit_ep;
  cas.state = format::w6::Wave6ActivationState::activation_committed;
  cas.pending_v20_erases_drained = true;

  auto enc = format::w6::encode_feature_activation_cas_v22(cas);
  if (!enc) {
    return W6GcResult<std::uint64_t>::failure(map_format_errc(enc.error().code), "encode 0x0083 failed");
  }
  platform::ports::MetadataApplyRequest req{};
  req.scope = scope;
  req.raft_index = raft_seq;
  req.term = std::max<std::uint64_t>(1ULL, super.last_applied_term);
  req.command.opcode = static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::w6_feature_activation_cas);
  req.command.body = std::move(enc.value());

  auto applied = w6_sm_->apply_committed(req);
  if (!applied) {
    return W6GcResult<std::uint64_t>::failure(map_port_errc(applied.error().code), applied.error().message);
  }
  activation_epoch_ = commit_ep;
  state_ = format::w6::Wave6ActivationState::activation_committed;
  return W6GcResult<std::uint64_t>::success(w6_sm_->w6_super_state().committed_feature_mask);
}

std::vector<ObjectGeneration> W6ActivationDrainController::recertify_queue() const {
  std::lock_guard lk(mu_);
  return recertify_targets_;
}

// ============================================================================
// W6GcCoordinatorV21
// ============================================================================

W6GcCoordinatorV21::W6GcCoordinatorV21(W6GcCoordinatorConfig config)
    : cfg_(std::move(config)),
      cluster_epoch_(cfg_.initial_cluster_epoch),
      grace_epoch_(cfg_.initial_grace_epoch) {}

void W6GcCoordinatorV21::attach_to_state_machine() {
  if (!cfg_.w6_sm) return;

  // Anti-resurrection check: ONLY logical tombstones block publication! Physical layout
  // retirements NEVER tombstone the logical object (V22-GRILL-R2-23).
  cfg_.w6_sm->set_external_tombstone_checker([this](const Digest256& object_id, std::uint64_t gen) {
    return is_logically_tombstoned({object_id, gen});
  });

  // Opcode 0x0080: w6_gc_freeze_barrier
  cfg_.w6_sm->register_w6_command_handler(
      static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::w6_gc_freeze_barrier),
      [this](const platform::ports::MetadataApplyRequest& req,
             namespace_core::KvEngine9Cf&,
             namespace_core::KvWriteBatch& batch,
             std::uint64_t committed_mask) -> PR<platform::ports::Bytes> {
        if (!format::w6::is_hfgp_v21_mandated(committed_mask)) {
          return PR<platform::ports::Bytes>::failure(PE::unsupported_feature, "0x0080 requires Wave-6 mask");
        }
        auto cmd = decode_gc_freeze_barrier_cmd(req.command.body);
        if (!cmd) {
          return PR<platform::ports::Bytes>::failure(PE::invalid_argument, cmd.error().message);
        }
        KvBytes fkey;
        namespace_core::kv_codec::append_u8(fkey, 0x5BU);
        namespace_core::kv_codec::append_be64(fkey, cmd.value().frozen_seq);
        KvBytes fval;
        namespace_core::kv_codec::append_raw(fval, req.command.body);
        batch.put(CfId::cf_open_pins, fkey, fval);
        {
          std::lock_guard lk(mu_);
          frozen_barriers_[cmd.value().frozen_seq] = cmd.value();
        }
        return PR<platform::ports::Bytes>::success(format::Bytes{});
      });

  // Opcode 0x0081: w6_gc_logical_tombstone
  cfg_.w6_sm->register_w6_command_handler(
      static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::w6_gc_logical_tombstone),
      [this](const platform::ports::MetadataApplyRequest& req,
             namespace_core::KvEngine9Cf& kv,
             namespace_core::KvWriteBatch& batch,
             std::uint64_t committed_mask) -> PR<platform::ports::Bytes> {
        if (!format::w6::is_hfgp_v21_mandated(committed_mask)) {
          return PR<platform::ports::Bytes>::failure(PE::unsupported_feature, "0x0081 requires Wave-6 mask");
        }
        auto cmd = decode_gc_logical_tombstone_cmd(req.command.body);
        if (!cmd) {
          return PR<platform::ports::Bytes>::failure(PE::invalid_argument, cmd.error().message);
        }
        // Atomic Raft-apply dirty-root watermark check: fail closed if any dirty root arrived after barrier_seq!
        const std::uint64_t latest_dirty = scan_max_dirty_root_seq_direct(kv);
        if (latest_dirty > cmd.value().barrier_seq) {
          return PR<platform::ports::Bytes>::failure(PE::conflict, "dirty root arrived after barrier_seq; re-mark required");
        }
        KvBytes tval;
        namespace_core::kv_codec::append_le64(tval, req.raft_index);
        batch.put(
            CfId::cf_version_refs,
            namespace_core::w6::w6_logical_tombstone_key(cmd.value().target.content_id, cmd.value().target.generation),
            tval);
        {
          std::lock_guard lk(mu_);
          logical_tombstones_[cmd.value().target] = {
              cmd.value().target,
              cmd.value().frozen_seq,
              cmd.value().barrier_seq,
              req.raft_index,
              cmd.value().cluster_epoch,
              cmd.value().grace_epoch,
              false};
        }
        return PR<platform::ports::Bytes>::success(format::Bytes{});
      });

  // Opcode 0x0082: w6_gc_physical_layout_retire
  cfg_.w6_sm->register_w6_command_handler(
      static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::w6_gc_physical_layout_retire),
      [this](const platform::ports::MetadataApplyRequest& req,
             namespace_core::KvEngine9Cf& kv,
             namespace_core::KvWriteBatch& batch,
             std::uint64_t committed_mask) -> PR<platform::ports::Bytes> {
        if (!format::w6::is_hfgp_v21_mandated(committed_mask)) {
          return PR<platform::ports::Bytes>::failure(PE::unsupported_feature, "0x0082 requires Wave-6 mask");
        }
        if ((committed_mask & format::kProductRaidFeature) == 0ULL) {
          return PR<platform::ports::Bytes>::failure(PE::unsupported_feature, "0x0082 requires bit 9");
        }
        auto cmd = decode_gc_physical_layout_retire_cmd(req.command.body);
        if (!cmd) {
          return PR<platform::ports::Bytes>::failure(PE::invalid_argument, cmd.error().message);
        }
        const std::uint64_t latest_dirty = scan_max_dirty_root_seq_direct(kv);
        if (latest_dirty > cmd.value().barrier_seq) {
          return PR<platform::ports::Bytes>::failure(PE::conflict, "dirty root arrived after barrier_seq; re-mark required");
        }
        // Persist ONLY physical layout retirement key (0x48/0x0A) — NEVER logical tombstone!
        KvBytes rval;
        namespace_core::kv_codec::append_le64(rval, req.raft_index);
        namespace_core::kv_codec::append_raw(rval, cmd.value().layout_key.device_incarnation);
        batch.put(
            CfId::cf_version_refs,
            namespace_core::w6::w6_physical_layout_retire_key(
                cmd.value().layout_key.cell_uuid, cmd.value().layout_key.layout_digest, cmd.value().layout_key.layout_epoch),
            rval);
        {
          std::lock_guard lk(mu_);
          physical_retirements_[cmd.value().layout_key] = {
              cmd.value().layout_key,
              cmd.value().logical_target,
              cmd.value().frozen_seq,
              cmd.value().barrier_seq,
              req.raft_index,
              cmd.value().cluster_epoch,
              cmd.value().grace_epoch,
              false};
        }
        return PR<platform::ports::Bytes>::success(format::Bytes{});
      });
}

void W6GcCoordinatorV21::set_cluster_epoch(std::uint64_t epoch) noexcept {
  std::lock_guard lk(mu_);
  cluster_epoch_ = epoch;
}

void W6GcCoordinatorV21::set_grace_epoch(std::uint64_t epoch) noexcept {
  std::lock_guard lk(mu_);
  grace_epoch_ = epoch;
}

std::uint64_t W6GcCoordinatorV21::cluster_epoch() const noexcept {
  std::lock_guard lk(mu_);
  return cluster_epoch_;
}

std::uint64_t W6GcCoordinatorV21::grace_epoch() const noexcept {
  std::lock_guard lk(mu_);
  return grace_epoch_;
}

W6GcStatus W6GcCoordinatorV21::verify_cross_cell_barrier(
    const W6CrossCellBarrierProof& barrier, std::uint64_t committed_mask, std::uint64_t now_boottime_ns) const {
  const auto& wm = barrier.watermark;
  if (wm.directory_epoch < barrier.min_directory_epoch ||
      wm.source_watermark_seq < barrier.required_source_watermark ||
      wm.target_watermark_seq < barrier.required_target_watermark ||
      !is_nonzero(wm.source_cell_uuid) || !is_nonzero(wm.target_cell_uuid) ||
      wm.source_cell_uuid == wm.target_cell_uuid || !is_nonzero(barrier.plan_digest)) {
    return W6GcStatus::failure(W6GcErrc::cross_cell_barrier_invalid, "cross-cell vector watermark insufficient");
  }
  if (barrier.federation_cert.purpose_tag != format::QuorumPurposeTag::federation_move) {
    return W6GcStatus::failure(W6GcErrc::purpose_tag_mismatch, "cross-cell barrier requires purpose_tag=5");
  }
  const Digest256 expected_target = format::w6::compute_qc_target_federation_move_v22(
      barrier.plan_digest, wm.source_cell_uuid, wm.target_cell_uuid, wm.directory_epoch);
  if (const auto err = format::verify_quorum_cert_v21(
          barrier.federation_cert, expected_target, barrier.federation_old_cfg, barrier.federation_new_cfg, committed_mask);
      err.code != format::FormatErrc::none) {
    return W6GcStatus::failure(W6GcErrc::cross_cell_barrier_invalid, "federation move QC rejected", err.offset);
  }
  if (cfg_.cross_cell_authority != nullptr) {
    if (auto st = cfg_.cross_cell_authority->verify_cross_cell_gc_barrier(wm, now_boottime_ns); !st) {
      return W6GcStatus::failure(W6GcErrc::cross_cell_barrier_invalid, st.error().message);
    }
  }
  return W6GcStatus::success();
}

W6GcResult<W6FrozenInventoryV21> W6GcCoordinatorV21::commit_freeze_barrier(
    const platform::ports::AuthorityScope& scope, std::uint64_t frozen_seq,
    std::uint64_t raft_index, std::uint64_t raft_term) {
  if (!cfg_.w6_sm || !cfg_.scanner) {
    return W6GcResult<W6FrozenInventoryV21>::failure(W6GcErrc::invalid_argument, "uninitialized coordinator");
  }
  const auto super = cfg_.w6_sm->w6_super_state();
  if ((super.committed_feature_mask & format::w6::kRetiredFeatureMask) != 0ULL) {
    return W6GcResult<W6FrozenInventoryV21>::failure(W6GcErrc::retired_feature_bits, "retired feature bits set");
  }
  if (!format::w6::is_hfgp_v21_mandated(super.committed_feature_mask)) {
    return W6GcResult<W6FrozenInventoryV21>::failure(W6GcErrc::unsupported_feature, "Wave-6 GC not activated");
  }
  auto inv = cfg_.scanner->freeze_and_scan(frozen_seq);
  if (!inv) {
    return W6GcResult<W6FrozenInventoryV21>::failure(map_port_errc(inv.error().code), inv.error().message);
  }
  W6GcFreezeBarrierCmd cmd{};
  cmd.frozen_seq = frozen_seq;
  cmd.cluster_epoch = cluster_epoch();
  cmd.typed_fence_root = inv.value().typed_fence_root;
  cmd.ref_fences = inv.value().ref_fences;
  cmd.inv_merkle_roots = inv.value().inv_merkle_roots;

  platform::ports::MetadataApplyRequest req{};
  req.scope = scope;
  req.raft_index = raft_index;
  req.term = raft_term;
  req.command.opcode = static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::w6_gc_freeze_barrier);
  req.command.body = encode_gc_freeze_barrier_cmd(cmd);

  auto applied = cfg_.w6_sm->apply_committed(req);
  if (!applied) {
    return W6GcResult<W6FrozenInventoryV21>::failure(map_port_errc(applied.error().code), applied.error().message);
  }
  return W6GcResult<W6FrozenInventoryV21>::success(std::move(inv.value()));
}

W6GcResult<W6LogicalTombstoneState> W6GcCoordinatorV21::commit_logical_tombstone(
    const platform::ports::AuthorityScope& scope,
    W6FrozenInventoryV21& inventory,
    const ObjectGeneration& target,
    std::uint64_t barrier_seq,
    std::uint64_t required_grace_epoch,
    std::uint64_t raft_index,
    std::uint64_t raft_term,
    const std::optional<W6CrossCellBarrierProof>& cross_cell_barrier) {
  if (!cfg_.w6_sm || !cfg_.scanner || !is_nonzero(target.content_id) || target.generation == 0ULL) {
    return W6GcResult<W6LogicalTombstoneState>::failure(W6GcErrc::invalid_argument, "invalid logical tombstone args");
  }
  const auto super = cfg_.w6_sm->w6_super_state();
  if (!format::w6::is_hfgp_v21_mandated(super.committed_feature_mask)) {
    return W6GcResult<W6LogicalTombstoneState>::failure(W6GcErrc::unsupported_feature, "Wave-6 GC not activated");
  }
  if (scope.authority_scope_id != inventory.authority_scope_id) {
    return W6GcResult<W6LogicalTombstoneState>::failure(W6GcErrc::authority_scope_mismatch, "authority scope mismatch");
  }
  if (cross_cell_barrier.has_value()) {
    if (auto st = verify_cross_cell_barrier(*cross_cell_barrier, super.committed_feature_mask); !st) {
      return W6GcResult<W6LogicalTombstoneState>::failure(st.error.code, st.error.message, st.error.detail);
    }
  }
  // Reconcile ALL persisted dirty roots across D_0..D_5 up to barrier_seq recursively!
  if (auto st = cfg_.scanner->reconcile_dirty_roots(inventory, barrier_seq); !st) {
    return W6GcResult<W6LogicalTombstoneState>::failure(map_port_errc(st.error().code), st.error().message);
  }
  if (inventory.is_logical_object_reachable(target)) {
    return W6GcResult<W6LogicalTombstoneState>::failure(
        W6GcErrc::object_reachable, "candidate logical object is reachable via D_0..D_5 or dirty-root closure");
  }
  auto latest = cfg_.scanner->latest_dirty_root_seq();
  if (!latest) {
    return W6GcResult<W6LogicalTombstoneState>::failure(map_port_errc(latest.error().code), latest.error().message);
  }
  if (latest.value() > barrier_seq) {
    return W6GcResult<W6LogicalTombstoneState>::failure(
        W6GcErrc::stale_dirty_root_barrier, "newer dirty root arrived after barrier_seq", latest.value());
  }

  W6GcLogicalTombstoneCmd cmd{};
  cmd.target = target;
  cmd.frozen_seq = inventory.frozen_seq;
  cmd.barrier_seq = barrier_seq;
  cmd.cluster_epoch = cluster_epoch();
  cmd.grace_epoch = required_grace_epoch;
  if (cross_cell_barrier.has_value()) cmd.cross_cell_watermark = cross_cell_barrier->watermark;

  platform::ports::MetadataApplyRequest req{};
  req.scope = scope;
  req.raft_index = raft_index;
  req.term = raft_term;
  req.command.opcode = static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::w6_gc_logical_tombstone);
  req.command.body = encode_gc_logical_tombstone_cmd(cmd);

  auto applied = cfg_.w6_sm->apply_committed(req);
  if (!applied) {
    const W6GcErrc ec = (applied.error().code == PE::conflict && applied.error().message.find("barrier_seq") != std::string::npos)
                            ? W6GcErrc::stale_dirty_root_barrier
                            : map_port_errc(applied.error().code);
    return W6GcResult<W6LogicalTombstoneState>::failure(ec, applied.error().message);
  }
  std::lock_guard lk(mu_);
  return W6GcResult<W6LogicalTombstoneState>::success(logical_tombstones_.at(target));
}

W6GcResult<W6PhysicalLayoutRetireState> W6GcCoordinatorV21::commit_physical_layout_retire(
    const platform::ports::AuthorityScope& scope,
    W6FrozenInventoryV21& inventory,
    const PhysicalLayoutKeyV22& layout_key,
    const ObjectGeneration& logical_target,
    std::uint64_t barrier_seq,
    std::uint64_t required_grace_epoch,
    std::uint64_t raft_index,
    std::uint64_t raft_term,
    const std::optional<W6CrossCellBarrierProof>& cross_cell_barrier) {
  if (!cfg_.w6_sm || !cfg_.scanner) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(W6GcErrc::invalid_argument, "uninitialized coordinator");
  }
  const auto super = cfg_.w6_sm->w6_super_state();
  if (!format::w6::is_hfgp_v21_mandated(super.committed_feature_mask) ||
      (super.committed_feature_mask & format::kProductRaidFeature) == 0ULL) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(
        W6GcErrc::unsupported_feature, "physical layout retire requires Wave-6 Product RAID bit");
  }
  if (scope.authority_scope_id != inventory.authority_scope_id) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(W6GcErrc::authority_scope_mismatch, "authority scope mismatch");
  }
  if (cross_cell_barrier.has_value()) {
    if (auto st = verify_cross_cell_barrier(*cross_cell_barrier, super.committed_feature_mask); !st) {
      return W6GcResult<W6PhysicalLayoutRetireState>::failure(st.error.code, st.error.message, st.error.detail);
    }
  }
  if (auto st = cfg_.scanner->reconcile_dirty_roots(inventory, barrier_seq); !st) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(map_port_errc(st.error().code), st.error().message);
  }
  if (cfg_.scanner->hfpc_container_has_live_extents(layout_key, inventory)) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(
        W6GcErrc::hfpc_container_has_live_extents, "HFPC packed container still has live extents");
  }
  if (inventory.active_hfpt_protected_layouts.contains(layout_key)) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(
        W6GcErrc::last_source_layout_protected, "layout is pinned by active HFPT transition");
  }
  if (cfg_.scanner->is_layout_protected_from_retire(layout_key, inventory)) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(
        W6GcErrc::layout_still_referenced, "physical layout is still active, last source, or has live readers");
  }
  auto latest = cfg_.scanner->latest_dirty_root_seq();
  if (!latest) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(map_port_errc(latest.error().code), latest.error().message);
  }
  if (latest.value() > barrier_seq) {
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(
        W6GcErrc::stale_dirty_root_barrier, "newer dirty root arrived after barrier_seq", latest.value());
  }

  W6GcPhysicalLayoutRetireCmd cmd{};
  cmd.layout_key = layout_key;
  cmd.logical_target = logical_target;
  cmd.frozen_seq = inventory.frozen_seq;
  cmd.barrier_seq = barrier_seq;
  cmd.cluster_epoch = cluster_epoch();
  cmd.grace_epoch = required_grace_epoch;
  if (cross_cell_barrier.has_value()) cmd.cross_cell_watermark = cross_cell_barrier->watermark;

  platform::ports::MetadataApplyRequest req{};
  req.scope = scope;
  req.raft_index = raft_index;
  req.term = raft_term;
  req.command.opcode = static_cast<std::uint16_t>(format::w6::Wave6HfscOpcode::w6_gc_physical_layout_retire);
  req.command.body = encode_gc_physical_layout_retire_cmd(cmd);

  auto applied = cfg_.w6_sm->apply_committed(req);
  if (!applied) {
    const W6GcErrc ec = (applied.error().code == PE::conflict && applied.error().message.find("barrier_seq") != std::string::npos)
                            ? W6GcErrc::stale_dirty_root_barrier
                            : map_port_errc(applied.error().code);
    return W6GcResult<W6PhysicalLayoutRetireState>::failure(ec, applied.error().message);
  }
  std::lock_guard lk(mu_);
  return W6GcResult<W6PhysicalLayoutRetireState>::success(physical_retirements_.at(layout_key));
}

W6GcResult<format::QuorumCertV21> W6GcCoordinatorV21::build_and_sign_quorum_cert(
    format::QuorumPurposeTag purpose_tag,
    const Uuid& cluster_uuid,
    const CellUuid& cell_uuid,
    const Digest256& authority_scope_id,
    std::uint64_t authority_epoch,
    std::uint64_t committed_index,
    const Digest256& target_digest,
    const W6QuorumSigningContext& signing_ctx) const {
  if (signing_ctx.old_cfg.voters.empty()) {
    return W6GcResult<format::QuorumCertV21>::failure(W6GcErrc::invalid_argument, "empty old voter config");
  }
  format::QuorumCertV21 qc{};
  qc.cert_kind = signing_ctx.cert_kind;
  qc.purpose_tag = purpose_tag;
  qc.old_quorum_min = static_cast<std::uint16_t>(signing_ctx.old_cfg.voters.size() / 2U + 1U);
  if (signing_ctx.cert_kind == format::QuorumCertKind::cft_joint_old_new) {
    if (!signing_ctx.new_cfg.has_value() || signing_ctx.new_cfg->voters.empty()) {
      return W6GcResult<format::QuorumCertV21>::failure(W6GcErrc::invalid_argument, "joint cert missing new_cfg");
    }
    qc.new_quorum_min = static_cast<std::uint16_t>(signing_ctx.new_cfg->voters.size() / 2U + 1U);
    qc.new_config_digest = signing_ctx.new_cfg->config_digest;
  } else {
    qc.new_quorum_min = 0;
    qc.new_config_digest = {};
  }
  qc.cluster_uuid = cluster_uuid;
  qc.cell_uuid = cell_uuid;
  qc.authority_scope_id = authority_scope_id;
  qc.authority_epoch = authority_epoch;
  qc.raft_term = signing_ctx.raft_term;
  qc.committed_index = committed_index;
  qc.config_epoch = signing_ctx.config_epoch;
  qc.old_config_digest = signing_ctx.old_cfg.config_digest;
  qc.target_digest = target_digest;

  std::vector<W6VoterSignerKey> sorted_signers = signing_ctx.signers;
  std::sort(sorted_signers.begin(), sorted_signers.end(), [](const auto& a, const auto& b) {
    return a.node_id < b.node_id;
  });
  for (const auto& s : sorted_signers) {
    auto entry = format::sign_quorum_cert_entry(qc, s.node_id, s.key_epoch, s.role_mask, s.ed25519_seed);
    if (!entry) {
      return W6GcResult<format::QuorumCertV21>::failure(W6GcErrc::quorum_cert_rejected, "Ed25519 sign failed");
    }
    qc.signers.push_back(entry.value());
  }
  return W6GcResult<format::QuorumCertV21>::success(std::move(qc));
}

W6GcResult<format::Bytes> W6GcCoordinatorV21::certify_and_erase_logical_v21(
    const W6FrozenInventoryV21& inventory,
    const W6LogicalTombstoneState& tombstone,
    const W6QuorumSigningContext& signing_ctx,
    const W6HfgpV21EraseVerifier& verifier,
    std::uint64_t committed_index) {
  if (!cfg_.w6_sm) return W6GcResult<format::Bytes>::failure(W6GcErrc::invalid_argument, "null state machine");
  if (grace_epoch() < tombstone.grace_epoch) {
    return W6GcResult<format::Bytes>::failure(W6GcErrc::grace_not_expired, "grace epoch not expired");
  }
  const auto super = cfg_.w6_sm->w6_super_state();
  format::w6::GcProofV21 proof{};
  proof.version = format::w6::kGcProofV21Version;
  proof.cluster_epoch = tombstone.cluster_epoch;
  proof.frozen_seq = inventory.frozen_seq;
  proof.target_content_id = tombstone.target.content_id;
  proof.target_generation = tombstone.target.generation;
  proof.grace_epoch = tombstone.grace_epoch;
  proof.ref_fences = inventory.ref_fences;
  proof.required_features = super.committed_feature_mask;
  proof.cluster_uuid = super.cluster_uuid;
  proof.authority_scope_id = super.authority_scope_id;
  proof.tombstone_seq = tombstone.tombstone_seq;
  proof.authority_config_digest = signing_ctx.old_cfg.config_digest;
  proof.typed_fence_root = inventory.typed_fence_root;
  proof.blake3_proof = format::w6::compute_gc_proof_v21_digest(proof);
  proof.layout_retire_ext = std::nullopt;

  const Digest256 target_digest = format::w6::compute_gc_target_v21_logical(
      proof.cluster_uuid, proof.authority_scope_id, proof.tombstone_seq, proof.blake3_proof);
  auto qc = build_and_sign_quorum_cert(
      format::QuorumPurposeTag::gc_erase_v21_logical,
      proof.cluster_uuid,
      super.owner_cell_uuid,
      proof.authority_scope_id,
      super.authority_epoch,
      committed_index,
      target_digest,
      signing_ctx);
  if (!qc) return W6GcResult<format::Bytes>::failure(qc.error().code, qc.error().message, qc.error().detail);
  proof.quorum_cert = std::move(qc.value());

  auto wire = format::w6::encode_gc_proof_v21(proof, super.supported_feature_mask, super.committed_feature_mask);
  if (!wire) {
    return W6GcResult<format::Bytes>::failure(map_format_errc(wire.error().code), "encode HFGP v2.1 logical failed");
  }
  auto verified = verifier.verify_logical_erase_wire(
      wire.value(), super.activation_epoch, super.cluster_uuid, super.authority_scope_id,
      tombstone.target, signing_ctx.old_cfg, signing_ctx.new_cfg);
  if (!verified) {
    return W6GcResult<format::Bytes>::failure(verified.error().code, verified.error().message, verified.error().detail);
  }

  if (cfg_.logical_storage_target != nullptr) {
    platform::ports::EraseProofRequest ereq{};
    ereq.key.content_id = tombstone.target.content_id;
    ereq.key.generation = tombstone.target.generation;
    ereq.gc_proof.cluster_epoch = proof.cluster_epoch;
    ereq.gc_proof.frozen_seq = proof.frozen_seq;
    ereq.gc_proof.target_content_id = proof.target_content_id;
    ereq.gc_proof.target_generation = proof.target_generation;
    ereq.gc_proof.grace_epoch = proof.grace_epoch;
    ereq.gc_proof.ref_fences = proof.ref_fences;
    ereq.gc_proof.blake3_proof = proof.blake3_proof;
    ereq.quorum_cert = proof.quorum_cert;
    if (auto est = cfg_.logical_storage_target->erase(ereq); !est) {
      return W6GcResult<format::Bytes>::failure(map_port_errc(est.error().code), est.error().message);
    }
  }
  {
    std::lock_guard lk(mu_);
    if (auto it = logical_tombstones_.find(tombstone.target); it != logical_tombstones_.end()) {
      it->second.erased = true;
    }
  }
  return W6GcResult<format::Bytes>::success(std::move(wire.value()));
}

W6GcResult<format::Bytes> W6GcCoordinatorV21::certify_and_erase_physical_layout_v21(
    const W6FrozenInventoryV21& inventory,
    const W6PhysicalLayoutRetireState& retire_state,
    const W6QuorumSigningContext& signing_ctx,
    const W6HfgpV21EraseVerifier& verifier,
    std::uint64_t committed_index) {
  if (!cfg_.w6_sm) return W6GcResult<format::Bytes>::failure(W6GcErrc::invalid_argument, "null state machine");
  if (grace_epoch() < retire_state.grace_epoch) {
    return W6GcResult<format::Bytes>::failure(W6GcErrc::grace_not_expired, "grace epoch not expired");
  }
  const auto super = cfg_.w6_sm->w6_super_state();
  format::w6::GcProofV21 proof{};
  proof.version = format::w6::kGcProofV21Version;
  proof.cluster_epoch = retire_state.cluster_epoch;
  proof.frozen_seq = inventory.frozen_seq;
  proof.target_content_id = retire_state.logical_target.content_id;
  proof.target_generation = retire_state.logical_target.generation;
  proof.grace_epoch = retire_state.grace_epoch;
  proof.ref_fences = inventory.ref_fences;
  proof.required_features = super.committed_feature_mask;
  proof.cluster_uuid = super.cluster_uuid;
  proof.authority_scope_id = super.authority_scope_id;
  proof.tombstone_seq = retire_state.retire_seq;
  proof.authority_config_digest = signing_ctx.old_cfg.config_digest;
  proof.typed_fence_root = inventory.typed_fence_root;
  proof.blake3_proof = format::w6::compute_gc_proof_v21_digest(proof);
  proof.layout_retire_ext = format::w6::PhysicalLayoutRetireExtV22{
      retire_state.layout_key.layout_digest,
      retire_state.layout_key.layout_epoch,
      retire_state.layout_key.device_incarnation};

  const Digest256 target_digest = format::w6::compute_gc_target_v22_physical_layout(
      retire_state.layout_key.cell_uuid, *proof.layout_retire_ext, proof.blake3_proof);
  auto qc = build_and_sign_quorum_cert(
      format::QuorumPurposeTag::gc_erase_v21_physical_layout,
      proof.cluster_uuid,
      retire_state.layout_key.cell_uuid,
      proof.authority_scope_id,
      super.authority_epoch,
      committed_index,
      target_digest,
      signing_ctx);
  if (!qc) return W6GcResult<format::Bytes>::failure(qc.error().code, qc.error().message, qc.error().detail);
  proof.quorum_cert = std::move(qc.value());

  auto wire = format::w6::encode_gc_proof_v21(proof, super.supported_feature_mask, super.committed_feature_mask);
  if (!wire) {
    return W6GcResult<format::Bytes>::failure(map_format_errc(wire.error().code), "encode HFGP v2.1 physical failed");
  }
  auto verified = verifier.verify_physical_layout_erase_wire(
      wire.value(), super.activation_epoch, super.cluster_uuid, super.authority_scope_id,
      retire_state.layout_key, signing_ctx.old_cfg, signing_ctx.new_cfg);
  if (!verified) {
    return W6GcResult<format::Bytes>::failure(verified.error().code, verified.error().message, verified.error().detail);
  }

  if (cfg_.physical_layout_store != nullptr) {
    platform::ports::w6::PhysicalLayoutEraseRequestV22 preq{};
    preq.address.cell_uuid = retire_state.layout_key.cell_uuid;
    preq.address.layout_digest = retire_state.layout_key.layout_digest;
    preq.address.placement_epoch = retire_state.layout_key.layout_epoch;
    preq.address.allocation_gen = retire_state.logical_target.generation;
    preq.gc_proof_v21 = proof;
    if (auto est = cfg_.physical_layout_store->erase_physical_layout(preq); !est) {
      return W6GcResult<format::Bytes>::failure(map_port_errc(est.error().code), est.error().message);
    }
  }
  if (cfg_.scanner) cfg_.scanner->unregister_physical_layout(retire_state.layout_key);
  {
    std::lock_guard lk(mu_);
    if (auto it = physical_retirements_.find(retire_state.layout_key); it != physical_retirements_.end()) {
      it->second.erased = true;
    }
  }
  return W6GcResult<format::Bytes>::success(std::move(wire.value()));
}

bool W6GcCoordinatorV21::is_logically_tombstoned(const ObjectGeneration& target) const {
  {
    std::lock_guard lk(mu_);
    if (logical_tombstones_.contains(target)) return true;
  }
  if (cfg_.w6_sm) {
    auto raw = cfg_.w6_sm->kv_engine()->get(
        CfId::cf_version_refs, namespace_core::w6::w6_logical_tombstone_key(target.content_id, target.generation));
    if (raw && raw.value().has_value()) return true;
  }
  return false;
}

bool W6GcCoordinatorV21::is_physical_layout_retired(const PhysicalLayoutKeyV22& layout_key) const {
  {
    std::lock_guard lk(mu_);
    if (physical_retirements_.contains(layout_key)) return true;
  }
  if (cfg_.w6_sm) {
    auto raw = cfg_.w6_sm->kv_engine()->get(
        CfId::cf_version_refs,
        namespace_core::w6::w6_physical_layout_retire_key(
            layout_key.cell_uuid, layout_key.layout_digest, layout_key.layout_epoch));
    if (raw && raw.value().has_value()) return true;
  }
  return false;
}

}  // namespace harnessfs::gc::proof::w6
