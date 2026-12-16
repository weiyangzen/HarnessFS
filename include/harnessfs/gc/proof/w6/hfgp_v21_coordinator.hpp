#pragma once

#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/gc/proof/proof_v2.hpp>
#include <harnessfs/gc/proof/w6/root_inventory_v21.hpp>
#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>
#include <harnessfs/platform/ports/w6/product_layout_store_port.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::gc::proof::w6 {

enum class W6GcErrc : std::uint8_t {
  none = 0,
  invalid_argument,
  unsupported_feature,
  retired_feature_bits,
  v20_proof_rejected_post_activation,
  activation_draining,
  stale_activation_epoch,
  object_reachable,
  layout_still_referenced,
  hfpc_container_has_live_extents,
  last_source_layout_protected,
  stale_dirty_root_barrier,
  tombstone_resurrection_denied,
  cross_cell_barrier_invalid,
  purpose_tag_mismatch,
  quorum_cert_rejected,
  grace_not_expired,
  authority_scope_mismatch,
  not_found,
  conflict,
  io_error,
};

[[nodiscard]] constexpr std::string_view to_string(W6GcErrc code) noexcept {
  switch (code) {
    case W6GcErrc::none: return "none";
    case W6GcErrc::invalid_argument: return "invalid_argument";
    case W6GcErrc::unsupported_feature: return "unsupported_feature";
    case W6GcErrc::retired_feature_bits: return "retired_feature_bits";
    case W6GcErrc::v20_proof_rejected_post_activation: return "v20_proof_rejected_post_activation";
    case W6GcErrc::activation_draining: return "activation_draining";
    case W6GcErrc::stale_activation_epoch: return "stale_activation_epoch";
    case W6GcErrc::object_reachable: return "object_reachable";
    case W6GcErrc::layout_still_referenced: return "layout_still_referenced";
    case W6GcErrc::hfpc_container_has_live_extents: return "hfpc_container_has_live_extents";
    case W6GcErrc::last_source_layout_protected: return "last_source_layout_protected";
    case W6GcErrc::stale_dirty_root_barrier: return "stale_dirty_root_barrier";
    case W6GcErrc::tombstone_resurrection_denied: return "tombstone_resurrection_denied";
    case W6GcErrc::cross_cell_barrier_invalid: return "cross_cell_barrier_invalid";
    case W6GcErrc::purpose_tag_mismatch: return "purpose_tag_mismatch";
    case W6GcErrc::quorum_cert_rejected: return "quorum_cert_rejected";
    case W6GcErrc::grace_not_expired: return "grace_not_expired";
    case W6GcErrc::authority_scope_mismatch: return "authority_scope_mismatch";
    case W6GcErrc::not_found: return "not_found";
    case W6GcErrc::conflict: return "conflict";
    case W6GcErrc::io_error: return "io_error";
  }
  return "unknown";
}

struct W6GcError {
  W6GcErrc code{W6GcErrc::none};
  std::uint64_t detail{};
  std::string message{};
  friend bool operator==(const W6GcError&, const W6GcError&) = default;
};

struct W6GcStatus {
  W6GcError error{};
  [[nodiscard]] explicit operator bool() const noexcept { return error.code == W6GcErrc::none; }
  [[nodiscard]] static W6GcStatus success() { return {}; }
  [[nodiscard]] static W6GcStatus failure(W6GcErrc code, std::string msg = {}, std::uint64_t detail = 0) {
    return {{code, detail, std::move(msg)}};
  }
};

template <class T>
class W6GcResult {
 public:
  [[nodiscard]] static W6GcResult success(T v) {
    W6GcResult r;
    r.value_.emplace(std::move(v));
    return r;
  }
  [[nodiscard]] static W6GcResult failure(W6GcErrc code, std::string msg = {}, std::uint64_t detail = 0) {
    W6GcResult r;
    r.error_ = {code, detail, std::move(msg)};
    return r;
  }
  [[nodiscard]] explicit operator bool() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const W6GcError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_{};
  W6GcError error_{};
};

// Cross-cell CELL_MOVE certified vector-watermark barrier (V22-GRILL-R2-22).
struct W6CrossCellBarrierProof {
  platform::ports::w6::CrossCellGcVectorWatermark watermark{};
  Digest256 plan_digest{};
  std::uint64_t min_directory_epoch{1};
  std::uint64_t required_source_watermark{1};
  std::uint64_t required_target_watermark{1};
  format::QuorumCertV21 federation_cert{};
  format::ResolvedVoterConfig federation_old_cfg{};
  std::optional<format::ResolvedVoterConfig> federation_new_cfg{};
};

// Feature-neutral GC command wire payloads (`0x0080..0x0082`).
struct W6GcFreezeBarrierCmd {
  std::uint64_t frozen_seq{};
  std::uint64_t cluster_epoch{};
  Digest256 typed_fence_root{};
  std::array<format::ReferenceFenceV2, kW6GcRootSlotCount> ref_fences{};
  std::array<Digest256, kW6GcRootSlotCount> inv_merkle_roots{};
  friend bool operator==(const W6GcFreezeBarrierCmd&, const W6GcFreezeBarrierCmd&) = default;
};

struct W6GcLogicalTombstoneCmd {
  ObjectGeneration target{};
  std::uint64_t frozen_seq{};
  std::uint64_t barrier_seq{};
  std::uint64_t cluster_epoch{};
  std::uint64_t grace_epoch{1};
  std::optional<platform::ports::w6::CrossCellGcVectorWatermark> cross_cell_watermark{};
  friend bool operator==(const W6GcLogicalTombstoneCmd&, const W6GcLogicalTombstoneCmd&) = default;
};

struct W6GcPhysicalLayoutRetireCmd {
  PhysicalLayoutKeyV22 layout_key{};
  ObjectGeneration logical_target{};
  std::uint64_t frozen_seq{};
  std::uint64_t barrier_seq{};
  std::uint64_t cluster_epoch{};
  std::uint64_t grace_epoch{1};
  std::optional<platform::ports::w6::CrossCellGcVectorWatermark> cross_cell_watermark{};
  friend bool operator==(const W6GcPhysicalLayoutRetireCmd&, const W6GcPhysicalLayoutRetireCmd&) = default;
};

[[nodiscard]] format::Bytes encode_gc_freeze_barrier_cmd(const W6GcFreezeBarrierCmd& cmd);
[[nodiscard]] W6GcResult<W6GcFreezeBarrierCmd> decode_gc_freeze_barrier_cmd(std::span<const format::Byte> in);
[[nodiscard]] format::Bytes encode_gc_logical_tombstone_cmd(const W6GcLogicalTombstoneCmd& cmd);
[[nodiscard]] W6GcResult<W6GcLogicalTombstoneCmd> decode_gc_logical_tombstone_cmd(std::span<const format::Byte> in);
[[nodiscard]] format::Bytes encode_gc_physical_layout_retire_cmd(const W6GcPhysicalLayoutRetireCmd& cmd);
[[nodiscard]] W6GcResult<W6GcPhysicalLayoutRetireCmd> decode_gc_physical_layout_retire_cmd(std::span<const format::Byte> in);

// Voter signing key helper for minting real Ed25519 QuorumCertV21 proofs.
struct W6VoterSignerKey {
  std::uint64_t node_id{};
  std::uint64_t key_epoch{1};
  std::uint8_t role_mask{format::kQuorumRoleOld};
  std::array<format::Byte, 32> ed25519_seed{};
  platform::crypto::Ed25519PublicKey public_key{};
  bool revoked{false};
};

struct W6QuorumSigningContext {
  format::QuorumCertKind cert_kind{format::QuorumCertKind::cft_single};
  std::uint64_t raft_term{1};
  std::uint64_t config_epoch{1};
  format::ResolvedVoterConfig old_cfg{};
  std::optional<format::ResolvedVoterConfig> new_cfg{};
  std::vector<W6VoterSignerKey> signers{};
};

// Standalone zero-trust erase proof verifier for storage targets (`StorageTargetPort::erase`
// and `ProductLayoutStorePort::erase_physical_layout`). Rejects ALL v2.0/v1 proofs once
// `(committed_mask & 0x0E30ULL) != 0` and strictly enforces purpose_tag=2 vs purpose_tag=6.
class W6HfgpV21EraseVerifier {
 public:
  W6HfgpV21EraseVerifier(std::uint64_t supported_mask, std::uint64_t committed_mask, std::uint64_t min_activation_epoch);

  void update_activation_state(std::uint64_t committed_mask, std::uint64_t activation_epoch) noexcept;
  [[nodiscard]] std::uint64_t committed_mask() const noexcept;
  [[nodiscard]] std::uint64_t min_activation_epoch() const noexcept;

  [[nodiscard]] W6GcResult<format::w6::GcProofV21> verify_logical_erase_wire(
      std::span<const format::Byte> proof_wire,
      std::uint64_t proof_activation_epoch,
      const Uuid& expected_cluster_uuid,
      const Digest256& expected_authority_scope,
      const ObjectGeneration& expected_target,
      const format::ResolvedVoterConfig& old_cfg,
      const std::optional<format::ResolvedVoterConfig>& new_cfg = std::nullopt) const;

  [[nodiscard]] W6GcResult<format::w6::GcProofV21> verify_physical_layout_erase_wire(
      std::span<const format::Byte> proof_wire,
      std::uint64_t proof_activation_epoch,
      const Uuid& expected_cluster_uuid,
      const Digest256& expected_authority_scope,
      const PhysicalLayoutKeyV22& expected_layout,
      const format::ResolvedVoterConfig& old_cfg,
      const std::optional<format::ResolvedVoterConfig>& new_cfg = std::nullopt) const;

 private:
  [[nodiscard]] W6GcStatus check_wire_version_and_epoch(
      std::span<const format::Byte> proof_wire, std::uint64_t proof_activation_epoch) const;

  mutable std::mutex mu_;
  std::uint64_t supported_mask_{format::w6::kFullV22Mask};
  std::uint64_t committed_mask_{format::w6::kCommunityMask};
  std::uint64_t min_activation_epoch_{0};
};

// Pre-activation v2.0 delete-intent drain controller driving 0x0083 monotonic activation.
enum class W6V20IntentDrainState : std::uint8_t {
  pending = 0,
  completed = 1,
  cancelled = 2,
  recertified_v21 = 3,
};

struct W6PendingV20DeleteIntent {
  gc::proof::IntentId intent_id{};
  ObjectGeneration target{};
  std::uint64_t cluster_epoch{1};
  W6V20IntentDrainState state{W6V20IntentDrainState::pending};
};

class W6ActivationDrainController {
 public:
  explicit W6ActivationDrainController(std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm);

  [[nodiscard]] W6GcStatus enqueue_v20_delete_intent(
      const gc::proof::IntentId& intent_id, const ObjectGeneration& target, std::uint64_t cluster_epoch);
  [[nodiscard]] std::size_t pending_v20_intent_count() const noexcept;
  [[nodiscard]] format::w6::Wave6ActivationState activation_state() const noexcept;
  [[nodiscard]] std::uint64_t activation_epoch() const noexcept;

  // Step 1: Enter ACTIVATION_PREPARING -> DRAINING_PENDING_V20_ERASES, freezing new v2.0 intents.
  [[nodiscard]] W6GcStatus begin_activation_drain(
      const platform::ports::AuthorityScope& scope, std::uint64_t delta_bits, std::uint64_t raft_seq);

  // Step 2: Drain each outstanding v2.0 intent by completing, cancelling, or queuing for v2.1 re-certification.
  [[nodiscard]] W6GcStatus complete_v20_intent(const gc::proof::IntentId& intent_id);
  [[nodiscard]] W6GcStatus cancel_v20_intent(const gc::proof::IntentId& intent_id);
  [[nodiscard]] W6GcStatus mark_recertified_to_v21(const gc::proof::IntentId& intent_id);

  // Step 3: Commit Wave-6 bits via 0x0083 (refused if any v2.0 intent remains pending or retired bits set!).
  [[nodiscard]] W6GcResult<std::uint64_t> commit_wave6_activation_cas(
      const platform::ports::AuthorityScope& scope, std::uint64_t delta_bits, std::uint64_t raft_seq);

  [[nodiscard]] std::vector<ObjectGeneration> recertify_queue() const;

 private:
  std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm_;
  mutable std::mutex mu_;
  format::w6::Wave6ActivationState state_{format::w6::Wave6ActivationState::idle};
  std::uint64_t activation_epoch_{0};
  std::map<gc::proof::IntentId, W6PendingV20DeleteIntent> v20_intents_{};
  std::vector<ObjectGeneration> recertify_targets_{};
};

struct W6LogicalTombstoneState {
  ObjectGeneration target{};
  std::uint64_t frozen_seq{};
  std::uint64_t barrier_seq{};
  std::uint64_t tombstone_seq{};
  std::uint64_t cluster_epoch{};
  std::uint64_t grace_epoch{};
  bool erased{false};
};

struct W6PhysicalLayoutRetireState {
  PhysicalLayoutKeyV22 layout_key{};
  ObjectGeneration logical_target{};
  std::uint64_t frozen_seq{};
  std::uint64_t barrier_seq{};
  std::uint64_t retire_seq{};
  std::uint64_t cluster_epoch{};
  std::uint64_t grace_epoch{};
  bool erased{false};
};

struct W6GcCoordinatorConfig {
  std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm{};
  std::shared_ptr<W6RootInventoryScanner> scanner{};
  platform::ports::StorageTargetPort* logical_storage_target{nullptr};
  platform::ports::w6::ProductLayoutStorePort* physical_layout_store{nullptr};
  platform::ports::w6::CertifiedAuthorityPort* cross_cell_authority{nullptr};
  std::uint64_t initial_cluster_epoch{1};
  std::uint64_t initial_grace_epoch{1};
};

// Complete Wave-6 HFGP v2.1 GC coordinator implementing 0x0080..0x0082, 6-slot
// recursive dirty-root barrier, anti-resurrection, and purpose_tag 2 vs 6 separation.
class W6GcCoordinatorV21 {
 public:
  explicit W6GcCoordinatorV21(W6GcCoordinatorConfig config);

  // Attaches feature-neutral opcodes 0x0080..0x0082 and anti-resurrection checker to w6_sm.
  void attach_to_state_machine();

  void set_cluster_epoch(std::uint64_t epoch) noexcept;
  void set_grace_epoch(std::uint64_t epoch) noexcept;
  [[nodiscard]] std::uint64_t cluster_epoch() const noexcept;
  [[nodiscard]] std::uint64_t grace_epoch() const noexcept;

  // Verify a cross-cell CELL_MOVE vector-watermark barrier independently.
  [[nodiscard]] W6GcStatus verify_cross_cell_barrier(
      const W6CrossCellBarrierProof& barrier, std::uint64_t committed_mask, std::uint64_t now_boottime_ns = 1) const;

  // Opcode 0x0080: Freeze complete D_0..D_5 inventory at `frozen_seq` and commit barrier.
  [[nodiscard]] W6GcResult<W6FrozenInventoryV21> commit_freeze_barrier(
      const platform::ports::AuthorityScope& scope, std::uint64_t frozen_seq,
      std::uint64_t raft_index, std::uint64_t raft_term);

  // Opcode 0x0081: Reconcile dirty roots recursively through `barrier_seq` and commit logical tombstone.
  [[nodiscard]] W6GcResult<W6LogicalTombstoneState> commit_logical_tombstone(
      const platform::ports::AuthorityScope& scope,
      W6FrozenInventoryV21& inventory,
      const ObjectGeneration& target,
      std::uint64_t barrier_seq,
      std::uint64_t required_grace_epoch,
      std::uint64_t raft_index,
      std::uint64_t raft_term,
      const std::optional<W6CrossCellBarrierProof>& cross_cell_barrier = std::nullopt);

  // Mint & verify `HFGP` v2.1 `purpose_tag=2` (`GC_ERASE_V21_LOGICAL`) and execute erase.
  [[nodiscard]] W6GcResult<format::Bytes> certify_and_erase_logical_v21(
      const W6FrozenInventoryV21& inventory,
      const W6LogicalTombstoneState& tombstone,
      const W6QuorumSigningContext& signing_ctx,
      const W6HfgpV21EraseVerifier& verifier,
      std::uint64_t committed_index);

  // Opcode 0x0082: Reconcile dirty roots recursively through `barrier_seq` and commit
  // physical layout retirement WITHOUT tombstoning the logical object!
  [[nodiscard]] W6GcResult<W6PhysicalLayoutRetireState> commit_physical_layout_retire(
      const platform::ports::AuthorityScope& scope,
      W6FrozenInventoryV21& inventory,
      const PhysicalLayoutKeyV22& layout_key,
      const ObjectGeneration& logical_target,
      std::uint64_t barrier_seq,
      std::uint64_t required_grace_epoch,
      std::uint64_t raft_index,
      std::uint64_t raft_term,
      const std::optional<W6CrossCellBarrierProof>& cross_cell_barrier = std::nullopt);

  // Mint & verify `HFGP` v2.1 `purpose_tag=6` (`GC_ERASE_V21_PHYSICAL_LAYOUT` + 56 B ext) and execute erase.
  [[nodiscard]] W6GcResult<format::Bytes> certify_and_erase_physical_layout_v21(
      const W6FrozenInventoryV21& inventory,
      const W6PhysicalLayoutRetireState& retire_state,
      const W6QuorumSigningContext& signing_ctx,
      const W6HfgpV21EraseVerifier& verifier,
      std::uint64_t committed_index);

  [[nodiscard]] bool is_logically_tombstoned(const ObjectGeneration& target) const;
  [[nodiscard]] bool is_physical_layout_retired(const PhysicalLayoutKeyV22& layout_key) const;

 private:
  [[nodiscard]] W6GcResult<format::QuorumCertV21> build_and_sign_quorum_cert(
      format::QuorumPurposeTag purpose_tag,
      const Uuid& cluster_uuid,
      const CellUuid& cell_uuid,
      const Digest256& authority_scope_id,
      std::uint64_t authority_epoch,
      std::uint64_t committed_index,
      const Digest256& target_digest,
      const W6QuorumSigningContext& signing_ctx) const;

  W6GcCoordinatorConfig cfg_;
  mutable std::mutex mu_;
  std::uint64_t cluster_epoch_{1};
  std::uint64_t grace_epoch_{1};
  std::map<std::uint64_t, W6GcFreezeBarrierCmd> frozen_barriers_{};
  std::map<ObjectGeneration, W6LogicalTombstoneState, ObjectGenerationLess> logical_tombstones_{};
  std::map<PhysicalLayoutKeyV22, W6PhysicalLayoutRetireState> physical_retirements_{};
};

}  // namespace harnessfs::gc::proof::w6
