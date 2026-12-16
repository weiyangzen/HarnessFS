#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/gc/proof/proof.hpp>
#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/ports/port_types.hpp>
#include <harnessfs/platform/ports/w6/ports_w6.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::gc::proof::w6 {

using Digest256 = platform::ports::Digest256;
using Uuid = platform::ports::Uuid;
using CellUuid = platform::ports::CellUuid;
using ObjectGeneration = gc::proof::ObjectGeneration;

struct ObjectGenerationLess {
  [[nodiscard]] constexpr bool operator()(const ObjectGeneration& a, const ObjectGeneration& b) const noexcept {
    if (a.content_id != b.content_id) return a.content_id < b.content_id;
    return a.generation < b.generation;
  }
};

// Fixed 6-slot numbered root-type registry (D_0..D_5, V22-GRILL-R2-24).
enum class W6GcRootSlot : std::uint16_t {
  d0_baseline_inodes_and_versions = 0,
  d1_pins_and_snapshots = 1,
  d2_overlays_and_workspaces = 2,
  d3_repo_refs_and_pending_pub = 3,
  d4_collab_and_ci_roots = 4,
  d5_transitions_and_retention = 5,
};

inline constexpr std::size_t kW6GcRootSlotCount = format::kGcReferenceFenceCount;
static_assert(kW6GcRootSlotCount == 6U);

// Complete typed root taxonomy covering R_refs U R_open_MRs U R_merge_trains U
// R_workspaces U R_open_pins U R_snapshots U R_restripe_staging U
// R_retention_and_migration_roots (identical across initial scan & dirty log).
enum class W6GcRootKind : std::uint8_t {
  live_inode_manifest = 1,
  live_version_hot = 2,
  cold_hfvh_chain = 3,
  open_pin = 4,
  open_version_pin = 5,
  snapshot_root = 6,
  backup_export_pin = 7,
  overlay_root = 8,
  workspace_root = 9,
  repo_ref = 10,
  pending_pub_closure = 11,
  open_mr = 12,
  merge_train_slot = 13,
  ci_artifact_root = 14,
  outbox_payload = 15,
  restripe_staging_root = 16,
  hfpt_source_root = 17,
  hfpt_target_root = 18,
  hfpt_delta_root = 19,
  hfpc_packed_container = 20,
  retention_and_migration_root = 21,
};

[[nodiscard]] inline constexpr W6GcRootSlot slot_for_root_kind(W6GcRootKind kind) noexcept {
  switch (kind) {
    case W6GcRootKind::live_inode_manifest:
    case W6GcRootKind::live_version_hot:
    case W6GcRootKind::cold_hfvh_chain:
      return W6GcRootSlot::d0_baseline_inodes_and_versions;
    case W6GcRootKind::open_pin:
    case W6GcRootKind::open_version_pin:
    case W6GcRootKind::snapshot_root:
    case W6GcRootKind::backup_export_pin:
      return W6GcRootSlot::d1_pins_and_snapshots;
    case W6GcRootKind::overlay_root:
    case W6GcRootKind::workspace_root:
      return W6GcRootSlot::d2_overlays_and_workspaces;
    case W6GcRootKind::repo_ref:
    case W6GcRootKind::pending_pub_closure:
      return W6GcRootSlot::d3_repo_refs_and_pending_pub;
    case W6GcRootKind::open_mr:
    case W6GcRootKind::merge_train_slot:
    case W6GcRootKind::ci_artifact_root:
    case W6GcRootKind::outbox_payload:
      return W6GcRootSlot::d4_collab_and_ci_roots;
    case W6GcRootKind::restripe_staging_root:
    case W6GcRootKind::hfpt_source_root:
    case W6GcRootKind::hfpt_target_root:
    case W6GcRootKind::hfpt_delta_root:
    case W6GcRootKind::hfpc_packed_container:
    case W6GcRootKind::retention_and_migration_root:
      return W6GcRootSlot::d5_transitions_and_retention;
  }
  return W6GcRootSlot::d5_transitions_and_retention;
}

struct PhysicalLayoutKeyV22 {
  CellUuid cell_uuid{};
  Digest256 layout_digest{};
  std::uint64_t layout_epoch{};
  Uuid device_incarnation{};

  [[nodiscard]] auto operator<=>(const PhysicalLayoutKeyV22&) const = default;
  [[nodiscard]] bool operator==(const PhysicalLayoutKeyV22&) const = default;
};

struct PhysicalLayoutBindingV22 {
  PhysicalLayoutKeyV22 key{};
  format::w6::ProductStripeLayoutV22 layout{};
  bool is_active_locator{true};
  bool has_live_historical_readers{false};
  std::optional<format::w6::PackedContainerV22> packed_container{};
};

struct W6DagNodeEdges {
  std::vector<Digest256> child_roots{};
  std::vector<ObjectGeneration> leaf_objects{};
  std::vector<PhysicalLayoutKeyV22> physical_layouts{};
};

struct W6TypedDirtyRootRecord {
  W6GcRootSlot slot{W6GcRootSlot::d0_baseline_inodes_and_versions};
  W6GcRootKind kind{W6GcRootKind::live_inode_manifest};
  std::uint64_t raft_seq{};
  Digest256 root_id{};

  friend bool operator==(const W6TypedDirtyRootRecord&, const W6TypedDirtyRootRecord&) = default;
};

struct W6FrozenInventoryV21 {
  std::uint64_t frozen_seq{};
  std::uint64_t reconciled_barrier_seq{};
  Digest256 authority_scope_id{};
  std::array<std::vector<Digest256>, kW6GcRootSlotCount> slot_roots{};
  std::array<Digest256, kW6GcRootSlotCount> inv_merkle_roots{};
  std::array<format::ReferenceFenceV2, kW6GcRootSlotCount> ref_fences{};
  std::array<Digest256, kW6GcRootSlotCount> slot_digests{};
  Digest256 typed_fence_root{};
  std::array<std::size_t, kW6GcRootSlotCount> dirty_roots_reconciled{};

  std::set<Digest256> reachable_digests{};
  std::set<ObjectGeneration, ObjectGenerationLess> reachable_objects{};
  std::set<PhysicalLayoutKeyV22> reachable_layouts{};
  std::set<PhysicalLayoutKeyV22> active_hfpt_protected_layouts{};

  [[nodiscard]] bool is_logical_object_reachable(const ObjectGeneration& obj) const noexcept {
    return reachable_objects.contains(obj) || reachable_digests.contains(obj.content_id);
  }
  [[nodiscard]] bool is_physical_layout_reachable(const PhysicalLayoutKeyV22& key) const noexcept {
    return reachable_layouts.contains(key) || active_hfpt_protected_layouts.contains(key);
  }
};

// Computes canonical BLAKE3 Merkle root over a sorted, deduplicated root vector.
[[nodiscard]] Digest256 compute_slot_inventory_merkle_root(std::span<const Digest256> roots) noexcept;

// Persistent key builders for typed dirty-root metadata inside `cf_open_pins`.
[[nodiscard]] namespace_core::KvBytes w6_gc_dirty_meta_prefix(std::uint16_t slot_index);
[[nodiscard]] namespace_core::KvBytes w6_gc_dirty_meta_key(
    std::uint16_t slot_index, std::uint64_t raft_seq, const Digest256& root_id);

// Unified 6-slot root-union scanner & recursive DAG marker with IDENTICAL
// coverage across initial freeze scans and persisted post-freeze dirty roots.
class W6RootInventoryScanner {
 public:
  explicit W6RootInventoryScanner(std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm);

  // Register auxiliary graph edges (HFMB blocks, HFVH chains, artifact trees,
  // backup/retention pins, HFPX physical layouts, HFPC packed containers).
  void register_dag_edges(const Digest256& root_id, W6DagNodeEdges edges);
  void unregister_dag_edges(const Digest256& root_id);

  void register_external_root(W6GcRootKind kind, const Digest256& root_id);
  void unregister_external_root(W6GcRootKind kind, const Digest256& root_id);

  void register_physical_layout(PhysicalLayoutBindingV22 binding);
  void set_physical_layout_active(const PhysicalLayoutKeyV22& key, bool active_locator, bool has_live_readers);
  void unregister_physical_layout(const PhysicalLayoutKeyV22& key);
  [[nodiscard]] std::optional<PhysicalLayoutBindingV22> get_physical_layout(const PhysicalLayoutKeyV22& key) const;

  // Record a persisted post-freeze dirty root into `cf_open_pins` (survives restart/snapshot).
  [[nodiscard]] platform::ports::Status record_dirty_root(
      W6GcRootKind kind, const Digest256& root_id, std::uint64_t raft_seq,
      namespace_core::KvWriteBatch* opt_batch = nullptr);

  [[nodiscard]] platform::ports::Result<std::vector<W6TypedDirtyRootRecord>> list_dirty_roots(
      std::uint64_t after_seq, std::uint64_t up_to_seq) const;

  [[nodiscard]] platform::ports::Result<std::uint64_t> latest_dirty_root_seq() const;

  // Initial 6-slot freeze scan + complete recursive DAG mark.
  [[nodiscard]] platform::ports::Result<W6FrozenInventoryV21> freeze_and_scan(std::uint64_t frozen_seq) const;

  // Recursive reconciliation of ALL persisted dirty roots in (frozen_seq, barrier_seq]
  // using the exact same transitive marker as `freeze_and_scan`.
  [[nodiscard]] platform::ports::Status reconcile_dirty_roots(
      W6FrozenInventoryV21& inventory, std::uint64_t up_to_barrier_seq) const;

  // Check whether an HFPC packed container has any live packed extent in `inventory`.
  [[nodiscard]] bool hfpc_container_has_live_extents(
      const PhysicalLayoutKeyV22& layout_key, const W6FrozenInventoryV21& inventory) const;

  // Check whether `layout_key` is still needed as active/last-source/HFPT-pinned.
  [[nodiscard]] bool is_layout_protected_from_retire(
      const PhysicalLayoutKeyV22& layout_key, const W6FrozenInventoryV21& inventory) const;

 private:
  void mark_transitive_closure_locked(
      std::span<const Digest256> seed_roots, W6FrozenInventoryV21& out) const;
  void collect_slot_roots_locked(
      std::array<std::vector<Digest256>, kW6GcRootSlotCount>& slot_roots,
      std::set<PhysicalLayoutKeyV22>& active_hfpt_layouts) const;

  std::shared_ptr<namespace_core::w6::Wave6MetadataStateMachine> w6_sm_;
  mutable std::mutex mu_;
  std::map<Digest256, W6DagNodeEdges> dag_edges_{};
  std::map<W6GcRootKind, std::set<Digest256>> external_roots_{};
  std::map<PhysicalLayoutKeyV22, PhysicalLayoutBindingV22> physical_layouts_{};
  std::map<ObjectGeneration, std::set<PhysicalLayoutKeyV22>, ObjectGenerationLess> object_to_layouts_{};
  std::map<Digest256, std::set<PhysicalLayoutKeyV22>> digest_to_layouts_{};
};

}  // namespace harnessfs::gc::proof::w6
