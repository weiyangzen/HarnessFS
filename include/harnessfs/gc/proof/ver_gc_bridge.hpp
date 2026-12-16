#pragma once
#include <harnessfs/gc/proof/proof_v2.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/versioning/version_catalog.hpp>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <vector>
namespace harnessfs::gc::proof {
struct TombstoneLedgerRecordV2 {
  ObjectGeneration target{};
  std::uint64_t tombstone_seq{};
  std::uint64_t not_before_seq{};
  std::uint64_t cluster_epoch{};
  std::uint64_t authorized_commit_seq{};
  bool authorized{false};
  bool erased{false};
  friend constexpr bool operator==(const TombstoneLedgerRecordV2&, const TombstoneLedgerRecordV2&) = default; };
struct UnifiedVersionGcBridgeConfigV2 {
  std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> state_machine{};
  manifest::ManifestStoreV2* manifest_store{nullptr};
  versioning::VersionCatalog* version_catalog{nullptr};
  snapshot::SnapshotCatalogV2* snapshot_catalog{nullptr};
  platform::ports::StorageTargetPort* cold_history_storage{nullptr};
  platform::ports::RaftLogPort* raft_port{nullptr};
  const platform::ports::CapabilityAuthPort* auth_port{nullptr};
  VoterConfigProviderFn voter_provider{};
  Uuid gc_client_uuid{};
  std::uint64_t initial_cluster_epoch{1};
  std::uint64_t initial_reader_epoch{1};
  std::uint64_t initial_grace_drained_epoch{1}; };
// Unified 9-CF Metadata + ManifestStoreV2 + VersionCatalog + SnapshotCatalogV2
// reachability scanner & Raft-atomic Anti-Resurrection guard.
class UnifiedVersionGcBridgeV2 final : public GcReachabilitySourcePortV2 {
 public: explicit UnifiedVersionGcBridgeV2(UnifiedVersionGcBridgeConfigV2 config);
  ~UnifiedVersionGcBridgeV2() override = default;
  UnifiedVersionGcBridgeV2(const UnifiedVersionGcBridgeV2&) = delete;
  UnifiedVersionGcBridgeV2& operator=(const UnifiedVersionGcBridgeV2&) = delete;
  // Attaches GC tombstone/authorization Raft handlers and wraps publication/
  // versioning opcodes (5, 10, 11, 14, 18) with anti-resurrection checks.
  void attach_to_state_machine();
  // Registers a tombstone in metadata Raft (rejected if currently reachable).
  [[nodiscard]] ResultV2<TombstoneV2> propose_tombstone(
      const ObjectGeneration& target, std::uint64_t grace_seq_delta = 1, std::uint64_t required_grace_epoch = 1,
      std::uint64_t estimated_bytes = 4096);
  // Checks whether (content_id, generation) is tombstoned/authorized/erased.
  [[nodiscard]] bool is_tombstoned(const ObjectGeneration& target) const;
  // Checks whether a manifest_root (or any transitive HFMB block / extent)
  // references a tombstoned object; returns resurrection_denied if so.
  [[nodiscard]] StatusV2 check_manifest_no_resurrection(const Digest256& manifest_root) const;
  [[nodiscard]] StatusV2 check_object_no_resurrection(const ObjectGeneration& target) const;
  // Epoch, grace, and feature-activation controls.
  void advance_reader_epoch(std::uint64_t new_reader_epoch) noexcept;
  void advance_grace_drained_epoch(std::uint64_t drained_epoch) noexcept;
  void set_cluster_epoch(std::uint64_t cluster_epoch) noexcept;
  void set_activation_phase(FeatureActivationPhaseV2 phase) noexcept;
  void set_committed_feature_mask_override(std::optional<std::uint64_t> mask) noexcept;
  // Optional active staging / PG locator pin registration for fence slot 5.
  void pin_staged_or_locator_object(const ObjectGeneration& obj);
  void unpin_staged_or_locator_object(const ObjectGeneration& obj);
  // GcReachabilitySourcePortV2 overrides:
  [[nodiscard]] std::uint64_t committed_feature_mask() const noexcept override;
  [[nodiscard]] FeatureActivationPhaseV2 activation_phase()
      const noexcept override;
  [[nodiscard]] std::uint64_t current_cluster_epoch() const noexcept override;
  [[nodiscard]] ResultV2<FrozenReachabilityScanV2> freeze_six_fences(const TombstoneV2& tombstone) override;
  [[nodiscard]] ResultV2<format::GcProofV2> commit_and_certify_hfgp_v20(
      const IntentId& intent_id, const TombstoneV2& tombstone, const FrozenReachabilityScanV2& scan) override;
  [[nodiscard]] ResultV2<bool> confirm_authorization_current(
      const TombstoneV2& tombstone, const format::GcProofV2& proof, std::uint64_t authorized_feature_mask) override;
  [[nodiscard]] StatusV2 mark_object_erased(const ObjectGeneration& target, std::uint64_t receipt_seq) override;
 private: [[nodiscard]] FrozenReachabilityScanV2 compute_six_fences_unlocked(
      const namespace_core::KvReader& reader, const TombstoneV2& tombstone,
      std::uint64_t frozen_seq, const Digest256& state_digest) const;
  [[nodiscard]] bool manifest_tree_references_target(
      const namespace_core::KvReader& reader, const Digest256& root_id, const ObjectGeneration& target,
      std::set<Digest256>& visited_blocks) const;
  [[nodiscard]] StatusV2 check_manifest_tree_resurrection(
      const namespace_core::KvReader& reader, const Digest256& root_id, std::set<Digest256>& visited_blocks) const;
  [[nodiscard]] std::uint64_t next_raft_seq_and_req(std::uint64_t& req_seq_out) const;
  UnifiedVersionGcBridgeConfigV2 cfg_;
  std::atomic<std::uint64_t> cluster_epoch_{1};
  std::atomic<std::uint64_t> reader_epoch_{1};
  std::atomic<std::uint64_t> grace_drained_epoch_{1};
  std::atomic<FeatureActivationPhaseV2> activation_phase_{
      FeatureActivationPhaseV2::idle};
  mutable std::mutex mu_;
  std::optional<std::uint64_t> feature_mask_override_{};
  std::set<std::pair<Digest256, std::uint64_t>> pinned_locator_objects_;
  mutable std::atomic<std::uint64_t> next_req_seq_{1}; };
}  // namespace harnessfs::gc::proof
