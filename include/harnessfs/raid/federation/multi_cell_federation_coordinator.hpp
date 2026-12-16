#pragma once

#include <harnessfs/format/w6/feature_and_opcodes.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/hfgp_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>
#include <harnessfs/raid/federation/paged_hierarchical_roster.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <array>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <vector>

namespace harnessfs::raid::federation {

struct FederatedCellDescriptorV22 {
  Uuid cell_uuid{};
  geometry::ProductGeometryDescriptor geometry{};
  platform::ports::AuthorityScope placement_authority_scope{};
  std::uint16_t raft_voter_count{3U};
  std::uint64_t placement_epoch{1ULL};
  std::uint64_t roster_epoch{1ULL};
  Digest256 membership_root{};
};

struct FederationScalePlanV22 {
  std::uint64_t total_requested_nodes{0ULL};
  std::uint64_t active_federated_nodes{0ULL};
  std::uint64_t spare_nodes{0ULL};
  std::vector<std::uint32_t> cell_node_sizes{};
  bool is_strict_power_of_two_fleet{false};
  bool cross_cell_failure_durability{false};
  std::uint32_t min_intra_cell_cold_f_any{0U};
  std::uint8_t cold_roster_page_hops{0U};
  std::uint8_t warm_roster_page_hops{2U};
};

// Evaluates N = M * N_cell (strict 2^K AND generalized sums of qualified 2^B
// cells such as 96 = 64 + 32 or 1025 = 128 * 8 + 1 spare) and enforces
// Federation Honesty: cross-cell failure durability is NEVER claimed without
// separate cross-cell DR!
[[nodiscard]] platform::ports::Result<FederationScalePlanV22>
plan_federation_scale_v22(
    std::uint64_t total_storage_nodes,
    std::span<const geometry::ProductGeometryDescriptor> cell_geometries,
    bool claim_cross_cell_failure_durability = false,
    bool has_separate_cross_cell_dr = false);

// Concrete small 3/5-voter Raft group implementing Wave-6 CertifiedAuthorityPort
// (PLT-013) for Federation Directory, Sharded Namespace, and Per-Cell Placement
// Authorities (enforcing sparse 0x0080..0x0323 opcode admission, monotonic
// 0x0083 feature activation, Ed25519 QuorumCertV21 signing, and cross-cell
// vector GC watermark verification).
class SmallRaftAuthorityGroupV22 final
    : public platform::ports::w6::CertifiedAuthorityPort {
 public:
  struct VoterSignerConfig {
    std::uint64_t node_id{0ULL};
    std::uint64_t key_epoch{1ULL};
    std::array<Byte, 32> ed25519_seed{};
    bool is_witness{false};
  };

  SmallRaftAuthorityGroupV22(
      platform::ports::w6::AuthorityGroupKind kind,
      platform::ports::AuthorityScope scope, std::uint64_t authority_epoch,
      std::span<const VoterSignerConfig> voters,
      std::uint64_t initial_committed_features = format::w6::kFullV22Mask);

  [[nodiscard]] const format::ResolvedVoterConfig& resolved_voter_config() const;
  [[nodiscard]] std::uint64_t committed_features() const noexcept;
  [[nodiscard]] std::uint64_t authority_epoch() const noexcept;
  void bump_authority_epoch(std::uint64_t new_epoch);

  // --- Wave-6 CertifiedAuthorityPort ---
  [[nodiscard]] platform::ports::w6::AuthorityGroupKind authority_group_kind()
      const noexcept override {
    return kind_;
  }
  [[nodiscard]] std::uint16_t configured_voter_count(
      const platform::ports::AuthorityScope& scope) const noexcept override;

  [[nodiscard]] platform::ports::Result<
      platform::ports::w6::CertifiedRootTxnCommitResult>
  propose_certified_root_txn(
      const platform::ports::AuthorityScope& scope,
      const format::w6::CertifiedRootTxnEntryV22& entry) override;

  [[nodiscard]] platform::ports::Result<std::uint64_t>
  propose_feature_activation_cas(
      const platform::ports::AuthorityScope& scope,
      const format::w6::Wave6FeatureActivationCasV22& cas) override;

  [[nodiscard]] platform::ports::Result<platform::ports::RaftProposeResult>
  propose_cell_move_commit(
      const platform::ports::AuthorityScope& directory_scope,
      const format::w6::ProductTransitionPlanV22& plan,
      const platform::ports::w6::DestinationReadyCertV22& destination_ready)
      override;

  [[nodiscard]] platform::ports::Result<format::QuorumCertV21>
  certify_purpose_barrier(const platform::ports::AuthorityScope& scope,
                          format::QuorumPurposeTag purpose_tag,
                          const Digest256& target_digest) override;

  [[nodiscard]] platform::ports::Status verify_cross_cell_gc_barrier(
      const platform::ports::w6::CrossCellGcVectorWatermark& watermark,
      std::uint64_t now_boottime_ns) const override;

  // --- Base RaftLogPort & QuorumProver ---
  [[nodiscard]] platform::ports::Status verify_read_barrier(
      const platform::ports::AuthorityScope& scope,
      std::uint64_t now_boottime_ns) const override;
  [[nodiscard]] platform::ports::Status verify_quorum_proof(
      const platform::ports::QuorumProof& proof,
      std::uint64_t now_boottime_ns) const override;
  [[nodiscard]] bool is_leader(
      const platform::ports::AuthorityScope& scope) const noexcept override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftProposeResult>
  propose(const platform::ports::RaftProposeRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftProgressSnapshot>
  current_progress(const platform::ports::AuthorityScope& scope) const override;
  [[nodiscard]] platform::ports::RaftLogIndex last_applied_index(
      const platform::ports::AuthorityScope& scope) const noexcept override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftLogIndex>
  submit_trust_command(const platform::ports::AuthorityScope& scope,
                       std::span<const Byte> command_bytes) override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftLogIndex>
  submit_joint_config(const platform::ports::AuthorityScope& scope,
                      std::span<const Byte> joint_config_bytes) override;
  [[nodiscard]] platform::ports::Result<format::QuorumCertV21>
  certify_quorum_cert(const platform::ports::AuthorityScope& scope,
                      const format::QuorumCertV21& template_cert) override;

 private:
  mutable std::mutex mu_{};
  platform::ports::w6::AuthorityGroupKind kind_;
  platform::ports::AuthorityScope scope_{};
  std::uint64_t authority_epoch_{1ULL};
  std::uint64_t current_term_{1ULL};
  std::uint64_t commit_index_{1ULL};
  std::uint64_t config_epoch_{1ULL};
  std::uint64_t activation_epoch_{0ULL};
  std::uint64_t committed_features_{format::w6::kFullV22Mask};
  std::vector<VoterSignerConfig> voters_{};
  format::ResolvedVoterConfig voter_cfg_{};
  std::map<std::tuple<Digest256, std::uint64_t, Digest256, Uuid, std::uint64_t>,
           platform::ports::w6::CertifiedRootTxnCommitResult>
      txn_dedup_{};
};

struct NamespaceRangeOwnershipV22 {
  std::string start_key{};  // inclusive
  std::string end_key{};    // exclusive (start_key < end_key)
  Uuid owner_cell_uuid{};
  Digest256 namespace_authority_scope_id{};
  std::uint64_t directory_epoch{0ULL};
  std::uint64_t assigned_at_directory_seq{0ULL};
};

struct PendingCrossCellGcObligationV22 {
  std::string start_key{};
  std::string end_key{};
  std::uint64_t move_directory_epoch{0ULL};
  Uuid source_cell_uuid{};
  std::uint64_t required_source_drain_seq{0ULL};
  Uuid target_cell_uuid{};
  std::uint64_t required_target_ready_seq{0ULL};
};

// Coordinates Federation Directory (opcodes 0x0320..0x0323), Sharded Namespace
// Authorities (strict single-canonical-owner range fencing, zero dual-owner
// ranges!), Per-Cell Placement Authorities, and Ownership-Scoped / Cross-Cell
// Vector-Watermark GC Barriers (V22-GRILL-R2-22).
class MultiCellFederationCoordinatorV22 final {
 public:
  explicit MultiCellFederationCoordinatorV22(
      SmallRaftAuthorityGroupV22& directory_authority);

  [[nodiscard]] std::uint64_t directory_epoch() const noexcept;
  [[nodiscard]] Digest256 committed_federation_roster_root() const noexcept;

  // 0x0320: federation_roster_commit
  [[nodiscard]] platform::ports::Status commit_federation_roster_root(
      const Digest256& new_roster_root);

  // 0x0321: cell_register_or_update
  [[nodiscard]] platform::ports::Status register_cell(
      const FederatedCellDescriptorV22& cell,
      SmallRaftAuthorityGroupV22* cell_authority);

  // 0x0322: namespace_range_assign_owner (strictly rejects overlapping /
  // dual-owner ranges fail-closed!).
  [[nodiscard]] platform::ports::Result<NamespaceRangeOwnershipV22>
  assign_disjoint_namespace_range(const std::string& start_key,
                                  const std::string& end_key,
                                  const Uuid& owner_cell_uuid,
                                  const Digest256& namespace_scope_id);

  // Resolves the sole canonical owner for object_key and fences stale epochs.
  [[nodiscard]] platform::ports::Result<NamespaceRangeOwnershipV22>
  resolve_fenced_range_owner(
      const std::string& object_key,
      std::optional<std::uint64_t> expected_directory_epoch =
          std::nullopt) const;

  // 0x0323: cell_move_commit — atomic directory linearization transferring
  // canonical range ownership from source_cell_uuid to target_cell_uuid and
  // installing a Cross-Cell Vector-Watermark GC Barrier!
  [[nodiscard]] platform::ports::Result<NamespaceRangeOwnershipV22>
  commit_cell_move_ownership_transfer(
      const std::string& start_key, const std::string& end_key,
      const format::w6::ProductTransitionPlanV22& plan,
      const platform::ports::w6::DestinationReadyCertV22& destination_ready,
      std::uint64_t required_source_drain_seq);

  // Ownership-Scoped GC Barrier (V22-GRILL-R2-22):
  //   - Verifies claiming_cell_uuid + claiming_directory_epoch is the single
  //     canonical owner (or rejects if stale/foreign!).
  //   - Verifies local_frozen_seq < local_tombstone_seq <= cell_authority's own
  //     committed_index (NEVER comparing Raft log indices across cells!).
  //   - Rejects single-cell retirement while an unverified cross-cell move
  //     vector obligation remains pending on that range!
  [[nodiscard]] platform::ports::Status verify_ownership_scoped_gc_barrier(
      const std::string& object_key, const Uuid& claiming_cell_uuid,
      const platform::ports::AuthorityScope& supplied_sequence_scope,
      std::uint64_t claiming_directory_epoch, std::uint64_t local_frozen_seq,
      std::uint64_t local_tombstone_seq) const;

  // Verifies and clears a cross-cell CELL_MOVE GC vector barrier by checking
  // source_watermark_seq against source_cell's local authority AND
  // target_watermark_seq against target_cell's local authority independently!
  [[nodiscard]] platform::ports::Status satisfy_cross_cell_gc_vector_barrier(
      const std::string& start_key, const std::string& end_key,
      const platform::ports::w6::CrossCellGcVectorWatermark& watermark);

 private:
  mutable std::mutex mu_{};
  SmallRaftAuthorityGroupV22& directory_authority_;
  std::uint64_t directory_epoch_{1ULL};
  Digest256 roster_root_{};
  std::map<Uuid, FederatedCellDescriptorV22> cells_{};
  std::map<Uuid, SmallRaftAuthorityGroupV22*> cell_authorities_{};
  std::vector<NamespaceRangeOwnershipV22> owned_ranges_{};
  std::map<std::pair<std::string, std::string>, PendingCrossCellGcObligationV22>
      pending_move_gc_barriers_{};
};

}  // namespace harnessfs::raid::federation
