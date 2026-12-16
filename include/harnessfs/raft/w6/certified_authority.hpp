#pragma once

#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>
#include <harnessfs/platform/ports/w6/product_layout_store_port.hpp>
#include <harnessfs/raft/core/raft_group.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace harnessfs::raft::w6 {

using Wave6CertifiedAuthorityPort = platform::ports::w6::CertifiedAuthorityPort;

inline constexpr std::uint16_t kMaxSmallGroupVotersHardCap = 7U;
inline constexpr std::uint16_t kRpcW6CertifyQcRequest = 0x1011U;
inline constexpr std::uint16_t kRpcW6CertifyQcResponse = 0x1012U;

[[nodiscard]] std::uint64_t suspend_aware_boottime_ns() noexcept;

[[nodiscard]] platform::ports::Status validate_small_group_voters(
    platform::ports::w6::AuthorityGroupKind group_kind, const membership::VoterSet& voters,
    std::span<const format::QuorumVoterKey> voter_keys);

[[nodiscard]] platform::ports::Result<membership::VoterSet> build_small_group_voter_set(
    platform::ports::w6::AuthorityGroupKind group_kind, std::vector<membership::Voter> voters,
    std::span<const format::QuorumVoterKey> voter_keys);

struct NamespaceRangeOwnershipV22 {
  format::Uuid repository_id{};
  platform::ports::CellUuid owner_cell_uuid{};
  platform::ports::AuthorityScopeId owner_scope_id{};
  std::uint64_t owner_authority_epoch{}, directory_epoch{};
  friend bool operator==(const NamespaceRangeOwnershipV22&, const NamespaceRangeOwnershipV22&) = default;
};

[[nodiscard]] format::Result<format::Bytes> encode_namespace_range_ownership_v22(const NamespaceRangeOwnershipV22& rec);
[[nodiscard]] format::Result<NamespaceRangeOwnershipV22> decode_namespace_range_ownership_v22(
    std::span<const format::Byte> input);

enum class HfptCasOutcome : std::uint8_t { committed_new = 1, idempotent_already_committed = 2 };

struct HfptTransitionCasResult {
  HfptCasOutcome outcome{HfptCasOutcome::committed_new};
  platform::ports::RaftLogIndex committed_index{};
  platform::ports::RaftTerm term{};
  format::Digest256 plan_digest{};
  format::w6::HfptPhase committed_phase{format::w6::HfptPhase::planned};
  friend bool operator==(const HfptTransitionCasResult&, const HfptTransitionCasResult&) = default;
};

struct RefStateViewV22 {
  format::Digest256 commit_id{};
  std::uint64_t ref_generation{};
  format::Digest256 policy_root{};
  friend bool operator==(const RefStateViewV22&, const RefStateViewV22&) = default;
};

struct SmallGroupAuthorityConfig {
  platform::ports::w6::AuthorityGroupKind group_kind{platform::ports::w6::AuthorityGroupKind::sharded_namespace};
  platform::ports::AuthorityScope scope{};
  core::NodeId self_id{};
  platform::ports::Uuid self_peer_uuid{};
  std::vector<core::PeerEndpoint> peers{};
  std::optional<membership::VoterSet> initial_voters{};
  std::vector<membership::Voter> raw_initial_voters{};
  std::filesystem::path state_dir{};
  platform::crypto::Ed25519KeyPair signing_key{};
  std::uint64_t key_epoch{1};
  std::vector<format::QuorumVoterKey> voter_keys{};
  std::uint64_t supported_features{format::w6::kFullV22Mask};
  std::uint64_t initial_committed_features{format::w6::kFullV22Mask};
  std::uint64_t initial_activation_epoch{0}, initial_directory_epoch{1};
  std::uint64_t election_timeout_ns{core::kElectionTimeoutMinNs}, lease_duration_ns{300'000'000ULL};
  std::uint64_t max_snapshot_bytes_per_sec{4ULL * 1024ULL * 1024ULL};
  std::size_t snapshot_chunk_bytes{65536U};
  core::ClockFn clock{suspend_aware_boottime_ns};
  platform::ports::RpcTransportPort* transport{nullptr};
  platform::ports::w6::Wave6MetadataStateMachinePort* w6_state_machine{nullptr};
  platform::ports::MetadataStateMachinePort* base_state_machine{nullptr};
  std::shared_ptr<checkpoint::StateMachineSnapshotBackend> snapshot_backend{};
};

class SmallGroupCertifiedAuthority final : public platform::ports::w6::CertifiedAuthorityPort {
 public:
  [[nodiscard]] static platform::ports::Result<std::unique_ptr<SmallGroupCertifiedAuthority>> open(
      SmallGroupAuthorityConfig config);
  ~SmallGroupCertifiedAuthority() override;
  SmallGroupCertifiedAuthority(const SmallGroupCertifiedAuthority&) = delete;
  SmallGroupCertifiedAuthority& operator=(const SmallGroupCertifiedAuthority&) = delete;

  [[nodiscard]] platform::ports::w6::AuthorityGroupKind authority_group_kind() const noexcept override;
  [[nodiscard]] std::uint16_t configured_voter_count(
      const platform::ports::AuthorityScope& scope) const noexcept override;
  [[nodiscard]] platform::ports::Status verify_read_barrier(
      const platform::ports::AuthorityScope& scope, std::uint64_t now_boottime_ns) const override;
  [[nodiscard]] platform::ports::Status verify_quorum_proof(
      const platform::ports::QuorumProof& proof, std::uint64_t now_boottime_ns) const override;
  [[nodiscard]] bool is_leader(const platform::ports::AuthorityScope& scope) const noexcept override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftProposeResult> propose(
      const platform::ports::RaftProposeRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftProgressSnapshot> current_progress(
      const platform::ports::AuthorityScope& scope) const override;
  [[nodiscard]] platform::ports::RaftLogIndex last_applied_index(
      const platform::ports::AuthorityScope& scope) const noexcept override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftLogIndex> submit_trust_command(
      const platform::ports::AuthorityScope& scope, std::span<const platform::ports::Byte> command_bytes) override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftLogIndex> submit_joint_config(
      const platform::ports::AuthorityScope& scope, std::span<const platform::ports::Byte> joint_config_bytes) override;
  [[nodiscard]] platform::ports::Result<format::QuorumCertV21> certify_quorum_cert(
      const platform::ports::AuthorityScope& scope, const format::QuorumCertV21& template_cert) override;
  [[nodiscard]] platform::ports::Result<platform::ports::w6::CertifiedRootTxnCommitResult> propose_certified_root_txn(
      const platform::ports::AuthorityScope& scope, const format::w6::CertifiedRootTxnEntryV22& entry) override;
  [[nodiscard]] platform::ports::Result<std::uint64_t> propose_feature_activation_cas(
      const platform::ports::AuthorityScope& scope, const format::w6::Wave6FeatureActivationCasV22& cas) override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftProposeResult> propose_cell_move_commit(
      const platform::ports::AuthorityScope& directory_scope, const format::w6::ProductTransitionPlanV22& plan,
      const platform::ports::w6::DestinationReadyCertV22& destination_ready) override;
  [[nodiscard]] platform::ports::Result<format::QuorumCertV21> certify_purpose_barrier(
      const platform::ports::AuthorityScope& scope, format::QuorumPurposeTag purpose_tag,
      const format::Digest256& target_digest) override;
  [[nodiscard]] platform::ports::Status verify_cross_cell_gc_barrier(
      const platform::ports::w6::CrossCellGcVectorWatermark& watermark, std::uint64_t now_boottime_ns) const override;

  [[nodiscard]] platform::ports::Result<HfptTransitionCasResult> propose_hfpt_transition_cas(
      const platform::ports::AuthorityScope& scope,
      const std::optional<format::Digest256>& expected_previous_plan_digest,
      const format::w6::ProductTransitionPlanV22& next_plan,
      const std::optional<format::QuorumCertV21>& cutover_cert = std::nullopt);
  [[nodiscard]] platform::ports::Result<format::w6::ProductTransitionPlanV22> query_committed_transition_plan(
      const platform::ports::AuthorityScope& scope, const format::Uuid& plan_uuid, std::uint64_t now_boottime_ns);
  [[nodiscard]] platform::ports::Result<platform::ports::RaftProposeResult> propose_namespace_range_owner(
      const platform::ports::AuthorityScope& directory_scope, const NamespaceRangeOwnershipV22& assignment);
  [[nodiscard]] platform::ports::Result<NamespaceRangeOwnershipV22> query_namespace_range_owner(
      const platform::ports::AuthorityScope& directory_scope, const format::Uuid& repository_id,
      std::uint64_t now_boottime_ns);
  [[nodiscard]] platform::ports::Status bind_owned_repository_range(
      const platform::ports::AuthorityScope& scope, const format::Uuid& repository_id, std::uint64_t directory_epoch);
  [[nodiscard]] platform::ports::Status fence_transferred_repository_range(
      const platform::ports::AuthorityScope& scope, const format::Uuid& repository_id,
      std::uint64_t new_directory_epoch);
  [[nodiscard]] platform::ports::Result<std::uint64_t> advance_authority_epoch(
      const platform::ports::AuthorityScope& current_scope, std::uint64_t next_authority_epoch);
  [[nodiscard]] platform::ports::Status register_remote_cell_voter_config(
      const platform::ports::CellUuid& cell_uuid, format::ResolvedVoterConfig old_cfg,
      std::optional<format::ResolvedVoterConfig> new_cfg = std::nullopt);
  [[nodiscard]] platform::ports::Status record_cross_cell_drain_watermark(
      const platform::ports::CellUuid& cell_uuid, std::uint64_t drained_seq);
  [[nodiscard]] platform::ports::Status linearizable_read_barrier(
      const platform::ports::AuthorityScope& scope, std::uint64_t now_boottime_ns);

  [[nodiscard]] core::Result<core::Bytes> handle_incoming_wire_frame(
      std::span<const std::uint8_t> frame, std::uint64_t now_ns);
  void tick(std::uint64_t now_ns);
  void start_election_or_prevote(std::uint64_t now_ns);
  void invalidate_lease(std::uint64_t now_ns) noexcept;
  [[nodiscard]] platform::ports::Status trigger_read_index(std::uint64_t now_ns);
  [[nodiscard]] platform::ports::QuorumProof current_quorum_proof() const noexcept;

  [[nodiscard]] platform::ports::AuthorityScope active_scope() const noexcept;
  [[nodiscard]] std::uint64_t committed_features() const noexcept;
  [[nodiscard]] std::uint64_t activation_epoch() const noexcept;
  [[nodiscard]] std::uint64_t directory_epoch() const noexcept;
  [[nodiscard]] std::optional<RefStateViewV22> lookup_replicated_ref(
      const format::Uuid& repository_id, std::string_view ref_name) const;
  [[nodiscard]] std::optional<format::Bytes> lookup_replicated_kv(
      std::uint8_t cf_id, std::span<const format::Byte> key) const;
  [[nodiscard]] std::uint64_t applied_bundle_count() const noexcept;
  [[nodiscard]] format::ResolvedVoterConfig current_resolved_voter_config() const;
  [[nodiscard]] core::RaftGroup& underlying_raft_group() noexcept;
  [[nodiscard]] const core::RaftGroup& underlying_raft_group() const noexcept;

 private:
  struct Impl;
  explicit SmallGroupCertifiedAuthority(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] inline platform::ports::Result<std::unique_ptr<Wave6CertifiedAuthorityPort>>
open_certified_authority(SmallGroupAuthorityConfig config) {
  auto opened = SmallGroupCertifiedAuthority::open(std::move(config));
  if (!opened) return platform::ports::Result<std::unique_ptr<Wave6CertifiedAuthorityPort>>::failure(opened.error());
  return platform::ports::Result<std::unique_ptr<Wave6CertifiedAuthorityPort>>::success(
      std::unique_ptr<Wave6CertifiedAuthorityPort>(std::move(opened).value()));
}

}  // namespace harnessfs::raft::w6
