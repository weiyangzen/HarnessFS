#pragma once

#include <harnessfs/upgrade/feature_gate.hpp>
#include <harnessfs/upgrade/package_manifest.hpp>
#include <harnessfs/upgrade/record_store.hpp>

#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/placement_resolver_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <harnessfs/platform/ports/rpc_transport_port.hpp>

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::upgrade {

inline constexpr std::uint16_t kRpcUpgradeDrainQueues = 0x7102U;
inline constexpr std::uint16_t kRpcUpgradeTransferLeader = 0x7103U;
inline constexpr std::uint16_t kRpcUpgradeInstallBundle = 0x7104U;
inline constexpr std::uint16_t kRpcUpgradeRemountNode = 0x7105U;
inline constexpr std::uint16_t kRpcUpgradeSelfTest = 0x7106U;
inline constexpr std::uint16_t kRpcUpgradeWaitClean = 0x7107U;
inline constexpr std::uint16_t kRpcUpgradeRollbackNode = 0x7108U;

enum class WriteContinuityMode : std::uint8_t {
  strict_zero_outage = 1,
  operator_acknowledged_ro_window = 2,
};

struct WriteContinuityPolicy {
  WriteContinuityMode mode{WriteContinuityMode::strict_zero_outage};
  bool allow_hot_tier_rep2_failover{true};
  std::string operator_ro_window_ack_token{};
  friend bool operator==(const WriteContinuityPolicy&, const WriteContinuityPolicy&) = default;
};

struct WriteContinuityReport {
  bool admitted{false};
  bool zero_write_outage{false};
  bool uses_spare_domain{false};
  bool uses_hot_tier_failover{false};
  bool requires_ro_drain_window{false};
  std::string detail{};
  friend bool operator==(const WriteContinuityReport&, const WriteContinuityReport&) = default;
};

[[nodiscard]] std::string make_ro_drain_window_ack_token(
    std::uint64_t topology_epoch, std::string_view canary);
[[nodiscard]] WriteContinuityReport evaluate_write_continuity(
    const ClusterView& view, std::uint8_t spare_storage_domains,
    std::string_view canary, const WriteContinuityPolicy& policy);
[[nodiscard]] std::string compute_upgrade_plan_id(const UpgradePlan& plan);
[[nodiscard]] Result<std::vector<std::string>> compute_leader_last_order(
    const ClusterView& view, std::string_view canary,
    std::optional<std::string_view> leader_identity, bool allow_leader_as_canary = false);

struct ManagedNodeEndpoint {
  std::string identity{};
  std::uint64_t raft_node_id{};
  format::Uuid peer_uuid{};
  format::Uuid device_uuid{};
  platform::crypto::Digest256 failure_domain_digest{};
  Version version{kPreviousMinor};
  std::uint64_t understood_features{};
  bool storage{true};
  bool voter{true};
  bool online{true};
  bool queues_drained{false};
  bool self_test_passed{true};
  bool data_clean{true};
  friend bool operator==(const ManagedNodeEndpoint&, const ManagedNodeEndpoint&) = default;
};

struct StagedUpgradeBundle {
  format::Bytes encoded_manifest{};
  format::Bytes payload_bytes{};
};

struct PltClusterPortDependencies {
  platform::ports::RpcTransportPort* rpc{nullptr};
  platform::ports::RaftLogPort* raft{nullptr};
  const PackageTrustVerifier* package_verifier{nullptr};
  const platform::ports::PlacementResolverPort* placement{nullptr};
  const platform::ports::MetricsAndBudgetPort* metrics_budget{nullptr};
  platform::ports::AuthorityScope authority_scope{};
  format::Uuid client_uuid{};
  std::uint64_t session_epoch{1};
};

class PltClusterPort final : public ClusterPort {
 public:
  explicit PltClusterPort(PltClusterPortDependencies deps);

  void configure_topology(
      std::uint64_t topology_epoch, std::vector<ManagedNodeEndpoint> nodes,
      std::vector<LayoutState> layouts, std::uint64_t committed_features,
      SafetyEvidence runtime_probes, std::uint8_t spare_storage_domains = 0);

  [[nodiscard]] Result<SignedPackageManifest> stage_signed_bundle(StagedUpgradeBundle bundle);
  void clear_staged_bundle() noexcept;

  void set_write_continuity_policy(WriteContinuityPolicy policy);
  [[nodiscard]] const WriteContinuityPolicy& write_continuity_policy() const noexcept {
    return continuity_policy_;
  }

  void set_active_leader(std::string leader_identity);
  [[nodiscard]] std::optional<std::string> active_leader() const;
  [[nodiscard]] std::size_t leader_stepdowns_performed() const noexcept;
  [[nodiscard]] std::vector<VoterCapabilityAdvertisement> capability_advertisements() const;
  [[nodiscard]] Result<WriteContinuityReport> check_preflight_gates(
      Version target, std::string_view canary) const;

  [[nodiscard]] Result<ClusterView> inspect() override;
  [[nodiscard]] bool drain(std::string_view identity) override;
  [[nodiscard]] bool install(
      std::string_view identity, Version target, std::string_view package_identity) override;
  [[nodiscard]] bool remount(std::string_view identity) override;
  [[nodiscard]] bool self_test(std::string_view identity) override;
  [[nodiscard]] bool wait_clean(std::string_view identity) override;
  [[nodiscard]] bool rollback(std::string_view identity, Version source) override;
  [[nodiscard]] bool commit_format_features(std::uint64_t features) override;

  [[nodiscard]] bool set_node_online(std::string_view identity, bool online);
  void update_runtime_probes(SafetyEvidence probes);

 private:
  [[nodiscard]] ManagedNodeEndpoint* find_node_locked(std::string_view identity) noexcept;
  [[nodiscard]] const ManagedNodeEndpoint* find_node_locked(std::string_view identity) const noexcept;
  [[nodiscard]] bool send_control_rpc_locked(
      const ManagedNodeEndpoint& target_node, std::uint16_t msg_type,
      std::span<const format::Byte> payload);
  [[nodiscard]] bool step_down_leader_if_needed_locked(
      const ManagedNodeEndpoint& draining_node, std::optional<Version> preferred_version);

  mutable std::mutex mutex_{};
  PltClusterPortDependencies deps_{};
  std::uint64_t topology_epoch_{0};
  std::vector<ManagedNodeEndpoint> nodes_{};
  std::vector<LayoutState> layouts_{};
  std::uint64_t committed_features_{0};
  SafetyEvidence runtime_probes_{};
  std::uint8_t spare_storage_domains_{0};
  WriteContinuityPolicy continuity_policy_{};
  std::optional<StagedUpgradeBundle> staged_bundle_{};
  std::optional<SignedPackageManifest> verified_manifest_{};
  std::string leader_identity_{};
  std::uint64_t next_rpc_seq_{1};
  std::size_t leader_stepdowns_{0};
};

class RollingUpgradeCoordinator final {
 public:
  RollingUpgradeCoordinator(
      RaftUpgradeRecordStore& store, PltClusterPort& cluster_port,
      platform::ports::RaftLogPort& raft_port, platform::ports::AuthorityScope scope,
      format::Uuid client_uuid, std::uint64_t session_epoch = 1);

  [[nodiscard]] Result<UpgradePlan> plan_rolling_upgrade(
      Version target, std::string package_identity, std::string canary,
      bool allow_leader_as_canary = false);
  [[nodiscard]] Result<UpgradeRecord> start(const UpgradePlan& plan, std::string_view confirmation);
  [[nodiscard]] Result<UpgradeRecord> advance(FaultHook fault_hook = {});
  [[nodiscard]] Result<UpgradeRecord> begin_rollback();
  [[nodiscard]] Result<std::optional<UpgradeRecord>> current();
  [[nodiscard]] Result<std::size_t> archive_completed_upgrade();

  [[nodiscard]] const FeatureActivationState& feature_state() const noexcept {
    return barrier_.state();
  }
  [[nodiscard]] Result<FeatureActivationState> prepare_feature_activation(
      std::uint64_t delta_bits, std::uint32_t queued_v20_erases = 0,
      std::vector<std::string> offline_nonvoter_targets = {});
  [[nodiscard]] Result<FeatureActivationState> drain_pending_v20_erases(
      std::uint32_t remaining_erases);
  [[nodiscard]] Result<FeatureActivationState> abort_uncommitted_features();
  [[nodiscard]] Result<UpgradeRecord> commit_monotonic_features(
      std::uint64_t delta_bits, std::string_view confirmation, FaultHook fault_hook = {});

 private:
  RaftUpgradeRecordStore* store_;
  PltClusterPort* cluster_;
  platform::ports::RaftLogPort* raft_;
  platform::ports::AuthorityScope scope_{};
  format::Uuid client_uuid_{};
  std::uint64_t session_epoch_{1};
  std::uint64_t next_feature_seq_{1};
  Coordinator coordinator_;
  FeatureActivationBarrier barrier_;
};

}  // namespace harnessfs::upgrade
