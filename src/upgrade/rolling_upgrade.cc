#include <harnessfs/upgrade/rolling_upgrade.hpp>

#include <algorithm>

namespace harnessfs::upgrade {
namespace {

class SyncRpcSink final : public platform::ports::RpcCompletionSink {
 public:
  void on_rpc_completion(platform::ports::RpcCompletion completion) noexcept override {
    completed = true;
    result = std::move(completion);
  }
  bool completed{false};
  platform::ports::RpcCompletion result{};
};

const NodeState* find_view_node(const ClusterView& view, std::string_view identity) noexcept {
  const auto it = std::find_if(
      view.nodes.begin(), view.nodes.end(), [&](const NodeState& n) { return n.identity == identity; });
  return it == view.nodes.end() ? nullptr : &*it;
}

}  // namespace

std::string make_ro_drain_window_ack_token(std::uint64_t topology_epoch, std::string_view canary) {
  return "ACK-RO-DRAIN:" + std::to_string(topology_epoch) + ":" + std::string(canary);
}

WriteContinuityReport evaluate_write_continuity(
    const ClusterView& view, std::uint8_t spare_storage_domains,
    std::string_view canary, const WriteContinuityPolicy& policy) {
  WriteContinuityReport report;
  if (view.nodes.empty() || view.layouts.empty()) {
    report.detail = "cluster view lacks participants or committed layouts";
    return report;
  }

  bool every_node_has_spare_cold_width = true;
  bool every_node_has_hot_rep2_domains = true;
  for (const auto& node : view.nodes) {
    const auto avail = assess_availability(view, node.identity);
    if (!avail.metadata_quorum || !avail.every_layout_readable) {
      report.detail = "draining " + node.identity + " breaks metadata quorum or reads";
      return report;
    }
    if (!node.storage) continue;
    if (avail.reachable_storage < 2U) every_node_has_hot_rep2_domains = false;

    for (const auto& layout : view.layouts) {
      const std::size_t width =
          static_cast<std::size_t>(layout.data_shards) + static_cast<std::size_t>(layout.parity_shards);
      const auto surviving = static_cast<std::size_t>(std::count_if(
          layout.shard_nodes.begin(), layout.shard_nodes.end(), [&](const std::string& s) {
            const auto* sn = find_view_node(view, s);
            return sn != nullptr && sn->online && sn->identity != node.identity;
          }));
      if (surviving + spare_storage_domains < width) every_node_has_spare_cold_width = false;
    }
  }

  if (every_node_has_spare_cold_width) {
    return {true, true, spare_storage_domains > 0, false, false,
            "spare-domain placement preserves full-width writes"};
  }
  if (policy.allow_hot_tier_rep2_failover && every_node_has_hot_rep2_domains) {
    return {true, true, false, true, false,
            "surviving storage domains sustain continuous REP2 hot-tier writes"};
  }
  const auto expected_ack = make_ro_drain_window_ack_token(view.topology_epoch, canary);
  if (policy.mode == WriteContinuityMode::operator_acknowledged_ro_window &&
      policy.operator_ro_window_ack_token == expected_ack) {
    return {true, false, false, false, true,
            "zero-spare layout admitted under operator-acknowledged RO drain window"};
  }
  return {false, false, false, false, true,
          "zero-spare layout loses write availability without spare domain or RO window ack"};
}

Result<std::vector<std::string>> compute_leader_last_order(
    const ClusterView& view, std::string_view canary,
    std::optional<std::string_view> leader_identity, bool allow_leader_as_canary) {
  if (find_view_node(view, canary) == nullptr) {
    return Result<std::vector<std::string>>::failure(Errc::invalid_argument, "unknown canary");
  }
  if (leader_identity.has_value() && !leader_identity->empty()) {
    if (find_view_node(view, *leader_identity) == nullptr) {
      return Result<std::vector<std::string>>::failure(Errc::invalid_topology, "unknown leader");
    }
    if (*leader_identity == canary && !allow_leader_as_canary) {
      return Result<std::vector<std::string>>::failure(
          Errc::preflight_rejected, "active Raft leader cannot serve as canary without pre-stepdown");
    }
  }

  std::vector<std::string> order{std::string(canary)};
  std::vector<std::string> middle;
  bool defer_leader = false;
  for (const auto& node : view.nodes) {
    if (node.identity == canary) continue;
    if (leader_identity.has_value() && node.identity == *leader_identity) {
      defer_leader = true;
      continue;
    }
    middle.push_back(node.identity);
  }
  std::sort(middle.begin(), middle.end());
  order.insert(order.end(), middle.begin(), middle.end());
  if (defer_leader) order.emplace_back(*leader_identity);
  return Result<std::vector<std::string>>::success(std::move(order));
}

PltClusterPort::PltClusterPort(PltClusterPortDependencies deps) : deps_(std::move(deps)) {}

void PltClusterPort::configure_topology(
    std::uint64_t topology_epoch, std::vector<ManagedNodeEndpoint> nodes,
    std::vector<LayoutState> layouts, std::uint64_t committed_features,
    SafetyEvidence runtime_probes, std::uint8_t spare_storage_domains) {
  std::lock_guard<std::mutex> lock(mutex_);
  topology_epoch_ = topology_epoch;
  nodes_ = std::move(nodes);
  layouts_ = std::move(layouts);
  committed_features_ = committed_features;
  runtime_probes_ = runtime_probes;
  runtime_probes_.signed_package = verified_manifest_.has_value();
  spare_storage_domains_ = spare_storage_domains;
  if (leader_identity_.empty()) {
    for (const auto& n : nodes_) {
      if (n.voter) {
        leader_identity_ = n.identity;
        break;
      }
    }
  }
}

Result<SignedPackageManifest> PltClusterPort::stage_signed_bundle(StagedUpgradeBundle bundle) {
  std::lock_guard<std::mutex> lock(mutex_);
  verified_manifest_.reset();
  staged_bundle_.reset();
  runtime_probes_.signed_package = false;
  if (deps_.package_verifier == nullptr) {
    return Result<SignedPackageManifest>::failure(Errc::preflight_rejected, "no package verifier");
  }
  std::optional<Version> expected_src;
  if (!nodes_.empty()) {
    const Version first = nodes_.front().version;
    if (std::all_of(nodes_.begin(), nodes_.end(),
                    [&](const ManagedNodeEndpoint& n) { return n.version == first; })) {
      expected_src = first;
    }
  }
  auto verified = deps_.package_verifier->verify_bundle(
      bundle.encoded_manifest, bundle.payload_bytes, expected_src, std::nullopt);
  if (!verified) return verified;
  if ((committed_features_ & ~understood_format_features(verified.value().target_version)) != 0) {
    return Result<SignedPackageManifest>::failure(
        Errc::rollback_blocked, "target software cannot read committed format features");
  }
  staged_bundle_ = std::move(bundle);
  verified_manifest_ = verified.value();
  runtime_probes_.signed_package = true;
  return verified;
}

void PltClusterPort::clear_staged_bundle() noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  staged_bundle_.reset();
  verified_manifest_.reset();
  runtime_probes_.signed_package = false;
}
void PltClusterPort::set_write_continuity_policy(WriteContinuityPolicy policy) {
  std::lock_guard<std::mutex> lock(mutex_);
  continuity_policy_ = std::move(policy);
}
void PltClusterPort::set_active_leader(std::string leader_identity) {
  std::lock_guard<std::mutex> lock(mutex_);
  leader_identity_ = std::move(leader_identity);
}
std::optional<std::string> PltClusterPort::active_leader() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return leader_identity_.empty() ? std::nullopt : std::optional<std::string>(leader_identity_);
}
std::size_t PltClusterPort::leader_stepdowns_performed() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return leader_stepdowns_;
}
std::vector<VoterCapabilityAdvertisement> PltClusterPort::capability_advertisements() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<VoterCapabilityAdvertisement> out;
  out.reserve(nodes_.size());
  for (const auto& n : nodes_) {
    out.push_back({n.identity, n.raft_node_id, n.version, n.understood_features, n.voter, n.storage, n.online});
  }
  return out;
}
ManagedNodeEndpoint* PltClusterPort::find_node_locked(std::string_view identity) noexcept {
  const auto it = std::find_if(nodes_.begin(), nodes_.end(), [&](const ManagedNodeEndpoint& n) { return n.identity == identity; });
  return it == nodes_.end() ? nullptr : &*it;
}
const ManagedNodeEndpoint* PltClusterPort::find_node_locked(std::string_view identity) const noexcept {
  const auto it = std::find_if(nodes_.begin(), nodes_.end(), [&](const ManagedNodeEndpoint& n) { return n.identity == identity; });
  return it == nodes_.end() ? nullptr : &*it;
}

Result<WriteContinuityReport> PltClusterPort::check_preflight_gates(
    Version target, std::string_view canary) const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!verified_manifest_.has_value() || !staged_bundle_.has_value() || deps_.package_verifier == nullptr) {
    return Result<WriteContinuityReport>::failure(
        Errc::preflight_rejected, "upgrade requires a verified Ed25519 package bundle");
  }
  const auto recheck = deps_.package_verifier->verify_bundle(
      staged_bundle_->encoded_manifest, staged_bundle_->payload_bytes, std::nullopt, target);
  if (!recheck) {
    return Result<WriteContinuityReport>::failure(recheck.error().code, recheck.error().detail);
  }
  if ((committed_features_ & ~understood_format_features(target)) != 0) {
    return Result<WriteContinuityReport>::failure(
        Errc::rollback_blocked, "downgrade blocked by committed format features");
  }

  for (const auto& n : nodes_) {
    if (!n.online) {
      return Result<WriteContinuityReport>::failure(Errc::preflight_rejected, "node offline: " + n.identity);
    }
    if (deps_.rpc != nullptr) {
      const auto stats = deps_.rpc->peer_stats(n.peer_uuid);
      if (!stats || !stats.value().connected || !stats.value().mtls_verified) {
        return Result<WriteContinuityReport>::failure(
            Errc::preflight_rejected, "peer lacks verified mTLS 1.3 transport: " + n.identity);
      }
    }
    if (n.storage && deps_.metrics_budget != nullptr) {
      const auto q = deps_.metrics_budget->quota().device_status(n.device_uuid);
      if (!q || q.value().critical_watermark_reached) {
        return Result<WriteContinuityReport>::failure(
            Errc::preflight_rejected, "device critical watermark reached on " + n.identity);
      }
      const auto& qs = q.value();
      const std::uint64_t used = qs.committed_bytes + qs.held_bytes + qs.repair_reserved_bytes;
      const std::uint64_t free_b = qs.total_bytes > used ? (qs.total_bytes - used) : 0ULL;
      if (free_b < verified_manifest_->min_free_disk_bytes) {
        return Result<WriteContinuityReport>::failure(
            Errc::preflight_rejected, "insufficient free disk headroom on " + n.identity);
      }
    }
  }

  if (deps_.placement != nullptr) {
    for (const auto& layout : layouts_) {
      platform::ports::FailureDomainCheckRequest req{.targets = {}, .required_fault_tolerance = layout.parity_shards};
      std::uint8_t shard_idx = 0;
      for (const auto& sid : layout.shard_nodes) {
        const auto* sn = find_node_locked(sid);
        if (sn == nullptr) {
          return Result<WriteContinuityReport>::failure(Errc::invalid_topology, "unknown layout shard node");
        }
        req.targets.push_back({shard_idx++, sn->identity, sn->identity + "-dev", sn->failure_domain_digest});
      }
      if (!deps_.placement->verify_domain_isolation(req)) {
        return Result<WriteContinuityReport>::failure(
            Errc::invalid_topology, "layout violates failure-domain isolation: " + layout.name);
      }
    }
  }

  ClusterView view{topology_epoch_, {}, layouts_, committed_features_, runtime_probes_};
  view.evidence.signed_package = true;
  for (const auto& n : nodes_) {
    view.nodes.push_back({n.identity, n.version, n.storage, n.voter, n.online, n.queues_drained,
                          n.self_test_passed, n.data_clean, n.understood_features});
  }
  auto continuity = evaluate_write_continuity(view, spare_storage_domains_, canary, continuity_policy_);
  if (!continuity.admitted) {
    return Result<WriteContinuityReport>::failure(Errc::preflight_rejected, continuity.detail);
  }
  return Result<WriteContinuityReport>::success(std::move(continuity));
}

Result<ClusterView> PltClusterPort::inspect() {
  std::lock_guard<std::mutex> lock(mutex_);
  const bool pkg_ok = verified_manifest_.has_value() && staged_bundle_.has_value() &&
                      deps_.package_verifier != nullptr &&
                      static_cast<bool>(deps_.package_verifier->verify_bundle(
                          staged_bundle_->encoded_manifest, staged_bundle_->payload_bytes));
  ClusterView view{topology_epoch_, {}, layouts_, committed_features_, runtime_probes_};
  view.evidence.signed_package = pkg_ok;
  view.nodes.reserve(nodes_.size());
  for (const auto& n : nodes_) {
    bool peer_ok = n.online;
    if (peer_ok && deps_.rpc != nullptr) {
      const auto st = deps_.rpc->peer_stats(n.peer_uuid);
      peer_ok = st && st.value().connected && st.value().mtls_verified;
    }
    view.nodes.push_back({n.identity, n.version, n.storage, n.voter, peer_ok, n.queues_drained,
                          n.self_test_passed, n.data_clean, n.understood_features});
  }
  return Result<ClusterView>::success(std::move(view));
}

bool PltClusterPort::send_control_rpc_locked(
    const ManagedNodeEndpoint& target_node, std::uint16_t msg_type,
    std::span<const format::Byte> payload) {
  if (deps_.rpc == nullptr) return true;
  SyncRpcSink sink;
  platform::ports::RpcRequestView req{
      .identity = {target_node.peer_uuid, deps_.client_uuid, next_rpc_seq_++},
      .lane = platform::ports::RpcLane::control,
      .message_type = msg_type,
      .required_features = 0ULL,
      .deadline_ns = 5'000'000'000ULL,
      .payload = payload,
  };
  if (!deps_.rpc->submit(req, &sink)) return false;
  if (!sink.completed && !deps_.rpc->pump(1'000'000ULL, 16)) return false;
  return sink.completed && sink.result.status == platform::ports::PortErrc::none;
}

bool PltClusterPort::step_down_leader_if_needed_locked(
    const ManagedNodeEndpoint& draining_node, std::optional<Version> preferred_version) {
  if (leader_identity_ != draining_node.identity) return true;
  const ManagedNodeEndpoint* successor = nullptr;
  for (const auto& cand : nodes_) {
    if (cand.identity == draining_node.identity || !cand.voter || !cand.online ||
        cand.queues_drained || !cand.self_test_passed || !cand.data_clean) {
      continue;
    }
    if (preferred_version.has_value() && cand.version == *preferred_version) {
      successor = &cand;
      break;
    }
    if (successor == nullptr || version_less(successor->version, cand.version)) successor = &cand;
  }
  if (successor == nullptr) return false;

  format::Writer w;
  w.u64(draining_node.raft_node_id);
  w.u64(successor->raft_node_id);
  if (!send_control_rpc_locked(draining_node, kRpcUpgradeTransferLeader, w.bytes())) return false;
  if (deps_.raft != nullptr &&
      !deps_.raft->verify_read_barrier(deps_.authority_scope, 1'000'000ULL)) {
    return false;
  }
  leader_identity_ = successor->identity;
  ++leader_stepdowns_;
  return true;
}

bool PltClusterPort::drain(std::string_view identity) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto* node = find_node_locked(identity);
  if (node == nullptr || !node->online) return false;
  if (node->queues_drained) return true;
  std::optional<Version> pref =
      verified_manifest_.has_value() ? std::optional<Version>(verified_manifest_->target_version) : std::nullopt;
  if (!step_down_leader_if_needed_locked(*node, pref)) return false;
  if (!send_control_rpc_locked(
          *node, kRpcUpgradeDrainQueues,
          {reinterpret_cast<const format::Byte*>(node->identity.data()), node->identity.size()})) {
    return false;
  }
  node->queues_drained = true;
  node->data_clean = false;
  return true;
}

bool PltClusterPort::install(
    std::string_view identity, Version target, std::string_view package_identity) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto* node = find_node_locked(identity);
  if (node == nullptr || !verified_manifest_.has_value() || !staged_bundle_.has_value() ||
      deps_.package_verifier == nullptr ||
      verified_manifest_->package_identity != package_identity ||
      verified_manifest_->target_version != target) {
    return false;
  }
  if (!deps_.package_verifier->verify_bundle(
          staged_bundle_->encoded_manifest, staged_bundle_->payload_bytes, std::nullopt, target)) {
    return false;
  }
  if (node->online &&
      !send_control_rpc_locked(*node, kRpcUpgradeInstallBundle, staged_bundle_->encoded_manifest)) {
    return false;
  }
  node->version = target;
  node->understood_features = verified_manifest_->advertised_format_features;
  node->online = false;
  node->self_test_passed = false;
  node->data_clean = false;
  return true;
}

bool PltClusterPort::remount(std::string_view identity) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto* node = find_node_locked(identity);
  if (node == nullptr) return false;
  node->online = true;
  if (!send_control_rpc_locked(
          *node, kRpcUpgradeRemountNode,
          {reinterpret_cast<const format::Byte*>(node->identity.data()), node->identity.size()})) {
    node->online = false;
    return false;
  }
  return true;
}

bool PltClusterPort::self_test(std::string_view identity) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto* node = find_node_locked(identity);
  if (node == nullptr || !node->online) return false;
  if (deps_.rpc != nullptr) {
    const auto st = deps_.rpc->peer_stats(node->peer_uuid);
    if (!st || !st.value().connected || !st.value().mtls_verified) return false;
  }
  if (!send_control_rpc_locked(
          *node, kRpcUpgradeSelfTest,
          {reinterpret_cast<const format::Byte*>(node->identity.data()), node->identity.size()})) {
    return false;
  }
  node->self_test_passed = true;
  return true;
}

bool PltClusterPort::wait_clean(std::string_view identity) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto* node = find_node_locked(identity);
  if (node == nullptr || !node->online || !node->self_test_passed) return false;
  if (!send_control_rpc_locked(
          *node, kRpcUpgradeWaitClean,
          {reinterpret_cast<const format::Byte*>(node->identity.data()), node->identity.size()})) {
    return false;
  }
  node->queues_drained = false;
  node->data_clean = true;
  return true;
}

bool PltClusterPort::rollback(std::string_view identity, Version source) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto* node = find_node_locked(identity);
  if (node == nullptr || (committed_features_ & ~understood_format_features(source)) != 0) {
    return false;
  }
  if (!step_down_leader_if_needed_locked(*node, source)) return false;
  node->online = true;
  if (!send_control_rpc_locked(
          *node, kRpcUpgradeRollbackNode,
          {reinterpret_cast<const format::Byte*>(node->identity.data()), node->identity.size()})) {
    return false;
  }
  node->version = source;
  node->understood_features = understood_format_features(source);
  node->queues_drained = false;
  node->self_test_passed = true;
  node->data_clean = true;
  return true;
}

bool PltClusterPort::commit_format_features(std::uint64_t features) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (features == 0 || (features & kRetiredV21FeatureBits) != 0) return false;
  const std::uint64_t desired = committed_features_ | features;
  if (!format::feature_implications_satisfied(desired)) return false;
  for (const auto& n : nodes_) {
    if (!n.online || (n.understood_features & desired) != desired) return false;
  }
  committed_features_ = desired;
  return true;
}

bool PltClusterPort::set_node_online(std::string_view identity, bool online) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto* node = find_node_locked(identity);
  if (node == nullptr) return false;
  node->online = online;
  return true;
}

void PltClusterPort::update_runtime_probes(SafetyEvidence probes) {
  std::lock_guard<std::mutex> lock(mutex_);
  probes.signed_package = verified_manifest_.has_value();
  runtime_probes_ = probes;
}

RollingUpgradeCoordinator::RollingUpgradeCoordinator(
    RaftUpgradeRecordStore& store, PltClusterPort& cluster_port,
    platform::ports::RaftLogPort& raft_port, platform::ports::AuthorityScope scope,
    format::Uuid client_uuid, std::uint64_t session_epoch)
    : store_(&store),
      cluster_(&cluster_port),
      raft_(&raft_port),
      scope_(std::move(scope)),
      client_uuid_(client_uuid),
      session_epoch_(session_epoch == 0 ? 1ULL : session_epoch),
      coordinator_(store, cluster_port),
      barrier_(store.feature_state()) {
  if (store_->revision() == 0 && barrier_.state().committed_mask == 0) {
    const auto inspected = cluster_->inspect();
    if (inspected && inspected.value().active_format_features != 0 &&
        (inspected.value().active_format_features & kRetiredV21FeatureBits) == 0 &&
        format::feature_implications_satisfied(inspected.value().active_format_features)) {
      FeatureActivationState seeded = barrier_.state();
      seeded.committed_mask = inspected.value().active_format_features;
      seeded.target_mask = seeded.committed_mask;
      barrier_.restore_state(std::move(seeded));
    }
  }
}

Result<UpgradePlan> RollingUpgradeCoordinator::plan_rolling_upgrade(
    Version target, std::string package_identity, std::string canary, bool allow_leader_as_canary) {
  if (!barrier_.can_downgrade_to(target)) {
    return Result<UpgradePlan>::failure(
        Errc::rollback_blocked, "monotonic committed format features forbid target version");
  }
  const auto gates = cluster_->check_preflight_gates(target, canary);
  if (!gates) return Result<UpgradePlan>::failure(gates.error().code, gates.error().detail);
  const auto inspected = cluster_->inspect();
  if (!inspected) return Result<UpgradePlan>::failure(inspected.error().code, inspected.error().detail);

  auto base_plan = Coordinator::plan(inspected.value(), target, std::move(package_identity), canary);
  if (!base_plan) return base_plan;

  const auto leader = cluster_->active_leader();
  const auto leader_sv =
      leader.has_value() ? std::optional<std::string_view>(*leader) : std::nullopt;
  auto ordered =
      compute_leader_last_order(inspected.value(), canary, leader_sv, allow_leader_as_canary);
  if (!ordered) return Result<UpgradePlan>::failure(ordered.error().code, ordered.error().detail);

  base_plan.value().node_order = std::move(ordered.value());
  base_plan.value().id = compute_upgrade_plan_id(base_plan.value());
  return base_plan;
}

Result<UpgradeRecord> RollingUpgradeCoordinator::start(
    const UpgradePlan& plan, std::string_view confirmation) {
  const auto gates = cluster_->check_preflight_gates(plan.target, plan.canary);
  if (!gates) return Result<UpgradeRecord>::failure(gates.error().code, gates.error().detail);
  return coordinator_.start(plan, confirmation);
}

Result<UpgradeRecord> RollingUpgradeCoordinator::advance(FaultHook fault_hook) {
  return coordinator_.advance(std::move(fault_hook));
}

Result<UpgradeRecord> RollingUpgradeCoordinator::begin_rollback() {
  const auto cur = coordinator_.current();
  if (!cur || !cur.value().has_value()) {
    return Result<UpgradeRecord>::failure(Errc::no_operation, "no upgrade record");
  }
  if (!barrier_.can_downgrade_to(cur.value()->plan.source)) {
    return Result<UpgradeRecord>::failure(
        Errc::rollback_blocked, "monotonic committed format features permanently block rollback");
  }
  if (barrier_.state().phase == FeatureActivationPhase::activation_preparing ||
      barrier_.state().phase == FeatureActivationPhase::draining_pending_v20_erases) {
    const auto aborted = abort_uncommitted_features();
    if (!aborted) return Result<UpgradeRecord>::failure(aborted.error().code, aborted.error().detail);
  }
  return coordinator_.begin_rollback();
}

Result<std::optional<UpgradeRecord>> RollingUpgradeCoordinator::current() {
  return coordinator_.current();
}

Result<std::size_t> RollingUpgradeCoordinator::archive_completed_upgrade() {
  return store_->archive_completed();
}

Result<FeatureActivationState> RollingUpgradeCoordinator::prepare_feature_activation(
    std::uint64_t delta_bits, std::uint32_t queued_v20_erases,
    std::vector<std::string> offline_nonvoter_targets) {
  const auto cur = coordinator_.current();
  if (!cur || !cur.value().has_value() || cur.value()->phase != Phase::complete) {
    return Result<FeatureActivationState>::failure(
        Errc::feature_gate_rejected, "feature activation requires a Phase::complete upgrade");
  }
  auto prepared = barrier_.prepare_activation(
      delta_bits, cluster_->capability_advertisements(), queued_v20_erases,
      std::move(offline_nonvoter_targets));
  if (!prepared) return prepared;
  return store_->store_feature_state(prepared.value());
}

Result<FeatureActivationState> RollingUpgradeCoordinator::drain_pending_v20_erases(
    std::uint32_t remaining_erases) {
  auto updated = barrier_.update_pending_v20_erases(remaining_erases);
  if (!updated) return updated;
  return store_->store_feature_state(updated.value());
}

Result<FeatureActivationState> RollingUpgradeCoordinator::abort_uncommitted_features() {
  auto aborted = barrier_.abort_uncommitted_activation();
  if (!aborted) return aborted;
  return store_->store_feature_state(aborted.value());
}

Result<UpgradeRecord> RollingUpgradeCoordinator::commit_monotonic_features(
    std::uint64_t delta_bits, std::string_view confirmation, FaultHook fault_hook) {
  const auto cur = coordinator_.current();
  if (!cur || !cur.value().has_value() || cur.value()->phase != Phase::complete ||
      confirmation != cur.value()->plan.id) {
    return Result<UpgradeRecord>::failure(
        Errc::feature_gate_rejected, "feature commit requires completed upgrade and confirmation");
  }
  if (delta_bits != 0 && (delta_bits & kRetiredV21FeatureBits) == 0 &&
      barrier_.state().phase == FeatureActivationPhase::activation_committed &&
      (barrier_.state().committed_mask & delta_bits) == delta_bits) {
    return coordinator_.commit_format_features(
        barrier_.state().committed_mask, confirmation, std::move(fault_hook));
  }
  if (barrier_.state().phase == FeatureActivationPhase::idle ||
      barrier_.state().phase == FeatureActivationPhase::activation_committed) {
    const auto prep = prepare_feature_activation(delta_bits, 0);
    if (!prep) return Result<UpgradeRecord>::failure(prep.error().code, prep.error().detail);
  }
  if ((barrier_.state().target_mask & ~barrier_.state().committed_mask) !=
      (delta_bits & ~barrier_.state().committed_mask)) {
    return Result<UpgradeRecord>::failure(
        Errc::feature_gate_rejected, "delta_bits mismatches prepared activation mask");
  }
  auto committed_barrier = barrier_.commit_activation(
      *raft_, scope_, client_uuid_, session_epoch_, next_feature_seq_++);
  if (!committed_barrier) {
    return Result<UpgradeRecord>::failure(
        committed_barrier.error().code, committed_barrier.error().detail);
  }
  const auto persisted_barrier = store_->store_feature_state(committed_barrier.value());
  if (!persisted_barrier) {
    return Result<UpgradeRecord>::failure(
        persisted_barrier.error().code, persisted_barrier.error().detail);
  }
  return coordinator_.commit_format_features(
      committed_barrier.value().committed_mask, confirmation, std::move(fault_hook));
}

}  // namespace harnessfs::upgrade
