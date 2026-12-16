#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/upgrade/rolling_upgrade.hpp>

#include <algorithm>
#include <iomanip>
#include <limits>
#include <set>
#include <sstream>

namespace harnessfs::upgrade {
namespace {

template <class T>
Result<T> fail(Errc code, std::string detail) {
  return Result<T>::failure(code, std::move(detail));
}

const NodeState* find_node(const ClusterView& view, std::string_view identity) {
  const auto found = std::find_if(
      view.nodes.begin(), view.nodes.end(), [&](const NodeState& node) {
        return node.identity == identity;
      });
  return found == view.nodes.end() ? nullptr : &*found;
}

bool bounded_identity(std::string_view value) {
  return !value.empty() && value.size() <= kMaximumIdentityBytes &&
         std::none_of(value.begin(), value.end(), [](unsigned char byte) {
           return byte < 0x21U || byte == 0x7fU;
         });
}

std::uint8_t quorum_size(const ClusterView& view) {
  const auto voters = static_cast<std::uint8_t>(std::count_if(
      view.nodes.begin(), view.nodes.end(),
      [](const NodeState& node) { return node.voter; }));
  return static_cast<std::uint8_t>(voters / 2U + 1U);
}

bool valid_layout(const ClusterView& view, const LayoutState& layout) {
  const auto width = static_cast<std::size_t>(layout.data_shards) +
                     static_cast<std::size_t>(layout.parity_shards);
  if (layout.name.empty() || layout.data_shards == 0 ||
      layout.parity_shards == 0 || width != layout.shard_nodes.size()) {
    return false;
  }
  std::set<std::string_view> domains;
  for (const auto& identity : layout.shard_nodes) {
    const auto* node = find_node(view, identity);
    if (node == nullptr || !node->storage || !domains.emplace(identity).second) {
      return false;
    }
  }
  return true;
}

Result<Version> homogeneous_source(const ClusterView& view) {
  if (view.nodes.empty()) {
    return fail<Version>(Errc::invalid_topology, "no upgrade participants");
  }
  const auto source = view.nodes.front().version;
  if (std::any_of(view.nodes.begin(), view.nodes.end(),
                  [&](const NodeState& node) {
                    return node.version != source;
                  })) {
    return fail<Version>(Errc::operation_in_progress,
                         "a new plan requires a homogeneous cluster");
  }
  return Result<Version>::success(source);
}

Result<bool> validate_topology(const ClusterView& view) {
  const auto storage = std::count_if(
      view.nodes.begin(), view.nodes.end(),
      [](const NodeState& node) { return node.storage; });
  const auto voters = std::count_if(
      view.nodes.begin(), view.nodes.end(),
      [](const NodeState& node) { return node.voter; });
  if (view.topology_epoch == 0 || storage < 2 || storage > 4 || voters < 2 ||
      view.nodes.size() > kMaximumParticipants) {
    return fail<bool>(Errc::invalid_topology,
                      "Community requires 2-4 storage nodes and a bounded voter set");
  }
  if ((view.active_format_features & kRetiredV21FeatureBits) != 0) {
    return fail<bool>(Errc::invalid_topology,
                      "active format features contain retired bits");
  }
  std::set<std::string_view> identities;
  for (const auto& node : view.nodes) {
    if (!bounded_identity(node.identity) ||
        !identities.emplace(node.identity).second ||
        (node.understood_features & kRetiredV21FeatureBits) != 0 ||
        (node.understood_features &
         ~understood_format_features(node.version)) != 0) {
      return fail<bool>(Errc::invalid_topology,
                        "invalid identity or release feature declaration");
    }
  }
  if (view.layouts.empty() ||
      std::any_of(view.layouts.begin(), view.layouts.end(),
                  [&](const LayoutState& layout) {
                    return !valid_layout(view, layout);
                  })) {
    return fail<bool>(Errc::invalid_topology,
                      "every committed layout needs a valid shard map");
  }
  return Result<bool>::success(true);
}

std::string plan_id(const UpgradePlan& plan) {
  return compute_upgrade_plan_id(plan);
}

bool valid_record(const UpgradeRecord& record) {
  const auto phase = static_cast<std::uint8_t>(record.phase);
  if (record.schema_version != 1 || record.plan.schema_version != 1 ||
      record.plan.id != plan_id(record.plan) ||
      !supported_source(record.plan.source) ||
      !supported_target(record.plan.target) ||
      !valid_sequential_upgrade_step(record.plan.source, record.plan.target) ||
      (record.plan.initial_format_features & kRetiredV21FeatureBits) != 0 ||
      record.plan.node_order.empty() ||
      record.plan.node_order.size() > kMaximumParticipants ||
      record.node_index >= record.plan.node_order.size() ||
      record.plan.node_order.front() != record.plan.canary ||
      !bounded_identity(record.plan.package_identity) ||
      phase < static_cast<std::uint8_t>(Phase::preflight) ||
      phase > static_cast<std::uint8_t>(Phase::rolled_back) ||
      (record.plan.initial_format_features &
       ~understood_format_features(record.plan.source)) != 0) {
    return false;
  }
  std::set<std::string_view> identities;
  return std::all_of(
      record.plan.node_order.begin(), record.plan.node_order.end(),
      [&](const std::string& identity) {
        return bounded_identity(identity) && identities.emplace(identity).second;
      });
}

bool same_participants(const ClusterView& view, const UpgradePlan& plan) {
  if (view.nodes.size() != plan.node_order.size()) return false;
  std::set<std::string_view> expected(plan.node_order.begin(),
                                      plan.node_order.end());
  return std::all_of(view.nodes.begin(), view.nodes.end(),
                     [&](const NodeState& node) {
                       return expected.erase(node.identity) == 1;
                     }) && expected.empty();
}

bool injected(const FaultHook& hook, CutPoint point,
              const UpgradeRecord& record) {
  return hook && hook(point, record);
}

Result<UpgradeRecord> hook_failure(CutPoint, const UpgradeRecord& record) {
  return fail<UpgradeRecord>(
      Errc::injected_fault,
      "injected process fault at node " +
          record.plan.node_order.at(record.node_index));
}

}  // namespace

std::string compute_upgrade_plan_id(const UpgradePlan& plan) {
  std::ostringstream canonical;
  canonical << "community-upgrade-plan-v1\n" << plan.topology_epoch << '\n'
            << plan.source.major << '.' << plan.source.minor << '\n'
            << plan.target.major << '.' << plan.target.minor << '\n'
            << plan.package_identity.size() << ':' << plan.package_identity
            << '\n' << plan.canary.size() << ':' << plan.canary << '\n'
            << plan.initial_format_features << '\n';
  for (const auto& identity : plan.node_order) {
    canonical << identity.size() << ':' << identity << '\n';
  }
  const auto bytes = std::move(canonical).str();
  std::ostringstream encoded;
  encoded << "community-upgrade-v1:" << std::hex << std::setfill('0');
  for (const unsigned char byte : bytes) {
    encoded << std::setw(2) << static_cast<unsigned>(byte);
  }
  return std::move(encoded).str();
}

std::string to_string(Version version) {
  return std::to_string(version.major) + "." + std::to_string(version.minor);
}

bool supported_source(Version version) noexcept {
  return version == kPreviousMinor || version == kCurrentMinor ||
         version == kCommunityV2Version;
}

bool supported_target(Version version) noexcept {
  return version == kCurrentMinor || version == kCommunityV2Version ||
         version == kWave6V22Version;
}

std::uint64_t understood_format_features(Version version) noexcept {
  if (version == kPreviousMinor) return 0;
  if (version == kCurrentMinor) return kCurrentFormatFeature;
  if (version == kCommunityV2Version) return kCommunityV2FeatureMask;
  if (version == kWave6V22Version) return kWave6V22FullMask;
  return 0;
}

bool SafetyEvidence::gc_safe() const noexcept {
  return gc_proof_gate_enabled &&
         (!gc_delete_in_progress ||
          (gc_reachability_proven && gc_quorum_authorized &&
           gc_reader_grace_drained));
}

bool SafetyEvidence::complete() const noexcept {
  return signed_package && stable_topology_epoch && snapshot_read_probe &&
         retained_generation_read_probe && gc_safe();
}

Availability assess_availability(
    const ClusterView& view,
    std::optional<std::string_view> additionally_offline) {
  const auto reachable = [&](const NodeState& node) {
    return node.online &&
           (!additionally_offline || node.identity != *additionally_offline);
  };
  Availability result;
  result.quorum_size = quorum_size(view);
  result.reachable_voters = static_cast<std::uint8_t>(std::count_if(
      view.nodes.begin(), view.nodes.end(), [&](const NodeState& node) {
        return node.voter && reachable(node);
      }));
  result.reachable_storage = static_cast<std::uint8_t>(std::count_if(
      view.nodes.begin(), view.nodes.end(), [&](const NodeState& node) {
        return node.storage && reachable(node);
      }));
  result.metadata_quorum = result.reachable_voters >= result.quorum_size;
  result.every_layout_readable = !view.layouts.empty();
  result.every_layout_writable = !view.layouts.empty();
  for (const auto& layout : view.layouts) {
    const auto shards = static_cast<std::size_t>(std::count_if(
        layout.shard_nodes.begin(), layout.shard_nodes.end(),
        [&](const std::string& identity) {
          const auto* node = find_node(view, identity);
          return node != nullptr && reachable(*node);
        }));
    result.every_layout_readable &=
        shards >= static_cast<std::size_t>(layout.data_shards);
    result.every_layout_writable &= shards == layout.shard_nodes.size();
  }
  result.reads_available =
      result.metadata_quorum && result.every_layout_readable;
  result.writes_available =
      result.metadata_quorum && result.every_layout_writable;
  return result;
}

std::string_view to_string(Phase phase) noexcept {
  switch (phase) {
    case Phase::preflight: return "preflight";
    case Phase::draining: return "draining";
    case Phase::installing: return "installing";
    case Phase::remounting: return "remounting";
    case Phase::self_testing: return "self_testing";
    case Phase::waiting_clean: return "waiting_clean";
    case Phase::complete: return "complete";
    case Phase::rolling_back: return "rolling_back";
    case Phase::rolled_back: return "rolled_back";
  }
  return "unknown";
}

std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::invalid_topology: return "invalid_topology";
    case Errc::unsupported_source: return "unsupported_source";
    case Errc::unsupported_target: return "unsupported_target";
    case Errc::preflight_rejected: return "preflight_rejected";
    case Errc::stale_plan: return "stale_plan";
    case Errc::no_operation: return "no_operation";
    case Errc::operation_in_progress: return "operation_in_progress";
    case Errc::unsafe_state: return "unsafe_state";
    case Errc::port_failure: return "port_failure";
    case Errc::persistence_failure: return "persistence_failure";
    case Errc::injected_fault: return "injected_fault";
    case Errc::rollback_blocked: return "rollback_blocked";
    case Errc::feature_gate_rejected: return "feature_gate_rejected";
  }
  return "unknown";
}

Coordinator::Coordinator(RecordStore& store, ClusterPort& cluster) noexcept
    : store_(&store), cluster_(&cluster) {}

Result<UpgradePlan> Coordinator::plan(
    const ClusterView& view, Version target, std::string package_identity,
    std::string canary) {
  const auto topology = validate_topology(view);
  if (!topology) {
    return fail<UpgradePlan>(topology.error().code, topology.error().detail);
  }
  if (!supported_target(target)) {
    return fail<UpgradePlan>(Errc::unsupported_target,
                             "target is not this Community release");
  }
  const auto source = homogeneous_source(view);
  if (!source) {
    return fail<UpgradePlan>(source.error().code, source.error().detail);
  }
  if (!supported_source(source.value())) {
    return fail<UpgradePlan>(Errc::unsupported_source,
                             "only declared prior releases are supported");
  }
  if (!valid_sequential_upgrade_step(source.value(), target)) {
    return fail<UpgradePlan>(
        Errc::unsupported_target,
        "sequential upgrade cannot skip an intermediate release or downgrade");
  }
  if (!bounded_identity(package_identity) || !bounded_identity(canary) ||
      find_node(view, canary) == nullptr) {
    return fail<UpgradePlan>(Errc::invalid_argument,
                             "package identity and canary must be bounded participants");
  }
  if (!view.evidence.complete()) {
    return fail<UpgradePlan>(Errc::preflight_rejected,
                             "package, snapshot, retained-generation, and GC proofs are required");
  }
  if ((view.active_format_features &
       ~understood_format_features(source.value())) != 0) {
    return fail<UpgradePlan>(Errc::rollback_blocked,
                             "the source minor cannot read active format features");
  }
  for (const auto& node : view.nodes) {
    if (!node.online || node.queues_drained || !node.self_test_passed ||
        !node.data_clean) {
      return fail<UpgradePlan>(Errc::preflight_rejected,
                               "all participants must begin online and clean");
    }
    const auto outage = assess_availability(view, node.identity);
    if (!outage.metadata_quorum || !outage.every_layout_readable) {
      return fail<UpgradePlan>(
          Errc::preflight_rejected,
          "remaining voters and layouts cannot tolerate node " + node.identity);
    }
  }

  UpgradePlan result;
  result.topology_epoch = view.topology_epoch;
  result.source = source.value();
  result.target = target;
  result.package_identity = std::move(package_identity);
  result.canary = std::move(canary);
  result.initial_format_features = view.active_format_features;
  result.node_order.push_back(result.canary);
  std::vector<std::string> remaining;
  for (const auto& node : view.nodes) {
    if (node.identity != result.canary) remaining.push_back(node.identity);
  }
  std::sort(remaining.begin(), remaining.end());
  result.node_order.insert(result.node_order.end(), remaining.begin(),
                           remaining.end());
  result.id = plan_id(result);
  return Result<UpgradePlan>::success(std::move(result));
}

Result<UpgradeRecord> Coordinator::start(
    const UpgradePlan& plan, std::string_view confirmation) {
  const auto existing = store_->load();
  if (!existing) {
    return fail<UpgradeRecord>(existing.error().code, existing.error().detail);
  }
  if (existing.value()) {
    if (!valid_record(*existing.value())) {
      return fail<UpgradeRecord>(Errc::unsafe_state,
                                 "the durable upgrade record is invalid");
    }
    if (existing.value()->phase != Phase::rolled_back &&
        existing.value()->phase != Phase::complete) {
      return fail<UpgradeRecord>(Errc::operation_in_progress,
                                 "an upgrade record already exists");
    }
  }
  if (plan.schema_version != 1 || plan.id != plan_id(plan) ||
      confirmation != plan.id || plan.node_order.empty()) {
    return fail<UpgradeRecord>(Errc::stale_plan,
                               "confirmation does not bind this upgrade plan");
  }
  const auto inspected = cluster_->inspect();
  if (!inspected) {
    return fail<UpgradeRecord>(Errc::port_failure,
                               "cluster inspection failed");
  }
  const auto fresh = Coordinator::plan(inspected.value(), plan.target,
                                       plan.package_identity, plan.canary);
  if (!fresh || fresh.value().topology_epoch != plan.topology_epoch ||
      fresh.value().source != plan.source ||
      fresh.value().target != plan.target ||
      fresh.value().package_identity != plan.package_identity ||
      fresh.value().canary != plan.canary ||
      fresh.value().initial_format_features != plan.initial_format_features ||
      plan.node_order.front() != plan.canary ||
      !same_participants(inspected.value(), plan)) {
    return fail<UpgradeRecord>(Errc::stale_plan,
                               "topology or safety evidence changed since planning");
  }
  UpgradeRecord record;
  record.plan = plan;
  return persist(std::move(record));
}

Result<std::optional<UpgradeRecord>> Coordinator::current() {
  auto loaded = store_->load();
  if (loaded && loaded.value() && !valid_record(*loaded.value())) {
    return Result<std::optional<UpgradeRecord>>::failure(
        Errc::unsafe_state, "the durable upgrade record is invalid");
  }
  return loaded;
}

Result<UpgradeRecord> Coordinator::persist(UpgradeRecord record) {
  if (!store_->store(record)) {
    return fail<UpgradeRecord>(Errc::persistence_failure,
                               "upgrade record was not durably committed");
  }
  return Result<UpgradeRecord>::success(std::move(record));
}

Result<ClusterView> Coordinator::safe_view(
    const UpgradeRecord& record, bool require_current_available) {
  const auto inspected = cluster_->inspect();
  if (!inspected) {
    return fail<ClusterView>(Errc::port_failure, "cluster inspection failed");
  }
  const auto& view = inspected.value();
  const auto topology = validate_topology(view);
  if (!topology || view.topology_epoch != record.plan.topology_epoch ||
      !same_participants(view, record.plan) ||
      view.active_format_features != record.plan.initial_format_features ||
      !view.evidence.complete()) {
    return fail<ClusterView>(Errc::unsafe_state,
                             "topology, format, retained-data, or GC proof changed");
  }
  if (record.node_index >= record.plan.node_order.size()) {
    return fail<ClusterView>(Errc::unsafe_state, "invalid node cursor");
  }
  const auto current = record.plan.node_order[record.node_index];
  for (const auto& node : view.nodes) {
    if (node.identity != current &&
        (!node.online || node.queues_drained || !node.self_test_passed ||
         !node.data_clean)) {
      return fail<ClusterView>(Errc::unsafe_state,
                               "more than the current node is unavailable");
    }
    if (node.version != record.plan.source &&
        node.version != record.plan.target) {
      return fail<ClusterView>(Errc::unsafe_state,
                               "participant version escaped the plan");
    }
  }
  const auto availability = assess_availability(view);
  if (require_current_available &&
      (!availability.metadata_quorum ||
       !availability.every_layout_readable)) {
    return fail<ClusterView>(Errc::unsafe_state,
                             "documented quorum or layout readability is unavailable");
  }
  const auto outage = assess_availability(view, current);
  if (!outage.metadata_quorum || !outage.every_layout_readable) {
    return fail<ClusterView>(Errc::unsafe_state,
                             "remaining nodes no longer satisfy upgrade preflight");
  }
  return inspected;
}

Result<UpgradeRecord> Coordinator::advance(FaultHook fault_hook) {
  const auto loaded = store_->load();
  if (!loaded) {
    return fail<UpgradeRecord>(loaded.error().code, loaded.error().detail);
  }
  if (!loaded.value()) {
    return fail<UpgradeRecord>(Errc::no_operation, "no upgrade record");
  }
  auto record = *loaded.value();
  if (!valid_record(record)) {
    return fail<UpgradeRecord>(Errc::unsafe_state,
                               "the durable upgrade record is invalid");
  }
  if (record.phase == Phase::complete || record.phase == Phase::rolled_back) {
    return Result<UpgradeRecord>::success(std::move(record));
  }
  if (record.phase == Phase::rolling_back) {
    const auto view = safe_view(record, false);
    if (!view) {
      return fail<UpgradeRecord>(view.error().code, view.error().detail);
    }
    const auto& identity = record.plan.node_order[record.node_index];
    if (!cluster_->rollback(identity, record.plan.source)) {
      return fail<UpgradeRecord>(Errc::port_failure,
                                 "node rollback failed");
    }
    const auto verified = cluster_->inspect();
    const auto* node = verified ? find_node(verified.value(), identity) : nullptr;
    if (node == nullptr || node->version != record.plan.source ||
        !node->online || node->queues_drained || !node->self_test_passed ||
        !node->data_clean) {
      return fail<UpgradeRecord>(Errc::unsafe_state,
                                 "rollback did not restore a clean source node");
    }
    if (injected(fault_hook, CutPoint::rollback_applied, record)) {
      return hook_failure(CutPoint::rollback_applied, record);
    }
    std::optional<std::size_t> prior;
    for (std::size_t index = record.node_index + 1; index-- > 0;) {
      const auto* candidate = find_node(verified.value(),
                                        record.plan.node_order[index]);
      if (candidate != nullptr && candidate->version == record.plan.target) {
        prior = index;
        break;
      }
      if (index == 0) break;
    }
    if (prior) {
      record.node_index = *prior;
    } else {
      record.node_index = 0;
      record.phase = Phase::rolled_back;
    }
    return persist(std::move(record));
  }

  const bool current_may_be_offline =
      record.phase == Phase::installing || record.phase == Phase::remounting;
  const auto view = safe_view(record, !current_may_be_offline);
  if (!view) {
    return fail<UpgradeRecord>(view.error().code, view.error().detail);
  }
  const auto& identity = record.plan.node_order[record.node_index];
  CutPoint cut = CutPoint::preflight_validated;
  switch (record.phase) {
    case Phase::preflight:
      record.phase = Phase::draining;
      cut = CutPoint::preflight_validated;
      break;
    case Phase::draining:
      if (!cluster_->drain(identity)) {
        return fail<UpgradeRecord>(Errc::port_failure, "queue drain failed");
      }
      record.phase = Phase::installing;
      cut = CutPoint::queues_drained;
      break;
    case Phase::installing:
      if (!cluster_->install(identity, record.plan.target,
                             record.plan.package_identity)) {
        return fail<UpgradeRecord>(Errc::port_failure, "package install failed");
      }
      record.phase = Phase::remounting;
      cut = CutPoint::package_installed;
      break;
    case Phase::remounting:
      if (!cluster_->remount(identity)) {
        return fail<UpgradeRecord>(Errc::port_failure, "node remount failed");
      }
      record.phase = Phase::self_testing;
      cut = CutPoint::node_remounted;
      break;
    case Phase::self_testing:
      if (!cluster_->self_test(identity)) {
        return fail<UpgradeRecord>(Errc::port_failure, "node self-test failed");
      }
      record.phase = Phase::waiting_clean;
      cut = CutPoint::self_test_passed;
      break;
    case Phase::waiting_clean:
      if (!cluster_->wait_clean(identity)) {
        return fail<UpgradeRecord>(Errc::port_failure,
                                   "cluster did not return clean");
      }
      cut = CutPoint::node_clean;
      if (record.node_index + 1 == record.plan.node_order.size()) {
        record.phase = Phase::complete;
      } else {
        ++record.node_index;
        record.phase = Phase::preflight;
      }
      break;
    case Phase::complete:
    case Phase::rolling_back:
    case Phase::rolled_back:
      break;
  }
  if (injected(fault_hook, cut, record)) return hook_failure(cut, record);
  return persist(std::move(record));
}

Result<UpgradeRecord> Coordinator::begin_rollback() {
  const auto loaded = store_->load();
  if (!loaded || !loaded.value()) {
    return fail<UpgradeRecord>(Errc::no_operation, "no upgrade record");
  }
  auto record = *loaded.value();
  if (!valid_record(record)) {
    return fail<UpgradeRecord>(Errc::unsafe_state,
                               "the durable upgrade record is invalid");
  }
  if (record.phase == Phase::rolled_back) {
    return Result<UpgradeRecord>::success(std::move(record));
  }
  if (!record.rollback_window_open) {
    return fail<UpgradeRecord>(Errc::rollback_blocked,
                               "an incompatible format feature is active");
  }
  const auto inspected = cluster_->inspect();
  const auto topology = inspected ? validate_topology(inspected.value())
                                  : fail<bool>(Errc::port_failure, "inspect");
  if (!inspected || !topology ||
      inspected.value().topology_epoch != record.plan.topology_epoch ||
      !same_participants(inspected.value(), record.plan) ||
      (inspected.value().active_format_features &
       ~understood_format_features(record.plan.source)) != 0 ||
      !inspected.value().evidence.complete()) {
    return fail<UpgradeRecord>(Errc::rollback_blocked,
                               "source readability or safety proof is absent");
  }
  std::optional<std::size_t> last_upgraded;
  for (std::size_t index = 0; index != record.plan.node_order.size(); ++index) {
    const auto* node = find_node(inspected.value(), record.plan.node_order[index]);
    if (node != nullptr &&
        (node->version == record.plan.target || !node->online ||
         node->queues_drained || !node->self_test_passed ||
         !node->data_clean)) {
      last_upgraded = index;
    }
  }
  if (!last_upgraded) {
    record.node_index = 0;
    record.phase = Phase::rolled_back;
  } else {
    record.node_index = *last_upgraded;
    record.phase = Phase::rolling_back;
  }
  return persist(std::move(record));
}

Result<UpgradeRecord> Coordinator::commit_format_features(
    std::uint64_t features, std::string_view confirmation,
    FaultHook fault_hook) {
  const auto loaded = store_->load();
  if (!loaded || !loaded.value()) {
    return fail<UpgradeRecord>(Errc::no_operation, "no upgrade record");
  }
  auto record = *loaded.value();
  if (!valid_record(record)) {
    return fail<UpgradeRecord>(Errc::unsafe_state,
                               "the durable upgrade record is invalid");
  }
  const auto target_supported = understood_format_features(record.plan.target);
  const auto desired_features = record.plan.initial_format_features | features;
  if (record.phase != Phase::complete || confirmation != record.plan.id ||
      features == 0 || (features & kRetiredV21FeatureBits) != 0 ||
      (features & ~target_supported) != 0 ||
      !format::feature_implications_satisfied(desired_features)) {
    return fail<UpgradeRecord>(Errc::feature_gate_rejected,
                               "feature activation needs a completed confirmed upgrade");
  }
  const auto inspected = cluster_->inspect();
  const auto topology = inspected ? validate_topology(inspected.value())
                                  : fail<bool>(Errc::port_failure, "inspect");
  if (!inspected || !topology || !inspected.value().evidence.complete() ||
      inspected.value().topology_epoch != record.plan.topology_epoch ||
      !same_participants(inspected.value(), record.plan) ||
      (inspected.value().active_format_features !=
           record.plan.initial_format_features &&
       inspected.value().active_format_features != desired_features)) {
    return fail<UpgradeRecord>(Errc::feature_gate_rejected,
                               "feature activation safety evidence changed");
  }
  for (const auto& node : inspected.value().nodes) {
    if (node.version != record.plan.target || !node.online ||
        (node.understood_features & desired_features) != desired_features) {
      return fail<UpgradeRecord>(
          Errc::feature_gate_rejected,
          "every node must run and understand the target format feature");
    }
  }
  if (inspected.value().active_format_features != desired_features &&
      !cluster_->commit_format_features(features)) {
    return fail<UpgradeRecord>(Errc::port_failure,
                               "Raft format-feature commit failed");
  }
  record.rollback_window_open =
      (desired_features &
       ~understood_format_features(record.plan.source)) == 0;
  if (injected(fault_hook, CutPoint::format_gate_committed, record)) {
    return hook_failure(CutPoint::format_gate_committed, record);
  }
  return persist(std::move(record));
}

}  // namespace harnessfs::upgrade
