#pragma once

#include "compatibility/community_upgrade.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace harnessfs::upgrade::test {

class MemoryStore final : public RecordStore {
 public:
  Result<std::optional<UpgradeRecord>> load() override {
    if (fail_load) {
      return Result<std::optional<UpgradeRecord>>::failure(
          Errc::persistence_failure, "injected load failure");
    }
    return Result<std::optional<UpgradeRecord>>::success(record);
  }

  bool store(const UpgradeRecord& value) override {
    if (fail_store) return false;
    record = value;
    ++stores;
    return true;
  }

  std::optional<UpgradeRecord> record;
  bool fail_load{};
  bool fail_store{};
  std::size_t stores{};
};

class MemoryPort final : public ClusterPort {
 public:
  explicit MemoryPort(ClusterView initial) : view(std::move(initial)) {}

  Result<ClusterView> inspect() override {
    ++inspections;
    if (fail_inspect) {
      return Result<ClusterView>::failure(Errc::port_failure,
                                          "injected inspection failure");
    }
    return Result<ClusterView>::success(view);
  }

  bool drain(std::string_view identity) override {
    ++drains;
    auto* node = find(identity);
    if (node == nullptr || !node->online || fail_operations) return false;
    node->queues_drained = true;
    node->data_clean = false;
    return true;
  }

  bool install(std::string_view identity, Version target,
               std::string_view package_identity) override {
    ++installs;
    auto* node = find(identity);
    if (node == nullptr || package_identity != "community-1.1-signed" ||
        fail_operations) {
      return false;
    }
    node->version = target;
    node->understood_features = understood_format_features(target);
    node->online = false;
    node->self_test_passed = false;
    node->data_clean = false;
    return true;
  }

  bool remount(std::string_view identity) override {
    ++remounts;
    auto* node = find(identity);
    if (node == nullptr || fail_operations) return false;
    node->online = true;
    return true;
  }

  bool self_test(std::string_view identity) override {
    ++self_tests;
    auto* node = find(identity);
    if (node == nullptr || !node->online || fail_operations) return false;
    node->self_test_passed = true;
    return true;
  }

  bool wait_clean(std::string_view identity) override {
    ++clean_waits;
    auto* node = find(identity);
    if (node == nullptr || !node->online || !node->self_test_passed ||
        fail_operations) {
      return false;
    }
    node->queues_drained = false;
    node->data_clean = true;
    return true;
  }

  bool rollback(std::string_view identity, Version source) override {
    ++rollbacks;
    auto* node = find(identity);
    if (node == nullptr || fail_operations) return false;
    node->version = source;
    node->understood_features = understood_format_features(source);
    node->online = true;
    node->queues_drained = false;
    node->self_test_passed = true;
    node->data_clean = true;
    return true;
  }

  bool commit_format_features(std::uint64_t features) override {
    ++format_commits;
    if (fail_operations) return false;
    view.active_format_features |= features;
    return true;
  }

  NodeState* find(std::string_view identity) {
    const auto found = std::find_if(
        view.nodes.begin(), view.nodes.end(), [&](const NodeState& node) {
          return node.identity == identity;
        });
    return found == view.nodes.end() ? nullptr : &*found;
  }

  ClusterView view;
  bool fail_inspect{};
  bool fail_operations{};
  std::size_t inspections{};
  std::size_t drains{};
  std::size_t installs{};
  std::size_t remounts{};
  std::size_t self_tests{};
  std::size_t clean_waits{};
  std::size_t rollbacks{};
  std::size_t format_commits{};
};

inline ClusterView community_topology(std::size_t storage_nodes) {
  ClusterView view;
  view.topology_epoch = 41 + storage_nodes;
  for (std::size_t index = 0; index != storage_nodes; ++index) {
    NodeState node;
    node.identity = "node-" + std::to_string(index + 1);
    node.storage = true;
    node.voter = storage_nodes == 2 || index < 3;
    node.understood_features = understood_format_features(node.version);
    view.nodes.push_back(std::move(node));
  }
  if (storage_nodes == 2) {
    NodeState witness;
    witness.identity = "witness";
    witness.storage = false;
    witness.voter = true;
    witness.understood_features = understood_format_features(witness.version);
    view.nodes.push_back(std::move(witness));
  }
  view.layouts.push_back({"rep2", 1, 1, {"node-1", "node-2"}});
  if (storage_nodes >= 3) {
    view.layouts.push_back(
        {"rep3", 1, 2, {"node-1", "node-2", "node-3"}});
    view.layouts.push_back(
        {"cold-2+1", 2, 1, {"node-1", "node-2", "node-3"}});
  }
  if (storage_nodes == 4) {
    view.layouts.push_back({"cold-2+2", 2, 2,
                            {"node-1", "node-2", "node-3", "node-4"}});
  }
  view.evidence = {
      .signed_package = true,
      .stable_topology_epoch = true,
      .snapshot_read_probe = true,
      .retained_generation_read_probe = true,
      .gc_proof_gate_enabled = true,
      .gc_delete_in_progress = false,
      .gc_reachability_proven = false,
      .gc_quorum_authorized = false,
      .gc_reader_grace_drained = false,
  };
  return view;
}

inline Result<UpgradePlan> make_plan(const ClusterView& view) {
  return Coordinator::plan(view, kCurrentMinor, "community-1.1-signed",
                           "node-2");
}

inline Result<UpgradeRecord> finish(Coordinator& coordinator,
                                    std::size_t maximum_steps = 128) {
  Result<UpgradeRecord> result = Result<UpgradeRecord>::failure(
      Errc::no_operation, "not started");
  for (std::size_t step = 0; step != maximum_steps; ++step) {
    result = coordinator.advance();
    if (!result || result.value().phase == Phase::complete ||
        result.value().phase == Phase::rolled_back) {
      return result;
    }
  }
  return Result<UpgradeRecord>::failure(Errc::unsafe_state,
                                        "step bound exceeded");
}

}  // namespace harnessfs::upgrade::test
