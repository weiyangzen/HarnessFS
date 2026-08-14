#include "compatibility/community_upgrade.hpp"
#include "tests/upgrade/test_support.hpp"

#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

using namespace harnessfs::upgrade;
using namespace harnessfs::upgrade::test;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

constexpr std::array kUpgradeCuts{
    CutPoint::preflight_validated, CutPoint::queues_drained,
    CutPoint::package_installed, CutPoint::node_remounted,
    CutPoint::self_test_passed, CutPoint::node_clean,
};

constexpr std::array kRollbackPhases{
    Phase::preflight,     Phase::draining,     Phase::installing,
    Phase::remounting,    Phase::self_testing, Phase::waiting_clean,
    Phase::complete,
};

UpgradePlan start_upgrade(Coordinator& coordinator, const ClusterView& view) {
  auto plan = make_plan(view);
  REQUIRE(plan);
  REQUIRE(coordinator.start(plan.value(), plan.value().id));
  return plan.value();
}

void assert_retained_data_safe(const MemoryPort& port) {
  REQUIRE(port.view.evidence.snapshot_read_probe);
  REQUIRE(port.view.evidence.retained_generation_read_probe);
  REQUIRE(port.view.evidence.gc_safe());
  REQUIRE(port.view.active_format_features == 0);
}

void run_process_fault_matrix(std::size_t storage, CutPoint cut) {
  auto view = community_topology(storage);
  MemoryStore store;
  MemoryPort port(view);
  Coordinator coordinator(store, port);
  start_upgrade(coordinator, view);
  bool fired = false;
  for (std::size_t step = 0; step != 128; ++step) {
    const auto result = coordinator.advance(
        [&](CutPoint observed, const UpgradeRecord&) {
          if (!fired && observed == cut) {
            fired = true;
            return true;
          }
          return false;
        });
    assert_retained_data_safe(port);
    if (!result) {
      REQUIRE(result.error().code == Errc::injected_fault);
      Coordinator restarted(store, port);
      const auto completed = finish(restarted);
      REQUIRE(completed);
      REQUIRE(completed.value().phase == Phase::complete);
      REQUIRE(fired);
      assert_retained_data_safe(port);
      return;
    }
    if (result.value().phase == Phase::complete) break;
  }
  REQUIRE(false);
}

void reach_phase(Coordinator& coordinator, Phase phase) {
  const auto initial = coordinator.current();
  REQUIRE(initial && initial.value());
  if (initial.value()->phase == phase) return;
  for (std::size_t step = 0; step != 64; ++step) {
    const auto result = coordinator.advance();
    REQUIRE(result);
    if (result.value().phase == phase) return;
  }
  REQUIRE(false);
}

void run_rollback_matrix(std::size_t storage, Phase phase) {
  auto view = community_topology(storage);
  MemoryStore store;
  MemoryPort port(view);
  Coordinator coordinator(store, port);
  start_upgrade(coordinator, view);
  reach_phase(coordinator, phase);
  assert_retained_data_safe(port);

  auto rollback = coordinator.begin_rollback();
  REQUIRE(rollback);
  bool crashed = false;
  while (rollback.value().phase == Phase::rolling_back) {
    rollback = coordinator.advance(
        [&](CutPoint cut, const UpgradeRecord&) {
          if (!crashed && cut == CutPoint::rollback_applied) {
            crashed = true;
            return true;
          }
          return false;
        });
    if (!rollback) {
      REQUIRE(rollback.error().code == Errc::injected_fault);
      Coordinator restarted(store, port);
      rollback = restarted.advance();
      REQUIRE(rollback);
    }
  }
  REQUIRE(rollback.value().phase == Phase::rolled_back);
  for (const auto& node : port.view.nodes) {
    REQUIRE(node.version == kPreviousMinor);
    REQUIRE(node.online);
    REQUIRE(!node.queues_drained);
    REQUIRE(node.self_test_passed);
    REQUIRE(node.data_clean);
  }
  assert_retained_data_safe(port);
}

void run_peer_fault_pause_matrix(std::size_t storage, Phase phase) {
  auto view = community_topology(storage);
  MemoryStore store;
  MemoryPort port(view);
  Coordinator coordinator(store, port);
  start_upgrade(coordinator, view);
  reach_phase(coordinator, phase);
  const auto record = coordinator.current();
  REQUIRE(record && record.value());
  const auto current =
      record.value()->plan.node_order[record.value()->node_index];
  auto peer = std::find_if(
      port.view.nodes.begin(), port.view.nodes.end(),
      [&](const NodeState& node) { return node.identity != current; });
  REQUIRE(peer != port.view.nodes.end());
  peer->online = false;
  const auto before = *record.value();
  const auto paused = coordinator.advance();
  REQUIRE(!paused);
  REQUIRE(paused.error().code == Errc::unsafe_state);
  const auto unchanged = coordinator.current();
  REQUIRE(unchanged && unchanged.value() && *unchanged.value() == before);
  peer->online = true;
  const auto completed = finish(coordinator);
  REQUIRE(completed);
  REQUIRE(completed.value().phase == Phase::complete);
  assert_retained_data_safe(port);
}

void run_proof_loss_pause(std::size_t storage) {
  auto view = community_topology(storage);
  MemoryStore store;
  MemoryPort port(view);
  Coordinator coordinator(store, port);
  start_upgrade(coordinator, view);
  reach_phase(coordinator, Phase::installing);
  port.view.evidence.snapshot_read_probe = false;
  auto paused = coordinator.advance();
  REQUIRE(!paused && paused.error().code == Errc::unsafe_state);
  port.view.evidence.snapshot_read_probe = true;
  port.view.evidence.gc_delete_in_progress = true;
  paused = coordinator.advance();
  REQUIRE(!paused && paused.error().code == Errc::unsafe_state);
  port.view.evidence.gc_reachability_proven = true;
  port.view.evidence.gc_quorum_authorized = true;
  port.view.evidence.gc_reader_grace_drained = true;
  const auto completed = finish(coordinator);
  REQUIRE(completed && completed.value().phase == Phase::complete);
  assert_retained_data_safe(port);
}

void run_format_gate_crash() {
  auto view = community_topology(4);
  MemoryStore store;
  MemoryPort port(view);
  Coordinator coordinator(store, port);
  const auto plan = start_upgrade(coordinator, view);
  REQUIRE(finish(coordinator));
  auto result = coordinator.commit_format_features(
      kCurrentFormatFeature, plan.id,
      [](CutPoint cut, const UpgradeRecord&) {
        return cut == CutPoint::format_gate_committed;
      });
  REQUIRE(!result && result.error().code == Errc::injected_fault);
  REQUIRE(port.view.active_format_features == kCurrentFormatFeature);
  Coordinator restarted(store, port);
  result = restarted.commit_format_features(kCurrentFormatFeature, plan.id);
  REQUIRE(result);
  REQUIRE(!result.value().rollback_window_open);
  const auto rollback = restarted.begin_rollback();
  REQUIRE(!rollback && rollback.error().code == Errc::rollback_blocked);
}

}  // namespace

int main() {
  try {
    for (std::size_t storage = 2; storage <= 4; ++storage) {
      for (const auto cut : kUpgradeCuts) {
        run_process_fault_matrix(storage, cut);
      }
      for (const auto phase : kRollbackPhases) {
        run_rollback_matrix(storage, phase);
      }
      for (const auto phase : kRollbackPhases) {
        if (phase != Phase::complete) {
          run_peer_fault_pause_matrix(storage, phase);
        }
      }
      run_proof_loss_pause(storage);
    }
    run_format_gate_crash();
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
  return 0;
}
