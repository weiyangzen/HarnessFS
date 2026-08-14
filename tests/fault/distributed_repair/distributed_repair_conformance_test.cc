#include <harnessfs/repair/replacement/replacement.hpp>

#include "../../cpp/repair/replacement/test_support.hpp"

#include <array>
#include <iostream>
#include <set>
#include <string_view>

namespace replacement = harnessfs::repair::replacement;
namespace support = harnessfs::repair::replacement::test_support;
namespace reconstruction = harnessfs::repair::reconstruction;
namespace reconstruction_support =
    harnessfs::repair::reconstruction::test_support;
namespace verify_support = harnessfs::repair::verify::test_support;

namespace {

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

enum class LayoutRole : std::uint8_t { hot = 1, cold = 2 };
enum class Policy : std::uint8_t { raid5 = 1, raid6 = 2 };

struct CommunityCase {
  std::uint8_t nodes{};
  Policy policy{Policy::raid5};
  LayoutRole role{LayoutRole::hot};
  harnessfs::codec::MatrixId matrix{harnessfs::codec::MatrixId::rep2_v1};
};

constexpr std::array kCommunityMatrix{
    CommunityCase{2, Policy::raid5, LayoutRole::hot,
                  harnessfs::codec::MatrixId::rep2_v1},
    CommunityCase{2, Policy::raid5, LayoutRole::cold,
                  harnessfs::codec::MatrixId::rep2_v1},
    CommunityCase{3, Policy::raid5, LayoutRole::hot,
                  harnessfs::codec::MatrixId::rep2_v1},
    CommunityCase{3, Policy::raid5, LayoutRole::cold,
                  harnessfs::codec::MatrixId::xor_2_1_v1},
    CommunityCase{3, Policy::raid6, LayoutRole::hot,
                  harnessfs::codec::MatrixId::rep3_v1},
    CommunityCase{3, Policy::raid6, LayoutRole::cold,
                  harnessfs::codec::MatrixId::rep3_v1},
    CommunityCase{4, Policy::raid5, LayoutRole::hot,
                  harnessfs::codec::MatrixId::rep2_v1},
    CommunityCase{4, Policy::raid5, LayoutRole::cold,
                  harnessfs::codec::MatrixId::xor_3_1_v1},
    CommunityCase{4, Policy::raid6, LayoutRole::hot,
                  harnessfs::codec::MatrixId::rep3_v1},
    CommunityCase{4, Policy::raid6, LayoutRole::cold,
                  harnessfs::codec::MatrixId::pq_2_2_v1},
};

void add_idle_community_domains(support::Fixture& fixture,
                                std::uint8_t nodes,
                                std::uint8_t seed) {
  std::set<harnessfs::repair::verify::Uuid> active_nodes;
  active_nodes.insert(fixture.plan.new_identity.storage_node_uuid);
  for (const auto& shard : fixture.plan.tasks[0].expected.shards) {
    if (shard.shard_index != fixture.plan.tasks[0].repair_shard) {
      active_nodes.insert(shard.storage_node_uuid);
    }
  }
  for (std::uint8_t index = 0; active_nodes.size() < nodes; ++index) {
    const auto node = verify_support::uuid(
        static_cast<std::uint8_t>(100 + seed + index));
    if (!active_nodes.insert(node).second) continue;
    fixture.snapshot.devices.push_back(
        {{node,
          verify_support::uuid(
              static_cast<std::uint8_t>(140 + seed + index)),
          1},
         true, false, true, 1'000'000, 1'000'000});
  }
  fixture.plan.topology_fingerprint =
      replacement::fingerprint(fixture.snapshot);
}

void every_community_policy_and_target_loss_conforms() {
  std::uint64_t operation = 1'000;
  std::size_t scenario = 0;
  for (const auto& item : kCommunityMatrix) {
    const auto geometry = harnessfs::codec::geometry(item.matrix).value();
    const auto parity = item.policy == Policy::raid5 ? 1U : 2U;
    CHECK(geometry.parity_shards == parity);
    CHECK(item.role == LayoutRole::hot
              ? geometry.data_shards == 1
              : geometry.total_shards() <= item.nodes);
    for (std::uint8_t lost = 0; lost != geometry.total_shards(); ++lost) {
      for (const bool replace_node : {false, true}) {
        const auto seed = static_cast<std::uint8_t>(1 + scenario % 30);
        auto fixture = support::fixture(
            item.matrix, static_cast<std::uint8_t>(70 + scenario % 30), seed,
            operation++, lost, replace_node,
            item.role == LayoutRole::hot ? "community-hot-repair"
                                         : "community-cold-repair");
        add_idle_community_domains(fixture, item.nodes, seed);
        const auto validation =
            replacement::validate(fixture.plan, fixture.snapshot);
        CHECK(validation && validation.affected_records == 1);

        reconstruction::MemoryJournal repair_journal;
        replacement::MemoryPlanLedger plan_ledger;
        reconstruction_support::IdempotentShardStore store;
        support::PolicyLocator locator;
        locator.register_plan(fixture.plan);

        replacement::AdvanceReport report;
        for (int restart = 0; restart != 4; ++restart) {
          reconstruction::Executor executor(repair_journal, store, locator);
          replacement::Coordinator restarted(plan_ledger, executor);
          report = restarted.advance(
              fixture.plan, fixture.snapshot,
              reconstruction_support::unlimited_grant());
          CHECK(report);
          if (restart == 0) {
            CHECK(report.phase == reconstruction::Phase::reconstructed);
            CHECK(store.calls == 0 && locator.calls == 0);
          } else if (restart == 1) {
            CHECK(report.phase == reconstruction::Phase::sealed);
            CHECK(store.physical_mutations == 1 && locator.calls == 0);
          } else if (restart == 2) {
            CHECK(report.locator_advanced);
            CHECK(locator.logical_mutations == 1);
          }
        }
        CHECK(report.outcome == replacement::Outcome::completed);
        CHECK(report.exact_policy_restored && !locator.policy_mismatch);
        CHECK(store.payloads.at(fixture.plan.tasks[0].operation_id) ==
              fixture.original_stripe.shards[lost]);
        ++scenario;
      }
    }
  }
  CHECK(scenario != 0);
}

template <class Mutation>
void fault_is_rejected_without_data_mutation(replacement::Errc expected,
                                             Mutation mutation,
                                             std::uint8_t seed) {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::pq_2_2_v1,
                                  static_cast<std::uint8_t>(100 + seed), seed,
                                  5'000 + seed, 1, true);
  mutation(fixture);
  reconstruction::MemoryJournal repair_journal;
  replacement::MemoryPlanLedger plan_ledger;
  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(fixture.plan);
  reconstruction::Executor executor(repair_journal, store, locator);
  replacement::Coordinator coordinator(plan_ledger, executor);
  const auto report = coordinator.advance(
      fixture.plan, fixture.snapshot,
      reconstruction_support::unlimited_grant());
  CHECK(!report && report.error == expected);
  CHECK(store.physical_mutations == 0 && locator.logical_mutations == 0);
}

void stale_mismatch_and_resource_fault_matrix_fails_before_mutation() {
  fault_is_rejected_without_data_mutation(
      replacement::Errc::stale_topology,
      [](auto& fixture) { fixture.plan.topology_fingerprint[0] ^= 0x80U; },
      20);
  fault_is_rejected_without_data_mutation(
      replacement::Errc::old_identity_mismatch,
      [](auto& fixture) {
        fixture.plan.old_identity.incarnation += 1;
      },
      21);
  fault_is_rejected_without_data_mutation(
      replacement::Errc::task_mismatch,
      [](auto& fixture) {
        fixture.plan.tasks[0].target.layout_epoch += 1;
      },
      22);
  fault_is_rejected_without_data_mutation(
      replacement::Errc::source_verification_failed,
      [](auto& fixture) {
        for (auto& candidate : fixture.plan.tasks[0].candidates) {
          if (candidate) candidate->receipt.seal_sequence = 0;
        }
      },
      23);
  fault_is_rejected_without_data_mutation(
      replacement::Errc::insufficient_capacity,
      [](auto& fixture) {
        fixture.snapshot.devices[1].free_bytes = 0;
        fixture.plan.topology_fingerprint =
            replacement::fingerprint(fixture.snapshot);
      },
      24);
  fault_is_rejected_without_data_mutation(
      replacement::Errc::insufficient_repair_reserve,
      [](auto& fixture) {
        fixture.snapshot.devices[1].urgent_repair_bytes = 0;
        fixture.plan.topology_fingerprint =
            replacement::fingerprint(fixture.snapshot);
      },
      25);
}

void a_second_positive_plan_for_the_same_action_is_a_replay() {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::xor_3_1_v1,
                                  130, 26, 6'000, 3, true);
  reconstruction::MemoryJournal repair_journal;
  replacement::MemoryPlanLedger plan_ledger;
  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(fixture.plan);
  reconstruction::Executor executor(repair_journal, store, locator);
  replacement::Coordinator coordinator(plan_ledger, executor);
  const auto completed =
      support::drive(coordinator, fixture.plan, fixture.snapshot);
  CHECK(completed && completed.exact_policy_restored);

  auto replay = fixture.plan;
  replay.plan_id = verify_support::digest(27);
  replay.tasks[0].operation_id = 6'001;
  locator.register_plan(replay);
  const auto rejected = coordinator.advance(
      replay, fixture.snapshot,
      reconstruction_support::unlimited_grant());
  CHECK(!rejected && rejected.error == replacement::Errc::replayed_plan);
  CHECK(store.physical_mutations == 1 && locator.logical_mutations == 1);
}

}  // namespace

int main() {
  every_community_policy_and_target_loss_conforms();
  stale_mismatch_and_resource_fault_matrix_fails_before_mutation();
  a_second_positive_plan_for_the_same_action_is_a_replay();
  return failures == 0 ? 0 : 1;
}
