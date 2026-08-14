#include <harnessfs/repair/replacement/replacement.hpp>

#include "test_support.hpp"

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <unistd.h>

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

void positive_plan_binds_identities_and_restores_exact_policy() {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::pq_3_2_v1,
                                  20, 1, 100);
  const auto checked = replacement::validate(fixture.plan, fixture.snapshot);
  CHECK(checked);
  CHECK(checked.required_bytes ==
        fixture.plan.tasks[0].expected.shards[0].payload_length);

  reconstruction::MemoryJournal repair_journal;
  replacement::MemoryPlanLedger plan_ledger;
  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(fixture.plan);
  reconstruction::Executor executor(repair_journal, store, locator);
  replacement::Coordinator coordinator(plan_ledger, executor);

  auto reconstructed = coordinator.advance(
      fixture.plan, fixture.snapshot,
      reconstruction_support::unlimited_grant());
  CHECK(reconstructed && reconstructed.phase ==
                             reconstruction::Phase::reconstructed);
  CHECK(store.calls == 0 && locator.calls == 0);
  auto sealed = coordinator.advance(fixture.plan, fixture.snapshot,
                                    reconstruction_support::unlimited_grant());
  CHECK(sealed && sealed.phase == reconstruction::Phase::sealed);
  CHECK(store.physical_mutations == 1 && locator.calls == 0);
  CHECK(store.receipts.at(100).storage_node_uuid ==
        fixture.plan.new_identity.storage_node_uuid);
  CHECK(store.receipts.at(100).device_uuid ==
        fixture.plan.new_identity.device_uuid);
  auto committed = coordinator.advance(
      fixture.plan, fixture.snapshot,
      reconstruction_support::unlimited_grant());
  CHECK(committed && committed.locator_advanced);
  CHECK(locator.logical_mutations == 1 && !locator.policy_mismatch);
  auto complete = coordinator.advance(
      fixture.plan, fixture.snapshot,
      reconstruction_support::unlimited_grant());
  CHECK(complete && complete.outcome == replacement::Outcome::completed);
  CHECK(complete.exact_policy_restored && complete.completed_tasks == 1);
  auto replay = coordinator.advance(fixture.plan, fixture.snapshot, {});
  CHECK(replay &&
        replay.outcome == replacement::Outcome::already_complete);
  CHECK(store.physical_mutations == 1 && locator.logical_mutations == 1);
}

template <class Mutation>
void rejected_before_physical_mutation(replacement::Errc expected,
                                       Mutation mutation,
                                       std::uint8_t plan_seed) {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::xor_2_1_v1,
                                  static_cast<std::uint8_t>(30 + plan_seed),
                                  plan_seed,
                                  200 + plan_seed);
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
  CHECK(!report);
  CHECK(report.error == expected);
  CHECK(store.calls == 0 && store.physical_mutations == 0);
  CHECK(locator.calls == 0 && locator.logical_mutations == 0);
}

void stale_mismatched_and_under_resourced_plans_fail_closed() {
  rejected_before_physical_mutation(
      replacement::Errc::stale_topology,
      [](auto& fixture) { ++fixture.plan.topology_epoch; }, 2);
  rejected_before_physical_mutation(
      replacement::Errc::old_identity_not_frozen,
      [](auto& fixture) {
        fixture.snapshot.devices[0].frozen = false;
        fixture.plan.topology_fingerprint =
            replacement::fingerprint(fixture.snapshot);
      },
      3);
  rejected_before_physical_mutation(
      replacement::Errc::target_ineligible,
      [](auto& fixture) {
        fixture.snapshot.devices[1].eligible = false;
        fixture.plan.topology_fingerprint =
            replacement::fingerprint(fixture.snapshot);
      },
      4);
  rejected_before_physical_mutation(
      replacement::Errc::insufficient_capacity,
      [](auto& fixture) {
        fixture.snapshot.devices[1].free_bytes = 0;
        fixture.plan.topology_fingerprint =
            replacement::fingerprint(fixture.snapshot);
      },
      5);
  rejected_before_physical_mutation(
      replacement::Errc::insufficient_repair_reserve,
      [](auto& fixture) {
        fixture.snapshot.devices[1].urgent_repair_bytes = 0;
        fixture.plan.topology_fingerprint =
            replacement::fingerprint(fixture.snapshot);
      },
      6);
  rejected_before_physical_mutation(
      replacement::Errc::failure_domain_conflict,
      [](auto& fixture) {
        const auto& survivor = fixture.plan.tasks[0].expected.shards[1];
        fixture.plan.new_identity.storage_node_uuid =
            survivor.storage_node_uuid;
        fixture.plan.tasks[0].target.storage_node_uuid =
            survivor.storage_node_uuid;
        fixture.snapshot.devices[1].identity = fixture.plan.new_identity;
        fixture.plan.topology_fingerprint =
            replacement::fingerprint(fixture.snapshot);
      },
      7);
  rejected_before_physical_mutation(
      replacement::Errc::source_verification_failed,
      [](auto& fixture) {
        fixture.plan.tasks[0].candidates[1]->payload[0] ^= 0x80U;
      },
      8);

  auto fixture = support::fixture(harnessfs::codec::MatrixId::rep2_v1,
                                  39, 9, 209);
  reconstruction::MemoryJournal repair_journal;
  replacement::MemoryPlanLedger plan_ledger;
  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(fixture.plan);
  reconstruction::Executor executor(repair_journal, store, locator);
  replacement::Coordinator coordinator(plan_ledger, executor);
  const auto report = coordinator.advance(fixture.plan, fixture.snapshot, {});
  CHECK(!report);
  CHECK(report.error ==
        replacement::Errc::insufficient_execution_resources);
  CHECK(store.calls == 0 && locator.calls == 0);
}

void completed_actions_reject_replay_and_plan_id_rebinding() {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::rep3_v1,
                                  50, 10, 300);
  reconstruction::MemoryJournal repair_journal;
  replacement::MemoryPlanLedger plan_ledger;
  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(fixture.plan);
  reconstruction::Executor executor(repair_journal, store, locator);
  replacement::Coordinator coordinator(plan_ledger, executor);
  CHECK(support::drive(coordinator, fixture.plan, fixture.snapshot));
  CHECK(store.physical_mutations == 1 && locator.logical_mutations == 1);

  auto replay = fixture.plan;
  replay.plan_id = verify_support::digest(11);
  replay.tasks[0].operation_id = 301;
  locator.register_plan(replay);
  auto rejected = coordinator.advance(
      replay, fixture.snapshot, reconstruction_support::unlimited_grant());
  CHECK(!rejected && rejected.error == replacement::Errc::replayed_plan);
  CHECK(store.physical_mutations == 1 && locator.logical_mutations == 1);

  auto rebound = fixture.plan;
  rebound.tasks[0].operation_id = 302;
  locator.register_plan(rebound);
  rejected = coordinator.advance(
      rebound, fixture.snapshot, reconstruction_support::unlimited_grant());
  CHECK(!rejected && rejected.error == replacement::Errc::plan_conflict);
  CHECK(store.physical_mutations == 1 && locator.logical_mutations == 1);
}

void complete_inventory_restores_mixed_record_policies() {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::rep2_v1,
                                  70, 13, 500);
  auto second = support::fixture(harnessfs::codec::MatrixId::xor_2_1_v1,
                                 71, 13, 501);
  fixture.plan.tasks.push_back(second.plan.tasks[0]);
  fixture.snapshot.affected_shards.push_back(
      second.snapshot.affected_shards[0]);
  for (const auto& device : second.snapshot.devices) {
    const bool already_present = std::any_of(
        fixture.snapshot.devices.begin(), fixture.snapshot.devices.end(),
        [&](const auto& current) {
          return current.identity == device.identity;
        });
    if (!already_present) fixture.snapshot.devices.push_back(device);
  }
  fixture.plan.topology_fingerprint =
      replacement::fingerprint(fixture.snapshot);
  const auto validation = replacement::validate(fixture.plan,
                                                fixture.snapshot);
  CHECK(validation && validation.affected_records == 2);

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
  CHECK(completed.completed_tasks == 2);
  CHECK(store.physical_mutations == 2 && locator.logical_mutations == 2);
  CHECK(!locator.policy_mismatch);

  auto reordered_replay = fixture.plan;
  reordered_replay.plan_id = verify_support::digest(14);
  std::reverse(reordered_replay.tasks.begin(), reordered_replay.tasks.end());
  reordered_replay.tasks[0].operation_id = 502;
  reordered_replay.tasks[1].operation_id = 503;
  locator.register_plan(reordered_replay);
  const auto rejected = coordinator.advance(
      reordered_replay, fixture.snapshot,
      reconstruction_support::unlimited_grant());
  CHECK(!rejected && rejected.error == replacement::Errc::replayed_plan);
  CHECK(store.physical_mutations == 2 && locator.logical_mutations == 2);
}

void daemon_and_leader_restart_resume_durable_plan() {
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-replacement-contract-" +
                     std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
  auto fixture = support::fixture(harnessfs::codec::MatrixId::pq_2_2_v1,
                                  60, 12, 400, 2, true);
  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(fixture.plan);

  replacement::AdvanceReport report;
  for (int restart = 0; restart != 4; ++restart) {
    auto repair_journal =
        reconstruction::FileJournal::open(root / "repair-journal");
    auto plan_ledger =
        replacement::FilePlanLedger::open(root / "plan-ledger");
    CHECK(repair_journal && plan_ledger);
    if (!repair_journal || !plan_ledger) break;
    reconstruction::Executor executor(*repair_journal.value(), store, locator);
    replacement::Coordinator coordinator(*plan_ledger.value(), executor);
    report = coordinator.advance(
        fixture.plan, fixture.snapshot,
        reconstruction_support::unlimited_grant());
    CHECK(report);
  }
  CHECK(report.outcome == replacement::Outcome::completed);
  CHECK(report.exact_policy_restored);
  CHECK(store.physical_mutations == 1 && locator.logical_mutations == 1);
  {
    auto repair_journal =
        reconstruction::FileJournal::open(root / "repair-journal");
    auto plan_ledger =
        replacement::FilePlanLedger::open(root / "plan-ledger");
    CHECK(repair_journal && plan_ledger);
    if (repair_journal && plan_ledger) {
      reconstruction::Executor executor(*repair_journal.value(), store,
                                        locator);
      replacement::Coordinator coordinator(*plan_ledger.value(), executor);
      const auto idempotent = coordinator.advance(fixture.plan,
                                                  fixture.snapshot, {});
      CHECK(idempotent && idempotent.outcome ==
                              replacement::Outcome::already_complete);
    }
  }
  std::filesystem::remove_all(root, ignored);
}

}  // namespace

int main() {
  positive_plan_binds_identities_and_restores_exact_policy();
  stale_mismatched_and_under_resourced_plans_fail_closed();
  completed_actions_reject_replay_and_plan_id_rebinding();
  complete_inventory_restores_mixed_record_policies();
  daemon_and_leader_restart_resume_durable_plan();
  return failures == 0 ? 0 : 1;
}
