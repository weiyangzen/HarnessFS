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
  const auto checked = replacement::validate(fixture.plan, fixture.snapshot,
                                             verify_support::erasure_codec());
  CHECK(checked);
  CHECK(checked.required_bytes ==
        fixture.plan.tasks[0].expected.shards[0].payload_length);

  reconstruction::MemoryJournal repair_journal;
  replacement::MemoryPlanLedger plan_ledger;
  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(fixture.plan);
  reconstruction::Executor executor(repair_journal, store, locator,
                                   verify_support::erasure_codec());
  replacement::Coordinator coordinator(plan_ledger, executor,
                                       verify_support::erasure_codec());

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
  reconstruction::Executor executor(repair_journal, store, locator,
                                   verify_support::erasure_codec());
  replacement::Coordinator coordinator(plan_ledger, executor,
                                       verify_support::erasure_codec());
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
  reconstruction::Executor executor(repair_journal, store, locator,
                                   verify_support::erasure_codec());
  replacement::Coordinator coordinator(plan_ledger, executor,
                                       verify_support::erasure_codec());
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
  reconstruction::Executor executor(repair_journal, store, locator,
                                   verify_support::erasure_codec());
  replacement::Coordinator coordinator(plan_ledger, executor,
                                       verify_support::erasure_codec());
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
  const auto validation = replacement::validate(
      fixture.plan, fixture.snapshot, verify_support::erasure_codec());
  CHECK(validation && validation.affected_records == 2);

  reconstruction::MemoryJournal repair_journal;
  replacement::MemoryPlanLedger plan_ledger;
  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(fixture.plan);
  reconstruction::Executor executor(repair_journal, store, locator,
                                   verify_support::erasure_codec());
  replacement::Coordinator coordinator(plan_ledger, executor,
                                       verify_support::erasure_codec());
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
    reconstruction::Executor executor(*repair_journal.value(), store, locator,
                                     verify_support::erasure_codec());
    replacement::Coordinator coordinator(*plan_ledger.value(), executor,
                                         verify_support::erasure_codec());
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
                                        locator,
                                        verify_support::erasure_codec());
      replacement::Coordinator coordinator(*plan_ledger.value(), executor,
                                           verify_support::erasure_codec());
      const auto idempotent = coordinator.advance(fixture.plan,
                                                  fixture.snapshot, {});
      CHECK(idempotent && idempotent.outcome ==
                              replacement::Outcome::already_complete);
    }
  }
  std::size_t state_files = 0;
  for (const auto& entry :
       std::filesystem::recursive_directory_iterator(root)) {
    if (entry.path().extension() == ".state") ++state_files;
  }
  CHECK(state_files == 0);
  std::filesystem::remove_all(root, ignored);
}

void resumable_replacement_survives_live_epoch_capacity_and_shrinking_set() {
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-replacement-resume-" +
                     std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);

  auto first = support::fixture(harnessfs::codec::MatrixId::rep2_v1,
                                80, 15, 600);
  auto second = support::fixture(harnessfs::codec::MatrixId::xor_2_1_v1,
                                 81, 15, 601);
  first.plan.tasks.push_back(second.plan.tasks[0]);
  first.snapshot.affected_shards.push_back(second.snapshot.affected_shards[0]);
  for (const auto& device : second.snapshot.devices) {
    const bool present = std::any_of(
        first.snapshot.devices.begin(), first.snapshot.devices.end(),
        [&](const auto& d) { return d.identity == device.identity; });
    if (!present) first.snapshot.devices.push_back(device);
  }
  const auto task0_bytes =
      first.plan.tasks[0].expected.shards[0].payload_length;
  const auto task1_bytes =
      first.plan.tasks[1].expected.shards[0].payload_length;
  for (auto& d : first.snapshot.devices) {
    if (d.identity == first.plan.new_identity) {
      d.free_bytes = task0_bytes + task1_bytes;
      d.urgent_repair_bytes = task0_bytes + task1_bytes;
    }
  }
  first.plan.topology_fingerprint = replacement::fingerprint(first.snapshot);

  reconstruction_support::IdempotentShardStore store;
  support::PolicyLocator locator;
  locator.register_plan(first.plan);

  // Reject invalid initial plan before polluting PlanLedger.
  {
    auto repair_journal =
        reconstruction::FileJournal::open(root / "repair-journal");
    auto plan_ledger =
        replacement::FilePlanLedger::open(root / "plan-ledger");
    CHECK(repair_journal && plan_ledger);
    auto bad_snapshot = first.snapshot;
    bad_snapshot.devices[1].free_bytes = 0;
    reconstruction::Executor executor(*repair_journal.value(), store, locator,
                                     verify_support::erasure_codec());
    replacement::Coordinator coordinator(*plan_ledger.value(), executor,
                                         verify_support::erasure_codec());
    auto rejected = coordinator.advance(
        first.plan, bad_snapshot, reconstruction_support::unlimited_grant());
    CHECK(!rejected &&
          rejected.error == replacement::Errc::stale_topology);
  }

  // Advance task 0 through committed.
  {
    auto repair_journal =
        reconstruction::FileJournal::open(root / "repair-journal");
    auto plan_ledger =
        replacement::FilePlanLedger::open(root / "plan-ledger");
    CHECK(repair_journal && plan_ledger);
    reconstruction::Executor executor(*repair_journal.value(), store, locator,
                                     verify_support::erasure_codec());
    replacement::Coordinator coordinator(*plan_ledger.value(), executor,
                                         verify_support::erasure_codec());
    for (int step = 0; step != 3; ++step) {
      auto rep = coordinator.advance(first.plan, first.snapshot,
                                     reconstruction_support::unlimited_grant());
      CHECK(rep && rep.outcome == replacement::Outcome::progressed);
    }
    CHECK(locator.logical_mutations == 1);
  }

  // Live cluster evolves: topology_epoch advances, committed task 0 leaves
  // affected_shards, and new_identity free/urgent bytes shrink to task1_bytes.
  auto live_snapshot = first.snapshot;
  live_snapshot.topology_epoch += 3;
  live_snapshot.affected_shards.erase(live_snapshot.affected_shards.begin());
  for (auto& d : live_snapshot.devices) {
    if (d.identity == first.plan.new_identity) {
      d.free_bytes = task1_bytes;
      d.urgent_repair_bytes = task1_bytes;
    }
  }

  replacement::AdvanceReport final_report;
  {
    auto repair_journal =
        reconstruction::FileJournal::open(root / "repair-journal");
    auto plan_ledger =
        replacement::FilePlanLedger::open(root / "plan-ledger");
    CHECK(repair_journal && plan_ledger);
    reconstruction::Executor executor(*repair_journal.value(), store, locator,
                                     verify_support::erasure_codec());
    replacement::Coordinator coordinator(*plan_ledger.value(), executor,
                                         verify_support::erasure_codec());
    final_report = support::drive(coordinator, first.plan, live_snapshot);
    CHECK(final_report &&
          final_report.outcome == replacement::Outcome::completed);
    CHECK(final_report.exact_policy_restored);
    CHECK(store.physical_mutations == 2 && locator.logical_mutations == 2);

    ++live_snapshot.topology_epoch;
    live_snapshot.affected_shards.clear();
    const auto idempotent = coordinator.advance(first.plan, live_snapshot, {});
    CHECK(idempotent &&
          idempotent.outcome == replacement::Outcome::already_complete);
  }

  std::size_t state_files = 0;
  for (const auto& entry :
       std::filesystem::recursive_directory_iterator(root)) {
    if (entry.path().extension() == ".state") ++state_files;
  }
  CHECK(state_files == 0);
  std::filesystem::remove_all(root, ignored);
}

void file_plan_ledger_recovers_from_mid_compaction_crash() {
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-replacement-compact-crash-" +
                     std::to_string(static_cast<unsigned long>(::getpid())));
  const auto pre_reset = root / "replacement.wal.pre_reset";
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);

  auto make_digest = [](std::uint64_t tag, std::uint64_t index) {
    replacement::Digest256 out{};
    for (std::size_t i = 0; i != 8; ++i) {
      out[i] = static_cast<harnessfs::repair::verify::Byte>(tag >> (i * 8));
      out[8 + i] =
          static_cast<harnessfs::repair::verify::Byte>(index >> (i * 8));
    }
    return out;
  };

  std::uint64_t compacted_count = 0;
  {
    auto ledger_res = replacement::FilePlanLedger::open(root);
    CHECK(ledger_res);
    if (!ledger_res) return;
    auto& ledger = *ledger_res.value();
    for (std::uint64_t idx = 1; idx != 1000; ++idx) {
      const auto pid = make_digest(1, idx);
      const auto pfp = make_digest(2, idx);
      const auto afp = make_digest(3, idx);
      auto begun = ledger.begin(pid, pfp, afp);
      CHECK(begun && begun.value() == replacement::BeginState::started);
      if (std::filesystem::exists(root / "replacement.wal") &&
          std::filesystem::file_size(root / "replacement.wal") > 60ULL * 1024ULL) {
        std::filesystem::copy_file(
            root / "replacement.wal", pre_reset,
            std::filesystem::copy_options::overwrite_existing);
      }
      CHECK(ledger.complete(pid, pfp) == replacement::LedgerErrc::none);
      if (std::filesystem::exists(root / "replacement.ckpt")) {
        compacted_count = idx;
        break;
      }
    }
  }
  CHECK(compacted_count > 0);
  CHECK(std::filesystem::exists(pre_reset));
  std::filesystem::copy_file(
      pre_reset, root / "replacement.wal",
      std::filesystem::copy_options::overwrite_existing);
  std::filesystem::remove(pre_reset, ignored);

  {
    auto reopened = replacement::FilePlanLedger::open(root);
    CHECK(reopened);
    if (reopened) {
      for (std::uint64_t idx = 1; idx <= compacted_count; ++idx) {
        const auto peeked = reopened.value()->peek(
            make_digest(1, idx), make_digest(2, idx), make_digest(3, idx));
        CHECK(peeked &&
              peeked.value() == replacement::BeginState::already_complete);
      }
      const auto next = compacted_count + 1;
      CHECK(reopened.value()->begin(make_digest(1, next), make_digest(2, next),
                                    make_digest(3, next)));
      CHECK(reopened.value()->complete(
                make_digest(1, next), make_digest(2, next)) ==
            replacement::LedgerErrc::none);
    }
  }
  std::filesystem::remove_all(root, ignored);
}

void file_plan_ledger_persists_writes_after_short_or_missing_wal_reopen() {
  const auto root = std::filesystem::temp_directory_path() /
                    ("hfs-replacement-lsn-inv-" +
                     std::to_string(static_cast<unsigned long>(::getpid())));
  const auto pre_reset = root / "replacement.wal.short";
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);

  auto make_digest = [](std::uint64_t tag, std::uint64_t index) {
    replacement::Digest256 out{};
    for (std::size_t i = 0; i != 8; ++i) {
      out[i] = static_cast<harnessfs::repair::verify::Byte>(tag >> (i * 8));
      out[8 + i] =
          static_cast<harnessfs::repair::verify::Byte>(index >> (i * 8));
    }
    return out;
  };

  std::uint64_t compacted_count = 0;
  {
    auto ledger_res = replacement::FilePlanLedger::open(root);
    CHECK(ledger_res);
    if (!ledger_res) return;
    auto& ledger = *ledger_res.value();
    for (std::uint64_t idx = 1; idx != 1000; ++idx) {
      const auto pid = make_digest(1, idx);
      const auto pfp = make_digest(2, idx);
      const auto afp = make_digest(3, idx);
      auto begun = ledger.begin(pid, pfp, afp);
      CHECK(begun && begun.value() == replacement::BeginState::started);
      CHECK(ledger.complete(pid, pfp) == replacement::LedgerErrc::none);
      if (std::filesystem::exists(root / "replacement.wal")) {
        const auto sz = std::filesystem::file_size(root / "replacement.wal");
        if (sz > 40ULL * 1024ULL && sz < 50ULL * 1024ULL &&
            !std::filesystem::exists(pre_reset)) {
          std::filesystem::copy_file(
              root / "replacement.wal", pre_reset,
              std::filesystem::copy_options::overwrite_existing);
        }
      }
      if (std::filesystem::exists(root / "replacement.ckpt")) {
        compacted_count = idx;
        break;
      }
    }
  }
  CHECK(compacted_count > 0);
  CHECK(std::filesystem::exists(pre_reset));
  CHECK(std::filesystem::file_size(pre_reset) < 64ULL * 1024ULL);

  // (a) <64 KiB pre-reset WAL snapshot alongside compacted replacement.ckpt.
  std::filesystem::copy_file(
      pre_reset, root / "replacement.wal",
      std::filesystem::copy_options::overwrite_existing);
  std::filesystem::remove(pre_reset, ignored);

  const auto next_a = compacted_count + 1;
  {
    auto reopened = replacement::FilePlanLedger::open(root);
    CHECK(reopened);
    if (reopened) {
      const auto prev = reopened.value()->peek(
          make_digest(1, compacted_count), make_digest(2, compacted_count),
          make_digest(3, compacted_count));
      CHECK(prev && prev.value() == replacement::BeginState::already_complete);
      auto begun = reopened.value()->begin(
          make_digest(1, next_a), make_digest(2, next_a),
          make_digest(3, next_a));
      CHECK(begun && begun.value() == replacement::BeginState::started);
      CHECK(reopened.value()->complete(
                make_digest(1, next_a), make_digest(2, next_a)) ==
            replacement::LedgerErrc::none);
    }
  }
  {
    auto reopened2 = replacement::FilePlanLedger::open(root);
    CHECK(reopened2);
    if (reopened2) {
      const auto peeked = reopened2.value()->peek(
          make_digest(1, next_a), make_digest(2, next_a),
          make_digest(3, next_a));
      CHECK(peeked &&
            peeked.value() == replacement::BeginState::already_complete);
    }
  }

  // (b) Missing/empty WAL (last_lsn == 0 < checkpoint_lsn) alongside replacement.ckpt.
  std::filesystem::remove(root / "replacement.wal", ignored);
  const auto next_b_done = compacted_count + 2;
  const auto next_b_open = compacted_count + 3;
  {
    auto reopened = replacement::FilePlanLedger::open(root);
    CHECK(reopened);
    if (reopened) {
      const auto prev = reopened.value()->peek(
          make_digest(1, compacted_count), make_digest(2, compacted_count),
          make_digest(3, compacted_count));
      CHECK(prev && prev.value() == replacement::BeginState::already_complete);
      auto b1 = reopened.value()->begin(
          make_digest(1, next_b_done), make_digest(2, next_b_done),
          make_digest(3, next_b_done));
      CHECK(b1 && b1.value() == replacement::BeginState::started);
      CHECK(reopened.value()->complete(
                make_digest(1, next_b_done), make_digest(2, next_b_done)) ==
            replacement::LedgerErrc::none);
      auto b2 = reopened.value()->begin(
          make_digest(1, next_b_open), make_digest(2, next_b_open),
          make_digest(3, next_b_open));
      CHECK(b2 && b2.value() == replacement::BeginState::started);
    }
  }
  {
    auto reopened2 = replacement::FilePlanLedger::open(root);
    CHECK(reopened2);
    if (reopened2) {
      const auto p1 = reopened2.value()->peek(
          make_digest(1, next_b_done), make_digest(2, next_b_done),
          make_digest(3, next_b_done));
      CHECK(p1 && p1.value() == replacement::BeginState::already_complete);
      const auto p2 = reopened2.value()->peek(
          make_digest(1, next_b_open), make_digest(2, next_b_open),
          make_digest(3, next_b_open));
      CHECK(p2 && p2.value() == replacement::BeginState::resumed);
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
  resumable_replacement_survives_live_epoch_capacity_and_shrinking_set();
  file_plan_ledger_recovers_from_mid_compaction_crash();
  file_plan_ledger_persists_writes_after_short_or_missing_wal_reopen();
  return failures == 0 ? 0 : 1;
}
