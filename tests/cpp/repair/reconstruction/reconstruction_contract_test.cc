#include <harnessfs/repair/reconstruction/reconstruction.hpp>

#include "test_support.hpp"

#include <array>
#include <bit>
#include <filesystem>
#include <iostream>
#include <string_view>
#include <unistd.h>

namespace reconstruction = harnessfs::repair::reconstruction;
namespace support = harnessfs::repair::reconstruction::test_support;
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

constexpr std::array kAllLayouts{
    harnessfs::codec::MatrixId::rep2_v1,
    harnessfs::codec::MatrixId::rep3_v1,
    harnessfs::codec::MatrixId::xor_2_1_v1,
    harnessfs::codec::MatrixId::xor_3_1_v1,
    harnessfs::codec::MatrixId::xor_4_1_v1,
    harnessfs::codec::MatrixId::pq_2_2_v1,
    harnessfs::codec::MatrixId::pq_3_2_v1,
    harnessfs::codec::MatrixId::pq_4_2_v1,
};

void advance_to_completion(reconstruction::Executor& executor,
                           const reconstruction::RepairTask& task) {
  for (int step = 0; step != 3; ++step) {
    auto result = executor.advance(task, support::unlimited_grant());
    CHECK(result);
  }
}

void every_hot_cold_loss_reconstructs_the_original_root() {
  std::uint64_t operation = 1;
  std::uint8_t seed = 1;
  for (const auto matrix : kAllLayouts) {
    const auto geometry = harnessfs::codec::geometry(matrix).value();
    const auto assignment_count = 1U << geometry.total_shards();
    for (unsigned missing = 1; missing != assignment_count; ++missing) {
      if (std::popcount(missing) > geometry.parity_shards) continue;
      for (std::uint8_t lost = 0; lost != geometry.total_shards(); ++lost) {
        if ((missing & (1U << lost)) == 0) continue;
        auto fixture = support::task(matrix, seed++, operation++, lost);
        for (std::uint8_t shard = 0; shard != geometry.total_shards(); ++shard) {
          if ((missing & (1U << shard)) != 0) {
            fixture.task.candidates[shard].reset();
          }
        }
        reconstruction::MemoryJournal journal;
        support::IdempotentShardStore store;
        support::IdempotentLocator locator;
        reconstruction::Executor executor(journal, store, locator);
        advance_to_completion(executor, fixture.task);
        CHECK(store.physical_mutations == 1);
        CHECK(locator.logical_mutations == 1);
        CHECK(store.payloads.at(fixture.task.operation_id) ==
              fixture.original_stripe.shards[lost]);

        std::vector<std::optional<harnessfs::codec::Shard>> repaired;
        for (std::uint8_t shard = 0; shard != geometry.total_shards(); ++shard) {
          if ((missing & (1U << shard)) == 0) {
            repaired.emplace_back(fixture.original_stripe.shards[shard]);
          } else {
            repaired.emplace_back(std::nullopt);
          }
        }
        repaired[lost] = store.payloads.at(fixture.task.operation_id);
        auto decoded = harnessfs::codec::decode(
            matrix, fixture.original_logical.size(), repaired);
        CHECK(decoded);
        if (decoded) {
          CHECK(harnessfs::manifest::blake3_256(decoded.value()) ==
                fixture.task.expected.content_root);
          CHECK(decoded.value() == fixture.original_logical);
        }
      }
    }
  }
}

void daemon_and_leader_restart_resume_each_durable_phase() {
  auto fixture = support::task(harnessfs::codec::MatrixId::pq_3_2_v1,
                               90, 900);
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  {
    reconstruction::Executor first(journal, store, locator);
    auto reconstructed =
        first.advance(fixture.task, support::unlimited_grant());
    CHECK(reconstructed);
    CHECK(reconstructed.value().phase == reconstruction::Phase::reconstructed);
    CHECK(store.calls == 0);
  }
  {
    reconstruction::Executor restarted(journal, store, locator);
    auto sealed = restarted.advance(fixture.task, support::unlimited_grant());
    CHECK(sealed);
    CHECK(sealed.value().phase == reconstruction::Phase::sealed);
    CHECK(store.physical_mutations == 1);
    CHECK(locator.calls == 0);
  }
  {
    reconstruction::Executor new_leader(journal, store, locator);
    auto committed =
        new_leader.advance(fixture.task, support::unlimited_grant());
    CHECK(committed);
    CHECK(committed.value().outcome == reconstruction::Outcome::completed);
    auto replay = new_leader.advance(fixture.task, {});
    CHECK(replay);
    CHECK(replay.value().outcome ==
          reconstruction::Outcome::already_complete);
    CHECK(store.physical_mutations == 1);
    CHECK(locator.logical_mutations == 1);
  }
}

void unknown_mutation_outcomes_are_idempotent() {
  auto fixture = support::task(harnessfs::codec::MatrixId::rep3_v1,
                               91, 901);
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator);
  CHECK(executor.advance(fixture.task, support::unlimited_grant()));

  store.fail_once_after_seal = true;
  auto lost_seal_reply =
      executor.advance(fixture.task, support::unlimited_grant());
  CHECK(!lost_seal_reply);
  CHECK(lost_seal_reply.error() == reconstruction::Errc::storage_unavailable);
  CHECK(store.physical_mutations == 1);
  CHECK(executor.advance(fixture.task, support::unlimited_grant()));
  CHECK(store.calls == 2);
  CHECK(store.physical_mutations == 1);

  locator.fail_once_after_commit = true;
  auto lost_commit_reply =
      executor.advance(fixture.task, support::unlimited_grant());
  CHECK(!lost_commit_reply);
  CHECK(lost_commit_reply.error() ==
        reconstruction::Errc::locator_unavailable);
  CHECK(locator.logical_mutations == 1);
  auto retried = executor.advance(fixture.task, support::unlimited_grant());
  CHECK(retried);
  CHECK(retried.value().outcome == reconstruction::Outcome::completed);
  CHECK(locator.calls == 2);
  CHECK(locator.logical_mutations == 1);
}

void unrepairable_work_stops_durably_with_exact_cause() {
  auto fixture = support::task(harnessfs::codec::MatrixId::xor_2_1_v1,
                               92, 902);
  fixture.task.candidates[1].reset();
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator);
  auto stopped = executor.advance(fixture.task, support::unlimited_grant());
  CHECK(stopped);
  CHECK(stopped.value().outcome == reconstruction::Outcome::stopped);
  CHECK(stopped.value().stop_cause ==
        reconstruction::StopCause::insufficient_verified_sources);
  auto replay = executor.advance(fixture.task, {});
  CHECK(replay);
  CHECK(replay.value().outcome == reconstruction::Outcome::already_stopped);
  CHECK(replay.value().stop_cause == stopped.value().stop_cause);
  CHECK(store.calls == 0);
  CHECK(locator.calls == 0);

  auto same_domain = support::task(
      harnessfs::codec::MatrixId::rep2_v1, 93, 903);
  same_domain.task.target.storage_node_uuid =
      same_domain.task.expected.shards[1].storage_node_uuid;
  auto rejected = executor.advance(same_domain.task,
                                   support::unlimited_grant());
  CHECK(rejected);
  CHECK(rejected.value().stop_cause ==
        reconstruction::StopCause::ineligible_failure_domain);

  auto bad_receipt = support::task(
      harnessfs::codec::MatrixId::rep2_v1, 94, 904);
  support::IdempotentShardStore faulty_store;
  faulty_store.return_bad_receipt = true;
  reconstruction::Executor faulty(journal, faulty_store, locator);
  CHECK(faulty.advance(bad_receipt.task, support::unlimited_grant()));
  auto receipt_stop =
      faulty.advance(bad_receipt.task, support::unlimited_grant());
  CHECK(receipt_stop);
  CHECK(receipt_stop.value().stop_cause ==
        reconstruction::StopCause::sealed_receipt_mismatch);
  CHECK(locator.committed.count(bad_receipt.task.operation_id) == 0);
}

void grants_and_operation_identity_fail_closed() {
  auto fixture = support::task(harnessfs::codec::MatrixId::rep2_v1,
                               95, 905);
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator);
  auto cost = executor.next_cost(fixture.task);
  CHECK(cost);
  auto denied = executor.advance(fixture.task, {});
  CHECK(!denied);
  CHECK(denied.error() == reconstruction::Errc::insufficient_grant);
  CHECK(store.calls == 0);
  CHECK(executor.advance(fixture.task, support::unlimited_grant()));
  auto conflicting = fixture.task;
  ++conflicting.target.layout_epoch;
  auto conflict = executor.advance(conflicting, support::unlimited_grant());
  CHECK(!conflict);
  CHECK(conflict.error() == reconstruction::Errc::operation_conflict);
}

void file_journal_survives_reopen_and_preserves_budget() {
  const auto directory = std::filesystem::temp_directory_path() /
                         ("hfs-repair-journal-" +
                          std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);
  auto fixture = support::task(harnessfs::codec::MatrixId::pq_2_2_v1,
                               96, 906);
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::BudgetCheckpoint expected_budget;
  expected_budget.limits_fingerprint = verify_support::digest(11);
  expected_budget.window_id = 7;
  expected_budget.bytes_used = 123;
  expected_budget.read_ios_used = 4;
  expected_budget.last_operation_id = fixture.task.operation_id;
  expected_budget.sequence = 2;
  {
    auto opened = reconstruction::FileJournal::open(directory);
    CHECK(opened);
    if (!opened) return;
    reconstruction::Executor executor(*opened.value(), store, locator);
    CHECK(executor.advance(fixture.task, support::unlimited_grant()));
    CHECK(opened.value()->store_budget(expected_budget));
  }
  {
    auto reopened = reconstruction::FileJournal::open(directory);
    CHECK(reopened);
    if (!reopened) return;
    auto progress = reopened.value()->load_progress(fixture.task.operation_id);
    CHECK(progress);
    CHECK(progress.value());
    if (progress && progress.value()) {
      CHECK(progress.value()->phase == reconstruction::Phase::reconstructed);
    }
    auto budget = reopened.value()->load_budget();
    CHECK(budget);
    CHECK(budget.value());
    if (budget && budget.value()) CHECK(*budget.value() == expected_budget);
    reconstruction::Executor executor(*reopened.value(), store, locator);
    CHECK(executor.advance(fixture.task, support::unlimited_grant()));
  }
  std::filesystem::remove_all(directory, ignored);
}

}  // namespace

int main() {
  every_hot_cold_loss_reconstructs_the_original_root();
  daemon_and_leader_restart_resume_each_durable_phase();
  unknown_mutation_outcomes_are_idempotent();
  unrepairable_work_stops_durably_with_exact_cause();
  grants_and_operation_identity_fail_closed();
  file_journal_survives_reopen_and_preserves_budget();
  return failures == 0 ? 0 : 1;
}
