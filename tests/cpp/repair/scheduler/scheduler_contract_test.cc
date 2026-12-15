#include <harnessfs/repair/scheduler/scheduler.hpp>

#include "../reconstruction/test_support.hpp"

#include <array>
#include <iostream>
#include <string>
#include <string_view>

namespace reconstruction = harnessfs::repair::reconstruction;
namespace scheduler = harnessfs::repair::scheduler;
namespace support = harnessfs::repair::reconstruction::test_support;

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

scheduler::FrozenLimits limits(std::uint32_t concurrency = 2) {
  return {100,
          64U * 1024U * 1024U,
          64,
          16,
          concurrency,
          16U * 1024U * 1024U,
          16U * 1024U * 1024U};
}

scheduler::ResourceSnapshot resources(std::uint64_t window = 1,
                                      std::uint32_t concurrency = 8) {
  return {window * limits().window_duration_ticks,
          64U * 1024U * 1024U,
          64,
          16,
          concurrency,
          0,
          16U * 1024U * 1024U,
          16U * 1024U * 1024U};
}

void available_resources_gate_progress_without_losing_work() {
  auto fixture = support::task(harnessfs::codec::MatrixId::rep3_v1,
                               1, 1001);
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto created = scheduler::Scheduler::create(limits(), executor, journal);
  CHECK(created);
  if (!created) return;
  auto repair_scheduler = std::move(created).value();

  auto none = resources();
  none.available_bytes = 0;
  none.available_read_ios = 0;
  none.available_inflight_bytes = 0;
  auto waiting = repair_scheduler.run(
      std::span<const reconstruction::RepairTask>(&fixture.task, 1), none);
  CHECK(waiting);
  CHECK(waiting.value().advanced_jobs == 0);
  CHECK(waiting.value().waiting_jobs == 1);
  CHECK(waiting.value().dispatches[0].wait_reason ==
        scheduler::WaitReason::resources_unavailable);
  CHECK(waiting.value().durable_budget.bytes_used == 0);

  auto advanced = repair_scheduler.run(
      std::span<const reconstruction::RepairTask>(&fixture.task, 1),
      resources());
  CHECK(advanced);
  CHECK(advanced.value().advanced_jobs == 1);
  CHECK(advanced.value().dispatches[0].result);
  CHECK(advanced.value().dispatches[0].result->phase ==
        reconstruction::Phase::reconstructed);
  CHECK(advanced.value().durable_budget.bytes_used > 0);
  CHECK(store.calls == 0);
}

void frozen_rate_and_concurrency_never_exceed_their_ceilings() {
  std::array fixtures{
      support::task(harnessfs::codec::MatrixId::rep3_v1, 2, 1101),
      support::task(harnessfs::codec::MatrixId::rep3_v1, 3, 1102),
      support::task(harnessfs::codec::MatrixId::rep3_v1, 4, 1103),
      support::task(harnessfs::codec::MatrixId::rep3_v1, 5, 1104),
  };
  std::array<reconstruction::RepairTask, 4> tasks;
  for (std::size_t index = 0; index != tasks.size(); ++index) {
    tasks[index] = fixtures[index].task;
  }
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto two_at_once = std::move(
      scheduler::Scheduler::create(limits(2), executor, journal)).value();
  auto first = two_at_once.run(tasks, resources());
  CHECK(first);
  CHECK(first.value().advanced_jobs == 2);
  CHECK(first.value().waiting_jobs == 2);
  for (const auto& dispatch : first.value().dispatches) {
    if (!dispatch.result) {
      CHECK(dispatch.wait_reason == scheduler::WaitReason::concurrency_ceiling);
    }
  }

  reconstruction::MemoryJournal rate_journal;
  support::IdempotentShardStore rate_store;
  support::IdempotentLocator rate_locator;
  reconstruction::Executor rate_executor(rate_journal, rate_store,
                                         rate_locator,
                                         harnessfs::repair::verify::
                                             test_support::erasure_codec());
  auto rate_limits = limits(4);
  rate_limits.maximum_read_ios_per_window = 6;
  auto rate_scheduler = std::move(scheduler::Scheduler::create(
      rate_limits, rate_executor, rate_journal)).value();
  auto rate_run = rate_scheduler.run(tasks, resources(10));
  CHECK(rate_run);
  CHECK(rate_run.value().advanced_jobs == 3);
  CHECK(rate_run.value().waiting_jobs == 1);
  CHECK(rate_run.value().durable_budget.read_ios_used == 6);
  CHECK(rate_run.value().dispatches.back().wait_reason ==
        scheduler::WaitReason::frozen_rate_ceiling);

  auto replacement = std::move(scheduler::Scheduler::create(
      rate_limits, rate_executor, rate_journal)).value();
  auto same_window = replacement.run(tasks, resources(10));
  CHECK(same_window);
  CHECK(same_window.value().durable_budget.read_ios_used == 6);
  auto new_window = replacement.run(tasks, resources(11));
  CHECK(new_window);
  CHECK(new_window.value().advanced_jobs > 0);
  CHECK(new_window.value().durable_budget.window_id == 11);
  CHECK(new_window.value().durable_budget.read_ios_used <= 6);
}

void reserve_is_required_before_any_seal() {
  auto fixture = support::task(harnessfs::codec::MatrixId::pq_2_2_v1,
                               6, 1201);
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto repair_scheduler = std::move(
      scheduler::Scheduler::create(limits(1), executor, journal)).value();
  CHECK(repair_scheduler.run(
      std::span<const reconstruction::RepairTask>(&fixture.task, 1),
      resources(20, 1)));

  auto no_reserve = resources(20, 1);
  no_reserve.urgent_reserve_available_bytes = 0;
  auto waiting = repair_scheduler.run(
      std::span<const reconstruction::RepairTask>(&fixture.task, 1),
      no_reserve);
  CHECK(waiting);
  CHECK(waiting.value().advanced_jobs == 0);
  CHECK(waiting.value().dispatches[0].wait_reason ==
        scheduler::WaitReason::resources_unavailable);
  CHECK(store.calls == 0);

  auto sealed = repair_scheduler.run(
      std::span<const reconstruction::RepairTask>(&fixture.task, 1),
      resources(20, 1));
  CHECK(sealed);
  CHECK(sealed.value().advanced_jobs == 1);
  CHECK(store.physical_mutations == 1);
  CHECK(sealed.value().durable_budget.reserve_bytes_used ==
        fixture.original_stripe.shards[0].size());
  CHECK(sealed.value().durable_budget.reserve_bytes_used <=
        limits().urgent_reserve_ceiling_bytes);
}

void a_large_waiter_does_not_block_fitting_work() {
  const std::string large_payload(1024, 'x');
  auto large = support::task(harnessfs::codec::MatrixId::rep3_v1,
                             7, 1301, 0, large_payload);
  auto small = support::task(harnessfs::codec::MatrixId::rep3_v1,
                             8, 1302, 0, "tiny");
  std::array tasks{large.task, small.task};
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto repair_scheduler = std::move(
      scheduler::Scheduler::create(limits(2), executor, journal)).value();
  auto constrained = resources(30, 2);
  constrained.available_bytes = 16;
  auto report = repair_scheduler.run(tasks, constrained);
  CHECK(report);
  CHECK(report.value().advanced_jobs == 1);
  CHECK(report.value().waiting_jobs == 1);
  CHECK(report.value().dispatches[0].operation_id == large.task.operation_id);
  CHECK(report.value().dispatches[0].wait_reason ==
        scheduler::WaitReason::resources_unavailable);
  CHECK(report.value().dispatches[1].operation_id == small.task.operation_id);
  CHECK(report.value().dispatches[1].result);
  CHECK(report.value().dispatches[1].result->phase ==
        reconstruction::Phase::reconstructed);
}

void frozen_inflight_bytes_bound_each_dispatch_batch() {
  const std::string maximum_payload(scheduler::kMaximumRecordBytes, 'm');
  auto first = support::task(harnessfs::codec::MatrixId::rep2_v1,
                             11, 1351, 0, maximum_payload);
  auto second = support::task(harnessfs::codec::MatrixId::rep2_v1,
                              12, 1352, 0, maximum_payload);
  std::array tasks{first.task, second.task};
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto bounded = limits(2);
  bounded.maximum_inflight_bytes = scheduler::kMaximumRecordBytes;
  auto repair_scheduler = std::move(scheduler::Scheduler::create(
      bounded, executor, journal)).value();
  auto report = repair_scheduler.run(tasks, resources(35, 2));
  CHECK(report);
  CHECK(report.value().advanced_jobs == 1);
  CHECK(report.value().waiting_jobs == 1);
  CHECK(report.value().dispatches[1].wait_reason ==
        scheduler::WaitReason::resources_unavailable);
}

void restart_is_idempotent_and_configuration_is_frozen() {
  auto fixture = support::task(harnessfs::codec::MatrixId::xor_3_1_v1,
                               9, 1401);
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto configured = limits(1);
  {
    auto daemon = std::move(scheduler::Scheduler::create(
        configured, executor, journal)).value();
    CHECK(daemon.run(
        std::span<const reconstruction::RepairTask>(&fixture.task, 1),
        resources(40, 1)));
  }
  {
    auto leader = std::move(scheduler::Scheduler::create(
        configured, executor, journal)).value();
    CHECK(leader.run(
        std::span<const reconstruction::RepairTask>(&fixture.task, 1),
        resources(40, 1)));
    CHECK(store.physical_mutations == 1);
    CHECK(leader.run(
        std::span<const reconstruction::RepairTask>(&fixture.task, 1),
        resources(40, 1)));
    CHECK(locator.logical_mutations == 1);
    auto replay = leader.run(
        std::span<const reconstruction::RepairTask>(&fixture.task, 1),
        resources(40, 1));
    CHECK(replay);
    CHECK(store.physical_mutations == 1);
    CHECK(locator.logical_mutations == 1);

    auto stale = leader.run(
        std::span<const reconstruction::RepairTask>(&fixture.task, 1),
        resources(39, 1));
    CHECK(!stale);
    CHECK(stale.error() == scheduler::Errc::stale_window);
  }
  auto changed = configured;
  ++changed.maximum_bytes_per_window;
  auto incompatible = std::move(scheduler::Scheduler::create(
      changed, executor, journal)).value();
  auto rejected = incompatible.run(
      std::span<const reconstruction::RepairTask>(&fixture.task, 1),
      resources(41, 1));
  CHECK(!rejected);
  CHECK(rejected.error() == scheduler::Errc::frozen_limits_changed);
}

void malformed_ceilings_and_task_sets_fail_closed() {
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto too_slow = limits();
  too_slow.maximum_bytes_per_window =
      scheduler::kMinimumProgressBytesPerWindow - 1;
  CHECK(!scheduler::Scheduler::create(too_slow, executor, journal));
  auto too_small = limits();
  too_small.maximum_inflight_bytes = scheduler::kMaximumRecordBytes - 1;
  CHECK(!scheduler::Scheduler::create(too_small, executor, journal));
  auto duplicate = support::task(harnessfs::codec::MatrixId::rep2_v1,
                                 10, 1501);
  std::array duplicate_tasks{duplicate.task, duplicate.task};
  auto valid = std::move(
      scheduler::Scheduler::create(limits(), executor, journal)).value();
  auto rejected = valid.run(duplicate_tasks, resources(50));
  CHECK(!rejected);
  CHECK(rejected.error() == scheduler::Errc::invalid_task_set);
}

void zero_remaining_parity_preempts_protected_stripes() {
  // protected_task (rep3_v1, 1 lost -> 1 remaining parity) has lower op id
  // than critical_task (pq_2_2_v1, 2 lost -> 0 remaining parity).
  auto protected_task = support::task(harnessfs::codec::MatrixId::rep3_v1,
                                      13, 1601, 0);
  auto critical_task = support::task(harnessfs::codec::MatrixId::pq_2_2_v1,
                                     14, 1602, 0);
  critical_task.task.candidates[1].reset();
  auto second_critical = support::task(harnessfs::codec::MatrixId::rep2_v1,
                                       15, 1603, 0);

  std::array tasks{protected_task.task, critical_task.task,
                   second_critical.task};
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto repair_scheduler =
      std::move(scheduler::Scheduler::create(limits(1), executor, journal))
          .value();

  auto first = repair_scheduler.run(tasks, resources(60, 1));
  CHECK(first);
  CHECK(first.value().advanced_jobs == 1);
  CHECK(first.value().dispatches[0].operation_id ==
        critical_task.task.operation_id);
  CHECK(first.value().dispatches[0].result);
  CHECK(first.value().dispatches.back().operation_id ==
        protected_task.task.operation_id);
  CHECK(first.value().dispatches.back().wait_reason ==
        scheduler::WaitReason::concurrency_ceiling);

  // Round-robin within the 0-parity tier advances second_critical next, still
  // ahead of the 1-parity protected_task.
  auto second = repair_scheduler.run(tasks, resources(61, 1));
  CHECK(second);
  CHECK(second.value().advanced_jobs == 1);
  CHECK(second.value().dispatches[0].operation_id ==
        second_critical.task.operation_id);
  CHECK(second.value().dispatches[0].result);
}

void cross_tier_opportunistic_dispatch_preserves_zero_parity_round_robin() {
  const std::string big_payload(1000, 'b');
  const std::string small_payload(10, 's');
  // 0-parity tier: op=100 (1000B), op=200 (1000B); 1-parity tier: op=50 (10B).
  auto zero_a = support::task(harnessfs::codec::MatrixId::rep2_v1, 20, 100, 0,
                              big_payload);
  auto zero_b = support::task(harnessfs::codec::MatrixId::rep2_v1, 21, 200, 0,
                              big_payload);
  auto one_p = support::task(harnessfs::codec::MatrixId::rep3_v1, 22, 50, 0,
                             small_payload);

  std::array tasks{zero_a.task, zero_b.task, one_p.task};
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor(journal, store, locator,
                                   harnessfs::repair::verify::test_support::
                                       erasure_codec());
  auto repair_scheduler =
      std::move(scheduler::Scheduler::create(limits(2), executor, journal))
          .value();

  auto snap = resources(70, 2);
  snap.available_bytes = 1500;
  auto tick1 = repair_scheduler.run(tasks, snap);
  CHECK(tick1);
  CHECK(tick1.value().advanced_jobs == 2);
  CHECK(tick1.value().dispatches[0].operation_id == 100);
  CHECK(tick1.value().dispatches[0].result);
  CHECK(tick1.value().dispatches[1].operation_id == 200);
  CHECK(!tick1.value().dispatches[1].result);
  CHECK(tick1.value().dispatches[2].operation_id == 50);
  CHECK(tick1.value().dispatches[2].result);

  snap.now_tick = 71 * limits(2).window_duration_ticks;
  auto tick2 = repair_scheduler.run(tasks, snap);
  CHECK(tick2);
  CHECK(tick2.value().dispatches.size() == 3);
  CHECK(tick2.value().dispatches[0].operation_id == 200);
  CHECK(tick2.value().dispatches[0].result);
}

}  // namespace

int main() {
  available_resources_gate_progress_without_losing_work();
  frozen_rate_and_concurrency_never_exceed_their_ceilings();
  reserve_is_required_before_any_seal();
  a_large_waiter_does_not_block_fitting_work();
  frozen_inflight_bytes_bound_each_dispatch_batch();
  restart_is_idempotent_and_configuration_is_frozen();
  malformed_ceilings_and_task_sets_fail_closed();
  zero_remaining_parity_preempts_protected_stripes();
  cross_tier_opportunistic_dispatch_preserves_zero_parity_round_robin();
  return failures == 0 ? 0 : 1;
}
