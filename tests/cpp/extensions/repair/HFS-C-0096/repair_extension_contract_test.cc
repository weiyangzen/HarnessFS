#include <harnessfs/extensions/repair/dispatcher.hpp>

#include "../../../repair/reconstruction/test_support.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <iostream>
#include <limits>
#include <string_view>
#include <thread>

namespace extension = harnessfs::extensions::repair;
namespace reconstruction = harnessfs::repair::reconstruction;
namespace scheduler = harnessfs::repair::scheduler;
namespace support = harnessfs::repair::reconstruction::test_support;
namespace throttle = harnessfs::repair::throttle;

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

enum class Mode {
  normal,
  malformed,
  stale,
  failed,
  zero_lease,
  cancel_in_priority,
};

struct Context {
  Mode mode{Mode::normal};
  extension::Cancellation* cancellation{};
  std::atomic<unsigned> retains{};
  std::atomic<unsigned> releases{};
  std::atomic<unsigned> callbacks{};
  std::atomic<unsigned> active{};
  std::atomic<unsigned> maximum_active{};
  std::atomic<unsigned> progress_events{};
  std::atomic<std::uint32_t> last_verification{};
  std::atomic<hfs_repair_phase_v1> last_phase{};
};

class ActiveCall final {
 public:
  explicit ActiveCall(Context& context) : context_(context) {
    const auto active = ++context_.active;
    auto maximum = context_.maximum_active.load();
    while (maximum < active &&
           !context_.maximum_active.compare_exchange_weak(maximum, active)) {
    }
    ++context_.callbacks;
    std::this_thread::yield();
  }
  ~ActiveCall() { --context_.active; }

 private:
  Context& context_;
};

int32_t retain(void* opaque) {
  ++static_cast<Context*>(opaque)->retains;
  return 0;
}

void release(void* opaque) { ++static_cast<Context*>(opaque)->releases; }

int32_t prioritize(void* opaque,
                   const hfs_repair_priority_request_v1* request,
                   hfs_repair_priority_response_v1* response) {
  auto& context = *static_cast<Context*>(opaque);
  ActiveCall active(context);
  if (context.mode == Mode::failed) return -1;
  if (context.mode == Mode::cancel_in_priority) {
    context.cancellation->request();
    return 0;
  }
  if (context.mode == Mode::malformed) {
    response->preferred_operation_id = std::numeric_limits<std::uint64_t>::max();
  } else if (request->candidate_count != 0) {
    response->preferred_operation_id =
        request->candidates[request->candidate_count - 1].operation_id;
  }
  if (context.mode == Mode::stale) --response->request_sequence;
  return 0;
}

int32_t resources(void* opaque,
                  const hfs_repair_resource_request_v1* request,
                  hfs_repair_resource_lease_v1* lease) {
  auto& context = *static_cast<Context*>(opaque);
  ActiveCall active(context);
  if (context.mode == Mode::failed) return -1;
  if (context.mode == Mode::zero_lease) {
    lease->additional_concurrency = 0;
    lease->bytes = 0;
    lease->read_ios = 0;
    lease->write_ios = 0;
    lease->inflight_bytes = 0;
    lease->urgent_repair_bytes = 0;
  } else if (context.mode == Mode::malformed) {
    lease->bytes = request->maximum_bytes + 1;
  } else if (context.mode == Mode::stale) {
    ++lease->scheduler_epoch;
  }
  return 0;
}

int32_t progress(void* opaque,
                 const hfs_repair_progress_event_v1* event) {
  auto& context = *static_cast<Context*>(opaque);
  ActiveCall active(context);
  ++context.progress_events;
  context.last_verification = event->verification_complete;
  context.last_phase = event->phase;
  return context.mode == Mode::failed ? -1 : 0;
}

int32_t p99(void* opaque, const hfs_repair_foreground_p99_v1* feedback,
            hfs_repair_foreground_p99_response_v1* response) {
  auto& context = *static_cast<Context*>(opaque);
  ActiveCall active(context);
  if (context.mode == Mode::failed) return -1;
  if (context.mode == Mode::malformed) {
    response->requested_repair_share_parts_per_million =
        feedback->community_repair_share_parts_per_million + 1;
  } else if (context.mode == Mode::stale) {
    ++response->scheduler_epoch;
  }
  return 0;
}

hfs_repair_extension_v1 descriptor(Context& context,
                                   bool future_sized = false) {
  hfs_repair_extension_v1 result{};
  result.struct_size = HFS_REPAIR_EXTENSION_V1_SIZE +
                       (future_sized ? 32U : 0U);
  result.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
  result.context = &context;
  result.retain = retain;
  result.release = release;
  result.prioritize = prioritize;
  result.acquire_resources = resources;
  result.observe_progress = progress;
  result.foreground_p99 = p99;
  return result;
}

scheduler::FrozenLimits limits() {
  return {100,
          64U * 1024U * 1024U,
          64,
          16,
          4,
          16U * 1024U * 1024U,
          16U * 1024U * 1024U};
}

throttle::Controller controller() {
  throttle::Config config;
  config.foreground_p99_admission_threshold_nanoseconds = 100'000;
  config.backoff_guard_parts_per_million = 900'000;
  config.recovery_parts_per_million = 500'000;
  config.initial_repair_share_parts_per_million = 1'000'000;
  config.minimum_repair_share_parts_per_million = 1'000'000;
  config.maximum_repair_share_parts_per_million = 1'000'000;
  config.minimum_latency_samples = 1;
  return *throttle::Controller::create(config);
}

extension::ResourceEnvelope available(std::uint32_t concurrency = 4) {
  constexpr std::uint64_t reserve = 4U * 1024U * 1024U;
  return {{100,
           64U * 1024U * 1024U + reserve,
           64,
           16,
           concurrency,
           0,
           16U * 1024U * 1024U + reserve,
           16U * 1024U * 1024U + reserve},
          reserve};
}

harnessfs::metrics::LatencyQuantiles latency(std::uint64_t p99 = 60'000) {
  return {1, p99 / 2, p99 * 3 / 4, p99};
}

struct Fixture {
  reconstruction::MemoryJournal journal;
  support::IdempotentShardStore store;
  support::IdempotentLocator locator;
  reconstruction::Executor executor{journal, store, locator};
};

std::unique_ptr<extension::Dispatcher> make_dispatcher(
    Fixture& fixture, hfs_repair_extension_v1* abi = nullptr,
    extension::Trust trust = extension::Trust::trusted) {
  auto created = extension::Dispatcher::create(
      limits(), fixture.executor, fixture.journal, controller(), 17,
      {abi, trust});
  CHECK(created);
  return created ? std::move(created).value() : nullptr;
}

void priority_is_bounded_and_publication_reserve_is_invisible() {
  auto one = support::task(harnessfs::codec::MatrixId::rep3_v1, 1, 101);
  auto two = support::task(harnessfs::codec::MatrixId::rep3_v1, 2, 102);
  auto three = support::task(harnessfs::codec::MatrixId::rep3_v1, 3, 103);
  std::array tasks{one.task, two.task, three.task};
  Fixture fixture;
  Context context;
  auto abi = descriptor(context, true);
  {
    auto dispatcher = make_dispatcher(fixture, &abi);
    CHECK(dispatcher->extension_availability() ==
          extension::HookDisposition::ready);
    auto result = dispatcher->run(tasks, available(2), latency());
    CHECK(result);
    if (result) {
      const auto& report = result.value();
      CHECK(report.publication_reserve_preserved_bytes ==
            available().publication_reserve_bytes);
      CHECK(report.community_resources.available_bytes ==
            limits().maximum_bytes_per_window);
      CHECK(report.priority_hook == extension::HookDisposition::applied);
      CHECK(report.resource_hook == extension::HookDisposition::applied);
      CHECK(report.foreground_p99_hook == extension::HookDisposition::applied);
      CHECK(report.community.dispatches.size() == 3);
      CHECK(report.community.dispatches[0].operation_id == 101);
      CHECK(report.community.dispatches[1].operation_id == 103);
      CHECK(report.community.dispatches[2].operation_id == 102);
      CHECK(report.community.advanced_jobs == 2);
    }
    CHECK(context.retains == 1);
    CHECK(context.releases == 0);
  }
  CHECK(context.releases == 1);
}

void adversarial_and_failed_hooks_use_the_community_policy() {
  auto work = support::task(harnessfs::codec::MatrixId::rep2_v1, 4, 201);
  Fixture fixture;
  Context context{Mode::malformed};
  auto abi = descriptor(context);
  auto dispatcher = make_dispatcher(fixture, &abi);
  auto result = dispatcher->run(
      std::span<const reconstruction::RepairTask>(&work.task, 1),
      available(1), latency());
  CHECK(result);
  if (result) {
    CHECK(result.value().priority_hook ==
          extension::HookDisposition::malformed);
    CHECK(result.value().resource_hook ==
          extension::HookDisposition::malformed);
    CHECK(result.value().foreground_p99_hook ==
          extension::HookDisposition::malformed);
    CHECK(result.value().community.advanced_jobs == 1);
  }

  Fixture failed_fixture;
  Context failed{Mode::failed};
  auto failed_abi = descriptor(failed);
  auto failed_dispatcher = make_dispatcher(failed_fixture, &failed_abi);
  result = failed_dispatcher->run(
      std::span<const reconstruction::RepairTask>(&work.task, 1),
      available(1), latency());
  CHECK(result);
  CHECK(result.value().priority_hook == extension::HookDisposition::failed);
  CHECK(result.value().community.advanced_jobs == 1);

  Fixture absent_fixture;
  auto absent = make_dispatcher(absent_fixture);
  result = absent->run(
      std::span<const reconstruction::RepairTask>(&work.task, 1),
      available(1), latency());
  CHECK(result);
  CHECK(result.value().priority_hook == extension::HookDisposition::absent);
  CHECK(result.value().community.advanced_jobs == 1);
}

void a_lease_cannot_starve_the_fair_eligible_head() {
  auto first = support::task(harnessfs::codec::MatrixId::rep2_v1, 5, 301);
  auto second = support::task(harnessfs::codec::MatrixId::rep2_v1, 6, 302);
  std::array tasks{first.task, second.task};
  Fixture fixture;
  Context context{Mode::zero_lease};
  auto abi = descriptor(context);
  auto dispatcher = make_dispatcher(fixture, &abi);
  auto result = dispatcher->run(tasks, available(1), latency());
  CHECK(result);
  CHECK(result.value().resource_hook == extension::HookDisposition::malformed);
  CHECK(result.value().community.dispatches.front().operation_id == 301);
  CHECK(result.value().community.advanced_jobs == 1);

  auto next = dispatcher->run(tasks, available(1), latency());
  CHECK(next);
  CHECK(next.value().community.dispatches.front().operation_id == 302);
  CHECK(next.value().community.advanced_jobs == 1);
}

void p99_stop_and_stale_answers_cannot_expand_resources() {
  auto work = support::task(harnessfs::codec::MatrixId::rep2_v1, 7, 401);
  Fixture fixture;
  Context adversary{Mode::malformed};
  auto abi = descriptor(adversary);
  auto dispatcher = make_dispatcher(fixture, &abi);
  auto stopped = dispatcher->run(
      std::span<const reconstruction::RepairTask>(&work.task, 1),
      available(1), latency(100'000));
  CHECK(stopped);
  CHECK(!stopped.value().throttle_decision.repair_allowed);
  CHECK(stopped.value().leased_resources.available_bytes == 0);
  CHECK(stopped.value().community.advanced_jobs == 0);

  Fixture stale_fixture;
  Context stale{Mode::stale};
  auto stale_abi = descriptor(stale);
  auto stale_dispatcher = make_dispatcher(stale_fixture, &stale_abi);
  auto fallback = stale_dispatcher->run(
      std::span<const reconstruction::RepairTask>(&work.task, 1),
      available(1), latency());
  CHECK(fallback);
  CHECK(fallback.value().priority_hook == extension::HookDisposition::stale);
  CHECK(fallback.value().resource_hook == extension::HookDisposition::stale);
  CHECK(fallback.value().foreground_p99_hook ==
        extension::HookDisposition::stale);
  CHECK(fallback.value().community.advanced_jobs == 1);
}

void cancellation_and_concurrent_calls_are_lifetime_safe() {
  auto work = support::task(harnessfs::codec::MatrixId::rep2_v1, 8, 501);
  Fixture cancelled_fixture;
  extension::Cancellation cancellation;
  Context cancelling{Mode::cancel_in_priority, &cancellation};
  auto cancelling_abi = descriptor(cancelling);
  auto cancelling_dispatcher = make_dispatcher(cancelled_fixture,
                                                &cancelling_abi);
  auto cancelled = cancelling_dispatcher->run(
      std::span<const reconstruction::RepairTask>(&work.task, 1),
      available(1), latency(), &cancellation);
  CHECK(cancelled);
  CHECK(cancelled.value().cancelled);
  CHECK(cancelled.value().community.dispatches.empty());
  CHECK(cancelled_fixture.store.calls == 0);

  Fixture concurrent_fixture;
  Context concurrent;
  auto concurrent_abi = descriptor(concurrent);
  auto dispatcher = make_dispatcher(concurrent_fixture, &concurrent_abi);
  std::atomic<unsigned> successes{};
  std::array<std::thread, 4> threads;
  for (auto& thread : threads) {
    thread = std::thread([&] {
      auto result = dispatcher->run(
          std::span<const reconstruction::RepairTask>(&work.task, 1),
          available(1), latency());
      if (result) ++successes;
    });
  }
  for (auto& thread : threads) thread.join();
  CHECK(successes == threads.size());
  CHECK(concurrent.maximum_active == 1);
}

void progress_is_community_derived_and_restart_remains_idempotent() {
  auto corrupt = support::task(harnessfs::codec::MatrixId::rep2_v1, 9, 601);
  for (auto& candidate : corrupt.task.candidates) {
    if (candidate && !candidate->payload.empty()) candidate->payload[0] ^= 1U;
  }
  Fixture corrupt_fixture;
  Context observed;
  auto abi = descriptor(observed);
  auto dispatcher = make_dispatcher(corrupt_fixture, &abi);
  auto stopped = dispatcher->run(
      std::span<const reconstruction::RepairTask>(&corrupt.task, 1),
      available(1), latency());
  CHECK(stopped);
  CHECK(observed.progress_events == 1);
  CHECK(observed.last_phase == HFS_REPAIR_PHASE_STOPPED);
  CHECK(observed.last_verification == 0);
  CHECK(corrupt_fixture.store.calls == 0);

  auto work = support::task(harnessfs::codec::MatrixId::xor_3_1_v1, 10, 602);
  Fixture restart_fixture;
  {
    auto first = make_dispatcher(restart_fixture);
    CHECK(first->run(
        std::span<const reconstruction::RepairTask>(&work.task, 1),
        available(1), latency()));
  }
  for (unsigned attempt = 0; attempt != 5; ++attempt) {
    auto restarted = make_dispatcher(restart_fixture);
    CHECK(restarted->run(
        std::span<const reconstruction::RepairTask>(&work.task, 1),
        available(1), latency()));
  }
  CHECK(restart_fixture.store.physical_mutations == 1);
  CHECK(restart_fixture.locator.logical_mutations == 1);
}

void incompatible_candidates_are_never_called() {
  Fixture fixture;
  Context context;
  auto abi = descriptor(context);
  abi.abi_version += 1;
  auto dispatcher = make_dispatcher(fixture, &abi);
  CHECK(dispatcher->extension_availability() ==
        extension::HookDisposition::incompatible);
  CHECK(context.retains == 0);

  auto trusted_abi = descriptor(context);
  auto untrusted = make_dispatcher(fixture, &trusted_abi,
                                   extension::Trust::untrusted);
  CHECK(untrusted->extension_availability() ==
        extension::HookDisposition::untrusted);
  CHECK(context.retains == 0);
}

}  // namespace

int main() {
  priority_is_bounded_and_publication_reserve_is_invisible();
  adversarial_and_failed_hooks_use_the_community_policy();
  a_lease_cannot_starve_the_fair_eligible_head();
  p99_stop_and_stale_answers_cannot_expand_resources();
  cancellation_and_concurrent_calls_are_lifetime_safe();
  progress_is_community_derived_and_restart_remains_idempotent();
  incompatible_candidates_are_never_called();
  if (failures == 0) {
    std::cout << "repair extension contract passed\n";
  }
  return failures == 0 ? 0 : 1;
}
