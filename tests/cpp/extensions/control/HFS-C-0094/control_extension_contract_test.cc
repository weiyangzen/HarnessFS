#include <harnessfs/extensions/control/dispatcher.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs::extensions::control;

int failures{};

void check(bool condition, const char* expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) check(static_cast<bool>(expression), #expression, __LINE__)

enum class Behavior { valid, failed, malformed, over_budget, throwing, blocking };

struct Context {
  std::atomic<unsigned> schedule_calls{};
  std::atomic<unsigned> placement_calls{};
  Behavior behavior{Behavior::valid};
  PlacementDecision placement;
  std::mutex mutex;
  std::condition_variable condition;
  bool entered{};
  bool release{};
};

void wait_if_blocked(Context& context) {
  if (context.behavior != Behavior::blocking) return;
  std::unique_lock lock(context.mutex);
  context.entered = true;
  context.condition.notify_all();
  context.condition.wait(lock, [&] { return context.release; });
}

extern "C" std::int32_t schedule_callback(
    void* opaque, const hfs_control_schedule_request_v1* request,
    hfs_control_schedule_result_v1* result) {
  auto& context = *static_cast<Context*>(opaque);
  ++context.schedule_calls;
  wait_if_blocked(context);
  if (context.behavior == Behavior::throwing) throw std::runtime_error("unwind");
  if (context.behavior == Behavior::failed) return 19;
  if (context.behavior == Behavior::malformed) {
    result->struct_size = 1;
    return 0;
  }
  result->work_used = context.behavior == Behavior::over_budget ? 9 : 1;
  std::uint32_t first = UINT32_MAX;
  for (std::uint32_t index = 0; index != request->candidate_count; ++index) {
    const auto& candidate = request->candidates[index];
    if ((candidate.flags & HFS_CONTROL_QUEUE_CANCELLED) != 0 ||
        candidate.fencing_epoch != request->current_fencing_epoch ||
        candidate.ticket == 0 || candidate.enqueue_sequence == 0) {
      continue;
    }
    if (first == UINT32_MAX ||
        std::pair{candidate.enqueue_sequence, candidate.ticket} <
            std::pair{request->candidates[first].enqueue_sequence,
                      request->candidates[first].ticket}) {
      first = index;
    }
  }
  if (first == UINT32_MAX ||
      request->candidates[first].credit_cost > request->available_credits) {
    result->outcome = HFS_CONTROL_SCHEDULE_NO_WORK;
    result->selected_index = UINT32_MAX;
    return 0;
  }
  result->outcome = HFS_CONTROL_SCHEDULE_SELECTED;
  result->selected_index = first;
  result->selected_ticket = request->candidates[first].ticket;
  result->selected_enqueue_sequence =
      request->candidates[first].enqueue_sequence;
  return 0;
}

extern "C" std::int32_t placement_callback(
    void* opaque, const hfs_control_placement_request_v1* request,
    hfs_control_placement_result_v1* result) {
  auto& context = *static_cast<Context*>(opaque);
  ++context.placement_calls;
  if (context.behavior == Behavior::throwing) throw std::runtime_error("unwind");
  if (context.behavior == Behavior::failed) return 23;
  result->work_used = context.behavior == Behavior::over_budget ? 9 : 1;
  result->pg_index = request->pg_index;
  result->target_count = static_cast<std::uint32_t>(context.placement.targets.size());
  result->shard_capacity_bytes = context.placement.shard_capacity_bytes;
  for (std::size_t index = 0; index != context.placement.targets.size(); ++index) {
    const auto& source = context.placement.targets[index];
    auto& target = result->targets[index];
    target.shard_index = source.shard_index;
    target.node_identity_length = static_cast<std::uint32_t>(source.node_identity.size());
    target.device_identity_length =
        static_cast<std::uint32_t>(source.device_identity.size());
    std::memcpy(target.node_identity, source.node_identity.data(),
                source.node_identity.size());
    std::memcpy(target.device_identity, source.device_identity.data(),
                source.device_identity.size());
  }
  return 0;
}

hfs_control_extension_v1 descriptor(Context& context,
                                    bool with_placement = true) {
  hfs_control_extension_v1 extension{};
  extension.struct_size = HFS_CONTROL_EXTENSION_V1_SIZE;
  extension.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  extension.control_work_budget = 4;
  extension.placement_work_budget = with_placement ? 4 : 0;
  extension.maximum_call_nanoseconds = HFS_CONTROL_MAX_CALL_NANOSECONDS_V1;
  extension.context = &context;
  extension.schedule = schedule_callback;
  extension.placement_lookup = with_placement ? placement_callback : nullptr;
  return extension;
}

std::vector<QueueItem> queue() {
  return {{90, 9, 12, 1, true},
          {30, 3, 11, 1, false},
          {20, 2, 12, 7, false},
          {10, 1, 12, 2, false}};
}

harnessfs::placement::PlacementTable table() {
  harnessfs::placement::CompileRequest request;
  request.policy = harnessfs::placement::Policy::raid5;
  request.nodes = {{"node-a", {{"device-a", 100}}},
                   {"node-b", {{"device-b", 100}}},
                   {"node-c", {{"device-c", 100}}}};
  auto result = harnessfs::placement::compile(request);
  CHECK(result);
  return std::move(result.table);
}

void community_fallback_preserves_queue_semantics() {
  auto items = queue();
  auto result = schedule(items, 12, 9);
  CHECK(result.selected());
  CHECK(result.selected_index == 3);
  CHECK(result.selected_ticket == 10);
  CHECK(result.source == ResultSource::community);
  CHECK(result.fallback == FallbackReason::absent);

  result = schedule(items, 12, 1);
  CHECK(!result.selected());
  CHECK(result.fallback == FallbackReason::absent);

  items[3].cancelled = true;
  result = schedule(items, 12, 7);
  CHECK(result.selected());
  CHECK(result.selected_ticket == 20);

  std::vector<QueueItem> oversized(65, QueueItem{1, 1, 12, 0, false});
  result = schedule(oversized, 12, 1);
  CHECK(result.source == ResultSource::community);
  CHECK(result.fallback == FallbackReason::input_too_large);
}

void abi_negotiation_and_registration_ownership() {
  Context context;
  const auto placement_table = table();
  std::array<std::uint8_t, 32> identity{};
  identity[0] = 7;
  context.placement = lookup_placement(placement_table, 0, 41, identity);
  CHECK(context.placement.source == ResultSource::community);
  auto extension = descriptor(context);
  hfs_control_extension_handle_v1 handle{};

  auto incompatible = extension;
  incompatible.abi_version++;
  CHECK(hfs_control_extension_register_v1(&incompatible, &handle) ==
        HFS_CONTROL_EXTENSION_INCOMPATIBLE);
  CHECK(handle.struct_size == HFS_CONTROL_EXTENSION_HANDLE_V1_SIZE);
  CHECK(handle.abi_version == HFS_CONTROL_EXTENSION_ABI_V1);
  CHECK(handle.generation == 0);

  CHECK(hfs_control_extension_register_v1(&extension, &handle) ==
        HFS_CONTROL_EXTENSION_OK);
  CHECK(handle.generation != 0);
  hfs_control_extension_handle_v1 second{};
  CHECK(hfs_control_extension_register_v1(&extension, &second) ==
        HFS_CONTROL_EXTENSION_ALREADY_REGISTERED);
  CHECK(second.generation == 0);

  const auto scheduled = schedule(queue(), 12, 9);
  CHECK(scheduled.source == ResultSource::extension);
  CHECK(scheduled.selected_ticket == 10);

  const auto placed = lookup_placement(placement_table, 0, 41, identity);
  CHECK(placed.source == ResultSource::extension);
  CHECK(placed.targets == context.placement.targets);

  CHECK(hfs_control_extension_unregister_v1(&handle) == HFS_CONTROL_EXTENSION_OK);
  CHECK(hfs_control_extension_unregister_v1(&handle) ==
        HFS_CONTROL_EXTENSION_NOT_REGISTERED);
  CHECK(schedule(queue(), 12, 9).source == ResultSource::community);
}

void fallback_matrix_and_quarantine() {
  for (const auto behavior : {Behavior::failed, Behavior::malformed,
                              Behavior::over_budget, Behavior::throwing}) {
    Context context;
    context.behavior = behavior;
    auto extension = descriptor(context, false);
    hfs_control_extension_handle_v1 handle{};
    CHECK(hfs_control_extension_register_v1(&extension, &handle) ==
          HFS_CONTROL_EXTENSION_OK);
    const auto fallback = schedule(queue(), 12, 9);
    CHECK(fallback.source == ResultSource::community);
    const auto expected = behavior == Behavior::malformed
                              ? FallbackReason::malformed
                          : behavior == Behavior::over_budget
                              ? FallbackReason::over_budget
                              : FallbackReason::failed;
    CHECK(fallback.fallback == expected);
    const auto calls = context.schedule_calls.load();
    CHECK(schedule(queue(), 12, 9).fallback == FallbackReason::quarantined);
    CHECK(context.schedule_calls.load() == calls);
    CHECK(hfs_control_extension_unregister_v1(&handle) ==
          HFS_CONTROL_EXTENSION_OK);
  }

  Context slow;
  auto extension = descriptor(slow, false);
  extension.maximum_call_nanoseconds = 1;
  hfs_control_extension_handle_v1 handle{};
  CHECK(hfs_control_extension_register_v1(&extension, &handle) ==
        HFS_CONTROL_EXTENSION_OK);
  const auto fallback = schedule(queue(), 12, 9);
  CHECK(fallback.source == ResultSource::community);
  CHECK(fallback.fallback == FallbackReason::slow);
  CHECK(hfs_control_extension_unregister_v1(&handle) == HFS_CONTROL_EXTENSION_OK);
}

void unregister_waits_for_concurrent_borrowers() {
  Context context;
  context.behavior = Behavior::blocking;
  auto extension = descriptor(context, false);
  hfs_control_extension_handle_v1 handle{};
  CHECK(hfs_control_extension_register_v1(&extension, &handle) ==
        HFS_CONTROL_EXTENSION_OK);

  std::thread caller([&] { (void)schedule(queue(), 12, 9); });
  {
    std::unique_lock lock(context.mutex);
    context.condition.wait(lock, [&] { return context.entered; });
  }
  std::atomic<bool> unregistered{};
  std::thread owner([&] {
    CHECK(hfs_control_extension_unregister_v1(&handle) ==
          HFS_CONTROL_EXTENSION_OK);
    unregistered = true;
  });
  std::this_thread::yield();
  CHECK(!unregistered.load());
  {
    std::lock_guard lock(context.mutex);
    context.release = true;
  }
  context.condition.notify_all();
  caller.join();
  owner.join();
  CHECK(unregistered.load());
}

void concurrent_dispatch_is_safe_and_metrics_are_monotonic() {
  Context context;
  auto extension = descriptor(context, false);
  hfs_control_extension_handle_v1 handle{};
  CHECK(hfs_control_extension_register_v1(&extension, &handle) ==
        HFS_CONTROL_EXTENSION_OK);
  const auto before = statistics();
  std::atomic<unsigned> accepted{};
  std::vector<std::thread> threads;
  for (unsigned thread = 0; thread != 8; ++thread) {
    threads.emplace_back([&] {
      for (unsigned call = 0; call != 100; ++call) {
        if (schedule(queue(), 12, 9).source == ResultSource::extension) ++accepted;
      }
    });
  }
  for (auto& thread : threads) thread.join();
  const auto after = statistics();
  CHECK(accepted == 800);
  CHECK(context.schedule_calls == 800);
  CHECK(after.calls - before.calls == 800);
  CHECK(after.accepted - before.accepted == 800);
  CHECK(after.fallback_failed >= before.fallback_failed);
  CHECK(after.fallback_malformed >= before.fallback_malformed);
  CHECK(after.fallback_over_budget >= before.fallback_over_budget);
  CHECK(after.fallback_slow >= before.fallback_slow);
  CHECK(hfs_control_extension_unregister_v1(&handle) == HFS_CONTROL_EXTENSION_OK);
}

}  // namespace

int main() {
  community_fallback_preserves_queue_semantics();
  abi_negotiation_and_registration_ownership();
  fallback_matrix_and_quarantine();
  unregister_waits_for_concurrent_borrowers();
  concurrent_dispatch_is_safe_and_metrics_are_monotonic();
  if (failures != 0) std::cerr << failures << " extension contract checks failed\n";
  return failures == 0 ? 0 : 1;
}
