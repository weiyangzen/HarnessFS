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
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs::extensions::control;
namespace ports = harnessfs::platform::ports;

int failures{};

void check(bool condition, const char* expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) check(static_cast<bool>(expression), #expression, __LINE__)

enum class Behavior {
  valid, reorder, starve_no_work, over_credit, stale_fence,
  failed, malformed, over_budget, blocking, dup_node, phantom_node
};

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
  if (context.behavior == Behavior::failed) return 19;
  if (context.behavior == Behavior::malformed) {
    result->struct_size = 1;
    return 0;
  }
  result->work_used = context.behavior == Behavior::over_budget ? 9 : 1;
  if (context.behavior == Behavior::starve_no_work) {
    result->outcome = HFS_CONTROL_SCHEDULE_NO_WORK;
    result->selected_index = UINT32_MAX;
    return 0;
  }
  if (context.behavior == Behavior::over_credit || context.behavior == Behavior::stale_fence) {
    for (std::uint32_t i = 0; i != request->candidate_count; ++i) {
      const auto& c = request->candidates[i];
      if (context.behavior == Behavior::over_credit ? (c.credit_cost > request->available_credits)
                                                    : (c.fencing_epoch != request->current_fencing_epoch)) {
        result->outcome = HFS_CONTROL_SCHEDULE_SELECTED;
        result->selected_index = i;
        result->selected_ticket = c.ticket;
        result->selected_enqueue_sequence = c.enqueue_sequence;
        return 0;
      }
    }
  }
  std::uint32_t first = UINT32_MAX;
  for (std::uint32_t index = 0; index != request->candidate_count; ++index) {
    const auto& candidate = request->candidates[index];
    if ((candidate.flags & HFS_CONTROL_QUEUE_CANCELLED) != 0 ||
        candidate.fencing_epoch != request->current_fencing_epoch ||
        candidate.ticket == 0 || candidate.enqueue_sequence == 0) {
      continue;
    }
    if (context.behavior == Behavior::reorder) {
      if (candidate.credit_cost <= request->available_credits &&
          (first == UINT32_MAX ||
           candidate.enqueue_sequence > request->candidates[first].enqueue_sequence)) {
        first = index;
      }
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
  if (context.behavior == Behavior::failed) return 23;
  result->work_used = context.behavior == Behavior::over_budget ? 9 : 1;
  result->pg_index = request->pg_index;
  result->target_count = static_cast<std::uint32_t>(context.placement.targets.size());
  result->shard_capacity_bytes = context.placement.shard_capacity_bytes;
  for (std::size_t index = 0; index != context.placement.targets.size(); ++index) {
    auto source = context.placement.targets[index];
    if (context.behavior == Behavior::dup_node && index == 1) {
      source.node_identity = context.placement.targets[0].node_identity;
      source.device_identity = context.placement.targets[0].device_identity;
    } else if (context.behavior == Behavior::phantom_node && index == 0) {
      source.node_identity = "phantom-node"; source.device_identity = "phantom-dev";
    }
    auto& target = result->targets[index];
    target.shard_index = static_cast<std::uint32_t>(index);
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

class FakeResolver final : public ports::PlacementResolverPort {
 public:
  ports::Result<ports::PlacementDecision> lookup_pg(
      const ports::PlacementTableView& t, std::uint32_t pg, std::uint64_t gen,
      const ports::Digest256& id) const override {
    if (pg >= t.rows.size() || t.map_generation != gen || t.map_identity != id) {
      return ports::Result<ports::PlacementDecision>::success({});
    }
    const auto& r = t.rows[pg];
    return ports::Result<ports::PlacementDecision>::success(
        {true, r.pg_index, gen, id, r.shard_capacity_bytes, r.targets});
  }
  ports::Result<ports::PlacementDecision> lookup_pg(
      std::uint32_t, std::uint64_t, const ports::Digest256&) const override {
    return ports::Result<ports::PlacementDecision>::success({});
  }
  ports::Result<std::vector<ports::PlacementTarget>> resolve_object_targets(
      const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<std::vector<ports::PlacementTarget>>::failure(ports::PortErrc::not_found);
  }
  ports::Status validate_table(const ports::PlacementTableSpec& s) const override {
    return ports::validate_placement_table_spec(s);
  }
  ports::Status verify_domain_isolation(const ports::FailureDomainCheckRequest& r) const override {
    return ports::verify_failure_domain_isolation(r);
  }
};

ports::PlacementTableSpec table(const ports::Digest256& id) {
  ports::PlacementTableSpec s;
  s.policy = ports::PlacementPolicy::raid5; s.k = 2; s.m = 1; s.width = 3;
  s.map_generation = 41; s.map_identity = id;
  ports::Digest256 d1{1}, d2{2}, d3{3}, d4{4};
  s.rows.push_back({0, 1024, {{0, "node-a", "device-a", d1}, {1, "node-b", "device-b", d2}, {2, "node-c", "device-c", d3}}});
  s.rows.push_back({1, 1024, {{0, "node-b", "device-b", d2}, {1, "node-c", "device-c", d3}, {2, "node-d", "device-d", d4}}});
  return s;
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
  FakeResolver resolver;
  ports::Digest256 identity{7};
  const auto spec = table(identity);
  CHECK(resolver.validate_table(spec).ok());
  const ports::PlacementTableView view{spec.map_generation, spec.map_identity, spec.rows};
  context.placement = lookup_placement(resolver, view, 0, 41, identity);
  CHECK(context.placement.source == ResultSource::community);
  std::reverse(context.placement.targets.begin(), context.placement.targets.end());
  context.placement.targets[0].node_identity = "node-d";
  context.placement.targets[0].device_identity = "device-d";
  context.behavior = Behavior::reorder;
  auto extension = descriptor(context);
  hfs_control_extension_handle_v1 handle{};

  auto incompatible = extension;
  incompatible.abi_version++;
  CHECK(hfs_control_extension_register_v1(&incompatible, &handle) ==
        HFS_CONTROL_EXTENSION_INCOMPATIBLE);
  CHECK(handle.struct_size == HFS_CONTROL_EXTENSION_HANDLE_V1_SIZE);
  CHECK(handle.abi_version == HFS_CONTROL_EXTENSION_ABI_V1);
  CHECK(handle.generation == 0);
  incompatible = extension;
  incompatible.struct_size += 32;
  CHECK(hfs_control_extension_register_v1(&incompatible, &handle) ==
        HFS_CONTROL_EXTENSION_INCOMPATIBLE);

  CHECK(hfs_control_extension_register_v1(&extension, &handle) ==
        HFS_CONTROL_EXTENSION_OK);
  CHECK(handle.generation != 0);
  hfs_control_extension_handle_v1 second{};
  CHECK(hfs_control_extension_register_v1(&extension, &second) ==
        HFS_CONTROL_EXTENSION_ALREADY_REGISTERED);
  CHECK(second.generation == 0);

  const auto scheduled = schedule(queue(), 12, 9);
  CHECK(scheduled.source == ResultSource::extension);
  CHECK(scheduled.selected_ticket == 20 && scheduled.selected_index == 2);

  const auto placed = lookup_placement(resolver, view, 0, 41, identity);
  CHECK(placed.source == ResultSource::extension);
  CHECK(placed.targets.size() == 3 && placed.targets[0].node_identity == "node-d");

  CHECK(hfs_control_extension_unregister_v1(&handle) == HFS_CONTROL_EXTENSION_OK);
  CHECK(hfs_control_extension_unregister_v1(&handle) ==
        HFS_CONTROL_EXTENSION_NOT_REGISTERED);
  CHECK(schedule(queue(), 12, 9).source == ResultSource::community);
}

void fallback_matrix_and_quarantine() {
  for (const auto behavior : {Behavior::failed, Behavior::malformed,
                              Behavior::over_budget, Behavior::starve_no_work,
                              Behavior::over_credit, Behavior::stale_fence}) {
    Context context;
    context.behavior = behavior;
    auto extension = descriptor(context, false);
    hfs_control_extension_handle_v1 handle{};
    CHECK(hfs_control_extension_register_v1(&extension, &handle) ==
          HFS_CONTROL_EXTENSION_OK);
    const auto fallback = schedule(queue(), 12, 6);
    CHECK(fallback.source == ResultSource::community);
    const auto expected = behavior == Behavior::failed ? FallbackReason::failed
                          : behavior == Behavior::over_budget ? FallbackReason::over_budget
                                                              : FallbackReason::malformed;
    CHECK(fallback.fallback == expected);
    const auto calls = context.schedule_calls.load();
    CHECK(schedule(queue(), 12, 6).fallback == FallbackReason::quarantined);
    CHECK(context.schedule_calls.load() == calls);
    CHECK(hfs_control_extension_unregister_v1(&handle) ==
          HFS_CONTROL_EXTENSION_OK);
  }

  FakeResolver resolver;
  ports::Digest256 identity{7};
  const auto spec = table(identity);
  const ports::PlacementTableView view{spec.map_generation, spec.map_identity, spec.rows};
  for (const auto bad : {Behavior::dup_node, Behavior::phantom_node}) {
    Context ctx;
    ctx.placement = lookup_placement(resolver, view, 0, 41, identity);
    ctx.behavior = bad;
    auto ext = descriptor(ctx, true);
    hfs_control_extension_handle_v1 h{};
    CHECK(hfs_control_extension_register_v1(&ext, &h) == HFS_CONTROL_EXTENSION_OK);
    const auto dec = lookup_placement(resolver, view, 0, 41, identity);
    CHECK(dec.source == ResultSource::community && dec.fallback == FallbackReason::malformed);
    CHECK(hfs_control_extension_unregister_v1(&h) == HFS_CONTROL_EXTENSION_OK);
  }

  Context slow;
  slow.behavior = Behavior::blocking;
  auto extension = descriptor(slow, false);
  extension.maximum_call_nanoseconds = 2'000'000;
  hfs_control_extension_handle_v1 handle{};
  CHECK(hfs_control_extension_register_v1(&extension, &handle) ==
        HFS_CONTROL_EXTENSION_OK);
  const auto started = std::chrono::steady_clock::now();
  const auto fallback = schedule(queue(), 12, 9);
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - started).count();
  CHECK(fallback.source == ResultSource::community && fallback.fallback == FallbackReason::slow &&
        ms < 200);
  { std::unique_lock lk(slow.mutex); slow.condition.wait(lk, [&] { return slow.entered; }); slow.release = true; }
  slow.condition.notify_all();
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
