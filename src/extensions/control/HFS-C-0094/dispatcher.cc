#include <harnessfs/extensions/control/dispatcher.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <type_traits>

namespace harnessfs::extensions::control {
namespace {

using Clock = std::chrono::steady_clock;

static_assert(std::is_standard_layout_v<hfs_control_extension_v1>);
static_assert(std::is_standard_layout_v<hfs_control_schedule_request_v1>);
static_assert(std::is_standard_layout_v<hfs_control_placement_result_v1>);
static_assert(sizeof(std::uint32_t) == 4 && sizeof(std::uint64_t) == 8);

template <std::size_t N>
bool all_zero(const std::uint8_t (&bytes)[N]) noexcept {
  return std::all_of(std::begin(bytes), std::end(bytes),
                     [](std::uint8_t byte) { return byte == 0; });
}

struct State {
  hfs_control_extension_v1 extension{};
  std::uint64_t generation{};
  std::size_t in_flight{};
  bool closing{};
  bool quarantined{};
  std::condition_variable drained;
};

struct Counters {
  std::atomic<std::uint64_t> calls{};
  std::atomic<std::uint64_t> accepted{};
  std::atomic<std::uint64_t> absent{};
  std::atomic<std::uint64_t> quarantined{};
  std::atomic<std::uint64_t> input_too_large{};
  std::atomic<std::uint64_t> failed{};
  std::atomic<std::uint64_t> malformed{};
  std::atomic<std::uint64_t> over_budget{};
  std::atomic<std::uint64_t> slow{};
};

std::mutex registry_mutex;
std::shared_ptr<State> registered;
std::uint64_t next_generation{1};
Counters counters;
thread_local State* calling_state{};

void count(FallbackReason reason) noexcept {
  switch (reason) {
    case FallbackReason::none: break;
    case FallbackReason::absent: ++counters.absent; break;
    case FallbackReason::quarantined: ++counters.quarantined; break;
    case FallbackReason::input_too_large: ++counters.input_too_large; break;
    case FallbackReason::failed: ++counters.failed; break;
    case FallbackReason::malformed: ++counters.malformed; break;
    case FallbackReason::over_budget: ++counters.over_budget; break;
    case FallbackReason::slow: ++counters.slow; break;
  }
}

struct Lease {
  std::shared_ptr<State> state;
  FallbackReason unavailable{FallbackReason::absent};

  Lease() = default;
  Lease(const Lease&) = delete;
  Lease& operator=(const Lease&) = delete;
  Lease(Lease&& other) noexcept
      : state(std::move(other.state)), unavailable(other.unavailable) {}
  ~Lease() {
    if (!state) return;
    std::lock_guard lock(registry_mutex);
    --state->in_flight;
    if (state->closing && state->in_flight == 0) state->drained.notify_all();
  }
};

Lease acquire(bool control_hook) noexcept {
  std::lock_guard lock(registry_mutex);
  Lease lease;
  if (!registered) return lease;
  if (registered->quarantined) {
    lease.unavailable = FallbackReason::quarantined;
    return lease;
  }
  const bool present = control_hook ? registered->extension.schedule != nullptr
                                    : registered->extension.placement_lookup != nullptr;
  if (!present) return lease;
  ++registered->in_flight;
  lease.state = registered;
  lease.unavailable = FallbackReason::none;
  return lease;
}

void quarantine(const std::shared_ptr<State>& state) noexcept {
  std::lock_guard lock(registry_mutex);
  state->quarantined = true;
}

FallbackReason classify_call(const std::shared_ptr<State>& state,
                             std::int32_t status, std::uint32_t work_used,
                             std::uint32_t work_budget,
                             Clock::duration elapsed) noexcept {
  if (status != 0) return FallbackReason::failed;
  if (work_used > work_budget) return FallbackReason::over_budget;
  const auto nanoseconds =
      std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
  if (nanoseconds < 0 ||
      static_cast<std::uint64_t>(nanoseconds) >
          state->extension.maximum_call_nanoseconds) {
    return FallbackReason::slow;
  }
  return FallbackReason::none;
}

ScheduleDecision community_schedule(std::span<const QueueItem> queue,
                                    std::uint64_t fence,
                                    std::uint64_t credits) noexcept {
  ScheduleDecision answer;
  std::size_t first = queue.size();
  for (std::size_t index = 0; index != queue.size(); ++index) {
    const auto& item = queue[index];
    if (item.cancelled || item.fencing_epoch != fence || item.ticket == 0 ||
        item.enqueue_sequence == 0) {
      continue;
    }
    if (first == queue.size() ||
        std::pair{item.enqueue_sequence, item.ticket} <
            std::pair{queue[first].enqueue_sequence, queue[first].ticket}) {
      first = index;
    }
  }
  if (first == queue.size() || queue[first].credit_cost > credits) return answer;
  answer.outcome = HFS_CONTROL_SCHEDULE_SELECTED;
  answer.selected_index = first;
  answer.selected_ticket = queue[first].ticket;
  answer.selected_enqueue_sequence = queue[first].enqueue_sequence;
  return answer;
}

bool valid_schedule_result(const hfs_control_schedule_result_v1& output,
                           const ScheduleDecision& community,
                           std::size_t queue_size) noexcept {
  if (output.struct_size != HFS_CONTROL_SCHEDULE_RESULT_V1_SIZE ||
      output.abi_version != HFS_CONTROL_EXTENSION_ABI_V1 ||
      output.reserved0 != 0 || !all_zero(output.reserved) ||
      (output.outcome != HFS_CONTROL_SCHEDULE_SELECTED &&
       output.outcome != HFS_CONTROL_SCHEDULE_NO_WORK)) {
    return false;
  }
  if (output.outcome == HFS_CONTROL_SCHEDULE_NO_WORK) {
    return !community.selected() && output.selected_index == UINT32_MAX &&
           output.selected_ticket == 0 && output.selected_enqueue_sequence == 0;
  }
  return community.selected() && output.selected_index < queue_size &&
         output.selected_index == community.selected_index &&
         output.selected_ticket == community.selected_ticket &&
         output.selected_enqueue_sequence == community.selected_enqueue_sequence;
}

PlacementDecision community_placement(const placement::PlacementTable& table,
                                      std::uint32_t pg_index) {
  PlacementDecision answer;
  answer.pg_index = pg_index;
  if (!placement::validate(table) || pg_index >= table.rows.size()) return answer;
  const auto& row = table.rows[pg_index];
  if (row.pg_index != pg_index) return answer;
  answer.found = true;
  answer.shard_capacity_bytes = row.shard_capacity_bytes;
  answer.targets.reserve(row.shards.size());
  for (const auto& shard : row.shards) {
    answer.targets.push_back({shard.shard_index, shard.node_id, shard.device_id});
  }
  return answer;
}

bool zero_tail(const std::uint8_t* bytes, std::size_t used,
               std::size_t capacity) noexcept {
  return std::all_of(bytes + used, bytes + capacity,
                     [](std::uint8_t value) { return value == 0; });
}

bool valid_placement_result(const hfs_control_placement_result_v1& output,
                            const PlacementDecision& community) noexcept {
  if (output.struct_size != HFS_CONTROL_PLACEMENT_RESULT_V1_SIZE ||
      output.abi_version != HFS_CONTROL_EXTENSION_ABI_V1 ||
      output.reserved0 != 0 || !all_zero(output.reserved) || !community.found ||
      output.pg_index != community.pg_index ||
      output.target_count != community.targets.size() ||
      output.target_count > HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1 ||
      output.shard_capacity_bytes != community.shard_capacity_bytes) {
    return false;
  }
  for (std::size_t index = 0; index != output.target_count; ++index) {
    const auto& actual = output.targets[index];
    const auto& expected = community.targets[index];
    if (actual.reserved0 != 0 || actual.shard_index != expected.shard_index ||
        actual.node_identity_length != expected.node_identity.size() ||
        actual.device_identity_length != expected.device_identity.size() ||
        std::memcmp(actual.node_identity, expected.node_identity.data(),
                    expected.node_identity.size()) != 0 ||
        std::memcmp(actual.device_identity, expected.device_identity.data(),
                    expected.device_identity.size()) != 0 ||
        !zero_tail(actual.node_identity, actual.node_identity_length,
                   sizeof(actual.node_identity)) ||
        !zero_tail(actual.device_identity, actual.device_identity_length,
                   sizeof(actual.device_identity))) {
      return false;
    }
  }
  for (std::size_t index = output.target_count;
       index != HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1; ++index) {
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(&output.targets[index]);
    if (!std::all_of(bytes, bytes + sizeof(output.targets[index]),
                     [](std::uint8_t value) { return value == 0; })) return false;
  }
  return true;
}

}  // namespace

ScheduleDecision schedule(std::span<const QueueItem> queue,
                          std::uint64_t current_fencing_epoch,
                          std::uint64_t available_credits) noexcept {
  auto community = community_schedule(queue, current_fencing_epoch,
                                      available_credits);
  if (queue.size() > HFS_CONTROL_MAX_QUEUE_CANDIDATES_V1) {
    community.fallback = FallbackReason::input_too_large;
    count(community.fallback);
    return community;
  }
  auto lease = acquire(true);
  if (!lease.state) {
    community.fallback = lease.unavailable;
    count(community.fallback);
    return community;
  }

  hfs_control_schedule_request_v1 request{};
  request.struct_size = HFS_CONTROL_SCHEDULE_REQUEST_V1_SIZE;
  request.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  request.candidate_count = static_cast<std::uint32_t>(queue.size());
  request.current_fencing_epoch = current_fencing_epoch;
  request.available_credits = available_credits;
  for (std::size_t index = 0; index != queue.size(); ++index) {
    request.candidates[index] = {queue[index].ticket,
                                 queue[index].enqueue_sequence,
                                 queue[index].fencing_epoch,
                                 queue[index].credit_cost,
                                 queue[index].cancelled
                                     ? HFS_CONTROL_QUEUE_CANCELLED
                                     : UINT32_C(0)};
  }
  hfs_control_schedule_result_v1 output{};
  output.struct_size = HFS_CONTROL_SCHEDULE_RESULT_V1_SIZE;
  output.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  output.selected_index = UINT32_MAX;
  ++counters.calls;
  const auto started = Clock::now();
  std::int32_t status = -1;
  auto* previous = calling_state;
  calling_state = lease.state.get();
  try {
    status = lease.state->extension.schedule(lease.state->extension.context,
                                             &request, &output);
  } catch (...) {
    status = -1;
  }
  calling_state = previous;
  auto reason = classify_call(lease.state, status, output.work_used,
                              lease.state->extension.control_work_budget,
                              Clock::now() - started);
  if (reason == FallbackReason::none &&
      !valid_schedule_result(output, community, queue.size())) {
    reason = FallbackReason::malformed;
  }
  if (reason != FallbackReason::none) {
    quarantine(lease.state);
    community.fallback = reason;
    count(reason);
    return community;
  }
  community.source = ResultSource::extension;
  ++counters.accepted;
  return community;
}

PlacementDecision lookup_placement(
    const placement::PlacementTable& table, std::uint32_t pg_index,
    std::uint64_t map_generation,
    const std::array<std::uint8_t, 32>& map_identity) {
  auto community = community_placement(table, pg_index);
  if (!community.found) return community;
  const bool bounded = community.targets.size() <=
                           HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1 &&
                       std::all_of(community.targets.begin(),
                                   community.targets.end(), [](const auto& target) {
                                     return target.node_identity.size() <=
                                                HFS_CONTROL_MAX_IDENTITY_BYTES_V1 &&
                                            target.device_identity.size() <=
                                                HFS_CONTROL_MAX_IDENTITY_BYTES_V1;
                                   });
  if (!bounded) {
    community.fallback = FallbackReason::input_too_large;
    count(community.fallback);
    return community;
  }
  auto lease = acquire(false);
  if (!lease.state) {
    community.fallback = lease.unavailable;
    count(community.fallback);
    return community;
  }
  hfs_control_placement_request_v1 request{};
  request.struct_size = HFS_CONTROL_PLACEMENT_REQUEST_V1_SIZE;
  request.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  request.pg_index = pg_index;
  request.target_capacity = HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1;
  request.map_generation = map_generation;
  std::copy(map_identity.begin(), map_identity.end(), request.map_identity);
  hfs_control_placement_result_v1 output{};
  output.struct_size = HFS_CONTROL_PLACEMENT_RESULT_V1_SIZE;
  output.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  ++counters.calls;
  const auto started = Clock::now();
  std::int32_t status = -1;
  auto* previous = calling_state;
  calling_state = lease.state.get();
  try {
    status = lease.state->extension.placement_lookup(
        lease.state->extension.context, &request, &output);
  } catch (...) {
    status = -1;
  }
  calling_state = previous;
  auto reason = classify_call(lease.state, status, output.work_used,
                              lease.state->extension.placement_work_budget,
                              Clock::now() - started);
  if (reason == FallbackReason::none &&
      !valid_placement_result(output, community)) {
    reason = FallbackReason::malformed;
  }
  if (reason != FallbackReason::none) {
    quarantine(lease.state);
    community.fallback = reason;
    count(reason);
    return community;
  }
  community.source = ResultSource::extension;
  ++counters.accepted;
  return community;
}

Statistics statistics() noexcept {
  return {counters.calls.load(),
          counters.accepted.load(),
          counters.absent.load(),
          counters.quarantined.load(),
          counters.input_too_large.load(),
          counters.failed.load(),
          counters.malformed.load(),
          counters.over_budget.load(),
          counters.slow.load()};
}

Registration::Registration(const hfs_control_extension_v1& extension) noexcept {
  status_ = hfs_control_extension_register_v1(&extension, &handle_);
}

Registration::~Registration() {
  if (registered()) (void)hfs_control_extension_unregister_v1(&handle_);
}

hfs_control_extension_status_v1 Registration::status() const noexcept {
  return status_;
}

bool Registration::registered() const noexcept {
  return status_ == HFS_CONTROL_EXTENSION_OK && handle_.generation != 0;
}

}  // namespace harnessfs::extensions::control

extern "C" hfs_control_extension_status_v1 hfs_control_extension_register_v1(
    const hfs_control_extension_v1* extension,
    hfs_control_extension_handle_v1* handle) {
  using namespace harnessfs::extensions::control;
  if (handle == nullptr) return HFS_CONTROL_EXTENSION_INVALID_ARGUMENT;
  *handle = {};
  handle->struct_size = HFS_CONTROL_EXTENSION_HANDLE_V1_SIZE;
  handle->abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  if (extension == nullptr) return HFS_CONTROL_EXTENSION_INVALID_ARGUMENT;
  if (extension->struct_size != HFS_CONTROL_EXTENSION_V1_SIZE ||
      extension->abi_version != HFS_CONTROL_EXTENSION_ABI_V1 ||
      extension->flags != 0 || extension->reserved0 != 0 ||
      !all_zero(extension->reserved) ||
      (extension->schedule == nullptr && extension->placement_lookup == nullptr)) {
    return HFS_CONTROL_EXTENSION_INCOMPATIBLE;
  }
  if (extension->maximum_call_nanoseconds == 0 ||
      extension->maximum_call_nanoseconds >
          HFS_CONTROL_MAX_CALL_NANOSECONDS_V1 ||
      (extension->schedule == nullptr
           ? extension->control_work_budget != 0
           : extension->control_work_budget == 0 ||
                 extension->control_work_budget >
                     HFS_CONTROL_MAX_WORK_BUDGET_V1) ||
      (extension->placement_lookup == nullptr
           ? extension->placement_work_budget != 0
           : extension->placement_work_budget == 0 ||
                 extension->placement_work_budget >
                     HFS_CONTROL_MAX_WORK_BUDGET_V1)) {
    return HFS_CONTROL_EXTENSION_INCOMPATIBLE;
  }
  std::lock_guard lock(registry_mutex);
  if (registered) return HFS_CONTROL_EXTENSION_ALREADY_REGISTERED;
  try {
    auto state = std::make_shared<State>();
    state->extension = *extension;
    if (next_generation == std::numeric_limits<std::uint64_t>::max()) {
      return HFS_CONTROL_EXTENSION_BUSY;
    }
    state->generation = next_generation++;
    handle->generation = state->generation;
    registered = std::move(state);
  } catch (...) {
    return HFS_CONTROL_EXTENSION_BUSY;
  }
  return HFS_CONTROL_EXTENSION_OK;
}

extern "C" hfs_control_extension_status_v1 hfs_control_extension_unregister_v1(
    const hfs_control_extension_handle_v1* handle) {
  using namespace harnessfs::extensions::control;
  if (handle == nullptr ||
      handle->struct_size != HFS_CONTROL_EXTENSION_HANDLE_V1_SIZE ||
      handle->abi_version != HFS_CONTROL_EXTENSION_ABI_V1 ||
      handle->generation == 0 || !all_zero(handle->reserved)) {
    return HFS_CONTROL_EXTENSION_INVALID_ARGUMENT;
  }
  std::unique_lock lock(registry_mutex);
  if (!registered || registered->generation != handle->generation) {
    return HFS_CONTROL_EXTENSION_NOT_REGISTERED;
  }
  if (calling_state == registered.get()) return HFS_CONTROL_EXTENSION_BUSY;
  auto state = registered;
  registered.reset();
  state->closing = true;
  state->drained.wait(lock, [&] { return state->in_flight == 0; });
  return HFS_CONTROL_EXTENSION_OK;
}
