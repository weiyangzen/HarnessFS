#include <harnessfs/extensions/control/dispatcher.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>

namespace harnessfs::extensions::control {
namespace {

using Clock = std::chrono::steady_clock;
static_assert(std::is_standard_layout_v<hfs_control_extension_v1> &&
              std::is_standard_layout_v<hfs_control_schedule_request_v1> &&
              std::is_standard_layout_v<hfs_control_schedule_result_v1> &&
              std::is_standard_layout_v<hfs_control_placement_request_v1> &&
              std::is_standard_layout_v<hfs_control_placement_result_v1>);

template <std::size_t N>
bool all_zero(const std::uint8_t (&b)[N]) noexcept {
  return std::all_of(std::begin(b), std::end(b), [](std::uint8_t v) { return v == 0; });
}
bool printable_ascii(const std::uint8_t* b, std::size_t n) noexcept {
  return std::all_of(b, b + n, [](std::uint8_t c) { return c >= 0x21U && c <= 0x7eU; });
}
bool zero_tail(const std::uint8_t* b, std::size_t u, std::size_t cap) noexcept {
  return std::all_of(b + u, b + cap, [](std::uint8_t v) { return v == 0; });
}

struct State {
  hfs_control_extension_v1 extension{};
  std::uint64_t generation{};
  std::size_t in_flight{};
  bool closing{}, quarantined{};
  std::condition_variable drained;
  std::vector<std::thread> timed_out_workers;
};
struct Counters {
  std::atomic<std::uint64_t> calls{}, accepted{}, absent{}, quarantined{}, input_too_large{};
  std::atomic<std::uint64_t> failed{}, malformed{}, over_budget{}, slow{};
};

std::mutex registry_mutex;
std::shared_ptr<State> registered;
std::uint64_t next_generation{1};
Counters counters;
thread_local State* calling_state{};

void count(FallbackReason r) noexcept {
  switch (r) {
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
  Lease(Lease&&) noexcept = default;
  Lease& operator=(Lease&&) noexcept = default;
  ~Lease() {
    if (!state) return;
    std::lock_guard lock(registry_mutex);
    if (--state->in_flight == 0 && state->closing) state->drained.notify_all();
  }
};

Lease acquire(bool control_hook) noexcept {
  std::lock_guard lock(registry_mutex);
  Lease lease;
  if (!registered || registered->closing) return lease;
  if (registered->quarantined) { lease.unavailable = FallbackReason::quarantined; return lease; }
  if (!(control_hook ? registered->extension.schedule != nullptr
                     : registered->extension.placement_lookup != nullptr)) return lease;
  ++registered->in_flight;
  lease.state = registered;
  lease.unavailable = FallbackReason::none;
  return lease;
}

void quarantine(const std::shared_ptr<State>& s, std::thread* w = nullptr) noexcept {
  std::lock_guard lock(registry_mutex);
  s->quarantined = true;
  if (w != nullptr && w->joinable()) {
    try { s->timed_out_workers.push_back(std::move(*w)); } catch (const std::bad_alloc&) { w->join(); }
  }
}

template <class Req, class Res>
struct CallFrame {
  Lease lease;
  Req req{};
  Res out{};
  std::mutex mu;
  std::condition_variable cv;
  bool completed{false};
  std::int32_t status{-1};
  Clock::duration elapsed{};
};

template <class Req, class Res, class Fn>
FallbackReason run_watchdog(Lease& lease, const Req& req, Res& out, Fn fn,
                            std::uint32_t budget) noexcept {
  const auto state = lease.state;
  const auto dl = state->extension.maximum_call_nanoseconds;
  std::shared_ptr<CallFrame<Req, Res>> f;
  try { f = std::make_shared<CallFrame<Req, Res>>(); } catch (const std::bad_alloc&) { return FallbackReason::failed; }
  f->lease = std::move(lease); f->req = req; f->out = out;
  std::thread worker;
  try {
    worker = std::thread([f, fn, ctx = state->extension.context]() noexcept {
      auto* prev = calling_state;
      calling_state = f->lease.state.get();
      const auto t0 = Clock::now();
      const std::int32_t rc = fn(ctx, &f->req, &f->out);
      const auto dt = Clock::now() - t0;
      calling_state = prev;
      { std::lock_guard lk(f->mu); f->status = rc; f->elapsed = dt; f->completed = true; }
      f->cv.notify_all();
    });
  } catch (const std::system_error&) { return FallbackReason::failed; }
  bool done = false;
  { std::unique_lock lk(f->mu); done = f->cv.wait_for(lk, std::chrono::nanoseconds(dl), [&] { return f->completed; }); }
  if (!done) { quarantine(state, &worker); return FallbackReason::slow; }
  worker.join();
  if (f->status != 0) { quarantine(state); return FallbackReason::failed; }
  out = f->out;
  if (out.work_used > budget) { quarantine(state); return FallbackReason::over_budget; }
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(f->elapsed).count();
  if (ns < 0 || static_cast<std::uint64_t>(ns) > dl) { quarantine(state); return FallbackReason::slow; }
  return FallbackReason::none;
}

ScheduleDecision community_schedule(std::span<const QueueItem> q, std::uint64_t fence,
                                    std::uint64_t credits) noexcept {
  ScheduleDecision ans;
  std::size_t first = q.size();
  for (std::size_t i = 0; i != q.size(); ++i) {
    if (q[i].cancelled || q[i].fencing_epoch != fence || q[i].ticket == 0 || q[i].enqueue_sequence == 0) continue;
    if (first == q.size() ||
        std::pair{q[i].enqueue_sequence, q[i].ticket} <
            std::pair{q[first].enqueue_sequence, q[first].ticket}) first = i;
  }
  if (first == q.size() || q[first].credit_cost > credits) return ans;
  ans.outcome = HFS_CONTROL_SCHEDULE_SELECTED;
  ans.selected_index = first;
  ans.selected_ticket = q[first].ticket;
  ans.selected_enqueue_sequence = q[first].enqueue_sequence;
  return ans;
}

bool valid_schedule(const hfs_control_schedule_result_v1& out, const ScheduleDecision& comm,
                    std::span<const QueueItem> q, std::uint64_t fence, std::uint64_t credits) noexcept {
  if (out.struct_size != HFS_CONTROL_SCHEDULE_RESULT_V1_SIZE ||
      out.abi_version != HFS_CONTROL_EXTENSION_ABI_V1 || out.reserved0 != 0 ||
      !all_zero(out.reserved) ||
      (out.outcome != HFS_CONTROL_SCHEDULE_SELECTED && out.outcome != HFS_CONTROL_SCHEDULE_NO_WORK)) return false;
  if (out.outcome == HFS_CONTROL_SCHEDULE_NO_WORK) {
    return !comm.selected() && out.selected_index == UINT32_MAX &&
           out.selected_ticket == 0 && out.selected_enqueue_sequence == 0;
  }
  if (out.selected_index >= q.size()) return false;
  const auto& c = q[out.selected_index];
  return !c.cancelled && c.fencing_epoch == fence && c.ticket != 0 && c.enqueue_sequence != 0 &&
         c.credit_cost <= credits && out.selected_ticket == c.ticket &&
         out.selected_enqueue_sequence == c.enqueue_sequence;
}

bool valid_placement(const hfs_control_placement_result_v1& out, const PlacementDecision& comm,
                     std::span<const platform::ports::PlacementTarget> known,
                     const platform::ports::PlacementResolverPort& resolver,
                     std::vector<PlacementTarget>& verified) {
  if (out.struct_size != HFS_CONTROL_PLACEMENT_RESULT_V1_SIZE ||
      out.abi_version != HFS_CONTROL_EXTENSION_ABI_V1 || out.reserved0 != 0 ||
      !all_zero(out.reserved) || !comm.found || out.pg_index != comm.pg_index ||
      out.target_count == 0 || out.target_count != comm.targets.size() ||
      out.target_count > HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1 ||
      out.shard_capacity_bytes == 0 || out.shard_capacity_bytes != comm.shard_capacity_bytes) return false;
  for (std::size_t i = out.target_count; i != HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1; ++i) {
    const auto* b = reinterpret_cast<const std::uint8_t*>(&out.targets[i]);
    if (!std::all_of(b, b + sizeof(out.targets[i]), [](std::uint8_t v) { return v == 0; })) return false;
  }
  verified.clear();
  verified.reserve(out.target_count);
  platform::ports::FailureDomainCheckRequest dreq{{}, 1};
  dreq.targets.reserve(out.target_count);
  std::set<std::string> seen;
  for (std::size_t i = 0; i != out.target_count; ++i) {
    const auto& a = out.targets[i];
    if (a.reserved0 != 0 || a.shard_index != i || a.node_identity_length == 0 ||
        a.node_identity_length > HFS_CONTROL_MAX_IDENTITY_BYTES_V1 ||
        a.device_identity_length == 0 || a.device_identity_length > HFS_CONTROL_MAX_IDENTITY_BYTES_V1 ||
        !printable_ascii(a.node_identity, a.node_identity_length) ||
        !printable_ascii(a.device_identity, a.device_identity_length) ||
        !zero_tail(a.node_identity, a.node_identity_length, sizeof(a.node_identity)) ||
        !zero_tail(a.device_identity, a.device_identity_length, sizeof(a.device_identity))) return false;
    std::string node(reinterpret_cast<const char*>(a.node_identity), a.node_identity_length);
    std::string dev(reinterpret_cast<const char*>(a.device_identity), a.device_identity_length);
    if (!seen.insert(node).second) return false;
    auto it = std::find_if(known.begin(), known.end(),
                           [&](const auto& k) { return k.node_identity == node && k.device_identity == dev; });
    if (it == known.end()) return false;
    verified.push_back({static_cast<std::uint8_t>(a.shard_index), node, dev});
    dreq.targets.push_back({static_cast<std::uint8_t>(a.shard_index), std::move(node), std::move(dev), it->domain_path_digest});
  }
  return resolver.verify_domain_isolation(dreq).ok();
}

PlacementDecision dispatch_placement(
    const platform::ports::PlacementResolverPort& resolver,
    const platform::ports::PlacementDecision& resolved,
    std::span<const platform::ports::PlacementTarget> known, std::uint32_t pg_index,
    std::uint64_t map_generation, const platform::ports::Digest256& map_identity) {
  PlacementDecision comm{resolved.found, resolved.pg_index, resolved.shard_capacity_bytes, {}, ResultSource::community, FallbackReason::none};
  if (!resolved.found) return comm;
  for (const auto& t : resolved.targets) comm.targets.push_back({t.shard_index, t.node_identity, t.device_identity});
  const bool bounded = !comm.targets.empty() && comm.targets.size() <= HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1 &&
      std::all_of(comm.targets.begin(), comm.targets.end(), [](const auto& t) {
        return t.node_identity.size() <= HFS_CONTROL_MAX_IDENTITY_BYTES_V1 &&
               t.device_identity.size() <= HFS_CONTROL_MAX_IDENTITY_BYTES_V1;
      });
  if (!bounded) { comm.fallback = FallbackReason::input_too_large; count(comm.fallback); return comm; }
  auto lease = acquire(false);
  if (!lease.state) { comm.fallback = lease.unavailable; count(comm.fallback); return comm; }
  hfs_control_placement_request_v1 req{HFS_CONTROL_PLACEMENT_REQUEST_V1_SIZE, HFS_CONTROL_EXTENSION_ABI_V1,
                                       pg_index, HFS_CONTROL_MAX_PLACEMENT_TARGETS_V1, map_generation, {}, {}};
  std::copy(map_identity.begin(), map_identity.end(), req.map_identity);
  hfs_control_placement_result_v1 out{};
  out.struct_size = HFS_CONTROL_PLACEMENT_RESULT_V1_SIZE;
  out.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  ++counters.calls;
  const auto state = lease.state;
  auto reason = run_watchdog(lease, req, out, state->extension.placement_lookup, state->extension.placement_work_budget);
  std::vector<PlacementTarget> verified;
  if (reason == FallbackReason::none && !valid_placement(out, comm, known, resolver, verified)) {
    quarantine(state);
    reason = FallbackReason::malformed;
  }
  if (reason != FallbackReason::none) { comm.fallback = reason; count(reason); return comm; }
  comm.targets = std::move(verified);
  comm.source = ResultSource::extension;
  ++counters.accepted;
  return comm;
}

}  // namespace

ScheduleDecision schedule(std::span<const QueueItem> queue, std::uint64_t current_fencing_epoch,
                          std::uint64_t available_credits) noexcept {
  auto comm = community_schedule(queue, current_fencing_epoch, available_credits);
  if (queue.size() > HFS_CONTROL_MAX_QUEUE_CANDIDATES_V1) {
    comm.fallback = FallbackReason::input_too_large; count(comm.fallback); return comm;
  }
  auto lease = acquire(true);
  if (!lease.state) { comm.fallback = lease.unavailable; count(comm.fallback); return comm; }
  hfs_control_schedule_request_v1 req{};
  req.struct_size = HFS_CONTROL_SCHEDULE_REQUEST_V1_SIZE;
  req.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  req.candidate_count = static_cast<std::uint32_t>(queue.size());
  req.current_fencing_epoch = current_fencing_epoch;
  req.available_credits = available_credits;
  for (std::size_t i = 0; i != queue.size(); ++i) {
    req.candidates[i] = {queue[i].ticket, queue[i].enqueue_sequence, queue[i].fencing_epoch,
                         queue[i].credit_cost, queue[i].cancelled ? HFS_CONTROL_QUEUE_CANCELLED : UINT32_C(0)};
  }
  hfs_control_schedule_result_v1 out{};
  out.struct_size = HFS_CONTROL_SCHEDULE_RESULT_V1_SIZE;
  out.abi_version = HFS_CONTROL_EXTENSION_ABI_V1;
  out.selected_index = UINT32_MAX;
  ++counters.calls;
  const auto state = lease.state;
  auto reason = run_watchdog(lease, req, out, state->extension.schedule, state->extension.control_work_budget);
  if (reason == FallbackReason::none &&
      !valid_schedule(out, comm, queue, current_fencing_epoch, available_credits)) {
    quarantine(state);
    reason = FallbackReason::malformed;
  }
  if (reason != FallbackReason::none) { comm.fallback = reason; count(reason); return comm; }
  ScheduleDecision dec;
  dec.outcome = out.outcome;
  if (out.outcome == HFS_CONTROL_SCHEDULE_SELECTED) {
    dec.selected_index = out.selected_index;
    dec.selected_ticket = out.selected_ticket;
    dec.selected_enqueue_sequence = out.selected_enqueue_sequence;
  }
  dec.source = ResultSource::extension;
  ++counters.accepted;
  return dec;
}

PlacementDecision lookup_placement(const platform::ports::PlacementResolverPort& resolver,
                                   const platform::ports::PlacementTableView& table, std::uint32_t pg_index,
                                   std::uint64_t map_generation, const platform::ports::Digest256& map_identity) {
  auto res = resolver.lookup_pg(table, pg_index, map_generation, map_identity);
  if (!res.has_value() || !res.value().found) return {false, pg_index, 0, {}, ResultSource::community, FallbackReason::none};
  std::vector<platform::ports::PlacementTarget> known;
  for (const auto& r : table.rows) for (const auto& t : r.targets) known.push_back(t);
  return dispatch_placement(resolver, res.value(), known, pg_index, map_generation, map_identity);
}

PlacementDecision lookup_placement(const platform::ports::PlacementResolverPort& resolver,
                                   std::uint32_t pg_index, std::uint64_t map_generation,
                                   const platform::ports::Digest256& map_identity) {
  auto res = resolver.lookup_pg(pg_index, map_generation, map_identity);
  if (!res.has_value() || !res.value().found) return {false, pg_index, 0, {}, ResultSource::community, FallbackReason::none};
  return dispatch_placement(resolver, res.value(), res.value().targets, pg_index, map_generation, map_identity);
}

Statistics statistics() noexcept {
  return {counters.calls.load(), counters.accepted.load(), counters.absent.load(),
          counters.quarantined.load(), counters.input_too_large.load(), counters.failed.load(),
          counters.malformed.load(), counters.over_budget.load(), counters.slow.load()};
}

Registration::Registration(const hfs_control_extension_v1& extension) noexcept {
  status_ = hfs_control_extension_register_v1(&extension, &handle_);
}
Registration::~Registration() { if (registered()) (void)hfs_control_extension_unregister_v1(&handle_); }
hfs_control_extension_status_v1 Registration::status() const noexcept { return status_; }
bool Registration::registered() const noexcept {
  return status_ == HFS_CONTROL_EXTENSION_OK && handle_.generation != 0;
}

}  // namespace harnessfs::extensions::control

extern "C" hfs_control_extension_status_v1 hfs_control_extension_register_v1(
    const hfs_control_extension_v1* ext, hfs_control_extension_handle_v1* handle) {
  using namespace harnessfs::extensions::control;
  if (handle == nullptr) return HFS_CONTROL_EXTENSION_INVALID_ARGUMENT;
  *handle = {HFS_CONTROL_EXTENSION_HANDLE_V1_SIZE, HFS_CONTROL_EXTENSION_ABI_V1, 0, {}};
  if (ext == nullptr) return HFS_CONTROL_EXTENSION_INVALID_ARGUMENT;
  if (ext->struct_size != HFS_CONTROL_EXTENSION_V1_SIZE || ext->abi_version != HFS_CONTROL_EXTENSION_ABI_V1 ||
      ext->flags != 0 || ext->reserved0 != 0 || !all_zero(ext->reserved) ||
      (ext->schedule == nullptr && ext->placement_lookup == nullptr) ||
      ext->maximum_call_nanoseconds == 0 || ext->maximum_call_nanoseconds > HFS_CONTROL_MAX_CALL_NANOSECONDS_V1 ||
      (ext->schedule == nullptr ? ext->control_work_budget != 0
                                : ext->control_work_budget == 0 || ext->control_work_budget > HFS_CONTROL_MAX_WORK_BUDGET_V1) ||
      (ext->placement_lookup == nullptr ? ext->placement_work_budget != 0
                                        : ext->placement_work_budget == 0 || ext->placement_work_budget > HFS_CONTROL_MAX_WORK_BUDGET_V1)) {
    return HFS_CONTROL_EXTENSION_INCOMPATIBLE;
  }
  std::lock_guard lock(registry_mutex);
  if (registered) return HFS_CONTROL_EXTENSION_ALREADY_REGISTERED;
  try {
    auto state = std::make_shared<State>();
    state->extension = *ext;
    if (next_generation == std::numeric_limits<std::uint64_t>::max()) return HFS_CONTROL_EXTENSION_BUSY;
    state->generation = next_generation++;
    handle->generation = state->generation;
    registered = std::move(state);
  } catch (const std::bad_alloc&) { return HFS_CONTROL_EXTENSION_BUSY; }
  return HFS_CONTROL_EXTENSION_OK;
}

extern "C" hfs_control_extension_status_v1 hfs_control_extension_unregister_v1(
    const hfs_control_extension_handle_v1* handle) {
  using namespace harnessfs::extensions::control;
  if (handle == nullptr || handle->struct_size != HFS_CONTROL_EXTENSION_HANDLE_V1_SIZE ||
      handle->abi_version != HFS_CONTROL_EXTENSION_ABI_V1 || handle->generation == 0 ||
      !all_zero(handle->reserved)) return HFS_CONTROL_EXTENSION_INVALID_ARGUMENT;
  std::vector<std::thread> to_join;
  {
    std::unique_lock lock(registry_mutex);
    if (!registered || registered->generation != handle->generation) return HFS_CONTROL_EXTENSION_NOT_REGISTERED;
    if (calling_state == registered.get()) return HFS_CONTROL_EXTENSION_BUSY;
    auto state = registered;
    registered.reset();
    state->closing = true;
    state->drained.wait(lock, [&] { return state->in_flight == 0; });
    to_join.swap(state->timed_out_workers);
  }
  for (auto& w : to_join) if (w.joinable()) w.join();
  return HFS_CONTROL_EXTENSION_OK;
}
