#include <harnessfs/extensions/retention/dispatcher.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <system_error>
#include <thread>
#include <type_traits>
#include <vector>

namespace harnessfs::extensions::retention {
namespace {

using Clock = std::chrono::steady_clock;
static_assert(std::is_standard_layout_v<hfs_retention_request_v2> &&
              std::is_standard_layout_v<hfs_retention_decision_v2> &&
              std::is_standard_layout_v<hfs_retention_policy_v2> &&
              std::is_standard_layout_v<hfs_retention_handle_v2>);

template <std::size_t N>
bool all_zero(const std::uint8_t (&b)[N]) noexcept {
  return std::all_of(std::begin(b), std::end(b), [](std::uint8_t v) { return v == 0; });
}

struct State {
  hfs_retention_policy_v2 policy{};
  std::uint64_t generation{};
  std::size_t in_flight{};
  bool closing{}, quarantined{};
  std::condition_variable drained;
  std::vector<std::thread> timed_out_workers;
};
struct Counters {
  std::atomic<std::uint64_t> calls{}, community_defaults{}, continuity_bypassed{};
  std::atomic<std::uint64_t> extension_allowed{}, extension_held{}, fail_safe_holds{};
};

std::mutex registry_mutex;
std::shared_ptr<State> registered;
std::uint64_t next_generation{1};
Counters counters;
thread_local State* calling_state{};

struct Lease {
  std::shared_ptr<State> state;
  bool quarantined{false};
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

Lease acquire() noexcept {
  std::lock_guard lock(registry_mutex);
  Lease l;
  if (!registered || registered->closing) return l;
  if (registered->quarantined) { l.quarantined = true; return l; }
  ++registered->in_flight;
  l.state = registered;
  return l;
}

void quarantine(const std::shared_ptr<State>& s, std::thread* w = nullptr) noexcept {
  std::lock_guard lock(registry_mutex);
  s->quarantined = true;
  if (w != nullptr && w->joinable()) {
    try { s->timed_out_workers.push_back(std::move(*w)); } catch (const std::bad_alloc&) { w->join(); }
  }
}

struct CallFrame {
  Lease lease;
  hfs_retention_request_v2 request{};
  hfs_retention_decision_v2 decision{};
  std::mutex mu;
  std::condition_variable cv;
  bool completed{false};
  std::int32_t status{-1};
  Clock::duration elapsed{};
};

Decision fail_safe() noexcept {
  ++counters.fail_safe_holds;
  return {Outcome::hold, Reason::fail_safe_hold, 0, 0, false, true};
}

}  // namespace

Decision evaluate(const Request& req) noexcept {
  ++counters.calls;
  if (req.operation == Operation::continuity_read || req.operation == Operation::continuity_write ||
      req.operation == Operation::continuity_repair || req.operation == Operation::continuity_replace) {
    ++counters.continuity_bypassed;
    return {Outcome::allow, Reason::continuity_law, 0, 0, false, false};
  }
  if (req.operation != Operation::prune_versions) return fail_safe();

  auto lease = acquire();
  if (lease.quarantined) return fail_safe();
  if (!lease.state) { ++counters.community_defaults; return {Outcome::allow, Reason::community_default, 0, 0, false, false}; }

  hfs_retention_request_v2 abi_req{
      HFS_RETENTION_REQUEST_V2_SIZE, HFS_RETENTION_POLICY_ABI_V2, static_cast<hfs_retention_operation_v2>(req.operation),
      static_cast<hfs_retention_entitlement_state_v2>(req.entitlement_state), req.topology_epoch,
      req.retention_policy_id, req.ino, req.inode_gen, req.data_gen, req.created_seq, req.created_ns,
      req.current_seq, req.current_ns, req.hold_until_ns, {}, {}, {}, {}};
  std::copy(req.origin_cluster_uuid.begin(), req.origin_cluster_uuid.end(), abi_req.origin_cluster_uuid);
  std::copy(req.version_id.begin(), req.version_id.end(), abi_req.version_id);
  std::copy(req.content_digest.begin(), req.content_digest.end(), abi_req.content_digest);

  const auto state = lease.state;
  const auto dl = state->policy.maximum_call_nanoseconds;
  std::shared_ptr<CallFrame> f;
  try { f = std::make_shared<CallFrame>(); } catch (const std::bad_alloc&) { quarantine(state); return fail_safe(); }
  f->lease = std::move(lease); f->request = abi_req;
  f->decision = {HFS_RETENTION_DECISION_V2_SIZE, HFS_RETENTION_POLICY_ABI_V2,
                 HFS_RETENTION_OUTCOME_ALLOW, HFS_RETENTION_REASON_COMMUNITY_DEFAULT, 0, 0, {}};
  std::thread worker;
  try {
    worker = std::thread([f, fn = state->policy.evaluate, ctx = state->policy.context]() noexcept {
      auto* prev = calling_state;
      calling_state = f->lease.state.get();
      const auto t0 = Clock::now();
      const std::int32_t rc = fn(ctx, &f->request, &f->decision);
      const auto dt = Clock::now() - t0;
      calling_state = prev;
      { std::lock_guard lk(f->mu); f->status = rc; f->elapsed = dt; f->completed = true; }
      f->cv.notify_all();
    });
  } catch (const std::system_error&) { quarantine(state); return fail_safe(); }

  bool done = false;
  { std::unique_lock lk(f->mu); done = f->cv.wait_for(lk, std::chrono::nanoseconds(dl), [&] { return f->completed; }); }
  if (!done) { quarantine(state, &worker); return fail_safe(); }
  worker.join();

  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(f->elapsed).count();
  const auto& ans = f->decision;
  if (f->status != 0 || ns < 0 || static_cast<std::uint64_t>(ns) > dl ||
      ans.struct_size != HFS_RETENTION_DECISION_V2_SIZE || ans.abi_version != HFS_RETENTION_POLICY_ABI_V2 ||
      !all_zero(ans.reserved) || ans.reason > HFS_RETENTION_REASON_FAIL_SAFE_HOLD ||
      (ans.outcome != HFS_RETENTION_OUTCOME_ALLOW && ans.outcome != HFS_RETENTION_OUTCOME_HOLD)) {
    quarantine(state);
    return fail_safe();
  }
  if (ans.outcome == HFS_RETENTION_OUTCOME_HOLD) {
    ++counters.extension_held;
    return {Outcome::hold, static_cast<Reason>(ans.reason), ans.hold_until_ns, ans.policy_epoch, true, false};
  }
  ++counters.extension_allowed;
  return {Outcome::allow, static_cast<Reason>(ans.reason), ans.hold_until_ns, ans.policy_epoch, true, false};
}

Statistics statistics() noexcept {
  return {counters.calls.load(), counters.community_defaults.load(), counters.continuity_bypassed.load(),
          counters.extension_allowed.load(), counters.extension_held.load(), counters.fail_safe_holds.load()};
}

Registration::Registration(const hfs_retention_policy_v2& policy) noexcept {
  status_ = hfs_retention_policy_register_v2(&policy, &handle_);
}
Registration::~Registration() { if (registered()) (void)hfs_retention_policy_unregister_v2(&handle_); }
hfs_retention_status_v2 Registration::status() const noexcept { return status_; }
bool Registration::registered() const noexcept {
  return status_ == HFS_RETENTION_OK && handle_.generation != 0;
}

}  // namespace harnessfs::extensions::retention

extern "C" hfs_retention_status_v2 hfs_retention_policy_register_v2(
    const hfs_retention_policy_v2* policy, hfs_retention_handle_v2* handle) {
  using namespace harnessfs::extensions::retention;
  if (handle == nullptr) return HFS_RETENTION_INVALID_ARGUMENT;
  *handle = {HFS_RETENTION_HANDLE_V2_SIZE, HFS_RETENTION_POLICY_ABI_V2, 0, {}};
  if (policy == nullptr) return HFS_RETENTION_INVALID_ARGUMENT;
  if (policy->struct_size != HFS_RETENTION_POLICY_V2_SIZE ||
      policy->abi_version != HFS_RETENTION_POLICY_ABI_V2 || policy->flags != 0 || policy->reserved0 != 0 ||
      !all_zero(policy->reserved) || policy->evaluate == nullptr ||
      policy->maximum_call_nanoseconds == 0 ||
      policy->maximum_call_nanoseconds > HFS_RETENTION_MAX_CALL_NANOSECONDS_V2) return HFS_RETENTION_INCOMPATIBLE;
  std::lock_guard lock(registry_mutex);
  if (registered) return HFS_RETENTION_ALREADY_REGISTERED;
  try {
    auto state = std::make_shared<State>();
    state->policy = *policy;
    if (next_generation == std::numeric_limits<std::uint64_t>::max()) return HFS_RETENTION_BUSY;
    state->generation = next_generation++;
    handle->generation = state->generation;
    registered = std::move(state);
  } catch (const std::bad_alloc&) { return HFS_RETENTION_BUSY; }
  return HFS_RETENTION_OK;
}

extern "C" hfs_retention_status_v2 hfs_retention_policy_unregister_v2(
    const hfs_retention_handle_v2* handle) {
  using namespace harnessfs::extensions::retention;
  if (handle == nullptr || handle->struct_size != HFS_RETENTION_HANDLE_V2_SIZE ||
      handle->abi_version != HFS_RETENTION_POLICY_ABI_V2 || handle->generation == 0 ||
      !all_zero(handle->reserved)) return HFS_RETENTION_INVALID_ARGUMENT;
  std::vector<std::thread> to_join;
  {
    std::unique_lock lock(registry_mutex);
    if (!registered || registered->generation != handle->generation) return HFS_RETENTION_NOT_REGISTERED;
    if (calling_state == registered.get()) return HFS_RETENTION_BUSY;
    auto state = registered;
    registered.reset();
    state->closing = true;
    state->drained.wait(lock, [&] { return state->in_flight == 0; });
    to_join.swap(state->timed_out_workers);
  }
  for (auto& w : to_join) if (w.joinable()) w.join();
  return HFS_RETENTION_OK;
}
