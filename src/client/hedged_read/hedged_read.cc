#include "hedged_read.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <unordered_map>
#include <utility>

namespace harnessfs::client::hedged_read {
namespace {

constexpr std::uint32_t kOneMillion = 1'000'000;
constexpr std::uint32_t kMaximumAmplificationPpm = 8'000'000;

struct ScheduledCandidate {
  std::size_t index{};
  std::uint64_t start_time_us{};
};

[[nodiscard]] std::vector<ScheduledCandidate> compute_schedule(
    std::size_t candidate_count, std::size_t attempt_count,
    std::size_t baseline_count, std::uint64_t hedge_delay_us) {
  const auto count =
      attempt_count < candidate_count ? attempt_count : candidate_count;
  std::vector<ScheduledCandidate> result;
  result.reserve(count);
  for (std::size_t index = 0; index != count; ++index) {
    const auto hedge_index =
        index < baseline_count ? 0 : index - baseline_count + 1;
    const auto multiplier = static_cast<std::uint64_t>(hedge_index);
    const auto max = std::numeric_limits<std::uint64_t>::max();
    const auto start = hedge_delay_us != 0 && multiplier > max / hedge_delay_us
                           ? max
                           : multiplier * hedge_delay_us;
    result.push_back({index, start});
  }
  return result;
}

struct IssuedAttempt {
  std::size_t candidate_index{};
  std::uint64_t start_time_us{};
  std::uint64_t completion_time_us{};
  std::uint64_t physical_bytes{};
  Verification verification;
  bool accepted{};
};

bool checked_add(std::uint64_t left, std::uint64_t right,
                 std::uint64_t& result) noexcept {
  if (right > std::numeric_limits<std::uint64_t>::max() - left) return false;
  result = left + right;
  return true;
}

bool checked_multiply(std::uint64_t left, std::uint64_t right,
                      std::uint64_t& result) noexcept {
  if (left != 0 && right > std::numeric_limits<std::uint64_t>::max() / left) {
    return false;
  }
  result = left * right;
  return true;
}

bool checked_budget(std::uint64_t logical_bytes, std::uint32_t ppm,
                    std::uint64_t& budget) noexcept {
  std::uint64_t product = 0;
  if (!checked_multiply(logical_bytes, ppm, product)) return false;
  budget = product / kOneMillion;
  return budget != 0 || logical_bytes == 0;
}

std::uint64_t default_expected_bytes(const ReadRequest& request) noexcept {
  if (request.layout == Layout::hot) return request.logical_bytes;
  const auto divisor = static_cast<std::uint64_t>(request.required_shards);
  if (request.logical_bytes >
      std::numeric_limits<std::uint64_t>::max() - (divisor - 1U)) {
    return 0;
  }
  return (request.logical_bytes + divisor - 1U) / divisor;
}

bool is_product_decoded(ProductDecodeReadiness readiness) noexcept {
  return readiness == ProductDecodeReadiness::systematic_verified ||
         readiness == ProductDecodeReadiness::peeling_resolved ||
         readiness == ProductDecodeReadiness::full_rank_certificate;
}

bool is_all_zero(const platform::ports::Uuid& uuid) noexcept {
  for (const auto b : uuid) {
    if (b != platform::ports::Byte{0}) return false;
  }
  return true;
}

platform::ports::Uuid effective_peer_uuid(const Candidate& candidate) noexcept {
  if (!is_all_zero(candidate.peer_uuid)) return candidate.peer_uuid;
  platform::ports::Uuid out{};
  const std::size_t n = std::min(out.size(), candidate.identity.size());
  for (std::size_t i = 0; i < n; ++i) {
    out[i] = static_cast<platform::ports::Byte>(candidate.identity[i]);
  }
  out[0] = static_cast<platform::ports::Byte>(
      static_cast<unsigned>(out[0]) | 0x01U);
  return out;
}

platform::ports::Uuid effective_client_id(
    const ReadRequest& request) noexcept {
  if (!is_all_zero(request.client_id)) return request.client_id;
  platform::ports::Uuid out{};
  out[0] = platform::ports::Byte{0x48};
  out[1] = platform::ports::Byte{0x46};
  out[2] = platform::ports::Byte{0x53};
  out[15] = platform::ports::Byte{0x01};
  return out;
}

std::uint64_t steady_now_ns(std::chrono::steady_clock::time_point tp) noexcept {
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                      tp.time_since_epoch())
                      .count();
  return ns > 0 ? static_cast<std::uint64_t>(ns) : 1ULL;
}

std::uint64_t elapsed_us(std::chrono::steady_clock::time_point start,
                         std::chrono::steady_clock::time_point end) noexcept {
  if (end <= start) return 0;
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(end - start)
          .count());
}

std::chrono::steady_clock::time_point add_clamped_us(
    std::chrono::steady_clock::time_point t0,
    std::uint64_t offset_us) noexcept {
  constexpr std::uint64_t kMaxOffsetUs = 315'360'000'000'000ULL;
  const auto remaining_ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::time_point::max() - t0);
  const std::uint64_t max_us =
      remaining_ns.count() > 0
          ? static_cast<std::uint64_t>(remaining_ns.count()) / 1000ULL
          : 0ULL;
  const std::uint64_t safe_us = std::min({offset_us, kMaxOffsetUs, max_us});
  return t0 + std::chrono::microseconds(static_cast<std::int64_t>(safe_us));
}

// RAII memory budget tracker using ONLY virtual/inline platform::ports calls
// (zero references to port_types.cc out-of-line helpers or daemon/queues).
class ScopedBudgetReservation final {
 public:
  explicit ScopedBudgetReservation(
      platform::ports::MetricsAndBudgetPort* port) noexcept
      : port_(port) {}

  ~ScopedBudgetReservation() { release_all(); }

  ScopedBudgetReservation(const ScopedBudgetReservation&) = delete;
  ScopedBudgetReservation& operator=(const ScopedBudgetReservation&) = delete;

  [[nodiscard]] bool try_reserve(std::size_t bytes) noexcept {
    if (port_ == nullptr || bytes == 0) return true;
    const auto st = port_->memory_budget().try_reserve_bytes(bytes);
    if (!st.ok()) return false;
    reserved_ += bytes;
    return true;
  }

  void release(std::size_t bytes) noexcept {
    if (port_ == nullptr || bytes == 0) return;
    const std::size_t drop = std::min(bytes, reserved_);
    if (drop > 0) {
      port_->memory_budget().release_bytes(drop);
      reserved_ -= drop;
    }
  }

  void release_all() noexcept {
    if (port_ != nullptr && reserved_ > 0) {
      port_->memory_budget().release_bytes(reserved_);
      reserved_ = 0;
    }
  }

 private:
  platform::ports::MetricsAndBudgetPort* port_{nullptr};
  std::size_t reserved_{0};
};

struct SharedSinkState {
  std::mutex mutex;
  std::condition_variable cv;
  std::vector<platform::ports::RpcCompletion> completions;
  std::size_t pending_callbacks{0};
};

class CoordinatorRpcSink final
    : public platform::ports::RpcCompletionSink,
      public std::enable_shared_from_this<CoordinatorRpcSink> {
 public:
  explicit CoordinatorRpcSink(std::shared_ptr<SharedSinkState> state)
      : state_(std::move(state)) {}

  void arm_pending() noexcept {
    std::lock_guard<std::mutex> lock(state_->mutex);
    ++state_->pending_callbacks;
    if (!self_pin_) {
      self_pin_ = shared_from_this();
    }
  }

  void disarm_failed_submit() noexcept {
    std::shared_ptr<CoordinatorRpcSink> release_pin;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      if (state_->pending_callbacks > 0) {
        --state_->pending_callbacks;
      }
      if (state_->pending_callbacks == 0) {
        release_pin = std::move(self_pin_);
      }
    }
  }

  void on_rpc_completion(
      platform::ports::RpcCompletion completion) noexcept override {
    std::shared_ptr<CoordinatorRpcSink> release_pin;
    {
      std::lock_guard<std::mutex> lock(state_->mutex);
      state_->completions.push_back(std::move(completion));
      if (state_->pending_callbacks > 0) {
        --state_->pending_callbacks;
      }
      if (state_->pending_callbacks == 0) {
        release_pin = std::move(self_pin_);
      }
      state_->cv.notify_one();
    }
  }

 private:
  std::shared_ptr<SharedSinkState> state_;
  std::shared_ptr<CoordinatorRpcSink> self_pin_;
};

struct CallbackCompletion {
  std::size_t attempt_slot{};
  std::size_t candidate_index{};
  std::uint64_t start_time_us{};
  std::uint64_t completion_time_us{};
  AttemptReply reply;
  bool threw{false};
};

struct SharedCallbackState {
  std::mutex mutex;
  std::condition_variable cv;
  std::vector<CallbackCompletion> completions;
};

struct WorkerSlot {
  std::shared_ptr<std::atomic<bool>> done;
  std::thread thread;
};

}  // namespace

struct Coordinator::Impl {
  explicit Impl(Policy initial_policy) : policy(std::move(initial_policy)) {}

  ~Impl() {
    std::vector<WorkerSlot> workers_to_join;
    {
      std::lock_guard<std::mutex> lock(workers_mutex);
      workers_to_join.swap(workers);
    }
    for (auto& w : workers_to_join) {
      if (w.thread.joinable()) w.thread.join();
    }
  }

  Policy policy;
  mutable std::mutex latency_mutex;
  std::map<std::string, std::uint64_t, std::less<>> latency;
  std::atomic<std::uint64_t> next_sequence{1};

  std::mutex workers_mutex;
  std::vector<WorkerSlot> workers;

  void reap_finished_workers() {
    std::vector<WorkerSlot> done_workers;
    {
      std::lock_guard<std::mutex> lock(workers_mutex);
      auto it = workers.begin();
      while (it != workers.end()) {
        if (it->done->load(std::memory_order_acquire)) {
          done_workers.push_back(std::move(*it));
          it = workers.erase(it);
        } else {
          ++it;
        }
      }
    }
    for (auto& w : done_workers) {
      if (w.thread.joinable()) w.thread.join();
    }
  }

  [[nodiscard]] Result<ReadResult> fail(Errc code, std::uint64_t expected,
                                        std::uint64_t actual,
                                        std::size_t attempts,
                                        std::uint64_t physical) const {
    return Result<ReadResult>::failure(code, expected, actual, attempts,
                                       physical);
  }

  [[nodiscard]] std::uint64_t delay_for(const Candidate& primary) const {
    std::uint64_t delay = policy.initial_hedge_delay_us;
    std::lock_guard lock(latency_mutex);
    const auto found = latency.find(primary.identity);
    if (found != latency.end()) {
      std::uint64_t product = 0;
      if (checked_multiply(found->second, policy.ewma_delay_fraction_ppm,
                           product)) {
        delay = product / kOneMillion;
      }
    }
    delay = std::max(delay, policy.minimum_hedge_delay_us);
    delay = std::min(delay, policy.maximum_hedge_delay_us);
    return delay;
  }

  void observe(const std::vector<IssuedAttempt>& attempts,
               const std::vector<Candidate>& candidates) {
    std::lock_guard lock(latency_mutex);
    for (const auto& attempt : attempts) {
      if (!attempt.accepted) continue;
      const auto& identity = candidates[attempt.candidate_index].identity;
      const auto found = latency.find(identity);
      const auto sample = attempt.completion_time_us >= attempt.start_time_us
                              ? attempt.completion_time_us - attempt.start_time_us
                              : 0;
      if (found == latency.end()) {
        latency.emplace(identity, sample);
        continue;
      }
      // EWMA alpha=1/4: the history is deliberately slow-moving so one slow
      // tail event does not disable useful hedging on the next request.
      found->second = found->second - found->second / 4U + sample / 4U;
      if (found->second == 0) found->second = 1;
    }
  }

  void record_workload_metric(std::uint64_t elapsed_ns,
                              std::uint64_t logical_bytes,
                              std::uint64_t physical_bytes) const {
    if (policy.metrics_and_budget != nullptr) {
      (void)policy.metrics_and_budget->metrics().observe_workload(
          platform::ports::WorkloadKind::read, elapsed_ns, logical_bytes,
          physical_bytes);
    }
  }

  // Evaluates whether `verified` now satisfies the read completion rules.
  // For Layout::cold_product_raid (V22-GRILL-R2-06), NEVER stops/cancels on
  // raw shard count >= required_shards; requires check_product_certificate()
  // to return systematic_verified, peeling_resolved, or full_rank_certificate.
  [[nodiscard]] bool try_assemble_verified(
      const ReadRequest& request, std::vector<Verification>& verified,
      const Verification& new_verif, std::size_t required_successes,
      std::optional<Bytes>& out_payload, bool& out_threw) const {
    out_threw = false;
    if (request.layout == Layout::hot) {
      if (new_verif.payload.size() != request.logical_bytes) return false;
      out_payload = new_verif.payload;
      return true;
    }
    if (std::find_if(verified.begin(), verified.end(),
                     [&](const Verification& v) {
                       return v.shard_index == new_verif.shard_index;
                     }) != verified.end()) {
      return false;
    }
    verified.push_back(new_verif);

    if (request.layout == Layout::cold_product_raid) {
      ProductDecodeReadiness readiness = ProductDecodeReadiness::pending;
      try {
        readiness = request.check_product_certificate(verified);
      } catch (...) {
        out_threw = true;
        return false;
      }
      if (!is_product_decoded(readiness)) {
        return false;
      }
    } else {
      if (verified.size() < required_successes) return false;
    }

    std::optional<Bytes> assembled;
    try {
      assembled = request.assemble(verified);
    } catch (...) {
      out_threw = true;
      return false;
    }
    if (!assembled || assembled->empty() ||
        assembled->size() != request.logical_bytes) {
      return false;
    }
    out_payload = std::move(assembled);
    return true;
  }

  Result<ReadResult> read_via_transport(
      const ReadRequest& request, platform::ports::RpcTransportPort* transport,
      const std::vector<ScheduledCandidate>& schedule, std::uint64_t budget,
      std::uint64_t default_bytes, std::uint64_t hedge_delay,
      std::size_t required_successes) {
    struct ActiveRpc {
      std::size_t candidate_index{};
      std::uint64_t start_time_us{};
      std::uint64_t expected_bytes{};
      platform::ports::RpcRequestIdentity identity{};
    };

    ScopedBudgetReservation mem_budget(policy.metrics_and_budget);
    auto sink_state = std::make_shared<SharedSinkState>();
    auto sink = std::make_shared<CoordinatorRpcSink>(sink_state);
    const auto client_id = effective_client_id(request);

    const auto t0 = std::chrono::steady_clock::now();
    const auto overall_deadline = add_clamped_us(
        t0, request.request_timeout_us > 0 ? request.request_timeout_us
                                         : 5'000'000ULL);
    const std::uint64_t deadline_ns = steady_now_ns(overall_deadline);

    std::unordered_map<std::uint64_t, ActiveRpc> active;
    std::vector<IssuedAttempt> issued;
    issued.reserve(schedule.size());
    std::vector<Verification> verified;
    std::uint64_t physical_committed = 0;
    std::uint64_t in_flight_expected = 0;
    std::size_t launched_count = 0;
    std::size_t next_to_launch = 0;
    std::optional<Bytes> best_payload;
    std::string winner;
    std::uint64_t best_completion = 0;
    Errc terminal_err = Errc::none;
    std::uint64_t err_expected = 0;
    std::uint64_t err_actual = 0;
    bool budget_blocked_hedge = false;
    bool saw_deadline_exceeded = false;
    std::uint64_t blocked_projected = 0;

    auto cancel_remaining = [&]() {
      std::vector<platform::ports::RpcRequestIdentity> to_cancel;
      to_cancel.reserve(active.size());
      for (const auto& [_, rpc] : active) {
        to_cancel.push_back(rpc.identity);
      }
      for (const auto& id : to_cancel) {
        (void)transport->cancel(id);
      }
      active.clear();
      in_flight_expected = 0;
    };

    while (!best_payload && terminal_err == Errc::none) {
      const auto now = std::chrono::steady_clock::now();
      while (next_to_launch < schedule.size()) {
        const auto& scheduled = schedule[next_to_launch];
        const auto launch_tp = add_clamped_us(t0, scheduled.start_time_us);
        if (now < launch_tp) break;

        const auto& candidate = request.candidates[scheduled.index];
        const auto expected = candidate.expected_bytes == 0
                                  ? default_bytes
                                  : candidate.expected_bytes;
        std::uint64_t projected = 0;
        if (!checked_add(physical_committed, in_flight_expected, projected) ||
            !checked_add(projected, expected, projected) ||
            projected > budget) {
          if (active.empty()) {
            terminal_err = Errc::amplification_budget;
            err_expected = budget;
            err_actual = projected;
          } else {
            budget_blocked_hedge = true;
            blocked_projected = projected;
            next_to_launch = schedule.size();
          }
          break;
        }

        if (expected > std::numeric_limits<std::size_t>::max() ||
            !mem_budget.try_reserve(static_cast<std::size_t>(expected))) {
          terminal_err = Errc::overloaded;
          err_expected = expected;
          err_actual = 0;
          break;
        }

        const std::uint64_t seq =
            next_sequence.fetch_add(1, std::memory_order_relaxed);
        platform::ports::RpcRequestIdentity id{
            effective_peer_uuid(candidate), client_id, seq};
        platform::ports::RpcRequestView view{
            id,
            candidate.lane,
            candidate.message_type,
            candidate.required_features,
            deadline_ns,
            std::span<const platform::ports::Byte>(
                reinterpret_cast<const platform::ports::Byte*>(
                    candidate.request_payload.data()),
                candidate.request_payload.size())};

        sink->arm_pending();
        const auto submit_st = transport->submit(view, sink.get());
        if (!submit_st.ok()) {
          sink->disarm_failed_submit();
          mem_budget.release(static_cast<std::size_t>(expected));
          ++launched_count;
          issued.push_back({scheduled.index, scheduled.start_time_us,
                            elapsed_us(t0, std::chrono::steady_clock::now()),
                            0, {}, false});
          if (submit_st.error().code == platform::ports::PortErrc::overloaded) {
            terminal_err = Errc::overloaded;
            break;
          }
          ++next_to_launch;
          continue;
        }

        in_flight_expected += expected;
        ++launched_count;
        active.emplace(seq, ActiveRpc{scheduled.index, scheduled.start_time_us,
                                      expected, id});
        ++next_to_launch;
      }

      if (terminal_err != Errc::none) break;

      if (!active.empty()) {
        (void)transport->pump(steady_now_ns(std::chrono::steady_clock::now()),
                              64);
      }

      std::vector<platform::ports::RpcCompletion> drained;
      {
        std::lock_guard<std::mutex> sl(sink_state->mutex);
        drained.swap(sink_state->completions);
      }

      for (auto& comp : drained) {
        const auto active_it = active.find(comp.identity.sequence);
        if (active_it == active.end()) continue;
        const ActiveRpc rpc = active_it->second;
        active.erase(active_it);
        in_flight_expected -= rpc.expected_bytes;
        mem_budget.release(static_cast<std::size_t>(rpc.expected_bytes));

        const auto& candidate = request.candidates[rpc.candidate_index];
        const std::uint64_t comp_us =
            elapsed_us(t0, std::chrono::steady_clock::now());
        const bool transport_ok =
            comp.status == platform::ports::PortErrc::none;
        if (comp.status == platform::ports::PortErrc::deadline_exceeded) {
          saw_deadline_exceeded = true;
        }
        const std::uint64_t physical = comp.response_payload.size();

        if (!transport_ok || physical == 0 || physical > rpc.expected_bytes) {
          issued.push_back({rpc.candidate_index, rpc.start_time_us, comp_us,
                            physical, {}, false});
          if (!checked_add(physical_committed, physical, physical_committed) ||
              physical_committed > budget) {
            terminal_err = Errc::amplification_budget;
            err_expected = budget;
            err_actual = physical_committed;
            break;
          }
          continue;
        }
        if (!checked_add(physical_committed, physical, physical_committed) ||
            physical_committed > budget) {
          terminal_err = Errc::amplification_budget;
          err_expected = budget;
          err_actual = physical_committed;
          break;
        }

        Bytes reply_bytes(comp.response_payload.size());
        if (!comp.response_payload.empty()) {
          std::memcpy(reply_bytes.data(), comp.response_payload.data(),
                      comp.response_payload.size());
        }
        AttemptReply reply{
            std::move(reply_bytes),
            comp_us >= rpc.start_time_us ? comp_us - rpc.start_time_us : 0,
            physical,
            true};
        Verification verification;
        try {
          verification = request.verify(candidate, reply);
        } catch (...) {
          terminal_err = Errc::callback_failed;
          break;
        }
        const bool shard_matches =
            request.layout == Layout::hot
                ? verification.shard_index == 0
                : verification.shard_index == candidate.shard_index;
        const bool accepted = verification.accepted && shard_matches &&
                              !verification.payload.empty();
        issued.push_back({rpc.candidate_index, rpc.start_time_us, comp_us,
                          physical, std::move(verification), accepted});
        if (!accepted) continue;

        bool threw = false;
        if (try_assemble_verified(request, verified, issued.back().verification,
                                  required_successes, best_payload, threw)) {
          best_completion = comp_us;
          winner = candidate.identity;
          break;
        }
        if (threw) {
          terminal_err = Errc::callback_failed;
          break;
        }
      }

      if (best_payload || terminal_err != Errc::none) break;
      const auto after_drain = std::chrono::steady_clock::now();
      if (active.empty() && next_to_launch >= schedule.size()) {
        if (saw_deadline_exceeded || after_drain >= overall_deadline) {
          terminal_err = Errc::deadline_exceeded;
        }
        break;
      }
      if (after_drain >= overall_deadline) {
        terminal_err = Errc::deadline_exceeded;
        break;
      }

      auto next_wake = overall_deadline;
      if (next_to_launch < schedule.size()) {
        const auto launch_tp =
            add_clamped_us(t0, schedule[next_to_launch].start_time_us);
        if (launch_tp < next_wake) next_wake = launch_tp;
      }
      if (!active.empty()) {
        const auto poll_slice = after_drain + std::chrono::microseconds(250);
        if (poll_slice < next_wake) next_wake = poll_slice;
      }
      if (next_wake > after_drain) {
        std::unique_lock<std::mutex> sl(sink_state->mutex);
        if (sink_state->completions.empty()) {
          sink_state->cv.wait_until(sl, next_wake, [&]() {
            return !sink_state->completions.empty();
          });
        }
      }
    }

    if (!active.empty()) {
      cancel_remaining();
    }
    observe(issued, request.candidates);
    const auto finish_tp = std::chrono::steady_clock::now();
    const auto wall_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(finish_tp - t0)
            .count());
    record_workload_metric(wall_ns, request.logical_bytes, physical_committed);

    if (terminal_err != Errc::none) {
      return fail(terminal_err, err_expected, err_actual, launched_count,
                  physical_committed);
    }
    if (!best_payload) {
      if (saw_deadline_exceeded || finish_tp >= overall_deadline) {
        return fail(Errc::deadline_exceeded, err_expected, err_actual,
                    launched_count, physical_committed);
      }
      if (budget_blocked_hedge) {
        return fail(Errc::amplification_budget, budget, blocked_projected,
                    launched_count, physical_committed);
      }
      const auto code = request.layout == Layout::hot
                            ? Errc::no_verified_result
                            : Errc::insufficient_shards;
      return fail(code, required_successes, verified.size(), launched_count,
                  physical_committed);
    }
    ReadResult result{std::move(*best_payload),
                      std::move(winner),
                      best_completion,
                      hedge_delay,
                      launched_count,
                      physical_committed,
                      launched_count > 1};
    return Result<ReadResult>::success(std::move(result));
  }

  Result<ReadResult> read_concurrent_callbacks(
      const ReadRequest& request,
      const std::vector<ScheduledCandidate>& schedule, std::uint64_t budget,
      std::uint64_t default_bytes, std::uint64_t hedge_delay,
      std::size_t required_successes) {
    reap_finished_workers();
    ScopedBudgetReservation mem_budget(policy.metrics_and_budget);
    auto cb_state = std::make_shared<SharedCallbackState>();
    const auto t0 = std::chrono::steady_clock::now();
    const auto overall_deadline = add_clamped_us(
        t0, request.request_timeout_us > 0 ? request.request_timeout_us
                                         : 5'000'000ULL);

    struct ActiveCb {
      std::size_t candidate_index{};
      std::uint64_t start_time_us{};
      std::uint64_t expected_bytes{};
    };
    std::unordered_map<std::size_t, ActiveCb> active;
    std::vector<IssuedAttempt> issued;
    issued.reserve(schedule.size());
    std::vector<Verification> verified;
    std::uint64_t physical_committed = 0;
    std::uint64_t in_flight_expected = 0;
    std::size_t launched_count = 0;
    std::size_t next_to_launch = 0;
    std::size_t next_slot = 1;
    std::optional<Bytes> best_payload;
    std::string winner;
    std::uint64_t best_completion = 0;
    Errc terminal_err = Errc::none;
    std::uint64_t err_expected = 0;
    std::uint64_t err_actual = 0;
    bool budget_blocked_hedge = false;
    std::uint64_t blocked_projected = 0;

    while (!best_payload && terminal_err == Errc::none) {
      const auto now = std::chrono::steady_clock::now();
      while (next_to_launch < schedule.size()) {
        const auto& scheduled = schedule[next_to_launch];
        const auto launch_tp = add_clamped_us(t0, scheduled.start_time_us);
        if (now < launch_tp) break;

        const auto& candidate = request.candidates[scheduled.index];
        const auto expected = candidate.expected_bytes == 0
                                  ? default_bytes
                                  : candidate.expected_bytes;
        std::uint64_t projected = 0;
        if (!checked_add(physical_committed, in_flight_expected, projected) ||
            !checked_add(projected, expected, projected) ||
            projected > budget) {
          if (active.empty()) {
            terminal_err = Errc::amplification_budget;
            err_expected = budget;
            err_actual = projected;
          } else {
            budget_blocked_hedge = true;
            blocked_projected = projected;
            next_to_launch = schedule.size();
          }
          break;
        }
        if (expected > std::numeric_limits<std::size_t>::max() ||
            !mem_budget.try_reserve(static_cast<std::size_t>(expected))) {
          terminal_err = Errc::overloaded;
          err_expected = expected;
          err_actual = 0;
          break;
        }

        const std::size_t slot = next_slot++;
        in_flight_expected += expected;
        ++launched_count;
        active.emplace(slot, ActiveCb{scheduled.index, scheduled.start_time_us,
                                      expected});
        auto done_flag = std::make_shared<std::atomic<bool>>(false);
        auto fn_copy = candidate.read;
        const std::size_t cand_idx = scheduled.index;
        const std::uint64_t start_us = scheduled.start_time_us;
        std::thread worker([cb_state, done_flag, t0, slot, cand_idx, start_us,
                            fn = std::move(fn_copy)]() mutable {
          CallbackCompletion comp{slot, cand_idx, start_us, 0, {}, false};
          try {
            comp.reply = fn(start_us);
          } catch (...) {
            comp.threw = true;
          }
          comp.completion_time_us =
              elapsed_us(t0, std::chrono::steady_clock::now());
          {
            std::lock_guard<std::mutex> lock(cb_state->mutex);
            cb_state->completions.push_back(std::move(comp));
            cb_state->cv.notify_one();
          }
          done_flag->store(true, std::memory_order_release);
        });
        {
          std::lock_guard<std::mutex> wl(workers_mutex);
          workers.push_back({std::move(done_flag), std::move(worker)});
        }
        ++next_to_launch;
      }

      if (terminal_err != Errc::none) break;

      std::vector<CallbackCompletion> drained;
      {
        std::lock_guard<std::mutex> lock(cb_state->mutex);
        drained.swap(cb_state->completions);
      }

      for (auto& comp : drained) {
        const auto active_it = active.find(comp.attempt_slot);
        if (active_it == active.end()) continue;
        const ActiveCb cb = active_it->second;
        active.erase(active_it);
        in_flight_expected -= cb.expected_bytes;
        mem_budget.release(static_cast<std::size_t>(cb.expected_bytes));

        if (comp.threw) {
          terminal_err = Errc::callback_failed;
          break;
        }

        const auto& candidate = request.candidates[cb.candidate_index];
        const auto physical = std::max<std::uint64_t>(
            comp.reply.payload.size(), comp.reply.physical_bytes);
        if (physical == 0 || physical > cb.expected_bytes ||
            !comp.reply.transport_ok) {
          issued.push_back({cb.candidate_index, cb.start_time_us,
                            comp.completion_time_us, physical, {}, false});
          if (!checked_add(physical_committed, physical, physical_committed) ||
              physical_committed > budget) {
            terminal_err = Errc::amplification_budget;
            err_expected = budget;
            err_actual = physical_committed;
            break;
          }
          continue;
        }
        if (!checked_add(physical_committed, physical, physical_committed) ||
            physical_committed > budget) {
          terminal_err = Errc::amplification_budget;
          err_expected = budget;
          err_actual = physical_committed;
          break;
        }

        Verification verification;
        try {
          verification = request.verify(candidate, comp.reply);
        } catch (...) {
          terminal_err = Errc::callback_failed;
          break;
        }
        const bool shard_matches =
            request.layout == Layout::hot
                ? verification.shard_index == 0
                : verification.shard_index == candidate.shard_index;
        const bool accepted = verification.accepted && shard_matches &&
                              !verification.payload.empty();
        issued.push_back({cb.candidate_index, cb.start_time_us,
                          comp.completion_time_us, physical,
                          std::move(verification), accepted});
        if (!accepted) continue;

        bool threw = false;
        if (try_assemble_verified(request, verified, issued.back().verification,
                                  required_successes, best_payload, threw)) {
          best_completion = comp.completion_time_us;
          winner = candidate.identity;
          break;
        }
        if (threw) {
          terminal_err = Errc::callback_failed;
          break;
        }
      }

      if (best_payload || terminal_err != Errc::none) break;
      const auto after_drain = std::chrono::steady_clock::now();
      if (active.empty() && next_to_launch >= schedule.size()) {
        if (after_drain >= overall_deadline) {
          terminal_err = Errc::deadline_exceeded;
        }
        break;
      }
      if (after_drain >= overall_deadline) {
        terminal_err = Errc::deadline_exceeded;
        break;
      }

      auto next_wake = overall_deadline;
      if (next_to_launch < schedule.size()) {
        const auto launch_tp =
            add_clamped_us(t0, schedule[next_to_launch].start_time_us);
        if (launch_tp < next_wake) next_wake = launch_tp;
      }
      if (next_wake > after_drain) {
        std::unique_lock<std::mutex> lock(cb_state->mutex);
        if (cb_state->completions.empty()) {
          cb_state->cv.wait_until(lock, next_wake, [&]() {
            return !cb_state->completions.empty();
          });
        }
      }
    }

    observe(issued, request.candidates);
    const auto finish_tp = std::chrono::steady_clock::now();
    const auto wall_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(finish_tp - t0)
            .count());
    record_workload_metric(wall_ns, request.logical_bytes, physical_committed);

    if (terminal_err != Errc::none) {
      return fail(terminal_err, err_expected, err_actual, launched_count,
                  physical_committed);
    }
    if (!best_payload) {
      if (finish_tp >= overall_deadline) {
        return fail(Errc::deadline_exceeded, err_expected, err_actual,
                    launched_count, physical_committed);
      }
      if (budget_blocked_hedge) {
        return fail(Errc::amplification_budget, budget, blocked_projected,
                    launched_count, physical_committed);
      }
      const auto code = request.layout == Layout::hot
                            ? Errc::no_verified_result
                            : Errc::insufficient_shards;
      return fail(code, required_successes, verified.size(), launched_count,
                  physical_committed);
    }
    ReadResult result{std::move(*best_payload),
                      std::move(winner),
                      best_completion,
                      hedge_delay,
                      launched_count,
                      physical_committed,
                      launched_count > 1};
    return Result<ReadResult>::success(std::move(result));
  }
};

Coordinator::Coordinator(Policy policy)
    : impl_(std::make_unique<Impl>(std::move(policy))) {}
Coordinator::~Coordinator() = default;
Coordinator::Coordinator(Coordinator&&) noexcept = default;
Coordinator& Coordinator::operator=(Coordinator&&) noexcept = default;

const Policy& Coordinator::policy() const noexcept { return impl_->policy; }

Result<ReadResult> Coordinator::read(const ReadRequest& request) {
  if (!impl_) return Result<ReadResult>::failure(Errc::invalid_config);
  const auto& policy = impl_->policy;
  if (policy.amplification_limit_ppm < kOneMillion ||
      policy.amplification_limit_ppm > kMaximumAmplificationPpm ||
      policy.max_candidates == 0 || policy.initial_hedge_delay_us == 0 ||
      policy.minimum_hedge_delay_us == 0 ||
      policy.minimum_hedge_delay_us > policy.maximum_hedge_delay_us ||
      policy.ewma_delay_fraction_ppm == 0 ||
      policy.ewma_delay_fraction_ppm > kOneMillion) {
    return Result<ReadResult>::failure(Errc::invalid_config);
  }
  const bool is_cold_layout =
      request.layout == Layout::cold ||
      request.layout == Layout::cold_product_raid;
  if (request.logical_bytes == 0 || request.candidates.empty() ||
      request.candidates.size() > policy.max_candidates || !request.verify ||
      request.required_shards == 0 ||
      (request.layout == Layout::hot && request.required_shards != 1) ||
      (is_cold_layout && !request.assemble) ||
      (request.layout == Layout::cold_product_raid &&
       !request.check_product_certificate)) {
    return Result<ReadResult>::failure(Errc::invalid_request);
  }

  platform::ports::RpcTransportPort* transport =
      request.transport != nullptr ? request.transport : policy.transport;
  const bool use_concurrent_callbacks =
      transport == nullptr &&
      (request.concurrent_callbacks || policy.concurrent_callbacks);

  std::uint64_t budget = 0;
  if (!checked_budget(request.logical_bytes, policy.amplification_limit_ppm,
                      budget)) {
    return Result<ReadResult>::failure(Errc::arithmetic_overflow);
  }

  std::set<std::string, std::less<>> identities;
  std::set<std::uint8_t> shards;
  const auto default_bytes = default_expected_bytes(request);
  if (default_bytes == 0) {
    return Result<ReadResult>::failure(Errc::arithmetic_overflow);
  }
  for (const auto& candidate : request.candidates) {
    if (candidate.identity.empty()) {
      return Result<ReadResult>::failure(Errc::invalid_request);
    }
    if (transport == nullptr && !candidate.read) {
      return Result<ReadResult>::failure(Errc::callback_missing);
    }
    if (!identities.insert(candidate.identity).second) {
      return Result<ReadResult>::failure(Errc::duplicate_candidate);
    }
    if (is_cold_layout && !shards.insert(candidate.shard_index).second) {
      return Result<ReadResult>::failure(Errc::duplicate_shard);
    }
    const auto expected = candidate.expected_bytes == 0
                              ? default_bytes
                              : candidate.expected_bytes;
    if (expected == 0) return Result<ReadResult>::failure(Errc::invalid_request);
    static_cast<void>(expected);
  }
  if (is_cold_layout && shards.size() < request.required_shards) {
    return Result<ReadResult>::failure(Errc::insufficient_shards,
                                       request.required_shards, shards.size());
  }

  const auto primary_expected = request.candidates.front().expected_bytes == 0
                                    ? default_bytes
                                    : request.candidates.front().expected_bytes;
  if (primary_expected > budget) {
    return Result<ReadResult>::failure(Errc::amplification_budget, budget,
                                       primary_expected);
  }

  const auto required = static_cast<std::size_t>(request.required_shards);
  if (policy.max_hedges > std::numeric_limits<std::size_t>::max() - required) {
    return Result<ReadResult>::failure(Errc::arithmetic_overflow);
  }
  const auto configured_attempts = required + policy.max_hedges;
  const auto attempt_count =
      std::min(request.candidates.size(), configured_attempts);
  const auto hedge_delay = impl_->delay_for(request.candidates.front());
  const auto schedule = compute_schedule(request.candidates.size(), attempt_count,
                                         required, hedge_delay);
  const std::size_t required_successes =
      request.layout == Layout::hot ? 1 : required;

  if (transport != nullptr) {
    return impl_->read_via_transport(request, transport, schedule, budget,
                                      default_bytes, hedge_delay,
                                      required_successes);
  }
  if (use_concurrent_callbacks) {
    return impl_->read_concurrent_callbacks(request, schedule, budget,
                                            default_bytes, hedge_delay,
                                            required_successes);
  }

  // Deterministic logical-time path (preserves unowned contract test timing).
  ScopedBudgetReservation mem_budget(policy.metrics_and_budget);
  const auto t0 = std::chrono::steady_clock::now();
  std::vector<IssuedAttempt> issued;
  issued.reserve(schedule.size());
  std::uint64_t physical_total = 0;
  std::uint64_t best_completion = std::numeric_limits<std::uint64_t>::max();
  std::optional<Bytes> best_payload;
  std::string winner;

  for (const ScheduledCandidate& scheduled : schedule) {
    if (best_payload && scheduled.start_time_us >= best_completion) break;
    const auto& candidate = request.candidates[scheduled.index];
    const auto expected = candidate.expected_bytes == 0
                              ? default_bytes
                              : candidate.expected_bytes;
    std::uint64_t projected = 0;
    if (!checked_add(physical_total, expected, projected) || projected > budget) {
      if (!best_payload) {
        impl_->observe(issued, request.candidates);
        return impl_->fail(Errc::amplification_budget, budget, projected,
                           issued.size(), physical_total);
      }
      break;
    }
    if (expected > std::numeric_limits<std::size_t>::max() ||
        !mem_budget.try_reserve(static_cast<std::size_t>(expected))) {
      impl_->observe(issued, request.candidates);
      return impl_->fail(Errc::overloaded, expected, 0, issued.size(),
                         physical_total);
    }

    AttemptReply reply;
    try {
      reply = candidate.read(scheduled.start_time_us);
    } catch (...) {
      impl_->observe(issued, request.candidates);
      return impl_->fail(Errc::callback_failed, 0, 0, issued.size(),
                         physical_total);
    }
    auto physical =
        std::max<std::uint64_t>(reply.payload.size(), reply.physical_bytes);
    if (reply.service_time_us >
        std::numeric_limits<std::uint64_t>::max() - scheduled.start_time_us) {
      impl_->observe(issued, request.candidates);
      return impl_->fail(Errc::arithmetic_overflow, 0, 0, issued.size(),
                         physical_total);
    }
    if (physical == 0 || physical > expected || !reply.transport_ok) {
      issued.push_back({scheduled.index, scheduled.start_time_us,
                        scheduled.start_time_us + reply.service_time_us,
                        physical, {}, false});
      if (!checked_add(physical_total, physical, physical_total) ||
          physical_total > budget) {
        impl_->observe(issued, request.candidates);
        return impl_->fail(Errc::amplification_budget, budget, physical_total,
                           issued.size(), physical_total);
      }
      continue;
    }
    if (!checked_add(physical_total, physical, physical_total) ||
        physical_total > budget) {
      impl_->observe(issued, request.candidates);
      return impl_->fail(Errc::amplification_budget, budget, physical_total,
                         issued.size(), physical_total);
    }
    Verification verification;
    try {
      verification = request.verify(candidate, reply);
    } catch (...) {
      impl_->observe(issued, request.candidates);
      return impl_->fail(Errc::callback_failed, 0, 0, issued.size(),
                         physical_total);
    }
    const auto completion = scheduled.start_time_us + reply.service_time_us;
    const auto shard_matches =
        request.layout == Layout::hot
            ? verification.shard_index == 0
            : verification.shard_index == candidate.shard_index;
    const auto accepted = verification.accepted && shard_matches &&
                          !verification.payload.empty();
    issued.push_back({scheduled.index, scheduled.start_time_us, completion,
                      physical, std::move(verification), accepted});
    if (!accepted) continue;

    if (request.layout == Layout::hot) {
      if (issued.back().verification.payload.size() != request.logical_bytes) {
        continue;
      }
      if (completion < best_completion) {
        best_completion = completion;
        best_payload = issued.back().verification.payload;
        winner = candidate.identity;
      }
      continue;
    }

    std::vector<Verification> verified;
    for (const auto& attempt : issued) {
      if (!attempt.accepted || attempt.verification.payload.empty() ||
          attempt.completion_time_us > completion) {
        continue;
      }
      if (std::find_if(verified.begin(), verified.end(),
                       [&](const Verification& value) {
                         return value.shard_index ==
                                attempt.verification.shard_index;
                       }) == verified.end()) {
        verified.push_back(attempt.verification);
      }
    }
    if (request.layout == Layout::cold_product_raid) {
      ProductDecodeReadiness readiness = ProductDecodeReadiness::pending;
      try {
        readiness = request.check_product_certificate(verified);
      } catch (...) {
        impl_->observe(issued, request.candidates);
        return impl_->fail(Errc::callback_failed, 0, 0, issued.size(),
                           physical_total);
      }
      if (!is_product_decoded(readiness)) continue;
    } else if (verified.size() < required_successes) {
      continue;
    }
    std::optional<Bytes> assembled;
    try {
      assembled = request.assemble(verified);
    } catch (...) {
      impl_->observe(issued, request.candidates);
      return impl_->fail(Errc::callback_failed, 0, 0, issued.size(),
                         physical_total);
    }
    if (!assembled || assembled->empty()) continue;
    if (assembled->size() != request.logical_bytes) continue;
    if (completion < best_completion) {
      best_completion = completion;
      best_payload = std::move(assembled);
      winner = candidate.identity;
    }
  }

  if (is_cold_layout && !best_payload) {
    std::vector<const IssuedAttempt*> completed;
    for (const auto& attempt : issued) {
      if (attempt.accepted && !attempt.verification.payload.empty()) {
        completed.push_back(&attempt);
      }
    }
    std::sort(completed.begin(), completed.end(),
              [](const auto* left, const auto* right) {
                return left->completion_time_us < right->completion_time_us;
              });
    std::vector<Verification> verified;
    for (const auto* attempt : completed) {
      if (std::find_if(verified.begin(), verified.end(),
                       [&](const Verification& value) {
                         return value.shard_index ==
                                attempt->verification.shard_index;
                       }) != verified.end()) {
        continue;
      }
      verified.push_back(attempt->verification);
      if (request.layout == Layout::cold_product_raid) {
        ProductDecodeReadiness readiness = ProductDecodeReadiness::pending;
        try {
          readiness = request.check_product_certificate(verified);
        } catch (...) {
          impl_->observe(issued, request.candidates);
          return impl_->fail(Errc::callback_failed, 0, 0, issued.size(),
                             physical_total);
        }
        if (!is_product_decoded(readiness)) continue;
      } else if (verified.size() < required_successes) {
        continue;
      }
      std::optional<Bytes> assembled;
      try {
        assembled = request.assemble(verified);
      } catch (...) {
        impl_->observe(issued, request.candidates);
        return impl_->fail(Errc::callback_failed, 0, 0, issued.size(),
                           physical_total);
      }
      if (assembled && !assembled->empty() &&
          assembled->size() == request.logical_bytes) {
        best_completion = attempt->completion_time_us;
        best_payload = std::move(assembled);
        winner = request.candidates[attempt->candidate_index].identity;
        break;
      }
    }
  }

  impl_->observe(issued, request.candidates);
  const auto finish_tp = std::chrono::steady_clock::now();
  const auto wall_ns = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(finish_tp - t0)
          .count());
  impl_->record_workload_metric(wall_ns, request.logical_bytes, physical_total);

  if (!best_payload) {
    const auto code = is_cold_layout ? Errc::insufficient_shards
                                     : Errc::no_verified_result;
    return impl_->fail(code, required_successes, issued.size(), issued.size(),
                       physical_total);
  }
  ReadResult result{std::move(*best_payload), std::move(winner), best_completion,
                    hedge_delay, issued.size(), physical_total,
                    issued.size() > 1};
  return Result<ReadResult>::success(std::move(result));
}

std::optional<std::uint64_t> Coordinator::latency_ewma(
    std::string_view identity) const {
  if (!impl_ || identity.empty()) return std::nullopt;
  std::lock_guard lock(impl_->latency_mutex);
  const auto found = impl_->latency.find(identity);
  if (found == impl_->latency.end()) return std::nullopt;
  return found->second;
}

void Coordinator::reset_latency_history() {
  if (!impl_) return;
  std::lock_guard lock(impl_->latency_mutex);
  impl_->latency.clear();
}

}  // namespace harnessfs::client::hedged_read
