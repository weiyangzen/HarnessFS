#include "hedged_read.hpp"

#include "../fast_path_dispatch/HFS-C-0044.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <utility>

namespace harnessfs::client::hedged_read {
namespace {

using fast_path_dispatch::hfs_c_0044::ScheduledCandidate;

constexpr std::uint32_t kOneMillion = 1'000'000;
constexpr std::uint32_t kMaximumAmplificationPpm = 8'000'000;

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

}  // namespace

struct Coordinator::Impl {
  explicit Impl(Policy initial_policy) : policy(std::move(initial_policy)) {}

  Policy policy;
  mutable std::mutex latency_mutex;
  std::map<std::string, std::uint64_t, std::less<>> latency;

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
      if (found == latency.end()) {
        latency.emplace(identity,
                        attempt.completion_time_us - attempt.start_time_us);
        continue;
      }
      // EWMA alpha=1/4: the history is deliberately slow-moving so one slow
      // tail event does not disable useful hedging on the next request.
      const auto sample = attempt.completion_time_us - attempt.start_time_us;
      found->second = found->second - found->second / 4U + sample / 4U;
      if (found->second == 0) found->second = 1;
    }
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
  if (request.logical_bytes == 0 || request.candidates.empty() ||
      request.candidates.size() > policy.max_candidates || !request.verify ||
      request.required_shards == 0 ||
      (request.layout == Layout::hot && request.required_shards != 1) ||
      (request.layout == Layout::cold && !request.assemble)) {
    return Result<ReadResult>::failure(Errc::invalid_request);
  }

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
    if (!candidate.read) {
      return Result<ReadResult>::failure(Errc::callback_missing);
    }
    if (!identities.insert(candidate.identity).second) {
      return Result<ReadResult>::failure(Errc::duplicate_candidate);
    }
    if (request.layout == Layout::cold &&
        !shards.insert(candidate.shard_index).second) {
      return Result<ReadResult>::failure(Errc::duplicate_shard);
    }
    const auto expected = candidate.expected_bytes == 0
                              ? default_bytes
                              : candidate.expected_bytes;
    if (expected == 0) return Result<ReadResult>::failure(Errc::invalid_request);
    static_cast<void>(expected);
  }
  if (request.layout == Layout::cold &&
      shards.size() < request.required_shards) {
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
  // The required COLD shards are baseline reads; max_hedges adds optional
  // duplicates. HOT has one baseline replica and the same hedge allowance.
  const auto configured_attempts = required + policy.max_hedges;
  const auto attempt_count =
      std::min(request.candidates.size(), configured_attempts);
  const auto hedge_delay = impl_->delay_for(request.candidates.front());
  const auto schedule = fast_path_dispatch::hfs_c_0044::schedule(
      request.candidates.size(), attempt_count, required, hedge_delay);

  std::vector<IssuedAttempt> issued;
  issued.reserve(schedule.size());
  std::uint64_t physical_total = 0;
  std::uint64_t best_completion = std::numeric_limits<std::uint64_t>::max();
  std::optional<Bytes> best_payload;
  std::string winner;
  std::size_t required_successes = request.layout == Layout::hot ? 1 : required;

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

    AttemptReply reply;
    try {
      reply = candidate.read(scheduled.start_time_us);
    } catch (...) {
      impl_->observe(issued, request.candidates);
      return impl_->fail(Errc::callback_failed, 0, 0, issued.size(),
                         physical_total);
    }
    auto physical = std::max<std::uint64_t>(reply.payload.size(),
                                            reply.physical_bytes);
    if (reply.service_time_us >
        std::numeric_limits<std::uint64_t>::max() - scheduled.start_time_us) {
      impl_->observe(issued, request.candidates);
      return impl_->fail(Errc::arithmetic_overflow, 0, 0, issued.size(),
                         physical_total);
    }
    if (physical == 0 || physical > expected) {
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
    if (!reply.transport_ok) {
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
    const auto shard_matches = request.layout == Layout::hot
                                   ? verification.shard_index == 0
                                   : verification.shard_index ==
                                         candidate.shard_index;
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
    if (verified.size() < required_successes) continue;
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

  // A later-started shard can finish before an earlier-started shard. If the
  // launch schedule ended before the final shard's completion was observed,
  // replay the issued completions in time order so COLD never returns a set
  // before all of its members have actually completed.
  if (request.layout == Layout::cold && !best_payload) {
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
      if (verified.size() < required_successes) continue;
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
  if (!best_payload) {
    const auto code = request.layout == Layout::cold
                          ? Errc::insufficient_shards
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
