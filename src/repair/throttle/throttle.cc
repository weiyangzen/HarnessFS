#include <harnessfs/metrics/repair_throttle.hpp>

#include <algorithm>
#include <limits>

namespace harnessfs::repair::throttle {
namespace {

std::uint64_t scale_down(std::uint64_t value,
                         std::uint32_t parts_per_million) noexcept {
  const auto scale = std::min(parts_per_million, kPartsPerMillion);
  return (value / kPartsPerMillion) * scale +
         ((value % kPartsPerMillion) * scale) / kPartsPerMillion;
}

void saturating_increment(std::uint64_t& value) noexcept {
  if (value != std::numeric_limits<std::uint64_t>::max()) ++value;
}

bool valid(const Config& config, std::uint64_t guard,
           std::uint64_t recovery) noexcept {
  return config.foreground_p99_admission_threshold_nanoseconds > 1 &&
         config.backoff_guard_parts_per_million > 0 &&
         config.backoff_guard_parts_per_million < kPartsPerMillion &&
         config.recovery_parts_per_million > 0 &&
         config.recovery_parts_per_million <
             config.backoff_guard_parts_per_million &&
         config.minimum_repair_share_parts_per_million <=
             config.initial_repair_share_parts_per_million &&
         config.initial_repair_share_parts_per_million <=
             config.maximum_repair_share_parts_per_million &&
         config.maximum_repair_share_parts_per_million <= kPartsPerMillion &&
         config.multiplicative_decrease_parts_per_million > 0 &&
         config.multiplicative_decrease_parts_per_million < kPartsPerMillion &&
         config.additive_increase_parts_per_million > 0 &&
         config.safe_windows_before_increase > 0 &&
         config.minimum_latency_samples > 0 && recovery < guard &&
         guard < config.foreground_p99_admission_threshold_nanoseconds;
}

}  // namespace

Controller::Controller(Config config, std::uint64_t backoff_guard_nanoseconds,
                       std::uint64_t recovery_watermark_nanoseconds) noexcept
    : config_(config),
      backoff_guard_nanoseconds_(backoff_guard_nanoseconds),
      recovery_watermark_nanoseconds_(recovery_watermark_nanoseconds),
      repair_share_parts_per_million_(
          config.initial_repair_share_parts_per_million) {}

std::optional<Controller> Controller::create(Config config) noexcept {
  const auto guard = scale_down(
      config.foreground_p99_admission_threshold_nanoseconds,
      config.backoff_guard_parts_per_million);
  const auto recovery = scale_down(
      config.foreground_p99_admission_threshold_nanoseconds,
      config.recovery_parts_per_million);
  if (!valid(config, guard, recovery)) return std::nullopt;
  return Controller(config, guard, recovery);
}

Decision Controller::update(
    const metrics::LatencyQuantiles& foreground) noexcept {
  saturating_increment(sequence_);
  const auto previous = repair_share_parts_per_million_;
  const bool signal_valid =
      foreground.sample_count >= config_.minimum_latency_samples &&
      foreground.p50_nanoseconds <= foreground.p95_nanoseconds &&
      foreground.p95_nanoseconds <= foreground.p99_nanoseconds;
  if (!signal_valid) {
    consecutive_safe_windows_ = 0;
    return {metrics::RepairThrottleState::no_signal,
            sequence_,
            previous,
            0,
            foreground.p99_nanoseconds,
            backoff_guard_nanoseconds_,
            recovery_watermark_nanoseconds_,
            config_.foreground_p99_admission_threshold_nanoseconds,
            backoff_events_total_,
            pre_admission_backoff_events_total_,
            admission_stops_total_,
            false,
            false};
  }

  auto state = metrics::RepairThrottleState::steady;
  bool pre_admission_backoff = false;
  if (foreground.p99_nanoseconds >=
      config_.foreground_p99_admission_threshold_nanoseconds) {
    repair_share_parts_per_million_ = 0;
    consecutive_safe_windows_ = 0;
    saturating_increment(admission_stops_total_);
    state = metrics::RepairThrottleState::admission_stop;
  } else if (foreground.p99_nanoseconds >= backoff_guard_nanoseconds_) {
    auto reduced = static_cast<std::uint32_t>(scale_down(
        repair_share_parts_per_million_,
        config_.multiplicative_decrease_parts_per_million));
    reduced = std::max(reduced,
                       config_.minimum_repair_share_parts_per_million);
    repair_share_parts_per_million_ = reduced;
    consecutive_safe_windows_ = 0;
    if (repair_share_parts_per_million_ < previous) {
      saturating_increment(backoff_events_total_);
      saturating_increment(pre_admission_backoff_events_total_);
      pre_admission_backoff = true;
    }
    state = metrics::RepairThrottleState::backing_off;
  } else if (foreground.p99_nanoseconds <=
             recovery_watermark_nanoseconds_) {
    if (consecutive_safe_windows_ !=
        std::numeric_limits<std::uint32_t>::max()) {
      ++consecutive_safe_windows_;
    }
    if (consecutive_safe_windows_ >=
            config_.safe_windows_before_increase &&
        repair_share_parts_per_million_ <
            config_.maximum_repair_share_parts_per_million) {
      const auto room = config_.maximum_repair_share_parts_per_million -
                        repair_share_parts_per_million_;
      repair_share_parts_per_million_ +=
          std::min(room, config_.additive_increase_parts_per_million);
      consecutive_safe_windows_ = 0;
      state = metrics::RepairThrottleState::recovering;
    }
  } else {
    consecutive_safe_windows_ = 0;
    state = metrics::RepairThrottleState::holding;
  }

  return {state,
          sequence_,
          previous,
          repair_share_parts_per_million_,
          foreground.p99_nanoseconds,
          backoff_guard_nanoseconds_,
          recovery_watermark_nanoseconds_,
          config_.foreground_p99_admission_threshold_nanoseconds,
          backoff_events_total_,
          pre_admission_backoff_events_total_,
          admission_stops_total_,
          repair_share_parts_per_million_ != 0,
          pre_admission_backoff};
}

scheduler::ResourceSnapshot apply(
    const Decision& decision,
    const scheduler::ResourceSnapshot& resources) noexcept {
  auto result = resources;
  const auto share =
      decision.repair_allowed
          ? std::min(decision.repair_share_parts_per_million,
                     kPartsPerMillion)
          : 0U;
  result.available_bytes = scale_down(resources.available_bytes, share);
  result.available_read_ios = scale_down(resources.available_read_ios, share);
  result.available_write_ios = scale_down(resources.available_write_ios, share);
  result.available_inflight_bytes =
      scale_down(resources.available_inflight_bytes, share);
  result.urgent_reserve_available_bytes =
      scale_down(resources.urgent_reserve_available_bytes, share);
  if (resources.available_concurrency < resources.active_jobs) {
    result.available_concurrency = resources.available_concurrency;
  } else {
    const auto additional = resources.available_concurrency -
                            resources.active_jobs;
    result.available_concurrency =
        resources.active_jobs + static_cast<std::uint32_t>(
                                    scale_down(additional, share));
  }
  return result;
}

metrics::RepairThrottleObservation to_observation(
    const Decision& decision) noexcept {
  return {decision.state,
          decision.repair_share_parts_per_million,
          decision.foreground_p99_nanoseconds,
          decision.backoff_guard_nanoseconds,
          decision.admission_threshold_nanoseconds,
          decision.backoff_events_total,
          decision.pre_admission_backoff_events_total,
          decision.admission_stops_total};
}

}  // namespace harnessfs::repair::throttle
