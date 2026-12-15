#include <harnessfs/repair/throttle/throttle.hpp>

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

}  // namespace

Controller::Controller(Config config, std::uint64_t backoff_guard_nanoseconds,
                       std::uint64_t recovery_watermark_nanoseconds,
                       platform::ports::SchedulerBudgetPort* budget_port,
                       platform::ports::MetricsSink* metrics_sink) noexcept
    : config_(config),
      backoff_guard_nanoseconds_(backoff_guard_nanoseconds),
      recovery_watermark_nanoseconds_(recovery_watermark_nanoseconds),
      budget_port_(budget_port),
      metrics_sink_(metrics_sink),
      repair_share_parts_per_million_(
          config.initial_repair_share_parts_per_million) {}

std::optional<Controller> Controller::create(
    Config config, platform::ports::SchedulerBudgetPort* budget_port,
    platform::ports::MetricsSink* metrics_sink) noexcept {
  if (!platform::ports::validate_repair_throttle_config(config).ok() ||
      config.foreground_p99_admission_threshold_nanoseconds <= 1) {
    return std::nullopt;
  }
  const auto guard = scale_down(
      config.foreground_p99_admission_threshold_nanoseconds,
      config.backoff_guard_parts_per_million);
  const auto recovery = scale_down(
      config.foreground_p99_admission_threshold_nanoseconds,
      config.recovery_parts_per_million);
  if (!(recovery < guard &&
        guard < config.foreground_p99_admission_threshold_nanoseconds)) {
    return std::nullopt;
  }
  return Controller(config, guard, recovery, budget_port, metrics_sink);
}

Decision Controller::update(const LatencyQuantiles& foreground,
                            const ResourceView& resources) noexcept {
  saturating_increment(sequence_);
  const auto previous = repair_share_parts_per_million_;
  auto publish = [&](Decision d) noexcept {
    if (metrics_sink_ != nullptr) {
      (void)metrics_sink_->replace_throttle(d);
    }
    return d;
  };

  const bool quantiles_valid =
      foreground.p50_nanoseconds <= foreground.p95_nanoseconds &&
      foreground.p95_nanoseconds <= foreground.p99_nanoseconds;
  if (!quantiles_valid) {
    consecutive_safe_windows_ = 0;
    return publish({State::no_signal,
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
                    false});
  }

  if (foreground.sample_count < config_.minimum_latency_samples &&
      (foreground.sample_count == 0 ||
       foreground.p99_nanoseconds < backoff_guard_nanoseconds_)) {
    repair_share_parts_per_million_ = kPartsPerMillion;
    consecutive_safe_windows_ = 0;
    return publish({State::steady,
                    sequence_,
                    previous,
                    kPartsPerMillion,
                    foreground.p99_nanoseconds,
                    backoff_guard_nanoseconds_,
                    recovery_watermark_nanoseconds_,
                    config_.foreground_p99_admission_threshold_nanoseconds,
                    backoff_events_total_,
                    pre_admission_backoff_events_total_,
                    admission_stops_total_,
                    true,
                    false});
  }

  if (budget_port_ != nullptr &&
      foreground.sample_count >= config_.minimum_latency_samples) {
    auto delegated =
        budget_port_->evaluate_throttle(config_, foreground, resources);
    if (delegated) {
      auto decision = delegated.value();
      if (decision.sequence == 0) decision.sequence = sequence_;
      repair_share_parts_per_million_ = decision.repair_share_parts_per_million;
      return publish(decision);
    }
  }

  auto state = State::steady;
  bool pre_admission_backoff = false;
  if (foreground.p99_nanoseconds >=
      config_.foreground_p99_admission_threshold_nanoseconds) {
    repair_share_parts_per_million_ = 0;
    consecutive_safe_windows_ = 0;
    saturating_increment(admission_stops_total_);
    state = State::admission_stop;
  } else if (foreground.p99_nanoseconds >= backoff_guard_nanoseconds_) {
    const std::uint32_t current = std::clamp(
        repair_share_parts_per_million_,
        config_.minimum_repair_share_parts_per_million,
        config_.maximum_repair_share_parts_per_million);
    auto reduced = static_cast<std::uint32_t>(scale_down(
        current, config_.multiplicative_decrease_parts_per_million));
    reduced = std::max(reduced, config_.minimum_repair_share_parts_per_million);
    repair_share_parts_per_million_ = reduced;
    consecutive_safe_windows_ = 0;
    if (repair_share_parts_per_million_ < previous) {
      saturating_increment(backoff_events_total_);
      saturating_increment(pre_admission_backoff_events_total_);
      pre_admission_backoff = true;
    }
    state = State::backing_off;
  } else if (foreground.p99_nanoseconds <= recovery_watermark_nanoseconds_) {
    if (repair_share_parts_per_million_ == 0 ||
        repair_share_parts_per_million_ >
            config_.maximum_repair_share_parts_per_million) {
      repair_share_parts_per_million_ =
          config_.initial_repair_share_parts_per_million;
    }
    if (consecutive_safe_windows_ !=
        std::numeric_limits<std::uint32_t>::max()) {
      ++consecutive_safe_windows_;
    }
    if (consecutive_safe_windows_ >= config_.safe_windows_before_increase &&
        repair_share_parts_per_million_ <
            config_.maximum_repair_share_parts_per_million) {
      const auto room = config_.maximum_repair_share_parts_per_million -
                        repair_share_parts_per_million_;
      repair_share_parts_per_million_ +=
          std::min(room, config_.additive_increase_parts_per_million);
      consecutive_safe_windows_ = 0;
      state = State::recovering;
    }
  } else {
    if (repair_share_parts_per_million_ == 0 ||
        repair_share_parts_per_million_ >
            config_.maximum_repair_share_parts_per_million) {
      repair_share_parts_per_million_ =
          config_.initial_repair_share_parts_per_million;
    }
    consecutive_safe_windows_ = 0;
    state = State::holding;
  }

  return publish({state,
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
                  pre_admission_backoff});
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
    const auto additional =
        resources.available_concurrency - resources.active_jobs;
    result.available_concurrency =
        resources.active_jobs +
        static_cast<std::uint32_t>(scale_down(additional, share));
  }
  return result;
}

}  // namespace harnessfs::repair::throttle
