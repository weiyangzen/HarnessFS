#pragma once

#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/repair/scheduler/scheduler.hpp>

#include <cstdint>
#include <optional>

namespace harnessfs::repair::throttle {

inline constexpr std::uint32_t kPartsPerMillion =
    platform::ports::kPartsPerMillion;

using Config = platform::ports::RepairThrottleConfig;
using Decision = platform::ports::RepairThrottleDecision;
using State = platform::ports::RepairThrottleState;
using LatencyQuantiles = platform::ports::LatencyQuantiles;
using ResourceView = platform::ports::RepairResourceView;

class Controller final {
 public:
  [[nodiscard]] static std::optional<Controller> create(
      Config config,
      platform::ports::SchedulerBudgetPort* budget_port = nullptr,
      platform::ports::MetricsSink* metrics_sink = nullptr) noexcept;

  // Malformed quantiles fail closed (no_signal, share=0, repair_allowed=false).
  // Idle clusters (sample_count < minimum_latency_samples with non-breaching
  // p99) receive full 100% repair budget (steady, kPartsPerMillion, allowed).
  // Callers wiring a live SchedulerBudgetPort* must supply a populated
  // ResourceView (max_concurrent_jobs > 0), since BackgroundSchedulerBudget
  // treats max_concurrent_jobs == 0 as admission_stop.
  [[nodiscard]] Decision update(
      const LatencyQuantiles& foreground,
      const ResourceView& resources = {}) noexcept;

  [[nodiscard]] const Config& config() const noexcept { return config_; }
  [[nodiscard]] std::uint64_t backoff_guard_nanoseconds() const noexcept {
    return backoff_guard_nanoseconds_;
  }
  [[nodiscard]] std::uint64_t recovery_watermark_nanoseconds() const noexcept {
    return recovery_watermark_nanoseconds_;
  }

 private:
  Controller(Config config, std::uint64_t backoff_guard_nanoseconds,
             std::uint64_t recovery_watermark_nanoseconds,
             platform::ports::SchedulerBudgetPort* budget_port,
             platform::ports::MetricsSink* metrics_sink) noexcept;

  Config config_;
  std::uint64_t backoff_guard_nanoseconds_{};
  std::uint64_t recovery_watermark_nanoseconds_{};
  platform::ports::SchedulerBudgetPort* budget_port_{nullptr};
  platform::ports::MetricsSink* metrics_sink_{nullptr};
  std::uint64_t sequence_{};
  std::uint64_t backoff_events_total_{};
  std::uint64_t pre_admission_backoff_events_total_{};
  std::uint64_t admission_stops_total_{};
  std::uint32_t repair_share_parts_per_million_{};
  std::uint32_t consecutive_safe_windows_{};
};

[[nodiscard]] scheduler::ResourceSnapshot apply(
    const Decision& decision,
    const scheduler::ResourceSnapshot& resources) noexcept;

}  // namespace harnessfs::repair::throttle
