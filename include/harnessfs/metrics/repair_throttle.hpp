#pragma once

#include <harnessfs/metrics/observability.hpp>
#include <harnessfs/repair/scheduler/scheduler.hpp>

#include <cstdint>
#include <optional>

namespace harnessfs::repair::throttle {

inline constexpr std::uint32_t kPartsPerMillion = 1'000'000;

// All limits are frozen for the lifetime of Controller. The backoff guard and
// recovery watermark are ratios of the admission threshold and must satisfy:
// recovery < backoff < admission.
struct Config {
  std::uint64_t foreground_p99_admission_threshold_nanoseconds{15'000'000};
  std::uint32_t backoff_guard_parts_per_million{900'000};
  std::uint32_t recovery_parts_per_million{750'000};
  std::uint32_t initial_repair_share_parts_per_million{250'000};
  std::uint32_t minimum_repair_share_parts_per_million{10'000};
  std::uint32_t maximum_repair_share_parts_per_million{500'000};
  std::uint32_t multiplicative_decrease_parts_per_million{500'000};
  std::uint32_t additive_increase_parts_per_million{25'000};
  std::uint32_t safe_windows_before_increase{3};
  std::uint64_t minimum_latency_samples{1};

  friend constexpr bool operator==(const Config&, const Config&) = default;
};

struct Decision {
  metrics::RepairThrottleState state{metrics::RepairThrottleState::no_signal};
  std::uint64_t sequence{};
  std::uint32_t previous_share_parts_per_million{};
  std::uint32_t repair_share_parts_per_million{};
  std::uint64_t foreground_p99_nanoseconds{};
  std::uint64_t backoff_guard_nanoseconds{};
  std::uint64_t recovery_watermark_nanoseconds{};
  std::uint64_t admission_threshold_nanoseconds{};
  std::uint64_t backoff_events_total{};
  std::uint64_t pre_admission_backoff_events_total{};
  std::uint64_t admission_stops_total{};
  bool repair_allowed{};
  bool pre_admission_backoff{};

  friend constexpr bool operator==(const Decision&, const Decision&) = default;
};

class Controller final {
 public:
  [[nodiscard]] static std::optional<Controller> create(Config config) noexcept;

  // Missing or malformed latency input fails closed for this decision and
  // grants no repair resources. It does not erase the last valid controller
  // state, so a later valid observation can recover normally.
  [[nodiscard]] Decision update(
      const metrics::LatencyQuantiles& foreground) noexcept;

  [[nodiscard]] const Config& config() const noexcept { return config_; }
  [[nodiscard]] std::uint64_t backoff_guard_nanoseconds() const noexcept {
    return backoff_guard_nanoseconds_;
  }
  [[nodiscard]] std::uint64_t recovery_watermark_nanoseconds() const noexcept {
    return recovery_watermark_nanoseconds_;
  }

 private:
  Controller(Config config, std::uint64_t backoff_guard_nanoseconds,
             std::uint64_t recovery_watermark_nanoseconds) noexcept;

  Config config_;
  std::uint64_t backoff_guard_nanoseconds_{};
  std::uint64_t recovery_watermark_nanoseconds_{};
  std::uint64_t sequence_{};
  std::uint64_t backoff_events_total_{};
  std::uint64_t pre_admission_backoff_events_total_{};
  std::uint64_t admission_stops_total_{};
  std::uint32_t repair_share_parts_per_million_{};
  std::uint32_t consecutive_safe_windows_{};
};

// Applies the controller allowance to the actual repair scheduler resource
// view. Already-active jobs are preserved; only additional dispatch capacity
// is scaled. A fail-closed decision therefore admits no new repair work.
[[nodiscard]] scheduler::ResourceSnapshot apply(
    const Decision& decision,
    const scheduler::ResourceSnapshot& resources) noexcept;

[[nodiscard]] metrics::RepairThrottleObservation to_observation(
    const Decision& decision) noexcept;

}  // namespace harnessfs::repair::throttle
