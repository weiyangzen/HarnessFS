#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace harnessfs::platform::ports {

inline constexpr std::uint32_t kPartsPerMillion = 1'000'000;

enum class WorkloadKind : std::uint8_t {
  read = 0,
  write = 1,
  fsync = 2,
  metadata = 3,
};

struct LatencyQuantiles {
  std::uint64_t sample_count{};
  std::uint64_t p50_nanoseconds{};
  std::uint64_t p95_nanoseconds{};
  std::uint64_t p99_nanoseconds{};

  friend constexpr bool operator==(const LatencyQuantiles&,
                                   const LatencyQuantiles&) = default;
};

struct ProtectionObservation {
  bool decodable{false};
  bool writable{false};
  bool self_heals_in_place{false};
  bool every_record_satisfies_policy{false};
  std::string self_healing_reason{};

  friend bool operator==(const ProtectionObservation&,
                         const ProtectionObservation&) = default;
};

struct CapacityObservation {
  std::uint64_t raw_total_bytes{};
  std::uint64_t raw_used_bytes{};
  std::uint64_t eligible_free_bytes{};
  std::uint64_t writable_headroom_bytes{};
  std::uint64_t repair_reserve_bytes{};
  std::uint64_t stranded_capacity_bytes{};

  friend constexpr bool operator==(const CapacityObservation&,
                                   const CapacityObservation&) = default;
};

struct RepairObservation {
  std::uint64_t bytes_at_risk{};
  std::uint64_t bytes_remaining{};
  std::uint64_t throughput_bytes_per_second{};
  std::optional<std::uint64_t> eta_seconds{};

  friend constexpr bool operator==(const RepairObservation&,
                                   const RepairObservation&) = default;
};

enum class RepairThrottleState : std::uint8_t {
  no_signal = 0,
  steady = 1,
  holding = 2,
  backing_off = 3,
  admission_stop = 4,
  recovering = 5,
};

struct RepairThrottleConfig {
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

  friend constexpr bool operator==(const RepairThrottleConfig&,
                                   const RepairThrottleConfig&) = default;
};

struct RepairThrottleDecision {
  RepairThrottleState state{RepairThrottleState::no_signal};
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
  bool repair_allowed{false};
  bool pre_admission_backoff{false};

  friend constexpr bool operator==(const RepairThrottleDecision&,
                                   const RepairThrottleDecision&) = default;
};

struct RepairResourceView {
  std::uint64_t max_bytes_per_sec{};
  std::uint32_t max_concurrent_jobs{};
  std::uint64_t available_memory_bytes{};

  friend constexpr bool operator==(const RepairResourceView&,
                                   const RepairResourceView&) = default;
};

enum class QuotaChargeClass : std::uint8_t {
  foreground = 1,
  urgent_repair = 2,
};

struct QuotaDeviceConfig {
  Uuid device_uuid{};
  std::uint64_t total_bytes{};
  std::uint64_t urgent_repair_reserve_bytes{};
  std::uint8_t critical_watermark_percent{90};

  friend bool operator==(const QuotaDeviceConfig&,
                         const QuotaDeviceConfig&) = default;
};

struct QuotaDeviceCharge {
  Uuid device_uuid{};
  std::uint64_t bytes{};
  QuotaChargeClass charge_class{QuotaChargeClass::foreground};
  std::uint64_t hold_id{};

  friend bool operator==(const QuotaDeviceCharge&,
                         const QuotaDeviceCharge&) = default;
};

struct QuotaStatus {
  std::uint64_t total_bytes{};
  std::uint64_t committed_bytes{};
  std::uint64_t held_bytes{};
  std::uint64_t repair_reserved_bytes{};
  bool critical_watermark_reached{false};

  friend constexpr bool operator==(const QuotaStatus&,
                                   const QuotaStatus&) = default;
};

// Strict 7-tier priority ladder:
// metadata (0) > foreground (1) > urgent_repair (2) > scrub (3) >
// coldifier (4) > rebalance (5) > cleaner_gc (6).
enum class BackgroundTier : std::uint8_t {
  metadata = 0,
  foreground = 1,
  urgent_repair = 2,
  scrub = 3,
  coldifier = 4,
  rebalance = 5,
  cleaner_gc = 6,
};

struct BudgetGrantRequest {
  BackgroundTier tier{BackgroundTier::cleaner_gc};
  std::uint64_t bytes{};
  std::uint32_t ops{1};
  std::uint64_t foreground_p99_ns{};

  friend constexpr bool operator==(const BudgetGrantRequest&,
                                   const BudgetGrantRequest&) = default;
};

struct BudgetGrant {
  std::uint64_t lease_id{};
  BackgroundTier tier{BackgroundTier::cleaner_gc};
  std::uint64_t granted_bytes{};
  std::uint32_t granted_ops{};

  friend constexpr bool operator==(const BudgetGrant&,
                                   const BudgetGrant&) = default;
};

[[nodiscard]] Status validate_repair_throttle_config(
    const RepairThrottleConfig& config) noexcept;
[[nodiscard]] Result<RepairThrottleDecision> evaluate_repair_throttle_guard(
    const RepairThrottleConfig& config, const LatencyQuantiles& foreground,
    std::uint32_t current_share_ppm, std::uint64_t sequence) noexcept;

class MetricsSink {
 public:
  virtual ~MetricsSink() = default;

  [[nodiscard]] virtual bool observe_workload(WorkloadKind kind,
                                              std::uint64_t latency_ns,
                                              std::uint64_t logical_bytes = 0,
                                              std::uint64_t physical_bytes = 0) = 0;
  [[nodiscard]] virtual LatencyQuantiles foreground_latency() const noexcept = 0;
  [[nodiscard]] virtual bool replace_protection(
      const ProtectionObservation& observation) = 0;
  [[nodiscard]] virtual bool replace_capacity(
      const CapacityObservation& observation) = 0;
  [[nodiscard]] virtual bool replace_repair(
      const RepairObservation& observation) = 0;
  [[nodiscard]] virtual bool replace_throttle(
      const RepairThrottleDecision& decision) = 0;
  [[nodiscard]] virtual std::string render_prometheus() const = 0;
  [[nodiscard]] virtual std::string render_status() const = 0;
};

class QuotaReservePort {
 public:
  virtual ~QuotaReservePort() = default;

  [[nodiscard]] virtual Status check_reserve(
      const QuotaDeviceCharge& charge) const = 0;
  [[nodiscard]] virtual Result<std::uint64_t> hold_reserve(
      const QuotaDeviceCharge& charge) = 0;
  [[nodiscard]] virtual Status commit_hold(std::uint64_t hold_id) = 0;
  [[nodiscard]] virtual Status release_hold(std::uint64_t hold_id) = 0;
  [[nodiscard]] virtual Status reclaim_committed(
      const QuotaDeviceCharge& charge) = 0;
  [[nodiscard]] virtual Result<QuotaStatus> device_status(
      const Uuid& device_uuid) const = 0;
};

class MemoryBudgetPort {
 public:
  virtual ~MemoryBudgetPort() = default;

  [[nodiscard]] virtual std::size_t limit_bytes() const noexcept = 0;
  [[nodiscard]] virtual std::size_t reserved_bytes() const noexcept = 0;
  [[nodiscard]] virtual std::size_t peak_bytes() const noexcept = 0;
  [[nodiscard]] virtual Status try_reserve_bytes(std::size_t bytes) noexcept = 0;
  virtual void release_bytes(std::size_t bytes) noexcept = 0;
};

class SchedulerBudgetPort {
 public:
  virtual ~SchedulerBudgetPort() = default;

  [[nodiscard]] virtual Result<BudgetGrant> try_acquire_budget(
      const BudgetGrantRequest& request) = 0;
  [[nodiscard]] virtual Status release_budget(std::uint64_t lease_id) = 0;
  [[nodiscard]] virtual Result<RepairThrottleDecision> evaluate_throttle(
      const RepairThrottleConfig& config, const LatencyQuantiles& foreground,
      const RepairResourceView& resources) = 0;
};

class MetricsAndBudgetPort {
 public:
  virtual ~MetricsAndBudgetPort() = default;

  [[nodiscard]] virtual MetricsSink& metrics() noexcept = 0;
  [[nodiscard]] virtual const MetricsSink& metrics() const noexcept = 0;
  [[nodiscard]] virtual QuotaReservePort& quota() noexcept = 0;
  [[nodiscard]] virtual const QuotaReservePort& quota() const noexcept = 0;
  [[nodiscard]] virtual MemoryBudgetPort& memory_budget() noexcept = 0;
  [[nodiscard]] virtual const MemoryBudgetPort& memory_budget() const noexcept = 0;
  [[nodiscard]] virtual SchedulerBudgetPort& scheduler_budget() noexcept = 0;
  [[nodiscard]] virtual const SchedulerBudgetPort& scheduler_budget()
      const noexcept = 0;
};

}  // namespace harnessfs::platform::ports
