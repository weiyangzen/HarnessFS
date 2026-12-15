#pragma once

#include <harnessfs/platform/cluster/capacity_snapshot.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::metrics {

// Workload names are a closed set so the public metrics endpoint cannot gain
// unbounded label cardinality from paths, tenants, or request input.
enum class Workload : std::uint8_t {
  read = 0,
  write,
  fsync,
  metadata,
};

inline constexpr std::size_t kWorkloadCount = 4;
inline constexpr std::size_t kLatencyWindowSamples = 4096;

[[nodiscard]] constexpr std::string_view to_string(Workload workload) noexcept {
  switch (workload) {
    case Workload::read: return "read";
    case Workload::write: return "write";
    case Workload::fsync: return "fsync";
    case Workload::metadata: return "metadata";
  }
  return "unknown";
}

struct LatencyQuantiles {
  std::uint64_t sample_count{};
  std::uint64_t p50_nanoseconds{};
  std::uint64_t p95_nanoseconds{};
  std::uint64_t p99_nanoseconds{};

  friend constexpr bool operator==(const LatencyQuantiles&,
                                   const LatencyQuantiles&) = default;
};

struct WorkloadSnapshot {
  Workload workload{Workload::read};
  std::uint64_t operation_count{};
  std::uint64_t logical_bytes{};
  std::uint64_t physical_bytes{};
  LatencyQuantiles latency;

  friend constexpr bool operator==(const WorkloadSnapshot&,
                                   const WorkloadSnapshot&) = default;
};

struct ProtectionObservation {
  bool decodable{};
  bool writable{};
  bool self_heals_in_place{};
  bool every_record_satisfies_policy{};
  std::string self_healing_reason;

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
  std::optional<std::uint64_t> eta_seconds;

  friend constexpr bool operator==(const RepairObservation&,
                                   const RepairObservation&) = default;
};

enum class RepairThrottleState : std::uint8_t {
  no_signal = 0,
  steady,
  holding,
  backing_off,
  admission_stop,
  recovering,
};

[[nodiscard]] constexpr std::string_view to_string(
    RepairThrottleState state) noexcept {
  switch (state) {
    case RepairThrottleState::no_signal: return "no_signal";
    case RepairThrottleState::steady: return "steady";
    case RepairThrottleState::holding: return "holding";
    case RepairThrottleState::backing_off: return "backing_off";
    case RepairThrottleState::admission_stop: return "admission_stop";
    case RepairThrottleState::recovering: return "recovering";
  }
  return "unknown";
}

struct RepairThrottleObservation {
  RepairThrottleState state{RepairThrottleState::no_signal};
  std::uint32_t repair_share_parts_per_million{};
  std::uint64_t foreground_p99_nanoseconds{};
  std::uint64_t backoff_guard_nanoseconds{};
  std::uint64_t admission_threshold_nanoseconds{};
  std::uint64_t backoff_events_total{};
  std::uint64_t pre_admission_backoff_events_total{};
  std::uint64_t admission_stops_total{};

  friend constexpr bool operator==(const RepairThrottleObservation&,
                                   const RepairThrottleObservation&) = default;
};

struct Snapshot {
  std::uint64_t sequence{};
  bool protection_observed{};
  bool capacity_observed{};
  bool repair_observed{};
  bool throttle_observed{};
  ProtectionObservation protection;
  CapacityObservation capacity;
  RepairObservation repair;
  RepairThrottleObservation throttle;
  std::vector<WorkloadSnapshot> workloads;
  std::uint64_t logical_write_bytes{};
  std::uint64_t physical_write_bytes{};

  friend bool operator==(const Snapshot&, const Snapshot&) = default;
};

struct RegistryOptions {
  std::chrono::nanoseconds window_ttl{std::chrono::seconds(10)};
  std::uint64_t (*now_ns_fn)(void*) noexcept {nullptr};
  void* clock_ctx{nullptr};
};

// Registry latency recording is sharded per thread using lock-free,
// allocation-free time-windowed HDR histograms with window_ttl decay;
// operation and byte counters remain cumulative.
class Registry final {
 public:
  Registry();
  explicit Registry(RegistryOptions options);
  ~Registry();

  Registry(const Registry&) = delete;
  Registry& operator=(const Registry&) = delete;

  [[nodiscard]] bool observe_workload(Workload workload,
                                      std::uint64_t latency_nanoseconds,
                                      std::uint64_t logical_write_bytes = 0,
                                      std::uint64_t physical_write_bytes = 0);
  [[nodiscard]] bool replace_protection(ProtectionObservation observation);
  [[nodiscard]] bool replace_capacity(CapacityObservation observation);
  [[nodiscard]] bool replace_repair(RepairObservation observation);
  [[nodiscard]] bool replace_throttle(RepairThrottleObservation observation);
  [[nodiscard]] LatencyQuantiles workload_latency(
      Workload workload) const noexcept;
  [[nodiscard]] LatencyQuantiles foreground_latency() const noexcept;
  [[nodiscard]] Snapshot snapshot() const;

 private:
  class Impl;
  std::unique_ptr<Impl> impl_;
};

// These adapters bind observability to platform cluster snapshots and port
// protection observations without crossing into L2 repair or L3 client modules.
[[nodiscard]] bool capacity_observation(
    const platform::cluster::CapacitySnapshot& source,
    CapacityObservation& output,
    std::uint64_t stranded_capacity_bytes = 0) noexcept;
[[nodiscard]] bool repair_observation(
    const platform::ports::ProtectionObservation& protection_in,
    std::uint64_t bytes_at_risk, std::uint64_t repair_bytes,
    std::uint64_t bytes_remaining, std::uint64_t throughput_bytes_per_second,
    ProtectionObservation& protection_output,
    RepairObservation& repair_output) noexcept;

// A repair controller must not select the most favorable operation class.
// This aggregate takes the maximum published p50/p95/p99 across every sampled
// foreground workload and saturating-sums their sample counts.
[[nodiscard]] LatencyQuantiles foreground_latency(
    const Snapshot& snapshot) noexcept;
[[nodiscard]] LatencyQuantiles workload_latency(const Snapshot& snapshot,
                                                Workload workload) noexcept;

// Prometheus exposition is deterministic, locale-independent, contains only
// fixed labels, and ends with a newline.
[[nodiscard]] std::string render_prometheus(const Snapshot& snapshot);

// The status renderer emits at most eight newline-terminated lines and keeps
// decodability, writability, and in-place self-healing separate.
[[nodiscard]] std::string render_status(const Snapshot& snapshot);

class PortMetricsSink final : public platform::ports::MetricsSink {
 public:
  explicit PortMetricsSink(Registry& registry) noexcept;
  ~PortMetricsSink() override = default;

  [[nodiscard]] bool observe_workload(
      platform::ports::WorkloadKind kind, std::uint64_t latency_ns,
      std::uint64_t logical_bytes = 0,
      std::uint64_t physical_bytes = 0) override;
  [[nodiscard]] platform::ports::LatencyQuantiles workload_latency(
      platform::ports::WorkloadKind kind) const noexcept;
  [[nodiscard]] platform::ports::LatencyQuantiles foreground_latency()
      const noexcept override;
  [[nodiscard]] bool replace_protection(
      const platform::ports::ProtectionObservation& observation) override;
  [[nodiscard]] bool replace_capacity(
      const platform::ports::CapacityObservation& observation) override;
  [[nodiscard]] bool replace_repair(
      const platform::ports::RepairObservation& observation) override;
  [[nodiscard]] bool replace_throttle(
      const platform::ports::RepairThrottleDecision& decision) override;
  [[nodiscard]] std::string render_prometheus() const override;
  [[nodiscard]] std::string render_status() const override;

 private:
  Registry& registry_;
};

class MetricsSchedulerBudget final
    : public platform::ports::SchedulerBudgetPort {
 public:
  struct Config {
    std::size_t total_slots{8};
    std::size_t total_bytes{64ULL * 1024ULL * 1024ULL};
    std::size_t urgent_repair_reserve_slots{2};
    std::size_t urgent_repair_reserve_bytes{16ULL * 1024ULL * 1024ULL};
    std::uint64_t foreground_p99_throttle_ns{13'500'000};
    std::uint64_t foreground_p99_stop_ns{15'000'000};
  };

  MetricsSchedulerBudget() noexcept;
  explicit MetricsSchedulerBudget(Config config) noexcept;
  ~MetricsSchedulerBudget() override = default;

  [[nodiscard]] platform::ports::Result<platform::ports::BudgetGrant>
  try_acquire_budget(
      const platform::ports::BudgetGrantRequest& request) override;
  [[nodiscard]] platform::ports::Status release_budget(
      std::uint64_t lease_id) override;
  [[nodiscard]] platform::ports::Result<platform::ports::RepairThrottleDecision>
  evaluate_throttle(
      const platform::ports::RepairThrottleConfig& config,
      const platform::ports::LatencyQuantiles& foreground,
      const platform::ports::RepairResourceView& resources) override;

 private:
  struct ActiveLease {
    platform::ports::BackgroundTier tier{
        platform::ports::BackgroundTier::cleaner_gc};
    std::size_t bytes{};
    std::uint32_t ops{};
  };

  Config config_;
  mutable std::mutex mutex_;
  std::uint64_t next_lease_id_{1};
  std::size_t total_active_slots_{0};
  std::size_t total_active_bytes_{0};
  std::size_t active_slots_[7]{};
  std::size_t active_bytes_[7]{};
  struct LeaseEntry {
    std::uint64_t id{};
    ActiveLease lease{};
  };
  std::vector<LeaseEntry> leases_;
  std::uint64_t eval_sequence_{0};
  std::uint64_t backoff_events_total_{0};
  std::uint64_t pre_admission_backoff_events_total_{0};
  std::uint64_t admission_stops_total_{0};
  std::uint32_t current_share_ppm_{0};
  std::uint32_t safe_windows_{0};
};

class MetricsMemoryBudget final : public platform::ports::MemoryBudgetPort {
 public:
  explicit MetricsMemoryBudget(std::size_t limit_bytes) noexcept;
  ~MetricsMemoryBudget() override = default;

  [[nodiscard]] std::size_t limit_bytes() const noexcept override;
  [[nodiscard]] std::size_t reserved_bytes() const noexcept override;
  [[nodiscard]] std::size_t peak_bytes() const noexcept override;
  [[nodiscard]] platform::ports::Status try_reserve_bytes(
      std::size_t bytes) noexcept override;
  void release_bytes(std::size_t bytes) noexcept override;

 private:
  std::size_t limit_bytes_{};
  std::atomic<std::size_t> reserved_bytes_{0};
  std::atomic<std::size_t> peak_bytes_{0};
};

class MetricsQuotaReserveStub final : public platform::ports::QuotaReservePort {
 public:
  ~MetricsQuotaReserveStub() override = default;

  [[nodiscard]] platform::ports::Status check_reserve(
      const platform::ports::QuotaDeviceCharge& charge) const override;
  [[nodiscard]] platform::ports::Result<std::uint64_t> hold_reserve(
      const platform::ports::QuotaDeviceCharge& charge) override;
  [[nodiscard]] platform::ports::Status commit_hold(
      std::uint64_t hold_id) override;
  [[nodiscard]] platform::ports::Status release_hold(
      std::uint64_t hold_id) override;
  [[nodiscard]] platform::ports::Status reclaim_committed(
      const platform::ports::QuotaDeviceCharge& charge) override;
  [[nodiscard]] platform::ports::Result<platform::ports::QuotaStatus>
  device_status(const platform::ports::Uuid& device_uuid) const override;
};

class MetricsAndBudgetAdapter final
    : public platform::ports::MetricsAndBudgetPort {
 public:
  explicit MetricsAndBudgetAdapter(
      RegistryOptions registry_options = {},
      std::size_t memory_limit_bytes = 64ULL * 1024ULL * 1024ULL,
      MetricsSchedulerBudget::Config scheduler_config = {},
      platform::ports::QuotaReservePort* quota_override = nullptr,
      platform::ports::MemoryBudgetPort* memory_override = nullptr,
      platform::ports::SchedulerBudgetPort* scheduler_override = nullptr);
  ~MetricsAndBudgetAdapter() override = default;

  [[nodiscard]] Registry& registry() noexcept { return registry_; }
  [[nodiscard]] const Registry& registry() const noexcept { return registry_; }
  [[nodiscard]] PortMetricsSink& port_metrics() noexcept { return sink_; }
  [[nodiscard]] const PortMetricsSink& port_metrics() const noexcept {
    return sink_;
  }

  [[nodiscard]] platform::ports::MetricsSink& metrics() noexcept override;
  [[nodiscard]] const platform::ports::MetricsSink& metrics()
      const noexcept override;
  [[nodiscard]] platform::ports::QuotaReservePort& quota() noexcept override;
  [[nodiscard]] const platform::ports::QuotaReservePort& quota()
      const noexcept override;
  [[nodiscard]] platform::ports::MemoryBudgetPort& memory_budget()
      noexcept override;
  [[nodiscard]] const platform::ports::MemoryBudgetPort& memory_budget()
      const noexcept override;
  [[nodiscard]] platform::ports::SchedulerBudgetPort& scheduler_budget()
      noexcept override;
  [[nodiscard]] const platform::ports::SchedulerBudgetPort& scheduler_budget()
      const noexcept override;

 private:
  Registry registry_;
  PortMetricsSink sink_;
  MetricsQuotaReserveStub default_quota_;
  MetricsMemoryBudget default_memory_;
  MetricsSchedulerBudget default_scheduler_;
  platform::ports::QuotaReservePort* quota_;
  platform::ports::MemoryBudgetPort* memory_;
  platform::ports::SchedulerBudgetPort* scheduler_;
};

}  // namespace harnessfs::metrics
