#pragma once

#include <harnessfs/client/statfs/statfs.hpp>
#include <harnessfs/repair/analyzer.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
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

// Registry mutations are atomic and thread-safe. Latency quantiles use the
// nearest-rank definition over the latest kLatencyWindowSamples observations;
// operation and byte counters remain cumulative.
class Registry final {
 public:
  Registry();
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
  [[nodiscard]] Snapshot snapshot() const;

 private:
  class Impl;
  std::unique_ptr<Impl> impl_;
};

// These adapters bind observability to the authoritative capacity and repair
// engines instead of recomputing either safety decision in the metrics path.
[[nodiscard]] bool capacity_observation(
    const client::statfs::CapacitySnapshot& source,
    const client::statfs::CapacityReport& report,
    CapacityObservation& output) noexcept;
[[nodiscard]] bool repair_observation(
    const repair::Analysis& analysis, std::uint64_t bytes_remaining,
    std::uint64_t throughput_bytes_per_second,
    ProtectionObservation& protection,
    RepairObservation& repair_output) noexcept;

// A repair controller must not select the most favorable operation class.
// This aggregate takes the maximum published p50/p95/p99 across every sampled
// foreground workload and saturating-sums their sample counts.
[[nodiscard]] LatencyQuantiles foreground_latency(
    const Snapshot& snapshot) noexcept;

// Prometheus exposition is deterministic, locale-independent, contains only
// fixed labels, and ends with a newline.
[[nodiscard]] std::string render_prometheus(const Snapshot& snapshot);

// The status renderer emits at most eight newline-terminated lines and keeps
// decodability, writability, and in-place self-healing separate.
[[nodiscard]] std::string render_status(const Snapshot& snapshot);

}  // namespace harnessfs::metrics
