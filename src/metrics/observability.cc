#include <harnessfs/metrics/observability.hpp>

#include <algorithm>
#include <array>
#include <deque>
#include <iomanip>
#include <limits>
#include <locale>
#include <mutex>
#include <sstream>
#include <utility>

namespace harnessfs::metrics {
namespace {

constexpr std::array<Workload, kWorkloadCount> kWorkloads{
    Workload::read, Workload::write, Workload::fsync, Workload::metadata};

bool add_overflows(std::uint64_t left, std::uint64_t right) noexcept {
  return right > std::numeric_limits<std::uint64_t>::max() - left;
}

std::uint64_t nearest_rank(const std::vector<std::uint64_t>& sorted,
                           std::uint64_t numerator,
                           std::uint64_t denominator) noexcept {
  if (sorted.empty()) return 0;
  const auto count = static_cast<std::uint64_t>(sorted.size());
  const auto rank = (count / denominator) * numerator +
                    ((count % denominator) * numerator + denominator - 1) /
                        denominator;
  return sorted[static_cast<std::size_t>(rank - 1)];
}

std::string prometheus_seconds(std::uint64_t nanoseconds) {
  std::ostringstream output;
  output.imbue(std::locale::classic());
  output << nanoseconds / 1'000'000'000ULL << '.' << std::setw(9)
         << std::setfill('0') << nanoseconds % 1'000'000'000ULL;
  return output.str();
}

void family(std::ostringstream& output, std::string_view name,
            std::string_view help, std::string_view type) {
  output << "# HELP " << name << ' ' << help << '\n'
         << "# TYPE " << name << ' ' << type << '\n';
}

void integer_metric(std::ostringstream& output, std::string_view name,
                    std::uint64_t value) {
  output << name << ' ' << value << '\n';
}

}  // namespace

class Registry::Impl {
 public:
  struct WorkloadState {
    std::uint64_t operation_count{};
    std::uint64_t logical_bytes{};
    std::uint64_t physical_bytes{};
    std::deque<std::uint64_t> latencies;
  };

  mutable std::mutex mutex;
  std::uint64_t sequence{};
  bool protection_observed{};
  bool capacity_observed{};
  bool repair_observed{};
  bool throttle_observed{};
  ProtectionObservation protection;
  CapacityObservation capacity;
  RepairObservation repair;
  RepairThrottleObservation throttle;
  std::array<WorkloadState, kWorkloadCount> workloads;
  std::uint64_t logical_write_bytes{};
  std::uint64_t physical_write_bytes{};
};

Registry::Registry() : impl_(std::make_unique<Impl>()) {}
Registry::~Registry() = default;

bool Registry::observe_workload(Workload workload,
                                std::uint64_t latency_nanoseconds,
                                std::uint64_t logical_write_bytes,
                                std::uint64_t physical_write_bytes) {
  const auto index = static_cast<std::size_t>(workload);
  if (index >= kWorkloadCount) return false;
  std::scoped_lock lock(impl_->mutex);
  auto& state = impl_->workloads[index];
  if (impl_->sequence == std::numeric_limits<std::uint64_t>::max() ||
      state.operation_count == std::numeric_limits<std::uint64_t>::max() ||
      add_overflows(state.logical_bytes, logical_write_bytes) ||
      add_overflows(state.physical_bytes, physical_write_bytes) ||
      add_overflows(impl_->logical_write_bytes, logical_write_bytes) ||
      add_overflows(impl_->physical_write_bytes, physical_write_bytes)) {
    return false;
  }
  ++state.operation_count;
  state.logical_bytes += logical_write_bytes;
  state.physical_bytes += physical_write_bytes;
  impl_->logical_write_bytes += logical_write_bytes;
  impl_->physical_write_bytes += physical_write_bytes;
  state.latencies.push_back(latency_nanoseconds);
  if (state.latencies.size() > kLatencyWindowSamples) {
    state.latencies.pop_front();
  }
  ++impl_->sequence;
  return true;
}

bool Registry::replace_protection(ProtectionObservation observation) {
  std::scoped_lock lock(impl_->mutex);
  if (impl_->sequence == std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  impl_->protection = std::move(observation);
  impl_->protection_observed = true;
  ++impl_->sequence;
  return true;
}

bool Registry::replace_capacity(CapacityObservation observation) {
  if (observation.raw_used_bytes > observation.raw_total_bytes ||
      observation.eligible_free_bytes > observation.raw_total_bytes ||
      observation.writable_headroom_bytes >
          observation.eligible_free_bytes) {
    return false;
  }
  std::scoped_lock lock(impl_->mutex);
  if (impl_->sequence == std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  impl_->capacity = observation;
  impl_->capacity_observed = true;
  ++impl_->sequence;
  return true;
}

bool Registry::replace_repair(RepairObservation observation) {
  if (!observation.eta_seconds) {
    if (observation.bytes_remaining == 0) {
      observation.eta_seconds = 0;
    } else if (observation.throughput_bytes_per_second != 0) {
      observation.eta_seconds =
          observation.bytes_remaining /
              observation.throughput_bytes_per_second +
          (observation.bytes_remaining %
                   observation.throughput_bytes_per_second !=
               0
           ? 1
           : 0);
    }
  }
  std::scoped_lock lock(impl_->mutex);
  if (impl_->sequence == std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  impl_->repair = observation;
  impl_->repair_observed = true;
  ++impl_->sequence;
  return true;
}

bool Registry::replace_throttle(RepairThrottleObservation observation) {
  if (observation.repair_share_parts_per_million > 1'000'000 ||
      observation.backoff_guard_nanoseconds >=
          observation.admission_threshold_nanoseconds) {
    return false;
  }
  std::scoped_lock lock(impl_->mutex);
  if (impl_->sequence == std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }
  impl_->throttle = observation;
  impl_->throttle_observed = true;
  ++impl_->sequence;
  return true;
}

Snapshot Registry::snapshot() const {
  std::scoped_lock lock(impl_->mutex);
  Snapshot result;
  result.sequence = impl_->sequence;
  result.protection_observed = impl_->protection_observed;
  result.capacity_observed = impl_->capacity_observed;
  result.repair_observed = impl_->repair_observed;
  result.throttle_observed = impl_->throttle_observed;
  result.protection = impl_->protection;
  result.capacity = impl_->capacity;
  result.repair = impl_->repair;
  result.throttle = impl_->throttle;
  result.logical_write_bytes = impl_->logical_write_bytes;
  result.physical_write_bytes = impl_->physical_write_bytes;
  result.workloads.reserve(kWorkloadCount);
  for (std::size_t index = 0; index != kWorkloadCount; ++index) {
    const auto& source = impl_->workloads[index];
    std::vector<std::uint64_t> sorted(source.latencies.begin(),
                                     source.latencies.end());
    std::sort(sorted.begin(), sorted.end());
    result.workloads.push_back(
        {kWorkloads[index],
         source.operation_count,
         source.logical_bytes,
         source.physical_bytes,
         {static_cast<std::uint64_t>(sorted.size()),
          nearest_rank(sorted, 50, 100), nearest_rank(sorted, 95, 100),
          nearest_rank(sorted, 99, 100)}});
  }
  return result;
}

bool capacity_observation(const client::statfs::CapacitySnapshot& source,
                          const client::statfs::CapacityReport& report,
                          CapacityObservation& output) noexcept {
  const client::statfs::MountOptions options{
      report.mount.block_size, report.mount.name_max, report.mount.files,
      report.mount.free_files};
  if (!client::statfs::validate_report(source, options, report)) return false;
  std::uint64_t reserve = 0;
  for (const auto& device : source.topology.devices) {
    if (add_overflows(reserve, device.repair_reserved_bytes)) return false;
    reserve += device.repair_reserved_bytes;
  }
  output = {report.raw.discovered_total_bytes,
            report.raw.discovered_used_bytes,
            report.raw.eligible_free_bytes,
            report.raw.writable_headroom_bytes,
            reserve,
            std::max(report.hot.stranded_free_bytes,
                     report.cold.stranded_free_bytes)};
  return true;
}

bool repair_observation(const repair::Analysis& analysis,
                        std::uint64_t bytes_remaining,
                        std::uint64_t throughput_bytes_per_second,
                        ProtectionObservation& protection,
                        RepairObservation& repair_output) noexcept {
  if (!analysis || analysis.repair_bytes < bytes_remaining) return false;
  protection.decodable = analysis.decodable;
  protection.writable = analysis.writable;
  protection.self_heals_in_place = analysis.self_heals_in_place;
  protection.every_record_satisfies_policy =
      analysis.every_record_satisfies_policy;
  protection.self_healing_reason =
      analysis.self_heals_in_place
          ? std::string{}
          : std::string(repair::to_string(
                analysis.non_certification.reason));
  repair_output.bytes_at_risk = analysis.bytes_at_risk;
  repair_output.bytes_remaining = bytes_remaining;
  repair_output.throughput_bytes_per_second = throughput_bytes_per_second;
  if (bytes_remaining == 0) {
    repair_output.eta_seconds = 0;
  } else if (throughput_bytes_per_second == 0) {
    repair_output.eta_seconds.reset();
  } else {
    repair_output.eta_seconds =
        bytes_remaining / throughput_bytes_per_second +
        (bytes_remaining % throughput_bytes_per_second != 0 ? 1 : 0);
  }
  return true;
}

LatencyQuantiles foreground_latency(const Snapshot& snapshot) noexcept {
  LatencyQuantiles result;
  for (const auto& workload : snapshot.workloads) {
    if (add_overflows(result.sample_count,
                      workload.latency.sample_count)) {
      result.sample_count = std::numeric_limits<std::uint64_t>::max();
    } else {
      result.sample_count += workload.latency.sample_count;
    }
    result.p50_nanoseconds =
        std::max(result.p50_nanoseconds, workload.latency.p50_nanoseconds);
    result.p95_nanoseconds =
        std::max(result.p95_nanoseconds, workload.latency.p95_nanoseconds);
    result.p99_nanoseconds =
        std::max(result.p99_nanoseconds, workload.latency.p99_nanoseconds);
  }
  return result;
}

std::string render_prometheus(const Snapshot& snapshot) {
  std::ostringstream output;
  output.imbue(std::locale::classic());

  family(output, "harnessfs_observability_sequence",
         "Monotonic sequence of the in-process observability snapshot.",
         "gauge");
  integer_metric(output, "harnessfs_observability_sequence",
                 snapshot.sequence);
  family(output, "harnessfs_observation_available",
         "Whether each fixed observability domain has an authoritative observation.",
         "gauge");
  output << "harnessfs_observation_available{domain=\"protection\"} "
         << (snapshot.protection_observed ? 1 : 0) << '\n'
         << "harnessfs_observation_available{domain=\"capacity\"} "
         << (snapshot.capacity_observed ? 1 : 0) << '\n'
         << "harnessfs_observation_available{domain=\"repair\"} "
         << (snapshot.repair_observed ? 1 : 0) << '\n'
         << "harnessfs_observation_available{domain=\"throttle\"} "
         << (snapshot.throttle_observed ? 1 : 0) << '\n';

  family(output, "harnessfs_cluster_decodable",
         "Whether committed records are currently decodable.", "gauge");
  integer_metric(output, "harnessfs_cluster_decodable",
                 snapshot.protection_observed &&
                         snapshot.protection.decodable
                     ? 1
                     : 0);
  family(output, "harnessfs_cluster_writable",
         "Whether user-data publication is currently writable.", "gauge");
  integer_metric(output, "harnessfs_cluster_writable",
                 snapshot.protection_observed && snapshot.protection.writable
                     ? 1
                     : 0);
  family(output, "harnessfs_cluster_self_heals_in_place",
         "Whether certified survivor capacity can repair every missing shard.",
         "gauge");
  integer_metric(output, "harnessfs_cluster_self_heals_in_place",
                 snapshot.protection_observed &&
                         snapshot.protection.self_heals_in_place
                     ? 1
                     : 0);
  family(output, "harnessfs_cluster_policy_satisfied",
         "Whether every committed record currently satisfies policy.",
         "gauge");
  integer_metric(output, "harnessfs_cluster_policy_satisfied",
                 snapshot.protection_observed &&
                         snapshot.protection.every_record_satisfies_policy
                     ? 1
                     : 0);

  family(output, "harnessfs_capacity_bytes",
         "Capacity by fixed admission-relevant kind.", "gauge");
  output << "harnessfs_capacity_bytes{kind=\"raw_total\"} "
         << snapshot.capacity.raw_total_bytes << '\n'
         << "harnessfs_capacity_bytes{kind=\"raw_used\"} "
         << snapshot.capacity.raw_used_bytes << '\n'
         << "harnessfs_capacity_bytes{kind=\"eligible_free\"} "
         << snapshot.capacity.eligible_free_bytes << '\n'
         << "harnessfs_capacity_bytes{kind=\"writable_headroom\"} "
         << snapshot.capacity.writable_headroom_bytes << '\n';
  family(output, "harnessfs_repair_reserve_bytes",
         "Topology-derived bytes reserved for repair.", "gauge");
  integer_metric(output, "harnessfs_repair_reserve_bytes",
                 snapshot.capacity.repair_reserve_bytes);
  family(output, "harnessfs_stranded_capacity_bytes",
         "Free bytes stranded by placement constraints.", "gauge");
  integer_metric(output, "harnessfs_stranded_capacity_bytes",
                 snapshot.capacity.stranded_capacity_bytes);

  family(output, "harnessfs_repair_bytes_at_risk",
         "Estimated committed bytes exposed by the active failure.", "gauge");
  integer_metric(output, "harnessfs_repair_bytes_at_risk",
                 snapshot.repair.bytes_at_risk);
  family(output, "harnessfs_repair_bytes_remaining",
         "Bytes remaining in the active repair.", "gauge");
  integer_metric(output, "harnessfs_repair_bytes_remaining",
                 snapshot.repair.bytes_remaining);
  family(output, "harnessfs_repair_eta_seconds",
         "Estimated seconds until active repair completes; zero when unknown.",
         "gauge");
  integer_metric(output, "harnessfs_repair_eta_seconds",
                 snapshot.repair.eta_seconds.value_or(0));
  family(output, "harnessfs_repair_eta_known",
         "Whether the repair ETA gauge is currently known.", "gauge");
  integer_metric(output, "harnessfs_repair_eta_known",
                 snapshot.repair_observed && snapshot.repair.eta_seconds ? 1
                                                                         : 0);

  family(output, "harnessfs_write_bytes_total",
         "Cumulative logical and physical bytes used for write amplification.",
         "counter");
  output << "harnessfs_write_bytes_total{kind=\"logical\"} "
         << snapshot.logical_write_bytes << '\n'
         << "harnessfs_write_bytes_total{kind=\"physical\"} "
         << snapshot.physical_write_bytes << '\n';
  family(output, "harnessfs_write_amplification_ratio",
         "Physical bytes divided by logical write bytes; zero before input.",
         "gauge");
  output << "harnessfs_write_amplification_ratio " << std::fixed
         << std::setprecision(6)
         << (snapshot.logical_write_bytes == 0
                 ? 0.0L
                 : static_cast<long double>(snapshot.physical_write_bytes) /
                       static_cast<long double>(snapshot.logical_write_bytes))
         << '\n';

  family(output, "harnessfs_workload_operations_total",
         "Cumulative observed foreground operations by fixed workload.",
         "counter");
  for (const auto& workload : snapshot.workloads) {
    output << "harnessfs_workload_operations_total{workload=\""
           << to_string(workload.workload) << "\"} "
           << workload.operation_count << '\n';
  }
  family(output, "harnessfs_workload_latency_seconds",
         "Nearest-rank foreground latency over the bounded recent window.",
         "gauge");
  for (const auto& workload : snapshot.workloads) {
    const auto name = to_string(workload.workload);
    output << "harnessfs_workload_latency_seconds{workload=\"" << name
           << "\",quantile=\"0.50\"} "
           << prometheus_seconds(workload.latency.p50_nanoseconds) << '\n'
           << "harnessfs_workload_latency_seconds{workload=\"" << name
           << "\",quantile=\"0.95\"} "
           << prometheus_seconds(workload.latency.p95_nanoseconds) << '\n'
           << "harnessfs_workload_latency_seconds{workload=\"" << name
           << "\",quantile=\"0.99\"} "
           << prometheus_seconds(workload.latency.p99_nanoseconds) << '\n';
  }

  family(output, "harnessfs_repair_throttle_share_ratio",
         "Current repair scheduler resource share from zero through one.",
         "gauge");
  output << "harnessfs_repair_throttle_share_ratio " << std::fixed
         << std::setprecision(6)
         << static_cast<long double>(
                snapshot.throttle.repair_share_parts_per_million) /
                1'000'000.0L
         << '\n';
  family(output, "harnessfs_foreground_p99_seconds",
         "Observed foreground p99, pre-admission guard, and frozen admission threshold.",
         "gauge");
  output << "harnessfs_foreground_p99_seconds{kind=\"observed\"} "
         << prometheus_seconds(snapshot.throttle.foreground_p99_nanoseconds)
         << '\n'
         << "harnessfs_foreground_p99_seconds{kind=\"backoff_guard\"} "
         << prometheus_seconds(snapshot.throttle.backoff_guard_nanoseconds)
         << '\n'
         << "harnessfs_foreground_p99_seconds{kind=\"admission_threshold\"} "
         << prometheus_seconds(snapshot.throttle.admission_threshold_nanoseconds)
         << '\n';
  family(output, "harnessfs_repair_backoff_events_total",
         "Repair backoff events by whether they preceded admission.",
         "counter");
  output << "harnessfs_repair_backoff_events_total{kind=\"all\"} "
         << snapshot.throttle.backoff_events_total << '\n'
         << "harnessfs_repair_backoff_events_total{kind=\"pre_admission\"} "
         << snapshot.throttle.pre_admission_backoff_events_total << '\n';
  family(output, "harnessfs_repair_admission_stops_total",
         "Repair stops after foreground p99 reached the admission threshold.",
         "counter");
  integer_metric(output, "harnessfs_repair_admission_stops_total",
                 snapshot.throttle.admission_stops_total);
  family(output, "harnessfs_repair_throttle_state",
         "Current repair throttle state as a fixed-cardinality label.",
         "gauge");
  output << "harnessfs_repair_throttle_state{state=\""
         << to_string(snapshot.throttle.state) << "\"} "
         << (snapshot.throttle_observed ? 1 : 0) << '\n';
  return output.str();
}

}  // namespace harnessfs::metrics
