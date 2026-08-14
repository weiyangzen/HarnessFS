#include <harnessfs/metrics/observability.hpp>
#include <harnessfs/metrics/repair_throttle.hpp>

#include <algorithm>
#include <atomic>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace metrics = harnessfs::metrics;
namespace capacity = harnessfs::client::statfs;
namespace repair = harnessfs::repair;
namespace throttle = harnessfs::repair::throttle;
namespace scheduler = harnessfs::repair::scheduler;

namespace {

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

capacity::CapacitySnapshot capacity_source() {
  capacity::CapacitySnapshot source;
  source.event_sequence = 7;
  source.topology.generation = 3;
  source.topology.hot = {1, 2};
  source.topology.cold = {2, 2};
  for (unsigned index = 0; index != 4; ++index) {
    source.topology.devices.push_back(
        {"node-" + std::to_string(index),
         "device-" + std::to_string(index), 1'000, 100, 100, 90, true});
  }
  source.quota.generation = 4;
  source.quota.logical_used_bytes = 200;
  source.quota.raw_used_bytes = 400;
  return source;
}

void bounded_quantiles_are_exact_and_thread_safe() {
  metrics::Registry registry;
  for (std::uint64_t sample = 1; sample <= 100; ++sample) {
    CHECK(registry.observe_workload(metrics::Workload::read, sample));
  }
  CHECK(registry.observe_workload(metrics::Workload::write, 2'000, 200, 300));
  CHECK(!registry.observe_workload(static_cast<metrics::Workload>(255), 1));
  auto snapshot = registry.snapshot();
  const auto& reads = snapshot.workloads[0];
  CHECK(reads.workload == metrics::Workload::read);
  CHECK(reads.operation_count == 100);
  CHECK(reads.latency.sample_count == 100);
  CHECK(reads.latency.p50_nanoseconds == 50);
  CHECK(reads.latency.p95_nanoseconds == 95);
  CHECK(reads.latency.p99_nanoseconds == 99);
  const auto foreground = metrics::foreground_latency(snapshot);
  CHECK(foreground.sample_count == 101);
  CHECK(foreground.p99_nanoseconds == 2'000);
  CHECK(snapshot.logical_write_bytes == 200);
  CHECK(snapshot.physical_write_bytes == 300);

  for (std::size_t sample = 0;
       sample != metrics::kLatencyWindowSamples + 10; ++sample) {
    CHECK(registry.observe_workload(metrics::Workload::metadata, sample));
  }
  snapshot = registry.snapshot();
  CHECK(snapshot.workloads[3].latency.sample_count ==
        metrics::kLatencyWindowSamples);
  CHECK(snapshot.workloads[3].operation_count ==
        metrics::kLatencyWindowSamples + 10);

  metrics::Registry concurrent;
  std::atomic<bool> successful{true};
  std::vector<std::thread> workers;
  for (unsigned worker = 0; worker != 4; ++worker) {
    workers.emplace_back([&] {
      for (unsigned sample = 0; sample != 500; ++sample) {
        if (!concurrent.observe_workload(metrics::Workload::fsync, sample)) {
          successful = false;
        }
      }
    });
  }
  for (auto& worker : workers) worker.join();
  CHECK(successful.load());
  CHECK(concurrent.snapshot().workloads[2].operation_count == 2'000);
}

void authoritative_adapters_publish_capacity_reserve_and_eta() {
  const auto source = capacity_source();
  const auto computed = capacity::compute(source);
  CHECK(computed);
  if (!computed) return;
  metrics::CapacityObservation observed_capacity;
  CHECK(metrics::capacity_observation(source, computed.report,
                                      observed_capacity));
  CHECK(observed_capacity.raw_total_bytes == 4'000);
  CHECK(observed_capacity.raw_used_bytes == 400);
  CHECK(observed_capacity.repair_reserve_bytes == 400);
  auto tampered = computed.report;
  ++tampered.raw.discovered_total_bytes;
  CHECK(!metrics::capacity_observation(source, tampered, observed_capacity));

  repair::Analysis analysis;
  analysis.error = repair::AnalysisErrc::none;
  analysis.decodable = true;
  analysis.writable = false;
  analysis.every_record_satisfies_policy = false;
  analysis.self_heals_in_place = false;
  analysis.bytes_at_risk = 300;
  analysis.repair_bytes = 500;
  analysis.non_certification.reason =
      repair::NonCertificationReason::insufficient_device_free_bytes;
  metrics::ProtectionObservation protection;
  metrics::RepairObservation repair_observed;
  CHECK(metrics::repair_observation(analysis, 250, 60, protection,
                                    repair_observed));
  CHECK(protection.decodable);
  CHECK(!protection.writable);
  CHECK(!protection.self_heals_in_place);
  CHECK(repair_observed.eta_seconds == 5);
  CHECK(!metrics::repair_observation(analysis, 501, 60, protection,
                                     repair_observed));

  metrics::Registry registry;
  CHECK(registry.replace_capacity(observed_capacity));
  CHECK(registry.replace_protection(protection));
  CHECK(registry.replace_repair(repair_observed));
  CHECK(registry.observe_workload(metrics::Workload::write, 8'000'000, 2, 3));
  const auto snapshot = registry.snapshot();
  CHECK(snapshot.capacity.repair_reserve_bytes == 400);
  CHECK(snapshot.repair.eta_seconds == 5);
  CHECK(snapshot.protection.decodable);
  CHECK(!snapshot.protection.writable);
}

throttle::Config throttle_config() {
  throttle::Config config;
  config.foreground_p99_admission_threshold_nanoseconds = 10'000;
  config.backoff_guard_parts_per_million = 800'000;
  config.recovery_parts_per_million = 500'000;
  config.initial_repair_share_parts_per_million = 400'000;
  config.minimum_repair_share_parts_per_million = 10'000;
  config.maximum_repair_share_parts_per_million = 600'000;
  config.multiplicative_decrease_parts_per_million = 500'000;
  config.additive_increase_parts_per_million = 100'000;
  config.safe_windows_before_increase = 2;
  config.minimum_latency_samples = 10;
  return config;
}

metrics::LatencyQuantiles latency(std::uint64_t p99) {
  return {10, p99 / 2, p99 * 3 / 4, p99};
}

void repair_backs_off_before_the_frozen_admission_threshold() {
  const auto config = throttle_config();
  auto created = throttle::Controller::create(config);
  CHECK(created);
  if (!created) return;
  auto controller = *created;
  CHECK(controller.config() == config);
  CHECK(controller.backoff_guard_nanoseconds() == 8'000);
  CHECK(controller.backoff_guard_nanoseconds() <
        config.foreground_p99_admission_threshold_nanoseconds);

  CHECK(controller.update(latency(4'000)).repair_share_parts_per_million ==
        400'000);
  const auto recovered = controller.update(latency(4'000));
  CHECK(recovered.state == metrics::RepairThrottleState::recovering);
  CHECK(recovered.repair_share_parts_per_million == 500'000);

  // This is the acceptance-critical transition: repair capacity is reduced
  // while foreground p99 is still below the immutable admission threshold.
  const auto backed_off = controller.update(latency(9'000));
  CHECK(backed_off.foreground_p99_nanoseconds <
        backed_off.admission_threshold_nanoseconds);
  CHECK(backed_off.pre_admission_backoff);
  CHECK(backed_off.state == metrics::RepairThrottleState::backing_off);
  CHECK(backed_off.previous_share_parts_per_million == 500'000);
  CHECK(backed_off.repair_share_parts_per_million == 250'000);
  CHECK(backed_off.pre_admission_backoff_events_total == 1);

  const scheduler::ResourceSnapshot resources{
      1, 1'000, 100, 40, 10, 2, 800, 600};
  const auto scaled = throttle::apply(backed_off, resources);
  CHECK(scaled.available_bytes == 250);
  CHECK(scaled.available_read_ios == 25);
  CHECK(scaled.available_write_ios == 10);
  CHECK(scaled.available_concurrency == 4);
  CHECK(scaled.active_jobs == 2);
  CHECK(scaled.available_inflight_bytes == 200);
  CHECK(scaled.urgent_reserve_available_bytes == 150);

  const auto stopped = controller.update(latency(10'000));
  CHECK(stopped.state == metrics::RepairThrottleState::admission_stop);
  CHECK(!stopped.repair_allowed);
  const auto frozen = throttle::apply(stopped, resources);
  CHECK(frozen.available_bytes == 0);
  CHECK(frozen.available_concurrency == frozen.active_jobs);

  const metrics::LatencyQuantiles missing{};
  const auto fail_closed = controller.update(missing);
  CHECK(fail_closed.state == metrics::RepairThrottleState::no_signal);
  CHECK(!fail_closed.repair_allowed);
  CHECK(controller.config() == config);

  auto invalid = config;
  invalid.backoff_guard_parts_per_million = throttle::kPartsPerMillion;
  CHECK(!throttle::Controller::create(invalid));
}

void public_views_expose_every_required_signal_on_one_screen() {
  metrics::Registry registry;
  metrics::ProtectionObservation protection{true, false, false, false,
                                             "no spare\nhost"};
  CHECK(registry.replace_protection(protection));
  CHECK(registry.replace_capacity({4'000, 400, 3'600, 2'500, 400, 200}));
  CHECK(registry.replace_repair({300, 250, 60, std::nullopt}));
  for (std::uint64_t sample = 1; sample <= 100; ++sample) {
    CHECK(registry.observe_workload(metrics::Workload::read, sample * 1'000));
  }
  CHECK(registry.observe_workload(metrics::Workload::write, 8'000'000, 200,
                                  300));
  auto controller = *throttle::Controller::create(throttle_config());
  const auto decision = controller.update(latency(9'000));
  CHECK(registry.replace_throttle(throttle::to_observation(decision)));
  const auto snapshot = registry.snapshot();

  const auto status = metrics::render_status(snapshot);
  CHECK(status.find("DECODABLE yes  WRITE no  SELF-HEAL no:no spare host") !=
        std::string::npos);
  CHECK(status.find("CAPACITY raw") != std::string::npos);
  CHECK(status.find("reserve") != std::string::npos);
  CHECK(status.find("stranded") != std::string::npos);
  CHECK(status.find("ETA 5s") != std::string::npos);
  CHECK(status.find("AMPLIFICATION 1.50x") != std::string::npos);
  CHECK(status.find("P99 read") != std::string::npos);
  CHECK(status.find("p50") != std::string::npos);
  CHECK(status.find("p95") != std::string::npos);
  CHECK(status.find("REPAIR-THROTTLE backing_off") != std::string::npos);
  CHECK(std::count(status.begin(), status.end(), '\n') <= 8);

  const auto prometheus = metrics::render_prometheus(snapshot);
  for (const auto required : {
           "harnessfs_cluster_decodable 1",
           "harnessfs_cluster_writable 0",
           "harnessfs_cluster_self_heals_in_place 0",
           "harnessfs_observation_available{domain=\"capacity\"} 1",
           "harnessfs_capacity_bytes{kind=\"writable_headroom\"}",
           "harnessfs_repair_reserve_bytes 400",
           "harnessfs_stranded_capacity_bytes 200",
           "harnessfs_repair_eta_seconds 5",
           "harnessfs_write_amplification_ratio 1.500000",
           "quantile=\"0.50\"",
           "quantile=\"0.95\"",
           "quantile=\"0.99\"",
           "harnessfs_repair_backoff_events_total{kind=\"pre_admission\"} 1",
           "harnessfs_foreground_p99_seconds{kind=\"admission_threshold\"}"}) {
    CHECK(prometheus.find(required) != std::string::npos);
  }
  CHECK(prometheus.find("NaN") == std::string::npos);
  CHECK(prometheus.find("inf") == std::string::npos);
  CHECK(!prometheus.empty() && prometheus.back() == '\n');
}

}  // namespace

int main() {
  bounded_quantiles_are_exact_and_thread_safe();
  authoritative_adapters_publish_capacity_reserve_and_eta();
  repair_backs_off_before_the_frozen_admission_threshold();
  public_views_expose_every_required_signal_on_one_screen();
  if (failures == 0) {
    std::cout << "metrics integration contract passed\n";
  }
  return failures == 0 ? 0 : 1;
}
