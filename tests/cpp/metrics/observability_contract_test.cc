#include <harnessfs/metrics/observability.hpp>
#include <harnessfs/metrics/repair_throttle.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace metrics = harnessfs::metrics;
namespace cluster = harnessfs::platform::cluster;
namespace ports = harnessfs::platform::ports;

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

constexpr bool is_optimized_non_sanitizer() noexcept {
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
  return false;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
  return false;
#elif defined(__OPTIMIZE__)
  return true;
#else
  return false;
#endif
#elif defined(__OPTIMIZE__)
  return true;
#else
  return false;
#endif
}

std::uint64_t fake_clock_now(void* ctx) noexcept {
  return static_cast<const std::atomic<std::uint64_t>*>(ctx)->load(
      std::memory_order_acquire);
}

cluster::CapacitySnapshot capacity_source() {
  cluster::CapacitySnapshot source;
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

void bounded_quantiles_window_ttl_and_thread_safety() {
  std::atomic<std::uint64_t> clock_ns{1'000'000};
  metrics::Registry registry(
      {std::chrono::nanoseconds(1'000), &fake_clock_now, &clock_ns});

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
  CHECK(foreground.p99_nanoseconds >= 1'984 &&
        foreground.p99_nanoseconds <= 2'048);
  CHECK(snapshot.logical_write_bytes == 200);
  CHECK(snapshot.physical_write_bytes == 300);

  for (std::size_t sample = 0; sample != metrics::kLatencyWindowSamples + 10;
       ++sample) {
    CHECK(registry.observe_workload(metrics::Workload::metadata, sample));
  }
  snapshot = registry.snapshot();
  CHECK(snapshot.workloads[3].latency.sample_count ==
        metrics::kLatencyWindowSamples + 10);
  CHECK(snapshot.workloads[3].operation_count ==
        metrics::kLatencyWindowSamples + 10);

  // Advance clock past window_ttl: latency window expires, cumulative ops stay.
  clock_ns.fetch_add(1'200, std::memory_order_release);
  snapshot = registry.snapshot();
  CHECK(snapshot.workloads[3].latency.sample_count == 0);
  CHECK(snapshot.workloads[3].latency.p99_nanoseconds == 0);
  CHECK(snapshot.workloads[3].operation_count ==
        metrics::kLatencyWindowSamples + 10);
  CHECK(registry.foreground_latency().sample_count == 0);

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

void eight_thread_observe_p99_under_1us_with_100hz_scrape() {
  metrics::Registry registry({std::chrono::milliseconds(80), nullptr, nullptr});
  constexpr int kThreads = 8;
  constexpr std::size_t kMaxSamplesPerThread = 32'768;
  std::vector<std::vector<std::uint64_t>> thread_durations(kThreads);
  for (auto& v : thread_durations) {
    v.reserve(kMaxSamplesPerThread);
  }

  std::atomic<bool> stop_scraper{false};
  std::atomic<std::uint64_t> scrapes{0};
  std::thread scraper([&] {
    while (!stop_scraper.load(std::memory_order_acquire)) {
      const auto snap = registry.snapshot();
      (void)snap.sequence;
      scrapes.fetch_add(1, std::memory_order_release);
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  });

  std::atomic<std::uint64_t> expected_ops{0};
  std::vector<std::thread> workers;
  workers.reserve(kThreads);
  std::atomic<int> ready{0};
  for (int t = 0; t != kThreads; ++t) {
    workers.emplace_back([&, t] {
      ready.fetch_add(1, std::memory_order_acq_rel);
      while (ready.load(std::memory_order_acquire) < kThreads) {
        std::this_thread::yield();
      }
      const auto wl = static_cast<metrics::Workload>(t % 4);
      const auto start = std::chrono::steady_clock::now();
      const auto min_deadline = start + std::chrono::milliseconds(120);
      const auto max_deadline = start + std::chrono::milliseconds(2000);
      auto& local_ns = thread_durations[t];
      std::uint64_t iter = 0;
      while (true) {
        if ((iter & 255U) == 0) {
          const auto now = std::chrono::steady_clock::now();
          if (now >= min_deadline &&
              (scrapes.load(std::memory_order_acquire) >= 5 ||
               now >= max_deadline)) {
            break;
          }
        }
        const bool sample_latency =
            (iter & 63U) == 0 && local_ns.size() < kMaxSamplesPerThread;
        if (sample_latency) {
          const auto t0 = std::chrono::steady_clock::now();
          const bool ok =
              registry.observe_workload(wl, 250 + (iter % 500), 4096, 4096);
          const auto t1 = std::chrono::steady_clock::now();
          local_ns.push_back(
              ok ? static_cast<std::uint64_t>(
                       std::chrono::duration_cast<std::chrono::nanoseconds>(
                           t1 - t0)
                           .count())
                 : 1'000'000'000ULL);
        } else if (!registry.observe_workload(wl, 250 + (iter % 500), 4096,
                                              4096)) {
          if (local_ns.size() < kMaxSamplesPerThread) {
            local_ns.push_back(1'000'000'000ULL);
          }
        }
        ++iter;
      }
      expected_ops.fetch_add(iter, std::memory_order_relaxed);
    });
  }
  for (auto& w : workers) w.join();
  stop_scraper.store(true, std::memory_order_release);
  scraper.join();

  std::vector<std::uint64_t> all_ns;
  std::size_t total_samples = 0;
  for (const auto& v : thread_durations) {
    total_samples += v.size();
  }
  all_ns.reserve(total_samples);
  for (const auto& v : thread_durations) {
    all_ns.insert(all_ns.end(), v.begin(), v.end());
  }
  CHECK(!all_ns.empty());
  std::sort(all_ns.begin(), all_ns.end());
  const std::uint64_t p99_ns = all_ns[(all_ns.size() * 99) / 100];
  const std::uint64_t scrape_count = scrapes.load(std::memory_order_relaxed);
  std::cout << "8-thread observe_workload p99_ns=" << p99_ns
            << " scrapes=" << scrape_count
            << " ops=" << expected_ops.load(std::memory_order_relaxed)
            << " samples=" << all_ns.size() << '\n';

  const auto snap = registry.snapshot();
  std::uint64_t total_ops = 0;
  for (const auto& w : snap.workloads) {
    total_ops += w.operation_count;
  }
  CHECK(total_ops == expected_ops.load(std::memory_order_relaxed));
  CHECK(scrape_count >= 5);
  if (is_optimized_non_sanitizer()) {
    CHECK(p99_ns < 1'000);
  }
}

void per_workload_p99_isolation_and_idle_100pct_recovery() {
  std::atomic<std::uint64_t> clock_ns{10'000'000};
  metrics::MetricsAndBudgetAdapter adapter(
      {std::chrono::nanoseconds(400), &fake_clock_now, &clock_ns});
  ports::MetricsAndBudgetPort& mbp = adapter;

  // Inject slow 50 ms fsync latencies and fast 0.5 ms read latencies.
  for (int i = 0; i != 20; ++i) {
    CHECK(mbp.metrics().observe_workload(ports::WorkloadKind::fsync,
                                         50'000'000ULL));
    CHECK(
        mbp.metrics().observe_workload(ports::WorkloadKind::read, 500'000ULL));
  }

  const auto read_q =
      adapter.port_metrics().workload_latency(ports::WorkloadKind::read);
  const auto fsync_q =
      adapter.port_metrics().workload_latency(ports::WorkloadKind::fsync);
  CHECK(read_q.sample_count == 20);
  CHECK(read_q.p99_nanoseconds < 1'000'000ULL);
  CHECK(fsync_q.p99_nanoseconds >= 48'000'000ULL);

  ports::RepairThrottleConfig cfg{};
  cfg.foreground_p99_admission_threshold_nanoseconds = 15'000'000ULL;
  cfg.safe_windows_before_increase = 1;
  ports::RepairResourceView resources{1'000'000'000ULL, 4, 64ULL << 20};

  // Slow fsync must NOT trip the isolated read workload throttle decision.
  const auto read_dec =
      mbp.scheduler_budget().evaluate_throttle(cfg, read_q, resources);
  CHECK(read_dec.has_value());
  CHECK(read_dec.value().repair_allowed);
  CHECK(read_dec.value().state == ports::RepairThrottleState::recovering ||
        read_dec.value().state == ports::RepairThrottleState::steady);

  // Aggregate foreground latency DOES trip admission_stop (0% repair share).
  const auto fg_stop = mbp.scheduler_budget().evaluate_throttle(
      cfg, mbp.metrics().foreground_latency(), resources);
  CHECK(fg_stop.has_value());
  CHECK(fg_stop.value().state == ports::RepairThrottleState::admission_stop);
  CHECK(fg_stop.value().repair_share_parts_per_million == 0);
  CHECK(!fg_stop.value().repair_allowed);

  // Advance clock past window_ttl: idle foreground recovers to 100% repair share.
  clock_ns.fetch_add(600, std::memory_order_release);
  const auto idle_q = mbp.metrics().foreground_latency();
  CHECK(idle_q.sample_count == 0);
  const auto recovered =
      mbp.scheduler_budget().evaluate_throttle(cfg, idle_q, resources);
  CHECK(recovered.has_value());
  CHECK(recovered.value().state == ports::RepairThrottleState::steady);
  CHECK(recovered.value().repair_share_parts_per_million ==
        ports::kPartsPerMillion);
  CHECK(recovered.value().repair_allowed);
}

void authoritative_port_adapters_and_7tier_scheduler() {
  const auto source = capacity_source();
  metrics::CapacityObservation observed_capacity;
  CHECK(metrics::capacity_observation(source, observed_capacity, 200));
  CHECK(observed_capacity.raw_total_bytes == 4'000);
  CHECK(observed_capacity.raw_used_bytes == 400);
  CHECK(observed_capacity.repair_reserve_bytes == 400);
  CHECK(observed_capacity.stranded_capacity_bytes == 200);

  auto bad_source = source;
  bad_source.topology.devices[0].used_bytes =
      bad_source.topology.devices[0].total_bytes + 1;
  CHECK(!metrics::capacity_observation(bad_source, observed_capacity));

  ports::ProtectionObservation prot_in{true, false, false, false,
                                       "insufficient_device_free_bytes"};
  metrics::ProtectionObservation protection;
  metrics::RepairObservation repair_observed;
  CHECK(metrics::repair_observation(prot_in, 300, 500, 250, 60, protection,
                                    repair_observed));
  CHECK(protection.decodable);
  CHECK(!protection.writable);
  CHECK(!protection.self_heals_in_place);
  CHECK(repair_observed.eta_seconds == 5);
  CHECK(!metrics::repair_observation(prot_in, 300, 500, 501, 60, protection,
                                     repair_observed));

  metrics::MetricsAndBudgetAdapter adapter(
      {}, 1024, {4, 1024, 1, 256, 10'000'000ULL, 15'000'000ULL});
  ports::MetricsAndBudgetPort& mbp = adapter;
  CHECK(mbp.memory_budget().try_reserve_bytes(600).ok());
  CHECK(mbp.memory_budget().reserved_bytes() == 600);
  CHECK(mbp.memory_budget().try_reserve_bytes(500).error().code ==
        ports::PortErrc::overloaded);
  mbp.memory_budget().release_bytes(600);
  CHECK(mbp.memory_budget().peak_bytes() == 600);

  // Quota stub fails closed honestly until VER-005 injects concrete port.
  CHECK(mbp.quota().device_status({}).error().code ==
        ports::PortErrc::unavailable);

  // 7-tier shedding: cleaner_gc denied at throttle p99, urgent_repair granted.
  const auto denied_gc = mbp.scheduler_budget().try_acquire_budget(
      {ports::BackgroundTier::cleaner_gc, 128, 1, 11'000'000ULL});
  CHECK(!denied_gc.has_value() &&
        denied_gc.error().code == ports::PortErrc::overloaded);

  const auto urgent = mbp.scheduler_budget().try_acquire_budget(
      {ports::BackgroundTier::urgent_repair, 256, 1, 11'000'000ULL});
  CHECK(urgent.has_value());
  CHECK(mbp.scheduler_budget().release_budget(urgent.value().lease_id).ok());
}

void public_views_expose_every_required_signal_on_one_screen() {
  metrics::MetricsAndBudgetAdapter adapter;
  ports::MetricsAndBudgetPort& mbp = adapter;
  CHECK(mbp.metrics().replace_protection(
      {true, false, false, false, "no spare\nhost"}));
  CHECK(mbp.metrics().replace_capacity(
      {4'000, 400, 3'600, 2'500, 400, 200}));
  CHECK(mbp.metrics().replace_repair({300, 250, 60, std::nullopt}));
  for (std::uint64_t sample = 1; sample <= 100; ++sample) {
    CHECK(mbp.metrics().observe_workload(ports::WorkloadKind::read,
                                         sample * 1'000));
  }
  CHECK(mbp.metrics().observe_workload(ports::WorkloadKind::write, 8'000'000,
                                       200, 300));
  ports::RepairThrottleConfig cfg{};
  cfg.foreground_p99_admission_threshold_nanoseconds = 10'000;
  cfg.backoff_guard_parts_per_million = 800'000;
  cfg.recovery_parts_per_million = 500'000;
  cfg.initial_repair_share_parts_per_million = 400'000;
  cfg.maximum_repair_share_parts_per_million = 600'000;
  cfg.additive_increase_parts_per_million = 100'000;
  cfg.safe_windows_before_increase = 2;
  cfg.minimum_latency_samples = 10;
  const auto dec = mbp.scheduler_budget().evaluate_throttle(
      cfg, {10, 4'500, 6'750, 9'000}, {1'000, 4, 1024});
  CHECK(dec.has_value());
  CHECK(mbp.metrics().replace_throttle(dec.value()));

  const auto snapshot = adapter.registry().snapshot();
  const auto status_ctrl = metrics::render_status(snapshot);
  const auto status_port = mbp.metrics().render_status();
  CHECK(status_ctrl == status_port);
  CHECK(status_ctrl.find("DECODABLE yes  WRITE no  SELF-HEAL no:no spare host") !=
        std::string::npos);
  CHECK(status_ctrl.find("CAPACITY raw") != std::string::npos);
  CHECK(status_ctrl.find("reserve") != std::string::npos);
  CHECK(status_ctrl.find("stranded") != std::string::npos);
  CHECK(status_ctrl.find("ETA 5s") != std::string::npos);
  CHECK(status_ctrl.find("AMPLIFICATION 1.50x") != std::string::npos);
  CHECK(status_ctrl.find("P99 read") != std::string::npos);
  CHECK(status_ctrl.find("p50") != std::string::npos);
  CHECK(status_ctrl.find("p95") != std::string::npos);
  CHECK(status_ctrl.find("REPAIR-THROTTLE backing_off") != std::string::npos);
  CHECK(std::count(status_ctrl.begin(), status_ctrl.end(), '\n') <= 8);

  const auto prometheus = metrics::render_prometheus(snapshot);
  CHECK(prometheus == mbp.metrics().render_prometheus());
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
  bounded_quantiles_window_ttl_and_thread_safety();
  eight_thread_observe_p99_under_1us_with_100hz_scrape();
  per_workload_p99_isolation_and_idle_100pct_recovery();
  authoritative_port_adapters_and_7tier_scheduler();
  public_views_expose_every_required_signal_on_one_screen();
  if (failures == 0) {
    std::cout << "metrics integration contract passed\n";
  }
  return failures == 0 ? 0 : 1;
}
