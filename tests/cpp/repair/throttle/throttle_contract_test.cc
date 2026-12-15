#include <harnessfs/repair/throttle/throttle.hpp>

#include <iostream>
#include <string>
#include <string_view>

namespace throttle = harnessfs::repair::throttle;
namespace scheduler = harnessfs::repair::scheduler;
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

class FakeSchedulerBudget final : public ports::SchedulerBudgetPort {
 public:
  std::size_t calls{};
  std::uint32_t current_share{250'000};
  std::uint64_t seq{};

  ports::Result<ports::BudgetGrant> try_acquire_budget(
      const ports::BudgetGrantRequest&) override {
    return ports::Result<ports::BudgetGrant>::failure(
        ports::PortErrc::unsupported_feature);
  }
  ports::Status release_budget(std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(
      const ports::RepairThrottleConfig& config,
      const ports::LatencyQuantiles& foreground,
      const ports::RepairResourceView&) override {
    ++calls;
    ++seq;
    auto res = ports::evaluate_repair_throttle_guard(config, foreground,
                                                     current_share, seq);
    if (res) current_share = res.value().repair_share_parts_per_million;
    return res;
  }
};

class FakeMetricsSink final : public ports::MetricsSink {
 public:
  std::size_t throttle_updates{};
  ports::RepairThrottleDecision last_decision{};

  bool observe_workload(ports::WorkloadKind, std::uint64_t, std::uint64_t,
                        std::uint64_t) override {
    return true;
  }
  ports::LatencyQuantiles foreground_latency() const noexcept override {
    return {};
  }
  bool replace_protection(const ports::ProtectionObservation&) override {
    return true;
  }
  bool replace_capacity(const ports::CapacityObservation&) override {
    return true;
  }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(
      const ports::RepairThrottleDecision& decision) override {
    ++throttle_updates;
    last_decision = decision;
    return true;
  }
  std::string render_prometheus() const override { return {}; }
  std::string render_status() const override { return {}; }
};

void idle_cluster_receives_full_repair_budget() {
  throttle::Config cfg;
  cfg.minimum_latency_samples = 16;
  FakeSchedulerBudget budget_port;
  FakeMetricsSink sink;
  auto created = throttle::Controller::create(cfg, &budget_port, &sink);
  CHECK(created);
  if (!created) return;
  auto& controller = *created;

  // 0 samples -> full 100% repair share, steady, repair_allowed.
  const auto zero_samples = controller.update({0, 0, 0, 0});
  CHECK(zero_samples.state == throttle::State::steady);
  CHECK(zero_samples.repair_share_parts_per_million ==
        throttle::kPartsPerMillion);
  CHECK(zero_samples.repair_allowed);
  CHECK(!zero_samples.pre_admission_backoff);
  CHECK(budget_port.calls == 0);
  CHECK(sink.throttle_updates == 1);
  CHECK(sink.last_decision == zero_samples);

  // Insufficient samples (< minimum_latency_samples) with idle latency -> 100%.
  const auto low_samples =
      controller.update({4, 500'000, 1'000'000, 2'000'000});
  CHECK(low_samples.state == throttle::State::steady);
  CHECK(low_samples.repair_share_parts_per_million ==
        throttle::kPartsPerMillion);
  CHECK(low_samples.repair_allowed);
  CHECK(budget_port.calls == 0);
  CHECK(sink.throttle_updates == 2);

  scheduler::ResourceSnapshot snap{100, 1000, 100, 50, 8, 2, 4096, 2048};
  const auto applied = throttle::apply(low_samples, snap);
  CHECK(applied.available_bytes == 1000);
  CHECK(applied.available_read_ios == 100);
  CHECK(applied.available_write_ios == 50);
  CHECK(applied.available_concurrency == 8);
  CHECK(applied.available_inflight_bytes == 4096);
  CHECK(applied.urgent_reserve_available_bytes == 2048);

  // Even with < minimum_latency_samples, a high p99 >= backoff_guard must
  // still trigger backoff rather than blindly granting 100%.
  const auto spike_low_samples = controller.update(
      {2, 5'000'000, 10'000'000, controller.backoff_guard_nanoseconds()});
  CHECK(spike_low_samples.state == throttle::State::backing_off);
  CHECK(spike_low_samples.repair_share_parts_per_million <
        throttle::kPartsPerMillion);
  CHECK(spike_low_samples.pre_admission_backoff);
}

void malformed_quantiles_fail_closed_and_aimd_recovers() {
  throttle::Config cfg;
  cfg.minimum_latency_samples = 4;
  cfg.safe_windows_before_increase = 2;
  auto created = throttle::Controller::create(cfg);
  CHECK(created);
  if (!created) return;
  auto& controller = *created;

  const auto bad = controller.update({10, 500, 400, 600});
  CHECK(bad.state == throttle::State::no_signal);
  CHECK(bad.repair_share_parts_per_million == 0);
  CHECK(!bad.repair_allowed);

  const auto backed = controller.update(
      {10, 2'000'000, 5'000'000, controller.backoff_guard_nanoseconds()});
  CHECK(backed.state == throttle::State::backing_off);
  CHECK(backed.repair_allowed);
  CHECK(backed.pre_admission_backoff);
  const auto share_after_backoff = backed.repair_share_parts_per_million;
  CHECK(share_after_backoff < cfg.initial_repair_share_parts_per_million);

  const auto stopped = controller.update(
      {10, 2'000'000, 5'000'000,
       cfg.foreground_p99_admission_threshold_nanoseconds});
  CHECK(stopped.state == throttle::State::admission_stop);
  CHECK(stopped.repair_share_parts_per_million == 0);
  CHECK(!stopped.repair_allowed);

  const auto safe1 = controller.update(
      {10, 100'000, 200'000, controller.recovery_watermark_nanoseconds()});
  CHECK(safe1.repair_allowed);
  const auto safe2 = controller.update(
      {10, 100'000, 200'000, controller.recovery_watermark_nanoseconds()});
  CHECK(safe2.state == throttle::State::recovering);
  CHECK(safe2.repair_share_parts_per_million > safe1.repair_share_parts_per_million);
}

void delegates_to_budget_port_when_samples_sufficient() {
  throttle::Config cfg;
  cfg.minimum_latency_samples = 5;
  FakeSchedulerBudget budget_port;
  FakeMetricsSink sink;
  auto created = throttle::Controller::create(cfg, &budget_port, &sink);
  CHECK(created);
  if (!created) return;
  auto& controller = *created;

  const auto idle = controller.update({0, 0, 0, 0});
  CHECK(idle.state == throttle::State::steady);
  CHECK(idle.repair_share_parts_per_million == throttle::kPartsPerMillion);
  CHECK(budget_port.calls == 0);

  const auto active = controller.update(
      {5, 1'000'000, 5'000'000, controller.backoff_guard_nanoseconds()});
  CHECK(budget_port.calls == 1);
  CHECK(active.state == throttle::State::backing_off);
  CHECK(active.pre_admission_backoff);
  CHECK(sink.throttle_updates == 2);
}

}  // namespace

int main() {
  idle_cluster_receives_full_repair_budget();
  malformed_quantiles_fail_closed_and_aimd_recovers();
  delegates_to_budget_port_when_samples_sufficient();
  return failures == 0 ? 0 : 1;
}
