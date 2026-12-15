#pragma once

#include <harnessfs/extensions/repair/extension.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::extensions::repair {

inline constexpr std::size_t kMaximumPriorityCandidates = 4096;

class Cancellation final {
 public:
  void request() noexcept { requested_.store(true, std::memory_order_release); }
  [[nodiscard]] bool requested() const noexcept {
    return requested_.load(std::memory_order_acquire);
  }

 private:
  std::atomic<bool> requested_{};
};

struct PriorityCandidate {
  std::uint64_t operation_id{};
  std::uint64_t estimated_bytes{};
  std::uint64_t estimated_read_bytes{};
  std::uint64_t estimated_write_bytes{};
  std::uint64_t estimated_inflight_bytes{};
  std::uint32_t estimated_read_ios{};
  std::uint32_t estimated_write_ios{};
  std::uint32_t estimated_concurrency{};
};

struct ResourceEnvelope {
  platform::ports::RepairResourceView total;
  std::uint64_t publication_reserve_bytes{};
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_task_set,
  budget_port_failure,
};

struct RunReport {
  platform::ports::RepairThrottleDecision throttle_decision;
  platform::ports::RepairResourceView community_resources;
  platform::ports::RepairResourceView leased_resources;
  std::uint64_t publication_reserve_preserved_bytes{};
  std::vector<std::uint64_t> dispatch_order;
  HookDisposition priority_hook{HookDisposition::absent};
  HookDisposition resource_hook{HookDisposition::absent};
  HookDisposition progress_hook{HookDisposition::absent};
  HookDisposition foreground_p99_hook{HookDisposition::absent};
  std::size_t progress_notifications{};
  bool cancelled{};
};

class RunResult final {
 public:
  [[nodiscard]] static RunResult success(RunReport report) {
    RunResult result;
    result.report_.emplace(std::move(report));
    return result;
  }
  [[nodiscard]] static RunResult failure(Errc error,
                                         platform::ports::PortErrc port_error) {
    RunResult result;
    result.error_ = error;
    result.port_error_ = port_error;
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return report_.has_value();
  }
  [[nodiscard]] RunReport& value() & { return *report_; }
  [[nodiscard]] const RunReport& value() const& { return *report_; }
  [[nodiscard]] RunReport&& value() && { return std::move(*report_); }
  [[nodiscard]] Errc error() const noexcept { return error_; }
  [[nodiscard]] platform::ports::PortErrc port_error() const noexcept {
    return port_error_;
  }

 private:
  std::optional<RunReport> report_;
  Errc error_{Errc::none};
  platform::ports::PortErrc port_error_{platform::ports::PortErrc::none};
};

// Platform-port-isolated repair advisory dispatcher. All authority remains in
// platform::ports::SchedulerBudgetPort and Community throttle guards; hooks
// are advisory and bounded.
class Dispatcher final {
 public:
  [[nodiscard]] static platform::ports::Result<std::unique_ptr<Dispatcher>>
  create(platform::ports::SchedulerBudgetPort& budget_port,
         platform::ports::RepairThrottleConfig throttle_config,
         std::uint64_t scheduler_epoch, Candidate candidate = {});

  ~Dispatcher();
  Dispatcher(const Dispatcher&) = delete;
  Dispatcher& operator=(const Dispatcher&) = delete;

  [[nodiscard]] RunResult run(
      std::span<const PriorityCandidate> candidates,
      const ResourceEnvelope& resources,
      const platform::ports::LatencyQuantiles& foreground,
      const Cancellation* cancellation = nullptr);

  [[nodiscard]] HookDisposition extension_availability() const noexcept {
    return extension_.availability();
  }

 private:
  Dispatcher(platform::ports::SchedulerBudgetPort& budget_port,
             platform::ports::RepairThrottleConfig throttle_config,
             std::uint64_t scheduler_epoch, Candidate candidate) noexcept;

  platform::ports::SchedulerBudgetPort* budget_port_;
  platform::ports::RepairThrottleConfig throttle_config_;
  std::uint64_t scheduler_epoch_{};
  std::uint64_t request_sequence_{};
  Extension extension_;
  std::mutex run_mutex_;
};

}  // namespace harnessfs::extensions::repair
