#pragma once

#include <harnessfs/extensions/repair/extension.hpp>
#include <harnessfs/metrics/repair_throttle.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <utility>

namespace harnessfs::extensions::repair {

namespace metrics = ::harnessfs::metrics;
namespace reconstruction = ::harnessfs::repair::reconstruction;
namespace scheduler = ::harnessfs::repair::scheduler;
namespace throttle = ::harnessfs::repair::throttle;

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

// `total` is the caller's current resource view. Publication-reserved bytes
// are removed by the dispatcher before any extension or Community scheduler
// sees a grant.
struct ResourceEnvelope {
  scheduler::ResourceSnapshot total;
  std::uint64_t publication_reserve_bytes{};
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_task_set,
  journal_failure,
  community_scheduler_failure,
};

struct RunReport {
  scheduler::RunReport community;
  throttle::Decision throttle_decision;
  scheduler::ResourceSnapshot community_resources;
  scheduler::ResourceSnapshot leased_resources;
  std::uint64_t publication_reserve_preserved_bytes{};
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
                                         scheduler::Errc scheduler_error) {
    RunResult result;
    result.error_ = error;
    result.scheduler_error_ = scheduler_error;
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return report_.has_value();
  }
  [[nodiscard]] RunReport& value() & { return *report_; }
  [[nodiscard]] const RunReport& value() const& { return *report_; }
  [[nodiscard]] RunReport&& value() && { return std::move(*report_); }
  [[nodiscard]] Errc error() const noexcept { return error_; }
  [[nodiscard]] scheduler::Errc scheduler_error() const noexcept {
    return scheduler_error_;
  }

 private:
  std::optional<RunReport> report_;
  Errc error_{Errc::none};
  scheduler::Errc scheduler_error_{scheduler::Errc::none};
};

// Invariant authority remains in reconstruction::Executor and the Community
// scheduler. This dispatcher only chooses a bounded order and intersects
// advisory leases with reserve- and p99-safe Community resources.
class Dispatcher final {
 public:
  [[nodiscard]] static scheduler::Result<std::unique_ptr<Dispatcher>> create(
      scheduler::FrozenLimits limits,
      reconstruction::Executor& executor,
      reconstruction::Journal& journal,
      throttle::Controller throttle_controller,
      std::uint64_t scheduler_epoch,
      Candidate candidate = {});

  ~Dispatcher();
  Dispatcher(const Dispatcher&) = delete;
  Dispatcher& operator=(const Dispatcher&) = delete;

  [[nodiscard]] RunResult run(
      std::span<const reconstruction::RepairTask> tasks,
      const ResourceEnvelope& resources,
      const metrics::LatencyQuantiles& foreground,
      const Cancellation* cancellation = nullptr);

  [[nodiscard]] HookDisposition extension_availability() const noexcept {
    return extension_.availability();
  }

 private:
  Dispatcher(scheduler::Scheduler scheduler,
             reconstruction::Executor& executor,
             reconstruction::Journal& journal,
             throttle::Controller throttle_controller,
             std::uint64_t scheduler_epoch,
             Candidate candidate) noexcept;

  scheduler::Scheduler scheduler_;
  reconstruction::Executor* executor_;
  reconstruction::Journal* journal_;
  throttle::Controller throttle_;
  std::uint64_t scheduler_epoch_{};
  std::uint64_t request_sequence_{};
  Extension extension_;
  std::mutex run_mutex_;
};

}  // namespace harnessfs::extensions::repair
