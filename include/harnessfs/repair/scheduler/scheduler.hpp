#pragma once

#include <harnessfs/repair/reconstruction/reconstruction.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::repair::scheduler {

inline constexpr std::uint64_t kMaximumRecordBytes =
    format::kMaximumLogicalRecord;
inline constexpr std::uint64_t kMinimumProgressBytesPerWindow =
    3U * kMaximumRecordBytes;
inline constexpr std::uint32_t kMinimumProgressReadIos =
    static_cast<std::uint32_t>(verify::kMaximumShards);

// These limits are fingerprinted into the durable budget journal. They cannot
// change until all work from the old configuration is drained in a new journal.
struct FrozenLimits {
  std::uint64_t window_duration_ticks{};
  std::uint64_t maximum_bytes_per_window{};
  std::uint64_t maximum_read_ios_per_window{};
  std::uint64_t maximum_write_ios_per_window{};
  std::uint32_t maximum_concurrent_jobs{};
  std::uint64_t maximum_inflight_bytes{};
  std::uint64_t urgent_reserve_ceiling_bytes{};

  friend constexpr bool operator==(const FrozenLimits&,
                                   const FrozenLimits&) = default;
};

// A leader supplies a monotonic clock tick and currently available resources.
// The scheduler derives the window from the frozen duration, then intersects
// availability with its frozen and durable ceilings.
struct ResourceSnapshot {
  std::uint64_t now_tick{};
  std::uint64_t available_bytes{};
  std::uint64_t available_read_ios{};
  std::uint64_t available_write_ios{};
  std::uint32_t available_concurrency{};
  std::uint32_t active_jobs{};
  std::uint64_t available_inflight_bytes{};
  std::uint64_t urgent_reserve_available_bytes{};
};

enum class WaitReason : std::uint8_t {
  none = 0,
  frozen_rate_ceiling,
  urgent_reserve_ceiling,
  resources_unavailable,
  concurrency_ceiling,
};

[[nodiscard]] constexpr std::string_view to_string(WaitReason reason) noexcept {
  switch (reason) {
    case WaitReason::none: return "none";
    case WaitReason::frozen_rate_ceiling: return "frozen_rate_ceiling";
    case WaitReason::urgent_reserve_ceiling:
      return "urgent_reserve_ceiling";
    case WaitReason::resources_unavailable: return "resources_unavailable";
    case WaitReason::concurrency_ceiling: return "concurrency_ceiling";
  }
  return "unknown";
}

enum class Errc : std::uint8_t {
  none = 0,
  invalid_limits,
  invalid_resources,
  invalid_task_set,
  stale_window,
  frozen_limits_changed,
  journal_failure,
  counter_exhausted,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_limits: return "invalid_limits";
    case Errc::invalid_resources: return "invalid_resources";
    case Errc::invalid_task_set: return "invalid_task_set";
    case Errc::stale_window: return "stale_window";
    case Errc::frozen_limits_changed: return "frozen_limits_changed";
    case Errc::journal_failure: return "journal_failure";
    case Errc::counter_exhausted: return "counter_exhausted";
  }
  return "unknown";
}

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc code) {
    Result result;
    result.error_ = code;
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] Errc error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Errc error_{Errc::none};
};

struct Dispatch {
  reconstruction::OperationId operation_id{};
  WaitReason wait_reason{WaitReason::none};
  reconstruction::Errc executor_error{reconstruction::Errc::none};
  reconstruction::ResourceCost cost{};
  std::optional<reconstruction::AdvanceResult> result;
};

struct RunReport {
  std::uint64_t window_id{};
  reconstruction::BudgetCheckpoint durable_budget;
  std::vector<Dispatch> dispatches;
  std::size_t advanced_jobs{};
  std::size_t waiting_jobs{};
};

class Scheduler {
 public:
  [[nodiscard]] static Result<Scheduler> create(
      FrozenLimits limits, reconstruction::Executor& executor,
      reconstruction::Journal& journal);

  // Tasks are prioritized by ascending remaining parity (0-remaining-parity
  // stripes first), then ordered by stable operation id and walked round-robin
  // within each parity tier. A job that cannot currently fit never blocks a
  // later job.
  [[nodiscard]] Result<RunReport> run(
      std::span<const reconstruction::RepairTask> tasks,
      const ResourceSnapshot& resources);

  [[nodiscard]] const FrozenLimits& limits() const noexcept { return limits_; }

 private:
  Scheduler(FrozenLimits limits, reconstruction::Executor& executor,
            reconstruction::Journal& journal,
            reconstruction::Digest256 limits_fingerprint) noexcept;

  struct BudgetState {
    std::array<reconstruction::OperationId, verify::kMaximumShards + 1>
        last_operation_id_by_tier{};
  };

  FrozenLimits limits_;
  reconstruction::Executor* executor_;
  reconstruction::Journal* journal_;
  reconstruction::Digest256 limits_fingerprint_;
  BudgetState tier_cursors_{};
};

[[nodiscard]] reconstruction::Digest256 fingerprint(
    const FrozenLimits& limits);

}  // namespace harnessfs::repair::scheduler
