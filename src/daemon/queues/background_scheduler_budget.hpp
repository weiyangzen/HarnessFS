#pragma once

#include "memory_budget.hpp"

#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <unordered_map>

namespace harnessfs::daemon::queues {

using BackgroundTier = platform::ports::BackgroundTier;
inline constexpr std::size_t kBackgroundTierCount = 7;

struct BackgroundSchedulerConfig {
  std::size_t total_slots{32};
  std::size_t total_bytes{64ULL * 1024ULL * 1024ULL};
  std::array<std::size_t, kBackgroundTierCount> tier_slot_caps{
      32, 32, 16, 8, 8, 4, 4};
  std::size_t urgent_repair_reserve_slots{2};
  std::size_t urgent_repair_reserve_bytes{8ULL * 1024ULL * 1024ULL};
  std::uint64_t foreground_p99_throttle_ns{15'000'000};
  std::uint64_t foreground_p99_stop_ns{25'000'000};
};

class BackgroundSchedulerBudget;

class ScheduledWorkLease final {
 public:
  ScheduledWorkLease() noexcept = default;
  ScheduledWorkLease(BackgroundSchedulerBudget* scheduler,
                     std::uint64_t lease_id, BackgroundTier tier,
                     std::size_t bytes) noexcept;
  ~ScheduledWorkLease();

  ScheduledWorkLease(const ScheduledWorkLease&) = delete;
  ScheduledWorkLease& operator=(const ScheduledWorkLease&) = delete;
  ScheduledWorkLease(ScheduledWorkLease&& other) noexcept;
  ScheduledWorkLease& operator=(ScheduledWorkLease&& other) noexcept;

  void release() noexcept;

  [[nodiscard]] bool active() const noexcept { return scheduler_ != nullptr; }
  [[nodiscard]] std::uint64_t lease_id() const noexcept { return lease_id_; }
  [[nodiscard]] BackgroundTier tier() const noexcept { return tier_; }
  [[nodiscard]] std::size_t bytes() const noexcept { return bytes_; }

 private:
  BackgroundSchedulerBudget* scheduler_{nullptr};
  std::uint64_t lease_id_{0};
  BackgroundTier tier_{BackgroundTier::cleaner_gc};
  std::size_t bytes_{0};
};

// Enforces strict 7-tier priority ladder:
// metadata (0) > foreground (1) > urgent_repair (2) > scrub (3) >
// coldifier (4) > rebalance (5) > cleaner_gc (6).
class BackgroundSchedulerBudget final
    : public platform::ports::SchedulerBudgetPort {
 public:
  explicit BackgroundSchedulerBudget(
      BackgroundSchedulerConfig config = {},
      MemoryBudget* memory_budget = nullptr) noexcept;

  BackgroundSchedulerBudget(const BackgroundSchedulerBudget&) = delete;
  BackgroundSchedulerBudget& operator=(const BackgroundSchedulerBudget&) =
      delete;

  [[nodiscard]] std::optional<ScheduledWorkLease> try_acquire(
      BackgroundTier tier, std::size_t bytes,
      std::uint64_t foreground_p99_ns = 0,
      ServiceErrc* err_out = nullptr) noexcept;

  // SchedulerBudgetPort interface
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

  [[nodiscard]] std::size_t active_slots(BackgroundTier tier) const noexcept;
  [[nodiscard]] std::size_t total_active_slots() const noexcept;
  [[nodiscard]] std::size_t total_active_bytes() const noexcept;
  [[nodiscard]] std::uint64_t rejected_requests(
      BackgroundTier tier) const noexcept;

 private:
  friend class ScheduledWorkLease;

  struct ActiveLease {
    BackgroundTier tier{BackgroundTier::cleaner_gc};
    std::size_t bytes{0};
    std::uint32_t ops{1};
  };

  [[nodiscard]] bool tier_permitted_locked(
      BackgroundTier tier, std::size_t bytes, std::uint32_t ops,
      std::uint64_t foreground_p99_ns) const noexcept;
  [[nodiscard]] std::size_t headroom_slots_for_tier(
      BackgroundTier tier) const noexcept;

  BackgroundSchedulerConfig config_;
  MemoryBudget* memory_budget_{nullptr};
  mutable std::mutex mutex_;
  std::uint64_t next_lease_id_{1};
  std::size_t total_active_slots_{0};
  std::size_t total_active_bytes_{0};
  std::array<std::size_t, kBackgroundTierCount> active_slots_{};
  std::array<std::size_t, kBackgroundTierCount> active_bytes_{};
  std::array<std::uint64_t, kBackgroundTierCount> rejected_counts_{};
  std::unordered_map<std::uint64_t, ActiveLease> leases_;
};

}  // namespace harnessfs::daemon::queues
