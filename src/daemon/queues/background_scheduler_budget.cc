#include "background_scheduler_budget.hpp"

#include <algorithm>
#include <cassert>
#include <limits>
#include <new>

namespace harnessfs::daemon::queues {

ScheduledWorkLease::ScheduledWorkLease(BackgroundSchedulerBudget* scheduler,
                                       std::uint64_t lease_id,
                                       BackgroundTier tier,
                                       std::size_t bytes) noexcept
    : scheduler_(scheduler), lease_id_(lease_id), tier_(tier), bytes_(bytes) {}

ScheduledWorkLease::~ScheduledWorkLease() { release(); }

ScheduledWorkLease::ScheduledWorkLease(ScheduledWorkLease&& other) noexcept
    : scheduler_(other.scheduler_),
      lease_id_(other.lease_id_),
      tier_(other.tier_),
      bytes_(other.bytes_) {
  other.scheduler_ = nullptr;
  other.lease_id_ = 0;
  other.bytes_ = 0;
}

ScheduledWorkLease& ScheduledWorkLease::operator=(
    ScheduledWorkLease&& other) noexcept {
  if (this != &other) {
    release();
    scheduler_ = other.scheduler_;
    lease_id_ = other.lease_id_;
    tier_ = other.tier_;
    bytes_ = other.bytes_;
    other.scheduler_ = nullptr;
    other.lease_id_ = 0;
    other.bytes_ = 0;
  }
  return *this;
}

void ScheduledWorkLease::release() noexcept {
  if (scheduler_ != nullptr) {
    (void)scheduler_->release_budget(lease_id_);
    scheduler_ = nullptr;
    lease_id_ = 0;
    bytes_ = 0;
  }
}

BackgroundSchedulerBudget::BackgroundSchedulerBudget(
    BackgroundSchedulerConfig config, MemoryBudget* memory_budget) noexcept
    : config_(config), memory_budget_(memory_budget) {}

std::size_t BackgroundSchedulerBudget::headroom_slots_for_tier(
    BackgroundTier tier) const noexcept {
  const std::size_t idx = static_cast<std::size_t>(tier);
  if (idx <= 1 || config_.total_slots <= 1) {
    return 0;
  }
  // Progressive headroom ladder so lower tiers shed strictly before higher
  // tiers: cleaner_gc (6) > rebalance (5) > coldifier (4) > scrub (3) >
  // urgent_repair (2).
  const std::size_t max_desired = config_.total_slots - 1;
  if (idx == 2) {
    return 0;
  }
  const std::size_t tier_offset = idx - 3;
  if (config_.urgent_repair_reserve_slots >= max_desired ||
      tier_offset >= max_desired - config_.urgent_repair_reserve_slots) {
    return max_desired;
  }
  return config_.urgent_repair_reserve_slots + tier_offset;
}

bool BackgroundSchedulerBudget::tier_permitted_locked(
    BackgroundTier tier, std::size_t bytes, std::uint32_t ops,
    std::uint64_t foreground_p99_ns) const noexcept {
  const std::size_t idx = static_cast<std::size_t>(tier);
  if (idx >= kBackgroundTierCount || ops == 0) {
    return false;
  }
  // Foreground p99 admission guard:
  // - metadata (0) and foreground (1) never throttled by foreground p99.
  // - scrub..cleaner_gc (3..6) denied at throttle_ns.
  // - urgent_repair (2) stays active across throttle_ns and stops at stop_ns.
  if (idx >= 3 && foreground_p99_ns >= config_.foreground_p99_throttle_ns) {
    return false;
  }
  if (idx == 2 && foreground_p99_ns >= config_.foreground_p99_stop_ns) {
    return false;
  }

  const std::size_t req_ops = static_cast<std::size_t>(ops);
  if (total_active_slots_ > config_.total_slots ||
      req_ops > config_.total_slots - total_active_slots_ ||
      active_slots_[idx] > config_.tier_slot_caps[idx] ||
      req_ops > config_.tier_slot_caps[idx] - active_slots_[idx]) {
    return false;
  }
  if (total_active_bytes_ > config_.total_bytes ||
      bytes > config_.total_bytes - total_active_bytes_) {
    return false;
  }

  const std::size_t remaining_slots_after =
      config_.total_slots - total_active_slots_ - req_ops;
  const std::size_t required_headroom = headroom_slots_for_tier(tier);
  if (remaining_slots_after < required_headroom) {
    return false;
  }

  // Tiers 3..6 cannot consume urgent_repair's reserved byte headroom.
  if (idx >= 3) {
    const std::size_t reserve_bytes =
        std::min(config_.urgent_repair_reserve_bytes, config_.total_bytes);
    const std::size_t non_urgent_byte_cap = config_.total_bytes - reserve_bytes;
    if (total_active_bytes_ > non_urgent_byte_cap ||
        bytes > non_urgent_byte_cap - total_active_bytes_) {
      return false;
    }
    // If urgent_repair is actively running and slots are tight, lower tiers
    // yield immediately.
    if (active_slots_[static_cast<std::size_t>(BackgroundTier::urgent_repair)] >
            0 &&
        (config_.urgent_repair_reserve_slots > remaining_slots_after ||
         remaining_slots_after - config_.urgent_repair_reserve_slots <
             (idx - 2))) {
      return false;
    }
  }
  return true;
}

std::optional<ScheduledWorkLease> BackgroundSchedulerBudget::try_acquire(
    BackgroundTier tier, std::size_t bytes, std::uint64_t foreground_p99_ns,
    ServiceErrc* err_out) noexcept {
  platform::ports::BudgetGrantRequest req{};
  req.tier = tier;
  req.bytes = bytes;
  req.ops = 1;
  req.foreground_p99_ns = foreground_p99_ns;
  try {
    const auto res = try_acquire_budget(req);
    if (!res) {
      if (err_out != nullptr) {
        *err_out = ServiceErrc::overloaded;
      }
      return std::nullopt;
    }
    if (err_out != nullptr) {
      *err_out = ServiceErrc::none;
    }
    return ScheduledWorkLease(this, res.value().lease_id, tier, bytes);
  } catch (const std::bad_alloc&) {
    if (err_out != nullptr) {
      *err_out = ServiceErrc::overloaded;
    }
    return std::nullopt;
  }
}

platform::ports::Result<platform::ports::BudgetGrant>
BackgroundSchedulerBudget::try_acquire_budget(
    const platform::ports::BudgetGrantRequest& request) {
  const std::size_t idx = static_cast<std::size_t>(request.tier);
  if (idx >= kBackgroundTierCount || request.ops == 0) {
    return platform::ports::Result<platform::ports::BudgetGrant>::failure(
        platform::ports::PortErrc::invalid_argument,
        "invalid background tier or zero ops");
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (request.bytes > std::numeric_limits<std::size_t>::max()) {
    ++rejected_counts_[idx];
    return platform::ports::Result<platform::ports::BudgetGrant>::failure(
        platform::ports::PortErrc::overloaded,
        "requested bytes exceed address space", request.bytes);
  }
  const std::size_t req_bytes = static_cast<std::size_t>(request.bytes);
  if (!tier_permitted_locked(request.tier, req_bytes, request.ops,
                             request.foreground_p99_ns)) {
    ++rejected_counts_[idx];
    return platform::ports::Result<platform::ports::BudgetGrant>::failure(
        platform::ports::PortErrc::overloaded,
        "background scheduler tier denied under priority/headroom guard", idx);
  }
  std::optional<MemoryReservation> mem_guard;
  if (memory_budget_ != nullptr) {
    mem_guard = memory_budget_->try_reserve_guard(req_bytes);
    if (!mem_guard.has_value()) {
      ++rejected_counts_[idx];
      return platform::ports::Result<platform::ports::BudgetGrant>::failure(
          platform::ports::PortErrc::overloaded,
          "process memory budget exhausted for scheduler grant", request.bytes);
    }
  }

  const std::uint64_t id = next_lease_id_;
  leases_.emplace(id, ActiveLease{request.tier, req_bytes, request.ops});
  ++next_lease_id_;
  total_active_slots_ += request.ops;
  total_active_bytes_ += req_bytes;
  active_slots_[idx] += request.ops;
  active_bytes_[idx] += req_bytes;
  if (mem_guard.has_value()) {
    mem_guard->disarm();
  }

  return platform::ports::Result<platform::ports::BudgetGrant>::success(
      platform::ports::BudgetGrant{id, request.tier, request.bytes,
                                   request.ops});
}

platform::ports::Status BackgroundSchedulerBudget::release_budget(
    std::uint64_t lease_id) {
  std::size_t release_bytes = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = leases_.find(lease_id);
    if (it == leases_.end()) {
      return platform::ports::Status::failure(
          platform::ports::PortErrc::not_found, "bad lease_id");
    }
    const std::size_t idx = static_cast<std::size_t>(it->second.tier);
    assert(total_active_slots_ >= it->second.ops);
    assert(total_active_bytes_ >= it->second.bytes);
    assert(active_slots_[idx] >= it->second.ops);
    assert(active_bytes_[idx] >= it->second.bytes);
    total_active_slots_ -= it->second.ops;
    total_active_bytes_ -= it->second.bytes;
    active_slots_[idx] -= it->second.ops;
    active_bytes_[idx] -= it->second.bytes;
    release_bytes = it->second.bytes;
    leases_.erase(it);
  }
  if (memory_budget_ != nullptr) {
    memory_budget_->release(release_bytes);
  }
  return platform::ports::Status::success();
}

platform::ports::Result<platform::ports::RepairThrottleDecision>
BackgroundSchedulerBudget::evaluate_throttle(
    const platform::ports::RepairThrottleConfig& config,
    const platform::ports::LatencyQuantiles& foreground,
    const platform::ports::RepairResourceView& resources) {
  auto decision = platform::ports::evaluate_repair_throttle_guard(
      config, foreground, config.initial_repair_share_parts_per_million, 1);
  if (decision && resources.max_concurrent_jobs == 0) {
    auto d = decision.value();
    d.repair_allowed = false;
    d.state = platform::ports::RepairThrottleState::admission_stop;
    d.repair_share_parts_per_million = 0;
    d.admission_stops_total = 1;
    return platform::ports::Result<platform::ports::RepairThrottleDecision>::
        success(d);
  }
  return decision;
}

std::size_t BackgroundSchedulerBudget::active_slots(
    BackgroundTier tier) const noexcept {
  const std::size_t idx = static_cast<std::size_t>(tier);
  if (idx >= kBackgroundTierCount) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  return active_slots_[idx];
}

std::size_t BackgroundSchedulerBudget::total_active_slots() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return total_active_slots_;
}

std::size_t BackgroundSchedulerBudget::total_active_bytes() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return total_active_bytes_;
}

std::uint64_t BackgroundSchedulerBudget::rejected_requests(
    BackgroundTier tier) const noexcept {
  const std::size_t idx = static_cast<std::size_t>(tier);
  if (idx >= kBackgroundTierCount) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  return rejected_counts_[idx];
}

}  // namespace harnessfs::daemon::queues
