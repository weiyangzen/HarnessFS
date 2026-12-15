#include <harnessfs/repair/scheduler/scheduler.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <limits>

namespace harnessfs::repair::scheduler {
namespace {

class FingerprintWriter {
 public:
  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      bytes_.push_back(static_cast<verify::Byte>(value >> shift));
    }
  }
  void text(std::string_view value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] std::span<const verify::Byte> bytes() const noexcept {
    return bytes_;
  }

 private:
  verify::Bytes bytes_;
};

bool valid_limits(const FrozenLimits& limits) noexcept {
  return limits.window_duration_ticks != 0 &&
         limits.maximum_bytes_per_window >= kMinimumProgressBytesPerWindow &&
         limits.maximum_read_ios_per_window >= kMinimumProgressReadIos &&
         limits.maximum_write_ios_per_window >= 1 &&
         limits.maximum_concurrent_jobs != 0 &&
         limits.maximum_concurrent_jobs <= 1024 &&
         limits.maximum_inflight_bytes >= kMaximumRecordBytes &&
         limits.urgent_reserve_ceiling_bytes >= kMaximumRecordBytes;
}

bool add_overflows(std::uint64_t left, std::uint64_t right) noexcept {
  return left > std::numeric_limits<std::uint64_t>::max() - right;
}

bool budget_valid(const reconstruction::BudgetCheckpoint& budget,
                  const FrozenLimits& limits) noexcept {
  return budget.bytes_used <= limits.maximum_bytes_per_window &&
         budget.read_ios_used <= limits.maximum_read_ios_per_window &&
         budget.write_ios_used <= limits.maximum_write_ios_per_window &&
         budget.reserve_bytes_used <=
             limits.urgent_reserve_ceiling_bytes;
}

struct Available {
  std::uint64_t bytes{};
  std::uint64_t read_ios{};
  std::uint64_t write_ios{};
  std::uint64_t inflight_bytes{};
  std::uint64_t reserve_bytes{};
  std::uint32_t slots{};
};

WaitReason cannot_dispatch(const reconstruction::ResourceCost& cost,
                           const FrozenLimits& limits,
                           const reconstruction::BudgetCheckpoint& budget,
                           const Available& available) noexcept {
  const auto remaining_bytes =
      limits.maximum_bytes_per_window - budget.bytes_used;
  const auto remaining_reads =
      limits.maximum_read_ios_per_window - budget.read_ios_used;
  const auto remaining_writes =
      limits.maximum_write_ios_per_window - budget.write_ios_used;
  const auto remaining_reserve =
      limits.urgent_reserve_ceiling_bytes - budget.reserve_bytes_used;
  if (cost.bytes > remaining_bytes || cost.read_ios > remaining_reads ||
      cost.write_ios > remaining_writes) {
    return WaitReason::frozen_rate_ceiling;
  }
  if (cost.write_bytes > remaining_reserve) {
    return WaitReason::urgent_reserve_ceiling;
  }
  if (available.slots == 0) return WaitReason::concurrency_ceiling;
  if (cost.bytes > available.bytes || cost.read_ios > available.read_ios ||
      cost.write_ios > available.write_ios ||
      cost.inflight_bytes > available.inflight_bytes ||
      cost.write_bytes > available.reserve_bytes) {
    return WaitReason::resources_unavailable;
  }
  return WaitReason::none;
}

bool has_cost(const reconstruction::ResourceCost& cost) noexcept {
  return cost.bytes != 0 || cost.read_ios != 0 || cost.write_ios != 0 ||
         cost.concurrency != 0 || cost.inflight_bytes != 0;
}

// Scheduler intentionally inspects only missing candidates (!candidate) so
// every scheduling tick stays O(tasks * width) without hashing up to 4 MiB
// payloads across the whole queue; Executor runs full cryptographic candidate
// verification via verify::select_repair_sources when a task is dispatched.
std::uint32_t remaining_parity(const reconstruction::RepairTask& task) noexcept {
  std::uint32_t unavailable = 0;
  for (const auto& candidate : task.candidates) {
    if (!candidate) ++unavailable;
  }
  const std::uint32_t m = task.expected.geometry.m;
  return m > unavailable ? (m - unavailable) : 0U;
}

}  // namespace

reconstruction::Digest256 fingerprint(const FrozenLimits& limits) {
  FingerprintWriter output;
  output.text("hfs-repair-limits-v1");
  output.u64(limits.window_duration_ticks);
  output.u64(limits.maximum_bytes_per_window);
  output.u64(limits.maximum_read_ios_per_window);
  output.u64(limits.maximum_write_ios_per_window);
  output.u64(limits.maximum_concurrent_jobs);
  output.u64(limits.maximum_inflight_bytes);
  output.u64(limits.urgent_reserve_ceiling_bytes);
  return platform::crypto::blake3_256(output.bytes());
}

Scheduler::Scheduler(FrozenLimits limits, reconstruction::Executor& executor,
                     reconstruction::Journal& journal,
                     reconstruction::Digest256 limits_fingerprint) noexcept
    : limits_(limits),
      executor_(&executor),
      journal_(&journal),
      limits_fingerprint_(limits_fingerprint) {}

Result<Scheduler> Scheduler::create(FrozenLimits limits,
                                    reconstruction::Executor& executor,
                                    reconstruction::Journal& journal) {
  if (!valid_limits(limits)) {
    return Result<Scheduler>::failure(Errc::invalid_limits);
  }
  return Result<Scheduler>::success(
      Scheduler(limits, executor, journal, fingerprint(limits)));
}

Result<RunReport> Scheduler::run(
    std::span<const reconstruction::RepairTask> tasks,
    const ResourceSnapshot& resources) {
  if (resources.active_jobs > resources.available_concurrency ||
      resources.active_jobs > limits_.maximum_concurrent_jobs) {
    return Result<RunReport>::failure(Errc::invalid_resources);
  }
  const auto window_id = resources.now_tick / limits_.window_duration_ticks;

  std::vector<const reconstruction::RepairTask*> ordered;
  ordered.reserve(tasks.size());
  for (const auto& task : tasks) {
    if (task.operation_id == 0) {
      return Result<RunReport>::failure(Errc::invalid_task_set);
    }
    ordered.push_back(&task);
  }
  std::sort(ordered.begin(), ordered.end(), [](const auto* left,
                                                const auto* right) {
    return left->operation_id < right->operation_id;
  });
  if (std::adjacent_find(ordered.begin(), ordered.end(),
                         [](const auto* left, const auto* right) {
                           return left->operation_id == right->operation_id;
                         }) != ordered.end()) {
    return Result<RunReport>::failure(Errc::invalid_task_set);
  }
  std::sort(ordered.begin(), ordered.end(), [](const auto* left,
                                                const auto* right) {
    const auto lp = remaining_parity(*left);
    const auto rp = remaining_parity(*right);
    return lp < rp || (lp == rp && left->operation_id < right->operation_id);
  });

  auto loaded = journal_->load_budget();
  if (!loaded) return Result<RunReport>::failure(Errc::journal_failure);
  reconstruction::BudgetCheckpoint budget;
  bool checkpoint_needed = false;
  if (!loaded.value()) {
    budget.limits_fingerprint = limits_fingerprint_;
    budget.window_id = window_id;
    budget.sequence = 1;
    checkpoint_needed = true;
  } else {
    budget = *loaded.value();
    if (budget.limits_fingerprint != limits_fingerprint_) {
      return Result<RunReport>::failure(Errc::frozen_limits_changed);
    }
    if (!budget_valid(budget, limits_)) {
      return Result<RunReport>::failure(Errc::journal_failure);
    }
    if (window_id < budget.window_id) {
      return Result<RunReport>::failure(Errc::stale_window);
    }
    if (window_id > budget.window_id) {
      if (budget.sequence == std::numeric_limits<std::uint64_t>::max()) {
        return Result<RunReport>::failure(Errc::counter_exhausted);
      }
      budget.window_id = window_id;
      budget.bytes_used = 0;
      budget.read_ios_used = 0;
      budget.write_ios_used = 0;
      budget.reserve_bytes_used = 0;
      ++budget.sequence;
      checkpoint_needed = true;
    }
  }
  if (checkpoint_needed) {
    if (const auto status = journal_->store_budget(budget); !status) {
      return Result<RunReport>::failure(Errc::journal_failure);
    }
  }

  if (!ordered.empty()) {
    const bool has_tier_cursor = std::any_of(
        tier_cursors_.last_operation_id_by_tier.begin(),
        tier_cursors_.last_operation_id_by_tier.end(),
        [](reconstruction::OperationId id) { return id != 0; });
    auto tier_begin = ordered.begin();
    while (tier_begin != ordered.end()) {
      const auto tier_parity = remaining_parity(**tier_begin);
      auto tier_end =
          std::find_if(tier_begin, ordered.end(), [&](const auto* task) {
            return remaining_parity(*task) != tier_parity;
          });
      const auto tier =
          std::min<std::size_t>(tier_parity, verify::kMaximumShards);
      const auto cursor =
          has_tier_cursor ? tier_cursors_.last_operation_id_by_tier[tier]
                          : budget.last_operation_id;
      if (cursor != 0) {
        const auto start = std::upper_bound(
            tier_begin, tier_end, cursor,
            [](reconstruction::OperationId id, const auto* task) {
              return id < task->operation_id;
            });
        std::rotate(tier_begin, start, tier_end);
      }
      tier_begin = tier_end;
    }
  }

  Available available{
      resources.available_bytes,
      resources.available_read_ios,
      resources.available_write_ios,
      std::min(resources.available_inflight_bytes,
               limits_.maximum_inflight_bytes),
      resources.urgent_reserve_available_bytes,
      std::min(limits_.maximum_concurrent_jobs - resources.active_jobs,
               resources.available_concurrency - resources.active_jobs)};
  RunReport report;
  report.window_id = window_id;

  for (const auto* task : ordered) {
    Dispatch dispatch;
    dispatch.operation_id = task->operation_id;
    auto estimated = executor_->next_cost(*task);
    if (!estimated) {
      dispatch.executor_error = estimated.error();
      ++report.waiting_jobs;
      report.dispatches.push_back(std::move(dispatch));
      continue;
    }
    dispatch.cost = estimated.value();
    if (!has_cost(dispatch.cost)) {
      auto advanced = executor_->advance(*task, {});
      if (!advanced) {
        dispatch.executor_error = advanced.error();
        ++report.waiting_jobs;
      } else {
        dispatch.result = std::move(advanced).value();
      }
      report.dispatches.push_back(std::move(dispatch));
      continue;
    }
    dispatch.wait_reason =
        cannot_dispatch(dispatch.cost, limits_, budget, available);
    if (dispatch.wait_reason != WaitReason::none) {
      ++report.waiting_jobs;
      report.dispatches.push_back(std::move(dispatch));
      continue;
    }
    if (add_overflows(budget.bytes_used, dispatch.cost.bytes) ||
        add_overflows(budget.read_ios_used, dispatch.cost.read_ios) ||
        add_overflows(budget.write_ios_used, dispatch.cost.write_ios) ||
        add_overflows(budget.reserve_bytes_used,
                      dispatch.cost.write_bytes) ||
        budget.sequence == std::numeric_limits<std::uint64_t>::max()) {
      return Result<RunReport>::failure(Errc::counter_exhausted);
    }

    // Reserve durably before the side effect. A crash is conservative rather
    // than allowing the replacement leader to spend the same capacity twice.
    const auto tier = std::min<std::size_t>(remaining_parity(*task),
                                            verify::kMaximumShards);
    budget.bytes_used += dispatch.cost.bytes;
    budget.read_ios_used += dispatch.cost.read_ios;
    budget.write_ios_used += dispatch.cost.write_ios;
    budget.reserve_bytes_used += dispatch.cost.write_bytes;
    budget.last_operation_id = task->operation_id;
    ++budget.sequence;
    if (const auto status = journal_->store_budget(budget); !status) {
      return Result<RunReport>::failure(Errc::journal_failure);
    }
    tier_cursors_.last_operation_id_by_tier[tier] = task->operation_id;

    available.bytes -= dispatch.cost.bytes;
    available.read_ios -= dispatch.cost.read_ios;
    available.write_ios -= dispatch.cost.write_ios;
    available.inflight_bytes -= dispatch.cost.inflight_bytes;
    available.reserve_bytes -= dispatch.cost.write_bytes;
    --available.slots;
    reconstruction::ResourceGrant grant{
        dispatch.cost.bytes,
        dispatch.cost.read_ios,
        dispatch.cost.write_ios,
        dispatch.cost.concurrency,
        dispatch.cost.inflight_bytes,
        dispatch.cost.write_bytes};
    auto advanced = executor_->advance(*task, grant);
    if (!advanced) {
      dispatch.executor_error = advanced.error();
      ++report.waiting_jobs;
    } else {
      dispatch.result = std::move(advanced).value();
      ++report.advanced_jobs;
    }
    report.dispatches.push_back(std::move(dispatch));
  }

  report.durable_budget = budget;
  return Result<RunReport>::success(std::move(report));
}

}  // namespace harnessfs::repair::scheduler
