#include <harnessfs/extensions/repair/dispatcher.hpp>

#include <algorithm>
#include <limits>
#include <vector>

namespace harnessfs::extensions::repair {
namespace {

template <std::size_t Size>
bool all_zero(const std::uint8_t (&values)[Size]) noexcept {
  return std::all_of(std::begin(values), std::end(values),
                     [](std::uint8_t value) { return value == 0; });
}

std::uint64_t subtract_reserve(std::uint64_t available,
                               std::uint64_t reserve) noexcept {
  return available > reserve ? available - reserve : 0;
}

bool has_cost(const reconstruction::ResourceCost& cost) noexcept {
  return cost.bytes != 0 || cost.read_ios != 0 || cost.write_ios != 0 ||
         cost.concurrency != 0 || cost.inflight_bytes != 0;
}

bool fits(const reconstruction::ResourceCost& cost,
          const scheduler::ResourceSnapshot& resources) noexcept {
  if (!has_cost(cost)) return true;
  const auto slots = resources.available_concurrency >= resources.active_jobs
                         ? resources.available_concurrency -
                               resources.active_jobs
                         : 0;
  return cost.bytes <= resources.available_bytes &&
         cost.read_ios <= resources.available_read_ios &&
         cost.write_ios <= resources.available_write_ios &&
         cost.concurrency <= slots &&
         cost.inflight_bytes <= resources.available_inflight_bytes &&
         cost.write_bytes <= resources.urgent_reserve_available_bytes;
}

bool same_resources(const scheduler::ResourceSnapshot& left,
                    const scheduler::ResourceSnapshot& right) noexcept {
  return left.now_tick == right.now_tick &&
         left.available_bytes == right.available_bytes &&
         left.available_read_ios == right.available_read_ios &&
         left.available_write_ios == right.available_write_ios &&
         left.available_concurrency == right.available_concurrency &&
         left.active_jobs == right.active_jobs &&
         left.available_inflight_bytes == right.available_inflight_bytes &&
         left.urgent_reserve_available_bytes ==
             right.urgent_reserve_available_bytes;
}

bool preserves_fair_head(
    bool estimate_known,
    const reconstruction::ResourceCost& head_cost,
    const scheduler::ResourceSnapshot& community,
    const scheduler::ResourceSnapshot& candidate) noexcept {
  if (!estimate_known) return same_resources(community, candidate);
  return !fits(head_cost, community) || fits(head_cost, candidate);
}

hfs_repair_phase_v1 abi_phase(reconstruction::Phase phase) noexcept {
  switch (phase) {
    case reconstruction::Phase::pending: return HFS_REPAIR_PHASE_PENDING;
    case reconstruction::Phase::reconstructed:
      return HFS_REPAIR_PHASE_RECONSTRUCTED;
    case reconstruction::Phase::sealed: return HFS_REPAIR_PHASE_SEALED;
    case reconstruction::Phase::committed: return HFS_REPAIR_PHASE_COMMITTED;
    case reconstruction::Phase::stopped: return HFS_REPAIR_PHASE_STOPPED;
  }
  return HFS_REPAIR_PHASE_PENDING;
}

bool verified_phase(reconstruction::Phase phase) noexcept {
  return phase == reconstruction::Phase::reconstructed ||
         phase == reconstruction::Phase::sealed ||
         phase == reconstruction::Phase::committed;
}

void consume(scheduler::ResourceSnapshot& resources,
             const reconstruction::ResourceCost& cost) noexcept {
  resources.available_bytes -= cost.bytes;
  resources.available_read_ios -= cost.read_ios;
  resources.available_write_ios -= cost.write_ios;
  resources.available_inflight_bytes -= cost.inflight_bytes;
  resources.urgent_reserve_available_bytes -= cost.write_bytes;
  if (resources.available_concurrency > resources.active_jobs) {
    --resources.available_concurrency;
  }
}

}  // namespace

Dispatcher::Dispatcher(scheduler::Scheduler scheduler,
                       reconstruction::Executor& executor,
                       reconstruction::Journal& journal,
                       throttle::Controller throttle_controller,
                       std::uint64_t scheduler_epoch,
                       Candidate candidate) noexcept
    : scheduler_(std::move(scheduler)),
      executor_(&executor),
      journal_(&journal),
      throttle_(std::move(throttle_controller)),
      scheduler_epoch_(scheduler_epoch),
      extension_(candidate) {}

Dispatcher::~Dispatcher() = default;

scheduler::Result<std::unique_ptr<Dispatcher>> Dispatcher::create(
    scheduler::FrozenLimits limits,
    reconstruction::Executor& executor,
    reconstruction::Journal& journal,
    throttle::Controller throttle_controller,
    std::uint64_t scheduler_epoch,
    Candidate candidate) {
  if (scheduler_epoch == 0) {
    return scheduler::Result<std::unique_ptr<Dispatcher>>::failure(
        scheduler::Errc::invalid_limits);
  }
  auto community = scheduler::Scheduler::create(limits, executor, journal);
  if (!community) {
    return scheduler::Result<std::unique_ptr<Dispatcher>>::failure(
        community.error());
  }
  try {
    return scheduler::Result<std::unique_ptr<Dispatcher>>::success(
        std::unique_ptr<Dispatcher>(new Dispatcher(
            std::move(community).value(), executor, journal,
            std::move(throttle_controller), scheduler_epoch, candidate)));
  } catch (...) {
    return scheduler::Result<std::unique_ptr<Dispatcher>>::failure(
        scheduler::Errc::invalid_limits);
  }
}

RunResult Dispatcher::run(
    std::span<const reconstruction::RepairTask> tasks,
    const ResourceEnvelope& envelope,
    const metrics::LatencyQuantiles& foreground,
    const Cancellation* cancellation) {
  std::scoped_lock run_lock(run_mutex_);
  RunReport report;
  report.priority_hook = extension_.availability();
  report.resource_hook = extension_.availability();
  report.progress_hook = extension_.availability();
  report.foreground_p99_hook = extension_.availability();
  const auto is_cancelled = [&] {
    return cancellation != nullptr && cancellation->requested();
  };
  if (is_cancelled()) {
    report.cancelled = true;
    if (extension_.callable()) {
      report.priority_hook = HookDisposition::cancelled;
      report.resource_hook = HookDisposition::cancelled;
      report.progress_hook = HookDisposition::cancelled;
      report.foreground_p99_hook = HookDisposition::cancelled;
    }
    return RunResult::success(std::move(report));
  }
  if (envelope.total.active_jobs > envelope.total.available_concurrency ||
      envelope.total.active_jobs >
          scheduler_.limits().maximum_concurrent_jobs) {
    return RunResult::failure(Errc::community_scheduler_failure,
                              scheduler::Errc::invalid_resources);
  }

  std::vector<const reconstruction::RepairTask*> ordered;
  ordered.reserve(tasks.size());
  for (const auto& task : tasks) {
    if (task.operation_id == 0) {
      return RunResult::failure(Errc::invalid_task_set,
                                scheduler::Errc::invalid_task_set);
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
    return RunResult::failure(Errc::invalid_task_set,
                              scheduler::Errc::invalid_task_set);
  }

  auto loaded_budget = journal_->load_budget();
  if (!loaded_budget) {
    return RunResult::failure(Errc::journal_failure,
                              scheduler::Errc::journal_failure);
  }
  if (!ordered.empty() && loaded_budget.value() &&
      loaded_budget.value()->last_operation_id != 0) {
    const auto start = std::upper_bound(
        ordered.begin(), ordered.end(),
        loaded_budget.value()->last_operation_id,
        [](reconstruction::OperationId id, const auto* task) {
          return id < task->operation_id;
        });
    std::rotate(ordered.begin(), start, ordered.end());
  }

  std::vector<reconstruction::ResourceCost> estimates(ordered.size());
  bool head_estimate_known = ordered.empty();
  for (std::size_t index = 0; index != ordered.size(); ++index) {
    if (auto estimated = executor_->next_cost(*ordered[index]); estimated) {
      estimates[index] = estimated.value();
      if (index == 0) head_estimate_known = true;
    }
  }
  const auto head_cost = estimates.empty() ? reconstruction::ResourceCost{}
                                           : estimates.front();

  auto reserve_safe = envelope.total;
  report.publication_reserve_preserved_bytes =
      std::min(envelope.publication_reserve_bytes,
               envelope.total.available_bytes);
  reserve_safe.available_bytes = subtract_reserve(
      reserve_safe.available_bytes, envelope.publication_reserve_bytes);
  reserve_safe.available_inflight_bytes = subtract_reserve(
      reserve_safe.available_inflight_bytes,
      envelope.publication_reserve_bytes);
  reserve_safe.urgent_reserve_available_bytes = subtract_reserve(
      reserve_safe.urgent_reserve_available_bytes,
      envelope.publication_reserve_bytes);
  report.throttle_decision = throttle_.update(foreground);
  report.community_resources =
      throttle::apply(report.throttle_decision, reserve_safe);
  auto advised_resources = report.community_resources;

  auto next_sequence = [&]() -> std::optional<std::uint64_t> {
    if (request_sequence_ == std::numeric_limits<std::uint64_t>::max()) {
      return std::nullopt;
    }
    return ++request_sequence_;
  };

  if (extension_.callable()) {
    if (const auto sequence = next_sequence()) {
      hfs_repair_foreground_p99_v1 feedback{};
      feedback.struct_size = HFS_REPAIR_FOREGROUND_P99_V1_SIZE;
      feedback.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
      feedback.request_sequence = *sequence;
      feedback.scheduler_epoch = scheduler_epoch_;
      feedback.cancel_requested = is_cancelled() ? 1U : 0U;
      feedback.community_repair_share_parts_per_million =
          report.throttle_decision.repair_share_parts_per_million;
      feedback.sample_count = foreground.sample_count;
      feedback.p50_nanoseconds = foreground.p50_nanoseconds;
      feedback.p95_nanoseconds = foreground.p95_nanoseconds;
      feedback.p99_nanoseconds = foreground.p99_nanoseconds;
      feedback.backoff_guard_nanoseconds =
          report.throttle_decision.backoff_guard_nanoseconds;
      feedback.admission_threshold_nanoseconds =
          report.throttle_decision.admission_threshold_nanoseconds;
      hfs_repair_foreground_p99_response_v1 response{};
      response.struct_size = HFS_REPAIR_FOREGROUND_P99_RESPONSE_V1_SIZE;
      response.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
      response.request_sequence = *sequence;
      response.scheduler_epoch = scheduler_epoch_;
      response.requested_repair_share_parts_per_million =
          report.throttle_decision.repair_share_parts_per_million;
      report.foreground_p99_hook =
          extension_.foreground_p99(feedback, response);
      if (report.foreground_p99_hook == HookDisposition::applied) {
        if (response.request_sequence != *sequence ||
            response.scheduler_epoch != scheduler_epoch_) {
          report.foreground_p99_hook = HookDisposition::stale;
        } else if (
            response.struct_size !=
                HFS_REPAIR_FOREGROUND_P99_RESPONSE_V1_SIZE ||
            response.abi_version != HFS_REPAIR_EXTENSION_ABI_V1 ||
            response.reserved0 != 0 || !all_zero(response.reserved) ||
            response.requested_repair_share_parts_per_million >
                report.throttle_decision
                    .repair_share_parts_per_million ||
            response.requested_repair_share_parts_per_million >
                HFS_REPAIR_PARTS_PER_MILLION) {
          report.foreground_p99_hook = HookDisposition::malformed;
        } else {
          auto reduced = report.throttle_decision;
          reduced.repair_share_parts_per_million =
              response.requested_repair_share_parts_per_million;
          reduced.repair_allowed =
              response.requested_repair_share_parts_per_million != 0;
          const auto candidate = throttle::apply(reduced, reserve_safe);
          if (!preserves_fair_head(head_estimate_known, head_cost,
                                   report.community_resources, candidate)) {
            report.foreground_p99_hook = HookDisposition::malformed;
          } else {
            advised_resources = candidate;
          }
        }
      }
    } else {
      report.foreground_p99_hook = HookDisposition::stale;
    }
  }

  if (is_cancelled()) {
    report.cancelled = true;
    report.leased_resources = advised_resources;
    report.resource_hook = HookDisposition::cancelled;
    report.priority_hook = HookDisposition::cancelled;
    report.progress_hook = HookDisposition::cancelled;
    return RunResult::success(std::move(report));
  }

  if (extension_.callable()) {
    if (const auto sequence = next_sequence()) {
      const auto additional =
          advised_resources.available_concurrency >=
                  advised_resources.active_jobs
              ? advised_resources.available_concurrency -
                    advised_resources.active_jobs
              : 0;
      hfs_repair_resource_request_v1 request{};
      request.struct_size = HFS_REPAIR_RESOURCE_REQUEST_V1_SIZE;
      request.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
      request.request_sequence = *sequence;
      request.scheduler_epoch = scheduler_epoch_;
      request.cancel_requested = is_cancelled() ? 1U : 0U;
      request.maximum_additional_concurrency = additional;
      request.maximum_bytes = advised_resources.available_bytes;
      request.maximum_read_ios = advised_resources.available_read_ios;
      request.maximum_write_ios = advised_resources.available_write_ios;
      request.maximum_inflight_bytes =
          advised_resources.available_inflight_bytes;
      request.maximum_urgent_repair_bytes =
          advised_resources.urgent_reserve_available_bytes;
      hfs_repair_resource_lease_v1 lease{};
      lease.struct_size = HFS_REPAIR_RESOURCE_LEASE_V1_SIZE;
      lease.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
      lease.request_sequence = *sequence;
      lease.scheduler_epoch = scheduler_epoch_;
      lease.additional_concurrency = additional;
      lease.bytes = request.maximum_bytes;
      lease.read_ios = request.maximum_read_ios;
      lease.write_ios = request.maximum_write_ios;
      lease.inflight_bytes = request.maximum_inflight_bytes;
      lease.urgent_repair_bytes = request.maximum_urgent_repair_bytes;
      report.resource_hook = extension_.acquire_resources(request, lease);
      if (report.resource_hook == HookDisposition::applied) {
        if (lease.request_sequence != *sequence ||
            lease.scheduler_epoch != scheduler_epoch_) {
          report.resource_hook = HookDisposition::stale;
        } else if (lease.struct_size != HFS_REPAIR_RESOURCE_LEASE_V1_SIZE ||
                   lease.abi_version != HFS_REPAIR_EXTENSION_ABI_V1 ||
                   lease.reserved0 != 0 || !all_zero(lease.reserved) ||
                   lease.additional_concurrency > additional ||
                   lease.bytes > request.maximum_bytes ||
                   lease.read_ios > request.maximum_read_ios ||
                   lease.write_ios > request.maximum_write_ios ||
                   lease.inflight_bytes > request.maximum_inflight_bytes ||
                   lease.urgent_repair_bytes >
                       request.maximum_urgent_repair_bytes) {
          report.resource_hook = HookDisposition::malformed;
        } else {
          auto candidate = advised_resources;
          candidate.available_concurrency =
              candidate.active_jobs + lease.additional_concurrency;
          candidate.available_bytes = lease.bytes;
          candidate.available_read_ios = lease.read_ios;
          candidate.available_write_ios = lease.write_ios;
          candidate.available_inflight_bytes = lease.inflight_bytes;
          candidate.urgent_reserve_available_bytes =
              lease.urgent_repair_bytes;
          if (!preserves_fair_head(head_estimate_known, head_cost,
                                   advised_resources, candidate)) {
            report.resource_hook = HookDisposition::malformed;
          } else {
            advised_resources = candidate;
          }
        }
      }
    } else {
      report.resource_hook = HookDisposition::stale;
    }
  }
  report.leased_resources = advised_resources;

  if (is_cancelled()) {
    report.cancelled = true;
    report.priority_hook = HookDisposition::cancelled;
    report.progress_hook = HookDisposition::cancelled;
    return RunResult::success(std::move(report));
  }

  if (extension_.callable() && !ordered.empty()) {
    if (ordered.size() > kMaximumPriorityCandidates) {
      report.priority_hook = HookDisposition::malformed;
    } else if (const auto sequence = next_sequence()) {
      std::vector<hfs_repair_priority_candidate_v1> candidates(
          ordered.size());
      for (std::size_t index = 0; index != ordered.size(); ++index) {
        auto& candidate = candidates[index];
        const auto& cost = estimates[index];
        candidate.operation_id = ordered[index]->operation_id;
        candidate.estimated_bytes = cost.bytes;
        candidate.estimated_read_bytes = cost.read_bytes;
        candidate.estimated_write_bytes = cost.write_bytes;
        candidate.estimated_inflight_bytes = cost.inflight_bytes;
        candidate.estimated_read_ios = cost.read_ios;
        candidate.estimated_write_ios = cost.write_ios;
        candidate.estimated_concurrency = cost.concurrency;
        candidate.community_rank = static_cast<std::uint32_t>(index);
      }
      hfs_repair_priority_request_v1 request{};
      request.struct_size = HFS_REPAIR_PRIORITY_REQUEST_V1_SIZE;
      request.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
      request.request_sequence = *sequence;
      request.scheduler_epoch = scheduler_epoch_;
      request.cancel_requested = is_cancelled() ? 1U : 0U;
      request.candidate_count = static_cast<std::uint32_t>(candidates.size());
      request.candidates = candidates.data();
      hfs_repair_priority_response_v1 response{};
      response.struct_size = HFS_REPAIR_PRIORITY_RESPONSE_V1_SIZE;
      response.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
      response.request_sequence = *sequence;
      response.scheduler_epoch = scheduler_epoch_;
      response.preferred_operation_id = ordered.front()->operation_id;
      report.priority_hook = extension_.prioritize(request, response);
      if (report.priority_hook == HookDisposition::applied) {
        if (response.request_sequence != *sequence ||
            response.scheduler_epoch != scheduler_epoch_) {
          report.priority_hook = HookDisposition::stale;
        } else if (response.struct_size !=
                       HFS_REPAIR_PRIORITY_RESPONSE_V1_SIZE ||
                   response.abi_version != HFS_REPAIR_EXTENSION_ABI_V1 ||
                   !all_zero(response.reserved)) {
          report.priority_hook = HookDisposition::malformed;
        } else {
          const auto preferred = std::find_if(
              ordered.begin(), ordered.end(), [&](const auto* task) {
                return task->operation_id == response.preferred_operation_id;
              });
          if (preferred == ordered.end()) {
            report.priority_hook = HookDisposition::malformed;
          } else if (preferred != ordered.begin()) {
            // The fair Community head is mandatory. The extension may choose
            // which remaining repair gets the next opportunity.
            std::rotate(ordered.begin() + 1, preferred, preferred + 1);
          }
        }
      }
    } else {
      report.priority_hook = HookDisposition::stale;
    }
  }

  if (is_cancelled()) {
    report.cancelled = true;
    report.progress_hook = HookDisposition::cancelled;
    return RunResult::success(std::move(report));
  }

  auto live_resources = advised_resources;
  const auto merge = [&](scheduler::RunReport&& partial) {
    report.community.window_id = partial.window_id;
    report.community.durable_budget = partial.durable_budget;
    report.community.advanced_jobs += partial.advanced_jobs;
    report.community.waiting_jobs += partial.waiting_jobs;
    for (auto& dispatch : partial.dispatches) {
      report.community.dispatches.push_back(std::move(dispatch));
    }
  };

  if (ordered.empty()) {
    auto empty = scheduler_.run({}, live_resources);
    if (!empty) {
      return RunResult::failure(Errc::community_scheduler_failure,
                                empty.error());
    }
    merge(std::move(empty).value());
  }

  for (const auto* task : ordered) {
    if (is_cancelled()) {
      report.cancelled = true;
      break;
    }
    auto partial = scheduler_.run(
        std::span<const reconstruction::RepairTask>(task, 1),
        live_resources);
    if (!partial) {
      return RunResult::failure(Errc::community_scheduler_failure,
                                partial.error());
    }
    auto completed = std::move(partial).value();
    if (!completed.dispatches.empty()) {
      const auto& dispatch = completed.dispatches.front();
      if (has_cost(dispatch.cost) &&
          dispatch.wait_reason == scheduler::WaitReason::none) {
        consume(live_resources, dispatch.cost);
      }
      if (extension_.callable()) {
        if (const auto sequence = next_sequence()) {
          hfs_repair_progress_event_v1 event{};
          event.struct_size = HFS_REPAIR_PROGRESS_EVENT_V1_SIZE;
          event.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
          event.request_sequence = *sequence;
          event.scheduler_epoch = scheduler_epoch_;
          event.operation_id = dispatch.operation_id;
          event.durable_budget_sequence =
              completed.durable_budget.sequence;
          event.cancel_requested = is_cancelled() ? 1U : 0U;
          event.outcome = dispatch.result
                              ? HFS_REPAIR_PROGRESS_ADVANCED
                              : (dispatch.executor_error !=
                                         reconstruction::Errc::none
                                     ? HFS_REPAIR_PROGRESS_EXECUTOR_FAILED
                                     : HFS_REPAIR_PROGRESS_WAITING);
          event.phase = dispatch.result ? abi_phase(dispatch.result->phase)
                                        : HFS_REPAIR_PHASE_PENDING;
          event.verification_complete =
              dispatch.result && verified_phase(dispatch.result->phase) ? 1U
                                                                         : 0U;
          event.charged_bytes = dispatch.cost.bytes;
          event.charged_read_bytes = dispatch.cost.read_bytes;
          event.charged_write_bytes = dispatch.cost.write_bytes;
          const auto observed = extension_.observe_progress(event);
          ++report.progress_notifications;
          if (report.progress_hook == HookDisposition::ready ||
              report.progress_hook == HookDisposition::applied) {
            report.progress_hook = observed;
          }
        } else {
          report.progress_hook = HookDisposition::stale;
        }
      }
    }
    merge(std::move(completed));
  }
  return RunResult::success(std::move(report));
}

}  // namespace harnessfs::extensions::repair
