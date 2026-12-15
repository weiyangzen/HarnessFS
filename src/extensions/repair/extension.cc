#include <harnessfs/extensions/repair/dispatcher.hpp>

#include <algorithm>
#include <array>
#include <mutex>
#include <new>
#include <type_traits>
#include <utility>

namespace harnessfs::extensions::repair {
namespace {

static_assert(std::is_standard_layout_v<hfs_repair_extension_v1> &&
              std::is_standard_layout_v<hfs_repair_priority_request_v1> &&
              std::is_standard_layout_v<hfs_repair_resource_lease_v1>);

template <std::size_t Size>
bool all_zero(const std::uint8_t (&values)[Size]) noexcept {
  return std::all_of(std::begin(values), std::end(values), [](std::uint8_t v) { return v == 0; });
}
std::int32_t invoke_retain(hfs_repair_context_retain_v1_fn fn, void* ctx) noexcept { return fn(ctx); }
void invoke_release(hfs_repair_context_release_v1_fn fn, void* ctx) noexcept { fn(ctx); }
template <class Fn, class... Args>
std::int32_t invoke_hook(Fn fn, void* ctx, Args*... args) noexcept { return fn(ctx, args...); }

}  // namespace

class Extension::Impl final {
 public:
  explicit Impl(Candidate candidate) noexcept {
    const auto* s = candidate.descriptor;
    if (s == nullptr) { disposition_ = HookDisposition::absent; return; }
    if (candidate.trust != Trust::trusted) { disposition_ = HookDisposition::untrusted; return; }
    if (s->struct_size != HFS_REPAIR_EXTENSION_V1_SIZE || s->abi_version != HFS_REPAIR_EXTENSION_ABI_V1 ||
        s->flags != 0 || s->reserved0 != 0 || !all_zero(s->reserved) ||
        s->prioritize == nullptr || s->acquire_resources == nullptr ||
        s->observe_progress == nullptr || s->foreground_p99 == nullptr ||
        ((s->retain == nullptr) != (s->release == nullptr)) ||
        (s->context != nullptr && s->retain == nullptr)) {
      disposition_ = HookDisposition::incompatible;
      return;
    }
    descriptor_ = *s;
    if (descriptor_.retain != nullptr) {
      if (invoke_retain(descriptor_.retain, descriptor_.context) != 0) {
        disposition_ = HookDisposition::retain_failed; return;
      }
      retained_ = true;
    }
    disposition_ = HookDisposition::ready;
  }
  ~Impl() {
    if (retained_) {
      std::scoped_lock lock(callback_mutex_);
      invoke_release(descriptor_.release, descriptor_.context);
    }
  }
  [[nodiscard]] HookDisposition availability() const noexcept { return disposition_; }
  template <class Fn, class... Args>
  [[nodiscard]] HookDisposition invoke(Fn fn, Args*... args) noexcept {
    if (disposition_ != HookDisposition::ready) return disposition_;
    std::scoped_lock lock(callback_mutex_);
    return invoke_hook(fn, descriptor_.context, args...) == 0 ? HookDisposition::applied : HookDisposition::failed;
  }

  hfs_repair_extension_v1 descriptor_{};
  HookDisposition disposition_{HookDisposition::absent};
  bool retained_{};
  std::mutex callback_mutex_;
};

Extension::Extension(Candidate c) noexcept {
  try { impl_ = std::make_unique<Impl>(c); } catch (const std::bad_alloc&) { impl_.reset(); }
}
Extension::~Extension() = default;
Extension::Extension(Extension&&) noexcept = default;
Extension& Extension::operator=(Extension&&) noexcept = default;
HookDisposition Extension::availability() const noexcept {
  return impl_ == nullptr ? HookDisposition::retain_failed : impl_->availability();
}
bool Extension::callable() const noexcept { return availability() == HookDisposition::ready; }
HookDisposition Extension::prioritize(const hfs_repair_priority_request_v1& r,
                                      hfs_repair_priority_response_v1& out) noexcept {
  return impl_ == nullptr ? HookDisposition::retain_failed : impl_->invoke(impl_->descriptor_.prioritize, &r, &out);
}
HookDisposition Extension::acquire_resources(const hfs_repair_resource_request_v1& r,
                                             hfs_repair_resource_lease_v1& out) noexcept {
  return impl_ == nullptr ? HookDisposition::retain_failed : impl_->invoke(impl_->descriptor_.acquire_resources, &r, &out);
}
HookDisposition Extension::observe_progress(const hfs_repair_progress_event_v1& ev) noexcept {
  return impl_ == nullptr ? HookDisposition::retain_failed : impl_->invoke(impl_->descriptor_.observe_progress, &ev);
}
HookDisposition Extension::foreground_p99(const hfs_repair_foreground_p99_v1& fb,
                                          hfs_repair_foreground_p99_response_v1& out) noexcept {
  return impl_ == nullptr ? HookDisposition::retain_failed : impl_->invoke(impl_->descriptor_.foreground_p99, &fb, &out);
}

platform::ports::Result<std::unique_ptr<Dispatcher>> Dispatcher::create(
    platform::ports::SchedulerBudgetPort& budget_port,
    platform::ports::RepairThrottleConfig cfg, std::uint64_t epoch, Candidate candidate) {
  auto valid = platform::ports::validate_repair_throttle_config(cfg);
  if (!valid.ok()) return platform::ports::Result<std::unique_ptr<Dispatcher>>::failure(valid.error().code, valid.error().message);
  if (epoch == 0) return platform::ports::Result<std::unique_ptr<Dispatcher>>::failure(platform::ports::PortErrc::invalid_argument, "zero epoch");
  return platform::ports::Result<std::unique_ptr<Dispatcher>>::success(
      std::unique_ptr<Dispatcher>(new Dispatcher(budget_port, cfg, epoch, candidate)));
}

Dispatcher::Dispatcher(platform::ports::SchedulerBudgetPort& bp,
                       platform::ports::RepairThrottleConfig cfg, std::uint64_t epoch, Candidate c) noexcept
    : budget_port_(&bp), throttle_config_(cfg), scheduler_epoch_(epoch), extension_(c) {}
Dispatcher::~Dispatcher() = default;

RunResult Dispatcher::run(std::span<const PriorityCandidate> candidates, const ResourceEnvelope& resources,
                          const platform::ports::LatencyQuantiles& foreground, const Cancellation* cancellation) {
  std::scoped_lock lock(run_mutex_);
  if (candidates.empty() || candidates.size() > kMaximumPriorityCandidates) {
    return RunResult::failure(Errc::invalid_task_set, platform::ports::PortErrc::invalid_argument);
  }
  const std::uint64_t seq = ++request_sequence_;
  RunReport report;
  report.publication_reserve_preserved_bytes =
      std::min(resources.total.available_memory_bytes, resources.publication_reserve_bytes);
  report.community_resources = resources.total;
  report.community_resources.available_memory_bytes -= report.publication_reserve_preserved_bytes;

  auto tr = budget_port_->evaluate_throttle(throttle_config_, foreground, report.community_resources);
  if (!tr.has_value()) return RunResult::failure(Errc::budget_port_failure, tr.error().code);
  report.throttle_decision = tr.value();
  auto cancelled_now = [&]() noexcept { return cancellation != nullptr && cancellation->requested(); };

  if (extension_.callable()) {
    hfs_repair_foreground_p99_v1 fb{HFS_REPAIR_FOREGROUND_P99_V1_SIZE, HFS_REPAIR_EXTENSION_ABI_V1, seq,
                                    scheduler_epoch_, cancelled_now() ? 1U : 0U,
                                    report.throttle_decision.repair_share_parts_per_million, foreground.sample_count,
                                    foreground.p50_nanoseconds, foreground.p95_nanoseconds, foreground.p99_nanoseconds,
                                    report.throttle_decision.backoff_guard_nanoseconds,
                                    report.throttle_decision.admission_threshold_nanoseconds, {}};
    hfs_repair_foreground_p99_response_v1 resp{HFS_REPAIR_FOREGROUND_P99_RESPONSE_V1_SIZE, HFS_REPAIR_EXTENSION_ABI_V1,
                                               seq, scheduler_epoch_, fb.community_repair_share_parts_per_million, 0, {}};
    auto d = extension_.foreground_p99(fb, resp);
    if (d == HookDisposition::applied) {
      if (resp.struct_size != HFS_REPAIR_FOREGROUND_P99_RESPONSE_V1_SIZE ||
          resp.abi_version != HFS_REPAIR_EXTENSION_ABI_V1 || resp.reserved0 != 0 || !all_zero(resp.reserved) ||
          resp.requested_repair_share_parts_per_million > fb.community_repair_share_parts_per_million) d = HookDisposition::malformed;
      else if (resp.request_sequence != seq || resp.scheduler_epoch != scheduler_epoch_) d = HookDisposition::stale;
    }
    report.foreground_p99_hook = d;
  }
  if (cancelled_now()) { report.cancelled = true; return RunResult::success(std::move(report)); }
  if (!report.throttle_decision.repair_allowed) return RunResult::success(std::move(report));

  report.dispatch_order.reserve(candidates.size());
  for (const auto& c : candidates) report.dispatch_order.push_back(c.operation_id);

  if (extension_.callable()) {
    std::vector<hfs_repair_priority_candidate_v1> abi_cands;
    abi_cands.reserve(candidates.size());
    for (std::size_t i = 0; i != candidates.size(); ++i) {
      const auto& c = candidates[i];
      abi_cands.push_back({c.operation_id, c.estimated_bytes, c.estimated_read_bytes, c.estimated_write_bytes,
                           c.estimated_inflight_bytes, c.estimated_read_ios, c.estimated_write_ios,
                           c.estimated_concurrency, static_cast<std::uint32_t>(i), {}});
    }
    hfs_repair_priority_request_v1 preq{HFS_REPAIR_PRIORITY_REQUEST_V1_SIZE, HFS_REPAIR_EXTENSION_ABI_V1, seq,
                                        scheduler_epoch_, cancelled_now() ? 1U : 0U,
                                        static_cast<std::uint32_t>(abi_cands.size()), abi_cands.data(), {}};
    hfs_repair_priority_response_v1 presp{HFS_REPAIR_PRIORITY_RESPONSE_V1_SIZE, HFS_REPAIR_EXTENSION_ABI_V1,
                                          seq, scheduler_epoch_, candidates.front().operation_id, {}};
    auto pd = extension_.prioritize(preq, presp);
    if (pd == HookDisposition::applied) {
      if (presp.struct_size != HFS_REPAIR_PRIORITY_RESPONSE_V1_SIZE ||
          presp.abi_version != HFS_REPAIR_EXTENSION_ABI_V1 || !all_zero(presp.reserved)) pd = HookDisposition::malformed;
      else if (presp.request_sequence != seq || presp.scheduler_epoch != scheduler_epoch_) pd = HookDisposition::stale;
      else if (auto it = std::find(report.dispatch_order.begin(), report.dispatch_order.end(), presp.preferred_operation_id);
               it == report.dispatch_order.end()) pd = HookDisposition::malformed;
      else if (it != report.dispatch_order.begin()) std::rotate(report.dispatch_order.begin(), it, it + 1);
    }
    report.priority_hook = pd;
  }
  if (cancelled_now()) { report.cancelled = true; report.dispatch_order.clear(); return RunResult::success(std::move(report)); }

  report.leased_resources = report.community_resources;
  if (extension_.callable()) {
    hfs_repair_resource_request_v1 rreq{HFS_REPAIR_RESOURCE_REQUEST_V1_SIZE, HFS_REPAIR_EXTENSION_ABI_V1, seq,
                                        scheduler_epoch_, cancelled_now() ? 1U : 0U,
                                        report.community_resources.max_concurrent_jobs,
                                        report.community_resources.max_bytes_per_sec, 0, 0,
                                        report.community_resources.available_memory_bytes, 0, {}};
    hfs_repair_resource_lease_v1 lease{HFS_REPAIR_RESOURCE_LEASE_V1_SIZE, HFS_REPAIR_EXTENSION_ABI_V1, seq,
                                       scheduler_epoch_, rreq.maximum_additional_concurrency, 0,
                                       rreq.maximum_bytes, 0, 0, rreq.maximum_inflight_bytes, 0, {}};
    auto rd = extension_.acquire_resources(rreq, lease);
    if (rd == HookDisposition::applied) {
      if (lease.struct_size != HFS_REPAIR_RESOURCE_LEASE_V1_SIZE ||
          lease.abi_version != HFS_REPAIR_EXTENSION_ABI_V1 || lease.reserved0 != 0 || !all_zero(lease.reserved) ||
          lease.additional_concurrency == 0 || lease.bytes == 0 ||
          lease.additional_concurrency > rreq.maximum_additional_concurrency ||
          lease.bytes > rreq.maximum_bytes || lease.inflight_bytes > rreq.maximum_inflight_bytes) {
        rd = HookDisposition::malformed;
      } else if (lease.request_sequence != seq || lease.scheduler_epoch != scheduler_epoch_) {
        rd = HookDisposition::stale;
      } else {
        report.leased_resources = {lease.bytes, lease.additional_concurrency, lease.inflight_bytes};
      }
    }
    report.resource_hook = rd;
  }
  if (extension_.callable() && !report.dispatch_order.empty()) {
    hfs_repair_progress_event_v1 ev{HFS_REPAIR_PROGRESS_EVENT_V1_SIZE, HFS_REPAIR_EXTENSION_ABI_V1, seq,
                                    scheduler_epoch_, report.dispatch_order.front(), 0, 0,
                                    HFS_REPAIR_PROGRESS_ADVANCED, HFS_REPAIR_PHASE_COMMITTED, 1, 0, 0, 0, {}};
    report.progress_hook = extension_.observe_progress(ev);
    ++report.progress_notifications;
  }
  return RunResult::success(std::move(report));
}

}  // namespace harnessfs::extensions::repair
