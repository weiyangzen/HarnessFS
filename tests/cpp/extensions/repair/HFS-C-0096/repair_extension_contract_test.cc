#include <harnessfs/extensions/repair/dispatcher.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <iostream>
#include <limits>
#include <string_view>
#include <thread>
#include <vector>

namespace extension = harnessfs::extensions::repair;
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

enum class Mode {
  normal,
  malformed,
  stale,
  failed,
  zero_lease,
  cancel_in_priority,
};

struct Context {
  Mode mode{Mode::normal};
  extension::Cancellation* cancellation{};
  std::atomic<unsigned> retains{};
  std::atomic<unsigned> releases{};
  std::atomic<unsigned> callbacks{};
  std::atomic<unsigned> active{};
  std::atomic<unsigned> maximum_active{};
  std::atomic<unsigned> progress_events{};
  std::atomic<std::uint32_t> last_verification{};
  std::atomic<hfs_repair_phase_v1> last_phase{};
};

class ActiveCall final {
 public:
  explicit ActiveCall(Context& context) : context_(context) {
    const auto active = ++context_.active;
    auto maximum = context_.maximum_active.load();
    while (maximum < active &&
           !context_.maximum_active.compare_exchange_weak(maximum, active)) {
    }
    ++context_.callbacks;
    std::this_thread::yield();
  }
  ~ActiveCall() { --context_.active; }

 private:
  Context& context_;
};

int32_t retain(void* opaque) {
  ++static_cast<Context*>(opaque)->retains;
  return 0;
}

void release(void* opaque) { ++static_cast<Context*>(opaque)->releases; }

int32_t prioritize(void* opaque,
                   const hfs_repair_priority_request_v1* request,
                   hfs_repair_priority_response_v1* response) {
  auto& context = *static_cast<Context*>(opaque);
  ActiveCall active(context);
  if (context.mode == Mode::failed) return -1;
  if (context.mode == Mode::cancel_in_priority) {
    context.cancellation->request();
    return 0;
  }
  if (context.mode == Mode::malformed) {
    response->preferred_operation_id = std::numeric_limits<std::uint64_t>::max();
  } else if (request->candidate_count != 0) {
    response->preferred_operation_id =
        request->candidates[request->candidate_count - 1].operation_id;
  }
  if (context.mode == Mode::stale) --response->request_sequence;
  return 0;
}

int32_t resources(void* opaque,
                  const hfs_repair_resource_request_v1* request,
                  hfs_repair_resource_lease_v1* lease) {
  auto& context = *static_cast<Context*>(opaque);
  ActiveCall active(context);
  if (context.mode == Mode::failed) return -1;
  if (context.mode == Mode::zero_lease) {
    lease->additional_concurrency = 0;
    lease->bytes = 0;
  } else if (context.mode == Mode::malformed) {
    lease->bytes = request->maximum_bytes + 1;
  } else if (context.mode == Mode::stale) {
    ++lease->scheduler_epoch;
  }
  return 0;
}

int32_t progress(void* opaque,
                 const hfs_repair_progress_event_v1* event) {
  auto& context = *static_cast<Context*>(opaque);
  ActiveCall active(context);
  ++context.progress_events;
  context.last_verification = event->verification_complete;
  context.last_phase = event->phase;
  return context.mode == Mode::failed ? -1 : 0;
}

int32_t p99(void* opaque, const hfs_repair_foreground_p99_v1* feedback,
            hfs_repair_foreground_p99_response_v1* response) {
  auto& context = *static_cast<Context*>(opaque);
  ActiveCall active(context);
  if (context.mode == Mode::failed) return -1;
  if (context.mode == Mode::malformed) {
    response->requested_repair_share_parts_per_million =
        feedback->community_repair_share_parts_per_million + 1;
  } else if (context.mode == Mode::stale) {
    ++response->scheduler_epoch;
  }
  return 0;
}

hfs_repair_extension_v1 descriptor(Context& context,
                                   bool future_sized = false) {
  hfs_repair_extension_v1 result{};
  result.struct_size = HFS_REPAIR_EXTENSION_V1_SIZE +
                       (future_sized ? 32U : 0U);
  result.abi_version = HFS_REPAIR_EXTENSION_ABI_V1;
  result.context = &context;
  result.retain = retain;
  result.release = release;
  result.prioritize = prioritize;
  result.acquire_resources = resources;
  result.observe_progress = progress;
  result.foreground_p99 = p99;
  return result;
}

class FakeBudgetPort final : public ports::SchedulerBudgetPort {
 public:
  ports::Result<ports::BudgetGrant> try_acquire_budget(const ports::BudgetGrantRequest& r) override {
    return ports::Result<ports::BudgetGrant>::success({1, r.tier, r.bytes, r.ops});
  }
  ports::Status release_budget(std::uint64_t) override { return ports::Status::success(); }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(
      const ports::RepairThrottleConfig& cfg, const ports::LatencyQuantiles& fg,
      const ports::RepairResourceView&) override {
    return ports::evaluate_repair_throttle_guard(
        cfg, fg, cfg.initial_repair_share_parts_per_million, ++seq_);
  }
  std::uint64_t seq_{};
};

ports::RepairThrottleConfig cfg() {
  return {100'000, 900'000, 500'000, 250'000, 100'000, 500'000, 500'000, 25'000, 3, 1};
}
extension::ResourceEnvelope available() {
  constexpr std::uint64_t reserve = 4U * 1024U * 1024U;
  return {{64U * 1024U * 1024U, 4, 16U * 1024U * 1024U + reserve}, reserve};
}
ports::LatencyQuantiles latency(std::uint64_t p99_ns = 60'000) {
  return {4, p99_ns / 2, p99_ns * 3 / 4, p99_ns};
}
std::array<extension::PriorityCandidate, 3> candidates() {
  return {{{101, 1024, 512, 512, 1024, 1, 1, 1},
           {102, 1024, 512, 512, 1024, 1, 1, 1},
           {103, 1024, 512, 512, 1024, 1, 1, 1}}};
}

void exact_struct_size_and_incompatible_checks() {
  FakeBudgetPort port; Context ctx;
  auto big = descriptor(ctx, true);
  auto d1 = extension::Dispatcher::create(port, cfg(), 17, {&big, extension::Trust::trusted});
  CHECK(d1 && d1.value()->extension_availability() == extension::HookDisposition::incompatible);
  auto small = descriptor(ctx); small.struct_size -= 8;
  auto d2 = extension::Dispatcher::create(port, cfg(), 17, {&small, extension::Trust::trusted});
  CHECK(d2 && d2.value()->extension_availability() == extension::HookDisposition::incompatible);
  auto ok = descriptor(ctx);
  auto d3 = extension::Dispatcher::create(port, cfg(), 17, {&ok, extension::Trust::untrusted});
  CHECK(d3 && d3.value()->extension_availability() == extension::HookDisposition::untrusted);
  CHECK(ctx.retains == 0);
}

void priority_and_reserve_preservation() {
  FakeBudgetPort port; Context ctx; auto abi = descriptor(ctx);
  {
    auto d = extension::Dispatcher::create(port, cfg(), 17, {&abi, extension::Trust::trusted});
    CHECK(d && d.value()->extension_availability() == extension::HookDisposition::ready);
    auto r = d.value()->run(candidates(), available(), latency());
    CHECK(r && r.value().publication_reserve_preserved_bytes == available().publication_reserve_bytes);
    CHECK(r.value().community_resources.available_memory_bytes == 16U * 1024U * 1024U);
    CHECK(r.value().priority_hook == extension::HookDisposition::applied &&
          r.value().resource_hook == extension::HookDisposition::applied &&
          r.value().foreground_p99_hook == extension::HookDisposition::applied);
    CHECK(r.value().dispatch_order == std::vector<std::uint64_t>({103, 101, 102}));
    CHECK(ctx.retains == 1 && ctx.releases == 0);
  }
  CHECK(ctx.releases == 1);
}

void adversarial_stale_p99_stop_and_concurrency() {
  FakeBudgetPort port;
  for (auto mode : {Mode::malformed, Mode::zero_lease, Mode::stale, Mode::failed}) {
    Context ctx{mode}; auto abi = descriptor(ctx);
    auto d = extension::Dispatcher::create(port, cfg(), 17, {&abi, extension::Trust::trusted});
    auto r = d.value()->run(candidates(), available(), latency());
    const auto exp = mode == Mode::stale ? extension::HookDisposition::stale
                     : mode == Mode::failed ? extension::HookDisposition::failed
                                            : extension::HookDisposition::malformed;
    CHECK(r && r.value().resource_hook == exp &&
          r.value().leased_resources.available_memory_bytes == 16U * 1024U * 1024U);
  }
  Context p99_ctx{Mode::malformed}; auto p99_abi = descriptor(p99_ctx);
  auto d_stop = extension::Dispatcher::create(port, cfg(), 17, {&p99_abi, extension::Trust::trusted});
  auto stopped = d_stop.value()->run(candidates(), available(), latency(100'000));
  CHECK(stopped && !stopped.value().throttle_decision.repair_allowed && stopped.value().dispatch_order.empty());

  extension::Cancellation cancel;
  Context c_ctx{Mode::cancel_in_priority, &cancel}; auto c_abi = descriptor(c_ctx);
  auto d_cancel = extension::Dispatcher::create(port, cfg(), 17, {&c_abi, extension::Trust::trusted});
  auto c_res = d_cancel.value()->run(candidates(), available(), latency(), &cancel);
  CHECK(c_res && c_res.value().cancelled && c_res.value().dispatch_order.empty());

  Context conc_ctx; auto conc_abi = descriptor(conc_ctx);
  auto d_conc = extension::Dispatcher::create(port, cfg(), 17, {&conc_abi, extension::Trust::trusted});
  std::atomic<unsigned> ok{}; std::array<std::thread, 4> threads;
  for (auto& t : threads) t = std::thread([&] { if (d_conc.value()->run(candidates(), available(), latency())) ++ok; });
  for (auto& t : threads) t.join();
  CHECK(ok == 4 && conc_ctx.maximum_active == 1);
}

}  // namespace

int main() {
  exact_struct_size_and_incompatible_checks();
  priority_and_reserve_preservation();
  adversarial_stale_p99_stop_and_concurrency();
  if (failures == 0) std::cout << "repair extension contract passed\n";
  return failures == 0 ? 0 : 1;
}
