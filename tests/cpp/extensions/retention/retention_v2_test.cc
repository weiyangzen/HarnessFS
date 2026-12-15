#include <harnessfs/extensions/retention/dispatcher.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <thread>

namespace {

using namespace harnessfs::extensions::retention;

int failures{};
#define CHECK(expr)                                                            \
  do {                                                                         \
    if (!(expr)) {                                                             \
      std::cerr << "line " << __LINE__ << ": failed: " << #expr << '\n';       \
      ++failures;                                                              \
    }                                                                          \
  } while (false)

enum class HookMode { legal_hold, allow, fail, malformed, block };

struct HookCtx {
  HookMode mode{HookMode::legal_hold};
  std::atomic<unsigned> calls{};
  std::mutex mu;
  std::condition_variable cv;
  bool entered{};
  bool release{};
};

extern "C" std::int32_t retention_cb(void* opaque, const hfs_retention_request_v2* req,
                                     hfs_retention_decision_v2* dec) {
  auto& ctx = *static_cast<HookCtx*>(opaque);
  ++ctx.calls;
  if (ctx.mode == HookMode::block) {
    std::unique_lock lk(ctx.mu);
    ctx.entered = true;
    ctx.cv.notify_all();
    ctx.cv.wait(lk, [&] { return ctx.release; });
    return 0;
  }
  if (ctx.mode == HookMode::fail) return -7;
  if (ctx.mode == HookMode::malformed) { dec->struct_size = 12; return 0; }
  if (ctx.mode == HookMode::allow) {
    dec->outcome = HFS_RETENTION_OUTCOME_ALLOW;
    dec->reason = HFS_RETENTION_REASON_RETENTION_WINDOW;
    return 0;
  }
  dec->outcome = HFS_RETENTION_OUTCOME_HOLD;
  dec->reason = HFS_RETENTION_REASON_LEGAL_HOLD;
  dec->hold_until_ns = req->hold_until_ns;
  dec->policy_epoch = req->topology_epoch;
  return 0;
}

hfs_retention_policy_v2 make_policy(HookCtx& ctx,
                                    std::uint64_t timeout_ns = HFS_RETENTION_MAX_CALL_NANOSECONDS_V2) {
  return {HFS_RETENTION_POLICY_V2_SIZE, HFS_RETENTION_POLICY_ABI_V2, 0, 0, timeout_ns,
          &ctx, retention_cb, {}};
}

Request make_req(Operation op, EntitlementState ent = EntitlementState::active) {
  Request r;
  r.operation = op; r.entitlement_state = ent; r.topology_epoch = 19;
  r.retention_policy_id = 55; r.ino = 1001; r.hold_until_ns = 9'999'999ULL;
  return r;
}

void neutral_community_and_unload_restores_default() {
  const auto prune = make_req(Operation::prune_versions);
  const auto d0 = evaluate(prune);
  CHECK(d0.outcome == Outcome::allow && d0.reason == Reason::community_default && !d0.from_extension);
  HookCtx ctx;
  {
    Registration reg(make_policy(ctx));
    CHECK(reg.registered());
    const auto d1 = evaluate(prune);
    CHECK(d1.outcome == Outcome::hold && d1.reason == Reason::legal_hold &&
          d1.hold_until_ns == prune.hold_until_ns && d1.policy_epoch == 19 && d1.from_extension);
  }
  const auto d2 = evaluate(prune);
  CHECK(d2.outcome == Outcome::allow && d2.reason == Reason::community_default && !d2.from_extension);
}

void continuity_never_blocked_even_when_expired() {
  HookCtx ctx;
  Registration reg(make_policy(ctx));
  CHECK(reg.registered());
  for (auto op : {Operation::continuity_read, Operation::continuity_write,
                  Operation::continuity_repair, Operation::continuity_replace}) {
    const auto d = evaluate(make_req(op, EntitlementState::expired));
    CHECK(d.outcome == Outcome::allow && d.reason == Reason::continuity_law && !d.from_extension);
  }
  CHECK(ctx.calls.load() == 0);
}

void fail_safe_hold_on_error_malformed_and_timeout() {
  for (auto mode : {HookMode::fail, HookMode::malformed}) {
    HookCtx ctx; ctx.mode = mode;
    Registration reg(make_policy(ctx));
    CHECK(reg.registered());
    const auto d = evaluate(make_req(Operation::prune_versions));
    CHECK(d.outcome == Outcome::hold && d.reason == Reason::fail_safe_hold && d.quarantined);
    const auto d2 = evaluate(make_req(Operation::prune_versions));
    CHECK(d2.outcome == Outcome::hold && d2.reason == Reason::fail_safe_hold && ctx.calls.load() == 1);
  }
  HookCtx slow; slow.mode = HookMode::block;
  hfs_retention_handle_v2 handle{};
  auto p = make_policy(slow, 2'000'000);
  CHECK(hfs_retention_policy_register_v2(&p, &handle) == HFS_RETENTION_OK);
  const auto d = evaluate(make_req(Operation::prune_versions));
  CHECK(d.outcome == Outcome::hold && d.reason == Reason::fail_safe_hold && d.quarantined);
  {
    std::unique_lock lk(slow.mu);
    slow.cv.wait(lk, [&] { return slow.entered; });
    slow.release = true;
  }
  slow.cv.notify_all();
  CHECK(hfs_retention_policy_unregister_v2(&handle) == HFS_RETENTION_OK);
}

void incompatible_policy_rejected() {
  HookCtx ctx; ctx.mode = HookMode::allow;
  auto bad = make_policy(ctx); bad.struct_size += 16;
  hfs_retention_handle_v2 h{};
  CHECK(hfs_retention_policy_register_v2(&bad, &h) == HFS_RETENTION_INCOMPATIBLE && h.generation == 0);
}

}  // namespace

int main() {
  neutral_community_and_unload_restores_default();
  continuity_never_blocked_even_when_expired();
  fail_safe_hold_on_error_malformed_and_timeout();
  incompatible_policy_rejected();
  if (failures == 0) std::cout << "retention v2 contract passed\n";
  return failures == 0 ? 0 : 1;
}
