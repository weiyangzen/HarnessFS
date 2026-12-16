#include <harnessfs/client/core/core.hpp>
#include <harnessfs/client/core/mount.hpp>
#include <harnessfs/client/namespace_ops/namespace_ops.hpp>
#include <harnessfs/platform/cluster/posix_auth.hpp>
#include <harnessfs/platform/cluster/version_shadow_hook.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include "memory_budget.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <dirent.h>
#include <grp.h>
#include <sys/wait.h>
#endif

namespace core = harnessfs::client::core;
namespace ns = harnessfs::client::namespace_ops;
namespace cluster = harnessfs::platform::cluster;
namespace ports = harnessfs::platform::ports;
namespace queues = harnessfs::daemon::queues;
namespace {
int failures = 0;
void expect(bool condition, std::string_view message) { if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; } }
struct State {
  int err{0}; bool ok_empty{false}, ok_entry{false}, ok_attr{false}, ok_open{false}, ok_data{false}, ok_written{false};
  core::Inode inode{}; core::OpenReply open{}; core::Bytes data; std::size_t written{0}; core::ModelDirectoryPage page{}; double attr_ttl{0.0}, entry_ttl{0.0};
};
class Sink final : public core::ReplySink {
 public:
  explicit Sink(std::shared_ptr<State> s) : s_(std::move(s)) {}
  void set_cache_ttl(double a, double e) noexcept override { s_->attr_ttl = a; s_->entry_ttl = e; }
  void error(int n) noexcept override { s_->err = n; }
  void entry(const core::Inode& i) noexcept override { s_->ok_entry = true; s_->inode = i; }
  void attributes(const core::Inode& i) noexcept override { s_->ok_attr = true; s_->inode = i; }
  void opened(const core::OpenReply& r) noexcept override { s_->ok_open = true; s_->open = r; }
  void created(const core::Inode& i, const core::OpenReply& r) noexcept override { s_->ok_entry = s_->ok_open = true; s_->inode = i; s_->open = r; }
  void data(std::span<const std::byte> b) noexcept override { s_->ok_data = true; s_->data.assign(b.begin(), b.end()); }
  void written(std::size_t c) noexcept override { s_->ok_written = true; s_->written = c; }
  void empty() noexcept override { s_->ok_empty = true; }
  std::size_t directory_page(const core::ModelDirectoryPage& p, std::size_t, bool) noexcept override { s_->page = p; s_->ok_empty = true; return p.entries.size(); }
 private: std::shared_ptr<State> s_;
};
std::atomic<std::uint64_t> g_req_id{1};
std::pair<core::Request, std::shared_ptr<State>> make_req() { auto st = std::make_shared<State>(); return {core::Request(g_req_id.fetch_add(1, std::memory_order_relaxed), std::make_unique<Sink>(st)), st}; }
struct StubMetricsSink final : ports::MetricsSink {
  bool observe_workload(ports::WorkloadKind, std::uint64_t, std::uint64_t, std::uint64_t) override { obs_count.fetch_add(1, std::memory_order_relaxed); return true; }
  ports::LatencyQuantiles foreground_latency() const noexcept override { return {}; }
  bool replace_protection(const ports::ProtectionObservation&) override { return true; } bool replace_capacity(const ports::CapacityObservation&) override { return true; }
  bool replace_repair(const ports::RepairObservation&) override { return true; } bool replace_throttle(const ports::RepairThrottleDecision&) override { return true; }
  std::string render_prometheus() const override { return {}; } std::string render_status() const override { return {}; } std::atomic<std::uint64_t> obs_count{0};
};
struct StubQuota final : ports::QuotaReservePort {
  ports::Status check_reserve(const ports::QuotaDeviceCharge&) const override { return ports::Status::success(); }
  ports::Result<std::uint64_t> hold_reserve(const ports::QuotaDeviceCharge&) override { return ports::Result<std::uint64_t>::success(1ULL); }
  ports::Status commit_hold(std::uint64_t) override { return ports::Status::success(); } ports::Status release_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge&) override { return ports::Status::success(); }
  ports::Result<ports::QuotaStatus> device_status(const ports::Uuid&) const override { return ports::Result<ports::QuotaStatus>::success({}); }
};
struct StubSched final : ports::SchedulerBudgetPort {
  ports::Result<ports::BudgetGrant> try_acquire_budget(const ports::BudgetGrantRequest&) override { return ports::Result<ports::BudgetGrant>::success({}); }
  ports::Status release_budget(std::uint64_t) override { return ports::Status::success(); }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(const ports::RepairThrottleConfig&, const ports::LatencyQuantiles&, const ports::RepairResourceView&) override { return ports::Result<ports::RepairThrottleDecision>::success({}); }
};
struct TestMetricsBudgetPort final : ports::MetricsAndBudgetPort {
  explicit TestMetricsBudgetPort(std::size_t limit) : budget(limit) {}
  ports::MetricsSink& metrics() noexcept override { return metrics_; } const ports::MetricsSink& metrics() const noexcept override { return metrics_; }
  ports::QuotaReservePort& quota() noexcept override { return quota_; } const ports::QuotaReservePort& quota() const noexcept override { return quota_; }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return budget; } const ports::MemoryBudgetPort& memory_budget() const noexcept override { return budget; }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override { return sched_; } const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override { return sched_; }
  queues::MemoryBudget budget; StubMetricsSink metrics_; StubQuota quota_; StubSched sched_;
};

void test_real_auth_shadow_writebuf_and_backpressure() {
  cluster::StandardPosixAuthEnforcer auth; cluster::NoopVersionShadowHook shadow; TestMetricsBudgetPort mb(4096U);
  core::Dispatcher disp(std::make_shared<ns::NamespaceFileModel>(), {}, {&auth, &shadow, nullptr, nullptr, &mb});
  const cluster::CallerIdentity root_caller{0U, 0U, {}}, member{1002U, 5000U, {3000U, 4000U}}, outsider{1003U, 5000U, {9000U}};
  {
    auto [r, s] = make_req(); disp.make_node(std::move(r), 1, "team", static_cast<std::uint32_t>(S_IFDIR | 0770), 0, {}, root_caller);
    core::ModelSetattr sa{}; sa.fields = core::ModelSetattr::gid | core::ModelSetattr::mode; sa.values.gid = 3000U; sa.values.mode = 0770U;
    auto [r2, s2] = make_req(); disp.setattr(std::move(r2), s->inode.number, sa, 0, root_caller);
    expect(s->ok_entry && s2->ok_attr, "root creates team dir and sets gid=3000");
    auto [ra, sa_rep] = make_req(); disp.access(std::move(ra), s->inode.number, member, 7);
    auto [ro, so_rep] = make_req(); disp.access(std::move(ro), s->inode.number, outsider, 1);
    expect(sa_rep->ok_empty && so_rep->err == EACCES, "supplementary group access()");
    auto [rc, sc] = make_req(); disp.create(std::move(rc), s->inode.number, "data.bin", 0640, O_RDWR | O_CREAT, member);
    expect(sc->ok_open && sc->ok_entry, "member creates file inside team dir");
    const std::uint64_t f_ino = sc->inode.number, fh = sc->open.handle;
    const std::string p1 = "hello-", p2 = "fastpath";
    const std::span<const std::byte> spans[2]{{reinterpret_cast<const std::byte*>(p1.data()), p1.size()}, {reinterpret_cast<const std::byte*>(p2.data()), p2.size()}};
    auto [rw, sw] = make_req(); disp.write_buf(std::move(rw), f_ino, fh, 0, spans);
    expect(sw->ok_written && sw->written == p1.size() + p2.size(), "multi-span write_buf succeeds within MemoryBudget");
    std::vector<std::byte> big(8192U, std::byte{0x41}); const std::span<const std::byte> big_span[1]{big};
    auto [r_ov, s_ov] = make_req(); disp.write_buf(std::move(r_ov), f_ino, fh, 0, big_span);
    expect(s_ov->err == EAGAIN && mb.budget.overload_rejections() >= 1U, "oversized write_buf trips MemoryBudget overload with EAGAIN");
    auto [rf, sf] = make_req(); disp.flush(std::move(rf), f_ino, fh, false);
    auto [rr, sr] = make_req(); disp.read(std::move(rr), f_ino, fh, 0, 64);
    expect(sf->ok_empty && sr->ok_data && std::string_view(reinterpret_cast<const char*>(sr->data.data()), sr->data.size()) == "hello-fastpath", "flush and read return exact write_buf payload");
    auto [rrel, srel] = make_req(); disp.release(std::move(rrel), f_ino, fh);
    auto [rsh, ssh] = make_req(); disp.lookup(std::move(rsh), 1, ".hfs", root_caller);
    auto [rfc, sfc] = make_req(); disp.ficlone(std::move(rfc), f_ino, f_ino, root_caller);
    expect(srel->ok_empty && ssh->err == ENOENT && sfc->err == EOPNOTSUPP, "release and NoopVersionShadowHook");
  }
  expect(mb.budget.reserved_bytes() == 0U && mb.metrics_.obs_count.load() > 0U, "MemoryBudget cleanly releases all reservations and metrics observed");
}

void test_concurrent_shared_mutex_reads() {
  auto model = std::make_shared<core::MemoryFileModel>(); const std::string payload = "concurrent-shared-mutex-payload";
  core::Inode f{20, 1, 1, payload.size(), static_cast<std::uint32_t>(S_IFREG | 0644), 0, 0};
  expect(!model->add_regular_file(1, "shared", f, {reinterpret_cast<const std::byte*>(payload.data()), payload.size()}), "add shared file");
  core::Dispatcher disp(model); auto [ro, so] = make_req(); disp.open(std::move(ro), 20, O_RDONLY);
  expect(so->ok_open, "open shared file read-only"); const std::uint64_t fh = so->open.handle;
  std::atomic<int> err_count{0}; std::vector<std::thread> threads; threads.reserve(8);
  for (int t = 0; t < 8; ++t) threads.emplace_back([&]() {
    for (int i = 0; i < 100; ++i) {
      auto [rr, sr] = make_req(); disp.read(std::move(rr), 20, fh, 0, payload.size());
      auto [rl, sl] = make_req(); disp.lookup(std::move(rl), 1, "shared");
      auto [rg, sg] = make_req(); disp.getattr(std::move(rg), 20);
      if (!sr->ok_data || sr->data.size() != payload.size() || !sl->ok_entry || sl->inode.number != 20 || !sg->ok_attr || sg->inode.number != 20) err_count.fetch_add(1, std::memory_order_relaxed);
    }
  });
  for (auto& th : threads) th.join();
  auto [rc, sc] = make_req(); disp.release(std::move(rc), 20, fh);
  expect(err_count.load() == 0 && sc->ok_empty, "8-thread concurrent shared_mutex reads & close succeed");
}

void test_10k_o1_paginated_readdir_and_readdirplus() {
  auto ns_ptr = std::make_shared<ns::MemoryNamespace>(); const auto root = ns_ptr->root(); constexpr std::size_t kCount = 10000;
  for (std::size_t i = 0; i < kCount; ++i) {
    char buf[16]; std::snprintf(buf, sizeof(buf), "f_%05zu", i);
    if (!ns_ptr->create_regular(root, buf, 0644, 0, 0)) { expect(false, "create 10k entry failed"); return; }
  }
  const auto t0 = std::chrono::steady_clock::now(); std::size_t seen = 0; std::optional<ns::DirectoryCookie> cookie;
  for (;;) {
    auto page = ns_ptr->readdirplus(root, cookie, 128); expect(static_cast<bool>(page), "readdirplus page succeeds");
    if (!page) break; seen += page.value().entries.size(); if (!page.value().has_more) break; cookie = page.value().next_cookie;
  }
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  expect(seen == kCount && elapsed_ms < 2000, "10k O(1) paginated readdirplus completes rapidly");
  core::Dispatcher disp(std::make_shared<ns::NamespaceFileModel>(ns_ptr));
  auto [rod, sod] = make_req(); disp.opendir(std::move(rod), 1); expect(sod->ok_open, "opendir succeeds");
  std::size_t disp_seen = 0; std::uint64_t offset = 0;
  for (;;) {
    auto [rrd, srd] = make_req(); disp.readdirplus(std::move(rrd), 1, offset, 16384U, sod->open.handle);
    expect(srd->ok_empty, "dispatcher readdirplus succeeds");
    if (!srd->ok_empty || srd->page.entries.empty()) break; disp_seen += srd->page.entries.size(); if (!srd->page.has_more) break; offset = srd->page.next_offset;
  }
  auto [rrel, srel] = make_req(); disp.releasedir(std::move(rrel), 1, sod->open.handle);
  expect(disp_seen == kCount && srel->ok_empty, "dispatcher readdirplus traverses all 10000 entries and releasedir succeeds");
}

struct RegCapPort final : ports::CapabilityAuthPort {
  template <class T> using PResult = ports::Result<T>;
  ports::Status register_key_role(const ports::ScopedKeyDescriptor&) override { return ports::Status::success(); }
  ports::Status revoke_issuer(const ports::Digest256&, std::uint64_t) override { return ports::Status::success(); }
  PResult<ports::VerifiedCapabilityView> verify_capability(std::span<const ports::Byte>, std::uint64_t now_s, const ports::AuthorityScope&) override { ports::VerifiedCapabilityView v{}; v.verified = true; v.grant.expires_at_s = now_s + 10; return PResult<ports::VerifiedCapabilityView>::success(v); }
  ports::Status check_and_mark_replay(std::span<const ports::Byte, 16>, std::uint64_t, std::uint64_t) override { return ports::Status::success(); }
  PResult<harnessfs::format::DurableReceiptV2> sign_receipt_v2(const harnessfs::format::DurableReceiptV2&) override { return PResult<harnessfs::format::DurableReceiptV2>::failure({ports::PortErrc::unsupported_feature, ENOTSUP, 0, {}}); }
  ports::Status verify_receipt_v2(const harnessfs::format::DurableReceiptV2&) const override { return ports::Status::success(); }
  ports::Status verify_quorum_cert_v21(const ports::QuorumCertVerifyInput&) const override { return ports::Status::success(); }
  ports::Status authorize_fenced_action(const ports::VerifiedCapabilityView&, ports::CapabilityOperation, std::uint64_t) const override { return ports::Status::success(); }
  ports::ReplayLedgerStats replay_stats() const noexcept override { return {}; }
};
struct RegMetaPort final : ports::MetadataStateMachinePort {
  template <class T> using PR = ports::Result<T>;
  PR<ports::Digest256> get_inode_manifest(ports::InodeId) const override { return PR<ports::Digest256>::success({}); }
  PR<ports::ManifestBlockLookup> read_manifest_block(const ports::Digest256&, std::uint64_t) const override { return PR<ports::ManifestBlockLookup>::success({}); }
  PR<std::vector<ports::LiveObjectRef>> list_live_extents(ports::InodeId) const override { return PR<std::vector<ports::LiveObjectRef>>::success({}); }
  PR<bool> is_object_referenced(const ports::Digest256&, std::uint64_t) const override { return PR<bool>::success(false); }
  PR<std::vector<ports::LiveObjectRef>> diff_manifest_roots(const ports::Digest256&, const ports::Digest256&) const override { return PR<std::vector<ports::LiveObjectRef>>::success({}); }
  PR<ports::MetadataApplyResult> apply_committed(const ports::MetadataApplyRequest&) override { return PR<ports::MetadataApplyResult>::success({}); }
  PR<ports::InodeId> lookup(ports::InodeId, std::string_view) const override { return PR<ports::InodeId>::failure({lookup_err, lookup_errno, 0, {}}); }
  PR<ports::InodeMetadataView> getattr(ports::InodeId) const override { return PR<ports::InodeMetadataView>::failure({ports::PortErrc::not_found, ENOENT, 0, {}}); }
  ports::Status record_dirty_root(const ports::DirtyRootEntry&) override { return ports::Status::success(); }
  PR<bool> check_tombstone_safe(const ports::Digest256&, std::uint64_t, std::uint64_t) const override { return PR<bool>::success(true); }
  ports::Status register_locator_epoch(std::uint64_t) override { return ports::Status::success(); }
  ports::PortErrc lookup_err{ports::PortErrc::permission_denied}; int lookup_errno{EACCES};
};
struct RegHookModel final : core::FileModel {
  explicit RegHookModel(std::shared_ptr<core::FileModel> inner) : inner_(std::move(inner)) {}
  void wait_if(bool armed) { if (armed) { std::unique_lock lk(mu); in_flight = true; cv.notify_all(); cv.wait(lk, [&] { return allow_finish; }); } }
  void reset_pause() { std::lock_guard lk(mu); pause_lookup = pause_getattr = pause_truncate = pause_setattr = pause_unlink = in_flight = allow_finish = false; }
  void wait_in_flight() { std::unique_lock lk(mu); cv.wait(lk, [&] { return in_flight; }); } void release_pause() { std::lock_guard lk(mu); allow_finish = true; cv.notify_all(); }
  core::Result<core::Inode> lookup(std::uint64_t p, std::string_view n) override { if (force_eop) return core::Result<core::Inode>::failure(EOPNOTSUPP); auto res = inner_->lookup(p, n); wait_if(pause_lookup && n == pause_name); return res; }
  core::Result<core::Inode> getattr(std::uint64_t i) override { auto res = inner_->getattr(i); wait_if(pause_getattr && i == target_ino); return res; }
  core::Result<core::ModelOpen> open(std::uint64_t i, std::uint64_t g, int f) override { return inner_->open(i, g, f); }
  core::Result<core::ModelRead> read(std::uint64_t t, std::uint64_t o, std::size_t s) override { return inner_->read(t, o, s); }
  core::Result<core::ModelWrite> write(std::uint64_t t, std::uint64_t o, std::span<const std::byte> d, bool a, bool s) override { return inner_->write(t, o, d, a, s); }
  core::Result<core::Inode> flush(std::uint64_t t, bool d) override { return inner_->flush(t, d); } core::Result<core::Inode> close(std::uint64_t t) override { return inner_->close(t); }
  core::Result<core::ModelCreate> create(std::uint64_t p, std::string_view n, std::uint32_t m, int f, std::uint32_t u, std::uint32_t g) override { return inner_->create(p, n, m, f, u, g); }
  core::Result<core::Inode> link(std::uint64_t i, std::uint64_t p, std::string_view n) override { return inner_->link(i, p, n); }
  core::Result<core::Inode> truncate(std::uint64_t i, std::uint64_t s, std::uint64_t t) override { auto res = inner_->truncate(i, s, t); wait_if(pause_truncate && i == target_ino); return res; }
  core::Result<core::Inode> unlink(std::uint64_t p, std::string_view n) override { auto res = inner_->unlink(p, n); wait_if(pause_unlink && n == pause_name); return res; }
  core::Result<core::Inode> setattr(std::uint64_t i, const core::ModelSetattr& c, std::uint64_t t) override { auto res = inner_->setattr(i, c, t); wait_if(pause_setattr && i == target_ino); return res; }
  core::Result<core::Inode> setxattr(std::uint64_t i, std::string_view, std::span<const std::byte>, int) override { return inner_->getattr(i); }
  core::Result<core::Inode> removexattr(std::uint64_t i, std::string_view) override { return inner_->getattr(i); }
  core::Result<core::Inode> fallocate(std::uint64_t, int, std::uint64_t, std::uint64_t) override { return inner_->getattr(target_ino); }
  std::shared_ptr<core::FileModel> inner_; std::uint64_t target_ino{}; std::string pause_name{"race.txt"}; std::mutex mu; std::condition_variable cv;
  bool pause_lookup{false}, pause_getattr{false}, pause_truncate{false}, pause_setattr{false}, pause_unlink{false}, force_eop{false}, in_flight{false}, allow_finish{false};
};

void test_r2_regression_fixes() {
  {
    auto model = std::make_shared<RegHookModel>(std::make_shared<ns::NamespaceFileModel>()); RegCapPort cap;
    core::DispatcherOptions opts{}; opts.capability_auth = &cap; opts.capability_token = {1U}; opts.capability_lease_ttl_ns = 30000000ULL; opts.loop_policy.max_attr_ttl_s = 1.0;
    auto cache = std::make_shared<core::InodeCache>(); core::Dispatcher disp(model, cache, opts);
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "cfile", 0644, O_RDWR | O_CREAT);
    const std::uint64_t ino = sc->inode.number, gen = sc->inode.generation, fh = sc->open.handle; model->target_ino = ino;
    core::Inode newer = sc->inode; newer.data_generation = 99; expect(sc->ok_open && !cache->remember(newer, 5000000000ULL), "r2: seed newer data_gen");
    const std::string data = "abc"; const std::span<const std::byte> sp[1]{{reinterpret_cast<const std::byte*>(data.data()), data.size()}};
    auto [rw, sw] = make_req(); disp.write_buf(std::move(rw), ino, fh, 0, sp); auto [rf, sf] = make_req(); disp.flush(std::move(rf), ino, fh, false);
    auto [rt, st] = make_req(); disp.truncate(std::move(rt), ino, 1, fh); auto [ro2, so2] = make_req(); disp.open(std::move(ro2), ino, O_RDONLY);
    auto [rr2, sr2] = make_req(); disp.release(std::move(rr2), ino, so2->open.handle); auto [rr, sr] = make_req(); disp.release(std::move(rr), ino, fh);
    expect(sw->ok_written && sf->ok_empty && st->ok_attr && so2->ok_open && sr2->ok_empty && sr->ok_empty && cache->find(ino, gen).value().data_generation == 99, "r2: no spurious ESTALE");
    cache->clear(); auto [ro3, so3] = make_req(); disp.open(std::move(ro3), ino, O_RDWR);
    auto [rx, sx] = make_req(); disp.setxattr(std::move(rx), ino, "user.a", sp[0], 0); auto [rrx, srx] = make_req(); disp.removexattr(std::move(rrx), ino, "user.a");
    auto [rfa, sfa] = make_req(); disp.fallocate(std::move(rfa), ino, so3->open.handle, 0, 0, 4); auto [rr3, sr3] = make_req(); disp.release(std::move(rr3), ino, so3->open.handle);
    expect(so3->ok_open && sx->ok_empty && srx->ok_empty && sfa->ok_empty && sr3->ok_empty && cache->find_latest(ino).has_value(), "r2: bounded TTL cached");
    std::this_thread::sleep_for(std::chrono::milliseconds(45)); expect(!cache->find_latest(ino).has_value(), "r2: bounded 30ms TTL expired");
    auto [rlk, slk] = make_req(); disp.link(std::move(rlk), ino, 1, "cfile2"); auto [ru, su] = make_req(); disp.unlink(std::move(ru), 1, "cfile2");
    expect(slk->ok_entry && su->ok_empty && cache->find_latest(ino).has_value(), "r2: unlink(links>0) cached");
    std::this_thread::sleep_for(std::chrono::milliseconds(45)); expect(!cache->find_latest(ino).has_value(), "r2: unlink(links>0) TTL expired");
  }
  {
    auto model = std::make_shared<RegHookModel>(std::make_shared<ns::NamespaceFileModel>()); auto cache = std::make_shared<core::InodeCache>(); core::Dispatcher disp(model, cache);
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "race.txt", 0644, O_RDWR | O_CREAT); auto [rr, sr] = make_req(); disp.release(std::move(rr), sc->inode.number, sc->open.handle);
    cache->clear(); model->pause_lookup = true; std::thread tl([&] { auto [rl, sl] = make_req(); disp.lookup(std::move(rl), 1, "race.txt"); });
    { std::unique_lock lk(model->mu); model->cv.wait(lk, [&] { return model->in_flight; }); }
    auto [ru, su] = make_req(); disp.unlink(std::move(ru), 1, "race.txt"); { std::lock_guard lk(model->mu); model->allow_finish = true; model->cv.notify_all(); }
    tl.join(); model->pause_lookup = false; auto [rl2, sl2] = make_req(); disp.lookup(std::move(rl2), 1, "race.txt");
    expect(su->ok_empty && !cache->find_entry(1, "race.txt").has_value() && sl2->err == ENOENT, "r2: no lookup resurrection");
  }
  {
    auto ns_ptr = std::make_shared<ns::MemoryNamespace>(); for (const char* n : {".hfs", "alpha", "beta"}) (void)ns_ptr->create_regular(ns_ptr->root(), n, 0644, 0, 0);
    cluster::NoopVersionShadowHook shadow; core::Dispatcher disp(std::make_shared<ns::NamespaceFileModel>(ns_ptr), {}, {nullptr, &shadow});
    for (const std::size_t sz : {std::size_t{32}, std::size_t{64}}) {
      std::vector<std::string> seen; std::uint64_t off = 0;
      for (int it = 0; it < 10; ++it) {
        auto [rd, sd] = make_req(); disp.readdir(std::move(rd), 1, off, sz, 0); for (const auto& e : sd->page.entries) seen.push_back(e.name);
        if (!sd->ok_empty || !sd->page.has_more) break; off = sd->page.next_offset;
      }
      expect(seen == std::vector<std::string>{"alpha", "beta"}, "r2: .hfs filtered cleanly");
    }
    auto [rd0, sd0] = make_req(); disp.readdir(std::move(rd0), 1, 0, 0, 0); auto [rbd, sbd] = make_req(); disp.releasedir(std::move(rbd), 1, 999999ULL);
    auto [rod, sod] = make_req(); disp.opendir(std::move(rod), 1); auto [rcd, scd] = make_req(); disp.releasedir(std::move(rcd), 1, sod->open.handle);
    auto [rplus, splus] = make_req(); disp.readdirplus(std::move(rplus), 1, 0, 4096, sod->open.handle);
    expect(sd0->ok_empty && sd0->page.entries.empty() && sbd->err == EBADF && scd->ok_empty && splus->err == EBADF, "r2: dir handle & size=0");
  }
  {
    cluster::StandardPosixAuthEnforcer auth; auto ns_ptr = std::make_shared<ns::MemoryNamespace>(ns::NamespaceOptions{&auth});
    auto sdir = ns_ptr->create_as(ns_ptr->root(), "sticky", ns::CreateSpec::directory(01777U, 0, 0), {0U, 0U, {}});
    auto reg = ns_ptr->create_as(sdir.value().handle, "afile", ns::CreateSpec::regular(S_IFREG | 0644U, 1000, 1000), {1000U, 1000U, {}});
    auto rsticky = ns_ptr->rename_as(sdir.value().handle, "afile", sdir.value().handle, "stolen", {3000U, 3000U, {}}); auto forged = ns_ptr->readdirplus_at(ns_ptr->root(), 2ULL, 5);
    expect(sdir && reg && rsticky.error().number == EPERM && forged.error().number == ESTALE, "r2: sticky rename_as & forged offset");
    auto model = std::make_shared<ns::NamespaceFileModel>(); auto c1 = model->create(1, "nr_src", 0644, O_RDWR | O_CREAT, 0, 0), c2 = model->create(1, "nr_dst", 0644, O_RDWR | O_CREAT, 0, 0);
    (void)model->close(c1.value().token); (void)model->close(c2.value().token);
    expect(model->rename(1, "nr_src", 1, "nr_dst", 1U).error().number == EEXIST && model->truncate(1, 0, 0).error().number == EISDIR, "r2: NOREPLACE & truncate dir");
    core::Dispatcher disp(model); auto [lg, sg] = make_req(); disp.getattr(std::move(lg), c2.value().inode.number);
    auto [rrep, srep] = make_req(); disp.rename(std::move(rrep), 1, "nr_src", 1, "nr_dst", 0U); auto [lga, sga] = make_req(); disp.getattr(std::move(lga), c2.value().inode.number);
    expect(sg->ok_attr && srep->ok_empty && sga->err == ENOENT, "r2: rename invalidates replaced inode");
    RegMetaPort mport; core::Dispatcher mdisp(model, {}, {nullptr, nullptr, nullptr, &mport});
    auto [rlm, slm] = make_req(); mdisp.lookup(std::move(rlm), 1, "nonexistent"); expect(slm->err == EACCES, "r2: metadata_port EACCES propagated");
    const std::string pay(1024U, 'x'); TestMetricsBudgetPort mb(pay.size()); core::Dispatcher bdisp(model, {}, {nullptr, nullptr, nullptr, nullptr, &mb});
    auto [bo, bso] = make_req(); bdisp.open(std::move(bo), c1.value().inode.number, O_RDWR); expect(mb.budget.try_reserve_bytes(pay.size()).ok(), "r2: pre-reserve budget");
    const std::span<const std::byte> bsp[1]{{reinterpret_cast<const std::byte*>(pay.data()), pay.size()}};
    auto [bw, bsw] = make_req(); bdisp.write_buf_prereserved(std::move(bw), c1.value().inode.number, bso->open.handle, 0, bsp);
    mb.budget.release_bytes(pay.size()); auto [br, bsr] = make_req(); bdisp.release(std::move(br), c1.value().inode.number, bso->open.handle);
    expect(bsw->ok_written && bsw->written == pay.size() && mb.budget.reserved_bytes() == 0U && bsr->ok_empty, "r2: exact budget write_buf");
  }
}

struct ForgetDirSink final : core::ReplySink {
  ForgetDirSink(core::Dispatcher& d, std::size_t cap, std::size_t& out) : d_(d), cap_(cap), out_(out) {}
  void error(int) noexcept override {} void entry(const core::Inode&) noexcept override {} void attributes(const core::Inode&) noexcept override {}
  void opened(const core::OpenReply&) noexcept override {} void data(std::span<const std::byte>) noexcept override {}
  void written(std::size_t) noexcept override {} void empty() noexcept override {}
  std::size_t directory_page(const core::ModelDirectoryPage& p, std::size_t, bool) noexcept override { out_ = std::min(cap_, p.entries.size()); if (!p.entries.empty()) d_.forget(p.entries[0].inode.number, 1ULL); return out_; }
  core::Dispatcher& d_; std::size_t cap_; std::size_t& out_;
};
struct ShadowStub final : cluster::VersionShadowHook {
  bool is_shadow_entry_name(std::string_view n) const noexcept override { return n == ".hfs"; }
  bool handles_inode(cluster::InodeId i) const noexcept override { return i == 9001ULL; }
  cluster::Result<cluster::ShadowInodeAttr> lookup(const cluster::CallerIdentity&, cluster::InodeId, std::string_view) override { return cluster::Result<cluster::ShadowInodeAttr>::success({9001ULL, 1, 0, S_IFDIR | 0555, 0, 0}); }
  cluster::Result<cluster::ShadowInodeAttr> getattr(const cluster::CallerIdentity&, cluster::InodeId) override { return cluster::Result<cluster::ShadowInodeAttr>::success({9001ULL, 1, 0, S_IFDIR | 0555, 0, 0}); }
  cluster::Result<cluster::ShadowOpenResult> open(const cluster::CallerIdentity&, cluster::InodeId, bool) override { return cluster::Result<cluster::ShadowOpenResult>::failure(cluster::ClusterError{cluster::ClusterErrc::read_only_fs}); }
  cluster::Result<std::vector<cluster::Byte>> read(std::uint64_t, std::uint64_t, std::size_t) override { return cluster::Result<std::vector<cluster::Byte>>::success({}); }
  cluster::Result<std::vector<cluster::ShadowDirEntry>> readdir(const cluster::CallerIdentity&, cluster::InodeId) override { return cluster::Result<std::vector<cluster::ShadowDirEntry>>::success({{"v1", {9002ULL, 1, 0, S_IFREG | 0444, 0, 0}}}); }
  cluster::Status release(std::uint64_t) override { return cluster::Status::success(); }
  cluster::Status ficlone(const cluster::CallerIdentity&, cluster::InodeId, cluster::InodeId) override { return cluster::Status::failure(cluster::ClusterError{cluster::ClusterErrc::not_supported}); }
  cluster::Result<std::size_t> copy_file_range(const cluster::CallerIdentity&, const cluster::CopyFileRangeRequest&) override { return cluster::Result<std::size_t>::failure(cluster::ClusterError{cluster::ClusterErrc::not_supported}); }
};

void test_r4_regression_fixes() {
  {
    auto model = std::make_shared<RegHookModel>(std::make_shared<ns::NamespaceFileModel>());
    auto cache = std::make_shared<core::InodeCache>(); core::Dispatcher disp(model, cache);
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "vic", 0644, O_RDWR | O_CREAT);
    auto [rr, sr] = make_req(); disp.release(std::move(rr), sc->inode.number, sc->open.handle);
    cache->clear(); model->target_ino = sc->inode.number; model->pause_getattr = true;
    std::thread tg([&] { auto [rg, sg] = make_req(); disp.getattr(std::move(rg), sc->inode.number); });
    model->wait_in_flight(); auto [ru, su] = make_req(); disp.unlink(std::move(ru), 1, "vic");
    model->release_pause(); tg.join(); auto [rg2, sg2] = make_req(); disp.getattr(std::move(rg2), sc->inode.number);
    expect(su->ok_empty && !cache->find_latest(sc->inode.number).has_value() && sg2->err == ENOENT, "r4: no getattr inode resurrection");
  }
  {
    core::InodeCache c; core::Inode bi{99, 1, 1, 8, static_cast<std::uint32_t>(S_IFREG | 0644), 0, 0};
    for (std::uint64_t ttl : {9223372036000000000ULL, static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()), std::numeric_limits<std::uint64_t>::max()})
      expect(!c.remember(bi, ttl) && c.find_latest(99).has_value(), "r4: large ttl remains cached without UB");
  }
  {
    auto ns_ptr = std::make_shared<ns::MemoryNamespace>();
    auto e1 = ns_ptr->create_regular(ns_ptr->root(), "p1", 0644, 0, 0), e2 = ns_ptr->create_regular(ns_ptr->root(), "p2", 0644, 0, 0);
    auto cache = std::make_shared<core::InodeCache>(); core::Dispatcher disp(std::make_shared<ns::NamespaceFileModel>(ns_ptr), cache);
    std::size_t added = 0; disp.readdirplus(core::Request(g_req_id.fetch_add(1), std::make_unique<ForgetDirSink>(disp, 1U, added)), 1, 0, 4096, 0);
    expect(added == 1U && cache->nlookup_count(e1.value().handle.inode) == 0ULL && cache->nlookup_count(e2.value().handle.inode) == 0ULL, "r4: readdirplus forget ordering & partial rollback");
  }
  {
    cluster::StandardPosixAuthEnforcer auth; auto ns_ptr = std::make_shared<ns::MemoryNamespace>(ns::NamespaceOptions{&auth});
    core::Dispatcher disp(std::make_shared<ns::NamespaceFileModel>(ns_ptr), {}, {&auth});
    const cluster::CallerIdentity root{0U, 0U, {}}, u1{1000U, 1000U, {}}, u2{2000U, 2000U, {}};
    auto [rm, sm] = make_req(); disp.make_node(std::move(rm), 1, "st", static_cast<std::uint32_t>(S_IFDIR | 01777), 0, {}, root);
    auto [rc1, sc1] = make_req(); disp.create(std::move(rc1), sm->inode.number, "a", 0644, O_RDWR | O_CREAT, u1);
    auto [rc2, sc2] = make_req(); disp.create(std::move(rc2), sm->inode.number, "b", 0644, O_RDWR | O_CREAT, u2);
    auto [rnr, snr] = make_req(); disp.rename(std::move(rnr), sm->inode.number, "b", sm->inode.number, "a", 1U, u2);
    expect(snr->err == EEXIST, "r4: RENAME_NOREPLACE sticky returns EEXIST");
    ns::MemoryNamespace plain; auto masked = plain.create_as(plain.root(), "m", ns::CreateSpec::regular(0xFFFF0000U | 0644U, 0, 0), {0U, 0U, {}});
    expect(masked && masked.value().mode == 0644U, "r4: create_as without auth masks mode");
    RegMetaPort mport; mport.lookup_err = ports::PortErrc::not_found; mport.lookup_errno = ENOENT; ShadowStub sh;
    auto eop = std::make_shared<RegHookModel>(std::make_shared<ns::NamespaceFileModel>()); eop->force_eop = true;
    core::Dispatcher mdisp(eop, {}, {nullptr, &sh, nullptr, &mport});
    auto [rlk, slk] = make_req(); mdisp.lookup(std::move(rlk), 1, "missing"); auto [rsd, ssd] = make_req(); mdisp.readdir(std::move(rsd), 9001ULL, 2ULL, 4096, 0);
    expect(slk->err == ENOENT && ssd->err == ESTALE, "r4: lookup ENOENT & shadow forged offset ESTALE");
  }
}

void live_libfuse_fastpath_mount_when_requested() {
#ifdef __linux__
  const char* enabled = std::getenv("HFS_FUSE_LIVE_MOUNT");
  if (enabled == nullptr || std::string_view(enabled) != "1") return;
  cluster::StandardPosixAuthEnforcer auth; auto ns_ptr = std::make_shared<ns::MemoryNamespace>();
  for (int i = 0; i < 10000; ++i) { char buf[16]; std::snprintf(buf, sizeof(buf), "f_%05d", i); (void)ns_ptr->create_regular(ns_ptr->root(), buf, 0644, 0, 0); }
  auto sec = ns_ptr->create_regular(ns_ptr->root(), "sec_file", 0640, 0, 2000), dio = ns_ptr->create_regular(ns_ptr->root(), "dio_file", 0666, 0, 0);
  core::Dispatcher disp(std::make_shared<ns::NamespaceFileModel>(ns_ptr), {}, {&auth});
  core::LowLevelMount mount(disp, {true, core::UidRange{0, 65534}, true, 65534, 65534});
  std::array<char, 64> pat{}; constexpr std::string_view kPre = "/tmp/hfs-t1-fast-XXXXXX"; std::copy(kPre.begin(), kPre.end(), pat.begin());
  char* mnt = ::mkdtemp(pat.data());
  if (!mnt || mount.start(mnt)) { if (mnt) expect(::rmdir(mnt) == 0, "live t1: rmdir"); expect(false, "live t1: mount"); return; }
  std::size_t count = 0;
  if (DIR* d = ::opendir(mnt)) { while (struct dirent* de = ::readdir(d)) if (std::string_view(de->d_name) != "." && std::string_view(de->d_name) != "..") ++count; ::closedir(d); }
  expect(sec && dio && count == 10002U, "live t1: 10k readdir");
#ifdef O_DIRECT
  constexpr int kDirectFlag = O_DIRECT;
#else
  constexpr int kDirectFlag = 040000;
#endif
  if (int dfd = ::open((std::string(mnt) + "/dio_file").c_str(), O_RDWR | kDirectFlag); dfd >= 0) {
    alignas(4096) char wb[4096]{}; std::snprintf(wb, sizeof(wb), "direct-t1-ok");
    expect(::write(dfd, wb, sizeof(wb)) == sizeof(wb) && ::pread(dfd, wb, sizeof(wb), 0) == sizeof(wb) && std::string_view(wb) == "direct-t1-ok", "live t1: O_DIRECT");
    ::close(dfd);
  } else { expect(false, "live t1: O_DIRECT open"); }
  pid_t pid = ::fork();
  if (pid == 0) {
    const gid_t sg = 2000; if (::setgroups(1, &sg) != 0 || ::setgid(3000) != 0 || ::setuid(1001) != 0) _exit(1);
    const std::string sp = std::string(mnt) + "/sec_file"; int fd = ::open(sp.c_str(), O_RDONLY); if (fd >= 0) ::close(fd);
    _exit((::access(sp.c_str(), R_OK) == 0 && fd >= 0) ? 0 : 1);
  }
  int st = 1; if (pid > 0) (void)::waitpid(pid, &st, 0);
  expect(WIFEXITED(st) && WEXITSTATUS(st) == 0, "live t1: secondary-group access/open");
  int rfd = ::open((std::string(mnt) + "/f_00000").c_str(), O_RDONLY); std::atomic<int> errs{0}; std::vector<std::thread> ths;
  for (int t = 0; t < 8 && rfd >= 0; ++t) ths.emplace_back([&] { char b[16]; for (int k = 0; k < 50; ++k) if (::pread(rfd, b, sizeof(b), 0) < 0) errs.fetch_add(1); });
  for (auto& th : ths) th.join();
  if (rfd >= 0) ::close(rfd);
  expect(rfd >= 0 && errs.load() == 0 && !mount.stop() && ::rmdir(mnt) == 0, "live t1: 8-thread pread & unmount");
#endif
}

void test_r5_regression_fixes() {
  auto model = std::make_shared<RegHookModel>(std::make_shared<ns::NamespaceFileModel>());
  auto cache = std::make_shared<core::InodeCache>(); core::Dispatcher disp(model, cache);
  const std::string ten = "0123456789"; const std::span<const std::byte> sp10[1]{{reinterpret_cast<const std::byte*>(ten.data()), ten.size()}};
  {
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "fa1", 0644, O_RDWR | O_CREAT); const std::uint64_t ino_a = sc->inode.number, fh = sc->open.handle;
    auto [rw, sw] = make_req(); disp.write_buf(std::move(rw), ino_a, fh, 0, sp10); auto [rf, sf] = make_req(); disp.flush(std::move(rf), ino_a, fh, false);
    auto [rr, sr] = make_req(); disp.release(std::move(rr), ino_a, fh); auto [rg0, sg0] = make_req(); disp.getattr(std::move(rg0), ino_a);
    auto [rcb, scb] = make_req(); disp.create(std::move(rcb), 1, "fb1", 0644, O_RDWR | O_CREAT); auto [rrb, srb] = make_req(); disp.release(std::move(rrb), scb->inode.number, scb->open.handle);
    model->reset_pause(); model->target_ino = ino_a; model->pause_truncate = true;
    auto [rt, st] = make_req(); std::thread t1([&, r = std::move(rt)]() mutable { disp.truncate(std::move(r), ino_a, 0, 0); });
    model->wait_in_flight(); auto [ru, su] = make_req(); disp.unlink(std::move(ru), 1, "fb1"); model->release_pause(); t1.join(); auto [rg, sg] = make_req(); disp.getattr(std::move(rg), ino_a);
    expect(sw->ok_written && sf->ok_empty && sr->ok_empty && srb->ok_empty && sg0->inode.size == 10U && st->ok_attr && st->inode.size == 0U && su->ok_empty && sg->ok_attr && sg->inode.size == 0U, "r5-1: truncate vs unrelated unlink never retains stale size");
  }
  {
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "fa2", 0644, O_RDWR | O_CREAT); const std::uint64_t ino_a = sc->inode.number;
    auto [rr, sr] = make_req(); disp.release(std::move(rr), ino_a, sc->open.handle); auto [rg0, sg0] = make_req(); disp.getattr(std::move(rg0), ino_a);
    auto [rcb, scb] = make_req(); disp.create(std::move(rcb), 1, "fb2", 0644, O_RDWR | O_CREAT); auto [rrb, srb] = make_req(); disp.release(std::move(rrb), scb->inode.number, scb->open.handle);
    core::ModelSetattr sa{}; sa.fields = core::ModelSetattr::mode; sa.values.mode = 0600U; model->reset_pause(); model->target_ino = ino_a; model->pause_setattr = true;
    auto [rs, ss] = make_req(); std::thread t2([&, r = std::move(rs)]() mutable { disp.setattr(std::move(r), ino_a, sa, 0); });
    model->wait_in_flight(); auto [ru, su] = make_req(); disp.unlink(std::move(ru), 1, "fb2"); model->release_pause(); t2.join(); auto [rg, sg] = make_req(); disp.getattr(std::move(rg), ino_a);
    expect(sr->ok_empty && srb->ok_empty && (sg0->inode.mode & 0777U) == 0644U && ss->ok_attr && (ss->inode.mode & 0777U) == 0600U && su->ok_empty && sg->ok_attr && (sg->inode.mode & 0777U) == 0600U, "r5-2: setattr vs unrelated unlink never retains stale mode");
  }
  {
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "hl1", 0644, O_RDWR | O_CREAT); const std::uint64_t ino = sc->inode.number;
    auto [rr, sr] = make_req(); disp.release(std::move(rr), ino, sc->open.handle); auto [rl, sl] = make_req(); disp.link(std::move(rl), ino, 1, "hl2");
    model->reset_pause(); model->pause_name = "hl1"; model->pause_unlink = true;
    auto [ru1, su1] = make_req(); std::thread t3([&, r = std::move(ru1)]() mutable { disp.unlink(std::move(r), 1, "hl1"); });
    model->wait_in_flight(); auto [ru2, su2] = make_req(); disp.unlink(std::move(ru2), 1, "hl2"); model->release_pause(); t3.join(); auto [rg, sg] = make_req(); disp.getattr(std::move(rg), ino);
    expect(sr->ok_empty && sl->ok_entry && su1->ok_empty && su2->ok_empty && !cache->find_latest(ino).has_value() && sg->err == ENOENT, "r5-3: unlink(links>0) vs unlink(last_link) never resurrects inode");
  }
  {
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "h4_1", 0644, O_RDWR | O_CREAT); const std::uint64_t ino = sc->inode.number;
    auto [rr, sr] = make_req(); disp.release(std::move(rr), ino, sc->open.handle);
    auto [rl2, sl2] = make_req(); disp.link(std::move(rl2), ino, 1, "h4_2"); auto [rl3, sl3] = make_req(); disp.link(std::move(rl3), ino, 1, "h4_3");
    model->reset_pause(); model->pause_name = "h4_1"; model->pause_unlink = true;
    auto [ru1, su1] = make_req(); std::thread t4([&, r = std::move(ru1)]() mutable { disp.unlink(std::move(r), 1, "h4_1"); });
    model->wait_in_flight(); auto [ru2, su2] = make_req(); disp.unlink(std::move(ru2), 1, "h4_2"); model->release_pause(); t4.join(); auto [rg, sg] = make_req(); disp.getattr(std::move(rg), ino);
    expect(sr->ok_empty && sl2->ok_entry && sl3->ok_entry && su1->ok_empty && su2->ok_empty && sg->ok_attr && sg->inode.links == 1U, "r5-4: stale unlink(3->2) never reverts links=1 back to 2");
  }
  {
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "f5", 0644, O_RDWR | O_CREAT); const std::uint64_t ino = sc->inode.number;
    auto [rr, sr] = make_req(); disp.release(std::move(rr), ino, sc->open.handle); cache->clear(); model->reset_pause(); model->target_ino = ino; model->pause_getattr = true;
    auto [rg1, sg1] = make_req(); std::thread t5([&, r = std::move(rg1)]() mutable { disp.getattr(std::move(r), ino); });
    model->wait_in_flight(); core::ModelSetattr sa{}; sa.fields = core::ModelSetattr::mode; sa.values.mode = 0600U;
    auto [rs, ss] = make_req(); disp.setattr(std::move(rs), ino, sa, 0); model->release_pause(); t5.join(); auto [rg2, sg2] = make_req(); disp.getattr(std::move(rg2), ino);
    expect(sr->ok_empty && sg1->ok_attr && ss->ok_attr && sg2->ok_attr && (sg2->inode.mode & 0777U) == 0600U, "r5-5: stale getattr(0644) never overwrites setattr(0600)");
  }
  {
    auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "h6_1", 0644, O_RDWR | O_CREAT); const std::uint64_t ino = sc->inode.number;
    auto [rr, sr] = make_req(); disp.release(std::move(rr), ino, sc->open.handle); auto [rl, sl] = make_req(); disp.link(std::move(rl), ino, 1, "h6_2");
    cache->clear(); model->reset_pause(); model->pause_name = "h6_1"; model->pause_lookup = true;
    auto [rlp, slp] = make_req(); std::thread t6a([&, r = std::move(rlp)]() mutable { disp.lookup(std::move(r), 1, "h6_1"); });
    model->wait_in_flight(); auto [ru, su] = make_req(); disp.unlink(std::move(ru), 1, "h6_1"); model->release_pause(); t6a.join();
    auto [rla, sla] = make_req(); disp.lookup(std::move(rla), 1, "h6_1"); auto [rg, sg] = make_req(); disp.getattr(std::move(rg), ino);
    expect(sr->ok_empty && sl->ok_entry && slp->ok_entry && su->ok_empty && !cache->find_entry(1, "h6_1").has_value() && sla->err == ENOENT && sg->ok_attr && sg->inode.links == 1U, "r5-6a: paused lookup vs unlink(2->1) never resurrects dentry");
    auto [rl3, sl3] = make_req(); disp.link(std::move(rl3), ino, 1, "h6_3"); cache->clear(); model->reset_pause(); model->pause_name = "h6_3"; model->pause_unlink = true;
    auto [ru3, su3] = make_req(); std::thread t6b([&, r = std::move(ru3)]() mutable { disp.unlink(std::move(r), 1, "h6_3"); });
    model->wait_in_flight(); auto [rlm, slm] = make_req(); disp.lookup(std::move(rlm), 1, "h6_3"); model->release_pause(); t6b.join(); auto [rlb, slb] = make_req(); disp.lookup(std::move(rlb), 1, "h6_3");
    expect(sl3->ok_entry && su3->ok_empty && slm->err == ENOENT && !cache->find_entry(1, "h6_3").has_value() && slb->err == ENOENT, "r5-6b: unlink(2->1) paused vs lookup never returns positive hit");
  }
}

void test_r7_regression_fixes() {
  {
    auto m = std::make_shared<ns::NamespaceFileModel>(); core::Dispatcher disp(m); int model_err = 0, disp_err = 0;
    for (int i = 0; i < 200; ++i) {
      auto c = m->create(1, "u_a", 0644, O_RDWR | O_CREAT, 0, 0); if (!c) { ++model_err; break; }
      (void)m->close(c.value().token); (void)m->link(c.value().inode.number, 1, "u_b");
      std::atomic<int> go{0}; core::Result<core::Inode> r1 = core::Result<core::Inode>::failure(EIO), r2 = r1;
      std::thread t1([&] { go.fetch_add(1); while (go.load() < 2) std::this_thread::yield(); r1 = m->unlink(1, "u_a"); });
      std::thread t2([&] { go.fetch_add(1); while (go.load() < 2) std::this_thread::yield(); r2 = m->unlink(1, "u_b"); });
      t1.join(); t2.join(); if (!r1 || !r2 || m->lookup(1, "u_a") || m->lookup(1, "u_b")) ++model_err;
      auto [rc, sc] = make_req(); disp.create(std::move(rc), 1, "d_a", 0644, O_RDWR | O_CREAT);
      auto [rr, sr] = make_req(); disp.release(std::move(rr), sc->inode.number, sc->open.handle);
      auto [rl, sl] = make_req(); disp.link(std::move(rl), sc->inode.number, 1, "d_b");
      std::atomic<int> dgo{0}; auto [ru1, su1] = make_req(); auto [ru2, su2] = make_req();
      std::thread dt1([&, r = std::move(ru1)]() mutable { dgo.fetch_add(1); while (dgo.load() < 2) std::this_thread::yield(); disp.unlink(std::move(r), 1, "d_a"); });
      std::thread dt2([&, r = std::move(ru2)]() mutable { dgo.fetch_add(1); while (dgo.load() < 2) std::this_thread::yield(); disp.unlink(std::move(r), 1, "d_b"); });
      dt1.join(); dt2.join();
      if (!sr->ok_empty || !sl->ok_entry || !su1->ok_empty || !su2->ok_empty || disp.cache()->find_latest(sc->inode.number).has_value()) ++disp_err;
    }
    expect(model_err == 0 && disp_err == 0, "r7-1: concurrent 2-hardlink unlink never returns spurious ENOENT");
  }
  {
    auto m = std::make_shared<ns::NamespaceFileModel>(); auto c = m->create(1, "zomb", 0644, O_RDWR | O_CREAT, 0, 0);
    const std::string p = "abc"; const std::span<const std::byte> sp{reinterpret_cast<const std::byte*>(p.data()), p.size()};
    auto w1 = m->write(c.value().token, 0, sp, false, false); auto u1 = m->unlink(1, "zomb");
    auto w2 = m->write(c.value().token, 0, sp, false, true); auto f2 = m->flush(c.value().token, false); auto cl2 = m->close(c.value().token);
    auto tr2 = m->truncate(c.value().inode.number, 0, 0); auto op2 = m->open(c.value().inode.number, c.value().inode.generation, O_RDONLY);
    expect(w1 && u1 && w2.error().number == ESTALE && f2.error().number == ESTALE && cl2.error().number == ESTALE && tr2.error().number == ENOENT && op2.error().number == ESTALE, "r7-2a: unlinked write/flush/close/truncate/open fail cleanly");
    int race_err = 0;
    for (int i = 0; i < 200; ++i) {
      auto cr = m->create(1, "rfile", 0644, O_RDWR | O_CREAT, 0, 0); (void)m->close(cr.value().token);
      std::atomic<int> go{0}; core::Result<core::ModelOpen> ro = core::Result<core::ModelOpen>::failure(EIO); core::Result<core::Inode> ru = core::Result<core::Inode>::failure(EIO);
      std::thread t1([&] { go.fetch_add(1); while (go.load() < 2) std::this_thread::yield(); ro = m->open(cr.value().inode.number, cr.value().inode.generation, O_RDWR); if (ro) { auto rd = m->read(ro.value().token, 0, 8); if (!rd && rd.error().number != ESTALE) ++race_err; (void)m->close(ro.value().token); } });
      std::thread t2([&] { go.fetch_add(1); while (go.load() < 2) std::this_thread::yield(); ru = m->unlink(1, "rfile"); });
      t1.join(); t2.join(); if (!ru || (!ro && ro.error().number != ESTALE && ro.error().number != ENOENT)) ++race_err;
    }
    expect(race_err == 0, "r7-2b: open vs unlink barrier race never crashes or leaks");
  }
  {
    constexpr cluster::InodeId kDir = cluster::kVirtualInodeBit | 10ULL, kFile = cluster::kVirtualInodeBit | 11ULL, kMissing = cluster::kVirtualInodeBit | 99ULL;
    struct R7Model final : core::FileModel {
      std::shared_ptr<core::MemoryFileModel> inner{std::make_shared<core::MemoryFileModel>()}; std::atomic<int> hits{0};
      core::Result<core::Inode> lookup(std::uint64_t p, std::string_view n) override { return inner->lookup(p, n); } core::Result<core::Inode> getattr(std::uint64_t i) override { return inner->getattr(i); }
      core::Result<core::ModelOpen> open(std::uint64_t i, std::uint64_t g, int f) override { return inner->open(i, g, f); } core::Result<core::ModelRead> read(std::uint64_t t, std::uint64_t o, std::size_t s) override { return inner->read(t, o, s); }
      core::Result<core::ModelWrite> write(std::uint64_t t, std::uint64_t o, std::span<const std::byte> d, bool a, bool s) override { return inner->write(t, o, d, a, s); }
      core::Result<core::Inode> flush(std::uint64_t t, bool d) override { return inner->flush(t, d); } core::Result<core::Inode> close(std::uint64_t t) override { return inner->close(t); }
      core::Result<core::ModelDirectoryPage> directory_page(std::uint64_t i, std::uint64_t o, std::size_t m) override { return inner->directory_page(i, o, m); }
      core::Result<core::Inode> truncate(std::uint64_t, std::uint64_t, std::uint64_t) override { ++hits; return inner->getattr(1); } core::Result<core::Inode> setattr(std::uint64_t, const core::ModelSetattr&, std::uint64_t) override { ++hits; return inner->getattr(1); }
      core::Result<core::Inode> fallocate(std::uint64_t, int, std::uint64_t, std::uint64_t) override { ++hits; return inner->getattr(1); } core::Result<std::uint64_t> seek(std::uint64_t, std::uint64_t, int) override { ++hits; return core::Result<std::uint64_t>::success(0); }
      core::Result<core::ModelLock> get_lock(std::uint64_t, const core::ModelLock&) override { ++hits; return core::Result<core::ModelLock>::success({}); } core::Error set_lock(std::uint64_t, const core::ModelLock&, bool) override { ++hits; return {}; }
    };
    struct R7Shadow final : cluster::VersionShadowHook {
      bool is_shadow_entry_name(std::string_view n) const noexcept override { return n == ".hfs"; } bool handles_inode(cluster::InodeId i) const noexcept override { return cluster::is_virtual_inode(i); }
      cluster::Result<cluster::ShadowInodeAttr> lookup(const cluster::CallerIdentity&, cluster::InodeId, std::string_view) override { return cluster::Result<cluster::ShadowInodeAttr>::success({kDir, 1, 0, S_IFDIR | 0555, 0, 0, 2}); }
      cluster::Result<cluster::ShadowInodeAttr> getattr(const cluster::CallerIdentity&, cluster::InodeId i) override {
        if (i == kDir) return cluster::Result<cluster::ShadowInodeAttr>::success({kDir, 1, 0, S_IFDIR | 0555, 0, 0, 2});
        if (i == kFile) return cluster::Result<cluster::ShadowInodeAttr>::success({kFile, 1, 4, S_IFREG | 0444, 0, 0, 1});
        return cluster::Result<cluster::ShadowInodeAttr>::failure({cluster::ClusterErrc::not_found, ENOENT, {}});
      }
      cluster::Result<cluster::ShadowOpenResult> open(const cluster::CallerIdentity&, cluster::InodeId, bool w) override { return w ? cluster::Result<cluster::ShadowOpenResult>::failure({cluster::ClusterErrc::read_only_fs, EROFS, {}}) : cluster::Result<cluster::ShadowOpenResult>::success({1ULL, 1ULL, true}); }
      cluster::Result<std::vector<cluster::Byte>> read(std::uint64_t, std::uint64_t, std::size_t) override { return cluster::Result<std::vector<cluster::Byte>>::success({}); }
      cluster::Result<std::vector<cluster::ShadowDirEntry>> readdir(const cluster::CallerIdentity&, cluster::InodeId) override {
        std::vector<cluster::ShadowDirEntry> out; for (int i = 0; i < 5; ++i) out.push_back({"s" + std::to_string(i), {cluster::kVirtualInodeBit | static_cast<std::uint64_t>(20 + i), 1, 1, S_IFREG | 0444, 0, 0, 1}});
        return cluster::Result<std::vector<cluster::ShadowDirEntry>>::success(std::move(out));
      }
      cluster::Status release(std::uint64_t) override { return cluster::Status::success(); } cluster::Status ficlone(const cluster::CallerIdentity&, cluster::InodeId, cluster::InodeId) override { return cluster::Status::failure({cluster::ClusterErrc::not_supported, EOPNOTSUPP, {}}); }
      cluster::Result<std::size_t> copy_file_range(const cluster::CallerIdentity&, const cluster::CopyFileRangeRequest&) override { return cluster::Result<std::size_t>::failure({cluster::ClusterErrc::not_supported, EOPNOTSUPP, {}}); }
    };
    auto rm = std::make_shared<R7Model>(); R7Shadow rsh; expect(!rm->inner->add_regular_file(1, "real", {77, 1, 1, 0, static_cast<std::uint32_t>(S_IFREG | 0644), 0, 0}, {}), "r7-3: add real file");
    core::Dispatcher d5(rm, {}, {nullptr, &rsh}); auto [ro_r, so_r] = make_req(); d5.open(std::move(ro_r), 77, O_RDWR); auto [ro_s, so_s] = make_req(); d5.open(std::move(ro_s), kFile, O_RDONLY);
    const std::uint64_t sfh = so_s->open.handle; core::ModelSetattr sa{}; sa.fields = core::ModelSetattr::mode; sa.values.mode = 0600U; core::ModelLock lk{};
    auto [rt1, st1] = make_req(); d5.truncate(std::move(rt1), kFile, 0, sfh); auto [rt0, st0] = make_req(); d5.truncate(std::move(rt0), kFile, 0, 0);
    auto [rs1, ss1] = make_req(); d5.setattr(std::move(rs1), kFile, sa, sfh); auto [rs0, ss0] = make_req(); d5.setattr(std::move(rs0), kFile, sa, 0);
    auto [rfa, sfa] = make_req(); d5.fallocate(std::move(rfa), kFile, sfh, 0, 0, 64); auto [rsk, ssk] = make_req(); d5.seek(std::move(rsk), kFile, sfh, 0, SEEK_SET);
    auto [rgl, sgl] = make_req(); d5.get_lock(std::move(rgl), kFile, sfh, lk); auto [rsl, ssl] = make_req(); d5.set_lock(std::move(rsl), kFile, sfh, lk, false);
    expect(so_r->ok_open && so_s->ok_open && st1->err == EROFS && st0->err == EROFS && ss1->err == EROFS && ss0->err == EROFS && sfa->err == EROFS && ssk->err == EOPNOTSUPP && sgl->err == EOPNOTSUPP && ssl->err == EOPNOTSUPP && rm->hits.load() == 0, "r7-3: F5 shadow handle never routes into FileModel");
    auto [rc1, sc1] = make_req(); d5.release(std::move(rc1), 77, so_r->open.handle); auto [rc2, sc2] = make_req(); d5.release(std::move(rc2), kFile, sfh);
    auto [rod_f, sod_f] = make_req(); d5.opendir(std::move(rod_f), kFile); auto [rod_m, sod_m] = make_req(); d5.opendir(std::move(rod_m), kMissing); auto [rod_d, sod_d] = make_req(); d5.opendir(std::move(rod_d), kDir);
    expect(sc1->ok_empty && sc2->ok_empty && sod_f->err == ENOTDIR && sod_m->err == ENOENT && sod_d->ok_open, "r7-4: F3 opendir rejects shadow regular file & missing inode");
    std::vector<std::string> spages; std::uint64_t soff = 0; std::size_t pages = 0;
    for (int it = 0; it < 10; ++it) {
      auto [rd, sd] = make_req(); d5.readdir(std::move(rd), kDir, soff, 64, sod_d->open.handle); if (!sd->ok_empty) break;
      ++pages; for (const auto& e : sd->page.entries) spages.push_back(e.name);
      soff = sd->page.next_offset; if (!sd->page.has_more) break;
    }
    auto [rplus, splus] = make_req(); d5.readdirplus(std::move(rplus), kDir, 0, 128, sod_d->open.handle); auto [rcd, scd] = make_req(); d5.releasedir(std::move(rcd), kDir, sod_d->open.handle);
    expect(pages == 3U && spages == std::vector<std::string>{"s0", "s1", "s2", "s3", "s4"} && soff == 0ULL && splus->ok_empty && splus->page.entries.size() == 1U && splus->page.has_more && scd->ok_empty, "r7-5: F2 shadow readdir/readdirplus paginated");
    cluster::StandardPosixAuthEnforcer auth; auto ns_ptr = std::make_shared<ns::MemoryNamespace>(ns::NamespaceOptions{&auth});
    core::Dispatcher d4(std::make_shared<ns::NamespaceFileModel>(ns_ptr), {}, {&auth, &rsh}); const cluster::CallerIdentity root{0U, 0U, {}}, unpriv{1000U, 1000U, {}};
    auto [rmk, smk] = make_req(); d4.make_node(std::move(rmk), 1, "priv", static_cast<std::uint32_t>(S_IFDIR | 0700), 0, {}, root);
    auto [rlu, slu] = make_req(); d4.lookup(std::move(rlu), smk->inode.number, ".hfs", unpriv); auto [rlr, slr] = make_req(); d4.lookup(std::move(rlr), smk->inode.number, ".hfs", root);
    expect(smk->ok_entry && slu->err == EACCES && slr->ok_entry, "r7-6: F4 shadow lookup enforces parent dir execute auth");
    const std::uint64_t bad63_ns = (1ULL << 63U) | core::encode_page_offset(*ns_ptr->getattr(ns_ptr->root()).value().directory_generation, 0), bad63_1 = (1ULL << 63U) | core::encode_page_offset(1ULL, 0);
    auto rb_ns = ns_ptr->readdir_at(ns_ptr->root(), bad63_ns, 10); auto rb_m = rm->inner->directory_page(1, bad63_1, 10);
    auto [rb1, sb1] = make_req(); d5.readdir(std::move(rb1), 1, bad63_1, 4096, 0); auto [rb2, sb2] = make_req(); d5.readdir(std::move(rb2), kDir, bad63_1, 4096, 0);
    auto [rb3, sb3] = make_req(); d4.readdir(std::move(rb3), 1, bad63_ns, 4096, 0);
    expect(rb_ns.error().number == ESTALE && rb_m.error().number == ESTALE && sb1->err == ESTALE && sb2->err == ESTALE && sb3->err == ESTALE, "r7-7: F1 bit-63-set directory offset rejected with ESTALE");
  }
}

}  // namespace

int main() {
  test_real_auth_shadow_writebuf_and_backpressure(); test_concurrent_shared_mutex_reads();
  test_10k_o1_paginated_readdir_and_readdirplus(); test_r2_regression_fixes();
  test_r4_regression_fixes(); test_r5_regression_fixes(); test_r7_regression_fixes(); live_libfuse_fastpath_mount_when_requested();
  if (failures != 0) { std::cerr << failures << " PERF-001 fastpath assertion(s) failed\n"; return 1; }
  std::cout << "perf001 fastpath contract passed\n"; return 0;
}
