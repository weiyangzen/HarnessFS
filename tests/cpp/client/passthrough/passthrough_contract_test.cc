#include "passthrough.hpp"
#include "memory_budget.hpp"

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fast_path = harnessfs::client::fast_path;
namespace passthrough = harnessfs::client::passthrough;
namespace core = harnessfs::client::core;
namespace crypto = harnessfs::platform::crypto;
namespace ports = harnessfs::platform::ports;
namespace queues = harnessfs::daemon::queues;

namespace {

int failures = 0;
void expect(bool condition, std::string_view message) {
  if (!condition) { std::cerr << "PASSTHROUGH TEST FAIL: " << message << '\n'; ++failures; }
}

core::Bytes to_bytes(std::string_view v) {
  const auto* b = reinterpret_cast<const std::byte*>(v.data());
  return {b, b + v.size()};
}
std::string to_text(const core::Bytes& v) { return {reinterpret_cast<const char*>(v.data()), v.size()}; }
passthrough::GenerationKey key(std::uint64_t gen = 7, std::uint64_t dgen = 3, std::uint64_t ino = 42) {
  return {ino, gen, dgen};
}

class TempDir final {
 public:
  TempDir() {
    std::string tmpl = "/tmp/hfs_pt_test_XXXXXX";
    char* created = ::mkdtemp(tmpl.data());
    expect(created != nullptr, "mkdtemp creates scratch directory");
    if (created != nullptr) root_ = created;
  }
  ~TempDir() { std::error_code ec; if (!root_.empty()) std::filesystem::remove_all(root_, ec); }
  std::string write_file(std::string_view name, std::string_view content) const {
    const auto p = root_ / name;
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    return p.string();
  }
  const std::filesystem::path& path() const noexcept { return root_; }

 private:
  std::filesystem::path root_;
};

class StubMetricsSink final : public ports::MetricsSink {
 public:
  bool observe_workload(ports::WorkloadKind, std::uint64_t, std::uint64_t, std::uint64_t) override {
    workload_count.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  ports::LatencyQuantiles foreground_latency() const noexcept override { return {}; }
  bool replace_protection(const ports::ProtectionObservation&) override { return true; }
  bool replace_capacity(const ports::CapacityObservation&) override { return true; }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(const ports::RepairThrottleDecision&) override { return true; }
  std::string render_prometheus() const override { return {}; }
  std::string render_status() const override { return {}; }
  std::atomic<std::size_t> workload_count{0};
};

class StubQuotaPort final : public ports::QuotaReservePort {
 public:
  ports::Status check_reserve(const ports::QuotaDeviceCharge&) const override { return ports::Status::success(); }
  ports::Result<std::uint64_t> hold_reserve(const ports::QuotaDeviceCharge&) override { return ports::Result<std::uint64_t>::success(1); }
  ports::Status commit_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status release_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge&) override { return ports::Status::success(); }
  ports::Result<ports::QuotaStatus> device_status(const ports::Uuid&) const override { return ports::Result<ports::QuotaStatus>::success({}); }
};

class StubSchedulerPort final : public ports::SchedulerBudgetPort {
 public:
  ports::Result<ports::BudgetGrant> try_acquire_budget(const ports::BudgetGrantRequest&) override {
    return ports::Result<ports::BudgetGrant>::success({});
  }
  ports::Status release_budget(std::uint64_t) override { return ports::Status::success(); }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(
      const ports::RepairThrottleConfig&, const ports::LatencyQuantiles&, const ports::RepairResourceView&) override {
    return ports::Result<ports::RepairThrottleDecision>::success({});
  }
};

class TestMetricsAndBudget final : public ports::MetricsAndBudgetPort {
 public:
  explicit TestMetricsAndBudget(std::size_t limit) : mem(limit) {}
  ports::MetricsSink& metrics() noexcept override { return sink; }
  const ports::MetricsSink& metrics() const noexcept override { return sink; }
  ports::QuotaReservePort& quota() noexcept override { return q; }
  const ports::QuotaReservePort& quota() const noexcept override { return q; }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return mem; }
  const ports::MemoryBudgetPort& memory_budget() const noexcept override { return mem; }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override { return sched; }
  const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override { return sched; }
  StubMetricsSink sink;
  StubQuotaPort q;
  queues::MemoryBudget mem;
  StubSchedulerPort sched;
};

passthrough::PassthroughCapabilities tier_b_caps() {
  return {true, {6, 9, 0}, {3, 18, 2}, true, true, true, true, 0};
}

void test_real_backing_files_blake3_and_tamper_detection(const TempDir& dir) {
  const std::string payload = "immutable local nvme backing extent payload";
  const std::string fpath = dir.write_file("ext_01.bin", payload);
  const auto digest = crypto::blake3_256(payload);

  auto verified = passthrough::make_generation_verified(key(), fpath, digest);
  expect(verified && verified.value().backing.verified_digest == digest,
         "BLAKE3-verified local-NVMe generation succeeds without RAM copy");

  auto wrong = digest;
  wrong[0] ^= static_cast<crypto::Byte>(0xffU);
  auto bad = passthrough::make_generation_verified(key(), fpath, wrong);
  expect(!bad && bad.error().number == EBADMSG, "BLAKE3 mismatch fails closed with EBADMSG");

  const auto sym = dir.path() / "symlink_ext.bin";
  std::filesystem::create_symlink(fpath, sym);
  expect(!passthrough::make_generation(key(), sym.string()), "O_NOFOLLOW rejects symlinked backing path");
  expect(!passthrough::make_generation(key(), dir.path().string()), "directory backing path rejected");

  int fallback_calls = 0;
  fast_path::FastPathDispatch dispatch([&](fast_path::GenerationKey, std::uint64_t, std::size_t) {
    ++fallback_calls;
    return core::Result<core::Bytes>::success(to_bytes("fallback"));
  });
  expect(!dispatch.restore(11), "dispatch restores process generation 11");
  expect(!dispatch.publish(std::move(verified.value())), "verified generation publishes cleanly");
  auto res = dispatch.read(key(), 0, payload.size() + 16);
  expect(res && res.value().route == fast_path::Route::fast_path &&
             to_text(res.value().bytes) == payload && fallback_calls == 0,
         "pread from local-NVMe backing file returns exact bytes");
  expect(dispatch.write(key(), 0, to_bytes("x")).number == EROFS, "immutable passthrough rejects writes");

  const std::string mutable_path = dir.write_file("tamper.bin", "abcdef012345");
  auto tgen = passthrough::make_generation(key(8, 1), mutable_path);
  expect(tgen && !dispatch.publish(std::move(tgen.value())), "tamper fixture published");
  expect(::truncate(mutable_path.c_str(), 3) == 0, "truncate simulates tampering");
  expect(dispatch.read(key(8, 1), 0, 6).error().number == ESTALE,
         "out-of-band backing file mutation fails closed with ESTALE");
}

void test_tier_b_matrix_backing_ioctl_and_honest_fallbacks(const TempDir& dir) {
  expect(passthrough::parse_kernel_version("6.9.4-generic") == passthrough::KernelVersion{6, 9, 4},
         "kernel version parser strips suffix");
  expect(passthrough::parse_libfuse_version("3.18.2") == passthrough::LibfuseVersion{3, 18, 2},
         "libfuse version parser parses 3.18.2");

  auto tier_a = tier_b_caps();
  tier_a.kernel = {6, 8, 0};
  const auto sel_a = passthrough::select_passthrough_mode(tier_a);
  expect(!sel_a.enabled && sel_a.status_reason == "passthrough=off:kernel<6.9",
         "Ubuntu 24.04 Linux 6.8 reports passthrough=off:kernel<6.9");

  auto no_cap = tier_b_caps();
  no_cap.cap_sys_admin = false;
  expect(passthrough::select_passthrough_mode(no_cap).status_reason == "passthrough=off:no_cap_sys_admin",
         "unprivileged mount reports passthrough=off:no_cap_sys_admin");

  auto no_cfg = tier_b_caps();
  no_cfg.config_fuse_passthrough = false;
  expect(passthrough::select_passthrough_mode(no_cfg).status_reason == "passthrough=off:no_config_fuse_passthrough",
         "missing CONFIG_FUSE_PASSTHROUGH reports explicit status");

  const std::string fpath = dir.write_file("tierb.bin", "tier-b-backing-bytes");
  int open_ioctls = 0, close_ioctls = 0;
  fast_path::FastPathOptions opts_a;
  opts_a.fuse_dev_fd = 99;
  opts_a.capabilities_override = tier_a;
  opts_a.ioctl_ops.open_backing = [&](int, int) { ++open_ioctls; return core::Result<std::uint32_t>::success(77U); };
  opts_a.ioctl_ops.close_backing = [&](int, std::uint32_t) { ++close_ioctls; return core::Error{}; };

  fast_path::FastPathDispatch disp_a({}, opts_a);
  expect(!disp_a.restore(1) && !disp_a.publish(passthrough::make_generation(key(1, 1), fpath).value()), "Tier-A ready");
  auto out_a = disp_a.open_passthrough(key(1, 1));
  expect(out_a && !out_a.value().fopen_passthrough && out_a.value().backing_id == 0 && open_ioctls == 0 &&
             out_a.value().status_reason == "passthrough=off:kernel<6.9" &&
             disp_a.passthrough_status() == "passthrough=off:kernel<6.9",
         "Tier-A Linux 6.8 falls back without calling FUSE_DEV_IOC_BACKING_OPEN");

  fast_path::FastPathOptions opts_b = opts_a;
  opts_b.capabilities_override = tier_b_caps();
  fast_path::FastPathDispatch disp_b({}, opts_b);
  expect(!disp_b.restore(1) && !disp_b.publish(passthrough::make_generation(key(2, 1), fpath).value()), "Tier-B ready");
  auto lease_b = disp_b.begin_read(key(2, 1));
  expect(static_cast<bool>(lease_b), "Tier-B lease acquired");
  auto out_b = disp_b.open_passthrough(lease_b.value());
  expect(out_b && out_b.value().fopen_passthrough && out_b.value().backing_id == 77U &&
             (out_b.value().open_flags & passthrough::kFopenPassthrough) != 0 &&
             out_b.value().keep_cache && out_b.value().status_reason == "passthrough=on" &&
             open_ioctls == 1 && disp_b.active_backing_count() == 1,
         "Tier-B opens kernel backing_id with FOPEN_PASSTHROUGH");
  expect(!disp_b.finish_read(lease_b.value()), "Tier-B lease finishes");
  expect(!disp_b.generation_changed(42, key(3, 1)), "generation_changed revokes old backing_id");
  expect(close_ioctls == 1 && disp_b.active_backing_count() == 0,
         "FUSE_DEV_IOC_BACKING_CLOSE invoked on generation revocation");

  fast_path::FastPathOptions opts_eperm = opts_b;
  opts_eperm.ioctl_ops.open_backing = [](int, int) { return core::Result<std::uint32_t>::failure(EPERM); };
  fast_path::FastPathDispatch disp_ep({}, opts_eperm);
  expect(!disp_ep.restore(1) && !disp_ep.publish(passthrough::make_generation(key(4, 1), fpath).value()), "EPERM ready");
  auto out_ep = disp_ep.open_passthrough(key(4, 1));
  expect(out_ep && !out_ep.value().fopen_passthrough && out_ep.value().status_reason == "passthrough=off:eperm" &&
             disp_ep.passthrough_status() == "passthrough=off:eperm",
         "runtime EPERM falls back cleanly with passthrough=off:eperm");
}

void test_lower_bound_revocation_recall_budget_and_concurrency(const TempDir& dir) {
  const std::string fpath = dir.write_file("shared.bin", "0123456789abcdef");
  fast_path::FastPathDispatch dispatch([](fast_path::GenerationKey, std::uint64_t, std::size_t) {
    return core::Result<core::Bytes>::success(to_bytes("fb"));
  });
  expect(!dispatch.restore(20), "scale dispatch starts");
  auto base_gen = passthrough::make_generation(key(1, 1, 1), fpath).value();
  std::vector<fast_path::ReadLease> leases;
  leases.reserve(512);
  for (std::uint64_t ino = 1; ino <= 512; ++ino) {
    auto g = base_gen;
    g.key = {ino, 1, 1};
    expect(!dispatch.publish(std::move(g)), "publish inode");
    auto l = dispatch.begin_read({ino, 1, 1});
    expect(static_cast<bool>(l), "lease inode");
    leases.push_back(l.value());
  }
  expect(!dispatch.generation_changed(256, {256, 2, 1}), "lower_bound generation_changed on inode 256");
  expect(dispatch.read(leases[255], 0, 4).error().number == ESTALE, "revoked lease fails closed with ESTALE");
  expect(dispatch.read(leases[0], 0, 4) && dispatch.read(leases[511], 0, 4), "unrelated leases remain valid");
  for (const auto& l : leases) expect(!dispatch.finish_read(l), "retire lease");
  expect(dispatch.in_flight() == 0, "all 512 leases retired");

  auto g_rec = base_gen;
  g_rec.key = {900, 1, 1};
  expect(!dispatch.publish(g_rec), "publish recall target");
  auto rl = dispatch.begin_read({900, 1, 1});
  expect(rl && dispatch.recall(1, {900, 1, 1}).number == EBUSY, "recall blocks behind in-flight lease");
  expect(dispatch.begin_read({900, 1, 1}).error().number == ESTALE, "recall fences new readers");
  expect(!dispatch.finish_read(rl.value()) && !dispatch.recall(1, {900, 1, 1}) && dispatch.acknowledged_recall() == 1,
         "recall completes once active lease drains");

  TestMetricsAndBudget tight(160);
  fast_path::FastPathDispatch budgeted({}, &tight, -1);
  expect(!budgeted.restore(1), "budgeted restore");
  auto bg1 = base_gen, bg2 = base_gen;
  bg1.key = {10, 1, 1};
  bg2.key = {11, 1, 1};
  expect(!budgeted.publish(bg1), "first 128B entry fits in 160B budget");
  expect(budgeted.publish(bg2).number == EAGAIN, "second 128B entry exceeds 160B budget -> EAGAIN");
  expect(budgeted.begin_read({10, 1, 1}).error().number == EAGAIN, "64B lease exceeds remaining 32B -> EAGAIN");
  expect(!budgeted.process_failed() && tight.mem.reserved_bytes() == 0, "0 bytes leaked in MemoryBudget");

  TestMetricsAndBudget ample(4 * 1024 * 1024);
  fast_path::FastPathDispatch mt({}, &ample, -1);
  expect(!mt.restore(1), "mt restore");
  for (std::uint64_t ino = 1; ino <= 16; ++ino) {
    auto g = base_gen;
    g.key = {ino, 1, 1};
    expect(!mt.publish(std::move(g)), "mt seed");
  }
  std::vector<std::thread> workers;
  for (int t = 0; t < 4; ++t) {
    workers.emplace_back([&, t]() {
      for (int iter = 0; iter < 100; ++iter) {
        const auto ino = static_cast<std::uint64_t>((iter + t) % 16 + 1);
        auto r = mt.read(passthrough::GenerationKey{ino, 1, 1}, 0, 8);
        if (r) expect(r.value().bytes.size() == 8, "concurrent read 8 bytes");
        (void)mt.passthrough_status();
      }
    });
  }
  for (auto& w : workers) w.join();
  expect(!mt.process_failed() && ample.mem.reserved_bytes() == 0, "mt teardown leaves 0 reserved bytes");
}

}  // namespace

int main() {
  TempDir dir;
  test_real_backing_files_blake3_and_tamper_detection(dir);
  test_tier_b_matrix_backing_ioctl_and_honest_fallbacks(dir);
  test_lower_bound_revocation_recall_budget_and_concurrency(dir);
  if (failures != 0) return 1;
  std::cout << "PERF-002 local-NVMe passthrough & Tier-B fallback contract passed\n";
  return 0;
}
