#include "io_uring.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace fast_path = harnessfs::client::fast_path;
namespace io_uring = harnessfs::client::io_uring;
namespace core = harnessfs::client::core;

namespace {

int failures = 0;
void expect(bool condition, std::string_view message) {
  if (!condition) { std::cerr << "IO_URING TEST FAIL: " << message << '\n'; ++failures; }
}

io_uring::Capabilities tier_c_supported() {
  return {{6, 14, 0}, {3, 18, 2}, true, true, true, true, true, 0};
}

class FakeSession final : public core::LowLevelSession {
 public:
  explicit FakeSession(int first_errno = 0) : first_errno_(first_errno) {}
  core::Error create(core::Dispatcher&, std::string_view) override {
    ++creates;
    return (first_errno_ != 0 && creates == 1) ? core::Error{first_errno_} : core::Error{};
  }
  core::Error mount(std::string_view) override { return {}; }
  core::Error loop() override { return {}; }
  void request_exit() noexcept override {}
  void unmount() noexcept override {}
  void destroy() noexcept override { ++destroys; }
  int creates{}, destroys{};

 private:
  int first_errno_{0};
};

void test_tier_c_capability_matrix_and_init_negotiation() {
  expect(io_uring::parse_kernel_version("6.14.0-28-generic") == io_uring::KernelVersion{6, 14, 0},
         "kernel release parser ignores distro suffix");
  expect(io_uring::parse_libfuse_version("3.18.2") == io_uring::LibfuseVersion{3, 18, 2},
         "libfuse release parser handles required patch version");

  const auto c_sel = io_uring::select_backend(tier_c_supported());
  expect(c_sel.accelerated() &&
             io_uring::format_status_reason(c_sel, true) ==
                 "tier=tier-c;transport=io_uring;passthrough=on;io_uring=on",
         "Tier-C Linux 6.14 + passthrough formats full status telemetry");

  auto tier_a = tier_c_supported();
  tier_a.kernel = {6, 8, 0};
  const auto a_sel = io_uring::select_backend(tier_a);
  expect(!a_sel.accelerated() && a_sel.failure == io_uring::CapabilityFailure::kernel_too_old &&
             io_uring::format_status_reason(a_sel, false) ==
                 "tier=tier-a;transport=dev_fuse;io_uring=off:kernel<6.14",
         "Ubuntu 24.04 Linux 6.8 falls back to Tier-A with explicit reason");

  auto tier_b = tier_c_supported();
  tier_b.kernel = {6, 9, 2};
  const auto b_plan = fast_path::make_dispatch_plan(tier_b, true, true);
  expect(b_plan.tier() == fast_path::TransportTier::tier_b_passthrough &&
             b_plan.status_reason() == "tier=tier-b;transport=dev_fuse;passthrough=on;io_uring=off:kernel<6.14",
         "Linux 6.9 with passthrough selects Tier-B with io_uring=off:kernel<6.14");

  auto old_fuse = tier_c_supported();
  old_fuse.libfuse = {3, 18, 1};
  expect(io_uring::select_backend(old_fuse).failure == io_uring::CapabilityFailure::libfuse_too_old,
         "libfuse < 3.18.2 is rejected");

  auto no_cfg = tier_c_supported();
  no_cfg.config_fuse_io_uring = false;
  expect(io_uring::select_backend(no_cfg).failure == io_uring::CapabilityFailure::config_fuse_io_uring_disabled,
         "CONFIG_FUSE_IO_URING=n is rejected with explicit reason");

  auto eperm_caps = tier_c_supported();
  eperm_caps.io_uring = false;
  eperm_caps.probe_errno = EPERM;
  expect(io_uring::describe(io_uring::select_backend(eperm_caps).failure) == "io_uring=off:eperm",
         "seccomp/sysctl EPERM reports io_uring=off:eperm");
  expect(io_uring::select_backend(tier_c_supported(), false).failure == io_uring::CapabilityFailure::disabled,
         "explicit policy disable reports disabled");

  std::uint64_t want = 0x7ULL;
  const auto neg_ok = io_uring::negotiate_fuse_init_flags(
      io_uring::kFuseCapIoUring | 0xffULL, want, tier_c_supported(), true);
  expect(neg_ok.accelerated() && (want & io_uring::kFuseCapIoUring) != 0ULL,
         "FUSE_INIT enables FUSE_CAP_IO_URING when Tier-C and kernel capable");

  std::uint64_t want_strip = io_uring::kFuseCapIoUring | 0x3ULL;
  const auto neg_nocap = io_uring::negotiate_fuse_init_flags(0xffULL, want_strip, tier_c_supported(), true);
  expect(!neg_nocap.accelerated() && (want_strip & io_uring::kFuseCapIoUring) == 0ULL &&
             neg_nocap.failure == io_uring::CapabilityFailure::config_fuse_io_uring_disabled,
         "FUSE_INIT strips FUSE_CAP_IO_URING when kernel conn_capable lacks bit");
}

void test_sqe128_poison_bytes_memcpy_and_fixed_slots() {
  expect(io_uring::Ring::open_simulated(0).second == EINVAL, "0-entry ring rejected with EINVAL");
  auto [ring, open_err] = io_uring::Ring::open_simulated(8);
  expect(open_err == 0 && ring && ring->valid() && ring->sqe_stride() == 128U && ring->capacity() == 8U,
         "simulated 128B-SQE ring opens with 8 fixed pre-allocated slots");
  if (!ring) return;

  std::array<std::byte, 64> hdr_buf{};
  std::array<std::byte, 256> pay_buf{};
  const io_uring::FuseBufferPair bufs{hdr_buf.data(), 64U, pay_buf.data(), 256U};
  std::vector<std::uint64_t> tags;
  tags.reserve(8);

  ring->poison_sqe_region(0xA5U);
  expect(ring->submit_register(42, 0U, bufs) == 0, "submit_register on queue 0 succeeds");
  tags.push_back(*ring->last_submitted_user_data());
  const auto sqe0 = ring->inspect_sqe_bytes(0);
  expect(sqe0.size() == 128U, "SQE slot 0 spans 128 bytes");
  bool tail_zero = true;
  for (std::size_t i = 64U; i < 128U; ++i) if (sqe0[i] != std::byte{0}) tail_zero = false;
  expect(tail_zero, "poison-byte test: bytes [64..127] of 128B SQE are strictly 0x00");
  expect(static_cast<std::uint8_t>(sqe0[0]) == io_uring::kIoringOpUringCmd, "opcode is IORING_OP_URING_CMD");

  ring->poison_sqe_region(0xFFU);
  constexpr std::uint64_t kCommitId = 0xdeadbeefcafebabeULL;
  expect(ring->submit_commit_and_fetch(42, 0U, kCommitId, bufs) == 0, "commit_and_fetch qid=0 succeeds");
  tags.push_back(*ring->last_submitted_user_data());
  const auto sqe1 = ring->inspect_sqe_bytes(1);
  bool sqe1_zero = true;
  for (std::size_t i = 64U; i < 128U; ++i) if (sqe1[i] != std::byte{0}) sqe1_zero = false;
  expect(sqe1_zero, "commit_and_fetch SQE bytes [64..127] are strictly 0x00");
  io_uring::FuseUringCmdReq decoded_cmd{};
  std::memcpy(&decoded_cmd, sqe1.data() + io_uring::kSqeCmdOffset, sizeof(decoded_cmd));
  expect(decoded_cmd.flags == 0ULL && decoded_cmd.commit_id == kCommitId && decoded_cmd.qid == 0U,
         "std::memcpy round-trips FuseUringCmdReq without strict-aliasing UB");

  ring->poison_sqe_region(0xCCU);
  expect(ring->submit_commit_and_fetch(42, 0x1234U, 99ULL, bufs) == 0, "commit_and_fetch qid=0x1234 succeeds");
  tags.push_back(*ring->last_submitted_user_data());
  const auto sqe2 = ring->inspect_sqe_bytes(2);
  std::memcpy(&decoded_cmd, sqe2.data() + io_uring::kSqeCmdOffset, sizeof(decoded_cmd));
  bool pad_zero = true;
  for (std::size_t i = 66U; i < 128U; ++i) if (sqe2[i] != std::byte{0}) pad_zero = false;
  expect(decoded_cmd.qid == 0x1234U && pad_zero, "non-zero qid preserves 0x00 across [66..127]");

  for (unsigned k = 3U; k < 8U; ++k) {
    expect(ring->submit_register(42, 0U, bufs) == 0, "fill fixed slot");
    tags.push_back(*ring->last_submitted_user_data());
  }
  expect(ring->in_flight() == 8U && ring->submit_register(42, 0U, bufs) == EBUSY,
         "saturated fixed-slot ring returns EBUSY without heap allocation");
  expect(ring->submit(0U) == 0, "submit flushes SQ tail");

  for (std::uint64_t ud : tags) {
    expect(ring->complete_simulated(ud, 64) == 0, "inject CQE");
    const auto c = ring->wait();
    expect(c && c->user_data == ud && c->result == 64, "wait() retires matching fixed slot");
  }
  expect(ring->in_flight() == 0U, "all 8 slots returned to free stack");

  for (int iter = 0; iter < 1024; ++iter) {
    expect(ring->submit_commit_and_fetch(42, 0U, static_cast<std::uint64_t>(iter), bufs) == 0, "recycle enqueue");
    const auto ud = *ring->last_submitted_user_data();
    expect(ring->submit(0U) == 0 && ring->complete_simulated(ud, 0) == 0 && ring->wait().has_value(), "recycle wait");
  }
  expect(ring->in_flight() == 0U, "0 slots in flight after 1024 cycles");
}

void test_session_fallback_and_tsan_concurrent_getenv() {
  auto model = std::make_shared<core::MemoryFileModel>();
  core::Dispatcher dispatcher(model);

  auto fake_ok = std::make_shared<FakeSession>();
  fast_path::SessionOptions opts_c{true, true, 16U, [](unsigned n) { return io_uring::Ring::open_simulated(n); }};
  fast_path::Session sess_c(fake_ok, tier_c_supported(), opts_c);
  expect(!sess_c.create(dispatcher, "harness") && sess_c.backend() == fast_path::Backend::io_uring &&
             sess_c.tier() == fast_path::TransportTier::tier_c_io_uring && sess_c.has_active_ring(),
         "Tier-C session activates io_uring transport without setenv");
  sess_c.destroy();
  expect(!sess_c.has_active_ring(), "destroy releases active io_uring ring");

  auto fake_b = std::make_shared<FakeSession>();
  fast_path::SessionOptions opts_ep = opts_c;
  opts_ep.ring_opener = [](unsigned) { return std::pair<std::unique_ptr<io_uring::Ring>, int>{nullptr, EPERM}; };
  fast_path::Session sess_ep(fake_b, tier_c_supported(), opts_ep);
  expect(!sess_ep.create(dispatcher, "harness") && sess_ep.backend() == fast_path::Backend::dev_fuse &&
             sess_ep.tier() == fast_path::TransportTier::tier_b_passthrough &&
             sess_ep.status_reason() == "tier=tier-b;transport=dev_fuse;passthrough=on;io_uring=off:eperm",
         "Ring::open EPERM transparently downgrades Tier-C -> Tier-B");
  sess_ep.destroy();

  auto fake_en = std::make_shared<FakeSession>(ENOSYS);
  fast_path::SessionOptions opts_en{true, false, 16U, [](unsigned n) { return io_uring::Ring::open_simulated(n); }};
  fast_path::Session sess_en(fake_en, tier_c_supported(), opts_en);
  expect(!sess_en.create(dispatcher, "harness") && sess_en.backend() == fast_path::Backend::dev_fuse &&
             sess_en.tier() == fast_path::TransportTier::tier_a_dev_fuse &&
             fake_en->creates == 2 && fake_en->destroys == 1 &&
             sess_en.status_reason() == "tier=tier-a;transport=dev_fuse;io_uring=off:enosys",
         "semantic ENOSYS tears down attempt and retries on Tier-A /dev/fuse");
  sess_en.destroy();

  std::atomic<bool> stop{false};
  std::atomic<std::size_t> env_reads{0};
  std::vector<std::thread> readers;
  for (int i = 0; i < 4; ++i) {
    readers.emplace_back([&]() {
      while (!stop.load(std::memory_order_relaxed)) {
        const char* p = std::getenv("PATH");
        (void)std::getenv("FUSE_URING_ENABLE");
        if (p && p[0] != '\0') env_reads.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  std::vector<std::thread> creators;
  for (int t = 0; t < 4; ++t) {
    creators.emplace_back([&, t]() {
      auto lm = std::make_shared<core::MemoryFileModel>();
      core::Dispatcher ld(lm);
      for (int k = 0; k < 150; ++k) {
        auto fs = std::make_shared<FakeSession>((k + t) % 3 == 0 ? EOPNOTSUPP : 0);
        fast_path::SessionOptions so{k % 4 != 0, false, 16U,
                                     [](unsigned n) { return io_uring::Ring::open_simulated(n); }};
        fast_path::Session s(fs, tier_c_supported(), so);
        (void)s.create(ld, "tsan_harness");
        s.destroy();
      }
    });
  }
  for (auto& c : creators) c.join();
  stop.store(true, std::memory_order_relaxed);
  for (auto& r : readers) r.join();
  expect(env_reads.load() > 0, "concurrent getenv() threads executed under TSan");
}

}  // namespace

int main() {
  test_tier_c_capability_matrix_and_init_negotiation();
  test_sqe128_poison_bytes_memcpy_and_fixed_slots();
  test_session_fallback_and_tsan_concurrent_getenv();
  if (failures != 0) return 1;
  std::cout << "PERF-002 Tier-C io_uring SQE128, fixed-slot & fallback contract passed\n";
  return 0;
}
