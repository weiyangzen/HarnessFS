#include <harnessfs/client/core/mount.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {
namespace core = harnessfs::client::core;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    std::exit(1);
  }
}

struct GroupMockState {
  std::vector<std::uint32_t> groups;
  std::vector<int> return_sequence;
  int calls{};
  int last_size{-1};
  bool fail_if_called{false};
};

int mock_get_groups(void* user_data, int size, std::uint32_t* list) noexcept {
  auto* state = static_cast<GroupMockState*>(user_data);
  if (state == nullptr) return -EIO;
  if (state->fail_if_called) std::abort();
  const int idx = state->calls++;
  state->last_size = size;
  const int ret = idx < static_cast<int>(state->return_sequence.size())
                      ? state->return_sequence[static_cast<std::size_t>(idx)]
                      : static_cast<int>(state->groups.size());
  if (ret < 0) return ret;
  if (ret <= size && list != nullptr) {
    const int n = std::min(ret, static_cast<int>(state->groups.size()));
    for (int i = 0; i < n; ++i) list[i] = state->groups[static_cast<std::size_t>(i)];
  }
  return ret;
}

struct ReplyRecord {
  int last_error{};
  bool empty_called{false};
  bool other_called{false};
};

class MockReplySink final : public core::ReplySink {
 public:
  explicit MockReplySink(ReplyRecord& record) : record_(record) {}
  void error(int number) noexcept override { record_.last_error = number; }
  void entry(const core::Inode&) noexcept override { record_.other_called = true; }
  void attributes(const core::Inode&) noexcept override { record_.other_called = true; }
  void opened(const core::OpenReply&) noexcept override { record_.other_called = true; }
  void data(std::span<const std::byte>) noexcept override { record_.other_called = true; }
  void written(std::size_t) noexcept override { record_.other_called = true; }
  void empty() noexcept override { record_.empty_called = true; }

 private:
  ReplyRecord& record_;
};

class FakeSession final : public core::LowLevelSession {
 public:
  core::Error create(core::Dispatcher&, std::string_view) override {
    create_called = true;
    return {};
  }
  core::Error mount(std::string_view) override {
    mount_called = true;
    return {};
  }
  core::Error loop() override {
    std::unique_lock lock(mutex_);
    running_ = true;
    cv_.notify_all();
    cv_.wait(lock, [&] { return exit_; });
    exit_ = false;
    running_ = false;
    return {};
  }
  void request_exit() noexcept override {
    {
      std::lock_guard lock(mutex_);
      exit_ = true;
    }
    cv_.notify_all();
  }
  void unmount() noexcept override {}
  void destroy() noexcept override {}
  void wait_running() {
    std::unique_lock lock(mutex_);
    cv_.wait(lock, [&] { return running_; });
  }
  bool create_called{false};
  bool mount_called{false};

 private:
  std::mutex mutex_;
  std::condition_variable cv_;
  bool running_{false};
  bool exit_{false};
};

void test_null_ctx_fails_closed() {
  GroupMockState state;
  state.fail_if_called = true;
  core::CallerContext out{};
  expect(core::resolve_caller_context(nullptr, &mock_get_groups, &state, {}, out).number == EIO,
         "null fuse_req_ctx fails closed with EIO");
  expect(out.uid != 0 && out.gid != 0, "null ctx must never synthesize uid=0/gid=0");

  const core::RawFuseContext bad_uid{std::numeric_limits<std::uint32_t>::max(), 1000, 123, 022};
  expect(core::resolve_caller_context(&bad_uid, &mock_get_groups, &state, {}, out).number == EACCES,
         "UINT32_MAX uid fails closed");

  const core::RawFuseContext valid{1000, 1000, 42, 022};
  expect(core::resolve_caller_context(&valid, nullptr, nullptr, {}, out).number == EIO,
         "null get_groups fails closed");
}

void test_getgroups_capture() {
  const core::RawFuseContext raw{1000, 1000, 4321, 022};
  {
    GroupMockState state;
    core::CallerContext out{};
    expect(!core::resolve_caller_context(&raw, &mock_get_groups, &state, {}, out), "0 groups ok");
    expect(state.calls == 1 && out.supplementary_groups.empty(), "0 groups empty");
    expect(out.uid == 1000 && out.gid == 1000 && out.pid == 4321 && out.umask == 022,
           "scalar fields preserved");
  }
  {
    GroupMockState state;
    state.groups = {200, 10, 200, 50};
    core::CallerContext out{};
    expect(!core::resolve_caller_context(&raw, &mock_get_groups, &state, {}, out), "small list ok");
    expect(state.calls == 1 && out.supplementary_groups == std::vector<std::uint32_t>{10, 50, 200},
           "small list sorted/deduped");
  }
  {
    GroupMockState state;
    for (std::uint32_t i = 0; i < 80; ++i) state.groups.push_back(5000U - i);
    core::CallerContext out{};
    expect(!core::resolve_caller_context(&raw, &mock_get_groups, &state, {}, out), "80 groups ok");
    expect(state.calls == 2 && state.last_size == 80 && out.supplementary_groups.size() == 80,
           "heap growth captures all 80 groups");
    expect(out.supplementary_groups.front() == 4921 && out.supplementary_groups.back() == 5000,
           "large group list sorted");
  }
  {
    GroupMockState state;
    for (std::uint32_t i = 0; i < 48; ++i) state.groups.push_back(100U + i);
    state.return_sequence = {40, 48, 48};
    core::CallerContext out{};
    expect(!core::resolve_caller_context(&raw, &mock_get_groups, &state, {}, out), "retry ok");
    expect(state.calls == 3 && out.supplementary_groups.size() == 48, "concurrent growth captured");
  }
  {
    GroupMockState state;
    state.return_sequence = {40, 60, 80, 100, 120};
    core::CallerContext out{};
    expect(core::resolve_caller_context(&raw, &mock_get_groups, &state, {}, out).number == EAGAIN,
           "unbounded growth fails closed");
  }
  {
    GroupMockState state;
    state.return_sequence = {70000};
    core::CallerContext out{};
    expect(core::resolve_caller_context(&raw, &mock_get_groups, &state, {}, out).number == E2BIG,
           "excessive group count fails closed");
  }
  for (const int neg : {-EIO, -EPERM, -ENOSYS, std::numeric_limits<int>::min()}) {
    GroupMockState state;
    state.return_sequence = {neg};
    core::CallerContext out{};
    const int expected = (neg == std::numeric_limits<int>::min()) ? EIO : -neg;
    expect(core::resolve_caller_context(&raw, &mock_get_groups, &state, {}, out).number == expected,
           "negative getgroups fails closed");
    expect(out.uid != 0 && out.gid != 0, "negative getgroups never leaks uid=0");
  }
}

void test_access_returns_enosys() {
  expect(core::access_default_errno() == ENOSYS, "access_default_errno == ENOSYS");
  ReplyRecord record{};
  core::handle_access_request(core::Request(1, std::make_unique<MockReplySink>(record)));
  expect(record.last_error == ENOSYS && !record.empty_called && !record.other_called,
         "access replies ENOSYS and never empty");
}

void test_allow_other_and_uid_guards() {
  std::string opts;
  expect(!core::build_fuse_mount_options("/dev/hfs0", {}, opts), "default options build");
  expect(opts == "subtype=harnessfs,fsname=/dev/hfs0,default_permissions",
         "default options omit allow_other");
  for (const std::string_view bad_source : {
           std::string_view(""),
           std::string_view("a\0b", 3),
           std::string_view("a,b"),
           std::string_view("/mnt/evil\\"),
           std::string_view("foo\\000bar"),
           std::string_view("/mnt/a\nb"),
           std::string_view("/mnt/a\rb"),
       }) {
    opts = "stale";
    expect(core::build_fuse_mount_options(bad_source, {}, opts).number == EINVAL &&
               opts.empty(),
           "invalid source rejected with EINVAL and empty output");
  }

  core::MountOptions bad1{.allow_other = true};
  expect(core::validate_mount_options(bad1).number == EINVAL, "allow_other needs uid range");
  core::MountOptions bad2{.allow_other = true, .allowed_uid_range = core::UidRange{0, 65534}};
  expect(core::validate_mount_options(bad2).number == EINVAL, "0 in range needs root_squash");
  core::MountOptions good{.allow_other = true, .allowed_uid_range = core::UidRange{1000, 2000}};
  expect(!core::build_fuse_mount_options("/dev/hfs0", good, opts), "opt-in allow_other ok");
  expect(opts == "subtype=harnessfs,fsname=/dev/hfs0,default_permissions,allow_other",
         "opt-in allow_other appended");

  core::UidRange r{};
  expect(!core::parse_uid_range("1000:2000", r) && r == core::UidRange{1000, 2000}, "colon range");
  expect(!core::parse_uid_range("1000-2000", r) && r == core::UidRange{1000, 2000}, "hyphen range");
  expect(!core::parse_uid_range("1000", r) && r == core::UidRange{1000, 1000}, "single uid");
  for (const std::string_view bad :
       {"", "2000:1000", "-1:100", "1000:abc", "1000:", ":2000",
        "1000-2000-3000", "4294967295", "4294967296:4294967297", "+10:20"}) {
    expect(core::parse_uid_range(bad, r).number == EINVAL, "invalid uid range rejected");
  }

  core::MountOptions parsed{};
  const std::array<std::string_view, 3> a1{"--allow-other", "--allowed-uid-range", "1000:2000"};
  expect(!core::parse_mount_options(a1, parsed) && parsed.allow_other &&
             parsed.allowed_uid_range == core::UidRange{1000, 2000},
         "valid cli options parse");
  const std::array<std::string_view, 6> a2{
      "--allow-other", "--allowed-uid-range=0-65534", "--root-squash",
      "--squash-uid=65534", "--squash-gid", "65534"};
  expect(!core::parse_mount_options(a2, parsed) && parsed.root_squash, "root-squash parses");
  expect(core::parse_mount_options(std::array<std::string_view, 1>{"--allow-other"}, parsed).number == EINVAL,
         "--allow-other alone rejected");
  expect(core::parse_mount_options(std::array<std::string_view, 1>{"--bogus"}, parsed).number == EINVAL,
         "unknown flag rejected");
  expect(core::parse_mount_options(std::array<std::string_view, 3>{"--root-squash", "--squash-uid", "0"}, parsed).number == EINVAL,
         "--squash-uid 0 rejected");

  core::MountOptions range_opts{.allow_other = true,
      .allowed_uid_range = core::UidRange{1000, 2000}, .root_squash = true};
  GroupMockState state;
  state.groups = {1000, 42};
  core::CallerContext out{};
  for (const std::uint32_t uid : {0U, 999U, 2001U}) {
    const core::RawFuseContext ctx{uid, uid, 10, 0};
    expect(core::resolve_caller_context(&ctx, &mock_get_groups, &state, range_opts, out).number == EACCES,
           "uid outside allowed range rejected with EACCES");
  }
  const core::RawFuseContext ok_ctx{1000, 1000, 10, 0};
  expect(!core::resolve_caller_context(&ok_ctx, &mock_get_groups, &state, range_opts, out), "in-range ok");

  core::MountOptions squash_opts{.allow_other = true,
      .allowed_uid_range = core::UidRange{0, 65534}, .root_squash = true};
  GroupMockState rg;
  rg.groups = {0, 10, 0};
  const core::RawFuseContext rraw{0, 0, 11, 022};
  expect(!core::resolve_caller_context(&rraw, &mock_get_groups, &rg, squash_opts, out), "squash ok");
  expect(out.uid == 65534 && out.gid == 65534 &&
             out.supplementary_groups == std::vector<std::uint32_t>{10, 65534},
         "root uid/gid/groups squashed cleanly");
}

void test_timestamps_and_portable_stat() {
  using Timespec = struct timespec;
  std::int64_t ns = 0;
  expect(!core::timespec_to_ns(Timespec{0, 0}, ns) && ns == 0, "0 ns");
  expect(!core::timespec_to_ns(Timespec{-1, 999999999L}, ns) && ns == -1, "-1 ns");
  expect(!core::timespec_to_ns(Timespec{9223372036LL, 854775807L}, ns) &&
             ns == std::numeric_limits<std::int64_t>::max(), "INT64_MAX");
  expect(core::timespec_to_ns(Timespec{9223372036LL, 854775808L}, ns).number == EOVERFLOW, "INT64_MAX+1");
  expect(!core::timespec_to_ns(Timespec{-9223372037LL, 145224192L}, ns) &&
             ns == std::numeric_limits<std::int64_t>::min(), "INT64_MIN");
  expect(core::timespec_to_ns(Timespec{-9223372037LL, 145224191L}, ns).number == EOVERFLOW, "INT64_MIN-1");
  expect(core::timespec_to_ns(Timespec{std::numeric_limits<time_t>::max(), 0}, ns).number == EOVERFLOW,
         "max time_t overflow");
  expect(core::timespec_to_ns(Timespec{std::numeric_limits<time_t>::min(), 0}, ns).number == EOVERFLOW,
         "min time_t underflow");
  expect(core::timespec_to_ns(Timespec{10, -1}, ns).number == EINVAL, "neg tv_nsec");
  expect(core::timespec_to_ns(Timespec{10, 1000000000L}, ns).number == EINVAL, "big tv_nsec");

  for (const std::int64_t sample : {0LL, -1LL, -1000000001LL, 1234567890123456789LL,
                                    std::numeric_limits<std::int64_t>::min(),
                                    std::numeric_limits<std::int64_t>::max()}) {
    core::Inode inode{};
    inode.number = 42;
    inode.mode = S_IFREG | 0644;
    inode.links = 2;
    inode.size = 1234;
    inode.atime_ns = inode.mtime_ns = inode.ctime_ns = sample;
    struct stat st{};
    expect(!core::fill_stat_from_inode(inode, st), "fill_stat_from_inode ok");
    std::int64_t rt = 0;
    expect(!core::timespec_to_ns(core::stat_atime(st), rt) && rt == sample, "atime round-trip");
    expect(!core::timespec_to_ns(core::stat_mtime(st), rt) && rt == sample, "mtime round-trip");
    expect(!core::timespec_to_ns(core::stat_ctime(st), rt) && rt == sample, "ctime round-trip");
  }

  {
    core::Inode big_size{};
    big_size.mode = S_IFREG | 0644;
    big_size.size = static_cast<std::uint64_t>(std::numeric_limits<off_t>::max()) + 1ULL;
    struct stat st{};
    expect(core::fill_stat_from_inode(big_size, st).number == EOVERFLOW,
           "inode.size > off_t::max returns EOVERFLOW");
  }
  if constexpr (std::numeric_limits<std::uint32_t>::max() >
                static_cast<std::uint64_t>(std::numeric_limits<nlink_t>::max())) {
    core::Inode big_links{};
    big_links.mode = S_IFREG | 0644;
    big_links.links = static_cast<std::uint32_t>(std::numeric_limits<nlink_t>::max()) + 1U;
    struct stat st{};
    expect(core::fill_stat_from_inode(big_links, st).number == EOVERFLOW,
           "inode.links > nlink_t::max returns EOVERFLOW");
  }
  if constexpr (std::numeric_limits<std::uint32_t>::max() >
                static_cast<std::uint64_t>(std::numeric_limits<mode_t>::max())) {
    core::Inode ok_mode{};
    ok_mode.mode = static_cast<std::uint32_t>(std::numeric_limits<mode_t>::max());
    struct stat st{};
    expect(!core::fill_stat_from_inode(ok_mode, st),
           "inode.mode == mode_t::max succeeds");
    ok_mode.mode = static_cast<std::uint32_t>(std::numeric_limits<mode_t>::max()) + 1U;
    expect(core::fill_stat_from_inode(ok_mode, st).number == EOVERFLOW,
           "inode.mode > mode_t::max returns EOVERFLOW");
  }
  if constexpr (std::numeric_limits<std::uint64_t>::max() >
                static_cast<std::uint64_t>(std::numeric_limits<dev_t>::max())) {
    core::Inode ok_dev{};
    ok_dev.mode = S_IFREG | 0644;
    ok_dev.device = static_cast<std::uint64_t>(std::numeric_limits<dev_t>::max());
    struct stat st{};
    expect(!core::fill_stat_from_inode(ok_dev, st),
           "inode.device == dev_t::max succeeds");
    ok_dev.device = static_cast<std::uint64_t>(std::numeric_limits<dev_t>::max()) + 1ULL;
    expect(core::fill_stat_from_inode(ok_dev, st).number == EOVERFLOW,
           "inode.device > dev_t::max returns EOVERFLOW");
  }

  core::SetattrMask mask{};
  core::ModelSetattr changes{};
  struct stat bad_ts{};
  core::stat_atime(bad_ts) = Timespec{10000000000LL, 0};
  expect(core::populate_setattr_from_stat(bad_ts, mask.atime, mask, nullptr, changes).number == EOVERFLOW,
         "setattr overflow");
  struct stat zero_st{};
  const Timespec fake_now{1700000000LL, 123456789L};
  expect(!core::populate_setattr_from_stat(zero_st, mask.atime_now | mask.mtime_now, mask, &fake_now, changes) &&
             changes.values.atime_ns == 1700000000123456789LL &&
             changes.values.mtime_ns == 1700000000123456789LL,
         "ATIME_NOW/MTIME_NOW uses current time");
  expect(!core::populate_setattr_from_stat(zero_st, mask.atime_now, mask, nullptr, changes) &&
             changes.values.atime_ns > 1577836800000000000LL,
         "CLOCK_REALTIME works");
  expect(static_cast<off_t>(core::encode_readdir_offset(0x80000000ULL, 1)) >= 0 &&
             static_cast<off_t>(core::encode_readdir_offset(std::numeric_limits<std::uint64_t>::max(), 42)) >= 0,
         "readdir offset never negative");
}

void test_mount_lifecycle_and_canary() {
  auto model = std::make_shared<core::MemoryFileModel>();
  core::Dispatcher dispatcher(model);

  auto bad_fake = std::make_shared<FakeSession>();
  core::LowLevelMount bad_mount(dispatcher, core::MountOptions{.allow_other = true}, bad_fake);
  expect(bad_mount.start("/tmp/hfs-invalid").number == EINVAL && !bad_fake->create_called,
         "invalid MountOptions rejected before create/mount");

  auto bs_fake = std::make_shared<FakeSession>();
  core::LowLevelMount bs_fake_mount(dispatcher, bs_fake);
  expect(bs_fake_mount.start("/tmp/hfs_mnt_trailing_bs\\").number == EINVAL &&
             !bs_fake->create_called,
         "trailing backslash rejected with EINVAL before session->create");

  core::LowLevelMount bs_prod_mount(dispatcher);
  expect(bs_prod_mount.start("/tmp/hfs_mnt_trailing_bs\\").number == EINVAL,
         "LowLevelMount::start trailing backslash fails with EINVAL before ENOSYS");

#if !defined(__linux__)
  auto session = core::make_libfuse_session();
  expect(session && session->create(dispatcher, "/tmp/hfs-nonlinux").number == ENOSYS,
         "non-Linux make_libfuse_session returns ENOSYS");
#endif

  namespace fs = std::filesystem;
  const fs::path temp_root = fs::temp_directory_path() / ("hfs_canary_" + std::to_string(::getpid()));
  fs::remove_all(temp_root);
  const fs::path result_base = temp_root / "result_base";
  const fs::path poisoned_bin = temp_root / "poisoned_bin";
  const fs::path sentinel = temp_root / "SPAWNED_CHILD_PROCESS";
  fs::create_directories(result_base);
  fs::create_directories(poisoned_bin);

  for (const char* tool : {"sh", "bash", "tr", "awk", "readlink", "grep", "mkdir", "sleep"}) {
    std::ofstream out(poisoned_bin / tool);
    out << "#!/bin/sh\ntouch \"" << sentinel.string() << "\"\nexit 0\n";
    out.close();
    fs::permissions(poisoned_bin / tool, fs::perms::owner_all);
  }

  const char* prev_path = std::getenv("PATH");
  const std::string old_path = prev_path ? prev_path : "";
  const char* prev_rb = std::getenv("RESULT_BASE");
  const std::string old_rb = prev_rb ? prev_rb : "";
  const bool had_rb = (prev_rb != nullptr);
  ::setenv("PATH", (poisoned_bin.string() + ":" + old_path).c_str(), 1);
  ::setenv("RESULT_BASE", result_base.c_str(), 1);

  {
    auto fake = std::make_shared<FakeSession>();
    core::LowLevelMount mount(dispatcher, fake);
    expect(!mount.start("/tmp/hfs-canary"), "FakeSession mount starts");
    fake->wait_running();
    expect(mount.start("/tmp/hfs-canary-2").number == EBUSY, "double start returns EBUSY");
    expect(!mount.stop(), "FakeSession mount stops cleanly");
  }
  {
    core::LowLevelMount prod_mount(dispatcher);
    (void)prod_mount.start("/tmp/hfs-canary-prod");
    (void)prod_mount.stop();
  }

  ::setenv("PATH", old_path.c_str(), 1);
  if (had_rb) ::setenv("RESULT_BASE", old_rb.c_str(), 1);
  else ::unsetenv("RESULT_BASE");

  const bool spawned = fs::exists(sentinel);
  const bool marker = fs::exists(result_base / ".hfs-aggregate-summary-44");
  fs::remove_all(temp_root);
  expect(!spawned && !marker, "0 child processes and 0 RESULT_BASE markers");
}

}  // namespace

int main() {
  test_null_ctx_fails_closed();
  test_getgroups_capture();
  test_access_returns_enosys();
  test_allow_other_and_uid_guards();
  test_timestamps_and_portable_stat();
  test_mount_lifecycle_and_canary();
  std::cout << "client_mount_contract: ALL TESTS PASSED\n";
  return 0;
}
