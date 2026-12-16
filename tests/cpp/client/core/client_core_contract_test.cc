#include <harnessfs/client/core/core.hpp>
#include <harnessfs/client/core/mount.hpp>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
std::atomic<bool> g_count_new{false};
std::atomic<std::size_t> g_new_calls{0};
}  // namespace

void* operator new(std::size_t sz) {
  if (g_count_new.load(std::memory_order_relaxed)) {
    g_new_calls.fetch_add(1, std::memory_order_relaxed);
  }
  void* p = std::malloc(sz == 0 ? 1U : sz);
  if (!p) throw std::bad_alloc();
  return p;
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

namespace core = harnessfs::client::core;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

core::Bytes bytes(std::string_view value) {
  const auto* begin = reinterpret_cast<const std::byte*>(value.data());
  return {begin, begin + value.size()};
}

std::string text(std::span<const std::byte> value) {
  return {reinterpret_cast<const char*>(value.data()), value.size()};
}

enum class ReplyKind { none, error, entry, attributes, open, data, written, empty };

struct ReplyState {
  ReplyKind kind{ReplyKind::none};
  int calls{};
  int error{};
  core::Inode inode{};
  core::OpenReply opened{};
  core::Bytes data;
  std::size_t written{};
  double attr_ttl_s{-1.0};
  double entry_ttl_s{-1.0};
  core::ModelDirectoryPage dir_page{};
};

class RecordingReply final : public core::ReplySink {
 public:
  explicit RecordingReply(std::shared_ptr<ReplyState> state)
      : state_(std::move(state)) {}
  void set_cache_ttl(double attr_s, double entry_s) noexcept override {
    state_->attr_ttl_s = attr_s;
    state_->entry_ttl_s = entry_s;
  }
  void error(int number) noexcept override {
    state_->kind = ReplyKind::error;
    state_->error = number;
    ++state_->calls;
  }
  void entry(const core::Inode& inode) noexcept override {
    state_->kind = ReplyKind::entry;
    state_->inode = inode;
    ++state_->calls;
  }
  void attributes(const core::Inode& inode) noexcept override {
    state_->kind = ReplyKind::attributes;
    state_->inode = inode;
    ++state_->calls;
  }
  void opened(const core::OpenReply& reply) noexcept override {
    state_->kind = ReplyKind::open;
    state_->opened = reply;
    ++state_->calls;
  }
  void data(std::span<const std::byte> value) noexcept override {
    state_->kind = ReplyKind::data;
    state_->data.assign(value.begin(), value.end());
    ++state_->calls;
  }
  void written(std::size_t count) noexcept override {
    state_->kind = ReplyKind::written;
    state_->written = count;
    ++state_->calls;
  }
  void empty() noexcept override {
    state_->kind = ReplyKind::empty;
    ++state_->calls;
  }
  std::size_t directory_page(const core::ModelDirectoryPage& page,
                             std::size_t, bool) noexcept override {
    state_->kind = ReplyKind::empty;
    state_->dir_page = page;
    ++state_->calls;
    return page.entries.size();
  }

 private:
  std::shared_ptr<ReplyState> state_;
};

std::uint64_t next_request = 1;

std::pair<core::Request, std::shared_ptr<ReplyState>> request() {
  auto state = std::make_shared<ReplyState>();
  return {core::Request(next_request++, std::make_unique<RecordingReply>(state)),
          state};
}

core::Inode regular(std::uint64_t number = 7, std::uint64_t generation = 41,
                    std::uint64_t data_generation = 3) {
  return {number, generation, data_generation, 0,
          static_cast<std::uint32_t>(S_IFREG | 0640), 1000, 1000};
}

void file_round_trip_close_and_dispatcher_remount() {
  auto model = std::make_shared<core::MemoryFileModel>();
  const auto original = bytes("old generation");
  expect(!model->add_regular_file(1, "file", regular(), original),
         "model accepts a generation-bearing regular file");

  auto cache = std::make_shared<core::InodeCache>();
  core::Dispatcher first(model, cache);
  auto [lookup_request, lookup_reply] = request();
  first.lookup(std::move(lookup_request), 1, "file");
  expect(lookup_reply->kind == ReplyKind::entry &&
             lookup_reply->inode.number == 7 &&
             lookup_reply->inode.generation == 41,
         "low-level lookup returns the stable FUSE inode generation");
  auto [open_request, open_reply] = request();
  first.open(std::move(open_request), 7, O_RDWR | O_TRUNC);
  expect(open_reply->kind == ReplyKind::open && open_reply->calls == 1,
         "O_TRUNC open receives exactly one open reply");
  expect(!open_reply->opened.direct_io && !open_reply->opened.keep_cache,
         "ordinary kernel caching keeps shared mmap available");
  const std::uint64_t handle = open_reply->opened.handle;

  auto truncated = cache->find(7, 41);
  expect(truncated && truncated.value().size == 0 &&
             truncated.value().data_generation == 4,
         "O_TRUNC publishes an empty generation before open replies");

  auto [empty_request, empty_reply] = request();
  first.read(std::move(empty_request), 7, handle, 0, 100);
  expect(empty_reply->kind == ReplyKind::data && empty_reply->data.empty(),
         "newly truncated handle reads empty data");

  const auto replacement = bytes("hello model");
  auto [write_request, write_reply] = request();
  first.write(std::move(write_request), 7, handle, 0, replacement);
  expect(write_reply->kind == ReplyKind::written &&
             write_reply->written == replacement.size(),
         "regular handle stages the complete write");

  auto [own_read_request, own_read_reply] = request();
  first.read(std::move(own_read_request), 7, handle, 0, 100);
  expect(own_read_reply->kind == ReplyKind::data &&
             text(own_read_reply->data) == "hello model",
         "writer reads its private staged bytes");
  auto before_close = cache->find(7, 41);
  expect(before_close && before_close.value().data_generation == 4,
         "ordinary writes do not enter the shared cache before publication");

  auto [close_request, close_reply] = request();
  first.release(std::move(close_request), 7, handle);
  expect(close_reply->kind == ReplyKind::empty && close_reply->calls == 1 &&
             first.open_handles() == 0,
         "release closes its model token and consumes its handle");
  auto published = cache->find(7, 41);
  expect(published && published.value().data_generation == 5 &&
             published.value().size == replacement.size(),
         "close publishes exactly one newer data generation");

  core::Dispatcher remounted(model);
  auto [reopen_request, reopen_reply] = request();
  remounted.open(std::move(reopen_request), 7, O_RDONLY);
  expect(reopen_reply->kind == ReplyKind::open,
         "fresh dispatcher reopens the persisted model inode");
  auto [read_request, read_reply] = request();
  remounted.read(std::move(read_request), 7, reopen_reply->opened.handle, 0, 100);
  expect(read_reply->kind == ReplyKind::data &&
             text(read_reply->data) == "hello model",
         "fresh dispatcher reads the close-published bytes");
  auto stable = remounted.cache()->find(7, 41);
  expect(stable && stable.value().generation == 41 &&
             stable.value().data_generation == 5,
         "inode identity generation survives dispatcher remount");
  auto [final_close_request, final_close_reply] = request();
  remounted.release(std::move(final_close_request), 7,
                    reopen_reply->opened.handle);
  expect(final_close_reply->kind == ReplyKind::empty,
         "remounted read handle closes cleanly");
}

void request_ownership_and_errors_are_stable() {
  auto abandoned = std::make_shared<ReplyState>();
  {
    core::Request first(100, std::make_unique<RecordingReply>(abandoned));
    core::Request second(std::move(first));
    core::Request third(101, nullptr);
    third = std::move(second);
    expect(!first.pending() && !second.pending() && third.pending() &&
               third.id() == 100,
           "request ownership transfers without aliases");
  }
  expect(abandoned->kind == ReplyKind::error && abandoned->error == EIO &&
             abandoned->calls == 1,
         "abandoned request receives one deterministic EIO reply");

  auto completed = std::make_shared<ReplyState>();
  {
    core::Request value(102, std::make_unique<RecordingReply>(completed));
    value.reply_empty();
    value.reply_error(EINVAL);
  }
  expect(completed->kind == ReplyKind::empty && completed->calls == 1,
         "a terminal reply consumes request ownership exactly once");

  core::InodeCache cache;
  expect(!cache.remember(regular(9, 5, 4)), "cache accepts initial generation");
  expect(cache.remember(regular(9, 4, 99)).number == ESTALE,
         "older inode incarnation cannot replace a newer incarnation");
  expect(cache.remember(regular(9, 5, 3)).number == ESTALE,
         "older data generation cannot replace cached data");
  expect(!cache.remember(regular(9, 6, 1)),
         "new inode incarnation replaces the prior incarnation");
  expect(cache.find(9, 5).error().number == ESTALE && cache.find(9, 6),
         "cache lookup generation-checks every inode reference");
}

int direct_flag() {
#ifdef O_DIRECT
  return O_DIRECT;
#else
  return 040000;
#endif
}

void flags_append_sync_and_exclusive_writer() {
  auto model = std::make_shared<core::MemoryFileModel>();
  const auto initial = bytes("a");
  expect(!model->add_regular_file(1, "flags", regular(), initial),
         "flag-test file is added");
  core::Dispatcher dispatcher(model);

  const std::array<std::pair<int, int>, 3> unsupported{{
      {O_RDONLY | O_TRUNC, EINVAL},
      {O_RDONLY | O_DIRECTORY, ENOTDIR},
      {O_WRONLY | O_CREAT, EOPNOTSUPP},
  }};
  for (const auto& [flags, expected] : unsupported) {
    auto [open_request, reply] = request();
    dispatcher.open(std::move(open_request), 7, flags);
    expect(reply->kind == ReplyKind::error && reply->error == expected &&
               reply->calls == 1,
           "unsupported core open flag returns its documented errno");
    expect(!core::describe_open_error(expected).empty(),
           "unsupported flag errno has public documentation");
  }

  auto [writer_request, writer_reply] = request();
  dispatcher.open(std::move(writer_request), 7, O_RDWR | O_APPEND);
  auto [conflict_request, conflict_reply] = request();
  dispatcher.open(std::move(conflict_request), 7, O_WRONLY | O_NONBLOCK);
  expect(conflict_reply->kind == ReplyKind::error &&
             conflict_reply->error == EWOULDBLOCK,
         "nonblocking second writer is explicitly rejected");
  const auto suffix = bytes("b");
  auto [append_request, append_reply] = request();
  dispatcher.write(std::move(append_request), 7, writer_reply->opened.handle, 0,
                   suffix);
  expect(append_reply->kind == ReplyKind::written,
         "append handle accepts a write");
  auto [writer_close_request, writer_close_reply] = request();
  dispatcher.release(std::move(writer_close_request), 7,
                     writer_reply->opened.handle);
  expect(writer_close_reply->kind == ReplyKind::empty,
         "exclusive append writer closes");

  auto [sync_request, sync_reply] = request();
  dispatcher.open(std::move(sync_request), 7, O_RDWR | O_SYNC);
  const auto sync_bytes = bytes("z");
  auto [sync_write_request, sync_write_reply] = request();
  dispatcher.write(std::move(sync_write_request), 7, sync_reply->opened.handle,
                   0, sync_bytes);
  auto synchronized = dispatcher.cache()->find(7, 41);
  expect(sync_write_reply->kind == ReplyKind::written && synchronized &&
             synchronized.value().data_generation == 5,
         "O_SYNC write publishes and caches a new generation before reply");
  auto [sync_close_request, sync_close_reply] = request();
  dispatcher.release(std::move(sync_close_request), 7, sync_reply->opened.handle);
  expect(sync_close_reply->kind == ReplyKind::empty,
         "synchronous writer closes without a duplicate generation");

  auto [direct_req, direct_rep] = request();
  dispatcher.open(std::move(direct_req), 7, O_RDWR | direct_flag());
  expect(direct_rep->kind == ReplyKind::open &&
             direct_rep->opened.direct_io && !direct_rep->opened.keep_cache,
         "O_DIRECT open succeeds with direct_io=true and keep_cache=false");
  const auto direct_payload = bytes("direct-io");
  auto [dw_req, dw_rep] = request();
  dispatcher.write(std::move(dw_req), 7, direct_rep->opened.handle, 0, direct_payload);
  expect(dw_rep->kind == ReplyKind::written && dw_rep->written == direct_payload.size(),
         "O_DIRECT write succeeds");
  auto [dr_req, dr_rep] = request();
  dispatcher.read(std::move(dr_req), 7, direct_rep->opened.handle, 0, 32);
  expect(dr_rep->kind == ReplyKind::data && text(dr_rep->data) == "direct-io",
         "O_DIRECT read succeeds");
  auto [dc_req, dc_rep] = request();
  dispatcher.release(std::move(dc_req), 7, direct_rep->opened.handle);
  expect(dc_rep->kind == ReplyKind::empty, "O_DIRECT release succeeds");
}

class FakeSession final : public core::LowLevelSession {
 public:
  core::Error create(core::Dispatcher&, std::string_view) override {
    record("create");
    return {};
  }
  core::Error mount(std::string_view mountpoint) override {
    record(std::string("mount:") + std::string(mountpoint));
    return {};
  }
  core::Error loop() override {
    record("loop");
    std::unique_lock lock(mutex_);
    condition_.wait(lock, [&] { return exit_; });
    exit_ = false;
    return {};
  }
  void request_exit() noexcept override {
    {
      std::lock_guard lock(mutex_);
      events_.emplace_back("exit");
      exit_ = true;
    }
    condition_.notify_all();
  }
  void unmount() noexcept override { record("unmount"); }
  void destroy() noexcept override { record("destroy"); }
  std::vector<std::string> events() const {
    std::lock_guard lock(mutex_);
    return events_;
  }
  void wait_for_loop() {
    std::unique_lock lock(mutex_);
    condition_.wait(lock, [&] {
      return !events_.empty() && events_.back() == "loop";
    });
  }

 private:
  void record(std::string value) noexcept {
    {
      std::lock_guard lock(mutex_);
      events_.push_back(std::move(value));
    }
    condition_.notify_all();
  }
  mutable std::mutex mutex_;
  std::condition_variable condition_;
  std::vector<std::string> events_;
  bool exit_{};
};

void low_level_mount_lifecycle_remounts_in_order() {
  auto model = std::make_shared<core::MemoryFileModel>();
  core::Dispatcher dispatcher(model);
  auto session = std::make_shared<FakeSession>();
  core::LowLevelMount mount(dispatcher, session);
  expect(!mount.start("/first") && mount.state() == core::MountState::running,
         "low-level session creates, mounts, and starts its loop");
  session->wait_for_loop();
  expect(mount.start("/duplicate").number == EBUSY,
         "running mount cannot be mounted twice");
  expect(!mount.stop() && mount.state() == core::MountState::stopped,
         "stop exits, joins, unmounts, and destroys the session");
  expect(!mount.start("/second"),
         "destroyed low-level session can be created for remount");
  session->wait_for_loop();
  expect(!mount.stop(), "remounted low-level session stops cleanly");
  const std::vector<std::string> expected{
      "create", "mount:/first", "loop", "exit", "unmount", "destroy",
      "create", "mount:/second", "loop", "exit", "unmount", "destroy"};
  expect(session->events() == expected,
         "mount and remount preserve the complete libfuse lifecycle order");
  expect(static_cast<bool>(core::make_libfuse_session()),
         "production libfuse low-level backend is constructible");
  auto production = core::make_libfuse_session();
#if defined(__linux__)
  expect(!production->create(dispatcher, "/tmp/harnessfs-contract-source"),
         "installed libfuse accepts the low-level operations ABI");
#else
  expect(production->create(dispatcher, "/tmp/harnessfs-contract-source").number == ENOSYS,
         "non-Linux host reports ENOSYS for libfuse session");
#endif
  production->destroy();
}

void live_libfuse_round_trip_when_requested() {
  const char* enabled = std::getenv("HFS_FUSE_LIVE_MOUNT");
  if (enabled == nullptr || std::string_view(enabled) != "1") return;

  auto model = std::make_shared<core::MemoryFileModel>();
  expect(!model->add_regular_file(1, "live", regular(), {}),
         "live-mount file is added");
  core::Dispatcher dispatcher(model);
  core::LowLevelMount mount(dispatcher);
  std::array<char, 64> pattern{};
  constexpr std::string_view prefix = "/tmp/hfs-fuse-live-XXXXXX";
  std::copy(prefix.begin(), prefix.end(), pattern.begin());
  char* directory = ::mkdtemp(pattern.data());
  expect(directory != nullptr, "live-mount temporary directory is created");
  if (directory == nullptr) return;
  const std::string path = std::string(directory) + "/live";

  auto start_error = mount.start(directory);
  expect(!start_error, "libfuse mounts its low-level session on /dev/fuse");
  if (!start_error) {
    const int descriptor = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (descriptor < 0) {
      std::cerr << "live open errno=" << errno << '\n';
    }
    expect(descriptor >= 0, "kernel lookup and regular-file open dispatch");
    constexpr std::string_view payload = "live fuse bytes";
    if (descriptor >= 0) {
      expect(::write(descriptor, payload.data(), payload.size()) ==
                 static_cast<ssize_t>(payload.size()),
             "kernel write reaches the low-level dispatcher");
      expect(::fsync(descriptor) == 0,
             "kernel fsync publishes the model generation");
      expect(::close(descriptor) == 0,
             "kernel close flushes and releases the model handle");
    }
    expect(!mount.stop(), "live libfuse session unmounts and joins");
  }

  start_error = mount.start(directory);
  expect(!start_error, "live libfuse session remounts");
  if (!start_error) {
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    std::array<char, 32> output{};
    const ssize_t count = descriptor < 0 ? -1 : ::read(descriptor, output.data(),
                                                       output.size());
    if (descriptor < 0) {
      std::cerr << "live reopen errno=" << errno << '\n';
    } else if (count < 0) {
      std::cerr << "live read errno=" << errno << '\n';
    }
    expect(count == 15 && std::string_view(output.data(), 15) == "live fuse bytes",
           "remounted kernel path reads the published model generation");
    if (descriptor >= 0) (void)::close(descriptor);
    expect(!mount.stop(), "remounted live session stops cleanly");
  }
  expect(::rmdir(directory) == 0, "live-mount temporary directory is removed");
}

namespace cl = harnessfs::platform::cluster;
namespace pts = harnessfs::platform::ports;

class CountingFileModel final : public core::FileModel {
 public:
  explicit CountingFileModel(std::shared_ptr<core::FileModel> inner) : inner_(std::move(inner)) {}
  core::Result<core::Inode> lookup(std::uint64_t p, std::string_view n) override { ++lookup_calls; return inner_->lookup(p, n); }
  core::Result<core::Inode> getattr(std::uint64_t i) override { ++getattr_calls; return inner_->getattr(i); }
  core::Result<core::ModelOpen> open(std::uint64_t i, std::uint64_t g, int f) override { return inner_->open(i, g, f); }
  core::Result<core::ModelRead> read(std::uint64_t t, std::uint64_t o, std::size_t s) override { return inner_->read(t, o, s); }
  core::Result<core::ModelWrite> write(std::uint64_t t, std::uint64_t o, std::span<const std::byte> d, bool a, bool s) override { return inner_->write(t, o, d, a, s); }
  core::Result<core::Inode> flush(std::uint64_t t, bool d) override { return inner_->flush(t, d); }
  core::Result<core::Inode> close(std::uint64_t t) override { return inner_->close(t); }
  core::Result<core::Inode> unlink(std::uint64_t, std::string_view) override { return core::Result<core::Inode>::success(regular(7, 41, 3)); }
  core::Result<core::ModelDirectoryPage> directory_page(std::uint64_t i, std::uint64_t o, std::size_t m) override { return inner_->directory_page(i, o, m); }
  core::Result<core::ModelDirectory> directory(std::uint64_t i) override { return inner_->directory(i); }
  std::atomic<int> lookup_calls{0}, getattr_calls{0};
 private:
  std::shared_ptr<core::FileModel> inner_;
};

class MockAuthEnforcer final : public cl::PosixAuthEnforcer {
 public:
  template <class T> using CResult = cl::Result<T>;
  cl::Status check_access(const cl::CallerIdentity& c, const cl::InodeAuthMetadata& m, cl::AccessMask req) const noexcept override {
    if (c.uid == 0U) return cl::Status::success();
    std::uint8_t bits = 0;
    if (c.uid == m.uid) bits = static_cast<std::uint8_t>((m.mode >> 6U) & 7U);
    else {
      bool in_grp = (c.gid == m.gid);
      for (const auto sg : c.supplementary_groups) if (sg == m.gid) { in_grp = true; break; }
      bits = in_grp ? static_cast<std::uint8_t>((m.mode >> 3U) & 7U) : static_cast<std::uint8_t>(m.mode & 7U);
    }
    if ((bits & static_cast<std::uint8_t>(req)) == static_cast<std::uint8_t>(req)) return cl::Status::success();
    return cl::Status::failure(cl::ClusterError{cl::ClusterErrc::access_denied, EACCES, {}});
  }
  CResult<std::pair<std::uint32_t, std::uint32_t>> resolve_create_mode_and_gid(
      const cl::CallerIdentity& c, const cl::InodeAuthMetadata&, cl::InodeKind, std::uint32_t mode) const noexcept override {
    return CResult<std::pair<std::uint32_t, std::uint32_t>>::success({mode & 07777U, c.gid});
  }
  cl::Status check_chmod(const cl::CallerIdentity&, const cl::InodeAuthMetadata&, std::uint32_t&) const noexcept override { return cl::Status::success(); }
  cl::Status check_chown(const cl::CallerIdentity&, const cl::InodeAuthMetadata&, std::optional<std::uint32_t>, std::optional<std::uint32_t>, std::uint32_t&) const noexcept override { return cl::Status::success(); }
  cl::Status check_sticky_remove(const cl::CallerIdentity&, const cl::InodeAuthMetadata&, const cl::InodeAuthMetadata&) const noexcept override { return cl::Status::success(); }
  cl::Status check_xattr_set(const cl::CallerIdentity&, const cl::InodeAuthMetadata&, std::string_view, std::size_t, std::size_t, std::size_t, std::size_t, bool) const noexcept override { return cl::Status::success(); }
  cl::Status validate_acl(cl::InodeKind, cl::AclType, std::span<const cl::PosixAclEntry>) const noexcept override { return cl::Status::success(); }
};

class MockShadowHook final : public cl::VersionShadowHook {
 public:
  template <class T> using CResult = cl::Result<T>;
  static constexpr cl::InodeId kShadowDir = cl::kVirtualInodeBit | 1ULL, kShadowFile = cl::kVirtualInodeBit | 2ULL;
  bool is_shadow_entry_name(std::string_view name) const noexcept override { return name == cl::kShadowDirectoryName; }
  bool handles_inode(cl::InodeId ino) const noexcept override { return cl::is_virtual_inode(ino); }
  CResult<cl::ShadowInodeAttr> lookup(const cl::CallerIdentity&, cl::InodeId, std::string_view name) override {
    if (name == ".hfs") return CResult<cl::ShadowInodeAttr>::success({kShadowDir, 1, 0, static_cast<std::uint32_t>(S_IFDIR | 0555), 0, 0, 2});
    return CResult<cl::ShadowInodeAttr>::success({kShadowFile, 1, 6, static_cast<std::uint32_t>(S_IFREG | 0444), 0, 0, 1});
  }
  CResult<cl::ShadowInodeAttr> getattr(const cl::CallerIdentity&, cl::InodeId ino) override {
    return CResult<cl::ShadowInodeAttr>::success({ino, 1, 6, static_cast<std::uint32_t>(S_IFREG | 0444), 0, 0, 1});
  }
  CResult<cl::ShadowOpenResult> open(const cl::CallerIdentity&, cl::InodeId, bool w) override {
    return w ? CResult<cl::ShadowOpenResult>::failure({cl::ClusterErrc::read_only_fs, EROFS, {}})
             : CResult<cl::ShadowOpenResult>::success({77ULL, 1ULL, true});
  }
  CResult<std::vector<cl::Byte>> read(std::uint64_t, std::uint64_t, std::size_t) override {
    const std::string s = "shadow";
    return CResult<std::vector<cl::Byte>>::success(std::vector<cl::Byte>(
        reinterpret_cast<const std::uint8_t*>(s.data()), reinterpret_cast<const std::uint8_t*>(s.data() + s.size())));
  }
  CResult<std::vector<cl::ShadowDirEntry>> readdir(const cl::CallerIdentity&, cl::InodeId) override {
    return CResult<std::vector<cl::ShadowDirEntry>>::success({cl::ShadowDirEntry{"snap1", cl::ShadowInodeAttr{kShadowFile, 1, 6, static_cast<std::uint32_t>(S_IFREG | 0444)}}});
  }
  cl::Status release(std::uint64_t) override { return cl::Status::success(); }
  cl::Status ficlone(const cl::CallerIdentity&, cl::InodeId, cl::InodeId) override { ++ficlone_calls; return cl::Status::success(); }
  CResult<std::size_t> copy_file_range(const cl::CallerIdentity&, const cl::CopyFileRangeRequest& req) override { ++copy_calls; return CResult<std::size_t>::success(req.length); }
  int ficlone_calls{0}, copy_calls{0};
};

class MockCapPort final : public pts::CapabilityAuthPort {
 public:
  template <class T> using PResult = pts::Result<T>;
  pts::Status register_key_role(const pts::ScopedKeyDescriptor&) override { return pts::Status::success(); }
  pts::Status revoke_issuer(const pts::Digest256&, std::uint64_t) override { return pts::Status::success(); }
  PResult<pts::VerifiedCapabilityView> verify_capability(std::span<const pts::Byte>, std::uint64_t now_s, const pts::AuthorityScope&) override {
    pts::VerifiedCapabilityView v{}; v.verified = active; v.grant.expires_at_s = now_s + lease_remaining_s;
    return PResult<pts::VerifiedCapabilityView>::success(v);
  }
  pts::Status check_and_mark_replay(std::span<const pts::Byte, 16>, std::uint64_t, std::uint64_t) override { return pts::Status::success(); }
  PResult<harnessfs::format::DurableReceiptV2> sign_receipt_v2(const harnessfs::format::DurableReceiptV2&) override {
    return PResult<harnessfs::format::DurableReceiptV2>::failure({pts::PortErrc::unsupported_feature, ENOTSUP, 0, {}});
  }
  pts::Status verify_receipt_v2(const harnessfs::format::DurableReceiptV2&) const override { return pts::Status::success(); }
  pts::Status verify_quorum_cert_v21(const pts::QuorumCertVerifyInput&) const override { return pts::Status::success(); }
  pts::Status authorize_fenced_action(const pts::VerifiedCapabilityView&, pts::CapabilityOperation, std::uint64_t) const override {
    return active ? pts::Status::success() : pts::Status::failure({pts::PortErrc::stale_epoch, ESTALE, 0, {}});
  }
  pts::ReplayLedgerStats replay_stats() const noexcept override { return {}; }
  bool active{true};
  std::uint64_t lease_remaining_s{5};
};

void perf001_zero_alloc_cache_auth_shadow_ttl_and_forget() {
  {
    core::InodeCache cache; const auto sample = regular(7, 41, 3);
    expect(!cache.remember(sample), "pre-warm inode cache");
    g_new_calls.store(0, std::memory_order_relaxed); g_count_new.store(true, std::memory_order_release);
    auto ok = core::Result<core::Inode>::success(sample), err = core::Result<core::Inode>::failure(ENOENT);
    auto hit = cache.find(7, 41);
    g_count_new.store(false, std::memory_order_release);
    expect(ok.has_value() && !err.has_value() && hit.has_value() && g_new_calls.load(std::memory_order_relaxed) == 0U,
           "Result<Inode> and InodeCache::find perform 0 heap allocations");
  }
  {
    auto base = std::make_shared<core::MemoryFileModel>();
    expect(!base->add_regular_file(1, "cached", regular(7, 41, 3), bytes("abc")), "add file for cache read-through");
    auto counting = std::make_shared<CountingFileModel>(base);
    auto cache = std::make_shared<core::InodeCache>();
    core::Dispatcher disp(counting, cache);
    auto [l1_req, l1_rep] = request(); disp.lookup(std::move(l1_req), 1, "cached");
    expect(l1_rep->kind == ReplyKind::entry && counting->lookup_calls == 1, "first lookup hits model");
    auto [l2_req, l2_rep] = request(); disp.lookup(std::move(l2_req), 1, "cached");
    expect(l2_rep->kind == ReplyKind::entry && counting->lookup_calls == 1, "second lookup serves from active InodeCache::find_entry");
    auto [g1_req, g1_rep] = request(); disp.getattr(std::move(g1_req), 7);
    expect(g1_rep->kind == ReplyKind::attributes && counting->getattr_calls == 0, "getattr serves from active InodeCache::find_latest");
    expect(cache->nlookup_count(7) == 2U, "nlookup incremented twice");
    disp.forget(7, 1); expect(cache->nlookup_count(7) == 1U, "partial forget keeps cache");
    disp.forget(7, 1); expect(cache->nlookup_count(7) == 0U && !cache->find(7, 41), "final forget evicts inode from InodeCache");
    auto [g2_req, g2_rep] = request(); disp.getattr(std::move(g2_req), 7);
    expect(counting->getattr_calls == 1, "getattr misses after forget eviction");
    auto [u_req, u_rep] = request(); disp.unlink(std::move(u_req), 1, "cached");
    expect(u_rep->kind == ReplyKind::empty && !cache->find_entry(1, "cached"), "unlink invalidates dentry cache");
  }
  {
    auto model = std::make_shared<core::MemoryFileModel>();
    core::Inode group_file{11, 1, 1, 0, static_cast<std::uint32_t>(S_IFREG | 0640), 1000, 2000};
    expect(!model->add_regular_file(1, "sec", group_file, bytes("secret")), "add group-readable file");
    MockAuthEnforcer auth; MockShadowHook shadow; MockCapPort cap;
    core::DispatcherOptions opts{};
    opts.auth_enforcer = &auth; opts.version_shadow = &shadow; opts.capability_auth = &cap; opts.capability_token = {1U};
    opts.loop_policy.max_attr_ttl_s = 10.0; opts.loop_policy.max_entry_ttl_s = 10.0;
    core::Dispatcher disp(model, {}, std::move(opts));
    const cl::CallerIdentity allowed{1001, 3000, {2000}}, denied{1001, 3000, {4000}};
    auto [a_req, a_rep] = request(); disp.access(std::move(a_req), 11, allowed, 4);
    expect(a_rep->kind == ReplyKind::empty, "access() allows supplementary group member");
    auto [d_req, d_rep] = request(); disp.access(std::move(d_req), 11, denied, 4);
    expect(d_rep->kind == ReplyKind::error && d_rep->error == EACCES, "access() denies non-member with EACCES");
    auto [sl_req, sl_rep] = request(); disp.lookup(std::move(sl_req), 1, ".hfs", allowed);
    expect(sl_rep->kind == ReplyKind::entry && sl_rep->inode.number == MockShadowHook::kShadowDir, "VersionShadowHook intercepts .hfs lookup");
    auto [fc_req, fc_rep] = request(); disp.ficlone(std::move(fc_req), 11, 12, allowed);
    expect(fc_rep->kind == ReplyKind::empty && shadow.ficlone_calls == 1, "ficlone dispatches to VersionShadowHook");
    auto [cp_req, cp_rep] = request(); disp.copy_file_range(std::move(cp_req), {11, 0, 0, 12, 0, 0, 64, 0}, allowed);
    expect(cp_rep->kind == ReplyKind::written && cp_rep->written == 64U && shadow.copy_calls == 1, "copy_file_range dispatches to VersionShadowHook");
    cap.lease_remaining_s = 3;
    auto [ttl_req, ttl_rep] = request(); disp.getattr(std::move(ttl_req), 11, allowed);
    expect(ttl_rep->kind == ReplyKind::attributes && ttl_rep->attr_ttl_s > 0.0 && ttl_rep->attr_ttl_s <= 3.0, "capability-bounded TTL reflects active lease");
    cap.active = false;
    auto [exp_req, exp_rep] = request(); disp.getattr(std::move(exp_req), 11, allowed);
    expect(exp_rep->kind == ReplyKind::attributes && exp_rep->attr_ttl_s == 0.0, "expired/revoked capability drops TTL to 0.0");
  }
}

}  // namespace

int main() {
  file_round_trip_close_and_dispatcher_remount();
  request_ownership_and_errors_are_stable();
  flags_append_sync_and_exclusive_writer();
  low_level_mount_lifecycle_remounts_in_order();
  live_libfuse_round_trip_when_requested();
  perf001_zero_alloc_cache_auth_shadow_ttl_and_forget();
  if (failures != 0) {
    std::cerr << failures << " client core contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "client core and low-level FUSE lifecycle contract passed\n";
  return 0;
}
