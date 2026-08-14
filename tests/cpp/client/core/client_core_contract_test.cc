#include <harnessfs/client/core/core.hpp>
#include <harnessfs/client/core/mount.hpp>

#include <array>
#include <cerrno>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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
};

class RecordingReply final : public core::ReplySink {
 public:
  explicit RecordingReply(std::shared_ptr<ReplyState> state)
      : state_(std::move(state)) {}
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

  const std::array<std::pair<int, int>, 4> unsupported{{
      {O_RDONLY | O_TRUNC, EINVAL},
      {O_RDONLY | O_DIRECTORY, ENOTDIR},
      {O_RDONLY | direct_flag(), EOPNOTSUPP},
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
  expect(!production->create(dispatcher, "/tmp/harnessfs-contract-source"),
         "installed libfuse accepts the low-level operations ABI");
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

}  // namespace

int main() {
  file_round_trip_close_and_dispatcher_remount();
  request_ownership_and_errors_are_stable();
  flags_append_sync_and_exclusive_writer();
  low_level_mount_lifecycle_remounts_in_order();
  live_libfuse_round_trip_when_requested();
  if (failures != 0) {
    std::cerr << failures << " client core contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "client core and low-level FUSE lifecycle contract passed\n";
  return 0;
}
