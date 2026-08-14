#include <harnessfs/client/supervisor/supervisor.hpp>

#include <cerrno>
#include <cstdint>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace supervisor = harnessfs::client::supervisor;
namespace core = harnessfs::client::core;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expect_error(core::Error actual, int error, std::string_view message) {
  expect(actual.number == error, message);
}

template <class T>
void expect_error(const core::Result<T>& actual, int error,
                  std::string_view message) {
  expect(!actual && actual.error().number == error, message);
}

class FakeKernel final : public supervisor::KernelCacheControl {
 public:
  core::Error invalidate(supervisor::CacheKey key) noexcept override {
    events.push_back("invalidate:" + std::to_string(key.object));
    return key.object == failing_object ? core::Error{EIO} : core::Error{};
  }

  core::Error abort_connection() noexcept override {
    events.emplace_back("abort");
    return abort_fails ? core::Error{EIO} : core::Error{};
  }

  std::uint64_t failing_object{};
  bool abort_fails{};
  std::vector<std::string> events;
};

class FakeMountDriver final : public supervisor::MountDriver {
 public:
  core::Result<supervisor::MountInstance> start_mount() override {
    events.push_back("start:" + std::to_string(next));
    if (start_error != 0) {
      return core::Result<supervisor::MountInstance>::failure(start_error);
    }
    const std::uint64_t value = next++;
    return core::Result<supervisor::MountInstance>::success(
        {value, 100 + value});
  }

  core::Error stop_mount(supervisor::MountInstance instance) override {
    events.push_back("stop:" + std::to_string(instance.process));
    return {stop_error};
  }

  core::Error abort_connection(std::uint64_t connection) override {
    events.push_back("abort:" + std::to_string(connection));
    return {abort_error};
  }

  std::uint64_t next{1};
  int start_error{};
  int stop_error{};
  int abort_error{};
  std::vector<std::string> events;
};

void recall_drains_before_invalidation_and_ack() {
  auto kernel = std::make_shared<FakeKernel>();
  auto inode_cache = std::make_shared<core::InodeCache>();
  const core::Inode inode{7, 3, 9, 10, 0644, 1, 1};
  expect(!inode_cache->remember(inode), "core inode cache fixture is stored");
  supervisor::CapabilityCache cache(kernel, inode_cache);
  const supervisor::CacheAuthority authority{5, 8, 13};
  const supervisor::CacheKey key{
      supervisor::CapabilityKind::attributes, inode.number, inode.generation};
  expect(!cache.restore_callback(authority), "callback channel is established");
  expect(!cache.install({key, authority, 100}, 10),
         "term/session/fence-bound grant is installed");
  auto use = cache.begin_use(key, 20);
  expect(static_cast<bool>(use), "cache use begins before lease expiry");

  expect_error(cache.recall(1, key), EBUSY,
               "recall blocks behind in-flight cache use");
  expect(cache.acknowledged_recall() == 0 && kernel->events.empty(),
         "blocked recall neither invalidates early nor acknowledges");
  expect_error(cache.begin_use(key, 21), ESTALE,
               "recall immediately blocks new cache use");
  if (use) expect(!cache.finish_use(use.value()), "in-flight use drains");
  expect(!cache.recall(1, key), "retry completes the drained recall");
  expect(cache.acknowledged_recall() == 1 && cache.size() == 0 &&
             kernel->events == std::vector<std::string>{"invalidate:7"},
         "kernel invalidation precedes the recall ACK");
  expect_error(inode_cache->find(inode.number, inode.generation), ENOENT,
               "recall also invalidates user-space inode state");
  expect(!cache.recall(1, key), "duplicate callback delivery is idempotent");

  expect(!cache.callback_lost(), "drained callback channel closes safely");
  const supervisor::CacheAuthority replacement{6, 8, 14};
  expect(!cache.restore_callback(replacement),
         "replacement callback channel is established");
  expect(!cache.install({key, replacement, 200}, 30),
         "replacement channel installs fresh state");
  expect(!cache.recall(1, key) && cache.acknowledged_recall() == 1 &&
             kernel->events == std::vector<std::string>{"invalidate:7",
                                                        "invalidate:7"},
         "recall sequence restarts per channel without stale ACK aliasing");
}

void expired_and_wrong_authority_cache_is_never_served() {
  auto kernel = std::make_shared<FakeKernel>();
  supervisor::CapabilityCache cache(kernel);
  const supervisor::CacheAuthority authority{1, 2, 3};
  const supervisor::CacheKey key{supervisor::CapabilityKind::data, 8, 4};
  expect(!cache.restore_callback(authority), "expiry callback starts");
  expect_error(cache.install({key, {2, 2, 3}, 50}, 1), ESTALE,
               "grant from a different Raft term is rejected");
  expect(!cache.install({key, authority, 50}, 1),
         "current authority grant is accepted");
  expect_error(cache.begin_use(key, 50), ESTALE,
               "lease is unusable at its exact expiry boundary");
  expect(cache.size() == 0 &&
             kernel->events == std::vector<std::string>{"invalidate:8"},
         "expired cache is invalidated instead of served");

  const supervisor::CacheKey second{
      supervisor::CapabilityKind::lookup, 9, 1};
  expect(!cache.install({second, authority, 70}, 5),
         "second expiring grant is installed");
  auto expired = cache.expire(70);
  expect(expired && expired.value() == 1 && cache.size() == 0,
         "expiry sweep evicts every lease at its boundary");
}

void callback_loss_clears_state_and_aborts_uninvalidatable_access() {
  auto kernel = std::make_shared<FakeKernel>();
  auto inode_cache = std::make_shared<core::InodeCache>();
  const core::Inode inode{10, 2, 1, 0, 0600, 0, 0};
  expect(!inode_cache->remember(inode), "callback-loss inode is cached");
  supervisor::CapabilityCache cache(kernel, inode_cache);
  const supervisor::CacheAuthority authority{4, 5, 6};
  const supervisor::CacheKey key{
      supervisor::CapabilityKind::data, inode.number, inode.generation};
  expect(!cache.restore_callback(authority), "callback-loss channel starts");
  expect(!cache.install({key, authority, 100}, 0),
         "callback-loss grant is cached");
  auto use = cache.begin_use(key, 1);
  expect(static_cast<bool>(use), "passthrough-like access is in flight");

  expect(!cache.callback_lost(),
         "callback loss reaches a safe state via connection abort");
  expect(!cache.safe_to_serve() && cache.connection_aborted() &&
             cache.size() == 0 &&
             kernel->events ==
                 std::vector<std::string>{"invalidate:10", "abort"},
         "loss invalidates first and aborts access it cannot drain");
  expect_error(cache.begin_use(key, 2), ENOTCONN,
               "no cache can be served after callback loss");
  expect_error(inode_cache->find(inode.number, inode.generation), ENOENT,
               "callback loss clears all user-space inode state");
  expect_error(cache.restore_callback({5, 5, 7}), EBUSY,
               "new callback authority waits for old in-flight use to end");
  if (use) expect(!cache.finish_use(use.value()), "old access completes");
  expect(!cache.restore_callback({5, 5, 7}),
         "fresh authority reconnects only with an empty cache");
  expect(cache.safe_to_serve() && !cache.connection_aborted(),
         "reconnect starts from a clean safe cache");
  expect(cache.acknowledged_recall() == 0,
         "a new callback channel starts a new recall sequence");

  const supervisor::CacheKey failing{
      supervisor::CapabilityKind::attributes, 99, 1};
  expect(!cache.install({failing, {5, 5, 7}, 100}, 3),
         "failed-invalidation fixture is installed");
  kernel->failing_object = 99;
  expect(!cache.callback_lost(),
         "failed invalidation is contained by a successful abort");
  expect(cache.connection_aborted() && !cache.safe_to_serve(),
         "invalidation failure cannot leave cache service enabled");
}

void healthy_mount_and_planned_remount_complete() {
  auto driver = std::make_shared<FakeMountDriver>();
  supervisor::FailStopSupervisor mount(driver, {100, 20, 5});
  expect(!mount.start(0), "healthy mount starts");
  const std::uint64_t first_epoch = mount.mount_epoch();
  expect(first_epoch == 1 && mount.state() == supervisor::SupervisorState::running,
         "first mount receives a fencing epoch");
  expect(!mount.request_started(first_epoch, 1, 2),
         "healthy request is tracked");
  expect(!mount.request_finished(first_epoch, 1, 3),
         "healthy request completes");
  expect(!mount.heartbeat(first_epoch, 10), "healthy heartbeat advances");
  expect(!mount.poll(29) && mount.state() == supervisor::SupervisorState::running,
         "healthy mount stays running");

  expect(!mount.remount(30), "drained planned remount completes");
  const std::uint64_t second_epoch = mount.mount_epoch();
  expect(second_epoch == 2 &&
             driver->events == std::vector<std::string>{
                                   "start:1", "stop:1", "start:2"},
         "healthy remount orderly stops then starts a new instance");
  expect_error(mount.heartbeat(first_epoch, 31), ESTALE,
               "old mount epoch cannot heartbeat after remount");
  expect(!mount.stop(32), "healthy remount stops cleanly");
  expect(mount.state() == supervisor::SupervisorState::stopped &&
             !mount.transparent_takeover(),
         "supervisor explicitly makes no transparent takeover claim");
}

void hung_request_aborts_before_bounded_remount_and_reports_eio() {
  auto driver = std::make_shared<FakeMountDriver>();
  supervisor::FailStopSupervisor mount(driver, {100, 10, 5});
  expect(!mount.start(0), "hung-request mount starts");
  const std::uint64_t old_epoch = mount.mount_epoch();
  expect(!mount.request_started(old_epoch, 77, 1),
         "potentially hung request begins");
  expect(!mount.poll(10), "request is live before its exact deadline");
  expect(!mount.poll(11), "deadline triggers safe fail-stop transition");
  expect(mount.state() == supervisor::SupervisorState::restart_wait &&
             mount.last_restart_cause() ==
                 supervisor::RestartCause::request_timeout &&
             mount.requests_failed_with_eio() == 1 &&
             driver->events == std::vector<std::string>{
                                   "start:1", "abort:101", "stop:1"},
         "hung connection aborts before process stop and pending request EIO");
  expect(!mount.poll(15) &&
             mount.state() == supervisor::SupervisorState::restart_wait,
         "restart respects configured backoff");
  expect(!mount.poll(16) &&
             mount.state() == supervisor::SupervisorState::running &&
             mount.mount_epoch() == old_epoch + 1 &&
             driver->events.back() == "start:2",
         "bounded poll remounts with a new fencing epoch");
  expect_error(mount.request_finished(old_epoch, 77, 17), ESTALE,
               "late completion from the dead mount is fenced");
}

void callback_loss_child_exit_and_abort_failure_remain_fail_stop() {
  auto callback_driver = std::make_shared<FakeMountDriver>();
  supervisor::FailStopSupervisor callback_mount(callback_driver, {50, 50, 0});
  expect(!callback_mount.start(0), "callback supervisor starts");
  const auto callback_epoch = callback_mount.mount_epoch();
  expect(!callback_mount.callback_lost(callback_epoch, 1),
         "callback loss aborts and immediately remounts");
  expect(callback_mount.mount_epoch() == callback_epoch + 1 &&
             callback_mount.last_restart_cause() ==
                 supervisor::RestartCause::callback_loss &&
             callback_driver->events == std::vector<std::string>{
                                            "start:1", "abort:101", "stop:1",
                                            "start:2"},
         "callback-loss remount cannot precede kernel abort");

  auto death_driver = std::make_shared<FakeMountDriver>();
  supervisor::FailStopSupervisor death_mount(death_driver, {50, 50, 0});
  expect(!death_mount.start(0), "child-death supervisor starts");
  expect(!death_mount.child_exited(death_mount.mount_epoch(), 1),
         "dead child connection is aborted and remounted");
  expect(death_driver->events == std::vector<std::string>{
                                     "start:1", "abort:101", "start:2"},
         "already-dead child is not stopped again");

  auto failed_driver = std::make_shared<FakeMountDriver>();
  failed_driver->abort_error = EIO;
  supervisor::FailStopSupervisor failed_mount(failed_driver, {5, 5, 0});
  expect(!failed_mount.start(0), "abort-failure supervisor starts");
  expect_error(failed_mount.poll(5), EIO,
               "failed kernel abort surfaces EIO");
  expect(failed_mount.state() == supervisor::SupervisorState::fail_stopped &&
             failed_mount.mount_epoch() == 1 &&
             failed_driver->events ==
                 std::vector<std::string>{"start:1", "abort:101"},
         "uncertain abort never starts an unsafe replacement mount");
}

}  // namespace

int main() {
  recall_drains_before_invalidation_and_ack();
  expired_and_wrong_authority_cache_is_never_served();
  callback_loss_clears_state_and_aborts_uninvalidatable_access();
  healthy_mount_and_planned_remount_complete();
  hung_request_aborts_before_bounded_remount_and_reports_eio();
  callback_loss_child_exit_and_abort_failure_remain_fail_stop();
  if (failures != 0) {
    std::cerr << failures << " client supervisor contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "client supervisor contract passed\n";
  return 0;
}
