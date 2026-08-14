#include <harnessfs/client/supervisor/supervisor.hpp>

#include <algorithm>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <tuple>
#include <utility>
#include <vector>

namespace harnessfs::client::supervisor {
namespace {

bool valid(CacheKey key) {
  return key.object != 0 && key.generation != 0;
}

bool valid(CacheAuthority authority) {
  return authority.term != 0 && authority.session != 0 &&
         authority.fence != 0;
}

struct CacheKeyLess {
  bool operator()(CacheKey left, CacheKey right) const noexcept {
    return std::tuple{static_cast<int>(left.kind), left.object,
                      left.generation} <
           std::tuple{static_cast<int>(right.kind), right.object,
                      right.generation};
  }
};

}  // namespace

struct CapabilityCache::Impl {
  struct Entry {
    CapabilityGrant grant;
    bool recalling{};
  };

  core::Error invalidate(CacheKey key) {
    if (kernel == nullptr) return {ENODEV};
    const core::Error error = kernel->invalidate(key);
    if (inode_cache != nullptr) {
      inode_cache->invalidate(key.object, key.generation);
    }
    return error;
  }

  core::Error abort() {
    callback_healthy = false;
    entries.clear();
    pending_recall.reset();
    if (inode_cache != nullptr) inode_cache->clear();
    if (kernel == nullptr) return {ENODEV};
    const core::Error error = kernel->abort_connection();
    if (!error) connection_was_aborted = true;
    return error;
  }

  bool used(CacheKey key) const {
    return std::any_of(uses.begin(), uses.end(), [key](const auto& item) {
      return item.second == key;
    });
  }

  mutable std::mutex mutex;
  std::shared_ptr<KernelCacheControl> kernel;
  std::shared_ptr<core::InodeCache> inode_cache;
  std::map<CacheKey, Entry, CacheKeyLess> entries;
  std::map<std::uint64_t, CacheKey> uses;
  std::optional<std::pair<std::uint64_t, CacheKey>> pending_recall;
  CacheAuthority authority{};
  std::uint64_t next_ticket{1};
  std::uint64_t acknowledged{};
  bool callback_healthy{};
  bool connection_was_aborted{};
};

CapabilityCache::CapabilityCache(
    std::shared_ptr<KernelCacheControl> kernel,
    std::shared_ptr<core::InodeCache> inode_cache)
    : impl_(std::make_unique<Impl>()) {
  impl_->kernel = std::move(kernel);
  impl_->inode_cache = std::move(inode_cache);
}

CapabilityCache::~CapabilityCache() = default;
CapabilityCache::CapabilityCache(CapabilityCache&&) noexcept = default;
CapabilityCache& CapabilityCache::operator=(CapabilityCache&&) noexcept =
    default;

core::Error CapabilityCache::restore_callback(CacheAuthority authority) {
  if (!valid(authority)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (impl_->kernel == nullptr) return {ENODEV};
  if (impl_->callback_healthy) {
    return impl_->authority == authority ? core::Error{} : core::Error{EBUSY};
  }
  if (!impl_->uses.empty()) return {EBUSY};
  impl_->entries.clear();
  if (impl_->inode_cache != nullptr) impl_->inode_cache->clear();
  impl_->authority = authority;
  impl_->callback_healthy = true;
  impl_->connection_was_aborted = false;
  impl_->pending_recall.reset();
  // Recall sequence numbers belong to one callback channel.  Carrying an ACK
  // across a reconnect could make a new channel's first recall look like a
  // duplicate and leave its cache entry live.
  impl_->acknowledged = 0;
  return {};
}

core::Error CapabilityCache::install(const CapabilityGrant& grant,
                                     MonotonicTime now) {
  if (!valid(grant.key) || !valid(grant.authority) ||
      grant.expires_at <= now) {
    return {EINVAL};
  }
  std::lock_guard lock(impl_->mutex);
  if (!impl_->callback_healthy || impl_->connection_was_aborted) {
    return {ENOTCONN};
  }
  if (grant.authority != impl_->authority) return {ESTALE};
  const auto found = impl_->entries.find(grant.key);
  if (found != impl_->entries.end() && found->second.recalling) {
    return {EBUSY};
  }
  impl_->entries.insert_or_assign(grant.key, Impl::Entry{grant, false});
  return {};
}

core::Result<CacheUse> CapabilityCache::begin_use(CacheKey key,
                                                  MonotonicTime now) {
  if (!valid(key)) return core::Result<CacheUse>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  if (!impl_->callback_healthy || impl_->connection_was_aborted) {
    return core::Result<CacheUse>::failure(ENOTCONN);
  }
  const auto found = impl_->entries.find(key);
  if (found == impl_->entries.end()) {
    return core::Result<CacheUse>::failure(ENOENT);
  }
  if (found->second.recalling) {
    return core::Result<CacheUse>::failure(ESTALE);
  }
  if (found->second.grant.authority != impl_->authority) {
    return core::Result<CacheUse>::failure(ESTALE);
  }
  if (now >= found->second.grant.expires_at) {
    const core::Error invalidation = impl_->invalidate(key);
    impl_->entries.erase(found);
    if (invalidation) {
      const core::Error abort_error = impl_->abort();
      return core::Result<CacheUse>::failure(
          abort_error ? abort_error.number : invalidation.number);
    }
    return core::Result<CacheUse>::failure(ESTALE);
  }
  if (impl_->next_ticket == 0 ||
      impl_->next_ticket == std::numeric_limits<std::uint64_t>::max()) {
    return core::Result<CacheUse>::failure(EOVERFLOW);
  }
  const std::uint64_t ticket = impl_->next_ticket++;
  impl_->uses.emplace(ticket, key);
  return core::Result<CacheUse>::success({ticket, key});
}

core::Error CapabilityCache::finish_use(CacheUse use) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->uses.find(use.ticket);
  if (found == impl_->uses.end()) return {ENOENT};
  if (found->second != use.key) return {EINVAL};
  impl_->uses.erase(found);
  return {};
}

core::Error CapabilityCache::recall(std::uint64_t sequence, CacheKey key) {
  if (sequence == 0 || !valid(key)) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->callback_healthy || impl_->connection_was_aborted) {
    return {ENOTCONN};
  }
  if (sequence <= impl_->acknowledged) return {};
  if (impl_->pending_recall &&
      *impl_->pending_recall != std::pair{sequence, key}) {
    return {EBUSY};
  }
  impl_->pending_recall = std::pair{sequence, key};
  const auto found = impl_->entries.find(key);
  if (found != impl_->entries.end()) found->second.recalling = true;
  if (impl_->used(key)) return {EBUSY};

  const core::Error invalidation = impl_->invalidate(key);
  impl_->entries.erase(key);
  if (invalidation) {
    const core::Error abort_error = impl_->abort();
    return abort_error ? abort_error : invalidation;
  }
  impl_->acknowledged = sequence;
  impl_->pending_recall.reset();
  return {};
}

core::Result<std::size_t> CapabilityCache::expire(MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  if (!impl_->callback_healthy || impl_->connection_was_aborted) {
    return core::Result<std::size_t>::failure(ENOTCONN);
  }
  std::vector<CacheKey> expired;
  for (const auto& [key, entry] : impl_->entries) {
    if (now >= entry.grant.expires_at) expired.push_back(key);
  }
  for (CacheKey key : expired) {
    if (impl_->used(key)) {
      const core::Error abort_error = impl_->abort();
      return core::Result<std::size_t>::failure(
          abort_error ? abort_error.number : EIO);
    }
    const core::Error invalidation = impl_->invalidate(key);
    impl_->entries.erase(key);
    if (invalidation) {
      const core::Error abort_error = impl_->abort();
      return core::Result<std::size_t>::failure(
          abort_error ? abort_error.number : invalidation.number);
    }
  }
  return core::Result<std::size_t>::success(expired.size());
}

core::Error CapabilityCache::callback_lost() {
  std::lock_guard lock(impl_->mutex);
  if (!impl_->callback_healthy) return {};
  impl_->callback_healthy = false;
  bool incomplete = !impl_->uses.empty();
  core::Error first_error{};
  for (const auto& [key, entry] : impl_->entries) {
    (void)entry;
    const core::Error error = impl_->invalidate(key);
    if (error && !first_error) first_error = error;
  }
  impl_->entries.clear();
  impl_->pending_recall.reset();
  if (impl_->inode_cache != nullptr) impl_->inode_cache->clear();
  incomplete = incomplete || static_cast<bool>(first_error);
  if (!incomplete) return {};
  const core::Error abort_error = impl_->abort();
  return abort_error;
}

bool CapabilityCache::safe_to_serve() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->callback_healthy && !impl_->connection_was_aborted;
}

bool CapabilityCache::connection_aborted() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->connection_was_aborted;
}

std::uint64_t CapabilityCache::acknowledged_recall() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->acknowledged;
}

std::size_t CapabilityCache::size() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->entries.size();
}

std::size_t CapabilityCache::in_flight() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->uses.size();
}

struct FailStopSupervisor::Impl {
  core::Error advance(MonotonicTime now) {
    if (has_time && now < last_time) return {EINVAL};
    has_time = true;
    last_time = now;
    return {};
  }

  bool configuration_valid() const {
    return driver != nullptr && config.heartbeat_timeout != 0 &&
           config.request_timeout != 0;
  }

  core::Error schedule_restart(MonotonicTime now) {
    if (config.restart_backoff >
        std::numeric_limits<MonotonicTime>::max() - now) {
      state = SupervisorState::fail_stopped;
      return {EOVERFLOW};
    }
    restart_at = now + config.restart_backoff;
    state = SupervisorState::restart_wait;
    return {};
  }

  core::Error start_new(MonotonicTime now) {
    if (mount_epoch == std::numeric_limits<std::uint64_t>::max()) {
      state = SupervisorState::fail_stopped;
      return {EOVERFLOW};
    }
    auto started = driver->start_mount();
    if (!started) {
      const core::Error scheduled = schedule_restart(now);
      return scheduled ? scheduled : started.error();
    }
    if (started.value().process == 0 || started.value().connection == 0) {
      state = SupervisorState::fail_stopped;
      return {EPROTO};
    }
    ++mount_epoch;
    instance = started.value();
    heartbeat_at = now;
    requests.clear();
    state = SupervisorState::running;
    return {};
  }

  void count_eio_requests() {
    const std::size_t room =
        std::numeric_limits<std::size_t>::max() - failed_with_eio;
    failed_with_eio += std::min(room, requests.size());
    requests.clear();
  }

  core::Error fail_stop(RestartCause reason, MonotonicTime now,
                        bool child_is_gone) {
    if (!instance) return {ENOTCONN};
    cause = reason;
    const MountInstance failed = *instance;
    // This ordering is the core fail-stop invariant: the kernel connection is
    // fenced before either the old process is stopped or a new mount starts.
    const core::Error abort_error =
        driver->abort_connection(failed.connection);
    count_eio_requests();
    if (abort_error) {
      state = SupervisorState::fail_stopped;
      return abort_error;
    }
    if (!child_is_gone) {
      const core::Error stop_error = driver->stop_mount(failed);
      if (stop_error) {
        state = SupervisorState::fail_stopped;
        return stop_error;
      }
    }
    instance.reset();
    return schedule_restart(now);
  }

  core::Error verify_running(std::uint64_t epoch) const {
    if (epoch != mount_epoch) return {ESTALE};
    if (state != SupervisorState::running || !instance) return {ENOTCONN};
    return {};
  }

  mutable std::mutex mutex;
  std::shared_ptr<MountDriver> driver;
  SupervisorConfig config{};
  SupervisorState state{SupervisorState::stopped};
  RestartCause cause{RestartCause::none};
  std::optional<MountInstance> instance;
  std::map<std::uint64_t, MonotonicTime> requests;
  std::uint64_t mount_epoch{};
  MonotonicTime heartbeat_at{};
  MonotonicTime restart_at{};
  MonotonicTime last_time{};
  std::size_t failed_with_eio{};
  bool has_time{};
};

FailStopSupervisor::FailStopSupervisor(std::shared_ptr<MountDriver> driver,
                                       SupervisorConfig config)
    : impl_(std::make_unique<Impl>()) {
  impl_->driver = std::move(driver);
  impl_->config = config;
}

FailStopSupervisor::~FailStopSupervisor() = default;
FailStopSupervisor::FailStopSupervisor(FailStopSupervisor&&) noexcept =
    default;
FailStopSupervisor& FailStopSupervisor::operator=(
    FailStopSupervisor&&) noexcept = default;

core::Error FailStopSupervisor::start(MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  if (!impl_->configuration_valid()) return {EINVAL};
  if (impl_->state != SupervisorState::stopped) return {EALREADY};
  impl_->cause = RestartCause::none;
  return impl_->start_new(now);
}

core::Error FailStopSupervisor::stop(MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  if (impl_->state == SupervisorState::stopped) return {};
  if (impl_->state == SupervisorState::restart_wait) {
    impl_->state = SupervisorState::stopped;
    impl_->cause = RestartCause::none;
    return {};
  }
  if (impl_->state == SupervisorState::fail_stopped) return {EIO};
  if (!impl_->requests.empty()) return {EBUSY};
  const core::Error stop_error = impl_->driver->stop_mount(*impl_->instance);
  if (stop_error) {
    const core::Error abort_error =
        impl_->driver->abort_connection(impl_->instance->connection);
    if (abort_error) {
      impl_->state = SupervisorState::fail_stopped;
      return abort_error;
    }
    impl_->instance.reset();
    impl_->state = SupervisorState::stopped;
    return stop_error;
  }
  impl_->instance.reset();
  impl_->state = SupervisorState::stopped;
  impl_->cause = RestartCause::none;
  return {};
}

core::Error FailStopSupervisor::remount(MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  if (impl_->state != SupervisorState::running || !impl_->instance) {
    return {ENOTCONN};
  }
  if (!impl_->requests.empty()) return {EBUSY};
  const core::Error stop_error = impl_->driver->stop_mount(*impl_->instance);
  if (stop_error) {
    const core::Error abort_error =
        impl_->driver->abort_connection(impl_->instance->connection);
    if (abort_error) {
      impl_->state = SupervisorState::fail_stopped;
      return abort_error;
    }
    impl_->instance.reset();
    impl_->cause = RestartCause::requested;
    const core::Error scheduled = impl_->schedule_restart(now);
    return scheduled ? scheduled : stop_error;
  }
  impl_->instance.reset();
  impl_->cause = RestartCause::requested;
  return impl_->start_new(now);
}

core::Error FailStopSupervisor::heartbeat(std::uint64_t mount_epoch,
                                          MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  const core::Error state_error = impl_->verify_running(mount_epoch);
  if (state_error) return state_error;
  impl_->heartbeat_at = now;
  return {};
}

core::Error FailStopSupervisor::request_started(std::uint64_t mount_epoch,
                                                std::uint64_t request,
                                                MonotonicTime now) {
  if (request == 0) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  const core::Error state_error = impl_->verify_running(mount_epoch);
  if (state_error) return state_error;
  if (!impl_->requests.emplace(request, now).second) return {EALREADY};
  return {};
}

core::Error FailStopSupervisor::request_finished(std::uint64_t mount_epoch,
                                                 std::uint64_t request,
                                                 MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  const core::Error state_error = impl_->verify_running(mount_epoch);
  if (state_error) return state_error;
  if (impl_->requests.erase(request) == 0) return {ENOENT};
  return {};
}

core::Error FailStopSupervisor::callback_lost(std::uint64_t mount_epoch,
                                              MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  const core::Error state_error = impl_->verify_running(mount_epoch);
  if (state_error) return state_error;
  const core::Error stopped =
      impl_->fail_stop(RestartCause::callback_loss, now, false);
  if (stopped || impl_->restart_at > now) return stopped;
  return impl_->start_new(now);
}

core::Error FailStopSupervisor::child_exited(std::uint64_t mount_epoch,
                                             MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  const core::Error state_error = impl_->verify_running(mount_epoch);
  if (state_error) return state_error;
  const core::Error stopped =
      impl_->fail_stop(RestartCause::child_exit, now, true);
  if (stopped || impl_->restart_at > now) return stopped;
  return impl_->start_new(now);
}

core::Error FailStopSupervisor::poll(MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  const core::Error time_error = impl_->advance(now);
  if (time_error) return time_error;
  if (impl_->state == SupervisorState::restart_wait) {
    return now >= impl_->restart_at ? impl_->start_new(now) : core::Error{};
  }
  if (impl_->state != SupervisorState::running) {
    return impl_->state == SupervisorState::fail_stopped ? core::Error{EIO}
                                                         : core::Error{};
  }

  RestartCause reason = RestartCause::none;
  if (now - impl_->heartbeat_at >= impl_->config.heartbeat_timeout) {
    reason = RestartCause::heartbeat_timeout;
  } else {
    const bool hung = std::any_of(
        impl_->requests.begin(), impl_->requests.end(), [&](const auto& item) {
          return now - item.second >= impl_->config.request_timeout;
        });
    if (hung) reason = RestartCause::request_timeout;
  }
  if (reason == RestartCause::none) return {};
  const core::Error stopped = impl_->fail_stop(reason, now, false);
  if (stopped || impl_->restart_at > now) return stopped;
  return impl_->start_new(now);
}

SupervisorState FailStopSupervisor::state() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->state;
}

RestartCause FailStopSupervisor::last_restart_cause() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->cause;
}

std::uint64_t FailStopSupervisor::mount_epoch() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->mount_epoch;
}

std::optional<MountInstance> FailStopSupervisor::instance() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->instance;
}

std::size_t FailStopSupervisor::outstanding_requests() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->requests.size();
}

std::size_t FailStopSupervisor::requests_failed_with_eio() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->failed_with_eio;
}

}  // namespace harnessfs::client::supervisor
