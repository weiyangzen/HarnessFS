#include <harnessfs/client/supervisor/supervisor.hpp>

#include <algorithm>
#include <cerrno>
#include <functional>
#include <limits>
#include <list>
#include <map>
#include <mutex>
#include <set>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace harnessfs::client::supervisor {
namespace {

constexpr std::size_t kEntryBudgetBytes = 128;
constexpr std::size_t kUseBudgetBytes = 64;
constexpr std::size_t kSupervisorRequestBudgetBytes = 96;

bool valid(CacheKey key) {
  return key.object != 0 && key.generation != 0;
}

bool valid(CacheAuthority authority) {
  return authority.term != 0 && authority.session != 0 &&
         authority.fence != 0;
}

// Ordered by (object, kind, generation) so per-inode invalidation and lookup
// can use entries.lower_bound({CapabilityKind::lookup, object, 0}) in O(log N + k_inode).
struct CacheKeyLess {
  bool operator()(CacheKey left, CacheKey right) const noexcept {
    return std::tuple{left.object, static_cast<int>(left.kind),
                      left.generation} <
           std::tuple{right.object, static_cast<int>(right.kind),
                      right.generation};
  }
};

struct CacheKeyHash {
  std::size_t operator()(CacheKey key) const noexcept {
    const std::size_t h1 = std::hash<std::uint64_t>{}(key.object);
    const std::size_t h2 = std::hash<std::uint64_t>{}(key.generation);
    const std::size_t h3 = std::hash<int>{}(static_cast<int>(key.kind));
    return h1 ^ (h2 << 1U) ^ (h3 << 2U);
  }
};

struct ExpiryLess {
  bool operator()(const std::pair<MonotonicTime, CacheKey>& left,
                  const std::pair<MonotonicTime, CacheKey>& right)
      const noexcept {
    if (left.first != right.first) return left.first < right.first;
    return CacheKeyLess{}(left.second, right.second);
  }
};

}  // namespace

struct CapabilityCache::Impl {
  struct Entry {
    CapabilityGrant grant;
    bool recalling{};
    std::size_t budget_bytes{};
  };

  struct UseRecord {
    CacheKey key;
    std::size_t budget_bytes{};
  };

  using EntryMap = std::map<CacheKey, Entry, CacheKeyLess>;

  ~Impl() {
    if (metrics_and_budget != nullptr && reserved_bytes > 0) {
      metrics_and_budget->memory_budget().release_bytes(reserved_bytes);
      reserved_bytes = 0;
    }
  }

  [[nodiscard]] bool try_reserve_budget(std::size_t bytes) noexcept {
    if (metrics_and_budget == nullptr || bytes == 0) return true;
    const auto st =
        metrics_and_budget->memory_budget().try_reserve_bytes(bytes);
    if (!st.ok()) return false;
    reserved_bytes += bytes;
    return true;
  }

  void release_budget(std::size_t bytes) noexcept {
    if (metrics_and_budget == nullptr || bytes == 0) return;
    const std::size_t drop = std::min(bytes, reserved_bytes);
    if (drop > 0) {
      metrics_and_budget->memory_budget().release_bytes(drop);
      reserved_bytes -= drop;
    }
  }

  EntryMap::iterator erase_entry(EntryMap::iterator it) {
    expiry_index.erase({it->second.grant.expires_at, it->first});
    const std::size_t charge = it->second.budget_bytes;
    auto next = entries.erase(it);
    release_budget(charge);
    return next;
  }

  void erase_entry_by_key(CacheKey key) {
    const auto it = entries.find(key);
    if (it != entries.end()) {
      (void)erase_entry(it);
    }
  }

  void clear_entries() {
    std::size_t total = 0;
    for (const auto& [_, entry] : entries) {
      total += entry.budget_bytes;
    }
    entries.clear();
    expiry_index.clear();
    release_budget(total);
  }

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
    clear_entries();
    pending_recall.reset();
    if (inode_cache != nullptr) inode_cache->clear();
    if (kernel == nullptr) return {ENODEV};
    const core::Error error = kernel->abort_connection();
    if (!error) connection_was_aborted = true;
    return error;
  }

  bool used(CacheKey key) const {
    return active_use_counts.find(key) != active_use_counts.end();
  }

  mutable std::mutex mutex;
  std::shared_ptr<KernelCacheControl> kernel;
  std::shared_ptr<core::InodeCache> inode_cache;
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  std::size_t reserved_bytes{0};
  EntryMap entries;
  std::set<std::pair<MonotonicTime, CacheKey>, ExpiryLess> expiry_index;
  std::unordered_map<std::uint64_t, UseRecord> uses;
  std::unordered_map<CacheKey, std::size_t, CacheKeyHash> active_use_counts;
  std::optional<std::pair<std::uint64_t, CacheKey>> pending_recall;
  CacheAuthority authority{};
  std::uint64_t next_ticket{1};
  std::uint64_t acknowledged{};
  bool callback_healthy{};
  bool connection_was_aborted{};
};

CapabilityCache::CapabilityCache(
    std::shared_ptr<KernelCacheControl> kernel,
    std::shared_ptr<core::InodeCache> inode_cache,
    platform::ports::MetricsAndBudgetPort* metrics_and_budget)
    : impl_(std::make_unique<Impl>()) {
  impl_->kernel = std::move(kernel);
  impl_->inode_cache = std::move(inode_cache);
  impl_->metrics_and_budget = metrics_and_budget;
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
  impl_->clear_entries();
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
  if (found != impl_->entries.end()) {
    if (found->second.recalling) return {EBUSY};
    if (found->second.grant.expires_at != grant.expires_at) {
      impl_->expiry_index.erase({found->second.grant.expires_at, grant.key});
      impl_->expiry_index.emplace(grant.expires_at, grant.key);
    }
    found->second.grant = grant;
    found->second.recalling = false;
    return {};
  }
  if (!impl_->try_reserve_budget(kEntryBudgetBytes)) {
    return {EAGAIN};
  }
  impl_->entries.emplace(grant.key,
                         Impl::Entry{grant, false, kEntryBudgetBytes});
  impl_->expiry_index.emplace(grant.expires_at, grant.key);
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
    (void)impl_->erase_entry(found);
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
  if (!impl_->try_reserve_budget(kUseBudgetBytes)) {
    return core::Result<CacheUse>::failure(EAGAIN);
  }
  const std::uint64_t ticket = impl_->next_ticket++;
  impl_->uses.emplace(ticket, Impl::UseRecord{key, kUseBudgetBytes});
  ++impl_->active_use_counts[key];
  return core::Result<CacheUse>::success({ticket, key});
}

core::Error CapabilityCache::finish_use(CacheUse use) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->uses.find(use.ticket);
  if (found == impl_->uses.end()) return {ENOENT};
  if (found->second.key != use.key) return {EINVAL};
  const std::size_t charge = found->second.budget_bytes;
  const auto count_it = impl_->active_use_counts.find(use.key);
  if (count_it != impl_->active_use_counts.end()) {
    if (count_it->second <= 1) {
      impl_->active_use_counts.erase(count_it);
    } else {
      --count_it->second;
    }
  }
  impl_->uses.erase(found);
  impl_->release_budget(charge);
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
  impl_->erase_entry_by_key(key);
  if (invalidation) {
    const core::Error abort_error = impl_->abort();
    return abort_error ? abort_error : invalidation;
  }
  impl_->acknowledged = sequence;
  impl_->pending_recall.reset();
  return {};
}

core::Error CapabilityCache::invalidate_inode(std::uint64_t object) {
  if (object == 0) return {EINVAL};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->callback_healthy || impl_->connection_was_aborted) {
    return {ENOTCONN};
  }
  bool busy = false;
  auto it = impl_->entries.lower_bound(
      CacheKey{CapabilityKind::lookup, object, 0});
  while (it != impl_->entries.end() && it->first.object == object) {
    if (impl_->used(it->first)) {
      it->second.recalling = true;
      busy = true;
      ++it;
      continue;
    }
    const CacheKey key = it->first;
    const core::Error invalidation = impl_->invalidate(key);
    it = impl_->erase_entry(it);
    if (invalidation) {
      const core::Error abort_error = impl_->abort();
      return abort_error ? abort_error : invalidation;
    }
  }
  return busy ? core::Error{EBUSY} : core::Error{};
}

core::Result<std::size_t> CapabilityCache::expire(MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  if (!impl_->callback_healthy || impl_->connection_was_aborted) {
    return core::Result<std::size_t>::failure(ENOTCONN);
  }
  std::size_t expired_count = 0;
  while (!impl_->expiry_index.empty() &&
         impl_->expiry_index.begin()->first <= now) {
    const CacheKey key = impl_->expiry_index.begin()->second;
    if (impl_->used(key)) {
      const core::Error abort_error = impl_->abort();
      return core::Result<std::size_t>::failure(
          abort_error ? abort_error.number : EIO);
    }
    const core::Error invalidation = impl_->invalidate(key);
    impl_->erase_entry_by_key(key);
    if (invalidation) {
      const core::Error abort_error = impl_->abort();
      return core::Result<std::size_t>::failure(
          abort_error ? abort_error.number : invalidation.number);
    }
    ++expired_count;
  }
  return core::Result<std::size_t>::success(expired_count);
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
  impl_->clear_entries();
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
  using RequestList = std::list<std::pair<std::uint64_t, MonotonicTime>>;

  ~Impl() { clear_requests(); }

  [[nodiscard]] bool try_reserve_budget(std::size_t bytes) noexcept {
    if (metrics_and_budget == nullptr || bytes == 0) return true;
    const auto st =
        metrics_and_budget->memory_budget().try_reserve_bytes(bytes);
    if (!st.ok()) return false;
    reserved_bytes += bytes;
    return true;
  }

  void release_budget(std::size_t bytes) noexcept {
    if (metrics_and_budget == nullptr || bytes == 0) return;
    const std::size_t drop = std::min(bytes, reserved_bytes);
    if (drop > 0) {
      metrics_and_budget->memory_budget().release_bytes(drop);
      reserved_bytes -= drop;
    }
  }

  void clear_requests() noexcept {
    const std::size_t count = request_fifo.size();
    request_fifo.clear();
    request_index.clear();
    release_budget(count * kSupervisorRequestBudgetBytes);
  }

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
    clear_requests();
    state = SupervisorState::running;
    return {};
  }

  void count_eio_requests() {
    const std::size_t room =
        std::numeric_limits<std::size_t>::max() - failed_with_eio;
    failed_with_eio += std::min(room, request_fifo.size());
    clear_requests();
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
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  std::size_t reserved_bytes{0};
  SupervisorState state{SupervisorState::stopped};
  RestartCause cause{RestartCause::none};
  std::optional<MountInstance> instance;
  RequestList request_fifo;
  std::unordered_map<std::uint64_t, RequestList::iterator> request_index;
  std::uint64_t mount_epoch{};
  MonotonicTime heartbeat_at{};
  MonotonicTime restart_at{};
  MonotonicTime last_time{};
  std::size_t failed_with_eio{};
  bool has_time{};
};

FailStopSupervisor::FailStopSupervisor(
    std::shared_ptr<MountDriver> driver, SupervisorConfig config,
    platform::ports::MetricsAndBudgetPort* metrics_and_budget)
    : impl_(std::make_unique<Impl>()) {
  impl_->driver = std::move(driver);
  impl_->config = config;
  impl_->metrics_and_budget = metrics_and_budget;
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
  if (!impl_->request_fifo.empty()) return {EBUSY};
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
  if (!impl_->request_fifo.empty()) return {EBUSY};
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
  if (impl_->request_index.find(request) != impl_->request_index.end()) {
    return {EALREADY};
  }
  if (!impl_->try_reserve_budget(kSupervisorRequestBudgetBytes)) {
    return {EAGAIN};
  }
  auto it = impl_->request_fifo.emplace(impl_->request_fifo.end(), request, now);
  impl_->request_index.emplace(request, it);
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
  const auto it = impl_->request_index.find(request);
  if (it == impl_->request_index.end()) return {ENOENT};
  impl_->request_fifo.erase(it->second);
  impl_->request_index.erase(it);
  impl_->release_budget(kSupervisorRequestBudgetBytes);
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
  } else if (!impl_->request_fifo.empty() &&
             now - impl_->request_fifo.front().second >=
                 impl_->config.request_timeout) {
    reason = RestartCause::request_timeout;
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
  return impl_->request_fifo.size();
}

std::size_t FailStopSupervisor::requests_failed_with_eio() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->failed_with_eio;
}

}  // namespace harnessfs::client::supervisor
