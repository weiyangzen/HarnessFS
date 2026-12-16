#include <harnessfs/client/locking/locking.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <deque>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace harnessfs::client::locking {
namespace {

constexpr std::size_t kInodeShardCount = 64;
constexpr std::size_t kRequestShardCount = 64;
constexpr std::size_t kRequestBudgetBytes = 128;

struct Interval {
  std::uint64_t start{};
  std::optional<std::uint64_t> end;
};

core::Result<Interval> normalize(ByteRange range) {
  if (range.length == 0) {
    return core::Result<Interval>::success({range.start, std::nullopt});
  }
  if (range.start >
      std::numeric_limits<std::uint64_t>::max() - range.length) {
    return core::Result<Interval>::failure(EOVERFLOW);
  }
  return core::Result<Interval>::success(
      {range.start, range.start + range.length});
}

ByteRange external(Interval range) {
  return {range.start, range.end ? *range.end - range.start : 0};
}

bool ends_before(const Interval& left, const Interval& right) {
  return left.end && *left.end <= right.start;
}

bool overlaps(const Interval& left, const Interval& right) {
  return !ends_before(left, right) && !ends_before(right, left);
}

bool touches(const Interval& left, const Interval& right) {
  return !left.end || right.start <= *left.end;
}

Interval joined(const Interval& left, const Interval& right) {
  if (!left.end || !right.end) return {left.start, std::nullopt};
  return {left.start, std::max(*left.end, *right.end)};
}

bool valid_file(FileIdentity file) {
  return file.inode != 0 && file.generation != 0;
}

struct FileIdentityHash {
  std::size_t operator()(FileIdentity file) const noexcept {
    const std::size_t h1 = std::hash<std::uint64_t>{}(file.inode);
    const std::size_t h2 = std::hash<std::uint64_t>{}(file.generation);
    return h1 ^ (h2 << 1U);
  }
};

}  // namespace

struct SessionLockManager::Impl {
  enum class SessionState : std::uint8_t { connected, grace, fenced };

  struct SessionEntry {
    mutable std::shared_mutex mu;
    std::atomic<SessionState> atomic_state{SessionState::connected};
    std::atomic<std::uint64_t> atomic_fence{1};
    std::uint64_t fence{1};
    SessionState state{SessionState::connected};
    MonotonicTime deadline{};
    std::mutex touched_mu;
    std::unordered_set<FileIdentity, FileIdentityHash> touched_inodes;
  };

  struct Lock {
    std::uint64_t session{};
    FileIdentity file{};
    std::uint64_t owner{};
    Interval range{};
    LockMode mode{LockMode::shared};
  };

  struct Request {
    std::uint64_t session{};
    LockAttempt attempt{};
    Interval range{};
    LockState state{LockState::waiting};
    std::size_t budget_bytes{};
  };

  struct InodeState {
    mutable std::mutex mu;
    std::vector<Lock> locks;
    std::unordered_map<std::uint64_t, Request> requests;
    std::deque<std::uint64_t> pending;

    bool conflicts(const Request& req) const {
      return std::any_of(locks.begin(), locks.end(), [&](const Lock& held) {
        if (!overlaps(held.range, req.range)) return false;
        if (held.session == req.session && held.owner == req.attempt.owner) {
          return false;
        }
        return held.mode == LockMode::exclusive ||
               req.attempt.mode == LockMode::exclusive;
      });
    }

    bool has_earlier_waiter(const Request& req) const {
      return std::any_of(pending.begin(), pending.end(), [&](std::uint64_t id) {
        const auto found = requests.find(id);
        return found != requests.end() &&
               overlaps(found->second.range, req.range);
      });
    }

    static std::vector<Lock> subtract(const Lock& held,
                                      const Interval& removed) {
      if (!overlaps(held.range, removed)) return {held};
      std::vector<Lock> pieces;
      if (held.range.start < removed.start) {
        Lock left = held;
        left.range.end = removed.start;
        pieces.push_back(left);
      }
      if (removed.end &&
          (!held.range.end || *removed.end < *held.range.end)) {
        Lock right = held;
        right.range.start = *removed.end;
        pieces.push_back(right);
      }
      return pieces;
    }

    void canonicalize() {
      std::sort(locks.begin(), locks.end(),
                [](const Lock& left, const Lock& right) {
                  return std::tuple{left.session, left.owner,
                                    static_cast<int>(left.mode),
                                    left.range.start} <
                         std::tuple{right.session, right.owner,
                                    static_cast<int>(right.mode),
                                    right.range.start};
                });
      std::vector<Lock> merged;
      merged.reserve(locks.size());
      for (const Lock& lock : locks) {
        if (!merged.empty()) {
          Lock& prior = merged.back();
          if (prior.session == lock.session && prior.owner == lock.owner &&
              prior.mode == lock.mode && touches(prior.range, lock.range)) {
            prior.range = joined(prior.range, lock.range);
            continue;
          }
        }
        merged.push_back(lock);
      }
      locks = std::move(merged);
    }

    void grant(Request& req) {
      std::vector<Lock> replacement;
      replacement.reserve(locks.size() + 2);
      for (const Lock& held : locks) {
        if (held.session == req.session && held.owner == req.attempt.owner) {
          auto pieces = subtract(held, req.range);
          replacement.insert(replacement.end(), pieces.begin(), pieces.end());
        } else {
          replacement.push_back(held);
        }
      }
      replacement.push_back({req.session, req.attempt.file, req.attempt.owner,
                             req.range, req.attempt.mode});
      locks = std::move(replacement);
      canonicalize();
      req.state = LockState::granted;
    }

    void promote(Impl& owner) {
      std::vector<Interval> blocked;
      std::size_t idx = 0;
      while (idx < pending.size()) {
        const std::uint64_t id = pending[idx];
        const auto found = requests.find(id);
        if (found == requests.end()) {
          pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(idx));
          owner.pending_total.fetch_sub(1, std::memory_order_relaxed);
          continue;
        }
        if (!owner.is_session_connected_atomic(found->second.session)) {
          const std::size_t charge = found->second.budget_bytes;
          requests.erase(found);
          pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(idx));
          owner.pending_total.fetch_sub(1, std::memory_order_relaxed);
          owner.erase_request_locator(id);
          owner.release_budget(charge);
          continue;
        }
        bool overlaps_earlier = false;
        for (const auto& iv : blocked) {
          if (overlaps(iv, found->second.range)) {
            overlaps_earlier = true;
            break;
          }
        }
        if (overlaps_earlier || conflicts(found->second)) {
          blocked.push_back(found->second.range);
          ++idx;
          continue;
        }
        grant(found->second);
        pending.erase(pending.begin() + static_cast<std::ptrdiff_t>(idx));
        owner.pending_total.fetch_sub(1, std::memory_order_relaxed);
      }
    }

    void erase_session_requests(Impl& owner, std::uint64_t session,
                                bool erase_granted) {
      for (auto it = pending.begin(); it != pending.end();) {
        const std::uint64_t id = *it;
        const auto found = requests.find(id);
        if (found == requests.end()) {
          it = pending.erase(it);
          owner.pending_total.fetch_sub(1, std::memory_order_relaxed);
          continue;
        }
        if (found->second.session != session) {
          ++it;
          continue;
        }
        const std::size_t charge = found->second.budget_bytes;
        requests.erase(found);
        it = pending.erase(it);
        owner.pending_total.fetch_sub(1, std::memory_order_relaxed);
        owner.erase_request_locator(id);
        owner.release_budget(charge);
      }
      if (erase_granted) {
        for (auto it = requests.begin(); it != requests.end();) {
          if (it->second.session == session) {
            const std::uint64_t id = it->first;
            const std::size_t charge = it->second.budget_bytes;
            it = requests.erase(it);
            owner.erase_request_locator(id);
            owner.release_budget(charge);
          } else {
            ++it;
          }
        }
      }
    }
  };

  struct InodeShard {
    mutable std::mutex mu;
    std::unordered_map<FileIdentity, std::shared_ptr<InodeState>,
                       FileIdentityHash>
        map;
  };

  struct RequestLocator {
    std::uint64_t session{};
    std::shared_ptr<InodeState> inode;
  };

  struct RequestShard {
    mutable std::mutex mu;
    std::unordered_map<std::uint64_t, RequestLocator> map;
  };

  Impl(MonotonicTime grace,
       platform::ports::MetricsAndBudgetPort* budget_port)
      : reclaim_grace(grace), metrics_and_budget(budget_port) {}

  ~Impl() {
    if (metrics_and_budget != nullptr) {
      const std::size_t rem = reserved_bytes.exchange(0);
      if (rem > 0) {
        metrics_and_budget->memory_budget().release_bytes(rem);
      }
    }
  }

  [[nodiscard]] bool try_reserve_budget(std::size_t bytes) noexcept {
    if (metrics_and_budget == nullptr || bytes == 0) return true;
    const auto st =
        metrics_and_budget->memory_budget().try_reserve_bytes(bytes);
    if (!st.ok()) return false;
    reserved_bytes.fetch_add(bytes, std::memory_order_relaxed);
    return true;
  }

  void release_budget(std::size_t bytes) noexcept {
    if (metrics_and_budget == nullptr || bytes == 0) return;
    std::size_t cur = reserved_bytes.load(std::memory_order_relaxed);
    while (cur > 0) {
      const std::size_t drop = std::min(cur, bytes);
      if (reserved_bytes.compare_exchange_weak(cur, cur - drop,
                                               std::memory_order_relaxed)) {
        metrics_and_budget->memory_budget().release_bytes(drop);
        return;
      }
    }
  }

  std::shared_ptr<SessionEntry> find_session(std::uint64_t session) const {
    std::shared_lock<std::shared_mutex> lock(sessions_mu);
    const auto it = sessions.find(session);
    return it == sessions.end() ? nullptr : it->second;
  }

  bool is_session_connected_atomic(std::uint64_t session) const {
    const auto entry = find_session(session);
    return entry != nullptr &&
           entry->atomic_state.load(std::memory_order_acquire) ==
               SessionState::connected;
  }

  static bool exact_locked(SessionToken token, const SessionEntry& entry) {
    return entry.fence == token.fence && entry.state != SessionState::fenced;
  }

  std::shared_ptr<InodeState> find_inode(FileIdentity file) const {
    const auto& shard = inode_shards[file.inode % kInodeShardCount];
    std::lock_guard<std::mutex> lock(shard.mu);
    const auto it = shard.map.find(file);
    return it == shard.map.end() ? nullptr : it->second;
  }

  std::shared_ptr<InodeState> get_or_create_inode(FileIdentity file) {
    auto& shard = inode_shards[file.inode % kInodeShardCount];
    std::lock_guard<std::mutex> lock(shard.mu);
    auto& slot = shard.map[file];
    if (!slot) {
      slot = std::make_shared<InodeState>();
    }
    return slot;
  }

  void insert_request_locator(std::uint64_t id, std::uint64_t session,
                              std::shared_ptr<InodeState> inode) {
    auto& shard = req_shards[id % kRequestShardCount];
    std::lock_guard<std::mutex> lock(shard.mu);
    shard.map.emplace(id, RequestLocator{session, std::move(inode)});
  }

  std::optional<RequestLocator> find_request_locator(std::uint64_t id) const {
    const auto& shard = req_shards[id % kRequestShardCount];
    std::lock_guard<std::mutex> lock(shard.mu);
    const auto it = shard.map.find(id);
    if (it == shard.map.end()) return std::nullopt;
    return it->second;
  }

  void erase_request_locator(std::uint64_t id) {
    auto& shard = req_shards[id % kRequestShardCount];
    std::lock_guard<std::mutex> lock(shard.mu);
    shard.map.erase(id);
  }

  bool allocate_request_id(std::uint64_t& out) {
    std::uint64_t cur = next_request.load(std::memory_order_relaxed);
    while (true) {
      if (cur == 0 || cur == std::numeric_limits<std::uint64_t>::max()) {
        return false;
      }
      if (next_request.compare_exchange_weak(cur, cur + 1,
                                             std::memory_order_relaxed)) {
        out = cur;
        return true;
      }
    }
  }

  // Must be called with unique_lock(entry.mu) held.
  void fence_locked(std::uint64_t session, SessionEntry& entry) {
    entry.state = SessionState::fenced;
    entry.atomic_state.store(SessionState::fenced, std::memory_order_release);
    if (entry.fence != std::numeric_limits<std::uint64_t>::max()) {
      ++entry.fence;
      entry.atomic_fence.store(entry.fence, std::memory_order_release);
    }
    std::vector<FileIdentity> files;
    {
      std::lock_guard<std::mutex> tl(entry.touched_mu);
      files.assign(entry.touched_inodes.begin(), entry.touched_inodes.end());
      entry.touched_inodes.clear();
    }
    for (const FileIdentity file : files) {
      const auto ino = find_inode(file);
      if (!ino) continue;
      std::lock_guard<std::mutex> il(ino->mu);
      ino->locks.erase(
          std::remove_if(ino->locks.begin(), ino->locks.end(),
                         [session](const Lock& held) {
                           return held.session == session;
                         }),
          ino->locks.end());
      ino->erase_session_requests(*this, session, true);
      ino->promote(*this);
    }
  }

  MonotonicTime reclaim_grace{};
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  std::atomic<std::size_t> reserved_bytes{0};
  mutable std::shared_mutex sessions_mu;
  std::unordered_map<std::uint64_t, std::shared_ptr<SessionEntry>> sessions;
  std::array<InodeShard, kInodeShardCount> inode_shards;
  std::array<RequestShard, kRequestShardCount> req_shards;
  std::atomic<std::uint64_t> next_request{1};
  std::atomic<std::size_t> pending_total{0};
};

SessionLockManager::SessionLockManager(
    MonotonicTime reclaim_grace,
    platform::ports::MetricsAndBudgetPort* metrics_and_budget)
    : impl_(std::make_unique<Impl>(reclaim_grace, metrics_and_budget)) {}

SessionLockManager::~SessionLockManager() = default;
SessionLockManager::SessionLockManager(SessionLockManager&&) noexcept = default;
SessionLockManager& SessionLockManager::operator=(
    SessionLockManager&&) noexcept = default;

core::Result<SessionToken> SessionLockManager::connect(std::uint64_t session,
                                                       MonotonicTime now) {
  if (session == 0) return core::Result<SessionToken>::failure(EINVAL);
  std::shared_ptr<Impl::SessionEntry> entry;
  {
    std::unique_lock<std::shared_mutex> sl(impl_->sessions_mu);
    auto [it, inserted] = impl_->sessions.emplace(session, nullptr);
    if (inserted) {
      it->second = std::make_shared<Impl::SessionEntry>();
      return core::Result<SessionToken>::success({session, 1});
    }
    entry = it->second;
  }
  std::unique_lock<std::shared_mutex> lock(entry->mu);
  if (entry->state == Impl::SessionState::connected) {
    return core::Result<SessionToken>::failure(EALREADY);
  }
  if (entry->state == Impl::SessionState::grace && now < entry->deadline) {
    return core::Result<SessionToken>::failure(EBUSY);
  }
  if (entry->state == Impl::SessionState::grace) {
    impl_->fence_locked(session, *entry);
  }
  if (entry->fence == std::numeric_limits<std::uint64_t>::max()) {
    return core::Result<SessionToken>::failure(EOVERFLOW);
  }
  entry->state = Impl::SessionState::connected;
  entry->atomic_state.store(Impl::SessionState::connected,
                            std::memory_order_release);
  entry->deadline = 0;
  return core::Result<SessionToken>::success({session, entry->fence});
}

core::Error SessionLockManager::disconnect(SessionToken token,
                                           MonotonicTime now) {
  const auto entry = impl_->find_session(token.session);
  if (!entry) return {ESTALE};
  std::unique_lock<std::shared_mutex> lock(entry->mu);
  if (!Impl::exact_locked(token, *entry)) return {ESTALE};
  if (entry->state != Impl::SessionState::connected) return {EALREADY};
  if (impl_->reclaim_grace >
      std::numeric_limits<MonotonicTime>::max() - now) {
    return {EOVERFLOW};
  }
  if (impl_->reclaim_grace == 0) {
    impl_->fence_locked(token.session, *entry);
    return {};
  }
  entry->state = Impl::SessionState::grace;
  entry->atomic_state.store(Impl::SessionState::grace,
                            std::memory_order_release);
  entry->deadline = now + impl_->reclaim_grace;
  std::vector<FileIdentity> files;
  {
    std::lock_guard<std::mutex> tl(entry->touched_mu);
    files.assign(entry->touched_inodes.begin(), entry->touched_inodes.end());
  }
  for (const FileIdentity file : files) {
    const auto ino = impl_->find_inode(file);
    if (!ino) continue;
    std::lock_guard<std::mutex> il(ino->mu);
    ino->erase_session_requests(*impl_, token.session, false);
    ino->promote(*impl_);
  }
  return {};
}

core::Result<SessionToken> SessionLockManager::reclaim(SessionToken token,
                                                       MonotonicTime now) {
  const auto entry = impl_->find_session(token.session);
  if (!entry) return core::Result<SessionToken>::failure(ESTALE);
  std::unique_lock<std::shared_mutex> lock(entry->mu);
  if (!Impl::exact_locked(token, *entry)) {
    return core::Result<SessionToken>::failure(ESTALE);
  }
  if (entry->state != Impl::SessionState::grace) {
    return core::Result<SessionToken>::failure(EINVAL);
  }
  if (now >= entry->deadline) {
    impl_->fence_locked(token.session, *entry);
    return core::Result<SessionToken>::failure(ESTALE);
  }
  if (entry->fence == std::numeric_limits<std::uint64_t>::max()) {
    return core::Result<SessionToken>::failure(EOVERFLOW);
  }
  ++entry->fence;
  entry->atomic_fence.store(entry->fence, std::memory_order_release);
  entry->state = Impl::SessionState::connected;
  entry->atomic_state.store(Impl::SessionState::connected,
                            std::memory_order_release);
  entry->deadline = 0;
  return core::Result<SessionToken>::success({token.session, entry->fence});
}

core::Error SessionLockManager::client_died(SessionToken token) {
  const auto entry = impl_->find_session(token.session);
  if (!entry) return {ESTALE};
  std::unique_lock<std::shared_mutex> lock(entry->mu);
  if (!Impl::exact_locked(token, *entry)) return {ESTALE};
  impl_->fence_locked(token.session, *entry);
  return {};
}

std::size_t SessionLockManager::expire(MonotonicTime now) {
  std::vector<std::pair<std::uint64_t, std::shared_ptr<Impl::SessionEntry>>>
      candidates;
  {
    std::shared_lock<std::shared_mutex> sl(impl_->sessions_mu);
    for (const auto& [id, entry] : impl_->sessions) {
      if (entry->atomic_state.load(std::memory_order_acquire) ==
          Impl::SessionState::grace) {
        candidates.emplace_back(id, entry);
      }
    }
  }
  std::size_t expired_count = 0;
  for (const auto& [id, entry] : candidates) {
    std::unique_lock<std::shared_mutex> lock(entry->mu);
    if (entry->state == Impl::SessionState::grace && now >= entry->deadline) {
      impl_->fence_locked(id, *entry);
      ++expired_count;
    }
  }
  return expired_count;
}

core::Result<LockResult> SessionLockManager::request(
    SessionToken token, const LockAttempt& attempt) {
  if (!valid_file(attempt.file) || attempt.owner == 0) {
    return core::Result<LockResult>::failure(EINVAL);
  }
  auto interval = normalize(attempt.range);
  if (!interval) {
    return core::Result<LockResult>::failure(interval.error().number);
  }
  const auto entry = impl_->find_session(token.session);
  if (!entry) return core::Result<LockResult>::failure(ESTALE);
  std::shared_lock<std::shared_mutex> slock(entry->mu);
  if (!Impl::exact_locked(token, *entry)) {
    return core::Result<LockResult>::failure(ESTALE);
  }
  if (entry->state != Impl::SessionState::connected) {
    return core::Result<LockResult>::failure(ENOTCONN);
  }
  {
    std::lock_guard<std::mutex> tl(entry->touched_mu);
    entry->touched_inodes.insert(attempt.file);
  }
  const auto ino = impl_->get_or_create_inode(attempt.file);
  std::lock_guard<std::mutex> il(ino->mu);
  Impl::Request candidate{token.session, attempt, interval.value(),
                          LockState::waiting, kRequestBudgetBytes};
  const bool blocked =
      ino->conflicts(candidate) || ino->has_earlier_waiter(candidate);
  if (blocked && !attempt.wait) {
    return core::Result<LockResult>::failure(EWOULDBLOCK);
  }
  if (!impl_->try_reserve_budget(kRequestBudgetBytes)) {
    return core::Result<LockResult>::failure(EAGAIN);
  }
  std::uint64_t id = 0;
  if (!impl_->allocate_request_id(id)) {
    impl_->release_budget(kRequestBudgetBytes);
    return core::Result<LockResult>::failure(EOVERFLOW);
  }
  auto [stored, inserted] = ino->requests.emplace(id, std::move(candidate));
  (void)inserted;
  if (blocked) {
    ino->pending.push_back(id);
    impl_->pending_total.fetch_add(1, std::memory_order_relaxed);
  } else {
    ino->grant(stored->second);
  }
  impl_->insert_request_locator(id, token.session, ino);
  return core::Result<LockResult>::success({id, stored->second.state});
}

core::Result<LockState> SessionLockManager::poll(SessionToken token,
                                                 std::uint64_t request) const {
  const auto entry = impl_->find_session(token.session);
  if (!entry) return core::Result<LockState>::failure(ESTALE);
  std::shared_lock<std::shared_mutex> slock(entry->mu);
  if (!Impl::exact_locked(token, *entry)) {
    return core::Result<LockState>::failure(ESTALE);
  }
  if (entry->state != Impl::SessionState::connected) {
    return core::Result<LockState>::failure(ENOTCONN);
  }
  const auto loc = impl_->find_request_locator(request);
  if (!loc || loc->session != token.session || !loc->inode) {
    return core::Result<LockState>::failure(ENOENT);
  }
  std::lock_guard<std::mutex> il(loc->inode->mu);
  const auto found = loc->inode->requests.find(request);
  if (found == loc->inode->requests.end() ||
      found->second.session != token.session) {
    return core::Result<LockState>::failure(ENOENT);
  }
  return core::Result<LockState>::success(found->second.state);
}

core::Error SessionLockManager::forget_request(SessionToken token,
                                               std::uint64_t request) {
  const auto entry = impl_->find_session(token.session);
  if (!entry) return {ESTALE};
  std::shared_lock<std::shared_mutex> slock(entry->mu);
  if (!Impl::exact_locked(token, *entry)) return {ESTALE};
  if (entry->state != Impl::SessionState::connected) return {ENOTCONN};
  const auto loc = impl_->find_request_locator(request);
  if (!loc || loc->session != token.session || !loc->inode) return {ENOENT};
  std::lock_guard<std::mutex> il(loc->inode->mu);
  const auto found = loc->inode->requests.find(request);
  if (found == loc->inode->requests.end() ||
      found->second.session != token.session) {
    return {ENOENT};
  }
  if (found->second.state == LockState::waiting) return {EBUSY};
  const std::size_t charge = found->second.budget_bytes;
  loc->inode->requests.erase(found);
  impl_->erase_request_locator(request);
  impl_->release_budget(charge);
  return {};
}

core::Error SessionLockManager::cancel(SessionToken token,
                                       std::uint64_t request) {
  const auto entry = impl_->find_session(token.session);
  if (!entry) return {ESTALE};
  std::shared_lock<std::shared_mutex> slock(entry->mu);
  if (!Impl::exact_locked(token, *entry)) return {ESTALE};
  if (entry->state != Impl::SessionState::connected) return {ENOTCONN};
  const auto loc = impl_->find_request_locator(request);
  if (!loc || loc->session != token.session || !loc->inode) return {ENOENT};
  std::lock_guard<std::mutex> il(loc->inode->mu);
  const auto found = loc->inode->requests.find(request);
  if (found == loc->inode->requests.end() ||
      found->second.session != token.session) {
    return {ENOENT};
  }
  if (found->second.state == LockState::granted) return {EALREADY};
  const std::size_t charge = found->second.budget_bytes;
  auto& p = loc->inode->pending;
  const auto old_sz = p.size();
  p.erase(std::remove(p.begin(), p.end(), request), p.end());
  if (p.size() < old_sz) {
    impl_->pending_total.fetch_sub(old_sz - p.size(),
                                   std::memory_order_relaxed);
  }
  loc->inode->requests.erase(found);
  impl_->erase_request_locator(request);
  impl_->release_budget(charge);
  loc->inode->promote(*impl_);
  return {};
}

core::Error SessionLockManager::unlock(SessionToken token, FileIdentity file,
                                       std::uint64_t owner, ByteRange range) {
  if (!valid_file(file) || owner == 0) return {EINVAL};
  auto interval = normalize(range);
  if (!interval) return interval.error();
  const auto entry = impl_->find_session(token.session);
  if (!entry) return {ESTALE};
  std::shared_lock<std::shared_mutex> slock(entry->mu);
  if (!Impl::exact_locked(token, *entry)) return {ESTALE};
  if (entry->state != Impl::SessionState::connected) return {ENOTCONN};
  const auto ino = impl_->find_inode(file);
  if (!ino) return {ENOENT};
  std::lock_guard<std::mutex> il(ino->mu);
  bool removed = false;
  std::vector<Impl::Lock> replacement;
  replacement.reserve(ino->locks.size());
  for (const Impl::Lock& held : ino->locks) {
    if (held.session == token.session && held.owner == owner &&
        overlaps(held.range, interval.value())) {
      removed = true;
      auto pieces = Impl::InodeState::subtract(held, interval.value());
      replacement.insert(replacement.end(), pieces.begin(), pieces.end());
    } else {
      replacement.push_back(held);
    }
  }
  if (!removed) return {ENOENT};
  ino->locks = std::move(replacement);
  ino->canonicalize();
  ino->promote(*impl_);
  return {};
}

std::vector<HeldLock> SessionLockManager::locks() const {
  std::unordered_map<std::uint64_t, std::shared_ptr<Impl::SessionEntry>>
      session_snap;
  {
    std::shared_lock<std::shared_mutex> sl(impl_->sessions_mu);
    session_snap = impl_->sessions;
  }
  std::vector<std::shared_ptr<Impl::InodeState>> inodes;
  for (const auto& shard : impl_->inode_shards) {
    std::lock_guard<std::mutex> lock(shard.mu);
    for (const auto& [_, ino] : shard.map) {
      inodes.push_back(ino);
    }
  }
  std::vector<HeldLock> result;
  for (const auto& ino : inodes) {
    std::lock_guard<std::mutex> il(ino->mu);
    for (const Impl::Lock& held : ino->locks) {
      const auto sit = session_snap.find(held.session);
      if (sit == session_snap.end()) continue;
      if (sit->second->atomic_state.load(std::memory_order_acquire) ==
          Impl::SessionState::fenced) {
        continue;
      }
      const std::uint64_t fence =
          sit->second->atomic_fence.load(std::memory_order_acquire);
      result.push_back({{held.session, fence},
                        held.file,
                        held.owner,
                        external(held.range),
                        held.mode});
    }
  }
  std::sort(result.begin(), result.end(),
            [](const HeldLock& left, const HeldLock& right) {
              return std::tuple{left.file.inode, left.file.generation,
                                left.range.start, left.session.session,
                                left.owner, static_cast<int>(left.mode)} <
                     std::tuple{right.file.inode, right.file.generation,
                                right.range.start, right.session.session,
                                right.owner, static_cast<int>(right.mode)};
            });
  return result;
}

std::size_t SessionLockManager::pending_count() const noexcept {
  return impl_->pending_total.load(std::memory_order_relaxed);
}

bool SessionLockManager::connected(SessionToken token) const noexcept {
  const auto entry = impl_->find_session(token.session);
  if (!entry) return false;
  std::shared_lock<std::shared_mutex> lock(entry->mu);
  return Impl::exact_locked(token, *entry) &&
         entry->state == Impl::SessionState::connected;
}

}  // namespace harnessfs::client::locking
