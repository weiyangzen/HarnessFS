#include <harnessfs/client/locking/locking.hpp>

#include <algorithm>
#include <cerrno>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <tuple>
#include <utility>

namespace harnessfs::client::locking {
namespace {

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

}  // namespace

struct SessionLockManager::Impl {
  enum class SessionState { connected, grace, fenced };

  struct Session {
    std::uint64_t fence{};
    SessionState state{SessionState::connected};
    MonotonicTime deadline{};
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
  };

  explicit Impl(MonotonicTime grace) : reclaim_grace(grace) {}

  Session* exact(SessionToken token) {
    const auto found = sessions.find(token.session);
    if (found == sessions.end() || found->second.fence != token.fence ||
        found->second.state == SessionState::fenced) {
      return nullptr;
    }
    return &found->second;
  }

  const Session* exact(SessionToken token) const {
    const auto found = sessions.find(token.session);
    if (found == sessions.end() || found->second.fence != token.fence ||
        found->second.state == SessionState::fenced) {
      return nullptr;
    }
    return &found->second;
  }

  bool conflicts(const Request& request) const {
    return std::any_of(locks.begin(), locks.end(), [&](const Lock& held) {
      if (held.file != request.attempt.file ||
          !overlaps(held.range, request.range)) {
        return false;
      }
      if (held.session == request.session &&
          held.owner == request.attempt.owner) {
        return false;
      }
      return held.mode == LockMode::exclusive ||
             request.attempt.mode == LockMode::exclusive;
    });
  }

  bool has_earlier_waiter(const Request& request) const {
    return std::any_of(pending.begin(), pending.end(), [&](std::uint64_t id) {
      const auto found = requests.find(id);
      return found != requests.end() &&
             found->second.attempt.file == request.attempt.file &&
             overlaps(found->second.range, request.range);
    });
  }

  static std::vector<Lock> subtract(const Lock& held, const Interval& removed) {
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
    std::sort(locks.begin(), locks.end(), [](const Lock& left,
                                             const Lock& right) {
      return std::tuple{left.file.inode, left.file.generation, left.session,
                        left.owner, static_cast<int>(left.mode),
                        left.range.start} <
             std::tuple{right.file.inode, right.file.generation, right.session,
                        right.owner, static_cast<int>(right.mode),
                        right.range.start};
    });
    std::vector<Lock> merged;
    for (const Lock& lock : locks) {
      if (!merged.empty()) {
        Lock& prior = merged.back();
        if (prior.file == lock.file && prior.session == lock.session &&
            prior.owner == lock.owner && prior.mode == lock.mode &&
            touches(prior.range, lock.range)) {
          prior.range = joined(prior.range, lock.range);
          continue;
        }
      }
      merged.push_back(lock);
    }
    locks = std::move(merged);
  }

  void grant(Request& request) {
    std::vector<Lock> replacement;
    for (const Lock& held : locks) {
      if (held.session == request.session &&
          held.file == request.attempt.file &&
          held.owner == request.attempt.owner) {
        auto pieces = subtract(held, request.range);
        replacement.insert(replacement.end(), pieces.begin(), pieces.end());
      } else {
        replacement.push_back(held);
      }
    }
    replacement.push_back({request.session, request.attempt.file,
                           request.attempt.owner, request.range,
                           request.attempt.mode});
    locks = std::move(replacement);
    canonicalize();
    request.state = LockState::granted;
  }

  void promote() {
    while (!pending.empty()) {
      const std::uint64_t id = pending.front();
      const auto found = requests.find(id);
      if (found == requests.end()) {
        pending.pop_front();
        continue;
      }
      const auto session = sessions.find(found->second.session);
      if (session == sessions.end() ||
          session->second.state != SessionState::connected) {
        requests.erase(found);
        pending.pop_front();
        continue;
      }
      if (conflicts(found->second)) break;
      grant(found->second);
      pending.pop_front();
    }
  }

  void erase_session_requests(std::uint64_t session,
                              bool erase_granted) {
    pending.erase(
        std::remove_if(pending.begin(), pending.end(), [&](std::uint64_t id) {
          const auto found = requests.find(id);
          if (found == requests.end()) return true;
          if (found->second.session != session) return false;
          requests.erase(found);
          return true;
        }),
        pending.end());
    if (erase_granted) {
      for (auto iterator = requests.begin(); iterator != requests.end();) {
        if (iterator->second.session == session) {
          iterator = requests.erase(iterator);
        } else {
          ++iterator;
        }
      }
    }
  }

  void fence(std::uint64_t session) {
    auto found = sessions.find(session);
    if (found == sessions.end()) return;
    found->second.state = SessionState::fenced;
    if (found->second.fence != std::numeric_limits<std::uint64_t>::max()) {
      ++found->second.fence;
    }
    locks.erase(std::remove_if(locks.begin(), locks.end(),
                               [session](const Lock& held) {
                                 return held.session == session;
                               }),
                locks.end());
    erase_session_requests(session, true);
  }

  mutable std::mutex mutex;
  MonotonicTime reclaim_grace{};
  std::map<std::uint64_t, Session> sessions;
  std::vector<Lock> locks;
  std::map<std::uint64_t, Request> requests;
  std::deque<std::uint64_t> pending;
  std::uint64_t next_request{1};
};

SessionLockManager::SessionLockManager(MonotonicTime reclaim_grace)
    : impl_(std::make_unique<Impl>(reclaim_grace)) {}

SessionLockManager::~SessionLockManager() = default;
SessionLockManager::SessionLockManager(SessionLockManager&&) noexcept = default;
SessionLockManager& SessionLockManager::operator=(
    SessionLockManager&&) noexcept = default;

core::Result<SessionToken> SessionLockManager::connect(std::uint64_t session,
                                                       MonotonicTime now) {
  if (session == 0) return core::Result<SessionToken>::failure(EINVAL);
  std::lock_guard lock(impl_->mutex);
  auto found = impl_->sessions.find(session);
  if (found == impl_->sessions.end()) {
    impl_->sessions.emplace(
        session, Impl::Session{1, Impl::SessionState::connected, 0});
    return core::Result<SessionToken>::success({session, 1});
  }
  if (found->second.state == Impl::SessionState::connected) {
    return core::Result<SessionToken>::failure(EALREADY);
  }
  if (found->second.state == Impl::SessionState::grace &&
      now < found->second.deadline) {
    return core::Result<SessionToken>::failure(EBUSY);
  }
  if (found->second.state == Impl::SessionState::grace) {
    impl_->fence(session);
    impl_->promote();
    found = impl_->sessions.find(session);
  }
  if (found->second.fence == std::numeric_limits<std::uint64_t>::max()) {
    return core::Result<SessionToken>::failure(EOVERFLOW);
  }
  // fence() already rotated a grace token; a previously fenced session may
  // also have been rotated by client_died().  Reuse that never-issued value.
  found->second.state = Impl::SessionState::connected;
  found->second.deadline = 0;
  return core::Result<SessionToken>::success(
      {session, found->second.fence});
}

core::Error SessionLockManager::disconnect(SessionToken token,
                                           MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  Impl::Session* session = impl_->exact(token);
  if (session == nullptr) return {ESTALE};
  if (session->state != Impl::SessionState::connected) return {EALREADY};
  if (impl_->reclaim_grace >
      std::numeric_limits<MonotonicTime>::max() - now) {
    return {EOVERFLOW};
  }
  impl_->erase_session_requests(token.session, false);
  // Removing this session's queued request may expose a later FIFO waiter even
  // though granted locks remain protected by grace.
  impl_->promote();
  if (impl_->reclaim_grace == 0) {
    impl_->fence(token.session);
    impl_->promote();
    return {};
  }
  session->state = Impl::SessionState::grace;
  session->deadline = now + impl_->reclaim_grace;
  return {};
}

core::Result<SessionToken> SessionLockManager::reclaim(SessionToken token,
                                                       MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  Impl::Session* session = impl_->exact(token);
  if (session == nullptr) return core::Result<SessionToken>::failure(ESTALE);
  if (session->state != Impl::SessionState::grace) {
    return core::Result<SessionToken>::failure(EINVAL);
  }
  if (now >= session->deadline) {
    impl_->fence(token.session);
    impl_->promote();
    return core::Result<SessionToken>::failure(ESTALE);
  }
  if (session->fence == std::numeric_limits<std::uint64_t>::max()) {
    return core::Result<SessionToken>::failure(EOVERFLOW);
  }
  ++session->fence;
  session->state = Impl::SessionState::connected;
  session->deadline = 0;
  return core::Result<SessionToken>::success(
      {token.session, session->fence});
}

core::Error SessionLockManager::client_died(SessionToken token) {
  std::lock_guard lock(impl_->mutex);
  if (impl_->exact(token) == nullptr) return {ESTALE};
  impl_->fence(token.session);
  impl_->promote();
  return {};
}

std::size_t SessionLockManager::expire(MonotonicTime now) {
  std::lock_guard lock(impl_->mutex);
  std::vector<std::uint64_t> expired;
  for (const auto& [id, session] : impl_->sessions) {
    if (session.state == Impl::SessionState::grace &&
        now >= session.deadline) {
      expired.push_back(id);
    }
  }
  for (std::uint64_t id : expired) impl_->fence(id);
  if (!expired.empty()) impl_->promote();
  return expired.size();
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
  std::lock_guard lock(impl_->mutex);
  Impl::Session* session = impl_->exact(token);
  if (session == nullptr) return core::Result<LockResult>::failure(ESTALE);
  if (session->state != Impl::SessionState::connected) {
    return core::Result<LockResult>::failure(ENOTCONN);
  }
  Impl::Request candidate{token.session, attempt, interval.value(),
                          LockState::waiting};
  const bool blocked = impl_->conflicts(candidate) ||
                       impl_->has_earlier_waiter(candidate);
  if (blocked && !attempt.wait) {
    return core::Result<LockResult>::failure(EWOULDBLOCK);
  }
  if (impl_->next_request == 0 ||
      impl_->next_request == std::numeric_limits<std::uint64_t>::max()) {
    return core::Result<LockResult>::failure(EOVERFLOW);
  }
  const std::uint64_t id = impl_->next_request++;
  auto [stored, inserted] = impl_->requests.emplace(id, std::move(candidate));
  (void)inserted;
  if (blocked) {
    impl_->pending.push_back(id);
  } else {
    impl_->grant(stored->second);
  }
  return core::Result<LockResult>::success({id, stored->second.state});
}

core::Result<LockState> SessionLockManager::poll(SessionToken token,
                                                 std::uint64_t request) const {
  std::lock_guard lock(impl_->mutex);
  const Impl::Session* session = impl_->exact(token);
  if (session == nullptr) return core::Result<LockState>::failure(ESTALE);
  if (session->state != Impl::SessionState::connected) {
    return core::Result<LockState>::failure(ENOTCONN);
  }
  const auto found = impl_->requests.find(request);
  if (found == impl_->requests.end() || found->second.session != token.session) {
    return core::Result<LockState>::failure(ENOENT);
  }
  return core::Result<LockState>::success(found->second.state);
}

core::Error SessionLockManager::forget_request(SessionToken token,
                                               std::uint64_t request) {
  std::lock_guard lock(impl_->mutex);
  Impl::Session* session = impl_->exact(token);
  if (session == nullptr) return {ESTALE};
  if (session->state != Impl::SessionState::connected) return {ENOTCONN};
  const auto found = impl_->requests.find(request);
  if (found == impl_->requests.end() || found->second.session != token.session) {
    return {ENOENT};
  }
  if (found->second.state == LockState::waiting) return {EBUSY};
  impl_->requests.erase(found);
  return {};
}

core::Error SessionLockManager::cancel(SessionToken token,
                                       std::uint64_t request) {
  std::lock_guard lock(impl_->mutex);
  Impl::Session* session = impl_->exact(token);
  if (session == nullptr) return {ESTALE};
  if (session->state != Impl::SessionState::connected) return {ENOTCONN};
  const auto found = impl_->requests.find(request);
  if (found == impl_->requests.end() || found->second.session != token.session) {
    return {ENOENT};
  }
  if (found->second.state == LockState::granted) return {EALREADY};
  impl_->pending.erase(
      std::remove(impl_->pending.begin(), impl_->pending.end(), request),
      impl_->pending.end());
  impl_->requests.erase(found);
  impl_->promote();
  return {};
}

core::Error SessionLockManager::unlock(SessionToken token, FileIdentity file,
                                       std::uint64_t owner, ByteRange range) {
  if (!valid_file(file) || owner == 0) return {EINVAL};
  auto interval = normalize(range);
  if (!interval) return interval.error();
  std::lock_guard lock(impl_->mutex);
  Impl::Session* session = impl_->exact(token);
  if (session == nullptr) return {ESTALE};
  if (session->state != Impl::SessionState::connected) return {ENOTCONN};
  bool removed = false;
  std::vector<Impl::Lock> replacement;
  for (const Impl::Lock& held : impl_->locks) {
    if (held.session == token.session && held.file == file &&
        held.owner == owner && overlaps(held.range, interval.value())) {
      removed = true;
      auto pieces = Impl::subtract(held, interval.value());
      replacement.insert(replacement.end(), pieces.begin(), pieces.end());
    } else {
      replacement.push_back(held);
    }
  }
  if (!removed) return {ENOENT};
  impl_->locks = std::move(replacement);
  impl_->canonicalize();
  impl_->promote();
  return {};
}

std::vector<HeldLock> SessionLockManager::locks() const {
  std::lock_guard lock(impl_->mutex);
  std::vector<HeldLock> result;
  result.reserve(impl_->locks.size());
  for (const Impl::Lock& held : impl_->locks) {
    const auto session = impl_->sessions.find(held.session);
    if (session == impl_->sessions.end() ||
        session->second.state == Impl::SessionState::fenced) {
      continue;
    }
    result.push_back({{held.session, session->second.fence}, held.file,
                      held.owner, external(held.range), held.mode});
  }
  std::sort(result.begin(), result.end(), [](const HeldLock& left,
                                             const HeldLock& right) {
    return std::tuple{left.file.inode, left.file.generation, left.range.start,
                      left.session.session, left.owner,
                      static_cast<int>(left.mode)} <
           std::tuple{right.file.inode, right.file.generation,
                      right.range.start, right.session.session, right.owner,
                      static_cast<int>(right.mode)};
  });
  return result;
}

std::size_t SessionLockManager::pending_count() const noexcept {
  std::lock_guard lock(impl_->mutex);
  return impl_->pending.size();
}

bool SessionLockManager::connected(SessionToken token) const noexcept {
  std::lock_guard lock(impl_->mutex);
  const Impl::Session* session = impl_->exact(token);
  return session != nullptr &&
         session->state == Impl::SessionState::connected;
}

}  // namespace harnessfs::client::locking
