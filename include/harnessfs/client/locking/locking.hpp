#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include <harnessfs/client/core/core.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

namespace harnessfs::client::locking {

// Time is supplied by the caller from one monotonic clock.  This keeps grace
// expiry deterministic and makes a wall-clock adjustment unable to resurrect a
// fenced session.
using MonotonicTime = std::uint64_t;

struct SessionToken {
  std::uint64_t session{};
  std::uint64_t fence{};
  friend constexpr bool operator==(const SessionToken&,
                                   const SessionToken&) = default;
};

struct FileIdentity {
  std::uint64_t inode{};
  std::uint64_t generation{};
  friend constexpr bool operator==(const FileIdentity&,
                                   const FileIdentity&) = default;
};

// length == 0 means [start, EOF), matching Linux byte-range lock semantics.
struct ByteRange {
  std::uint64_t start{};
  std::uint64_t length{};
  friend constexpr bool operator==(const ByteRange&, const ByteRange&) =
      default;
};

enum class LockMode {
  shared,
  exclusive,
};

enum class LockState {
  waiting,
  granted,
};

struct LockAttempt {
  FileIdentity file{};
  std::uint64_t owner{};
  ByteRange range{};
  LockMode mode{LockMode::shared};
  bool wait{};
};

struct LockResult {
  std::uint64_t request{};
  LockState state{LockState::waiting};
};

struct HeldLock {
  SessionToken session{};
  FileIdentity file{};
  std::uint64_t owner{};
  ByteRange range{};
  LockMode mode{LockMode::shared};
  friend constexpr bool operator==(const HeldLock&, const HeldLock&) =
      default;
};

// An in-memory authority-side model of session-scoped POSIX byte-range locks.
// A blocking conflict is queued in FIFO order; a nonblocking conflict returns
// EWOULDBLOCK.  Disconnect retains granted locks only until grace expires.
// Reclaim requires the exact old token and rotates its fence before the client
// can issue another operation.  Death and grace expiry synchronously discard
// locks and pending requests before a conflicting waiter can be promoted.
class SessionLockManager final {
 public:
  explicit SessionLockManager(
      MonotonicTime reclaim_grace,
      platform::ports::MetricsAndBudgetPort* metrics_and_budget = nullptr);
  ~SessionLockManager();
  SessionLockManager(SessionLockManager&&) noexcept;
  SessionLockManager& operator=(SessionLockManager&&) noexcept;
  SessionLockManager(const SessionLockManager&) = delete;
  SessionLockManager& operator=(const SessionLockManager&) = delete;

  [[nodiscard]] core::Result<SessionToken> connect(
      std::uint64_t session, MonotonicTime now);
  [[nodiscard]] core::Error disconnect(SessionToken token,
                                       MonotonicTime now);
  [[nodiscard]] core::Result<SessionToken> reclaim(SessionToken token,
                                                   MonotonicTime now);
  [[nodiscard]] core::Error client_died(SessionToken token);

  // Fences every disconnected session whose grace deadline is <= now.  The
  // returned count is the number of sessions newly fenced.
  [[nodiscard]] std::size_t expire(MonotonicTime now);

  [[nodiscard]] core::Result<LockResult> request(SessionToken token,
                                                 const LockAttempt& attempt);
  [[nodiscard]] core::Result<LockState> poll(SessionToken token,
                                             std::uint64_t request) const;
  [[nodiscard]] core::Error forget_request(SessionToken token,
                                           std::uint64_t request);
  [[nodiscard]] core::Error cancel(SessionToken token,
                                   std::uint64_t request);
  [[nodiscard]] core::Error unlock(SessionToken token, FileIdentity file,
                                   std::uint64_t owner, ByteRange range);

  [[nodiscard]] std::vector<HeldLock> locks() const;
  [[nodiscard]] std::size_t pending_count() const noexcept;
  [[nodiscard]] bool connected(SessionToken token) const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::locking
