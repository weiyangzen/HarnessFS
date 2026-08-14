#include <harnessfs/client/locking/locking.hpp>

#include <cerrno>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <utility>
#include <vector>

namespace locking = harnessfs::client::locking;
namespace core = harnessfs::client::core;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <class T>
void expect_error(const core::Result<T>& actual, int error,
                  std::string_view message) {
  expect(!actual && actual.error().number == error, message);
}

void expect_error(core::Error actual, int error, std::string_view message) {
  expect(actual.number == error, message);
}

locking::SessionToken connect(locking::SessionLockManager& manager,
                              std::uint64_t id,
                              locking::MonotonicTime now = 0) {
  auto result = manager.connect(id, now);
  expect(static_cast<bool>(result), "session connects");
  return result ? result.value() : locking::SessionToken{};
}

locking::LockResult request(locking::SessionLockManager& manager,
                            locking::SessionToken token,
                            const locking::LockAttempt& attempt,
                            std::string_view message) {
  auto result = manager.request(token, attempt);
  expect(static_cast<bool>(result), message);
  return result ? result.value() : locking::LockResult{};
}

void conflicts_queue_without_bypassing_an_exclusive_waiter() {
  locking::SessionLockManager manager(50);
  const auto first = connect(manager, 1);
  const auto second = connect(manager, 2);
  const auto third = connect(manager, 3);
  const auto fourth = connect(manager, 4);
  const locking::FileIdentity file{7, 9};

  const auto first_read = request(
      manager, first,
      {file, 11, {0, 100}, locking::LockMode::shared, false},
      "first shared range is granted");
  const auto second_read = request(
      manager, second,
      {file, 22, {50, 100}, locking::LockMode::shared, false},
      "overlapping shared range is granted");
  expect(first_read.state == locking::LockState::granted &&
             second_read.state == locking::LockState::granted,
         "shared locks coexist");

  const auto nonblocking = manager.request(
      third, {file, 33, {75, 1}, locking::LockMode::exclusive, false});
  expect_error(nonblocking, EWOULDBLOCK,
               "nonblocking exclusive conflict returns EWOULDBLOCK");
  const auto writer = request(
      manager, third,
      {file, 33, {75, 1}, locking::LockMode::exclusive, true},
      "blocking exclusive conflict is retained");
  const auto late_reader = request(
      manager, fourth,
      {file, 44, {75, 1}, locking::LockMode::shared, true},
      "later shared request queues behind the writer");
  expect(writer.state == locking::LockState::waiting &&
             late_reader.state == locking::LockState::waiting &&
             manager.pending_count() == 2,
         "conflicting waiters are FIFO queued");

  expect(!manager.unlock(first, file, 11, {0, 100}),
         "first reader unlocks");
  auto writer_state = manager.poll(third, writer.request);
  expect(writer_state && writer_state.value() == locking::LockState::waiting,
         "writer remains blocked by the second reader");
  expect(!manager.unlock(second, file, 22, {50, 100}),
         "second reader unlocks");
  writer_state = manager.poll(third, writer.request);
  auto reader_state = manager.poll(fourth, late_reader.request);
  expect(writer_state && writer_state.value() == locking::LockState::granted &&
             reader_state &&
             reader_state.value() == locking::LockState::waiting,
         "exclusive waiter is promoted without reader bypass");
  expect(!manager.unlock(third, file, 33, {75, 1}),
         "promoted writer unlocks");
  reader_state = manager.poll(fourth, late_reader.request);
  expect(reader_state && reader_state.value() == locking::LockState::granted,
         "next waiter is promoted after conflict disappears");
}

void range_replacement_and_partial_unlock_are_precise() {
  locking::SessionLockManager manager(10);
  const auto session = connect(manager, 10);
  const locking::FileIdentity file{40, 2};

  request(manager, session,
          {file, 1, {0, 0}, locking::LockMode::exclusive, false},
          "lock through EOF is granted");
  request(manager, session,
          {file, 1, {20, 10}, locking::LockMode::shared, false},
          "same owner replaces the requested subrange mode");
  auto locks = manager.locks();
  expect(locks.size() == 3 && locks[0].range == locking::ByteRange{0, 20} &&
             locks[0].mode == locking::LockMode::exclusive &&
             locks[1].range == locking::ByteRange{20, 10} &&
             locks[1].mode == locking::LockMode::shared &&
             locks[2].range == locking::ByteRange{30, 0},
         "mode replacement splits both sides of the original range");

  expect(!manager.unlock(session, file, 1, {25, 10}),
         "partial unlock crosses two held segments");
  locks = manager.locks();
  expect(locks.size() == 3 && locks[0].range == locking::ByteRange{0, 20} &&
             locks[1].range == locking::ByteRange{20, 5} &&
             locks[2].range == locking::ByteRange{35, 0},
         "partial unlock removes exactly the intersecting bytes");
  expect_error(manager.unlock(session, file, 1, {25, 10}), ENOENT,
               "unlocking an already empty subrange is reported");

  const auto overflow = manager.request(
      session,
      {file, 1, {UINT64_MAX, 1}, locking::LockMode::shared, false});
  expect_error(overflow, EOVERFLOW,
               "a finite range with an unrepresentable end fails closed");
}

void disconnect_reclaim_rotates_fence_and_preserves_locks() {
  locking::SessionLockManager manager(50);
  const auto holder = connect(manager, 20, 100);
  const auto contender = connect(manager, 21, 100);
  const locking::FileIdentity file{50, 3};
  request(manager, holder,
          {file, 1, {0, 0}, locking::LockMode::exclusive, false},
          "holder acquires the file lock");
  const auto waiting = request(
      manager, contender,
      {file, 2, {0, 0}, locking::LockMode::exclusive, true},
      "contender waits for disconnected holder");

  expect(!manager.disconnect(holder, 110), "disconnect starts reclaim grace");
  expect(!manager.connected(holder) && manager.locks().size() == 1,
         "disconnected session retains its lock but cannot operate");
  expect_error(manager.unlock(holder, file, 1, {0, 0}), ENOTCONN,
               "disconnected token cannot mutate retained locks");
  auto reclaimed = manager.reclaim(holder, 159);
  expect(reclaimed && reclaimed.value().fence == holder.fence + 1,
         "reclaim within grace rotates the fencing token");
  if (!reclaimed) return;
  expect_error(manager.poll(holder, 1), ESTALE,
               "the pre-reclaim token is fenced immediately");
  const auto retained = manager.locks();
  expect(retained.size() == 1 && retained[0].session == reclaimed.value(),
         "retained lock is rebound to the new fence");
  expect(!manager.unlock(reclaimed.value(), file, 1, {0, 0}),
         "reclaimed owner releases its retained lock");
  const auto state = manager.poll(contender, waiting.request);
  expect(state && state.value() == locking::LockState::granted,
         "contender is promoted only after reclaimed lock release");
}

void grace_expiry_and_client_death_fence_before_promotion() {
  locking::SessionLockManager manager(10);
  const auto dead = connect(manager, 30, 0);
  const auto waiting_session = connect(manager, 31, 0);
  const locking::FileIdentity file{60, 4};
  request(manager, dead,
          {file, 1, {0, 10}, locking::LockMode::exclusive, false},
          "expiring client holds a lock");
  const auto waiter = request(
      manager, waiting_session,
      {file, 2, {0, 10}, locking::LockMode::exclusive, true},
      "second client waits");
  expect(!manager.disconnect(dead, 5), "client enters grace");
  expect(manager.expire(14) == 0, "lock remains fenced by unexpired grace");
  expect(manager.expire(15) == 1, "deadline fences the missing client");
  auto state = manager.poll(waiting_session, waiter.request);
  expect(state && state.value() == locking::LockState::granted,
         "waiter promotes only after the missing client is fenced");
  expect_error(manager.reclaim(dead, 15), ESTALE,
               "expired client cannot reclaim an old token");

  auto replacement = manager.connect(dead.session, 16);
  expect(replacement && replacement.value().fence != dead.fence,
         "session ID reuse receives a distinct fence");
  expect_error(manager.unlock(dead, file, 1, {0, 10}), ESTALE,
               "dead token cannot affect a later lock owner");

  const auto doomed = connect(manager, 32, 20);
  const locking::FileIdentity other{61, 1};
  request(manager, doomed,
          {other, 3, {0, 1}, locking::LockMode::exclusive, false},
          "doomed client acquires another lock");
  const auto survivor = request(
      manager, waiting_session,
      {other, 4, {0, 1}, locking::LockMode::exclusive, true},
      "survivor queues behind doomed client");
  expect(!manager.client_died(doomed),
         "reported client death fences synchronously");
  state = manager.poll(waiting_session, survivor.request);
  expect(state && state.value() == locking::LockState::granted,
         "client death releases locks before waiter promotion");
  expect_error(manager.client_died(doomed), ESTALE,
               "duplicate death notice cannot reuse authority");
}

}  // namespace

int main() {
  conflicts_queue_without_bypassing_an_exclusive_waiter();
  range_replacement_and_partial_unlock_are_precise();
  disconnect_reclaim_rotates_fence_and_preserves_locks();
  grace_expiry_and_client_death_fence_before_promotion();
  if (failures != 0) {
    std::cerr << failures << " client locking contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "client locking contract passed\n";
  return 0;
}
