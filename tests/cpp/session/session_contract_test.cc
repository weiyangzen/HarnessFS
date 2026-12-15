#include "harnessfs/session/session.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <set>
#include <span>
#include <string>
#include <string_view>

namespace session = harnessfs::session;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

session::ClientId client(std::uint8_t tag) {
  session::ClientId value;
  value.bytes.back() = tag;
  return value;
}

session::Bytes bytes(std::string_view text) {
  const auto* begin = reinterpret_cast<const std::byte*>(text.data());
  return {begin, begin + text.size()};
}

std::string text(std::span<const std::byte> value) {
  return {reinterpret_cast<const char*>(value.data()), value.size()};
}

session::Request request(session::SessionToken token, std::uint64_t sequence,
                         session::Term term, std::string_view mutation) {
  return {token, sequence, term, bytes(mutation)};
}

session::StateMachine machine(std::uint64_t window, session::Term term = 1,
                              std::uint64_t now = 0) {
  auto created =
      session::StateMachine::create({window, 1024, 1024}, term, now);
  expect(static_cast<bool>(created), "valid state-machine configuration opens");
  return std::move(created.value);
}

void csprng_fencing_epoch_and_pre_cache_term_fencing_enforcement() {
  auto leader = machine(4, 5, 10);
  auto opened = leader.open_session(client(1), 100, 1);
  expect(static_cast<bool>(opened) && opened.value.fencing_epoch >= 1,
         "first client incarnation gets non-zero CSPRNG fencing epoch");

  // Verify fencing_epoch across distinct clients uses CSPRNG (not all == 1).
  std::set<std::uint64_t> first_epochs;
  first_epochs.insert(opened.value.fencing_epoch);
  for (std::uint8_t tag = 20; tag != 28; ++tag) {
    auto other = leader.open_session(client(tag), 100, tag - 18);
    expect(static_cast<bool>(other) && other.value.fencing_epoch >= 1,
           "session open succeeds");
    first_epochs.insert(other.value.fencing_epoch);
  }
  expect(first_epochs.size() > 1,
         "CSPRNG fencing epochs are not hardcoded sequential 1");

  const auto operation = request(opened.value, 1, 5, "publish:inode=41");
  int mutation_calls = 0;
  auto execute = [&](std::span<const std::byte> value) {
    ++mutation_calls;
    expect(!value.empty(), "executor sees the committed mutation bytes");
    return bytes("generation=1");
  };
  auto committed = leader.apply(operation, 11, execute);
  expect(committed &&
             committed.value.disposition == session::Disposition::committed &&
             committed.value.commit_index == 11 &&
             text(committed.value.result) == "generation=1" &&
             mutation_calls == 1,
         "first delivery commits mutation and result together");

  auto same_term_retry = leader.apply(operation, 99, execute);
  expect(same_term_retry &&
             same_term_retry.value.disposition ==
                 session::Disposition::replayed &&
             same_term_retry.value.commit_index == 11 &&
             same_term_retry.value.result == committed.value.result &&
             mutation_calls == 1 && leader.last_commit_index() == 11,
         "active same-term retry replays exact committed result");

  expect(static_cast<bool>(leader.advance_term(8, 12)),
         "new leadership term is a committed transition");
  auto successor = session::StateMachine::restore(leader.checkpoint());
  expect(successor && successor.value.term() == 8 &&
             successor.value.last_commit_index() == 12,
         "successor leader restores durable session state");

  // SEC-004: Stale-term retry of a cached sequence MUST fail closed BEFORE cache.
  auto stale_cached_retry = successor.value.apply(operation, 100, execute);
  expect(!stale_cached_retry &&
             stale_cached_retry.status.code == session::Errc::stale_term &&
             mutation_calls == 1 && successor.value.last_commit_index() == 12,
         "stale-term cached request_id fails closed with stale_term");

  auto refreshed_term_retry = successor.value.apply(
      request(opened.value, 1, 8, "publish:inode=41"), 101, execute);
  expect(refreshed_term_retry &&
             refreshed_term_retry.value.disposition ==
                 session::Disposition::replayed &&
             refreshed_term_retry.value.result == committed.value.result &&
             mutation_calls == 1 && successor.value.last_commit_index() == 12,
         "active current-term retry replays exact committed result");

  auto conflict = successor.value.apply(
      request(opened.value, 1, 8, "publish:different"), 13, execute);
  expect(!conflict && conflict.status.code == session::Errc::conflicting_retry &&
             mutation_calls == 1,
         "same sequence with different bytes fails closed");
  auto stale_new = successor.value.apply(
      request(opened.value, 2, 5, "publish:old-leader"), 13, execute);
  expect(!stale_new && stale_new.status.code == session::Errc::stale_term &&
             mutation_calls == 1,
         "old term cannot authorize a new sequence");
  auto current = successor.value.apply(
      request(opened.value, 2, 8, "publish:current-leader"), 13, execute);
  expect(current && current.value.commit_index == 13 && mutation_calls == 2,
         "current leader commits the next contiguous sequence once");

  // SEC-004: Tombstoned session replaying a cached request_id MUST fail closed.
  auto fenced = successor.value.fence_session(
      opened.value, session::FenceReason::callback_lost, 14);
  expect(fenced && fenced.value, "callback loss commits a session tombstone");
  auto replay_after_fence = successor.value.apply(
      request(opened.value, 1, 8, "publish:inode=41"), 101, execute);
  expect(!replay_after_fence &&
             replay_after_fence.status.code == session::Errc::session_fenced &&
             mutation_calls == 2,
         "tombstoned session replaying cached request_id returns session_fenced");
  auto forbidden = successor.value.apply(
      request(opened.value, 3, 8, "publish:after-fence"), 15, execute);
  expect(!forbidden && forbidden.status.code == session::Errc::session_fenced &&
             forbidden.status.current == 2 && mutation_calls == 2,
         "tombstone rejects new work and reports the committed floor");
}

void durable_ack_floor_bounds_window_and_fences_compaction() {
  auto state = machine(2);
  auto opened = state.open_session(client(2), 100, 1);
  int mutation_calls = 0;
  auto execute = [&](std::span<const std::byte> value) {
    ++mutation_calls;
    return session::Bytes(value.begin(), value.end());
  };
  const auto first_request = request(opened.value, 1, 1, "one");
  auto first = state.apply(first_request, 2, execute);
  expect(first && state.apply(request(opened.value, 2, 1, "two"), 3, execute),
         "window accepts its configured number of contiguous results");
  auto full = state.apply(request(opened.value, 3, 1, "three"), 4, execute);
  expect(!full && full.status.code == session::Errc::window_full &&
             mutation_calls == 2 && state.last_commit_index() == 3,
         "full result window rejects before mutation execution");

  auto acked = state.acknowledge(opened.value, 1, 4);
  expect(acked && acked.value &&
             state.session(opened.value).value.ack_floor == 1,
         "contiguous ACK floor advances in a committed transition");
  auto third = state.apply(request(opened.value, 3, 1, "three"), 5, execute);
  expect(third && mutation_calls == 3,
         "durable ACK frees one unit of unacknowledged window capacity");
  auto before_compaction = state.apply(first_request, 100, execute);
  expect(before_compaction &&
             before_compaction.value.result == first.value.result &&
             mutation_calls == 3,
         "ACK and physical result compaction are separate transitions");

  auto compacted = state.compact_acked(opened.value, 6);
  expect(compacted && compacted.value == 1,
         "compaction removes only results protected by durable ACK");
  auto retired = state.apply(first_request, 101, execute);
  expect(!retired && retired.status.code == session::Errc::acknowledged &&
             mutation_calls == 3 && state.last_commit_index() == 6,
         "compacted sequence is classified and can never reexecute");

  auto regressed = state.acknowledge(opened.value, 0, 7);
  auto beyond = state.acknowledge(opened.value, 4, 7);
  expect(!regressed && regressed.status.code == session::Errc::ack_regressed &&
             !beyond &&
             beyond.status.code == session::Errc::ack_beyond_committed &&
             state.last_commit_index() == 6,
         "ACK floor rejects regression and gaps without changing durable state");
  auto final_ack = state.acknowledge(opened.value, 3, 7);
  auto final_compact = state.compact_acked(opened.value, 8);
  expect(final_ack && final_compact && final_compact.value == 2 &&
             state.session(opened.value).value.exact_result_count == 0,
         "fully acknowledged window compacts to bounded floor metadata");

  auto recovered = session::StateMachine::restore(state.checkpoint());
  expect(recovered &&
             recovered.value.session(opened.value).value.ack_floor == 3 &&
             recovered.value.session(opened.value).value.committed_through == 3,
         "ACK and committed floors survive checkpoint installation");
  auto recovered_retry = recovered.value.apply(first_request, 99, execute);
  expect(!recovered_retry &&
             recovered_retry.status.code == session::Errc::acknowledged &&
             mutation_calls == 3,
         "recovery never turns a compacted request into new work");
  expect(static_cast<bool>(recovered.value.advance_term(2, 9)),
         "recovered state advances to a successor term");
  auto stale_compacted = recovered.value.apply(first_request, 100, execute);
  auto current_compacted = recovered.value.apply(
      request(opened.value, 1, 2, "one"), 100, execute);
  expect(!stale_compacted &&
             stale_compacted.status.code == session::Errc::stale_term &&
             !current_compacted &&
             current_compacted.status.code == session::Errc::acknowledged &&
             mutation_calls == 3,
         "compacted retry requires current envelope authority before ACK");
}

void expiry_and_replacement_tombstones_fail_closed_on_cached_replay() {
  auto state = machine(3, 3, 50);
  auto opened = state.open_session(client(3), 80, 1);
  int mutation_calls = 0;
  auto execute = [&](std::span<const std::byte>) {
    ++mutation_calls;
    return bytes("durable-result");
  };
  const auto original = request(opened.value, 1, 3, "mutation");
  auto committed = state.apply(original, 2, execute);
  auto before_expiry = state.advance_time(79, 3);
  auto at_expiry = state.advance_time(80, 4);
  const auto view = state.session(opened.value);
  expect(committed && before_expiry && before_expiry.value.empty() &&
             at_expiry && at_expiry.value.size() == 1 && view &&
             view.value.state == session::SessionState::tombstoned &&
             view.value.fence_reason == session::FenceReason::expired &&
             view.value.fenced_at == 80,
         "expiry is an ordered committed tombstone transition");

  // SEC-004: Expired tombstoned session replaying cached request_id fails closed.
  auto replay = state.apply(original, 90, execute);
  auto late = state.apply(request(opened.value, 2, 3, "late"), 5, execute);
  auto ack = state.acknowledge(opened.value, 1, 5);
  auto compact = state.compact_acked(opened.value, 5);
  expect(!replay && replay.status.code == session::Errc::session_fenced &&
             !late && late.status.code == session::Errc::session_fenced &&
             !ack && ack.status.code == session::Errc::session_fenced &&
             compact && compact.value == 0 && mutation_calls == 1,
         "expired tombstoned session rejects cached replay, late ops, and ack");

  auto replacement = state.open_session(client(3), 120, 5);
  expect(replacement &&
             replacement.value.fencing_epoch > opened.value.fencing_epoch,
         "client replacement strictly advances CSPRNG fencing epoch");
  auto old_retry = state.apply(original, 100, execute);
  expect(!old_retry && old_retry.status.code == session::Errc::session_fenced &&
             mutation_calls == 1,
         "replaced incarnation rejects cached request_id with session_fenced");

  auto restored = session::StateMachine::restore(state.checkpoint());
  expect(restored && restored.value.session_count() == 2 &&
             restored.value.session(opened.value).value.state ==
                 session::SessionState::tombstoned &&
             restored.value.session(replacement.value).value.state ==
                 session::SessionState::active,
         "checkpoint carries old tombstone and current incarnation together");
}

void invalid_inputs_and_corrupt_checkpoints_fail_closed() {
  expect(!session::StateMachine::create({0, 1, 1}, 1) &&
             !session::StateMachine::create({1, 1, 1}, 0),
         "zero window and term are rejected");
  auto state = machine(2);
  expect(!state.open_session({}, 10, 1), "nil client is rejected");
  auto opened = state.open_session(client(9), 10, 1);
  int mutation_calls = 0;
  auto execute = [&](std::span<const std::byte>) {
    ++mutation_calls;
    return bytes("ok");
  };
  auto zero = state.apply(request(opened.value, 0, 1, "zero"), 2, execute);
  auto gap = state.apply(request(opened.value, 2, 1, "gap"), 2, execute);
  auto old_commit = state.apply(request(opened.value, 1, 1, "one"), 1, execute);
  expect(!zero && zero.status.code == session::Errc::invalid_sequence &&
             !gap && gap.status.code == session::Errc::out_of_order &&
             !old_commit &&
             old_commit.status.code == session::Errc::invalid_commit_index &&
             mutation_calls == 0 && state.last_commit_index() == 1,
         "invalid sequence and ordering fail before mutation execution");

  auto image = state.checkpoint();
  auto truncated = session::StateMachine::restore(
      std::span<const std::byte>(image).first(image.size() - 1));
  image[12] ^= std::byte{0x40};
  auto corrupted = session::StateMachine::restore(image);
  expect(!truncated &&
             truncated.status.code == session::Errc::corrupt_checkpoint &&
             !corrupted &&
             corrupted.status.code == session::Errc::corrupt_checkpoint,
         "truncated and corrupt checkpoints fail closed");

  auto limited = session::StateMachine::create({2, 32, 2}, 1).value;
  auto limited_session = limited.open_session(client(10), 10, 1).value;
  int oversized_calls = 0;
  auto oversized = [&](std::span<const std::byte>) {
    ++oversized_calls;
    return bytes("too-large");
  };
  const auto limited_request =
      request(limited_session, 1, 1, "bounded-result");
  auto first_oversized = limited.apply(limited_request, 2, oversized);
  auto retry_oversized = limited.apply(limited_request, 99, oversized);
  auto restored_limited =
      session::StateMachine::restore(limited.checkpoint());
  auto recovered_oversized =
      restored_limited.value.apply(limited_request, 100, oversized);
  expect(!first_oversized &&
             first_oversized.status.code == session::Errc::result_too_large &&
             !retry_oversized &&
             retry_oversized.status.code == session::Errc::result_too_large &&
             restored_limited && !recovered_oversized &&
             recovered_oversized.status.code == session::Errc::result_too_large &&
             oversized_calls == 1,
         "bounded-result failure is committed and never invokes mutation twice");
}

void wal_session_store_survives_crash_recovery_and_compaction() {
  const auto dir = std::filesystem::temp_directory_path() /
                   "hfs_sec004_session_wal_test";
  std::filesystem::remove_all(dir);

  session::SessionToken tok1{};
  {
    auto store =
        session::WalSessionStore::open(dir, {4, 1024, 1024}, 3, 100);
    expect(static_cast<bool>(store), "WAL session store opens");
    auto opened = store.value->open_session(client(42), 500, 1);
    expect(static_cast<bool>(opened), "WAL open_session succeeds");
    tok1 = opened.value;

    int calls = 0;
    auto res = store.value->apply(
        request(tok1, 1, 3, "op1"), 2,
        [&](std::span<const std::byte>) {
          ++calls;
          return bytes("ok1");
        });
    expect(res && text(res.value.result) == "ok1" && calls == 1,
           "WAL apply commits");
    expect(static_cast<bool>(store.value->checkpoint_and_compact()),
           "WAL checkpoint_and_compact succeeds");

    auto res2 = store.value->apply(
        request(tok1, 2, 3, "op2"), 3,
        [&](std::span<const std::byte>) {
          ++calls;
          return bytes("ok2");
        });
    expect(res2 && text(res2.value.result) == "ok2" && calls == 2,
           "post-checkpoint WAL apply commits");
    (void)store.value->close();
  }

  {
    auto reopened =
        session::WalSessionStore::open(dir, {4, 1024, 1024}, 1, 0);
    expect(static_cast<bool>(reopened), "WAL session store reopens");
    expect(reopened.value->state().term() == 3 &&
               reopened.value->state().last_commit_index() == 3,
           "WAL recovery restores term and commit index");
    auto sv = reopened.value->state().session(tok1);
    expect(sv && sv.value.committed_through == 2,
           "WAL recovery restores exact CSPRNG token and committed floor");
    int calls = 0;
    auto replayed = reopened.value->apply(
        request(tok1, 2, 3, "op2"), 99,
        [&](std::span<const std::byte>) {
          ++calls;
          return bytes("bad");
        });
    expect(replayed &&
               replayed.value.disposition == session::Disposition::replayed &&
               text(replayed.value.result) == "ok2" && calls == 0,
           "WAL recovery preserves idempotency cache without re-execution");
    (void)reopened.value->fence_session(
        tok1, session::FenceReason::administrative, 4);
    auto fenced_retry = reopened.value->apply(
        request(tok1, 2, 3, "op2"), 100,
        [&](std::span<const std::byte>) {
          ++calls;
          return bytes("bad");
        });
    expect(!fenced_retry &&
               fenced_retry.status.code == session::Errc::session_fenced &&
               calls == 0,
           "fenced session on WAL store fails closed on cached replay");
    (void)reopened.value->close();
  }

  // Pre-checkpoint reopen with default initial_term=1 restores persisted term/now.
  const auto pre_dir = std::filesystem::temp_directory_path() /
                       "hfs_sec004_session_preckpt_test";
  std::filesystem::remove_all(pre_dir);
  session::SessionToken pre_tok{};
  {
    auto s = session::WalSessionStore::open(pre_dir, {4, 1024, 1024}, 3, 100);
    expect(static_cast<bool>(s), "pre-ckpt session store opens");
    auto op = s.value->open_session(client(43), 500, 1);
    expect(static_cast<bool>(op), "pre-ckpt open_session succeeds");
    pre_tok = op.value;
    auto r = s.value->apply(request(pre_tok, 1, 3, "m1"), 2,
                            [](std::span<const std::byte>) { return bytes("v1"); });
    expect(r && text(r.value.result) == "v1", "pre-ckpt apply succeeds");
    (void)s.value->close();
  }
  {
    auto s2 = session::WalSessionStore::open(pre_dir, {4, 1024, 1024}, 1, 0);
    expect(static_cast<bool>(s2) && s2.value->state().term() == 3 &&
               s2.value->state().now() == 100,
           "pre-ckpt reopen restores initial term=3 and now=100");
    int calls = 0;
    auto rep = s2.value->apply(request(pre_tok, 1, 3, "m1"), 9,
                               [&](std::span<const std::byte>) {
                                 ++calls;
                                 return bytes("x");
                               });
    expect(rep && rep.value.disposition == session::Disposition::replayed &&
               text(rep.value.result) == "v1" && calls == 0,
           "pre-ckpt reopen replays without re-execution");
    (void)s2.value->close();
  }
  std::filesystem::remove_all(pre_dir);

  std::filesystem::remove_all(dir);
}

}  // namespace

int main() {
  csprng_fencing_epoch_and_pre_cache_term_fencing_enforcement();
  durable_ack_floor_bounds_window_and_fences_compaction();
  expiry_and_replacement_tombstones_fail_closed_on_cached_replay();
  invalid_inputs_and_corrupt_checkpoints_fail_closed();
  wal_session_store_survives_crash_recovery_and_compaction();
  if (failures != 0) {
    std::cerr << failures << " session contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "session contract: ok\n";
  return 0;
}
