#include "harnessfs/session/session.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iostream>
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
  auto created = session::StateMachine::create(
      {window, 1024, 1024}, term, now);
  expect(static_cast<bool>(created), "valid state-machine configuration opens");
  return std::move(created.value);
}

void lost_reply_election_and_checkpoint_replay_exactly_once() {
  auto leader = machine(4, 5, 10);
  auto opened = leader.open_session(client(1), 100, 1);
  expect(static_cast<bool>(opened) && opened.value.fencing_epoch == 1,
         "first client incarnation gets fencing epoch one");
  const auto operation = request(opened.value, 1, 5, "publish:inode=41");

  int mutation_calls = 0;
  auto execute = [&](std::span<const std::byte> value) {
    ++mutation_calls;
    expect(!value.empty(), "executor sees the committed mutation bytes");
    return bytes("generation=1");
  };
  auto committed = leader.apply(operation, 2, execute);
  expect(committed && committed.value.disposition == session::Disposition::committed &&
             committed.value.commit_index == 2 &&
             text(committed.value.result) == "generation=1" &&
             mutation_calls == 1,
         "first delivery commits mutation and result together");

  auto lost_reply_retry = leader.apply(operation, 99, execute);
  expect(lost_reply_retry &&
             lost_reply_retry.value.disposition == session::Disposition::replayed &&
             lost_reply_retry.value.commit_index == 2 &&
             lost_reply_retry.value.result == committed.value.result &&
             mutation_calls == 1 && leader.last_commit_index() == 2,
         "lost reply replays exact committed result without another transition");

  expect(static_cast<bool>(leader.advance_term(8, 3)),
         "new leadership term is a committed transition");
  auto checkpoint = leader.checkpoint();
  auto successor = session::StateMachine::restore(checkpoint);
  expect(successor && successor.value.term() == 8 &&
             successor.value.last_commit_index() == 3,
         "successor leader restores durable session state");
  auto after_election = successor.value.apply(operation, 100, execute);
  expect(after_election && after_election.value.result == committed.value.result &&
             mutation_calls == 1 && successor.value.last_commit_index() == 3,
         "deduplication precedes current-term authorization after election");
  auto refreshed_term_retry = successor.value.apply(
      request(opened.value, 1, 8, "publish:inode=41"), 101, execute);
  expect(refreshed_term_retry &&
             refreshed_term_retry.value.result == committed.value.result &&
             mutation_calls == 1 && successor.value.last_commit_index() == 3,
         "replay identity survives a refreshed leader-term envelope");

  auto conflict = successor.value.apply(
      request(opened.value, 1, 5, "publish:different"), 4, execute);
  expect(!conflict && conflict.status.code == session::Errc::conflicting_retry &&
             mutation_calls == 1,
         "same sequence with different bytes fails closed");
  auto stale = successor.value.apply(
      request(opened.value, 2, 5, "publish:old-leader"), 4, execute);
  expect(!stale && stale.status.code == session::Errc::stale_term &&
             mutation_calls == 1,
         "old term cannot authorize a new sequence");
  auto current = successor.value.apply(
      request(opened.value, 2, 8, "publish:current-leader"), 4, execute);
  expect(current && current.value.commit_index == 4 && mutation_calls == 2,
         "current leader commits the next contiguous sequence once");

  auto fenced = successor.value.fence_session(
      opened.value, session::FenceReason::callback_lost, 5);
  expect(fenced && fenced.value, "callback loss commits a session tombstone");
  auto replay_after_fence = successor.value.apply(operation, 101, execute);
  expect(replay_after_fence &&
             replay_after_fence.value.result == committed.value.result &&
             mutation_calls == 2,
         "tombstone preserves an exact unacknowledged lost-reply result");
  auto forbidden = successor.value.apply(
      request(opened.value, 3, 8, "publish:after-fence"), 6, execute);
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
  expect(acked && acked.value && state.session(opened.value).value.ack_floor == 1,
         "contiguous ACK floor advances in a committed transition");
  auto third = state.apply(request(opened.value, 3, 1, "three"), 5, execute);
  expect(third && mutation_calls == 3,
         "durable ACK frees one unit of unacknowledged window capacity");
  auto before_compaction = state.apply(first_request, 100, execute);
  expect(before_compaction && before_compaction.value.result == first.value.result &&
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
             !beyond && beyond.status.code == session::Errc::ack_beyond_committed &&
             state.last_commit_index() == 6,
         "ACK floor rejects regression and gaps without changing durable state");
  auto final_ack = state.acknowledge(opened.value, 3, 7);
  auto final_compact = state.compact_acked(opened.value, 8);
  expect(final_ack && final_compact && final_compact.value == 2 &&
             state.session(opened.value).value.exact_result_count == 0,
         "fully acknowledged window compacts to bounded floor metadata");

  auto recovered = session::StateMachine::restore(state.checkpoint());
  expect(recovered && recovered.value.session(opened.value).value.ack_floor == 3 &&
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
  expect(!stale_compacted && stale_compacted.status.code == session::Errc::stale_term &&
             !current_compacted &&
             current_compacted.status.code == session::Errc::acknowledged &&
             mutation_calls == 3,
         "compacted retry requires current envelope authority before ACK classification");
}

void expiry_and_replacement_tombstones_preserve_identity() {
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
  expect(committed && before_expiry && before_expiry.value.empty() && at_expiry &&
             at_expiry.value.size() == 1 && view &&
             view.value.state == session::SessionState::tombstoned &&
             view.value.fence_reason == session::FenceReason::expired &&
             view.value.fenced_at == 80,
         "expiry is an ordered committed tombstone transition");

  auto replay = state.apply(original, 90, execute);
  auto late = state.apply(request(opened.value, 2, 3, "late"), 5, execute);
  auto ack = state.acknowledge(opened.value, 1, 5);
  auto compact = state.compact_acked(opened.value, 5);
  expect(replay && replay.value.result == committed.value.result &&
             !late && late.status.code == session::Errc::session_fenced &&
             !ack && ack.status.code == session::Errc::session_fenced &&
             compact && compact.value == 0 && mutation_calls == 1,
         "unacknowledged tombstoned result cannot be compacted or reexecuted");

  auto replacement = state.open_session(client(3), 120, 5);
  expect(replacement && replacement.value.fencing_epoch == 2,
         "client replacement advances never-reused fencing epoch");
  auto old_retry = state.apply(original, 100, execute);
  expect(old_retry && old_retry.value.result == committed.value.result &&
             mutation_calls == 1,
         "new incarnation cannot erase old committed result identity");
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

}  // namespace

int main() {
  lost_reply_election_and_checkpoint_replay_exactly_once();
  durable_ack_floor_bounds_window_and_fences_compaction();
  expiry_and_replacement_tombstones_preserve_identity();
  invalid_inputs_and_corrupt_checkpoints_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " session contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "session contract: ok\n";
  return 0;
}
