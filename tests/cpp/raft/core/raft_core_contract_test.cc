#include "harnessfs/raft/core/core.hpp"

#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

namespace {

using harnessfs::raft::core::AppendRequest;
using harnessfs::raft::core::Bytes;
using harnessfs::raft::core::Configuration;
using harnessfs::raft::core::DurableLog;
using harnessfs::raft::core::Errc;
using harnessfs::raft::core::HardState;
using harnessfs::raft::core::JournalIdentity;
using harnessfs::raft::core::LogEntry;
using harnessfs::raft::core::Node;
using harnessfs::raft::core::Role;
using harnessfs::raft::core::VoteRequest;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

Bytes bytes(std::string value) {
  return Bytes(value.begin(), value.end());
}

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    static std::atomic<unsigned> sequence{};
    path_ = std::filesystem::temp_directory_path() /
            ("hfs-raft-core-" + std::to_string(::getpid()) + "-" +
             std::to_string(sequence.fetch_add(1)));
    REQUIRE(std::filesystem::create_directory(path_));
  }

  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }

  TemporaryDirectory(const TemporaryDirectory&) = delete;
  TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

  [[nodiscard]] std::filesystem::path journal(unsigned id) const {
    return path_ / ("node-" + std::to_string(id) + ".wal");
  }

 private:
  std::filesystem::path path_;
};

std::unique_ptr<Node> open_node(const std::filesystem::path& path,
                                std::uint64_t self, std::uint64_t peer) {
  auto opened = Node::open(Configuration{self, peer, path});
  REQUIRE(opened);
  return std::move(opened.value);
}

void elect(Node& candidate, Node& voter) {
  auto request = candidate.begin_election();
  REQUIRE(request);
  REQUIRE(candidate.role() == Role::candidate);
  auto response = voter.handle_vote_request(request.value);
  REQUIRE(response);
  REQUIRE(response.value.granted);
  REQUIRE(candidate.handle_vote_response(response.value));
  REQUIRE(candidate.role() == Role::leader);
  REQUIRE(candidate.has_quorum());
}

LogEntry replicate_and_commit(Node& leader, Node& follower,
                              std::string command) {
  auto proposal = leader.propose(bytes(std::move(command)));
  REQUIRE(proposal);
  REQUIRE(leader.commit_index() + 1 == proposal.value.index);
  auto append = leader.make_append_request(proposal.value.index);
  REQUIRE(append);
  auto response = follower.handle_append_request(append.value);
  REQUIRE(response);
  REQUIRE(response.value.success);
  auto committed = leader.handle_append_response(response.value);
  REQUIRE(committed);
  REQUIRE(committed.value.size() == 1);
  REQUIRE(committed.value.front() == proposal.value);

  auto heartbeat = leader.make_append_request(leader.last_log_index() + 1);
  REQUIRE(heartbeat);
  auto heartbeat_response = follower.handle_append_request(heartbeat.value);
  REQUIRE(heartbeat_response);
  REQUIRE(heartbeat_response.value.success);
  REQUIRE(follower.commit_index() == leader.commit_index());
  return proposal.value;
}

void empty_and_nonempty_restart_replay() {
  TemporaryDirectory directory;
  const auto first_path = directory.journal(1);
  const auto second_path = directory.journal(2);
  {
    auto first = open_node(first_path, 1, 2);
    auto second = open_node(second_path, 2, 1);
    REQUIRE(first->current_term() == 0);
    REQUIRE(first->last_log_index() == 0);
    REQUIRE(first->commit_index() == 0);
    REQUIRE(first->committed_entries_after(0));
    REQUIRE(first->committed_entries_after(0).value.empty());
    elect(*first, *second);
    const auto entry = replicate_and_commit(*first, *second, "create inode 7");
    REQUIRE(entry.index == 1);
  }
  {
    auto first = open_node(first_path, 1, 2);
    auto second = open_node(second_path, 2, 1);
    REQUIRE(first->role() == Role::follower);
    REQUIRE(first->current_term() == 1);
    REQUIRE(first->voted_for() == 1);
    REQUIRE(first->last_log_index() == 1);
    REQUIRE(first->commit_index() == 1);
    auto replay = first->committed_entries_after(0);
    REQUIRE(replay);
    REQUIRE(replay.value.size() == 1);
    REQUIRE(replay.value[0].command == bytes("create inode 7"));
    REQUIRE(second->commit_index() == 1);
    REQUIRE(second->committed_entries_after(0).value == replay.value);
  }
}

void crash_before_ack_never_applies_uncommitted_entry() {
  TemporaryDirectory directory;
  const auto first_path = directory.journal(1);
  const auto second_path = directory.journal(2);
  {
    auto first = open_node(first_path, 1, 2);
    auto second = open_node(second_path, 2, 1);
    elect(*first, *second);
    auto pending = first->propose(bytes("pending"));
    REQUIRE(pending);
    REQUIRE(first->last_log_index() == 1);
    REQUIRE(first->commit_index() == 0);
  }
  auto restarted = open_node(first_path, 1, 2);
  REQUIRE(restarted->last_log_index() == 1);
  REQUIRE(restarted->commit_index() == 0);
  REQUIRE(restarted->committed_entries_after(0).value.empty());
}

void torn_tail_preserves_the_committed_prefix() {
  TemporaryDirectory directory;
  const auto path = directory.journal(1);
  std::uintmax_t committed_size = 0;
  {
    auto opened = DurableLog::open(path);
    REQUIRE(opened);
    REQUIRE(opened.value->bind_identity(JournalIdentity{1, 2}));
    REQUIRE(opened.value->persist_hard_state(HardState{1, 1}));
    REQUIRE(opened.value->append({LogEntry{1, 1, bytes("committed")}}));
    REQUIRE(opened.value->persist_commit(1));
  }
  committed_size = std::filesystem::file_size(path);
  {
    std::ofstream output(path, std::ios::binary | std::ios::app);
    const std::uint8_t torn_header[] = {0x48, 0x53, 0x46, 0x52, 0x01,
                                        0x02, 0x03, 0x04, 0x05};
    output.write(reinterpret_cast<const char*>(torn_header),
                 sizeof(torn_header));
  }
  {
    auto recovered = DurableLog::open(path);
    REQUIRE(recovered);
    REQUIRE(recovered.value->commit_index() == 1);
    REQUIRE(recovered.value->entries().size() == 1);
    REQUIRE(recovered.value->entries()[0].command == bytes("committed"));
    REQUIRE(std::filesystem::file_size(path) == committed_size);
    REQUIRE(recovered.value->append({LogEntry{2, 1, bytes("torn")}}));
  }
  const auto damaged_size = std::filesystem::file_size(path);
  REQUIRE(damaged_size > committed_size);
  {
    std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
    file.seekg(-1, std::ios::end);
    char value = 0;
    file.read(&value, 1);
    value ^= 0x5a;
    file.seekp(-1, std::ios::end);
    file.write(&value, 1);
  }
  auto recovered = DurableLog::open(path);
  REQUIRE(recovered);
  REQUIRE(recovered.value->commit_index() == 1);
  REQUIRE(recovered.value->entries().size() == 1);
  REQUIRE(std::filesystem::file_size(path) == committed_size);
}

void corruption_before_the_tail_fails_closed() {
  TemporaryDirectory directory;
  const auto path = directory.journal(1);
  {
    auto opened = DurableLog::open(path);
    REQUIRE(opened);
    REQUIRE(opened.value->bind_identity(JournalIdentity{1, 2}));
    REQUIRE(opened.value->persist_hard_state(HardState{1, 1}));
    REQUIRE(opened.value->append({LogEntry{1, 1, bytes("first")}}));
    REQUIRE(opened.value->persist_commit(1));
    REQUIRE(opened.value->append({LogEntry{2, 1, bytes("second")}}));
  }
  // Identity and hard-state records are each 32 + 16 bytes. Flip the command
  // byte in the following append record while leaving later records present.
  {
    std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
    constexpr std::streamoff command_offset = 2 * 48 + 32 + 4 + 20;
    file.seekg(command_offset);
    char value = 0;
    file.read(&value, 1);
    value ^= 0x33;
    file.seekp(command_offset);
    file.write(&value, 1);
  }
  auto rejected = DurableLog::open(path);
  REQUIRE(!rejected);
  REQUIRE(rejected.status.code == Errc::corrupt_journal);
}

void one_vote_per_term_survives_restart_and_prevents_two_leaders() {
  TemporaryDirectory directory;
  const auto first_path = directory.journal(1);
  const auto second_path = directory.journal(2);
  auto first = open_node(first_path, 1, 2);
  auto second = open_node(second_path, 2, 1);
  auto first_request = first->begin_election();
  auto second_request = second->begin_election();
  REQUIRE(first_request && second_request);
  REQUIRE(first_request.value.term == second_request.value.term);
  auto first_denial = first->handle_vote_request(second_request.value);
  auto second_denial = second->handle_vote_request(first_request.value);
  REQUIRE(first_denial && second_denial);
  REQUIRE(!first_denial.value.granted);
  REQUIRE(!second_denial.value.granted);
  REQUIRE(!first->handle_vote_response(second_denial.value));
  REQUIRE(!second->handle_vote_response(first_denial.value));
  REQUIRE(first->role() != Role::leader);
  REQUIRE(second->role() != Role::leader);

  first.reset();
  first = open_node(first_path, 1, 2);
  auto repeated = first->handle_vote_request(second_request.value);
  REQUIRE(repeated);
  REQUIRE(!repeated.value.granted);
  REQUIRE(first->voted_for() == 1);

  auto next_term = first->begin_election();
  REQUIRE(next_term);
  auto granted = second->handle_vote_request(next_term.value);
  REQUIRE(granted && granted.value.granted);
  REQUIRE(first->handle_vote_response(granted.value));
  REQUIRE(first->role() == Role::leader);
  REQUIRE(second->role() != Role::leader);
}

void durable_identity_rejects_membership_drift() {
  TemporaryDirectory directory;
  const auto path = directory.journal(1);
  {
    auto first = open_node(path, 1, 2);
    REQUIRE(first->begin_election());
  }
  auto wrong_peer = Node::open(Configuration{1, 3, path});
  REQUIRE(!wrong_peer);
  REQUIRE(wrong_peer.status.code == Errc::invalid_argument);
  auto wrong_self = Node::open(Configuration{2, 1, path});
  REQUIRE(!wrong_self);
  REQUIRE(wrong_self.status.code == Errc::invalid_argument);
  auto original = open_node(path, 1, 2);
  REQUIRE(original->current_term() == 1);
  REQUIRE(original->voted_for() == 1);
}

void journal_has_exactly_one_live_writer() {
  TemporaryDirectory directory;
  const auto path = directory.journal(1);
  auto first = DurableLog::open(path);
  REQUIRE(first);
  auto concurrent = DurableLog::open(path);
  REQUIRE(!concurrent);
  REQUIRE(concurrent.status.code == Errc::io_error);
  first.value.reset();
  auto after_close = DurableLog::open(path);
  REQUIRE(after_close);
}

void stale_terms_and_outdated_candidates_are_rejected() {
  TemporaryDirectory directory;
  auto first = open_node(directory.journal(1), 1, 2);
  auto second = open_node(directory.journal(2), 2, 1);
  elect(*first, *second);
  REQUIRE(first->propose(bytes("newer-log")));

  auto outdated_campaign = second->begin_election();
  REQUIRE(outdated_campaign);
  REQUIRE(outdated_campaign.value.term == 2);
  auto denied = first->handle_vote_request(outdated_campaign.value);
  REQUIRE(denied);
  REQUIRE(!denied.value.granted);
  REQUIRE(first->role() == Role::follower);
  REQUIRE(first->current_term() == 2);

  AppendRequest stale;
  stale.term = 1;
  stale.leader_id = 2;
  auto stale_result = first->handle_append_request(stale);
  REQUIRE(stale_result);
  REQUIRE(!stale_result.value.success);
  REQUIRE(stale_result.value.reason == Errc::stale_term);
  REQUIRE(first->current_term() == 2);
}

void higher_term_responses_force_a_durable_step_down() {
  TemporaryDirectory directory;
  const auto first_path = directory.journal(1);
  auto first = open_node(first_path, 1, 2);
  auto campaign = first->begin_election();
  REQUIRE(campaign);
  const auto status = first->handle_vote_response(
      harnessfs::raft::core::VoteResponse{5, 2, false});
  REQUIRE(!status);
  REQUIRE(status.code == Errc::stale_term);
  REQUIRE(first->role() == Role::follower);
  REQUIRE(first->current_term() == 5);
  first.reset();
  first = open_node(first_path, 1, 2);
  REQUIRE(first->current_term() == 5);
  REQUIRE(!first->voted_for());
}

void committed_entries_cannot_be_overwritten() {
  TemporaryDirectory directory;
  auto first = open_node(directory.journal(1), 1, 2);
  auto second = open_node(directory.journal(2), 2, 1);
  elect(*first, *second);
  replicate_and_commit(*first, *second, "safe");

  AppendRequest conflicting;
  conflicting.term = first->current_term();
  conflicting.leader_id = 1;
  conflicting.entries.push_back(LogEntry{1, conflicting.term, bytes("unsafe")});
  conflicting.leader_commit = 1;
  auto response = second->handle_append_request(conflicting);
  REQUIRE(response);
  REQUIRE(!response.value.success);
  REQUIRE(response.value.reason == Errc::committed_conflict);
  REQUIRE(second->commit_index() == 1);
  REQUIRE(second->committed_entries_after(0).value[0].command == bytes("safe"));
}

void divergent_uncommitted_suffix_is_repaired() {
  TemporaryDirectory directory;
  const auto first_path = directory.journal(1);
  const auto second_path = directory.journal(2);
  {
    auto first = DurableLog::open(first_path);
    auto second = DurableLog::open(second_path);
    REQUIRE(first && second);
    REQUIRE(first.value->bind_identity(JournalIdentity{1, 2}));
    REQUIRE(second.value->bind_identity(JournalIdentity{2, 1}));
    REQUIRE(first.value->persist_hard_state(HardState{1, std::nullopt}));
    REQUIRE(second.value->persist_hard_state(HardState{1, std::nullopt}));
    REQUIRE(first.value->append({LogEntry{1, 1, bytes("winner")}}));
    REQUIRE(second.value->append({LogEntry{1, 1, bytes("loser")}}));
  }
  auto first = open_node(first_path, 1, 2);
  auto second = open_node(second_path, 2, 1);
  elect(*first, *second);
  auto append = first->make_append_request(1);
  REQUIRE(append);
  auto response = second->handle_append_request(append.value);
  REQUIRE(response && response.value.success);
  REQUIRE(second->last_log_index() == 1);
  REQUIRE(second->committed_entries_after(0).value.empty());
  auto committed = first->handle_append_response(response.value);
  REQUIRE(committed);
  REQUIRE(committed.value.empty());
  // A current-term entry commits both itself and the repaired older prefix.
  auto current = first->propose(bytes("term-two"));
  REQUIRE(current);
  auto current_append = first->make_append_request(2);
  REQUIRE(current_append);
  auto current_response = second->handle_append_request(current_append.value);
  REQUIRE(current_response && current_response.value.success);
  auto both = first->handle_append_response(current_response.value);
  REQUIRE(both);
  REQUIRE(both.value.size() == 2);
  REQUIRE(both.value[0].command == bytes("winner"));
  REQUIRE(both.value[1].command == bytes("term-two"));
}

void heartbeat_cannot_commit_an_unmatched_local_suffix() {
  TemporaryDirectory directory;
  const auto follower_path = directory.journal(2);
  {
    auto follower_log = DurableLog::open(follower_path);
    REQUIRE(follower_log);
    REQUIRE(follower_log.value->bind_identity(JournalIdentity{2, 1}));
    REQUIRE(follower_log.value->persist_hard_state(
        HardState{2, std::nullopt}));
    REQUIRE(follower_log.value->append(
        {LogEntry{1, 1, bytes("shared")},
         LogEntry{2, 1, bytes("divergent-local")}}));
  }
  auto follower = open_node(follower_path, 2, 1);
  AppendRequest heartbeat;
  heartbeat.term = 2;
  heartbeat.leader_id = 1;
  heartbeat.previous_log_index = 1;
  heartbeat.previous_log_term = 1;
  heartbeat.leader_commit = 2;
  auto response = follower->handle_append_request(heartbeat);
  REQUIRE(response && response.value.success);
  REQUIRE(response.value.match_index == 1);
  REQUIRE(follower->last_log_index() == 2);
  REQUIRE(follower->commit_index() == 1);
  REQUIRE(follower->committed_entries_after(0).value.size() == 1);
  REQUIRE(follower->committed_entries_after(0).value[0].command ==
          bytes("shared"));
}

void delayed_ack_cannot_regress_an_existing_commit() {
  TemporaryDirectory directory;
  const auto first_path = directory.journal(1);
  const auto second_path = directory.journal(2);
  {
    auto first = open_node(first_path, 1, 2);
    auto second = open_node(second_path, 2, 1);
    elect(*first, *second);
    replicate_and_commit(*first, *second, "one");
    replicate_and_commit(*first, *second, "two");
  }
  auto first = open_node(first_path, 1, 2);
  auto second = open_node(second_path, 2, 1);
  elect(*first, *second);
  auto partial = first->make_append_request(1, 1);
  REQUIRE(partial);
  auto response = second->handle_append_request(partial.value);
  REQUIRE(response && response.value.success);
  REQUIRE(response.value.match_index == 1);
  auto no_change = first->handle_append_response(response.value);
  REQUIRE(no_change);
  REQUIRE(no_change.value.empty());
  REQUIRE(first->commit_index() == 2);
}

void two_of_two_quorum_loss_refuses_mutation() {
  TemporaryDirectory directory;
  auto first = open_node(directory.journal(1), 1, 2);
  auto second = open_node(directory.journal(2), 2, 1);
  REQUIRE(!first->propose(bytes("not-leader")));
  auto campaign = first->begin_election();
  REQUIRE(campaign);
  REQUIRE(first->role() == Role::candidate);
  REQUIRE(!first->propose(bytes("one-voter")));

  auto vote = second->handle_vote_request(campaign.value);
  REQUIRE(vote && vote.value.granted);
  REQUIRE(first->handle_vote_response(vote.value));
  first->observe_peer_unavailable();
  REQUIRE(!first->has_quorum());
  const auto before = first->last_log_index();
  auto refused = first->propose(bytes("partitioned"));
  REQUIRE(!refused);
  REQUIRE(refused.status.code == Errc::quorum_unavailable);
  REQUIRE(first->last_log_index() == before);
  REQUIRE(first->commit_index() == 0);
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests = {
      {"empty and nonempty restart replay", empty_and_nonempty_restart_replay},
      {"crash before acknowledgement", crash_before_ack_never_applies_uncommitted_entry},
      {"torn journal tail", torn_tail_preserves_the_committed_prefix},
      {"middle corruption", corruption_before_the_tail_fails_closed},
      {"one vote per term", one_vote_per_term_survives_restart_and_prevents_two_leaders},
      {"durable identity", durable_identity_rejects_membership_drift},
      {"single journal writer", journal_has_exactly_one_live_writer},
      {"stale terms", stale_terms_and_outdated_candidates_are_rejected},
      {"higher-term response", higher_term_responses_force_a_durable_step_down},
      {"committed conflict", committed_entries_cannot_be_overwritten},
      {"divergent suffix repair", divergent_uncommitted_suffix_is_repaired},
      {"heartbeat commit bound", heartbeat_cannot_commit_an_unmatched_local_suffix},
      {"delayed acknowledgement", delayed_ack_cannot_regress_an_existing_commit},
      {"two-of-two quorum loss", two_of_two_quorum_loss_refuses_mutation},
  };
  unsigned failures = 0;
  for (const auto& [name, test] : tests) {
    try {
      test();
      std::cout << "PASS: " << name << '\n';
    } catch (const std::exception& error) {
      ++failures;
      std::cerr << "FAIL: " << name << ": " << error.what() << '\n';
    }
  }
  if (failures != 0) {
    std::cerr << failures << " Raft contract test(s) failed\n";
    return 1;
  }
  return 0;
}
