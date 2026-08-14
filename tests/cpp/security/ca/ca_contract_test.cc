#include "harnessfs/security/ca/ca.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

#include <unistd.h>

namespace {

namespace ca = harnessfs::security::ca;
namespace raft = harnessfs::raft::core;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

template <class T>
T filled(std::uint8_t byte) {
  T result{};
  result.fill(byte);
  return result;
}

ca::Identity identity(std::uint8_t byte) {
  return filled<ca::Identity>(byte);
}

ca::Authority authority(std::uint64_t generation, std::uint8_t byte) {
  return {generation, filled<ca::Fingerprint>(byte)};
}

ca::CertificateEvidence certificate(const ca::TrustSnapshot& trust,
                                    ca::Authority issuer) {
  return {true,
          true,
          trust.cluster_id,
          identity(0x31),
          filled<ca::CertificateSerial>(0x41),
          issuer,
          1'000,
          1'200};
}

raft::LogEntry entry(raft::LogIndex index, const ca::Command& command,
                     raft::Term term = 1) {
  return {index, term, ca::encode_command(command)};
}

ca::BootstrapCommand bootstrap() {
  return {identity(0x11), authority(1, 0x21), 300, 120};
}

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    static std::atomic<unsigned> sequence{};
    path_ = std::filesystem::temp_directory_path() /
            ("hfs-security-ca-" + std::to_string(::getpid()) + "-" +
             std::to_string(sequence.fetch_add(1)));
    REQUIRE(std::filesystem::create_directory(path_));
  }

  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }

  [[nodiscard]] std::filesystem::path journal(unsigned node) const {
    return path_ / ("node-" + std::to_string(node) + ".wal");
  }

 private:
  std::filesystem::path path_;
};

std::unique_ptr<raft::Node> open_node(const std::filesystem::path& path,
                                      std::uint64_t self,
                                      std::uint64_t peer) {
  auto opened = raft::Node::open({self, peer, path});
  REQUIRE(opened);
  return std::move(opened.value);
}

void elect(raft::Node& candidate, raft::Node& voter) {
  auto vote = candidate.begin_election();
  REQUIRE(vote);
  auto response = voter.handle_vote_request(vote.value);
  REQUIRE(response && response.value.granted);
  REQUIRE(candidate.handle_vote_response(response.value));
  REQUIRE(candidate.role() == raft::Role::leader);
}

raft::LogEntry commit(raft::Node& leader, raft::Node& follower,
                      const ca::Command& command) {
  auto proposed = leader.propose(ca::encode_command(command));
  REQUIRE(proposed);
  auto append = leader.make_append_request(proposed.value.index);
  REQUIRE(append);
  auto response = follower.handle_append_request(append.value);
  REQUIRE(response && response.value.success);
  auto committed = leader.handle_append_response(response.value);
  REQUIRE(committed && committed.value.size() == 1);
  REQUIRE(leader.commit_index() == proposed.value.index);
  return proposed.value;
}

void proposals_do_not_change_trust_before_raft_commit() {
  TemporaryDirectory directory;
  auto leader = open_node(directory.journal(1), 1, 2);
  auto follower = open_node(directory.journal(2), 2, 1);
  elect(*leader, *follower);

  ca::StateMachine state;
  auto proposed = leader->propose(ca::encode_command(bootstrap()));
  REQUIRE(proposed);
  auto rejected = state.apply_committed(proposed.value,
                                        leader->commit_index());
  REQUIRE(!rejected);
  REQUIRE(rejected.code == ca::StateErrc::uncommitted_entry);
  REQUIRE(!state.snapshot());
  REQUIRE(state.last_applied_index() == 0);

  auto append = leader->make_append_request(proposed.value.index);
  REQUIRE(append);
  auto response = follower->handle_append_request(append.value);
  REQUIRE(response && response.value.success);
  auto committed = leader->handle_append_response(response.value);
  REQUIRE(committed && committed.value.size() == 1);
  REQUIRE(state.apply_committed(proposed.value, leader->commit_index()));
  REQUIRE(state.snapshot());
  REQUIRE(state.snapshot()->commit_index == proposed.value.index);
}

void committed_rotation_has_a_strict_bounded_overlap_and_replays() {
  TemporaryDirectory directory;
  auto leader = open_node(directory.journal(1), 1, 2);
  auto follower = open_node(directory.journal(2), 2, 1);
  elect(*leader, *follower);

  const auto bootstrap_entry = commit(*leader, *follower, bootstrap());
  const ca::RotateCommand rotation{identity(0x11), 1, authority(2, 0x22),
                                   1'040, 1'100};
  const auto rotation_entry = commit(*leader, *follower, rotation);

  ca::StateMachine state;
  REQUIRE(state.apply_committed(bootstrap_entry, leader->commit_index()));
  const auto before = *state.snapshot();
  REQUIRE(before.active_authority == authority(1, 0x21));
  REQUIRE(!before.retiring_authority);
  REQUIRE(state.apply_committed(rotation_entry, leader->commit_index()));
  const auto overlap = *state.snapshot();
  REQUIRE(overlap.active_authority == authority(2, 0x22));
  REQUIRE(overlap.retiring_authority);
  REQUIRE(overlap.retiring_authority->authority == authority(1, 0x21));
  REQUIRE(overlap.retiring_authority->activated_at_unix_seconds == 1'040);
  REQUIRE(overlap.retiring_authority->accepted_before_unix_seconds == 1'100);
  REQUIRE(overlap.commit_index == rotation_entry.index);

  auto old_certificate = certificate(overlap, authority(1, 0x21));
  auto new_certificate = certificate(overlap, authority(2, 0x22));
  REQUIRE(ca::verify_certificate(overlap, old_certificate, 1'099));
  REQUIRE(ca::verify_certificate(overlap, new_certificate, 1'099));
  REQUIRE(ca::verify_certificate(overlap, new_certificate, 1'100));
  const auto boundary =
      ca::verify_certificate(overlap, old_certificate, 1'100);
  REQUIRE(!boundary);
  REQUIRE(boundary.code == ca::CertificateErrc::retired_authority);

  const auto policy = state.authentication_policy();
  REQUIRE(policy);
  REQUIRE(policy->active_authority_generation == 2);
  REQUIRE(policy->retiring_authority);
  REQUIRE(policy->retiring_authority->generation == 1);
  REQUIRE(policy->retiring_authority->accepted_before_unix_seconds == 1'100);
  REQUIRE(policy->commit_index == rotation_entry.index);

  const ca::RetireCommand retirement{identity(0x11), 2, 1, 1'100};
  const auto retirement_entry = commit(*leader, *follower, retirement);
  REQUIRE(state.apply_committed(retirement_entry, leader->commit_index()));
  REQUIRE(!state.snapshot()->retiring_authority);
  REQUIRE(ca::verify_certificate(*state.snapshot(), new_certificate, 1'100));
  REQUIRE(ca::verify_certificate(*state.snapshot(), old_certificate, 1'099)
              .code == ca::CertificateErrc::untrusted_authority);

  ca::StateMachine replay;
  REQUIRE(replay.apply_committed(bootstrap_entry, retirement_entry.index));
  REQUIRE(replay.apply_committed(rotation_entry, retirement_entry.index));
  REQUIRE(replay.apply_committed(retirement_entry, retirement_entry.index));
  REQUIRE(replay.snapshot() == state.snapshot());
  REQUIRE(replay.authentication_policy() == state.authentication_policy());
}

void invalid_commands_and_entries_fail_atomically() {
  ca::StateMachine state;
  auto malformed = entry(1, bootstrap());
  malformed.command.pop_back();
  auto status = state.apply_committed(malformed, 1);
  REQUIRE(!status && status.code == ca::StateErrc::malformed_command);
  REQUIRE(state.last_applied_index() == 0);

  auto zero_term = entry(1, bootstrap(), 0);
  status = state.apply_committed(zero_term, 1);
  REQUIRE(!status && status.code == ca::StateErrc::uncommitted_entry);
  REQUIRE(state.apply_committed(entry(1, bootstrap()), 1));
  const auto original = state.snapshot();

  auto duplicate = state.apply_committed(entry(1, bootstrap()), 1);
  REQUIRE(!duplicate && duplicate.code == ca::StateErrc::stale_entry);
  auto second_bootstrap = state.apply_committed(entry(2, bootstrap()), 2);
  REQUIRE(!second_bootstrap &&
          second_bootstrap.code == ca::StateErrc::already_bootstrapped);

  ca::RotateCommand wrong_cluster{identity(0x12), 1, authority(2, 0x22),
                                  1'000, 1'050};
  status = state.apply_committed(entry(2, wrong_cluster), 2);
  REQUIRE(!status && status.code == ca::StateErrc::wrong_cluster);
  ca::RotateCommand too_long{identity(0x11), 1, authority(2, 0x22),
                            1'000, 1'121};
  status = state.apply_committed(entry(2, too_long), 2);
  REQUIRE(!status && status.code == ca::StateErrc::overlap_out_of_bounds);
  ca::RotateCommand skipped_generation{identity(0x11), 1,
                                       authority(3, 0x23), 1'000, 1'050};
  status = state.apply_committed(entry(2, skipped_generation), 2);
  REQUIRE(!status && status.code == ca::StateErrc::invalid_command);
  REQUIRE(state.snapshot() == original);
  REQUIRE(state.last_applied_index() == 1);

  ca::RotateCommand valid_rotation{identity(0x11), 1, authority(2, 0x22),
                                   1'000, 1'050};
  REQUIRE(state.apply_committed(entry(2, valid_rotation), 2));
  ca::RotateCommand concurrent{identity(0x11), 2, authority(3, 0x23),
                               1'010, 1'060};
  status = state.apply_committed(entry(3, concurrent), 3);
  REQUIRE(!status && status.code == ca::StateErrc::rotation_in_progress);
  ca::RetireCommand early{identity(0x11), 2, 1, 1'049};
  status = state.apply_committed(entry(3, early), 3);
  REQUIRE(!status && status.code == ca::StateErrc::overlap_out_of_bounds);
  REQUIRE(state.last_applied_index() == 2);
}

void certificate_misuse_matrix_fails_closed() {
  ca::StateMachine state;
  REQUIRE(state.apply_committed(entry(1, bootstrap()), 1));
  const auto trust = *state.snapshot();
  const auto good = certificate(trust, trust.active_authority);
  REQUIRE(ca::verify_certificate(trust, good, 1'100));

  auto absent = good;
  absent.presented = false;
  REQUIRE(ca::verify_certificate(trust, absent, 1'100).code ==
          ca::CertificateErrc::certificate_absent);
  auto unverified = good;
  unverified.chain_verified = false;
  REQUIRE(ca::verify_certificate(trust, unverified, 1'100).code ==
          ca::CertificateErrc::certificate_chain_unverified);
  auto malformed = good;
  malformed.subject_id = {};
  REQUIRE(ca::verify_certificate(trust, malformed, 1'100).code ==
          ca::CertificateErrc::malformed_certificate);
  auto wrong_cluster = good;
  wrong_cluster.cluster_id = identity(0x12);
  REQUIRE(ca::verify_certificate(trust, wrong_cluster, 1'100).code ==
          ca::CertificateErrc::wrong_cluster);
  REQUIRE(ca::verify_certificate(trust, good, 999).code ==
          ca::CertificateErrc::certificate_not_yet_valid);
  REQUIRE(ca::verify_certificate(trust, good, 1'200).code ==
          ca::CertificateErrc::certificate_expired);
  auto too_long = good;
  too_long.not_after_unix_seconds = 1'301;
  REQUIRE(ca::verify_certificate(trust, too_long, 1'100).code ==
          ca::CertificateErrc::certificate_lifetime_too_long);
  auto unknown = good;
  unknown.issuer = authority(9, 0x29);
  REQUIRE(ca::verify_certificate(trust, unknown, 1'100).code ==
          ca::CertificateErrc::untrusted_authority);

  auto unbounded = trust;
  unbounded.retiring_authority =
      ca::RetiringAuthority{authority(9, 0x29), 1'000, 1'121};
  REQUIRE(!ca::valid(unbounded));
  REQUIRE(ca::verify_certificate(unbounded, good, 1'100).code ==
          ca::CertificateErrc::invalid_trust_snapshot);
}

}  // namespace

int main() {
  try {
    proposals_do_not_change_trust_before_raft_commit();
    committed_rotation_has_a_strict_bounded_overlap_and_replays();
    invalid_commands_and_entries_fail_atomically();
    certificate_misuse_matrix_fails_closed();
  } catch (const std::exception& exception) {
    std::cerr << exception.what() << '\n';
    return 1;
  }
  return 0;
}
