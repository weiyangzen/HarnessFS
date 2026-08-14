#include <harnessfs/raft/membership/membership.hpp>

#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using harnessfs::raft::membership::ChangeReview;
using harnessfs::raft::membership::ClusterMode;
using harnessfs::raft::membership::FailureDomains;
using harnessfs::raft::membership::Membership;
using harnessfs::raft::membership::MembershipErrc;
using harnessfs::raft::membership::MembershipPhase;
using harnessfs::raft::membership::Voter;
using harnessfs::raft::membership::VoterRole;
using harnessfs::raft::membership::VoterSet;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

Voter voter(std::uint64_t id, VoterRole role = VoterRole::storage,
            std::string suffix = {}) {
  if (suffix.empty()) suffix = std::to_string(id);
  return Voter{id, role,
               FailureDomains{"host-" + suffix, "power-" + suffix,
                              "disk-" + suffix}};
}

VoterSet make_set(std::vector<Voter> voters) {
  auto result = VoterSet::create(std::move(voters));
  REQUIRE(result);
  return std::move(result).value();
}

void supported_modes_are_domain_certified() {
  auto ordinary = make_set({voter(3), voter(1), voter(2)});
  REQUIRE(ordinary.mode() == ClusterMode::three_storage_voters);
  REQUIRE(ordinary.service_ha_certified());
  REQUIRE(ordinary.voters()[0].id == 1);

  auto witness = make_set(
      {voter(1), voter(2), voter(9, VoterRole::external_witness)});
  REQUIRE(witness.mode() == ClusterMode::two_storage_and_witness);
  REQUIRE(witness.service_ha_certified());
  REQUIRE(witness.find(9)->role == VoterRole::external_witness);

  auto too_many_witnesses = VoterSet::create(
      {voter(1), voter(2, VoterRole::external_witness),
       voter(3, VoterRole::external_witness)});
  REQUIRE(!too_many_witnesses);
  REQUIRE(too_many_witnesses.error().code ==
          MembershipErrc::unsupported_mode);
}

void every_advertised_domain_dimension_is_independent() {
  for (unsigned dimension = 0; dimension != 3; ++dimension) {
    auto first = voter(1);
    auto second = voter(2);
    auto third = voter(3, VoterRole::external_witness);
    if (dimension == 0) second.domains.host = first.domains.host;
    if (dimension == 1) second.domains.power = first.domains.power;
    if (dimension == 2) {
      second.domains.persistent_storage = first.domains.persistent_storage;
    }
    auto rejected =
        VoterSet::create({std::move(first), std::move(second), std::move(third)});
    REQUIRE(!rejected);
    REQUIRE(rejected.error().code == MembershipErrc::unsafe_topology);
  }

  auto empty_domain = voter(3, VoterRole::external_witness);
  empty_domain.domains.power.clear();
  auto rejected = VoterSet::create({voter(1), voter(2), empty_domain});
  REQUIRE(!rejected);
  REQUIRE(rejected.error().code == MembershipErrc::unsafe_topology);
}

void frozen_single_voter_fault_matrix_preserves_progress() {
  const std::vector<VoterSet> modes{
      make_set({voter(1), voter(2), voter(3)}),
      make_set({voter(1), voter(2),
                voter(3, VoterRole::external_witness)})};
  for (const auto& mode : modes) {
    REQUIRE(mode.has_quorum({1, 2, 3}));
    for (std::uint64_t failed = 1; failed <= 3; ++failed) {
      std::vector<std::uint64_t> survivors;
      for (std::uint64_t id = 1; id <= 3; ++id) {
        if (id != failed) survivors.push_back(id);
      }
      REQUIRE(mode.has_quorum(survivors));
      REQUIRE(!mode.has_quorum({failed}));
      std::vector<std::pair<std::uint64_t, std::uint64_t>> matches;
      for (auto id : survivors) matches.emplace_back(id, 17);
      matches.emplace_back(failed, 16);
      REQUIRE(mode.replication_quorum_index(matches) == 17);
    }
    REQUIRE(!mode.has_quorum({}));
    REQUIRE(mode.has_quorum({1, 1, 2}));
    REQUIRE(!mode.has_quorum({1, 1, 77}));
  }
}

void reviewed_joint_consensus_rejects_unsafe_and_overlapping_changes() {
  auto initial = make_set({voter(1), voter(2), voter(3)});
  auto opened = Membership::create(initial, 7);
  REQUIRE(opened);
  auto membership = std::move(opened).value();

  auto two_replacements = make_set({voter(1), voter(4), voter(5)});
  auto unsafe = membership.begin_change(
      two_replacements, ChangeReview{"review-a", 1, 7, 20}, 20);
  REQUIRE(!unsafe);
  REQUIRE(unsafe.error.code == MembershipErrc::unsafe_change);

  auto replacement = make_set({voter(1), voter(2), voter(4)});
  auto behind = membership.begin_change(
      replacement, ChangeReview{"review-b", 2, 7, 19}, 20);
  REQUIRE(!behind);
  REQUIRE(behind.error.code == MembershipErrc::replacement_not_caught_up);

  auto stale = membership.begin_change(
      replacement, ChangeReview{"review-c", 2, 6, 20}, 20);
  REQUIRE(!stale);
  REQUIRE(stale.error.code == MembershipErrc::stale_review);

  REQUIRE(membership.begin_change(
      replacement, ChangeReview{"review-d", 2, 7, 20}, 20));
  REQUIRE(membership.phase() == MembershipPhase::joint);
  auto overlap = membership.begin_change(
      replacement, ChangeReview{"review-e", 2, 7, 20}, 20);
  REQUIRE(!overlap);
  REQUIRE(overlap.error.code == MembershipErrc::change_in_progress);

  REQUIRE(!membership.can_commit({1, 3}));  // old majority only
  REQUIRE(!membership.can_commit({1, 4}));  // new majority only
  REQUIRE(membership.can_commit({2, 3, 4}));
  REQUIRE(membership.replication_quorum_index(
              {{1, 20}, {2, 20}, {3, 19}, {4, 19}}) == 20);
  auto premature = membership.finalize_change({2, 3, 4});
  REQUIRE(!premature);
  REQUIRE(premature.error.code == MembershipErrc::unsafe_change);
  REQUIRE(membership.commit_joint_configuration({2, 3, 4}));
  REQUIRE(membership.joint_configuration_committed());
  REQUIRE(membership.finalize_change({2, 3, 4}));
  REQUIRE(membership.phase() == MembershipPhase::stable);
  REQUIRE(membership.epoch() == 8);
  REQUIRE(membership.current().contains(4));
  REQUIRE(!membership.current().contains(3));
}

void committed_joint_configuration_cannot_be_abandoned() {
  auto opened = Membership::create(
      make_set({voter(1), voter(2),
                voter(3, VoterRole::external_witness)}));
  REQUIRE(opened);
  auto membership = std::move(opened).value();
  auto ordinary = make_set({voter(1), voter(2), voter(4)});
  REQUIRE(membership.begin_change(
      ordinary, ChangeReview{"replace-witness", 1, 1, 11}, 11));
  REQUIRE(membership.commit_joint_configuration({1, 2}));
  auto rejected = membership.abort_uncommitted_change();
  REQUIRE(!rejected);
  REQUIRE(rejected.error.code == MembershipErrc::unsafe_change);
  REQUIRE(membership.finalize_change({1, 2}));
  REQUIRE(membership.current().mode() ==
          ClusterMode::three_storage_voters);
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests = {
      {"supported certified modes", supported_modes_are_domain_certified},
      {"independent failure domains",
       every_advertised_domain_dimension_is_independent},
      {"frozen voter fault matrix",
       frozen_single_voter_fault_matrix_preserves_progress},
      {"reviewed joint consensus",
       reviewed_joint_consensus_rejects_unsafe_and_overlapping_changes},
      {"committed joint configuration",
       committed_joint_configuration_cannot_be_abandoned},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& exception) {
      std::cerr << name << ": " << exception.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " membership contract tests passed\n";
  return 0;
}
