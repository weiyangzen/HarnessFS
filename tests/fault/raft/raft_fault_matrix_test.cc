#include <harnessfs/raft/checkpoint/checkpoint.hpp>
#include <harnessfs/raft/membership/membership.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

namespace {

namespace checkpoint = harnessfs::raft::checkpoint;
namespace membership = harnessfs::raft::membership;
using harnessfs::raft::core::Bytes;
using harnessfs::raft::core::LogEntry;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

Bytes bytes(std::string value) { return Bytes(value.begin(), value.end()); }

membership::Voter voter(std::uint64_t id,
                        membership::VoterRole role =
                            membership::VoterRole::storage) {
  const auto identity = std::to_string(id);
  return {id, role,
          {"host-" + identity, "power-" + identity,
           "persistent-" + identity}};
}

membership::VoterSet set(std::vector<membership::Voter> voters) {
  auto created = membership::VoterSet::create(std::move(voters));
  REQUIRE(created);
  return std::move(created).value();
}

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    static std::atomic<unsigned> sequence{};
    path_ = std::filesystem::temp_directory_path() /
            ("hfs-raft-fault-" + std::to_string(::getpid()) + "-" +
             std::to_string(sequence.fetch_add(1)));
    REQUIRE(std::filesystem::create_directory(path_));
  }
  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }
  [[nodiscard]] std::filesystem::path path() const {
    return path_ / "replacement.checkpoint";
  }

 private:
  std::filesystem::path path_;
};

void run_single_voter_failure_matrix(const membership::VoterSet& voters) {
  const std::vector<LogEntry> tail{
      {4, 2, bytes("create:/four")},
      {5, 2, bytes("rename:/four:/five")},
      {6, 2, bytes("commit:/five")},
  };
  TemporaryDirectory directory;
  auto opened = checkpoint::DurableCheckpoint::open(directory.path());
  REQUIRE(opened);
  auto store = std::move(opened).value();
  REQUIRE(store->install(
      checkpoint::Checkpoint{3, 1, 12, bytes("namespace-through-index-3")},
      3, 1));

  for (const auto& failed : voters.voters()) {
    std::vector<std::uint64_t> survivors;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> progress;
    for (const auto& candidate : voters.voters()) {
      if (candidate.id == failed.id) {
        progress.emplace_back(candidate.id, 5);
      } else {
        survivors.push_back(candidate.id);
        progress.emplace_back(candidate.id, 6);
      }
    }
    REQUIRE(voters.has_quorum(survivors));
    REQUIRE(voters.replication_quorum_index(progress) == 6);
    auto recovered = store->recover(tail, 6);
    REQUIRE(recovered);
    REQUIRE(recovered.value().committed_tail.size() == 3);
    REQUIRE(recovered.value().committed_tail.back().index == 6);
    REQUIRE(recovered.value().committed_tail.back().command ==
            bytes("commit:/five"));
  }

  for (std::size_t first = 0; first != voters.voters().size(); ++first) {
    for (std::size_t second = first + 1; second != voters.voters().size();
         ++second) {
      std::vector<std::uint64_t> survivor;
      for (std::size_t index = 0; index != voters.voters().size(); ++index) {
        if (index != first && index != second) {
          survivor.push_back(voters.voters()[index].id);
        }
      }
      REQUIRE(!voters.has_quorum(survivor));
    }
  }
}

void both_community_ha_modes_survive_the_frozen_matrix() {
  run_single_voter_failure_matrix(set({voter(1), voter(2), voter(3)}));
  run_single_voter_failure_matrix(
      set({voter(1), voter(2),
           voter(3, membership::VoterRole::external_witness)}));
}

void joint_change_requires_intersection_progress() {
  auto created = membership::Membership::create(
      set({voter(1), voter(2), voter(3)}), 44);
  REQUIRE(created);
  auto group = std::move(created).value();
  auto replacement = set({voter(1), voter(2), voter(4)});
  REQUIRE(group.begin_change(
      replacement,
      membership::ChangeReview{"operator-reviewed-44", 2, 44, 90}, 90));

  REQUIRE(group.replication_quorum_index(
              {{1, 91}, {2, 90}, {3, 91}, {4, 89}}) == 90);
  REQUIRE(!group.commit_joint_configuration({1, 3}));
  REQUIRE(!group.commit_joint_configuration({1, 4}));
  REQUIRE(group.commit_joint_configuration({2, 3, 4}));
  REQUIRE(group.finalize_change({2, 3, 4}));
  REQUIRE(group.current().contains(4));
  REQUIRE(!group.current().contains(3));
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests = {
      {"Community HA frozen matrix",
       both_community_ha_modes_survive_the_frozen_matrix},
      {"joint change intersections", joint_change_requires_intersection_progress},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& exception) {
      std::cerr << name << ": " << exception.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " Raft fault matrix tests passed\n";
  return 0;
}
