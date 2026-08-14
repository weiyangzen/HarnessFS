#include <harnessfs/manifest/manifest.hpp>
#include <harnessfs/raft/checkpoint/checkpoint.hpp>
#include "recovery.hpp"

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
namespace manifest = harnessfs::manifest;
namespace recovery = harnessfs::raft::recovery;
using harnessfs::raft::core::Bytes;
using harnessfs::raft::core::LogEntry;
using harnessfs::raft::membership::Voter;
using harnessfs::raft::membership::VoterRole;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

Bytes bytes(std::string value) { return Bytes(value.begin(), value.end()); }

template <class Fixed>
Fixed fixed(std::uint8_t seed) {
  Fixed value{};
  for (std::size_t index = 0; index != value.size(); ++index) {
    value[index] = static_cast<std::uint8_t>(seed + index);
  }
  return value;
}

Voter voter(std::uint64_t id,
            VoterRole role = VoterRole::storage) {
  const auto suffix = std::to_string(id);
  return {id, role,
          {"host-" + suffix, "power-" + suffix, "disk-" + suffix}};
}

recovery::VoterConfiguration configuration(recovery::CommunityMode mode,
                                           std::uint64_t first_id) {
  std::vector<Voter> voters;
  if (mode == recovery::CommunityMode::two_voter_cp) {
    voters = {voter(first_id), voter(first_id + 1)};
  } else if (mode == recovery::CommunityMode::two_storage_and_witness) {
    voters = {voter(first_id), voter(first_id + 1),
              voter(first_id + 2, VoterRole::external_witness)};
  } else {
    voters = {voter(first_id), voter(first_id + 1), voter(first_id + 2)};
  }
  return {mode, std::move(voters)};
}

recovery::EpochState before_epochs() {
  return {fixed<recovery::Uuid>(1), 10, 20, 30,
          fixed<recovery::Digest256>(41), fixed<recovery::Digest256>(81)};
}

struct Fixture {
  recovery::RecoveryManifest recovery;
  Bytes manifest_bytes{bytes("manifest-root-block")};
  Bytes shard_bytes{bytes("sealed-shard-payload")};
  std::uint64_t removed{};
  std::uint64_t added{};
};

Fixture planned_fixture(recovery::CommunityMode mode,
                        std::size_t replaced_index) {
  Fixture fixture;
  fixture.recovery.operation_id = fixed<recovery::Digest256>(121);
  fixture.recovery.kind = recovery::RecoveryKind::planned_replacement;
  fixture.recovery.source = configuration(mode, 1);
  fixture.recovery.replacement = fixture.recovery.source;
  const auto removed_voter =
      fixture.recovery.source.voters.at(replaced_index);
  fixture.removed = removed_voter.id;
  fixture.added = 10 + removed_voter.id;
  fixture.recovery.replacement.voters.at(replaced_index) =
      voter(fixture.added, removed_voter.role);
  for (const auto& source : fixture.recovery.source.voters) {
    if (source.id != fixture.removed) {
      fixture.recovery.authorizing_voters.push_back(source.id);
    }
  }
  if (mode == recovery::CommunityMode::two_voter_cp) {
    fixture.recovery.authorizing_voters.push_back(fixture.removed);
  }
  fixture.recovery.fence =
      {10, 20, {fixture.removed}, fixed<recovery::Digest256>(151), true};
  fixture.recovery.before = before_epochs();
  fixture.recovery.after = fixture.recovery.before;
  fixture.recovery.after.configuration_epoch = 21;
  fixture.recovery.checkpoint = {2, 1, 20, bytes("namespace@2")};
  fixture.recovery.raft_tail = {
      LogEntry{3, 2, bytes("publish-manifest")},
      LogEntry{4, 2, bytes("commit-pg-root")},
  };
  fixture.recovery.durable_commit = 4;
  fixture.recovery.metadata_image_digest = recovery::recovery_image_digest(
      fixture.recovery.checkpoint, fixture.recovery.raft_tail, 4);

  recovery::ShardReference shard{
      {fixed<recovery::Digest256>(181), 7, 1},
      manifest::blake3_256(fixture.shard_bytes),
      static_cast<std::uint32_t>(fixture.shard_bytes.size())};
  fixture.recovery.referenced_manifests.push_back(
      {manifest::blake3_256(fixture.manifest_bytes), {shard}});
  fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
  return fixture;
}

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    static std::atomic<unsigned> sequence{};
    path_ = std::filesystem::temp_directory_path() /
            ("hfs-quorum-recovery-" + std::to_string(::getpid()) + "-" +
             std::to_string(sequence.fetch_add(1)));
    REQUIRE(std::filesystem::create_directory(path_));
  }
  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }
  [[nodiscard]] std::filesystem::path checkpoint() const {
    return path_ / "metadata.checkpoint";
  }

 private:
  std::filesystem::path path_;
};

checkpoint::RecoveryImage durable_image(
    const recovery::RecoveryManifest& recovery_manifest) {
  TemporaryDirectory directory;
  auto opened = checkpoint::DurableCheckpoint::open(directory.checkpoint());
  REQUIRE(opened);
  auto durable = std::move(opened).value();
  REQUIRE(durable->install(recovery_manifest.checkpoint,
                           recovery_manifest.checkpoint.last_included_index,
                           recovery_manifest.checkpoint.last_included_term));
  auto image = durable->recover(recovery_manifest.raft_tail,
                                recovery_manifest.durable_commit);
  REQUIRE(image);
  return std::move(image).value();
}

void verify_inventory(recovery::Coordinator& coordinator,
                      const Fixture& fixture) {
  const auto& reference = fixture.recovery.referenced_manifests.front();
  auto corrupt = fixture.manifest_bytes;
  corrupt.front() ^= 0x5a;
  auto rejected = coordinator.verify_manifest(reference.root, corrupt);
  REQUIRE(!rejected);
  REQUIRE(rejected.error.code == recovery::Errc::digest_mismatch);
  REQUIRE(coordinator.verify_manifest(reference.root, fixture.manifest_bytes));

  auto short_shard = fixture.shard_bytes;
  short_shard.pop_back();
  rejected = coordinator.verify_shard(reference.shards.front().id, short_shard);
  REQUIRE(!rejected);
  REQUIRE(rejected.error.code == recovery::Errc::size_limit);
  REQUIRE(coordinator.verify_shard(reference.shards.front().id,
                                   fixture.shard_bytes));
}

std::vector<std::uint64_t> target_quorum(
    const recovery::VoterConfiguration& configuration) {
  std::vector<std::uint64_t> ready;
  for (std::size_t index = 0; index != recovery::quorum(configuration.mode);
       ++index) {
    ready.push_back(configuration.voters[index].id);
  }
  return ready;
}

void every_planned_community_replacement_restores_exact_image() {
  const std::vector modes{
      recovery::CommunityMode::two_voter_cp,
      recovery::CommunityMode::two_storage_and_witness,
      recovery::CommunityMode::three_storage_voters,
  };
  std::size_t cases = 0;
  for (const auto mode : modes) {
    for (std::size_t failed = 0; failed != recovery::voter_count(mode);
         ++failed) {
      auto fixture = planned_fixture(mode, failed);
      auto created = recovery::Coordinator::create(fixture.recovery);
      REQUIRE(created);
      auto coordinator = std::move(created).value();
      REQUIRE(coordinator.progress().phase == recovery::Phase::restoring_voters);
      REQUIRE(coordinator.progress().voters_required == 1);
      REQUIRE(!coordinator.authorize_write(fixture.recovery.after));

      auto wrong = durable_image(fixture.recovery);
      wrong.committed_tail.back().command.push_back(0);
      auto status = coordinator.restore_voter(fixture.added, wrong);
      REQUIRE(!status);
      REQUIRE(status.error.code == recovery::Errc::image_mismatch);
      REQUIRE(coordinator.restore_voter(fixture.added,
                                        durable_image(fixture.recovery)));
      REQUIRE(coordinator.progress().phase == recovery::Phase::reconciling);

      auto ready = target_quorum(fixture.recovery.replacement);
      status = coordinator.activate(ready, fixture.recovery.after);
      REQUIRE(!status);
      REQUIRE(status.error.code == recovery::Errc::reconciliation_incomplete);
      verify_inventory(coordinator, fixture);
      REQUIRE(coordinator.progress().phase == recovery::Phase::read_only_ready);

      std::vector<std::uint64_t> minority{ready.front()};
      status = coordinator.activate(minority, fixture.recovery.after);
      REQUIRE(!status);
      REQUIRE(status.error.code == recovery::Errc::quorum_unavailable);
      REQUIRE(coordinator.activate(ready, fixture.recovery.after));
      REQUIRE(coordinator.progress().writable);
      status = coordinator.authorize_write(fixture.recovery.before);
      REQUIRE(!status);
      REQUIRE(status.error.code == recovery::Errc::stale_authority);
      REQUIRE(coordinator.authorize_write(fixture.recovery.after));
      ++cases;
    }
  }
  REQUIRE(cases == 8);
}

Fixture forced_fixture(recovery::CommunityMode mode) {
  auto fixture = planned_fixture(mode, recovery::voter_count(mode) - 1);
  fixture.recovery.kind = recovery::RecoveryKind::forced_quorum_recovery;
  fixture.recovery.replacement = configuration(mode, 11);
  fixture.recovery.authorizing_voters = {1};
  fixture.recovery.fence.fenced_voters.clear();
  for (const auto& voter : fixture.recovery.source.voters) {
    fixture.recovery.fence.fenced_voters.push_back(voter.id);
  }
  fixture.recovery.after.cluster_epoch = 11;
  fixture.recovery.after.configuration_epoch = 21;
  fixture.recovery.after.write_epoch = 31;
  fixture.recovery.after.credential_key_id = fixed<recovery::Digest256>(51);
  fixture.recovery.after.fencing_key_id = fixed<recovery::Digest256>(91);
  fixture.removed = 2;
  fixture.added = 11;
  fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
  return fixture;
}

void every_forced_mode_fences_and_rotates_before_writes() {
  const std::vector modes{
      recovery::CommunityMode::two_voter_cp,
      recovery::CommunityMode::two_storage_and_witness,
      recovery::CommunityMode::three_storage_voters,
  };
  for (const auto mode : modes) {
    auto fixture = forced_fixture(mode);
    auto created = recovery::Coordinator::create(fixture.recovery);
    REQUIRE(created);
    auto coordinator = std::move(created).value();
    REQUIRE(coordinator.progress().voters_required ==
            recovery::voter_count(mode));
    const auto image = durable_image(fixture.recovery);
    for (const auto& voter : fixture.recovery.replacement.voters) {
      REQUIRE(coordinator.restore_voter(voter.id, image));
    }
    verify_inventory(coordinator, fixture);

    auto stale_authority = fixture.recovery.after;
    stale_authority.write_epoch = fixture.recovery.before.write_epoch;
    auto ready = target_quorum(fixture.recovery.replacement);
    auto status = coordinator.activate(ready, stale_authority);
    REQUIRE(!status);
    REQUIRE(status.error.code == recovery::Errc::stale_authority);
    REQUIRE(coordinator.activate(ready, fixture.recovery.after));
    REQUIRE(!coordinator.authorize_write(fixture.recovery.before));
    REQUIRE(coordinator.authorize_write(fixture.recovery.after));
  }
}

void invalid_quorum_fence_epoch_tail_and_inventory_fail_closed() {
  {
    auto fixture = planned_fixture(recovery::CommunityMode::two_voter_cp, 1);
    fixture.recovery.authorizing_voters = {1};
    fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
    const auto status = recovery::validate(fixture.recovery);
    REQUIRE(!status);
    REQUIRE(status.error.code == recovery::Errc::quorum_unavailable);
  }
  {
    auto fixture = forced_fixture(recovery::CommunityMode::two_voter_cp);
    fixture.recovery.fence.fenced_voters = {1};
    fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
    const auto status = recovery::validate(fixture.recovery);
    REQUIRE(!status);
    REQUIRE(status.error.code == recovery::Errc::fence_required);
  }
  {
    auto fixture = forced_fixture(recovery::CommunityMode::two_voter_cp);
    fixture.recovery.after.credential_key_id =
        fixture.recovery.before.credential_key_id;
    fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
    const auto status = recovery::validate(fixture.recovery);
    REQUIRE(!status);
    REQUIRE(status.error.code == recovery::Errc::key_reuse);
  }
  {
    auto fixture = forced_fixture(recovery::CommunityMode::two_voter_cp);
    fixture.recovery.authorizing_voters = {1, 2};
    fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
    const auto status = recovery::validate(fixture.recovery);
    REQUIRE(!status);
    REQUIRE(status.error.code == recovery::Errc::quorum_unavailable);
  }
  {
    auto fixture = planned_fixture(
        recovery::CommunityMode::three_storage_voters, 2);
    fixture.recovery.raft_tail.front().index = 4;
    fixture.recovery.metadata_image_digest = recovery::recovery_image_digest(
        fixture.recovery.checkpoint, fixture.recovery.raft_tail,
        fixture.recovery.durable_commit);
    fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
    const auto status = recovery::validate(fixture.recovery);
    REQUIRE(!status);
    REQUIRE(status.error.code == recovery::Errc::tail_mismatch);
  }
  {
    auto fixture = planned_fixture(
        recovery::CommunityMode::three_storage_voters, 2);
    fixture.recovery.metadata_image_digest.front() ^= 1;
    fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
    const auto status = recovery::validate(fixture.recovery);
    REQUIRE(!status);
    REQUIRE(status.error.code == recovery::Errc::image_mismatch);
  }
  {
    auto fixture = planned_fixture(
        recovery::CommunityMode::three_storage_voters, 2);
    fixture.recovery.referenced_manifests.push_back(
        fixture.recovery.referenced_manifests.front());
    fixture.recovery.manifest_digest = recovery::fingerprint(fixture.recovery);
    const auto status = recovery::validate(fixture.recovery);
    REQUIRE(!status);
    REQUIRE(status.error.code == recovery::Errc::invalid_argument);
  }
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests = {
      {"all planned Community modes",
       every_planned_community_replacement_restores_exact_image},
      {"forced Community modes",
       every_forced_mode_fences_and_rotates_before_writes},
      {"fail-closed recovery manifest",
       invalid_quorum_fence_epoch_tail_and_inventory_fail_closed},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& exception) {
      std::cerr << name << ": " << exception.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size()
            << " quorum recovery contract groups passed\n";
  return 0;
}
