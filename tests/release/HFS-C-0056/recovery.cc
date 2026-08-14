#include "recovery.hpp"

#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <limits>
#include <set>

namespace harnessfs::raft::recovery {
namespace {

template <class Fixed>
bool all_zero(const Fixed& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

void put_u64(Bytes& output, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    output.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}

void put_bytes(Bytes& output, std::span<const std::uint8_t> value) {
  put_u64(output, value.size());
  output.insert(output.end(), value.begin(), value.end());
}

void put_string(Bytes& output, std::string_view value) {
  put_bytes(output, std::span{
                        reinterpret_cast<const std::uint8_t*>(value.data()),
                        value.size()});
}

template <class Fixed>
void put_fixed(Bytes& output, const Fixed& value) {
  output.insert(output.end(), value.begin(), value.end());
}

void put_voters(Bytes& output, const VoterConfiguration& configuration) {
  output.push_back(static_cast<std::uint8_t>(configuration.mode));
  auto voters = configuration.voters;
  std::sort(voters.begin(), voters.end(),
            [](const Voter& left, const Voter& right) {
              return left.id < right.id;
            });
  put_u64(output, voters.size());
  for (const auto& voter : voters) {
    put_u64(output, voter.id);
    output.push_back(static_cast<std::uint8_t>(voter.role));
    put_string(output, voter.domains.host);
    put_string(output, voter.domains.power);
    put_string(output, voter.domains.persistent_storage);
  }
}

void put_nodes(Bytes& output, std::vector<NodeId> voters) {
  std::sort(voters.begin(), voters.end());
  put_u64(output, voters.size());
  for (const auto voter : voters) put_u64(output, voter);
}

void put_epochs(Bytes& output, const EpochState& epochs) {
  put_fixed(output, epochs.cluster_uuid);
  put_u64(output, epochs.cluster_epoch);
  put_u64(output, epochs.configuration_epoch);
  put_u64(output, epochs.write_epoch);
  put_fixed(output, epochs.credential_key_id);
  put_fixed(output, epochs.fencing_key_id);
}

bool valid_domain(std::string_view value) {
  if (value.empty() || value.size() > membership::VoterSet::kMaximumDomainBytes) {
    return false;
  }
  return std::all_of(value.begin(), value.end(), [](unsigned char character) {
    return character >= 0x21 && character <= 0x7e;
  });
}

template <class Projection>
bool distinct_domains(const std::vector<Voter>& voters, Projection projection) {
  std::set<std::string_view> seen;
  for (const auto& voter : voters) {
    const auto value = std::string_view{projection(voter)};
    if (!valid_domain(value) || !seen.insert(value).second) return false;
  }
  return true;
}

Status validate_configuration(const VoterConfiguration& configuration) {
  const auto expected = voter_count(configuration.mode);
  if (expected == 0) {
    return Status::failure(Errc::unsupported_mode,
                           "unknown Community voter mode");
  }
  if (configuration.voters.size() != expected) {
    return Status::failure(Errc::unsafe_topology,
                           "voter count does not match Community mode");
  }

  std::set<NodeId> ids;
  std::size_t storage = 0;
  std::size_t witnesses = 0;
  for (const auto& voter : configuration.voters) {
    if (voter.id == 0 || !ids.insert(voter.id).second) {
      return Status::failure(Errc::unsafe_topology,
                             "voter IDs must be distinct and nonzero",
                             voter.id);
    }
    if (voter.role == VoterRole::storage) {
      ++storage;
    } else if (voter.role == VoterRole::external_witness) {
      ++witnesses;
    } else {
      return Status::failure(Errc::unsupported_mode, "unknown voter role",
                             voter.id);
    }
  }
  const bool roles_match =
      (configuration.mode == CommunityMode::two_voter_cp && storage == 2 &&
       witnesses == 0) ||
      (configuration.mode == CommunityMode::two_storage_and_witness &&
       storage == 2 && witnesses == 1) ||
      (configuration.mode == CommunityMode::three_storage_voters &&
       storage == 3 && witnesses == 0);
  if (!roles_match) {
    return Status::failure(Errc::unsupported_mode,
                           "voter roles do not match Community mode");
  }

  const bool independent =
      distinct_domains(configuration.voters, [](const Voter& voter) {
        return std::string_view{voter.domains.host};
      }) &&
      distinct_domains(configuration.voters, [](const Voter& voter) {
        return std::string_view{voter.domains.power};
      }) &&
      distinct_domains(configuration.voters, [](const Voter& voter) {
        return std::string_view{voter.domains.persistent_storage};
      });
  if (!independent) {
    return Status::failure(
        Errc::unsafe_topology,
        "voters require independent host, power, and persistent storage");
  }
  return Status::success();
}

const Voter* find_voter(const VoterConfiguration& configuration, NodeId id) {
  const auto found = std::find_if(
      configuration.voters.begin(), configuration.voters.end(),
      [id](const Voter& voter) { return voter.id == id; });
  return found == configuration.voters.end() ? nullptr : &*found;
}

bool exact_increment(std::uint64_t before, std::uint64_t after) noexcept {
  return before != std::numeric_limits<std::uint64_t>::max() &&
         after == before + 1;
}

Status validate_epochs(const RecoveryManifest& recovery) {
  const auto& before = recovery.before;
  const auto& after = recovery.after;
  if (all_zero(before.cluster_uuid) || all_zero(after.cluster_uuid) ||
      before.cluster_epoch == 0 || before.configuration_epoch == 0 ||
      before.write_epoch == 0 || all_zero(before.credential_key_id) ||
      all_zero(before.fencing_key_id) || after.cluster_epoch == 0 ||
      after.configuration_epoch == 0 || after.write_epoch == 0 ||
      all_zero(after.credential_key_id) || all_zero(after.fencing_key_id)) {
    return Status::failure(Errc::epoch_mismatch,
                           "cluster authority contains a zero identity or epoch");
  }
  if (recovery.checkpoint.membership_epoch !=
      before.configuration_epoch) {
    return Status::failure(
        Errc::epoch_mismatch,
        "checkpoint membership epoch does not match source configuration");
  }
  if (recovery.fence.cluster_epoch != before.cluster_epoch ||
      recovery.fence.configuration_epoch != before.configuration_epoch) {
    return Status::failure(Errc::fence_required,
                           "fence proof is stale for the source authority");
  }
  if (!exact_increment(before.configuration_epoch,
                       after.configuration_epoch)) {
    return Status::failure(
        Errc::epoch_mismatch,
        "replacement must advance the configuration epoch exactly once");
  }

  if (recovery.kind == RecoveryKind::planned_replacement) {
    if (before.cluster_uuid != after.cluster_uuid ||
        before.cluster_epoch != after.cluster_epoch ||
        before.write_epoch != after.write_epoch ||
        before.credential_key_id != after.credential_key_id ||
        before.fencing_key_id != after.fencing_key_id) {
      return Status::failure(
          Errc::epoch_mismatch,
          "planned replacement may advance only configuration authority");
    }
  } else if (recovery.kind == RecoveryKind::forced_quorum_recovery) {
    if (!exact_increment(before.cluster_epoch, after.cluster_epoch) ||
        !exact_increment(before.write_epoch, after.write_epoch)) {
      return Status::failure(
          Errc::epoch_mismatch,
          "forced recovery must rotate cluster and write epochs exactly once");
    }
    if (before.credential_key_id == after.credential_key_id ||
        before.fencing_key_id == after.fencing_key_id) {
      return Status::failure(
          Errc::key_reuse,
          "forced recovery must replace credential and fencing keys");
    }
  } else {
    return Status::failure(Errc::invalid_argument, "unknown recovery kind");
  }
  return Status::success();
}

Status validate_checkpoint_tail(const RecoveryManifest& recovery) {
  const auto& checkpoint = recovery.checkpoint;
  if (checkpoint.membership_epoch == 0 ||
      checkpoint.state.size() > checkpoint::DurableCheckpoint::kMaximumStateBytes ||
      ((checkpoint.last_included_index == 0) !=
       (checkpoint.last_included_term == 0))) {
    return Status::failure(Errc::corrupt_checkpoint,
                           "checkpoint metadata is invalid");
  }
  if (recovery.raft_tail.size() > kMaximumTailEntries) {
    return Status::failure(Errc::size_limit,
                           "Raft tail exceeds the recovery manifest limit");
  }
  if (recovery.durable_commit < checkpoint.last_included_index) {
    return Status::failure(Errc::tail_mismatch,
                           "durable commit precedes checkpoint");
  }

  LogIndex expected = checkpoint.last_included_index;
  core::Term previous_term = checkpoint.last_included_term;
  for (const auto& entry : recovery.raft_tail) {
    if (expected == std::numeric_limits<LogIndex>::max() ||
        entry.index != expected + 1 || entry.term == 0 ||
        entry.term < previous_term ||
        entry.command.size() > core::DurableLog::kMaximumCommandBytes) {
      return Status::failure(
          Errc::tail_mismatch,
          "Raft tail is not an exact contiguous checkpoint suffix");
    }
    expected = entry.index;
    previous_term = entry.term;
  }
  if (expected != recovery.durable_commit) {
    return Status::failure(
        Errc::tail_mismatch,
        "Raft tail must end exactly at the durable commit index");
  }
  const auto calculated = recovery_image_digest(
      checkpoint, recovery.raft_tail, recovery.durable_commit);
  if (all_zero(recovery.metadata_image_digest) ||
      calculated != recovery.metadata_image_digest) {
    return Status::failure(Errc::image_mismatch,
                           "metadata recovery image digest does not match");
  }
  return Status::success();
}

Status validate_fence_and_quorum(const RecoveryManifest& recovery) {
  std::set<NodeId> authorizers;
  for (const auto voter : recovery.authorizing_voters) {
    if (!find_voter(recovery.source, voter) ||
        !authorizers.insert(voter).second) {
      return Status::failure(
          Errc::invalid_argument,
          "authorizers must be distinct source voters", voter);
    }
  }
  std::set<NodeId> fenced;
  for (const auto voter : recovery.fence.fenced_voters) {
    if (!find_voter(recovery.source, voter) || !fenced.insert(voter).second) {
      return Status::failure(Errc::fence_required,
                             "fence set must contain distinct source voters",
                             voter);
    }
  }
  if (!recovery.fence.durable || all_zero(recovery.fence.durable_proof_digest)) {
    return Status::failure(Errc::fence_required,
                           "a durable content-bound fence proof is required");
  }

  if (recovery.kind == RecoveryKind::planned_replacement) {
    if (!has_quorum(recovery.source, recovery.authorizing_voters)) {
      return Status::failure(
          Errc::quorum_unavailable,
          "planned replacement requires the source mode's full quorum rule");
    }
    const Voter* removed = nullptr;
    const Voter* added = nullptr;
    std::size_t survivors = 0;
    for (const auto& source : recovery.source.voters) {
      if (const auto* target = find_voter(recovery.replacement, source.id)) {
        if (*target != source) {
          return Status::failure(
              Errc::unsafe_replacement,
              "a surviving voter cannot change role or failure domains",
              source.id);
        }
        ++survivors;
      } else {
        removed = &source;
      }
    }
    for (const auto& target : recovery.replacement.voters) {
      if (!find_voter(recovery.source, target.id)) added = &target;
    }
    if (survivors + 1 != recovery.source.voters.size() || !removed || !added ||
        removed->role != added->role || fenced.size() != 1 ||
        !fenced.contains(removed->id)) {
      return Status::failure(
          Errc::unsafe_replacement,
          "planned transition must fence and replace exactly one like-role voter");
    }
  } else {
    if (recovery.authorizing_voters.empty() ||
        has_quorum(recovery.source, recovery.authorizing_voters)) {
      return Status::failure(
          Errc::quorum_unavailable,
          "forced recovery is reserved for a nonempty source minority");
    }
    if (fenced.size() != recovery.source.voters.size()) {
      return Status::failure(
          Errc::fence_required,
          "forced recovery must fence every old voter identity");
    }
    for (const auto& voter : recovery.source.voters) {
      if (!fenced.contains(voter.id)) {
        return Status::failure(
            Errc::fence_required,
            "forced recovery omitted an old voter identity", voter.id);
      }
    }
  }
  return Status::success();
}

Status validate_references(const RecoveryManifest& recovery) {
  if (recovery.referenced_manifests.size() > kMaximumManifestReferences) {
    return Status::failure(Errc::size_limit,
                           "manifest inventory exceeds its resource bound");
  }
  std::set<Digest256> roots;
  std::set<ShardId> shards;
  std::size_t shard_count = 0;
  for (const auto& reference : recovery.referenced_manifests) {
    if (all_zero(reference.root) || !roots.insert(reference.root).second) {
      return Status::failure(
          Errc::invalid_argument,
          "manifest roots must be nonzero and globally unique", 0,
          reference.root);
    }
    if (reference.shards.size() > kMaximumShardReferences - shard_count) {
      return Status::failure(Errc::size_limit,
                             "shard inventory exceeds its resource bound");
    }
    shard_count += reference.shards.size();
    for (const auto& shard : reference.shards) {
      if (all_zero(shard.id.object_id) || shard.id.generation == 0 ||
          all_zero(shard.payload_digest) || shard.payload_bytes == 0 ||
          !shards.insert(shard.id).second) {
        return Status::failure(
            Errc::invalid_argument,
            "shard identities and payload bindings must be unique and nonzero",
            0, shard.id.object_id);
      }
    }
  }
  return Status::success();
}

bool contains(std::span<const NodeId> values, NodeId value) {
  return std::find(values.begin(), values.end(), value) != values.end();
}

}  // namespace

std::size_t voter_count(CommunityMode mode) noexcept {
  switch (mode) {
    case CommunityMode::two_voter_cp: return 2;
    case CommunityMode::two_storage_and_witness: return 3;
    case CommunityMode::three_storage_voters: return 3;
  }
  return 0;
}

std::size_t quorum(CommunityMode mode) noexcept {
  switch (mode) {
    case CommunityMode::two_voter_cp: return 2;
    case CommunityMode::two_storage_and_witness: return 2;
    case CommunityMode::three_storage_voters: return 2;
  }
  return 0;
}

bool has_quorum(const VoterConfiguration& configuration,
                std::span<const NodeId> acknowledgements) noexcept {
  const auto required = quorum(configuration.mode);
  if (required == 0) return false;
  std::size_t count = 0;
  for (const auto& voter : configuration.voters) {
    if (contains(acknowledgements, voter.id)) ++count;
  }
  return count >= required;
}

Digest256 recovery_image_digest(const Checkpoint& checkpoint,
                                std::span<const LogEntry> raft_tail,
                                LogIndex commit_index) {
  static constexpr std::string_view domain = "HFS-RAFT-RECOVERY-IMAGE-V1";
  Bytes encoded(domain.begin(), domain.end());
  put_u64(encoded, checkpoint.last_included_index);
  put_u64(encoded, checkpoint.last_included_term);
  put_u64(encoded, checkpoint.membership_epoch);
  put_bytes(encoded, checkpoint.state);
  put_u64(encoded, raft_tail.size());
  for (const auto& entry : raft_tail) {
    put_u64(encoded, entry.index);
    put_u64(encoded, entry.term);
    put_bytes(encoded, entry.command);
  }
  put_u64(encoded, commit_index);
  return manifest::blake3_256(encoded);
}

Digest256 fingerprint(const RecoveryManifest& recovery) {
  static constexpr std::string_view domain = "HFS-RAFT-RECOVERY-MANIFEST-V1";
  Bytes encoded(domain.begin(), domain.end());
  put_u64(encoded, recovery.version);
  put_fixed(encoded, recovery.operation_id);
  encoded.push_back(static_cast<std::uint8_t>(recovery.kind));
  put_voters(encoded, recovery.source);
  put_voters(encoded, recovery.replacement);
  put_nodes(encoded, recovery.authorizing_voters);
  put_u64(encoded, recovery.fence.cluster_epoch);
  put_u64(encoded, recovery.fence.configuration_epoch);
  put_nodes(encoded, recovery.fence.fenced_voters);
  put_fixed(encoded, recovery.fence.durable_proof_digest);
  encoded.push_back(recovery.fence.durable ? 1 : 0);
  put_epochs(encoded, recovery.before);
  put_epochs(encoded, recovery.after);
  put_fixed(encoded, recovery.metadata_image_digest);
  put_u64(encoded, recovery.durable_commit);
  put_u64(encoded, recovery.referenced_manifests.size());
  for (const auto& reference : recovery.referenced_manifests) {
    put_fixed(encoded, reference.root);
    put_u64(encoded, reference.shards.size());
    for (const auto& shard : reference.shards) {
      put_fixed(encoded, shard.id.object_id);
      put_u64(encoded, shard.id.generation);
      encoded.push_back(shard.id.shard_index);
      put_fixed(encoded, shard.payload_digest);
      put_u64(encoded, shard.payload_bytes);
    }
  }
  return manifest::blake3_256(encoded);
}

Status validate(const RecoveryManifest& recovery) {
  if (recovery.version != kRecoveryManifestVersion) {
    return Status::failure(Errc::unsupported_version,
                           "unsupported recovery manifest version");
  }
  if (all_zero(recovery.operation_id)) {
    return Status::failure(Errc::invalid_argument,
                           "recovery operation ID must be nonzero");
  }
  if (recovery.source.mode != recovery.replacement.mode) {
    return Status::failure(Errc::unsupported_mode,
                           "recovery cannot change Community voter mode");
  }
  if (auto status = validate_configuration(recovery.source); !status) {
    return status;
  }
  if (auto status = validate_configuration(recovery.replacement); !status) {
    return status;
  }
  if (auto status = validate_epochs(recovery); !status) return status;
  if (auto status = validate_checkpoint_tail(recovery); !status) return status;
  if (auto status = validate_fence_and_quorum(recovery); !status) return status;
  if (auto status = validate_references(recovery); !status) return status;
  if (all_zero(recovery.manifest_digest) ||
      recovery.manifest_digest != fingerprint(recovery)) {
    return Status::failure(
        Errc::image_mismatch,
        "recovery manifest digest does not bind its complete contents");
  }
  return Status::success();
}

Coordinator::Coordinator(RecoveryManifest manifest)
    : manifest_(std::move(manifest)) {
  if (manifest_.kind == RecoveryKind::forced_quorum_recovery) {
    for (const auto& voter : manifest_.replacement.voters) {
      required_voters_.push_back(voter.id);
    }
  } else {
    for (const auto& voter : manifest_.replacement.voters) {
      if (!find_voter(manifest_.source, voter.id)) {
        required_voters_.push_back(voter.id);
      }
    }
  }
  std::sort(required_voters_.begin(), required_voters_.end());
  for (const auto& reference : manifest_.referenced_manifests) {
    required_shards_ += reference.shards.size();
  }
  update_phase();
}

Result<Coordinator> Coordinator::create(RecoveryManifest manifest) {
  const auto status = validate(manifest);
  if (!status) return Result<Coordinator>::failure(status.error);
  return Result<Coordinator>::success(Coordinator(std::move(manifest)));
}

const RecoveryManifest& Coordinator::manifest() const noexcept {
  return manifest_;
}

Progress Coordinator::progress() const noexcept {
  return {phase_,
          restored_voters_.size(),
          required_voters_.size(),
          verified_manifests_.size(),
          manifest_.referenced_manifests.size(),
          verified_shards_.size(),
          required_shards_,
          phase_ == Phase::writable};
}

Status Coordinator::restore_voter(NodeId voter, const RecoveryImage& image) {
  if (!std::binary_search(required_voters_.begin(), required_voters_.end(),
                          voter)) {
    return Status::failure(Errc::unexpected_voter,
                           "voter is not a replacement image target", voter);
  }
  if (image.checkpoint != manifest_.checkpoint ||
      image.committed_tail != manifest_.raft_tail ||
      image.commit_index != manifest_.durable_commit ||
      recovery_image_digest(image.checkpoint, image.committed_tail,
                            image.commit_index) !=
          manifest_.metadata_image_digest) {
    return Status::failure(
        Errc::image_mismatch,
        "replacement voter did not restore the bound checkpoint and exact tail",
        voter);
  }
  if (!contains(restored_voters_, voter)) {
    restored_voters_.push_back(voter);
    std::sort(restored_voters_.begin(), restored_voters_.end());
  }
  update_phase();
  return Status::success();
}

Status Coordinator::verify_manifest(
    const Digest256& root, std::span<const std::uint8_t> bytes) {
  const auto reference = std::find_if(
      manifest_.referenced_manifests.begin(),
      manifest_.referenced_manifests.end(),
      [&root](const ManifestReference& candidate) {
        return candidate.root == root;
      });
  if (reference == manifest_.referenced_manifests.end()) {
    return Status::failure(Errc::unknown_reference,
                           "manifest root is not in the recovery inventory", 0,
                           root);
  }
  if (bytes.empty() || bytes.size() > manifest::kDefaultMaximumBlockBytes) {
    return Status::failure(Errc::size_limit,
                           "manifest block is empty or exceeds its bound", 0,
                           root);
  }
  if (manifest::blake3_256(bytes) != root) {
    return Status::failure(Errc::digest_mismatch,
                           "manifest block digest does not match its root", 0,
                           root);
  }
  if (std::find(verified_manifests_.begin(), verified_manifests_.end(), root) ==
      verified_manifests_.end()) {
    verified_manifests_.push_back(root);
  }
  update_phase();
  return Status::success();
}

Status Coordinator::verify_shard(const ShardId& shard,
                                 std::span<const std::uint8_t> bytes) {
  const ShardReference* expected = nullptr;
  for (const auto& reference : manifest_.referenced_manifests) {
    const auto found = std::find_if(
        reference.shards.begin(), reference.shards.end(),
        [&shard](const ShardReference& candidate) {
          return candidate.id == shard;
        });
    if (found != reference.shards.end()) {
      expected = &*found;
      break;
    }
  }
  if (!expected) {
    return Status::failure(Errc::unknown_reference,
                           "shard is not in the recovery inventory", 0,
                           shard.object_id);
  }
  if (bytes.size() != expected->payload_bytes) {
    return Status::failure(Errc::size_limit,
                           "shard payload length does not match inventory", 0,
                           shard.object_id);
  }
  if (manifest::blake3_256(bytes) != expected->payload_digest) {
    return Status::failure(Errc::digest_mismatch,
                           "shard payload digest does not match inventory", 0,
                           shard.object_id);
  }
  if (std::find(verified_shards_.begin(), verified_shards_.end(), shard) ==
      verified_shards_.end()) {
    verified_shards_.push_back(shard);
  }
  update_phase();
  return Status::success();
}

Status Coordinator::activate(std::span<const NodeId> ready_voters,
                             const EpochState& authority) {
  if (phase_ != Phase::read_only_ready) {
    return Status::failure(
        Errc::reconciliation_incomplete,
        "writable service requires all voter and content reconciliation");
  }
  if (authority != manifest_.after) {
    return Status::failure(Errc::stale_authority,
                           "activation authority is not the rotated epoch");
  }
  if (!has_quorum(manifest_.replacement, ready_voters)) {
    return Status::failure(
        Errc::quorum_unavailable,
        "replacement configuration has not reached its documented quorum");
  }
  phase_ = Phase::writable;
  return Status::success();
}

Status Coordinator::authorize_write(const EpochState& authority) const {
  if (phase_ != Phase::writable) {
    return Status::failure(Errc::read_only,
                           "recovery has not enabled writable service");
  }
  if (authority != manifest_.after) {
    return Status::failure(
        Errc::stale_authority,
        "old cluster, configuration, write, or key authority is fenced");
  }
  return Status::success();
}

void Coordinator::update_phase() noexcept {
  if (phase_ == Phase::writable) return;
  if (restored_voters_.size() != required_voters_.size()) {
    phase_ = Phase::restoring_voters;
  } else if (verified_manifests_.size() !=
                 manifest_.referenced_manifests.size() ||
             verified_shards_.size() != required_shards_) {
    phase_ = Phase::reconciling;
  } else {
    phase_ = Phase::read_only_ready;
  }
}

}  // namespace harnessfs::raft::recovery
