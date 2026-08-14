#include <harnessfs/gc/proof/proof.hpp>
#include <harnessfs/locator/journal.hpp>
#include <harnessfs/rebalance/rebalance.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <unistd.h>

namespace {

namespace gc = harnessfs::gc::proof;
namespace locator = harnessfs::locator;
namespace rebalance = harnessfs::rebalance;

[[noreturn]] void fail(const std::string& message) {
  std::cerr << "rebalance/GC fault failure: " << message << '\n';
  std::exit(1);
}

void expect(bool condition, const std::string& message) {
  if (!condition) fail(message);
}

template <std::size_t Size>
std::array<std::uint8_t, Size> bytes(std::uint8_t seed) {
  std::array<std::uint8_t, Size> result{};
  for (std::size_t index = 0; index != Size; ++index) {
    result[index] = static_cast<std::uint8_t>(seed + index * 13U);
  }
  return result;
}

class TemporaryDirectory {
 public:
  explicit TemporaryDirectory(std::string_view label) {
    static std::atomic<std::uint64_t> serial{1};
    path_ = std::filesystem::temp_directory_path() /
            ("hfs-rebalance-gc-" + std::string(label) + "-" +
             std::to_string(::getpid()) + "-" +
             std::to_string(serial.fetch_add(1)));
    std::filesystem::create_directories(path_);
  }
  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }
  const std::filesystem::path& path() const noexcept { return path_; }

 private:
  std::filesystem::path path_;
};

gc::Tombstone dead_object(std::uint8_t seed = 4) {
  return {{bytes<32>(seed), 3}, 20, 24, 2};
}

gc::ReachabilityProof unreachable(const gc::Tombstone& tombstone,
                                  std::uint64_t sequence = 30,
                                  std::uint64_t membership = 5) {
  gc::ReachabilityProof result;
  result.target = tombstone.target;
  result.tombstone_sequence = tombstone.tombstone_sequence;
  result.cluster_epoch = tombstone.cluster_epoch;
  result.membership_epoch = membership;
  result.metadata_term = 9;
  result.frozen_sequence = sequence;
  result.reader_epoch = 11;
  result.grace_drained_epoch = 11;
  result.snapshots.checked_at_sequence = sequence;
  result.open_pins.checked_at_sequence = sequence;
  result.directory_versions.checked_at_sequence = sequence;
  result.manifests.checked_at_sequence = sequence;
  result.locators.checked_at_sequence = sequence;
  result.frozen_state_digest = bytes<32>(90);
  return result;
}

class Metadata final : public gc::MetadataQuorum {
 public:
  explicit Metadata(gc::ReachabilityProof proof) : proof(std::move(proof)) {}

  gc::Result<gc::ReachabilityProof> freeze(const gc::Tombstone&) override {
    return gc::Result<gc::ReachabilityProof>::success(proof);
  }
  gc::Result<gc::QuorumAuthorization> commit(
      const gc::IntentId& intent_id,
      const gc::ReachabilityProof& candidate) override {
    gc::QuorumAuthorization result;
    result.intent_id = intent_id;
    result.proof_digest = gc::fingerprint(candidate);
    result.cluster_epoch = candidate.cluster_epoch;
    result.membership_epoch = candidate.membership_epoch;
    result.metadata_term = candidate.metadata_term;
    result.commit_sequence = candidate.frozen_sequence + 1;
    result.voter_bitmap = 0b111;
    result.voter_count = 3;
    result.configuration_voters = 3;
    result.quorum_size = 2;
    result.configuration_digest = bytes<32>(66);
    return gc::Result<gc::QuorumAuthorization>::success(result);
  }
  gc::Result<bool> confirm_current(
      const gc::Tombstone&, const gc::ReachabilityProof&,
      const gc::QuorumAuthorization&) override {
    if (on_confirm) on_confirm();
    return gc::Result<bool>::success(current);
  }

  gc::ReachabilityProof proof;
  bool current{true};
  std::function<void()> on_confirm;
};

class IdempotentTarget final : public gc::DeletionTarget {
 public:
  gc::Result<gc::DeletionReceipt> erase_once(
      const gc::DeleteCommand& command) override {
    ++calls;
    if (!receipt_) {
      ++physical_deletions;
      receipt_ = gc::DeletionReceipt{
          command.authorization.intent_id, command.tombstone.target,
          gc::fingerprint(command.authorization), bytes<16>(42), 77,
          gc::ReceiptOutcome::deleted};
    } else {
      receipt_->outcome = gc::ReceiptOutcome::already_deleted;
    }
    return gc::Result<gc::DeletionReceipt>::success(*receipt_);
  }

  unsigned calls{};
  unsigned physical_deletions{};

 private:
  std::optional<gc::DeletionReceipt> receipt_;
};

gc::FileIntentJournal open_journal(const std::filesystem::path& path) {
  auto opened = gc::FileIntentJournal::open(path);
  expect(static_cast<bool>(opened), "GC journal reopens after simulated crash");
  return std::move(opened).value();
}

void every_durable_cut_converges_without_double_deletion() {
  constexpr std::array cuts{
      gc::CutPoint::intent_durable, gc::CutPoint::proof_frozen,
      gc::CutPoint::authorization_durable, gc::CutPoint::before_delete,
      gc::CutPoint::target_deleted, gc::CutPoint::receipt_durable};
  for (std::size_t index = 0; index != cuts.size(); ++index) {
    TemporaryDirectory directory("cut-" + std::to_string(index));
    const auto tombstone = dead_object(static_cast<std::uint8_t>(10 + index));
    const auto id = bytes<32>(static_cast<std::uint8_t>(30 + index));
    Metadata metadata(unreachable(tombstone));
    IdempotentTarget target;
    {
      auto journal = open_journal(directory.path() / "gc");
      gc::Coordinator coordinator(journal, metadata, target);
      auto interrupted = coordinator.start(
          id, tombstone, [cut = cuts[index]](gc::CutPoint point) {
            return point == cut;
          });
      expect(!interrupted &&
                 interrupted.error().code == gc::Errc::injected_crash,
             "fault hook interrupts the selected durable boundary");
    }
    {
      auto journal = open_journal(directory.path() / "gc");
      gc::Coordinator coordinator(journal, metadata, target);
      auto resumed = coordinator.resume(id);
      expect(resumed && resumed.value().reclaimed && resumed.value().resumed,
             "interrupted intent converges after restart");
      auto replay = coordinator.resume(id);
      expect(replay && replay.value().reclaimed,
             "terminal retry returns the durable receipt");
    }
    expect(target.physical_deletions == 1,
           "no cut point can cause two physical deletions");
    const unsigned expected_calls =
        cuts[index] == gc::CutPoint::target_deleted ? 2U : 1U;
    expect(target.calls == expected_calls,
           "only a lost target receipt repeats the idempotent target RPC");
  }
}

locator::EncodingCandidate encoding(const locator::ObjectKey& object) {
  locator::EncodingCandidate result;
  result.object = object;
  result.cluster_uuid = bytes<16>(170);
  result.layout_epoch = 7;
  result.extent_index = 2;
  result.encoding_generation = 10;
  result.data_shards = 2;
  result.parity_shards = 1;
  for (std::uint32_t index = 0; index != 3; ++index) {
    locator::PhysicalShard location;
    location.storage_node = bytes<16>(static_cast<std::uint8_t>(20 + index));
    location.device = bytes<16>(static_cast<std::uint8_t>(40 + index));
    location.segment_id = 100 + index;
    location.byte_offset = 4096 + index * 512;
    location.byte_length = 100;
    location.shard_index = index;
    location.payload_digest = bytes<32>(static_cast<std::uint8_t>(50 + index));
    location.seal_sequence = 60 + index;
    locator::DurableReceipt receipt;
    receipt.cluster_uuid = result.cluster_uuid;
    receipt.object_id = object.content_id;
    receipt.data_generation = object.object_generation;
    receipt.extent_index = result.extent_index;
    receipt.layout_epoch = result.layout_epoch;
    receipt.storage_node_uuid = location.storage_node;
    receipt.device_uuid = location.device;
    receipt.shard_index = static_cast<std::uint8_t>(index);
    receipt.k = 2;
    receipt.m = 1;
    receipt.payload_length = location.byte_length;
    receipt.payload_blake3 = location.payload_digest;
    receipt.seal_sequence = location.seal_sequence;
    result.shards.push_back({location, receipt});
  }
  return result;
}

rebalance::Plan plan_for(const locator::EncodingCandidate& source) {
  rebalance::Plan plan;
  plan.plan_id = bytes<32>(100);
  plan.object = source.object;
  plan.cluster_uuid = source.cluster_uuid;
  plan.minimum_membership_epoch = 5;
  plan.expected_locator_epoch = 1;
  plan.source_encoding_generation = source.encoding_generation;
  plan.replacement_encoding_generation = source.encoding_generation + 1;
  plan.replacement_layout_epoch = source.layout_epoch + 1;
  plan.extent_index = source.extent_index;
  plan.data_shards = source.data_shards;
  plan.parity_shards = source.parity_shards;
  for (std::size_t index = 0; index != source.shards.size(); ++index) {
    plan.moves.push_back(
        {source.shards[index].location,
         {bytes<16>(static_cast<std::uint8_t>(110 + index)),
          bytes<16>(static_cast<std::uint8_t>(120 + index))}});
  }
  return plan;
}

rebalance::TopologySnapshot topology_for(const rebalance::Plan& plan) {
  rebalance::TopologySnapshot topology;
  topology.cluster_uuid = plan.cluster_uuid;
  topology.membership_epoch = plan.minimum_membership_epoch;
  for (const auto& move : plan.moves) {
    topology.devices.push_back(
        {move.target, 10'000, 1'000, 2'000, true, true, true, true});
  }
  return topology;
}

class Mover final : public rebalance::ImmutableShardMover {
 public:
  rebalance::Result<rebalance::VerifiedCopy> copy_and_verify(
      const rebalance::CopyRequest& request) override {
    rebalance::VerifiedCopy copy;
    copy.seal.location = request.source;
    copy.seal.location.storage_node = request.target.storage_node;
    copy.seal.location.device = request.target.device;
    copy.seal.location.segment_id += 1000;
    copy.seal.location.seal_sequence += 1000;
    copy.seal.receipt.cluster_uuid = request.cluster_uuid;
    copy.seal.receipt.object_id = request.object.content_id;
    copy.seal.receipt.data_generation = request.object.object_generation;
    copy.seal.receipt.extent_index = request.extent_index;
    copy.seal.receipt.layout_epoch = request.layout_epoch;
    copy.seal.receipt.storage_node_uuid = request.target.storage_node;
    copy.seal.receipt.device_uuid = request.target.device;
    copy.seal.receipt.shard_index =
        static_cast<std::uint8_t>(request.source.shard_index);
    copy.seal.receipt.k = static_cast<std::uint8_t>(request.data_shards);
    copy.seal.receipt.m = static_cast<std::uint8_t>(request.parity_shards);
    copy.seal.receipt.payload_length = request.source.byte_length;
    copy.seal.receipt.payload_blake3 = request.source.payload_digest;
    copy.seal.receipt.seal_sequence = copy.seal.location.seal_sequence;
    copy.source_digest = request.source.payload_digest;
    copy.destination_digest = request.source.payload_digest;
    copy.source_length = request.source.byte_length;
    copy.destination_length = request.source.byte_length;
    return rebalance::Result<rebalance::VerifiedCopy>::success(copy);
  }
};

void rebalance_locator_cas_invalidates_gc_authorization() {
  TemporaryDirectory directory("locator-race");
  const auto tombstone = dead_object(80);
  const locator::ObjectKey object{tombstone.target.content_id,
                                  tombstone.target.generation};
  const auto source = encoding(object);
  auto locators = locator::PgLocatorJournal::open(
      directory.path() / "locators", 0, 1);
  expect(static_cast<bool>(locators), "locator journal opens");
  expect(static_cast<bool>(locators.value().relocate(object, 0, source)),
         "source locator is durable");
  const auto plan = plan_for(source);
  const auto topology = topology_for(plan);
  rebalance::MemoryProgressJournal progress;
  Mover mover;
  rebalance::Executor executor(progress, mover, locators.value());

  Metadata metadata(unreachable(tombstone));
  metadata.current = false;
  metadata.on_confirm = [&] {
    const auto moved = executor.execute(plan, topology);
    expect(moved && moved.locator_epoch == 2,
           "real rebalance commits a new locator during GC");
    metadata.on_confirm = {};
  };
  IdempotentTarget target;
  auto journal = open_journal(directory.path() / "gc");
  gc::Coordinator coordinator(journal, metadata, target);
  const auto id = bytes<32>(81);
  auto raced = coordinator.start(id, tombstone);
  expect(!raced && raced.error().code == gc::Errc::stale_authorization &&
             target.calls == 0,
         "post-proof locator CAS prevents deletion");

  metadata.proof = unreachable(tombstone, 31, 6);
  metadata.proof.locators.references = 1;
  metadata.current = true;
  auto reachable = coordinator.resume(id);
  expect(!reachable &&
             reachable.error().code == gc::Errc::incomplete_proof &&
             target.calls == 0,
         "retry observes the rebalance locator and remains non-destructive");
}

}  // namespace

int main() {
  every_durable_cut_converges_without_double_deletion();
  rebalance_locator_cas_invalidates_gc_authorization();
  return 0;
}
