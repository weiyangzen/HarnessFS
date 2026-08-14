#include <harnessfs/coldifier/coldifier.hpp>

#include <harnessfs/manifest/manifest.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <unistd.h>

namespace coldifier = harnessfs::coldifier;
namespace cold = harnessfs::distributed::cold;
namespace hot = harnessfs::distributed::hot;
namespace format = harnessfs::format;
namespace locator = harnessfs::locator;
namespace manifest = harnessfs::manifest;
namespace placement = harnessfs::placement;

namespace {

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

coldifier::Uuid uuid(std::uint8_t value) {
  coldifier::Uuid result{};
  result.back() = value;
  return result;
}

coldifier::Digest256 digest(std::uint8_t value) {
  coldifier::Digest256 result{};
  result.fill(value);
  return result;
}

coldifier::Bytes full_extent(std::uint8_t seed) {
  coldifier::Bytes result(harnessfs::codec::kMaximumLogicalExtent);
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>(seed + index * 17U);
  }
  return result;
}

std::filesystem::path temporary_directory(std::string_view suffix) {
  return std::filesystem::temp_directory_path() /
         ("hfs-coldifier-" + std::to_string(::getpid()) + "-" +
          std::string(suffix));
}

cold::ColdLayout target_layout(const cold::Geometry& geometry,
                               std::uint64_t epoch = 10) {
  cold::ColdLayout layout;
  layout.pg_index = 0;
  layout.layout_epoch = epoch;
  layout.geometry = geometry;
  for (std::size_t index = 0; index != geometry.width(); ++index) {
    layout.targets.push_back(
        {uuid(static_cast<std::uint8_t>(30 + index)),
         uuid(static_cast<std::uint8_t>(60 + index))});
  }
  return layout;
}

coldifier::ConversionTask task_for(const cold::Geometry& geometry,
                                   coldifier::OperationId operation,
                                   const coldifier::Bytes& payload) {
  coldifier::ConversionTask task;
  task.operation_id = operation;
  task.object = {digest(static_cast<std::uint8_t>(operation)), operation + 20};
  task.extent_index = operation % 3;
  task.pg_index = 0;
  task.logical_length = static_cast<std::uint32_t>(payload.size());
  task.content_root = manifest::blake3_256(payload);
  task.cluster_uuid = uuid(1);
  task.expected_locator_epoch = 1;
  task.source_encoding_generation = 4;
  task.source_layout_epoch = 10;
  task.source_protection = geometry.m == 2
                               ? coldifier::SourceProtection::rep3
                               : coldifier::SourceProtection::rep2;
  task.target_layout = target_layout(geometry);
  task.target_encoding_generation = 5;
  return task;
}

locator::EncodingCandidate source_candidate(
    const coldifier::ConversionTask& task) {
  locator::EncodingCandidate candidate;
  candidate.object = task.object;
  candidate.cluster_uuid = task.cluster_uuid;
  candidate.layout_epoch = task.source_layout_epoch;
  candidate.extent_index = task.extent_index;
  candidate.encoding_generation = task.source_encoding_generation;
  candidate.data_shards = 1;
  candidate.parity_shards =
      task.source_protection == coldifier::SourceProtection::rep2 ? 1 : 2;
  const auto width = candidate.data_shards + candidate.parity_shards;
  for (std::uint32_t index = 0; index != width; ++index) {
    locator::ShardSeal seal;
    seal.location.storage_node = uuid(static_cast<std::uint8_t>(10 + index));
    seal.location.device = uuid(static_cast<std::uint8_t>(20 + index));
    seal.location.segment_id = 100 + index;
    seal.location.byte_offset = index * task.logical_length;
    seal.location.byte_length = task.logical_length;
    seal.location.shard_index = index;
    seal.location.payload_digest = task.content_root;
    seal.location.seal_sequence = 500 + index;
    seal.receipt.cluster_uuid = task.cluster_uuid;
    seal.receipt.object_id = task.object.content_id;
    seal.receipt.data_generation = task.object.object_generation;
    seal.receipt.extent_index = task.extent_index;
    seal.receipt.layout_epoch = task.source_layout_epoch;
    seal.receipt.storage_node_uuid = seal.location.storage_node;
    seal.receipt.device_uuid = seal.location.device;
    seal.receipt.shard_index = static_cast<std::uint8_t>(index);
    seal.receipt.k = 1;
    seal.receipt.m = static_cast<std::uint8_t>(candidate.parity_shards);
    seal.receipt.payload_length = task.logical_length;
    seal.receipt.payload_blake3 = task.content_root;
    seal.receipt.seal_sequence = seal.location.seal_sequence;
    candidate.shards.push_back(std::move(seal));
  }
  return candidate;
}

class MemoryReader final : public coldifier::HotReader {
 public:
  explicit MemoryReader(coldifier::Bytes bytes) : bytes_(std::move(bytes)) {}

  coldifier::Result<coldifier::Bytes> read_hot(
      const coldifier::ConversionTask&) override {
    ++calls;
    if (fail) {
      return coldifier::Result<coldifier::Bytes>::failure(
          coldifier::Errc::source_unavailable);
    }
    return coldifier::Result<coldifier::Bytes>::success(bytes_);
  }

  std::size_t calls{};
  bool fail{};

 private:
  coldifier::Bytes bytes_;
};

class IdempotentShardStore final : public coldifier::ShardStore {
 public:
  coldifier::Result<locator::ShardSeal> seal(
      const coldifier::SealRequest& request) override {
    ++calls;
    const auto identity = std::pair{request.operation_id, request.shard_index};
    auto found = seals.find(identity);
    if (found == seals.end()) {
      locator::ShardSeal result;
      result.location.storage_node = request.target.storage_node_uuid;
      result.location.device = request.target.device_uuid;
      result.location.segment_id = 1000 + request.operation_id * 10 +
                                   request.shard_index;
      result.location.byte_offset =
          static_cast<std::uint64_t>(request.shard_index) *
          request.payload.size();
      result.location.byte_length =
          static_cast<std::uint32_t>(request.payload.size());
      result.location.shard_index = request.shard_index;
      result.location.payload_digest = request.payload_digest;
      result.location.seal_sequence = 700 + request.shard_index;
      result.receipt.cluster_uuid = request.cluster_uuid;
      result.receipt.object_id = request.object.content_id;
      result.receipt.data_generation = request.object.object_generation;
      result.receipt.extent_index = request.extent_index;
      result.receipt.layout_epoch = request.layout_epoch;
      result.receipt.storage_node_uuid = request.target.storage_node_uuid;
      result.receipt.device_uuid = request.target.device_uuid;
      result.receipt.shard_index = request.shard_index;
      result.receipt.k = request.data_shards;
      result.receipt.m = request.parity_shards;
      result.receipt.payload_length =
          static_cast<std::uint32_t>(request.payload.size());
      result.receipt.payload_blake3 = request.payload_digest;
      result.receipt.seal_sequence = result.location.seal_sequence;
      found = seals.emplace(identity, std::move(result)).first;
      ++physical_mutations;
    }
    auto result = found->second;
    if (bad_receipt) ++result.receipt.m;
    if (fail_once_after_seal) {
      fail_once_after_seal = false;
      return coldifier::Result<locator::ShardSeal>::failure(
          coldifier::Errc::storage_unavailable);
    }
    return coldifier::Result<locator::ShardSeal>::success(std::move(result));
  }

  std::map<std::pair<coldifier::OperationId, std::uint8_t>,
           locator::ShardSeal>
      seals;
  std::size_t calls{};
  std::size_t physical_mutations{};
  bool bad_receipt{};
  bool fail_once_after_seal{};
};

class LostReplyPublisher final : public coldifier::LocatorPublisher {
 public:
  explicit LostReplyPublisher(coldifier::LocatorPublisher& delegate)
      : delegate_(&delegate) {}

  coldifier::Result<locator::LocatorEpoch> publish(
      coldifier::OperationId operation_id,
      const coldifier::ConversionTask& task,
      const locator::SealedEncoding& replacement) override {
    ++calls;
    auto result = delegate_->publish(operation_id, task, replacement);
    if (result && fail_once_after_publish) {
      fail_once_after_publish = false;
      return coldifier::Result<locator::LocatorEpoch>::failure(
          coldifier::Errc::locator_unavailable);
    }
    return result;
  }

  coldifier::LocatorPublisher* delegate_{};
  std::size_t calls{};
  bool fail_once_after_publish{};
};

format::PlacementMap placement_map(std::size_t nodes,
                                   std::uint64_t epoch = 10) {
  format::PlacementMap map;
  map.cluster_uuid = uuid(1);
  map.placement_epoch = epoch;
  map.committed_raft_index = epoch * 10;
  map.signer_uuid = uuid(2);
  map.signature.fill(0x5a);
  for (std::size_t index = 0; index != nodes; ++index) {
    format::PlacementEntry entry;
    entry.node_uuid = uuid(static_cast<std::uint8_t>(10 + index));
    entry.device_uuid = uuid(static_cast<std::uint8_t>(20 + index));
    entry.failure_domain_uuid = uuid(static_cast<std::uint8_t>(30 + index));
    entry.capacity_bytes = 16U * 1024U * 1024U;
    entry.available_bytes = 12U * 1024U * 1024U;
    entry.weight = 1;
    entry.state = format::PlacementState::eligible;
    map.entries.push_back(entry);
  }
  return map;
}

format::DurableReceipt hot_receipt(const format::PlacementMap& map,
                                   const hot::PreparedRecord& prepared,
                                   std::size_t replica) {
  format::DurableReceipt receipt;
  receipt.cluster_uuid = map.cluster_uuid;
  receipt.object_id = prepared.key.object_id;
  receipt.data_generation = prepared.key.data_generation;
  receipt.extent_index = prepared.key.extent_index;
  receipt.layout_epoch = prepared.layout.layout_epoch;
  receipt.storage_node_uuid =
      prepared.layout.targets[replica].storage_node_uuid;
  receipt.device_uuid = prepared.layout.targets[replica].device_uuid;
  receipt.shard_index = static_cast<std::uint8_t>(replica);
  receipt.k = 1;
  receipt.m = prepared.layout.m();
  receipt.payload_length = prepared.payload_length;
  receipt.payload_blake3 = prepared.payload_blake3;
  receipt.seal_sequence = 300 + replica;
  return receipt;
}

void layout_table_keeps_replica_only_cases_explicit() {
  const auto rep2 = coldifier::community_layout(placement::Policy::raid5, 2);
  const auto two_one =
      coldifier::community_layout(placement::Policy::raid5, 3);
  const auto three_one =
      coldifier::community_layout(placement::Policy::raid5, 4);
  const auto unavailable =
      coldifier::community_layout(placement::Policy::raid6, 2);
  const auto rep3 = coldifier::community_layout(placement::Policy::raid6, 3);
  const auto two_two =
      coldifier::community_layout(placement::Policy::raid6, 4);
  CHECK(rep2.disposition == coldifier::LayoutDisposition::rep2_only);
  CHECK(!rep2.geometry);
  CHECK(two_one.coldifiable() && two_one.geometry == cold::kCold2Plus1);
  CHECK(three_one.coldifiable() && three_one.geometry == cold::kCold3Plus1);
  CHECK(unavailable.disposition == coldifier::LayoutDisposition::unavailable);
  CHECK(rep3.disposition == coldifier::LayoutDisposition::rep3_only);
  CHECK(!rep3.geometry);
  CHECK(two_two.coldifiable() && two_two.geometry == cold::kCold2Plus2);
  CHECK(coldifier::community_layout(placement::Policy::raid5, 1).disposition ==
        coldifier::LayoutDisposition::unsupported_topology);
  CHECK(coldifier::community_layout(placement::Policy::raid6, 5).disposition ==
        coldifier::LayoutDisposition::unsupported_topology);
}

void every_community_cold_geometry_converts_atomically() {
  std::uint64_t operation = 11;
  for (const auto geometry :
       std::array{cold::kCold2Plus1, cold::kCold3Plus1,
                  cold::kCold2Plus2}) {
    auto payload = full_extent(static_cast<std::uint8_t>(operation));
    auto task = task_for(geometry, operation++, payload);
    const manifest::LogicalExtent immutable_manifest_identity{
        task.object.content_id, task.object.object_generation, 0,
        task.logical_length, task.content_root};
    const auto directory = temporary_directory(
        "atomic-" + std::to_string(task.operation_id));
    std::error_code ignored;
    std::filesystem::remove_all(directory, ignored);
    auto opened = locator::PgLocatorJournal::open(directory, 0, 1);
    CHECK(opened);
    if (!opened) continue;
    auto locator_journal = std::move(opened).value();
    auto source = source_candidate(task);
    auto created = locator_journal.relocate(task.object, 0, source);
    CHECK(created && created.value() == task.expected_locator_epoch);
    auto old_pin_result = locator_journal.pin(task.object);
    CHECK(old_pin_result);
    if (!old_pin_result) continue;
    std::optional<locator::PinnedLocator> old_pin(
        std::move(old_pin_result).value());

    MemoryReader reader(payload);
    IdempotentShardStore shards;
    coldifier::MemoryJournal progress;
    coldifier::PgLocatorPublisher publisher(locator_journal);
    coldifier::Executor executor(progress, reader, shards, publisher);

    auto prepared = executor.advance(task);
    CHECK(prepared && prepared.value().phase == coldifier::Phase::prepared);
    CHECK(locator_journal.pin(task.object).value().encoding().generation() ==
          task.source_encoding_generation);
    for (std::size_t index = 0; index != geometry.width(); ++index) {
      auto advanced = executor.advance(task);
      CHECK(advanced);
      CHECK(advanced.value().sealed_shards == index + 1);
      CHECK(locator_journal.pin(task.object).value().encoding().generation() ==
            task.source_encoding_generation);
    }
    auto completed = executor.advance(task);
    CHECK(completed && completed.value().outcome == coldifier::Outcome::completed);
    CHECK(completed.value().locator_epoch == 2);
    auto current = locator_journal.pin(task.object);
    CHECK(current);
    if (current) {
      CHECK(current.value().key() == task.object);
      CHECK(current.value().encoding().object() == task.object);
      CHECK(current.value().encoding().extent_index() == task.extent_index);
      CHECK(current.value().encoding().generation() ==
            task.target_encoding_generation);
      CHECK(current.value().encoding().data_shards() == geometry.k);
      CHECK(current.value().encoding().parity_shards() == geometry.m);
      CHECK(current.value().encoding().shards().size() == geometry.width());
    }
    CHECK(old_pin->encoding().generation() == task.source_encoding_generation);
    CHECK(locator_journal.collect_retired().empty());
    old_pin.reset();
    CHECK(locator_journal.collect_retired().size() == 1);
    CHECK(shards.physical_mutations == geometry.width());
    auto replay = executor.advance(task);
    CHECK(replay && replay.value().outcome ==
                        coldifier::Outcome::already_complete);
    CHECK(shards.physical_mutations == geometry.width());
    const manifest::LogicalExtent unchanged_manifest_identity{
        task.object.content_id, task.object.object_generation, 0,
        task.logical_length, task.content_root};
    CHECK(immutable_manifest_identity == unchanged_manifest_identity);
    std::filesystem::remove_all(directory, ignored);
  }
}

void incomplete_or_mismatched_seals_never_reach_the_locator() {
  auto payload = full_extent(41);
  auto task = task_for(cold::kCold2Plus2, 41, payload);
  const auto directory = temporary_directory("invalid-seal");
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);
  auto opened = locator::PgLocatorJournal::open(directory, 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto journal = std::move(opened).value();
  CHECK(journal.relocate(task.object, 0, source_candidate(task)));
  MemoryReader reader(payload);
  IdempotentShardStore shards;
  shards.bad_receipt = true;
  coldifier::MemoryJournal progress;
  coldifier::PgLocatorPublisher publisher(journal);
  coldifier::Executor executor(progress, reader, shards, publisher);
  CHECK(executor.advance(task));
  auto rejected = executor.advance(task);
  CHECK(!rejected && rejected.error() == coldifier::Errc::invalid_seal);
  auto current = journal.pin(task.object);
  CHECK(current && current.value().epoch() == 1);
  CHECK(current.value().encoding().generation() ==
        task.source_encoding_generation);
  auto state = executor.progress(task.operation_id);
  CHECK(state && state.value());
  CHECK(state.value()->phase == coldifier::Phase::prepared);
  CHECK(journal.journal_sequence() == 1);
  std::filesystem::remove_all(directory, ignored);
}

coldifier::Result<coldifier::AdvanceResult> advance_after_restart(
    const std::filesystem::path& directory,
    const coldifier::ConversionTask& task, MemoryReader& reader,
    IdempotentShardStore& shards, coldifier::LocatorPublisher& publisher) {
  auto journal = coldifier::FileJournal::open(directory);
  if (!journal) {
    return coldifier::Result<coldifier::AdvanceResult>::failure(journal.error());
  }
  coldifier::Executor restarted(*journal.value(), reader, shards, publisher);
  return restarted.advance(task);
}

void daemon_leader_and_unknown_reply_restarts_are_idempotent() {
  auto payload = full_extent(52);
  auto task = task_for(cold::kCold3Plus1, 52, payload);
  const auto locator_directory = temporary_directory("restart-locator");
  const auto progress_directory = temporary_directory("restart-progress");
  std::error_code ignored;
  std::filesystem::remove_all(locator_directory, ignored);
  std::filesystem::remove_all(progress_directory, ignored);
  auto opened = locator::PgLocatorJournal::open(locator_directory, 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto locator_journal = std::move(opened).value();
  CHECK(locator_journal.relocate(task.object, 0, source_candidate(task)));
  MemoryReader reader(payload);
  IdempotentShardStore shards;
  coldifier::PgLocatorPublisher durable_publisher(locator_journal);
  LostReplyPublisher publisher(durable_publisher);

  auto prepared = advance_after_restart(progress_directory, task, reader,
                                        shards, publisher);
  CHECK(prepared && prepared.value().phase == coldifier::Phase::prepared);

  shards.fail_once_after_seal = true;
  auto lost_seal = advance_after_restart(progress_directory, task, reader,
                                         shards, publisher);
  CHECK(!lost_seal &&
        lost_seal.error() == coldifier::Errc::storage_unavailable);
  CHECK(shards.physical_mutations == 1);
  for (std::size_t index = 0; index != task.target_layout.geometry.width();
       ++index) {
    auto advanced = advance_after_restart(progress_directory, task, reader,
                                          shards, publisher);
    CHECK(advanced);
    CHECK(advanced.value().sealed_shards == index + 1);
  }
  CHECK(shards.calls == task.target_layout.geometry.width() + 1);
  CHECK(shards.physical_mutations == task.target_layout.geometry.width());

  publisher.fail_once_after_publish = true;
  auto lost_locator = advance_after_restart(progress_directory, task, reader,
                                            shards, publisher);
  CHECK(!lost_locator &&
        lost_locator.error() == coldifier::Errc::locator_unavailable);
  CHECK(locator_journal.pin(task.object).value().encoding().generation() ==
        task.target_encoding_generation);
  auto completed = advance_after_restart(progress_directory, task, reader,
                                         shards, publisher);
  CHECK(completed && completed.value().outcome == coldifier::Outcome::completed);
  auto replay = advance_after_restart(progress_directory, task, reader,
                                      shards, publisher);
  CHECK(replay && replay.value().outcome ==
                      coldifier::Outcome::already_complete);
  CHECK(publisher.calls == 2);
  CHECK(locator_journal.journal_sequence() == 2);
  std::filesystem::remove_all(progress_directory, ignored);
  std::filesystem::remove_all(locator_directory, ignored);
}

void immutable_task_and_complete_extent_requirements_fail_closed() {
  auto payload = full_extent(63);
  auto task = task_for(cold::kCold2Plus1, 63, payload);
  MemoryReader reader(payload);
  IdempotentShardStore shards;
  coldifier::MemoryJournal journal;
  class NeverPublisher final : public coldifier::LocatorPublisher {
   public:
    coldifier::Result<locator::LocatorEpoch> publish(
        coldifier::OperationId, const coldifier::ConversionTask&,
        const locator::SealedEncoding&) override {
      ++calls;
      return coldifier::Result<locator::LocatorEpoch>::failure(
          coldifier::Errc::locator_unavailable);
    }
    std::size_t calls{};
  } publisher;
  coldifier::Executor executor(journal, reader, shards, publisher);

  auto partial = task;
  --partial.logical_length;
  auto rejected = executor.advance(partial);
  CHECK(!rejected && rejected.error() == coldifier::Errc::invalid_task);
  CHECK(reader.calls == 0 && shards.calls == 0 && publisher.calls == 0);

  CHECK(executor.advance(task));
  auto changed = task;
  ++changed.target_encoding_generation;
  auto conflict = executor.advance(changed);
  CHECK(!conflict &&
        conflict.error() == coldifier::Errc::operation_conflict);
  CHECK(shards.calls == 0 && publisher.calls == 0);

  auto duplicate = task_for(cold::kCold2Plus1, 64, payload);
  duplicate.target_layout.targets.back() =
      duplicate.target_layout.targets.front();
  auto invalid = executor.advance(duplicate);
  CHECK(!invalid && invalid.error() == coldifier::Errc::invalid_task);
}

void accepted_hot_store_adapter_supplies_the_exact_manifest_bytes() {
  auto payload = full_extent(72);
  auto map = placement_map(3);
  auto created = hot::HotRecordStore::create(
      {placement::Policy::raid5, map, 4, 4});
  CHECK(created);
  if (!created) return;
  auto store = std::move(created).value();
  auto task = task_for(cold::kCold2Plus1, 72, payload);
  hot::RecordKey key{task.object.content_id, task.object.object_generation,
                     task.extent_index};
  auto staged = store.stage({key, task.pg_index, payload});
  CHECK(staged);
  if (!staged) return;
  for (std::size_t replica = 0; replica != staged.value().receipts.size();
       ++replica) {
    CHECK(store.record_receipt(staged.value().stage,
                               hot_receipt(map, staged.value(), replica)));
  }
  CHECK(store.publish(staged.value().stage, map.placement_epoch));
  coldifier::HotStoreReader reader(store);
  auto read = reader.read_hot(task);
  CHECK(read && read.value() == payload);
  task.object.content_id = digest(99);
  auto absent = reader.read_hot(task);
  CHECK(!absent && absent.error() == coldifier::Errc::source_unavailable);
}

}  // namespace

int main() {
  layout_table_keeps_replica_only_cases_explicit();
  every_community_cold_geometry_converts_atomically();
  incomplete_or_mismatched_seals_never_reach_the_locator();
  daemon_leader_and_unknown_reply_restarts_are_idempotent();
  immutable_task_and_complete_extent_requirements_fail_closed();
  accepted_hot_store_adapter_supplies_the_exact_manifest_bytes();
  if (failures != 0) {
    std::cerr << failures << " coldifier contract checks failed\n";
  }
  return failures == 0 ? 0 : 1;
}
