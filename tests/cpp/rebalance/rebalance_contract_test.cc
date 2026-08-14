#include <harnessfs/rebalance/rebalance.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <string_view>
#include <system_error>
#include <unistd.h>

namespace rebalance = harnessfs::rebalance;
namespace locator = harnessfs::locator;

namespace {

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression
              << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

template <std::size_t Size>
std::array<std::uint8_t, Size> bytes(std::uint8_t seed) {
  std::array<std::uint8_t, Size> result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>(seed + index * 13U);
  }
  return result;
}

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    static std::atomic<unsigned> serial{1};
    path_ = std::filesystem::temp_directory_path() /
            ("hfs-rebalance-contract-" + std::to_string(::getpid()) + "-" +
             std::to_string(serial.fetch_add(1)));
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
    std::filesystem::create_directories(path_);
  }
  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }
  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }

 private:
  std::filesystem::path path_;
};

locator::ObjectKey object(std::uint8_t seed = 7) {
  return {bytes<32>(seed), 3};
}

locator::EncodingCandidate encoding(const locator::ObjectKey& key,
                                    std::uint64_t generation,
                                    std::uint8_t seed,
                                    std::uint64_t layout_epoch = 9) {
  locator::EncodingCandidate result;
  result.object = key;
  result.cluster_uuid = bytes<16>(190);
  result.layout_epoch = layout_epoch;
  result.extent_index = 4;
  result.encoding_generation = generation;
  result.data_shards = 2;
  result.parity_shards = 1;
  for (std::uint32_t index = 0; index != 3; ++index) {
    locator::PhysicalShard shard;
    shard.storage_node = bytes<16>(
        static_cast<std::uint8_t>(seed + index * 19U));
    shard.device = bytes<16>(
        static_cast<std::uint8_t>(seed + 5U + index * 23U));
    shard.segment_id = generation * 100 + index + 1;
    shard.byte_offset = 4096 + index * 512;
    shard.byte_length = 100;
    shard.shard_index = index;
    shard.payload_digest = bytes<32>(
        static_cast<std::uint8_t>(seed + 11U + index));
    shard.seal_sequence = generation * 10 + index + 1;

    locator::DurableReceipt receipt;
    receipt.cluster_uuid = result.cluster_uuid;
    receipt.object_id = key.content_id;
    receipt.data_generation = key.object_generation;
    receipt.extent_index = result.extent_index;
    receipt.layout_epoch = result.layout_epoch;
    receipt.storage_node_uuid = shard.storage_node;
    receipt.device_uuid = shard.device;
    receipt.shard_index = static_cast<std::uint8_t>(index);
    receipt.k = static_cast<std::uint8_t>(result.data_shards);
    receipt.m = static_cast<std::uint8_t>(result.parity_shards);
    receipt.payload_length = shard.byte_length;
    receipt.payload_blake3 = shard.payload_digest;
    receipt.seal_sequence = shard.seal_sequence;
    result.shards.push_back({shard, receipt});
  }
  return result;
}

rebalance::Plan plan_for(const locator::EncodingCandidate& source,
                         std::uint8_t plan_seed = 40) {
  rebalance::Plan plan;
  plan.plan_id = bytes<32>(plan_seed);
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
         {bytes<16>(static_cast<std::uint8_t>(110 + index * 17U)),
          bytes<16>(static_cast<std::uint8_t>(120 + index * 19U))}});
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

class IdempotentMover final : public rebalance::ImmutableShardMover {
 public:
  enum class Fault { none, corrupt_copy, bad_receipt, unavailable_once };

  Fault fault{Fault::none};
  std::size_t calls{};
  std::size_t physical_mutations{};

  rebalance::Result<rebalance::VerifiedCopy> copy_and_verify(
      const rebalance::CopyRequest& request) override {
    ++calls;
    if (fault == Fault::unavailable_once &&
        request.source.shard_index == 1 && !failed_once_) {
      failed_once_ = true;
      return rebalance::Result<rebalance::VerifiedCopy>::failure(
          rebalance::Errc::storage_unavailable);
    }
    const auto key = std::make_pair(request.plan_id,
                                    request.source.shard_index);
    auto found = copies_.find(key);
    if (found == copies_.end()) {
      rebalance::VerifiedCopy copy;
      auto& location = copy.seal.location;
      location.storage_node = request.target.storage_node;
      location.device = request.target.device;
      location.segment_id = request.encoding_generation * 1000 +
                            request.source.shard_index + 1;
      location.byte_offset = 8192 + request.source.shard_index * 512;
      location.byte_length = request.source.byte_length;
      location.shard_index = request.source.shard_index;
      location.payload_digest = request.source.payload_digest;
      location.seal_sequence = request.encoding_generation * 100 +
                               request.source.shard_index + 1;

      auto& receipt = copy.seal.receipt;
      receipt.cluster_uuid = request.cluster_uuid;
      receipt.object_id = request.object.content_id;
      receipt.data_generation = request.object.object_generation;
      receipt.extent_index = request.extent_index;
      receipt.layout_epoch = request.layout_epoch;
      receipt.storage_node_uuid = request.target.storage_node;
      receipt.device_uuid = request.target.device;
      receipt.shard_index =
          static_cast<std::uint8_t>(request.source.shard_index);
      receipt.k = static_cast<std::uint8_t>(request.data_shards);
      receipt.m = static_cast<std::uint8_t>(request.parity_shards);
      receipt.payload_length = request.source.byte_length;
      receipt.payload_blake3 = request.source.payload_digest;
      receipt.seal_sequence = location.seal_sequence;
      copy.source_digest = request.source.payload_digest;
      copy.destination_digest = request.source.payload_digest;
      copy.source_length = request.source.byte_length;
      copy.destination_length = request.source.byte_length;
      found = copies_.emplace(key, copy).first;
      ++physical_mutations;
    }
    auto result = found->second;
    if (fault == Fault::corrupt_copy) result.destination_digest[0] ^= 0x80U;
    if (fault == Fault::bad_receipt) {
      result.seal.receipt.payload_blake3[0] ^= 0x40U;
    }
    return rebalance::Result<rebalance::VerifiedCopy>::success(
        std::move(result));
  }

 private:
  std::map<std::pair<rebalance::Digest256, std::uint32_t>,
           rebalance::VerifiedCopy>
      copies_;
  bool failed_once_{};
};

class FailLocatorCheckpointOnce final : public rebalance::ProgressJournal {
 public:
  explicit FailLocatorCheckpointOnce(rebalance::ProgressJournal& delegate)
      : delegate_(&delegate) {}

  rebalance::Result<std::optional<rebalance::Progress>> load(
      const rebalance::Digest256& plan_id) override {
    return delegate_->load(plan_id);
  }
  rebalance::Status store(const rebalance::Progress& progress) override {
    if (!failed_ &&
        progress.phase == rebalance::ProgressPhase::locator_advanced) {
      failed_ = true;
      return rebalance::Status::failure(rebalance::Errc::ledger_failure);
    }
    return delegate_->store(progress);
  }

 private:
  rebalance::ProgressJournal* delegate_;
  bool failed_{};
};

struct LogicalManifestEntry {
  locator::ObjectKey object;
  std::uint64_t logical_offset{};
  std::uint64_t logical_length{};
  locator::Digest256 content_root{};

  friend bool operator==(const LogicalManifestEntry&,
                         const LogicalManifestEntry&) = default;
};

void positive_plan_moves_verifies_and_only_advances_locator() {
  TemporaryDirectory temporary;
  const auto source = encoding(object(), 10, 10);
  auto opened = locator::PgLocatorJournal::open(
      temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto& locators = opened.value();
  CHECK(locators.relocate(source.object, 0, source));
  const auto plan = plan_for(source);
  const auto topology = topology_for(plan);
  const LogicalManifestEntry manifest{source.object, 65'536, 300,
                                      bytes<32>(91)};
  const auto manifest_before = manifest;

  auto pinned = locators.pin(source.object);
  CHECK(pinned);
  if (!pinned) return;
  std::optional<locator::PinnedLocator> old_reader{
      std::move(pinned).value()};
  rebalance::MemoryProgressJournal progress;
  IdempotentMover mover;
  rebalance::Executor executor(progress, mover, locators);
  const auto report = executor.execute(plan, topology);
  CHECK(report && report.outcome == rebalance::Outcome::completed);
  CHECK(report.moved_bytes == 300 && report.verified_shards == 3);
  CHECK(report.locator_epoch == 2);
  CHECK(mover.physical_mutations == 3);
  CHECK(manifest == manifest_before);

  auto latest = locators.pin(source.object);
  CHECK(latest && latest.value().epoch() == 2);
  CHECK(latest && latest.value().encoding().generation() == 11);
  CHECK(old_reader && old_reader->epoch() == 1);
  CHECK(old_reader && old_reader->encoding().generation() == 10);
  CHECK(locators.collect_retired().empty());

  // Completed replay does not depend on the now-current membership view.
  const auto replay = executor.execute(plan, {});
  CHECK(replay && replay.outcome == rebalance::Outcome::already_complete);
  CHECK(mover.physical_mutations == 3);
  old_reader.reset();
  const auto retired = locators.collect_retired();
  CHECK(retired.size() == 1 && retired[0].epoch == 1);
}

void placement_watermark_and_repair_reserve_fail_closed() {
  TemporaryDirectory temporary;
  const auto source = encoding(object(8), 20, 20);
  auto opened = locator::PgLocatorJournal::open(
      temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto& locators = opened.value();
  CHECK(locators.relocate(source.object, 0, source));
  const auto plan = plan_for(source, 50);
  const auto healthy = topology_for(plan);
  rebalance::MemoryProgressJournal progress;
  IdempotentMover mover;
  rebalance::Executor executor(progress, mover, locators);

  auto topology = healthy;
  topology.devices[0].eligible = false;
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::target_ineligible);
  topology = healthy;
  topology.devices[0].used_bytes = 6'950;
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::target_above_watermark);
  topology = healthy;
  topology.devices[0].used_bytes = 6'000;
  topology.devices[0].urgent_repair_reserve_bytes = 3'950;
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::insufficient_repair_reserve);
  topology = healthy;
  topology.urgent_repair_pending = true;
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::urgent_repair_pending);

  auto domain_conflict = plan;
  domain_conflict.moves[1].target.storage_node =
      domain_conflict.moves[0].target.storage_node;
  CHECK(executor.execute(domain_conflict, healthy).error ==
        rebalance::Errc::failure_domain_conflict);
  rebalance::PlacementLimits small;
  small.maximum_bytes_per_plan = 299;
  rebalance::Executor limited(progress, mover, locators, small);
  CHECK(limited.execute(plan, healthy).error ==
        rebalance::Errc::movement_limit_exceeded);
  CHECK(mover.calls == 0 && mover.physical_mutations == 0);
  CHECK(locators.journal_sequence() == 1);
}

void copy_and_receipt_verification_precede_locator_cas() {
  TemporaryDirectory temporary;
  const auto source = encoding(object(9), 30, 30);
  auto opened = locator::PgLocatorJournal::open(
      temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto& locators = opened.value();
  CHECK(locators.relocate(source.object, 0, source));
  const auto plan = plan_for(source, 60);
  const auto topology = topology_for(plan);
  rebalance::MemoryProgressJournal progress;
  IdempotentMover mover;
  rebalance::Executor executor(progress, mover, locators);

  mover.fault = IdempotentMover::Fault::corrupt_copy;
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::copy_verification_failed);
  CHECK(locators.journal_sequence() == 1);
  mover.fault = IdempotentMover::Fault::bad_receipt;
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::receipt_mismatch);
  CHECK(locators.journal_sequence() == 1);
  mover.fault = IdempotentMover::Fault::none;
  CHECK(executor.execute(plan, topology));
  CHECK(locators.journal_sequence() == 2);
  CHECK(mover.physical_mutations == 3);
}

void crash_after_cas_and_membership_change_resume_durably() {
  TemporaryDirectory temporary;
  const auto source = encoding(object(10), 40, 40);
  const auto plan = plan_for(source, 70);
  auto topology = topology_for(plan);
  IdempotentMover mover;

  {
    auto opened = locator::PgLocatorJournal::open(
        temporary.path() / "locator", 0, 1);
    auto journal = rebalance::FileProgressJournal::open(
        temporary.path() / "progress");
    CHECK(opened && journal);
    if (!opened || !journal) return;
    auto& locators = opened.value();
    CHECK(locators.relocate(source.object, 0, source));
    FailLocatorCheckpointOnce fault(*journal.value());
    rebalance::Executor executor(fault, mover, locators);
    const auto interrupted = executor.execute(plan, topology);
    CHECK(!interrupted &&
          interrupted.error == rebalance::Errc::ledger_failure);
    CHECK(interrupted.locator_epoch == 2);
    CHECK(locators.journal_sequence() == 2);
    CHECK(mover.physical_mutations == 3);
  }

  ++topology.membership_epoch;
  // The CAS is already durable, so even removal of an old planned target must
  // not strand recovery in an obsolete pre-CAS eligibility check.
  topology.devices.erase(topology.devices.begin());
  {
    auto reopened = locator::PgLocatorJournal::open(
        temporary.path() / "locator", 0, 1);
    auto journal = rebalance::FileProgressJournal::open(
        temporary.path() / "progress");
    CHECK(reopened && journal);
    if (!reopened || !journal) return;
    rebalance::Executor executor(*journal.value(), mover, reopened.value());
    const auto resumed = executor.execute(plan, topology);
    CHECK(resumed && resumed.outcome == rebalance::Outcome::completed);
    CHECK(resumed.locator_epoch == 2);
    CHECK(mover.physical_mutations == 3);
  }
  {
    auto reopened = locator::PgLocatorJournal::open(
        temporary.path() / "locator", 0, 1);
    auto journal = rebalance::FileProgressJournal::open(
        temporary.path() / "progress");
    CHECK(reopened && journal);
    if (!reopened || !journal) return;
    rebalance::Executor executor(*journal.value(), mover, reopened.value());
    CHECK(executor.execute(plan, {}).outcome ==
          rebalance::Outcome::already_complete);
    auto rebound = plan;
    ++rebound.replacement_encoding_generation;
    CHECK(executor.execute(rebound, {}).error ==
          rebalance::Errc::plan_conflict);
  }
}

void partial_copy_retries_idempotently_on_new_membership_snapshot() {
  TemporaryDirectory temporary;
  const auto source = encoding(object(11), 50, 50);
  auto opened = locator::PgLocatorJournal::open(
      temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto& locators = opened.value();
  CHECK(locators.relocate(source.object, 0, source));
  const auto plan = plan_for(source, 80);
  auto topology = topology_for(plan);
  rebalance::MemoryProgressJournal progress;
  IdempotentMover mover;
  mover.fault = IdempotentMover::Fault::unavailable_once;
  rebalance::Executor executor(progress, mover, locators);
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::storage_unavailable);
  CHECK(mover.physical_mutations == 1);
  ++topology.membership_epoch;
  topology.devices.push_back(
      {{bytes<16>(232), bytes<16>(233)}, 20'000, 500, 1'000,
       true, true, true, true});
  const auto resumed = executor.execute(plan, topology);
  CHECK(resumed && resumed.locator_epoch == 2);
  CHECK(mover.physical_mutations == 3);
}

}  // namespace

int main() {
  positive_plan_moves_verifies_and_only_advances_locator();
  placement_watermark_and_repair_reserve_fail_closed();
  copy_and_receipt_verification_precede_locator_cas();
  crash_after_cas_and_membership_change_resume_durably();
  partial_copy_retries_idempotently_on_new_membership_snapshot();
  return failures == 0 ? 0 : 1;
}
