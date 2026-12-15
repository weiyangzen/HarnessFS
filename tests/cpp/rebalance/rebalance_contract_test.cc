#include <harnessfs/rebalance/rebalance.hpp>

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <string_view>
#include <system_error>
#include <thread>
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

const harnessfs::platform::crypto::Ed25519KeyPair& test_receipt_keypair() {
  static const auto kp = [] {
    std::array<std::uint8_t, 32> seed{};
    for (std::size_t i = 0; i != seed.size(); ++i) {
      seed[i] = static_cast<std::uint8_t>(0x41U + i * 7U);
    }
    auto res = harnessfs::platform::crypto::ed25519_from_seed(seed);
    if (!res) std::exit(4);
    return std::move(res).value();
  }();
  return kp;
}

locator::ObjectKey object(std::uint8_t seed = 7) {
  return {bytes<32>(seed), 3, 4};
}

locator::EncodingCandidate encoding(const locator::ObjectKey& key,
                                    std::uint64_t generation,
                                    std::uint8_t seed,
                                    std::uint64_t layout_epoch = 9) {
  const auto& kp = test_receipt_keypair();
  locator::EncodingCandidate result;
  result.object = key;
  result.cluster_uuid = bytes<16>(190);
  result.layout_epoch = layout_epoch;
  result.extent_index = key.extent_index;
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

    locator::DurableReceiptV2 receipt_v2;
    receipt_v2.cluster_uuid = result.cluster_uuid;
    receipt_v2.object_id = key.content_id;
    receipt_v2.data_generation = key.object_generation;
    receipt_v2.extent_index = result.extent_index;
    receipt_v2.layout_epoch = result.layout_epoch;
    receipt_v2.storage_node_uuid = shard.storage_node;
    receipt_v2.device_uuid = shard.device;
    receipt_v2.shard_index = static_cast<std::uint8_t>(index);
    receipt_v2.k = static_cast<std::uint8_t>(result.data_shards);
    receipt_v2.m = static_cast<std::uint8_t>(result.parity_shards);
    receipt_v2.payload_length = shard.byte_length;
    receipt_v2.payload_blake3 = shard.payload_digest;
    receipt_v2.seal_sequence = shard.seal_sequence;
    receipt_v2.signer_key_epoch = 1;
    auto signed_r2 =
        harnessfs::format::sign_receipt_v2(receipt_v2, kp.seed.view());
    if (!signed_r2) std::exit(5);
    result.shards.push_back({shard, receipt, signed_r2.value()});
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

      locator::DurableReceiptV2 r2;
      r2.cluster_uuid = receipt.cluster_uuid;
      r2.object_id = receipt.object_id;
      r2.data_generation = receipt.data_generation;
      r2.extent_index = receipt.extent_index;
      r2.layout_epoch = receipt.layout_epoch;
      r2.storage_node_uuid = receipt.storage_node_uuid;
      r2.device_uuid = receipt.device_uuid;
      r2.shard_index = receipt.shard_index;
      r2.k = receipt.k;
      r2.m = receipt.m;
      r2.payload_length = receipt.payload_length;
      r2.payload_blake3 = receipt.payload_blake3;
      r2.seal_sequence = receipt.seal_sequence;
      r2.signer_key_epoch = 1;
      auto signed_r2 = harnessfs::format::sign_receipt_v2(
          r2, test_receipt_keypair().seed.view());
      if (!signed_r2) std::exit(5);
      copy.seal.receipt_v2 = signed_r2.value();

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
      if (result.seal.receipt_v2) {
        result.seal.receipt_v2->payload_blake3[0] ^= 0x40U;
      }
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

namespace ports = harnessfs::platform::ports;

class TestMetricsSink final : public ports::MetricsSink {
 public:
  std::atomic<std::uint64_t> p99_ns{1'000'000};
  bool observe_workload(ports::WorkloadKind, std::uint64_t, std::uint64_t,
                        std::uint64_t) override {
    return true;
  }
  ports::LatencyQuantiles foreground_latency() const noexcept override {
    return {10, 100'000, 500'000, p99_ns.load(std::memory_order_relaxed)};
  }
  bool replace_protection(const ports::ProtectionObservation&) override {
    return true;
  }
  bool replace_capacity(const ports::CapacityObservation&) override {
    return true;
  }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(const ports::RepairThrottleDecision&) override {
    return true;
  }
  std::string render_prometheus() const override { return {}; }
  std::string render_status() const override { return {}; }
};

class ReserveQuotaPort final : public ports::QuotaReservePort {
 public:
  struct DevQuota {
    std::uint64_t total{};
    std::uint64_t committed{};
    std::uint64_t held{};
    std::uint64_t repair_reserve{};
  };
  struct Hold {
    ports::Uuid dev{};
    std::uint64_t bytes{};
    ports::QuotaChargeClass cls{};
  };

  mutable std::mutex mu;
  std::map<ports::Uuid, DevQuota> devices;
  std::map<std::uint64_t, Hold> holds;
  std::uint64_t next_hold_id{1};
  bool reserve_breached{false};

  void add_device(const ports::Uuid& dev, std::uint64_t total,
                  std::uint64_t used, std::uint64_t reserve) {
    std::lock_guard lock(mu);
    devices[dev] = {total, used, 0, reserve};
  }

  std::uint64_t held_for(const ports::Uuid& dev) const {
    std::lock_guard lock(mu);
    const auto it = devices.find(dev);
    return it == devices.end() ? 0 : it->second.held;
  }

  bool check_invariant_locked(const DevQuota& d,
                              const ports::QuotaDeviceCharge& c) const {
    const std::uint64_t used = d.committed + d.held;
    if (used > d.total || c.bytes > d.total - used) return false;
    if (c.charge_class == ports::QuotaChargeClass::foreground) {
      const std::uint64_t after = d.total - (used + c.bytes);
      return after >= d.repair_reserve;
    }
    return true;
  }

  ports::Status check_reserve(
      const ports::QuotaDeviceCharge& charge) const override {
    std::lock_guard lock(mu);
    const auto it = devices.find(charge.device_uuid);
    if (it == devices.end()) {
      return ports::Status::failure(ports::PortErrc::not_found);
    }
    return check_invariant_locked(it->second, charge)
               ? ports::Status::success()
               : ports::Status::failure(ports::PortErrc::repair_reserve_protected);
  }

  ports::Result<std::uint64_t> hold_reserve(
      const ports::QuotaDeviceCharge& charge) override {
    std::lock_guard lock(mu);
    auto it = devices.find(charge.device_uuid);
    if (it == devices.end()) {
      return ports::Result<std::uint64_t>::failure(ports::PortErrc::not_found);
    }
    if (!check_invariant_locked(it->second, charge)) {
      return ports::Result<std::uint64_t>::failure(
          ports::PortErrc::repair_reserve_protected);
    }
    it->second.held += charge.bytes;
    if (it->second.total - (it->second.committed + it->second.held) <
        it->second.repair_reserve) {
      reserve_breached = true;
    }
    const std::uint64_t id = next_hold_id++;
    holds.emplace(id, Hold{charge.device_uuid, charge.bytes, charge.charge_class});
    return ports::Result<std::uint64_t>::success(id);
  }

  ports::Status commit_hold(std::uint64_t hold_id) override {
    std::lock_guard lock(mu);
    const auto hit = holds.find(hold_id);
    if (hit == holds.end()) {
      return ports::Status::failure(ports::PortErrc::not_found);
    }
    auto dit = devices.find(hit->second.dev);
    if (dit != devices.end()) {
      dit->second.held -= hit->second.bytes;
      dit->second.committed += hit->second.bytes;
    }
    holds.erase(hit);
    return ports::Status::success();
  }

  ports::Status release_hold(std::uint64_t hold_id) override {
    std::lock_guard lock(mu);
    const auto hit = holds.find(hold_id);
    if (hit == holds.end()) {
      return ports::Status::failure(ports::PortErrc::not_found);
    }
    auto dit = devices.find(hit->second.dev);
    if (dit != devices.end()) {
      dit->second.held -= hit->second.bytes;
    }
    holds.erase(hit);
    return ports::Status::success();
  }

  ports::Status reclaim_committed(
      const ports::QuotaDeviceCharge&) override {
    return ports::Status::success();
  }

  ports::Result<ports::QuotaStatus> device_status(
      const ports::Uuid& device_uuid) const override {
    std::lock_guard lock(mu);
    const auto it = devices.find(device_uuid);
    if (it == devices.end()) {
      return ports::Result<ports::QuotaStatus>::failure(
          ports::PortErrc::not_found);
    }
    return ports::Result<ports::QuotaStatus>::success(
        {it->second.total, it->second.committed, it->second.held,
         it->second.repair_reserve, false});
  }
};

class RebalanceSchedulerBudget final : public ports::SchedulerBudgetPort {
 public:
  std::uint64_t throttle_p99_ns{15'000'000};
  mutable std::mutex mu;
  std::uint64_t next_id{1};
  std::size_t active_leases{0};
  std::size_t rebalance_grants{0};
  std::size_t released_zero_leases{0};

  ports::Result<ports::BudgetGrant> try_acquire_budget(
      const ports::BudgetGrantRequest& req) override {
    std::lock_guard lock(mu);
    if (req.tier == ports::BackgroundTier::rebalance &&
        req.foreground_p99_ns >= throttle_p99_ns) {
      return ports::Result<ports::BudgetGrant>::failure(
          ports::PortErrc::overloaded);
    }
    if (req.tier == ports::BackgroundTier::rebalance) ++rebalance_grants;
    ++active_leases;
    return ports::Result<ports::BudgetGrant>::success(
        {next_id++, req.tier, req.bytes, req.ops});
  }
  ports::Status release_budget(std::uint64_t lease_id) override {
    std::lock_guard lock(mu);
    if (lease_id == 0) ++released_zero_leases;
    if (active_leases > 0) --active_leases;
    return ports::Status::success();
  }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(
      const ports::RepairThrottleConfig&, const ports::LatencyQuantiles&,
      const ports::RepairResourceView&) override {
    return ports::Result<ports::RepairThrottleDecision>::success({});
  }
};

class TestMemoryBudget final : public ports::MemoryBudgetPort {
 public:
  std::size_t limit_bytes() const noexcept override { return 64ULL << 20; }
  std::size_t reserved_bytes() const noexcept override { return 0; }
  std::size_t peak_bytes() const noexcept override { return 0; }
  ports::Status try_reserve_bytes(std::size_t) noexcept override {
    return ports::Status::success();
  }
  void release_bytes(std::size_t) noexcept override {}
};

class TestMetricsAndBudget final : public ports::MetricsAndBudgetPort {
 public:
  TestMetricsSink sink;
  ReserveQuotaPort quota_port;
  TestMemoryBudget mem;
  RebalanceSchedulerBudget sched;

  ports::MetricsSink& metrics() noexcept override { return sink; }
  const ports::MetricsSink& metrics() const noexcept override { return sink; }
  ports::QuotaReservePort& quota() noexcept override { return quota_port; }
  const ports::QuotaReservePort& quota() const noexcept override {
    return quota_port;
  }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return mem; }
  const ports::MemoryBudgetPort& memory_budget() const noexcept override {
    return mem;
  }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override {
    return sched;
  }
  const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override {
    return sched;
  }
};

class TestManifestReader final : public ports::ManifestReader {
 public:
  bool referenced{true};
  ports::Result<ports::Digest256> get_inode_manifest(
      ports::InodeId) const override {
    return ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found);
  }
  ports::Result<ports::ManifestBlockLookup> read_manifest_block(
      const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<ports::ManifestBlockLookup>::failure(
        ports::PortErrc::not_found);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(
      ports::InodeId) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
  ports::Result<bool> is_object_referenced(const ports::Digest256&,
                                           std::uint64_t) const override {
    return ports::Result<bool>::success(referenced);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(
      const ports::Digest256&, const ports::Digest256&) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
};

void zero_parity_shards_rejected_upfront() {
  TemporaryDirectory temporary;
  const auto source = encoding(object(12), 60, 60);
  auto opened = locator::PgLocatorJournal::open(
      temporary.path() / "locator", 0, 1);
  auto journal = rebalance::FileProgressJournal::open(
      temporary.path() / "progress");
  CHECK(opened && journal);
  if (!opened || !journal) return;
  CHECK(opened.value().relocate(source.object, 0, source));

  auto bad_plan = plan_for(source, 90);
  bad_plan.parity_shards = 0;
  bad_plan.moves.resize(bad_plan.data_shards);
  const auto topology = topology_for(bad_plan);

  IdempotentMover mover;
  rebalance::Executor executor(*journal.value(), mover, opened.value());
  const auto res = executor.execute(bad_plan, topology);
  CHECK(!res && res.error == rebalance::Errc::invalid_plan);
  CHECK(mover.calls == 0);
  const auto prog = journal.value()->load(bad_plan.plan_id);
  CHECK(prog && !prog.value().has_value());
}

void quota_reserve_and_concurrent_foreground_writes_protect_repair_reserve() {
  TemporaryDirectory temporary;
  const auto source = encoding(object(13), 70, 70);
  auto opened = locator::PgLocatorJournal::open(
      temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto& locators = opened.value();
  CHECK(locators.relocate(source.object, 0, source));

  const auto plan = plan_for(source, 91);
  const auto topology = topology_for(plan);

  TestMetricsAndBudget mb;
  for (const auto& move : plan.moves) {
    mb.quota_port.add_device(move.target.device, 10'000, 1'000, 2'000);
  }
  TestManifestReader manifest;
  manifest.referenced = false;

  rebalance::MemoryProgressJournal progress;
  IdempotentMover mover;
  rebalance::Executor executor(progress, mover, locators, {}, &mb, &manifest);

  // Unreferenced object fails closed before mover activity or quota holds.
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::unreferenced);
  CHECK(mover.calls == 0);
  CHECK(mb.quota_port.held_for(plan.moves[0].target.device) == 0);

  // Throttled rebalance releases holds and pauses cleanly.
  manifest.referenced = true;
  mb.sink.p99_ns.store(20'000'000, std::memory_order_relaxed);
  CHECK(executor.execute(plan, topology).error == rebalance::Errc::throttled);
  CHECK(mb.quota_port.held_for(plan.moves[0].target.device) == 0);
  CHECK(mb.sched.active_leases == 0);

  // Failed copy releases all quota holds.
  mb.sink.p99_ns.store(1'000'000, std::memory_order_relaxed);
  mover.fault = IdempotentMover::Fault::corrupt_copy;
  CHECK(executor.execute(plan, topology).error ==
        rebalance::Errc::copy_verification_failed);
  for (const auto& move : plan.moves) {
    CHECK(mb.quota_port.held_for(move.target.device) == 0);
  }

  // Concurrent foreground writes + rebalance never breach repair reserve.
  mover.fault = IdempotentMover::Fault::none;
  std::atomic<bool> stop{false};
  std::thread fg_writer([&] {
    while (!stop.load(std::memory_order_relaxed)) {
      for (const auto& move : plan.moves) {
        auto h = mb.quota_port.hold_reserve(
            {move.target.device, 500, ports::QuotaChargeClass::foreground, 0});
        if (h) {
          static_cast<void>(mb.quota_port.commit_hold(h.value()));
        }
      }
    }
  });
  const auto res = executor.execute(plan, topology);
  stop.store(true, std::memory_order_relaxed);
  fg_writer.join();

  CHECK(!mb.quota_port.reserve_breached);
  CHECK(res || res.error == rebalance::Errc::insufficient_repair_reserve);
  for (const auto& move : plan.moves) {
    const auto st = mb.quota_port.device_status(move.target.device);
    CHECK(st && st.value().held_bytes == 0);
    CHECK(st && (st.value().total_bytes - st.value().committed_bytes >=
                 st.value().repair_reserved_bytes));
  }
}

class DiskOrphanMover final : public rebalance::ImmutableShardMover {
 public:
  explicit DiskOrphanMover(std::filesystem::path dir) : dir_(std::move(dir)) {
    std::filesystem::create_directories(dir_);
  }

  std::optional<std::uint32_t> fail_on_shard;
  std::size_t sweep_calls{0};

  std::filesystem::path shard_file(const rebalance::Digest256& plan_id,
                                   std::uint32_t idx) const {
    return dir_ / ("target-" + std::to_string(plan_id[0]) + "-" +
                   std::to_string(idx) + ".shard");
  }

  rebalance::Result<rebalance::VerifiedCopy> copy_and_verify(
      const rebalance::CopyRequest& request) override {
    if (fail_on_shard && request.source.shard_index == *fail_on_shard) {
      return rebalance::Result<rebalance::VerifiedCopy>::failure(
          rebalance::Errc::storage_unavailable);
    }
    const int fd = ::open(
        shard_file(request.plan_id, request.source.shard_index).c_str(),
        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) ::close(fd);

    rebalance::VerifiedCopy copy;
    auto& location = copy.seal.location;
    location.storage_node = request.target.storage_node;
    location.device = request.target.device;
    location.segment_id = 500 + request.source.shard_index;
    location.byte_offset = 4096;
    location.byte_length = request.source.byte_length;
    location.shard_index = request.source.shard_index;
    location.payload_digest = request.source.payload_digest;
    location.seal_sequence = 700 + request.source.shard_index;

    auto& receipt = copy.seal.receipt;
    receipt.cluster_uuid = request.cluster_uuid;
    receipt.object_id = request.object.content_id;
    receipt.data_generation = request.object.object_generation;
    receipt.extent_index = request.extent_index;
    receipt.layout_epoch = request.layout_epoch;
    receipt.storage_node_uuid = request.target.storage_node;
    receipt.device_uuid = request.target.device;
    receipt.shard_index = static_cast<std::uint8_t>(request.source.shard_index);
    receipt.k = static_cast<std::uint8_t>(request.data_shards);
    receipt.m = static_cast<std::uint8_t>(request.parity_shards);
    receipt.payload_length = request.source.byte_length;
    receipt.payload_blake3 = request.source.payload_digest;
    receipt.seal_sequence = location.seal_sequence;

    locator::DurableReceiptV2 r2;
    r2.cluster_uuid = receipt.cluster_uuid;
    r2.object_id = receipt.object_id;
    r2.data_generation = receipt.data_generation;
    r2.extent_index = receipt.extent_index;
    r2.layout_epoch = receipt.layout_epoch;
    r2.storage_node_uuid = receipt.storage_node_uuid;
    r2.device_uuid = receipt.device_uuid;
    r2.shard_index = receipt.shard_index;
    r2.k = receipt.k;
    r2.m = receipt.m;
    r2.payload_length = receipt.payload_length;
    r2.payload_blake3 = receipt.payload_blake3;
    r2.seal_sequence = receipt.seal_sequence;
    r2.signer_key_epoch = 1;
    auto signed_r2 = harnessfs::format::sign_receipt_v2(
        r2, test_receipt_keypair().seed.view());
    if (!signed_r2) std::exit(5);
    copy.seal.receipt_v2 = signed_r2.value();

    copy.source_digest = request.source.payload_digest;
    copy.destination_digest = request.source.payload_digest;
    copy.source_length = request.source.byte_length;
    copy.destination_length = request.source.byte_length;
    return rebalance::Result<rebalance::VerifiedCopy>::success(copy);
  }

  rebalance::Status sweep_orphan_shards(
      const rebalance::Digest256& plan_id,
      std::span<const rebalance::ShardMove> moves) override {
    ++sweep_calls;
    for (const auto& move : moves) {
      std::error_code ec;
      std::filesystem::remove(shard_file(plan_id, move.source.shard_index), ec);
    }
    return rebalance::Status::success();
  }

 private:
  std::filesystem::path dir_;
};

void mid_copy_crash_sweeps_orphan_shards_and_cleans_state_tmp_files() {
  TemporaryDirectory temporary;
  const auto progress_dir = temporary.path() / "progress";
  std::filesystem::create_directories(progress_dir);

  // Plant legacy .tmp-* and .state files to verify sweep on FileProgressJournal::open.
  for (const char* stale :
       {".rebalance-plan.tmp-999-1", ".tmp-stale-1234",
        "rebalance-plan-0000.state"}) {
    const int fd = ::open((progress_dir / stale).c_str(),
                          O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) ::close(fd);
  }

  const auto source = encoding(object(14), 80, 80);
  auto opened = locator::PgLocatorJournal::open(
      temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  CHECK(opened.value().relocate(source.object, 0, source));

  auto has_state_or_tmp = [&] {
    for (const auto& entry : std::filesystem::directory_iterator(progress_dir)) {
      const auto n = entry.path().filename().string();
      if (n.ends_with(".state") || n.find(".tmp-") != std::string::npos) {
        return true;
      }
    }
    return false;
  };

  const auto plan = plan_for(source, 92);
  const auto topology = topology_for(plan);
  DiskOrphanMover mover(temporary.path() / "shards");
  {
    auto journal = rebalance::FileProgressJournal::open(progress_dir);
    CHECK(journal);
    if (!journal) return;
    CHECK(!has_state_or_tmp());

    mover.fail_on_shard = 2;
    rebalance::Executor executor(*journal.value(), mover, opened.value());
    CHECK(executor.execute(plan, topology).error ==
          rebalance::Errc::storage_unavailable);
    CHECK(mover.sweep_calls == 1);
    CHECK(!std::filesystem::exists(mover.shard_file(plan.plan_id, 0)));
    CHECK(!std::filesystem::exists(mover.shard_file(plan.plan_id, 1)));

    // Complete cleanly and verify zero .state/.tmp-* files and durable WAL state.
    mover.fail_on_shard.reset();
    const auto completed = executor.execute(plan, topology);
    CHECK(completed && completed.outcome == rebalance::Outcome::completed);
    CHECK(!has_state_or_tmp());
  }

  auto reopened = rebalance::FileProgressJournal::open(progress_dir);
  CHECK(reopened);
  if (!reopened) return;
  rebalance::Executor executor2(*reopened.value(), mover, opened.value());
  CHECK(executor2.execute(plan, {}).outcome ==
        rebalance::Outcome::already_complete);
}

void write_legacy_state_file(const std::filesystem::path& path,
                             const rebalance::Progress& progress) {
  std::array<std::uint8_t, 92> buf{};
  const std::array<std::uint8_t, 8> magic{'H', 'F', 'S', 'R', 'B', 'L', 1, 0};
  std::copy(magic.begin(), magic.end(), buf.begin());
  std::copy(progress.plan_id.begin(), progress.plan_id.end(), buf.begin() + 8);
  std::copy(progress.plan_fingerprint.begin(), progress.plan_fingerprint.end(),
            buf.begin() + 40);
  buf[72] = static_cast<std::uint8_t>(progress.phase);
  for (unsigned shift = 0; shift != 64; shift += 8) {
    buf[80 + shift / 8] =
        static_cast<std::uint8_t>(progress.locator_epoch >> shift);
  }
  const std::uint32_t crc = harnessfs::platform::crypto::crc32c(
      std::span<const std::uint8_t>(buf.data(), 88));
  for (unsigned shift = 0; shift != 32; shift += 8) {
    buf[88 + shift / 8] = static_cast<std::uint8_t>(crc >> shift);
  }
  const int fd =
      ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) std::exit(6);
  if (::write(fd, buf.data(), buf.size()) !=
          static_cast<ssize_t>(buf.size()) ||
      ::fsync(fd) != 0) {
    std::exit(6);
  }
  ::close(fd);
}

locator::EncodingCandidate replacement_encoding(const rebalance::Plan& plan) {
  const auto& kp = test_receipt_keypair();
  locator::EncodingCandidate cand;
  cand.object = plan.object;
  cand.cluster_uuid = plan.cluster_uuid;
  cand.layout_epoch = plan.replacement_layout_epoch;
  cand.extent_index = plan.extent_index;
  cand.encoding_generation = plan.replacement_encoding_generation;
  cand.data_shards = plan.data_shards;
  cand.parity_shards = plan.parity_shards;
  for (const auto& move : plan.moves) {
    locator::PhysicalShard shard = move.source;
    shard.storage_node = move.target.storage_node;
    shard.device = move.target.device;
    shard.segment_id += 500;
    shard.seal_sequence += 500;

    locator::DurableReceipt r1{};
    r1.cluster_uuid = cand.cluster_uuid;
    r1.object_id = cand.object.content_id;
    r1.data_generation = cand.object.object_generation;
    r1.extent_index = cand.extent_index;
    r1.layout_epoch = cand.layout_epoch;
    r1.storage_node_uuid = shard.storage_node;
    r1.device_uuid = shard.device;
    r1.shard_index = static_cast<std::uint8_t>(shard.shard_index);
    r1.k = static_cast<std::uint8_t>(cand.data_shards);
    r1.m = static_cast<std::uint8_t>(cand.parity_shards);
    r1.payload_length = shard.byte_length;
    r1.payload_blake3 = shard.payload_digest;
    r1.seal_sequence = shard.seal_sequence;

    locator::DurableReceiptV2 r2{};
    r2.cluster_uuid = r1.cluster_uuid;
    r2.object_id = r1.object_id;
    r2.data_generation = r1.data_generation;
    r2.extent_index = r1.extent_index;
    r2.layout_epoch = r1.layout_epoch;
    r2.storage_node_uuid = r1.storage_node_uuid;
    r2.device_uuid = r1.device_uuid;
    r2.shard_index = r1.shard_index;
    r2.k = r1.k;
    r2.m = r1.m;
    r2.payload_length = r1.payload_length;
    r2.payload_blake3 = r1.payload_blake3;
    r2.seal_sequence = r1.seal_sequence;
    r2.signer_key_epoch = 1;
    auto signed_r2 = harnessfs::format::sign_receipt_v2(r2, kp.seed.view());
    if (!signed_r2) std::exit(5);
    cand.shards.push_back({shard, r1, signed_r2.value()});
  }
  return cand;
}

void legacy_state_migration_preserves_complete_and_locator_advanced() {
  TemporaryDirectory temporary;
  const auto progress_dir = temporary.path() / "progress";
  std::filesystem::create_directories(progress_dir);

  auto opened =
      locator::PgLocatorJournal::open(temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto& locators = opened.value();

  const auto src_a = encoding(object(15), 90, 90);
  const auto plan_a = plan_for(src_a, 95);
  CHECK(locators.relocate(src_a.object, 0, src_a));
  CHECK(locators.relocate(src_a.object, 1, replacement_encoding(plan_a)));

  const auto src_b = encoding(object(16), 91, 91);
  const auto plan_b = plan_for(src_b, 96);
  CHECK(locators.relocate(src_b.object, 0, src_b));
  CHECK(locators.relocate(src_b.object, 1, replacement_encoding(plan_b)));

  const auto state_a = progress_dir / "rebalance-plan-legacy-a.state";
  const auto state_b = progress_dir / "rebalance-plan-legacy-b.state";
  write_legacy_state_file(
      state_a, {plan_a.plan_id, rebalance::fingerprint(plan_a),
                rebalance::ProgressPhase::complete, 2});
  write_legacy_state_file(
      state_b, {plan_b.plan_id, rebalance::fingerprint(plan_b),
                rebalance::ProgressPhase::locator_advanced, 2});

  {
    auto journal = rebalance::FileProgressJournal::open(progress_dir);
    CHECK(journal);
    if (!journal) return;
    CHECK(!std::filesystem::exists(state_a));
    CHECK(!std::filesystem::exists(state_b));
  }

  auto reopened = rebalance::FileProgressJournal::open(progress_dir);
  CHECK(reopened);
  if (!reopened) return;

  const auto loaded_a = reopened.value()->load(plan_a.plan_id);
  CHECK(loaded_a && loaded_a.value() &&
        loaded_a.value()->phase == rebalance::ProgressPhase::complete &&
        loaded_a.value()->locator_epoch == 2);

  const auto loaded_b = reopened.value()->load(plan_b.plan_id);
  CHECK(loaded_b && loaded_b.value() &&
        loaded_b.value()->phase == rebalance::ProgressPhase::locator_advanced &&
        loaded_b.value()->locator_epoch == 2);

  IdempotentMover mover;
  rebalance::Executor executor(*reopened.value(), mover, locators);
  const auto rep_a = executor.execute(plan_a, {});
  CHECK(rep_a && rep_a.outcome == rebalance::Outcome::already_complete &&
        rep_a.locator_epoch == 2);

  auto conflict_a = plan_a;
  ++conflict_a.replacement_encoding_generation;
  CHECK(executor.execute(conflict_a, {}).error ==
        rebalance::Errc::plan_conflict);

  auto conflict_b = plan_b;
  ++conflict_b.replacement_encoding_generation;
  CHECK(executor.execute(conflict_b, {}).error ==
        rebalance::Errc::plan_conflict);

  const auto rep_b = executor.execute(plan_b, {});
  CHECK(rep_b && rep_b.outcome == rebalance::Outcome::completed &&
        rep_b.locator_epoch == 2);
  const auto rep_b2 = executor.execute(plan_b, {});
  CHECK(rep_b2 && rep_b2.outcome == rebalance::Outcome::already_complete);
}

class SyncBarrierMover final : public rebalance::ImmutableShardMover {
 public:
  std::mutex mu;
  std::condition_variable cv;
  std::size_t arrived{0};

  rebalance::Result<rebalance::VerifiedCopy> copy_and_verify(
      const rebalance::CopyRequest& request) override {
    if (request.source.shard_index == 2) {
      std::unique_lock lock(mu);
      ++arrived;
      cv.notify_all();
      cv.wait(lock, [&] { return arrived >= 2; });
    }
    rebalance::VerifiedCopy copy;
    auto& location = copy.seal.location;
    location.storage_node = request.target.storage_node;
    location.device = request.target.device;
    location.segment_id =
        request.encoding_generation * 1000 + request.source.shard_index + 1;
    location.byte_offset = 8192 + request.source.shard_index * 512;
    location.byte_length = request.source.byte_length;
    location.shard_index = request.source.shard_index;
    location.payload_digest = request.source.payload_digest;
    location.seal_sequence =
        request.encoding_generation * 100 + request.source.shard_index + 1;

    auto& receipt = copy.seal.receipt;
    receipt.cluster_uuid = request.cluster_uuid;
    receipt.object_id = request.object.content_id;
    receipt.data_generation = request.object.object_generation;
    receipt.extent_index = request.extent_index;
    receipt.layout_epoch = request.layout_epoch;
    receipt.storage_node_uuid = request.target.storage_node;
    receipt.device_uuid = request.target.device;
    receipt.shard_index = static_cast<std::uint8_t>(request.source.shard_index);
    receipt.k = static_cast<std::uint8_t>(request.data_shards);
    receipt.m = static_cast<std::uint8_t>(request.parity_shards);
    receipt.payload_length = request.source.byte_length;
    receipt.payload_blake3 = request.source.payload_digest;
    receipt.seal_sequence = location.seal_sequence;

    locator::DurableReceiptV2 r2;
    r2.cluster_uuid = receipt.cluster_uuid;
    r2.object_id = receipt.object_id;
    r2.data_generation = receipt.data_generation;
    r2.extent_index = receipt.extent_index;
    r2.layout_epoch = receipt.layout_epoch;
    r2.storage_node_uuid = receipt.storage_node_uuid;
    r2.device_uuid = receipt.device_uuid;
    r2.shard_index = receipt.shard_index;
    r2.k = receipt.k;
    r2.m = receipt.m;
    r2.payload_length = receipt.payload_length;
    r2.payload_blake3 = receipt.payload_blake3;
    r2.seal_sequence = receipt.seal_sequence;
    r2.signer_key_epoch = 1;
    auto signed_r2 = harnessfs::format::sign_receipt_v2(
        r2, test_receipt_keypair().seed.view());
    if (!signed_r2) std::exit(5);
    copy.seal.receipt_v2 = signed_r2.value();
    copy.source_digest = request.source.payload_digest;
    copy.destination_digest = request.source.payload_digest;
    copy.source_length = request.source.byte_length;
    copy.destination_length = request.source.byte_length;
    return rebalance::Result<rebalance::VerifiedCopy>::success(std::move(copy));
  }
};

void concurrent_same_plan_execute_does_not_double_commit_quota() {
  TemporaryDirectory temporary;
  const auto source = encoding(object(17), 100, 100);
  auto opened =
      locator::PgLocatorJournal::open(temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  auto& locators = opened.value();
  CHECK(locators.relocate(source.object, 0, source));

  const auto plan = plan_for(source, 97);
  const auto topology = topology_for(plan);

  TestMetricsAndBudget mb;
  for (const auto& move : plan.moves) {
    mb.quota_port.add_device(move.target.device, 10'000, 1'000, 2'000);
  }

  rebalance::MemoryProgressJournal progress;
  SyncBarrierMover mover;
  rebalance::ExecutionReport r1;
  rebalance::ExecutionReport r2;

  std::thread t1([&] {
    rebalance::Executor exec(progress, mover, locators, {}, &mb);
    r1 = exec.execute(plan, topology);
  });
  std::thread t2([&] {
    rebalance::Executor exec(progress, mover, locators, {}, &mb);
    r2 = exec.execute(plan, topology);
  });
  t1.join();
  t2.join();

  CHECK(r1 && r1.outcome == rebalance::Outcome::completed &&
        r1.locator_epoch == 2);
  CHECK(r2 && r2.outcome == rebalance::Outcome::completed &&
        r2.locator_epoch == 2);
  for (const auto& move : plan.moves) {
    const auto st = mb.quota_port.device_status(move.target.device);
    CHECK(st && st.value().committed_bytes == 1'100);
    CHECK(st && st.value().held_bytes == 0);
  }
  CHECK(mb.sched.active_leases == 0);
}

void lock_busy_preserves_tmp_and_zero_lease_and_extent_mismatch_clean_wal() {
  TemporaryDirectory temporary;
  const auto progress_dir = temporary.path() / "progress";
  auto journal1 = rebalance::FileProgressJournal::open(progress_dir);
  CHECK(journal1);
  if (!journal1) return;

  const auto live_tmp = progress_dir / ".tmp-live-owner-test";
  {
    const int fd =
        ::open(live_tmp.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) std::exit(6);
    ::close(fd);
  }
  auto journal2 = rebalance::FileProgressJournal::open(progress_dir);
  CHECK(!journal2 && journal2.error() == rebalance::Errc::ledger_failure);
  CHECK(std::filesystem::exists(live_tmp));

  const auto source = encoding(object(18), 110, 110);
  auto opened =
      locator::PgLocatorJournal::open(temporary.path() / "locator", 0, 1);
  CHECK(opened);
  if (!opened) return;
  CHECK(opened.value().relocate(source.object, 0, source));

  const auto plan = plan_for(source, 98);
  const auto topology = topology_for(plan);

  const auto wal_path = progress_dir / "rebalance.wal";
  const auto wal_size_before = std::filesystem::file_size(wal_path);
  auto bad_extent = plan;
  bad_extent.extent_index = bad_extent.object.extent_index + 1;

  IdempotentMover mover;
  TestMetricsAndBudget mb;
  for (const auto& move : plan.moves) {
    mb.quota_port.add_device(move.target.device, 10'000, 1'000, 2'000);
  }
  mb.sched.next_id = 0;

  rebalance::Executor executor(*journal1.value(), mover, opened.value(), {},
                               &mb);
  CHECK(executor.execute(bad_extent, topology).error ==
        rebalance::Errc::stale_locator);
  const auto bad_prog = journal1.value()->load(bad_extent.plan_id);
  CHECK(bad_prog && !bad_prog.value().has_value());
  CHECK(std::filesystem::file_size(wal_path) == wal_size_before);

  const auto ok = executor.execute(plan, topology);
  CHECK(ok && ok.outcome == rebalance::Outcome::completed);
  CHECK(mb.sched.released_zero_leases == 1);
  CHECK(mb.sched.active_leases == 0);
}

}  // namespace

int main() {
  positive_plan_moves_verifies_and_only_advances_locator();
  placement_watermark_and_repair_reserve_fail_closed();
  copy_and_receipt_verification_precede_locator_cas();
  crash_after_cas_and_membership_change_resume_durably();
  partial_copy_retries_idempotently_on_new_membership_snapshot();
  zero_parity_shards_rejected_upfront();
  quota_reserve_and_concurrent_foreground_writes_protect_repair_reserve();
  mid_copy_crash_sweeps_orphan_shards_and_cleans_state_tmp_files();
  legacy_state_migration_preserves_complete_and_locator_advanced();
  concurrent_same_plan_execute_does_not_double_commit_quota();
  lock_busy_preserves_tmp_and_zero_lease_and_extent_mismatch_clean_wal();
  return failures == 0 ? 0 : 1;
}
