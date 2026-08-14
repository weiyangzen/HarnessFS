#pragma once

#include <harnessfs/manifest/manifest.hpp>
#include <harnessfs/repair/reconstruction/reconstruction.hpp>

#include "../verify/test_support.hpp"

#include <map>
#include <utility>

namespace harnessfs::repair::reconstruction::test_support {

namespace verify_support = harnessfs::repair::verify::test_support;

struct TaskFixture {
  RepairTask task;
  codec::EncodedStripe original_stripe;
  verify::Bytes original_logical;
};

inline TaskFixture task(codec::MatrixId matrix, std::uint8_t seed,
                        OperationId operation_id,
                        std::uint8_t lost_shard = 0,
                        std::string_view payload =
                            "bounded-reconstruction-payload") {
  auto source = verify_support::fixture(matrix, seed, payload);
  TaskFixture result;
  result.task.operation_id = operation_id;
  result.task.expected = source.expected;
  result.task.candidates = source.candidates;
  result.task.repair_shard = lost_shard;
  result.task.target.storage_node_uuid = verify_support::uuid(240);
  result.task.target.device_uuid = verify_support::uuid(241);
  result.task.target.layout_epoch = source.expected.layout_epoch + 1;
  result.task.target.eligible = true;
  result.task.candidates[lost_shard].reset();
  result.original_stripe = std::move(source.stripe);
  result.original_logical = std::move(source.logical);
  return result;
}

class IdempotentShardStore final : public ShardStore {
 public:
  bool fail_once_after_seal{};
  bool return_bad_receipt{};
  std::size_t calls{};
  std::size_t physical_mutations{};
  std::map<OperationId, DurableReceipt> receipts;
  std::map<OperationId, verify::Bytes> payloads;

  Result<DurableReceipt> seal_repair(
      OperationId operation_id, const verify::RecordExpectation& expected,
      std::uint8_t repair_shard, const RepairTarget& target,
      std::span<const verify::Byte> payload) override {
    ++calls;
    auto found = receipts.find(operation_id);
    if (found == receipts.end()) {
      const auto geometry = codec::geometry(expected.matrix_id).value();
      DurableReceipt receipt;
      receipt.cluster_uuid = expected.cluster_uuid;
      receipt.object_id = expected.record.object_id;
      receipt.data_generation = expected.record.data_generation;
      receipt.extent_index = expected.record.extent_index;
      receipt.layout_epoch = target.layout_epoch;
      receipt.storage_node_uuid = target.storage_node_uuid;
      receipt.device_uuid = target.device_uuid;
      receipt.shard_index = repair_shard;
      receipt.k = geometry.data_shards;
      receipt.m = geometry.parity_shards;
      receipt.payload_length = static_cast<std::uint32_t>(payload.size());
      receipt.payload_blake3 = manifest::blake3_256(payload);
      receipt.seal_sequence = 10'000 + operation_id;
      receipts.emplace(operation_id, receipt);
      payloads.emplace(operation_id,
                       verify::Bytes(payload.begin(), payload.end()));
      ++physical_mutations;
      found = receipts.find(operation_id);
    } else if (payloads.at(operation_id) !=
               verify::Bytes(payload.begin(), payload.end())) {
      return Result<DurableReceipt>::failure(Errc::storage_unavailable);
    }
    if (fail_once_after_seal) {
      fail_once_after_seal = false;
      return Result<DurableReceipt>::failure(Errc::storage_unavailable);
    }
    auto receipt = found->second;
    if (return_bad_receipt) ++receipt.layout_epoch;
    return Result<DurableReceipt>::success(receipt);
  }
};

class IdempotentLocator final : public LocatorCommitter {
 public:
  bool fail_once_after_commit{};
  std::size_t calls{};
  std::size_t logical_mutations{};
  std::map<OperationId, DurableReceipt> committed;

  Status commit_repair(OperationId operation_id,
                       const verify::RecordId&,
                       std::uint64_t,
                       const DurableReceipt& receipt) override {
    ++calls;
    const auto [entry, inserted] = committed.emplace(operation_id, receipt);
    if (!inserted && entry->second != receipt) {
      return Status::failure(Errc::locator_unavailable);
    }
    if (inserted) ++logical_mutations;
    if (fail_once_after_commit) {
      fail_once_after_commit = false;
      return Status::failure(Errc::locator_unavailable);
    }
    return Status::success();
  }
};

inline ResourceGrant unlimited_grant() {
  return {std::numeric_limits<std::uint64_t>::max(),
          std::numeric_limits<std::uint32_t>::max(),
          std::numeric_limits<std::uint32_t>::max(),
          std::numeric_limits<std::uint32_t>::max(),
          std::numeric_limits<std::uint64_t>::max(),
          std::numeric_limits<std::uint64_t>::max()};
}

}  // namespace harnessfs::repair::reconstruction::test_support
