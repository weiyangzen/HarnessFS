#pragma once

#include <harnessfs/repair/replacement/replacement.hpp>

#include "../reconstruction/test_support.hpp"

#include <map>
#include <string_view>

namespace harnessfs::repair::replacement::test_support {

namespace reconstruction_support =
    harnessfs::repair::reconstruction::test_support;
namespace verify_support = harnessfs::repair::verify::test_support;

struct Fixture {
  TopologySnapshot snapshot;
  Plan plan;
  codec::EncodedStripe original_stripe;
};

inline Fixture fixture(codec::MatrixId matrix, std::uint8_t seed,
                       std::uint8_t plan_seed, OperationId operation_id,
                       std::uint8_t lost_shard = 0,
                       bool replace_node = false,
                       std::string_view payload =
                           "identity-safe-replacement-payload") {
  auto source = verify_support::fixture(matrix, seed, payload);
  Fixture result;
  auto& task = result.plan.tasks.emplace_back();
  task.operation_id = operation_id;
  task.expected = source.expected;
  task.candidates = source.candidates;
  task.repair_shard = lost_shard;
  task.candidates[lost_shard].reset();

  const auto& lost = source.expected.shards[lost_shard];
  result.plan.old_identity =
      {lost.storage_node_uuid, lost.device_uuid, 7};
  result.plan.new_identity = {
      replace_node
          ? verify_support::uuid(static_cast<std::uint8_t>(180 + plan_seed))
          : lost.storage_node_uuid,
      verify_support::uuid(static_cast<std::uint8_t>(210 + plan_seed)), 8};
  task.target = {result.plan.new_identity.storage_node_uuid,
                 result.plan.new_identity.device_uuid,
                 source.expected.layout_epoch + 1, true};

  result.snapshot.cluster_uuid = source.expected.cluster_uuid;
  result.snapshot.topology_epoch = 1'000 + plan_seed;
  result.snapshot.devices.push_back(
      {result.plan.old_identity, true, true, false, 0, 0});
  result.snapshot.devices.push_back({result.plan.new_identity, true, false,
                                     true, 1'000'000, 1'000'000});
  for (std::size_t index = 0; index != source.expected.shards.size(); ++index) {
    if (index == lost_shard) continue;
    const auto& shard = source.expected.shards[index];
    result.snapshot.devices.push_back(
        {{shard.storage_node_uuid, shard.device_uuid, 3}, true, false, true,
         1'000'000, 1'000'000});
  }
  result.snapshot.affected_shards.push_back(
      {source.expected.record, source.expected.layout_epoch,
       verify_support::to_geometry(matrix), lost_shard, lost.payload_length});

  result.plan.plan_id = verify_support::digest(plan_seed);
  result.plan.cluster_uuid = result.snapshot.cluster_uuid;
  result.plan.topology_epoch = result.snapshot.topology_epoch;
  result.plan.topology_fingerprint = fingerprint(result.snapshot);
  result.original_stripe = std::move(source.stripe);
  return result;
}

class PolicyLocator final : public reconstruction::LocatorCommitter {
 public:
  struct Expected {
    verify::RecordId record;
    std::uint64_t old_layout_epoch{};
    std::uint8_t data_shards{};
    std::uint8_t parity_shards{};
  };

  std::size_t calls{};
  std::size_t logical_mutations{};
  bool policy_mismatch{};
  std::map<OperationId, Expected> expected;
  std::map<OperationId, verify::DurableReceipt> committed;

  void register_plan(const Plan& plan) {
    for (const auto& task : plan.tasks) {
      expected.emplace(task.operation_id,
                       Expected{task.expected.record,
                                task.expected.layout_epoch,
                                static_cast<std::uint8_t>(task.expected.geometry.k),
                                static_cast<std::uint8_t>(task.expected.geometry.m)});
    }
  }

  reconstruction::Status commit_repair(
      OperationId operation_id, const verify::RecordId& record,
      std::uint64_t replaced_layout_epoch,
      const verify::DurableReceipt& receipt) override {
    ++calls;
    const auto contract = expected.find(operation_id);
    if (contract == expected.end() || contract->second.record != record ||
        contract->second.old_layout_epoch != replaced_layout_epoch ||
        contract->second.data_shards != receipt.k ||
        contract->second.parity_shards != receipt.m ||
        receipt.layout_epoch != replaced_layout_epoch + 1) {
      policy_mismatch = true;
      return reconstruction::Status::failure(
          reconstruction::Errc::locator_unavailable);
    }
    const auto [found, inserted] = committed.emplace(operation_id, receipt);
    if (!inserted && found->second != receipt) {
      return reconstruction::Status::failure(
          reconstruction::Errc::locator_unavailable);
    }
    if (inserted) ++logical_mutations;
    return reconstruction::Status::success();
  }
};

inline AdvanceReport drive(Coordinator& coordinator, const Plan& plan,
                           const TopologySnapshot& snapshot,
                           std::size_t maximum_steps = 32) {
  AdvanceReport report;
  for (std::size_t step = 0; step != maximum_steps; ++step) {
    report = coordinator.advance(
        plan, snapshot, reconstruction_support::unlimited_grant());
    if (!report || report.outcome == Outcome::completed ||
        report.outcome == Outcome::already_complete) {
      return report;
    }
  }
  return report;
}

}  // namespace harnessfs::repair::replacement::test_support
