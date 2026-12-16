#include <harnessfs/quota/admission/admission.hpp>

#include <cerrno>
#include <iostream>
#include <string_view>

namespace admission = harnessfs::quota::admission;
namespace capacity = harnessfs::platform::cluster;
namespace handles = harnessfs::namespace_handles;
namespace namespace_quota = harnessfs::namespace_quota;
namespace reserve = harnessfs::quota::reserve;

namespace {

int failures;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

handles::FileHandle directory(std::uint64_t inode = 1) {
  return {handles::ClusterId::tagged(7), inode, 1};
}

admission::OperationId operation(std::uint8_t tag) {
  admission::OperationId result{};
  result.back() = tag;
  return result;
}

admission::QuotaAccount quota(std::uint64_t logical = 100,
                              std::uint64_t raw = 200,
                              std::uint64_t logical_limit = 1000,
                              std::uint64_t raw_limit = 2000) {
  return {directory(), 3, {logical, raw},
          {{logical_limit}, {raw_limit}}};
}

std::shared_ptr<admission::Coordinator> coordinator(
    admission::QuotaAccount account = quota(),
    reserve::DeviceConfig device = {"d0", 1000, 200, 100}) {
  auto opened = admission::Coordinator::open({std::move(account)},
                                              {std::move(device)});
  CHECK(opened);
  return opened.coordinator;
}

admission::WriteRequest write(std::uint8_t tag, std::uint64_t logical,
                              std::uint64_t raw) {
  return {operation(tag), directory(), 3, {logical, raw}, {{"d0", raw}}};
}

void admitted_write_charges_once_across_every_retry_boundary() {
  auto gate = coordinator();
  auto request = write(1, 20, 60);
  auto admitted = gate->admit(request);
  CHECK(admitted);
  CHECK(admitted.lifecycle == admission::Lifecycle::held);
  CHECK(admitted.may_stage && admitted.charge_retained);
  CHECK(!admitted.replayed);
  CHECK((gate->quota(directory())->held == admission::Amounts{20, 60}));
  CHECK(gate->devices()[0].foreground_held_bytes == 60);
  CHECK(gate->resolve(request.operation, admission::Outcome::committed).error ==
        admission::Errc::terminal_operation);
  CHECK(gate->devices()[0].foreground_held_bytes == 60);

  auto retried_admission = gate->admit(request);
  CHECK(retried_admission && retried_admission.replayed);
  CHECK((gate->quota(directory())->held == admission::Amounts{20, 60}));
  CHECK(gate->devices()[0].foreground_held_bytes == 60);

  auto staging = gate->begin_staging(request.operation);
  CHECK(staging && staging.lifecycle == admission::Lifecycle::staging);
  CHECK(gate->begin_staging(request.operation).replayed);
  auto unknown = gate->resolve(request.operation, admission::Outcome::unknown);
  CHECK(unknown && unknown.charge_retained);
  CHECK((gate->quota(directory())->held == admission::Amounts{20, 60}));

  auto committed = gate->resolve(request.operation,
                                 admission::Outcome::committed);
  CHECK(committed);
  CHECK(committed.lifecycle == admission::Lifecycle::committed);
  CHECK(gate->quota(directory())->held == admission::Amounts{});
  CHECK((gate->quota(directory())->account.committed ==
         admission::Amounts{120, 260}));
  CHECK(gate->devices()[0].foreground_held_bytes == 0);
  CHECK(gate->devices()[0].config.committed_bytes == 260);

  auto commit_retry = gate->resolve(request.operation,
                                    admission::Outcome::committed);
  CHECK(commit_retry && commit_retry.replayed);
  CHECK((gate->quota(directory())->account.committed ==
         admission::Amounts{120, 260}));
  CHECK(!gate->begin_staging(request.operation));
}

void exact_quota_and_capacity_fail_before_the_stage_boundary() {
  auto logical_gate = coordinator(quota(100, 200, 110, 1000));
  auto logical = logical_gate->admit(write(2, 11, 11));
  CHECK(!logical);
  CHECK(logical.error == admission::Errc::logical_quota);
  CHECK(admission::to_errno(logical.error) == EDQUOT);
  CHECK(!logical_gate->operation(operation(2)));
  CHECK(!logical_gate->begin_staging(operation(2)));
  CHECK(logical_gate->devices()[0].occupied_bytes == 200);

  auto raw_gate = coordinator(quota(100, 200, 1000, 210));
  auto raw = raw_gate->admit(write(3, 0, 11));
  CHECK(!raw);
  CHECK(raw.error == admission::Errc::raw_quota);
  CHECK(admission::to_errno(raw.error) == EDQUOT);
  CHECK(raw_gate->devices()[0].foreground_held_bytes == 0);

  auto capacity_gate = coordinator(quota(), {"d0", 1000, 890, 100});
  auto capacity = capacity_gate->admit(write(4, 1, 11));
  CHECK(!capacity);
  CHECK(capacity.error == admission::Errc::repair_reserve);
  CHECK(admission::to_errno(capacity.error) == ENOSPC);
  CHECK(capacity.capacity.available_bytes == 10);
  CHECK(capacity_gate->devices()[0].occupied_bytes == 890);

  auto exact = capacity_gate->admit(write(5, 1, 10));
  CHECK(exact);
  CHECK(capacity_gate->devices()[0].occupied_bytes == 900);
}

void definitive_failure_releases_while_unknown_retains() {
  auto gate = coordinator();
  auto request = write(6, 10, 30);
  CHECK(gate->admit(request));
  CHECK(gate->begin_staging(request.operation));
  CHECK(gate->resolve(request.operation, admission::Outcome::unknown));
  CHECK(gate->devices()[0].foreground_held_bytes == 30);

  auto released = gate->resolve(request.operation,
                                admission::Outcome::definitive_failure);
  CHECK(released);
  CHECK(released.lifecycle == admission::Lifecycle::released);
  CHECK(!released.charge_retained);
  CHECK(gate->quota(directory())->held == admission::Amounts{});
  CHECK(gate->devices()[0].foreground_held_bytes == 0);
  auto retry = gate->admit(request);
  CHECK(retry && retry.replayed);
  CHECK(retry.lifecycle == admission::Lifecycle::released);
  CHECK(gate->devices()[0].foreground_held_bytes == 0);

  auto changed = request;
  ++changed.charge.logical_bytes;
  CHECK(gate->admit(changed).error == admission::Errc::operation_conflict);
  CHECK(gate->resolve(request.operation, admission::Outcome::committed).error ==
        admission::Errc::operation_conflict);
}

void failed_headroom_retry_progresses_after_an_exact_drain() {
  auto gate = coordinator(quota(100, 890, 1000, 900),
                          {"d0", 1000, 890, 100});
  auto waiting = write(7, 1, 11);
  CHECK(gate->admit(waiting).error == admission::Errc::raw_quota);

  admission::ReclaimRequest reclaim{operation(8), directory(), 3,
                                    {0, 10}, {{"d0", 10}}};
  CHECK(gate->reclaim(reclaim));
  auto reclaimed_retry = gate->reclaim(reclaim);
  CHECK(reclaimed_retry && reclaimed_retry.replayed);
  CHECK(gate->quota(directory())->account.committed.raw_bytes == 880);
  CHECK(gate->devices()[0].config.committed_bytes == 880);

  auto retried = gate->admit(waiting);
  CHECK(retried);
  CHECK(gate->quota(directory())->held.raw_bytes == 11);
  CHECK(gate->devices()[0].foreground_held_bytes == 11);
}

void urgent_repair_can_use_but_foreground_cannot_use_the_reserve() {
  auto gate = coordinator(quota(), {"d0", 1000, 800, 200});
  auto foreground = gate->admit(write(9, 1, 1));
  CHECK(!foreground);
  CHECK(foreground.error == admission::Errc::repair_reserve);

  const std::vector repair{reserve::DeviceCharge{"d0", 150}};
  CHECK(gate->hold_urgent_repair(repair));
  CHECK(gate->commit_urgent_repair(repair));
  CHECK(gate->devices()[0].config.committed_bytes == 950);
  auto frozen = gate->admit(write(10, 1, 1));
  CHECK(!frozen);
  CHECK(frozen.error == admission::Errc::cluster_reserve_frozen);
}

void namespace_snapshot_adapter_and_malformed_requests_fail_closed() {
  namespace_quota::QuotaStatus status{
      directory(), {{300}, {600}}, {120, 240}};
  const auto converted = admission::from_namespace_quota(status, 9);
  CHECK(converted.directory == status.directory);
  CHECK(converted.generation == 9);
  CHECK((converted.committed == admission::Amounts{120, 240}));
  CHECK(converted.limits.logical_bytes == 300);
  CHECK(converted.limits.raw_bytes == 600);

  capacity::CapacitySnapshot capacity_snapshot;
  capacity_snapshot.topology.generation = 4;
  capacity_snapshot.topology.devices = {
      {"node-a", "a", 1000, 300, 100, 90, true},
      {"node-b", "b", 1000, 400, 100, 90, false}};
  capacity_snapshot.quota = {5, 120, 240, 300, 600};
  auto imported = admission::Coordinator::open(directory(), capacity_snapshot);
  CHECK(imported);
  CHECK(imported.coordinator->devices().size() == 1);
  CHECK(imported.coordinator->devices()[0].config.device_id == "a");
  CHECK(imported.coordinator->quota(directory())->account.committed ==
        converted.committed);
  capacity_snapshot.topology.devices[0].critical_watermark_percent = 91;
  CHECK(!admission::Coordinator::open(directory(), capacity_snapshot));

  auto gate = coordinator();
  auto zero = write(11, 1, 1);
  zero.operation = {};
  CHECK(gate->admit(zero).error == admission::Errc::invalid_request);
  auto mismatch = write(12, 1, 2);
  mismatch.physical_charges[0].bytes = 1;
  CHECK(gate->admit(mismatch).error == admission::Errc::invalid_request);
  auto stale = write(13, 1, 1);
  stale.expected_quota_generation = 2;
  CHECK(gate->admit(stale).error == admission::Errc::stale_quota);
  CHECK(admission::to_string(admission::Errc::cluster_reserve_frozen) ==
        "cluster-reserve-frozen");
}

}  // namespace

int main() {
  admitted_write_charges_once_across_every_retry_boundary();
  exact_quota_and_capacity_fail_before_the_stage_boundary();
  definitive_failure_releases_while_unknown_retains();
  failed_headroom_retry_progresses_after_an_exact_drain();
  urgent_repair_can_use_but_foreground_cannot_use_the_reserve();
  namespace_snapshot_adapter_and_malformed_requests_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " admission contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "pre-staging quota admission contract passed\n";
  return 0;
}
