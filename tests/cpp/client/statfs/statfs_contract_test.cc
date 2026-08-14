#include <harnessfs/client/statfs/statfs.hpp>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace capacity = harnessfs::client::statfs;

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

capacity::DeviceState device(std::string node, std::string id,
                             std::uint64_t total, std::uint64_t used,
                             std::uint64_t repair,
                             std::uint8_t watermark = 90,
                             bool eligible = true) {
  return {std::move(node), std::move(id), total, used, repair, watermark,
          eligible};
}

capacity::CapacitySnapshot heterogeneous() {
  capacity::CapacitySnapshot snapshot;
  snapshot.event_sequence = 7;
  snapshot.topology.generation = 11;
  snapshot.topology.hot = {1, 2};
  snapshot.topology.cold = {2, 2};
  snapshot.topology.devices = {
      device("a", "a0", 1000, 100, 100),
      device("a", "a1", 500, 50, 50),
      device("b", "b0", 1000, 100, 100),
      device("c", "c0", 2000, 200, 200),
      device("d", "d0", 500, 50, 50),
  };
  snapshot.quota = {13, 100, 200, 700, 1400};
  return snapshot;
}

void positive_heterogeneous_report_is_internally_consistent() {
  const auto snapshot = heterogeneous();
  const auto result = capacity::compute(snapshot, {1, 255, 1000, 750});
  CHECK(result);
  if (!result) return;
  const auto& report = result.report;
  CHECK(report.event_sequence == 7);
  CHECK(report.topology_generation == 11);
  CHECK(report.quota_generation == 13);
  CHECK(report.raw.discovered_total_bytes == 5000);
  CHECK(report.raw.discovered_used_bytes == 500);
  CHECK(report.raw.discovered_free_bytes == 4500);
  CHECK(report.raw.discovered_total_bytes ==
        report.raw.discovered_used_bytes + report.raw.discovered_free_bytes);
  CHECK(report.raw.eligible_total_bytes == 5000);
  CHECK(report.raw.eligible_free_bytes == 4500);
  CHECK(report.raw.watermark_headroom_bytes == 4000);
  CHECK(report.raw.repair_headroom_bytes == 4000);
  CHECK(report.raw.ordinary_headroom_bytes == 4000);
  CHECK(report.raw.writable_headroom_bytes == 1200);

  CHECK(report.hot.placement_raw_total_bytes == 4500);
  CHECK(report.hot.logical_capacity_bytes == 1500);
  CHECK(report.hot.placement_raw_free_bytes == 4050);
  CHECK(report.hot.repair_raw_free_bytes == 3600);
  CHECK(report.hot.ordinary_raw_free_bytes == 3600);
  CHECK(report.hot.physical_logical_free_bytes == 1200);
  CHECK(report.hot.quota_raw_remaining_bytes == 1200);
  CHECK(report.hot.quota_logical_remaining_bytes == 600);
  CHECK(report.hot.available_raw_bytes == 1200);
  CHECK(report.hot.available_logical_bytes == 400);
  CHECK(report.hot.effective_logical_total_bytes == 500);
  CHECK(capacity::has_limit(report.hot.constraints,
                            capacity::Limit::raw_quota));
  CHECK(capacity::has_limit(report.hot.limiting_cause,
                            capacity::Limit::raw_quota));

  CHECK(report.cold.placement_raw_total_bytes == 2000);
  CHECK(report.cold.logical_capacity_bytes == 1000);
  CHECK(report.cold.placement_raw_free_bytes == 1800);
  CHECK(report.cold.repair_raw_free_bytes == 1600);
  CHECK(report.cold.ordinary_raw_free_bytes == 1600);
  CHECK(report.cold.physical_logical_free_bytes == 800);
  CHECK(report.cold.available_raw_bytes == 1200);
  CHECK(report.cold.available_logical_bytes == 600);
  CHECK(report.cold.stranded_free_bytes == 2700);
  CHECK(capacity::has_limit(report.cold.limiting_cause,
                            capacity::Limit::raw_quota));
  CHECK(capacity::has_limit(report.cold.limiting_cause,
                            capacity::Limit::logical_quota));

  CHECK(report.conservative_logical_free_bytes == 400);
  CHECK(report.conservative_logical_total_bytes == 500);
  CHECK(report.mount.block_size == 1);
  CHECK(report.mount.blocks == 900);
  CHECK(report.mount.free_blocks == 800);
  CHECK(report.mount.available_blocks == 400);
  CHECK(report.mount.available_blocks <= report.mount.free_blocks);
  CHECK(report.mount.free_blocks <= report.mount.blocks);
  CHECK(report.mount.files == 1000 && report.mount.free_files == 750);
  CHECK(capacity::validate_report(snapshot, {1, 255, 1000, 750}, report));

  auto tampered = report;
  ++tampered.mount.available_blocks;
  CHECK(!capacity::validate_report(snapshot, {1, 255, 1000, 750}, tampered));
}

capacity::CapacitySnapshot near_full() {
  capacity::CapacitySnapshot snapshot;
  snapshot.event_sequence = 1;
  snapshot.topology.generation = 1;
  snapshot.topology.hot = {1, 1};
  snapshot.topology.cold = {1, 2};
  snapshot.topology.devices = {
      device("a", "a", 1000, 899, 50),
      device("b", "b", 1000, 899, 50),
      device("c", "c", 1000, 899, 50),
  };
  snapshot.quota.generation = 1;
  return snapshot;
}

void event_updates_move_headroom_in_the_right_direction_and_converge() {
  auto opened = capacity::CapacityTracker::open(near_full(), {1});
  CHECK(opened);
  if (!opened) return;
  auto tracker = opened.tracker;
  const auto initial = tracker->report();
  CHECK(initial.conservative_logical_free_bytes == 1);
  CHECK(initial.exhaustion == capacity::Exhaustion::none);

  const std::vector<capacity::DeviceCharge> stripe{{"a", 1}, {"b", 1},
                                                    {"c", 1}};
  CHECK(tracker->record_allocation(2, capacity::LayoutKind::cold, 1, stripe) ==
        0);
  const auto allocated = tracker->report();
  CHECK(allocated.raw.discovered_used_bytes ==
        initial.raw.discovered_used_bytes + 3);
  CHECK(allocated.conservative_logical_free_bytes == 0);
  CHECK(allocated.mount.available_blocks == 0);
  CHECK(allocated.exhaustion == capacity::Exhaustion::physical);
  CHECK(tracker->record_allocation(2, capacity::LayoutKind::cold, 1, stripe) ==
        ESTALE);

  CHECK(tracker->record_release(3, 1, stripe) == 0);
  const auto released = tracker->report();
  CHECK(released.conservative_logical_free_bytes ==
        initial.conservative_logical_free_bytes);
  CHECK(released.raw.discovered_used_bytes ==
        initial.raw.discovered_used_bytes);

  auto tight = tracker->snapshot().quota;
  tight.generation = 2;
  tight.logical_limit_bytes = 0;
  CHECK(tracker->replace_quota(4, tight) == 0);
  const auto quota_full = tracker->report();
  CHECK(quota_full.exhaustion == capacity::Exhaustion::quota);
  CHECK(quota_full.mount.free_blocks == 1);
  CHECK(quota_full.mount.available_blocks == 0);
  CHECK(capacity::has_limit(quota_full.constraints,
                            capacity::Limit::logical_quota));
  CHECK(tracker->record_allocation(5, capacity::LayoutKind::cold, 1, stripe) ==
        EDQUOT);

  tight.generation = 3;
  tight.logical_limit_bytes = 1000;
  CHECK(tracker->replace_quota(5, tight) == 0);
  CHECK(tracker->report().conservative_logical_free_bytes == 1);

  auto expanded = tracker->snapshot().topology;
  expanded.generation = 2;
  for (auto& value : expanded.devices) value.used_bytes = 800;
  CHECK(tracker->replace_topology(6, expanded) == 0);
  CHECK(tracker->report().conservative_logical_free_bytes == 100);

  auto unavailable = expanded;
  unavailable.generation = 3;
  unavailable.devices.back().eligible = false;
  CHECK(tracker->replace_topology(7, unavailable) == 0);
  CHECK(tracker->report().conservative_logical_free_bytes == 0);
  CHECK(capacity::has_limit(tracker->report().cold.constraints,
                            capacity::Limit::unavailable_topology));

  auto authoritative = tracker->snapshot();
  authoritative.event_sequence = 8;
  authoritative.topology.generation = 4;
  for (auto& value : authoritative.topology.devices) {
    value.eligible = true;
    value.used_bytes = 850;
  }
  const auto independently_recomputed = capacity::compute(authoritative, {1});
  CHECK(independently_recomputed);
  CHECK(tracker->reconcile(authoritative) == 0);
  CHECK(tracker->report() == independently_recomputed.report);
  CHECK(tracker->report().conservative_logical_free_bytes == 50);
  CHECK(tracker->reconcile(near_full()) == ESTALE);
}

void watermark_repair_and_quota_constraints_remain_distinct() {
  auto snapshot = near_full();
  snapshot.event_sequence = 10;
  for (auto& value : snapshot.topology.devices) {
    value.used_bytes = 700;
    value.repair_reserved_bytes = 250;
  }
  auto repair_limited = capacity::compute(snapshot, {1});
  CHECK(repair_limited);
  CHECK(repair_limited.report.raw.eligible_free_bytes == 900);
  CHECK(repair_limited.report.raw.watermark_headroom_bytes == 600);
  CHECK(repair_limited.report.raw.repair_headroom_bytes == 150);
  CHECK(repair_limited.report.raw.ordinary_headroom_bytes == 150);
  CHECK(repair_limited.report.conservative_logical_free_bytes == 50);
  CHECK(capacity::has_limit(repair_limited.report.constraints,
                            capacity::Limit::repair_reserve));

  for (auto& value : snapshot.topology.devices) {
    value.repair_reserved_bytes = 50;
  }
  auto watermark_limited = capacity::compute(snapshot, {1});
  CHECK(watermark_limited);
  CHECK(watermark_limited.report.raw.watermark_headroom_bytes == 600);
  CHECK(watermark_limited.report.raw.repair_headroom_bytes == 750);
  CHECK(watermark_limited.report.conservative_logical_free_bytes == 200);
  CHECK(capacity::has_limit(watermark_limited.report.constraints,
                            capacity::Limit::watermark));

  snapshot.quota.generation = 2;
  snapshot.quota.logical_used_bytes = 10;
  snapshot.quota.raw_used_bytes = 30;
  snapshot.quota.logical_limit_bytes = 10;
  snapshot.quota.raw_limit_bytes.reset();
  const auto logical_quota = capacity::compute(snapshot, {1});
  CHECK(logical_quota);
  CHECK(logical_quota.report.exhaustion == capacity::Exhaustion::quota);
  CHECK(logical_quota.report.mount.free_blocks == 200);
  CHECK(logical_quota.report.mount.available_blocks == 0);
  CHECK(!capacity::has_limit(logical_quota.report.constraints,
                             capacity::Limit::raw_quota));

  snapshot.quota.logical_limit_bytes.reset();
  snapshot.quota.raw_limit_bytes = 30;
  const auto raw_quota = capacity::compute(snapshot, {1});
  CHECK(raw_quota);
  CHECK(raw_quota.report.exhaustion == capacity::Exhaustion::quota);
  CHECK(capacity::has_limit(raw_quota.report.constraints,
                            capacity::Limit::raw_quota));

  for (auto& value : snapshot.topology.devices) value.used_bytes = 900;
  snapshot.quota.logical_limit_bytes = 10;
  const auto both = capacity::compute(snapshot, {1});
  CHECK(both);
  CHECK(both.report.exhaustion == capacity::Exhaustion::physical_and_quota);
}

std::uint64_t brute_force_raw(const std::vector<std::uint64_t>& capacities,
                              std::uint8_t width) {
  if (capacities.size() < width) return 0;
  std::uint64_t sum = 0;
  for (const auto value : capacities) sum += value;
  std::uint64_t best = 0;
  for (std::uint64_t line = 0; line <= sum / width; ++line) {
    std::uint64_t supplied = 0;
    for (const auto value : capacities) supplied += std::min(value, line);
    if (supplied >= line * width) best = line;
  }
  return best * width;
}

void small_heterogeneous_grid_matches_independent_water_filling() {
  const std::vector<std::uint64_t> sizes{1, 2, 5, 9};
  for (std::size_t node_count = 2; node_count <= 4; ++node_count) {
    std::size_t cases = 1;
    for (std::size_t index = 0; index < node_count; ++index) {
      cases *= sizes.size();
    }
    for (std::size_t encoded = 0; encoded < cases; ++encoded) {
      auto value = encoded;
      capacity::CapacitySnapshot snapshot;
      snapshot.topology.hot = {1, 1};
      snapshot.topology.cold =
          {static_cast<std::uint8_t>(node_count - 1), 1};
      std::vector<std::uint64_t> selected;
      for (std::size_t index = 0; index < node_count; ++index) {
        const auto bytes = sizes[value % sizes.size()];
        value /= sizes.size();
        selected.push_back(bytes);
        snapshot.topology.devices.push_back(device(
            "n" + std::to_string(index), "d" + std::to_string(index),
            bytes, 0, 0, 100));
      }
      auto calculated = capacity::compute(snapshot, {1});
      CHECK(calculated);
      if (!calculated) continue;
      CHECK(calculated.report.hot.placement_raw_total_bytes ==
            brute_force_raw(selected, 2));
      CHECK(calculated.report.cold.placement_raw_total_bytes ==
            brute_force_raw(selected,
                            static_cast<std::uint8_t>(node_count)));
      CHECK(capacity::validate_report(snapshot, {1}, calculated.report));

      std::reverse(snapshot.topology.devices.begin(),
                   snapshot.topology.devices.end());
      CHECK(capacity::compute(snapshot, {1}).report == calculated.report);
    }
  }
}

void malformed_and_overflowing_inputs_fail_closed() {
  auto snapshot = near_full();
  snapshot.topology.devices[0].used_bytes = 1001;
  CHECK(capacity::compute(snapshot).error ==
        capacity::CapacityErrc::invalid_device);
  snapshot = near_full();
  snapshot.topology.devices[1].device_id = "a";
  CHECK(capacity::compute(snapshot).error ==
        capacity::CapacityErrc::duplicate_device);
  snapshot = near_full();
  snapshot.topology.cold = {0, 2};
  CHECK(capacity::compute(snapshot).error ==
        capacity::CapacityErrc::invalid_geometry);
  snapshot = near_full();
  CHECK(capacity::compute(snapshot, {3}).error ==
        capacity::CapacityErrc::invalid_mount_options);

  snapshot = near_full();
  snapshot.topology.devices = {
      device("a", "a", std::numeric_limits<std::uint64_t>::max(), 0, 0,
             100),
      device("b", "b", 1, 0, 0, 100),
  };
  snapshot.topology.hot = {1, 1};
  snapshot.topology.cold = {1, 1};
  CHECK(capacity::compute(snapshot, {1}).error ==
        capacity::CapacityErrc::capacity_overflow);

  snapshot = near_full();
  for (auto& value : snapshot.topology.devices) value.eligible = false;
  const auto unavailable = capacity::compute(snapshot, {1});
  CHECK(unavailable);
  CHECK(unavailable.report.conservative_logical_free_bytes == 0);
  CHECK(unavailable.report.exhaustion == capacity::Exhaustion::physical);
  CHECK(capacity::has_limit(unavailable.report.constraints,
                            capacity::Limit::unavailable_topology));
  CHECK(std::string_view(capacity::to_string(capacity::CapacityErrc::none)) ==
        "none");
  CHECK(std::string_view(capacity::to_string(
            capacity::Exhaustion::physical_and_quota)) ==
        "physical-and-quota");
}

}  // namespace

int main() {
  positive_heterogeneous_report_is_internally_consistent();
  event_updates_move_headroom_in_the_right_direction_and_converge();
  watermark_repair_and_quota_constraints_remain_distinct();
  small_heterogeneous_grid_matches_independent_water_filling();
  malformed_and_overflowing_inputs_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " statfs contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "client statfs capacity contract passed\n";
  return 0;
}
