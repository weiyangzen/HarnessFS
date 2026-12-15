#include <harnessfs/placement/planner.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace harnessfs::placement;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

CompileRequest one_device_request(std::size_t count, Policy policy,
                                  std::uint64_t base = 1000) {
  CompileRequest request;
  request.policy = policy;
  for (std::size_t index = 0; index != count; ++index) {
    const auto suffix = std::to_string(index);
    request.nodes.push_back({"node-" + suffix,
                             {{"device-" + suffix,
                               base + (index * 7919U) % (base * 3U + 1U)}}});
  }
  return request;
}

void check_row_invariants(const PlacementTable& table) {
  std::map<std::string, std::uint64_t> observed_devices;
  std::map<std::string, std::uint64_t> observed_nodes;
  for (std::size_t row_index = 0; row_index != table.rows.size(); ++row_index) {
    const auto& row = table.rows[row_index];
    CHECK(row.pg_index == row_index);
    CHECK(row.shard_capacity_bytes > 0);
    CHECK(row.shards.size() == table.geometry.width);
    std::set<std::string> nodes;
    std::set<unsigned> shards;
    for (const auto& shard : row.shards) {
      CHECK(nodes.insert(shard.node_id).second);
      CHECK(shards.insert(shard.shard_index).second);
      CHECK(shard.shard_index < table.geometry.width);
      observed_devices[shard.device_id] += row.shard_capacity_bytes;
      observed_nodes[shard.node_id] += row.shard_capacity_bytes;
    }
  }
  for (const auto& device : table.devices) {
    CHECK(observed_devices[device.device_id] == device.assigned_bytes);
    CHECK(device.assigned_bytes <= device.capacity_bytes);
  }
  for (const auto& node : table.nodes) {
    CHECK(observed_nodes[node.node_id] == node.assigned_bytes);
    CHECK(node.assigned_bytes <= node.capacity_bytes);
  }
}

void test_policy_geometry_and_authority() {
  for (std::size_t nodes = 2; nodes <= 128; ++nodes) {
    for (const auto policy : {Policy::raid5, Policy::raid6}) {
      const auto result = compile(one_device_request(nodes, policy));
      if (nodes == 2 && policy == Policy::raid6) {
        CHECK(!result);
        CHECK(result.error == PlanErrc::policy_unavailable);
        continue;
      }
      CHECK(result);
      if (!result) {
        continue;
      }
      const auto& table = result.table;
      const auto parity = policy == Policy::raid5 ? 1U : 2U;
      const auto expected_k = std::min<std::size_t>(4, nodes - parity);
      CHECK(table.geometry.k == expected_k);
      CHECK(table.geometry.m == parity);
      CHECK(table.geometry.width == expected_k + parity);
      CHECK(table.geometry.width <= 6);
      CHECK(validate(table));
      check_row_invariants(table);
      CHECK(table.maximum_node_target_error_bytes <= 1);
      CHECK(table.maximum_device_proportional_error_bytes <= 1);
      CHECK(table.maximum_load_skew_bytes <= 1);
      if (nodes <= 4) {
        CHECK(!table.authority.calculation_only);
        CHECK(table.authority.community_membership_registry);
        CHECK(table.authority.community_runtime_certified);
        CHECK(table.authority.community_release_certified);
        CHECK(community_registry_accepts(table));
      } else {
        CHECK(table.authority.calculation_only);
        CHECK(!table.authority.community_membership_registry);
        CHECK(!table.authority.community_runtime_certified);
        CHECK(!table.authority.community_release_certified);
        CHECK(!community_registry_accepts(table));
      }
      CHECK(!table.authority.service_certified);
      CHECK(!table.authority.ha_certified);
      CHECK(!table.authority.repair_certified);
    }
  }
}

void test_exhaustive_community_capacity_grid() {
  const std::vector<std::uint64_t> values{1, 2, 7, 1000};
  for (std::size_t nodes = 2; nodes <= 4; ++nodes) {
    std::size_t cases = 1;
    for (std::size_t index = 0; index != nodes; ++index) {
      cases *= values.size();
    }
    for (std::size_t encoded = 0; encoded != cases; ++encoded) {
      auto value = encoded;
      CompileRequest request;
      request.policy = Policy::raid5;
      for (std::size_t index = 0; index != nodes; ++index) {
        const auto capacity = values[value % values.size()];
        value /= values.size();
        const auto suffix = std::to_string(index);
        request.nodes.push_back(
            {"node-" + suffix, {{"device-" + suffix, capacity}}});
      }
      for (const auto policy : {Policy::raid5, Policy::raid6}) {
        if (nodes == 2 && policy == Policy::raid6) {
          continue;
        }
        request.policy = policy;
        const auto result = compile(request);
        CHECK(result);
        if (result) {
          CHECK(result.table.geometry.width == nodes);
          CHECK(validate(result.table));
          CHECK(community_registry_accepts(result.table));
        }
      }
    }
  }
}

void test_heterogeneous_devices_are_capacity_bounded() {
  CompileRequest request;
  request.policy = Policy::raid5;
  request.nodes = {
      {"charlie", {{"c2", 101}, {"c1", 3}, {"c0", 10'000}}},
      {"alpha", {{"a0", 2}, {"a1", 11}}},
      {"hotel", {{"h0", 8000}}},
      {"bravo", {{"b0", 7}, {"b1", 13}, {"b2", 29}}},
      {"echo", {{"e0", 4096}, {"e1", 1}}},
      {"foxtrot", {{"f0", 301}, {"f1", 701}}},
      {"delta", {{"d0", 19}}},
  };
  const auto result = compile(request);
  CHECK(result);
  if (!result) {
    return;
  }
  CHECK(result.table.geometry == (Geometry{4, 1, 5}));
  CHECK(validate(result.table));
  check_row_invariants(result.table);
  CHECK(result.table.maximum_device_proportional_error_bytes <= 1);
  CHECK(result.table.authority.calculation_only);

  std::map<std::string, std::uint64_t> node_device_load;
  for (const auto& device : result.table.devices) {
    node_device_load[device.node_id] += device.assigned_bytes;
  }
  for (const auto& node : result.table.nodes) {
    CHECK(node_device_load[node.node_id] == node.assigned_bytes);
  }
}

void test_canonical_determinism() {
  auto first_request = one_device_request(9, Policy::raid6, 100);
  first_request.nodes[1].devices.push_back({"extra-b", 17});
  first_request.nodes[3].devices.push_back({"extra-a", 33});
  auto second_request = first_request;
  std::reverse(second_request.nodes.begin(), second_request.nodes.end());
  for (auto& node : second_request.nodes) {
    std::reverse(node.devices.begin(), node.devices.end());
  }
  const auto first = compile(first_request);
  const auto second = compile(second_request);
  CHECK(first);
  CHECK(second);
  if (first && second) {
    CHECK(first.table == second.table);
    CHECK(to_json(first.table) == to_json(second.table));
    CHECK(to_json(first.table) == to_json(first.table));
  }
}

void test_water_filling_and_integer_skew() {
  CompileRequest balanced;
  balanced.policy = Policy::raid5;
  for (std::size_t index = 0; index != 7; ++index) {
    const auto suffix = std::to_string(index);
    balanced.nodes.push_back({"n" + suffix, {{"d" + suffix, 100}}});
  }
  const auto balanced_result = compile(balanced);
  CHECK(balanced_result);
  if (balanced_result) {
    CHECK(balanced_result.table.shard_waterline_bytes == 140);
    CHECK(balanced_result.table.physical_capacity_bytes == 700);
    CHECK(balanced_result.table.logical_capacity_bytes == 560);
    CHECK(balanced_result.table.stranded_capacity_bytes == 0);
    CHECK(balanced_result.table.maximum_load_skew_bytes == 0);
  }

  for (auto& node : balanced.nodes) {
    node.devices.front().capacity_bytes = 1;
  }
  const auto quantized = compile(balanced);
  CHECK(quantized);
  if (quantized) {
    CHECK(quantized.table.shard_waterline_bytes == 1);
    CHECK(quantized.table.physical_capacity_bytes == 5);
    CHECK(quantized.table.stranded_capacity_bytes == 2);
    CHECK(quantized.table.maximum_load_skew_bytes == 1);
    CHECK(validate(quantized.table));
  }

  CompileRequest stranded;
  stranded.policy = Policy::raid6;
  stranded.nodes = {{"a", {{"da", 10}}}, {"b", {{"db", 20}}},
                    {"c", {{"dc", 30}}}, {"d", {{"dd", 100}}}};
  const auto stranded_result = compile(stranded);
  CHECK(stranded_result);
  if (stranded_result) {
    CHECK(stranded_result.table.shard_waterline_bytes == 10);
    CHECK(stranded_result.table.physical_capacity_bytes == 40);
    CHECK(stranded_result.table.logical_capacity_bytes == 20);
    CHECK(stranded_result.table.stranded_capacity_bytes == 120);
  }
}

void test_large_exact_device_apportionment() {
  const auto half = std::numeric_limits<std::uint64_t>::max() / 4;
  CompileRequest request;
  request.policy = Policy::raid5;
  request.nodes = {
      {"big", {{"big-a", half}, {"big-b", half}}},
      {"small-a", {{"small-device-a", 1'000'001}}},
      {"small-b", {{"small-device-b", 1'000'002}}},
  };
  const auto result = compile(request);
  CHECK(result);
  if (!result) {
    return;
  }
  CHECK(result.table.shard_waterline_bytes == 1'000'001);
  CHECK(validate(result.table));
  std::map<std::string, std::uint64_t> loads;
  for (const auto& device : result.table.devices) {
    loads[device.device_id] = device.assigned_bytes;
  }
  CHECK(loads["big-a"] == 500'001);
  CHECK(loads["big-b"] == 500'000);
  CHECK(result.table.maximum_device_proportional_error_bytes == 1);
}

void test_large_n_is_plan_only() {
  for (const auto nodes : {std::size_t{5}, std::size_t{6}, std::size_t{7},
                           std::size_t{8}, std::size_t{9}, std::size_t{64},
                           std::size_t{1000}}) {
    for (const auto policy : {Policy::raid5, Policy::raid6}) {
      auto request = one_device_request(nodes, policy, 64);
      const auto result = compile(request);
      CHECK(result);
      if (!result) {
        continue;
      }
      CHECK(validate(result.table));
      CHECK(result.table.authority.calculation_only);
      CHECK(!community_registry_accepts(result.table));
      const auto output = to_json(result.table);
      CHECK(output.find("\"calculation_only\": true") != std::string::npos);
      CHECK(output.find("\"community_membership_registry\": false") !=
            std::string::npos);
      CHECK(output.find("\"service_certified\": false") !=
            std::string::npos);
      CHECK(output.find("\"ha_certified\": false") != std::string::npos);
      CHECK(output.find("\"repair_certified\": false") !=
            std::string::npos);
    }
  }
}

void test_fail_closed_validation() {
  const auto community = compile(one_device_request(4, Policy::raid6));
  const auto planning = compile(one_device_request(5, Policy::raid5));
  CHECK(community);
  CHECK(planning);
  if (!community || !planning) {
    return;
  }

  auto changed = community.table;
  changed.rows.front().shards[1].node_id =
      changed.rows.front().shards[0].node_id;
  CHECK(!validate(changed));
  CHECK(!community_registry_accepts(changed));

  changed = community.table;
  ++changed.devices.front().assigned_bytes;
  CHECK(!validate(changed));

  changed = community.table;
  --changed.shard_waterline_bytes;
  CHECK(!validate(changed));

  changed = community.table;
  if (changed.rows.size() >= 2) {
    std::swap(changed.rows[0], changed.rows[1]);
    changed.rows[0].pg_index = 0;
    changed.rows[1].pg_index = 1;
    CHECK(validate(changed));
    CHECK(!community_registry_accepts(changed));
  }

  changed = planning.table;
  changed.authority.calculation_only = false;
  changed.authority.community_membership_registry = true;
  changed.authority.community_runtime_certified = true;
  changed.authority.community_release_certified = true;
  CHECK(!validate(changed));
  CHECK(!community_registry_accepts(changed));
}

void expect_error(CompileRequest request, PlanErrc expected) {
  const auto result = compile(request);
  CHECK(!result);
  CHECK(result.error == expected);
}

void test_invalid_requests() {
  expect_error({}, PlanErrc::too_few_nodes);
  expect_error(one_device_request(2, Policy::raid6),
               PlanErrc::policy_unavailable);

  auto request = one_device_request(2, Policy::raid5);
  request.nodes[0].id.clear();
  expect_error(request, PlanErrc::empty_node_id);

  request = one_device_request(2, Policy::raid5);
  request.nodes[1].id = request.nodes[0].id;
  expect_error(request, PlanErrc::duplicate_node_id);

  request = one_device_request(2, Policy::raid5);
  request.nodes[0].devices.clear();
  expect_error(request, PlanErrc::node_without_devices);

  request = one_device_request(2, Policy::raid5);
  request.nodes[0].devices[0].id.clear();
  expect_error(request, PlanErrc::empty_device_id);

  request = one_device_request(2, Policy::raid5);
  request.nodes[1].devices[0].id = request.nodes[0].devices[0].id;
  expect_error(request, PlanErrc::duplicate_device_id);

  request = one_device_request(2, Policy::raid5);
  request.nodes[0].devices[0].capacity_bytes = 0;
  expect_error(request, PlanErrc::zero_device_capacity);

  request = one_device_request(3, Policy::raid5);
  request.nodes[0].devices = {
      {"large", std::numeric_limits<std::uint64_t>::max()}, {"one", 1}};
  expect_error(request, PlanErrc::capacity_overflow);

  request = {};
  request.policy = Policy::raid5;
  for (std::size_t index = 0; index != 7; ++index) {
    const auto suffix = std::to_string(index);
    request.nodes.push_back(
        {"huge-node-" + suffix,
         {{"huge-device-" + suffix,
           std::numeric_limits<std::uint64_t>::max()}}});
  }
  expect_error(request, PlanErrc::capacity_overflow);
}

void test_json_escaping() {
  CompileRequest request;
  request.policy = Policy::raid5;
  request.nodes = {{"a\n\"", {{"d\\0", 8}}},
                   {"b", {{"d\t1", 8}}}};
  const auto result = compile(request);
  CHECK(result);
  if (result) {
    const auto output = to_json(result.table);
    CHECK(output.find("a\\n\\\"") != std::string::npos);
    CHECK(output.find("d\\\\0") != std::string::npos);
    CHECK(output.find("d\\t1") != std::string::npos);
  }
}

void test_omitted_policy_defaults_to_community_raid5() {
  CompileRequest default_req;
  CHECK(default_req.policy == Policy::raid5);
  default_req.nodes = {
      {"node-a", {{"dev-a", 100}}},
      {"node-b", {{"dev-b", 100}}},
      {"node-c", {{"dev-c", 100}}},
      {"node-d", {{"dev-d", 100}}},
  };
  const auto res4 = compile(default_req);
  CHECK(res4);
  if (res4) {
    CHECK(res4.table.policy == Policy::raid5);
    CHECK(res4.table.geometry == (Geometry{3, 1, 4}));
    CHECK(community_registry_accepts(res4.table));
  }
  default_req.nodes.pop_back();
  const auto res3 = compile(default_req);
  CHECK(res3);
  if (res3) {
    CHECK(res3.table.geometry == (Geometry{2, 1, 3}));
    CHECK(community_registry_accepts(res3.table));
  }
  default_req.nodes.pop_back();
  const auto res2 = compile(default_req);
  CHECK(res2);
  if (res2) {
    CHECK(res2.table.geometry == (Geometry{1, 1, 2}));
    CHECK(community_registry_accepts(res2.table));
  }
}

}  // namespace

int main() {
  test_omitted_policy_defaults_to_community_raid5();
  test_policy_geometry_and_authority();
  test_exhaustive_community_capacity_grid();
  test_heterogeneous_devices_are_capacity_bounded();
  test_canonical_determinism();
  test_water_filling_and_integer_skew();
  test_large_exact_device_apportionment();
  test_large_n_is_plan_only();
  test_fail_closed_validation();
  test_invalid_requests();
  test_json_escaping();
  if (failures != 0) {
    std::cerr << failures << " placement contract checks failed\n";
    return 1;
  }
  return 0;
}
