#include <harnessfs/topology/device/device.hpp>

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

namespace td = harnessfs::topology::device;
namespace pp = harnessfs::placement;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

const td::HostAccount* host(const td::Report& report, std::string_view id) {
  const auto found = std::find_if(
      report.hosts.begin(), report.hosts.end(),
      [&](const auto& value) { return value.host_id == id; });
  return found == report.hosts.end() ? nullptr : &*found;
}

const td::DeviceAccount* device(const td::Report& report,
                                std::string_view id) {
  const auto found = std::find_if(
      report.devices.begin(), report.devices.end(),
      [&](const auto& value) { return value.device_id == id; });
  return found == report.devices.end() ? nullptr : &*found;
}

void check_account(const td::CapacityAccount& account) {
  CHECK(account.consumed_bytes <= account.usable_bytes);
  CHECK(account.stranded_bytes ==
        account.usable_bytes - account.consumed_bytes);
}

std::uint64_t independent_waterline(const td::CompileRequest& request,
                                    std::uint8_t width) {
  std::vector<std::uint64_t> hosts;
  std::uint64_t total = 0;
  for (const auto& input_host : request.hosts) {
    std::uint64_t capacity = 0;
    for (const auto& input_device : input_host.devices) {
      if (input_device.eligible) {
        capacity += input_device.usable_bytes;
      }
    }
    hosts.push_back(capacity);
    total += capacity;
  }
  std::uint64_t answer = 0;
  for (std::uint64_t candidate = 1; candidate <= total / width;
       ++candidate) {
    std::uint64_t supplied = 0;
    for (const auto capacity : hosts) {
      supplied += std::min(capacity, candidate);
    }
    if (supplied < candidate * width) {
      break;
    }
    answer = candidate;
  }
  return answer;
}

void check_full_report(const td::Report& report) {
  CHECK(td::validate(report));
  CHECK(pp::validate(report.placement_certificate));
  CHECK(report.authority.pg_certificate_valid);
  check_account(report.capacity);

  std::uint64_t host_usable = 0;
  std::uint64_t host_consumed = 0;
  std::uint64_t host_stranded = 0;
  for (const auto& account : report.hosts) {
    check_account(account.capacity);
    host_usable += account.capacity.usable_bytes;
    host_consumed += account.capacity.consumed_bytes;
    host_stranded += account.capacity.stranded_bytes;
  }
  CHECK(host_usable == report.capacity.usable_bytes);
  CHECK(host_consumed == report.capacity.consumed_bytes);
  CHECK(host_stranded == report.capacity.stranded_bytes);

  std::uint64_t device_usable = 0;
  std::uint64_t device_consumed = 0;
  std::uint64_t device_stranded = 0;
  std::uint64_t ineligible = 0;
  for (const auto& account : report.devices) {
    check_account(account.capacity);
    device_usable += account.capacity.usable_bytes;
    device_consumed += account.capacity.consumed_bytes;
    device_stranded += account.capacity.stranded_bytes;
    if (!account.eligible) {
      CHECK(account.capacity.consumed_bytes == 0);
      ineligible += account.capacity.usable_bytes;
    }
  }
  CHECK(device_usable == report.capacity.usable_bytes);
  CHECK(device_consumed == report.capacity.consumed_bytes);
  CHECK(device_stranded == report.capacity.stranded_bytes);
  CHECK(ineligible == report.ineligible_stranded_bytes);
  CHECK(report.capacity.stranded_bytes ==
        report.planner_stranded_bytes + report.ineligible_stranded_bytes);

  std::map<std::string, bool> eligibility;
  std::map<std::string, std::string> device_host;
  std::map<std::string, std::uint64_t> observed_devices;
  std::map<std::string, std::uint64_t> observed_hosts;
  for (const auto& account : report.devices) {
    eligibility[account.device_id] = account.eligible;
    device_host[account.device_id] = account.host_id;
  }
  for (const auto& row : report.placement_certificate.rows) {
    std::set<std::string> hosts;
    CHECK(row.shards.size() == report.placement_certificate.geometry.width);
    for (const auto& shard : row.shards) {
      CHECK(hosts.insert(shard.node_id).second);
      CHECK(eligibility[shard.device_id]);
      CHECK(device_host[shard.device_id] == shard.node_id);
      observed_devices[shard.device_id] += row.shard_capacity_bytes;
      observed_hosts[shard.node_id] += row.shard_capacity_bytes;
    }
  }
  for (const auto& account : report.devices) {
    CHECK(observed_devices[account.device_id] ==
          account.capacity.consumed_bytes);
  }
  for (const auto& account : report.hosts) {
    CHECK(observed_hosts[account.host_id] ==
          account.capacity.consumed_bytes);
  }
}

void exact_eligibility_and_failure_domain_accounting() {
  td::CompileRequest request;
  request.policy = pp::Policy::raid5;
  request.hosts = {
      {"host-b", {{"b1", 60, true}, {"b0", 40, true}}},
      {"host-a",
       {{"a-offline", 11, false}, {"a1", 70, true}, {"a0", 30, true}}},
  };
  const auto result = td::compile(request);
  CHECK(result);
  if (!result) {
    return;
  }
  const auto& report = result.report;
  check_full_report(report);
  CHECK(report.request.hosts.front().id == "host-a");
  CHECK(report.placement_certificate.geometry == (pp::Geometry{1, 1, 2}));
  CHECK(report.placement_certificate.shard_waterline_bytes == 100);
  CHECK(report.capacity == (td::CapacityAccount{211, 200, 11}));
  CHECK(report.planner_stranded_bytes == 0);
  CHECK(report.ineligible_stranded_bytes == 11);
  CHECK(report.authority.community_topology_certified);
  CHECK(!report.authority.calculation_only);

  const auto* a = host(report, "host-a");
  const auto* b = host(report, "host-b");
  const auto* offline = device(report, "a-offline");
  CHECK(a != nullptr);
  CHECK(b != nullptr);
  CHECK(offline != nullptr);
  if (a != nullptr) {
    CHECK(a->capacity == (td::CapacityAccount{111, 100, 11}));
  }
  if (b != nullptr) {
    CHECK(b->capacity == (td::CapacityAccount{100, 100, 0}));
  }
  if (offline != nullptr) {
    CHECK(!offline->eligible);
    CHECK(offline->capacity == (td::CapacityAccount{11, 0, 11}));
  }
}

void heterogeneous_stranding_is_byte_exact() {
  td::CompileRequest request;
  request.policy = pp::Policy::raid6;
  request.hosts = {
      {"small", {{"small-0", 3, true}, {"small-1", 7, true}}},
      {"middle", {{"middle-0", 4, true}, {"middle-1", 16, true}}},
      {"large", {{"large-0", 25, true}, {"large-1", 75, true}}},
  };
  const auto result = td::compile(request);
  CHECK(result);
  if (!result) {
    return;
  }
  const auto& report = result.report;
  check_full_report(report);
  CHECK(report.placement_certificate.geometry == (pp::Geometry{1, 2, 3}));
  CHECK(report.placement_certificate.shard_waterline_bytes == 10);
  CHECK(report.capacity == (td::CapacityAccount{130, 30, 100}));
  CHECK(report.planner_stranded_bytes == 100);
  CHECK(report.ineligible_stranded_bytes == 0);
  CHECK(host(report, "small")->capacity ==
        (td::CapacityAccount{10, 10, 0}));
  CHECK(host(report, "middle")->capacity ==
        (td::CapacityAccount{20, 10, 10}));
  CHECK(host(report, "large")->capacity ==
        (td::CapacityAccount{100, 10, 90}));
  CHECK(device(report, "small-0")->capacity.consumed_bytes == 3);
  CHECK(device(report, "small-1")->capacity.consumed_bytes == 7);
  CHECK(device(report, "middle-0")->capacity.consumed_bytes == 2);
  CHECK(device(report, "middle-1")->capacity.consumed_bytes == 8);
  CHECK(device(report, "large-0")->capacity.consumed_bytes == 3);
  CHECK(device(report, "large-1")->capacity.consumed_bytes == 7);
}

td::CompileRequest generated_request(std::size_t count, pp::Policy policy,
                                     std::uint64_t seed) {
  td::CompileRequest request;
  request.policy = policy;
  for (std::size_t host_index = 0; host_index != count; ++host_index) {
    td::Host input_host;
    input_host.id = "h-" + std::to_string(host_index);
    const auto devices = 1 + ((seed + host_index * 7U) % 4U);
    for (std::size_t device_index = 0; device_index != devices;
         ++device_index) {
      const auto value =
          1 + ((seed * 17U + host_index * 31U + device_index * 13U) % 37U);
      const bool eligible =
          device_index == 0 || ((seed + host_index + device_index) % 3 != 0);
      input_host.devices.push_back(
          {"d-" + std::to_string(host_index) + "-" +
               std::to_string(device_index),
           value, eligible});
    }
    request.hosts.push_back(std::move(input_host));
  }
  return request;
}

void exhaustive_two_to_four_node_adversarial_grid() {
  for (std::size_t count = 2; count <= 4; ++count) {
    for (const auto policy : {pp::Policy::raid5, pp::Policy::raid6}) {
      if (count == 2 && policy == pp::Policy::raid6) {
        continue;
      }
      for (std::uint64_t seed = 0; seed != 160; ++seed) {
        const auto request = generated_request(count, policy, seed);
        const auto result = td::compile(request);
        CHECK(result);
        if (!result) {
          continue;
        }
        const auto& report = result.report;
        check_full_report(report);
        CHECK(report.request.hosts.size() == count);
        CHECK(report.placement_certificate.geometry.width == count);
        const auto expected = independent_waterline(
            request, report.placement_certificate.geometry.width);
        CHECK(report.placement_certificate.shard_waterline_bytes == expected);
        CHECK(report.placement_certificate.physical_capacity_bytes ==
              expected * count);
        CHECK(report.capacity.consumed_bytes == expected * count);
        CHECK(report.authority.community_topology_certified);
        CHECK(!report.authority.calculation_only);
      }
    }
  }
}

void arbitrary_n_remains_calculation_only() {
  auto request = generated_request(7, pp::Policy::raid5, 41);
  const auto result = td::compile(request);
  CHECK(result);
  if (!result) {
    return;
  }
  check_full_report(result.report);
  const auto expected = independent_waterline(
      request, result.report.placement_certificate.geometry.width);
  CHECK(result.report.placement_certificate.shard_waterline_bytes == expected);
  CHECK(result.report.authority.calculation_only);
  CHECK(!result.report.authority.community_topology_certified);
}

void canonical_determinism_and_json() {
  auto first = generated_request(4, pp::Policy::raid6, 77);
  first.hosts[0].id = "host-\n\"";
  first.hosts[0].devices[0].id = "device-\\\t";
  auto second = first;
  std::reverse(second.hosts.begin(), second.hosts.end());
  for (auto& input_host : second.hosts) {
    std::reverse(input_host.devices.begin(), input_host.devices.end());
  }
  const auto first_result = td::compile(first);
  const auto second_result = td::compile(second);
  CHECK(first_result);
  CHECK(second_result);
  if (!first_result || !second_result) {
    return;
  }
  CHECK(first_result.report == second_result.report);
  const auto first_json = td::to_json(first_result.report);
  CHECK(first_json == td::to_json(second_result.report));
  CHECK(first_json.find("host-\\n\\\"") != std::string::npos);
  CHECK(first_json.find("device-\\\\\\t") != std::string::npos);
  CHECK(first_json.find("\"usable_bytes\":") != std::string::npos);
  CHECK(first_json.find("\"consumed_bytes\":") != std::string::npos);
  CHECK(first_json.find("\"stranded_bytes\":") != std::string::npos);
  CHECK(first_json.find("\"placement_certificate\":") !=
        std::string::npos);
}

void expect_error(td::CompileRequest request, td::TopologyErrc expected,
                  pp::PlanErrc planner = pp::PlanErrc::none) {
  const auto result = td::compile(request);
  CHECK(!result);
  CHECK(result.error == expected);
  CHECK(result.planner_error == planner);
  CHECK(std::string_view(td::to_string(result.error)) != "unknown");
}

void invalid_topologies_fail_closed() {
  expect_error({}, td::TopologyErrc::too_few_hosts);
  auto request = generated_request(2, pp::Policy::raid5, 1);

  auto changed = request;
  changed.hosts[0].id.clear();
  expect_error(changed, td::TopologyErrc::empty_host_id);

  changed = request;
  changed.hosts[1].id = changed.hosts[0].id;
  expect_error(changed, td::TopologyErrc::duplicate_host_id);

  changed = request;
  changed.hosts[0].devices.clear();
  expect_error(changed, td::TopologyErrc::host_without_devices);

  changed = request;
  changed.hosts[0].devices.front().id.clear();
  expect_error(changed, td::TopologyErrc::empty_device_id);

  changed = request;
  changed.hosts[1].devices.front().id = changed.hosts[0].devices.front().id;
  expect_error(changed, td::TopologyErrc::duplicate_device_id);

  changed = request;
  changed.hosts[0].devices.front().usable_bytes = 0;
  expect_error(changed, td::TopologyErrc::zero_usable_capacity);

  changed = request;
  for (auto& value : changed.hosts[0].devices) {
    value.eligible = false;
  }
  expect_error(changed, td::TopologyErrc::host_without_eligible_device);

  changed = request;
  changed.hosts[0].devices = {
      {"maximum", std::numeric_limits<std::uint64_t>::max(), true},
      {"overflow", 1, false}};
  expect_error(changed, td::TopologyErrc::capacity_overflow);

  changed = request;
  changed.policy = static_cast<pp::Policy>(99);
  expect_error(changed, td::TopologyErrc::planner_rejected,
               pp::PlanErrc::policy_unavailable);

  changed = generated_request(2, pp::Policy::raid6, 5);
  expect_error(changed, td::TopologyErrc::planner_rejected,
               pp::PlanErrc::policy_unavailable);
}

void pg_certificates_and_reports_fail_closed() {
  const auto request = generated_request(4, pp::Policy::raid6, 89);
  const auto compiled = td::compile(request);
  CHECK(compiled);
  if (!compiled) {
    return;
  }

  const auto audited =
      td::audit(request, compiled.report.placement_certificate);
  CHECK(audited);
  if (audited) {
    CHECK(audited.report == compiled.report);
  }

  auto invalid = compiled.report.placement_certificate;
  invalid.rows.front().shards[1].node_id =
      invalid.rows.front().shards[0].node_id;
  auto audit = td::audit(request, invalid);
  CHECK(!audit);
  CHECK(audit.error == td::TopologyErrc::invalid_pg_certificate);

  auto noncanonical = compiled.report.placement_certificate;
  if (noncanonical.rows.size() >= 2) {
    std::swap(noncanonical.rows[0], noncanonical.rows[1]);
    noncanonical.rows[0].pg_index = 0;
    noncanonical.rows[1].pg_index = 1;
    CHECK(pp::validate(noncanonical));
    audit = td::audit(request, noncanonical);
    CHECK(!audit);
    CHECK(audit.error == td::TopologyErrc::pg_certificate_mismatch);
  }

  auto different = request;
  ++different.hosts.front().devices.front().usable_bytes;
  audit = td::audit(different, compiled.report.placement_certificate);
  CHECK(!audit);
  CHECK(audit.error == td::TopologyErrc::pg_certificate_mismatch);

  auto report = compiled.report;
  ++report.devices.front().capacity.stranded_bytes;
  CHECK(!td::validate(report));
  report = compiled.report;
  report.devices.front().eligible = false;
  CHECK(!td::validate(report));
  report = compiled.report;
  ++report.planner_stranded_bytes;
  CHECK(!td::validate(report));
  report = compiled.report;
  report.authority.pg_certificate_valid = false;
  CHECK(!td::validate(report));
  report = compiled.report;
  report.schema_version = 2;
  CHECK(!td::validate(report));
}

}  // namespace

int main() {
  exact_eligibility_and_failure_domain_accounting();
  heterogeneous_stranding_is_byte_exact();
  exhaustive_two_to_four_node_adversarial_grid();
  arbitrary_n_remains_calculation_only();
  canonical_determinism_and_json();
  invalid_topologies_fail_closed();
  pg_certificates_and_reports_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " topology/device contract checks failed\n";
    return 1;
  }
  return 0;
}
