#include <harnessfs/topology/device/device.hpp>

#include <harnessfs/format/v2.hpp>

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
namespace pp = harnessfs::platform::ports;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

class FakePlacementResolver final : public pp::PlacementResolverPort {
 public:
  bool fail_validate{false};
  bool fail_domain{false};
  bool force_missing_pg{false};
  bool corrupt_pg_target{false};

  pp::Result<pp::PlacementDecision> lookup_pg(
      const pp::PlacementTableView& table, std::uint32_t pg_index,
      std::uint64_t map_generation,
      const pp::Digest256& map_identity) const override {
    if (force_missing_pg) {
      return pp::Result<pp::PlacementDecision>::success(pp::PlacementDecision{});
    }
    if (map_generation != table.map_generation ||
        map_identity != table.map_identity || pg_index >= table.rows.size()) {
      return pp::Result<pp::PlacementDecision>::failure(pp::PortErrc::not_found,
                                                        "pg not found");
    }
    const auto& row = table.rows[pg_index];
    pp::PlacementDecision d{true, row.pg_index, map_generation, map_identity,
                            row.shard_capacity_bytes, row.targets};
    if (corrupt_pg_target && !d.targets.empty()) {
      d.targets.front().device_identity = "tampered-device";
    }
    return pp::Result<pp::PlacementDecision>::success(std::move(d));
  }

  pp::Result<pp::PlacementDecision> lookup_pg(
      std::uint32_t, std::uint64_t, const pp::Digest256&) const override {
    return pp::Result<pp::PlacementDecision>::failure(pp::PortErrc::not_found,
                                                      "no default table");
  }

  pp::Result<std::vector<pp::PlacementTarget>> resolve_object_targets(
      const pp::Digest256&, std::uint64_t) const override {
    return pp::Result<std::vector<pp::PlacementTarget>>::failure(
        pp::PortErrc::not_found, "unsupported in unit stub");
  }

  pp::Status validate_table(const pp::PlacementTableSpec& spec) const override {
    if (fail_validate) {
      return pp::Status::failure(pp::PortErrc::conflict, "injected validate fail");
    }
    return pp::validate_placement_table_spec(spec);
  }

  pp::Status verify_domain_isolation(
      const pp::FailureDomainCheckRequest& req) const override {
    if (fail_domain) {
      return pp::Status::failure(pp::PortErrc::conflict, "injected domain fail");
    }
    return pp::verify_failure_domain_isolation(req);
  }
};

pp::PlacementTableSpec build_spec(const td::CompileRequest& request) {
  struct HDev {
    std::string id;
    std::uint64_t cap{}, target{}, rem{};
  };
  struct HNode {
    std::string id;
    std::uint64_t cap{}, target{};
    std::vector<HDev> devs;
  };
  pp::PlacementTableSpec spec;
  spec.schema_version = 1;
  spec.policy = request.policy;
  spec.map_generation = 1;
  spec.map_identity.fill(0x42);
  spec.required_format_features = harnessfs::format::kCommunityV2FullMask;

  std::vector<HNode> nodes;
  for (const auto& host : request.hosts) {
    HNode n{host.id, 0, 0, {}};
    for (const auto& dev : host.devices) {
      if (dev.eligible) {
        n.cap += dev.usable_bytes;
        n.devs.push_back({dev.id, dev.usable_bytes, 0, 0});
      }
    }
    std::sort(n.devs.begin(), n.devs.end(),
              [](const auto& a, const auto& b) { return a.id < b.id; });
    nodes.push_back(std::move(n));
  }
  std::sort(nodes.begin(), nodes.end(),
            [](const auto& a, const auto& b) { return a.id < b.id; });
  spec.m = request.policy == pp::PlacementPolicy::raid5 ? 1 : 2;
  spec.k = static_cast<std::uint8_t>(std::min<std::size_t>(4, nodes.size() - spec.m));
  spec.width = static_cast<std::uint8_t>(spec.k + spec.m);

  std::uint64_t total = 0;
  for (const auto& n : nodes) total += n.cap;
  std::uint64_t low = 0, high = total / spec.width;
  while (low < high) {
    const auto mid = low + (high - low) / 2 + 1;
    std::uint64_t sup = 0;
    for (const auto& n : nodes) sup += std::min(n.cap, mid);
    if (sup >= static_cast<std::uint64_t>(spec.width) * mid) low = mid;
    else high = mid - 1;
  }
  std::uint64_t sum = 0;
  for (auto& n : nodes) {
    n.target = std::min(n.cap, low);
    sum += n.target;
  }
  auto excess = sum - low * spec.width;
  for (auto& n : nodes) {
    if (excess == 0) break;
    if (n.target > 0) { --n.target; --excess; }
  }
  for (auto& n : nodes) {
    std::uint64_t assigned = 0;
    for (auto& d : n.devs) {
      d.target = (n.target * d.cap) / n.cap;
      assigned += d.target;
    }
    for (std::size_t i = 0; assigned < n.target; ++i, ++assigned) ++n.devs[i].target;
    for (auto& d : n.devs) d.rem = d.target;
  }
  std::vector<std::uint64_t> bp{0, low}, prefix{0};
  std::uint64_t cum = 0;
  for (const auto& n : nodes) {
    cum += n.target;
    prefix.push_back(cum);
    if (cum % low != 0) bp.push_back(cum % low);
  }
  std::sort(bp.begin(), bp.end());
  bp.erase(std::unique(bp.begin(), bp.end()), bp.end());
  for (std::size_t p = 0; p + 1 != bp.size(); ++p) {
    std::uint64_t rem = bp[p + 1] - bp[p];
    std::vector<std::size_t> pnodes;
    for (std::uint8_t s = 0; s != spec.width; ++s) {
      const auto it = std::upper_bound(
          prefix.begin(), prefix.end(),
          bp[p] + static_cast<std::uint64_t>(s) * low);
      pnodes.push_back(static_cast<std::size_t>(it - prefix.begin() - 1));
    }
    while (rem > 0) {
      std::vector<std::size_t> pdevs;
      auto chunk = rem;
      for (const auto ni : pnodes) {
        std::size_t di = 0;
        while (nodes[ni].devs[di].rem == 0) ++di;
        pdevs.push_back(di);
        chunk = std::min(chunk, nodes[ni].devs[di].rem);
      }
      pp::PlacementGroupRow row{static_cast<std::uint32_t>(spec.rows.size()), chunk, {}};
      for (std::uint8_t s = 0; s != spec.width; ++s) {
        row.targets.push_back(
            {s, nodes[pnodes[s]].id, nodes[pnodes[s]].devs[pdevs[s]].id, {}});
        nodes[pnodes[s]].devs[pdevs[s]].rem -= chunk;
      }
      spec.rows.push_back(std::move(row));
      rem -= chunk;
    }
  }
  for (const auto& n : nodes) {
    spec.nodes.push_back({n.id, n.cap, n.target});
    for (const auto& d : n.devs) {
      spec.devices.push_back({n.id, d.id, d.cap, d.target});
    }
  }
  return spec;
}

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

void check_full_report(const td::Report& report,
                       const FakePlacementResolver& resolver) {
  CHECK(td::validate(report));
  CHECK(td::validate(report, &resolver));
  CHECK(pp::validate_placement_table_spec(report.placement_certificate).ok());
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
    CHECK(row.targets.size() == report.placement_certificate.width);
    for (const auto& target : row.targets) {
      CHECK(hosts.insert(target.node_identity).second);
      CHECK(eligibility[target.device_identity]);
      CHECK(device_host[target.device_identity] == target.node_identity);
      observed_devices[target.device_identity] += row.shard_capacity_bytes;
      observed_hosts[target.node_identity] += row.shard_capacity_bytes;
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
  FakePlacementResolver resolver;
  td::CompileRequest request;
  request.policy = pp::PlacementPolicy::raid5;
  request.hosts = {
      {"host-b", {{"b1", 60, true}, {"b0", 40, true}}},
      {"host-a",
       {{"a-offline", 11, false}, {"a1", 70, true}, {"a0", 30, true}}},
  };
  const auto result = td::audit(request, build_spec(request), resolver);
  CHECK(result);
  if (!result) {
    return;
  }
  const auto& report = result.report;
  check_full_report(report, resolver);
  CHECK(report.request.hosts.front().id == "host-a");
  CHECK(report.placement_certificate.k == 1 &&
        report.placement_certificate.m == 1 &&
        report.placement_certificate.width == 2);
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
  FakePlacementResolver resolver;
  td::CompileRequest request;
  request.policy = pp::PlacementPolicy::raid6;
  request.hosts = {
      {"small", {{"small-0", 3, true}, {"small-1", 7, true}}},
      {"middle", {{"middle-0", 4, true}, {"middle-1", 16, true}}},
      {"large", {{"large-0", 25, true}, {"large-1", 75, true}}},
  };
  const auto result = td::audit(request, build_spec(request), resolver);
  CHECK(result);
  if (!result) {
    return;
  }
  const auto& report = result.report;
  check_full_report(report, resolver);
  CHECK(report.placement_certificate.k == 1 &&
        report.placement_certificate.m == 2 &&
        report.placement_certificate.width == 3);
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

td::CompileRequest generated_request(std::size_t count,
                                     pp::PlacementPolicy policy,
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
  FakePlacementResolver resolver;
  for (std::size_t count = 2; count <= 4; ++count) {
    for (const auto policy :
         {pp::PlacementPolicy::raid5, pp::PlacementPolicy::raid6}) {
      if (count == 2 && policy == pp::PlacementPolicy::raid6) {
        continue;
      }
      for (std::uint64_t seed = 0; seed != 160; ++seed) {
        const auto request = generated_request(count, policy, seed);
        const auto result = td::audit(request, build_spec(request), resolver);
        CHECK(result);
        if (!result) {
          continue;
        }
        const auto& report = result.report;
        check_full_report(report, resolver);
        CHECK(report.request.hosts.size() == count);
        CHECK(report.placement_certificate.width == count);
        const auto expected = independent_waterline(
            request, report.placement_certificate.width);
        CHECK(report.capacity.consumed_bytes == expected * count);
        CHECK(report.authority.community_topology_certified);
        CHECK(!report.authority.calculation_only);
      }
    }
  }
}

void arbitrary_n_remains_calculation_only() {
  FakePlacementResolver resolver;
  auto request = generated_request(7, pp::PlacementPolicy::raid5, 41);
  const auto result = td::audit(request, build_spec(request), resolver);
  CHECK(result);
  if (!result) {
    return;
  }
  check_full_report(result.report, resolver);
  const auto expected = independent_waterline(
      request, result.report.placement_certificate.width);
  CHECK(result.report.capacity.consumed_bytes == expected * 5);
  CHECK(result.report.authority.calculation_only);
  CHECK(!result.report.authority.community_topology_certified);
}

void canonical_determinism_and_json() {
  FakePlacementResolver resolver;
  auto first = generated_request(4, pp::PlacementPolicy::raid6, 77);
  first.hosts[0].id = "host-\n\"";
  first.hosts[0].devices[0].id = "device-\\\t";
  const auto spec = build_spec(first);
  auto second = first;
  std::reverse(second.hosts.begin(), second.hosts.end());
  for (auto& input_host : second.hosts) {
    std::reverse(input_host.devices.begin(), input_host.devices.end());
  }
  const auto first_result = td::audit(first, spec, resolver);
  const auto second_result = td::audit(second, spec, resolver);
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

void expect_error(const td::CompileRequest& request,
                  const pp::PlacementTableSpec& spec,
                  td::TopologyErrc expected,
                  pp::PortErrc planner = pp::PortErrc::none,
                  const pp::PlacementResolverPort* resolver = nullptr) {
  const auto result = resolver != nullptr ? td::audit(request, spec, *resolver)
                                          : td::audit(request, spec);
  CHECK(!result);
  CHECK(result.error == expected);
  if (planner != pp::PortErrc::none) CHECK(result.planner_error == planner);
  CHECK(std::string_view(td::to_string(result.error)) != "unknown");
}

void invalid_topologies_fail_closed() {
  auto request = generated_request(2, pp::PlacementPolicy::raid5, 1);
  const auto spec = build_spec(request);
  expect_error({}, spec, td::TopologyErrc::too_few_hosts);

  auto changed = request;
  changed.hosts[0].id.clear();
  expect_error(changed, spec, td::TopologyErrc::empty_host_id);

  changed = request;
  changed.hosts[1].id = changed.hosts[0].id;
  expect_error(changed, spec, td::TopologyErrc::duplicate_host_id);

  changed = request;
  changed.hosts[0].devices.clear();
  expect_error(changed, spec, td::TopologyErrc::host_without_devices);

  changed = request;
  changed.hosts[0].devices.front().id.clear();
  expect_error(changed, spec, td::TopologyErrc::empty_device_id);

  changed = request;
  changed.hosts[1].devices.front().id = changed.hosts[0].devices.front().id;
  expect_error(changed, spec, td::TopologyErrc::duplicate_device_id);

  changed = request;
  changed.hosts[0].devices.front().usable_bytes = 0;
  expect_error(changed, spec, td::TopologyErrc::zero_usable_capacity);

  changed = request;
  for (auto& value : changed.hosts[0].devices) {
    value.eligible = false;
  }
  expect_error(changed, spec, td::TopologyErrc::host_without_eligible_device);

  changed = request;
  changed.hosts[0].devices = {
      {"maximum", std::numeric_limits<std::uint64_t>::max(), true},
      {"overflow", 1, false}};
  expect_error(changed, spec, td::TopologyErrc::capacity_overflow);

  changed = request;
  changed.policy = static_cast<pp::PlacementPolicy>(99);
  expect_error(changed, spec, td::TopologyErrc::planner_rejected,
               pp::PortErrc::invalid_argument);

  changed = generated_request(2, pp::PlacementPolicy::raid6, 5);
  expect_error(changed, spec, td::TopologyErrc::planner_rejected,
               pp::PortErrc::invalid_argument);
}

void pg_certificates_and_reports_fail_closed() {
  FakePlacementResolver resolver;
  const auto request = generated_request(4, pp::PlacementPolicy::raid6, 89);
  const auto spec = build_spec(request);
  const auto compiled = td::audit(request, spec, resolver);
  CHECK(compiled);
  if (!compiled) {
    return;
  }

  const auto audited = td::audit(request, spec);
  CHECK(audited && audited.report == compiled.report);

  auto invalid = spec;
  invalid.rows.front().targets[1].node_identity =
      invalid.rows.front().targets[0].node_identity;
  expect_error(request, invalid, td::TopologyErrc::invalid_pg_certificate,
               pp::PortErrc::conflict, &resolver);

  auto retired = spec;
  retired.required_format_features |= harnessfs::format::kRetiredV21FeatureBits;
  expect_error(request, retired, td::TopologyErrc::invalid_pg_certificate,
               pp::PortErrc::unsupported_feature, &resolver);

  if (spec.rows.size() >= 2) {
    auto swapped = spec;
    std::swap(swapped.rows[0], swapped.rows[1]);
    expect_error(request, swapped, td::TopologyErrc::invalid_pg_certificate,
                 pp::PortErrc::invalid_argument, &resolver);
  }

  auto different = request;
  ++different.hosts.front().devices.front().usable_bytes;
  expect_error(different, spec, td::TopologyErrc::pg_certificate_mismatch,
               pp::PortErrc::none, &resolver);

  FakePlacementResolver r_bad_val;
  r_bad_val.fail_validate = true;
  expect_error(request, spec, td::TopologyErrc::planner_rejected,
               pp::PortErrc::conflict, &r_bad_val);

  FakePlacementResolver r_bad_dom;
  r_bad_dom.fail_domain = true;
  expect_error(request, spec, td::TopologyErrc::planner_rejected,
               pp::PortErrc::conflict, &r_bad_dom);

  FakePlacementResolver r_missing;
  r_missing.force_missing_pg = true;
  expect_error(request, spec, td::TopologyErrc::pg_certificate_mismatch,
               pp::PortErrc::none, &r_missing);

  FakePlacementResolver r_corrupt;
  r_corrupt.corrupt_pg_target = true;
  expect_error(request, spec, td::TopologyErrc::pg_certificate_mismatch,
               pp::PortErrc::none, &r_corrupt);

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
