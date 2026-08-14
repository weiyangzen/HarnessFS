#include <harnessfs/repair/analyzer.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace harnessfs::repair;

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

Plan make_plan(std::size_t hosts, Policy policy, std::uint64_t free_bytes,
               bool alternate_devices = false) {
  Plan plan;
  for (std::size_t index = 0; index != hosts; ++index) {
    const auto suffix = std::to_string(index);
    plan.hosts.push_back({"host-" + suffix});
    plan.devices.push_back(
        {"host-" + suffix, "device-" + suffix + "-a", free_bytes, true});
    if (alternate_devices) {
      plan.devices.push_back(
          {"host-" + suffix, "device-" + suffix + "-b", free_bytes, true});
    }
  }
  const auto parity = policy == Policy::raid5 ? 1U : 2U;
  const auto cold_k = std::min<std::size_t>(4, hosts - parity);
  Record hot{"hot", LayoutKind::hot, 1, static_cast<std::uint8_t>(parity),
             11, {}};
  Record cold{"cold", LayoutKind::cold,
              static_cast<std::uint8_t>(cold_k),
              static_cast<std::uint8_t>(parity), 17, {}};
  for (std::size_t index = 0; index != parity + 1; ++index) {
    hot.shards.push_back(
        {static_cast<std::uint8_t>(index), "host-" + std::to_string(index),
         "device-" + std::to_string(index) + "-a"});
  }
  for (std::size_t index = 0; index != cold_k + parity; ++index) {
    cold.shards.push_back(
        {static_cast<std::uint8_t>(index), "host-" + std::to_string(index),
         "device-" + std::to_string(index) + "-a"});
  }
  plan.records = {std::move(hot), std::move(cold)};
  return plan;
}

void check_placement_proof(const Plan& plan, const FailureSet& failure,
                           const Analysis& analysis) {
  CHECK(validate_analysis(plan, failure, analysis));
  if (!analysis.self_heals_in_place) {
    return;
  }
  std::map<std::string, std::uint64_t> free;
  std::map<std::string, std::string> device_host;
  std::map<std::string, const Record*> records;
  for (const auto& device : plan.devices) {
    free[device.id] = device.free_bytes;
    device_host[device.id] = device.host_id;
  }
  for (const auto& record : plan.records) records[record.id] = &record;
  std::map<std::string, std::uint64_t> assigned;
  std::map<std::string, std::set<std::string>> surviving_hosts;
  std::set<std::string> failed(failure.ids.begin(), failure.ids.end());
  std::size_t missing = 0;
  for (const auto& record : plan.records) {
    for (const auto& shard : record.shards) {
      const bool lost = failure.kind == FailureKind::host
                            ? failed.contains(shard.host_id)
                            : failed.contains(shard.device_id);
      if (lost) {
        ++missing;
      } else {
        surviving_hosts[record.id].insert(shard.host_id);
      }
    }
  }
  CHECK(analysis.placements.size() == missing);
  for (const auto& placement : analysis.placements) {
    CHECK(records.contains(placement.record_id));
    CHECK(device_host[placement.survivor_device_id] ==
          placement.survivor_host_id);
    CHECK(!surviving_hosts[placement.record_id].contains(
        placement.survivor_host_id));
    CHECK(surviving_hosts[placement.record_id]
              .insert(placement.survivor_host_id)
              .second);
    assigned[placement.survivor_device_id] += placement.bytes;
  }
  for (const auto& [device, bytes] : assigned) CHECK(bytes <= free[device]);
}

void test_successful_grouped_flow() {
  auto plan = make_plan(6, Policy::raid5, 0);
  plan.devices[3].free_bytes = 11;
  plan.devices[4].free_bytes = 17;
  plan.devices[5].free_bytes = 100;
  const FailureSet failure{FailureKind::host, {"host-0"}};
  const auto result = analyze(plan, failure);
  CHECK(result);
  CHECK(result.decodable);
  CHECK(!result.writable);
  CHECK(!result.every_record_satisfies_policy);
  CHECK(result.self_heals_in_place);
  CHECK(result.bytes_at_risk == 28);
  CHECK(result.repair_bytes == 28);
  CHECK(result.non_certification.reason == NonCertificationReason::none);
  check_placement_proof(plan, failure, result);

  auto reversed = plan;
  std::reverse(reversed.hosts.begin(), reversed.hosts.end());
  std::reverse(reversed.devices.begin(), reversed.devices.end());
  std::reverse(reversed.records.begin(), reversed.records.end());
  for (auto& record : reversed.records) {
    std::reverse(record.shards.begin(), record.shards.end());
  }
  CHECK(analyze(reversed, failure) == result);
  CHECK(to_json(analyze(reversed, failure)) == to_json(result));
}

void test_precise_non_certification() {
  auto no_host = make_plan(4, Policy::raid6, 100, true);
  const FailureSet host_loss{FailureKind::host, {"host-0"}};
  const auto no_host_result = analyze(no_host, host_loss);
  CHECK(no_host_result);
  CHECK(no_host_result.decodable);
  CHECK(!no_host_result.self_heals_in_place);
  CHECK(no_host_result.non_certification.reason ==
        NonCertificationReason::no_eligible_survivor);
  CHECK(no_host_result.non_certification.record_id == "cold" ||
        no_host_result.non_certification.record_id == "hot");

  auto bytes = make_plan(6, Policy::raid5, 0);
  bytes.devices[4].free_bytes = 10;
  bytes.devices[5].free_bytes = 17;
  const auto bytes_result = analyze(bytes, host_loss);
  CHECK(bytes_result);
  CHECK(!bytes_result.self_heals_in_place);
  CHECK(bytes_result.non_certification.reason ==
        NonCertificationReason::insufficient_device_free_bytes);

  auto cut = make_plan(6, Policy::raid5, 0);
  cut.devices[4].free_bytes = 20;
  cut.devices[5].free_bytes = 20;
  cut.records.push_back(cut.records.back());
  cut.records.back().id = "cold-2";
  const auto cut_result = analyze(cut, host_loss);
  CHECK(cut_result);
  CHECK(cut_result.repair_bytes == 45);
  CHECK(!cut_result.self_heals_in_place);
  CHECK(cut_result.non_certification.reason ==
        NonCertificationReason::insufficient_device_free_bytes);
  CHECK(cut_result.non_certification.required_bytes == 45);
  CHECK(cut_result.non_certification.eligible_free_bytes == 40);

  const FailureSet beyond{FailureKind::host, {"host-0", "host-1"}};
  const auto undecodable = analyze(make_plan(6, Policy::raid5, 100), beyond);
  CHECK(undecodable);
  CHECK(!undecodable.decodable);
  CHECK(!undecodable.self_heals_in_place);
  CHECK(undecodable.non_certification.reason ==
        NonCertificationReason::losses_exceed_layout_tolerance);
}

void test_device_loss_and_byte_accounting() {
  auto plan = make_plan(4, Policy::raid6, 0, true);
  for (auto& device : plan.devices) {
    if (device.id.ends_with("-b")) device.free_bytes = 100;
  }
  const FailureSet failure{FailureKind::device, {"device-0-a"}};
  const auto result = analyze(plan, failure);
  CHECK(result);
  CHECK(result.decodable);
  CHECK(result.self_heals_in_place);
  CHECK(result.placements.size() == 2);
  CHECK(std::all_of(result.placements.begin(), result.placements.end(),
                    [](const auto& placement) {
                      return placement.survivor_host_id == "host-0" &&
                             placement.survivor_device_id == "device-0-b";
                    }));
  check_placement_proof(plan, failure, result);

  for (auto& device : plan.devices) {
    if (device.id == "device-0-b") device.free_bytes = 20;
    if (device.id == "device-3-b") device.free_bytes = 0;
  }
  const auto bounded = analyze(plan, failure);
  CHECK(bounded);
  CHECK(!bounded.self_heals_in_place);
  CHECK(bounded.non_certification.reason ==
        NonCertificationReason::insufficient_device_free_bytes);
}

void test_exhaustive_community_matrix() {
  for (std::size_t hosts = 2; hosts <= 4; ++hosts) {
    for (const auto policy : {Policy::raid5, Policy::raid6}) {
      if (hosts == 2 && policy == Policy::raid6) continue;
      MatrixRequest request{"cluster", 7, policy,
                            make_plan(hosts, policy, 100, true)};
      const auto report = analyze_matrix(request);
      CHECK(report);
      CHECK(validate_matrix_report(report));
      CHECK(!report.authority.planning_only);
      CHECK(report.authority.community_topology_exhausted);
      CHECK(report.authority.community_layouts_exhausted);
      CHECK(report.authority.community_host_losses_exhausted);
      CHECK(report.authority.community_device_losses_exhausted);
      CHECK(report.authority.community_runtime_eligible);
      CHECK(report.authority.community_release_eligible);
      const auto devices = hosts * 2;
      const auto choose_two = [](std::size_t value) {
        return value * (value - 1) / 2;
      };
      const auto expected = hosts + devices + choose_two(hosts) +
                            choose_two(devices);
      CHECK(report.scenarios.size() == expected);
      CHECK(std::all_of(report.scenarios.begin(), report.scenarios.end(),
                        [&](const auto& scenario) {
                          return validate_analysis(request.plan,
                                                   scenario.failure,
                                                   scenario.analysis);
                        }));
      CHECK(std::any_of(report.scenarios.begin(), report.scenarios.end(),
                        [](const auto& scenario) {
                          return scenario.failure.ids.size() == 2;
                        }));
      if (policy == Policy::raid5) {
        CHECK(std::any_of(report.scenarios.begin(), report.scenarios.end(),
                          [](const auto& scenario) {
                            return scenario.failure.kind == FailureKind::host &&
                                   scenario.failure.ids.size() == 2 &&
                                   !scenario.analysis.decodable;
                          }));
      }

      const std::string signature(128, 'a');
      const auto signer = [&](std::string_view payload) {
        CHECK(!payload.empty());
        return signature;
      };
      for (const auto gate : {Gate::runtime, Gate::release}) {
        const auto issued = issue_certificate(report, gate, "signer", signer);
        CHECK(issued);
        if (!issued) continue;
        CHECK(issued.certificate.signed_payload ==
              signing_payload(report, gate, "signer"));
        const auto encoded = to_json(issued.certificate);
        CHECK(encoded.find("\"signature\":\"" + signature + "\"") !=
              std::string::npos);
        CHECK(encoded.find("\"signed_payload\":\"{\\\"") !=
              std::string::npos);
        const auto verifier = [&](std::string_view signer_id,
                                  std::string_view payload,
                                  std::string_view candidate) {
          return signer_id == "signer" && !payload.empty() &&
                 candidate == signature;
        };
        CHECK(certificate_accepts(issued.certificate, gate, verifier));
        auto tampered = issued.certificate;
        ++tampered.report.request.placement_epoch;
        CHECK(!certificate_accepts(tampered, gate, verifier));
        tampered = issued.certificate;
        tampered.report.scenarios.front().analysis.self_heals_in_place = true;
        CHECK(!certificate_accepts(tampered, gate, verifier));
        CHECK(!certificate_accepts(issued.certificate,
                                   gate == Gate::runtime ? Gate::release
                                                         : Gate::runtime,
                                   verifier));
      }
      const auto self_heal =
          issue_certificate(report, Gate::self_healing, "signer", signer);
      CHECK(!self_heal);
      CHECK(self_heal.error == AnalysisErrc::gate_not_satisfied);
    }
  }
}

void test_large_n_is_planning_only() {
  for (const auto hosts : {std::size_t{5}, std::size_t{8}, std::size_t{17}}) {
    for (const auto policy : {Policy::raid5, Policy::raid6}) {
      MatrixRequest request{"large", 1, policy,
                            make_plan(hosts, policy, 100, true)};
      const auto report = analyze_matrix(request);
      CHECK(report);
      CHECK(validate_matrix_report(report));
      CHECK(report.authority.planning_only);
      CHECK(!report.authority.community_topology_exhausted);
      CHECK(!report.authority.community_runtime_eligible);
      CHECK(!report.authority.community_release_eligible);
      CHECK(to_json(report).find("\"planning_only\":true") !=
            std::string::npos);
      const auto signer = [](std::string_view) { return std::string(128, 'b'); };
      for (const auto gate :
           {Gate::self_healing, Gate::runtime, Gate::release}) {
        const auto issued = issue_certificate(report, gate, "signer", signer);
        CHECK(!issued);
        CHECK(issued.error == AnalysisErrc::community_topology_required);
      }
    }
  }
}

void test_fail_closed_inputs_and_reports() {
  auto plan = make_plan(4, Policy::raid6, 100, true);
  CHECK(analyze(plan, {}).error == AnalysisErrc::empty_failure_set);
  CHECK(analyze(plan, {FailureKind::host, {"missing"}}).error ==
        AnalysisErrc::unknown_failure_id);
  CHECK(analyze(plan, {FailureKind::host, {"host-0", "host-0"}}).error ==
        AnalysisErrc::duplicate_failure_id);

  auto invalid = plan;
  invalid.records.front().shards[1].host_id =
      invalid.records.front().shards[0].host_id;
  CHECK(analyze(invalid, {FailureKind::host, {"host-0"}}).error ==
        AnalysisErrc::duplicate_record_host);
  invalid = plan;
  invalid.devices[1].id = invalid.devices[0].id;
  CHECK(analyze(invalid, {FailureKind::host, {"host-0"}}).error ==
        AnalysisErrc::duplicate_device_id);
  invalid = plan;
  invalid.records.front().m = 0;
  CHECK(analyze(invalid, {FailureKind::host, {"host-0"}}).error ==
        AnalysisErrc::invalid_geometry);

  auto incomplete = plan;
  incomplete.records.erase(incomplete.records.begin());
  const auto report =
      analyze_matrix({"cluster", 9, Policy::raid6, incomplete});
  CHECK(report);
  CHECK(!report.authority.community_layouts_exhausted);
  const auto signer = [](std::string_view) { return std::string(128, 'c'); };
  const auto issued = issue_certificate(report, Gate::runtime, "signer", signer);
  CHECK(!issued);
  CHECK(issued.error == AnalysisErrc::community_layout_matrix_incomplete);

  const auto complete =
      analyze_matrix({"cluster", 9, Policy::raid6, plan});
  CHECK(complete);
  CHECK(!issue_certificate(complete, Gate::runtime, "signer",
                           [](std::string_view) { return "bad"; }));
  CHECK(issue_certificate(complete, Gate::runtime, "signer",
                          [](std::string_view) { return "bad"; })
            .error == AnalysisErrc::signer_rejected);
}

void test_seeded_capacity_properties() {
  std::mt19937_64 random(0x484653430007ULL);
  for (std::size_t trial = 0; trial != 400; ++trial) {
    const auto hosts = 5 + random() % 8;
    const auto policy = random() % 2 == 0 ? Policy::raid5 : Policy::raid6;
    auto plan = make_plan(hosts, policy, 0, true);
    for (auto& device : plan.devices) {
      device.free_bytes = random() % 50;
      device.eligible = random() % 7 != 0;
    }
    const auto parity = policy == Policy::raid5 ? 1U : 2U;
    FailureSet failure{FailureKind::host,
                       {"host-" + std::to_string(random() % hosts)}};
    if (parity == 2 && random() % 2 == 0) {
      std::string second;
      do {
        second = "host-" + std::to_string(random() % hosts);
      } while (second == failure.ids.front());
      failure.ids.push_back(second);
    }
    const auto result = analyze(plan, failure);
    CHECK(result);
    check_placement_proof(plan, failure, result);
    auto corrupted = result;
    if (!corrupted.placements.empty()) {
      ++corrupted.placements.front().bytes;
      CHECK(!validate_analysis(plan, failure, corrupted));
    }
  }
}

}  // namespace

int main() {
  test_successful_grouped_flow();
  test_precise_non_certification();
  test_device_loss_and_byte_accounting();
  test_exhaustive_community_matrix();
  test_large_n_is_planning_only();
  test_fail_closed_inputs_and_reports();
  test_seeded_capacity_properties();
  if (failures != 0) {
    std::cerr << failures << " repair-flow property checks failed\n";
    return 1;
  }
  return 0;
}
