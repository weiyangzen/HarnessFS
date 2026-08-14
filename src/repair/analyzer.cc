#include <harnessfs/repair/analyzer.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::repair {
namespace {

constexpr std::size_t kMaximumMatrixScenarios = 1'000'000;

bool add_overflows(std::uint64_t left, std::uint64_t right) {
  return right > std::numeric_limits<std::uint64_t>::max() - left;
}

void json_string(std::ostringstream& output, std::string_view value) {
  output << '"';
  for (const unsigned char byte : value) {
    switch (byte) {
      case '"': output << "\\\""; break;
      case '\\': output << "\\\\"; break;
      case '\b': output << "\\b"; break;
      case '\f': output << "\\f"; break;
      case '\n': output << "\\n"; break;
      case '\r': output << "\\r"; break;
      case '\t': output << "\\t"; break;
      default:
        if (byte < 0x20) {
          constexpr char digits[] = "0123456789abcdef";
          output << "\\u00" << digits[byte >> 4] << digits[byte & 0x0f];
        } else {
          output << static_cast<char>(byte);
        }
    }
  }
  output << '"';
}

const char* boolean(bool value) { return value ? "true" : "false"; }

bool lowercase_hex(std::string_view value, std::size_t size) {
  if (value.size() != size) {
    return false;
  }
  return std::all_of(value.begin(), value.end(), [](char byte) {
    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
  });
}

Plan canonical_plan(Plan plan) {
  std::sort(plan.hosts.begin(), plan.hosts.end(),
            [](const auto& left, const auto& right) {
              return left.id < right.id;
            });
  std::sort(plan.devices.begin(), plan.devices.end(),
            [](const auto& left, const auto& right) {
              return std::pair{left.host_id, left.id} <
                     std::pair{right.host_id, right.id};
            });
  for (auto& record : plan.records) {
    std::sort(record.shards.begin(), record.shards.end(),
              [](const auto& left, const auto& right) {
                return left.index < right.index;
              });
  }
  std::sort(plan.records.begin(), plan.records.end(),
            [](const auto& left, const auto& right) {
              return left.id < right.id;
            });
  return plan;
}

FailureSet canonical_failure(FailureSet failure) {
  std::sort(failure.ids.begin(), failure.ids.end());
  return failure;
}

AnalysisErrc validate_plan(const Plan& plan) {
  std::set<std::string> hosts;
  std::map<std::string, std::string> devices;
  std::set<std::string> records;
  for (const auto& host : plan.hosts) {
    if (host.id.empty()) {
      return AnalysisErrc::empty_host_id;
    }
    if (!hosts.insert(host.id).second) {
      return AnalysisErrc::duplicate_host_id;
    }
  }
  if (hosts.size() < 2) {
    return AnalysisErrc::invalid_geometry;
  }
  for (const auto& device : plan.devices) {
    if (device.id.empty()) {
      return AnalysisErrc::empty_device_id;
    }
    if (!hosts.contains(device.host_id)) {
      return AnalysisErrc::unknown_host;
    }
    if (!devices.emplace(device.id, device.host_id).second) {
      return AnalysisErrc::duplicate_device_id;
    }
  }
  if (devices.empty() || plan.records.empty()) {
    return AnalysisErrc::invalid_plan;
  }
  for (const auto& record : plan.records) {
    if (record.id.empty()) {
      return AnalysisErrc::empty_record_id;
    }
    if (!records.insert(record.id).second) {
      return AnalysisErrc::duplicate_record_id;
    }
    const auto width = static_cast<unsigned>(record.k) + record.m;
    const bool geometry =
        (record.layout == LayoutKind::hot ||
         record.layout == LayoutKind::cold) &&
        record.k >= 1 && record.k <= 4 && record.m >= 1 && record.m <= 2 &&
        width <= 6 && record.shard_bytes > 0 &&
        record.shards.size() == width &&
        (record.layout != LayoutKind::hot ||
         (record.k == 1 && (record.m == 1 || record.m == 2)));
    if (!geometry) {
      return AnalysisErrc::invalid_geometry;
    }
    std::set<unsigned> indexes;
    std::set<std::string> record_hosts;
    for (const auto& shard : record.shards) {
      if (shard.index >= width) {
        return AnalysisErrc::invalid_shard;
      }
      if (!indexes.insert(shard.index).second) {
        return AnalysisErrc::duplicate_shard_index;
      }
      if (!record_hosts.insert(shard.host_id).second) {
        return AnalysisErrc::duplicate_record_host;
      }
      const auto device = devices.find(shard.device_id);
      if (device == devices.end()) {
        return AnalysisErrc::unknown_device;
      }
      if (device->second != shard.host_id) {
        return AnalysisErrc::device_host_mismatch;
      }
    }
  }
  return AnalysisErrc::none;
}

AnalysisErrc validate_failure(const Plan& plan, const FailureSet& failure) {
  if (failure.ids.empty()) {
    return AnalysisErrc::empty_failure_set;
  }
  if (failure.kind != FailureKind::host &&
      failure.kind != FailureKind::device) {
    return AnalysisErrc::invalid_plan;
  }
  std::set<std::string> known;
  if (failure.kind == FailureKind::host) {
    for (const auto& host : plan.hosts) {
      known.insert(host.id);
    }
  } else {
    for (const auto& device : plan.devices) {
      known.insert(device.id);
    }
  }
  std::set<std::string> seen;
  for (const auto& id : failure.ids) {
    if (!seen.insert(id).second) {
      return AnalysisErrc::duplicate_failure_id;
    }
    if (!known.contains(id)) {
      return AnalysisErrc::unknown_failure_id;
    }
  }
  return AnalysisErrc::none;
}

bool shard_failed(const Shard& shard, const FailureSet& failure,
                  const std::set<std::string>& failed) {
  return failure.kind == FailureKind::host ? failed.contains(shard.host_id)
                                           : failed.contains(shard.device_id);
}

struct Job {
  std::size_t record{};
  Shard shard;
  std::uint64_t bytes{};
  std::vector<std::size_t> candidates;
};

struct AssignmentSearch {
  const Plan& plan;
  const std::vector<Job>& jobs;
  const std::vector<Device>& devices;
  std::vector<std::uint64_t> remaining;
  std::vector<std::set<std::string>> occupied_hosts;
  std::vector<std::size_t> selected;

  bool place(std::size_t at) {
    if (at == jobs.size()) {
      return true;
    }
    const auto& job = jobs[at];
    std::vector<std::size_t> order = job.candidates;
    std::stable_sort(order.begin(), order.end(), [&](auto left, auto right) {
      if (remaining[left] != remaining[right]) {
        return remaining[left] < remaining[right];
      }
      return std::pair{devices[left].host_id, devices[left].id} <
             std::pair{devices[right].host_id, devices[right].id};
    });
    std::set<std::pair<std::string, std::uint64_t>> equivalent;
    for (const auto device : order) {
      const auto& target = devices[device];
      if (remaining[device] < job.bytes ||
          occupied_hosts[job.record].contains(target.host_id) ||
          !equivalent.emplace(target.host_id, remaining[device]).second) {
        continue;
      }
      remaining[device] -= job.bytes;
      occupied_hosts[job.record].insert(target.host_id);
      selected[at] = device;
      if (place(at + 1)) {
        return true;
      }
      occupied_hosts[job.record].erase(target.host_id);
      remaining[device] += job.bytes;
    }
    return false;
  }
};

std::uint64_t eligible_union_bytes(const std::vector<Job>& jobs,
                                   const std::vector<Device>& devices) {
  std::set<std::size_t> union_set;
  for (const auto& job : jobs) {
    union_set.insert(job.candidates.begin(), job.candidates.end());
  }
  std::uint64_t result = 0;
  for (const auto index : union_set) {
    if (add_overflows(result, devices[index].free_bytes)) {
      return std::numeric_limits<std::uint64_t>::max();
    }
    result += devices[index].free_bytes;
  }
  return result;
}

bool expected_layout(const Record& record, std::size_t hosts, Policy policy) {
  const auto parity = policy == Policy::raid5 ? 1U : 2U;
  if (hosts <= parity) {
    return false;
  }
  if (record.layout == LayoutKind::hot) {
    return record.k == 1 && record.m == parity &&
           record.shards.size() == parity + 1;
  }
  const auto k = std::min<std::size_t>(4, hosts - parity);
  return record.k == k && record.m == parity &&
         record.shards.size() == k + parity;
}

bool community_topology(std::size_t hosts, Policy policy) {
  return hosts >= 2 && hosts <= 4 &&
         !(hosts == 2 && policy == Policy::raid6);
}

bool combination_count_within(std::size_t count, std::size_t maximum,
                              std::size_t& total) {
  if (count > kMaximumMatrixScenarios - total) {
    return false;
  }
  total += count;
  if (maximum >= 2 && count >= 2) {
    const auto available = kMaximumMatrixScenarios - total;
    const auto left = count % 2 == 0 ? count / 2 : count;
    const auto right = count % 2 == 0 ? count - 1 : (count - 1) / 2;
    if (left > available / right) {
      return false;
    }
    const auto pairs = left * right;
    total += pairs;
  }
  return total <= kMaximumMatrixScenarios;
}

template <typename Callback>
void enumerate_failures(FailureKind kind, const std::vector<std::string>& ids,
                        std::size_t maximum, Callback callback) {
  for (const auto& id : ids) {
    callback(FailureSet{kind, {id}});
  }
  if (maximum >= 2) {
    for (std::size_t left = 0; left != ids.size(); ++left) {
      for (std::size_t right = left + 1; right != ids.size(); ++right) {
        callback(FailureSet{kind, {ids[left], ids[right]}});
      }
    }
  }
}

void append_failure_json(std::ostringstream& output,
                         const FailureSet& failure) {
  output << "{\"kind\":\"" << to_string(failure.kind) << "\",\"ids\":[";
  for (std::size_t index = 0; index != failure.ids.size(); ++index) {
    if (index != 0) output << ',';
    json_string(output, failure.ids[index]);
  }
  output << "]}";
}

void append_analysis_json(std::ostringstream& output,
                          const Analysis& analysis) {
  output << "{\"error\":\"" << to_string(analysis.error)
         << "\",\"decodable\":" << boolean(analysis.decodable)
         << ",\"writable\":" << boolean(analysis.writable)
         << ",\"every_record_satisfies_policy\":"
         << boolean(analysis.every_record_satisfies_policy)
         << ",\"self_heals_in_place\":"
         << boolean(analysis.self_heals_in_place)
         << ",\"bytes_at_risk\":" << analysis.bytes_at_risk
         << ",\"repair_bytes\":" << analysis.repair_bytes
         << ",\"placements\":[";
  for (std::size_t index = 0; index != analysis.placements.size(); ++index) {
    const auto& placement = analysis.placements[index];
    if (index != 0) output << ',';
    output << "{\"record_id\":";
    json_string(output, placement.record_id);
    output << ",\"shard_index\":" << static_cast<unsigned>(placement.shard_index)
           << ",\"lost_host_id\":";
    json_string(output, placement.lost_host_id);
    output << ",\"lost_device_id\":";
    json_string(output, placement.lost_device_id);
    output << ",\"survivor_host_id\":";
    json_string(output, placement.survivor_host_id);
    output << ",\"survivor_device_id\":";
    json_string(output, placement.survivor_device_id);
    output << ",\"bytes\":" << placement.bytes << '}';
  }
  output << "],\"non_certification\":{\"reason\":\""
         << to_string(analysis.non_certification.reason)
         << "\",\"record_id\":";
  json_string(output, analysis.non_certification.record_id);
  output << ",\"required_bytes\":"
         << analysis.non_certification.required_bytes
         << ",\"eligible_free_bytes\":"
         << analysis.non_certification.eligible_free_bytes
         << ",\"unplaced_shards\":"
         << analysis.non_certification.unplaced_shards << "}}";
}

void append_plan_json(std::ostringstream& output, const Plan& plan) {
  output << "{\"hosts\":[";
  for (std::size_t index = 0; index != plan.hosts.size(); ++index) {
    if (index != 0) output << ',';
    json_string(output, plan.hosts[index].id);
  }
  output << "],\"devices\":[";
  for (std::size_t index = 0; index != plan.devices.size(); ++index) {
    const auto& device = plan.devices[index];
    if (index != 0) output << ',';
    output << "{\"host_id\":";
    json_string(output, device.host_id);
    output << ",\"device_id\":";
    json_string(output, device.id);
    output << ",\"free_bytes\":" << device.free_bytes
           << ",\"eligible\":" << boolean(device.eligible) << '}';
  }
  output << "],\"records\":[";
  for (std::size_t index = 0; index != plan.records.size(); ++index) {
    const auto& record = plan.records[index];
    if (index != 0) output << ',';
    output << "{\"record_id\":";
    json_string(output, record.id);
    output << ",\"layout\":\"" << to_string(record.layout)
           << "\",\"k\":" << static_cast<unsigned>(record.k)
           << ",\"m\":" << static_cast<unsigned>(record.m)
           << ",\"shard_bytes\":" << record.shard_bytes
           << ",\"shards\":[";
    for (std::size_t shard_index = 0; shard_index != record.shards.size();
         ++shard_index) {
      const auto& shard = record.shards[shard_index];
      if (shard_index != 0) output << ',';
      output << "{\"index\":" << static_cast<unsigned>(shard.index)
             << ",\"host_id\":";
      json_string(output, shard.host_id);
      output << ",\"device_id\":";
      json_string(output, shard.device_id);
      output << '}';
    }
    output << "]}";
  }
  output << "]}";
}

void append_report_json(std::ostringstream& output,
                        const MatrixReport& report) {
  output << "{\"schema_version\":" << report.schema_version
         << ",\"cluster_id\":";
  json_string(output, report.request.cluster_id);
  output << ",\"placement_epoch\":" << report.request.placement_epoch
         << ",\"policy\":\"" << to_string(report.request.policy)
         << "\",\"error\":\"" << to_string(report.error)
         << "\",\"authority\":{\"planning_only\":"
         << boolean(report.authority.planning_only)
         << ",\"community_topology_exhausted\":"
         << boolean(report.authority.community_topology_exhausted)
         << ",\"community_layouts_exhausted\":"
         << boolean(report.authority.community_layouts_exhausted)
         << ",\"community_host_losses_exhausted\":"
         << boolean(report.authority.community_host_losses_exhausted)
         << ",\"community_device_losses_exhausted\":"
         << boolean(report.authority.community_device_losses_exhausted)
         << ",\"community_runtime_eligible\":"
         << boolean(report.authority.community_runtime_eligible)
         << ",\"community_release_eligible\":"
         << boolean(report.authority.community_release_eligible)
         << "},\"plan\":";
  append_plan_json(output, report.request.plan);
  output << ",\"scenarios\":[";
  for (std::size_t index = 0; index != report.scenarios.size(); ++index) {
    if (index != 0) output << ',';
    output << "{\"failure\":";
    append_failure_json(output, report.scenarios[index].failure);
    output << ",\"analysis\":";
    append_analysis_json(output, report.scenarios[index].analysis);
    output << '}';
  }
  output << "]}";
}

bool all_self_heal(const MatrixReport& report) {
  return !report.scenarios.empty() &&
         std::all_of(report.scenarios.begin(), report.scenarios.end(),
                     [](const auto& scenario) {
                       return scenario.analysis &&
                              scenario.analysis.self_heals_in_place;
                     });
}

}  // namespace

const char* to_string(FailureKind value) noexcept {
  switch (value) {
    case FailureKind::host: return "host";
    case FailureKind::device: return "device";
  }
  return "unknown";
}

const char* to_string(LayoutKind value) noexcept {
  switch (value) {
    case LayoutKind::hot: return "hot";
    case LayoutKind::cold: return "cold";
  }
  return "unknown";
}

const char* to_string(Policy value) noexcept {
  switch (value) {
    case Policy::raid5: return "raid5";
    case Policy::raid6: return "raid6";
  }
  return "unknown";
}

const char* to_string(Gate value) noexcept {
  switch (value) {
    case Gate::self_healing: return "community_self_healing";
    case Gate::runtime: return "community_runtime";
    case Gate::release: return "community_release";
  }
  return "unknown";
}

const char* to_string(AnalysisErrc value) noexcept {
  switch (value) {
    case AnalysisErrc::none: return "none";
    case AnalysisErrc::empty_host_id: return "empty_host_id";
    case AnalysisErrc::empty_device_id: return "empty_device_id";
    case AnalysisErrc::empty_record_id: return "empty_record_id";
    case AnalysisErrc::duplicate_host_id: return "duplicate_host_id";
    case AnalysisErrc::duplicate_device_id: return "duplicate_device_id";
    case AnalysisErrc::duplicate_record_id: return "duplicate_record_id";
    case AnalysisErrc::unknown_host: return "unknown_host";
    case AnalysisErrc::unknown_device: return "unknown_device";
    case AnalysisErrc::device_host_mismatch: return "device_host_mismatch";
    case AnalysisErrc::invalid_geometry: return "invalid_geometry";
    case AnalysisErrc::invalid_shard: return "invalid_shard";
    case AnalysisErrc::duplicate_shard_index: return "duplicate_shard_index";
    case AnalysisErrc::duplicate_record_host: return "duplicate_record_host";
    case AnalysisErrc::empty_failure_set: return "empty_failure_set";
    case AnalysisErrc::duplicate_failure_id: return "duplicate_failure_id";
    case AnalysisErrc::unknown_failure_id: return "unknown_failure_id";
    case AnalysisErrc::byte_overflow: return "byte_overflow";
    case AnalysisErrc::matrix_too_large: return "matrix_too_large";
    case AnalysisErrc::community_topology_required:
      return "community_topology_required";
    case AnalysisErrc::community_layout_matrix_incomplete:
      return "community_layout_matrix_incomplete";
    case AnalysisErrc::gate_not_satisfied: return "gate_not_satisfied";
    case AnalysisErrc::signer_rejected: return "signer_rejected";
    case AnalysisErrc::invalid_plan: return "invalid_plan";
  }
  return "unknown";
}

const char* to_string(NonCertificationReason value) noexcept {
  switch (value) {
    case NonCertificationReason::none: return "none";
    case NonCertificationReason::invalid_plan: return "invalid_plan";
    case NonCertificationReason::losses_exceed_layout_tolerance:
      return "losses_exceed_layout_tolerance";
    case NonCertificationReason::no_eligible_survivor:
      return "no_eligible_survivor";
    case NonCertificationReason::insufficient_device_free_bytes:
      return "insufficient_device_free_bytes";
    case NonCertificationReason::grouped_assignment_cut:
      return "grouped_assignment_cut";
  }
  return "unknown";
}

Analysis analyze(const Plan& input_plan, const FailureSet& input_failure) {
  Analysis result;
  const auto plan = canonical_plan(input_plan);
  const auto failure = canonical_failure(input_failure);
  result.error = validate_plan(plan);
  if (result.error != AnalysisErrc::none) {
    result.non_certification.reason = NonCertificationReason::invalid_plan;
    return result;
  }
  result.error = validate_failure(plan, failure);
  if (result.error != AnalysisErrc::none) {
    result.non_certification.reason = NonCertificationReason::invalid_plan;
    return result;
  }

  const std::set<std::string> failed(failure.ids.begin(), failure.ids.end());
  std::vector<Job> jobs;
  std::vector<std::set<std::string>> occupied(plan.records.size());
  result.decodable = true;
  result.every_record_satisfies_policy = true;

  for (std::size_t record_index = 0; record_index != plan.records.size();
       ++record_index) {
    const auto& record = plan.records[record_index];
    std::size_t missing = 0;
    for (const auto& shard : record.shards) {
      if (shard_failed(shard, failure, failed)) {
        ++missing;
        if (add_overflows(result.repair_bytes, record.shard_bytes) ||
            add_overflows(result.bytes_at_risk, record.shard_bytes)) {
          result = {};
          result.error = AnalysisErrc::byte_overflow;
          result.non_certification.reason =
              NonCertificationReason::invalid_plan;
          return result;
        }
        result.repair_bytes += record.shard_bytes;
        result.bytes_at_risk += record.shard_bytes;
        jobs.push_back({record_index, shard, record.shard_bytes, {}});
      } else {
        occupied[record_index].insert(shard.host_id);
      }
    }
    if (missing != 0) {
      result.every_record_satisfies_policy = false;
    }
    if (record.shards.size() - missing < record.k || missing > record.m) {
      result.decodable = false;
      if (result.non_certification.reason == NonCertificationReason::none) {
        result.non_certification = {
            NonCertificationReason::losses_exceed_layout_tolerance,
            record.id, static_cast<std::uint64_t>(missing) * record.shard_bytes,
            0, static_cast<std::uint32_t>(missing)};
      }
    }
  }
  result.writable = result.every_record_satisfies_policy;
  if (!result.decodable) {
    return result;
  }

  for (auto& job : jobs) {
    for (std::size_t device_index = 0; device_index != plan.devices.size();
         ++device_index) {
      const auto& device = plan.devices[device_index];
      const bool failed_device =
          failure.kind == FailureKind::device && failed.contains(device.id);
      const bool failed_host =
          failure.kind == FailureKind::host && failed.contains(device.host_id);
      if (device.eligible && !failed_device && !failed_host &&
          !occupied[job.record].contains(device.host_id)) {
        job.candidates.push_back(device_index);
      }
    }
    if (job.candidates.empty()) {
      result.non_certification = {
          NonCertificationReason::no_eligible_survivor,
          plan.records[job.record].id, job.bytes, 0, 1};
      return result;
    }
  }

  std::stable_sort(jobs.begin(), jobs.end(), [](const auto& left,
                                                const auto& right) {
    if (left.candidates.size() != right.candidates.size()) {
      return left.candidates.size() < right.candidates.size();
    }
    if (left.bytes != right.bytes) {
      return left.bytes > right.bytes;
    }
    if (left.record != right.record) {
      return left.record < right.record;
    }
    return left.shard.index < right.shard.index;
  });

  const auto available = eligible_union_bytes(jobs, plan.devices);
  if (available < result.repair_bytes) {
    result.non_certification = {
        NonCertificationReason::insufficient_device_free_bytes, {},
        result.repair_bytes, available, static_cast<std::uint32_t>(jobs.size())};
    return result;
  }

  AssignmentSearch search{plan, jobs, plan.devices, {}, occupied, {}};
  search.remaining.reserve(plan.devices.size());
  for (const auto& device : plan.devices) {
    search.remaining.push_back(device.free_bytes);
  }
  search.selected.resize(jobs.size());
  if (!search.place(0)) {
    result.non_certification = {
        NonCertificationReason::grouped_assignment_cut, {}, result.repair_bytes,
        available, static_cast<std::uint32_t>(jobs.size())};
    return result;
  }

  for (std::size_t index = 0; index != jobs.size(); ++index) {
    const auto& job = jobs[index];
    const auto& target = plan.devices[search.selected[index]];
    result.placements.push_back(
        {plan.records[job.record].id, job.shard.index, job.shard.host_id,
         job.shard.device_id, target.host_id, target.id, job.bytes});
  }
  std::sort(result.placements.begin(), result.placements.end(),
            [](const auto& left, const auto& right) {
              return std::pair{left.record_id, left.shard_index} <
                     std::pair{right.record_id, right.shard_index};
            });
  result.self_heals_in_place = true;
  return result;
}

bool validate_analysis(const Plan& plan, const FailureSet& failure,
                       const Analysis& analysis) noexcept {
  try {
    return analyze(plan, failure) == analysis;
  } catch (...) {
    return false;
  }
}

MatrixReport analyze_matrix(const MatrixRequest& input) {
  MatrixReport result;
  result.request = input;
  result.request.plan = canonical_plan(input.plan);
  result.error = validate_plan(result.request.plan);
  if (result.error != AnalysisErrc::none) {
    return result;
  }
  if (result.request.cluster_id.empty() || result.request.placement_epoch == 0) {
    result.error = AnalysisErrc::invalid_plan;
    return result;
  }
  if (result.request.policy != Policy::raid5 &&
      result.request.policy != Policy::raid6) {
    result.error = AnalysisErrc::invalid_plan;
    return result;
  }
  const auto hosts = result.request.plan.hosts.size();
  const auto parity = result.request.policy == Policy::raid5 ? 1U : 2U;
  if (hosts <= parity) {
    result.error = AnalysisErrc::invalid_geometry;
    return result;
  }
  bool hot = false;
  bool cold = false;
  for (const auto& record : result.request.plan.records) {
    if (!expected_layout(record, hosts, result.request.policy)) {
      result.error = AnalysisErrc::invalid_geometry;
      return result;
    }
    hot = hot || record.layout == LayoutKind::hot;
    cold = cold || record.layout == LayoutKind::cold;
  }

  std::vector<std::string> host_ids;
  std::vector<std::string> device_ids;
  for (const auto& host_value : result.request.plan.hosts) {
    host_ids.push_back(host_value.id);
  }
  for (const auto& device : result.request.plan.devices) {
    device_ids.push_back(device.id);
  }
  std::size_t scenarios = 0;
  constexpr std::size_t maximum_declared_losses = 2;
  if (!combination_count_within(host_ids.size(), maximum_declared_losses,
                                scenarios) ||
      !combination_count_within(device_ids.size(), maximum_declared_losses,
                                scenarios)) {
    result.error = AnalysisErrc::matrix_too_large;
    return result;
  }
  result.scenarios.reserve(scenarios);
  const auto append = [&](FailureSet failure) {
    result.scenarios.push_back(
        {failure, analyze(result.request.plan, failure)});
  };
  enumerate_failures(FailureKind::host, host_ids, maximum_declared_losses,
                     append);
  enumerate_failures(FailureKind::device, device_ids, maximum_declared_losses,
                     append);

  const bool topology = community_topology(hosts, result.request.policy);
  const bool layouts = hot && cold;
  result.authority.planning_only = !topology;
  result.authority.community_topology_exhausted = topology;
  result.authority.community_layouts_exhausted = topology && layouts;
  result.authority.community_host_losses_exhausted = topology;
  result.authority.community_device_losses_exhausted = topology;
  const bool complete = topology && layouts && !result.scenarios.empty() &&
                        std::all_of(result.scenarios.begin(),
                                    result.scenarios.end(), [](const auto& item) {
                                      return static_cast<bool>(item.analysis);
                                    });
  result.authority.community_runtime_eligible = complete;
  result.authority.community_release_eligible = complete;
  return result;
}

bool validate_matrix_report(const MatrixReport& report) noexcept {
  try {
    return report.schema_version == 1 && analyze_matrix(report.request) == report;
  } catch (...) {
    return false;
  }
}

std::string signing_payload(const MatrixReport& report, Gate gate,
                            std::string_view signer_id) {
  std::ostringstream output;
  output << "{\"certificate_schema_version\":1,\"gate\":\""
         << to_string(gate) << "\",\"signer_id\":";
  json_string(output, signer_id);
  output << ",\"report\":";
  append_report_json(output, report);
  output << '}';
  return output.str();
}

CertificateResult issue_certificate(const MatrixReport& report, Gate gate,
                                    std::string signer_id,
                                    const Signer& signer) {
  CertificateResult result;
  if (gate != Gate::self_healing && gate != Gate::runtime &&
      gate != Gate::release) {
    result.error = AnalysisErrc::invalid_plan;
    return result;
  }
  if (!validate_matrix_report(report)) {
    result.error = AnalysisErrc::invalid_plan;
    return result;
  }
  if (report.authority.planning_only ||
      !report.authority.community_topology_exhausted) {
    result.error = AnalysisErrc::community_topology_required;
    return result;
  }
  if (!report.authority.community_layouts_exhausted ||
      !report.authority.community_host_losses_exhausted ||
      !report.authority.community_device_losses_exhausted) {
    result.error = AnalysisErrc::community_layout_matrix_incomplete;
    return result;
  }
  if ((gate == Gate::runtime &&
       !report.authority.community_runtime_eligible) ||
      (gate == Gate::release &&
       !report.authority.community_release_eligible) ||
      (gate == Gate::self_healing && !all_self_heal(report))) {
    result.error = AnalysisErrc::gate_not_satisfied;
    return result;
  }
  if (signer_id.empty() || !signer) {
    result.error = AnalysisErrc::signer_rejected;
    return result;
  }
  result.certificate.gate = gate;
  result.certificate.signer_id = std::move(signer_id);
  result.certificate.report = report;
  result.certificate.signed_payload = signing_payload(
      result.certificate.report, gate, result.certificate.signer_id);
  result.certificate.signature = signer(result.certificate.signed_payload);
  if (!lowercase_hex(result.certificate.signature, 128)) {
    result.certificate = {};
    result.error = AnalysisErrc::signer_rejected;
  }
  return result;
}

bool certificate_accepts(const SignedCertificate& certificate, Gate gate,
                         const SignatureVerifier& verifier) noexcept {
  try {
    if ((gate != Gate::self_healing && gate != Gate::runtime &&
         gate != Gate::release) ||
        certificate.schema_version != 1 || certificate.gate != gate ||
        certificate.signer_id.empty() || !verifier ||
        !lowercase_hex(certificate.signature, 128) ||
        !validate_matrix_report(certificate.report) ||
        certificate.report.authority.planning_only ||
        !certificate.report.authority.community_topology_exhausted ||
        !certificate.report.authority.community_layouts_exhausted ||
        !certificate.report.authority.community_host_losses_exhausted ||
        !certificate.report.authority.community_device_losses_exhausted ||
        (gate == Gate::runtime &&
         !certificate.report.authority.community_runtime_eligible) ||
        (gate == Gate::release &&
         !certificate.report.authority.community_release_eligible) ||
        (gate == Gate::self_healing && !all_self_heal(certificate.report))) {
      return false;
    }
    const auto expected = signing_payload(certificate.report, gate,
                                          certificate.signer_id);
    return certificate.signed_payload == expected &&
           verifier(certificate.signer_id, certificate.signed_payload,
                    certificate.signature);
  } catch (...) {
    return false;
  }
}

std::string to_json(const Analysis& analysis) {
  std::ostringstream output;
  append_analysis_json(output, analysis);
  output << '\n';
  return output.str();
}

std::string to_json(const MatrixReport& report) {
  std::ostringstream output;
  append_report_json(output, report);
  output << '\n';
  return output.str();
}

std::string to_json(const SignedCertificate& certificate) {
  std::ostringstream output;
  output << "{\"schema_version\":" << certificate.schema_version
         << ",\"gate\":\"" << to_string(certificate.gate)
         << "\",\"signer_id\":";
  json_string(output, certificate.signer_id);
  output << ",\"report\":";
  append_report_json(output, certificate.report);
  output << ",\"signed_payload\":";
  json_string(output, certificate.signed_payload);
  output << ",\"signature\":";
  json_string(output, certificate.signature);
  output << "}\n";
  return output.str();
}

}  // namespace harnessfs::repair
