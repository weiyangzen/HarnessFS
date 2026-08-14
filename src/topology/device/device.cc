#include <harnessfs/topology/device/device.hpp>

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

namespace harnessfs::topology::device {
namespace {

struct CanonicalInput {
  CompileRequest request;
  placement::CompileRequest planner_request;
};

bool add_overflows(std::uint64_t left, std::uint64_t right) {
  return right > std::numeric_limits<std::uint64_t>::max() - left;
}

TopologyErrc canonicalize(const CompileRequest& input,
                          CanonicalInput& output) {
  if (input.hosts.size() < 2) {
    return TopologyErrc::too_few_hosts;
  }
  output.request = input;
  output.planner_request.policy = input.policy;
  std::sort(output.request.hosts.begin(), output.request.hosts.end(),
            [](const auto& left, const auto& right) {
              return left.id < right.id;
            });

  std::set<std::string> host_ids;
  std::set<std::string> device_ids;
  std::uint64_t cluster_usable = 0;
  for (auto& host : output.request.hosts) {
    if (host.id.empty()) {
      return TopologyErrc::empty_host_id;
    }
    if (!host_ids.insert(host.id).second) {
      return TopologyErrc::duplicate_host_id;
    }
    if (host.devices.empty()) {
      return TopologyErrc::host_without_devices;
    }
    std::sort(host.devices.begin(), host.devices.end(),
              [](const auto& left, const auto& right) {
                return left.id < right.id;
              });

    placement::NodeCapacity planner_host;
    planner_host.id = host.id;
    std::uint64_t host_usable = 0;
    for (const auto& device : host.devices) {
      if (device.id.empty()) {
        return TopologyErrc::empty_device_id;
      }
      if (!device_ids.insert(device.id).second) {
        return TopologyErrc::duplicate_device_id;
      }
      if (device.usable_bytes == 0) {
        return TopologyErrc::zero_usable_capacity;
      }
      if (add_overflows(host_usable, device.usable_bytes) ||
          add_overflows(cluster_usable, device.usable_bytes)) {
        return TopologyErrc::capacity_overflow;
      }
      host_usable += device.usable_bytes;
      cluster_usable += device.usable_bytes;
      if (device.eligible) {
        planner_host.devices.push_back({device.id, device.usable_bytes});
      }
    }
    if (planner_host.devices.empty()) {
      return TopologyErrc::host_without_eligible_device;
    }
    output.planner_request.nodes.push_back(std::move(planner_host));
  }
  return TopologyErrc::none;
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

bool add_to(std::uint64_t value, std::uint64_t& total) {
  if (add_overflows(total, value)) {
    return false;
  }
  total += value;
  return true;
}

CompileResult account(const CanonicalInput& canonical,
                      const placement::PlacementTable& certificate) {
  CompileResult result;
  result.report.request = canonical.request;
  result.report.placement_certificate = certificate;
  result.report.schema_version = 1;

  struct InventoryDevice {
    std::string host_id;
    bool eligible{};
  };
  std::map<std::string, InventoryDevice> inventory;
  for (const auto& host : canonical.request.hosts) {
    for (const auto& device : host.devices) {
      inventory.emplace(device.id,
                        InventoryDevice{host.id, device.eligible});
    }
  }

  // Do not rely only on the aggregate planner validator for the two invariants
  // that define this module: one shard per host failure domain and selection
  // of eligible devices only.
  for (const auto& row : certificate.rows) {
    std::set<std::string> row_hosts;
    for (const auto& shard : row.shards) {
      const auto found = inventory.find(shard.device_id);
      if (found == inventory.end() || !found->second.eligible ||
          found->second.host_id != shard.node_id ||
          !row_hosts.insert(shard.node_id).second) {
        result.error = TopologyErrc::accounting_invariant;
        return result;
      }
    }
  }

  std::map<std::string, std::uint64_t> assigned;
  for (const auto& device : certificate.devices) {
    assigned.emplace(device.device_id, device.assigned_bytes);
  }

  for (const auto& host : canonical.request.hosts) {
    HostAccount host_account;
    host_account.host_id = host.id;
    for (const auto& device : host.devices) {
      DeviceAccount device_account;
      device_account.host_id = host.id;
      device_account.device_id = device.id;
      device_account.eligible = device.eligible;
      device_account.capacity.usable_bytes = device.usable_bytes;
      if (device.eligible) {
        const auto found = assigned.find(device.id);
        if (found == assigned.end() || found->second > device.usable_bytes) {
          result.error = TopologyErrc::accounting_invariant;
          return result;
        }
        device_account.capacity.consumed_bytes = found->second;
      } else if (!add_to(device.usable_bytes,
                         result.report.ineligible_stranded_bytes)) {
        result.error = TopologyErrc::capacity_overflow;
        return result;
      }
      device_account.capacity.stranded_bytes =
          device_account.capacity.usable_bytes -
          device_account.capacity.consumed_bytes;

      if (!add_to(device_account.capacity.usable_bytes,
                  host_account.capacity.usable_bytes) ||
          !add_to(device_account.capacity.consumed_bytes,
                  host_account.capacity.consumed_bytes)) {
        result.error = TopologyErrc::capacity_overflow;
        return result;
      }
      result.report.devices.push_back(std::move(device_account));
    }
    host_account.capacity.stranded_bytes =
        host_account.capacity.usable_bytes -
        host_account.capacity.consumed_bytes;
    if (!add_to(host_account.capacity.usable_bytes,
                result.report.capacity.usable_bytes) ||
        !add_to(host_account.capacity.consumed_bytes,
                result.report.capacity.consumed_bytes)) {
      result.error = TopologyErrc::capacity_overflow;
      return result;
    }
    result.report.hosts.push_back(std::move(host_account));
  }
  result.report.capacity.stranded_bytes =
      result.report.capacity.usable_bytes -
      result.report.capacity.consumed_bytes;
  result.report.planner_stranded_bytes =
      certificate.stranded_capacity_bytes;
  if (add_overflows(result.report.planner_stranded_bytes,
                    result.report.ineligible_stranded_bytes) ||
      result.report.capacity.stranded_bytes !=
          result.report.planner_stranded_bytes +
              result.report.ineligible_stranded_bytes ||
      result.report.capacity.consumed_bytes !=
          certificate.physical_capacity_bytes) {
    result.report = {};
    result.error = TopologyErrc::accounting_invariant;
    return result;
  }

  result.report.authority.calculation_only =
      certificate.authority.calculation_only;
  result.report.authority.community_topology_certified =
      placement::community_registry_accepts(certificate);
  result.report.authority.pg_certificate_valid = true;
  return result;
}

}  // namespace

const char* to_string(TopologyErrc error) noexcept {
  switch (error) {
    case TopologyErrc::none: return "none";
    case TopologyErrc::too_few_hosts: return "too_few_hosts";
    case TopologyErrc::empty_host_id: return "empty_host_id";
    case TopologyErrc::empty_device_id: return "empty_device_id";
    case TopologyErrc::duplicate_host_id: return "duplicate_host_id";
    case TopologyErrc::duplicate_device_id: return "duplicate_device_id";
    case TopologyErrc::host_without_devices: return "host_without_devices";
    case TopologyErrc::host_without_eligible_device:
      return "host_without_eligible_device";
    case TopologyErrc::zero_usable_capacity: return "zero_usable_capacity";
    case TopologyErrc::capacity_overflow: return "capacity_overflow";
    case TopologyErrc::planner_rejected: return "planner_rejected";
    case TopologyErrc::invalid_pg_certificate:
      return "invalid_pg_certificate";
    case TopologyErrc::pg_certificate_mismatch:
      return "pg_certificate_mismatch";
    case TopologyErrc::accounting_invariant: return "accounting_invariant";
  }
  return "unknown";
}

CompileResult compile(const CompileRequest& request) {
  CanonicalInput canonical;
  CompileResult result;
  result.error = canonicalize(request, canonical);
  if (result.error != TopologyErrc::none) {
    return result;
  }
  const auto planner = placement::compile(canonical.planner_request);
  if (!planner) {
    result.error = TopologyErrc::planner_rejected;
    result.planner_error = planner.error;
    return result;
  }
  if (!placement::validate(planner.table)) {
    result.error = TopologyErrc::invalid_pg_certificate;
    return result;
  }
  return account(canonical, planner.table);
}

CompileResult audit(
    const CompileRequest& request,
    const placement::PlacementTable& placement_certificate) {
  CanonicalInput canonical;
  CompileResult result;
  result.error = canonicalize(request, canonical);
  if (result.error != TopologyErrc::none) {
    return result;
  }
  const auto expected = placement::compile(canonical.planner_request);
  if (!expected) {
    result.error = TopologyErrc::planner_rejected;
    result.planner_error = expected.error;
    return result;
  }
  if (!placement::validate(placement_certificate)) {
    result.error = TopologyErrc::invalid_pg_certificate;
    return result;
  }
  if (placement_certificate != expected.table) {
    result.error = TopologyErrc::pg_certificate_mismatch;
    return result;
  }
  return account(canonical, placement_certificate);
}

bool validate(const Report& report) noexcept {
  try {
    if (report.schema_version != 1) {
      return false;
    }
    const auto recomputed = audit(report.request, report.placement_certificate);
    return recomputed && recomputed.report == report;
  } catch (...) {
    return false;
  }
}

std::string to_json(const Report& report) {
  std::ostringstream output;
  output << "{\n  \"schema_version\": " << report.schema_version
         << ",\n  \"status\": \"accounted\",\n  \"policy\": \""
         << placement::to_string(report.request.policy)
         << "\",\n  \"authority\": {\"calculation_only\": "
         << boolean(report.authority.calculation_only)
         << ", \"community_topology_certified\": "
         << boolean(report.authority.community_topology_certified)
         << ", \"pg_certificate_valid\": "
         << boolean(report.authority.pg_certificate_valid)
         << "},\n  \"capacity\": {\"usable_bytes\": "
         << report.capacity.usable_bytes << ", \"consumed_bytes\": "
         << report.capacity.consumed_bytes << ", \"stranded_bytes\": "
         << report.capacity.stranded_bytes
         << ", \"planner_stranded_bytes\": "
         << report.planner_stranded_bytes
         << ", \"ineligible_stranded_bytes\": "
         << report.ineligible_stranded_bytes << "},\n";

  output << "  \"host_accounts\": [";
  for (std::size_t index = 0; index != report.hosts.size(); ++index) {
    const auto& host = report.hosts[index];
    output << (index == 0 ? "\n    {" : ",\n    {") << "\"host_id\": ";
    json_string(output, host.host_id);
    output << ", \"usable_bytes\": " << host.capacity.usable_bytes
           << ", \"consumed_bytes\": " << host.capacity.consumed_bytes
           << ", \"stranded_bytes\": " << host.capacity.stranded_bytes
           << '}';
  }
  output << (report.hosts.empty() ? "" : "\n  ") << "],\n";

  output << "  \"device_accounts\": [";
  for (std::size_t index = 0; index != report.devices.size(); ++index) {
    const auto& device = report.devices[index];
    output << (index == 0 ? "\n    {" : ",\n    {") << "\"host_id\": ";
    json_string(output, device.host_id);
    output << ", \"device_id\": ";
    json_string(output, device.device_id);
    output << ", \"eligible\": " << boolean(device.eligible)
           << ", \"usable_bytes\": " << device.capacity.usable_bytes
           << ", \"consumed_bytes\": "
           << device.capacity.consumed_bytes << ", \"stranded_bytes\": "
           << device.capacity.stranded_bytes << '}';
  }
  output << (report.devices.empty() ? "" : "\n  ")
         << "],\n  \"placement_certificate\": "
         << placement::to_json(report.placement_certificate) << "}\n";
  return output.str();
}

}  // namespace harnessfs::topology::device
