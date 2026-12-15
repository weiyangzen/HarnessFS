#include <harnessfs/topology/device/device.hpp>

#include <harnessfs/format/v2.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace harnessfs::topology::device {
namespace {

struct EligibleDeviceEntry {
  std::string host_id;
  std::string device_id;
  std::uint64_t usable_bytes{};
};

struct EligibleHostEntry {
  std::string host_id;
  std::uint64_t usable_bytes{};
};

struct CanonicalInput {
  CompileRequest request;
  std::vector<EligibleHostEntry> eligible_hosts;
  std::vector<EligibleDeviceEntry> eligible_devices;
};

bool add_overflows(std::uint64_t left, std::uint64_t right) {
  return right > std::numeric_limits<std::uint64_t>::max() - left;
}

bool mul_overflows(std::uint64_t left, std::uint64_t right) {
  return right != 0 && left > std::numeric_limits<std::uint64_t>::max() / right;
}

TopologyErrc canonicalize(const CompileRequest& input,
                          CanonicalInput& output) {
  if (input.hosts.size() < 2) {
    return TopologyErrc::too_few_hosts;
  }
  output = {};
  output.request = input;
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

    std::uint64_t host_usable = 0;
    std::uint64_t host_eligible_usable = 0;
    bool has_eligible = false;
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
        has_eligible = true;
        host_eligible_usable += device.usable_bytes;
        output.eligible_devices.push_back(
            {host.id, device.id, device.usable_bytes});
      }
    }
    if (!has_eligible) {
      return TopologyErrc::host_without_eligible_device;
    }
    output.eligible_hosts.push_back({host.id, host_eligible_usable});
  }
  std::sort(output.eligible_devices.begin(), output.eligible_devices.end(),
            [](const auto& left, const auto& right) {
              return std::tie(left.host_id, left.device_id) <
                     std::tie(right.host_id, right.device_id);
            });
  return TopologyErrc::none;
}

const char* policy_to_string(platform::ports::PlacementPolicy policy) noexcept {
  switch (policy) {
    case platform::ports::PlacementPolicy::unspecified: return "unspecified";
    case platform::ports::PlacementPolicy::raid5: return "raid5";
    case platform::ports::PlacementPolicy::raid6: return "raid6";
    case platform::ports::PlacementPolicy::product_raid: return "product_raid";
  }
  return "unknown";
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

void json_digest(std::ostringstream& output,
                 const platform::ports::Digest256& digest) {
  constexpr char digits[] = "0123456789abcdef";
  output << '"';
  for (const auto byte : digest) {
    output << digits[(byte >> 4U) & 0x0fU] << digits[byte & 0x0fU];
  }
  output << '"';
}

std::string placement_spec_to_json(
    const platform::ports::PlacementTableSpec& spec) {
  std::ostringstream output;
  output << "{\"schema_version\": " << spec.schema_version
         << ", \"policy\": \"" << policy_to_string(spec.policy)
         << "\", \"k\": " << static_cast<unsigned>(spec.k)
         << ", \"m\": " << static_cast<unsigned>(spec.m)
         << ", \"width\": " << static_cast<unsigned>(spec.width)
         << ", \"map_generation\": " << spec.map_generation
         << ", \"map_identity\": ";
  json_digest(output, spec.map_identity);
  output << ", \"required_format_features\": " << spec.required_format_features
         << ", \"node_loads\": [";
  for (std::size_t i = 0; i != spec.nodes.size(); ++i) {
    const auto& n = spec.nodes[i];
    if (i != 0) output << ", ";
    output << "{\"node_id\": ";
    json_string(output, n.node_id);
    output << ", \"capacity_bytes\": " << n.capacity_bytes
           << ", \"assigned_bytes\": " << n.assigned_bytes << '}';
  }
  output << "], \"device_loads\": [";
  for (std::size_t i = 0; i != spec.devices.size(); ++i) {
    const auto& d = spec.devices[i];
    if (i != 0) output << ", ";
    output << "{\"node_id\": ";
    json_string(output, d.node_id);
    output << ", \"device_id\": ";
    json_string(output, d.device_id);
    output << ", \"capacity_bytes\": " << d.capacity_bytes
           << ", \"assigned_bytes\": " << d.assigned_bytes << '}';
  }
  output << "], \"rows\": [";
  for (std::size_t i = 0; i != spec.rows.size(); ++i) {
    const auto& r = spec.rows[i];
    if (i != 0) output << ", ";
    output << "{\"pg_index\": " << r.pg_index
           << ", \"shard_capacity_bytes\": " << r.shard_capacity_bytes
           << ", \"targets\": [";
    for (std::size_t j = 0; j != r.targets.size(); ++j) {
      const auto& t = r.targets[j];
      if (j != 0) output << ", ";
      output << "{\"shard_index\": " << static_cast<unsigned>(t.shard_index)
             << ", \"node_identity\": ";
      json_string(output, t.node_identity);
      output << ", \"device_identity\": ";
      json_string(output, t.device_identity);
      output << '}';
    }
    output << "]}";
  }
  output << "]}";
  return output.str();
}

bool valid_policy_for_request(platform::ports::PlacementPolicy policy,
                              std::size_t host_count) noexcept {
  switch (policy) {
    case platform::ports::PlacementPolicy::raid5: return host_count >= 2;
    case platform::ports::PlacementPolicy::raid6: return host_count >= 3;
    case platform::ports::PlacementPolicy::product_raid: return host_count >= 2;
    case platform::ports::PlacementPolicy::unspecified:
    default: return false;
  }
}

bool is_community_certified(
    const platform::ports::PlacementTableSpec& spec) noexcept {
  return spec.nodes.size() >= 2 && spec.nodes.size() <= 4 &&
         spec.width == spec.nodes.size() &&
         ((spec.policy == platform::ports::PlacementPolicy::raid5 &&
           spec.m == 1) ||
          (spec.policy == platform::ports::PlacementPolicy::raid6 &&
           spec.m == 2)) &&
         (spec.required_format_features & ~format::kCommunityV2FullMask) == 0 &&
         spec.k >= 1 && spec.k <= 4 &&
         static_cast<std::uint16_t>(spec.k) + spec.m == spec.width;
}

CompileResult account(const CanonicalInput& canonical,
                      const platform::ports::PlacementTableSpec& certificate) {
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

  std::map<std::string, std::uint64_t> observed_devices;
  std::map<std::string, std::uint64_t> observed_nodes;
  std::uint64_t observed_physical = 0;
  for (const auto& row : certificate.rows) {
    std::set<std::string> row_hosts;
    for (const auto& target : row.targets) {
      const auto found = inventory.find(target.device_identity);
      if (found == inventory.end() || !found->second.eligible ||
          found->second.host_id != target.node_identity ||
          !row_hosts.insert(target.node_identity).second) {
        result.report = {};
        result.error = TopologyErrc::accounting_invariant;
        return result;
      }
      if (!add_to(row.shard_capacity_bytes,
                  observed_devices[target.device_identity]) ||
          !add_to(row.shard_capacity_bytes,
                  observed_nodes[target.node_identity])) {
        result.report = {};
        result.error = TopologyErrc::capacity_overflow;
        return result;
      }
    }
    if (mul_overflows(row.shard_capacity_bytes, certificate.width) ||
        !add_to(row.shard_capacity_bytes * certificate.width,
                observed_physical)) {
      result.report = {};
      result.error = TopologyErrc::capacity_overflow;
      return result;
    }
  }

  std::map<std::string, std::uint64_t> assigned;
  for (const auto& device : certificate.devices) {
    assigned.emplace(device.device_id, device.assigned_bytes);
  }
  std::map<std::string, std::uint64_t> assigned_nodes;
  for (const auto& node : certificate.nodes) {
    assigned_nodes.emplace(node.node_id, node.assigned_bytes);
  }

  std::uint64_t eligible_usable = 0;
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
        if (found == assigned.end() || found->second > device.usable_bytes ||
            observed_devices[device.id] != found->second) {
          result.report = {};
          result.error = TopologyErrc::accounting_invariant;
          return result;
        }
        if (!add_to(device.usable_bytes, eligible_usable)) {
          result.report = {};
          result.error = TopologyErrc::capacity_overflow;
          return result;
        }
        device_account.capacity.consumed_bytes = found->second;
      } else if (!add_to(device.usable_bytes,
                         result.report.ineligible_stranded_bytes)) {
        result.report = {};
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
        result.report = {};
        result.error = TopologyErrc::capacity_overflow;
        return result;
      }
      result.report.devices.push_back(std::move(device_account));
    }
    const auto found_node = assigned_nodes.find(host.id);
    if (found_node == assigned_nodes.end() ||
        found_node->second != host_account.capacity.consumed_bytes ||
        observed_nodes[host.id] != found_node->second) {
      result.report = {};
      result.error = TopologyErrc::accounting_invariant;
      return result;
    }
    host_account.capacity.stranded_bytes =
        host_account.capacity.usable_bytes -
        host_account.capacity.consumed_bytes;
    if (!add_to(host_account.capacity.usable_bytes,
                result.report.capacity.usable_bytes) ||
        !add_to(host_account.capacity.consumed_bytes,
                result.report.capacity.consumed_bytes)) {
      result.report = {};
      result.error = TopologyErrc::capacity_overflow;
      return result;
    }
    result.report.hosts.push_back(std::move(host_account));
  }
  result.report.capacity.stranded_bytes =
      result.report.capacity.usable_bytes -
      result.report.capacity.consumed_bytes;
  if (result.report.capacity.consumed_bytes != observed_physical ||
      result.report.capacity.consumed_bytes > eligible_usable) {
    result.report = {};
    result.error = TopologyErrc::accounting_invariant;
    return result;
  }
  result.report.planner_stranded_bytes =
      eligible_usable - result.report.capacity.consumed_bytes;
  if (add_overflows(result.report.planner_stranded_bytes,
                    result.report.ineligible_stranded_bytes) ||
      result.report.capacity.stranded_bytes !=
          result.report.planner_stranded_bytes +
              result.report.ineligible_stranded_bytes) {
    result.report = {};
    result.error = TopologyErrc::accounting_invariant;
    return result;
  }

  const bool community_certified = is_community_certified(certificate);
  result.report.authority.community_topology_certified = community_certified;
  result.report.authority.calculation_only = !community_certified;
  result.report.authority.pg_certificate_valid = true;
  return result;
}

CompileResult audit_impl(
    const CompileRequest& request,
    const platform::ports::PlacementTableSpec& spec,
    const platform::ports::PlacementResolverPort* resolver) {
  CanonicalInput canonical;
  CompileResult result;
  result.error = canonicalize(request, canonical);
  if (result.error != TopologyErrc::none) return result;
  if (!valid_policy_for_request(canonical.request.policy,
                                canonical.request.hosts.size())) {
    result.error = TopologyErrc::planner_rejected;
    result.planner_error = platform::ports::PortErrc::invalid_argument;
    return result;
  }
  if (spec.schema_version != 1) {
    result.error = TopologyErrc::invalid_pg_certificate;
    result.planner_error = platform::ports::PortErrc::invalid_argument;
    return result;
  }
  if ((spec.required_format_features & format::kRetiredV21FeatureBits) != 0) {
    result.error = TopologyErrc::invalid_pg_certificate;
    result.planner_error = platform::ports::PortErrc::unsupported_feature;
    return result;
  }
  const auto spec_status = platform::ports::validate_placement_table_spec(spec);
  if (!spec_status.ok()) {
    result.error = TopologyErrc::invalid_pg_certificate;
    result.planner_error = spec_status.error().code;
    return result;
  }
  if (spec.policy != canonical.request.policy ||
      spec.width > canonical.eligible_hosts.size() ||
      spec.nodes.size() != canonical.eligible_hosts.size() ||
      spec.devices.size() != canonical.eligible_devices.size()) {
    result.error = TopologyErrc::pg_certificate_mismatch;
    return result;
  }
  for (std::size_t i = 0; i != canonical.eligible_hosts.size(); ++i) {
    const auto& exp = canonical.eligible_hosts[i];
    const auto& got = spec.nodes[i];
    if (got.node_id != exp.host_id || got.capacity_bytes != exp.usable_bytes) {
      result.error = TopologyErrc::pg_certificate_mismatch;
      return result;
    }
    if (got.assigned_bytes > got.capacity_bytes) {
      result.error = TopologyErrc::invalid_pg_certificate;
      result.planner_error = platform::ports::PortErrc::invalid_argument;
      return result;
    }
  }
  for (std::size_t i = 0; i != canonical.eligible_devices.size(); ++i) {
    const auto& exp = canonical.eligible_devices[i];
    const auto& got = spec.devices[i];
    if (got.node_id != exp.host_id || got.device_id != exp.device_id ||
        got.capacity_bytes != exp.usable_bytes) {
      result.error = TopologyErrc::pg_certificate_mismatch;
      return result;
    }
    if (got.assigned_bytes > got.capacity_bytes) {
      result.error = TopologyErrc::invalid_pg_certificate;
      result.planner_error = platform::ports::PortErrc::invalid_argument;
      return result;
    }
  }
  if (resolver != nullptr) {
    const auto st = resolver->validate_table(spec);
    if (!st.ok()) {
      result.error = TopologyErrc::planner_rejected;
      result.planner_error = st.error().code;
      return result;
    }
  }
  const platform::ports::PlacementTableView view{
      spec.map_generation, spec.map_identity, spec.rows};
  for (const auto& row : spec.rows) {
    const platform::ports::FailureDomainCheckRequest dom_req{row.targets, spec.m};
    const auto dom_st = platform::ports::verify_failure_domain_isolation(dom_req);
    if (!dom_st.ok()) {
      result.error = TopologyErrc::invalid_pg_certificate;
      result.planner_error = dom_st.error().code;
      return result;
    }
    if (resolver != nullptr) {
      const auto rdom = resolver->verify_domain_isolation(dom_req);
      if (!rdom.ok()) {
        result.error = TopologyErrc::planner_rejected;
        result.planner_error = rdom.error().code;
        return result;
      }
      const auto looked = resolver->lookup_pg(
          view, row.pg_index, spec.map_generation, spec.map_identity);
      if (!looked.has_value()) {
        result.error = TopologyErrc::planner_rejected;
        result.planner_error = looked.error().code;
        return result;
      }
      const auto& d = looked.value();
      if (!d.found || d.pg_index != row.pg_index ||
          d.map_generation != spec.map_generation ||
          d.map_identity != spec.map_identity ||
          d.shard_capacity_bytes != row.shard_capacity_bytes ||
          d.targets != row.targets) {
        result.error = TopologyErrc::pg_certificate_mismatch;
        return result;
      }
    }
  }
  return account(canonical, spec);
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

CompileResult audit(
    const CompileRequest& request,
    const platform::ports::PlacementTableSpec& placement_certificate,
    const platform::ports::PlacementResolverPort& resolver) {
  return audit_impl(request, placement_certificate, &resolver);
}

CompileResult audit(
    const CompileRequest& request,
    const platform::ports::PlacementTableSpec& placement_certificate) {
  return audit_impl(request, placement_certificate, nullptr);
}

bool validate(const Report& report,
              const platform::ports::PlacementResolverPort* resolver) noexcept {
  try {
    if (report.schema_version != 1) {
      return false;
    }
    const auto recomputed =
        resolver != nullptr
            ? audit(report.request, report.placement_certificate, *resolver)
            : audit(report.request, report.placement_certificate);
    return recomputed && recomputed.report == report;
  } catch (...) {
    return false;
  }
}

std::string to_json(const Report& report) {
  std::ostringstream output;
  output << "{\n  \"schema_version\": " << report.schema_version
         << ",\n  \"status\": \"accounted\",\n  \"policy\": \""
         << policy_to_string(report.request.policy)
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
         << placement_spec_to_json(report.placement_certificate) << "}\n";
  return output.str();
}

}  // namespace harnessfs::topology::device
