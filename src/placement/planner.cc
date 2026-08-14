#include <harnessfs/placement/planner.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::placement {
namespace {

constexpr std::uint64_t kMaximumRows = 4'000'000;

struct Product128 {
  std::uint64_t high{};
  std::uint64_t low{};
};

struct Division128 {
  std::uint64_t quotient{};
  std::uint64_t remainder{};
  bool overflow{};
};

Product128 multiply(std::uint64_t left, std::uint64_t right) {
  constexpr std::uint64_t mask = 0xffff'ffffU;
  const auto left_low = left & mask;
  const auto left_high = left >> 32U;
  const auto right_low = right & mask;
  const auto right_high = right >> 32U;
  const auto low_low = left_low * right_low;
  const auto low_high = left_low * right_high;
  const auto high_low = left_high * right_low;
  const auto high_high = left_high * right_high;
  const auto middle = (low_low >> 32U) + (low_high & mask) +
                      (high_low & mask);
  return {high_high + (low_high >> 32U) + (high_low >> 32U) +
              (middle >> 32U),
          (middle << 32U) | (low_low & mask)};
}

Division128 divide(Product128 product, std::uint64_t divisor) {
  Division128 result;
  for (int bit = 127; bit >= 0; --bit) {
    const bool carry = (result.remainder >> 63U) != 0;
    const auto input_bit =
        bit >= 64 ? (product.high >> (bit - 64)) & 1U
                  : (product.low >> bit) & 1U;
    result.remainder = (result.remainder << 1U) | input_bit;
    if (carry || result.remainder >= divisor) {
      result.remainder -= divisor;
      if (bit >= 64) {
        result.overflow = true;
      } else {
        result.quotient |= std::uint64_t{1} << bit;
      }
    }
  }
  return result;
}

struct CanonicalDevice {
  std::string id;
  std::uint64_t capacity{};
  std::uint64_t target{};
  std::uint64_t remaining{};
};

struct CanonicalNode {
  std::string id;
  std::uint64_t capacity{};
  std::uint64_t target{};
  std::vector<CanonicalDevice> devices;
};

struct BaseRow {
  std::uint64_t bytes{};
  std::vector<std::size_t> nodes;
};

bool add_overflows(std::uint64_t left, std::uint64_t right) {
  return right > std::numeric_limits<std::uint64_t>::max() - left;
}

Geometry geometry_for(std::size_t nodes, Policy policy) {
  if (nodes < 2) {
    return {};
  }
  if (policy == Policy::raid5) {
    const auto k = static_cast<std::uint8_t>(std::min<std::size_t>(4, nodes - 1));
    return {k, 1, static_cast<std::uint8_t>(k + 1)};
  }
  if (policy == Policy::raid6 && nodes >= 3) {
    const auto k = static_cast<std::uint8_t>(std::min<std::size_t>(4, nodes - 2));
    return {k, 2, static_cast<std::uint8_t>(k + 2)};
  }
  return {};
}

bool known_geometry(std::size_t nodes, Policy policy,
                    const Geometry& geometry) {
  return geometry == geometry_for(nodes, policy) && geometry.k >= 1 &&
         geometry.k <= 4 && geometry.m >= 1 && geometry.m <= 2 &&
         geometry.width == geometry.k + geometry.m && geometry.width <= 6;
}

bool community_geometry(std::size_t nodes, Policy policy,
                        const Geometry& geometry) {
  return nodes >= 2 && nodes <= 4 && geometry.width == nodes &&
         known_geometry(nodes, policy, geometry);
}

std::uint64_t waterline(const std::vector<CanonicalNode>& nodes,
                        std::uint8_t width, bool& overflow) {
  std::uint64_t total = 0;
  for (const auto& node : nodes) {
    if (add_overflows(total, node.capacity)) {
      overflow = true;
      return 0;
    }
    total += node.capacity;
  }
  std::uint64_t low = 0;
  std::uint64_t high = total / width;
  while (low < high) {
    const auto middle = low + (high - low) / 2 + 1;
    std::uint64_t supplied = 0;
    for (const auto& node : nodes) {
      supplied += std::min(node.capacity, middle);
    }
    if (supplied >= static_cast<std::uint64_t>(width) * middle) {
      low = middle;
    } else {
      high = middle - 1;
    }
  }
  return low;
}

void remove_rounding_excess(std::vector<CanonicalNode>& nodes,
                            std::uint64_t waterline,
                            std::uint8_t width) {
  std::uint64_t sum = 0;
  for (auto& node : nodes) {
    node.target = std::min(node.capacity, waterline);
    sum += node.target;
  }
  auto excess = sum - waterline * width;
  std::vector<std::size_t> order(nodes.size());
  std::iota(order.begin(), order.end(), 0);
  std::stable_sort(order.begin(), order.end(), [&](auto left, auto right) {
    if (nodes[left].target != nodes[right].target) {
      return nodes[left].target > nodes[right].target;
    }
    return nodes[left].id < nodes[right].id;
  });
  for (const auto index : order) {
    if (excess == 0) {
      break;
    }
    if (nodes[index].target > 0) {
      --nodes[index].target;
      --excess;
    }
  }
}

void apportion_devices(CanonicalNode& node) {
  struct Remainder {
    std::size_t index{};
    std::uint64_t value{};
  };
  std::vector<Remainder> remainders;
  remainders.reserve(node.devices.size());
  std::uint64_t assigned = 0;
  for (std::size_t index = 0; index != node.devices.size(); ++index) {
    auto& device = node.devices[index];
    const auto division =
        divide(multiply(node.target, device.capacity), node.capacity);
    device.target = division.quotient;
    assigned += device.target;
    remainders.push_back({index, division.remainder});
  }
  std::stable_sort(remainders.begin(), remainders.end(),
                   [&](const auto& left, const auto& right) {
                     if (left.value != right.value) {
                       return left.value > right.value;
                     }
                     return node.devices[left.index].id <
                            node.devices[right.index].id;
                   });
  auto missing = node.target - assigned;
  for (std::size_t index = 0; index != missing; ++index) {
    ++node.devices[remainders[index].index].target;
  }
  for (auto& device : node.devices) {
    device.remaining = device.target;
  }
}

std::vector<BaseRow> decompose_nodes(const std::vector<CanonicalNode>& nodes,
                                     std::uint64_t waterline,
                                     std::uint8_t width) {
  std::vector<std::uint64_t> breakpoints{0, waterline};
  std::vector<std::uint64_t> prefix{0};
  prefix.reserve(nodes.size() + 1);
  std::uint64_t cumulative = 0;
  for (const auto& node : nodes) {
    cumulative += node.target;
    prefix.push_back(cumulative);
    const auto point = static_cast<std::uint64_t>(cumulative % waterline);
    if (point != 0) {
      breakpoints.push_back(point);
    }
  }
  std::sort(breakpoints.begin(), breakpoints.end());
  breakpoints.erase(std::unique(breakpoints.begin(), breakpoints.end()),
                    breakpoints.end());

  std::vector<BaseRow> result;
  result.reserve(breakpoints.size() - 1);
  for (std::size_t part = 0; part + 1 != breakpoints.size(); ++part) {
    BaseRow row;
    row.bytes = breakpoints[part + 1] - breakpoints[part];
    row.nodes.reserve(width);
    for (std::uint8_t shard = 0; shard != width; ++shard) {
      const auto point = breakpoints[part] +
                         static_cast<std::uint64_t>(shard) * waterline;
      const auto iterator = std::upper_bound(prefix.begin(), prefix.end(), point);
      row.nodes.push_back(
          static_cast<std::size_t>(iterator - prefix.begin() - 1));
    }
    result.push_back(std::move(row));
  }
  return result;
}

std::size_t next_device(const CanonicalNode& node) {
  for (std::size_t index = 0; index != node.devices.size(); ++index) {
    if (node.devices[index].remaining != 0) {
      return index;
    }
  }
  return node.devices.size();
}

bool emit_rotations(std::vector<PlacementGroupRow>& rows,
                    const std::vector<std::size_t>& selected_nodes,
                    const std::vector<std::size_t>& selected_devices,
                    std::uint64_t bytes,
                    const std::vector<CanonicalNode>& nodes) {
  const auto width = selected_nodes.size();
  const auto quotient = bytes / width;
  const auto remainder = static_cast<std::size_t>(bytes % width);
  for (std::size_t rotation = 0; rotation != width; ++rotation) {
    const auto part = quotient + (rotation < remainder ? 1 : 0);
    if (part == 0) {
      continue;
    }
    if (rows.size() >= kMaximumRows) {
      return false;
    }
    PlacementGroupRow row;
    row.pg_index = static_cast<std::uint32_t>(rows.size());
    row.shard_capacity_bytes = part;
    row.shards.reserve(width);
    for (std::size_t shard = 0; shard != width; ++shard) {
      const auto selected = (shard + rotation) % width;
      const auto node_index = selected_nodes[selected];
      const auto device_index = selected_devices[selected];
      row.shards.push_back(
          {static_cast<std::uint8_t>(shard), nodes[node_index].id,
           nodes[node_index].devices[device_index].id});
    }
    rows.push_back(std::move(row));
  }
  return true;
}

bool attach_devices(std::vector<CanonicalNode>& nodes,
                    const std::vector<BaseRow>& base_rows,
                    std::vector<PlacementGroupRow>& rows) {
  for (const auto& base : base_rows) {
    auto remaining = base.bytes;
    while (remaining != 0) {
      std::vector<std::size_t> devices;
      devices.reserve(base.nodes.size());
      auto chunk = remaining;
      for (const auto node_index : base.nodes) {
        const auto device_index = next_device(nodes[node_index]);
        if (device_index == nodes[node_index].devices.size()) {
          return false;
        }
        devices.push_back(device_index);
        chunk = std::min(
            chunk, nodes[node_index].devices[device_index].remaining);
      }
      if (chunk == 0 ||
          !emit_rotations(rows, base.nodes, devices, chunk, nodes)) {
        return false;
      }
      for (std::size_t index = 0; index != base.nodes.size(); ++index) {
        nodes[base.nodes[index]].devices[devices[index]].remaining -= chunk;
      }
      remaining -= chunk;
    }
  }
  return true;
}

std::uint64_t device_error(const CanonicalNode& node,
                           const CanonicalDevice& device) {
  const auto ideal =
      divide(multiply(node.target, device.capacity), node.capacity);
  return ideal.remainder == 0 && device.target == ideal.quotient ? 0 : 1;
}

Authority authority_for(std::size_t nodes, Policy policy,
                        const Geometry& geometry) {
  Authority authority;
  if (community_geometry(nodes, policy, geometry)) {
    authority.calculation_only = false;
    authority.community_membership_registry = true;
    authority.community_runtime_certified = true;
    authority.community_release_certified = true;
  }
  // Service, metadata HA, and grouped repair-flow certification require
  // evidence outside this capacity table and are never inferred here.
  return authority;
}

bool expected_authority(const PlacementTable& table) {
  return table.authority ==
         authority_for(table.nodes.size(), table.policy, table.geometry);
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

}  // namespace

const char* to_string(Policy policy) noexcept {
  switch (policy) {
    case Policy::raid5: return "raid5";
    case Policy::raid6: return "raid6";
  }
  return "unknown";
}

const char* to_string(PlanErrc error) noexcept {
  switch (error) {
    case PlanErrc::none: return "none";
    case PlanErrc::too_few_nodes: return "too_few_nodes";
    case PlanErrc::policy_unavailable: return "policy_unavailable";
    case PlanErrc::empty_node_id: return "empty_node_id";
    case PlanErrc::empty_device_id: return "empty_device_id";
    case PlanErrc::duplicate_node_id: return "duplicate_node_id";
    case PlanErrc::duplicate_device_id: return "duplicate_device_id";
    case PlanErrc::node_without_devices: return "node_without_devices";
    case PlanErrc::zero_device_capacity: return "zero_device_capacity";
    case PlanErrc::capacity_overflow: return "capacity_overflow";
    case PlanErrc::table_too_large: return "table_too_large";
    case PlanErrc::internal_invariant: return "internal_invariant";
  }
  return "unknown";
}

CompileResult compile(const CompileRequest& request) {
  CompileResult result;
  if (request.nodes.size() < 2) {
    result.error = PlanErrc::too_few_nodes;
    return result;
  }
  result.table.geometry = geometry_for(request.nodes.size(), request.policy);
  if (result.table.geometry.width == 0) {
    result.error = PlanErrc::policy_unavailable;
    return result;
  }

  std::set<std::string> node_ids;
  std::set<std::string> device_ids;
  std::vector<CanonicalNode> nodes;
  nodes.reserve(request.nodes.size());
  for (const auto& input_node : request.nodes) {
    if (input_node.id.empty()) {
      result.error = PlanErrc::empty_node_id;
      return result;
    }
    if (!node_ids.insert(input_node.id).second) {
      result.error = PlanErrc::duplicate_node_id;
      return result;
    }
    if (input_node.devices.empty()) {
      result.error = PlanErrc::node_without_devices;
      return result;
    }
    CanonicalNode node;
    node.id = input_node.id;
    for (const auto& input_device : input_node.devices) {
      if (input_device.id.empty()) {
        result.error = PlanErrc::empty_device_id;
        return result;
      }
      if (!device_ids.insert(input_device.id).second) {
        result.error = PlanErrc::duplicate_device_id;
        return result;
      }
      if (input_device.capacity_bytes == 0) {
        result.error = PlanErrc::zero_device_capacity;
        return result;
      }
      if (add_overflows(node.capacity, input_device.capacity_bytes)) {
        result.error = PlanErrc::capacity_overflow;
        return result;
      }
      node.capacity += input_device.capacity_bytes;
      node.devices.push_back({input_device.id, input_device.capacity_bytes});
    }
    std::sort(node.devices.begin(), node.devices.end(),
              [](const auto& left, const auto& right) {
                return left.id < right.id;
              });
    nodes.push_back(std::move(node));
  }
  std::sort(nodes.begin(), nodes.end(), [](const auto& left, const auto& right) {
    return left.id < right.id;
  });

  bool overflow = false;
  const auto line = waterline(nodes, result.table.geometry.width, overflow);
  if (overflow) {
    result.error = PlanErrc::capacity_overflow;
    return result;
  }
  if (line == 0) {
    result.error = PlanErrc::internal_invariant;
    return result;
  }
  remove_rounding_excess(nodes, line, result.table.geometry.width);
  for (auto& node : nodes) {
    apportion_devices(node);
  }
  const auto base_rows = decompose_nodes(nodes, line, result.table.geometry.width);

  result.table.schema_version = 1;
  result.table.policy = request.policy;
  result.table.shard_waterline_bytes = line;
  std::uint64_t raw = 0;
  std::uint64_t assigned = 0;
  for (const auto& node : nodes) {
    if (add_overflows(raw, node.capacity) ||
        add_overflows(assigned, node.target)) {
      result.error = PlanErrc::capacity_overflow;
      result.table = {};
      return result;
    }
    raw += node.capacity;
    assigned += node.target;
  }
  result.table.physical_capacity_bytes =
      line * result.table.geometry.width;
  result.table.logical_capacity_bytes = line * result.table.geometry.k;
  result.table.stranded_capacity_bytes = raw - assigned;
  result.table.authority =
      authority_for(nodes.size(), request.policy, result.table.geometry);

  if (!attach_devices(nodes, base_rows, result.table.rows)) {
    result.error = result.table.rows.size() >= kMaximumRows
                       ? PlanErrc::table_too_large
                       : PlanErrc::internal_invariant;
    result.table = {};
    return result;
  }

  for (const auto& node : nodes) {
    result.table.nodes.push_back({node.id, node.capacity, node.target});
    const auto expected = std::min(node.capacity, line);
    const auto node_error = expected > node.target ? expected - node.target
                                                   : node.target - expected;
    result.table.maximum_node_target_error_bytes =
        std::max(result.table.maximum_node_target_error_bytes, node_error);
    for (const auto& device : node.devices) {
      result.table.devices.push_back(
          {node.id, device.id, device.capacity, device.target});
      result.table.maximum_device_proportional_error_bytes = std::max(
          result.table.maximum_device_proportional_error_bytes,
          device_error(node, device));
    }
  }
  result.table.maximum_load_skew_bytes =
      std::max(result.table.maximum_node_target_error_bytes,
               result.table.maximum_device_proportional_error_bytes);
  if (!validate(result.table)) {
    result.table = {};
    result.error = PlanErrc::internal_invariant;
  }
  return result;
}

bool validate(const PlacementTable& table) noexcept {
  try {
    if (table.schema_version != 1 || table.nodes.size() < 2 ||
        !known_geometry(table.nodes.size(), table.policy, table.geometry) ||
        table.shard_waterline_bytes == 0 || table.rows.empty() ||
        table.rows.size() > kMaximumRows || !expected_authority(table)) {
      return false;
    }
    std::map<std::string, NodeLoad> nodes;
    std::map<std::string, DeviceLoad> devices;
    std::map<std::string, std::uint64_t> node_sums;
    std::map<std::string, std::uint64_t> device_sums;
    std::string prior_node;
    for (const auto& node : table.nodes) {
      if (node.node_id.empty() || node.capacity_bytes == 0 ||
          (!prior_node.empty() && prior_node >= node.node_id) ||
          !nodes.emplace(node.node_id, node).second) {
        return false;
      }
      prior_node = node.node_id;
    }
    std::pair<std::string, std::string> prior_device;
    for (const auto& device : table.devices) {
      if (device.node_id.empty() || device.device_id.empty() ||
          device.capacity_bytes == 0 ||
          device.assigned_bytes > device.capacity_bytes ||
          !nodes.contains(device.node_id) ||
          ((!prior_device.first.empty()) &&
           prior_device >= std::pair{device.node_id, device.device_id}) ||
          !devices.emplace(device.device_id, device).second) {
        return false;
      }
      prior_device = {device.node_id, device.device_id};
      auto& capacity = node_sums[device.node_id];
      auto& load = device_sums[device.node_id];
      if (add_overflows(capacity, device.capacity_bytes) ||
          add_overflows(load, device.assigned_bytes)) {
        return false;
      }
      capacity += device.capacity_bytes;
      load += device.assigned_bytes;
    }
    for (const auto& [id, node] : nodes) {
      if (node_sums[id] != node.capacity_bytes ||
          device_sums[id] != node.assigned_bytes) {
        return false;
      }
    }

    std::vector<CanonicalNode> expected_nodes;
    expected_nodes.reserve(table.nodes.size());
    for (const auto& node : table.nodes) {
      CanonicalNode expected;
      expected.id = node.node_id;
      expected.capacity = node.capacity_bytes;
      for (const auto& device : table.devices) {
        if (device.node_id == node.node_id) {
          expected.devices.push_back(
              {device.device_id, device.capacity_bytes});
        }
      }
      if (expected.devices.empty()) {
        return false;
      }
      expected_nodes.push_back(std::move(expected));
    }
    bool waterline_overflow = false;
    const auto expected_waterline =
        waterline(expected_nodes, table.geometry.width, waterline_overflow);
    if (waterline_overflow ||
        expected_waterline != table.shard_waterline_bytes) {
      return false;
    }
    remove_rounding_excess(expected_nodes, expected_waterline,
                           table.geometry.width);
    for (auto& node : expected_nodes) {
      apportion_devices(node);
      if (nodes.at(node.id).assigned_bytes != node.target) {
        return false;
      }
      for (const auto& device : node.devices) {
        if (devices.at(device.id).assigned_bytes != device.target) {
          return false;
        }
      }
    }

    std::map<std::string, std::uint64_t> observed_devices;
    std::map<std::string, std::uint64_t> observed_nodes;
    std::uint64_t observed_physical = 0;
    for (std::size_t index = 0; index != table.rows.size(); ++index) {
      const auto& row = table.rows[index];
      if (row.pg_index != index || row.shard_capacity_bytes == 0 ||
          row.shards.size() != table.geometry.width) {
        return false;
      }
      std::set<std::string> row_nodes;
      std::array<bool, 6> shard_indexes{};
      for (const auto& shard : row.shards) {
        if (shard.shard_index >= table.geometry.width ||
            shard_indexes[shard.shard_index] ||
            !row_nodes.insert(shard.node_id).second) {
          return false;
        }
        shard_indexes[shard.shard_index] = true;
        const auto device = devices.find(shard.device_id);
        if (device == devices.end() ||
            device->second.node_id != shard.node_id) {
          return false;
        }
        auto& observed_device = observed_devices[shard.device_id];
        auto& observed_node = observed_nodes[shard.node_id];
        if (add_overflows(observed_device, row.shard_capacity_bytes) ||
            add_overflows(observed_node, row.shard_capacity_bytes)) {
          return false;
        }
        observed_device += row.shard_capacity_bytes;
        observed_node += row.shard_capacity_bytes;
      }
      if (row.shard_capacity_bytes >
          (std::numeric_limits<std::uint64_t>::max() - observed_physical) /
              table.geometry.width) {
        return false;
      }
      observed_physical += row.shard_capacity_bytes * table.geometry.width;
    }
    for (const auto& [id, device] : devices) {
      if (observed_devices[id] != device.assigned_bytes) {
        return false;
      }
    }
    for (const auto& [id, node] : nodes) {
      if (observed_nodes[id] != node.assigned_bytes) {
        return false;
      }
    }
    const auto expected_physical =
        table.shard_waterline_bytes * table.geometry.width;
    const auto expected_logical =
        table.shard_waterline_bytes * table.geometry.k;
    if (observed_physical != expected_physical ||
        table.physical_capacity_bytes != expected_physical ||
        table.logical_capacity_bytes != expected_logical) {
      return false;
    }

    std::uint64_t raw = 0;
    std::uint64_t used = 0;
    std::uint64_t max_node_error = 0;
    std::uint64_t max_device_error = 0;
    for (const auto& [id, node] : nodes) {
      if (add_overflows(raw, node.capacity_bytes) ||
          add_overflows(used, node.assigned_bytes)) {
        return false;
      }
      raw += node.capacity_bytes;
      used += node.assigned_bytes;
      const auto expected =
          std::min(node.capacity_bytes, table.shard_waterline_bytes);
      const auto error = expected > node.assigned_bytes
                             ? expected - node.assigned_bytes
                             : node.assigned_bytes - expected;
      max_node_error = std::max(max_node_error, error);
      for (const auto& [device_id, device] : devices) {
        if (device.node_id != id) {
          continue;
        }
        const auto ideal = divide(
            multiply(node.assigned_bytes, device.capacity_bytes),
            node.capacity_bytes);
        max_device_error = std::max(
            max_device_error,
            ideal.remainder == 0 &&
                    device.assigned_bytes == ideal.quotient
                ? std::uint64_t{0}
                : std::uint64_t{1});
      }
    }
    return table.stranded_capacity_bytes ==
               raw - used &&
           table.maximum_node_target_error_bytes == max_node_error &&
           table.maximum_node_target_error_bytes <= 1 &&
           table.maximum_device_proportional_error_bytes == max_device_error &&
           table.maximum_device_proportional_error_bytes <= 1 &&
           table.maximum_load_skew_bytes ==
               std::max(max_node_error, max_device_error) &&
           table.maximum_load_skew_bytes <= 1;
  } catch (...) {
    return false;
  }
}

bool community_registry_accepts(const PlacementTable& table) noexcept {
  if (!validate(table) ||
      !community_geometry(table.nodes.size(), table.policy, table.geometry) ||
      table.authority.calculation_only ||
      !table.authority.community_membership_registry ||
      !table.authority.community_runtime_certified ||
      !table.authority.community_release_certified) {
    return false;
  }
  try {
    CompileRequest request;
    request.policy = table.policy;
    for (const auto& node : table.nodes) {
      NodeCapacity input_node;
      input_node.id = node.node_id;
      for (const auto& device : table.devices) {
        if (device.node_id == node.node_id) {
          input_node.devices.push_back(
              {device.device_id, device.capacity_bytes});
        }
      }
      request.nodes.push_back(std::move(input_node));
    }
    const auto canonical = compile(request);
    return canonical && canonical.table == table;
  } catch (...) {
    return false;
  }
}

std::string to_json(const PlacementTable& table) {
  std::ostringstream output;
  output << "{\n  \"schema_version\": " << table.schema_version
         << ",\n  \"status\": \"compiled\",\n  \"policy\": \""
         << to_string(table.policy) << "\",\n  \"nodes\": " << table.nodes.size()
         << ",\n  \"geometry\": {\"k\": "
         << static_cast<unsigned>(table.geometry.k) << ", \"m\": "
         << static_cast<unsigned>(table.geometry.m) << ", \"width\": "
         << static_cast<unsigned>(table.geometry.width)
         << ", \"format\": \""
         << (table.geometry.replicated()
                 ? "REP" + std::to_string(table.geometry.width)
                 : std::to_string(table.geometry.k) + "+" +
                       std::to_string(table.geometry.m))
         << "\"},\n  \"authority\": {\"calculation_only\": "
         << boolean(table.authority.calculation_only)
         << ", \"community_membership_registry\": "
         << boolean(table.authority.community_membership_registry)
         << ", \"community_runtime_certified\": "
         << boolean(table.authority.community_runtime_certified)
         << ", \"community_release_certified\": "
         << boolean(table.authority.community_release_certified)
         << ", \"service_certified\": "
         << boolean(table.authority.service_certified)
         << ", \"ha_certified\": " << boolean(table.authority.ha_certified)
         << ", \"repair_certified\": "
         << boolean(table.authority.repair_certified) << "},\n"
         << "  \"capacity\": {\"shard_waterline_bytes\": "
         << table.shard_waterline_bytes << ", \"physical_bytes\": "
         << table.physical_capacity_bytes << ", \"logical_bytes\": "
         << table.logical_capacity_bytes << ", \"stranded_bytes\": "
         << table.stranded_capacity_bytes
         << ", \"maximum_node_target_error_bytes\": "
         << table.maximum_node_target_error_bytes
         << ", \"maximum_device_proportional_error_bytes\": "
         << table.maximum_device_proportional_error_bytes
         << ", \"maximum_load_skew_bytes\": "
         << table.maximum_load_skew_bytes << "},\n";

  output << "  \"node_loads\": [";
  for (std::size_t index = 0; index != table.nodes.size(); ++index) {
    const auto& node = table.nodes[index];
    output << (index == 0 ? "\n    {" : ",\n    {") << "\"node_id\": ";
    json_string(output, node.node_id);
    output << ", \"capacity_bytes\": " << node.capacity_bytes
           << ", \"assigned_bytes\": " << node.assigned_bytes << '}';
  }
  output << (table.nodes.empty() ? "" : "\n  ") << "],\n";

  output << "  \"device_loads\": [";
  for (std::size_t index = 0; index != table.devices.size(); ++index) {
    const auto& device = table.devices[index];
    output << (index == 0 ? "\n    {" : ",\n    {") << "\"node_id\": ";
    json_string(output, device.node_id);
    output << ", \"device_id\": ";
    json_string(output, device.device_id);
    output << ", \"capacity_bytes\": " << device.capacity_bytes
           << ", \"assigned_bytes\": " << device.assigned_bytes << '}';
  }
  output << (table.devices.empty() ? "" : "\n  ") << "],\n";

  output << "  \"placement_groups\": [";
  for (std::size_t index = 0; index != table.rows.size(); ++index) {
    const auto& row = table.rows[index];
    output << (index == 0 ? "\n    {" : ",\n    {") << "\"pg\": "
           << row.pg_index << ", \"shard_capacity_bytes\": "
           << row.shard_capacity_bytes << ", \"shards\": [";
    for (std::size_t shard_index = 0; shard_index != row.shards.size();
         ++shard_index) {
      const auto& shard = row.shards[shard_index];
      output << (shard_index == 0 ? "{" : ", {") << "\"index\": "
             << static_cast<unsigned>(shard.shard_index)
             << ", \"node_id\": ";
      json_string(output, shard.node_id);
      output << ", \"device_id\": ";
      json_string(output, shard.device_id);
      output << '}';
    }
    output << "]}";
  }
  output << (table.rows.empty() ? "" : "\n  ") << "]\n}\n";
  return output.str();
}

}  // namespace harnessfs::placement
