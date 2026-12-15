#include <harnessfs/placement/planner.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <numeric>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::placement {
namespace {

constexpr std::uint64_t kMaximumRows = 4'000'000;

struct Division128 {
  std::uint64_t quotient{};
  std::uint64_t remainder{};
  bool overflow{};
};

#if defined(__SIZEOF_INT128__)
__extension__ using uint128_t = unsigned __int128;

Division128 multiply_divide(std::uint64_t left, std::uint64_t right,
                            std::uint64_t divisor) noexcept {
  const uint128_t product =
      static_cast<uint128_t>(left) * static_cast<uint128_t>(right);
  const uint128_t q = product / divisor;
  const uint128_t r = product % divisor;
  return {static_cast<std::uint64_t>(q), static_cast<std::uint64_t>(r),
          q > std::numeric_limits<std::uint64_t>::max()};
}
#else
struct Product128 {
  std::uint64_t high{};
  std::uint64_t low{};
};

Product128 multiply(std::uint64_t left, std::uint64_t right) noexcept {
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

Division128 multiply_divide(std::uint64_t left, std::uint64_t right,
                            std::uint64_t divisor) noexcept {
  const auto product = multiply(left, right);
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
#endif

struct WorkDevice {
  std::string_view id;
  std::uint64_t capacity{};
  std::uint64_t target{};
  std::uint64_t remaining{};
};

struct WorkNode {
  std::string_view id;
  std::uint64_t capacity{};
  std::uint64_t target{};
  std::size_t dev_begin{};
  std::size_t dev_end{};
  std::size_t cursor{};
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

std::uint64_t waterline(const std::vector<WorkNode>& nodes,
                        std::uint8_t width, bool& overflow) {
  std::uint64_t total = 0;
  std::vector<std::uint64_t> caps;
  caps.reserve(nodes.size());
  for (const auto& node : nodes) {
    if (add_overflows(total, node.capacity)) {
      overflow = true;
      return 0;
    }
    total += node.capacity;
    caps.push_back(node.capacity);
  }
  std::sort(caps.begin(), caps.end());
  const std::size_t n = caps.size();
  const std::size_t first = n - static_cast<std::size_t>(width);
  std::uint64_t prefix = 0;
  for (std::size_t i = 0; i != first; ++i) {
    prefix += caps[i];
  }
  for (std::size_t count = first + 1; count <= n; ++count) {
    prefix += caps[count - 1];
    const std::uint64_t denom =
        static_cast<std::uint64_t>(width) - (n - count);
    const std::uint64_t cand = prefix / denom;
    if (count == n || cand <= caps[count]) {
      return cand;
    }
  }
  return 0;
}

void remove_rounding_excess(std::vector<WorkNode>& nodes,
                            std::uint64_t waterline_bytes,
                            std::uint8_t width) {
  std::uint64_t sum = 0;
  for (auto& node : nodes) {
    node.target = std::min(node.capacity, waterline_bytes);
    sum += node.target;
  }
  auto excess = sum - waterline_bytes * width;
  if (excess == 0) {
    return;
  }
  std::vector<std::size_t> order(nodes.size());
  std::iota(order.begin(), order.end(), 0);
  std::stable_sort(order.begin(), order.end(), [&](auto left, auto right) {
    if (nodes[left].target != nodes[right].target) {
      return nodes[left].target > nodes[right].target;
    }
    return left < right;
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

void apportion_devices(
    WorkNode& node, std::vector<WorkDevice>& devices,
    std::vector<std::pair<std::size_t, std::uint64_t>>& remainders) {
  remainders.clear();
  std::uint64_t assigned = 0;
  for (std::size_t index = node.dev_begin; index != node.dev_end; ++index) {
    auto& device = devices[index];
    const auto division =
        multiply_divide(node.target, device.capacity, node.capacity);
    device.target = division.quotient;
    assigned += device.target;
    remainders.emplace_back(index, division.remainder);
  }
  std::stable_sort(remainders.begin(), remainders.end(),
                   [](const auto& left, const auto& right) {
                     if (left.second != right.second) {
                       return left.second > right.second;
                     }
                     return left.first < right.first;
                   });
  const auto missing = node.target - assigned;
  for (std::size_t i = 0; i != missing; ++i) {
    ++devices[remainders[i].first].target;
  }
  for (std::size_t index = node.dev_begin; index != node.dev_end; ++index) {
    devices[index].remaining = devices[index].target;
  }
}

std::vector<BaseRow> decompose_nodes(const std::vector<WorkNode>& nodes,
                                     std::uint64_t waterline_bytes,
                                     std::uint8_t width) {
  std::vector<std::uint64_t> breakpoints;
  breakpoints.reserve(nodes.size() + 2);
  breakpoints.push_back(0);
  breakpoints.push_back(waterline_bytes);
  std::vector<std::uint64_t> prefix;
  prefix.reserve(nodes.size() + 1);
  prefix.push_back(0);
  std::uint64_t cumulative = 0;
  for (const auto& node : nodes) {
    cumulative += node.target;
    prefix.push_back(cumulative);
    const auto point = static_cast<std::uint64_t>(cumulative % waterline_bytes);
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
                         static_cast<std::uint64_t>(shard) * waterline_bytes;
      const auto iterator = std::upper_bound(prefix.begin(), prefix.end(), point);
      row.nodes.push_back(
          static_cast<std::size_t>(iterator - prefix.begin() - 1));
    }
    result.push_back(std::move(row));
  }
  return result;
}

bool emit_rotations(std::vector<PlacementGroupRow>& rows,
                    const std::vector<std::size_t>& selected_nodes,
                    const std::vector<std::size_t>& selected_devices,
                    std::uint64_t bytes,
                    const std::vector<WorkNode>& nodes,
                    const std::vector<WorkDevice>& devices) {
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
          {static_cast<std::uint8_t>(shard), std::string(nodes[node_index].id),
           std::string(devices[device_index].id)});
    }
    rows.push_back(std::move(row));
  }
  return true;
}

bool attach_devices(std::vector<WorkNode>& nodes,
                    std::vector<WorkDevice>& devices,
                    const std::vector<BaseRow>& base_rows,
                    std::vector<PlacementGroupRow>& rows) {
  if (base_rows.empty()) {
    return true;
  }
  std::vector<std::size_t> selected_devices(base_rows.front().nodes.size());
  for (const auto& base : base_rows) {
    auto remaining = base.bytes;
    while (remaining != 0) {
      auto chunk = remaining;
      for (std::size_t i = 0; i != base.nodes.size(); ++i) {
        auto& node = nodes[base.nodes[i]];
        while (node.cursor < node.dev_end &&
               devices[node.cursor].remaining == 0) {
          ++node.cursor;
        }
        if (node.cursor == node.dev_end) {
          return false;
        }
        selected_devices[i] = node.cursor;
        chunk = std::min(chunk, devices[node.cursor].remaining);
      }
      if (chunk == 0 ||
          !emit_rotations(rows, base.nodes, selected_devices, chunk, nodes,
                          devices)) {
        return false;
      }
      for (std::size_t i = 0; i != base.nodes.size(); ++i) {
        devices[selected_devices[i]].remaining -= chunk;
      }
      remaining -= chunk;
    }
  }
  return true;
}

std::uint64_t device_error(std::uint64_t node_assigned,
                           std::uint64_t node_capacity,
                           std::uint64_t dev_capacity,
                           std::uint64_t dev_assigned) noexcept {
  const auto ideal = multiply_divide(node_assigned, dev_capacity, node_capacity);
  return ideal.remainder == 0 && dev_assigned == ideal.quotient ? 0 : 1;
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

struct FlatDeviceIndex {
  static constexpr std::uint32_t kEmpty =
      std::numeric_limits<std::uint32_t>::max();
  std::vector<std::uint32_t> slots;
  std::size_t mask{};
  const std::vector<DeviceLoad>* devices{};

  void init(const std::vector<DeviceLoad>& devs) {
    devices = &devs;
    std::size_t cap = 16;
    while (cap < devs.size() * 2) {
      cap <<= 1U;
    }
    slots.assign(cap, kEmpty);
    mask = cap - 1;
    std::hash<std::string_view> hasher;
    for (std::uint32_t i = 0; i != static_cast<std::uint32_t>(devs.size());
         ++i) {
      std::size_t pos = hasher(std::string_view(devs[i].device_id)) & mask;
      while (slots[pos] != kEmpty) {
        pos = (pos + 1) & mask;
      }
      slots[pos] = i;
    }
  }

  [[nodiscard]] std::uint32_t find(std::string_view id) const noexcept {
    std::size_t pos = std::hash<std::string_view>{}(id) & mask;
    while (slots[pos] != kEmpty) {
      const auto idx = slots[pos];
      if ((*devices)[idx].device_id == id) {
        return idx;
      }
      pos = (pos + 1) & mask;
    }
    return kEmpty;
  }
};

void append_u64(std::string& output, std::uint64_t value) {
  char buf[32];
  const auto res = std::to_chars(buf, buf + sizeof(buf), value);
  output.append(buf, static_cast<std::size_t>(res.ptr - buf));
}

void json_string(std::string& output, std::string_view value) {
  output.push_back('"');
  for (const unsigned char byte : value) {
    switch (byte) {
      case '"': output.append("\\\""); break;
      case '\\': output.append("\\\\"); break;
      case '\b': output.append("\\b"); break;
      case '\f': output.append("\\f"); break;
      case '\n': output.append("\\n"); break;
      case '\r': output.append("\\r"); break;
      case '\t': output.append("\\t"); break;
      default:
        if (byte < 0x20) {
          constexpr char digits[] = "0123456789abcdef";
          output.append("\\u00");
          output.push_back(digits[byte >> 4]);
          output.push_back(digits[byte & 0x0f]);
        } else {
          output.push_back(static_cast<char>(byte));
        }
    }
  }
  output.push_back('"');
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

  std::vector<std::string_view> node_views;
  node_views.reserve(request.nodes.size());
  std::size_t total_devices = 0;
  for (const auto& input_node : request.nodes) {
    if (input_node.id.empty()) {
      result.error = PlanErrc::empty_node_id;
      return result;
    }
    node_views.push_back(input_node.id);
    total_devices += input_node.devices.size();
  }
  std::sort(node_views.begin(), node_views.end());
  for (std::size_t i = 1; i != node_views.size(); ++i) {
    if (node_views[i - 1] == node_views[i]) {
      result.error = PlanErrc::duplicate_node_id;
      return result;
    }
  }

  std::vector<WorkNode> nodes;
  nodes.reserve(request.nodes.size());
  std::vector<WorkDevice> devices;
  devices.reserve(total_devices);
  std::vector<std::string_view> device_views;
  device_views.reserve(total_devices);

  for (const auto& input_node : request.nodes) {
    if (input_node.devices.empty()) {
      result.error = PlanErrc::node_without_devices;
      return result;
    }
    const std::size_t dev_begin = devices.size();
    std::uint64_t node_capacity = 0;
    for (const auto& input_device : input_node.devices) {
      if (input_device.id.empty()) {
        result.error = PlanErrc::empty_device_id;
        return result;
      }
      if (input_device.capacity_bytes == 0) {
        result.error = PlanErrc::zero_device_capacity;
        return result;
      }
      if (add_overflows(node_capacity, input_device.capacity_bytes)) {
        result.error = PlanErrc::capacity_overflow;
        return result;
      }
      node_capacity += input_device.capacity_bytes;
      devices.push_back({input_device.id, input_device.capacity_bytes, 0, 0});
      device_views.push_back(input_device.id);
    }
    const std::size_t dev_end = devices.size();
    std::sort(devices.begin() + static_cast<std::ptrdiff_t>(dev_begin),
              devices.begin() + static_cast<std::ptrdiff_t>(dev_end),
              [](const WorkDevice& left, const WorkDevice& right) {
                return left.id < right.id;
              });
    nodes.push_back(
        {input_node.id, node_capacity, 0, dev_begin, dev_end, dev_begin});
  }

  std::sort(device_views.begin(), device_views.end());
  for (std::size_t i = 1; i != device_views.size(); ++i) {
    if (device_views[i - 1] == device_views[i]) {
      result.error = PlanErrc::duplicate_device_id;
      return result;
    }
  }

  std::sort(nodes.begin(), nodes.end(),
            [](const WorkNode& left, const WorkNode& right) {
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
  std::vector<std::pair<std::size_t, std::uint64_t>> remainders;
  for (auto& node : nodes) {
    apportion_devices(node, devices, remainders);
  }
  const auto base_rows =
      decompose_nodes(nodes, line, result.table.geometry.width);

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

  if (!attach_devices(nodes, devices, base_rows, result.table.rows)) {
    result.error = result.table.rows.size() >= kMaximumRows
                       ? PlanErrc::table_too_large
                       : PlanErrc::internal_invariant;
    result.table = {};
    return result;
  }

  result.table.nodes.reserve(nodes.size());
  result.table.devices.reserve(devices.size());
  for (const auto& node : nodes) {
    result.table.nodes.push_back(
        {std::string(node.id), node.capacity, node.target});
    const auto expected = std::min(node.capacity, line);
    const auto node_error = expected > node.target ? expected - node.target
                                                   : node.target - expected;
    result.table.maximum_node_target_error_bytes =
        std::max(result.table.maximum_node_target_error_bytes, node_error);
    for (std::size_t d = node.dev_begin; d != node.dev_end; ++d) {
      const auto& device = devices[d];
      result.table.devices.push_back(
          {std::string(node.id), std::string(device.id), device.capacity,
           device.target});
      result.table.maximum_device_proportional_error_bytes = std::max(
          result.table.maximum_device_proportional_error_bytes,
          device_error(node.target, node.capacity, device.capacity,
                       device.target));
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
    const std::size_t n_count = table.nodes.size();
    const std::size_t d_count = table.devices.size();
    if (table.schema_version != 1 || n_count < 2 || d_count < n_count ||
        !known_geometry(n_count, table.policy, table.geometry) ||
        table.shard_waterline_bytes == 0 || table.rows.empty() ||
        table.rows.size() > kMaximumRows || !expected_authority(table)) {
      return false;
    }

    for (std::size_t i = 0; i != n_count; ++i) {
      const auto& node = table.nodes[i];
      if (node.node_id.empty() || node.capacity_bytes == 0) {
        return false;
      }
      if (i != 0 && table.nodes[i - 1].node_id >= node.node_id) {
        return false;
      }
    }

    std::vector<std::uint32_t> device_node_idx(d_count);
    std::vector<WorkNode> expected_nodes(n_count);
    std::vector<WorkDevice> expected_devices;
    expected_devices.reserve(d_count);
    std::size_t n_idx = 0;
    std::uint64_t cap_sum = 0;
    std::uint64_t load_sum = 0;
    std::size_t dev_begin = 0;

    for (std::size_t d_idx = 0; d_idx != d_count; ++d_idx) {
      const auto& device = table.devices[d_idx];
      if (device.node_id.empty() || device.device_id.empty() ||
          device.capacity_bytes == 0 ||
          device.assigned_bytes > device.capacity_bytes) {
        return false;
      }
      if (d_idx != 0) {
        const auto& prev = table.devices[d_idx - 1];
        if (prev.node_id > device.node_id ||
            (prev.node_id == device.node_id &&
             prev.device_id >= device.device_id)) {
          return false;
        }
      }
      if (device.node_id != table.nodes[n_idx].node_id) {
        if (d_idx == dev_begin ||
            cap_sum != table.nodes[n_idx].capacity_bytes ||
            load_sum != table.nodes[n_idx].assigned_bytes) {
          return false;
        }
        expected_nodes[n_idx] = {table.nodes[n_idx].node_id,
                                 table.nodes[n_idx].capacity_bytes, 0,
                                 dev_begin, d_idx, dev_begin};
        ++n_idx;
        if (n_idx == n_count ||
            device.node_id != table.nodes[n_idx].node_id) {
          return false;
        }
        cap_sum = 0;
        load_sum = 0;
        dev_begin = d_idx;
      }
      if (add_overflows(cap_sum, device.capacity_bytes) ||
          add_overflows(load_sum, device.assigned_bytes)) {
        return false;
      }
      cap_sum += device.capacity_bytes;
      load_sum += device.assigned_bytes;
      device_node_idx[d_idx] = static_cast<std::uint32_t>(n_idx);
      expected_devices.push_back(
          {device.device_id, device.capacity_bytes, 0, 0});
    }
    if (n_idx + 1 != n_count || d_count == dev_begin ||
        cap_sum != table.nodes[n_idx].capacity_bytes ||
        load_sum != table.nodes[n_idx].assigned_bytes) {
      return false;
    }
    expected_nodes[n_idx] = {table.nodes[n_idx].node_id,
                             table.nodes[n_idx].capacity_bytes, 0, dev_begin,
                             d_count, dev_begin};

    std::vector<std::string_view> all_device_ids;
    all_device_ids.reserve(d_count);
    for (const auto& device : table.devices) {
      all_device_ids.push_back(device.device_id);
    }
    std::sort(all_device_ids.begin(), all_device_ids.end());
    for (std::size_t i = 1; i != d_count; ++i) {
      if (all_device_ids[i - 1] == all_device_ids[i]) {
        return false;
      }
    }

    FlatDeviceIndex device_index;
    device_index.init(table.devices);

    bool waterline_overflow = false;
    const auto expected_waterline =
        waterline(expected_nodes, table.geometry.width, waterline_overflow);
    if (waterline_overflow ||
        expected_waterline != table.shard_waterline_bytes) {
      return false;
    }
    remove_rounding_excess(expected_nodes, expected_waterline,
                           table.geometry.width);
    std::vector<std::pair<std::size_t, std::uint64_t>> remainders;
    for (std::size_t i = 0; i != n_count; ++i) {
      apportion_devices(expected_nodes[i], expected_devices, remainders);
      if (table.nodes[i].assigned_bytes != expected_nodes[i].target) {
        return false;
      }
      for (std::size_t d = expected_nodes[i].dev_begin;
           d != expected_nodes[i].dev_end; ++d) {
        if (table.devices[d].assigned_bytes != expected_devices[d].target) {
          return false;
        }
      }
    }

    std::vector<std::uint32_t> node_seen_epoch(n_count, 0);
    std::vector<std::uint64_t> observed_devices(d_count, 0);
    std::vector<std::uint64_t> observed_nodes(n_count, 0);
    std::uint64_t observed_physical = 0;
    for (std::size_t index = 0; index != table.rows.size(); ++index) {
      const auto& row = table.rows[index];
      if (row.pg_index != index || row.shard_capacity_bytes == 0 ||
          row.shards.size() != table.geometry.width) {
        return false;
      }
      const auto epoch = static_cast<std::uint32_t>(index + 1);
      std::array<bool, 6> shard_indexes{};
      for (const auto& shard : row.shards) {
        if (shard.shard_index >= table.geometry.width ||
            shard_indexes[shard.shard_index]) {
          return false;
        }
        shard_indexes[shard.shard_index] = true;
        const auto d_idx = device_index.find(shard.device_id);
        if (d_idx == FlatDeviceIndex::kEmpty ||
            table.devices[d_idx].node_id != shard.node_id) {
          return false;
        }
        const auto node_i = device_node_idx[d_idx];
        if (node_seen_epoch[node_i] == epoch) {
          return false;
        }
        node_seen_epoch[node_i] = epoch;
        if (add_overflows(observed_devices[d_idx], row.shard_capacity_bytes) ||
            add_overflows(observed_nodes[node_i], row.shard_capacity_bytes)) {
          return false;
        }
        observed_devices[d_idx] += row.shard_capacity_bytes;
        observed_nodes[node_i] += row.shard_capacity_bytes;
      }
      if (row.shard_capacity_bytes >
          (std::numeric_limits<std::uint64_t>::max() - observed_physical) /
              table.geometry.width) {
        return false;
      }
      observed_physical += row.shard_capacity_bytes * table.geometry.width;
    }

    std::uint64_t raw = 0;
    std::uint64_t used = 0;
    std::uint64_t max_node_error = 0;
    std::uint64_t max_device_error = 0;
    for (std::size_t i = 0; i != n_count; ++i) {
      const auto& node = table.nodes[i];
      if (observed_nodes[i] != node.assigned_bytes ||
          add_overflows(raw, node.capacity_bytes) ||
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
    }
    for (std::size_t d = 0; d != d_count; ++d) {
      const auto& device = table.devices[d];
      if (observed_devices[d] != device.assigned_bytes) {
        return false;
      }
      const auto& node = table.nodes[device_node_idx[d]];
      max_device_error = std::max(
          max_device_error,
          device_error(node.assigned_bytes, node.capacity_bytes,
                       device.capacity_bytes, device.assigned_bytes));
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
    return table.stranded_capacity_bytes == raw - used &&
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
  const std::size_t row_width = table.geometry.width ? table.geometry.width : 1U;
  std::string output;
  output.reserve(1024 + table.nodes.size() * 96 + table.devices.size() * 128 +
                 table.rows.size() * (64 + row_width * 64));

  output.append("{\n  \"schema_version\": ");
  append_u64(output, table.schema_version);
  output.append(",\n  \"status\": \"compiled\",\n  \"policy\": \"");
  output.append(to_string(table.policy));
  output.append("\",\n  \"nodes\": ");
  append_u64(output, table.nodes.size());
  output.append(",\n  \"geometry\": {\"k\": ");
  append_u64(output, table.geometry.k);
  output.append(", \"m\": ");
  append_u64(output, table.geometry.m);
  output.append(", \"width\": ");
  append_u64(output, table.geometry.width);
  output.append(", \"format\": \"");
  if (table.geometry.replicated()) {
    output.append("REP");
    append_u64(output, table.geometry.width);
  } else {
    append_u64(output, table.geometry.k);
    output.push_back('+');
    append_u64(output, table.geometry.m);
  }
  output.append("\"},\n  \"authority\": {\"calculation_only\": ");
  output.append(boolean(table.authority.calculation_only));
  output.append(", \"community_membership_registry\": ");
  output.append(boolean(table.authority.community_membership_registry));
  output.append(", \"community_runtime_certified\": ");
  output.append(boolean(table.authority.community_runtime_certified));
  output.append(", \"community_release_certified\": ");
  output.append(boolean(table.authority.community_release_certified));
  output.append(", \"service_certified\": ");
  output.append(boolean(table.authority.service_certified));
  output.append(", \"ha_certified\": ");
  output.append(boolean(table.authority.ha_certified));
  output.append(", \"repair_certified\": ");
  output.append(boolean(table.authority.repair_certified));
  output.append("},\n  \"capacity\": {\"shard_waterline_bytes\": ");
  append_u64(output, table.shard_waterline_bytes);
  output.append(", \"physical_bytes\": ");
  append_u64(output, table.physical_capacity_bytes);
  output.append(", \"logical_bytes\": ");
  append_u64(output, table.logical_capacity_bytes);
  output.append(", \"stranded_bytes\": ");
  append_u64(output, table.stranded_capacity_bytes);
  output.append(", \"maximum_node_target_error_bytes\": ");
  append_u64(output, table.maximum_node_target_error_bytes);
  output.append(", \"maximum_device_proportional_error_bytes\": ");
  append_u64(output, table.maximum_device_proportional_error_bytes);
  output.append(", \"maximum_load_skew_bytes\": ");
  append_u64(output, table.maximum_load_skew_bytes);
  output.append("},\n");

  output.append("  \"node_loads\": [");
  for (std::size_t index = 0; index != table.nodes.size(); ++index) {
    const auto& node = table.nodes[index];
    output.append(index == 0 ? "\n    {" : ",\n    {");
    output.append("\"node_id\": ");
    json_string(output, node.node_id);
    output.append(", \"capacity_bytes\": ");
    append_u64(output, node.capacity_bytes);
    output.append(", \"assigned_bytes\": ");
    append_u64(output, node.assigned_bytes);
    output.push_back('}');
  }
  output.append(table.nodes.empty() ? "" : "\n  ");
  output.append("],\n");

  output.append("  \"device_loads\": [");
  for (std::size_t index = 0; index != table.devices.size(); ++index) {
    const auto& device = table.devices[index];
    output.append(index == 0 ? "\n    {" : ",\n    {");
    output.append("\"node_id\": ");
    json_string(output, device.node_id);
    output.append(", \"device_id\": ");
    json_string(output, device.device_id);
    output.append(", \"capacity_bytes\": ");
    append_u64(output, device.capacity_bytes);
    output.append(", \"assigned_bytes\": ");
    append_u64(output, device.assigned_bytes);
    output.push_back('}');
  }
  output.append(table.devices.empty() ? "" : "\n  ");
  output.append("],\n");

  output.append("  \"placement_groups\": [");
  for (std::size_t index = 0; index != table.rows.size(); ++index) {
    const auto& row = table.rows[index];
    output.append(index == 0 ? "\n    {" : ",\n    {");
    output.append("\"pg\": ");
    append_u64(output, row.pg_index);
    output.append(", \"shard_capacity_bytes\": ");
    append_u64(output, row.shard_capacity_bytes);
    output.append(", \"shards\": [");
    for (std::size_t shard_index = 0; shard_index != row.shards.size();
         ++shard_index) {
      const auto& shard = row.shards[shard_index];
      output.append(shard_index == 0 ? "{" : ", {");
      output.append("\"index\": ");
      append_u64(output, shard.shard_index);
      output.append(", \"node_id\": ");
      json_string(output, shard.node_id);
      output.append(", \"device_id\": ");
      json_string(output, shard.device_id);
      output.push_back('}');
    }
    output.append("]}");
  }
  output.append(table.rows.empty() ? "" : "\n  ");
  output.append("]\n}\n");
  return output;
}

}  // namespace harnessfs::placement
