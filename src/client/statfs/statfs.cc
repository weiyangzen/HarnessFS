#include <harnessfs/client/statfs/statfs.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace harnessfs::client::statfs {
namespace {

constexpr std::uint64_t kUnlimited =
    std::numeric_limits<std::uint64_t>::max();
constexpr std::size_t kMaxTopNodes = 5;  // W <= 6 => need top W - 1 <= 5.

bool add(std::uint64_t& target, std::uint64_t value) noexcept {
  if (value > kUnlimited - target) return false;
  target += value;
  return true;
}

std::uint64_t remaining(std::optional<std::uint64_t> limit,
                        std::uint64_t used) noexcept {
  if (!limit) return kUnlimited;
  return used >= *limit ? 0 : *limit - used;
}

std::uint64_t percentage(std::uint64_t value, std::uint8_t percent) noexcept {
  return (value / 100U) * percent + ((value % 100U) * percent) / 100U;
}

std::uint64_t ratio_floor(std::uint64_t value, std::uint8_t numerator,
                          std::uint8_t denominator) noexcept {
  return (value / denominator) * numerator +
         ((value % denominator) * numerator) / denominator;
}

std::uint64_t ratio_floor_capped(std::uint64_t value, std::uint8_t numerator,
                                 std::uint8_t denominator) noexcept {
  const std::uint64_t quotient = value / denominator;
  if (quotient > kUnlimited / numerator) return kUnlimited;
  const std::uint64_t whole = quotient * numerator;
  const std::uint64_t part = ((value % denominator) * numerator) / denominator;
  return part > kUnlimited - whole ? kUnlimited : whole + part;
}

std::uint64_t ratio_ceil_capped(std::uint64_t value, std::uint8_t numerator,
                                std::uint8_t denominator) noexcept {
  const auto floor = ratio_floor_capped(value, numerator, denominator);
  if (floor == kUnlimited) return floor;
  const auto remainder_product = (value % denominator) * numerator;
  return remainder_product % denominator == 0 ? floor : floor + 1U;
}

bool valid_geometry(Geometry geometry, LayoutKind layout) noexcept {
  const auto width = static_cast<unsigned>(geometry.k) + geometry.m;
  return geometry.k >= 1 && geometry.k <= 4 && geometry.m >= 1 &&
         geometry.m <= 2 && width <= 6 &&
         (layout != LayoutKind::hot || geometry.k == 1);
}

bool valid_mount_options(MountOptions options) noexcept {
  return options.block_size != 0 &&
         (options.block_size & (options.block_size - 1U)) == 0 &&
         options.name_max != 0 && options.free_files <= options.files;
}

CapacityErrc validate_topology(const TopologySnapshot& topology) {
  if (topology.devices.empty()) return CapacityErrc::empty_topology;
  if (!valid_geometry(topology.hot, LayoutKind::hot) ||
      !valid_geometry(topology.cold, LayoutKind::cold)) {
    return CapacityErrc::invalid_geometry;
  }
  std::unordered_set<std::string_view> device_ids;
  device_ids.reserve(topology.devices.size());
  for (const auto& device : topology.devices) {
    if (device.node_id.empty() || device.device_id.empty() ||
        device.total_bytes == 0 || device.used_bytes > device.total_bytes ||
        device.repair_reserved_bytes > device.total_bytes ||
        device.critical_watermark_percent == 0 ||
        device.critical_watermark_percent > 100) {
      return CapacityErrc::invalid_device;
    }
    if (!device_ids.insert(device.device_id).second) {
      return CapacityErrc::duplicate_device;
    }
  }
  return CapacityErrc::none;
}

CapacityErrc validate_input(const CapacitySnapshot& snapshot,
                            MountOptions options) {
  if (!valid_mount_options(options)) {
    return CapacityErrc::invalid_mount_options;
  }
  return validate_topology(snapshot.topology);
}

// Exact closed-form waterfill for width W <= 6:
//   balanced_raw(c, W) = W * min_{0 <= k < W} floor((S_0 - sum_{j<k} c_(j)) / (W - k))
// where c_(0) >= c_(1) >= ... are the node capacities in descending order.
std::uint64_t balanced_raw_top(std::uint64_t sum,
                               const std::array<std::uint64_t, kMaxTopNodes>& top,
                               std::size_t node_count,
                               std::uint8_t width) noexcept {
  if (width == 0 || node_count < width) return 0;
  std::uint64_t best = sum / width;
  std::uint64_t prefix_sum = 0;
  for (std::uint8_t k = 1; k < width; ++k) {
    prefix_sum += top[static_cast<std::size_t>(k - 1)];
    const std::uint64_t rem = sum - prefix_sum;
    const std::uint64_t cand = rem / static_cast<std::uint64_t>(width - k);
    if (cand < best) best = cand;
  }
  return best * width;
}

struct NodeCapacity {
  std::uint64_t total{};
  std::uint64_t free{};
  std::uint64_t watermark{};
  std::uint64_t repair{};
  std::uint64_t ordinary{};
};

struct Stages {
  std::map<std::string, NodeCapacity> nodes;
  bool watermark_reduces{};
  bool repair_reduces{};
};

bool accumulate_device(const DeviceState& device, RawCapacity& raw,
                       Stages& stages) {
  const auto free = device.total_bytes - device.used_bytes;
  if (!add(raw.discovered_total_bytes, device.total_bytes) ||
      !add(raw.discovered_used_bytes, device.used_bytes) ||
      !add(raw.discovered_free_bytes, free)) {
    return false;
  }
  if (!device.eligible) return true;

  const auto watermark_ceiling =
      percentage(device.total_bytes, device.critical_watermark_percent);
  const auto watermark = device.used_bytes >= watermark_ceiling
                             ? 0
                             : watermark_ceiling - device.used_bytes;
  const auto repair_ceiling =
      device.total_bytes - device.repair_reserved_bytes;
  const auto repair = device.used_bytes >= repair_ceiling
                          ? 0
                          : repair_ceiling - device.used_bytes;
  const auto ordinary = std::min(watermark, repair);

  if (!add(raw.eligible_total_bytes, device.total_bytes) ||
      !add(raw.eligible_used_bytes, device.used_bytes) ||
      !add(raw.eligible_free_bytes, free) ||
      !add(raw.watermark_headroom_bytes, watermark) ||
      !add(raw.repair_headroom_bytes, repair) ||
      !add(raw.ordinary_headroom_bytes, ordinary)) {
    return false;
  }
  auto& node = stages.nodes[device.node_id];
  if (!add(node.total, device.total_bytes) || !add(node.free, free) ||
      !add(node.watermark, watermark) || !add(node.repair, repair) ||
      !add(node.ordinary, ordinary)) {
    return false;
  }
  stages.watermark_reduces |= watermark < free;
  stages.repair_reduces |= repair < free;
  return true;
}

std::uint64_t balanced_raw_field(const Stages& stages,
                                 std::uint64_t NodeCapacity::*field,
                                 std::uint8_t width) noexcept {
  if (width == 0 || stages.nodes.size() < width) return 0;
  std::uint64_t sum = 0;
  std::array<std::uint64_t, kMaxTopNodes> top{};
  const std::size_t track = static_cast<std::size_t>(width - 1);
  for (const auto& [_, node] : stages.nodes) {
    const std::uint64_t val = node.*field;
    sum += val;
    if (track > 0 && val > top[track - 1]) {
      top[track - 1] = val;
      for (std::size_t i = track - 1; i > 0 && top[i] > top[i - 1]; --i) {
        std::swap(top[i], top[i - 1]);
      }
    }
  }
  return balanced_raw_top(sum, top, stages.nodes.size(), width);
}

Limit physical_causes(const LayoutCapacity& endpoint, const RawCapacity& raw,
                      std::size_t eligible_node_count, bool watermark_reduces,
                      bool repair_reduces) noexcept {
  Limit result = Limit::none;
  if (endpoint.placement_raw_free_bytes < endpoint.placement_raw_total_bytes) {
    result |= Limit::physical;
  }
  if (watermark_reduces &&
      endpoint.ordinary_raw_free_bytes < endpoint.placement_raw_free_bytes) {
    result |= Limit::watermark;
  }
  if (repair_reduces &&
      endpoint.ordinary_raw_free_bytes < endpoint.placement_raw_free_bytes) {
    result |= Limit::repair_reserve;
  }
  if (eligible_node_count < endpoint.geometry.width()) {
    result |= Limit::unavailable_topology;
  }
  if (endpoint.placement_raw_free_bytes < raw.eligible_free_bytes ||
      endpoint.ordinary_raw_free_bytes < raw.ordinary_headroom_bytes) {
    result |= Limit::topology_balance;
  }
  return result;
}

LayoutCapacity finalize_endpoint(
    LayoutKind kind, Geometry geometry, const QuotaSnapshot& quota,
    const RawCapacity& raw, std::size_t eligible_node_count,
    bool watermark_reduces, bool repair_reduces,
    std::uint64_t placement_raw_total, std::uint64_t placement_raw_free,
    std::uint64_t watermark_raw_free, std::uint64_t repair_raw_free,
    std::uint64_t ordinary_raw_free) noexcept {
  LayoutCapacity result;
  result.layout = kind;
  result.geometry = geometry;
  const auto width = geometry.width();
  result.placement_raw_total_bytes = placement_raw_total;
  result.logical_capacity_bytes =
      ratio_floor(placement_raw_total, geometry.k, width);
  result.placement_raw_free_bytes = placement_raw_free;
  result.watermark_raw_free_bytes = watermark_raw_free;
  result.repair_raw_free_bytes = repair_raw_free;
  result.ordinary_raw_free_bytes = ordinary_raw_free;
  result.physical_logical_free_bytes =
      ratio_floor(result.ordinary_raw_free_bytes, geometry.k, width);
  result.quota_raw_remaining_bytes =
      remaining(quota.raw_limit_bytes, quota.raw_used_bytes);
  result.quota_logical_remaining_bytes =
      remaining(quota.logical_limit_bytes, quota.logical_used_bytes);
  const auto raw_quota_logical =
      ratio_floor(result.quota_raw_remaining_bytes, geometry.k, width);
  result.available_logical_bytes =
      std::min({result.physical_logical_free_bytes, raw_quota_logical,
                result.quota_logical_remaining_bytes});
  result.available_raw_bytes = std::min(
      {result.ordinary_raw_free_bytes, result.quota_raw_remaining_bytes,
       ratio_ceil_capped(result.quota_logical_remaining_bytes, width,
                         geometry.k)});
  result.effective_logical_total_bytes = quota.logical_used_bytes;
  (void)add(result.effective_logical_total_bytes,
            result.available_logical_bytes);
  result.stranded_free_bytes =
      raw.eligible_free_bytes - result.placement_raw_free_bytes;

  result.constraints = physical_causes(result, raw, eligible_node_count,
                                       watermark_reduces, repair_reduces);
  if (quota.raw_limit_bytes &&
      raw_quota_logical < result.physical_logical_free_bytes) {
    result.constraints |= Limit::raw_quota;
  }
  if (quota.logical_limit_bytes &&
      result.quota_logical_remaining_bytes <
          std::min(result.physical_logical_free_bytes, raw_quota_logical)) {
    result.constraints |= Limit::logical_quota;
  }

  if (result.available_logical_bytes == result.physical_logical_free_bytes) {
    result.limiting_cause |= physical_causes(
        result, raw, eligible_node_count, watermark_reduces, repair_reduces);
    if (result.limiting_cause == Limit::none) {
      result.limiting_cause = Limit::physical;
    }
  }
  if (quota.raw_limit_bytes &&
      result.available_logical_bytes == raw_quota_logical) {
    result.limiting_cause |= Limit::raw_quota;
  }
  if (quota.logical_limit_bytes &&
      result.available_logical_bytes ==
          result.quota_logical_remaining_bytes) {
    result.limiting_cause |= Limit::logical_quota;
  }

  const bool physical_empty = result.physical_logical_free_bytes == 0;
  const bool quota_empty =
      (quota.logical_limit_bytes && result.quota_logical_remaining_bytes == 0) ||
      (quota.raw_limit_bytes && raw_quota_logical == 0);
  if (physical_empty && quota_empty) {
    result.exhaustion = Exhaustion::physical_and_quota;
  } else if (physical_empty) {
    result.exhaustion = Exhaustion::physical;
  } else if (quota_empty) {
    result.exhaustion = Exhaustion::quota;
  }
  return result;
}

CapacityErrc assemble_report(std::uint64_t event_sequence,
                             std::uint64_t topology_generation,
                             const QuotaSnapshot& quota,
                             MountOptions options, const RawCapacity& raw,
                             LayoutCapacity hot, LayoutCapacity cold,
                             CapacityReport& out) noexcept {
  if (hot.available_logical_bytes > kUnlimited - quota.logical_used_bytes ||
      cold.available_logical_bytes > kUnlimited - quota.logical_used_bytes) {
    return CapacityErrc::capacity_overflow;
  }
  out.event_sequence = event_sequence;
  out.topology_generation = topology_generation;
  out.quota_generation = quota.generation;
  out.raw = raw;
  out.hot = std::move(hot);
  out.cold = std::move(cold);
  out.raw.writable_headroom_bytes = std::min(out.hot.available_raw_bytes,
                                             out.cold.available_raw_bytes);
  out.conservative_logical_free_bytes =
      std::min(out.hot.available_logical_bytes,
               out.cold.available_logical_bytes);
  out.conservative_logical_total_bytes = quota.logical_used_bytes;
  if (!add(out.conservative_logical_total_bytes,
           out.conservative_logical_free_bytes)) {
    return CapacityErrc::capacity_overflow;
  }
  out.constraints = out.hot.constraints | out.cold.constraints;
  const bool physical_empty =
      out.hot.exhaustion == Exhaustion::physical ||
      out.hot.exhaustion == Exhaustion::physical_and_quota ||
      out.cold.exhaustion == Exhaustion::physical ||
      out.cold.exhaustion == Exhaustion::physical_and_quota;
  const bool quota_empty =
      out.hot.exhaustion == Exhaustion::quota ||
      out.hot.exhaustion == Exhaustion::physical_and_quota ||
      out.cold.exhaustion == Exhaustion::quota ||
      out.cold.exhaustion == Exhaustion::physical_and_quota;
  out.exhaustion = Exhaustion::none;
  if (physical_empty && quota_empty) {
    out.exhaustion = Exhaustion::physical_and_quota;
  } else if (physical_empty) {
    out.exhaustion = Exhaustion::physical;
  } else if (quota_empty) {
    out.exhaustion = Exhaustion::quota;
  }

  const auto physical_logical_free =
      std::min(out.hot.physical_logical_free_bytes,
               out.cold.physical_logical_free_bytes);
  const auto free_blocks = physical_logical_free / options.block_size;
  const auto available_blocks =
      out.conservative_logical_free_bytes / options.block_size;
  const auto used_blocks = quota.logical_used_bytes == 0
                               ? 0
                               : 1U + (quota.logical_used_bytes - 1U) /
                                          options.block_size;
  std::uint64_t blocks = used_blocks;
  if (!add(blocks, free_blocks)) {
    return CapacityErrc::capacity_overflow;
  }
  out.mount = {blocks, free_blocks, available_blocks, options.files,
               options.free_files, options.block_size, options.name_max};
  return CapacityErrc::none;
}

int errno_for(CapacityErrc error) noexcept {
  switch (error) {
    case CapacityErrc::none: return 0;
    case CapacityErrc::capacity_overflow: return EOVERFLOW;
    case CapacityErrc::empty_topology:
    case CapacityErrc::invalid_device:
    case CapacityErrc::duplicate_device:
    case CapacityErrc::invalid_geometry:
    case CapacityErrc::invalid_mount_options: return EINVAL;
  }
  return EINVAL;
}

const LayoutCapacity& select(const CapacityReport& report,
                             LayoutKind layout) noexcept {
  return layout == LayoutKind::hot ? report.hot : report.cold;
}

template <typename RankSet>
std::array<std::uint64_t, kMaxTopNodes> top_values(
    const RankSet& ranks) noexcept {
  std::array<std::uint64_t, kMaxTopNodes> top{};
  std::size_t i = 0;
  for (auto it = ranks.begin(); it != ranks.end() && i < kMaxTopNodes;
       ++it, ++i) {
    top[i] = it->first;
  }
  return top;
}

bool validate_charges_shape(const std::vector<DeviceCharge>& charges,
                            std::uint64_t& total_raw) {
  if (charges.empty()) return false;
  total_raw = 0;
  if (charges.size() <= 16) {
    for (std::size_t i = 0; i < charges.size(); ++i) {
      if (charges[i].device_id.empty() || charges[i].raw_bytes == 0) {
        return false;
      }
      for (std::size_t j = 0; j < i; ++j) {
        if (charges[i].device_id == charges[j].device_id) return false;
      }
      if (!add(total_raw, charges[i].raw_bytes)) return false;
    }
    return true;
  }
  std::unordered_set<std::string_view> seen;
  seen.reserve(charges.size());
  for (const auto& charge : charges) {
    if (charge.device_id.empty() || charge.raw_bytes == 0 ||
        !seen.insert(charge.device_id).second ||
        !add(total_raw, charge.raw_bytes)) {
      return false;
    }
  }
  return true;
}

platform::ports::CapacityObservation make_observation(
    const CapacityReport& report, std::uint64_t sum_repair_reserved) noexcept {
  platform::ports::CapacityObservation obs;
  obs.raw_total_bytes = report.raw.discovered_total_bytes;
  obs.raw_used_bytes = report.raw.discovered_used_bytes;
  obs.eligible_free_bytes = report.raw.eligible_free_bytes;
  obs.writable_headroom_bytes = report.raw.writable_headroom_bytes;
  obs.repair_reserve_bytes = sum_repair_reserved;
  obs.stranded_capacity_bytes =
      std::max(report.hot.stranded_free_bytes, report.cold.stranded_free_bytes);
  return obs;
}

}  // namespace

platform::cluster::CapacitySnapshot to_cluster_snapshot(
    const CapacitySnapshot& snapshot) {
  platform::cluster::CapacitySnapshot out;
  out.event_sequence = snapshot.event_sequence;
  out.topology.generation = snapshot.topology.generation;
  out.topology.devices.reserve(snapshot.topology.devices.size());
  for (const auto& dev : snapshot.topology.devices) {
    out.topology.devices.push_back(platform::cluster::DeviceCapacityState{
        dev.node_id, dev.device_id, dev.total_bytes, dev.used_bytes,
        dev.repair_reserved_bytes, dev.critical_watermark_percent,
        dev.eligible});
  }
  out.topology.hot = platform::cluster::GeometrySpec{snapshot.topology.hot.k,
                                                     snapshot.topology.hot.m};
  out.topology.cold = platform::cluster::GeometrySpec{
      snapshot.topology.cold.k, snapshot.topology.cold.m};
  out.quota.generation = snapshot.quota.generation;
  out.quota.logical_used_bytes = snapshot.quota.logical_used_bytes;
  out.quota.raw_used_bytes = snapshot.quota.raw_used_bytes;
  out.quota.logical_limit_bytes = snapshot.quota.logical_limit_bytes;
  out.quota.raw_limit_bytes = snapshot.quota.raw_limit_bytes;
  return out;
}

const char* to_string(CapacityErrc error) noexcept {
  switch (error) {
    case CapacityErrc::none: return "none";
    case CapacityErrc::empty_topology: return "empty-topology";
    case CapacityErrc::invalid_device: return "invalid-device";
    case CapacityErrc::duplicate_device: return "duplicate-device";
    case CapacityErrc::invalid_geometry: return "invalid-geometry";
    case CapacityErrc::invalid_mount_options: return "invalid-mount-options";
    case CapacityErrc::capacity_overflow: return "capacity-overflow";
  }
  return "unknown";
}

const char* to_string(Limit limit) noexcept {
  switch (limit) {
    case Limit::none: return "none";
    case Limit::physical: return "physical";
    case Limit::watermark: return "watermark";
    case Limit::repair_reserve: return "repair-reserve";
    case Limit::topology_balance: return "topology-balance";
    case Limit::logical_quota: return "logical-quota";
    case Limit::raw_quota: return "raw-quota";
    case Limit::unavailable_topology: return "unavailable-topology";
  }
  return "multiple";
}

const char* to_string(Exhaustion exhaustion) noexcept {
  switch (exhaustion) {
    case Exhaustion::none: return "none";
    case Exhaustion::physical: return "physical";
    case Exhaustion::quota: return "quota";
    case Exhaustion::physical_and_quota: return "physical-and-quota";
  }
  return "unknown";
}

Computation compute(const CapacitySnapshot& snapshot, MountOptions options) {
  Computation output;
  output.error = validate_input(snapshot, options);
  if (output.error != CapacityErrc::none) return output;

  Stages stages;
  for (const auto& device : snapshot.topology.devices) {
    if (!accumulate_device(device, output.report.raw, stages)) {
      output.error = CapacityErrc::capacity_overflow;
      return output;
    }
  }
  auto build_ep = [&](LayoutKind kind, Geometry geom) {
    const auto width = geom.width();
    return finalize_endpoint(
        kind, geom, snapshot.quota, output.report.raw, stages.nodes.size(),
        stages.watermark_reduces, stages.repair_reduces,
        balanced_raw_field(stages, &NodeCapacity::total, width),
        balanced_raw_field(stages, &NodeCapacity::free, width),
        balanced_raw_field(stages, &NodeCapacity::watermark, width),
        balanced_raw_field(stages, &NodeCapacity::repair, width),
        balanced_raw_field(stages, &NodeCapacity::ordinary, width));
  };
  output.error = assemble_report(
      snapshot.event_sequence, snapshot.topology.generation, snapshot.quota,
      options, output.report.raw,
      build_ep(LayoutKind::hot, snapshot.topology.hot),
      build_ep(LayoutKind::cold, snapshot.topology.cold), output.report);
  return output;
}

bool validate_report(const CapacitySnapshot& snapshot, MountOptions options,
                     const CapacityReport& report) noexcept {
  try {
    const auto expected = compute(snapshot, options);
    return expected && expected.report == report &&
           report.mount.available_blocks <= report.mount.free_blocks &&
           report.mount.free_blocks <= report.mount.blocks &&
           report.conservative_logical_free_bytes <=
               report.conservative_logical_total_bytes;
  } catch (...) {
    return false;
  }
}

struct CapacityTracker::Impl {
  using RankSet = std::set<std::pair<std::uint64_t, std::size_t>, std::greater<>>;

  struct DeviceMeta {
    std::size_t node_idx{};
    std::uint64_t watermark_ceiling{};
    std::uint64_t repair_ceiling{};
    bool watermark_reduces{};
    bool repair_reduces{};
  };

  struct TopologyIndex {
    std::vector<DeviceMeta> device_meta;
    std::unordered_map<std::string, std::size_t> device_idx;
    std::vector<NodeCapacity> nodes;
    std::unordered_map<std::string, std::size_t> node_idx;
    RankSet free_rank;
    RankSet watermark_rank;
    RankSet repair_rank;
    RankSet ordinary_rank;
    RawCapacity raw{};
    std::uint64_t sum_repair_reserved{0};
    std::size_t watermark_reduces_count{0};
    std::size_t repair_reduces_count{0};
    std::uint64_t hot_total_raw{0};
    std::uint64_t cold_total_raw{0};
  };

  struct PublishedState {
    CapacitySnapshot snapshot;
    CapacityReport report;
    platform::ports::CapacityObservation observation;
  };

  static CapacityErrc build_index(const TopologySnapshot& topology,
                                  TopologyIndex& idx) {
    idx.device_meta.clear();
    idx.device_idx.clear();
    idx.nodes.clear();
    idx.node_idx.clear();
    idx.free_rank.clear();
    idx.watermark_rank.clear();
    idx.repair_rank.clear();
    idx.ordinary_rank.clear();
    idx.raw = RawCapacity{};
    idx.sum_repair_reserved = 0;
    idx.watermark_reduces_count = 0;
    idx.repair_reduces_count = 0;

    idx.device_meta.resize(topology.devices.size());
    idx.device_idx.reserve(topology.devices.size());
    for (std::size_t i = 0; i < topology.devices.size(); ++i) {
      const auto& dev = topology.devices[i];
      idx.device_idx.emplace(dev.device_id, i);
      const auto free = dev.total_bytes - dev.used_bytes;
      if (!add(idx.raw.discovered_total_bytes, dev.total_bytes) ||
          !add(idx.raw.discovered_used_bytes, dev.used_bytes) ||
          !add(idx.raw.discovered_free_bytes, free) ||
          !add(idx.sum_repair_reserved, dev.repair_reserved_bytes)) {
        return CapacityErrc::capacity_overflow;
      }
      if (!dev.eligible) continue;

      const auto wm_ceil =
          percentage(dev.total_bytes, dev.critical_watermark_percent);
      const auto wm =
          dev.used_bytes >= wm_ceil ? 0 : wm_ceil - dev.used_bytes;
      const auto rep_ceil = dev.total_bytes - dev.repair_reserved_bytes;
      const auto rep =
          dev.used_bytes >= rep_ceil ? 0 : rep_ceil - dev.used_bytes;
      const auto ord = std::min(wm, rep);
      if (!add(idx.raw.eligible_total_bytes, dev.total_bytes) ||
          !add(idx.raw.eligible_used_bytes, dev.used_bytes) ||
          !add(idx.raw.eligible_free_bytes, free) ||
          !add(idx.raw.watermark_headroom_bytes, wm) ||
          !add(idx.raw.repair_headroom_bytes, rep) ||
          !add(idx.raw.ordinary_headroom_bytes, ord)) {
        return CapacityErrc::capacity_overflow;
      }

      auto [nit, inserted] = idx.node_idx.emplace(dev.node_id, idx.nodes.size());
      if (inserted) idx.nodes.emplace_back();
      const std::size_t nidx = nit->second;
      auto& node = idx.nodes[nidx];
      if (!add(node.total, dev.total_bytes) || !add(node.free, free) ||
          !add(node.watermark, wm) || !add(node.repair, rep) ||
          !add(node.ordinary, ord)) {
        return CapacityErrc::capacity_overflow;
      }
      const bool wm_red = wm < free;
      const bool rep_red = rep < free;
      idx.device_meta[i] = {nidx, wm_ceil, rep_ceil, wm_red, rep_red};
      if (wm_red) ++idx.watermark_reduces_count;
      if (rep_red) ++idx.repair_reduces_count;
    }

    for (std::size_t n = 0; n < idx.nodes.size(); ++n) {
      const auto& node = idx.nodes[n];
      idx.free_rank.emplace(node.free, n);
      idx.watermark_rank.emplace(node.watermark, n);
      idx.repair_rank.emplace(node.repair, n);
      idx.ordinary_rank.emplace(node.ordinary, n);
    }

    auto total_raw_for = [&](std::uint8_t width) noexcept -> std::uint64_t {
      if (width == 0 || idx.nodes.size() < width) return 0;
      std::array<std::uint64_t, kMaxTopNodes> top{};
      const std::size_t track = static_cast<std::size_t>(width - 1);
      for (const auto& node : idx.nodes) {
        if (track > 0 && node.total > top[track - 1]) {
          top[track - 1] = node.total;
          for (std::size_t i = track - 1; i > 0 && top[i] > top[i - 1]; --i) {
            std::swap(top[i], top[i - 1]);
          }
        }
      }
      return balanced_raw_top(idx.raw.eligible_total_bytes, top,
                              idx.nodes.size(), width);
    };
    idx.hot_total_raw = total_raw_for(topology.hot.width());
    idx.cold_total_raw = total_raw_for(topology.cold.width());
    return CapacityErrc::none;
  }

  static CapacityErrc build_report_from_index(
      std::uint64_t event_sequence, const TopologySnapshot& topology,
      const QuotaSnapshot& quota, MountOptions options,
      const TopologyIndex& idx, CapacityReport& out) noexcept {
    const auto top_free = top_values(idx.free_rank);
    const auto top_wm = top_values(idx.watermark_rank);
    const auto top_rep = top_values(idx.repair_rank);
    const auto top_ord = top_values(idx.ordinary_rank);
    const std::size_t n_nodes = idx.nodes.size();
    const bool wm_red = idx.watermark_reduces_count > 0;
    const bool rep_red = idx.repair_reduces_count > 0;

    auto make_ep = [&](LayoutKind kind, Geometry geom,
                       std::uint64_t total_raw) noexcept {
      const auto w = geom.width();
      return finalize_endpoint(
          kind, geom, quota, idx.raw, n_nodes, wm_red, rep_red, total_raw,
          balanced_raw_top(idx.raw.eligible_free_bytes, top_free, n_nodes, w),
          balanced_raw_top(idx.raw.watermark_headroom_bytes, top_wm, n_nodes,
                           w),
          balanced_raw_top(idx.raw.repair_headroom_bytes, top_rep, n_nodes, w),
          balanced_raw_top(idx.raw.ordinary_headroom_bytes, top_ord, n_nodes,
                           w));
    };

    return assemble_report(
        event_sequence, topology.generation, quota, options, idx.raw,
        make_ep(LayoutKind::hot, topology.hot, idx.hot_total_raw),
        make_ep(LayoutKind::cold, topology.cold, idx.cold_total_raw), out);
  }

  void apply_device_used_delta(std::size_t dev_idx, std::uint64_t new_used) {
    auto& dev = state.topology.devices[dev_idx];
    const auto old_used = dev.used_bytes;
    if (old_used == new_used) return;
    const auto old_free = dev.total_bytes - old_used;
    const auto new_free = dev.total_bytes - new_used;

    index.raw.discovered_used_bytes =
        index.raw.discovered_used_bytes - old_used + new_used;
    index.raw.discovered_free_bytes =
        index.raw.discovered_free_bytes - old_free + new_free;
    dev.used_bytes = new_used;
    if (!dev.eligible) return;

    auto& meta = index.device_meta[dev_idx];
    const auto old_wm =
        old_used >= meta.watermark_ceiling ? 0 : meta.watermark_ceiling - old_used;
    const auto new_wm =
        new_used >= meta.watermark_ceiling ? 0 : meta.watermark_ceiling - new_used;
    const auto old_rep =
        old_used >= meta.repair_ceiling ? 0 : meta.repair_ceiling - old_used;
    const auto new_rep =
        new_used >= meta.repair_ceiling ? 0 : meta.repair_ceiling - new_used;
    const auto old_ord = std::min(old_wm, old_rep);
    const auto new_ord = std::min(new_wm, new_rep);

    index.raw.eligible_used_bytes =
        index.raw.eligible_used_bytes - old_used + new_used;
    index.raw.eligible_free_bytes =
        index.raw.eligible_free_bytes - old_free + new_free;
    index.raw.watermark_headroom_bytes =
        index.raw.watermark_headroom_bytes - old_wm + new_wm;
    index.raw.repair_headroom_bytes =
        index.raw.repair_headroom_bytes - old_rep + new_rep;
    index.raw.ordinary_headroom_bytes =
        index.raw.ordinary_headroom_bytes - old_ord + new_ord;

    const std::size_t nidx = meta.node_idx;
    auto& node = index.nodes[nidx];
    index.free_rank.erase({node.free, nidx});
    index.watermark_rank.erase({node.watermark, nidx});
    index.repair_rank.erase({node.repair, nidx});
    index.ordinary_rank.erase({node.ordinary, nidx});

    node.free = node.free - old_free + new_free;
    node.watermark = node.watermark - old_wm + new_wm;
    node.repair = node.repair - old_rep + new_rep;
    node.ordinary = node.ordinary - old_ord + new_ord;

    index.free_rank.emplace(node.free, nidx);
    index.watermark_rank.emplace(node.watermark, nidx);
    index.repair_rank.emplace(node.repair, nidx);
    index.ordinary_rank.emplace(node.ordinary, nidx);

    const bool new_wm_red = new_wm < new_free;
    if (meta.watermark_reduces != new_wm_red) {
      meta.watermark_reduces = new_wm_red;
      if (new_wm_red) {
        ++index.watermark_reduces_count;
      } else {
        --index.watermark_reduces_count;
      }
    }
    const bool new_rep_red = new_rep < new_free;
    if (meta.repair_reduces != new_rep_red) {
      meta.repair_reduces = new_rep_red;
      if (new_rep_red) {
        ++index.repair_reduces_count;
      } else {
        --index.repair_reduces_count;
      }
    }
  }

  std::shared_ptr<const PublishedState> publish_locked() {
    auto next = std::make_shared<PublishedState>();
    next->snapshot = state;
    next->report = current;
    next->observation =
        make_observation(current, index.sum_repair_reserved);
    {
      std::lock_guard<std::mutex> pl(publish_mutex);
      published = next;
    }
    return next;
  }

  std::shared_ptr<const PublishedState> load_published() const {
    std::lock_guard<std::mutex> pl(publish_mutex);
    return published;
  }

  void emit_if_configured(
      const std::shared_ptr<const PublishedState>& pub) const {
    if (metrics_and_budget != nullptr && pub != nullptr) {
      (void)metrics_and_budget->metrics().replace_capacity(pub->observation);
    }
  }

  mutable std::mutex mutation_mutex;
  mutable std::mutex publish_mutex;
  MountOptions options;
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  CapacitySnapshot state;
  TopologyIndex index;
  CapacityReport current;
  std::shared_ptr<const PublishedState> published;
};

CapacityTracker::CapacityTracker(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

CapacityTracker::~CapacityTracker() = default;

TrackerResult CapacityTracker::open(
    CapacitySnapshot initial, MountOptions options,
    platform::ports::MetricsAndBudgetPort* metrics_and_budget) {
  const auto valid = validate_input(initial, options);
  if (valid != CapacityErrc::none) return {{}, valid};

  auto impl = std::make_unique<Impl>();
  impl->options = options;
  impl->metrics_and_budget = metrics_and_budget;
  const auto idx_err = Impl::build_index(initial.topology, impl->index);
  if (idx_err != CapacityErrc::none) return {{}, idx_err};

  const auto rep_err = Impl::build_report_from_index(
      initial.event_sequence, initial.topology, initial.quota, options,
      impl->index, impl->current);
  if (rep_err != CapacityErrc::none) return {{}, rep_err};

  impl->state = std::move(initial);
  auto pub = impl->publish_locked();
  impl->emit_if_configured(pub);
  return {std::shared_ptr<CapacityTracker>(new CapacityTracker(std::move(impl))),
          CapacityErrc::none};
}

CapacitySnapshot CapacityTracker::snapshot() const {
  return impl_->load_published()->snapshot;
}

CapacityReport CapacityTracker::report() const {
  return impl_->load_published()->report;
}

platform::cluster::CapacitySnapshot CapacityTracker::cluster_snapshot() const {
  return to_cluster_snapshot(impl_->load_published()->snapshot);
}

platform::ports::CapacityObservation CapacityTracker::capacity_observation()
    const {
  return impl_->load_published()->observation;
}

int CapacityTracker::record_allocation(
    std::uint64_t event_sequence, LayoutKind layout,
    std::uint64_t logical_bytes, const std::vector<DeviceCharge>& charges) {
  std::uint64_t raw_bytes = 0;
  if (logical_bytes == 0 || !validate_charges_shape(charges, raw_bytes)) {
    return EINVAL;
  }

  std::shared_ptr<const Impl::PublishedState> pub;
  {
    std::lock_guard<std::mutex> lock(impl_->mutation_mutex);
    if (event_sequence <= impl_->state.event_sequence) return ESTALE;
    const auto& endpoint_now = select(impl_->current, layout);
    if (logical_bytes > endpoint_now.quota_logical_remaining_bytes ||
        raw_bytes > endpoint_now.quota_raw_remaining_bytes) {
      return EDQUOT;
    }
    if (logical_bytes > endpoint_now.physical_logical_free_bytes ||
        raw_bytes > endpoint_now.ordinary_raw_free_bytes ||
        logical_bytes > ratio_floor(raw_bytes, endpoint_now.geometry.k,
                                    endpoint_now.geometry.width())) {
      return ENOSPC;
    }

    struct UndoEntry {
      std::size_t idx;
      std::uint64_t old_used;
    };
    std::vector<UndoEntry> touched;
    touched.reserve(charges.size());
    for (const auto& charge : charges) {
      const auto it = impl_->index.device_idx.find(charge.device_id);
      if (it == impl_->index.device_idx.end()) return ENOSPC;
      const std::size_t didx = it->second;
      const auto& dev = impl_->state.topology.devices[didx];
      if (!dev.eligible || charge.raw_bytes > dev.total_bytes - dev.used_bytes) {
        return ENOSPC;
      }
      const auto& meta = impl_->index.device_meta[didx];
      const auto ceiling =
          std::min(meta.watermark_ceiling, meta.repair_ceiling);
      if (dev.used_bytes > ceiling ||
          charge.raw_bytes > ceiling - dev.used_bytes) {
        return ENOSPC;
      }
      touched.push_back({didx, dev.used_bytes});
    }

    std::uint64_t new_logical_used = impl_->state.quota.logical_used_bytes;
    std::uint64_t new_raw_used = impl_->state.quota.raw_used_bytes;
    if (!add(new_logical_used, logical_bytes) ||
        !add(new_raw_used, raw_bytes)) {
      return EOVERFLOW;
    }

    for (std::size_t i = 0; i < charges.size(); ++i) {
      impl_->apply_device_used_delta(
          touched[i].idx, touched[i].old_used + charges[i].raw_bytes);
    }
    const auto old_quota = impl_->state.quota;
    impl_->state.quota.logical_used_bytes = new_logical_used;
    impl_->state.quota.raw_used_bytes = new_raw_used;

    CapacityReport next_report;
    const auto err = Impl::build_report_from_index(
        event_sequence, impl_->state.topology, impl_->state.quota,
        impl_->options, impl_->index, next_report);
    if (err != CapacityErrc::none) {
      for (const auto& u : touched) {
        impl_->apply_device_used_delta(u.idx, u.old_used);
      }
      impl_->state.quota = old_quota;
      return errno_for(err);
    }

    impl_->state.event_sequence = event_sequence;
    impl_->current = std::move(next_report);
    pub = impl_->publish_locked();
  }
  impl_->emit_if_configured(pub);
  return 0;
}

int CapacityTracker::record_release(
    std::uint64_t event_sequence, std::uint64_t logical_bytes,
    const std::vector<DeviceCharge>& charges) {
  std::uint64_t raw_bytes = 0;
  if (logical_bytes == 0 || !validate_charges_shape(charges, raw_bytes)) {
    return EINVAL;
  }

  std::shared_ptr<const Impl::PublishedState> pub;
  {
    std::lock_guard<std::mutex> lock(impl_->mutation_mutex);
    if (event_sequence <= impl_->state.event_sequence) return ESTALE;
    if (logical_bytes > impl_->state.quota.logical_used_bytes ||
        raw_bytes > impl_->state.quota.raw_used_bytes) {
      return EINVAL;
    }

    struct UndoEntry {
      std::size_t idx;
      std::uint64_t old_used;
    };
    std::vector<UndoEntry> touched;
    touched.reserve(charges.size());
    for (const auto& charge : charges) {
      const auto it = impl_->index.device_idx.find(charge.device_id);
      if (it == impl_->index.device_idx.end()) return EINVAL;
      const std::size_t didx = it->second;
      const auto& dev = impl_->state.topology.devices[didx];
      if (charge.raw_bytes > dev.used_bytes) return EINVAL;
      touched.push_back({didx, dev.used_bytes});
    }

    for (std::size_t i = 0; i < charges.size(); ++i) {
      impl_->apply_device_used_delta(
          touched[i].idx, touched[i].old_used - charges[i].raw_bytes);
    }
    const auto old_quota = impl_->state.quota;
    impl_->state.quota.logical_used_bytes -= logical_bytes;
    impl_->state.quota.raw_used_bytes -= raw_bytes;

    CapacityReport next_report;
    const auto err = Impl::build_report_from_index(
        event_sequence, impl_->state.topology, impl_->state.quota,
        impl_->options, impl_->index, next_report);
    if (err != CapacityErrc::none) {
      for (const auto& u : touched) {
        impl_->apply_device_used_delta(u.idx, u.old_used);
      }
      impl_->state.quota = old_quota;
      return errno_for(err);
    }

    impl_->state.event_sequence = event_sequence;
    impl_->current = std::move(next_report);
    pub = impl_->publish_locked();
  }
  impl_->emit_if_configured(pub);
  return 0;
}

int CapacityTracker::replace_topology(std::uint64_t event_sequence,
                                      TopologySnapshot topology) {
  const auto valid = validate_topology(topology);
  if (valid != CapacityErrc::none) return errno_for(valid);

  Impl::TopologyIndex next_index;
  const auto idx_err = Impl::build_index(topology, next_index);
  if (idx_err != CapacityErrc::none) return errno_for(idx_err);

  std::shared_ptr<const Impl::PublishedState> pub;
  {
    std::lock_guard<std::mutex> lock(impl_->mutation_mutex);
    if (event_sequence <= impl_->state.event_sequence ||
        topology.generation <= impl_->state.topology.generation) {
      return ESTALE;
    }
    CapacityReport next_report;
    const auto rep_err = Impl::build_report_from_index(
        event_sequence, topology, impl_->state.quota, impl_->options,
        next_index, next_report);
    if (rep_err != CapacityErrc::none) return errno_for(rep_err);

    impl_->state.event_sequence = event_sequence;
    impl_->state.topology = std::move(topology);
    impl_->index = std::move(next_index);
    impl_->current = std::move(next_report);
    pub = impl_->publish_locked();
  }
  impl_->emit_if_configured(pub);
  return 0;
}

int CapacityTracker::replace_quota(std::uint64_t event_sequence,
                                   QuotaSnapshot quota) {
  std::shared_ptr<const Impl::PublishedState> pub;
  {
    std::lock_guard<std::mutex> lock(impl_->mutation_mutex);
    if (event_sequence <= impl_->state.event_sequence ||
        quota.generation <= impl_->state.quota.generation) {
      return ESTALE;
    }
    CapacityReport next_report;
    const auto rep_err = Impl::build_report_from_index(
        event_sequence, impl_->state.topology, quota, impl_->options,
        impl_->index, next_report);
    if (rep_err != CapacityErrc::none) return errno_for(rep_err);

    impl_->state.event_sequence = event_sequence;
    impl_->state.quota = std::move(quota);
    impl_->current = std::move(next_report);
    pub = impl_->publish_locked();
  }
  impl_->emit_if_configured(pub);
  return 0;
}

int CapacityTracker::reconcile(CapacitySnapshot authoritative) {
  const auto valid = validate_input(authoritative, impl_->options);
  if (valid != CapacityErrc::none) return errno_for(valid);

  Impl::TopologyIndex next_index;
  const auto idx_err = Impl::build_index(authoritative.topology, next_index);
  if (idx_err != CapacityErrc::none) return errno_for(idx_err);

  CapacityReport next_report;
  const auto rep_err = Impl::build_report_from_index(
      authoritative.event_sequence, authoritative.topology, authoritative.quota,
      impl_->options, next_index, next_report);
  if (rep_err != CapacityErrc::none) return errno_for(rep_err);

  std::shared_ptr<const Impl::PublishedState> pub;
  {
    std::lock_guard<std::mutex> lock(impl_->mutation_mutex);
    if (authoritative.event_sequence < impl_->state.event_sequence ||
        authoritative.topology.generation < impl_->state.topology.generation ||
        authoritative.quota.generation < impl_->state.quota.generation) {
      return ESTALE;
    }
    impl_->state = std::move(authoritative);
    impl_->index = std::move(next_index);
    impl_->current = std::move(next_report);
    pub = impl_->publish_locked();
  }
  impl_->emit_if_configured(pub);
  return 0;
}

}  // namespace harnessfs::client::statfs
