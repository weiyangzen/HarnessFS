#include <harnessfs/client/statfs/statfs.hpp>

#include <algorithm>
#include <cerrno>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <utility>

namespace harnessfs::client::statfs {
namespace {

constexpr std::uint64_t kUnlimited =
    std::numeric_limits<std::uint64_t>::max();

bool add(std::uint64_t& target, std::uint64_t value) {
  if (value > kUnlimited - target) return false;
  target += value;
  return true;
}

std::uint64_t remaining(std::optional<std::uint64_t> limit,
                        std::uint64_t used) {
  if (!limit) return kUnlimited;
  return used >= *limit ? 0 : *limit - used;
}

std::uint64_t percentage(std::uint64_t value, std::uint8_t percent) {
  return (value / 100U) * percent +
         ((value % 100U) * percent) / 100U;
}

std::uint64_t ratio_floor(std::uint64_t value, std::uint8_t numerator,
                          std::uint8_t denominator) {
  return (value / denominator) * numerator +
         ((value % denominator) * numerator) / denominator;
}

std::uint64_t ratio_floor_capped(std::uint64_t value,
                                 std::uint8_t numerator,
                                 std::uint8_t denominator) {
  const std::uint64_t quotient = value / denominator;
  if (quotient > kUnlimited / numerator) return kUnlimited;
  const std::uint64_t whole = quotient * numerator;
  const std::uint64_t part =
      ((value % denominator) * numerator) / denominator;
  return part > kUnlimited - whole ? kUnlimited : whole + part;
}

std::uint64_t ratio_ceil_capped(std::uint64_t value,
                                std::uint8_t numerator,
                                std::uint8_t denominator) {
  const auto floor = ratio_floor_capped(value, numerator, denominator);
  if (floor == kUnlimited) return floor;
  const auto remainder_product = (value % denominator) * numerator;
  return remainder_product % denominator == 0 ? floor : floor + 1U;
}

bool valid_geometry(Geometry geometry, LayoutKind layout) {
  const auto width = static_cast<unsigned>(geometry.k) + geometry.m;
  return geometry.k >= 1 && geometry.k <= 4 && geometry.m >= 1 &&
         geometry.m <= 2 && width <= 6 &&
         (layout != LayoutKind::hot || geometry.k == 1);
}

CapacityErrc validate_input(const CapacitySnapshot& snapshot,
                            MountOptions options) {
  if (snapshot.topology.devices.empty()) return CapacityErrc::empty_topology;
  if (!valid_geometry(snapshot.topology.hot, LayoutKind::hot) ||
      !valid_geometry(snapshot.topology.cold, LayoutKind::cold)) {
    return CapacityErrc::invalid_geometry;
  }
  if (options.block_size == 0 ||
      (options.block_size & (options.block_size - 1U)) != 0 ||
      options.name_max == 0 || options.free_files > options.files) {
    return CapacityErrc::invalid_mount_options;
  }
  std::set<std::string> device_ids;
  for (const auto& device : snapshot.topology.devices) {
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

std::vector<std::uint64_t> values(const Stages& stages,
                                  std::uint64_t NodeCapacity::*field) {
  std::vector<std::uint64_t> output;
  output.reserve(stages.nodes.size());
  for (const auto& [_, node] : stages.nodes) output.push_back(node.*field);
  return output;
}

std::uint64_t balanced_raw(const std::vector<std::uint64_t>& capacities,
                           std::uint8_t width) {
  if (capacities.size() < width) return 0;
  std::uint64_t sum = 0;
  for (const auto capacity : capacities) {
    // validate_input's caller checked aggregate sums through accumulate_device.
    sum += capacity;
  }
  std::uint64_t low = 0;
  std::uint64_t high = sum / width;
  while (low < high) {
    const auto midpoint = low + (high - low) / 2U + 1U;
    std::uint64_t supplied = 0;
    for (const auto capacity : capacities) {
      supplied += std::min(capacity, midpoint);
    }
    if (supplied >= midpoint * width) {
      low = midpoint;
    } else {
      high = midpoint - 1U;
    }
  }
  return low * width;
}

Limit physical_causes(const LayoutCapacity& endpoint,
                      const RawCapacity& raw, const Stages& stages) {
  Limit result = Limit::none;
  if (endpoint.placement_raw_free_bytes < endpoint.placement_raw_total_bytes) {
    result |= Limit::physical;
  }
  if (stages.watermark_reduces &&
      endpoint.ordinary_raw_free_bytes < endpoint.placement_raw_free_bytes) {
    result |= Limit::watermark;
  }
  if (stages.repair_reduces &&
      endpoint.ordinary_raw_free_bytes < endpoint.placement_raw_free_bytes) {
    result |= Limit::repair_reserve;
  }
  if (stages.nodes.size() < endpoint.geometry.width()) {
    result |= Limit::unavailable_topology;
  }
  if (endpoint.placement_raw_free_bytes < raw.eligible_free_bytes ||
      endpoint.ordinary_raw_free_bytes < raw.ordinary_headroom_bytes) {
    result |= Limit::topology_balance;
  }
  return result;
}

LayoutCapacity endpoint(LayoutKind kind, Geometry geometry,
                        const CapacitySnapshot& snapshot,
                        const RawCapacity& raw, const Stages& stages) {
  LayoutCapacity result;
  result.layout = kind;
  result.geometry = geometry;
  const auto width = geometry.width();
  result.placement_raw_total_bytes =
      balanced_raw(values(stages, &NodeCapacity::total), width);
  result.logical_capacity_bytes =
      ratio_floor(result.placement_raw_total_bytes, geometry.k, width);
  result.placement_raw_free_bytes =
      balanced_raw(values(stages, &NodeCapacity::free), width);
  result.watermark_raw_free_bytes =
      balanced_raw(values(stages, &NodeCapacity::watermark), width);
  result.repair_raw_free_bytes =
      balanced_raw(values(stages, &NodeCapacity::repair), width);
  result.ordinary_raw_free_bytes =
      balanced_raw(values(stages, &NodeCapacity::ordinary), width);
  result.physical_logical_free_bytes =
      ratio_floor(result.ordinary_raw_free_bytes, geometry.k, width);
  result.quota_raw_remaining_bytes =
      remaining(snapshot.quota.raw_limit_bytes, snapshot.quota.raw_used_bytes);
  result.quota_logical_remaining_bytes = remaining(
      snapshot.quota.logical_limit_bytes, snapshot.quota.logical_used_bytes);
  const auto raw_quota_logical =
      ratio_floor(result.quota_raw_remaining_bytes, geometry.k, width);
  result.available_logical_bytes =
      std::min({result.physical_logical_free_bytes, raw_quota_logical,
                result.quota_logical_remaining_bytes});
  result.available_raw_bytes = std::min(
      {result.ordinary_raw_free_bytes, result.quota_raw_remaining_bytes,
       ratio_ceil_capped(result.quota_logical_remaining_bytes, width,
                         geometry.k)});
  result.effective_logical_total_bytes = snapshot.quota.logical_used_bytes;
  (void)add(result.effective_logical_total_bytes,
            result.available_logical_bytes);
  result.stranded_free_bytes =
      raw.eligible_free_bytes - result.placement_raw_free_bytes;

  result.constraints = physical_causes(result, raw, stages);
  if (snapshot.quota.raw_limit_bytes &&
      raw_quota_logical < result.physical_logical_free_bytes) {
    result.constraints |= Limit::raw_quota;
  }
  if (snapshot.quota.logical_limit_bytes &&
      result.quota_logical_remaining_bytes <
          std::min(result.physical_logical_free_bytes, raw_quota_logical)) {
    result.constraints |= Limit::logical_quota;
  }

  if (result.available_logical_bytes == result.physical_logical_free_bytes) {
    result.limiting_cause |= physical_causes(result, raw, stages);
    if (result.limiting_cause == Limit::none) {
      result.limiting_cause = Limit::physical;
    }
  }
  if (snapshot.quota.raw_limit_bytes &&
      result.available_logical_bytes == raw_quota_logical) {
    result.limiting_cause |= Limit::raw_quota;
  }
  if (snapshot.quota.logical_limit_bytes &&
      result.available_logical_bytes ==
          result.quota_logical_remaining_bytes) {
    result.limiting_cause |= Limit::logical_quota;
  }

  const bool physical_empty = result.physical_logical_free_bytes == 0;
  const bool quota_empty =
      (snapshot.quota.logical_limit_bytes &&
       result.quota_logical_remaining_bytes == 0) ||
      (snapshot.quota.raw_limit_bytes && raw_quota_logical == 0);
  if (physical_empty && quota_empty) {
    result.exhaustion = Exhaustion::physical_and_quota;
  } else if (physical_empty) {
    result.exhaustion = Exhaustion::physical;
  } else if (quota_empty) {
    result.exhaustion = Exhaustion::quota;
  }
  return result;
}

int errno_for(CapacityErrc error) {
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

const LayoutCapacity& select(const CapacityReport& report, LayoutKind layout) {
  return layout == LayoutKind::hot ? report.hot : report.cold;
}

}  // namespace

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
  output.report.event_sequence = snapshot.event_sequence;
  output.report.topology_generation = snapshot.topology.generation;
  output.report.quota_generation = snapshot.quota.generation;
  output.report.hot = endpoint(LayoutKind::hot, snapshot.topology.hot, snapshot,
                               output.report.raw, stages);
  output.report.cold = endpoint(LayoutKind::cold, snapshot.topology.cold,
                                snapshot, output.report.raw, stages);
  if (output.report.hot.available_logical_bytes >
          kUnlimited - snapshot.quota.logical_used_bytes ||
      output.report.cold.available_logical_bytes >
          kUnlimited - snapshot.quota.logical_used_bytes) {
    output.error = CapacityErrc::capacity_overflow;
    return output;
  }
  output.report.raw.writable_headroom_bytes =
      std::min(output.report.hot.available_raw_bytes,
               output.report.cold.available_raw_bytes);
  output.report.conservative_logical_free_bytes =
      std::min(output.report.hot.available_logical_bytes,
               output.report.cold.available_logical_bytes);
  output.report.conservative_logical_total_bytes =
      snapshot.quota.logical_used_bytes;
  if (!add(output.report.conservative_logical_total_bytes,
           output.report.conservative_logical_free_bytes)) {
    output.error = CapacityErrc::capacity_overflow;
    return output;
  }
  output.report.constraints =
      output.report.hot.constraints | output.report.cold.constraints;
  const bool physical_empty =
      output.report.hot.exhaustion == Exhaustion::physical ||
      output.report.hot.exhaustion == Exhaustion::physical_and_quota ||
      output.report.cold.exhaustion == Exhaustion::physical ||
      output.report.cold.exhaustion == Exhaustion::physical_and_quota;
  const bool quota_empty =
      output.report.hot.exhaustion == Exhaustion::quota ||
      output.report.hot.exhaustion == Exhaustion::physical_and_quota ||
      output.report.cold.exhaustion == Exhaustion::quota ||
      output.report.cold.exhaustion == Exhaustion::physical_and_quota;
  if (physical_empty && quota_empty) {
    output.report.exhaustion = Exhaustion::physical_and_quota;
  } else if (physical_empty) {
    output.report.exhaustion = Exhaustion::physical;
  } else if (quota_empty) {
    output.report.exhaustion = Exhaustion::quota;
  }

  const auto physical_logical_free =
      std::min(output.report.hot.physical_logical_free_bytes,
               output.report.cold.physical_logical_free_bytes);
  const auto free_blocks = physical_logical_free / options.block_size;
  const auto available_blocks =
      output.report.conservative_logical_free_bytes / options.block_size;
  const auto used_blocks = snapshot.quota.logical_used_bytes == 0
                               ? 0
                               : 1U + (snapshot.quota.logical_used_bytes - 1U) /
                                            options.block_size;
  std::uint64_t blocks = used_blocks;
  if (!add(blocks, free_blocks)) {
    output.error = CapacityErrc::capacity_overflow;
    return output;
  }
  output.report.mount = {blocks, free_blocks, available_blocks,
                         options.files, options.free_files,
                         options.block_size, options.name_max};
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
  mutable std::mutex mutex;
  CapacitySnapshot state;
  MountOptions options;
  CapacityReport current;
};

CapacityTracker::CapacityTracker(CapacitySnapshot initial, MountOptions options,
                                 CapacityReport report)
    : impl_(std::make_unique<Impl>()) {
  impl_->state = std::move(initial);
  impl_->options = options;
  impl_->current = std::move(report);
}

CapacityTracker::~CapacityTracker() = default;

TrackerResult CapacityTracker::open(CapacitySnapshot initial,
                                    MountOptions options) {
  auto calculated = compute(initial, options);
  if (!calculated) return {{}, calculated.error};
  return {std::shared_ptr<CapacityTracker>(new CapacityTracker(
              std::move(initial), options, std::move(calculated.report))),
          CapacityErrc::none};
}

CapacitySnapshot CapacityTracker::snapshot() const {
  std::lock_guard lock(impl_->mutex);
  return impl_->state;
}

CapacityReport CapacityTracker::report() const {
  std::lock_guard lock(impl_->mutex);
  return impl_->current;
}

int CapacityTracker::record_allocation(
    std::uint64_t event_sequence, LayoutKind layout,
    std::uint64_t logical_bytes, const std::vector<DeviceCharge>& charges) {
  std::lock_guard lock(impl_->mutex);
  if (event_sequence <= impl_->state.event_sequence) return ESTALE;
  if (logical_bytes == 0 || charges.empty()) return EINVAL;
  const auto& endpoint_now = select(impl_->current, layout);
  std::uint64_t raw_bytes = 0;
  std::set<std::string> charged;
  for (const auto& charge : charges) {
    if (charge.device_id.empty() || charge.raw_bytes == 0 ||
        !charged.insert(charge.device_id).second ||
        !add(raw_bytes, charge.raw_bytes)) {
      return EINVAL;
    }
  }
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

  auto candidate = impl_->state;
  for (const auto& charge : charges) {
    const auto device = std::find_if(
        candidate.topology.devices.begin(), candidate.topology.devices.end(),
        [&](const auto& value) { return value.device_id == charge.device_id; });
    if (device == candidate.topology.devices.end() || !device->eligible ||
        charge.raw_bytes > device->total_bytes - device->used_bytes) {
      return ENOSPC;
    }
    const auto watermark_ceiling = percentage(
        device->total_bytes, device->critical_watermark_percent);
    const auto repair_ceiling =
        device->total_bytes - device->repair_reserved_bytes;
    const auto ceiling = std::min(watermark_ceiling, repair_ceiling);
    if (device->used_bytes > ceiling ||
        charge.raw_bytes > ceiling - device->used_bytes) {
      return ENOSPC;
    }
    device->used_bytes += charge.raw_bytes;
  }
  if (!add(candidate.quota.logical_used_bytes, logical_bytes) ||
      !add(candidate.quota.raw_used_bytes, raw_bytes)) {
    return EOVERFLOW;
  }
  candidate.event_sequence = event_sequence;
  const auto calculated = compute(candidate, impl_->options);
  if (!calculated) return errno_for(calculated.error);
  impl_->state = std::move(candidate);
  impl_->current = calculated.report;
  return 0;
}

int CapacityTracker::record_release(
    std::uint64_t event_sequence, std::uint64_t logical_bytes,
    const std::vector<DeviceCharge>& charges) {
  std::lock_guard lock(impl_->mutex);
  if (event_sequence <= impl_->state.event_sequence) return ESTALE;
  if (logical_bytes == 0 || charges.empty()) return EINVAL;
  auto candidate = impl_->state;
  std::uint64_t raw_bytes = 0;
  std::set<std::string> released;
  for (const auto& charge : charges) {
    if (charge.device_id.empty() || charge.raw_bytes == 0 ||
        !released.insert(charge.device_id).second ||
        !add(raw_bytes, charge.raw_bytes)) {
      return EINVAL;
    }
    const auto device = std::find_if(
        candidate.topology.devices.begin(), candidate.topology.devices.end(),
        [&](const auto& value) { return value.device_id == charge.device_id; });
    if (device == candidate.topology.devices.end() ||
        charge.raw_bytes > device->used_bytes) {
      return EINVAL;
    }
    device->used_bytes -= charge.raw_bytes;
  }
  if (logical_bytes > candidate.quota.logical_used_bytes ||
      raw_bytes > candidate.quota.raw_used_bytes) {
    return EINVAL;
  }
  candidate.quota.logical_used_bytes -= logical_bytes;
  candidate.quota.raw_used_bytes -= raw_bytes;
  candidate.event_sequence = event_sequence;
  const auto calculated = compute(candidate, impl_->options);
  if (!calculated) return errno_for(calculated.error);
  impl_->state = std::move(candidate);
  impl_->current = calculated.report;
  return 0;
}

int CapacityTracker::replace_topology(std::uint64_t event_sequence,
                                      TopologySnapshot topology) {
  std::lock_guard lock(impl_->mutex);
  if (event_sequence <= impl_->state.event_sequence ||
      topology.generation <= impl_->state.topology.generation) {
    return ESTALE;
  }
  auto candidate = impl_->state;
  candidate.event_sequence = event_sequence;
  candidate.topology = std::move(topology);
  const auto calculated = compute(candidate, impl_->options);
  if (!calculated) return errno_for(calculated.error);
  impl_->state = std::move(candidate);
  impl_->current = calculated.report;
  return 0;
}

int CapacityTracker::replace_quota(std::uint64_t event_sequence,
                                   QuotaSnapshot quota) {
  std::lock_guard lock(impl_->mutex);
  if (event_sequence <= impl_->state.event_sequence ||
      quota.generation <= impl_->state.quota.generation) {
    return ESTALE;
  }
  auto candidate = impl_->state;
  candidate.event_sequence = event_sequence;
  candidate.quota = std::move(quota);
  const auto calculated = compute(candidate, impl_->options);
  if (!calculated) return errno_for(calculated.error);
  impl_->state = std::move(candidate);
  impl_->current = calculated.report;
  return 0;
}

int CapacityTracker::reconcile(CapacitySnapshot authoritative) {
  std::lock_guard lock(impl_->mutex);
  if (authoritative.event_sequence < impl_->state.event_sequence ||
      authoritative.topology.generation < impl_->state.topology.generation ||
      authoritative.quota.generation < impl_->state.quota.generation) {
    return ESTALE;
  }
  const auto calculated = compute(authoritative, impl_->options);
  if (!calculated) return errno_for(calculated.error);
  impl_->state = std::move(authoritative);
  impl_->current = calculated.report;
  return 0;
}

}  // namespace harnessfs::client::statfs
