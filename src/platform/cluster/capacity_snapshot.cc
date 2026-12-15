#include "harnessfs/platform/cluster/capacity_snapshot.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <utility>

namespace harnessfs::platform::cluster {
namespace {

[[nodiscard]] bool checked_add(std::uint64_t a, std::uint64_t b,
                               std::uint64_t& out) noexcept {
  if (a > std::numeric_limits<std::uint64_t>::max() - b) {
    return false;
  }
  out = a + b;
  return true;
}

[[nodiscard]] std::uint64_t device_writable_headroom(
    const DeviceCapacityState& dev) noexcept {
  if (!dev.eligible) {
    return 0;
  }
  const std::uint64_t non_reserved_cap =
      dev.total_bytes - std::min(dev.total_bytes, dev.repair_reserved_bytes);
  const std::uint64_t q = dev.total_bytes / 100ULL;
  const std::uint64_t r = dev.total_bytes % 100ULL;
  const std::uint64_t watermark_cap =
      q * static_cast<std::uint64_t>(dev.critical_watermark_percent) +
      (r * static_cast<std::uint64_t>(dev.critical_watermark_percent)) / 100ULL;
  const std::uint64_t effective_cap =
      std::min(non_reserved_cap, watermark_cap);
  if (dev.used_bytes >= effective_cap) {
    return 0;
  }
  return effective_cap - dev.used_bytes;
}

}  // namespace

Status validate_capacity_snapshot(const CapacitySnapshot& snapshot) noexcept {
  const auto& topo = snapshot.topology;
  if (topo.devices.empty()) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "capacity snapshot topology has no devices");
  }
  if (topo.hot.has_value() && !topo.hot->is_configured()) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "hot geometry must have non-zero k");
  }
  if (topo.cold.has_value() && !topo.cold->is_configured()) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "cold geometry must have non-zero k");
  }

  std::set<std::pair<std::string_view, std::string_view>> seen_devices;
  std::uint64_t total_sum = 0;
  std::uint64_t used_sum = 0;
  std::uint64_t reserve_sum = 0;

  for (const auto& dev : topo.devices) {
    if (dev.node_id.empty() || dev.device_id.empty()) {
      return Status::failure(ClusterErrc::invalid_argument,
                             "device node_id and device_id must be non-empty");
    }
    if (!seen_devices.emplace(dev.node_id, dev.device_id).second) {
      return Status::failure(ClusterErrc::conflict,
                             "duplicate device identity in topology snapshot");
    }
    if (dev.critical_watermark_percent == 0U ||
        dev.critical_watermark_percent > 100U) {
      return Status::failure(ClusterErrc::invalid_argument,
                             "critical_watermark_percent must be in [1, 100]");
    }
    if (dev.used_bytes > dev.total_bytes ||
        dev.repair_reserved_bytes > dev.total_bytes) {
      return Status::failure(
          ClusterErrc::invalid_argument,
          "device used_bytes and repair_reserved_bytes cannot exceed total");
    }
    if (!checked_add(total_sum, dev.total_bytes, total_sum) ||
        !checked_add(used_sum, dev.used_bytes, used_sum) ||
        !checked_add(reserve_sum, dev.repair_reserved_bytes, reserve_sum)) {
      return Status::failure(ClusterErrc::overflow,
                             "capacity snapshot aggregate overflow");
    }
  }

  if (snapshot.quota.logical_limit_bytes.has_value() &&
      *snapshot.quota.logical_limit_bytes == 0U) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "logical_limit_bytes cannot be zero if set");
  }
  if (snapshot.quota.raw_limit_bytes.has_value() &&
      *snapshot.quota.raw_limit_bytes == 0U) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "raw_limit_bytes cannot be zero if set");
  }
  return Status::success();
}

Result<CapacitySummary> summarize_capacity(
    const CapacitySnapshot& snapshot) noexcept {
  const Status valid = validate_capacity_snapshot(snapshot);
  if (!valid) {
    return Result<CapacitySummary>::failure(valid.error());
  }

  CapacitySummary summary;
  for (const auto& dev : snapshot.topology.devices) {
    const std::uint64_t dev_free = dev.total_bytes - dev.used_bytes;
    if (!checked_add(summary.discovered_total_bytes, dev.total_bytes,
                     summary.discovered_total_bytes) ||
        !checked_add(summary.discovered_used_bytes, dev.used_bytes,
                     summary.discovered_used_bytes) ||
        !checked_add(summary.discovered_free_bytes, dev_free,
                     summary.discovered_free_bytes) ||
        !checked_add(summary.total_repair_reserved_bytes,
                     dev.repair_reserved_bytes,
                     summary.total_repair_reserved_bytes)) {
      return Result<CapacitySummary>::failure(
          ClusterErrc::overflow, "discovered capacity summation overflow");
    }
    if (dev.eligible) {
      const std::uint64_t headroom = device_writable_headroom(dev);
      if (!checked_add(summary.eligible_total_bytes, dev.total_bytes,
                       summary.eligible_total_bytes) ||
          !checked_add(summary.eligible_used_bytes, dev.used_bytes,
                       summary.eligible_used_bytes) ||
          !checked_add(summary.eligible_free_bytes, dev_free,
                       summary.eligible_free_bytes) ||
          !checked_add(summary.writable_headroom_bytes, headroom,
                       summary.writable_headroom_bytes)) {
        return Result<CapacitySummary>::failure(
            ClusterErrc::overflow, "eligible capacity summation overflow");
      }
    }
  }
  return Result<CapacitySummary>::success(summary);
}

}  // namespace harnessfs::platform::cluster
