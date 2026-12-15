#pragma once

#include "harnessfs/platform/cluster/types.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace harnessfs::platform::cluster {

enum class CapacityLayoutKind : std::uint8_t {
  hot = 1,
  cold = 2,
};

struct GeometrySpec {
  std::uint8_t k{0};
  std::uint8_t m{0};

  [[nodiscard]] constexpr std::uint16_t width() const noexcept {
    return static_cast<std::uint16_t>(k) + static_cast<std::uint16_t>(m);
  }

  [[nodiscard]] constexpr bool is_configured() const noexcept {
    return k > 0 && width() > 0;
  }

  friend constexpr bool operator==(const GeometrySpec&,
                                   const GeometrySpec&) = default;
};

struct DeviceCapacityState {
  std::string node_id{};
  std::string device_id{};
  std::uint64_t total_bytes{};
  std::uint64_t used_bytes{};
  std::uint64_t repair_reserved_bytes{};
  std::uint8_t critical_watermark_percent{90};
  bool eligible{true};

  friend bool operator==(const DeviceCapacityState&,
                         const DeviceCapacityState&) = default;
};

struct TopologyCapacitySnapshot {
  std::uint64_t generation{};
  std::vector<DeviceCapacityState> devices{};
  std::optional<GeometrySpec> hot{};
  std::optional<GeometrySpec> cold{};

  friend bool operator==(const TopologyCapacitySnapshot&,
                         const TopologyCapacitySnapshot&) = default;
};

struct QuotaCapacitySnapshot {
  std::uint64_t generation{};
  std::uint64_t logical_used_bytes{};
  std::uint64_t raw_used_bytes{};
  std::optional<std::uint64_t> logical_limit_bytes{};
  std::optional<std::uint64_t> raw_limit_bytes{};

  friend bool operator==(const QuotaCapacitySnapshot&,
                         const QuotaCapacitySnapshot&) = default;
};

struct CapacitySnapshot {
  std::uint64_t event_sequence{};
  TopologyCapacitySnapshot topology{};
  QuotaCapacitySnapshot quota{};

  friend bool operator==(const CapacitySnapshot&,
                         const CapacitySnapshot&) = default;
};

struct CapacitySummary {
  std::uint64_t discovered_total_bytes{};
  std::uint64_t discovered_used_bytes{};
  std::uint64_t discovered_free_bytes{};
  std::uint64_t eligible_total_bytes{};
  std::uint64_t eligible_used_bytes{};
  std::uint64_t eligible_free_bytes{};
  std::uint64_t total_repair_reserved_bytes{};
  std::uint64_t writable_headroom_bytes{};

  friend bool operator==(const CapacitySummary&,
                         const CapacitySummary&) = default;
};

[[nodiscard]] Status validate_capacity_snapshot(
    const CapacitySnapshot& snapshot) noexcept;

[[nodiscard]] Result<CapacitySummary> summarize_capacity(
    const CapacitySnapshot& snapshot) noexcept;

}  // namespace harnessfs::platform::cluster
