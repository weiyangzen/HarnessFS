#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <harnessfs/client/core/core.hpp>
#include <harnessfs/platform/cluster/capacity_snapshot.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

namespace harnessfs::client::statfs {

enum class LayoutKind : std::uint8_t {
  hot,
  cold,
};

struct Geometry {
  std::uint8_t k{};
  std::uint8_t m{};

  [[nodiscard]] constexpr std::uint8_t width() const noexcept {
    return static_cast<std::uint8_t>(k + m);
  }

  friend constexpr bool operator==(const Geometry&, const Geometry&) = default;
};

// used_bytes includes committed data, staging generations, metadata, and
// segment overhead. repair_reserved_bytes is the topology-derived survivor
// reservation, not an estimate based on a fixed percentage. Ordinary writes
// may use bytes only below both that reservation and the critical watermark.
struct DeviceState {
  std::string node_id;
  std::string device_id;
  std::uint64_t total_bytes{};
  std::uint64_t used_bytes{};
  std::uint64_t repair_reserved_bytes{};
  std::uint8_t critical_watermark_percent{90};
  bool eligible{true};

  friend bool operator==(const DeviceState&, const DeviceState&) = default;
};

struct TopologySnapshot {
  std::uint64_t generation{};
  std::vector<DeviceState> devices;
  Geometry hot{1, 2};
  Geometry cold{2, 2};

  friend bool operator==(const TopologySnapshot&, const TopologySnapshot&) =
      default;
};

// Usage is always present, even when neither limit is configured. This lets a
// directory mount report an effective total consistently after a quota is
// installed, reduced below current usage, or removed.
struct QuotaSnapshot {
  std::uint64_t generation{};
  std::uint64_t logical_used_bytes{};
  std::uint64_t raw_used_bytes{};
  std::optional<std::uint64_t> logical_limit_bytes;
  std::optional<std::uint64_t> raw_limit_bytes;

  friend bool operator==(const QuotaSnapshot&, const QuotaSnapshot&) = default;
};

struct CapacitySnapshot {
  std::uint64_t event_sequence{};
  TopologySnapshot topology;
  QuotaSnapshot quota;

  friend bool operator==(const CapacitySnapshot&, const CapacitySnapshot&) =
      default;
};

[[nodiscard]] platform::cluster::CapacitySnapshot to_cluster_snapshot(
    const CapacitySnapshot& snapshot);

struct MountOptions {
  std::uint32_t block_size{4096};
  std::uint32_t name_max{255};
  std::uint64_t files{};
  std::uint64_t free_files{};

  friend bool operator==(const MountOptions&, const MountOptions&) = default;
};

enum class CapacityErrc : std::uint8_t {
  none,
  empty_topology,
  invalid_device,
  duplicate_device,
  invalid_geometry,
  invalid_mount_options,
  capacity_overflow,
};

enum class Limit : std::uint32_t {
  none = 0,
  physical = 1U << 0U,
  watermark = 1U << 1U,
  repair_reserve = 1U << 2U,
  topology_balance = 1U << 3U,
  logical_quota = 1U << 4U,
  raw_quota = 1U << 5U,
  unavailable_topology = 1U << 6U,
};

[[nodiscard]] constexpr Limit operator|(Limit left, Limit right) noexcept {
  return static_cast<Limit>(static_cast<std::uint32_t>(left) |
                            static_cast<std::uint32_t>(right));
}

[[nodiscard]] constexpr Limit operator&(Limit left, Limit right) noexcept {
  return static_cast<Limit>(static_cast<std::uint32_t>(left) &
                            static_cast<std::uint32_t>(right));
}

constexpr Limit& operator|=(Limit& left, Limit right) noexcept {
  left = left | right;
  return left;
}

[[nodiscard]] constexpr bool has_limit(Limit set, Limit value) noexcept {
  return (set & value) != Limit::none;
}

enum class Exhaustion : std::uint8_t {
  none,
  physical,
  quota,
  physical_and_quota,
};

struct RawCapacity {
  // Discovered capacity includes temporarily ineligible devices. The eligible
  // fields and writable_headroom_bytes are the admission-facing values.
  std::uint64_t discovered_total_bytes{};
  std::uint64_t discovered_used_bytes{};
  std::uint64_t discovered_free_bytes{};
  std::uint64_t eligible_total_bytes{};
  std::uint64_t eligible_used_bytes{};
  std::uint64_t eligible_free_bytes{};
  std::uint64_t watermark_headroom_bytes{};
  std::uint64_t repair_headroom_bytes{};
  std::uint64_t ordinary_headroom_bytes{};
  std::uint64_t writable_headroom_bytes{};

  friend bool operator==(const RawCapacity&, const RawCapacity&) = default;
};

struct LayoutCapacity {
  LayoutKind layout{LayoutKind::hot};
  Geometry geometry;
  std::uint64_t placement_raw_total_bytes{};
  std::uint64_t logical_capacity_bytes{};
  std::uint64_t placement_raw_free_bytes{};
  std::uint64_t watermark_raw_free_bytes{};
  std::uint64_t repair_raw_free_bytes{};
  std::uint64_t ordinary_raw_free_bytes{};
  std::uint64_t physical_logical_free_bytes{};
  std::uint64_t quota_raw_remaining_bytes{};
  std::uint64_t quota_logical_remaining_bytes{};
  std::uint64_t available_raw_bytes{};
  std::uint64_t available_logical_bytes{};
  std::uint64_t effective_logical_total_bytes{};
  std::uint64_t stranded_free_bytes{};
  Limit constraints{Limit::none};
  Limit limiting_cause{Limit::none};
  Exhaustion exhaustion{Exhaustion::none};

  friend bool operator==(const LayoutCapacity&, const LayoutCapacity&) =
      default;
};

struct CapacityReport {
  std::uint64_t event_sequence{};
  std::uint64_t topology_generation{};
  std::uint64_t quota_generation{};
  RawCapacity raw;
  LayoutCapacity hot;
  LayoutCapacity cold;
  std::uint64_t conservative_logical_free_bytes{};
  std::uint64_t conservative_logical_total_bytes{};
  Limit constraints{Limit::none};
  Exhaustion exhaustion{Exhaustion::none};
  core::ModelStatfs mount;

  friend bool operator==(const CapacityReport& left,
                         const CapacityReport& right) {
    return left.event_sequence == right.event_sequence &&
           left.topology_generation == right.topology_generation &&
           left.quota_generation == right.quota_generation &&
           left.raw == right.raw && left.hot == right.hot &&
           left.cold == right.cold &&
           left.conservative_logical_free_bytes ==
               right.conservative_logical_free_bytes &&
           left.conservative_logical_total_bytes ==
               right.conservative_logical_total_bytes &&
           left.constraints == right.constraints &&
           left.exhaustion == right.exhaustion &&
           left.mount.blocks == right.mount.blocks &&
           left.mount.free_blocks == right.mount.free_blocks &&
           left.mount.available_blocks == right.mount.available_blocks &&
           left.mount.files == right.mount.files &&
           left.mount.free_files == right.mount.free_files &&
           left.mount.block_size == right.mount.block_size &&
           left.mount.name_max == right.mount.name_max;
  }
};

struct Computation {
  CapacityReport report;
  CapacityErrc error{CapacityErrc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == CapacityErrc::none;
  }
};

[[nodiscard]] const char* to_string(CapacityErrc error) noexcept;
[[nodiscard]] const char* to_string(Limit limit) noexcept;
[[nodiscard]] const char* to_string(Exhaustion exhaustion) noexcept;

// The calculation is deterministic and independent of input device order.
// Available mount blocks are always rounded down; no partial block is exposed
// as writable. f_bfree is physical-policy free space before directory quota,
// while f_bavail additionally observes logical and raw directory quotas.
[[nodiscard]] Computation compute(const CapacitySnapshot& snapshot,
                                  MountOptions options = {});
[[nodiscard]] bool validate_report(const CapacitySnapshot& snapshot,
                                   MountOptions options,
                                   const CapacityReport& report) noexcept;

struct DeviceCharge {
  std::string device_id;
  std::uint64_t raw_bytes{};

  friend bool operator==(const DeviceCharge&, const DeviceCharge&) = default;
};

struct TrackerResult {
  std::shared_ptr<class CapacityTracker> tracker;
  CapacityErrc error{CapacityErrc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == CapacityErrc::none;
  }
};

// CapacityTracker applies committed observations atomically. Event sequences,
// topology generations, and quota generations reject stale updates. reconcile
// replaces accumulated deltas with an authoritative snapshot and therefore
// converges exactly to compute(authoritative_snapshot).
class CapacityTracker final {
 public:
  [[nodiscard]] static TrackerResult open(
      CapacitySnapshot initial, MountOptions options = {},
      platform::ports::MetricsAndBudgetPort* metrics_and_budget = nullptr);
  ~CapacityTracker();

  CapacityTracker(const CapacityTracker&) = delete;
  CapacityTracker& operator=(const CapacityTracker&) = delete;

  [[nodiscard]] CapacitySnapshot snapshot() const;
  [[nodiscard]] CapacityReport report() const;
  [[nodiscard]] platform::cluster::CapacitySnapshot cluster_snapshot() const;
  [[nodiscard]] platform::ports::CapacityObservation capacity_observation()
      const;

  [[nodiscard]] int record_allocation(
      std::uint64_t event_sequence, LayoutKind layout,
      std::uint64_t logical_bytes, const std::vector<DeviceCharge>& charges);
  [[nodiscard]] int record_release(
      std::uint64_t event_sequence, std::uint64_t logical_bytes,
      const std::vector<DeviceCharge>& charges);
  [[nodiscard]] int replace_topology(std::uint64_t event_sequence,
                                     TopologySnapshot topology);
  [[nodiscard]] int replace_quota(std::uint64_t event_sequence,
                                  QuotaSnapshot quota);
  [[nodiscard]] int reconcile(CapacitySnapshot authoritative);

 private:
  struct Impl;
  explicit CapacityTracker(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::statfs
