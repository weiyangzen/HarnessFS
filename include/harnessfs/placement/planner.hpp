#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::placement {

enum class Policy : std::uint8_t {
  raid5 = 1,
  raid6 = 2,
};

enum class PlanErrc : std::uint8_t {
  none = 0,
  too_few_nodes,
  policy_unavailable,
  empty_node_id,
  empty_device_id,
  duplicate_node_id,
  duplicate_device_id,
  node_without_devices,
  zero_device_capacity,
  capacity_overflow,
  table_too_large,
  internal_invariant,
};

struct DeviceCapacity {
  std::string id;
  std::uint64_t capacity_bytes{};

  friend bool operator==(const DeviceCapacity&, const DeviceCapacity&) =
      default;
};

struct NodeCapacity {
  std::string id;
  std::vector<DeviceCapacity> devices;

  friend bool operator==(const NodeCapacity&, const NodeCapacity&) = default;
};

struct CompileRequest {
  Policy policy{Policy::raid6};
  std::vector<NodeCapacity> nodes;

  friend bool operator==(const CompileRequest&, const CompileRequest&) =
      default;
};

struct Geometry {
  std::uint8_t k{};
  std::uint8_t m{};
  std::uint8_t width{};

  [[nodiscard]] bool replicated() const noexcept { return k == 1; }

  friend bool operator==(const Geometry&, const Geometry&) = default;
};

struct ShardTarget {
  std::uint8_t shard_index{};
  std::string node_id;
  std::string device_id;

  friend bool operator==(const ShardTarget&, const ShardTarget&) = default;
};

struct PlacementGroupRow {
  std::uint32_t pg_index{};
  std::uint64_t shard_capacity_bytes{};
  std::vector<ShardTarget> shards;

  friend bool operator==(const PlacementGroupRow&, const PlacementGroupRow&) =
      default;
};

struct DeviceLoad {
  std::string node_id;
  std::string device_id;
  std::uint64_t capacity_bytes{};
  std::uint64_t assigned_bytes{};

  friend bool operator==(const DeviceLoad&, const DeviceLoad&) = default;
};

struct NodeLoad {
  std::string node_id;
  std::uint64_t capacity_bytes{};
  std::uint64_t assigned_bytes{};

  friend bool operator==(const NodeLoad&, const NodeLoad&) = default;
};

// Authority is deliberately represented independently from the mathematical
// table.  A calculation must not become a runtime support claim just because
// its geometry can be compiled.
struct Authority {
  bool calculation_only{true};
  bool community_membership_registry{false};
  bool community_runtime_certified{false};
  bool community_release_certified{false};
  bool service_certified{false};
  bool ha_certified{false};
  bool repair_certified{false};

  friend bool operator==(const Authority&, const Authority&) = default;
};

struct PlacementTable {
  std::uint32_t schema_version{1};
  Policy policy{Policy::raid6};
  Geometry geometry;
  std::uint64_t shard_waterline_bytes{};
  std::uint64_t physical_capacity_bytes{};
  std::uint64_t logical_capacity_bytes{};
  std::uint64_t stranded_capacity_bytes{};
  std::uint64_t maximum_node_target_error_bytes{};
  std::uint64_t maximum_device_proportional_error_bytes{};
  std::uint64_t maximum_load_skew_bytes{};
  Authority authority;
  std::vector<NodeLoad> nodes;
  std::vector<DeviceLoad> devices;
  std::vector<PlacementGroupRow> rows;

  friend bool operator==(const PlacementTable&, const PlacementTable&) =
      default;
};

struct CompileResult {
  PlacementTable table;
  PlanErrc error{PlanErrc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == PlanErrc::none;
  }
};

[[nodiscard]] const char* to_string(Policy policy) noexcept;
[[nodiscard]] const char* to_string(PlanErrc error) noexcept;
[[nodiscard]] CompileResult compile(const CompileRequest& request);

// Recomputes every geometry, width, uniqueness, capacity, load, and authority
// invariant from the table.  It does not trust the table's certification bits.
[[nodiscard]] bool validate(const PlacementTable& table) noexcept;

// This is the only Community membership/runtime registry gate.  In addition
// to full validation it requires one of the exhaustive N=2..4 geometries.
[[nodiscard]] bool community_registry_accepts(
    const PlacementTable& table) noexcept;

// Canonical JSON: node/device input order cannot affect field or row order.
[[nodiscard]] std::string to_json(const PlacementTable& table);

}  // namespace harnessfs::placement
