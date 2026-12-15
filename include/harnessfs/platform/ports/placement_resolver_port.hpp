#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::platform::ports {

enum class PlacementPolicy : std::uint8_t {
  unspecified = 0,
  raid5 = 1,
  raid6 = 2,
  product_raid = 3,
};

struct PlacementTarget {
  std::uint8_t shard_index{};
  std::string node_identity{};
  std::string device_identity{};
  Digest256 domain_path_digest{};

  friend bool operator==(const PlacementTarget&,
                         const PlacementTarget&) = default;
};

struct PlacementGroupRow {
  std::uint32_t pg_index{};
  std::uint64_t shard_capacity_bytes{};
  std::vector<PlacementTarget> targets{};

  friend bool operator==(const PlacementGroupRow&,
                         const PlacementGroupRow&) = default;
};

struct PlacementNodeLoad {
  std::string node_id{};
  std::uint64_t capacity_bytes{};
  std::uint64_t assigned_bytes{};

  friend bool operator==(const PlacementNodeLoad&,
                         const PlacementNodeLoad&) = default;
};

struct PlacementDeviceLoad {
  std::string node_id{};
  std::string device_id{};
  std::uint64_t capacity_bytes{};
  std::uint64_t assigned_bytes{};

  friend bool operator==(const PlacementDeviceLoad&,
                         const PlacementDeviceLoad&) = default;
};

struct PlacementTableSpec {
  std::uint32_t schema_version{1};
  PlacementPolicy policy{PlacementPolicy::unspecified};
  std::uint8_t k{};
  std::uint8_t m{};
  std::uint8_t width{};
  std::uint64_t map_generation{};
  Digest256 map_identity{};
  std::uint64_t required_format_features{format::kCommunityV2FullMask};
  std::vector<PlacementNodeLoad> nodes{};
  std::vector<PlacementDeviceLoad> devices{};
  std::vector<PlacementGroupRow> rows{};

  friend bool operator==(const PlacementTableSpec&,
                         const PlacementTableSpec&) = default;
};

struct PlacementTableView {
  std::uint64_t map_generation{};
  Digest256 map_identity{};
  std::span<const PlacementGroupRow> rows{};
};

struct PlacementDecision {
  bool found{false};
  std::uint32_t pg_index{};
  std::uint64_t map_generation{};
  Digest256 map_identity{};
  std::uint64_t shard_capacity_bytes{};
  std::vector<PlacementTarget> targets{};

  friend bool operator==(const PlacementDecision&,
                         const PlacementDecision&) = default;
};

struct FailureDomainCheckRequest {
  std::vector<PlacementTarget> targets{};
  std::uint8_t required_fault_tolerance{1};

  friend bool operator==(const FailureDomainCheckRequest&,
                         const FailureDomainCheckRequest&) = default;
};

[[nodiscard]] Status validate_placement_table_spec(
    const PlacementTableSpec& spec) noexcept;
[[nodiscard]] Status verify_failure_domain_isolation(
    const FailureDomainCheckRequest& request) noexcept;

class PlacementResolverPort {
 public:
  virtual ~PlacementResolverPort() = default;

  [[nodiscard]] virtual Result<PlacementDecision> lookup_pg(
      const PlacementTableView& table, std::uint32_t pg_index,
      std::uint64_t map_generation, const Digest256& map_identity) const = 0;
  [[nodiscard]] virtual Result<PlacementDecision> lookup_pg(
      std::uint32_t pg_index, std::uint64_t map_generation,
      const Digest256& map_identity) const = 0;
  [[nodiscard]] virtual Result<std::vector<PlacementTarget>>
  resolve_object_targets(const Digest256& object_id,
                         std::uint64_t epoch) const = 0;
  [[nodiscard]] virtual Status validate_table(
      const PlacementTableSpec& spec) const = 0;
  [[nodiscard]] virtual Status verify_domain_isolation(
      const FailureDomainCheckRequest& request) const = 0;
};

}  // namespace harnessfs::platform::ports
