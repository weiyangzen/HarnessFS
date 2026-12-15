#pragma once

#include <harnessfs/format/formats.hpp>
#include <harnessfs/format/schemas.hpp>
#include <harnessfs/placement/planner.hpp>
#include <harnessfs/platform/ports/placement_resolver_port.hpp>

#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <span>
#include <vector>

namespace harnessfs::placement {

class PlacementResolver final
    : public platform::ports::PlacementResolverPort {
 public:
  PlacementResolver() = default;
  ~PlacementResolver() override = default;

  PlacementResolver(const PlacementResolver&) = delete;
  PlacementResolver& operator=(const PlacementResolver&) = delete;

  [[nodiscard]] platform::ports::Result<platform::ports::PlacementDecision>
  lookup_pg(const platform::ports::PlacementTableView& table,
            std::uint32_t pg_index, std::uint64_t map_generation,
            const platform::ports::Digest256& map_identity) const override;

  [[nodiscard]] platform::ports::Result<platform::ports::PlacementDecision>
  lookup_pg(std::uint32_t pg_index, std::uint64_t map_generation,
            const platform::ports::Digest256& map_identity) const override;

  [[nodiscard]] platform::ports::Result<
      std::vector<platform::ports::PlacementTarget>>
  resolve_object_targets(const platform::ports::Digest256& object_id,
                         std::uint64_t epoch) const override;

  [[nodiscard]] platform::ports::Status validate_table(
      const platform::ports::PlacementTableSpec& spec) const override;

  [[nodiscard]] platform::ports::Status verify_domain_isolation(
      const platform::ports::FailureDomainCheckRequest& request) const override;

  [[nodiscard]] platform::ports::Status install_table(
      platform::ports::PlacementTableSpec spec);

  [[nodiscard]] platform::ports::Status install_compiled(
      const PlacementTable& table, std::uint64_t map_generation,
      const platform::ports::Digest256& map_identity,
      std::uint64_t required_format_features = format::kCommunityV2FullMask);

  [[nodiscard]] platform::ports::Status install_verified_placement_map(
      const format::PlacementMap& map,
      std::span<const format::Byte, 32> signer_public_key,
      Policy policy = Policy::raid5,
      std::uint64_t supported_features = format::kCommunityV2FullMask);

  [[nodiscard]] static platform::ports::Result<
      platform::ports::PlacementTableSpec>
  to_table_spec(
      const PlacementTable& table, std::uint64_t map_generation,
      const platform::ports::Digest256& map_identity,
      std::uint64_t required_format_features = format::kCommunityV2FullMask);

  [[nodiscard]] std::uint64_t active_generation() const noexcept;

 private:
  struct InstalledState {
    platform::ports::PlacementTableSpec spec;
    std::vector<std::uint64_t> prefix_weights;
    std::uint64_t total_weight{};
  };

  mutable std::shared_mutex mutex_;
  std::shared_ptr<const InstalledState> active_;
};

}  // namespace harnessfs::placement
