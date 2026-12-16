#pragma once

#include <harnessfs/format/w6/hfgp_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>
#include <harnessfs/raid/layout/layout.hpp>

#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <span>
#include <tuple>
#include <vector>

namespace harnessfs::raid::coldify {

using ExtentKeyV22 =
    std::tuple<format::Digest256, std::uint64_t, std::uint64_t>;

struct SharedHfpcStripeLivenessStatus {
  format::Digest256 container_id{};
  format::Digest256 layout_digest{};
  std::size_t total_packed_extents{0U};
  std::size_t live_extent_count{0U};
  std::size_t retired_extent_count{0U};
  bool physically_retired{false};
  bool eligible_for_physical_retirement{false};
};

// Reference-counts and governs liveness/retirement of shared HFPC packed
// containers (container_kind = 2, V22-GRILL-R2-12 & V22-GRILL-R2-23):
//   - Independent cryptographic resolution & extraction of live packed extents
//   - Zero cross-object corruption when sibling extents in the same COLD stripe
//     are overwritten or logically tombstoned
//   - Blocks physical stripe erasure while ANY packed extent remains live
//   - Retires all N_c physical shards strictly via HFGP v2.1 purpose_tag=6 once
//     live_extent_count reaches 0
class HfpcSharedStripeLivenessTracker final {
 public:
  HfpcSharedStripeLivenessTracker() = default;

  [[nodiscard]] platform::ports::Status register_published_hfpc_stripe(
      const geometry::ProductGeometryDescriptor& geometry,
      const format::w6::ProductStripeLayoutV22& published_layout,
      const format::Digest256& layout_digest,
      const format::w6::PackedContainerV22& container);

  [[nodiscard]] platform::ports::Status mark_extent_unreferenced(
      const format::Digest256& container_id, const format::Digest256& object_id,
      std::uint64_t object_generation, std::uint64_t logical_offset);

  [[nodiscard]] platform::ports::Result<SharedHfpcStripeLivenessStatus>
  query_liveness(const format::Digest256& container_id) const;

  [[nodiscard]] platform::ports::Result<format::Bytes>
  read_and_verify_live_extent(
      const format::Digest256& container_id,
      const layout::PagedProductLayoutStoreV22& store,
      std::span<const format::Byte> decoded_stripe_logical_payload,
      const format::Digest256& object_id, std::uint64_t object_generation,
      std::uint64_t logical_offset) const;

  [[nodiscard]] platform::ports::Status retire_unreferenced_hfpc_stripe(
      const format::Digest256& container_id,
      layout::PagedProductLayoutStoreV22& store,
      const format::w6::GcProofV21& physical_layout_gc_proof_v21);

 private:
  struct TrackedPackedStripe {
    geometry::ProductGeometryDescriptor geometry{};
    format::w6::ProductStripeLayoutV22 layout{};
    format::Digest256 layout_digest{};
    format::w6::PackedContainerV22 container{};
    std::set<ExtentKeyV22> live_extents{};
    std::set<ExtentKeyV22> retired_extents{};
    bool physically_retired{false};
  };

  mutable std::mutex mu_{};
  std::map<format::Digest256, TrackedPackedStripe> by_container_{};
};

}  // namespace harnessfs::raid::coldify
