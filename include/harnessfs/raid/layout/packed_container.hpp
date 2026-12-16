#pragma once

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/port_types.hpp>
#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <cstdint>
#include <span>
#include <vector>

namespace harnessfs::raid::layout {

struct PackedContainerBuildOutputV22 {
  format::w6::PackedContainerV22 container{};
  format::Digest256 packed_index_root{};
  format::Bytes stripe_logical_payload{};
  format::Digest256 logical_content_digest{};
  format::Bytes encoded_hfpc_frame{};
};

// Builds authenticated HFPC v2.2 packed containers (container_kind = 2,
// V22-GRILL-R2-12) packing non-overlapping HOT extents from multiple objects
// into one immutable COLD product stripe.
class HfpcPackedContainerBuilderV22 final {
 public:
  HfpcPackedContainerBuilderV22(const format::Digest256& container_id,
                                std::uint64_t stripe_capacity_bytes);

  [[nodiscard]] platform::ports::Result<format::w6::HfpcExtentEntryV22>
  append_extent(const format::Digest256& object_id,
                std::uint64_t object_generation, std::uint64_t logical_offset,
                std::span<const format::Byte> extent_bytes,
                std::uint64_t alignment = 1ULL);

  [[nodiscard]] std::uint64_t current_stripe_bytes() const noexcept {
    return stripe_payload_.size();
  }
  [[nodiscard]] std::size_t entry_count() const noexcept {
    return entries_.size();
  }

  [[nodiscard]] platform::ports::Result<PackedContainerBuildOutputV22>
  finalize() const;

 private:
  format::Digest256 container_id_{};
  std::uint64_t stripe_capacity_bytes_{0ULL};
  std::vector<format::w6::HfpcExtentEntryV22> entries_{};
  format::Bytes stripe_payload_{};
};

// Resolves a specific packed extent (object_id, object_generation,
// logical_offset) inside a validated HFPC container.
[[nodiscard]] platform::ports::Result<format::w6::HfpcExtentEntryV22>
resolve_hfpc_extent_entry(const format::w6::PackedContainerV22& container,
                          const format::Digest256& object_id,
                          std::uint64_t object_generation,
                          std::uint64_t logical_offset);

// Extracts and verifies the exact extent payload from a decoded stripe logical
// payload against the HFPC entry's BLAKE3 extent_digest AND the HFPX layout's
// packed_index_root.
[[nodiscard]] platform::ports::Result<format::Bytes>
extract_verified_hfpc_extent(
    const format::w6::PackedContainerV22& container,
    const format::Digest256& expected_packed_index_root,
    std::span<const format::Byte> stripe_logical_payload,
    const format::Digest256& object_id, std::uint64_t object_generation,
    std::uint64_t logical_offset);

}  // namespace harnessfs::raid::layout
