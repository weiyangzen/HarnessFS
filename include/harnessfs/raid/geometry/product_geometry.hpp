#pragma once

#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>
#include <harnessfs/raid/geometry/checked_math.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace harnessfs::raid::geometry {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using Coord6 = std::array<std::uint16_t, format::w6::kMaxProductDimensions>;

inline constexpr std::uint32_t kMinEnterpriseProductCellNodes = 8U;
inline constexpr std::uint32_t kMaxSingleCellProductNodes = 65536U;
inline constexpr std::uint8_t kMinEnterpriseCellExponentB = 3U;
inline constexpr std::uint8_t kMaxEnterpriseCellExponentB = 16U;

inline constexpr std::array<std::uint32_t, 7> kAdmissibleShardBytes = {
    4U * 1024U,
    16U * 1024U,
    64U * 1024U,
    256U * 1024U,
    1024U * 1024U,
    4U * 1024U * 1024U,
    16U * 1024U * 1024U,
};

enum class GeometryErrc : std::uint16_t {
  none = 0,
  e_empty_axis,
  e_gf_width,
  e_dimension_limit,
  e_not_power_of_two,
  e_stripe_too_large,
  e_edition_limit,
  e_node_colocation,
  e_domain_alias,
  e_domain_overload,
  e_quorum_unavailable,
  e_hot_weaker_than_sla,
  e_unqualified_profile,
  e_invalid_shard_bytes,
  e_invalid_parity,
  e_invalid_header_field,
  e_noncanonical,
  e_overflow,
  e_coord_out_of_range,
  e_index_out_of_range,
  e_unsupported_feature,
  e_unsupported_version,
  e_wire_corrupt,
  e_invalid_input,
};

[[nodiscard]] std::string_view to_string(GeometryErrc code) noexcept;
[[nodiscard]] std::string_view to_advisor_code(GeometryErrc code) noexcept;
[[nodiscard]] platform::ports::w6::TopologyRejectionCode
to_topology_rejection_code(GeometryErrc code) noexcept;

struct GeometryError {
  GeometryErrc code{GeometryErrc::none};
  std::size_t field_offset{0};
  std::uint64_t context{0};
  std::string detail{};

  [[nodiscard]] constexpr bool ok() const noexcept {
    return code == GeometryErrc::none;
  }

  friend bool operator==(const GeometryError&, const GeometryError&) = default;
};

template <class T>
class GeometryResult {
 public:
  static GeometryResult success(T value) noexcept(
      std::is_nothrow_move_constructible_v<T>) {
    GeometryResult out;
    out.value_.emplace(std::move(value));
    return out;
  }

  static GeometryResult failure(GeometryErrc code, std::string detail = {},
                                std::size_t field_offset = 0,
                                std::uint64_t context = 0) {
    GeometryResult out;
    out.error_ = GeometryError{code, field_offset, context, std::move(detail)};
    return out;
  }

  static GeometryResult failure(GeometryError err) {
    GeometryResult out;
    out.error_ = std::move(err);
    return out;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const GeometryError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_{};
  GeometryError error_{};
};

enum class AxisProtectionKind : std::uint8_t {
  unused = 0,
  raid5_replication_1p1 = 1,  // Honesty label: s_i = 2, p_i = 1 (1+1 mirror)
  raid5_xor = 2,              // s_i in {4..256}, p_i = 1, 3 <= k_i <= 255
  raid6_pq = 3,               // s_i in {4..256}, p_i = 2, 2 <= k_i <= 254
};

[[nodiscard]] std::string_view to_axis_raid_label(
    AxisProtectionKind kind) noexcept;

enum class AxisSymbolRole : std::uint8_t {
  unused = 0,
  systematic_data = 1,
  parity_p = 2,
  parity_q = 3,
};

struct AxisDescriptorV22 {
  std::uint8_t axis_index{0};
  std::uint8_t bits_b{0};
  std::uint16_t width_s{0};
  std::uint8_t parity_p{0};
  std::uint16_t data_k{0};
  std::uint32_t data_stride{0};
  std::uint32_t flat_stride{0};
  AxisProtectionKind protection_kind{AxisProtectionKind::unused};
  bool replication_axis{false};

  friend constexpr bool operator==(const AxisDescriptorV22&,
                                   const AxisDescriptorV22&) = default;
};

struct CoordClassification {
  bool is_systematic_data{false};
  std::uint8_t parity_intersection_degree{0};
  std::array<AxisSymbolRole, format::w6::kMaxProductDimensions> axis_roles{};

  friend constexpr bool operator==(const CoordClassification&,
                                   const CoordClassification&) = default;
};

struct LogicalDataLocation {
  std::uint32_t data_index{0};
  std::uint32_t flat_index{0};
  Coord6 coord{};
  std::uint32_t shard_byte_offset{0};

  friend constexpr bool operator==(const LogicalDataLocation&,
                                   const LogicalDataLocation&) = default;
};

struct ProductGeometryMetricsV22 {
  std::uint8_t dimensions{0};
  std::uint8_t cell_exponent_b{0};
  std::uint32_t shard_bytes{0};
  std::uint32_t data_positions{0};
  std::uint32_t total_positions{0};
  std::uint32_t parity_positions{0};
  std::uint64_t stripe_data_bytes{0};
  std::uint64_t stripe_raw_bytes{0};
  ExactRatioU64 eta_exact{};
  ExactRatioU64 wa_cold_exact{};
  double eta{0.0};
  double wa_cold{0.0};
  std::uint32_t d_min{0};
  std::uint32_t s_min{0};
  std::uint32_t f_any{0};
  std::uint16_t r_repair{0};
  bool has_replication_axis{false};

  friend bool operator==(const ProductGeometryMetricsV22&,
                         const ProductGeometryMetricsV22&) = default;
};
class ProductGeometryDescriptor {
 public:
  ProductGeometryDescriptor() = default;

  [[nodiscard]] static GeometryResult<ProductGeometryDescriptor> from_sides(
      std::span<const std::uint16_t> sides,
      std::span<const std::uint8_t> parities,
      std::uint32_t shard_bytes = 65536U,
      std::uint64_t required_features = format::w6::kProductOnlyMask,
      std::uint64_t supported_mask = format::w6::kFullV22Mask,
      std::uint64_t committed_mask = format::w6::kFullV22Mask);

  [[nodiscard]] static GeometryResult<ProductGeometryDescriptor> from_axis_bits(
      std::span<const std::uint8_t> axis_bits,
      std::span<const std::uint8_t> parities,
      std::uint32_t shard_bytes = 65536U,
      std::uint64_t required_features = format::w6::kProductOnlyMask,
      std::uint64_t supported_mask = format::w6::kFullV22Mask,
      std::uint64_t committed_mask = format::w6::kFullV22Mask);

  [[nodiscard]] static GeometryResult<ProductGeometryDescriptor>
  from_wire_struct(
      const format::w6::ProductRaidGeometryV22& raw,
      std::uint64_t supported_mask = format::w6::kFullV22Mask,
      std::uint64_t committed_mask = format::w6::kFullV22Mask);

  [[nodiscard]] static GeometryResult<ProductGeometryDescriptor> decode_framed(
      std::span<const Byte> framed_bytes,
      std::uint64_t supported_mask = format::w6::kFullV22Mask,
      std::uint64_t committed_mask = format::w6::kFullV22Mask);

  [[nodiscard]] static GeometryResult<ProductGeometryDescriptor> decode_payload(
      std::span<const Byte> payload_36b,
      std::uint64_t supported_mask = format::w6::kFullV22Mask,
      std::uint64_t committed_mask = format::w6::kFullV22Mask);

  [[nodiscard]] GeometryResult<Bytes> encode_framed(
      std::uint64_t supported_mask = format::w6::kFullV22Mask,
      std::uint64_t committed_mask = format::w6::kFullV22Mask) const;

  [[nodiscard]] Bytes encode_payload() const;

  [[nodiscard]] const format::w6::ProductRaidGeometryV22& wire()
      const noexcept {
    return wire_;
  }
  [[nodiscard]] const Digest256& geometry_id() const noexcept {
    return geometry_id_;
  }
  [[nodiscard]] const ProductGeometryMetricsV22& metrics() const noexcept {
    return metrics_;
  }
  [[nodiscard]] const std::array<AxisDescriptorV22,
                                 format::w6::kMaxProductDimensions>&
  axes() const noexcept {
    return axes_;
  }
  [[nodiscard]] const AxisDescriptorV22& axis(std::size_t idx) const noexcept {
    return axes_[idx];
  }
  [[nodiscard]] std::uint8_t dimensions() const noexcept {
    return metrics_.dimensions;
  }
  [[nodiscard]] std::uint32_t shard_bytes() const noexcept {
    return metrics_.shard_bytes;
  }
  [[nodiscard]] std::uint32_t data_positions() const noexcept {
    return metrics_.data_positions;
  }
  [[nodiscard]] std::uint32_t total_positions() const noexcept {
    return metrics_.total_positions;
  }

  [[nodiscard]] std::string geometry_label() const;
  [[nodiscard]] std::string raid_axes_label() const;

  // Disjoint logical systematic indexing vs physical tensor indexing
  // (V22-GRILL-R2-03):
  //   data_index(x) = sum_{i=0}^{d-1} x_i * prod_{j<i} k_j  (0 <= x_i < k_i)
  //   flat_index(y) = sum_{i=0}^{d-1} y_i * prod_{j<i} s_j  (0 <= y_i < s_i)
  [[nodiscard]] GeometryResult<std::uint32_t> data_index(
      const Coord6& x) const noexcept;
  [[nodiscard]] GeometryResult<std::uint32_t> flat_index(
      const Coord6& y) const noexcept;
  [[nodiscard]] GeometryResult<Coord6> coord_from_data_index(
      std::uint32_t data_idx) const noexcept;
  [[nodiscard]] GeometryResult<Coord6> coord_from_flat_index(
      std::uint32_t flat_idx) const noexcept;
  [[nodiscard]] GeometryResult<std::uint32_t> data_index_to_flat_index(
      std::uint32_t data_idx) const noexcept;
  [[nodiscard]] GeometryResult<std::optional<std::uint32_t>>
  flat_index_to_data_index(std::uint32_t flat_idx) const noexcept;

  [[nodiscard]] GeometryResult<bool> is_data_coord(
      const Coord6& y) const noexcept;
  [[nodiscard]] GeometryResult<CoordClassification> classify_coord(
      const Coord6& y) const noexcept;

  // Returns the ordered physical flat_index values [0..s_{axis}-1] along the
  // 1D fiber varying coordinate `axis` while fixing all j != axis to
  // `base_coord[j]`.
  [[nodiscard]] GeometryResult<std::vector<std::uint32_t>>
  axis_line_flat_indices(std::uint8_t axis, const Coord6& base_coord) const;

  // Enumerates all 1D fibers along `axis` where non-axis coordinates j != axis
  // range over [0, active_limits[j]). Used by sequential axis tensor encoding
  // and peeling.
  [[nodiscard]] GeometryResult<std::vector<std::vector<std::uint32_t>>>
  enumerate_axis_fibers(std::uint8_t axis, const Coord6& active_limits) const;

  [[nodiscard]] GeometryResult<LogicalDataLocation> locate_logical_byte(
      std::uint64_t logical_offset) const noexcept;

  friend bool operator==(const ProductGeometryDescriptor&,
                         const ProductGeometryDescriptor&) = default;
 private:
  format::w6::ProductRaidGeometryV22 wire_{};
  Digest256 geometry_id_{};
  std::array<AxisDescriptorV22, format::w6::kMaxProductDimensions> axes_{};
  ProductGeometryMetricsV22 metrics_{};
};

// Free-function convenience wrappers matching spec mathematical notation.
[[nodiscard]] inline GeometryResult<std::uint32_t> data_index(
    const ProductGeometryDescriptor& geom, const Coord6& x) noexcept {
  return geom.data_index(x);
}
[[nodiscard]] inline GeometryResult<std::uint32_t> flat_index(
    const ProductGeometryDescriptor& geom, const Coord6& y) noexcept {
  return geom.flat_index(y);
}
[[nodiscard]] inline GeometryResult<Coord6> coord_from_data_index(
    const ProductGeometryDescriptor& geom, std::uint32_t data_idx) noexcept {
  return geom.coord_from_data_index(data_idx);
}
[[nodiscard]] inline GeometryResult<Coord6> coord_from_flat_index(
    const ProductGeometryDescriptor& geom, std::uint32_t flat_idx) noexcept {
  return geom.coord_from_flat_index(flat_idx);
}
[[nodiscard]] inline GeometryResult<std::uint32_t> data_index_to_flat_index(
    const ProductGeometryDescriptor& geom, std::uint32_t data_idx) noexcept {
  return geom.data_index_to_flat_index(data_idx);
}
[[nodiscard]] inline GeometryResult<bool> is_data_coord(
    const ProductGeometryDescriptor& geom, const Coord6& y) noexcept {
  return geom.is_data_coord(y);
}
[[nodiscard]] inline GeometryResult<std::vector<std::uint32_t>>
axis_line_flat_indices(const ProductGeometryDescriptor& geom,
                       std::uint8_t axis, const Coord6& base_coord) {
  return geom.axis_line_flat_indices(axis, base_coord);
}

}  // namespace harnessfs::raid::geometry
