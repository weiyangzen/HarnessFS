#include <harnessfs/raid/geometry/product_geometry.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <limits>
#include <string>

namespace harnessfs::raid::geometry {

namespace {

template <class T>
GeometryResult<T> fail_g(GeometryErrc code, std::string detail = {},
                         std::size_t off = 0, std::uint64_t ctx = 0) {
  return GeometryResult<T>::failure(code, std::move(detail), off, ctx);
}

GeometryError map_format_frame_error(const format::FormatError& err) {
  using format::FormatErrc;
  switch (err.code) {
    case FormatErrc::none: return {};
    case FormatErrc::unsupported_version:
      return {GeometryErrc::e_unsupported_version, err.offset, err.context, "unsupported HFPR schema version"};
    case FormatErrc::unsupported_feature:
      return {GeometryErrc::e_unsupported_feature, err.offset, err.context, "HFPR feature mask rejected"};
    case FormatErrc::noncanonical:
      return {GeometryErrc::e_noncanonical, err.offset, err.context, "noncanonical HFPR wire encoding"};
    case FormatErrc::size_limit:
      return {GeometryErrc::e_overflow, err.offset, err.context, "HFPR size or counter overflow"};
    default:
      return {GeometryErrc::e_wire_corrupt, err.offset, err.context, "malformed or corrupt HFPR frame"};
  }
}

}  // namespace

std::string_view to_string(GeometryErrc code) noexcept {
  switch (code) {
    case GeometryErrc::none: return "none";
    case GeometryErrc::e_empty_axis: return "e_empty_axis";
    case GeometryErrc::e_gf_width: return "e_gf_width";
    case GeometryErrc::e_dimension_limit: return "e_dimension_limit";
    case GeometryErrc::e_not_power_of_two: return "e_not_power_of_two";
    case GeometryErrc::e_stripe_too_large: return "e_stripe_too_large";
    case GeometryErrc::e_edition_limit: return "e_edition_limit";
    case GeometryErrc::e_node_colocation: return "e_node_colocation";
    case GeometryErrc::e_domain_alias: return "e_domain_alias";
    case GeometryErrc::e_domain_overload: return "e_domain_overload";
    case GeometryErrc::e_quorum_unavailable: return "e_quorum_unavailable";
    case GeometryErrc::e_hot_weaker_than_sla: return "e_hot_weaker_than_sla";
    case GeometryErrc::e_unqualified_profile: return "e_unqualified_profile";
    case GeometryErrc::e_invalid_shard_bytes: return "e_invalid_shard_bytes";
    case GeometryErrc::e_invalid_parity: return "e_invalid_parity";
    case GeometryErrc::e_invalid_header_field: return "e_invalid_header_field";
    case GeometryErrc::e_noncanonical: return "e_noncanonical";
    case GeometryErrc::e_overflow: return "e_overflow";
    case GeometryErrc::e_coord_out_of_range: return "e_coord_out_of_range";
    case GeometryErrc::e_index_out_of_range: return "e_index_out_of_range";
    case GeometryErrc::e_unsupported_feature: return "e_unsupported_feature";
    case GeometryErrc::e_unsupported_version: return "e_unsupported_version";
    case GeometryErrc::e_wire_corrupt: return "e_wire_corrupt";
    case GeometryErrc::e_invalid_input: return "e_invalid_input";
  }
  return "e_invalid_input";
}

std::string_view to_advisor_code(GeometryErrc code) noexcept {
  switch (code) {
    case GeometryErrc::none: return "OK";
    case GeometryErrc::e_empty_axis: return "E_EMPTY_AXIS";
    case GeometryErrc::e_gf_width: return "E_GF_WIDTH";
    case GeometryErrc::e_dimension_limit: return "E_DIMENSION_LIMIT";
    case GeometryErrc::e_not_power_of_two: return "E_NOT_POWER_OF_TWO";
    case GeometryErrc::e_stripe_too_large: return "E_STRIPE_TOO_LARGE";
    case GeometryErrc::e_edition_limit: return "E_EDITION_LIMIT";
    case GeometryErrc::e_node_colocation: return "E_NODE_COLOCATION";
    case GeometryErrc::e_domain_alias: return "E_DOMAIN_ALIAS";
    case GeometryErrc::e_domain_overload: return "E_DOMAIN_OVERLOAD";
    case GeometryErrc::e_quorum_unavailable: return "E_QUORUM_UNAVAILABLE";
    case GeometryErrc::e_hot_weaker_than_sla: return "E_HOT_WEAKER_THAN_SLA";
    case GeometryErrc::e_unqualified_profile: return "E_UNQUALIFIED_PROFILE";
    default: return "E_INVALID_INPUT";
  }
}

platform::ports::w6::TopologyRejectionCode to_topology_rejection_code(
    GeometryErrc code) noexcept {
  using platform::ports::w6::TopologyRejectionCode;
  switch (code) {
    case GeometryErrc::none: return TopologyRejectionCode::none;
    case GeometryErrc::e_empty_axis: return TopologyRejectionCode::e_empty_axis;
    case GeometryErrc::e_domain_overload: return TopologyRejectionCode::e_domain_overload;
    case GeometryErrc::e_node_colocation: return TopologyRejectionCode::e_node_colocation;
    case GeometryErrc::e_domain_alias: return TopologyRejectionCode::e_domain_alias;
    case GeometryErrc::e_quorum_unavailable: return TopologyRejectionCode::e_quorum_unavailable;
    case GeometryErrc::e_hot_weaker_than_sla: return TopologyRejectionCode::e_hot_weaker_than_sla;
    case GeometryErrc::e_edition_limit: return TopologyRejectionCode::e_edition_limit;
    case GeometryErrc::e_unqualified_profile:
    case GeometryErrc::e_stripe_too_large: return TopologyRejectionCode::e_unvalidated_scale;
    default: return TopologyRejectionCode::e_needs_input;
  }
}

std::string_view to_axis_raid_label(AxisProtectionKind kind) noexcept {
  switch (kind) {
    case AxisProtectionKind::unused: return "unused";
    case AxisProtectionKind::raid5_replication_1p1: return "5(repl)";
    case AxisProtectionKind::raid5_xor: return "5";
    case AxisProtectionKind::raid6_pq: return "6";
  }
  return "unused";
}

GeometryResult<ProductGeometryDescriptor> ProductGeometryDescriptor::from_sides(
    std::span<const std::uint16_t> sides, std::span<const std::uint8_t> parities,
    std::uint32_t shard_bytes, std::uint64_t required_features,
    std::uint64_t supported_mask, std::uint64_t committed_mask) {
  if (sides.empty() || parities.empty() || sides.size() != parities.size())
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_input, "sides/parities arity mismatch");
  if (sides.size() > format::w6::kMaxProductDimensions)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_dimension_limit, "dimensions d > 6", 20, sides.size());
  if (!format::w6::is_admissible_shard_bytes(shard_bytes))
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_shard_bytes, "inadmissible B_shard", 36, shard_bytes);

  std::array<std::uint8_t, format::w6::kMaxProductDimensions> bits{};
  std::array<std::uint8_t, format::w6::kMaxProductDimensions> pars{};
  std::uint32_t d_acc = 1U, n_acc = 1U;

  for (std::size_t i = 0; i != sides.size(); ++i) {
    const std::uint16_t s_i = sides[i];
    const std::uint8_t p_i = parities[i];
    if (p_i != 1U && p_i != 2U)
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_parity, "p_i must be 1 or 2", 30 + i, p_i);
    if (s_i > 256U)
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_gf_width, "s_i > 256 exceeds GF(2^8)", 24 + i, s_i);
    if (s_i <= p_i)
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_empty_axis, "s_i <= p_i yields k_i=0", 30 + i, s_i);
    const auto b_opt = exact_log2_u64(s_i);
    if (!b_opt || *b_opt < 1U || *b_opt > 8U)
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_not_power_of_two, "s_i must be 2^{b_i}", 24 + i, s_i);
    const std::uint16_t k_i = static_cast<std::uint16_t>(s_i - p_i);
    if ((p_i == 1U && (k_i < 1U || k_i > 255U)) || (p_i == 2U && (k_i < 2U || k_i > 254U)))
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_gf_width, "k_i exceeds GF(2^8) MDS bound", 24 + i, k_i);
    const auto next_d = checked_mul_u32(d_acc, k_i);
    const auto next_n = checked_mul_u32(n_acc, s_i);
    if (!next_d || !next_n)
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_overflow, "32-bit position counter overflow", 40);
    d_acc = *next_d;
    n_acc = *next_n;
    bits[i] = *b_opt;
    pars[i] = p_i;
  }

  format::w6::ProductRaidGeometryV22 raw{
      format::w6::kProductRaidV22Version, required_features,
      static_cast<std::uint8_t>(sides.size()), 1U, 1U, 1U, bits, pars, shard_bytes, d_acc, n_acc};
  return from_wire_struct(raw, supported_mask, committed_mask);
}

GeometryResult<ProductGeometryDescriptor> ProductGeometryDescriptor::from_axis_bits(
    std::span<const std::uint8_t> axis_bits, std::span<const std::uint8_t> parities,
    std::uint32_t shard_bytes, std::uint64_t required_features,
    std::uint64_t supported_mask, std::uint64_t committed_mask) {
  if (axis_bits.empty() || parities.empty() || axis_bits.size() != parities.size())
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_input, "axis_bits/parities arity mismatch");
  if (axis_bits.size() > format::w6::kMaxProductDimensions)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_dimension_limit, "dimensions d > 6", 20, axis_bits.size());
  std::vector<std::uint16_t> sides;
  sides.reserve(axis_bits.size());
  for (std::size_t i = 0; i != axis_bits.size(); ++i) {
    if (axis_bits[i] == 0U)
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_empty_axis, "b_i cannot be 0", 24 + i, 0);
    if (axis_bits[i] > 8U)
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_gf_width, "b_i > 8 exceeds GF(2^8)", 24 + i, axis_bits[i]);
    sides.push_back(static_cast<std::uint16_t>(1U << axis_bits[i]));
  }
  return from_sides(sides, parities, shard_bytes, required_features, supported_mask, committed_mask);
}

GeometryResult<ProductGeometryDescriptor> ProductGeometryDescriptor::from_wire_struct(
    const format::w6::ProductRaidGeometryV22& raw, std::uint64_t supported_mask,
    std::uint64_t committed_mask) {
  constexpr std::size_t kFramePfx = 12U;
  if (raw.version != format::w6::kProductRaidV22Version)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_unsupported_version, "HFPR version != 2.2", 4);
  if ((raw.required_features & format::w6::kProductOnlyMask) != format::w6::kProductOnlyMask)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_unsupported_feature, "missing kProductOnlyMask", kFramePfx, raw.required_features);
  if (const auto ferr = format::validate_feature_lattice(raw.required_features, supported_mask, committed_mask, kFramePfx);
      ferr.code != format::FormatErrc::none)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_unsupported_feature, "feature lattice violation", ferr.offset, ferr.context);
  if (raw.dimensions == 0U)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_header_field, "dimensions == 0", kFramePfx + 8U);
  if (raw.dimensions > format::w6::kMaxProductDimensions)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_dimension_limit, "dimensions > 6", kFramePfx + 8U, raw.dimensions);
  if (raw.field_id != 1U || raw.matrix_id != 1U || raw.order_id != 1U)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_header_field, "non-canonical field/matrix/order id", kFramePfx + 9U);
  if (!format::w6::is_admissible_shard_bytes(raw.shard_bytes))
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_shard_bytes, "inadmissible shard_bytes", kFramePfx + 24U, raw.shard_bytes);

  ProductGeometryDescriptor desc{};
  desc.wire_ = raw;
  std::uint32_t d_acc = 1U, n_acc = 1U, dmin_acc = 1U;
  std::uint8_t b_sum = 0U;
  std::uint16_t r_min = std::numeric_limits<std::uint16_t>::max();
  bool any_repl = false;

  for (std::size_t i = 0; i != format::w6::kMaxProductDimensions; ++i) {
    if (i < raw.dimensions) {
      const std::uint8_t b_i = raw.axis_bits[i], p_i = raw.axis_parity[i];
      if (p_i != 1U && p_i != 2U)
        return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_parity, "invalid axis_parity", kFramePfx + 18U + i, p_i);
      if (b_i == 0U)
        return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_empty_axis, "axis_bits == 0", kFramePfx + 12U + i, 0);
      if (b_i > 8U)
        return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_gf_width, "axis_bits > 8", kFramePfx + 12U + i, b_i);
      const std::uint16_t s_i = static_cast<std::uint16_t>(1U << b_i);
      if (s_i <= p_i)
        return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_empty_axis, "s_i <= p_i", kFramePfx + 18U + i, s_i);
      const std::uint16_t k_i = static_cast<std::uint16_t>(s_i - p_i);
      if ((p_i == 1U && (k_i < 1U || k_i > 255U)) || (p_i == 2U && (k_i < 2U || k_i > 254U)))
        return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_gf_width, "k_i out of GF(2^8) MDS range", kFramePfx + 12U + i, k_i);

      const std::uint32_t cur_d_stride = d_acc, cur_f_stride = n_acc;
      const auto next_d = checked_mul_u32(d_acc, k_i);
      const auto next_n = checked_mul_u32(n_acc, s_i);
      const auto next_dmin = checked_mul_u32(dmin_acc, static_cast<std::uint32_t>(p_i) + 1U);
      if (!next_d || !next_n || !next_dmin)
        return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_overflow, "32-bit position overflow", kFramePfx + 28U);
      d_acc = *next_d;
      n_acc = *next_n;
      dmin_acc = *next_dmin;
      b_sum = static_cast<std::uint8_t>(b_sum + b_i);
      r_min = std::min(r_min, k_i);

      const bool is_repl = format::w6::is_replication_axis(b_i, p_i);
      any_repl = any_repl || is_repl;
      const AxisProtectionKind pkind = is_repl ? AxisProtectionKind::raid5_replication_1p1
                                               : (p_i == 1U ? AxisProtectionKind::raid5_xor : AxisProtectionKind::raid6_pq);
      desc.axes_[i] = {static_cast<std::uint8_t>(i), b_i, s_i, p_i, k_i, cur_d_stride, cur_f_stride, pkind, is_repl};
    } else if (raw.axis_bits[i] != 0U || raw.axis_parity[i] != 0U) {
      return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_noncanonical, "nonzero unused axis slot", kFramePfx + 12U + i, i);
    }
  }

  if (raw.data_positions != d_acc)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_header_field, "data_positions mismatch", kFramePfx + 28U, d_acc);
  if (raw.total_positions != n_acc)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_invalid_header_field, "total_positions mismatch", kFramePfx + 32U, n_acc);

  const auto stripe_data = checked_mul_u64(d_acc, raw.shard_bytes);
  const auto stripe_raw = checked_mul_u64(n_acc, raw.shard_bytes);
  const auto eta_ratio = ExactRatioU64::make_reduced(d_acc, n_acc);
  const auto wa_ratio = ExactRatioU64::make_reduced(n_acc, d_acc);
  if (!stripe_data || !stripe_raw || !eta_ratio || !wa_ratio)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_overflow, "64-bit stripe byte overflow", kFramePfx + 24U);

  const auto gid = format::w6::compute_hfpr_geometry_id(raw);
  if (!gid) return GeometryResult<ProductGeometryDescriptor>::failure(map_format_frame_error(gid.error()));
  desc.geometry_id_ = gid.value();
  desc.metrics_ = {raw.dimensions, b_sum, raw.shard_bytes, d_acc, n_acc, n_acc - d_acc,
                   *stripe_data, *stripe_raw, *eta_ratio, *wa_ratio,
                   static_cast<double>(d_acc) / static_cast<double>(n_acc),
                   static_cast<double>(n_acc) / static_cast<double>(d_acc),
                   dmin_acc, dmin_acc, dmin_acc - 1U, r_min, any_repl};
  return GeometryResult<ProductGeometryDescriptor>::success(std::move(desc));
}

GeometryResult<ProductGeometryDescriptor> ProductGeometryDescriptor::decode_payload(
    std::span<const Byte> payload_36b, std::uint64_t supported_mask, std::uint64_t committed_mask) {
  if (payload_36b.size() != format::w6::kHfprV22PayloadSize)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_wire_corrupt, "HFPR payload != 36 B", 8, payload_36b.size());
  format::w6::ProductRaidGeometryV22 g{};
  g.version = format::w6::kProductRaidV22Version;
  format::detail::Reader r(payload_36b);
  if (!r.u64(g.required_features) || !r.u8(g.dimensions) || !r.u8(g.field_id) || !r.u8(g.matrix_id) ||
      !r.u8(g.order_id) || !r.fixed(g.axis_bits) || !r.fixed(g.axis_parity) || !r.u32(g.shard_bytes) ||
      !r.u32(g.data_positions) || !r.u32(g.total_positions) || r.remaining() != 0U)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_wire_corrupt, "truncated HFPR payload", r.position());
  return from_wire_struct(g, supported_mask, committed_mask);
}

GeometryResult<ProductGeometryDescriptor> ProductGeometryDescriptor::decode_framed(
    std::span<const Byte> framed_bytes, std::uint64_t supported_mask, std::uint64_t committed_mask) {
  const auto frame = format::detail::decode_frame(
      framed_bytes, format::w6::kHfprMagic, {2, 2, 2}, format::w6::kHfprV22PayloadSize);
  if (!frame) return GeometryResult<ProductGeometryDescriptor>::failure(map_format_frame_error(frame.error()));
  if (frame.value().payload.size() != format::w6::kHfprV22PayloadSize)
    return fail_g<ProductGeometryDescriptor>(GeometryErrc::e_wire_corrupt, "HFPR framed payload != 36 B", 8, frame.value().payload.size());
  return decode_payload(frame.value().payload, supported_mask, committed_mask);
}

GeometryResult<Bytes> ProductGeometryDescriptor::encode_framed(
    std::uint64_t supported_mask, std::uint64_t committed_mask) const {
  const auto validated = from_wire_struct(wire_, supported_mask, committed_mask);
  if (!validated) return GeometryResult<Bytes>::failure(validated.error());
  const auto enc = format::w6::encode_hfpr_v22(wire_, supported_mask, committed_mask);
  if (!enc) return GeometryResult<Bytes>::failure(map_format_frame_error(enc.error()));
  return GeometryResult<Bytes>::success(enc.value());
}

Bytes ProductGeometryDescriptor::encode_payload() const {
  format::Writer w(format::w6::kHfprV22PayloadSize);
  format::w6::write_hfpr_v22_payload(w, wire_);
  return std::move(w).take();
}

std::string ProductGeometryDescriptor::geometry_label() const {
  std::string out;
  for (std::size_t i = 0; i != metrics_.dimensions; ++i) {
    if (i != 0U) out.push_back('x');
    out += std::to_string(axes_[i].width_s);
  }
  return out;
}

std::string ProductGeometryDescriptor::raid_axes_label() const {
  std::string out;
  for (std::size_t i = 0; i != metrics_.dimensions; ++i) {
    if (i != 0U) out.push_back('/');
    out += to_axis_raid_label(axes_[i].protection_kind);
  }
  return out;
}

GeometryResult<std::uint32_t> ProductGeometryDescriptor::data_index(const Coord6& x) const noexcept {
  if (metrics_.dimensions == 0U)
    return fail_g<std::uint32_t>(GeometryErrc::e_invalid_header_field, "uninitialized geometry");
  std::uint64_t acc = 0ULL;
  for (std::size_t i = 0; i != format::w6::kMaxProductDimensions; ++i) {
    if (i < metrics_.dimensions) {
      if (x[i] >= axes_[i].data_k)
        return fail_g<std::uint32_t>(GeometryErrc::e_coord_out_of_range, "x[i] >= k_i", i, x[i]);
      acc += static_cast<std::uint64_t>(x[i]) * axes_[i].data_stride;
    } else if (x[i] != 0U) {
      return fail_g<std::uint32_t>(GeometryErrc::e_noncanonical, "unused x[i >= d] != 0", i, x[i]);
    }
  }
  return GeometryResult<std::uint32_t>::success(static_cast<std::uint32_t>(acc));
}

GeometryResult<std::uint32_t> ProductGeometryDescriptor::flat_index(const Coord6& y) const noexcept {
  if (metrics_.dimensions == 0U)
    return fail_g<std::uint32_t>(GeometryErrc::e_invalid_header_field, "uninitialized geometry");
  std::uint64_t acc = 0ULL;
  for (std::size_t i = 0; i != format::w6::kMaxProductDimensions; ++i) {
    if (i < metrics_.dimensions) {
      if (y[i] >= axes_[i].width_s)
        return fail_g<std::uint32_t>(GeometryErrc::e_coord_out_of_range, "y[i] >= s_i", i, y[i]);
      acc += static_cast<std::uint64_t>(y[i]) * axes_[i].flat_stride;
    } else if (y[i] != 0U) {
      return fail_g<std::uint32_t>(GeometryErrc::e_noncanonical, "unused y[i >= d] != 0", i, y[i]);
    }
  }
  return GeometryResult<std::uint32_t>::success(static_cast<std::uint32_t>(acc));
}

GeometryResult<Coord6> ProductGeometryDescriptor::coord_from_data_index(std::uint32_t data_idx) const noexcept {
  if (metrics_.dimensions == 0U || data_idx >= metrics_.data_positions)
    return fail_g<Coord6>(GeometryErrc::e_index_out_of_range, "data_index >= D", 0, data_idx);
  Coord6 x{};
  std::uint32_t rem = data_idx;
  for (std::size_t i = 0; i != metrics_.dimensions; ++i) {
    const std::uint16_t k_i = axes_[i].data_k;
    x[i] = static_cast<std::uint16_t>(rem % k_i);
    rem /= k_i;
  }
  return GeometryResult<Coord6>::success(x);
}

GeometryResult<Coord6> ProductGeometryDescriptor::coord_from_flat_index(std::uint32_t flat_idx) const noexcept {
  if (metrics_.dimensions == 0U || flat_idx >= metrics_.total_positions)
    return fail_g<Coord6>(GeometryErrc::e_index_out_of_range, "flat_index >= N_c", 0, flat_idx);
  Coord6 y{};
  std::uint32_t rem = flat_idx;
  for (std::size_t i = 0; i != metrics_.dimensions; ++i) {
    const std::uint16_t s_i = axes_[i].width_s;
    y[i] = static_cast<std::uint16_t>(rem % s_i);
    rem /= s_i;
  }
  return GeometryResult<Coord6>::success(y);
}

GeometryResult<std::uint32_t> ProductGeometryDescriptor::data_index_to_flat_index(std::uint32_t data_idx) const noexcept {
  const auto coord = coord_from_data_index(data_idx);
  if (!coord) return GeometryResult<std::uint32_t>::failure(coord.error());
  return flat_index(coord.value());
}

GeometryResult<std::optional<std::uint32_t>> ProductGeometryDescriptor::flat_index_to_data_index(
    std::uint32_t flat_idx) const noexcept {
  const auto coord = coord_from_flat_index(flat_idx);
  if (!coord) return GeometryResult<std::optional<std::uint32_t>>::failure(coord.error());
  const auto is_data = is_data_coord(coord.value());
  if (!is_data) return GeometryResult<std::optional<std::uint32_t>>::failure(is_data.error());
  if (!is_data.value()) return GeometryResult<std::optional<std::uint32_t>>::success(std::nullopt);
  const auto didx = data_index(coord.value());
  if (!didx) return GeometryResult<std::optional<std::uint32_t>>::failure(didx.error());
  return GeometryResult<std::optional<std::uint32_t>>::success(didx.value());
}

GeometryResult<CoordClassification> ProductGeometryDescriptor::classify_coord(const Coord6& y) const noexcept {
  if (metrics_.dimensions == 0U)
    return fail_g<CoordClassification>(GeometryErrc::e_invalid_header_field, "uninitialized geometry");
  CoordClassification out{};
  out.is_systematic_data = true;
  for (std::size_t i = 0; i != format::w6::kMaxProductDimensions; ++i) {
    if (i < metrics_.dimensions) {
      const auto& ax = axes_[i];
      if (y[i] >= ax.width_s)
        return fail_g<CoordClassification>(GeometryErrc::e_coord_out_of_range, "y[i] >= s_i", i, y[i]);
      if (y[i] < ax.data_k) {
        out.axis_roles[i] = AxisSymbolRole::systematic_data;
      } else {
        out.axis_roles[i] = (y[i] == ax.data_k) ? AxisSymbolRole::parity_p : AxisSymbolRole::parity_q;
        out.is_systematic_data = false;
        ++out.parity_intersection_degree;
      }
    } else if (y[i] != 0U) {
      return fail_g<CoordClassification>(GeometryErrc::e_noncanonical, "unused y[i >= d] != 0", i, y[i]);
    }
  }
  return GeometryResult<CoordClassification>::success(out);
}

GeometryResult<bool> ProductGeometryDescriptor::is_data_coord(const Coord6& y) const noexcept {
  const auto cls = classify_coord(y);
  if (!cls) return GeometryResult<bool>::failure(cls.error());
  return GeometryResult<bool>::success(cls.value().is_systematic_data);
}

GeometryResult<std::vector<std::uint32_t>> ProductGeometryDescriptor::axis_line_flat_indices(
    std::uint8_t axis, const Coord6& base_coord) const {
  if (axis >= metrics_.dimensions)
    return fail_g<std::vector<std::uint32_t>>(GeometryErrc::e_dimension_limit, "axis >= dimensions", axis, axis);
  const auto check_flat = flat_index(base_coord);
  if (!check_flat) return GeometryResult<std::vector<std::uint32_t>>::failure(check_flat.error());
  Coord6 origin = base_coord;
  origin[axis] = 0U;
  const std::uint32_t origin_flat = flat_index(origin).value();
  const std::uint32_t stride = axes_[axis].flat_stride;
  const std::uint16_t s_ax = axes_[axis].width_s;

  std::vector<std::uint32_t> line(s_ax);
  for (std::uint16_t t = 0U; t != s_ax; ++t) line[t] = origin_flat + static_cast<std::uint32_t>(t) * stride;
  return GeometryResult<std::vector<std::uint32_t>>::success(std::move(line));
}

GeometryResult<std::vector<std::vector<std::uint32_t>>> ProductGeometryDescriptor::enumerate_axis_fibers(
    std::uint8_t axis, const Coord6& active_limits) const {
  if (axis >= metrics_.dimensions)
    return fail_g<std::vector<std::vector<std::uint32_t>>>(GeometryErrc::e_dimension_limit, "axis >= dimensions", axis, axis);

  std::uint64_t fiber_count = 1ULL;
  for (std::size_t i = 0; i != format::w6::kMaxProductDimensions; ++i) {
    if (i < metrics_.dimensions) {
      if (i == axis) continue;
      if (active_limits[i] == 0U || active_limits[i] > axes_[i].width_s)
        return fail_g<std::vector<std::vector<std::uint32_t>>>(
            GeometryErrc::e_coord_out_of_range, "invalid active_limits[i]", i, active_limits[i]);
      const auto prod = checked_mul_u64(fiber_count, active_limits[i]);
      if (!prod) return fail_g<std::vector<std::vector<std::uint32_t>>>(GeometryErrc::e_overflow, "fiber count overflow");
      fiber_count = *prod;
    } else if (active_limits[i] != 0U) {
      return fail_g<std::vector<std::vector<std::uint32_t>>>(
          GeometryErrc::e_noncanonical, "unused active_limits[i >= d] != 0", i, active_limits[i]);
    }
  }

  std::vector<std::vector<std::uint32_t>> fibers;
  fibers.reserve(static_cast<std::size_t>(fiber_count));
  Coord6 cursor{};
  for (std::uint64_t f = 0; f != fiber_count; ++f) {
    std::uint64_t rem = f;
    for (std::size_t i = 0; i != metrics_.dimensions; ++i) {
      if (i == axis) {
        cursor[i] = 0U;
      } else {
        cursor[i] = static_cast<std::uint16_t>(rem % active_limits[i]);
        rem /= active_limits[i];
      }
    }
    auto line = axis_line_flat_indices(axis, cursor);
    if (!line) return GeometryResult<std::vector<std::vector<std::uint32_t>>>::failure(line.error());
    fibers.push_back(std::move(line.value()));
  }
  return GeometryResult<std::vector<std::vector<std::uint32_t>>>::success(std::move(fibers));
}

GeometryResult<LogicalDataLocation> ProductGeometryDescriptor::locate_logical_byte(
    std::uint64_t logical_offset) const noexcept {
  if (metrics_.dimensions == 0U || logical_offset >= metrics_.stripe_data_bytes)
    return fail_g<LogicalDataLocation>(GeometryErrc::e_index_out_of_range, "logical_offset >= D * B_shard", 0, logical_offset);
  const auto data_idx = static_cast<std::uint32_t>(logical_offset / metrics_.shard_bytes);
  const auto byte_off = static_cast<std::uint32_t>(logical_offset % metrics_.shard_bytes);
  const auto coord = coord_from_data_index(data_idx);
  if (!coord) return GeometryResult<LogicalDataLocation>::failure(coord.error());
  const auto fidx = flat_index(coord.value());
  if (!fidx) return GeometryResult<LogicalDataLocation>::failure(fidx.error());
  return GeometryResult<LogicalDataLocation>::success({data_idx, fidx.value(), coord.value(), byte_off});
}

}  // namespace harnessfs::raid::geometry
