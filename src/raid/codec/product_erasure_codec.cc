#include <harnessfs/raid/codec/product_erasure_codec.hpp>

#include <harnessfs/raid/geometry/checked_math.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <vector>

namespace harnessfs::raid::codec {

namespace {

using format::Digest256;
using format::w6::ProductRaidGeometryV22;
using geometry::Coord6;
using geometry::ProductGeometryDescriptor;
using platform::ports::CodecFamily;
using platform::ports::CodecGeometry;
using platform::ports::CodecVerifyResult;
using platform::ports::EncodedShardSet;
using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::Status;
using platform::ports::w6::ProductAxisMatrixV22;
using platform::ports::w6::ProductDecodeResultV22;
using platform::ports::w6::ProductReadCancelReason;
using platform::ports::w6::ProductRepairReadReport;
using platform::ports::w6::ResidualDecodeOutcome;

bool is_valid_axis_permutation(std::span<const std::uint8_t> order,
                               std::uint8_t dims) noexcept {
  if (order.size() != dims || dims == 0U ||
      dims > format::w6::kMaxProductDimensions) {
    return false;
  }
  std::array<bool, format::w6::kMaxProductDimensions> seen{};
  for (const std::uint8_t ax : order) {
    if (ax >= dims || seen[ax]) return false;
    seen[ax] = true;
  }
  return true;
}

Result<ProductGeometryDescriptor> descriptor_from_codec_geometry(
    const CodecGeometry& cg, std::uint32_t shard_bytes) {
  const auto st = platform::ports::validate_codec_geometry(cg);
  if (!st.ok()) return Result<ProductGeometryDescriptor>::failure(st.error());

  std::vector<std::uint16_t> sides;
  std::vector<std::uint8_t> parities;
  if (cg.family == CodecFamily::product_gf256) {
    if (cg.axis_widths.empty() ||
        cg.axis_widths.size() != cg.axis_parities.size()) {
      return Result<ProductGeometryDescriptor>::failure(
          PortErrc::invalid_argument, "product_gf256 requires axis_widths/parities");
    }
    sides.assign(cg.axis_widths.begin(), cg.axis_widths.end());
    parities.reserve(cg.axis_parities.size());
    for (const std::uint16_t p : cg.axis_parities) {
      if (p != 1U && p != 2U)
        return Result<ProductGeometryDescriptor>::failure(
            PortErrc::invalid_argument, "product_gf256 axis parity must be 1 or 2");
      parities.push_back(static_cast<std::uint8_t>(p));
    }
  } else if (cg.family == CodecFamily::rep2) {
    sides = {2U};
    parities = {1U};
  } else if (cg.family == CodecFamily::xor_p ||
             cg.family == CodecFamily::reed_solomon_pq) {
    const std::uint32_t s = static_cast<std::uint32_t>(cg.k) + cg.m;
    if (s > 256U || (cg.m != 1U && cg.m != 2U))
      return Result<ProductGeometryDescriptor>::failure(
          PortErrc::invalid_argument, "1D codec geometry out of GF(2^8) range");
    sides = {static_cast<std::uint16_t>(s)};
    parities = {static_cast<std::uint8_t>(cg.m)};
  } else {
    return Result<ProductGeometryDescriptor>::failure(
        PortErrc::unsupported_feature, "unsupported CodecFamily in ProductErasureCodecV22");
  }

  const auto desc = ProductGeometryDescriptor::from_sides(sides, parities, shard_bytes);
  if (!desc) {
    return Result<ProductGeometryDescriptor>::failure(
        PortErrc::invalid_argument, desc.error().detail);
  }
  return Result<ProductGeometryDescriptor>::success(desc.value());
}

Result<Bytes> encode_flat_tensor_impl(
    const ProductGeometryDescriptor& desc, std::size_t custom_shard_bytes,
    std::span<const Byte> logical_payload,
    std::span<const std::uint8_t> axis_order,
    ProductCodecBackendMode backend_mode) {
  const std::uint8_t dims = desc.dimensions();
  if (!is_valid_axis_permutation(axis_order, dims)) {
    return Result<Bytes>::failure(
        PortErrc::invalid_argument,
        "axis_order must be an exact permutation of 0..d-1");
  }
  if (custom_shard_bytes == 0U ||
      custom_shard_bytes > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return Result<Bytes>::failure(
        PortErrc::invalid_argument, "invalid shard_bytes for tensor encoding");
  }

  const std::uint32_t d_pos = desc.data_positions();
  const std::uint32_t n_pos = desc.total_positions();
  const auto cap_bytes = geometry::checked_mul_u64(d_pos, custom_shard_bytes);
  const auto total_buf_bytes =
      geometry::checked_mul_u64(n_pos, custom_shard_bytes);
  if (!cap_bytes || !total_buf_bytes || logical_payload.size() > *cap_bytes ||
      *total_buf_bytes >
          static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
    return Result<Bytes>::failure(
        PortErrc::invalid_argument,
        "logical_payload exceeds stripe systematic capacity D * B_shard");
  }

  // 1. Single zero-initialized contiguous tensor allocation (guaranteeing
  // deterministic zero-padding of tail D * B_shard - L with zero heap churn).
  Bytes flat_buf(static_cast<std::size_t>(*total_buf_bytes), 0U);
  auto shard_ptr = [&](std::uint32_t flat_idx) noexcept -> Byte* {
    return flat_buf.data() +
           static_cast<std::size_t>(flat_idx) * custom_shard_bytes;
  };

  // 2. Embed systematic data indices 0..D-1 into disjoint physical flat_index
  // positions (V22-GRILL-R2-03).
  for (std::uint32_t data_idx = 0U; data_idx != d_pos; ++data_idx) {
    const std::uint64_t start =
        static_cast<std::uint64_t>(data_idx) * custom_shard_bytes;
    if (start >= logical_payload.size()) break;
    const std::size_t copy_len = static_cast<std::size_t>(std::min<std::uint64_t>(
        custom_shard_bytes, logical_payload.size() - start));
    const std::uint32_t flat_idx =
        desc.data_index_to_flat_index(data_idx).value();
    std::memcpy(shard_ptr(flat_idx), logical_payload.data() + start, copy_len);
  }

  // 3. Pre-fetch cached dedicated uint16_t GF(2^8) tables for all d axes.
  std::array<const CachedAxisTablesV22*, format::w6::kMaxProductDimensions>
      axis_tables{};
  Coord6 active_limits{};
  for (std::uint8_t i = 0U; i != dims; ++i) {
    const auto& ax = desc.axis(i);
    const auto tbl = lookup_cached_axis_tables_v22(1U, ax.data_k, ax.parity_p);
    if (!tbl) return Result<Bytes>::failure(tbl.error());
    axis_tables[i] = tbl.value();
    active_limits[i] = ax.data_k;
  }

  // 4. Zero-allocation stride-arithmetic fiber encoding across `axis_order`,
  // expanding `active_limits[ax]` from `k_{ax}` to `s_{ax}` after each pass so
  // subsequent axes encode all earlier parity planes (mandatory PP/QP/PQ/QQ
  // and higher-order intersections).
  std::array<const Byte*, kMaxAxisWidthV22> in_ptrs{};
  std::array<Byte*, 2U> out_ptrs{};

  for (const std::uint8_t ax : axis_order) {
    const auto& ax_desc = desc.axis(ax);
    std::uint64_t fiber_count = 1ULL;
    for (std::uint8_t i = 0U; i != dims; ++i) {
      if (i != ax) fiber_count *= active_limits[i];
    }
    const std::uint32_t ax_stride = ax_desc.flat_stride;
    const CachedAxisTablesV22& tbl = *axis_tables[ax];

    for (std::uint64_t f = 0ULL; f != fiber_count; ++f) {
      std::uint64_t rem = f;
      std::uint32_t origin_flat = 0U;
      for (std::uint8_t i = 0U; i != dims; ++i) {
        if (i == ax) continue;
        const std::uint16_t lim = active_limits[i];
        const auto coord_i = static_cast<std::uint32_t>(rem % lim);
        rem /= lim;
        origin_flat += coord_i * desc.axis(i).flat_stride;
      }
      for (std::uint16_t c = 0U; c != ax_desc.data_k; ++c) {
        in_ptrs[c] = shard_ptr(origin_flat + c * ax_stride);
      }
      for (std::uint8_t r = 0U; r != ax_desc.parity_p; ++r) {
        out_ptrs[r] =
            shard_ptr(origin_flat + (ax_desc.data_k + r) * ax_stride);
      }
      const auto st = encode_axis_fiber_v22(
          tbl, std::span<const Byte* const>(in_ptrs.data(), ax_desc.data_k),
          std::span<Byte* const>(out_ptrs.data(), ax_desc.parity_p),
          custom_shard_bytes, backend_mode);
      if (!st.ok()) return Result<Bytes>::failure(st.error());
    }
    active_limits[ax] = ax_desc.width_s;
  }

  return Result<Bytes>::success(std::move(flat_buf));
}

Result<std::vector<Bytes>> encode_tensor_impl(
    const ProductGeometryDescriptor& desc, std::size_t custom_shard_bytes,
    std::span<const Byte> logical_payload,
    std::span<const std::uint8_t> axis_order,
    ProductCodecBackendMode backend_mode) {
  const auto flat = encode_flat_tensor_impl(desc, custom_shard_bytes,
                                            logical_payload, axis_order,
                                            backend_mode);
  if (!flat) return Result<std::vector<Bytes>>::failure(flat.error());
  const std::uint32_t n_pos = desc.total_positions();
  std::vector<Bytes> shards;
  shards.reserve(n_pos);
  for (std::uint32_t f = 0U; f != n_pos; ++f) {
    const Byte* base =
        flat.value().data() + static_cast<std::size_t>(f) * custom_shard_bytes;
    shards.emplace_back(base, base + custom_shard_bytes);
  }
  return Result<std::vector<Bytes>>::success(std::move(shards));
}

bool simulate_peeling_bitmap(const ProductGeometryDescriptor& desc,
                             std::vector<std::uint8_t>& present) {
  const std::uint8_t dims = desc.dimensions();
  Coord6 full_limits{};
  for (std::uint8_t i = 0U; i != dims; ++i)
    full_limits[i] = desc.axis(i).width_s;

  std::array<std::vector<std::vector<std::uint32_t>>,
             format::w6::kMaxProductDimensions>
      all_fibers{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    all_fibers[ax] = desc.enumerate_axis_fibers(ax, full_limits).value();
  }

  bool progressed = true;
  while (progressed) {
    progressed = false;
    for (std::uint8_t ax = 0U; ax != dims; ++ax) {
      const std::uint8_t p_ax = desc.axis(ax).parity_p;
      for (const auto& line : all_fibers[ax]) {
        std::size_t missing = 0U;
        for (const std::uint32_t fidx : line) {
          if (present[fidx] == 0U) ++missing;
        }
        if (missing > 0U && missing <= p_ax) {
          for (const std::uint32_t fidx : line) present[fidx] = 1U;
          progressed = true;
        }
      }
    }
  }

  for (std::uint32_t d = 0U; d != desc.data_positions(); ++d) {
    const std::uint32_t f = desc.data_index_to_flat_index(d).value();
    if (present[f] == 0U) return false;
  }
  return true;
}

}  // namespace

Result<ProductAxisMatrixV22> ProductErasureCodecV22::build_axis_matrix(
    std::uint8_t axis_index, std::uint8_t axis_bits,
    std::uint8_t axis_parity) const {
  return build_dedicated_axis_matrix_v22(axis_index, axis_bits, axis_parity);
}

Result<std::vector<Bytes>> ProductErasureCodecV22::encode_product_stripe(
    const ProductRaidGeometryV22& geometry,
    std::span<const Byte> logical_payload) const {
  const auto desc = ProductGeometryDescriptor::from_wire_struct(geometry);
  if (!desc) {
    return Result<std::vector<Bytes>>::failure(PortErrc::invalid_argument,
                                               desc.error().detail);
  }
  std::array<std::uint8_t, format::w6::kMaxProductDimensions> canonical_order{
      0U, 1U, 2U, 3U, 4U, 5U};
  return encode_tensor_impl(
      desc.value(), desc.value().shard_bytes(), logical_payload,
      std::span<const std::uint8_t>(canonical_order.data(),
                                    desc.value().dimensions()),
      backend_mode_);
}

Result<std::vector<Bytes>>
ProductErasureCodecV22::encode_product_stripe_with_order(
    const ProductRaidGeometryV22& geometry,
    std::span<const Byte> logical_payload,
    std::span<const std::uint8_t> axis_order) const {
  const auto desc = ProductGeometryDescriptor::from_wire_struct(geometry);
  if (!desc) {
    return Result<std::vector<Bytes>>::failure(PortErrc::invalid_argument,
                                               desc.error().detail);
  }
  return encode_tensor_impl(desc.value(), desc.value().shard_bytes(),
                            logical_payload, axis_order, backend_mode_);
}

Result<Bytes> ProductErasureCodecV22::encode_flat_tensor_with_order(
    std::span<const std::uint16_t> sides,
    std::span<const std::uint8_t> parities, std::size_t shard_bytes,
    std::span<const Byte> logical_payload,
    std::span<const std::uint8_t> axis_order) const {
  const auto desc =
      ProductGeometryDescriptor::from_sides(sides, parities, 4096U);
  if (!desc) {
    return Result<Bytes>::failure(PortErrc::invalid_argument,
                                  desc.error().detail);
  }
  return encode_flat_tensor_impl(desc.value(), shard_bytes, logical_payload,
                                 axis_order, backend_mode_);
}

Result<ProductDecodeResultV22> ProductErasureCodecV22::decode_product_stripe(
    const ProductRaidGeometryV22& geometry, std::uint64_t logical_bytes,
    const Digest256& expected_logical_content_digest,
    std::span<const Digest256> expected_shard_leaves,
    std::span<const std::optional<Bytes>> surviving_shards,
    bool /*enable_residual_rank_solver*/,
    std::size_t /*max_residual_unknowns*/) const {
  const auto desc_res = ProductGeometryDescriptor::from_wire_struct(geometry);
  if (!desc_res) {
    return Result<ProductDecodeResultV22>::failure(
        PortErrc::invalid_argument, desc_res.error().detail);
  }
  const auto& desc = desc_res.value();
  const std::uint32_t n_c = desc.total_positions();
  const std::uint32_t b_shard = desc.shard_bytes();
  if (surviving_shards.size() != n_c ||
      (!expected_shard_leaves.empty() && expected_shard_leaves.size() != n_c) ||
      logical_bytes > desc.metrics().stripe_data_bytes) {
    return Result<ProductDecodeResultV22>::failure(
        PortErrc::invalid_argument,
        "decode_product_stripe invalid shard array or logical_bytes");
  }

  std::vector<Bytes> working(n_c, Bytes(b_shard, 0U));
  std::vector<std::uint8_t> present(n_c, 0U);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    if (surviving_shards[f].has_value()) {
      if (surviving_shards[f]->size() != b_shard) {
        return Result<ProductDecodeResultV22>::failure(
            PortErrc::invalid_argument, "surviving shard length != B_shard");
      }
      if (!expected_shard_leaves.empty()) {
        const Digest256 leaf =
            format::w6::compute_hfpx_shard_leaf(f, *surviving_shards[f]);
        if (leaf != expected_shard_leaves[f]) {
          ProductDecodeResultV22 bad{};
          bad.outcome = ResidualDecodeOutcome::digest_mismatch;
          return Result<ProductDecodeResultV22>::success(std::move(bad));
        }
      }
      working[f] = *surviving_shards[f];
      present[f] = 1U;
    }
  }

  BoundedAxisDecodeScratchV22 scratch{};
  scratch.max_scratch_bytes = max_decode_scratch_bytes_;
  const std::uint8_t dims = desc.dimensions();
  Coord6 full_limits{};
  std::array<const CachedAxisTablesV22*, format::w6::kMaxProductDimensions>
      axis_tables{};
  std::array<std::vector<std::vector<std::uint32_t>>,
             format::w6::kMaxProductDimensions>
      all_fibers{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    full_limits[ax] = desc.axis(ax).width_s;
    axis_tables[ax] = lookup_cached_axis_tables_v22(
                          1U, desc.axis(ax).data_k, desc.axis(ax).parity_p)
                          .value();
  }
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    all_fibers[ax] = desc.enumerate_axis_fibers(ax, full_limits).value();
  }

  std::array<Byte*, kMaxAxisWidthV22> line_ptrs{};
  std::array<std::uint8_t, kMaxAxisWidthV22> line_pres{};
  bool progressed = true;
  while (progressed) {
    progressed = false;
    for (std::uint8_t ax = 0U; ax != dims; ++ax) {
      const auto& ax_d = desc.axis(ax);
      for (const auto& line : all_fibers[ax]) {
        std::size_t missing = 0U;
        for (std::uint16_t t = 0U; t != ax_d.width_s; ++t) {
          line_ptrs[t] = working[line[t]].data();
          line_pres[t] = present[line[t]];
          if (line_pres[t] == 0U) ++missing;
        }
        if (missing > 0U && missing <= ax_d.parity_p) {
          const auto st = reconstruct_axis_fiber_v22(
              *axis_tables[ax],
              std::span<Byte* const>(line_ptrs.data(), ax_d.width_s),
              std::span<const std::uint8_t>(line_pres.data(), ax_d.width_s),
              b_shard, scratch, backend_mode_);
          if (!st.ok())
            return Result<ProductDecodeResultV22>::failure(st.error());
          for (const std::uint32_t fidx : line) present[fidx] = 1U;
          progressed = true;
        }
      }
    }
  }

  if (!std::all_of(present.begin(), present.end(),
                   [](std::uint8_t v) { return v != 0U; })) {
    ProductDecodeResultV22 unrec{};
    unrec.outcome = ResidualDecodeOutcome::unrecoverable_rank_deficient;
    return Result<ProductDecodeResultV22>::success(std::move(unrec));
  }

  if (!expected_shard_leaves.empty()) {
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      if (format::w6::compute_hfpx_shard_leaf(f, working[f]) !=
          expected_shard_leaves[f]) {
        ProductDecodeResultV22 bad{};
        bad.outcome = ResidualDecodeOutcome::digest_mismatch;
        return Result<ProductDecodeResultV22>::success(std::move(bad));
      }
    }
  }

  Bytes logical(static_cast<std::size_t>(logical_bytes), 0U);
  for (std::uint32_t d = 0U; d != desc.data_positions(); ++d) {
    const std::uint64_t start = static_cast<std::uint64_t>(d) * b_shard;
    if (start >= logical_bytes) break;
    const std::size_t copy_len = static_cast<std::size_t>(
        std::min<std::uint64_t>(b_shard, logical_bytes - start));
    const std::uint32_t f = desc.data_index_to_flat_index(d).value();
    std::memcpy(logical.data() + start, working[f].data(), copy_len);
  }

  const Digest256 empty_digest{};
  if (expected_logical_content_digest != empty_digest &&
      format::w6::compute_hfpx_logical_content_digest(logical) !=
          expected_logical_content_digest) {
    ProductDecodeResultV22 bad{};
    bad.outcome = ResidualDecodeOutcome::digest_mismatch;
    return Result<ProductDecodeResultV22>::success(std::move(bad));
  }

  ProductDecodeResultV22 ok{};
  ok.outcome = ResidualDecodeOutcome::recovered;
  ok.logical_payload = std::move(logical);
  ok.all_shards = std::move(working);
  ok.cancel_certificate = ProductReadCancelReason::peeling_resolved;
  return Result<ProductDecodeResultV22>::success(std::move(ok));
}

std::optional<ProductReadCancelReason>
ProductErasureCodecV22::evaluate_read_cancellation(
    const ProductRaidGeometryV22& geometry,
    std::span<const std::uint8_t> surviving_flat_bitmap,
    bool requested_systematic_verified) const {
  if (requested_systematic_verified) {
    return ProductReadCancelReason::systematic_verified;
  }
  const auto desc = ProductGeometryDescriptor::from_wire_struct(geometry);
  if (!desc || surviving_flat_bitmap.size() != desc.value().total_positions()) {
    return std::nullopt;
  }
  // V22-GRILL-R2-06: NEVER cancel on raw shard count >= D; require verified
  // systematic completion or actual peeling completion certificate.
  std::vector<std::uint8_t> bmp(surviving_flat_bitmap.begin(),
                                surviving_flat_bitmap.end());
  if (simulate_peeling_bitmap(desc.value(), bmp)) {
    return ProductReadCancelReason::peeling_resolved;
  }
  return std::nullopt;
}

Result<ProductRepairReadReport>
ProductErasureCodecV22::plan_single_symbol_repair(
    const ProductRaidGeometryV22& geometry, std::uint32_t erased_flat_index,
    std::span<const std::uint8_t> surviving_flat_bitmap,
    bool known_zero_padded_tail) const {
  const auto desc_res = ProductGeometryDescriptor::from_wire_struct(geometry);
  if (!desc_res) {
    return Result<ProductRepairReadReport>::failure(
        PortErrc::invalid_argument, desc_res.error().detail);
  }
  const auto& desc = desc_res.value();
  if (erased_flat_index >= desc.total_positions() ||
      surviving_flat_bitmap.size() != desc.total_positions()) {
    return Result<ProductRepairReadReport>::failure(
        PortErrc::invalid_argument, "erased_flat_index or bitmap out of range");
  }
  const Coord6 erased_coord =
      desc.coord_from_flat_index(erased_flat_index).value();

  std::uint16_t best_reads = std::numeric_limits<std::uint16_t>::max();
  std::uint8_t best_axis = 0U;
  bool found = false;

  for (std::uint8_t ax = 0U; ax != desc.dimensions(); ++ax) {
    const auto& ax_d = desc.axis(ax);
    const auto line = desc.axis_line_flat_indices(ax, erased_coord).value();
    std::size_t missing = 0U;
    for (const std::uint32_t fidx : line) {
      if (fidx == erased_flat_index || surviving_flat_bitmap[fidx] == 0U)
        ++missing;
    }
    if (missing <= ax_d.parity_p && ax_d.data_k < best_reads) {
      best_reads = ax_d.data_k;
      best_axis = ax;
      found = true;
    }
  }
  if (!found) {
    return Result<ProductRepairReadReport>::failure(
        PortErrc::insufficient_shards,
        "no single axis line has enough surviving helper symbols");
  }

  ProductRepairReadReport rep{};
  rep.r_theoretical_min = desc.metrics().r_repair;
  rep.r_selected_axis = best_reads;
  rep.actual_io_reads = known_zero_padded_tail ? 0U : best_reads;
  rep.selected_axis = best_axis;
  rep.t_repair_min_sec = 0.0;
  return Result<ProductRepairReadReport>::success(rep);
}

Result<EncodedShardSet> ProductErasureCodecV22::encode(
    const CodecGeometry& geometry,
    std::span<const Byte> logical_payload) const {
  const auto desc_probe = descriptor_from_codec_geometry(geometry, 4096U);
  if (!desc_probe) return Result<EncodedShardSet>::failure(desc_probe.error());
  const std::uint32_t d_pos = desc_probe.value().data_positions();

  std::uint32_t chosen_b = 4096U;
  bool fits = false;
  for (const std::uint32_t b : geometry::kAdmissibleShardBytes) {
    const auto cap = geometry::checked_mul_u64(d_pos, b);
    if (cap && logical_payload.size() <= *cap) {
      chosen_b = b;
      fits = true;
      break;
    }
  }
  if (!fits) {
    return Result<EncodedShardSet>::failure(
        PortErrc::invalid_argument,
        "logical_payload exceeds maximum single-stripe capacity");
  }

  const auto desc = descriptor_from_codec_geometry(geometry, chosen_b);
  if (!desc) return Result<EncodedShardSet>::failure(desc.error());
  const auto shards = encode_product_stripe(desc.value().wire(), logical_payload);
  if (!shards) return Result<EncodedShardSet>::failure(shards.error());

  return Result<EncodedShardSet>::success(
      EncodedShardSet{geometry, logical_payload.size(), chosen_b, shards.value()});
}

Result<Bytes> ProductErasureCodecV22::reconstruct(
    const CodecGeometry& geometry, std::size_t logical_size,
    std::span<const std::optional<Bytes>> shards) const {
  std::uint32_t b_shard = 0U;
  for (const auto& s : shards) {
    if (s.has_value()) {
      b_shard = static_cast<std::uint32_t>(s->size());
      break;
    }
  }
  if (!format::w6::is_admissible_shard_bytes(b_shard)) {
    return Result<Bytes>::failure(PortErrc::invalid_argument,
                                  "no valid admissible shard_bytes in shards");
  }
  const auto desc = descriptor_from_codec_geometry(geometry, b_shard);
  if (!desc) return Result<Bytes>::failure(desc.error());

  const Digest256 zero_digest{};
  const auto dec = decode_product_stripe(desc.value().wire(), logical_size,
                                         zero_digest, {}, shards);
  if (!dec) return Result<Bytes>::failure(dec.error());
  if (dec.value().outcome != ResidualDecodeOutcome::recovered) {
    return Result<Bytes>::failure(PortErrc::insufficient_shards,
                                  "stripe unrecoverable by peeling");
  }
  return Result<Bytes>::success(dec.value().logical_payload);
}

Result<Bytes> ProductErasureCodecV22::decode(
    const CodecGeometry& geometry, std::size_t logical_size,
    std::span<const std::optional<Bytes>> shards) const {
  return reconstruct(geometry, logical_size, shards);
}

Result<CodecVerifyResult> ProductErasureCodecV22::verify_stripe(
    const CodecGeometry& geometry, std::size_t logical_size,
    std::span<const std::optional<Bytes>> shards) const {
  std::uint32_t b_shard = 0U;
  std::size_t healthy = 0U, missing = 0U;
  for (const auto& s : shards) {
    if (s.has_value()) {
      if (b_shard == 0U) b_shard = static_cast<std::uint32_t>(s->size());
      else if (s->size() != b_shard)
        return Result<CodecVerifyResult>::failure(PortErrc::invalid_argument,
                                                  "inconsistent shard sizes");
      ++healthy;
    } else {
      ++missing;
    }
  }
  if (!format::w6::is_admissible_shard_bytes(b_shard)) {
    return Result<CodecVerifyResult>::failure(PortErrc::invalid_argument,
                                              "inadmissible shard size");
  }
  const auto desc_res = descriptor_from_codec_geometry(geometry, b_shard);
  if (!desc_res) return Result<CodecVerifyResult>::failure(desc_res.error());
  const auto& desc = desc_res.value();
  if (shards.size() != desc.total_positions() ||
      logical_size > desc.metrics().stripe_data_bytes) {
    return Result<CodecVerifyResult>::failure(
        PortErrc::invalid_argument, "shard count or logical_size mismatch");
  }
  if (missing > 0U) {
    return Result<CodecVerifyResult>::success({false, healthy, missing, false});
  }

  // Extract systematic payload & verify canonical zero-padding of tail
  // D * B_shard - logical_size.
  Bytes logical(logical_size, 0U);
  bool padding_ok = true;
  for (std::uint32_t d = 0U; d != desc.data_positions(); ++d) {
    const std::uint32_t f = desc.data_index_to_flat_index(d).value();
    const Bytes& sh = *shards[f];
    const std::uint64_t start = static_cast<std::uint64_t>(d) * b_shard;
    const std::size_t live_in_shard =
        start >= logical_size
            ? 0U
            : static_cast<std::size_t>(
                  std::min<std::uint64_t>(b_shard, logical_size - start));
    if (live_in_shard > 0U) {
      std::memcpy(logical.data() + start, sh.data(), live_in_shard);
    }
    for (std::size_t pad = live_in_shard; pad != b_shard; ++pad) {
      if (sh[pad] != 0U) {
        padding_ok = false;
        break;
      }
    }
  }

  const auto expected = encode_product_stripe(desc.wire(), logical);
  if (!expected) return Result<CodecVerifyResult>::failure(expected.error());
  bool parity_ok = padding_ok;
  for (std::uint32_t f = 0U; f != desc.total_positions(); ++f) {
    if (*shards[f] != expected.value()[f]) {
      parity_ok = false;
      break;
    }
  }
  return Result<CodecVerifyResult>::success(
      {parity_ok, healthy, missing, padding_ok});
}

}  // namespace harnessfs::raid::codec
