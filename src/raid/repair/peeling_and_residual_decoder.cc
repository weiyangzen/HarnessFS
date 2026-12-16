#include <harnessfs/raid/repair/peeling_and_residual_decoder.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstring>
#include <limits>
#include <utility>
#include <vector>

namespace harnessfs::raid::repair {

namespace {

using format::w6::ProductRaidGeometryV22;
using geometry::Coord6;
using geometry::ProductGeometryDescriptor;
using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::w6::kMaxResidualSolverUnknowns;
using platform::ports::w6::ProductDecodeResultV22;
using platform::ports::w6::ProductReadCancelReason;
using platform::ports::w6::ResidualDecodeOutcome;

struct FiberEquationSpec {
  std::uint8_t axis{0U};
  std::uint8_t parity_row_idx{0U};  // 0 = P, 1 = Q
  std::vector<std::pair<std::uint32_t, Byte>> terms{};  // (flat_index, coeff)
};

// Enumerates all 1D axis-fiber parity-check equations for `desc`.
std::vector<FiberEquationSpec> build_all_fiber_equations(
    const ProductGeometryDescriptor& desc,
    const std::array<std::vector<std::vector<std::uint32_t>>,
                     format::w6::kMaxProductDimensions>& all_fibers) {
  std::vector<FiberEquationSpec> eqs;
  for (std::uint8_t ax = 0U; ax != desc.dimensions(); ++ax) {
    const auto& ax_d = desc.axis(ax);
    for (const auto& line : all_fibers[ax]) {
      // Equation P: sum_{j=0}^{k-1} Y[j] + Y[k] == 0
      FiberEquationSpec eq_p{};
      eq_p.axis = ax;
      eq_p.parity_row_idx = 0U;
      eq_p.terms.reserve(ax_d.data_k + 1U);
      for (std::uint16_t j = 0U; j != ax_d.data_k; ++j) {
        eq_p.terms.emplace_back(line[j], Byte{0x01U});
      }
      eq_p.terms.emplace_back(line[ax_d.data_k], Byte{0x01U});
      eqs.push_back(std::move(eq_p));

      // Equation Q (iff p_ax == 2): sum_{j=0}^{k-1} alpha^j Y[j] + Y[k+1] == 0
      if (ax_d.parity_p == 2U) {
        FiberEquationSpec eq_q{};
        eq_q.axis = ax;
        eq_q.parity_row_idx = 1U;
        eq_q.terms.reserve(ax_d.data_k + 1U);
        for (std::uint16_t j = 0U; j != ax_d.data_k; ++j) {
          eq_q.terms.emplace_back(line[j], codec::gf256_exp(j));
        }
        eq_q.terms.emplace_back(line[ax_d.data_k + 1U], Byte{0x01U});
        eqs.push_back(std::move(eq_q));
      }
    }
  }
  return eqs;
}

struct ReducedGaussJordanSystem {
  std::vector<std::uint32_t> unknowns{};  // size m
  std::vector<FiberEquationSpec> active_eqs{};  // size M_eq
  std::vector<std::vector<Byte>> transform{};  // M_eq x M_eq row-op matrix T
  std::size_t rank{0U};
  bool full_column_rank{false};
};

// Constructs H_res (M_eq x m) over GF(2^8) (0x11D) for stalled unknowns U and
// runs deterministic pivoted Gauss-Jordan elimination on [H_res | I_{M_eq}].
ReducedGaussJordanSystem solve_residual_scalar_equations(
    const ProductGeometryDescriptor& desc,
    const std::array<std::vector<std::vector<std::uint32_t>>,
                     format::w6::kMaxProductDimensions>& all_fibers,
    std::span<const std::uint8_t> present_bitmap) {
  ReducedGaussJordanSystem sys{};
  const std::uint32_t n_c = desc.total_positions();
  std::vector<int> flat_to_col(n_c, -1);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    if (present_bitmap[f] == 0U) {
      flat_to_col[f] = static_cast<int>(sys.unknowns.size());
      sys.unknowns.push_back(f);
    }
  }
  const std::size_t m = sys.unknowns.size();
  if (m == 0U) {
    sys.full_column_rank = true;
    return sys;
  }

  auto all_eqs = build_all_fiber_equations(desc, all_fibers);
  for (auto& eq : all_eqs) {
    bool touches_unknown = false;
    for (const auto& [fidx, coeff] : eq.terms) {
      if (coeff != 0U && flat_to_col[fidx] >= 0) {
        touches_unknown = true;
        break;
      }
    }
    if (touches_unknown) {
      sys.active_eqs.push_back(std::move(eq));
    }
  }

  const std::size_t m_eq = sys.active_eqs.size();
  std::vector<std::vector<Byte>> h_mat(m_eq, std::vector<Byte>(m, 0U));
  sys.transform.assign(m_eq, std::vector<Byte>(m_eq, 0U));
  for (std::size_t r = 0U; r != m_eq; ++r) {
    sys.transform[r][r] = 0x01U;
    for (const auto& [fidx, coeff] : sys.active_eqs[r].terms) {
      const int col = flat_to_col[fidx];
      if (col >= 0) {
        h_mat[r][static_cast<std::size_t>(col)] ^= coeff;
      }
    }
  }

  std::size_t pivot_row = 0U;
  for (std::size_t col = 0U; col != m && pivot_row < m_eq; ++col) {
    std::size_t sel = m_eq;
    for (std::size_t r = pivot_row; r != m_eq; ++r) {
      if (h_mat[r][col] != 0U) {
        sel = r;
        break;
      }
    }
    if (sel == m_eq) {
      continue;  // Column deficient; continue to measure exact rank.
    }
    if (sel != pivot_row) {
      std::swap(h_mat[pivot_row], h_mat[sel]);
      std::swap(sys.transform[pivot_row], sys.transform[sel]);
    }
    const Byte inv_piv = codec::gf256_inv(h_mat[pivot_row][col]).value();
    if (inv_piv != 0x01U) {
      for (std::size_t c = col; c != m; ++c) {
        h_mat[pivot_row][c] = codec::gf256_mul(h_mat[pivot_row][c], inv_piv);
      }
      for (std::size_t e = 0U; e != m_eq; ++e) {
        sys.transform[pivot_row][e] =
            codec::gf256_mul(sys.transform[pivot_row][e], inv_piv);
      }
    }
    for (std::size_t r = 0U; r != m_eq; ++r) {
      if (r == pivot_row || h_mat[r][col] == 0U) continue;
      const Byte factor = h_mat[r][col];
      for (std::size_t c = col; c != m; ++c) {
        h_mat[r][c] ^= codec::gf256_mul(factor, h_mat[pivot_row][c]);
      }
      for (std::size_t e = 0U; e != m_eq; ++e) {
        sys.transform[r][e] ^=
            codec::gf256_mul(factor, sys.transform[pivot_row][e]);
      }
    }
    ++pivot_row;
  }

  sys.rank = pivot_row;
  sys.full_column_rank = (pivot_row == m);
  return sys;
}

// Accumulates dst[0..len) ^= coeff * src[0..len) over GF(2^8) 0x11D using
// nibble-split 32-byte lookup tables + 64-bit word XOR fast-path for coeff=1.
void gf256_mul_acc_buffer(Byte coeff, const Byte* src, Byte* dst,
                          std::size_t len) noexcept {
  if (coeff == 0U || len == 0U) return;
  if (coeff == 0x01U) {
    std::size_t off = 0U;
    for (; off + sizeof(std::uint64_t) <= len; off += sizeof(std::uint64_t)) {
      std::uint64_t a = 0ULL, b = 0ULL;
      std::memcpy(&a, src + off, sizeof(a));
      std::memcpy(&b, dst + off, sizeof(b));
      b ^= a;
      std::memcpy(dst + off, &b, sizeof(b));
    }
    for (; off != len; ++off) dst[off] ^= src[off];
    return;
  }
  std::array<Byte, 32> tbl{};
  codec::gf256_init_isal_nibble_table(coeff, tbl);
  for (std::size_t off = 0U; off != len; ++off) {
    const Byte v = src[off];
    dst[off] ^= static_cast<Byte>(tbl[v & 0x0FU] ^ tbl[16U + ((v >> 4U) & 0x0FU)]);
  }
}

bool is_all_zero_buffer(std::span<const Byte> buf) noexcept {
  return std::all_of(buf.begin(), buf.end(), [](Byte b) { return b == 0U; });
}

bool verify_all_fiber_parities(
    const ProductGeometryDescriptor& desc,
    const std::array<std::vector<std::vector<std::uint32_t>>,
                     format::w6::kMaxProductDimensions>& all_fibers,
    const std::vector<Bytes>& shards,
    codec::ProductCodecBackendMode backend_mode) {
  const std::uint32_t b_shard = desc.shard_bytes();
  std::array<const Byte*, codec::kMaxAxisWidthV22> in_ptrs{};
  Bytes exp_p(b_shard, 0U), exp_q(b_shard, 0U);
  for (std::uint8_t ax = 0U; ax != desc.dimensions(); ++ax) {
    const auto& ax_d = desc.axis(ax);
    const auto* tbl =
        codec::lookup_cached_axis_tables_v22(1U, ax_d.data_k, ax_d.parity_p)
            .value();
    for (const auto& line : all_fibers[ax]) {
      for (std::uint16_t c = 0U; c != ax_d.data_k; ++c) {
        in_ptrs[c] = shards[line[c]].data();
      }
      if (ax_d.parity_p == 1U) {
        std::array<Byte*, 1U> out_p{exp_p.data()};
        if (!codec::encode_axis_fiber_v22(
                 *tbl, std::span<const Byte* const>(in_ptrs.data(), ax_d.data_k),
                 out_p, b_shard, backend_mode)
                 .ok()) {
          return false;
        }
        if (exp_p != shards[line[ax_d.data_k]]) return false;
      } else {
        std::array<Byte*, 2U> out_pq{exp_p.data(), exp_q.data()};
        if (!codec::encode_axis_fiber_v22(
                 *tbl, std::span<const Byte* const>(in_ptrs.data(), ax_d.data_k),
                 out_pq, b_shard, backend_mode)
                 .ok()) {
          return false;
        }
        if (exp_p != shards[line[ax_d.data_k]] ||
            exp_q != shards[line[ax_d.data_k + 1U]]) {
          return false;
        }
      }
    }
  }
  return true;
}

}  // namespace

Result<MaskRecoverabilityReport>
PeelingAndResidualDecoder::evaluate_mask_recoverability(
    const ProductGeometryDescriptor& geometry,
    std::span<const std::uint8_t> surviving_flat_bitmap,
    std::optional<DeployedDecoderProfile> override_profile) const {
  const DeployedDecoderProfile prof = override_profile.value_or(profile_);
  if (prof.max_residual_unknowns > kMaxResidualSolverUnknowns) {
    return Result<MaskRecoverabilityReport>::failure(
        PortErrc::invalid_argument,
        "max_residual_unknowns exceeds Wave-6 contract cap 64");
  }
  const std::uint32_t n_c = geometry.total_positions();
  if (surviving_flat_bitmap.size() != n_c) {
    return Result<MaskRecoverabilityReport>::failure(
        PortErrc::invalid_argument, "surviving_flat_bitmap size != N_c");
  }

  std::vector<std::uint8_t> present(surviving_flat_bitmap.begin(),
                                    surviving_flat_bitmap.end());
  for (auto& v : present) v = (v != 0U) ? 1U : 0U;

  const std::size_t initial_missing = static_cast<std::size_t>(
      std::count(present.begin(), present.end(), std::uint8_t{0U}));

  const std::uint8_t dims = geometry.dimensions();
  Coord6 full_limits{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    full_limits[ax] = geometry.axis(ax).width_s;
  }
  std::array<std::vector<std::vector<std::uint32_t>>,
             format::w6::kMaxProductDimensions>
      all_fibers{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    all_fibers[ax] = geometry.enumerate_axis_fibers(ax, full_limits).value();
  }

  bool progressed = true;
  while (progressed) {
    progressed = false;
    for (std::uint8_t ax = 0U; ax != dims; ++ax) {
      const std::uint8_t p_ax = geometry.axis(ax).parity_p;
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

  const std::size_t stalled = static_cast<std::size_t>(
      std::count(present.begin(), present.end(), std::uint8_t{0U}));
  MaskRecoverabilityReport rep{};
  rep.initial_missing_count = initial_missing;
  rep.stalled_unknown_count = stalled;

  if (stalled == 0U) {
    rep.recoverable_by_peeling = true;
    rep.recoverable_by_deployed_profile = true;
    rep.outcome = ResidualDecodeOutcome::recovered;
    rep.cancel_reason = (initial_missing == 0U)
                            ? ProductReadCancelReason::systematic_verified
                            : ProductReadCancelReason::peeling_resolved;
    return Result<MaskRecoverabilityReport>::success(rep);
  }

  if (!prof.enable_residual_rank_solver) {
    rep.outcome = ResidualDecodeOutcome::unrecoverable_rank_deficient;
    return Result<MaskRecoverabilityReport>::success(rep);
  }
  if (stalled > prof.max_residual_unknowns) {
    rep.outcome = ResidualDecodeOutcome::solver_limit_exceeded;
    return Result<MaskRecoverabilityReport>::success(rep);
  }

  const auto sys = solve_residual_scalar_equations(geometry, all_fibers, present);
  rep.residual_matrix_equations = sys.active_eqs.size();
  rep.residual_matrix_rank = sys.rank;
  if (sys.full_column_rank) {
    rep.recoverable_by_deployed_profile = true;
    rep.outcome = ResidualDecodeOutcome::recovered;
    rep.cancel_reason = ProductReadCancelReason::residual_full_rank_certified;
  } else {
    rep.outcome = ResidualDecodeOutcome::unrecoverable_rank_deficient;
  }
  return Result<MaskRecoverabilityReport>::success(rep);
}

std::optional<ProductReadCancelReason>
PeelingAndResidualDecoder::evaluate_hedged_read_cancellation(
    const geometry::ProductGeometryDescriptor& geometry,
    std::span<const std::uint8_t> verified_flat_bitmap,
    bool requested_systematic_already_verified,
    std::span<const std::uint32_t> requested_data_indices,
    std::optional<DeployedDecoderProfile> override_profile) const {
  if (requested_systematic_already_verified) {
    return ProductReadCancelReason::systematic_verified;
  }
  const std::uint32_t n_c = geometry.total_positions();
  const std::uint32_t d_pos = geometry.data_positions();
  if (verified_flat_bitmap.size() != n_c) {
    return std::nullopt;
  }
  for (const std::uint32_t didx : requested_data_indices) {
    if (didx >= d_pos) return std::nullopt;
  }

  auto check_requested_data_present =
      [&](std::span<const std::uint8_t> bmp) noexcept -> bool {
    if (requested_data_indices.empty()) {
      for (std::uint32_t d = 0U; d != d_pos; ++d) {
        const std::uint32_t f = geometry.data_index_to_flat_index(d).value();
        if (bmp[f] == 0U) return false;
      }
      return true;
    }
    for (const std::uint32_t d : requested_data_indices) {
      const std::uint32_t f = geometry.data_index_to_flat_index(d).value();
      if (bmp[f] == 0U) return false;
    }
    return true;
  };

  // (a) All requested systematic data shards already verified present.
  if (check_requested_data_present(verified_flat_bitmap)) {
    return ProductReadCancelReason::systematic_verified;
  }

  // (b) Run iterative peeling (NEVER checking popcount >= D!).
  std::vector<std::uint8_t> peeled(verified_flat_bitmap.begin(),
                                   verified_flat_bitmap.end());
  for (auto& v : peeled) v = (v != 0U) ? 1U : 0U;
  const std::uint8_t dims = geometry.dimensions();
  Coord6 full_limits{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    full_limits[ax] = geometry.axis(ax).width_s;
  }
  std::array<std::vector<std::vector<std::uint32_t>>,
             format::w6::kMaxProductDimensions>
      all_fibers{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    all_fibers[ax] = geometry.enumerate_axis_fibers(ax, full_limits).value();
  }

  bool progressed = true;
  while (progressed) {
    progressed = false;
    for (std::uint8_t ax = 0U; ax != dims; ++ax) {
      const std::uint8_t p_ax = geometry.axis(ax).parity_p;
      for (const auto& line : all_fibers[ax]) {
        std::size_t missing = 0U;
        for (const std::uint32_t fidx : line) {
          if (peeled[fidx] == 0U) ++missing;
        }
        if (missing > 0U && missing <= p_ax) {
          for (const std::uint32_t fidx : line) peeled[fidx] = 1U;
          progressed = true;
        }
      }
    }
  }
  if (check_requested_data_present(peeled)) {
    return ProductReadCancelReason::peeling_resolved;
  }

  // (c) Full-rank residual solver decoding certificate (when enabled in profile).
  const DeployedDecoderProfile prof = override_profile.value_or(profile_);
  if (!prof.enable_residual_rank_solver ||
      prof.max_residual_unknowns > kMaxResidualSolverUnknowns) {
    return std::nullopt;
  }
  const std::size_t stalled = static_cast<std::size_t>(
      std::count(peeled.begin(), peeled.end(), std::uint8_t{0U}));
  if (stalled > prof.max_residual_unknowns) {
    return std::nullopt;
  }
  const auto sys = solve_residual_scalar_equations(geometry, all_fibers, peeled);
  if (sys.full_column_rank) {
    return ProductReadCancelReason::residual_full_rank_certified;
  }
  return std::nullopt;
}

Result<ProductDecodeResultV22> PeelingAndResidualDecoder::decode_stripe(
    const format::w6::ProductRaidGeometryV22& wire_geometry,
    std::uint64_t logical_bytes,
    const Digest256& expected_logical_content_digest,
    std::span<const Digest256> expected_shard_leaves,
    std::span<const std::optional<Bytes>> surviving_shards,
    std::optional<DeployedDecoderProfile> override_profile) const {
  const auto desc = ProductGeometryDescriptor::from_wire_struct(wire_geometry);
  if (!desc) {
    return Result<ProductDecodeResultV22>::failure(PortErrc::invalid_argument,
                                                   desc.error().detail);
  }
  return decode_stripe(desc.value(), logical_bytes,
                       expected_logical_content_digest, expected_shard_leaves,
                       surviving_shards, override_profile);
}

Result<ProductDecodeResultV22> PeelingAndResidualDecoder::decode_stripe(
    const ProductGeometryDescriptor& geometry, std::uint64_t logical_bytes,
    const Digest256& expected_logical_content_digest,
    std::span<const Digest256> expected_shard_leaves,
    std::span<const std::optional<Bytes>> surviving_shards,
    std::optional<DeployedDecoderProfile> override_profile) const {
  const DeployedDecoderProfile prof = override_profile.value_or(profile_);
  if (prof.max_residual_unknowns > kMaxResidualSolverUnknowns) {
    return Result<ProductDecodeResultV22>::failure(
        PortErrc::invalid_argument,
        "max_residual_unknowns exceeds Wave-6 contract cap 64");
  }

  const std::uint32_t n_c = geometry.total_positions();
  const std::uint32_t d_pos = geometry.data_positions();
  const std::uint32_t b_shard = geometry.shard_bytes();
  if (surviving_shards.size() != n_c ||
      (!expected_shard_leaves.empty() && expected_shard_leaves.size() != n_c) ||
      logical_bytes > geometry.metrics().stripe_data_bytes) {
    return Result<ProductDecodeResultV22>::failure(
        PortErrc::invalid_argument,
        "invalid surviving_shards/expected_shard_leaves size or logical_bytes");
  }

  // Step 1: Load & pre-verify surviving shard leaf digests.
  std::vector<Bytes> working(n_c, Bytes(b_shard, 0U));
  std::vector<std::uint8_t> present(n_c, 0U);
  std::size_t initial_missing = 0U;
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    if (surviving_shards[f].has_value()) {
      if (surviving_shards[f]->size() != b_shard) {
        return Result<ProductDecodeResultV22>::failure(
            PortErrc::invalid_argument, "surviving shard size != B_shard");
      }
      if (!expected_shard_leaves.empty() &&
          format::w6::compute_hfpx_shard_leaf(f, *surviving_shards[f]) !=
              expected_shard_leaves[f]) {
        return Result<ProductDecodeResultV22>::success(
            ProductDecodeResultV22{ResidualDecodeOutcome::digest_mismatch, {}, {}, std::nullopt});
      }
      working[f] = *surviving_shards[f];
      present[f] = 1U;
    } else {
      ++initial_missing;
    }
  }

  const std::uint8_t dims = geometry.dimensions();
  Coord6 full_limits{};
  std::array<const codec::CachedAxisTablesV22*,
             format::w6::kMaxProductDimensions>
      axis_tables{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    full_limits[ax] = geometry.axis(ax).width_s;
    axis_tables[ax] = codec::lookup_cached_axis_tables_v22(
                          1U, geometry.axis(ax).data_k,
                          geometry.axis(ax).parity_p)
                          .value();
  }
  std::array<std::vector<std::vector<std::uint32_t>>,
             format::w6::kMaxProductDimensions>
      all_fibers{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    all_fibers[ax] = geometry.enumerate_axis_fibers(ax, full_limits).value();
  }

  // Step 2: Iterative multi-axis line peeling (1 <= missing <= p_i).
  codec::BoundedAxisDecodeScratchV22 scratch{};
  std::array<Byte*, codec::kMaxAxisWidthV22> line_ptrs{};
  std::array<std::uint8_t, codec::kMaxAxisWidthV22> line_pres{};
  bool progressed = true;
  while (progressed) {
    progressed = false;
    for (std::uint8_t ax = 0U; ax != dims; ++ax) {
      const auto& ax_d = geometry.axis(ax);
      for (const auto& line : all_fibers[ax]) {
        std::size_t missing = 0U;
        for (std::uint16_t t = 0U; t != ax_d.width_s; ++t) {
          line_ptrs[t] = working[line[t]].data();
          line_pres[t] = present[line[t]];
          if (line_pres[t] == 0U) ++missing;
        }
        if (missing > 0U && missing <= ax_d.parity_p) {
          const auto st = codec::reconstruct_axis_fiber_v22(
              *axis_tables[ax],
              std::span<Byte* const>(line_ptrs.data(), ax_d.width_s),
              std::span<const std::uint8_t>(line_pres.data(), ax_d.width_s),
              b_shard, scratch, prof.backend_mode);
          if (!st.ok()) {
            return Result<ProductDecodeResultV22>::failure(st.error());
          }
          for (const std::uint32_t fidx : line) present[fidx] = 1U;
          progressed = true;
        }
      }
    }
  }

  const std::size_t stalled = static_cast<std::size_t>(
      std::count(present.begin(), present.end(), std::uint8_t{0U}));
  ProductReadCancelReason cert =
      (initial_missing == 0U) ? ProductReadCancelReason::systematic_verified
                              : ProductReadCancelReason::peeling_resolved;

  // Step 3: Bounded Residual GF(2^8) Linear Rank Solver (V22-GRILL-R2-04/05).
  if (stalled > 0U) {
    if (!prof.enable_residual_rank_solver) {
      return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
          ResidualDecodeOutcome::unrecoverable_rank_deficient,
          {},
          {},
          std::nullopt});
    }
    if (stalled > prof.max_residual_unknowns) {
      return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
          ResidualDecodeOutcome::solver_limit_exceeded, {}, {}, std::nullopt});
    }

    const auto sys =
        solve_residual_scalar_equations(geometry, all_fibers, present);
    if (!sys.full_column_rank) {
      return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
          ResidualDecodeOutcome::unrecoverable_rank_deficient,
          {},
          {},
          std::nullopt});
    }

    const std::size_t m = sys.unknowns.size();
    const std::size_t m_eq = sys.active_eqs.size();
    // Build RHS syndromes S_res[eq] = sum_{known in eq} coeff * working[known]
    std::vector<Bytes> syndromes(m_eq, Bytes(b_shard, 0U));
    for (std::size_t eq_idx = 0U; eq_idx != m_eq; ++eq_idx) {
      for (const auto& [fidx, coeff] : sys.active_eqs[eq_idx].terms) {
        if (present[fidx] != 0U && coeff != 0U) {
          gf256_mul_acc_buffer(coeff, working[fidx].data(),
                               syndromes[eq_idx].data(), b_shard);
        }
      }
    }

    // Overdetermined consistency check on zero-LHS rows r = m .. M_eq - 1:
    // T[r] * S_res MUST equal 0 across all B_shard bytes!
    Bytes check_buf(b_shard, 0U);
    for (std::size_t r = m; r < m_eq; ++r) {
      std::fill(check_buf.begin(), check_buf.end(), 0U);
      for (std::size_t e = 0U; e != m_eq; ++e) {
        if (sys.transform[r][e] != 0U) {
          gf256_mul_acc_buffer(sys.transform[r][e], syndromes[e].data(),
                               check_buf.data(), b_shard);
        }
      }
      if (!is_all_zero_buffer(check_buf)) {
        return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
            ResidualDecodeOutcome::digest_mismatch, {}, {}, std::nullopt});
      }
    }

    // Reconstruct stalled unknowns u_col = sum_{e=0}^{M_eq-1} T[col][e] * S_res[e].
    for (std::size_t col = 0U; col != m; ++col) {
      const std::uint32_t target_flat = sys.unknowns[col];
      std::fill(working[target_flat].begin(), working[target_flat].end(), 0U);
      for (std::size_t e = 0U; e != m_eq; ++e) {
        if (sys.transform[col][e] != 0U) {
          gf256_mul_acc_buffer(sys.transform[col][e], syndromes[e].data(),
                               working[target_flat].data(), b_shard);
        }
      }
      present[target_flat] = 1U;
    }
    cert = ProductReadCancelReason::residual_full_rank_certified;
  }

  // Step 4: Global codeword parity & canonical zero-padding & digest verification.
  if (!verify_all_fiber_parities(geometry, all_fibers, working,
                                 prof.backend_mode)) {
    return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
        ResidualDecodeOutcome::digest_mismatch, {}, {}, std::nullopt});
  }

  if (!expected_shard_leaves.empty()) {
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      if (format::w6::compute_hfpx_shard_leaf(f, working[f]) !=
          expected_shard_leaves[f]) {
        return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
            ResidualDecodeOutcome::digest_mismatch, {}, {}, std::nullopt});
      }
    }
  }

  Bytes logical(static_cast<std::size_t>(logical_bytes), 0U);
  for (std::uint32_t d = 0U; d != d_pos; ++d) {
    const std::uint32_t f = geometry.data_index_to_flat_index(d).value();
    const std::uint64_t start = static_cast<std::uint64_t>(d) * b_shard;
    const std::size_t live_len =
        start >= logical_bytes
            ? 0U
            : static_cast<std::size_t>(
                  std::min<std::uint64_t>(b_shard, logical_bytes - start));
    if (live_len > 0U) {
      std::memcpy(logical.data() + start, working[f].data(), live_len);
    }
    for (std::size_t pad = live_len; pad != b_shard; ++pad) {
      if (working[f][pad] != 0U) {
        return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
            ResidualDecodeOutcome::digest_mismatch, {}, {}, std::nullopt});
      }
    }
  }

  const Digest256 zero_digest{};
  if (expected_logical_content_digest != zero_digest &&
      format::w6::compute_hfpx_logical_content_digest(logical) !=
          expected_logical_content_digest) {
    return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
        ResidualDecodeOutcome::digest_mismatch, {}, {}, std::nullopt});
  }

  return Result<ProductDecodeResultV22>::success(ProductDecodeResultV22{
      ResidualDecodeOutcome::recovered,
      std::move(logical),
      std::move(working),
      cert,
  });
}

Result<ExhaustiveStoppingSetAudit> run_exhaustive_peeling_stopping_set_audit(
    const ProductGeometryDescriptor& geometry) {
  const std::uint32_t n_c = geometry.total_positions();
  if (n_c == 0U || n_c > 20U) {
    return Result<ExhaustiveStoppingSetAudit>::failure(
        PortErrc::invalid_argument,
        "exhaustive 2^N_c peeling audit requires N_c <= 20");
  }

  const std::uint8_t dims = geometry.dimensions();
  Coord6 full_limits{};
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    full_limits[ax] = geometry.axis(ax).width_s;
  }

  std::vector<std::pair<std::uint32_t, std::uint8_t>> line_masks;
  for (std::uint8_t ax = 0U; ax != dims; ++ax) {
    const std::uint8_t p_ax = geometry.axis(ax).parity_p;
    const auto fibers = geometry.enumerate_axis_fibers(ax, full_limits).value();
    for (const auto& line : fibers) {
      std::uint32_t lm = 0U;
      for (const std::uint32_t fidx : line) {
        lm |= (1U << fidx);
      }
      line_masks.emplace_back(lm, p_ax);
    }
  }

  ExhaustiveStoppingSetAudit audit{};
  audit.masks_checked = (1ULL << n_c) - 1ULL;
  audit.expected_d_min = geometry.metrics().d_min;
  audit.unrecoverable_by_weight.assign(n_c + 1U, 0ULL);
  std::uint32_t min_unrec = n_c + 1U;

  const std::uint32_t limit_mask = 1U << n_c;
  for (std::uint32_t mask = 1U; mask != limit_mask; ++mask) {
    std::uint32_t m = mask;
    while (m != 0U) {
      bool progressed = false;
      for (const auto& [lm, p_ax] : line_masks) {
        const std::uint32_t inter = m & lm;
        if (inter != 0U &&
            static_cast<std::uint32_t>(std::popcount(inter)) <= p_ax) {
          m &= ~inter;
          progressed = true;
        }
      }
      if (!progressed) break;
    }
    if (m != 0U) {
      const auto w = static_cast<std::uint32_t>(std::popcount(mask));
      ++audit.unrecoverable_by_weight[w];
      if (w < min_unrec) min_unrec = w;
    }
  }
  audit.min_peeling_stopping_set = min_unrec;

  // Precompute binomial coefficients C(n_c, w) for exact p_50 bisection.
  std::vector<std::uint64_t> binom(n_c + 1U, 0ULL);
  binom[0] = 1ULL;
  for (std::uint32_t i = 1U; i <= n_c; ++i) {
    for (std::uint32_t j = i; j >= 1U; --j) {
      binom[j] += binom[j - 1U];
    }
  }

  auto surv_prob = [&](double p_fail) noexcept -> double {
    double total = 0.0;
    for (std::uint32_t w = 0U; w <= n_c; ++w) {
      const std::uint64_t rec = binom[w] - audit.unrecoverable_by_weight[w];
      if (rec > 0ULL) {
        total += static_cast<double>(rec) * std::pow(p_fail, w) *
                 std::pow(1.0 - p_fail, n_c - w);
      }
    }
    return total;
  };

  double lo = 0.0, hi = 1.0;
  for (unsigned iter = 0U; iter != 50U; ++iter) {
    const double mid = 0.5 * (lo + hi);
    if (surv_prob(mid) >= 0.5) lo = mid;
    else hi = mid;
  }
  audit.exact_p50 = std::round(0.5 * (lo + hi) * 10000.0) / 10000.0;
  return Result<ExhaustiveStoppingSetAudit>::success(std::move(audit));
}

}  // namespace harnessfs::raid::repair
