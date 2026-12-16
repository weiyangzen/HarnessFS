#include "oracle_common.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace harnessfs::raid::w6_gate {

namespace {

using namespace harnessfs::format;
using namespace harnessfs::format::w6;
using namespace harnessfs::platform::ports;
using namespace harnessfs::platform::ports::w6;
using namespace harnessfs::raid::codec;
using namespace harnessfs::raid::coldify;
using namespace harnessfs::raid::geometry;
using namespace harnessfs::raid::layout;
using namespace harnessfs::raid::placement;
using namespace harnessfs::raid::repair;

OracleReport run_r01_gf256_and_simd_isal_oracle() {
  // 1. GF(2^8) 0x11D primitive cycle (alpha = 0x02 generates all 255 nonzeros).
  std::array<bool, 256> seen{};
  Byte cur = 0x01U;
  for (std::size_t e = 0U; e != 255U; ++e) {
    HFS_GATE_CHECK(cur != 0x00U);
    HFS_GATE_CHECK(!seen[cur]);
    HFS_GATE_CHECK(gf256_exp(static_cast<std::uint32_t>(e)) == cur);
    HFS_GATE_CHECK(gf256_log(cur) == static_cast<Byte>(e));
    seen[cur] = true;
    cur = gf256_mul_poly_ref(cur, kGf256Alpha);
  }
  HFS_GATE_CHECK(cur == 0x01U && !seen[0]);
  for (std::size_t v = 1U; v != 256U; ++v) {
    HFS_GATE_CHECK(seen[v]);
    const auto inv = gf256_inv(static_cast<Byte>(v));
    HFS_GATE_CHECK(inv.has_value());
    HFS_GATE_CHECK(gf256_mul(static_cast<Byte>(v), *inv) == 0x01U);
  }
  // Full 256x256 multiplication agreement with polynomial reference.
  for (std::uint32_t a = 0U; a != 256U; ++a) {
    for (std::uint32_t b = 0U; b != 256U; ++b) {
      HFS_GATE_CHECK(gf256_mul(static_cast<Byte>(a), static_cast<Byte>(b)) ==
                     gf256_mul_poly_ref(static_cast<Byte>(a), static_cast<Byte>(b)));
    }
  }
  // MDS nonsingularity for all 2x2 data pairs on RAID-6 (256, 2) (k = 254).
  std::uint32_t mds_pairs = 0U;
  for (std::uint32_t i = 0U; i != kMaxRaid6DataSymbols; ++i) {
    for (std::uint32_t j = i + 1U; j != kMaxRaid6DataSymbols; ++j) {
      const Byte det = gf256_determinant(
          {{0x01U, 0x01U}, {gf256_exp(i), gf256_exp(j)}});
      HFS_GATE_CHECK(det != 0x00U);
      ++mds_pairs;
    }
  }
  HFS_GATE_CHECK(mds_pairs == 32131U);

  // 2. Dedicated uint16_t ProductAxisMatrixV22 bounds & empty-axis rejection.
  const auto m256_r5 = build_dedicated_axis_matrix_v22(0U, 8U, 1U).value();
  HFS_GATE_CHECK(m256_r5.s_i == 256U && m256_r5.k_i == 255U && m256_r5.p_i == 1U);
  const auto m256_r6 = build_dedicated_axis_matrix_v22(0U, 8U, 2U).value();
  HFS_GATE_CHECK(m256_r6.s_i == 256U && m256_r6.k_i == 254U && m256_r6.p_i == 2U);
  HFS_GATE_CHECK(!build_dedicated_axis_matrix_v22(0U, 1U, 2U).has_value());

  // 3. Portable vs SIMD/ISA-L byte-exact differential across widths up to
  //    (256, 1) (k=255) and (256, 2) (k=254).
  constexpr std::size_t kFiberBytes = 317U;  // non-multiple of SIMD vector width
  const std::array<ProductCodecBackendMode, 4> modes{
      ProductCodecBackendMode::simd_or_isal,
      ProductCodecBackendMode::simd_intrinsics_only,
      ProductCodecBackendMode::portable_nibble_lut,
      ProductCodecBackendMode::portable_scalar,
  };
  const std::array<std::uint16_t, 12> k_samples{
      1U, 2U, 3U, 4U, 7U, 15U, 16U, 63U, 64U, 128U, 254U, 255U};
  std::uint32_t diff_cases = 0U;
  for (const std::uint16_t k : k_samples) {
    for (const std::uint8_t p : std::array<std::uint8_t, 2>{1U, 2U}) {
      if ((p == 2U && (k < 2U || k > 254U)) || (p == 1U && k > 255U)) {
        continue;
      }
      const auto* tbl = validate_and_cache_arbitrary_k_v22(k, p).value();
      std::vector<Bytes> data(k);
      std::vector<const Byte*> dptrs(k);
      for (std::uint16_t j = 0U; j != k; ++j) {
        data[j] = make_pattern(kFiberBytes, 0x1000ULL + k * 17ULL + j);
        dptrs[j] = data[j].data();
      }
      std::vector<Bytes> ref_par;
      for (const auto mode : modes) {
        std::vector<Bytes> par(p, Bytes(kFiberBytes, 0U));
        std::vector<Byte*> pptrs(p);
        for (std::uint8_t r = 0U; r != p; ++r) pptrs[r] = par[r].data();
        HFS_GATE_CHECK(
            encode_axis_fiber_v22(*tbl, dptrs, pptrs, kFiberBytes, mode).ok());
        if (ref_par.empty()) {
          ref_par = par;
        } else {
          HFS_GATE_CHECK(par == ref_par);
        }
      }
      ++diff_cases;
    }
  }

  // 4. Full (256, 1) and (256, 2) ProductErasureCodecV22 encode + decode.
  for (const std::uint8_t p : std::array<std::uint8_t, 2>{1U, 2U}) {
    const std::array<std::uint16_t, 1> s256{256U};
    const std::array<std::uint8_t, 1> p1{p};
    const auto g = ProductGeometryDescriptor::from_sides(s256, p1, 4096U).value();
    const std::uint64_t lbytes =
        static_cast<std::uint64_t>(g.data_positions()) * 4096ULL - 513ULL;
    const Bytes payload = make_pattern(lbytes, 0x2560ULL + p);

    ProductErasureCodecV22 simd_codec(ProductCodecBackendMode::simd_or_isal);
    ProductErasureCodecV22 scalar_codec(ProductCodecBackendMode::portable_scalar);
    const auto sh_simd = simd_codec.encode_product_stripe(g.wire(), payload).value();
    const auto sh_scal = scalar_codec.encode_product_stripe(g.wire(), payload).value();
    HFS_GATE_CHECK(sh_simd.size() == 256U && sh_simd == sh_scal);

    std::vector<Digest256> leaves(256U);
    std::vector<std::optional<Bytes>> surv(256U);
    for (std::uint32_t f = 0U; f != 256U; ++f) {
      leaves[f] = compute_hfpx_shard_leaf(f, sh_simd[f]);
      surv[f] = sh_simd[f];
    }
    surv[0U].reset();
    if (p == 2U) {
      surv[253U].reset();
    }
    const Digest256 ldig = compute_hfpx_logical_content_digest(payload);
    const auto dec =
        simd_codec.decode_product_stripe(g.wire(), lbytes, ldig, leaves, surv)
            .value();
    HFS_GATE_CHECK(dec.outcome == ResidualDecodeOutcome::recovered);
    HFS_GATE_CHECK(dec.logical_payload == payload);
  }

  return {"R-01",
          "GF(2^8) 255-cycle, 32131 MDS pairs, 4-backend differential (" +
              std::to_string(diff_cases) +
              " widths) & (256,1)/(256,2) encode/decode PASS (backend=" +
              std::string(active_simd_backend_name()) + ")"};
}

OracleReport run_r02_720_6d_commutativity_oracle() {
  // Mixed 6D tensor: 2x2x2x2x4x4 (N_c=256, parities=[1,1,1,1,1,2], D=6).
  // Combines replication axes (s=2,p=1), RAID-5 (s=4,p=1), and RAID-6 (s=4,p=2).
  const std::array<std::uint16_t, 6> sides{2U, 2U, 2U, 2U, 4U, 4U};
  const std::array<std::uint8_t, 6> parities{1U, 1U, 1U, 1U, 1U, 2U};
  constexpr std::size_t kShardBytes = 32U;
  const Bytes payload = make_pattern(6U * kShardBytes, 0x7206DULL);

  ProductErasureCodecV22 codec(ProductCodecBackendMode::simd_or_isal);
  std::array<std::uint8_t, 6> perm{0U, 1U, 2U, 3U, 4U, 5U};
  const Bytes baseline =
      codec
          .encode_flat_tensor_with_order(sides, parities, kShardBytes, payload,
                                         perm)
          .value();
  HFS_GATE_CHECK(baseline.size() == 256U * kShardBytes);

  std::uint32_t perms_checked = 0U;
  do {
    const Bytes cur =
        codec
            .encode_flat_tensor_with_order(sides, parities, kShardBytes, payload,
                                           perm)
            .value();
    HFS_GATE_CHECK(cur == baseline);
    ++perms_checked;
  } while (std::next_permutation(perm.begin(), perm.end()));
  HFS_GATE_CHECK(perms_checked == 720U);

  // Also verify 2D 4x4 RAID-6x6 (PP/PQ/QP/QQ) full 4 KiB stripe order invariance.
  const std::array<std::uint16_t, 2> s4x4{4U, 4U};
  const std::array<std::uint8_t, 2> p66{2U, 2U};
  const auto g4x4 = ProductGeometryDescriptor::from_sides(s4x4, p66, 4096U).value();
  const Bytes p4x4 = make_pattern(4U * 4096U - 77U, 0x446601ULL);
  const auto o01 =
      codec
          .encode_product_stripe_with_order(g4x4.wire(), p4x4,
                                            std::array<std::uint8_t, 2>{0U, 1U})
          .value();
  const auto o10 =
      codec
          .encode_product_stripe_with_order(g4x4.wire(), p4x4,
                                            std::array<std::uint8_t, 2>{1U, 0U})
          .value();
  HFS_GATE_CHECK(o01 == o10);

  return {"R-02",
          "All 720 (6!) mixed 6D axis encoding orders & 4x4 6/6 PP/PQ/QP/QQ "
          "byte-identical PASS"};
}

OracleReport run_r03_196860_masks_and_residual_rank_oracle() {
  struct Case {
    std::vector<std::uint16_t> sides;
    std::vector<std::uint8_t> parities;
    std::uint32_t d_min;
    double exp_p50;
  };
  const std::vector<Case> cases{
      {{4, 4}, {1, 1}, 4U, 0.406},
      {{4, 4}, {1, 2}, 6U, 0.600},
      {{4, 4}, {2, 2}, 9U, 0.753},
      {{2, 2, 2}, {1, 1, 1}, 8U, 0.0},
  };
  std::uint64_t total_masks = 0ULL;
  for (const auto& tc : cases) {
    const auto g =
        ProductGeometryDescriptor::from_sides(tc.sides, tc.parities, 4096U)
            .value();
    const auto aud = run_exhaustive_peeling_stopping_set_audit(g).value();
    HFS_GATE_CHECK(aud.expected_d_min == tc.d_min);
    HFS_GATE_CHECK(aud.min_peeling_stopping_set == tc.d_min);
    for (std::uint32_t w = 0U; w < tc.d_min; ++w) {
      HFS_GATE_CHECK(aud.unrecoverable_by_weight[w] == 0ULL);
    }
    HFS_GATE_CHECK(aud.unrecoverable_by_weight[tc.d_min] > 0ULL);
    if (tc.exp_p50 > 0.0) {
      HFS_GATE_CHECK(std::fabs(aud.exact_p50 - tc.exp_p50) < 0.002);
    }
    total_masks += aud.masks_checked;
  }
  HFS_GATE_CHECK(total_masks == 196860ULL);

  // Direct GF(2^8) determinant verification of the two canonical 4x4 6/6
  // 4-survivor witnesses (rows = Kronecker generator rows for surviving coords):
  // Axis generator G_1d (4x2): row0=[1,0], row1=[0,1], row2=[1,1], row3=[1,2].
  auto kron_row = [](std::uint16_t y0, std::uint16_t y1) {
    static constexpr std::array<std::array<Byte, 2>, 4> kG{
        {{1U, 0U}, {0U, 1U}, {1U, 1U}, {1U, 2U}}};
    return std::vector<Byte>{
        gf256_mul(kG[y1][0], kG[y0][0]), gf256_mul(kG[y1][0], kG[y0][1]),
        gf256_mul(kG[y1][1], kG[y0][0]), gf256_mul(kG[y1][1], kG[y0][1])};
  };
  const Byte det_recoverable = gf256_determinant(
      {kron_row(0, 0), kron_row(1, 1), kron_row(2, 3), kron_row(3, 2)});
  HFS_GATE_CHECK(det_recoverable == 0x05U);
  const Byte det_diagonal = gf256_determinant(
      {kron_row(0, 0), kron_row(1, 1), kron_row(2, 2), kron_row(3, 3)});
  HFS_GATE_CHECK(det_diagonal == 0x00U);

  // Execute deployed PeelingAndResidualDecoder on both witnesses!
  const auto g66 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
          .value();
  ProductErasureCodecV22 enc;
  const std::uint64_t lbytes = 3ULL * 4096ULL + 913ULL;
  const Bytes payload = make_pattern(lbytes, 0x0500D0ULL);
  const auto shards = enc.encode_product_stripe(g66.wire(), payload).value();
  std::vector<Digest256> leaves(16U);
  for (std::uint32_t f = 0U; f != 16U; ++f) {
    leaves[f] = compute_hfpx_shard_leaf(f, shards[f]);
  }
  const Digest256 ldig = compute_hfpx_logical_content_digest(payload);
  auto flat_of = [&](std::uint16_t y0, std::uint16_t y1) {
    return g66.flat_index(Coord6{y0, y1, 0, 0, 0, 0}).value();
  };

  auto build_mask = [&](std::span<const std::pair<std::uint16_t, std::uint16_t>> keep) {
    std::vector<std::optional<Bytes>> sv(16U);
    std::vector<std::uint8_t> bm(16U, 0U);
    for (const auto& [y0, y1] : keep) {
      const std::uint32_t f = flat_of(y0, y1);
      sv[f] = shards[f];
      bm[f] = 1U;
    }
    return std::make_pair(std::move(sv), std::move(bm));
  };

  const std::array<std::pair<std::uint16_t, std::uint16_t>, 4> w_det05{
      {{0, 0}, {1, 1}, {2, 3}, {3, 2}}};
  const std::array<std::pair<std::uint16_t, std::uint16_t>, 4> w_det0{
      {{0, 0}, {1, 1}, {2, 2}, {3, 3}}};
  const auto [sv05, bm05] = build_mask(w_det05);
  const auto [sv00, bm00] = build_mask(w_det0);

  PeelingAndResidualDecoder dec_full({true, 64U});
  PeelingAndResidualDecoder dec_peel({false, 64U});
  PeelingAndResidualDecoder dec_tight({true, 8U});

  HFS_GATE_CHECK(dec_peel.decode_stripe(g66, lbytes, ldig, leaves, sv05)
                     .value()
                     .outcome ==
                 ResidualDecodeOutcome::unrecoverable_rank_deficient);
  const auto rep05 = dec_full.evaluate_mask_recoverability(g66, bm05).value();
  HFS_GATE_CHECK(!rep05.recoverable_by_peeling && rep05.recoverable_by_deployed_profile &&
                 rep05.residual_matrix_rank == 12U);
  const auto ok05 = dec_full.decode_stripe(g66, lbytes, ldig, leaves, sv05).value();
  HFS_GATE_CHECK(ok05.outcome == ResidualDecodeOutcome::recovered &&
                 ok05.cancel_certificate ==
                     ProductReadCancelReason::residual_full_rank_certified &&
                 ok05.logical_payload == payload);
  HFS_GATE_CHECK(dec_tight.decode_stripe(g66, lbytes, ldig, leaves, sv05)
                     .value()
                     .outcome ==
                 ResidualDecodeOutcome::solver_limit_exceeded);

  const auto rep00 = dec_full.evaluate_mask_recoverability(g66, bm00).value();
  HFS_GATE_CHECK(!rep00.recoverable_by_deployed_profile &&
                 rep00.residual_matrix_rank < 12U);
  const auto bad00 = dec_full.decode_stripe(g66, lbytes, ldig, leaves, sv00).value();
  HFS_GATE_CHECK(bad00.outcome ==
                 ResidualDecodeOutcome::unrecoverable_rank_deficient);

  // Non-count-based read cancellation: 4 == D on diagonal stopping set MUST
  // NOT cancel; det=0x05 cancels strictly via residual_solver_full_rank!
  HFS_GATE_CHECK(!dec_full.evaluate_hedged_read_cancellation(g66, bm00).has_value());
  HFS_GATE_CHECK(dec_full.evaluate_hedged_read_cancellation(g66, bm05) ==
                 ProductReadCancelReason::residual_full_rank_certified);
  std::vector<std::uint8_t> bm_sys(16U, 0U);
  for (std::uint32_t d = 0U; d != g66.data_positions(); ++d) {
    bm_sys[g66.data_index_to_flat_index(d).value()] = 1U;
  }
  HFS_GATE_CHECK(
      dec_full.evaluate_hedged_read_cancellation(g66, bm_sys, true) ==
      ProductReadCancelReason::systematic_verified);

  return {"R-03",
          "196,860 exhaustive masks (4x4 5/5,5/6,6/6 + 2x2x2), det=0x05 "
          "recoverable, det=0 diagonal unrecoverable & non-count cancel PASS"};
}

OracleReport run_r04_repair_locality_and_t_repair_min_oracle() {
  // Verify exact R_repair = min_i(s_i - p_i) across reference geometries.
  const auto g4x8 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 8U},
          std::array<std::uint8_t, 2>{2U, 1U}, 4096U)
          .value();
  HFS_GATE_CHECK(g4x8.metrics().r_repair == 2U);
  const auto g4_6 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 6>{4, 4, 4, 4, 4, 4},
          std::array<std::uint8_t, 6>{1, 1, 1, 1, 1, 1}, 4096U)
          .value();
  HFS_GATE_CHECK(g4_6.metrics().r_repair == 3U && g4_6.metrics().d_min == 64U);
  const auto g16_3 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 3>{16, 16, 16},
          std::array<std::uint8_t, 3>{2, 2, 2}, 4096U)
          .value();
  HFS_GATE_CHECK(g16_3.metrics().r_repair == 14U && g16_3.metrics().d_min == 27U);

  ProductErasureCodecV22 enc;
  const Bytes payload = make_pattern(14U * 4096U - 333U, 0x4865ULL);
  const auto shards = enc.encode_product_stripe(g4x8.wire(), payload).value();
  const std::uint32_t erased =
      g4x8.flat_index(Coord6{1U, 3U, 0, 0, 0, 0}).value();
  const Digest256 erased_leaf = compute_hfpx_shard_leaf(erased, shards[erased]);

  ScopedMinimumReadRepairScheduler sched;
  std::vector<std::uint8_t> bmp(g4x8.total_positions(), 1U);
  bmp[erased] = 0U;

  // (a) Healthy repair selects min-read axis 0 (R_th = R_sel = actual = 2).
  RepairBandwidthModel bw{};
  bw.live_bytes_per_drive = 4ULL * 1000ULL * 1000ULL * 1000ULL * 1000ULL;
  bw.bw_read_agg_bps = 10.0e9;
  bw.bw_write_dst_bps = 2.0e9;
  bw.bw_cut_bps = 4.0e9;
  bw.bw_decode_bps = 8.0e9;
  bw.bg_share = 0.5;
  bw.target_repair_window_sec = 5000.0;

  const auto plan_ok =
      sched.plan_single_symbol_repair(g4x8, erased, bmp, false, {}, bw).value();
  HFS_GATE_CHECK(plan_ok.report.r_theoretical_min == 2U &&
                 plan_ok.report.r_selected_axis == 2U &&
                 plan_ok.report.actual_io_reads == 2U &&
                 plan_ok.report.selected_axis == 0U &&
                 plan_ok.repair_window_feasible);
  // max(2*4e12/1e10=800, 4e12/2e9=2000, 2*4e12/4e9=2000, 4e12/8e9=500) / 0.5 = 4000s
  const double t_min = compute_repair_time_lower_bound_sec(2U, bw, 1.0).value();
  HFS_GATE_CHECK(std::fabs(t_min - 4000.0) < 1e-6);

  // Supply ONLY the 2 scheduled helper shards to prove zero extra reads!
  std::vector<std::optional<Bytes>> minimal_avail(g4x8.total_positions());
  for (const std::uint32_t h : plan_ok.helper_flat_indices) {
    minimal_avail[h] = shards[h];
  }
  const auto repaired =
      sched
          .execute_single_symbol_repair(g4x8, erased, minimal_avail, false, {},
                                        erased_leaf)
          .value();
  HFS_GATE_CHECK(repaired == shards[erased]);

  // (b) Axis-0 unavailable (> p_0 = 2 erased on fiber) falls back to axis 1:
  //     R_theoretical_min stays 2 while R_selected_axis == actual_io_reads == 7!
  auto bmp_fallback = bmp;
  bmp_fallback[g4x8.flat_index(Coord6{0U, 3U, 0, 0, 0, 0}).value()] = 0U;
  bmp_fallback[g4x8.flat_index(Coord6{2U, 3U, 0, 0, 0, 0}).value()] = 0U;
  bw.target_repair_window_sec = 5000.0;  // axis 1 needs (7*4e12/4e9)/0.5 = 14000s > 5000s!
  const auto plan_fb =
      sched.plan_single_symbol_repair(g4x8, erased, bmp_fallback, false, {}, bw)
          .value();
  HFS_GATE_CHECK(plan_fb.report.r_theoretical_min == 2U &&
                 plan_fb.report.r_selected_axis == 7U &&
                 plan_fb.report.actual_io_reads == 7U &&
                 plan_fb.report.selected_axis == 1U &&
                 !plan_fb.repair_window_feasible &&
                 plan_fb.rejection ==
                     TopologyRejectionCode::e_repair_window_infeasible);

  // (c) Known-zero-padded tail -> actual_io_reads == 0 while R_theoretical_min == 2.
  const auto plan_zero =
      sched.plan_single_symbol_repair(g4x8, erased, bmp, true).value();
  HFS_GATE_CHECK(plan_zero.report.r_theoretical_min == 2U &&
                 plan_zero.report.actual_io_reads == 0U);
  const auto zshard_res =
      sched.execute_single_symbol_repair(g4x8, erased, minimal_avail, true);
  HFS_GATE_CHECK(zshard_res.has_value() &&
                 zshard_res.value() == Bytes(4096U, 0U));

  return {"R-04",
          "R_repair=min(s_i-p_i), 2-read scoped repair, fallback & "
          "T_repair_min=4000s / E_REPAIR_WINDOW_INFEASIBLE PASS"};
}

OracleReport run_r05_to_r07_wire_hfpc_durability_oracle() {
  // 1. Wire sizes, round-trips, disjoint indexing, landmarks & edition policy.
  static_assert(sizeof(HfprV22Wire) == 36U && kHfprV22PayloadSize == 36U);
  static_assert(sizeof(HfpxV22Wire) == 368U && kHfpxV22PayloadSize == 368U);
  static_assert(sizeof(HfwrV22Wire) == 260U && kHfwrV22PayloadSize == 260U);
  static_assert(sizeof(HfptV22Wire) == 400U && kHfptV22PayloadSize == 400U);

  const auto g4x4 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
          .value();
  // Disjoint logical vs physical indexing: (0,1) -> data_index=3, flat_index=4!
  HFS_GATE_CHECK(g4x4.data_index(Coord6{0U, 1U, 0, 0, 0, 0}).value() == 3U);
  HFS_GATE_CHECK(g4x4.flat_index(Coord6{0U, 1U, 0, 0, 0, 0}).value() == 4U);

  // Exact WA_cold landmarks (4^6, 8^4 R5/R6, 16^3 R6).
  const auto g4_6 = ProductGeometryDescriptor::from_sides(
                        std::array<std::uint16_t, 6>{4, 4, 4, 4, 4, 4},
                        std::array<std::uint8_t, 6>{1, 1, 1, 1, 1, 1}, 4096U)
                        .value();
  const auto g8_4_r5 = ProductGeometryDescriptor::from_sides(
                           std::array<std::uint16_t, 4>{8, 8, 8, 8},
                           std::array<std::uint8_t, 4>{1, 1, 1, 1}, 4096U)
                           .value();
  const auto g8_4_r6 = ProductGeometryDescriptor::from_sides(
                           std::array<std::uint16_t, 4>{8, 8, 8, 8},
                           std::array<std::uint8_t, 4>{2, 2, 2, 2}, 4096U)
                           .value();
  const auto g16_3_r6 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 3>{16, 16, 16},
                            std::array<std::uint8_t, 3>{2, 2, 2}, 4096U)
                            .value();
  HFS_GATE_CHECK(std::fabs(g4_6.metrics().wa_cold - 5.619) < 0.002);
  HFS_GATE_CHECK(std::fabs(g8_4_r5.metrics().wa_cold - 1.706) < 0.002);
  HFS_GATE_CHECK(std::fabs(g8_4_r6.metrics().wa_cold - 3.160) < 0.002);
  HFS_GATE_CHECK(std::fabs(g16_3_r6.metrics().wa_cold - 1.493) < 0.002);

  // Community 2..4 plain RAID-5 & Legacy Enterprise 5..7 1D continuity.
  const auto comm4 = resolve_community_protection(4U).value();
  HFS_GATE_CHECK(comm4.k_data == 3U && comm4.m_parity == 1U &&
                 comm4.required_feature_mask == kCommunityMask);
  const auto comm3 = resolve_community_protection(3U).value();
  HFS_GATE_CHECK(comm3.k_data == 2U && comm3.m_parity == 1U);
  HFS_GATE_CHECK(resolve_community_protection(5U).error().code ==
                 GeometryErrc::e_edition_limit);
  const auto leg6 = resolve_legacy_enterprise_1d_continuity(6U).value();
  HFS_GATE_CHECK(leg6.size() >= 2U);

  // HFPR 36 B round-trip + CRC/retired-bit mutation rejection.
  const Bytes hfpr_frame = encode_hfpr_v22(g4x4.wire()).value();
  HFS_GATE_CHECK(hfpr_frame.size() == 52U);
  HFS_GATE_CHECK(decode_hfpr_v22(hfpr_frame).value() == g4x4.wire());
  Bytes hfpr_mut = hfpr_frame;
  hfpr_mut[20U] ^= 0x01U;
  HFS_GATE_CHECK(!decode_hfpr_v22(hfpr_mut).has_value());
  auto bad_wire = g4x4.wire();
  bad_wire.required_features = kProductOnlyMask | kRetiredFeatureMask;
  HFS_GATE_CHECK(!encode_hfpr_v22(bad_wire).has_value());

  // 2. End-to-end Hot-Log -> Cold-Hypercube, HFPC liveness, HFPX/HFWR 260 B
  //    round-trips, complete-N_c receipt enforcement & 3-layer durability.
  ManagedCellFixture cell(make_uuid(50U), 50U, g4x4);
  HfpcSharedStripeLivenessTracker liveness;

  CoalescerConfigV22 cfg{};
  cfg.geometry = g4x4;
  cfg.freshness = cell.freshness;
  cfg.durability_policy.hot_replication_r = 2U;
  cfg.durability_policy.manifest_and_history_replication = 3U;
  cfg.durability_policy.locator_metadata_replication = 3U;
  cfg.durability_policy.raft_voter_count = 3U;
  cfg.durability_policy.claim_unified_sla = false;
  HotToColdHypercubeCoalescerV22 coalescer(cfg, cell.placement, cell.signers,
                                           *cell.store, liveness);

  // Random 4 KiB writes + overwrite coalesce with 0 foreground product RMWs!
  std::vector<Bytes> objs(4U);
  for (std::uint32_t i = 0U; i != 4U; ++i) {
    objs[i] = make_pattern(4096U, 500U + i);
    const auto wr =
        coalescer.ingest_write(make_digest(500U + i), 1ULL, 0ULL, objs[i], false)
            .value();
    HFS_GATE_CHECK(wr.foreground_product_rmw_ops == 0ULL &&
                   wr.hot_logged_bytes == 4096ULL);
  }
  objs[1] = make_pattern(4096U, 999U);
  HFS_GATE_CHECK(coalescer
                     .ingest_write(make_digest(501U), 1ULL, 0ULL, objs[1], false)
                     .value()
                     .foreground_product_rmw_ops == 0ULL);

  // Direct aligned bypass (9*4096 = 36864) + 1024 B unaligned tail -> HOT!
  const Bytes big_stream = make_pattern(36864U + 1024U, 777U);
  const auto direct_wr =
      coalescer.ingest_write(make_digest(777U), 1ULL, 0ULL, big_stream, true)
          .value();
  HFS_GATE_CHECK(direct_wr.direct_cold_bypassed_bytes == 36864ULL &&
                 direct_wr.hot_logged_bytes == 1024ULL &&
                 direct_wr.foreground_product_rmw_ops == 0ULL &&
                 direct_wr.direct_cold_stripes.size() == 1U &&
                 direct_wr.direct_cold_stripes[0].distinct_receipt_count == 16U &&
                 direct_wr.direct_cold_stripes[0].raft_publish_command_bytes ==
                     452U);

  // Flush HOT -> HFPC packed container (container_kind=2) with all 16 receipts!
  const auto fl = coalescer.flush_hot_log_to_cold(36864ULL).value();
  HFS_GATE_CHECK(fl.packed_hfpc_stripes.size() == 1U);
  const auto& hfpc = fl.packed_hfpc_stripes[0];
  HFS_GATE_CHECK(hfpc.container_kind == HfpxContainerKind::packed_container_hfpc &&
                 hfpc.distinct_receipt_count == 16U &&
                 hfpc.raft_publish_command_bytes == 452U);

  // Verify HFPX (368 B / 384 B) & HFWR v2.2 (260 B / 276 B) wire round-trips
  // directly from published layout & paged receipts!
  const auto pub_root =
      cell.store->lookup_product_locator_root(hfpc.object_or_container_id, 1ULL, 0ULL)
          .value();
  const Bytes hfpx_frame = encode_hfpx_v22(pub_root.layout).value();
  HFS_GATE_CHECK(hfpx_frame.size() == 384U &&
                 decode_hfpx_v22(hfpx_frame).value() == pub_root.layout);
  Bytes hfpx_mut = hfpx_frame;
  hfpx_mut[40U] ^= 0x80U;
  HFS_GATE_CHECK(!decode_hfpx_v22(hfpx_mut).has_value());

  const auto receipts = cell.store->read_paged_receipts(hfpc.layout_digest).value();
  HFS_GATE_CHECK(receipts.size() == 16U);
  const Bytes hfwr_frame = encode_hfwr_v22(receipts[0]).value();
  HFS_GATE_CHECK(hfwr_frame.size() == 276U &&
                 decode_hfwr_v22(hfwr_frame).value() == receipts[0]);
  // Legacy v2.1 264 B HFWR frame (minor=1) MUST be rejected fail-closed!
  auto v21_rcpt = receipts[0];
  v21_rcpt.version = SchemaVersion{2U, 1U};
  HFS_GATE_CHECK(!encode_hfwr_v22(v21_rcpt).has_value());

  // Complete-N_c receipt law: N_c - 1 degraded publish & duplicate-coord MUST fail!
  auto partial_rcpts = receipts;
  partial_rcpts.pop_back();
  HFS_GATE_CHECK(!cell.store->publish_product_locator_root(pub_root, partial_rcpts)
                      .ok());
  auto dup_rcpts = receipts;
  dup_rcpts.back() = dup_rcpts.front();
  HFS_GATE_CHECK(
      !cell.store->publish_product_locator_root(pub_root, dup_rcpts).ok());

  // HFPC liveness: retire 3 of 4 objects + big_stream tail; obj[3] remains live!
  for (std::uint32_t i = 0U; i != 3U; ++i) {
    HFS_GATE_CHECK(liveness
                       .mark_extent_unreferenced(hfpc.object_or_container_id,
                                                 make_digest(500U + i), 1ULL,
                                                 0ULL)
                       .ok());
  }
  HFS_GATE_CHECK(liveness
                     .mark_extent_unreferenced(hfpc.object_or_container_id,
                                               make_digest(777U), 1ULL, 36864ULL)
                     .ok());
  HFS_GATE_CHECK(
      coalescer.read_extent(make_digest(503U), 1ULL, 0ULL, 4096ULL).value() ==
      objs[3]);
  const auto phys_gp = cell.make_gc_proof(hfpc.layout_digest, true);
  HFS_GATE_CHECK(
      liveness
          .retire_unreferenced_hfpc_stripe(hfpc.object_or_container_id,
                                           *cell.store, phys_gp)
          .error()
          .code == PortErrc::already_exists);
  HFS_GATE_CHECK(liveness
                     .mark_extent_unreferenced(hfpc.object_or_container_id,
                                               make_digest(503U), 1ULL, 0ULL)
                     .ok());
  const auto wrong_tag2 = cell.make_gc_proof(hfpc.layout_digest, false);
  HFS_GATE_CHECK(
      liveness
          .retire_unreferenced_hfpc_stripe(hfpc.object_or_container_id,
                                           *cell.store, wrong_tag2)
          .error()
          .code == PortErrc::permission_denied);
  HFS_GATE_CHECK(
      liveness
          .retire_unreferenced_hfpc_stripe(hfpc.object_or_container_id,
                                           *cell.store, phys_gp)
          .ok());

  // Disjoint WA_lifecycle (h_hot_only + b + c == 1.0).
  const auto wa = coalescer.snapshot_wa_telemetry().value();
  HFS_GATE_CHECK(wa.foreground_product_rmw_ops == 0ULL);
  HFS_GATE_CHECK(std::fabs((wa.h_hot_only_disjoint_fraction +
                            wa.b_direct_cold_bypass_fraction +
                            wa.c_coldified_fraction) -
                           1.0) < 1e-9);

  // 3-Layer Durability Honesty: F_cold, F_hot, F_metadata, F_e2e + SLA gate!
  ThreeLayerDurabilityInput d_in{};
  d_in.hot_replication_r = 2U;
  d_in.manifest_and_history_replication = 3U;
  d_in.locator_metadata_replication = 3U;
  d_in.raft_voter_count = 5U;
  d_in.has_unflushed_hot_data = true;
  d_in.claim_unified_sla = true;
  d_in.required_arbitrary_failures_sla = 2U;  // HOT r=2 => F_hot=1 < 2 -> REJECT!
  const auto v_bad = evaluate_three_layer_durability(g4x4, d_in);
  HFS_GATE_CHECK(!v_bad.admitted &&
                 v_bad.rejection_code ==
                     TopologyRejectionCode::e_hot_weaker_than_sla &&
                 v_bad.f_cold_shard_tolerance == 3U &&
                 v_bad.f_hot_tier_tolerance == 1U &&
                 v_bad.f_manifest_history_tolerance == 2U &&
                 v_bad.f_end_to_end_object_durability == 1U &&
                 v_bad.f_online_write_availability == 2U);

  d_in.hot_replication_r = 3U;  // F_hot=2 == F_manifest=2 <= F_cold=3 => F_e2e=2!
  const auto v_ok = evaluate_three_layer_durability(g4x4, d_in);
  HFS_GATE_CHECK(v_ok.admitted && v_ok.f_end_to_end_object_durability == 2U);

  d_in.hot_replication_r = 0U;
  d_in.sync_coded_staging = true;
  d_in.sync_coded_staging_f_any = 3U;
  const auto v_sync = evaluate_three_layer_durability(g4x4, d_in);
  HFS_GATE_CHECK(v_sync.admitted && v_sync.f_hot_tier_tolerance == 3U &&
                 v_sync.f_end_to_end_object_durability == 2U);

  return {"R-05..R-07",
          "HFPR(36B)/HFPX(368B)/HFWR(260B)/HFPT(400B) wire, disjoint index, "
          "complete-16 receipts, HFPC liveness/tag6, WA_lifecycle & 3-layer "
          "durability PASS"};
}

}  // namespace

std::vector<OracleReport> run_oracles_r01_to_r07() {
  std::vector<OracleReport> reports;
  reports.push_back(run_r01_gf256_and_simd_isal_oracle());
  reports.push_back(run_r02_720_6d_commutativity_oracle());
  reports.push_back(run_r03_196860_masks_and_residual_rank_oracle());
  reports.push_back(run_r04_repair_locality_and_t_repair_min_oracle());
  reports.push_back(run_r05_to_r07_wire_hfpc_durability_oracle());
  return reports;
}

}  // namespace harnessfs::raid::w6_gate
