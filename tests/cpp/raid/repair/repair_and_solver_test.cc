#include <harnessfs/raid/repair/repair.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::raid::codec;
using namespace harnessfs::raid::geometry;
using namespace harnessfs::raid::repair;
using platform::ports::PortErrc;
using platform::ports::w6::ProductReadCancelReason;
using platform::ports::w6::ResidualDecodeOutcome;
using platform::ports::w6::TopologyRejectionCode;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__,  \
                   #cond);                                                     \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Bytes make_test_bytes(std::size_t len, std::uint64_t seed) {
  Bytes out(len);
  std::uint64_t s = seed ^ 0xD1B54A32D192ED03ULL;
  for (std::size_t i = 0U; i != len; ++i) {
    s ^= s >> 12U;
    s ^= s << 25U;
    s ^= s >> 27U;
    out[i] = static_cast<Byte>((s * 0x2545F4914F6CDD1DULL) >> 56U);
  }
  return out;
}

void test_r04_exhaustive_196860_masks_and_exact_p50() {
  struct AuditCase {
    std::vector<std::uint16_t> sides;
    std::vector<std::uint8_t> parities;
    std::uint32_t exp_dmin;
    double exp_p50;
    bool count_in_196860;
  };

  const std::vector<AuditCase> cases = {
      {{4, 4}, {1, 1}, 4U, 0.406, true},
      {{4, 4}, {1, 2}, 6U, 0.600, true},
      {{4, 4}, {2, 2}, 9U, 0.753, true},
      {{2, 2, 2}, {1, 1, 1}, 8U, 0.0, true},
      {{4, 2}, {1, 1}, 4U, 0.621, false},
  };

  std::uint64_t total_masks_196860 = 0ULL;
  for (const auto& tc : cases) {
    const auto g =
        ProductGeometryDescriptor::from_sides(tc.sides, tc.parities, 4096U)
            .value();
    const auto aud = run_exhaustive_peeling_stopping_set_audit(g).value();
    HFS_CHECK(aud.expected_d_min == tc.exp_dmin);
    HFS_CHECK(aud.min_peeling_stopping_set == tc.exp_dmin);
    // Zero unrecoverable masks of weight <= F_any = d_min - 1!
    for (std::uint32_t w = 0U; w < tc.exp_dmin; ++w) {
      HFS_CHECK(aud.unrecoverable_by_weight[w] == 0ULL);
    }
    HFS_CHECK(aud.unrecoverable_by_weight[tc.exp_dmin] > 0ULL);
    if (tc.exp_p50 > 0.0) {
      HFS_CHECK(std::fabs(aud.exact_p50 - tc.exp_p50) < 0.002);
    }
    if (tc.count_in_196860) {
      total_masks_196860 += aud.masks_checked;
    }
  }
  HFS_CHECK(total_masks_196860 == 196860ULL);
}

void test_r04_residual_rank_solver_witnesses_and_outcomes() {
  const std::array<std::uint16_t, 2> s4x4{4U, 4U};
  const std::array<std::uint8_t, 2> p66{2U, 2U};
  const auto g =
      ProductGeometryDescriptor::from_sides(s4x4, p66, 4096U).value();

  ProductErasureCodecV22 encoder;
  const std::uint64_t logical_len = 3ULL * 4096ULL + 1234ULL;
  const Bytes payload = make_test_bytes(logical_len, 0x4466ULL);
  const auto full_shards =
      encoder.encode_product_stripe(g.wire(), payload).value();
  HFS_CHECK(full_shards.size() == 16U);

  std::vector<format::Digest256> leaves(16U);
  for (std::uint32_t f = 0U; f != 16U; ++f) {
    leaves[f] = format::w6::compute_hfpx_shard_leaf(f, full_shards[f]);
  }
  const format::Digest256 ldigest =
      format::w6::compute_hfpx_logical_content_digest(payload);

  auto flat_of = [&](std::uint16_t y0, std::uint16_t y1) -> std::uint32_t {
    return g.flat_index(Coord6{y0, y1, 0, 0, 0, 0}).value();
  };

  // Witness 1 (det = 0x05): ONLY (0,0), (1,1), (2,3), (3,2) survive (12 missing).
  std::vector<std::optional<Bytes>> surv_det05(16U);
  std::vector<std::uint8_t> bmp_det05(16U, 0U);
  for (const auto [y0, y1] :
       std::array<std::pair<std::uint16_t, std::uint16_t>, 4>{
           {{0, 0}, {1, 1}, {2, 3}, {3, 2}}}) {
    const std::uint32_t f = flat_of(y0, y1);
    surv_det05[f] = full_shards[f];
    bmp_det05[f] = 1U;
  }

  PeelingAndResidualDecoder dec_full({true, 64U});
  PeelingAndResidualDecoder dec_peel_only({false, 64U});

  // (a) Peeling-only profile MUST fail with UNRECOVERABLE_RANK_DEFICIENT!
  const auto rep_peel =
      dec_peel_only.evaluate_mask_recoverability(g, bmp_det05).value();
  HFS_CHECK(!rep_peel.recoverable_by_peeling &&
            !rep_peel.recoverable_by_deployed_profile &&
            rep_peel.outcome ==
                ResidualDecodeOutcome::unrecoverable_rank_deficient);
  const auto res_peel =
      dec_peel_only
          .decode_stripe(g, logical_len, ldigest, leaves, surv_det05)
          .value();
  HFS_CHECK(res_peel.outcome ==
            ResidualDecodeOutcome::unrecoverable_rank_deficient);

  // (b) Residual solver capped at max_unknowns = 8 < 12 -> SOLVER_LIMIT_EXCEEDED!
  const auto res_cap8 =
      dec_full
          .decode_stripe(g, logical_len, ldigest, leaves, surv_det05,
                         DeployedDecoderProfile{true, 8U})
          .value();
  HFS_CHECK(res_cap8.outcome == ResidualDecodeOutcome::solver_limit_exceeded);

  // Reject max_residual_unknowns > 64 contract violation.
  HFS_CHECK(!dec_full.decode_stripe(g, logical_len, ldigest, leaves, surv_det05,
                                    DeployedDecoderProfile{true, 65U}));

  // (c) Full residual solver (max_unknowns = 64) -> RECOVERED byte-for-byte!
  const auto rep_full =
      dec_full.evaluate_mask_recoverability(g, bmp_det05).value();
  HFS_CHECK(!rep_full.recoverable_by_peeling &&
            rep_full.recoverable_by_deployed_profile &&
            rep_full.stalled_unknown_count == 12U &&
            rep_full.residual_matrix_rank == 12U &&
            rep_full.cancel_reason ==
                ProductReadCancelReason::residual_full_rank_certified);

  const auto res_ok =
      dec_full.decode_stripe(g, logical_len, ldigest, leaves, surv_det05)
          .value();
  HFS_CHECK(res_ok.outcome == ResidualDecodeOutcome::recovered);
  HFS_CHECK(res_ok.logical_payload == payload);
  HFS_CHECK(res_ok.all_shards == full_shards);
  HFS_CHECK(res_ok.cancel_certificate ==
            ProductReadCancelReason::residual_full_rank_certified);

  // Witness 2 (det = 0x00): main diagonal (0,0), (1,1), (2,2), (3,3) survives.
  std::vector<std::optional<Bytes>> surv_diag(16U);
  std::vector<std::uint8_t> bmp_diag(16U, 0U);
  for (std::uint16_t d = 0U; d != 4U; ++d) {
    const std::uint32_t f = flat_of(d, d);
    surv_diag[f] = full_shards[f];
    bmp_diag[f] = 1U;
  }
  const auto rep_diag =
      dec_full.evaluate_mask_recoverability(g, bmp_diag).value();
  HFS_CHECK(!rep_diag.recoverable_by_deployed_profile &&
            rep_diag.residual_matrix_rank == 11U &&
            rep_diag.outcome ==
                ResidualDecodeOutcome::unrecoverable_rank_deficient);
  const auto res_diag =
      dec_full.decode_stripe(g, logical_len, ldigest, leaves, surv_diag)
          .value();
  HFS_CHECK(res_diag.outcome ==
            ResidualDecodeOutcome::unrecoverable_rank_deficient);

  // SOLVER_LIMIT_EXCEEDED on > 64 stalled unknowns (8x8x2 5/5/5, N_c = 128).
  {
    const std::array<std::uint16_t, 3> s128{8U, 8U, 2U};
    const std::array<std::uint8_t, 3> p128{1U, 1U, 1U};
    const auto g128 =
        ProductGeometryDescriptor::from_sides(s128, p128, 4096U).value();
    std::vector<std::uint8_t> bmp128(128U, 1U);
    // Erase a 6 x 6 x 2 = 72-node stopping block (every fiber in block has >=2 missing).
    for (std::uint16_t x = 0U; x < 6U; ++x) {
      for (std::uint16_t y = 0U; y < 6U; ++y) {
        for (std::uint16_t z = 0U; z < 2U; ++z) {
          bmp128[g128.flat_index(Coord6{x, y, z, 0, 0, 0}).value()] = 0U;
        }
      }
    }
    const auto rep128 =
        dec_full.evaluate_mask_recoverability(g128, bmp128).value();
    HFS_CHECK(rep128.stalled_unknown_count == 72U &&
              rep128.outcome == ResidualDecodeOutcome::solver_limit_exceeded);
  }

  // DIGEST_MISMATCH tests:
  // 1. Corrupted surviving shard caught pre-decode by expected_shard_leaves.
  {
    auto bad_surv = surv_det05;
    (*bad_surv[flat_of(0, 0)])[17] ^= 0xFFU;
    const auto r1 =
        dec_full.decode_stripe(g, logical_len, ldigest, leaves, bad_surv)
            .value();
    HFS_CHECK(r1.outcome == ResidualDecodeOutcome::digest_mismatch);
  }
  // 2. Overdetermined parity syndrome consistency check (5 survivors: det05 + (0,2),
  // with (0,2) tampered and leaves omitted!).
  {
    auto overdet = surv_det05;
    const std::uint32_t f02 = flat_of(0, 2);
    overdet[f02] = full_shards[f02];
    (*overdet[f02])[100] ^= 0x42U;
    const auto r2 =
        dec_full.decode_stripe(g, logical_len, format::Digest256{}, {}, overdet)
            .value();
    HFS_CHECK(r2.outcome == ResidualDecodeOutcome::digest_mismatch);
  }
  // 3. Mismatched expected_logical_content_digest.
  {
    format::Digest256 wrong_ldig = ldigest;
    wrong_ldig[0] ^= 0x01U;
    const auto r3 =
        dec_full.decode_stripe(g, logical_len, wrong_ldig, leaves, surv_det05)
            .value();
    HFS_CHECK(r3.outcome == ResidualDecodeOutcome::digest_mismatch);
  }
}

void test_r04_non_count_based_read_cancellation() {
  PeelingAndResidualDecoder dec_full({true, 64U});
  PeelingAndResidualDecoder dec_peel({false, 64U});

  // 1. 4x4 RAID-5 (D = 9, N_c = 16): erase 2x2 stopping set {(0,0),(0,1),(1,0),(1,1)}.
  // 12 surviving shards > D = 9, yet rank-deficient! Cancellation MUST be nullopt!
  const std::array<std::uint16_t, 2> s4x4{4U, 4U};
  const std::array<std::uint8_t, 2> p55{1U, 1U};
  const auto g55 =
      ProductGeometryDescriptor::from_sides(s4x4, p55, 4096U).value();
  std::vector<std::uint8_t> bmp_12_of_16(16U, 1U);
  bmp_12_of_16[g55.flat_index({0, 0, 0, 0, 0, 0}).value()] = 0U;
  bmp_12_of_16[g55.flat_index({1, 0, 0, 0, 0, 0}).value()] = 0U;
  bmp_12_of_16[g55.flat_index({0, 1, 0, 0, 0, 0}).value()] = 0U;
  bmp_12_of_16[g55.flat_index({1, 1, 0, 0, 0, 0}).value()] = 0U;
  HFS_CHECK(!dec_full.evaluate_hedged_read_cancellation(g55, bmp_12_of_16)
                 .has_value());
  HFS_CHECK(!dec_peel.evaluate_hedged_read_cancellation(g55, bmp_12_of_16)
                 .has_value());

  // However, a targeted HFPC sub-read requesting ONLY data_index = 8 ((2,2))
  // sees its systematic shard verified and cancels immediately!
  const std::array<std::uint32_t, 1> req_d8{8U};
  HFS_CHECK(dec_full.evaluate_hedged_read_cancellation(g55, bmp_12_of_16, false,
                                                       req_d8) ==
            ProductReadCancelReason::systematic_verified);

  // 2. 4x4 RAID-6/6 (D = 4): det=0x05 survivors cancel ONLY under residual
  // solver profile, NEVER under peeling-only profile; diagonal det=0x00 NEVER
  // cancels under either profile!
  const std::array<std::uint8_t, 2> p66{2U, 2U};
  const auto g66 =
      ProductGeometryDescriptor::from_sides(s4x4, p66, 4096U).value();
  std::vector<std::uint8_t> bmp_det05(16U, 0U);
  bmp_det05[g66.flat_index({0, 0, 0, 0, 0, 0}).value()] = 1U;
  bmp_det05[g66.flat_index({1, 1, 0, 0, 0, 0}).value()] = 1U;
  bmp_det05[g66.flat_index({2, 3, 0, 0, 0, 0}).value()] = 1U;
  bmp_det05[g66.flat_index({3, 2, 0, 0, 0, 0}).value()] = 1U;
  HFS_CHECK(!dec_peel.evaluate_hedged_read_cancellation(g66, bmp_det05)
                 .has_value());
  HFS_CHECK(dec_full.evaluate_hedged_read_cancellation(g66, bmp_det05) ==
            ProductReadCancelReason::residual_full_rank_certified);

  std::vector<std::uint8_t> bmp_diag(16U, 0U);
  for (std::uint16_t i = 0U; i != 4U; ++i) {
    bmp_diag[g66.flat_index({i, i, 0, 0, 0, 0}).value()] = 1U;
  }
  HFS_CHECK(
      !dec_full.evaluate_hedged_read_cancellation(g66, bmp_diag).has_value());
}

void test_r05_scoped_minimum_read_repair_and_t_repair_min() {
  ScopedMinimumReadRepairScheduler sched;
  ProductErasureCodecV22 encoder;

  // Asymmetric 8x4 RAID-5/6 (s={8, 4}, p={1, 2} -> k_0 = 7, k_1 = 2, N_c = 32,
  // R_theoretical_min = min(7, 2) = 2).
  const std::array<std::uint16_t, 2> s84{8U, 4U};
  const std::array<std::uint8_t, 2> p84{1U, 2U};
  const auto g =
      ProductGeometryDescriptor::from_sides(s84, p84, 4096U).value();
  HFS_CHECK(g.metrics().r_repair == 2U);

  // Leave last 2 data shards in unused zero-padded tail (L = 12 * 4096 of D=14).
  const Bytes payload = make_test_bytes(12U * 4096U, 0x8412ULL);
  const auto shards = encoder.encode_product_stripe(g.wire(), payload).value();

  std::vector<std::uint8_t> all_up(32U, 1U);
  const std::uint32_t erased_f = g.data_index_to_flat_index(0U).value();
  all_up[erased_f] = 0U;

  // 1. Uniform locality: selects axis 1 (R_selected_axis = 2 == R_theoretical_min).
  const auto p_min = sched.plan_single_symbol_repair(g, erased_f, all_up).value();
  HFS_CHECK(p_min.report.r_theoretical_min == 2U &&
            p_min.report.r_selected_axis == 2U &&
            p_min.report.actual_io_reads == 2U &&
            p_min.report.selected_axis == 1U &&
            p_min.helper_flat_indices.size() == 2U);

  // 2. Locality-preferred intra-rack axis 0 (tier 0) vs cross-WAN axis 1 (tier 2):
  // reports (R_theoretical_min = 2, R_selected_axis = 7, actual_io_reads = 7) separately!
  const std::array<AxisRepairLocalityCost, 2> locality{{
      {0U, 0U, 0.0},  // intra-rack (0 cross-cut traffic)
      {1U, 2U, 1.0},  // cross-WAN
  }};
  const auto p_loc =
      sched.plan_single_symbol_repair(g, erased_f, all_up, false, locality)
          .value();
  HFS_CHECK(p_loc.report.r_theoretical_min == 2U &&
            p_loc.report.r_selected_axis == 7U &&
            p_loc.report.actual_io_reads == 7U &&
            p_loc.report.selected_axis == 0U &&
            p_loc.helper_flat_indices.size() == 7U);

  // 3. Known zero-padded tail coordinate (data_index = 13): actual_io_reads == 0!
  const std::uint32_t tail_f = g.data_index_to_flat_index(13U).value();
  std::vector<std::uint8_t> tail_bmp(32U, 1U);
  tail_bmp[tail_f] = 0U;
  const auto p_tail =
      sched.plan_single_symbol_repair(g, tail_f, tail_bmp, true).value();
  HFS_CHECK(p_tail.report.r_theoretical_min == 2U &&
            p_tail.report.r_selected_axis == 2U &&
            p_tail.report.actual_io_reads == 0U &&
            p_tail.helper_flat_indices.empty());

  // Reject known_zero_padded_tail on a parity coordinate!
  const std::uint32_t parity_f = g.flat_index({7, 3, 0, 0, 0, 0}).value();
  std::vector<std::uint8_t> par_bmp(32U, 1U);
  par_bmp[parity_f] = 0U;
  HFS_CHECK(!sched.plan_single_symbol_repair(g, parity_f, par_bmp, true));

  // 4. When axis 1 loses 3 > p_1=2 shards, scheduler falls back to intact axis 0.
  std::vector<std::uint8_t> axis1_broken(32U, 1U);
  axis1_broken[g.flat_index({0, 0, 0, 0, 0, 0}).value()] = 0U;
  axis1_broken[g.flat_index({0, 1, 0, 0, 0, 0}).value()] = 0U;
  axis1_broken[g.flat_index({0, 2, 0, 0, 0, 0}).value()] = 0U;
  const auto p_fb =
      sched.plan_single_symbol_repair(g, erased_f, axis1_broken).value();
  HFS_CHECK(p_fb.report.r_theoretical_min == 2U &&
            p_fb.report.r_selected_axis == 7U &&
            p_fb.report.selected_axis == 0U);

  // 5. Execute actual single-symbol repair across systematic, P, Q, and PQ shards
  // (including when 2 shards are missing on RAID-6 axis 1!).
  std::vector<std::optional<Bytes>> avail(32U);
  for (std::uint32_t f = 0U; f != 32U; ++f) avail[f] = shards[f];

  for (const std::uint32_t target_f :
       {erased_f, g.flat_index({7, 0, 0, 0, 0, 0}).value(),
        g.flat_index({2, 3, 0, 0, 0, 0}).value(), parity_f}) {
    auto cur = avail;
    cur[target_f].reset();
    const auto leaf =
        format::w6::compute_hfpx_shard_leaf(target_f, shards[target_f]);
    const Bytes rec =
        sched
            .execute_single_symbol_repair(g, target_f, cur, false, {}, leaf)
            .value();
    HFS_CHECK(rec == shards[target_f]);
  }
  // Double-missing on RAID-6 axis 1 (data + P missing, recovers via Q in 2 reads!):
  {
    auto cur = avail;
    const std::uint32_t f0 = g.flat_index({3, 0, 0, 0, 0, 0}).value();
    const std::uint32_t f_p = g.flat_index({3, 2, 0, 0, 0, 0}).value();
    cur[f0].reset();
    cur[f_p].reset();
    const Bytes rec0 = sched.execute_single_symbol_repair(g, f0, cur).value();
    HFS_CHECK(rec0 == shards[f0]);
  }
  // Known zero tail execution reads 0 helpers and verifies shard_leaf!
  {
    std::vector<std::optional<Bytes>> only_others(32U);
    for (std::uint32_t f = 0U; f != 32U; ++f) {
      if (f != tail_f) only_others[f] = shards[f];
    }
    const auto tail_leaf =
        format::w6::compute_hfpx_shard_leaf(tail_f, shards[tail_f]);
    const Bytes rec_tail =
        sched
            .execute_single_symbol_repair(g, tail_f, only_others, true, {},
                                          tail_leaf)
            .value();
    HFS_CHECK(rec_tail == shards[tail_f]);
  }

  // 6. Exact T_repair_min lower bound (V22-GRILL-R2-09) across all 4 bottlenecks.
  {
    // S_live = 1000 GB, R_sel = 6, bg_share = 0.5:
    //   t_read   = 6 * 1000 / 100 = 60
    //   t_write  = 1000 / 50      = 20
    //   t_cut    = 6 * 1000 / 60  = 100  <-- bottleneck -> 100 / 0.5 = 200.0 s
    //   t_decode = 1000 / 200     = 5
    RepairBandwidthModel bm{};
    bm.live_bytes_per_drive = 1000ULL * 1000ULL * 1000ULL;
    bm.bw_read_agg_bps = 100.0 * 1e6;
    bm.bw_write_dst_bps = 50.0 * 1e6;
    bm.bw_cut_bps = 60.0 * 1e6;
    bm.bw_decode_bps = 200.0 * 1e6;
    bm.bg_share = 0.5;
    bm.target_repair_window_sec = 180.0;

    const double t_min = compute_repair_time_lower_bound_sec(6U, bm).value();
    HFS_CHECK(std::fabs(t_min - 200.0) < 1e-9);

    const auto plan_infeasible =
        sched.plan_single_symbol_repair(g, erased_f, all_up, false, {}, bm)
            .value();
    // For R_sel = 2: t_cut = 2*1000/60 = 33.333, t_write = 20 -> 33.333/0.5 = 66.666 <= 180!
    HFS_CHECK(plan_infeasible.repair_window_feasible &&
              plan_infeasible.rejection == TopologyRejectionCode::none);

    bm.target_repair_window_sec = 50.0;
    const auto plan_exceeded =
        sched.plan_single_symbol_repair(g, erased_f, all_up, false, {}, bm)
            .value();
    HFS_CHECK(!plan_exceeded.repair_window_feasible &&
              plan_exceeded.rejection ==
                  TopologyRejectionCode::e_repair_window_infeasible);

    // Invalid bandwidth / bg_share / NaN inputs rejected fail-closed.
    RepairBandwidthModel bad_bg = bm;
    bad_bg.bg_share = 0.0;
    HFS_CHECK(!compute_repair_time_lower_bound_sec(2U, bad_bg));
    bad_bg.bg_share = 1.5;
    HFS_CHECK(!compute_repair_time_lower_bound_sec(2U, bad_bg));
    RepairBandwidthModel bad_nan = bm;
    bad_nan.bw_cut_bps = std::numeric_limits<double>::quiet_NaN();
    HFS_CHECK(!compute_repair_time_lower_bound_sec(2U, bad_nan));
  }
}

void test_multithreaded_concurrent_repair() {
  const std::array<std::uint16_t, 2> s4x4{4U, 4U};
  const std::array<std::uint8_t, 2> p66{2U, 2U};
  const auto g =
      ProductGeometryDescriptor::from_sides(s4x4, p66, 4096U).value();
  ProductErasureCodecV22 encoder;
  const Bytes payload = make_test_bytes(4U * 4096U, 0xBEEFULL);
  const auto shards = encoder.encode_product_stripe(g.wire(), payload).value();
  const auto ldig = format::w6::compute_hfpx_logical_content_digest(payload);

  PeelingAndResidualDecoder decoder({true, 64U});
  std::vector<std::thread> workers;
  for (unsigned tid = 0U; tid != 4U; ++tid) {
    workers.emplace_back([&, tid]() {
      std::vector<std::optional<Bytes>> surv(16U);
      surv[g.flat_index({0, 0, 0, 0, 0, 0}).value()] = shards[0];
      surv[g.flat_index({1, 1, 0, 0, 0, 0}).value()] =
          shards[g.flat_index({1, 1, 0, 0, 0, 0}).value()];
      surv[g.flat_index({2, 3, 0, 0, 0, 0}).value()] =
          shards[g.flat_index({2, 3, 0, 0, 0, 0}).value()];
      surv[g.flat_index({3, 2, 0, 0, 0, 0}).value()] =
          shards[g.flat_index({3, 2, 0, 0, 0, 0}).value()];
      if (tid % 2U == 1U) {
        surv[tid] = shards[tid];
      }
      const auto res =
          decoder.decode_stripe(g, payload.size(), ldig, {}, surv).value();
      HFS_CHECK(res.outcome == ResidualDecodeOutcome::recovered &&
                res.logical_payload == payload);
    });
  }
  for (auto& th : workers) th.join();
}

}  // namespace

int main() {
  test_r04_exhaustive_196860_masks_and_exact_p50();
  test_r04_residual_rank_solver_witnesses_and_outcomes();
  test_r04_non_count_based_read_cancellation();
  test_r05_scoped_minimum_read_repair_and_t_repair_min();
  test_multithreaded_concurrent_repair();
  std::cout << "HRAID-003 repair_and_solver_test: ALL CHECKS PASSED\n";
  return 0;
}
