#include <harnessfs/raid/codec/product_codec.hpp>
#include <harnessfs/raid/geometry/geometry.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <numeric>
#include <optional>
#include <set>
#include <span>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::raid::codec;
using namespace harnessfs::raid::geometry;
using platform::ports::CodecFamily;
using platform::ports::CodecGeometry;
using platform::ports::PortErrc;
using platform::ports::w6::ProductReadCancelReason;
using platform::ports::w6::ResidualDecodeOutcome;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__,  \
                   #cond);                                                     \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Bytes make_deterministic_bytes(std::size_t len, std::uint64_t seed) {
  Bytes out(len);
  std::uint64_t s = seed ^ 0x9E3779B97F4A7C15ULL;
  for (std::size_t i = 0U; i != len; ++i) {
    s ^= s >> 12U;
    s ^= s << 25U;
    s ^= s >> 27U;
    out[i] = static_cast<Byte>((s * 0x2545F4914F6CDD1DULL) >> 56U);
  }
  return out;
}

Byte axis_generator_entry(std::uint16_t k_i, std::uint16_t row_y,
                          std::uint16_t col_x) noexcept {
  if (row_y < k_i) {
    return row_y == col_x ? Byte{0x01U} : Byte{0x00U};
  }
  if (row_y == k_i) {
    return Byte{0x01U};
  }
  return gf256_exp(col_x);
}

void test_r01_gf256_primitive_cycle_and_mds_matrix() {
  HFS_CHECK(kGf256Poly == 0x011DU && kGf256Alpha == 0x02U);

  // 1. Prove alpha = 0x02 generates all 255 distinct nonzero GF(2^8) elements
  // under irreducible polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1).
  std::set<Byte> cycle_elements;
  Byte cur = 0x01U;
  for (unsigned step = 0U; step != 255U; ++step) {
    HFS_CHECK(cur != 0x00U);
    if (step > 0U) {
      HFS_CHECK(cur != 0x01U);
    }
    HFS_CHECK(gf256_exp(step) == cur);
    HFS_CHECK(gf256_pow(kGf256Alpha, step) == cur);
    cycle_elements.insert(cur);
    cur = gf256_mul_poly_ref(cur, kGf256Alpha);
  }
  HFS_CHECK(cycle_elements.size() == 255U && cur == 0x01U);
  HFS_CHECK(gf256_exp(255U) == 0x01U);

  // 2. Exhaustive 256 x 256 table-vs-polynomial multiplication, commutativity,
  // and multiplicative inverse verification.
  HFS_CHECK(!gf256_inv(0U).has_value() && !gf256_div(1U, 0U).has_value());
  for (unsigned a = 0U; a != 256U; ++a) {
    const auto ba = static_cast<Byte>(a);
    HFS_CHECK(gf256_mul(ba, 0U) == 0U && gf256_mul(ba, 1U) == ba);
    if (ba != 0U) {
      const Byte inv_a = gf256_inv(ba).value();
      HFS_CHECK(inv_a != 0U && gf256_mul(ba, inv_a) == 0x01U);
    }
    for (unsigned b = 0U; b != 256U; ++b) {
      const auto bb = static_cast<Byte>(b);
      const Byte prod = gf256_mul(ba, bb);
      HFS_CHECK(prod == gf256_mul_poly_ref(ba, bb));
      HFS_CHECK(prod == gf256_mul(bb, ba));
    }
  }
  for (unsigned a = 1U; a < 256U; a += 17U) {
    for (unsigned b = 0U; b < 256U; b += 13U) {
      for (unsigned c = 0U; c < 256U; c += 29U) {
        const Byte lhs = gf256_mul(static_cast<Byte>(a),
                                   static_cast<Byte>(b ^ c));
        const Byte rhs = static_cast<Byte>(
            gf256_mul(static_cast<Byte>(a), static_cast<Byte>(b)) ^
            gf256_mul(static_cast<Byte>(a), static_cast<Byte>(c)));
        HFS_CHECK(lhs == rhs);
      }
    }
  }

  // 3. Dedicated uint16_t ProductAxisMatrixV22 boundary checks (V22-GRILL-R2-02:
  // s_i = 256 NEVER wraps to 0 as in legacy uint8_t!).
  ProductErasureCodecV22 codec;
  const auto m256_r5 = codec.build_axis_matrix(0U, 8U, 1U);
  HFS_CHECK(m256_r5.has_value());
  HFS_CHECK(m256_r5.value().s_i == 256U && m256_r5.value().k_i == 255U &&
            m256_r5.value().p_i == 1U && !m256_r5.value().replication_axis);
  HFS_CHECK(m256_r5.value().parity_rows.size() == 255U);
  HFS_CHECK(m256_r5.value().isal_gftbls.size() == 255U * 32U);

  const auto m256_r6 = codec.build_axis_matrix(5U, 8U, 2U);
  HFS_CHECK(m256_r6.has_value());
  HFS_CHECK(m256_r6.value().s_i == 256U && m256_r6.value().k_i == 254U &&
            m256_r6.value().p_i == 2U);
  HFS_CHECK(m256_r6.value().parity_rows.size() == 508U);
  HFS_CHECK(m256_r6.value().isal_gftbls.size() == 508U * 32U);
  HFS_CHECK(m256_r6.value().isal_gftbls.size() <=
            platform::ports::w6::kMaxIsalTableBytes);

  // Verify replication honesty flag on (s_i=2, p_i=1) and rejection of (s_i=2, p_i=2).
  const auto m2_repl = codec.build_axis_matrix(1U, 1U, 1U);
  HFS_CHECK(m2_repl.has_value() && m2_repl.value().replication_axis &&
            m2_repl.value().k_i == 1U);
  HFS_CHECK(!codec.build_axis_matrix(0U, 1U, 2U).has_value());
  HFS_CHECK(!codec.build_axis_matrix(0U, 9U, 1U).has_value());
  HFS_CHECK(!codec.build_axis_matrix(6U, 2U, 1U).has_value());
  HFS_CHECK(!lookup_cached_axis_tables_v22(1U, 255U, 2U).has_value());
  HFS_CHECK(!lookup_cached_axis_tables_v22(1U, 256U, 1U).has_value());
  HFS_CHECK(!lookup_cached_axis_tables_v22(2U, 4U, 1U).has_value());

  // 4. Exhaustively verify MDS 2x2 submatrix non-singularity across ALL
  // 254 * 253 / 2 = 32,131 column pairs on (256, 2) RAID-6!
  const Byte* p_row = m256_r6.value().parity_rows.data();
  const Byte* q_row = m256_r6.value().parity_rows.data() + 254U;
  std::size_t pairs_checked = 0U;
  for (std::uint16_t a = 0U; a < 254U; ++a) {
    HFS_CHECK(p_row[a] == 0x01U && q_row[a] == gf256_exp(a));
    for (std::uint16_t b = static_cast<std::uint16_t>(a + 1U); b < 254U; ++b) {
      const Byte det_2x2 = gf256_add(gf256_mul(p_row[a], q_row[b]),
                                     gf256_mul(p_row[b], q_row[a]));
      HFS_CHECK(det_2x2 != 0x00U);
      ++pairs_checked;
    }
  }
  HFS_CHECK(pairs_checked == 32131U);
  HFS_CHECK(gf256_determinant({{p_row[0], p_row[253]},
                               {q_row[0], q_row[253]}}) != 0x00U);

  // 5. Verify exact 4x4 RAID-6/6 Kronecker product determinant witnesses
  // matching HRAID-003 (det == 0x05 vs diagonal det == 0x00).
  const auto kron_row_4x4_r6 = [](std::uint16_t r,
                                  std::uint16_t c) -> std::vector<Byte> {
    std::vector<Byte> row;
    row.reserve(4U);
    for (std::uint16_t a = 0U; a != 2U; ++a) {
      for (std::uint16_t b = 0U; b != 2U; ++b) {
        row.push_back(gf256_mul(axis_generator_entry(2U, r, a),
                                axis_generator_entry(2U, c, b)));
      }
    }
    return row;
  };
  HFS_CHECK(gf256_determinant({kron_row_4x4_r6(0, 0), kron_row_4x4_r6(1, 1),
                               kron_row_4x4_r6(2, 3), kron_row_4x4_r6(3, 2)}) ==
            0x05U);
  HFS_CHECK(gf256_determinant({kron_row_4x4_r6(0, 0), kron_row_4x4_r6(1, 1),
                               kron_row_4x4_r6(2, 2), kron_row_4x4_r6(3, 3)}) ==
            0x00U);
}

void test_r02_portable_vs_simd_isal_differential_and_256_stripes() {
  // 1. Differential equivalence across EVERY k_i in [1..255] (RAID-5, p=1)
  // across unaligned & aligned lengths (197 B exercises 64B + 16B + 8B + tail).
  {
    constexpr std::size_t kLen = 197U;
    std::vector<Bytes> pool(255U);
    std::vector<const Byte*> in_ptrs(255U);
    for (std::size_t i = 0U; i != 255U; ++i) {
      pool[i] = make_deterministic_bytes(kLen, 0x1000ULL + i);
      in_ptrs[i] = pool[i].data();
    }
    for (std::uint16_t k = 1U; k <= 255U; ++k) {
      const auto* tbl = validate_and_cache_arbitrary_k_v22(k, 1U).value();
      Bytes p_scalar(kLen, 0U), p_lut(kLen, 0U), p_simd(kLen, 0U),
          p_prod(kLen, 0U);
      std::array<Byte*, 1U> o_s{p_scalar.data()}, o_l{p_lut.data()},
          o_i{p_simd.data()}, o_p{p_prod.data()};
      const auto sp = std::span<const Byte* const>(in_ptrs.data(), k);
      HFS_CHECK(encode_axis_fiber_v22(*tbl, sp, o_s, kLen,
                                      ProductCodecBackendMode::portable_scalar)
                    .ok());
      HFS_CHECK(encode_axis_fiber_v22(
                    *tbl, sp, o_l, kLen,
                    ProductCodecBackendMode::portable_nibble_lut)
                    .ok());
      HFS_CHECK(encode_axis_fiber_v22(
                    *tbl, sp, o_i, kLen,
                    ProductCodecBackendMode::simd_intrinsics_only)
                    .ok());
      HFS_CHECK(encode_axis_fiber_v22(*tbl, sp, o_p, kLen,
                                      ProductCodecBackendMode::simd_or_isal)
                    .ok());
      HFS_CHECK(p_scalar == p_lut && p_scalar == p_simd && p_scalar == p_prod);
    }
  }

  // 2. Differential equivalence across EVERY k_i in [2..254] (RAID-6, p=2)
  // across unaligned 197 B and 31 B buffers!
  for (const std::size_t kLen : {31U, 64U, 197U}) {
    std::vector<Bytes> pool(254U);
    std::vector<const Byte*> in_ptrs(254U);
    for (std::size_t i = 0U; i != 254U; ++i) {
      pool[i] = make_deterministic_bytes(kLen, 0x2000ULL + kLen * 31ULL + i);
      in_ptrs[i] = pool[i].data();
    }
    for (std::uint16_t k = 2U; k <= 254U; ++k) {
      const auto* tbl = validate_and_cache_arbitrary_k_v22(k, 2U).value();
      Bytes p_sc(kLen), q_sc(kLen), p_lu(kLen), q_lu(kLen), p_si(kLen),
          q_si(kLen), p_pr(kLen), q_pr(kLen);
      std::array<Byte*, 2U> o_sc{p_sc.data(), q_sc.data()};
      std::array<Byte*, 2U> o_lu{p_lu.data(), q_lu.data()};
      std::array<Byte*, 2U> o_si{p_si.data(), q_si.data()};
      std::array<Byte*, 2U> o_pr{p_pr.data(), q_pr.data()};
      const auto sp = std::span<const Byte* const>(in_ptrs.data(), k);
      HFS_CHECK(encode_axis_fiber_v22(*tbl, sp, o_sc, kLen,
                                      ProductCodecBackendMode::portable_scalar)
                    .ok());
      HFS_CHECK(encode_axis_fiber_v22(
                    *tbl, sp, o_lu, kLen,
                    ProductCodecBackendMode::portable_nibble_lut)
                    .ok());
      HFS_CHECK(encode_axis_fiber_v22(
                    *tbl, sp, o_si, kLen,
                    ProductCodecBackendMode::simd_intrinsics_only)
                    .ok());
      HFS_CHECK(encode_axis_fiber_v22(*tbl, sp, o_pr, kLen,
                                      ProductCodecBackendMode::simd_or_isal)
                    .ok());
      HFS_CHECK(p_sc == p_lu && p_sc == p_si && p_sc == p_pr);
      HFS_CHECK(q_sc == q_lu && q_sc == q_si && q_sc == q_pr);
    }
  }

  // 3. Full HFPR v2.2 (256, 1) (k=255) and (256, 2) (k=254) 4 KiB stripe
  // encoding & 1D bounded-scratch recovery across backends!
  ProductErasureCodecV22 c_scalar(ProductCodecBackendMode::portable_scalar);
  ProductErasureCodecV22 c_lut(ProductCodecBackendMode::portable_nibble_lut);
  ProductErasureCodecV22 c_simd(ProductCodecBackendMode::simd_intrinsics_only);
  ProductErasureCodecV22 c_prod(ProductCodecBackendMode::simd_or_isal);

  {
    const std::uint16_t s256[1] = {256U};
    const std::uint8_t p1[1] = {1U};
    const auto g256_1 =
        ProductGeometryDescriptor::from_sides(s256, p1, 4096U).value();
    const Bytes payload = make_deterministic_bytes(255U * 4096U - 511U, 0x777ULL);
    const auto sh_sc = c_scalar.encode_product_stripe(g256_1.wire(), payload).value();
    const auto sh_lu = c_lut.encode_product_stripe(g256_1.wire(), payload).value();
    const auto sh_si = c_simd.encode_product_stripe(g256_1.wire(), payload).value();
    const auto sh_pr = c_prod.encode_product_stripe(g256_1.wire(), payload).value();
    HFS_CHECK(sh_sc.size() == 256U && sh_sc == sh_lu && sh_sc == sh_si &&
              sh_sc == sh_pr);

    // Verify 1-erasure bounded-scratch reconstruction on (256, 1) at col 0, 199, 255.
    const auto* tbl = lookup_cached_axis_tables_v22(1U, 255U, 1U).value();
    BoundedAxisDecodeScratchV22 scratch{};
    for (const std::size_t er : {0U, 199U, 255U}) {
      auto work = sh_pr;
      std::fill(work[er].begin(), work[er].end(), 0xAAU);
      std::array<Byte*, 256U> ptrs{};
      std::array<std::uint8_t, 256U> pres{};
      for (std::size_t i = 0U; i != 256U; ++i) {
        ptrs[i] = work[i].data();
        pres[i] = (i == er) ? 0U : 1U;
      }
      HFS_CHECK(reconstruct_axis_fiber_v22(*tbl, ptrs, pres, 4096U, scratch).ok());
      HFS_CHECK(work[er] == sh_pr[er]);
    }
  }

  {
    const std::uint16_t s256[1] = {256U};
    const std::uint8_t p2[1] = {2U};
    const auto g256_2 =
        ProductGeometryDescriptor::from_sides(s256, p2, 4096U).value();
    const Bytes payload = make_deterministic_bytes(254U * 4096U - 13U, 0x888ULL);
    const auto sh_sc = c_scalar.encode_product_stripe(g256_2.wire(), payload).value();
    const auto sh_lu = c_lut.encode_product_stripe(g256_2.wire(), payload).value();
    const auto sh_si = c_simd.encode_product_stripe(g256_2.wire(), payload).value();
    const auto sh_pr = c_prod.encode_product_stripe(g256_2.wire(), payload).value();
    HFS_CHECK(sh_sc.size() == 256U && sh_sc == sh_lu && sh_sc == sh_si &&
              sh_sc == sh_pr);

    // Verify 2-erasure bounded-scratch recovery across data+data, data+P,
    // data+Q, and P+Q on (256, 2)!
    const auto* tbl = lookup_cached_axis_tables_v22(1U, 254U, 2U).value();
    BoundedAxisDecodeScratchV22 scratch{};
    const std::array<std::pair<std::size_t, std::size_t>, 5> pairs{{
        {0U, 253U},
        {37U, 211U},
        {128U, 254U},  // data + P (recovers via Q!)
        {73U, 255U},   // data + Q (recovers via P + re-encodes Q!)
        {254U, 255U},  // P + Q
    }};
    for (const auto [e1, e2] : pairs) {
      auto work = sh_pr;
      std::fill(work[e1].begin(), work[e1].end(), 0x55U);
      std::fill(work[e2].begin(), work[e2].end(), 0xCCU);
      std::array<Byte*, 256U> ptrs{};
      std::array<std::uint8_t, 256U> pres{};
      for (std::size_t i = 0U; i != 256U; ++i) {
        ptrs[i] = work[i].data();
        pres[i] = (i == e1 || i == e2) ? 0U : 1U;
      }
      HFS_CHECK(reconstruct_axis_fiber_v22(*tbl, ptrs, pres, 4096U, scratch).ok());
      HFS_CHECK(work[e1] == sh_pr[e1] && work[e2] == sh_pr[e2]);
    }

    // Bounded scratch budget enforcement.
    BoundedAxisDecodeScratchV22 tiny_scratch{};
    tiny_scratch.max_scratch_bytes = 64U;
    auto work = sh_pr;
    std::array<Byte*, 256U> ptrs{};
    std::array<std::uint8_t, 256U> pres{};
    for (std::size_t i = 0U; i != 256U; ++i) {
      ptrs[i] = work[i].data();
      pres[i] = (i < 2U) ? 0U : 1U;
    }
    const auto st =
        reconstruct_axis_fiber_v22(*tbl, ptrs, pres, 4096U, tiny_scratch);
    HFS_CHECK(!st.ok() && st.error().code == PortErrc::no_space);
  }

  // 4. Deterministic tail zero-padding D * B_shard - L, verify_stripe, and
  // non-count-based read cancellation.
  {
    const std::array<std::uint16_t, 2> s_4x4{4U, 4U};
    const std::array<std::uint8_t, 2> p_r6{2U, 2U};
    const auto g4x4 =
        ProductGeometryDescriptor::from_sides(s_4x4, p_r6, 4096U).value();
    const Bytes short_pay = make_deterministic_bytes(5000U, 0xABCULL);
    Bytes explicit_padded = short_pay;
    explicit_padded.resize(4U * 4096U, 0U);

    const auto sh_short =
        c_prod.encode_product_stripe(g4x4.wire(), short_pay).value();
    const auto sh_padded =
        c_prod.encode_product_stripe(g4x4.wire(), explicit_padded).value();
    HFS_CHECK(sh_short == sh_padded);

    const auto sh_empty =
        c_prod.encode_product_stripe(g4x4.wire(), {}).value();
    for (const auto& s : sh_empty) {
      HFS_CHECK(std::all_of(s.begin(), s.end(),
                            [](Byte b) { return b == 0U; }));
    }
    HFS_CHECK(
        !c_prod.encode_product_stripe(g4x4.wire(), Bytes(4U * 4096U + 1U, 1U))
             .has_value());

    CodecGeometry cg{CodecFamily::product_gf256, 0U, 0U, {4U, 4U}, {2U, 2U}};
    std::vector<std::optional<Bytes>> opt_shards;
    for (const auto& s : sh_short) opt_shards.emplace_back(s);
    const auto ver_ok = c_prod.verify_stripe(cg, 5000U, opt_shards).value();
    HFS_CHECK(ver_ok.consistent && ver_ok.zero_padding_valid &&
              ver_ok.healthy_shards == 16U && ver_ok.missing_shards == 0U);

    // Mutate a byte in the unused tail padding of systematic shard (1, 1) -> flat 5.
    auto bad_pad = opt_shards;
    (*bad_pad[5])[3000] ^= 0x01U;
    const auto ver_bad = c_prod.verify_stripe(cg, 5000U, bad_pad).value();
    HFS_CHECK(!ver_bad.consistent && !ver_bad.zero_padding_valid);

    // V22-GRILL-R2-06: 4 surviving shards on main diagonal (0,0),(1,1),(2,2),(3,3)
    // equal D = 4 in count, yet are rank-deficient and MUST NOT cancel reads!
    std::vector<std::uint8_t> diag_bmp(16U, 0U);
    diag_bmp[0] = 1U;
    diag_bmp[5] = 1U;
    diag_bmp[10] = 1U;
    diag_bmp[15] = 1U;
    HFS_CHECK(!c_prod.evaluate_read_cancellation(g4x4.wire(), diag_bmp, false)
                   .has_value());

    // Surviving 2x2 block of 8 shards resolves via peeling -> cancels cleanly.
    std::vector<std::uint8_t> rec_bmp(16U, 1U);
    rec_bmp[0] = 0U;
    rec_bmp[1] = 0U;
    rec_bmp[4] = 0U;
    rec_bmp[5] = 0U;
    HFS_CHECK(c_prod.evaluate_read_cancellation(g4x4.wire(), rec_bmp, false) ==
              ProductReadCancelReason::peeling_resolved);

    // Verify full multi-axis peeling recovery + digest check in decode_product_stripe.
    std::vector<format::Digest256> leaves(16U);
    for (std::uint32_t f = 0U; f != 16U; ++f) {
      leaves[f] = format::w6::compute_hfpx_shard_leaf(f, sh_short[f]);
    }
    const format::Digest256 ldig =
        format::w6::compute_hfpx_logical_content_digest(short_pay);
    auto partial = opt_shards;
    partial[0].reset();
    partial[1].reset();
    partial[4].reset();
    partial[5].reset();
    partial[15].reset();
    const auto dec =
        c_prod.decode_product_stripe(g4x4.wire(), 5000U, ldig, leaves, partial)
            .value();
    HFS_CHECK(dec.outcome == ResidualDecodeOutcome::recovered &&
              dec.logical_payload == short_pay && dec.all_shards == sh_short);
  }
}

void test_r03_720_permutations_6d_commutativity_and_kronecker() {
  ProductErasureCodecV22 c_scalar(ProductCodecBackendMode::portable_scalar);
  ProductErasureCodecV22 c_prod(ProductCodecBackendMode::simd_or_isal);

  // 1. Closed-form Kronecker generator product Y[y] = sum_x (prod_i G_i[y_i, x_i]) * X[x]
  // on 3D mixed 4x4x4 (5/6/6: p={1, 2, 2}, D = 3*2*2 = 12, N_c = 64, including
  // P, Q, PP, PQ, QP, QQ, PQQ, and 3rd-order intersection shards!).
  {
    const std::array<std::uint16_t, 3> s3{4U, 4U, 4U};
    const std::array<std::uint8_t, 3> p3{1U, 2U, 2U};
    const auto g3 =
        ProductGeometryDescriptor::from_sides(s3, p3, 4096U).value();
    const Bytes payload = make_deterministic_bytes(12U * 4096U - 257U, 0x3333ULL);
    const auto encoded =
        c_prod.encode_product_stripe(g3.wire(), payload).value();

    for (std::uint32_t flat_y = 0U; flat_y != g3.total_positions(); ++flat_y) {
      const Coord6 y = g3.coord_from_flat_index(flat_y).value();
      Bytes expected(4096U, 0U);
      for (std::uint32_t data_x = 0U; data_x != g3.data_positions(); ++data_x) {
        const Coord6 x = g3.coord_from_data_index(data_x).value();
        Byte coeff = 0x01U;
        for (std::size_t ax = 0U; ax != 3U; ++ax) {
          coeff = gf256_mul(coeff,
                            axis_generator_entry(g3.axis(ax).data_k, y[ax], x[ax]));
        }
        if (coeff == 0U) continue;
        const std::uint32_t flat_x = g3.data_index_to_flat_index(data_x).value();
        for (std::size_t off = 0U; off != 4096U; ++off) {
          expected[off] ^= gf256_mul(coeff, encoded[flat_x][off]);
        }
      }
      HFS_CHECK(encoded[flat_y] == expected);
    }
  }

  // 2. Actual execution of ALL 6! = 720 axis encoding permutations on mixed 6D
  // {RAID-5, RAID-6} hypercubes (exercising 64B SIMD loop + partial tail
  // zero-padding across every permutation):
  //   (a) sides = {2, 2, 4, 2, 4, 2} (N_c = 256), parities = {1, 1, 2, 1, 2, 1}
  //   (b) sides = {4, 2, 4, 2, 4, 2} (N_c = 512), parities = {2, 1, 2, 1, 2, 1}
  //       (3 RAID-6 axes + 3 RAID-5 axes -> 3-way QQQ + 6th-order intersections!)
  {
    const std::array<std::uint16_t, 6> sides_a{2U, 2U, 4U, 2U, 4U, 2U};
    const std::array<std::uint8_t, 6> par_a{1U, 1U, 2U, 1U, 2U, 1U};
    constexpr std::size_t kSimdShardLen = 64U;
    const Bytes payload_a =
        make_deterministic_bytes(3U * kSimdShardLen + 19U, 0x6D720ULL);

    std::array<std::uint8_t, 6> perm{0U, 1U, 2U, 3U, 4U, 5U};
    const Bytes ref_flat_a =
        c_scalar
            .encode_flat_tensor_with_order(sides_a, par_a, kSimdShardLen,
                                           payload_a, perm)
            .value();
    HFS_CHECK(ref_flat_a.size() == 256U * kSimdShardLen);

    std::size_t perm_count = 0U;
    do {
      const Bytes perm_flat =
          c_prod
              .encode_flat_tensor_with_order(sides_a, par_a, kSimdShardLen,
                                             payload_a, perm)
              .value();
      HFS_CHECK(perm_flat == ref_flat_a);
      ++perm_count;
    } while (std::next_permutation(perm.begin(), perm.end()));
    HFS_CHECK(perm_count == 720U);

    // Full 4 KiB HFPR v2.2 stripe permutation check across diverse 6D orders
    // (reverse, even/odd interleave, RAID-6-first, RAID-5-first).
    const auto g6 =
        ProductGeometryDescriptor::from_sides(sides_a, par_a, 4096U).value();
    const Bytes full_payload =
        make_deterministic_bytes(3U * 4096U + 777U, 0x40966DULL);
    const auto ref_full =
        c_scalar.encode_product_stripe(g6.wire(), full_payload).value();
    for (const auto& ord : std::array<std::array<std::uint8_t, 6>, 6>{{
             {0, 1, 2, 3, 4, 5},
             {5, 4, 3, 2, 1, 0},
             {2, 4, 0, 1, 3, 5},
             {0, 1, 3, 5, 2, 4},
             {4, 1, 5, 2, 0, 3},
             {3, 2, 5, 0, 4, 1},
         }}) {
      HFS_CHECK(
          c_prod.encode_product_stripe_with_order(g6.wire(), full_payload, ord)
              .value() == ref_full);
    }
  }

  // 3. ALL 6! = 720 permutations on 3-RAID-6-axis + 3-RAID-5-axis 6D hypercube
  // (N_c = 512, D = 8, exercising 3-way QQQ and 6th-order intersections!).
  {
    const std::array<std::uint16_t, 6> sides_6d{4U, 2U, 4U, 2U, 4U, 2U};
    const std::array<std::uint8_t, 6> par_6d{2U, 1U, 2U, 1U, 2U, 1U};
    constexpr std::size_t kShardLen = 64U;
    const Bytes payload =
        make_deterministic_bytes(8U * kShardLen - 19U, 0x512ULL);

    std::array<std::uint8_t, 6> perm{0U, 1U, 2U, 3U, 4U, 5U};
    const Bytes ref_flat =
        c_scalar
            .encode_flat_tensor_with_order(sides_6d, par_6d, kShardLen, payload,
                                           perm)
            .value();
    HFS_CHECK(ref_flat.size() == 512U * kShardLen);

    std::size_t perm_count = 0U;
    do {
      const Bytes perm_flat =
          c_prod
              .encode_flat_tensor_with_order(sides_6d, par_6d, kShardLen,
                                             payload, perm)
              .value();
      HFS_CHECK(perm_flat == ref_flat);
      ++perm_count;
    } while (std::next_permutation(perm.begin(), perm.end()));
    HFS_CHECK(perm_count == 720U);

    // Reject invalid / duplicate / truncated axis permutation orders.
    const std::array<std::uint8_t, 6> dup_perm{0U, 1U, 2U, 2U, 4U, 5U};
    HFS_CHECK(!c_prod.encode_flat_tensor_with_order(
                  sides_6d, par_6d, kShardLen, payload, dup_perm));
    const std::array<std::uint8_t, 5> short_perm{0U, 1U, 2U, 3U, 4U};
    HFS_CHECK(!c_prod.encode_flat_tensor_with_order(
                  sides_6d, par_6d, kShardLen, payload, short_perm));
  }
}

void test_multithreaded_concurrent_codec() {
  ProductErasureCodecV22 shared_codec(ProductCodecBackendMode::simd_or_isal);
  const std::array<std::uint16_t, 3> s3{4U, 4U, 2U};
  const std::array<std::uint8_t, 3> p3{1U, 2U, 1U};
  const auto g3 = ProductGeometryDescriptor::from_sides(s3, p3, 4096U).value();
  const Bytes payload = make_deterministic_bytes(6U * 4096U, 0xCAFEULL);
  const auto expected =
      shared_codec.encode_product_stripe(g3.wire(), payload).value();

  std::vector<std::thread> workers;
  workers.reserve(6U);
  for (unsigned tid = 0U; tid != 6U; ++tid) {
    workers.emplace_back([&shared_codec, &g3, &payload, &expected, tid]() {
      for (std::uint16_t k = static_cast<std::uint16_t>(2U + tid); k <= 254U;
           k += 6U) {
        const auto t1 = lookup_cached_axis_tables_v22(1U, k, 1U);
        const auto t2 = lookup_cached_axis_tables_v22(1U, k, 2U);
        HFS_CHECK(t1.has_value() && t2.has_value());
        HFS_CHECK(t2.value()->k_i == k && t2.value()->p_i == 2U);
      }
      std::array<std::uint8_t, 3> perm{0U, 1U, 2U};
      for (unsigned step = 0U; step != tid; ++step) {
        std::next_permutation(perm.begin(), perm.end());
      }
      const auto got =
          shared_codec.encode_product_stripe_with_order(g3.wire(), payload, perm)
              .value();
      HFS_CHECK(got == expected);
    });
  }
  for (auto& th : workers) th.join();
}

}  // namespace

int main() {
  std::cout << "HRAID-002 active backend: " << active_simd_backend_name()
            << " (native_isal=" << (native_isal_available() ? "true" : "false")
            << ")\n";
  test_r01_gf256_primitive_cycle_and_mds_matrix();
  test_r02_portable_vs_simd_isal_differential_and_256_stripes();
  test_r03_720_permutations_6d_commutativity_and_kronecker();
  test_multithreaded_concurrent_codec();
  std::cout << "HRAID-002 product_codec_test: ALL CHECKS PASSED\n";
  return 0;
}
