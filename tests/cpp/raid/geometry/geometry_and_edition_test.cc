#include <harnessfs/raid/geometry/geometry.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::raid::geometry;
using harnessfs::platform::ports::w6::TopologyRejectionCode;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__,  \
                   #cond);                                                     \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

std::string to_hex(std::span<const Byte> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2U);
  for (const Byte b : bytes) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

void rewrite_frame_crc32c(Bytes& framed) {
  HFS_CHECK(framed.size() >= 16U);
  const std::uint32_t crc = platform::crypto::crc32c(
      std::span<const Byte>(framed.data(), framed.size() - 4U));
  for (unsigned i = 0U; i != 4U; ++i) {
    framed[framed.size() - 4U + i] =
        static_cast<Byte>((crc >> (i * 8U)) & 0xFFU);
  }
}

void test_checked_wide_arithmetic() {
  HFS_CHECK(is_power_of_two_u64(2ULL) && is_power_of_two_u64(256ULL) &&
            is_power_of_two_u64(65536ULL));
  HFS_CHECK(!is_power_of_two_u64(0ULL) && !is_power_of_two_u64(3ULL) &&
            !is_power_of_two_u64(255ULL));
  HFS_CHECK(exact_log2_u64(1ULL).value() == 0U);
  HFS_CHECK(exact_log2_u64(256ULL).value() == 8U);
  HFS_CHECK(!exact_log2_u64(6ULL).has_value());

  HFS_CHECK(checked_add_u32(UINT32_MAX, 1U) == std::nullopt);
  HFS_CHECK(checked_mul_u32(65536U, 65536U) == std::nullopt);
  HFS_CHECK(checked_mul_u32(65535U, 65537U).value() == 4294967295U);

  HFS_CHECK(checked_add_u64(UINT64_MAX, 1ULL) == std::nullopt);
  HFS_CHECK(checked_mul_u64(1ULL << 33U, 1ULL << 32U) == std::nullopt);
  HFS_CHECK(checked_mul_u64(1ULL << 32U, 1ULL << 31U).value() == (1ULL << 63U));

#if defined(__SIZEOF_INT128__)
  const WideU128 max128 = ~static_cast<WideU128>(0);
  HFS_CHECK(checked_add_u128(max128, 1U) == std::nullopt);
  HFS_CHECK(checked_mul_u128(static_cast<WideU128>(1) << 70U,
                             static_cast<WideU128>(1) << 60U) == std::nullopt);
  HFS_CHECK(checked_mul_u128(static_cast<WideU128>(1) << 64U,
                             static_cast<WideU128>(1) << 32U)
                .has_value());
#endif

  HFS_CHECK(checked_ceil_div_u64(0ULL, 4096ULL).value() == 0ULL);
  HFS_CHECK(checked_ceil_div_u64(10ULL, 0ULL) == std::nullopt);
  HFS_CHECK(checked_ceil_div_u64(UINT64_MAX, 1ULL).value() == UINT64_MAX);
  HFS_CHECK(checked_ceil_div_u64(UINT64_MAX, UINT64_MAX).value() == 1ULL);

  // V22-GRILL-R2-52 exact integer ceil witness at L = 6 * 2^54 + 1 (where IEEE
  // float64 loses precision!).
  const std::uint64_t big_l = 6ULL * (1ULL << 54U) + 1ULL;
  const auto headroom = checked_target_headroom_bytes(big_l, 6U, 8U, 4096U);
  HFS_CHECK(headroom.has_value());
  const std::uint64_t expected_stripes =
      ((big_l - 1ULL) / (6ULL * 4096ULL)) + 1ULL;
  HFS_CHECK(*headroom == expected_stripes * 8ULL * 4096ULL);

  // Overflowing headroom rejected cleanly instead of wrapping.
  HFS_CHECK(!checked_target_headroom_bytes(UINT64_MAX, 6U, 8U, 4096U));
}

void test_hfpr_v22_golden_and_mutations() {
  static_assert(sizeof(format::w6::HfprV22Wire) == 36U);
  static_assert(format::w6::kHfprV22PayloadSize == 36U);
  static_assert(format::w6::kHfprV22FrameSize == 52U);

  const std::array<std::uint16_t, 2> s_4x4{4U, 4U};
  const std::array<std::uint8_t, 2> p_r5{1U, 1U};
  const auto g4x4_res =
      ProductGeometryDescriptor::from_sides(s_4x4, p_r5, 65536U);
  HFS_CHECK(g4x4_res.has_value());
  const auto& g4x4 = g4x4_res.value();

  // Verify exact domain-separated BLAKE3("HFPR-v2.2\0" || payload[0..36)).
  const Bytes payload = g4x4.encode_payload();
  HFS_CHECK(payload.size() == 36U);
  platform::crypto::Blake3Hasher hasher;
  hasher.update(std::string_view("HFPR-v2.2\0", 10U));
  hasher.update(payload);
  const Digest256 manual_id = hasher.finalize();
  HFS_CHECK(g4x4.geometry_id() == manual_id);

  const std::string expected_golden_hex =
      "d31f05aeb16dae5283015151d0cb574310e9626aa877244a760838161c849d14";
  HFS_CHECK(to_hex(g4x4.geometry_id()) == expected_golden_hex);

#ifdef HFS_REPO_ROOT_DIR
  {
    const std::string gpath = std::string(HFS_REPO_ROOT_DIR) +
                              "/schemas/w6/golden-vectors.v22.schema.json";
    std::ifstream in(gpath);
    HFS_CHECK(in.is_open());
    std::ostringstream ss;
    ss << in.rdbuf();
    HFS_CHECK(ss.str().find(expected_golden_hex) != std::string::npos);
  }
#endif

  const auto framed_res = g4x4.encode_framed();
  HFS_CHECK(framed_res.has_value() && framed_res.value().size() == 52U);
  const auto roundtrip =
      ProductGeometryDescriptor::decode_framed(framed_res.value());
  HFS_CHECK(roundtrip.has_value() && roundtrip.value() == g4x4);

  // Admissible B_shard set {4KiB, 16KiB, 64KiB, 256KiB, 1MiB, 4MiB, 16MiB}.
  for (const std::uint32_t b_ok : kAdmissibleShardBytes) {
    const auto ok_g = ProductGeometryDescriptor::from_sides(s_4x4, p_r5, b_ok);
    HFS_CHECK(ok_g.has_value() && ok_g.value().shard_bytes() == b_ok);
  }
  for (const std::uint32_t b_bad :
       {0U, 512U, 1024U, 2048U, 8192U, 32768U, 131072U, 524288U, 2097152U,
        8388608U, 33554432U, 65535U, UINT32_MAX}) {
    const auto bad_g =
        ProductGeometryDescriptor::from_sides(s_4x4, p_r5, b_bad);
    HFS_CHECK(!bad_g &&
              bad_g.error().code == GeometryErrc::e_invalid_shard_bytes);
  }

  // R-09 negative wire mutation matrix on 52 B framed HFPR.
  const Bytes base_frame = framed_res.value();

  // 1. Truncated frames 0..51 B.
  for (std::size_t len = 0U; len < base_frame.size(); ++len) {
    const auto tr = ProductGeometryDescriptor::decode_framed(
        std::span<const Byte>(base_frame.data(), len));
    HFS_CHECK(!tr && tr.error().code == GeometryErrc::e_wire_corrupt);
  }

  // 2. Trailing byte.
  {
    Bytes trailing = base_frame;
    trailing.push_back(0x00U);
    const auto tr = ProductGeometryDescriptor::decode_framed(trailing);
    HFS_CHECK(!tr && tr.error().code == GeometryErrc::e_wire_corrupt);
  }

  // 3. Corrupt magic & corrupt CRC32C.
  {
    Bytes bad_magic = base_frame;
    bad_magic[3] = 'Z';
    rewrite_frame_crc32c(bad_magic);
    HFS_CHECK(ProductGeometryDescriptor::decode_framed(bad_magic).error().code ==
              GeometryErrc::e_wire_corrupt);

    Bytes bad_crc = base_frame;
    bad_crc.back() ^= 0x80U;
    HFS_CHECK(ProductGeometryDescriptor::decode_framed(bad_crc).error().code ==
              GeometryErrc::e_wire_corrupt);
  }

  // 4. Unsupported versions (2.0, 2.1, 2.3, 1.2).
  for (const auto [maj, minv] :
       std::array<std::pair<Byte, Byte>, 4>{{{2, 0}, {2, 1}, {2, 3}, {1, 2}}}) {
    Bytes bad_ver = base_frame;
    bad_ver[4] = maj;
    bad_ver[5] = 0U;
    bad_ver[6] = minv;
    bad_ver[7] = 0U;
    rewrite_frame_crc32c(bad_ver);
    const auto dv = ProductGeometryDescriptor::decode_framed(bad_ver);
    HFS_CHECK(!dv && dv.error().code == GeometryErrc::e_unsupported_version);
  }

  // 5. Feature lattice rejections (retired bits 6..8, missing bit 9, uncommitted).
  for (unsigned rbit = 6U; rbit <= 8U; ++rbit) {
    auto raw = g4x4.wire();
    raw.required_features |= (1ULL << rbit);
    const auto res = ProductGeometryDescriptor::from_wire_struct(raw);
    HFS_CHECK(!res && res.error().code == GeometryErrc::e_unsupported_feature);
  }
  {
    auto raw_no_praid = g4x4.wire();
    raw_no_praid.required_features = format::w6::kCommunityMask;
    HFS_CHECK(ProductGeometryDescriptor::from_wire_struct(raw_no_praid)
                  .error()
                  .code == GeometryErrc::e_unsupported_feature);

    HFS_CHECK(
        ProductGeometryDescriptor::decode_framed(
            base_frame, format::w6::kFullV22Mask, format::w6::kCommunityMask)
            .error()
            .code == GeometryErrc::e_unsupported_feature);
  }

  // 6. Header field mutations (dimensions, field_id, matrix_id, order_id,
  // noncanonical trailing axis slots, tampered D / N_c).
  {
    Bytes f_dim0 = base_frame;
    f_dim0[12 + 8] = 0U;
    rewrite_frame_crc32c(f_dim0);
    HFS_CHECK(ProductGeometryDescriptor::decode_framed(f_dim0).error().code ==
              GeometryErrc::e_invalid_header_field);

    Bytes f_dim7 = base_frame;
    f_dim7[12 + 8] = 7U;
    rewrite_frame_crc32c(f_dim7);
    const auto r_dim7 = ProductGeometryDescriptor::decode_framed(f_dim7);
    HFS_CHECK(!r_dim7 && r_dim7.error().code == GeometryErrc::e_dimension_limit &&
              to_advisor_code(r_dim7.error().code) == "E_DIMENSION_LIMIT");

    for (std::size_t off : {9U, 10U, 11U}) {
      Bytes f_hdr = base_frame;
      f_hdr[12 + off] = 2U;
      rewrite_frame_crc32c(f_hdr);
      HFS_CHECK(ProductGeometryDescriptor::decode_framed(f_hdr).error().code ==
                GeometryErrc::e_invalid_header_field);
    }

    Bytes f_noncanon_bits = base_frame;
    f_noncanon_bits[12 + 12 + 2] = 1U;
    rewrite_frame_crc32c(f_noncanon_bits);
    HFS_CHECK(
        ProductGeometryDescriptor::decode_framed(f_noncanon_bits).error().code ==
        GeometryErrc::e_noncanonical);

    Bytes f_noncanon_par = base_frame;
    f_noncanon_par[12 + 18 + 5] = 1U;
    rewrite_frame_crc32c(f_noncanon_par);
    HFS_CHECK(
        ProductGeometryDescriptor::decode_framed(f_noncanon_par).error().code ==
        GeometryErrc::e_noncanonical);

    Bytes f_bad_d = base_frame;
    f_bad_d[12 + 28] = 10U;
    rewrite_frame_crc32c(f_bad_d);
    HFS_CHECK(ProductGeometryDescriptor::decode_framed(f_bad_d).error().code ==
              GeometryErrc::e_invalid_header_field);

    Bytes f_bad_n = base_frame;
    f_bad_n[12 + 32] = 15U;
    rewrite_frame_crc32c(f_bad_n);
    HFS_CHECK(ProductGeometryDescriptor::decode_framed(f_bad_n).error().code ==
              GeometryErrc::e_invalid_header_field);
  }
}

void test_axis_bounds_empty_axis_replication_and_overflow() {
  // V22-GRILL-R2-01: (256, 1) RAID-5 -> k_0 = 255 is VALID over GF(2^8) pure XOR!
  {
    const std::uint16_t s1[1] = {256U};
    const std::uint8_t p1[1] = {1U};
    const auto g256_r5 = ProductGeometryDescriptor::from_sides(s1, p1, 65536U);
    HFS_CHECK(g256_r5.has_value());
    HFS_CHECK(g256_r5.value().axis(0).data_k == 255U);
    HFS_CHECK(g256_r5.value().axis(0).width_s == 256U);
    HFS_CHECK(g256_r5.value().metrics().data_positions == 255U);
    HFS_CHECK(g256_r5.value().metrics().total_positions == 256U);
    HFS_CHECK(g256_r5.value().metrics().d_min == 2U);
    HFS_CHECK(g256_r5.value().metrics().f_any == 1U);
    HFS_CHECK(g256_r5.value().metrics().r_repair == 255U);
    HFS_CHECK(!g256_r5.value().metrics().has_replication_axis);
  }

  // V22-GRILL-R2-01: (256, 2) RAID-6 -> k_0 = 254 is VALID over GF(2^8) P+Q!
  {
    const std::uint16_t s1[1] = {256U};
    const std::uint8_t p1[1] = {2U};
    const auto g256_r6 = ProductGeometryDescriptor::from_sides(s1, p1, 65536U);
    HFS_CHECK(g256_r6.has_value());
    HFS_CHECK(g256_r6.value().axis(0).data_k == 254U);
    HFS_CHECK(g256_r6.value().metrics().data_positions == 254U);
    HFS_CHECK(g256_r6.value().metrics().total_positions == 256U);
    HFS_CHECK(g256_r6.value().metrics().d_min == 3U);
    HFS_CHECK(g256_r6.value().metrics().f_any == 2U);
    HFS_CHECK(g256_r6.value().metrics().r_repair == 254U);
    const ExactRatioU64 exp_eta{127ULL, 128ULL};
    const ExactRatioU64 exp_wa{128ULL, 127ULL};
    HFS_CHECK(g256_r6.value().metrics().eta_exact == exp_eta);
    HFS_CHECK(g256_r6.value().metrics().wa_cold_exact == exp_wa);
  }

  // Reject s_i > 256 (b_i > 8) with E_GF_WIDTH.
  for (const std::uint16_t s_wide : {257U, 512U, 1024U}) {
    const std::uint16_t sw[1] = {s_wide};
    const std::uint8_t pw[1] = {1U};
    const auto res = ProductGeometryDescriptor::from_sides(sw, pw);
    HFS_CHECK(!res && res.error().code == GeometryErrc::e_gf_width &&
              to_advisor_code(res.error().code) == "E_GF_WIDTH");
  }
  {
    const std::uint8_t b9[1] = {9U};
    const std::uint8_t pw[1] = {1U};
    const auto res = ProductGeometryDescriptor::from_axis_bits(b9, pw);
    HFS_CHECK(!res && res.error().code == GeometryErrc::e_gf_width);
  }

  // Reject s_i = 2, p_i = 2 with E_EMPTY_AXIS!
  {
    const std::uint16_t s2[2] = {4U, 2U};
    const std::uint8_t p_empty[2] = {1U, 2U};
    const auto res = ProductGeometryDescriptor::from_sides(s2, p_empty);
    HFS_CHECK(!res && res.error().code == GeometryErrc::e_empty_axis &&
              to_advisor_code(res.error().code) == "E_EMPTY_AXIS" &&
              to_topology_rejection_code(res.error().code) ==
                  TopologyRejectionCode::e_empty_axis);
  }

  // Label s_i = 2, p_i = 1 explicitly as replication axis (1+1 / "5(repl)").
  {
    const std::uint16_t s_repl[2] = {4U, 2U};
    const std::uint8_t p_repl[2] = {1U, 1U};
    const auto gr = ProductGeometryDescriptor::from_sides(s_repl, p_repl);
    HFS_CHECK(gr.has_value());
    HFS_CHECK(!gr.value().axis(0).replication_axis);
    HFS_CHECK(gr.value().axis(0).protection_kind ==
              AxisProtectionKind::raid5_xor);
    HFS_CHECK(gr.value().axis(1).replication_axis);
    HFS_CHECK(gr.value().axis(1).protection_kind ==
              AxisProtectionKind::raid5_replication_1p1);
    HFS_CHECK(gr.value().metrics().has_replication_axis);
    HFS_CHECK(gr.value().geometry_label() == "4x2");
    HFS_CHECK(gr.value().raid_axes_label() == "5/5(repl)");
    HFS_CHECK(gr.value().metrics().data_positions == 3U);
    HFS_CHECK(gr.value().metrics().total_positions == 8U);
    HFS_CHECK(gr.value().metrics().d_min == 4U);
    HFS_CHECK(gr.value().metrics().f_any == 3U);
    HFS_CHECK(gr.value().metrics().r_repair == 1U);
  }

  // Reject non-power-of-two s_i in HFPR Product RAID.
  for (const std::uint16_t s_np2 : {3U, 5U, 6U, 7U, 10U, 12U, 24U, 255U}) {
    const std::uint16_t sn[1] = {s_np2};
    const std::uint8_t pn[1] = {1U};
    const auto res = ProductGeometryDescriptor::from_sides(sn, pn);
    HFS_CHECK(!res && res.error().code == GeometryErrc::e_not_power_of_two &&
              to_advisor_code(res.error().code) == "E_NOT_POWER_OF_TWO");
  }

  // Reject 32-bit position counter overflow on 256^4 (2^32) and 256^6 (2^48).
  {
    const std::array<std::uint16_t, 4> s_256_4{256U, 256U, 256U, 256U};
    const std::array<std::uint8_t, 4> p_4{1U, 1U, 1U, 1U};
    const auto ov4 = ProductGeometryDescriptor::from_sides(s_256_4, p_4);
    HFS_CHECK(!ov4 && ov4.error().code == GeometryErrc::e_overflow);

    const std::array<std::uint8_t, 6> b_8_6{8U, 8U, 8U, 8U, 8U, 8U};
    const std::array<std::uint8_t, 6> p_6{2U, 2U, 2U, 2U, 2U, 2U};
    const auto ov6 = ProductGeometryDescriptor::from_axis_bits(b_8_6, p_6);
    HFS_CHECK(!ov6 && ov6.error().code == GeometryErrc::e_overflow);
  }
}

void test_disjoint_logical_vs_physical_indexing() {
  // V22-GRILL-R2-03 mandatory witness: 4x4 RAID-5, (0, 1) -> data_index=3,
  // flat_index=4 (NOT 3, which is (3, 0) parity!).
  const std::array<std::uint16_t, 2> s_4x4{4U, 4U};
  const std::array<std::uint8_t, 2> p_r5{1U, 1U};
  const auto g =
      ProductGeometryDescriptor::from_sides(s_4x4, p_r5, 4096U).value();

  const Coord6 c01{0U, 1U, 0U, 0U, 0U, 0U};
  HFS_CHECK(data_index(g, c01).value() == 3U);
  HFS_CHECK(flat_index(g, c01).value() == 4U);
  HFS_CHECK(coord_from_data_index(g, 3U).value() == c01);
  HFS_CHECK(data_index_to_flat_index(g, 3U).value() == 4U);
  HFS_CHECK(is_data_coord(g, c01).value() == true);

  // Physical flat_index = 3 is (3, 0), which is axis-0 P parity!
  const Coord6 c30{3U, 0U, 0U, 0U, 0U, 0U};
  HFS_CHECK(coord_from_flat_index(g, 3U).value() == c30);
  HFS_CHECK(is_data_coord(g, c30).value() == false);
  HFS_CHECK(g.flat_index_to_data_index(3U).value() == std::nullopt);
  HFS_CHECK(g.classify_coord(c30).value().parity_intersection_degree == 1U);
  HFS_CHECK(g.classify_coord(c30).value().axis_roles[0] ==
            AxisSymbolRole::parity_p);

  // Physical flat_index = 15 is (3, 3), which is PP parity-of-parity!
  const Coord6 c33{3U, 3U, 0U, 0U, 0U, 0U};
  HFS_CHECK(coord_from_flat_index(g, 15U).value() == c33);
  HFS_CHECK(g.classify_coord(c33).value().parity_intersection_degree == 2U);

  // Logical byte offset 3 * 4096 + 123 maps to data_index=3, flat_index=4!
  const auto loc = g.locate_logical_byte(3ULL * 4096ULL + 123ULL).value();
  HFS_CHECK(loc.data_index == 3U && loc.flat_index == 4U && loc.coord == c01 &&
            loc.shard_byte_offset == 123U);
  HFS_CHECK(!g.locate_logical_byte(9ULL * 4096ULL).has_value());

  // Out-of-range & noncanonical coordinate rejection.
  HFS_CHECK(data_index(g, c30).error().code ==
            GeometryErrc::e_coord_out_of_range);
  HFS_CHECK(flat_index(g, Coord6{4U, 0U, 0U, 0U, 0U, 0U}).error().code ==
            GeometryErrc::e_coord_out_of_range);
  HFS_CHECK(data_index(g, Coord6{0U, 0U, 1U, 0U, 0U, 0U}).error().code ==
            GeometryErrc::e_noncanonical);
  HFS_CHECK(flat_index(g, Coord6{0U, 0U, 0U, 0U, 0U, 1U}).error().code ==
            GeometryErrc::e_noncanonical);
  HFS_CHECK(coord_from_data_index(g, 9U).error().code ==
            GeometryErrc::e_index_out_of_range);
  HFS_CHECK(coord_from_flat_index(g, 16U).error().code ==
            GeometryErrc::e_index_out_of_range);

  // Exhaustive bijection & fiber-partition check on a mixed 6D geometry
  // (4 x 2 x 4 x 2 x 4 x 4, parities 1, 1, 2, 1, 2, 1 -> N_c = 1024, D = 54).
  const std::array<std::uint16_t, 6> s6{4U, 2U, 4U, 2U, 4U, 4U};
  const std::array<std::uint8_t, 6> p6{1U, 1U, 2U, 1U, 2U, 1U};
  const auto g6 =
      ProductGeometryDescriptor::from_sides(s6, p6, 16384U).value();
  HFS_CHECK(g6.data_positions() == 3U * 1U * 2U * 1U * 2U * 3U);
  HFS_CHECK(g6.total_positions() == 1024U);

  std::set<std::uint32_t> mapped_data_flats;
  for (std::uint32_t d = 0U; d != g6.data_positions(); ++d) {
    const Coord6 x = coord_from_data_index(g6, d).value();
    HFS_CHECK(data_index(g6, x).value() == d);
    HFS_CHECK(is_data_coord(g6, x).value());
    const std::uint32_t f = data_index_to_flat_index(g6, d).value();
    HFS_CHECK(flat_index(g6, x).value() == f);
    HFS_CHECK(g6.flat_index_to_data_index(f).value() == d);
    mapped_data_flats.insert(f);
  }
  HFS_CHECK(mapped_data_flats.size() == g6.data_positions());

  std::uint32_t data_count_in_flat = 0U;
  std::uint32_t high_order_pop_count = 0U;
  for (std::uint32_t f = 0U; f != g6.total_positions(); ++f) {
    const Coord6 y = coord_from_flat_index(g6, f).value();
    HFS_CHECK(flat_index(g6, y).value() == f);
    const auto cls = g6.classify_coord(y).value();
    if (cls.is_systematic_data) {
      ++data_count_in_flat;
      HFS_CHECK(mapped_data_flats.count(f) == 1U);
    } else {
      HFS_CHECK(g6.flat_index_to_data_index(f).value() == std::nullopt);
      if (cls.parity_intersection_degree >= 2U) {
        ++high_order_pop_count;
      }
    }
  }
  HFS_CHECK(data_count_in_flat == g6.data_positions());
  HFS_CHECK(high_order_pop_count > 0U);

  // Verify every axis 0..5 partitions all 1,024 physical slots into disjoint
  // lines of length s_{axis}.
  const Coord6 full_limits{4U, 2U, 4U, 2U, 4U, 4U};
  for (std::uint8_t ax = 0U; ax != 6U; ++ax) {
    const auto fibers = g6.enumerate_axis_fibers(ax, full_limits).value();
    HFS_CHECK(fibers.size() == 1024U / s6[ax]);
    std::vector<std::uint8_t> seen(1024U, 0U);
    for (const auto& line : fibers) {
      HFS_CHECK(line.size() == s6[ax]);
      for (std::size_t t = 0U; t != line.size(); ++t) {
        HFS_CHECK(line[t] < 1024U && seen[line[t]] == 0U);
        seen[line[t]] = 1U;
        const Coord6 cy = coord_from_flat_index(g6, line[t]).value();
        HFS_CHECK(cy[ax] == t);
      }
    }
    HFS_CHECK(std::all_of(seen.begin(), seen.end(),
                          [](std::uint8_t v) { return v == 1U; }));
  }
}

void test_exact_4096_landmarks_and_reference_geometries() {
  struct LandmarkCase {
    std::vector<std::uint16_t> sides;
    std::vector<std::uint8_t> parities;
    std::uint32_t exp_d;
    std::uint32_t exp_nc;
    ExactRatioU64 exp_eta;
    ExactRatioU64 exp_wa;
    double exp_wa_3dec;
    std::uint32_t exp_dmin;
    std::uint32_t exp_fany;
    std::uint16_t exp_rrepair;
  };

  const std::vector<LandmarkCase> cases = {
      // 1. 4^6 RAID-5: D=729, N_c=4096, WA_cold=4096/729=5.618655..., d_min=64
      {{4, 4, 4, 4, 4, 4},
       {1, 1, 1, 1, 1, 1},
       729U,
       4096U,
       {729ULL, 4096ULL},
       {4096ULL, 729ULL},
       5.619,
       64U,
       63U,
       3U},
      // 2. 8^4 RAID-5: D=2401, N_c=4096, WA_cold=4096/2401=1.705955..., d_min=16
      {{8, 8, 8, 8},
       {1, 1, 1, 1},
       2401U,
       4096U,
       {2401ULL, 4096ULL},
       {4096ULL, 2401ULL},
       1.706,
       16U,
       15U,
       7U},
      // 3. 8^4 RAID-6: D=1296, N_c=4096, WA_cold=4096/1296=256/81=3.160493..., d_min=81
      {{8, 8, 8, 8},
       {2, 2, 2, 2},
       1296U,
       4096U,
       {81ULL, 256ULL},
       {256ULL, 81ULL},
       3.160,
       81U,
       80U,
       6U},
      // 4. 16^3 RAID-6: D=2744, N_c=4096, WA_cold=4096/2744=512/343=1.492711..., d_min=27
      {{16, 16, 16},
       {2, 2, 2},
       2744U,
       4096U,
       {343ULL, 512ULL},
       {512ULL, 343ULL},
       1.493,
       27U,
       26U,
       14U},
      // Additional spec §3.3 reference table rows:
      {{8}, {1}, 7U, 8U, {7ULL, 8ULL}, {8ULL, 7ULL}, 1.143, 2U, 1U, 7U},
      {{8}, {2}, 6U, 8U, {3ULL, 4ULL}, {4ULL, 3ULL}, 1.333, 3U, 2U, 6U},
      {{4, 4},
       {1, 1},
       9U,
       16U,
       {9ULL, 16ULL},
       {16ULL, 9ULL},
       1.778,
       4U,
       3U,
       3U},
      {{4, 4},
       {1, 2},
       6U,
       16U,
       {3ULL, 8ULL},
       {8ULL, 3ULL},
       2.667,
       6U,
       5U,
       2U},
      {{4, 4},
       {2, 2},
       4U,
       16U,
       {1ULL, 4ULL},
       {4ULL, 1ULL},
       4.000,
       9U,
       8U,
       2U},
      {{8, 8},
       {1, 1},
       49U,
       64U,
       {49ULL, 64ULL},
       {64ULL, 49ULL},
       1.306,
       4U,
       3U,
       7U},
      {{8, 8},
       {1, 2},
       42U,
       64U,
       {21ULL, 32ULL},
       {32ULL, 21ULL},
       1.524,
       6U,
       5U,
       6U},
      {{8, 8},
       {2, 2},
       36U,
       64U,
       {9ULL, 16ULL},
       {16ULL, 9ULL},
       1.778,
       9U,
       8U,
       6U},
      {{4, 4, 4},
       {1, 1, 1},
       27U,
       64U,
       {27ULL, 64ULL},
       {64ULL, 27ULL},
       2.370,
       8U,
       7U,
       3U},
  };

  for (const auto& tc : cases) {
    const auto g =
        ProductGeometryDescriptor::from_sides(tc.sides, tc.parities).value();
    const auto& m = g.metrics();
    HFS_CHECK(m.data_positions == tc.exp_d);
    HFS_CHECK(m.total_positions == tc.exp_nc);
    HFS_CHECK(m.parity_positions == tc.exp_nc - tc.exp_d);
    HFS_CHECK(m.eta_exact == tc.exp_eta);
    HFS_CHECK(m.wa_cold_exact == tc.exp_wa);
    HFS_CHECK(std::fabs(m.wa_cold - tc.exp_wa.to_double()) < 1e-12);
    HFS_CHECK(std::fabs(std::round(m.wa_cold * 1000.0) / 1000.0 -
                        tc.exp_wa_3dec) < 1e-9);
    HFS_CHECK(m.d_min == tc.exp_dmin);
    HFS_CHECK(m.s_min == tc.exp_dmin);
    HFS_CHECK(m.f_any == tc.exp_fany);
    HFS_CHECK(m.r_repair == tc.exp_rrepair);
    // Anti-pattern #3: for d >= 2, F_any is strictly less than total parity P!
    if (tc.sides.size() >= 2U) {
      HFS_CHECK(m.f_any < m.parity_positions);
    }
  }
}

void test_edition_policy_and_legacy_continuity() {
  // R-08 Community 2..4-node plain 1D RAID-5 pre-M-050 defaults:
  {
    const auto c2 = resolve_community_protection(2ULL).value();
    HFS_CHECK(c2.tier == ProtectionLineageTier::community_rep2);
    HFS_CHECK(c2.k_data == 1U && c2.m_parity == 1U);
    HFS_CHECK(c2.raft_voters == 3U && c2.witness_voters == 1U);
    HFS_CHECK(c2.required_feature_mask == format::w6::kCommunityMask);
    HFS_CHECK(c2.eta_exact == (ExactRatioU64{1ULL, 2ULL}));
    HFS_CHECK(c2.wa_cold_exact == (ExactRatioU64{2ULL, 1ULL}));
    HFS_CHECK(c2.f_any == 1U && c2.r_repair == 1U &&
              c2.protection_label == "REP2");

    const auto c3 = resolve_community_protection(3ULL).value();
    HFS_CHECK(c3.tier == ProtectionLineageTier::community_plain_raid5_1d);
    HFS_CHECK(c3.k_data == 2U && c3.m_parity == 1U);
    HFS_CHECK(c3.eta_exact == (ExactRatioU64{2ULL, 3ULL}));
    HFS_CHECK(c3.wa_cold_exact == (ExactRatioU64{3ULL, 2ULL}));
    HFS_CHECK(c3.f_any == 1U && c3.r_repair == 2U);

    // 4 hosts x 24 NVMe SSDs = 4 independent host domains (NOT 96 hosts!).
    const auto c4 = resolve_community_protection(4ULL, 24U).value();
    HFS_CHECK(c4.tier == ProtectionLineageTier::community_plain_raid5_1d);
    HFS_CHECK(c4.independent_host_domains == 4U);
    HFS_CHECK(c4.k_data == 3U && c4.m_parity == 1U);
    HFS_CHECK(c4.raft_voters == 3U && c4.non_voting_storage_nodes == 1U);
    HFS_CHECK(c4.eta_exact == (ExactRatioU64{3ULL, 4ULL}));
    HFS_CHECK(c4.wa_cold_exact == (ExactRatioU64{4ULL, 3ULL}));
    HFS_CHECK(c4.f_any == 1U && c4.r_repair == 3U);

    // HFS-C-0060 compatibility: explicit pre-existing HFSP v2.0 RAID-6 (2+2).
    const auto c4_r6 =
        resolve_community_protection(4ULL, 1U, true, false, 2U).value();
    HFS_CHECK(c4_r6.tier ==
              ProtectionLineageTier::community_legacy_hfsp_compat);
    HFS_CHECK(c4_r6.k_data == 2U && c4_r6.m_parity == 2U && c4_r6.f_any == 2U);

    // Community rejections: >4 nodes -> E_EDITION_LIMIT, colocation -> E_NODE_COLOCATION.
    HFS_CHECK(resolve_community_protection(5ULL).error().code ==
              GeometryErrc::e_edition_limit);
    HFS_CHECK(resolve_community_protection(8ULL).error().code ==
              GeometryErrc::e_edition_limit);
    HFS_CHECK(resolve_community_protection(4ULL, 24U, true, true).error().code ==
              GeometryErrc::e_node_colocation);
    HFS_CHECK(
        resolve_community_protection(4ULL, 1U, true, false, std::nullopt, 5U)
            .error()
            .code == GeometryErrc::e_quorum_unavailable);
  }

  // Community attempting HFPR v2.2 Product RAID -> E_EDITION_LIMIT.
  {
    const std::uint16_t s_4[1] = {4U};
    const std::uint8_t p_1[1] = {1U};
    EditionGeometryPolicyInput req{};
    req.edition = EditionKind::community;
    req.storage_nodes = 4ULL;
    req.requested_cell_geometry =
        ProductGeometryDescriptor::from_sides(s_4, p_1).value();
    const auto res = evaluate_edition_geometry_policy(req);
    HFS_CHECK(!res && res.error().code == GeometryErrc::e_edition_limit &&
              to_advisor_code(res.error().code) == "E_EDITION_LIMIT");
  }

  // R-08 Legacy Enterprise 5..7-node 1D EC continuity (V22-GRILL-R2-65).
  for (std::uint64_t n = 5ULL; n <= 7ULL; ++n) {
    EditionGeometryPolicyInput strict_req{};
    strict_req.edition = EditionKind::enterprise;
    strict_req.storage_nodes = n;
    strict_req.allow_legacy_1d = false;
    HFS_CHECK(evaluate_edition_geometry_policy(strict_req).error().code ==
              GeometryErrc::e_not_power_of_two);

    EditionGeometryPolicyInput leg_req = strict_req;
    leg_req.allow_legacy_1d = true;
    leg_req.has_monorepo_forge = true;
    const auto leg_ok = evaluate_edition_geometry_policy(leg_req);
    HFS_CHECK(leg_ok.has_value());
    HFS_CHECK(leg_ok.value().tier ==
              ProtectionLineageTier::enterprise_legacy_1d_ec);
    HFS_CHECK(!leg_ok.value().uses_hfpr_v22);
    HFS_CHECK(leg_ok.value().required_feature_mask ==
              format::w6::kForgeCollabMask);
    HFS_CHECK(leg_ok.value().legacy_enterprise_options.size() ==
              (n == 5ULL ? 1U : 2U));
    HFS_CHECK(leg_ok.value().legacy_enterprise_options[0].spare_nodes ==
              n - 5ULL);
    if (n >= 6ULL) {
      HFS_CHECK(leg_ok.value().legacy_enterprise_options[1].k_data == 4U &&
                leg_ok.value().legacy_enterprise_options[1].m_parity == 2U &&
                leg_ok.value().legacy_enterprise_options[1].spare_nodes ==
                    n - 6ULL);
    }
  }

  // Enterprise Single-Cell & Multi-Cell Federation (8 .. 2^K).
  {
    // Reject cell < 8 (e.g. 4-node 1D HFPR) as an Enterprise Product-RAID cell.
    const std::uint16_t s4[1] = {4U};
    const std::uint8_t p1[1] = {1U};
    const auto g4 = ProductGeometryDescriptor::from_sides(s4, p1).value();
    HFS_CHECK(validate_enterprise_product_cell(g4).code ==
              GeometryErrc::e_not_power_of_two);

    // Reject single-cell > 65,536 (e.g. 256 x 256 x 2 = 131,072 -> B=17 > 16)
    // with E_STRIPE_TOO_LARGE!
    const std::uint16_t s_big[3] = {256U, 256U, 2U};
    const std::uint8_t p_big[3] = {2U, 2U, 1U};
    const auto g_big =
        ProductGeometryDescriptor::from_sides(s_big, p_big).value();
    const auto big_err = validate_enterprise_product_cell(g_big);
    HFS_CHECK(big_err.code == GeometryErrc::e_stripe_too_large &&
              to_advisor_code(big_err.code) == "E_STRIPE_TOO_LARGE");

    // Signed M-055 qualification ceiling check.
    const std::uint16_t s_64[2] = {8U, 8U};
    const std::uint8_t p_64[2] = {1U, 2U};
    const auto g_64 = ProductGeometryDescriptor::from_sides(s_64, p_64).value();
    HFS_CHECK(validate_enterprise_product_cell(g_64, 32ULL, true).code ==
              GeometryErrc::e_unqualified_profile);
    HFS_CHECK(validate_enterprise_product_cell(g_64, 64ULL, true).ok());

    // Federated 1,025-node fleet = 16 x 64-node cells + 1 spare node + Forge +
    // CELL_MOVE -> exact full v2.2 mask 0x0E3F!
    EditionGeometryPolicyInput fed{};
    fed.edition = EditionKind::enterprise;
    fed.storage_nodes = 1025ULL;
    fed.requested_cell_geometry = g_64;
    fed.requested_cell_count = 16ULL;
    fed.has_monorepo_forge = true;
    fed.has_online_switch = true;
    fed.has_cell_move = true;
    const auto fed_verdict = evaluate_edition_geometry_policy(fed).value();
    HFS_CHECK(fed_verdict.tier ==
              ProtectionLineageTier::enterprise_federated_product_raid);
    HFS_CHECK(fed_verdict.active_cells == 16ULL &&
              fed_verdict.cell_nodes == 64U && fed_verdict.spare_nodes == 1ULL);
    HFS_CHECK(fed_verdict.raft_voters_per_group == 5U);
    HFS_CHECK(fed_verdict.required_feature_mask == format::w6::kFullV22Mask);
    HFS_CHECK(!fed_verdict.cross_cell_failure_durability);

    // Reject invalid Raft voter size (e.g. 4 or 64 voters).
    EditionGeometryPolicyInput bad_voters = fed;
    bad_voters.raft_voters = 64U;
    HFS_CHECK(evaluate_edition_geometry_policy(bad_voters).error().code ==
              GeometryErrc::e_quorum_unavailable);
  }
}

void test_multithreaded_concurrent_indexing() {
  const std::array<std::uint16_t, 3> sides{8U, 8U, 4U};
  const std::array<std::uint8_t, 3> pars{1U, 2U, 1U};
  const auto shared_geom =
      ProductGeometryDescriptor::from_sides(sides, pars, 65536U).value();

  std::vector<std::thread> workers;
  workers.reserve(4U);
  for (unsigned tid = 0U; tid != 4U; ++tid) {
    workers.emplace_back([&shared_geom, tid]() {
      const Bytes wire = shared_geom.encode_framed().value();
      const auto decoded = ProductGeometryDescriptor::decode_framed(wire).value();
      HFS_CHECK(decoded == shared_geom);
      for (std::uint32_t d = tid; d < shared_geom.data_positions(); d += 4U) {
        const Coord6 x = shared_geom.coord_from_data_index(d).value();
        const std::uint32_t f = shared_geom.data_index_to_flat_index(d).value();
        HFS_CHECK(shared_geom.flat_index(x).value() == f);
        HFS_CHECK(shared_geom.flat_index_to_data_index(f).value() == d);
      }
    });
  }
  for (auto& th : workers) {
    th.join();
  }
}

}  // namespace

int main() {
  test_checked_wide_arithmetic();
  test_hfpr_v22_golden_and_mutations();
  test_axis_bounds_empty_axis_replication_and_overflow();
  test_disjoint_logical_vs_physical_indexing();
  test_exact_4096_landmarks_and_reference_geometries();
  test_edition_policy_and_legacy_continuity();
  test_multithreaded_concurrent_indexing();
  std::cout << "HRAID-001 geometry_and_edition_test: ALL CHECKS PASSED\n";
  return 0;
}
