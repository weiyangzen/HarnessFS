#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/platform/ports/w6/ports_w6.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::format;
using namespace harnessfs::format::w6;

#define HFS_CHECK(cond)                                                                             \
  do {                                                                                              \
    if (!(cond)) {                                                                                  \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
      std::abort();                                                                                 \
    }                                                                                               \
  } while (false)

Uuid make_uuid(Byte tag) {
  Uuid u{};
  for (std::size_t i = 0; i != u.size(); ++i) u[i] = static_cast<Byte>(tag + i);
  return u;
}
Digest256 make_digest(Byte tag) {
  Digest256 d{};
  for (std::size_t i = 0; i != d.size(); ++i) d[i] = static_cast<Byte>(tag + i * 3U + 1U);
  return d;
}
std::array<Byte, 32> make_seed(Byte tag) {
  std::array<Byte, 32> s{};
  for (std::size_t i = 0; i != s.size(); ++i) s[i] = static_cast<Byte>(tag ^ static_cast<Byte>(0x5AU + i * 7U));
  return s;
}
Bytes str_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()), reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}
std::string to_hex(std::span<const Byte> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2U);
  for (const Byte b : data) { out.push_back(kHex[(b >> 4U) & 0x0FU]); out.push_back(kHex[b & 0x0FU]); }
  return out;
}
void rewrite_frame_crc(Bytes& framed) {
  HFS_CHECK(framed.size() >= 16U);
  const std::uint32_t crc = platform::crypto::crc32c(std::span<const Byte>(framed.data(), framed.size() - 4U));
  for (unsigned i = 0; i != 4; ++i) framed[framed.size() - 4U + i] = static_cast<Byte>((crc >> (i * 8U)) & 0xFFU);
}

void test_fixed_wire_sizes_and_offsets() {
  static_assert(sizeof(HfgpV21WireFixed) == 320 && sizeof(PhysicalLayoutRetireExtWire) == 56);
  static_assert(sizeof(QuorumCertV21WireHeader) == 200 && sizeof(QuorumCertSignerWireEntry) == 81);
  static_assert(sizeof(HfprV22Wire) == 36 && sizeof(HfpxV22Wire) == 368 && sizeof(HfwrV22Wire) == 260);
  static_assert(sizeof(HfptV22Wire) == 400 && sizeof(CertifiedRootTxnV2Wire) == 312);
  static_assert(sizeof(HfevV21UnsignedSeq0Wire) == 229 && sizeof(HfevV21UnsignedSeqNWire) == 261);
  static_assert(sizeof(HfdtHeaderWire) == 12 && sizeof(HfdtBranchWire) == 78);

  ProductStripeLayoutV22 px{
      kProductRaidV22Version, kProductOnlyMask, make_uuid(0x10), make_digest(0x20), make_uuid(0x30),
      HfpxContainerKind::single_object, {}, make_digest(0x40), 0x0102030405060708ULL, 0x1112131415161718ULL,
      0x2122232425262728ULL, 65536ULL, 0x3132333435363738ULL, 0x4142434445464748ULL, 0x5152535455565758ULL,
      0x6162636465666768ULL, make_digest(0x50), make_digest(0x60), {}, make_digest(0x70), make_digest(0x80), make_digest(0x90)};
  const auto px_frame = encode_hfpx_v22(px);
  HFS_CHECK(px_frame.has_value() && px_frame.value().size() == 384U);
  const auto px_pay = std::span<const Byte>(px_frame.value()).subspan(12U, 368U);
  HFS_CHECK(detail::read_u64(px_pay, offsetof(HfpxV22Wire, authority_epoch)) == px.authority_epoch);
  HFS_CHECK(detail::read_u64(px_pay, offsetof(HfpxV22Wire, allocation_gen)) == px.allocation_gen);
  HFS_CHECK(std::equal(px.membership_root.begin(), px.membership_root.end(), px_pay.begin() + offsetof(HfpxV22Wire, membership_root)));

  ProductTransitionPlanV22 pt{
      kProductRaidV22Version, kProductSwitchFederationMask, make_uuid(0x11), make_digest(0x21), make_uuid(0x31),
      make_uuid(0x41), make_uuid(0x51), HfptOperation::cell_move, HfptPhase::planned, {}, 0xAABBCCDDEEFF0011ULL,
      0x1122334455667788ULL, 7ULL, 8ULL, 100ULL, 150ULL, 1ULL, 1048576ULL, make_digest(0x61), make_digest(0x71),
      make_digest(0x81), {}, {}, make_digest(0x91), {}};
  const auto pt_frame = encode_hfpt_v22(pt);
  HFS_CHECK(pt_frame.has_value() && pt_frame.value().size() == 416U);
  const auto pt_pay = std::span<const Byte>(pt_frame.value()).subspan(12U, 400U);
  HFS_CHECK(std::equal(pt.target_cell_uuid.begin(), pt.target_cell_uuid.end(), pt_pay.begin() + offsetof(HfptV22Wire, target_cell_uuid)));
  HFS_CHECK(detail::read_u64(pt_pay, offsetof(HfptV22Wire, reservation_token)) == pt.reservation_token);
  HFS_CHECK(detail::read_u64(pt_pay, offsetof(HfptV22Wire, directory_epoch)) == pt.directory_epoch);

  CollabEventUnsignedV21 ev0{HfevEventKind::mr_created, 2, make_uuid(0xA5), make_uuid(0xB5), make_digest(0xC5),
                             3, make_digest(0xD5), 0, std::nullopt, make_digest(0xE5), 2, make_digest(0xF5),
                             make_digest(0x15), 1700000000000000000ULL};
  const auto ev0_bytes = encode_hfev_unsigned_body_v21(ev0);
  HFS_CHECK(ev0_bytes.has_value() && ev0_bytes.value().size() == 229U);
  HFS_CHECK(std::equal(ev0.origin_cluster_uuid.begin(), ev0.origin_cluster_uuid.end(), ev0_bytes.value().begin() + 4));

  CollabEventUnsignedV21 ev1 = ev0;
  ev1.stream_sequence = 1; ev1.previous_event = make_digest(0x77);
  const auto ev1_bytes = encode_hfev_unsigned_body_v21(ev1);
  HFS_CHECK(ev1_bytes.has_value() && ev1_bytes.value().size() == 261U);
  HFS_CHECK(std::equal(ev1.origin_cluster_uuid.begin(), ev1.origin_cluster_uuid.end(), ev1_bytes.value().begin() + 4));
}

void test_feature_lattice_and_65536_opcodes() {
  HFS_CHECK(kCommunityMask == 0x000FULL && kWave6GcMandateMask == 0x0E30ULL);
  HFS_CHECK(kRetiredFeatureMask == 0x01C0ULL && kFullV22Mask == 0x0E3FULL);
  HFS_CHECK(!is_hfgp_v21_mandated(kCommunityMask) && is_hfgp_v21_mandated(kForgeDagMask));
  HFS_CHECK(is_hfgp_v21_mandated(kProductOnlyMask) && !is_hfgp_v21_mandated(kProductOnlyMask | (1ULL << 6U)));

  for (unsigned b = 6; b <= 8; ++b) {
    const std::uint64_t bad = kCommunityMask | (1ULL << b);
    HFS_CHECK(!feature_implications_satisfied(bad));
    HFS_CHECK(validate_feature_lattice(bad, kFullV22Mask, kFullV22Mask).code == FormatErrc::unsupported_feature);
  }
  HFS_CHECK(!feature_implications_satisfied(kSignedCollaborationFeature | kCommunityMask));
  HFS_CHECK(!feature_implications_satisfied(kOnlineGeometryTransitionFeature | kCommunityMask));
  HFS_CHECK(!feature_implications_satisfied(kMultiCellFederationFeature | kCommunityMask));

  Wave6FeatureActivationCasV22 cas{kCommunityMask, kProductRaidFeature, 1, Wave6ActivationState::activation_committed, true, {}};
  const auto cas_enc = encode_feature_activation_cas_v22(cas);
  HFS_CHECK(cas_enc.has_value() && cas_enc.value().size() == 32U && decode_feature_activation_cas_v22(cas_enc.value()).value() == cas);
  HFS_CHECK(evaluate_feature_activation_cas_v22(cas, kCommunityMask, 0, kFullV22Mask).value() == kProductOnlyMask);

  Wave6FeatureActivationCasV22 bad_drain = cas; bad_drain.pending_v20_erases_drained = false;
  HFS_CHECK(!evaluate_feature_activation_cas_v22(bad_drain, kCommunityMask, 0, kFullV22Mask));
  Wave6FeatureActivationCasV22 bad_retired = cas; bad_retired.delta_bits = 1ULL << 7U;
  HFS_CHECK(evaluate_feature_activation_cas_v22(bad_retired, kCommunityMask, 0, kFullV22Mask).error().code == FormatErrc::unsupported_feature);
  HFS_CHECK(validate_feature_activation_transition(kProductOnlyMask, kCommunityMask, kFullV22Mask).code == FormatErrc::invalid_field);

  std::size_t admitted_full = 0, retired_cnt = 0, unknown_cnt = 0;
  for (std::uint32_t op = 0; op <= 0xFFFFU; ++op) {
    const auto v = validate_sparse_opcode_v22(static_cast<std::uint16_t>(op), kFullV22Mask, kFullV22Mask);
    if (v.status == W6OpcodeStatus::admitted) { ++admitted_full; }
    else if (v.status == W6OpcodeStatus::unsupported_retired_opcode) {
      HFS_CHECK(op >= 0x0200U && op <= 0x023FU && v.errc == FormatErrc::unsupported_feature);
      ++retired_cnt;
    } else {
      HFS_CHECK(v.status == W6OpcodeStatus::unknown_command && v.errc == FormatErrc::unknown_command);
      ++unknown_cnt;
    }
  }
  HFS_CHECK(admitted_full == 53U && retired_cnt == 64U && unknown_cnt == 65419U);
  HFS_CHECK(validate_sparse_opcode_v22(0x0080U, kProductOnlyMask, kProductOnlyMask).status == W6OpcodeStatus::admitted);
  HFS_CHECK(validate_sparse_opcode_v22(0x0080U, kFullV22Mask, kCommunityMask).status == W6OpcodeStatus::unsupported_feature);

  const Uuid cell_a = make_uuid(0x01), cell_b = make_uuid(0x02);
  HFS_CHECK(validate_sparse_opcode_v22(0x0302U, kProductSwitchMask, kProductSwitchMask, W6TransitionDispatchContext{1, cell_a, cell_a}).status == W6OpcodeStatus::admitted);
  HFS_CHECK(validate_sparse_opcode_v22(0x0302U, kProductSwitchMask, kProductSwitchMask, W6TransitionDispatchContext{4, cell_a, cell_b}).status == W6OpcodeStatus::unsupported_feature);
  HFS_CHECK(validate_sparse_opcode_v22(0x0302U, kProductSwitchMask, kProductSwitchMask, W6TransitionDispatchContext{1, cell_a, cell_b}).status == W6OpcodeStatus::unsupported_feature);
  HFS_CHECK(validate_sparse_opcode_v22(0x0302U, kProductSwitchFederationMask, kProductSwitchFederationMask, W6TransitionDispatchContext{4, cell_a, cell_b}).status == W6OpcodeStatus::admitted);
  HFS_CHECK(validate_sparse_opcode_v22(0x0323U, kProductSwitchMask, kProductSwitchMask).status == W6OpcodeStatus::unsupported_feature);
  HFS_CHECK(validate_sparse_opcode_v22(0x0323U, kProductFederationMask, kProductFederationMask).status == W6OpcodeStatus::unsupported_feature);
  HFS_CHECK(validate_sparse_opcode_v22(0x0323U, kProductSwitchFederationMask, kProductSwitchFederationMask).status == W6OpcodeStatus::admitted);
}

struct GoldenSummary {
  std::string hfgp_logical_proof_hex, hfgp_physical_proof_hex, hfpr_4x4_id_hex;
  std::string hfpx_single_id_hex, hfpx_packed_root_hex, hfwr_sig_digest_hex;
  std::string hfpt_plan_id_hex, hfdt_branch_id_hex, hfcm_commit_id_hex;
  std::string txn_request_digest_hex, hfev_seq0_id_hex, hfev_seq1_id_hex;
};

GoldenSummary test_all_codecs_and_mutations() {
  GoldenSummary gs;
  const auto v1_seed = make_seed(0x11), v2_seed = make_seed(0x22), v3_seed = make_seed(0x33);
  const auto v1_kp = platform::crypto::ed25519_from_seed(v1_seed).value();
  const auto v2_kp = platform::crypto::ed25519_from_seed(v2_seed).value();
  const auto v3_kp = platform::crypto::ed25519_from_seed(v3_seed).value();
  ResolvedVoterConfig old_cfg{make_digest(0xA0), {{101, 1, v1_kp.public_key, false}, {102, 1, v2_kp.public_key, false}, {103, 1, v3_kp.public_key, false}}};

  GcProofV21 gp;
  gp.cluster_epoch = 5; gp.frozen_seq = 200; gp.target_content_id = make_digest(0x12);
  gp.target_generation = 3; gp.grace_epoch = 4;
  std::array<Digest256, 6> inv_roots{};
  for (std::size_t i = 0; i != 6; ++i) { gp.ref_fences[i] = {205 + i, 0}; inv_roots[i] = make_digest(static_cast<Byte>(0x30 + i)); }
  gp.required_features = kForgeDagMask; gp.cluster_uuid = make_uuid(0x01);
  gp.authority_scope_id = make_digest(0x02); gp.tombstone_seq = 220; gp.authority_config_digest = old_cfg.config_digest;
  gp.typed_fence_root = compute_gc_typed_fence_root_from_inventories_v21(gp.frozen_seq, gp.ref_fences, inv_roots);
  gp.blake3_proof = compute_gc_proof_v21_digest(gp);
  gs.hfgp_logical_proof_hex = to_hex(gp.blake3_proof);
  gp.quorum_cert = {QuorumCertKind::cft_single, QuorumPurposeTag::gc_erase_v21_logical, 2, 0, gp.cluster_uuid,
                    make_uuid(0x09), gp.authority_scope_id, 5, 3, 221, 1, old_cfg.config_digest, {},
                    compute_gc_target_v21_logical(gp.cluster_uuid, gp.authority_scope_id, gp.tombstone_seq, gp.blake3_proof), {}};
  gp.quorum_cert.signers = {sign_quorum_cert_entry(gp.quorum_cert, 101, 1, kQuorumRoleOld, v1_seed).value(),
                            sign_quorum_cert_entry(gp.quorum_cert, 103, 1, kQuorumRoleOld, v3_seed).value()};
  const auto gp_wire = encode_gc_proof_v21(gp);
  HFS_CHECK(gp_wire.has_value() && gp_wire.value().size() == 12U + 320U + 200U + 2U * 81U + 4U);
  HFS_CHECK(decode_and_verify_gc_proof_v21(gp_wire.value(), old_cfg).value() == gp);
  HFS_CHECK(decode_gc_proof_v21(gp_wire.value(), kFullV22Mask, kCommunityMask).error().code == FormatErrc::unsupported_feature);

  GcProofV21 gp_phys = gp;
  gp_phys.required_features = kProductOnlyMask; gp_phys.blake3_proof = compute_gc_proof_v21_digest(gp_phys);
  gs.hfgp_physical_proof_hex = to_hex(gp_phys.blake3_proof);
  gp_phys.layout_retire_ext = PhysicalLayoutRetireExtV22{make_digest(0x88), 12, make_uuid(0x99)};
  gp_phys.quorum_cert.purpose_tag = QuorumPurposeTag::gc_erase_v21_physical_layout;
  gp_phys.quorum_cert.target_digest = compute_gc_target_v22_physical_layout(gp_phys.quorum_cert.cell_uuid, *gp_phys.layout_retire_ext, gp_phys.blake3_proof);
  gp_phys.quorum_cert.signers = {sign_quorum_cert_entry(gp_phys.quorum_cert, 101, 1, kQuorumRoleOld, v1_seed).value(),
                                 sign_quorum_cert_entry(gp_phys.quorum_cert, 102, 1, kQuorumRoleOld, v2_seed).value()};
  const auto gp_phys_wire = encode_gc_proof_v21(gp_phys);
  HFS_CHECK(gp_phys_wire.has_value() && gp_phys_wire.value().size() == 12U + 320U + 56U + 200U + 2U * 81U + 4U);
  HFS_CHECK(decode_and_verify_gc_proof_v21(gp_phys_wire.value(), old_cfg).value() == gp_phys);

  GcProofV21 bad_qc = gp; bad_qc.quorum_cert.old_quorum_min = 1;
  HFS_CHECK(verify_quorum_cert_v21(bad_qc.quorum_cert, bad_qc.quorum_cert.target_digest, old_cfg, std::nullopt, kFullV22Mask).code == FormatErrc::invalid_field);
  GcProofV21 unsorted_qc = gp; std::swap(unsorted_qc.quorum_cert.signers[0], unsorted_qc.quorum_cert.signers[1]);
  HFS_CHECK(!encode_gc_proof_v21(unsorted_qc));
  Bytes bad_gp_crc = gp_wire.value(); bad_gp_crc.back() ^= 0x01U;
  HFS_CHECK(decode_gc_proof_v21(bad_gp_crc).error().code == FormatErrc::checksum_mismatch);

  ProductRaidGeometryV22 geom_4x4{kProductRaidV22Version, kProductOnlyMask, 2, 1, 1, 1, {2, 2, 0, 0, 0, 0}, {1, 1, 0, 0, 0, 0}, 65536, 9, 16};
  const auto geom_id = compute_hfpr_geometry_id(geom_4x4);
  HFS_CHECK(geom_id.has_value());
  gs.hfpr_4x4_id_hex = to_hex(geom_id.value());
  HFS_CHECK(product_data_index({0, 1, 0, 0, 0, 0}, geom_4x4).value() == 3U && product_flat_index({0, 1, 0, 0, 0, 0}, geom_4x4).value() == 4U);
  const auto hfpr_wire = encode_hfpr_v22(geom_4x4);
  HFS_CHECK(hfpr_wire.has_value() && hfpr_wire.value().size() == 52U && decode_hfpr_v22(hfpr_wire.value()).value() == geom_4x4);

  ProductRaidGeometryV22 g_256_r5{kProductRaidV22Version, kProductOnlyMask, 1, 1, 1, 1, {8, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 0}, 65536, 255, 256};
  HFS_CHECK(encode_hfpr_v22(g_256_r5).has_value());
  ProductRaidGeometryV22 g_256_r6 = g_256_r5; g_256_r6.axis_parity[0] = 2; g_256_r6.data_positions = 254;
  HFS_CHECK(encode_hfpr_v22(g_256_r6).has_value() && is_replication_axis(1, 1) && !is_replication_axis(2, 1));
  ProductRaidGeometryV22 empty_ax = g_256_r5; empty_ax.axis_bits[0] = 1; empty_ax.axis_parity[0] = 2;
  HFS_CHECK(!encode_hfpr_v22(empty_ax));
  ProductRaidGeometryV22 unused_nz = g_256_r5; unused_nz.axis_bits[1] = 2;
  HFS_CHECK(validate_hfpr_v22(unused_nz).code == FormatErrc::noncanonical);
  ProductRaidGeometryV22 overflow_6d = geom_4x4; overflow_6d.dimensions = 6; overflow_6d.axis_bits = {8, 8, 8, 8, 8, 8}; overflow_6d.axis_parity = {1, 1, 1, 1, 1, 1};
  HFS_CHECK(compute_product_geometry_metrics(overflow_6d).error().code == FormatErrc::size_limit);
  ProductRaidGeometryV22 bad_b = geom_4x4; bad_b.shard_bytes = 8192;
  HFS_CHECK(!encode_hfpr_v22(bad_b));
  Bytes bad_magic = hfpr_wire.value(); bad_magic[3] = 'Z';
  HFS_CHECK(decode_hfpr_v22(bad_magic).error().code == FormatErrc::bad_magic);
  Bytes bad_minor = hfpr_wire.value(); bad_minor[6] = 1;
  HFS_CHECK(decode_hfpr_v22(bad_minor).error().code == FormatErrc::unsupported_version);

  const Bytes sample_data = str_bytes("HarnessFS-v2.2-Product-Stripe-Payload");
  const std::array<std::pair<std::string_view, std::string_view>, 2> dom_path{{{"az", "az-1"}, {"rack", "r-01"}}};
  const Digest256 dom_dig = compute_hfs_domain_path_digest(dom_path);
  ProductStripeLayoutV22 hfpx{
      kProductRaidV22Version, kProductOnlyMask, make_uuid(0x01), make_digest(0x02), make_uuid(0x09),
      HfpxContainerKind::single_object, {}, make_digest(0x44), 1, 0, 0, sample_data.size(), 5, 2, 7, 3,
      geom_id.value(), compute_hfpx_logical_content_digest(sample_data), {},
      compute_hfpx_merkle_parent(1, 0, compute_hfpx_shard_leaf(0, sample_data), compute_hfpx_shard_leaf(1, sample_data)),
      compute_hfpx_placement_parent(1, 0, compute_hfpx_placement_leaf(0, 101, make_uuid(0x70), make_uuid(0x71), 1, dom_dig),
                                    compute_hfpx_placement_leaf(1, 102, make_uuid(0x72), make_uuid(0x73), 1, dom_dig)),
      compute_hfs_membership_root(make_uuid(0x09), 3, compute_hfs_roster_page_digest(sample_data))};
  HFS_CHECK(validate_hfpx_against_geometry(hfpx, geom_4x4).code == FormatErrc::none);
  const auto layout_id = compute_hfpx_layout_digest(hfpx);
  HFS_CHECK(layout_id.has_value());
  gs.hfpx_single_id_hex = to_hex(layout_id.value());
  const auto hfpx_wire = encode_hfpx_v22(hfpx);
  HFS_CHECK(hfpx_wire.has_value() && hfpx_wire.value().size() == 384U && decode_hfpx_v22(hfpx_wire.value()).value() == hfpx);

  PackedContainerV22 hfpc{kProductRaidV22Version, make_digest(0x55), 9ULL * 65536ULL,
                          {{make_digest(0x56), 1, 0, 4096, 0, make_digest(0x57)}, {make_digest(0x58), 2, 8192, 4096, 4096, make_digest(0x59)}}};
  const auto packed_root = compute_hfpx_packed_index_root(hfpc.entries, hfpc.stripe_capacity_bytes);
  HFS_CHECK(packed_root.has_value());
  gs.hfpx_packed_root_hex = to_hex(packed_root.value());
  const auto hfpc_wire = encode_hfpc_v22(hfpc);
  HFS_CHECK(hfpc_wire.has_value() && decode_hfpc_v22(hfpc_wire.value()).value() == hfpc);
  ProductStripeLayoutV22 hfpx_packed = hfpx;
  hfpx_packed.container_kind = HfpxContainerKind::packed_container_hfpc;
  hfpx_packed.object_or_container_id = hfpc.container_id; hfpx_packed.packed_index_root = packed_root.value();
  HFS_CHECK(encode_hfpx_v22(hfpx_packed).has_value());
  Bytes nz_px = hfpx_wire.value(); nz_px[12 + 75] = 0x01; rewrite_frame_crc(nz_px);
  HFS_CHECK(decode_hfpx_v22(nz_px).error().code == FormatErrc::noncanonical);
  ProductStripeLayoutV22 bad_pack = hfpx; bad_pack.packed_index_root = packed_root.value();
  HFS_CHECK(validate_hfpx_v22(bad_pack).code == FormatErrc::noncanonical);
  PackedContainerV22 overlap = hfpc; overlap.entries[1].stripe_offset = 2048;
  HFS_CHECK(!encode_hfpc_v22(overlap));

  const auto node_seed = make_seed(0x44);
  const auto node_kp = platform::crypto::ed25519_from_seed(node_seed).value();
  ProductWriteReceiptV22 hfwr_u{
      kProductRaidV22Version, kProductOnlyMask, hfpx.cluster_uuid, hfpx.authority_scope_id, hfpx.cell_uuid,
      layout_id.value(), hfpx.placement_epoch, 4, {0, 1, 0, 0, 0, 0}, geom_4x4.shard_bytes,
      compute_hfpx_shard_leaf(4, sample_data), make_uuid(0x71), 104, 1, {}};
  gs.hfwr_sig_digest_hex = to_hex(hfwr_v22_signing_digest(hfwr_u).value());
  const auto hfwr = sign_hfwr_v22(hfwr_u, node_seed).value();
  HFS_CHECK(validate_hfwr_against_layout(hfwr, geom_4x4, hfpx).code == FormatErrc::none);
  const auto hfwr_wire = encode_hfwr_v22(hfwr);
  HFS_CHECK(hfwr_wire.has_value() && hfwr_wire.value().size() == 276U);
  HFS_CHECK(decode_hfwr_v22_verified(hfwr_wire.value(), node_kp.public_key).value() == hfwr);
  HFS_CHECK(decode_hfwr_v22(detail::encode_frame(kHfwrMagic, {2, 1}, std::vector<Byte>(264, 0x11))).error().code == FormatErrc::unsupported_feature);
  Bytes bad_wr_minor = hfwr_wire.value(); bad_wr_minor[6] = 3;
  HFS_CHECK(decode_hfwr_v22(bad_wr_minor).error().code == FormatErrc::unsupported_version);
  Bytes bad_wr_sig = hfwr_wire.value(); bad_wr_sig[12 + 210] ^= 0x80U; rewrite_frame_crc(bad_wr_sig);
  HFS_CHECK(!decode_hfwr_v22_verified(bad_wr_sig, node_kp.public_key));
  ProductWriteReceiptV22 bad_coord = hfwr; bad_coord.flat_index = 3;
  HFS_CHECK(validate_hfwr_against_layout(bad_coord, geom_4x4, hfpx).code == FormatErrc::invalid_field);

  for (std::uint8_t f = 0; f <= 8; ++f)
    for (std::uint8_t t = 0; t <= 8; ++t)
      HFS_CHECK(is_legal_hfpt_phase_transition(static_cast<HfptPhase>(f), static_cast<HfptPhase>(t)) ==
                ((f <= 4 && (t == f + 1 || t == 8)) || (f == 5 && t == 6) || (f == 6 && t == 7)));
  ProductTransitionPlanV22 hfpt{
      kProductRaidV22Version, kProductSwitchMask, hfpx.cluster_uuid, hfpx.authority_scope_id, hfpx.cell_uuid,
      hfpx.cell_uuid, make_uuid(0x66), HfptOperation::restripe, HfptPhase::planned, {}, 42, 0, 7, 8, 500, 520,
      1, 16ULL * 65536ULL, geom_id.value(), compute_hfpr_geometry_id(g_256_r6).value(), make_digest(0x70), make_digest(0x71),
      compute_hfpt_coverage_and_delta_root(make_uuid(0x66), 1, 520, make_digest(0x72),
                                           compute_hfwr_receipt_merkle_root(layout_id.value(), 16, make_digest(0x73)), make_digest(0x74)),
      make_digest(0x75), {}};
  const auto plan_id = compute_hfpt_plan_digest(hfpt);
  HFS_CHECK(plan_id.has_value());
  gs.hfpt_plan_id_hex = to_hex(plan_id.value());
  const auto hfpt_wire = encode_hfpt_v22(hfpt, kProductSwitchMask, kProductSwitchMask);
  HFS_CHECK(hfpt_wire.has_value() && hfpt_wire.value().size() == 416U && decode_hfpt_v22(hfpt_wire.value(), kProductSwitchMask, kProductSwitchMask).value() == hfpt);
  ProductTransitionPlanV22 cm = hfpt; cm.operation = HfptOperation::cell_move; cm.target_cell_uuid = make_uuid(0x99); cm.directory_epoch = 3;
  HFS_CHECK(encode_hfpt_v22(cm, kProductSwitchMask, kProductSwitchMask).error().code == FormatErrc::unsupported_feature);
  cm.required_features = kProductSwitchFederationMask;
  const auto cm_wire = encode_hfpt_v22(cm, kProductSwitchFederationMask, kProductSwitchFederationMask);
  HFS_CHECK(cm_wire.has_value() && decode_hfpt_v22(cm_wire.value(), kProductSwitchMask, kProductSwitchMask).error().code == FormatErrc::unsupported_feature);
  Bytes nz_pt = hfpt_wire.value(); nz_pt[12 + 108] = 0xFF; rewrite_frame_crc(nz_pt);
  HFS_CHECK(decode_hfpt_v22(nz_pt).error().code == FormatErrc::noncanonical);

  HfdtNodeV21 empty_node;
  HFS_CHECK(encode_hfdt_node_payload_v21(empty_node).value().size() == 12U && decode_hfdt_v21(encode_hfdt_v21(empty_node).value()).value() == empty_node);
  HfdtNodeV21 file_entry{kForgeV21Version, HfdtNodeKind::entry, 1, 0, 1, 0, {}, {}, str_bytes("README.md"),
                         HfdtEntryKind::file, 1, 0, compute_blob_cid_v2(sample_data), {}};
  const auto file_tid = compute_hfdt_tree_id_v21(file_entry).value();
  HFS_CHECK(decode_hfdt_v21(encode_hfdt_v21(file_entry).value()).value() == file_entry);
  HfdtNodeV21 gitlink_entry{kForgeV21Version, HfdtNodeKind::entry, 1, 0, 1, 0, {}, {}, str_bytes("third_party_submod"),
                            HfdtEntryKind::gitlink, 0, 0, {}, {GitOidAlg::sha256, Bytes(32, static_cast<Byte>(0xAB))}};
  const auto gitlink_tid = compute_hfdt_tree_id_v21(gitlink_entry).value();
  HFS_CHECK(decode_hfdt_v21(encode_hfdt_v21(gitlink_entry).value()).value() == gitlink_entry);
  const auto k_left = encode_hfdt_msb9_key(file_entry.name).value();
  const auto k_right = encode_hfdt_msb9_key(gitlink_entry.name).value();
  const auto diff_bit = hfdt_first_differing_bit(k_left, k_right);
  HFS_CHECK(diff_bit.has_value() && *diff_bit < 2304U && k_left.bit_at(*diff_bit) == 0U && k_right.bit_at(*diff_bit) == 1U);
  HfdtNodeV21 branch_node{kForgeV21Version, HfdtNodeKind::branch, 1, 0, 2, *diff_bit, file_tid, gitlink_tid, {}, HfdtEntryKind::file, 0, 0, {}, {}};
  HFS_CHECK(encode_hfdt_node_payload_v21(branch_node).value().size() == 78U);
  gs.hfdt_branch_id_hex = to_hex(compute_hfdt_tree_id_v21(branch_node).value());
  HFS_CHECK(decode_hfdt_v21(encode_hfdt_v21(branch_node).value()).value() == branch_node);
  for (const auto knd : {HfdtEntryKind::symlink, HfdtEntryKind::dir, HfdtEntryKind::gitlink}) {
    HfdtNodeV21 bad_exec = (knd == HfdtEntryKind::gitlink) ? gitlink_entry : file_entry;
    bad_exec.entry_kind = knd; bad_exec.executable = 1;
    HFS_CHECK(validate_hfdt_node_v21(bad_exec).code == FormatErrc::noncanonical);
  }
  for (std::string_view unsafe : {"", ".", "..", ".git", ".hfs", "sub/file"}) {
    HfdtNodeV21 bad_name = file_entry; bad_name.name = str_bytes(unsafe);
    HFS_CHECK(!encode_hfdt_v21(bad_name));
  }
  HfdtNodeV21 bad_dt_res = file_entry; bad_dt_res.entry_reserved_zero = 1;
  HFS_CHECK(validate_hfdt_node_v21(bad_dt_res).code == FormatErrc::noncanonical);

  CommitRecordV21 hfcm{
      kForgeV21Version, kForgeDagMask, make_uuid(0x80), compute_hfdt_tree_id_v21(branch_node).value(),
      {make_digest(0x81)}, HfcmScopeKind::subtree, str_bytes("services/storage"), make_digest(0x82),
      make_digest(0x83), make_digest(0x84), 1700000100, 480, 1700000200, 480, make_digest(0x85), std::nullopt, std::nullopt, 1};
  const auto commit_id = compute_hfcm_commit_id_v21(hfcm).value();
  gs.hfcm_commit_id_hex = to_hex(commit_id);
  const auto hfcm_wire = encode_hfcm_v21(hfcm);
  HFS_CHECK(hfcm_wire.has_value() && decode_hfcm_v21(hfcm_wire.value()).value() == hfcm);

  CertifiedRootTxnEntryV22 txn;
  txn.bundle = {2, 0, make_digest(0x90), 9,
                {{str_bytes("refs/heads/main"), RefUpdateOp::cas, make_digest(0x81), 4, commit_id, make_digest(0x91)}},
                {{4, str_bytes("@refs/heads/main"), ApplyKvOp::put, Bytes(commit_id.begin(), commit_id.end())}},
                {0x01, 0x02}, {0x03, 0x04}};
  txn.header = {hfcm.repository_id, make_digest(0x92), 5, make_uuid(0x93), 77, make_digest(0x91), make_digest(0x94),
                compute_ref_updates_root_v21(txn.bundle.updates).value(), make_digest(0x95), make_digest(0x96),
                make_digest(0x97), make_digest(0x98), 1, 0};
  HFS_CHECK(encode_certified_root_txn_header_v2(txn.header).value().size() == 312U);
  gs.txn_request_digest_hex = to_hex(compute_certified_root_txn_request_digest_v22(txn.header, txn.bundle).value());
  const auto txn_wire = encode_certified_root_txn_entry_v22(txn);
  HFS_CHECK(txn_wire.has_value() && decode_certified_root_txn_entry_v22(txn_wire.value()).value() == txn);
  HFS_CHECK(make_txn_idempotency_key_v22(txn.header, txn.bundle).request_sequence == 77U);
  ApplyBundleV22 dup_kv = txn.bundle; dup_kv.kv_deltas.push_back(dup_kv.kv_deltas.front());
  HFS_CHECK(validate_apply_bundle_v22(dup_kv).code == FormatErrc::noncanonical);
  ApplyBundleV22 huge = txn.bundle; huge.kv_deltas[0].value.assign(kMaxApplyBundleBytes, 0xAA);
  HFS_CHECK(encode_apply_bundle_v22(huge).error().code == FormatErrc::size_limit);
  auto conflict_refs = txn.bundle.updates;
  conflict_refs.push_back({str_bytes("refs/heads/main/topic"), RefUpdateOp::create, std::nullopt, 0, commit_id, make_digest(0x91)});
  HFS_CHECK(validate_ref_updates_v2(conflict_refs).code == FormatErrc::invalid_field);

  const auto actor_seed = make_seed(0x55);
  const auto actor_kp = platform::crypto::ed25519_from_seed(actor_seed).value();
  const HfevMrCreatedPayload p1{make_uuid(0x10), str_bytes("refs/heads/feat"), str_bytes("refs/heads/main"), commit_id, make_digest(0x11)};
  const auto p1_b = encode_hfev_payload(p1).value();
  HFS_CHECK(decode_hfev_mr_created_payload(p1_b).value() == p1);
  const HfevMrUpdatedPayload p2{p1.mr_id, make_digest(0x12), commit_id, 2};
  const auto p2_b = encode_hfev_payload(p2).value();
  HFS_CHECK(decode_hfev_mr_updated_payload(p2_b).value() == p2);
  const HfevReviewCommentPayload p3{p1.mr_id, str_bytes("src/main.cc"), commit_id, 42, make_digest(0x13)};
  HFS_CHECK(decode_hfev_review_comment_payload(encode_hfev_payload(p3).value()).value() == p3);
  const HfevReviewResolvedPayload p4{p1.mr_id, make_digest(0x14), 1};
  HFS_CHECK(decode_hfev_review_resolved_payload(encode_hfev_payload(p4).value()).value() == p4);
  const HfevApprovalGrantedPayload p5{p1.mr_id, commit_id, hfcm.tree_root, 3};
  HFS_CHECK(decode_hfev_approval_granted_payload(encode_hfev_payload(p5).value()).value() == p5);
  const HfevApprovalRevokedPayload p6{p1.mr_id, make_digest(0x15), 2};
  HFS_CHECK(decode_hfev_approval_revoked_payload(encode_hfev_payload(p6).value()).value() == p6);
  const HfevCheckCompletedPayload p7{make_uuid(0x16), 1, commit_id, hfcm.tree_root, make_digest(0x17), 7, make_uuid(0x18), 0, make_digest(0x19)};
  HFS_CHECK(decode_hfev_check_completed_payload(encode_hfev_payload(p7).value()).value() == p7);
  const HfevTrainStatePayload p8{make_uuid(0x20), 7, 1, p1.mr_id, make_digest(0x81), commit_id};
  HFS_CHECK(decode_hfev_train_state_payload(encode_hfev_payload(p8).value()).value() == p8);

  CollabEventUnsignedV21 u_ev0{HfevEventKind::mr_created, 2, make_uuid(0x01), hfcm.repository_id, txn.header.authority_scope,
                               5, make_digest(0xA1), 0, std::nullopt, make_digest(0xA2), 1,
                               compute_hfev_payload_digest_v21(HfevEventKind::mr_created, p1_b),
                               txn.header.expected_policy_root, 1700000300000000000ULL};
  const auto ev0_signed = sign_hfev_ed25519_v21(u_ev0, actor_seed).value();
  HFS_CHECK(verify_hfev_ed25519_v21(ev0_signed, actor_kp.public_key));
  const auto ev0_id = compute_hfev_event_id_v21(ev0_signed).value();
  gs.hfev_seq0_id_hex = to_hex(ev0_id);
  const auto ev0_wire = encode_hfev_v21(ev0_signed);
  HFS_CHECK(ev0_wire.has_value() && decode_hfev_v21(ev0_wire.value()).value() == ev0_signed);

  CollabEventUnsignedV21 u_ev1 = u_ev0;
  u_ev1.event_kind = HfevEventKind::mr_updated; u_ev1.stream_sequence = 1; u_ev1.previous_event = ev0_id;
  u_ev1.payload_digest = compute_hfev_payload_digest_v21(HfevEventKind::mr_updated, p2_b);
  const auto ev1_signed = sign_hfev_ed25519_v21(u_ev1, actor_seed).value();
  HFS_CHECK(verify_hfev_ed25519_v21(ev1_signed, actor_kp.public_key));
  gs.hfev_seq1_id_hex = to_hex(compute_hfev_event_id_v21(ev1_signed).value());
  const auto ev1_wire = encode_hfev_v21(ev1_signed);
  HFS_CHECK(ev1_wire.has_value() && decode_hfev_v21(ev1_wire.value()).value() == ev1_signed);

  CollabEventV21 alg_swap = ev0_signed; alg_swap.sig_alg = HfevSigAlg::ssh_ed25519_sshsig;
  HFS_CHECK(!verify_hfev_ed25519_v21(alg_swap, actor_kp.public_key));
  HFS_CHECK(compute_hfev_signing_digest_v22(ev0_signed.body, HfevSigAlg::ed25519).value() !=
            compute_hfev_signing_digest_v22(ev0_signed.body, HfevSigAlg::ssh_ed25519_sshsig).value());
  CollabEventUnsignedV21 bad_seq0 = u_ev0; bad_seq0.previous_event = ev0_id;
  HFS_CHECK(validate_hfev_unsigned_v21(bad_seq0).code == FormatErrc::noncanonical);
  CollabEventUnsignedV21 bad_seq1 = u_ev1; bad_seq1.previous_event.reset();
  HFS_CHECK(validate_hfev_unsigned_v21(bad_seq1).code == FormatErrc::invalid_field);

  for (const Bytes* f : {&gp_wire.value(), &hfpr_wire.value(), &hfpx_wire.value(), &hfwr_wire.value(),
                         &hfpt_wire.value(), &hfcm_wire.value(), &ev0_wire.value()}) {
    HFS_CHECK(decode_hfpr_v22(std::span<const Byte>(f->data(), 5)).error().code == FormatErrc::truncated);
    Bytes extra = *f; extra.push_back(0x00);
    HFS_CHECK(detail::decode_frame(extra, {(*f)[0], (*f)[1], (*f)[2], (*f)[3]}, {2, 0, 2}, 1048576).error().code == FormatErrc::trailing_bytes);
  }
  return gs;
}

class MockWave6Codec final : public platform::ports::ProductErasureCodecPort {
 public:
  platform::ports::Result<platform::ports::EncodedShardSet> encode(const platform::ports::CodecGeometry& g, std::span<const Byte> payload) const override {
    return platform::ports::Result<platform::ports::EncodedShardSet>::success({g, payload.size(), payload.size(), {Bytes(payload.begin(), payload.end())}});
  }
  platform::ports::Result<Bytes> reconstruct(const platform::ports::CodecGeometry&, std::size_t, std::span<const std::optional<Bytes>>) const override {
    return platform::ports::Result<Bytes>::failure(platform::ports::PortErrc::unsupported_feature);
  }
  platform::ports::Result<Bytes> decode(const platform::ports::CodecGeometry&, std::size_t, std::span<const std::optional<Bytes>>) const override {
    return platform::ports::Result<Bytes>::failure(platform::ports::PortErrc::unsupported_feature);
  }
  platform::ports::Result<platform::ports::CodecVerifyResult> verify_stripe(const platform::ports::CodecGeometry&, std::size_t, std::span<const std::optional<Bytes>>) const override {
    return platform::ports::Result<platform::ports::CodecVerifyResult>::success({true, 1, 0, true});
  }
  platform::ports::Result<platform::ports::ProductAxisMatrixV22> build_axis_matrix(std::uint8_t ax, std::uint8_t b, std::uint8_t p) const override {
    const auto s_i = static_cast<std::uint16_t>(1U << b);
    platform::ports::ProductAxisMatrixV22 m{ax, 1, 1, s_i, static_cast<std::uint16_t>(s_i - p), p, (s_i == 2U && p == 1U), Bytes(static_cast<std::size_t>(p) * (s_i - p), 1U), {}};
    const auto st = platform::ports::w6::validate_product_axis_matrix_v22(m);
    return st.ok() ? platform::ports::Result<platform::ports::ProductAxisMatrixV22>::success(std::move(m))
                   : platform::ports::Result<platform::ports::ProductAxisMatrixV22>::failure(st.error());
  }
  platform::ports::Result<std::vector<Bytes>> encode_product_stripe(const ProductRaidGeometryV22& g, std::span<const Byte>) const override {
    return platform::ports::Result<std::vector<Bytes>>::success(std::vector<Bytes>(g.total_positions, Bytes(g.shard_bytes, 0)));
  }
  platform::ports::Result<platform::ports::w6::ProductDecodeResultV22> decode_product_stripe(
      const ProductRaidGeometryV22&, std::uint64_t, const Digest256&, std::span<const Digest256>,
      std::span<const std::optional<Bytes>>, bool, std::size_t) const override {
    return platform::ports::Result<platform::ports::w6::ProductDecodeResultV22>::success(
        {platform::ports::w6::ResidualDecodeOutcome::recovered, {}, {}, platform::ports::w6::ProductReadCancelReason::systematic_verified});
  }
  std::optional<platform::ports::w6::ProductReadCancelReason> evaluate_read_cancellation(
      const ProductRaidGeometryV22&, std::span<const std::uint8_t>, bool sys_ok) const override {
    return sys_ok ? std::optional(platform::ports::w6::ProductReadCancelReason::systematic_verified) : std::nullopt;
  }
  platform::ports::Result<platform::ports::w6::ProductRepairReadReport> plan_single_symbol_repair(
      const ProductRaidGeometryV22& g, std::uint32_t, std::span<const std::uint8_t>, bool zero_tail) const override {
    const auto m = compute_product_geometry_metrics(g).value();
    return platform::ports::Result<platform::ports::w6::ProductRepairReadReport>::success(
        {m.r_repair, m.r_repair, static_cast<std::uint16_t>(zero_tail ? 0U : m.r_repair), 0, 12.5});
  }
};

void test_wave6_ports_contracts() {
  using namespace platform::ports::w6;
  HFS_CHECK(is_admissible_small_raft_voters(3) && is_admissible_small_raft_voters(5));
  HFS_CHECK(!is_admissible_small_raft_voters(4) && !is_admissible_small_raft_voters(64));

  MockWave6Codec codec;
  HFS_CHECK(codec.build_axis_matrix(0, 8, 1).value().k_i == 255U && codec.build_axis_matrix(0, 8, 2).value().k_i == 254U);
  HFS_CHECK(codec.build_axis_matrix(1, 1, 1).value().replication_axis);

  HFS_CHECK(verify_actual_domain_occupancy_bound({0, 8, 2, 1, {3, 3, 2}}) == TopologyRejectionCode::e_domain_overload);
  HFS_CHECK(verify_actual_domain_occupancy_bound({0, 8, 2, 1, {5, 1, 1, 1}}) == TopologyRejectionCode::e_domain_overload);
  HFS_CHECK(verify_actual_domain_occupancy_bound({0, 8, 2, 1, {2, 2, 2, 2}}) == TopologyRejectionCode::none);
  HFS_CHECK(compute_cold_roster_page_hops(1) == 4U && compute_cold_roster_page_hops(256) == 5U && compute_cold_roster_page_hops(4096) == 6U);
  HFS_CHECK(compute_target_stripe_count_ceil(0, 9, 65536).value() == 0ULL);
  HFS_CHECK(compute_target_stripe_count_ceil(9ULL * 65536ULL, 9, 65536).value() == 1ULL);
  HFS_CHECK(compute_target_stripe_count_ceil(9ULL * 65536ULL + 1ULL, 9, 65536).value() == 2ULL);

  platform::ports::KeyRoleRegistry roles;
  const auto kpair = platform::crypto::ed25519_from_seed(make_seed(0x99)).value();
  const platform::ports::AuthorityScope scope{make_uuid(0x01), make_uuid(0x02), make_digest(0x03), 5};
  HFS_CHECK(roles.register_key({make_digest(0xAA), platform::ports::KeyRole::consensus_voter, 1, kpair.public_key, scope}).ok());
  HFS_CHECK(!roles.verify_public_key_role(kpair.public_key, platform::ports::KeyRole::node_receipt).ok());

  platform::cluster::HandleKeyRing ring;
  HFS_CHECK(ring.set_initial_key(scope.cluster_uuid, 1, make_seed(0xCC)).ok());
  const auto hdl = ring.mint(12345ULL, platform::cluster::MonotonicExposureGen::next(0).value(),
                             platform::cluster::HandleDomain::scoped_file_handle_v22, scope.authority_scope_id).value();
  HFS_CHECK(ring.verify(hdl, platform::cluster::HandleDomain::scoped_file_handle_v22, scope.authority_scope_id).has_value());
  HFS_CHECK(!ring.verify(hdl, platform::cluster::HandleDomain::scoped_file_handle_v22, make_digest(0xFF)).has_value());
  const GitLimitsV21 lim{};
  HFS_CHECK(lim.max_wants == 4096U && lim.max_haves == 65536U && lim.max_delta_depth == 50U);
}

void verify_golden_manifest_file(const GoldenSummary& gs) {
#ifdef HFS_REPO_ROOT_DIR
  const std::string path = std::string(HFS_REPO_ROOT_DIR) + "/schemas/w6/golden-vectors.v22.schema.json";
#else
  const std::string path = "schemas/w6/golden-vectors.v22.schema.json";
#endif
  std::ifstream in(path);
  HFS_CHECK(in.is_open());
  std::ostringstream ss; ss << in.rdbuf();
  const std::string content = ss.str();
  for (const auto& hex : {gs.hfgp_logical_proof_hex, gs.hfgp_physical_proof_hex, gs.hfpr_4x4_id_hex,
                          gs.hfpx_single_id_hex, gs.hfpx_packed_root_hex, gs.hfwr_sig_digest_hex,
                          gs.hfpt_plan_id_hex, gs.hfdt_branch_id_hex, gs.hfcm_commit_id_hex,
                          gs.txn_request_digest_hex, gs.hfev_seq0_id_hex, gs.hfev_seq1_id_hex})
    HFS_CHECK(content.find(hex) != std::string::npos);
}

}  // namespace

int main(int argc, char** argv) {
  test_fixed_wire_sizes_and_offsets();
  test_feature_lattice_and_65536_opcodes();
  const auto gs = test_all_codecs_and_mutations();
  test_wave6_ports_contracts();
  if (argc == 2 && std::string_view(argv[1]) == "--print-golden") {
    std::cout << "{\n"
              << "  \"hfgp_v21_logical_proof\": \"" << gs.hfgp_logical_proof_hex << "\",\n"
              << "  \"hfgp_v21_physical_proof\": \"" << gs.hfgp_physical_proof_hex << "\",\n"
              << "  \"hfpr_v22_4x4_geometry_id\": \"" << gs.hfpr_4x4_id_hex << "\",\n"
              << "  \"hfpx_v22_single_layout_digest\": \"" << gs.hfpx_single_id_hex << "\",\n"
              << "  \"hfpc_v22_packed_index_root\": \"" << gs.hfpx_packed_root_hex << "\",\n"
              << "  \"hfwr_v22_signing_digest\": \"" << gs.hfwr_sig_digest_hex << "\",\n"
              << "  \"hfpt_v22_plan_digest\": \"" << gs.hfpt_plan_id_hex << "\",\n"
              << "  \"hfdt_v21_branch_tree_id\": \"" << gs.hfdt_branch_id_hex << "\",\n"
              << "  \"hfcm_v21_subtree_commit_id\": \"" << gs.hfcm_commit_id_hex << "\",\n"
              << "  \"certified_root_txn_v22_request_digest\": \"" << gs.txn_request_digest_hex << "\",\n"
              << "  \"hfev_v21_seq0_event_id\": \"" << gs.hfev_seq0_id_hex << "\",\n"
              << "  \"hfev_v21_seq1_event_id\": \"" << gs.hfev_seq1_id_hex << "\"\n}\n";
    return 0;
  }
  verify_golden_manifest_file(gs);
  std::cout << "PLT-013 w6_wire_and_ports_test: ALL CHECKS PASSED\n";
  return 0;
}
