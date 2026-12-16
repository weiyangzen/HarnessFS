#include <harnessfs/raid/append_q/append_q.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::format;
using namespace harnessfs::format::w6;
using namespace harnessfs::platform::ports;
using namespace harnessfs::platform::ports::w6;
using namespace harnessfs::raid::append_q;
using namespace harnessfs::raid::codec;
using namespace harnessfs::raid::geometry;
using namespace harnessfs::raid::layout;
using namespace harnessfs::raid::placement;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "HRAID-009 CHECK FAILED at %s:%d: %s\n", __FILE__,  \
                   __LINE__, #cond);                                           \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Uuid make_uuid(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("HRAID009-UUID");
  h.update_le32(seed);
  const Digest256 d = h.finalize();
  Uuid u{};
  std::copy_n(d.begin(), u.size(), u.begin());
  return u;
}

Digest256 make_digest(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("HRAID009-DIGEST");
  h.update_le32(seed);
  return h.finalize();
}

std::array<Byte, 32> make_seed(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("HRAID009-SEED");
  h.update_le32(seed);
  return h.finalize();
}

Bytes make_pattern(std::size_t len, std::uint32_t tag) {
  Bytes b(len);
  for (std::size_t i = 0U; i != len; ++i) {
    // Include periodic zero bytes inside live user payload!
    b[i] = ((i % 97U) == 0U)
               ? 0U
               : static_cast<Byte>((tag * 47U + i * 19U + 11U) & 0xFFU);
  }
  return b;
}

struct TransformEnvV22 {
  Uuid cluster_uuid{make_uuid(1U)};
  Digest256 auth_scope{make_digest(2U)};
  Uuid cell_uuid{};
  ProductGeometryDescriptor geom{};
  OrthogonalDomainPlacementResolverV22 placement{};
  NodeReceiptSignerRegistry signers{};
  PagedProductLayoutStoreV22 store;
  LiveStripeFreshnessContext freshness{};

  TransformEnvV22(std::uint32_t tag, const ProductGeometryDescriptor& g)
      : cell_uuid(make_uuid(tag)),
        geom(g),
        store(cluster_uuid, auth_scope) {
    const std::uint32_t n_c = geom.total_positions();
    CellPlacementConfigV22 pcfg{};
    pcfg.cell_uuid = cell_uuid;
    pcfg.edition = EditionKind::enterprise;
    pcfg.geometry = geom.wire();
    pcfg.axis_domain_kinds = {FaultDomainAxisKind::rack};
    pcfg.placement_epoch = 1ULL;
    pcfg.roster_epoch = 1ULL;
    pcfg.active_grid_devices.resize(n_c);

    const AuthorityScope kscope{cluster_uuid, cell_uuid, auth_scope};
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      const auto c = geom.coord_from_flat_index(f).value();
      PhysicalDeviceInventoryEntry d{};
      d.cell_scoped_device_id = 1ULL + f;
      d.node_id = 1000ULL + tag * 100ULL + f;
      d.device_uuid = make_uuid(tag * 1000U + 100U + f);
      d.device_incarnation = make_uuid(tag * 1000U + 400U + f);
      d.key_epoch = 1ULL;
      d.rack_id = "rack-" + std::to_string(c[0]);
      d.az_id = "az-" + std::to_string(c[1]);
      d.power_id = "pdu-" + std::to_string(c[2]);
      d.capacity_bytes = 1ULL << 40U;
      d.free_bytes = 1ULL << 39U;
      pcfg.active_grid_devices[f] = d;

      const auto s = make_seed(tag * 1000U + 700U + f);
      const auto kp = platform::crypto::ed25519_from_seed(s).value();
      HFS_CHECK(signers
                    .register_signer_key(
                        d.node_id, 1ULL, KeyRole::node_receipt, kscope,
                        kp.public_key, make_digest(tag * 1000U + 900U + f))
                    .ok());
      store.configure_node_seal_credential(
          f, {d.node_id, 1ULL, d.device_incarnation, s});
    }
    const auto reg = placement.bind_and_register_cell(pcfg).value();
    freshness.cluster_uuid = cluster_uuid;
    freshness.authority_scope_id = auth_scope;
    freshness.cell_uuid = cell_uuid;
    freshness.live_authority_epoch = 3ULL;
    freshness.live_allocation_gen = 1ULL;
    freshness.live_placement_epoch = 1ULL;
    freshness.expected_membership_root = reg.membership_root;
  }
};

void run_verified_fast_path_case(
    std::uint32_t tag, const ProductGeometryDescriptor& gs,
    const ProductGeometryDescriptor& gt, std::size_t live_bytes,
    std::uint32_t exp_stationary, std::uint32_t exp_relocated_p,
    std::uint32_t exp_new_q, std::uint32_t exp_synth_zero) {
  TransformEnvV22 src_env(tag, gs);
  TransformEnvV22 dst_env(tag + 1U, gt);
  dst_env.cell_uuid = src_env.cell_uuid;
  // Re-bind target geometry under identical cell_uuid for same-cell upgrade!
  TransformEnvV22 same_cell_dst(tag, gt);

  const Bytes logical_payload = make_pattern(live_bytes, tag);
  ProductErasureCodecV22 codec;
  const auto src_shards =
      codec.encode_product_stripe(gs.wire(), logical_payload).value();
  const auto fresh_full_target_shards =
      codec.encode_product_stripe(gt.wire(), logical_payload).value();

  const auto src_stree =
      CanonicalBinaryMerkleTreeV22::from_shard_payloads(gs, src_shards).value();
  const auto src_targets =
      src_env.placement
          .resolve_product_stripe_targets(src_env.cell_uuid, gs.wire(), 1ULL,
                                          0U)
          .value();
  const auto src_ptree =
      CanonicalBinaryMerkleTreeV22::from_placement_targets(gs, src_targets)
          .value();

  const auto src_hfpx =
      build_validated_hfpx_layout_v22(
          gs, src_env.freshness, HfpxContainerKind::single_object,
          make_digest(tag + 50U), 1ULL, 0ULL, 0ULL, logical_payload.size(),
          1ULL, compute_hfpx_logical_content_digest(logical_payload),
          Digest256{}, src_stree.root(), src_ptree.root())
          .value();

  std::vector<MerkleInclusionProofV22> src_proofs(gs.total_positions());
  for (std::uint32_t f = 0U; f != gs.total_positions(); ++f) {
    src_proofs[f] = src_stree.build_inclusion_proof(f).value();
  }

  auto dst_fresh = same_cell_dst.freshness;
  dst_fresh.live_allocation_gen = 2ULL;  // Bumped > source allocation_gen=1!

  const auto out = execute_append_or_drop_q_stripe_transform(
      gs, gt, src_hfpx, src_shards, src_proofs, dst_fresh, 2ULL, 0U,
      same_cell_dst.placement, same_cell_dst.signers, same_cell_dst.store);
  HFS_CHECK(out.has_value());

  const auto& res = out.value();
  HFS_CHECK(res.plan.eligible_for_fast_path &&
            res.plan.all_six_conditions_certified);
  HFS_CHECK(res.plan.stationary_data_shards == exp_stationary);
  HFS_CHECK(res.plan.relocated_p_or_pp_shards == exp_relocated_p);
  HFS_CHECK(res.plan.newly_computed_q_shards == exp_new_q);
  HFS_CHECK(res.plan.synthesized_zero_data_shards == exp_synth_zero);
  HFS_CHECK(res.plan.newly_written_or_relocated_shards ==
            exp_relocated_p + exp_new_q + exp_synth_zero);

  // Verify injective source_flat -> target_flat mapping!
  std::set<std::uint32_t> seen_src;
  for (const auto& entry : res.plan.target_slot_map) {
    if (entry.source_flat_index.has_value()) {
      HFS_CHECK(seen_src.insert(*entry.source_flat_index).second);
    }
  }

  // Differential equivalence: ALL N_c target shards MUST match fresh full-stripe
  // GF(2^8) encoding byte-for-byte!
  HFS_CHECK(res.target_shards == fresh_full_target_shards);
  HFS_CHECK(res.target_hfpx_layout.allocation_gen == 2ULL);
  HFS_CHECK(res.publication_bundle.commit_root.distinct_receipt_count ==
            gt.total_positions());
  HFS_CHECK(res.publication_bundle.raft_root_only_command_frame.size() == 452U);
}

void test_r11_outermost_append_q_and_exact_relocation_budgets() {
  // 1. Outermost-axis 4x4 5/5 -> 5/6 APPEND_Q (D_s=9 -> D_t=6, full L = 6*4096):
  //    stationary=6, relocated_or_retained_P_PP=6 (4*3 - 6), new_Q_PQ=4 -> 10!
  const auto g_4x4_55 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                            .value();
  const auto g_4x4_56 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
                            .value();
  const auto g_4x4_66 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
                            .value();
  run_verified_fast_path_case(10U, g_4x4_55, g_4x4_56, 6U * 4096U, 6U, 6U, 4U,
                              0U);

  // 2. Dual-axis 4x4 5/5 -> 6/6 APPEND_Q (when L <= 2*4096 so interior axis 0
  //    has zero compact-stride shift!):
  //    stationary = 4 ({0,1}x{0,1})
  //    relocated P/PP = 5 ((3,0)->(2,0), (3,1)->(2,1), (0,3)->(0,2),
  //                        (1,3)->(1,2), (3,3)->(2,2))
  //    newly computed Q/PQ/QP/QQ = 7
  //    total newly written or relocated = 12!
  run_verified_fast_path_case(20U, g_4x4_55, g_4x4_66, 7500U, 4U, 5U, 7U, 0U);

  // 3. 1D 8-node 6 -> 5 DROP_Q (k_s=6 -> k_t=7, L = 6*4096):
  //    stationary = 6 (0..5)
  //    relocated P = 1 (source_flat=6 -> target_flat=7)
  //    synthesized canonical zero data = 1 (target_flat=6)
  //    total newly written or relocated = 2 (NEVER zero-allocation!)
  const auto g_8_r6 = ProductGeometryDescriptor::from_sides(
                          std::array<std::uint16_t, 1>{8U},
                          std::array<std::uint8_t, 1>{2U}, 4096U)
                          .value();
  const auto g_8_r5 = ProductGeometryDescriptor::from_sides(
                          std::array<std::uint16_t, 1>{8U},
                          std::array<std::uint8_t, 1>{1U}, 4096U)
                          .value();
  run_verified_fast_path_case(30U, g_8_r6, g_8_r5, 6U * 4096U, 6U, 1U, 0U, 1U);

  // 4. Multi-axis 4x4 6/6 -> 5/5 DROP_Q (when L <= 2*4096):
  //    stationary=4, relocated P/PP=5, synthesized zero=7 -> total=12!
  run_verified_fast_path_case(40U, g_4x4_66, g_4x4_55, 8000U, 4U, 5U, 0U, 7U);

  // 5. 3D 4x4x4 5/5/5 -> 5/5/6 outermost-axis APPEND_Q (D_t = 3*3*2 = 18):
  const auto g_444_555 = ProductGeometryDescriptor::from_sides(
                             std::array<std::uint16_t, 3>{4U, 4U, 4U},
                             std::array<std::uint8_t, 3>{1U, 1U, 1U}, 4096U)
                             .value();
  const auto g_444_556 = ProductGeometryDescriptor::from_sides(
                             std::array<std::uint16_t, 3>{4U, 4U, 4U},
                             std::array<std::uint8_t, 3>{1U, 1U, 2U}, 4096U)
                             .value();
  run_verified_fast_path_case(50U, g_444_555, g_444_556, 18U * 4096U, 18U, 30U,
                              16U, 0U);

  // 6. Partial-axis DROP_Q (4x4 6/6 -> 6/5, axis 0 stays RAID-6, axis 1 drops Q):
  //    stationary=4 ({0,1}x{0,1}), relocated_or_retained_P_Q_QP=8,
  //    synthesized_zero=4 ({0,1,2,3}x{2}), new_q=0 -> total newly written=12!
  const auto g_4x4_65 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{2U, 1U}, 4096U)
                            .value();
  run_verified_fast_path_case(54U, g_4x4_66, g_4x4_65, 4U * 4096U, 4U, 8U, 0U,
                              4U);

  // 7. Partial-axis APPEND_Q (4x4 6/5 -> 6/6, axis 0 stays RAID-6, axis 1 adds Q):
  //    stationary=4 ({0,1}x{0,1}), relocated_or_retained_P_Q_QP=8,
  //    newly_computed_Q_PQ_QP_QQ=4 ({0,1,2,3}x{3}), zero=0 -> total=12!
  run_verified_fast_path_case(58U, g_4x4_65, g_4x4_66, 4U * 4096U, 4U, 8U, 4U,
                              0U);
}

void test_r11_rejections_stride_shift_nonzero_tail_multistripe_and_tsan() {
  const auto g_4x4_55 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                            .value();
  const auto g_4x4_65 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{2U, 1U}, 4096U)
                            .value();  // Interior axis 0 changed!
  const auto g_4x4_56 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
                            .value();
  const auto g_8_r6 = ProductGeometryDescriptor::from_sides(
                          std::array<std::uint16_t, 1>{8U},
                          std::array<std::uint8_t, 1>{2U}, 4096U)
                          .value();
  const auto g_8_r5 = ProductGeometryDescriptor::from_sides(
                          std::array<std::uint16_t, 1>{8U},
                          std::array<std::uint8_t, 1>{1U}, 4096U)
                          .value();

  // 1. Interior-axis stride shift (4x4 5/5 -> 6/5 with L = 3 * 4096 > 2 * 4096):
  //    data_index=2 shifts from (2,0) to (0,1) -> MUST REJECT E_APPEND_Q_INELIGIBLE!
  {
    AppendDropQValidationInputV22 vin{};
    vin.source_geometry = g_4x4_55;
    vin.target_geometry = g_4x4_65;
    vin.live_logical_bytes = 3ULL * 4096ULL;
    vin.explicitly_requested_fast_path = HfptOperation::append_q;
    const auto p = evaluate_append_or_drop_q_6conditions(vin);
    HFS_CHECK(!p.eligible_for_fast_path &&
              p.rejection_code == TopologyRejectionCode::e_append_q_ineligible &&
              p.fallback_operation == HfptOperation::restripe);

    // Without explicit request, cleanly falls back to RESTRIPE (none rejection)!
    vin.explicitly_requested_fast_path = std::nullopt;
    const auto fb = evaluate_append_or_drop_q_6conditions(vin);
    HFS_CHECK(!fb.eligible_for_fast_path &&
              fb.selected_operation == HfptOperation::restripe &&
              fb.rejection_code == TopologyRejectionCode::none);
  }

  // 2. Genuine all-zero user bytes inside [0..L) extending into removed plane
  //    (4x4 5/5 -> 5/6 with L = 7 * 4096 of 0x00 user bytes > D_t * 4096 = 24576):
  //    MUST NOT confuse live zero user bytes with unused tail padding!
  {
    TransformEnvV22 env_s(60U, g_4x4_55);
    TransformEnvV22 env_t(60U, g_4x4_56);
    const Bytes all_zero_user_data(7U * 4096U, 0U);
    ProductErasureCodecV22 codec;
    const auto src_shards =
        codec.encode_product_stripe(g_4x4_55.wire(), all_zero_user_data).value();
    const auto stree =
        CanonicalBinaryMerkleTreeV22::from_shard_payloads(g_4x4_55, src_shards)
            .value();
    const auto stgts = env_s.placement
                           .resolve_product_stripe_targets(
                               env_s.cell_uuid, g_4x4_55.wire(), 1ULL, 0U)
                           .value();
    const auto ptree =
        CanonicalBinaryMerkleTreeV22::from_placement_targets(g_4x4_55, stgts)
            .value();
    const auto shfpx =
        build_validated_hfpx_layout_v22(
            g_4x4_55, env_s.freshness, HfpxContainerKind::single_object,
            make_digest(61U), 1ULL, 0ULL, 0ULL, all_zero_user_data.size(), 1ULL,
            compute_hfpx_logical_content_digest(all_zero_user_data),
            Digest256{}, stree.root(), ptree.root())
            .value();
    std::vector<MerkleInclusionProofV22> proofs(16U);
    for (std::uint32_t f = 0U; f != 16U; ++f) {
      proofs[f] = stree.build_inclusion_proof(f).value();
    }
    auto tfresh = env_t.freshness;
    tfresh.live_allocation_gen = 2ULL;
    HFS_CHECK(!execute_append_or_drop_q_stripe_transform(
                   g_4x4_55, g_4x4_56, shfpx, src_shards, proofs, tfresh, 2ULL,
                   0U, env_t.placement, env_t.signers, env_t.store)
                   .has_value());
  }

  // 3. Non-zero garbage byte in removed systematic padding plane (L = 4 * 4096
  //    on 4x4 5/5 -> 5/6, but removed coordinate (0, 2) = flat 8 has 0x01!)
  //    even with valid Merkle root over that corrupted padding -> MUST REJECT!
  {
    TransformEnvV22 env_s(70U, g_4x4_55);
    const Bytes user_4s = make_pattern(4U * 4096U, 71U);
    ProductErasureCodecV22 codec;
    auto dirty_shards =
        codec.encode_product_stripe(g_4x4_55.wire(), user_4s).value();
    dirty_shards[8][123] = 0x01U;  // Non-zero byte in removed plane (0, 2)!
    const auto dirty_tree =
        CanonicalBinaryMerkleTreeV22::from_shard_payloads(g_4x4_55, dirty_shards)
            .value();
    const auto stgts = env_s.placement
                           .resolve_product_stripe_targets(
                               env_s.cell_uuid, g_4x4_55.wire(), 1ULL, 0U)
                           .value();
    const auto ptree =
        CanonicalBinaryMerkleTreeV22::from_placement_targets(g_4x4_55, stgts)
            .value();
    const auto shfpx =
        build_validated_hfpx_layout_v22(
            g_4x4_55, env_s.freshness, HfpxContainerKind::single_object,
            make_digest(72U), 1ULL, 0ULL, 0ULL, user_4s.size(), 1ULL,
            compute_hfpx_logical_content_digest(user_4s), Digest256{},
            dirty_tree.root(), ptree.root())
            .value();
    std::vector<MerkleInclusionProofV22> proofs(16U);
    for (std::uint32_t f = 0U; f != 16U; ++f) {
      proofs[f] = dirty_tree.build_inclusion_proof(f).value();
    }

    AppendDropQValidationInputV22 vin{};
    vin.source_geometry = g_4x4_55;
    vin.target_geometry = g_4x4_56;
    vin.live_logical_bytes = user_4s.size();
    vin.source_layout = shfpx;
    vin.source_shards = dirty_shards;
    vin.source_shard_proofs = proofs;
    vin.explicitly_requested_fast_path = HfptOperation::append_q;
    const auto p = evaluate_append_or_drop_q_6conditions(vin);
    HFS_CHECK(!p.eligible_for_fast_path &&
              p.rejection_code == TopologyRejectionCode::e_append_q_ineligible);
  }

  // 4. Multi-stripe DROP_Q (8 6 -> 5 with L = 7 * 4096 > min(6,7)*4096,
  //    V22-GRILL-R3-03) + insufficient headroom (E_MIGRATION_ENOSPC)!
  {
    AppendDropQValidationInputV22 vin{};
    vin.source_geometry = g_8_r6;
    vin.target_geometry = g_8_r5;
    vin.live_logical_bytes = 7ULL * 4096ULL;  // Multi-stripe on source!
    vin.explicitly_requested_fast_path = HfptOperation::drop_q;
    const auto p = evaluate_append_or_drop_q_6conditions(vin);
    HFS_CHECK(!p.eligible_for_fast_path &&
              p.rejection_code == TopologyRejectionCode::e_append_q_ineligible);

    vin.live_logical_bytes = 6ULL * 4096ULL;
    vin.aggregate_target_free_bytes = 2ULL * 4096ULL - 1ULL;  // < 2 * 4096!
    const auto enospc = evaluate_append_or_drop_q_6conditions(vin);
    HFS_CHECK(!enospc.eligible_for_fast_path &&
              enospc.rejection_code ==
                  TopologyRejectionCode::e_migration_enospc);

    // Condition 6: unbumped allocation_gen or layout_epoch MUST reject!
    TransformEnvV22 env_r6(80U, g_8_r6);
    TransformEnvV22 env_r5(80U, g_8_r5);
    const Bytes payload = make_pattern(6U * 4096U, 81U);
    ProductErasureCodecV22 codec;
    const auto shards = codec.encode_product_stripe(g_8_r6.wire(), payload).value();
    const auto stree =
        CanonicalBinaryMerkleTreeV22::from_shard_payloads(g_8_r6, shards).value();
    const auto stgts = env_r6.placement
                           .resolve_product_stripe_targets(
                               env_r6.cell_uuid, g_8_r6.wire(), 1ULL, 0U)
                           .value();
    const auto ptree =
        CanonicalBinaryMerkleTreeV22::from_placement_targets(g_8_r6, stgts)
            .value();
    auto hfpx =
        build_validated_hfpx_layout_v22(
            g_8_r6, env_r6.freshness, HfpxContainerKind::single_object,
            make_digest(82U), 1ULL, 0ULL, 0ULL, payload.size(), 1ULL,
            compute_hfpx_logical_content_digest(payload), Digest256{},
            stree.root(), ptree.root())
            .value();
    std::vector<MerkleInclusionProofV22> proofs(8U);
    for (std::uint32_t f = 0U; f != 8U; ++f) {
      proofs[f] = stree.build_inclusion_proof(f).value();
    }
    const auto stale_res = execute_append_or_drop_q_stripe_transform(
        g_8_r6, g_8_r5, hfpx, shards, proofs, env_r5.freshness, 2ULL, 0U,
        env_r5.placement, env_r5.signers, env_r5.store);
    HFS_CHECK(!stale_res.has_value() &&
              stale_res.error().code == PortErrc::stale_epoch);
    // Mismatched geometry_id in source_layout MUST reject!
    hfpx.geometry_id[0] ^= 0xFFU;
    auto bumped = env_r5.freshness;
    bumped.live_allocation_gen = 2ULL;
    HFS_CHECK(!execute_append_or_drop_q_stripe_transform(
                   g_8_r6, g_8_r5, hfpx, shards, proofs, bumped, 2ULL, 0U,
                   env_r5.placement, env_r5.signers, env_r5.store)
                   .has_value());
  }

  // 5. Concurrent TSan validation stress across 4 threads.
  std::vector<std::thread> workers;
  for (unsigned t = 0U; t != 4U; ++t) {
    workers.emplace_back([&, t]() {
      for (unsigned it = 0U; it != 30U; ++it) {
        AppendDropQValidationInputV22 vin{};
        vin.source_geometry = g_4x4_55;
        vin.target_geometry = g_4x4_56;
        vin.live_logical_bytes = (1ULL + ((t + it) % 6ULL)) * 4096ULL;
        const auto p = evaluate_append_or_drop_q_6conditions(vin);
        HFS_CHECK(p.eligible_for_fast_path &&
                  p.newly_written_or_relocated_shards == 10U);
      }
    });
  }
  for (auto& th : workers) th.join();
}

}  // namespace

int main() {
  test_r11_outermost_append_q_and_exact_relocation_budgets();
  test_r11_rejections_stride_shift_nonzero_tail_multistripe_and_tsan();
  std::printf("HRAID-009 T0 SUITE (R-11): ALL CHECKS PASSED\n");
  return 0;
}
