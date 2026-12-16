#include <harnessfs/raid/coldify/coldify.hpp>

#include <harnessfs/platform/crypto/ed25519.hpp>

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::format;
using namespace harnessfs::format::w6;
using namespace harnessfs::platform::ports;
using namespace harnessfs::platform::ports::w6;
using namespace harnessfs::raid::coldify;
using namespace harnessfs::raid::geometry;
using namespace harnessfs::raid::layout;
using namespace harnessfs::raid::placement;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "HRAID-006 CHECK FAILED at %s:%d: %s\n", __FILE__,  \
                   __LINE__, #cond);                                           \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Uuid make_uuid(std::uint32_t seed) {
  Uuid u{};
  for (std::size_t i = 0U; i != u.size(); ++i) {
    u[i] = static_cast<Byte>((seed * 37U + i * 19U + 7U) & 0xFFU);
  }
  return u;
}

Digest256 make_digest(std::uint32_t seed) {
  Digest256 d{};
  for (std::size_t i = 0U; i != d.size(); ++i) {
    d[i] = static_cast<Byte>((seed * 29U + i * 11U + 3U) & 0xFFU);
  }
  return d;
}

std::array<Byte, 32> make_seed(std::uint32_t seed) {
  std::array<Byte, 32> s{};
  for (std::size_t i = 0U; i != s.size(); ++i) {
    s[i] = static_cast<Byte>((seed ^ (0x5AU + i * 13U)) & 0xFFU);
  }
  return s;
}

Bytes make_pattern(std::size_t len, std::uint32_t tag) {
  Bytes b(len);
  for (std::size_t i = 0U; i != len; ++i) {
    b[i] = static_cast<Byte>((tag * 43U + i * 17U + 9U) & 0xFFU);
  }
  return b;
}

struct CellHarnessV22 {
  ProductGeometryDescriptor geom{};
  Uuid cluster_uuid{make_uuid(1U)};
  Digest256 auth_scope{make_digest(2U)};
  Uuid cell_uuid{make_uuid(3U)};
  OrthogonalDomainPlacementResolverV22 placement{};
  NodeReceiptSignerRegistry signers{};
  PagedProductLayoutStoreV22 store;
  HfpcSharedStripeLivenessTracker liveness{};
  LiveStripeFreshnessContext freshness{};
  ResolvedVoterConfig voter_cfg{};
  std::array<Byte, 32> v1_seed{make_seed(11U)};
  std::array<Byte, 32> v2_seed{make_seed(22U)};
  std::array<Byte, 32> v3_seed{make_seed(33U)};

  CellHarnessV22()
      : geom(ProductGeometryDescriptor::from_sides(
                 std::array<std::uint16_t, 2>{4U, 4U},
                 std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                 .value()),
        store(cluster_uuid, auth_scope) {
    const auto v1_kp = platform::crypto::ed25519_from_seed(v1_seed).value();
    const auto v2_kp = platform::crypto::ed25519_from_seed(v2_seed).value();
    const auto v3_kp = platform::crypto::ed25519_from_seed(v3_seed).value();
    voter_cfg = ResolvedVoterConfig{make_digest(90U),
                                    {{101, 1, v1_kp.public_key, false},
                                     {102, 1, v2_kp.public_key, false},
                                     {103, 1, v3_kp.public_key, false}}};
    store.set_voter_config(voter_cfg);

    CellPlacementConfigV22 pcfg{};
    pcfg.cell_uuid = cell_uuid;
    pcfg.edition = EditionKind::enterprise;
    pcfg.geometry = geom.wire();
    pcfg.axis_domain_kinds = {FaultDomainAxisKind::rack,
                              FaultDomainAxisKind::az};
    pcfg.placement_epoch = 1ULL;
    pcfg.roster_epoch = 1ULL;
    pcfg.active_grid_devices.resize(16U);

    const AuthorityScope kscope{cluster_uuid, cell_uuid, auth_scope};
    for (std::uint32_t f = 0U; f != 16U; ++f) {
      const auto c = geom.coord_from_flat_index(f).value();
      PhysicalDeviceInventoryEntry dev{};
      dev.cell_scoped_device_id = 1ULL + f;
      dev.node_id = 300ULL + f;
      dev.device_uuid = make_uuid(400U + f);
      dev.device_incarnation = make_uuid(500U + f);
      dev.key_epoch = 1ULL;
      dev.rack_id = "rack-" + std::to_string(c[0]);
      dev.az_id = "az-" + std::to_string(c[1]);
      dev.power_id = "pdu-" + std::to_string(f % 4U);
      dev.capacity_bytes = 1ULL << 40U;
      dev.free_bytes = 1ULL << 39U;
      pcfg.active_grid_devices[f] = dev;

      const auto nseed = make_seed(600U + f);
      const auto nkp = platform::crypto::ed25519_from_seed(nseed).value();
      HFS_CHECK(signers
                    .register_signer_key(dev.node_id, dev.key_epoch,
                                         KeyRole::node_receipt, kscope,
                                         nkp.public_key, make_digest(700U + f))
                    .ok());
      store.configure_node_seal_credential(
          f, {dev.node_id, dev.key_epoch, dev.device_incarnation, nseed});
    }
    pcfg.domain_requirements = {
        {FaultDomainAxisKind::rack, 4U, 1U, {4U, 4U, 4U, 4U}},
        {FaultDomainAxisKind::az, 4U, 1U, {4U, 4U, 4U, 4U}},
    };
    pcfg.old_voters = {
        {300ULL, false, "az-0", "rack-0", "pdu-0", ""},
        {305ULL, false, "az-1", "rack-1", "pdu-1", ""},
        {310ULL, false, "az-2", "rack-2", "pdu-2", ""},
    };
    const auto reg = placement.bind_and_register_cell(pcfg).value();

    freshness.cluster_uuid = cluster_uuid;
    freshness.authority_scope_id = auth_scope;
    freshness.cell_uuid = cell_uuid;
    freshness.live_authority_epoch = 5ULL;
    freshness.live_allocation_gen = 1ULL;
    freshness.live_placement_epoch = 1ULL;
    freshness.expected_membership_root = reg.membership_root;
  }

  GcProofV21 make_gc_proof(const Digest256& layout_digest,
                           bool physical_tag6) const {
    GcProofV21 gp{};
    gp.cluster_epoch = 5ULL;
    gp.frozen_seq = 50ULL;
    gp.target_content_id = layout_digest;
    gp.target_generation = 1ULL;
    gp.grace_epoch = 4ULL;
    std::array<Digest256, 6> inv{};
    for (std::size_t i = 0U; i != 6U; ++i) {
      gp.ref_fences[i] = {55ULL + i, 0ULL};
      inv[i] = make_digest(static_cast<std::uint32_t>(800U + i));
    }
    gp.required_features = kProductOnlyMask;
    gp.cluster_uuid = cluster_uuid;
    gp.authority_scope_id = auth_scope;
    gp.tombstone_seq = 70ULL;
    gp.authority_config_digest = voter_cfg.config_digest;
    gp.typed_fence_root = compute_gc_typed_fence_root_from_inventories_v21(
        gp.frozen_seq, gp.ref_fences, inv);
    gp.blake3_proof = compute_gc_proof_v21_digest(gp);

    Digest256 target{};
    QuorumPurposeTag tag = QuorumPurposeTag::gc_erase_v21_logical;
    if (physical_tag6) {
      tag = QuorumPurposeTag::gc_erase_v21_physical_layout;
      gp.layout_retire_ext =
          PhysicalLayoutRetireExtV22{layout_digest, 1ULL, make_uuid(999U)};
      target = compute_gc_target_v22_physical_layout(
          cell_uuid, *gp.layout_retire_ext, gp.blake3_proof);
    } else {
      target = compute_gc_target_v21_logical(cluster_uuid, auth_scope,
                                             gp.tombstone_seq, gp.blake3_proof);
    }
    gp.quorum_cert = {QuorumCertKind::cft_single,
                      tag,
                      2U,
                      0U,
                      cluster_uuid,
                      cell_uuid,
                      auth_scope,
                      5ULL,
                      2ULL,
                      71ULL,
                      1ULL,
                      voter_cfg.config_digest,
                      {},
                      target,
                      {}};
    gp.quorum_cert.signers = {
        sign_quorum_cert_entry(gp.quorum_cert, 101ULL, 1ULL, kQuorumRoleOld,
                               v1_seed)
            .value(),
        sign_quorum_cert_entry(gp.quorum_cert, 102ULL, 1ULL, kQuorumRoleOld,
                               v2_seed)
            .value()};
    return gp;
  }
};

void test_r06_random_4k_zero_rmw_and_hfpc_liveness() {
  CellHarnessV22 h;
  CoalescerConfigV22 cfg{};
  cfg.geometry = h.geom;
  cfg.freshness = h.freshness;
  cfg.durability_policy.hot_replication_r = 3U;
  cfg.durability_policy.manifest_and_history_replication = 3U;
  cfg.durability_policy.locator_metadata_replication = 3U;
  cfg.durability_policy.raft_voter_count = 3U;
  cfg.hfpc_extent_alignment = 4096ULL;

  HotToColdHypercubeCoalescerV22 coalescer(cfg, h.placement, h.signers, h.store,
                                           h.liveness);

  // Issue 6 x 4 KiB random writes across 6 distinct objects, plus overwrite
  // objects 0 and 2 in HOT before coldifying!
  std::vector<Bytes> expected_payloads(6U);
  for (std::uint32_t i = 0U; i != 6U; ++i) {
    const Bytes v1 = make_pattern(4096U, 10U + i);
    const auto wr =
        coalescer.ingest_write(make_digest(100U + i), 1ULL, 0ULL, v1, false);
    HFS_CHECK(wr.has_value());
    HFS_CHECK(wr.value().foreground_product_rmw_ops == 0ULL);
    HFS_CHECK(wr.value().hot_logged_bytes == 4096ULL);
    HFS_CHECK(wr.value().direct_cold_bypassed_bytes == 0ULL);
    expected_payloads[i] = v1;
  }

  // Overwrite object 0 and object 2 in HOT-Log -> must coalesce cleanly!
  expected_payloads[0] = make_pattern(4096U, 900U);
  expected_payloads[2] = make_pattern(4096U, 902U);
  HFS_CHECK(coalescer
                .ingest_write(make_digest(100U), 1ULL, 0ULL,
                              expected_payloads[0], false)
                .value()
                .foreground_product_rmw_ops == 0ULL);
  HFS_CHECK(coalescer
                .ingest_write(make_digest(102U), 1ULL, 0ULL,
                              expected_payloads[2], false)
                .value()
                .foreground_product_rmw_ops == 0ULL);
  HFS_CHECK(coalescer.pending_hot_extent_count() == 6U);

  // Flush HOT-Log: 6 x 4 KiB = 24 KiB <= 9 * 4 KiB = 36 KiB -> packs into 1
  // shared HFPC container stripe with complete N_c = 16 verified receipts!
  const auto fl = coalescer.flush_hot_log_to_cold(36864ULL);
  HFS_CHECK(fl.has_value());
  HFS_CHECK(fl.value().overwritten_coalesced_away_bytes == 8192ULL);
  HFS_CHECK(fl.value().single_object_stripes.empty());
  HFS_CHECK(fl.value().packed_hfpc_stripes.size() == 1U);
  const auto& hfpc_sum = fl.value().packed_hfpc_stripes[0];
  HFS_CHECK(hfpc_sum.container_kind == HfpxContainerKind::packed_container_hfpc);
  HFS_CHECK(hfpc_sum.distinct_receipt_count == 16U);
  HFS_CHECK(hfpc_sum.raft_publish_command_bytes == 452U &&
            hfpc_sum.raft_publish_command_bytes <= 1024U);

  // Verify all 6 packed objects read back byte-identically from COLD HFPC!
  for (std::uint32_t i = 0U; i != 6U; ++i) {
    const auto rd =
        coalescer.read_extent(make_digest(100U + i), 1ULL, 0ULL, 4096ULL);
    HFS_CHECK(rd.has_value() && rd.value() == expected_payloads[i]);
  }

  // Overwrite / tombstone 5 of the 6 objects (objects 0..4), leaving object 5
  // live in the shared HFPC stripe!
  for (std::uint32_t i = 0U; i != 5U; ++i) {
    HFS_CHECK(h.liveness
                  .mark_extent_unreferenced(hfpc_sum.object_or_container_id,
                                            make_digest(100U + i), 1ULL, 0ULL)
                  .ok());
  }
  const auto live_st =
      h.liveness.query_liveness(hfpc_sum.object_or_container_id).value();
  HFS_CHECK(live_st.live_extent_count == 1U &&
            live_st.retired_extent_count == 5U &&
            !live_st.eligible_for_physical_retirement);

  // Object 5 MUST still read back with 0 cross-object corruption, while
  // retired object 0 fails closed!
  HFS_CHECK(coalescer.read_extent(make_digest(105U), 1ULL, 0ULL, 4096ULL)
                .value() == expected_payloads[5]);
  HFS_CHECK(coalescer.read_extent(make_digest(100U), 1ULL, 0ULL, 4096ULL)
                .error()
                .code == PortErrc::not_found);

  // Attempting physical retirement while object 5 is still live MUST fail!
  const auto phys_gp = h.make_gc_proof(hfpc_sum.layout_digest, true);
  HFS_CHECK(h.liveness
                .retire_unreferenced_hfpc_stripe(
                    hfpc_sum.object_or_container_id, h.store, phys_gp)
                .error()
                .code == PortErrc::already_exists);

  // Retire final object 5 -> logical tag=2 MUST fail, physical tag=6 MUST pass!
  HFS_CHECK(h.liveness
                .mark_extent_unreferenced(hfpc_sum.object_or_container_id,
                                          make_digest(105U), 1ULL, 0ULL)
                .ok());
  const auto log_gp = h.make_gc_proof(hfpc_sum.layout_digest, false);
  HFS_CHECK(h.liveness
                .retire_unreferenced_hfpc_stripe(
                    hfpc_sum.object_or_container_id, h.store, log_gp)
                .error()
                .code == PortErrc::permission_denied);

  HFS_CHECK(h.liveness
                .retire_unreferenced_hfpc_stripe(
                    hfpc_sum.object_or_container_id, h.store, phys_gp)
                .ok());
  for (std::uint32_t f = 0U; f != 16U; ++f) {
    const ProductShardAddressV22 addr{h.cell_uuid, hfpc_sum.layout_digest, f,
                                      1ULL, 1ULL};
    HFS_CHECK(h.store.read_product_shard(addr).error().code ==
              PortErrc::not_found);
  }
}

void test_r06_direct_bypass_tail_protection_disjoint_wa_and_durability() {
  CellHarnessV22 h;
  CoalescerConfigV22 cfg{};
  cfg.geometry = h.geom;
  cfg.freshness = h.freshness;
  cfg.durability_policy.hot_replication_r = 2U;

  HotToColdHypercubeCoalescerV22 coalescer(cfg, h.placement, h.signers, h.store,
                                           h.liveness);

  // 1. Direct full-stripe COLD bypass (2 * 36,864 = 73,728 B) + unaligned tail
  //    (7,777 B) routed into replicated HOT-Log (V22-GRILL-R2-43)!
  const std::size_t stripe_cap =
      static_cast<std::size_t>(h.geom.metrics().stripe_data_bytes);  // 36,864 B
  const Bytes stream = make_pattern(2U * stripe_cap + 7777U, 55U);
  const Digest256 stream_obj = make_digest(555U);

  const auto wr = coalescer.ingest_write(stream_obj, 1ULL, 0ULL, stream, true);
  HFS_CHECK(wr.has_value());
  HFS_CHECK(wr.value().direct_cold_stripes.size() == 2U);
  HFS_CHECK(wr.value().direct_cold_bypassed_bytes == 2ULL * stripe_cap);
  HFS_CHECK(wr.value().hot_logged_bytes == 7777ULL);
  HFS_CHECK(wr.value().foreground_product_rmw_ops == 0ULL);
  HFS_CHECK(coalescer.pending_hot_extent_count() == 1U);

  // Verify both bypassed COLD stripes AND the HOT-protected tail read back!
  for (std::size_t s = 0U; s != 2U; ++s) {
    const auto rd = coalescer.read_extent(stream_obj, 1ULL, s * stripe_cap,
                                          stripe_cap);
    HFS_CHECK(rd.has_value() &&
              std::equal(rd.value().begin(), rd.value().end(),
                         stream.begin() + static_cast<std::ptrdiff_t>(s * stripe_cap)));
  }
  const auto tail_hot =
      coalescer.read_extent(stream_obj, 1ULL, 2ULL * stripe_cap, 7777ULL);
  HFS_CHECK(tail_hot.has_value() &&
            std::equal(tail_hot.value().begin(), tail_hot.value().end(),
                       stream.begin() + static_cast<std::ptrdiff_t>(2U * stripe_cap)));

  // Also ingest an extra 4 KiB HOT extent that stays unflushed when we check WA
  // before flush, then flush everything and re-verify WA!
  const Bytes extra_hot = make_pattern(4096U, 77U);
  HFS_CHECK(coalescer
                .ingest_write(make_digest(556U), 1ULL, 0ULL, extra_hot, false)
                .has_value());
  coalescer.record_gc_and_meta_overhead(4096ULL, 1024ULL);

  const auto wa_pre = coalescer.snapshot_wa_telemetry().value();
  HFS_CHECK(wa_pre.foreground_product_rmw_ops == 0ULL);
  HFS_CHECK(std::fabs((wa_pre.h_hot_only_disjoint_fraction +
                       wa_pre.b_direct_cold_bypass_fraction +
                       wa_pre.c_coldified_fraction) -
                      1.0) < 1e-12);
  HFS_CHECK(std::fabs((wa_pre.h_hot_ingested_fraction +
                       wa_pre.b_direct_cold_bypass_fraction) -
                      1.0) < 1e-12);
  // Bypassed bytes MUST NOT be charged HOT replication r!
  HFS_CHECK(std::fabs(wa_pre.wa_hot_component -
                      wa_pre.h_hot_ingested_fraction * 2.0) < 1e-12);

  // Flush HOT extents -> now c == h_ingested, h_hot_only == 0, b + c == 1.0!
  HFS_CHECK(coalescer.flush_hot_log_to_cold(stripe_cap).has_value());
  const auto wa_post = coalescer.snapshot_wa_telemetry().value();
  HFS_CHECK(std::fabs(wa_post.h_hot_only_disjoint_fraction) < 1e-12);
  HFS_CHECK(std::fabs((wa_post.b_direct_cold_bypass_fraction +
                       wa_post.c_coldified_fraction) -
                      1.0) < 1e-12);
  const double exp_data_wa =
      wa_post.h_hot_ingested_fraction * 2.0 +
      (wa_post.b_direct_cold_bypass_fraction / wa_post.u_b_bypass_fill +
       wa_post.c_coldified_fraction / wa_post.u_c_coldify_fill) *
          (16.0 / 9.0);
  HFS_CHECK(std::fabs(wa_post.wa_data_path_only - exp_data_wa) < 1e-11);
  HFS_CHECK(wa_post.wa_gc_measured > 0.0 && wa_post.wa_meta_measured > 0.0);

  // Concurrent TSan stress on read_extent + snapshot_wa_telemetry.
  std::vector<std::thread> workers;
  for (unsigned t = 0U; t != 4U; ++t) {
    workers.emplace_back([&, t]() {
      for (unsigned it = 0U; it != 20U; ++it) {
        if ((t + it) % 2U == 0U) {
          const auto rd =
              coalescer.read_extent(stream_obj, 1ULL, 0ULL, stripe_cap);
          HFS_CHECK(rd.has_value() && rd.value().size() == stripe_cap);
        } else {
          const auto rd =
              coalescer.read_extent(make_digest(556U), 1ULL, 0ULL, 4096ULL);
          HFS_CHECK(rd.has_value() && rd.value() == extra_hot);
        }
        HFS_CHECK(coalescer.snapshot_wa_telemetry().has_value());
      }
    });
  }
  for (auto& th : workers) th.join();

  // 2. 3-Layer Durability Honesty & E_HOT_WEAKER_THAN_SLA (V22-GRILL-R2-10)!
  const auto geom_8_4_r6 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 4>{8U, 8U, 8U, 8U},
          std::array<std::uint8_t, 4>{2U, 2U, 2U, 2U}, 65536U)
          .value();
  HFS_CHECK(geom_8_4_r6.metrics().f_any == 80U);

  ThreeLayerDurabilityInput d_in{};
  d_in.hot_replication_r = 2U;  // F_hot = 1
  d_in.manifest_and_history_replication = 3U;  // F_manifest = 2
  d_in.locator_metadata_replication = 3U;  // F_locator = 2
  d_in.raft_voter_count = 5U;  // F_online = 2
  d_in.has_unflushed_hot_data = true;
  d_in.claim_unified_sla = false;

  const auto v_unflushed = evaluate_three_layer_durability(geom_8_4_r6, d_in);
  HFS_CHECK(v_unflushed.admitted);
  HFS_CHECK(v_unflushed.f_cold_shard_tolerance == 80U);
  HFS_CHECK(v_unflushed.f_end_to_end_object_durability == 1U);
  HFS_CHECK(v_unflushed.f_online_write_availability == 2U);

  d_in.has_unflushed_hot_data = false;
  const auto v_flushed = evaluate_three_layer_durability(geom_8_4_r6, d_in);
  HFS_CHECK(v_flushed.admitted &&
            v_flushed.f_end_to_end_object_durability == 2U);

  // Unified SLA with r=0 and sync_coded_staging=false -> E_HOT_WEAKER_THAN_SLA!
  ThreeLayerDurabilityInput bad_r0 = d_in;
  bad_r0.hot_replication_r = 0U;
  bad_r0.sync_coded_staging = false;
  bad_r0.claim_unified_sla = true;
  bad_r0.required_arbitrary_failures_sla = 1U;
  const auto v_r0 = evaluate_three_layer_durability(geom_8_4_r6, bad_r0);
  HFS_CHECK(!v_r0.admitted &&
            v_r0.rejection_code == TopologyRejectionCode::e_hot_weaker_than_sla);

  // Coalescer must reject foreground writes fail-closed under bad_r0!
  CoalescerConfigV22 bad_cfg = cfg;
  bad_cfg.durability_policy = bad_r0;
  HotToColdHypercubeCoalescerV22 bad_coalescer(
      bad_cfg, h.placement, h.signers, h.store, h.liveness);
  HFS_CHECK(bad_coalescer
                .ingest_write(make_digest(777U), 1ULL, 0ULL, extra_hot, false)
                .error()
                .code == PortErrc::permission_denied);

  // Unified SLA with r=2 (F_hot=1) claiming F_required=2 -> E_HOT_WEAKER_THAN_SLA!
  ThreeLayerDurabilityInput bad_rep2 = d_in;
  bad_rep2.hot_replication_r = 2U;
  bad_rep2.claim_unified_sla = true;
  bad_rep2.required_arbitrary_failures_sla = 2U;
  const auto v_rep2 = evaluate_three_layer_durability(geom_8_4_r6, bad_rep2);
  HFS_CHECK(!v_rep2.admitted &&
            v_rep2.rejection_code ==
                TopologyRejectionCode::e_hot_weaker_than_sla);

  // Unified SLA with r=0 + sync_coded_staging=true (F_stage=2) passes F_req=2!
  ThreeLayerDurabilityInput ok_sync = bad_r0;
  ok_sync.sync_coded_staging = true;
  ok_sync.sync_coded_staging_f_any = 2U;
  ok_sync.required_arbitrary_failures_sla = 2U;
  const auto v_sync = evaluate_three_layer_durability(geom_8_4_r6, ok_sync);
  HFS_CHECK(v_sync.admitted &&
            v_sync.rejection_code == TopologyRejectionCode::none);
}

}  // namespace

int main() {
  test_r06_random_4k_zero_rmw_and_hfpc_liveness();
  test_r06_direct_bypass_tail_protection_disjoint_wa_and_durability();
  std::printf("HRAID-006 T0 SUITE (R-06): ALL CHECKS PASSED\n");
  return 0;
}
