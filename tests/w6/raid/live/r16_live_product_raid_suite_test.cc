#include <harnessfs/edition/decision.hpp>
#include <harnessfs/edition/w6/paged_scale_roster.hpp>
#include <harnessfs/edition/w6/scale_admission.hpp>
#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raid/advisor/advisor.hpp>
#include <harnessfs/raid/append_q/append_q.hpp>
#include <harnessfs/raid/codec/product_codec.hpp>
#include <harnessfs/raid/coldify/coldify.hpp>
#include <harnessfs/raid/federation/federation.hpp>
#include <harnessfs/raid/geometry/geometry.hpp>
#include <harnessfs/raid/layout/layout.hpp>
#include <harnessfs/raid/placement/product_placement.hpp>
#include <harnessfs/raid/repair/repair.hpp>
#include <harnessfs/raid/transition/transition.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs::edition;
using namespace harnessfs::edition::w6;
using namespace harnessfs::format;
using namespace harnessfs::format::w6;
using namespace harnessfs::platform::crypto;
using namespace harnessfs::platform::ports;
using namespace harnessfs::platform::ports::w6;
using namespace harnessfs::raid::advisor;
using namespace harnessfs::raid::append_q;
using namespace harnessfs::raid::codec;
using namespace harnessfs::raid::federation;
using namespace harnessfs::raid::geometry;
using namespace harnessfs::raid::layout;
using namespace harnessfs::raid::placement;
using namespace harnessfs::raid::repair;
using namespace harnessfs::raid::transition;

#define R16_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "HRAID-012 R-16 CHECK FAILED at %s:%d: %s\n",       \
                   __FILE__, __LINE__, #cond);                                 \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Uuid make_uuid(std::uint32_t seed) {
  Blake3Hasher h;
  h.update("HRAID012-R16-UUID");
  h.update_le32(seed);
  const auto d = h.finalize();
  Uuid u{};
  std::copy_n(d.begin(), u.size(), u.begin());
  return u;
}

Digest256 make_digest(std::uint32_t seed) {
  Blake3Hasher h;
  h.update("HRAID012-R16-DIGEST");
  h.update_le32(seed);
  return h.finalize();
}

std::array<Byte, 32> make_seed(std::uint32_t seed) {
  Blake3Hasher h;
  h.update("HRAID012-R16-SEED");
  h.update_le32(seed);
  return h.finalize();
}

Bytes make_payload(std::size_t len, std::uint64_t seed) {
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

std::string read_text_file(const std::filesystem::path& p) {
  std::ifstream ifs(p, std::ios::binary);
  R16_CHECK(ifs.good());
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

std::filesystem::path locate_repo_root(int argc, char** argv) {
  for (int i = 1; i + 1 < argc; ++i) {
    if (std::string_view(argv[i]) == "--repo-root") {
      return std::filesystem::path(argv[i + 1]);
    }
  }
  auto has_markers = [](const std::filesystem::path& p) {
    return std::filesystem::exists(
               p / "compatibility/w6/qualification_profiles.json") &&
           std::filesystem::exists(
               p / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json");
  };
  for (std::filesystem::path base : {std::filesystem::current_path(),
                                     std::filesystem::path(__FILE__).parent_path()}) {
    for (int depth = 0; depth != 8; ++depth) {
      if (has_markers(base)) {
        return base;
      }
      if (!base.has_parent_path() || base.parent_path() == base) {
        break;
      }
      base = base.parent_path();
    }
  }
  return std::filesystem::current_path();
}

struct LiveCellEnv {
  Uuid cluster_uuid{};
  Uuid cell_uuid{};
  AuthorityScope scope{};
  ProductGeometryDescriptor geom{};
  std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> voters{};
  std::unique_ptr<SmallRaftAuthorityGroupV22> authority{};
  OrthogonalDomainPlacementResolverV22 placement{};
  NodeReceiptSignerRegistry signers{};
  std::unique_ptr<PagedProductLayoutStoreV22> store{};
  std::vector<PhysicalDeviceInventoryEntry> devices{};
  std::vector<std::array<Byte, 32>> node_seeds{};
  Digest256 membership_root{};
  LiveStripeFreshnessContext freshness{};

  LiveCellEnv(const Uuid& cid, std::uint32_t tag_base,
              const ProductGeometryDescriptor& g,
              std::uint64_t per_dev_free = (1ULL << 36U),
              std::optional<Uuid> fixed_cell_uuid = std::nullopt)
      : cluster_uuid(cid),
        cell_uuid(fixed_cell_uuid.value_or(make_uuid(tag_base))),
        scope{cid, cell_uuid, make_digest(tag_base + 1U)},
        geom(g) {
    for (std::uint32_t i = 0U; i != 3U; ++i) {
      voters.push_back(
          {2000ULL + tag_base + i, 1ULL, make_seed(tag_base + 10U + i), false});
    }
    authority = std::make_unique<SmallRaftAuthorityGroupV22>(
        AuthorityGroupKind::cell_placement, scope, 7ULL, voters);
    store = std::make_unique<PagedProductLayoutStoreV22>(
        cluster_uuid, scope.authority_scope_id,
        authority->resolved_voter_config());

    const std::uint32_t n_c = geom.total_positions();
    devices.resize(n_c);
    node_seeds.resize(n_c);
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      const auto c = geom.coord_from_flat_index(f).value();
      PhysicalDeviceInventoryEntry d{};
      d.cell_scoped_device_id = 1ULL + f;
      d.node_id = 9000ULL + static_cast<std::uint64_t>(tag_base) * 200ULL + f;
      d.device_uuid = make_uuid(tag_base * 1000U + 100U + f);
      d.device_incarnation = make_uuid(tag_base * 1000U + 500U + f);
      d.key_epoch = 1ULL;
      d.rack_id = "rack-" + std::to_string(c[0]);
      d.az_id = "az-" + std::to_string(c[1]);
      d.power_id =
          "pdu-" + std::to_string(geom.dimensions() >= 3U ? c[2] : (f % 4U));
      d.tor_id = "tor-" + std::to_string(c[0]);
      d.capacity_bytes = per_dev_free * 2ULL;
      d.free_bytes = per_dev_free;
      devices[f] = d;

      node_seeds[f] = make_seed(tag_base * 1000U + 800U + f);
      const auto kp = ed25519_from_seed(node_seeds[f]).value();
      R16_CHECK(
          signers
              .register_signer_key(d.node_id, d.key_epoch,
                                   KeyRole::node_receipt, scope, kp.public_key,
                                   make_digest(tag_base * 1000U + 900U + f))
              .ok());
      store->configure_node_seal_credential(
          f, {d.node_id, d.key_epoch, d.device_incarnation, node_seeds[f]});
    }

    CellPlacementConfigV22 pcfg{};
    pcfg.cell_uuid = cell_uuid;
    pcfg.edition = EditionKind::enterprise;
    pcfg.geometry = geom.wire();
    if (geom.dimensions() >= 3U) {
      pcfg.axis_domain_kinds = {FaultDomainAxisKind::rack,
                                FaultDomainAxisKind::az,
                                FaultDomainAxisKind::power};
    } else if (geom.dimensions() == 2U) {
      pcfg.axis_domain_kinds = {FaultDomainAxisKind::rack,
                                FaultDomainAxisKind::az};
    } else {
      pcfg.axis_domain_kinds = {FaultDomainAxisKind::rack};
    }
    pcfg.placement_epoch = 1ULL;
    pcfg.roster_epoch = 1ULL;
    pcfg.active_grid_devices = devices;
    const auto reg = placement.bind_and_register_cell(pcfg).value();
    membership_root = reg.membership_root;

    freshness.cluster_uuid = cluster_uuid;
    freshness.authority_scope_id = scope.authority_scope_id;
    freshness.cell_uuid = cell_uuid;
    freshness.live_authority_epoch = 7ULL;
    freshness.live_allocation_gen = 1ULL;
    freshness.live_placement_epoch = 1ULL;
    freshness.expected_membership_root = membership_root;
  }

  [[nodiscard]] TransitionCellRuntimeV22 runtime() {
    std::vector<std::uint64_t> frees;
    frees.reserve(devices.size());
    for (const auto& d : devices) {
      frees.push_back(d.free_bytes);
    }
    return TransitionCellRuntimeV22{
        cell_uuid,      geom,      scope, authority.get(),  &placement,
        &signers,       store.get(), 1ULL, 1ULL,
        membership_root, std::move(frees)};
  }
};

struct RepairAuditTuple {
  std::uint16_t r_theoretical_min{};
  std::uint16_t r_selected_axis{};
  std::uint16_t actual_io_reads{};
};

RepairAuditTuple verify_single_disk_repair_tuple(
    const ProductGeometryDescriptor& geom, std::span<const Bytes> shards,
    std::uint32_t erased_flat,
    std::span<const AxisRepairLocalityCost> locality = {}) {
  const std::uint32_t n_c = geom.total_positions();
  std::vector<std::uint8_t> surviving_bitmap(n_c, 1U);
  surviving_bitmap[erased_flat] = 0U;

  ScopedMinimumReadRepairScheduler sched;
  const auto plan = sched
                        .plan_single_symbol_repair(geom, erased_flat,
                                                   surviving_bitmap, false,
                                                   locality)
                        .value();
  R16_CHECK(plan.repair_window_feasible);
  R16_CHECK(plan.helper_flat_indices.size() == plan.report.actual_io_reads);

  std::vector<std::optional<Bytes>> avail(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    if (f != erased_flat) {
      avail[f] = shards[f];
    }
  }
  const Digest256 expected_leaf =
      compute_hfpx_shard_leaf(erased_flat, shards[erased_flat]);
  const Bytes repaired =
      sched
          .execute_single_symbol_repair(geom, erased_flat, avail, false,
                                        locality, expected_leaf)
          .value();
  R16_CHECK(repaired == shards[erased_flat]);
  return {plan.report.r_theoretical_min, plan.report.r_selected_axis,
          plan.report.actual_io_reads};
}

void verify_certified_append_or_drop_q(
    std::uint32_t tag, const ProductGeometryDescriptor& gs,
    const ProductGeometryDescriptor& gt, const Bytes& payload,
    std::uint32_t exp_stat, std::uint32_t exp_reloc, std::uint32_t exp_new_q,
    std::uint32_t exp_synth_zero) {
  const Uuid cid = make_uuid(4000U + tag);
  const Uuid shared_cell = make_uuid(4100U + tag);
  LiveCellEnv src_env(cid, 4200U + tag, gs, (1ULL << 36U), shared_cell);
  LiveCellEnv dst_env(cid, 4200U + tag, gt, (1ULL << 36U), shared_cell);

  ProductErasureCodecV22 codec;
  const auto src_shards = codec.encode_product_stripe(gs.wire(), payload).value();
  const auto fresh_dst = codec.encode_product_stripe(gt.wire(), payload).value();
  const auto src_stree =
      CanonicalBinaryMerkleTreeV22::from_shard_payloads(gs, src_shards).value();
  const auto src_targets =
      src_env.placement
          .resolve_product_stripe_targets(src_env.cell_uuid, gs.wire(), 1ULL, 0U)
          .value();
  const auto src_ptree =
      CanonicalBinaryMerkleTreeV22::from_placement_targets(gs, src_targets)
          .value();
  const Digest256 obj_id = make_digest(4500U + tag);
  const Digest256 logical_dig = compute_hfpx_logical_content_digest(payload);
  const auto src_hfpx =
      build_validated_hfpx_layout_v22(
          gs, src_env.freshness, HfpxContainerKind::single_object, obj_id, 1ULL,
          0ULL, 0ULL, payload.size(), 1ULL, logical_dig, Digest256{},
          src_stree.root(), src_ptree.root())
          .value();

  std::vector<MerkleInclusionProofV22> src_proofs(gs.total_positions());
  for (std::uint32_t f = 0U; f != gs.total_positions(); ++f) {
    src_proofs[f] = src_stree.build_inclusion_proof(f).value();
  }

  auto dst_fresh = dst_env.freshness;
  dst_fresh.live_allocation_gen = 2ULL;
  const auto out =
      execute_append_or_drop_q_stripe_transform(
          gs, gt, src_hfpx, src_shards, src_proofs, dst_fresh, 2ULL, 0U,
          dst_env.placement, dst_env.signers, *dst_env.store)
          .value();

  R16_CHECK(out.plan.eligible_for_fast_path &&
            out.plan.all_six_conditions_certified);
  R16_CHECK(out.plan.stationary_data_shards == exp_stat);
  R16_CHECK(out.plan.relocated_p_or_pp_shards == exp_reloc);
  R16_CHECK(out.plan.newly_computed_q_shards == exp_new_q);
  R16_CHECK(out.plan.synthesized_zero_data_shards == exp_synth_zero);

  std::set<std::uint32_t> seen_src;
  for (const auto& entry : out.plan.target_slot_map) {
    if (entry.source_flat_index.has_value()) {
      R16_CHECK(seen_src.insert(*entry.source_flat_index).second);
    }
  }
  R16_CHECK(out.target_shards == fresh_dst);
  R16_CHECK(out.target_hfpx_layout.allocation_gen == 2ULL);
  R16_CHECK(out.target_hfpx_layout.logical_content_digest == logical_dig);
  R16_CHECK(out.publication_bundle.commit_root.distinct_receipt_count ==
            gt.total_positions());

  // Decode target stripe via PeelingAndResidualDecoder and verify Forge identity invariance.
  std::vector<Digest256> dst_leaves(gt.total_positions());
  std::vector<std::optional<Bytes>> dst_surv(gt.total_positions());
  for (std::uint32_t f = 0U; f != gt.total_positions(); ++f) {
    dst_leaves[f] = compute_hfpx_shard_leaf(f, out.target_shards[f]);
    dst_surv[f] = out.target_shards[f];
  }
  dst_surv[0].reset();  // Verify live degraded read immediately after switch!
  PeelingAndResidualDecoder dec({true, 64U});
  const auto decoded =
      dec.decode_stripe(gt, payload.size(), logical_dig, dst_leaves, dst_surv)
          .value();
  R16_CHECK(decoded.outcome == ResidualDecodeOutcome::recovered);
  R16_CHECK(decoded.logical_payload == payload);
  const auto fw_before =
      compute_forge_logical_identity_witness(cid, obj_id, 1ULL, "object.bin",
                                             payload)
          .value();
  const auto fw_after =
      compute_forge_logical_identity_witness(cid, obj_id, 1ULL, "object.bin",
                                             decoded.logical_payload)
          .value();
  R16_CHECK(fw_before == fw_after);
}

// ============================================================================
// PILLAR 1: Community 4-Node Plain 1D RAID-5 (3+1) Non-Regression
// ============================================================================
void run_pillar1_community_4node_raid5_non_regression() {
  // 1a. Edition policy verification for Community 4-node plain 1D RAID-5 (3+1).
  const auto comm4 = resolve_community_protection(4ULL, 1U, true, false).value();
  R16_CHECK(comm4.storage_nodes == 4U);
  R16_CHECK(comm4.k_data == 3U && comm4.m_parity == 1U);
  R16_CHECK(comm4.d_min == 2U && comm4.f_any == 1U && comm4.r_repair == 3U);
  R16_CHECK(comm4.raft_voters == 3U && comm4.non_voting_storage_nodes == 1U);
  R16_CHECK(comm4.required_feature_mask == kCommunityMask);
  R16_CHECK(comm4.eta_exact.num == 3ULL &&
            comm4.eta_exact.den == 4ULL);
  R16_CHECK(comm4.wa_cold_exact.num == 4ULL &&
            comm4.wa_cold_exact.den == 3ULL);  // 1.333x physical amp!

  EditionGeometryPolicyInput comm_in{};
  comm_in.edition = EditionKind::community;
  comm_in.storage_nodes = 4ULL;
  const auto comm_verdict = evaluate_edition_geometry_policy(comm_in).value();
  R16_CHECK(comm_verdict.tier == ProtectionLineageTier::community_plain_raid5_1d);
  R16_CHECK(comm_verdict.required_feature_mask == kCommunityMask);

  // Strict > 4 storage node Community rejection (E_EDITION_LIMIT)!
  for (std::uint64_t bad_nodes : {5ULL, 8ULL, 16ULL}) {
    EditionGeometryPolicyInput bad_in{};
    bad_in.edition = EditionKind::community;
    bad_in.storage_nodes = bad_nodes;
    const auto res = evaluate_edition_geometry_policy(bad_in);
    R16_CHECK(!res.has_value() &&
              res.error().code == GeometryErrc::e_edition_limit);
  }

  // Verify legacy Enterprise 5..7-node 1D EC continuity still succeeds.
  for (std::uint64_t leg_n : {5ULL, 6ULL, 7ULL}) {
    const auto opts = resolve_legacy_enterprise_1d_continuity(leg_n).value();
    R16_CHECK(!opts.empty());
  }

  // 1b. Encode real 4-node 1D RAID-5 (3+1) stripe, fail EVERY single node 0..3,
  //     assert exact R_repair = (3, 3, 3) rebuild and byte-exact recovery!
  const auto g4_r5 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 1>{4U}, std::array<std::uint8_t, 1>{1U},
          4096U)
          .value();
  R16_CHECK(g4_r5.total_positions() == 4U && g4_r5.data_positions() == 3U);
  R16_CHECK(g4_r5.metrics().d_min == 2U && g4_r5.metrics().f_any == 1U &&
            g4_r5.metrics().r_repair == 3U);

  ProductErasureCodecV22 codec;
  PeelingAndResidualDecoder dec({true, 64U});
  const Bytes payload = make_payload(3U * 4096U - 137U, 1004ULL);
  const auto shards = codec.encode_product_stripe(g4_r5.wire(), payload).value();
  R16_CHECK(shards.size() == 4U);
  const Digest256 ldig = compute_hfpx_logical_content_digest(payload);
  std::vector<Digest256> leaves(4U);
  for (std::uint32_t f = 0U; f != 4U; ++f) {
    leaves[f] = compute_hfpx_shard_leaf(f, shards[f]);
  }

  for (std::uint32_t failed_node = 0U; failed_node != 4U; ++failed_node) {
    const auto tup = verify_single_disk_repair_tuple(g4_r5, shards, failed_node);
    R16_CHECK(tup.r_theoretical_min == 3U && tup.r_selected_axis == 3U &&
              tup.actual_io_reads == 3U);

    std::vector<std::optional<Bytes>> degraded(4U);
    for (std::uint32_t f = 0U; f != 4U; ++f) {
      if (f != failed_node) {
        degraded[f] = shards[f];
      }
    }
    const auto dr =
        dec.decode_stripe(g4_r5, payload.size(), ldig, leaves, degraded).value();
    R16_CHECK(dr.outcome == ResidualDecodeOutcome::recovered);
    R16_CHECK(dr.logical_payload == payload);
  }

  // Two simultaneous node failures in 3+1 MUST fail closed (unrecoverable)!
  const std::array<std::uint8_t, 4> two_down{0U, 0U, 1U, 1U};
  const auto mrep = dec.evaluate_mask_recoverability(g4_r5, two_down).value();
  R16_CHECK(!mrep.recoverable_by_peeling && !mrep.recoverable_by_deployed_profile);

  // 1c. ScaleAdmissionEngineV22 Community 2..4 admitted, 5 rejected (E_EDITION_LIMIT).
  ScaleAdmissionEngineV22 adm;
  const Uuid cluster = make_uuid(1100U);
  const CellUuid cell = make_uuid(1101U);
  const Digest256 r1 = make_digest(1102U);
  const Digest256 r2 = make_digest(1103U);
  ScaleAdmissionProposalV22 p4{};
  p4.operation = ScaleOperationV22::join;
  p4.baseline = {cluster, 1ULL, 1ULL, 3ULL, 3ULL, 1ULL, 1ULL, kCommunityMask,
                 r1, {}};
  p4.target_cell_uuid = cell;
  p4.proposed_storage_nodes = 4ULL;
  p4.proposed_federated_cells = 1ULL;
  p4.proposed_feature_mask = kCommunityMask;
  p4.proposed_roster_epoch = 2ULL;
  p4.cell_scoped_devices = 4ULL;
  p4.old_membership_root = r1;
  p4.new_membership_root = r2;
  p4.new_identity = "comm-node-4";
  p4.evaluation_unix_s = 1750000000ULL;
  const auto d4 = adm.decide(p4);
  R16_CHECK(d4.admitted() && d4.tier == EditionTierV22::community_2_to_4);

  auto p5 = p4;
  p5.baseline.committed_storage_nodes = 4ULL;
  p5.baseline.committed_high_water_storage_nodes = 4ULL;
  p5.proposed_storage_nodes = 5ULL;
  p5.cell_scoped_devices = 5ULL;
  p5.new_identity = "comm-node-5";
  const auto d5 = adm.decide(p5);
  R16_CHECK(!d5.admitted() &&
            d5.rejection_code == TopologyRejectionCode::e_edition_limit);

  std::printf(
      "[R-16 Pillar 1] Community 4-node 1D RAID-5 (3+1): R_repair=(3,3,3) "
      "1.333x amp, 4/4 single-node rebuilds byte-exact, >4 E_EDITION_LIMIT PASS\n");
}

// ============================================================================
// PILLAR 2: Enterprise Multi-Node Geometries, Switching, Outages & Federation
// ============================================================================
void run_pillar2_enterprise_scale_switching_and_federation() {
  ProductErasureCodecV22 codec;
  PeelingAndResidualDecoder dec({true, 64U});

  // --- 2A. 8-node 1D RAID-5 <-> 1D RAID-6 (APPEND_Q, DROP_Q & RESTRIPE fallback) ---
  const auto g8_r5 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 1>{8U}, std::array<std::uint8_t, 1>{1U},
          4096U)
          .value();
  const auto g8_r6 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 1>{8U}, std::array<std::uint8_t, 1>{2U},
          4096U)
          .value();
  R16_CHECK(validate_enterprise_product_cell(g8_r5).ok());
  R16_CHECK(validate_enterprise_product_cell(g8_r6).ok());
  R16_CHECK(g8_r5.metrics().d_min == 2U && g8_r5.metrics().r_repair == 7U);
  R16_CHECK(g8_r6.metrics().d_min == 3U && g8_r6.metrics().r_repair == 6U);

  const Bytes p8_fit = make_payload(6U * 4096U, 2008ULL);
  verify_certified_append_or_drop_q(1U, g8_r5, g8_r6, p8_fit, 6U, 1U, 1U, 0U);
  verify_certified_append_or_drop_q(2U, g8_r6, g8_r5, p8_fit, 6U, 1U, 0U, 1U);

  // Full 7-shard 8:1 payload MUST fail APPEND_Q with E_APPEND_Q_INELIGIBLE!
  {
    AppendDropQValidationInputV22 in_full{};
    in_full.source_geometry = g8_r5;
    in_full.target_geometry = g8_r6;
    in_full.live_logical_bytes = 7U * 4096U;
    in_full.explicitly_requested_fast_path = HfptOperation::append_q;
    const auto r = evaluate_append_or_drop_q_6conditions(in_full);
    R16_CHECK(!r.eligible_for_fast_path &&
              r.rejection_code == TopologyRejectionCode::e_append_q_ineligible);
  }

  // Repair read tuples for 8-node RAID-5 (7,7,7) and RAID-6 (6,6,6).
  const auto sh8_r5 = codec.encode_product_stripe(g8_r5.wire(), p8_fit).value();
  const auto sh8_r6 = codec.encode_product_stripe(g8_r6.wire(), p8_fit).value();
  const auto t8_r5 = verify_single_disk_repair_tuple(g8_r5, sh8_r5, 2U);
  const auto t8_r6 = verify_single_disk_repair_tuple(g8_r6, sh8_r6, 5U);
  R16_CHECK(t8_r5.r_theoretical_min == 7U && t8_r5.r_selected_axis == 7U &&
            t8_r5.actual_io_reads == 7U);
  R16_CHECK(t8_r6.r_theoretical_min == 6U && t8_r6.r_selected_axis == 6U &&
            t8_r6.actual_io_reads == 6U);

  // --- 2B. 16-node 4x4 5/5 <-> 5/6 <-> 6/6 (APPEND_Q, DROP_Q & RESTRIPE) ---
  const auto g4_55 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
          .value();
  const auto g4_56 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
          .value();
  const auto g4_65 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{2U, 1U}, 4096U)
          .value();
  const auto g4_66 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
          .value();
  R16_CHECK(g4_55.metrics().d_min == 4U && g4_55.metrics().f_any == 3U &&
            g4_55.metrics().r_repair == 3U);
  R16_CHECK(g4_56.metrics().d_min == 6U && g4_56.metrics().f_any == 5U &&
            g4_56.metrics().r_repair == 2U);
  R16_CHECK(g4_66.metrics().d_min == 9U && g4_66.metrics().f_any == 8U &&
            g4_66.metrics().r_repair == 2U);

  // Certified compact-stride APPEND_Q & DROP_Q on 4x4 with exact relocation counts!
  verify_certified_append_or_drop_q(3U, g4_55, g4_56,
                                    make_payload(6U * 4096U, 2016ULL), 6U, 6U,
                                    4U, 0U);
  verify_certified_append_or_drop_q(4U, g4_55, g4_66,
                                    make_payload(2U * 4096U - 123U, 2017ULL),
                                    4U, 5U, 7U, 0U);
  verify_certified_append_or_drop_q(5U, g4_66, g4_65,
                                    make_payload(4U * 4096U, 2018ULL), 4U, 8U,
                                    0U, 4U);

  // Interior-axis 4x4 5/5 -> 6/5 with L > 2*4096 MUST reject APPEND_Q!
  {
    AppendDropQValidationInputV22 in_int{};
    in_int.source_geometry = g4_55;
    in_int.target_geometry = g4_65;
    in_int.live_logical_bytes = 4U * 4096U;
    in_int.explicitly_requested_fast_path = HfptOperation::append_q;
    const auto r = evaluate_append_or_drop_q_6conditions(in_int);
    R16_CHECK(!r.eligible_for_fast_path &&
              r.rejection_code == TopologyRejectionCode::e_append_q_ineligible);
  }

  // Live intra-cell HFPT 9-phase RESTRIPE on 4x4 with delta write in (S0..S1].
  {
    const Uuid cid = make_uuid(2200U);
    LiveCellEnv c16(cid, 2210U, g4_55);
    RangeReservationTableV22 resv;
    OnlineTransitionEngineV22 eng(resv, nullptr);
    eng.register_cell_runtime(c16.runtime());

    const Bytes v1 = make_payload(7U * 4096U + 333U, 2211ULL);
    const Bytes v2 = make_payload(6U * 4096U + 555U, 2212ULL);
    const Digest256 oid = make_digest(2213U);
    R16_CHECK(eng.write_authoritative_object("forge/a", oid, 1ULL, v1).ok());

    TransitionPlanCreateRequestV22 req{};
    req.cluster_uuid = cid;
    req.authority_scope_id = c16.scope.authority_scope_id;
    req.plan_uuid = make_uuid(2220U);
    req.operation = HfptOperation::restripe;
    req.range_start_key = "forge/";
    req.range_end_key = "forge/~";

    auto pl = eng.create_plan(c16.cell_uuid, c16.cell_uuid, req).value();
    R16_CHECK(pl.phase == HfptPhase::planned);
    pl = eng.advance_to_pinned_and_fenced(req.plan_uuid).value();
    R16_CHECK(!eng.verify_raft_compaction_allowed(c16.cell_uuid, pl.base_seq_S0)
                   .ok());
    pl = eng.advance_to_copying_and_stage_base(req.plan_uuid).value();
    // Concurrent live mutation in (S0..S1] during COPYING!
    R16_CHECK(eng.write_authoritative_object("forge/a", oid, 2ULL, v2).ok());
    pl = eng.advance_to_drain_and_replay(req.plan_uuid, false).value();
    // Writers MUST be fenced during DRAIN_AND_REPLAY!
    R16_CHECK(
        !eng.write_authoritative_object("forge/b", make_digest(2214U), 1ULL, v1)
             .ok());
    pl = eng.advance_to_verified_final(req.plan_uuid).value();
    // Uncertain Raft CAS crash -> idempotent recovery to 5:COMMITTED!
    R16_CHECK(!eng.commit_cutover_cas(req.plan_uuid, true, false).has_value());
    pl = eng.recover_plan_after_crash(req.plan_uuid).value();
    R16_CHECK(pl.phase == HfptPhase::committed);
    R16_CHECK(!eng.abort_pre_commit_plan(req.plan_uuid).has_value());
    // Source snapshot reader pin blocks premature deletion!
    R16_CHECK(eng.pin_source_snapshot_reader(req.plan_uuid).ok());
    pl = eng.advance_to_retiring(req.plan_uuid).value();
    R16_CHECK(!eng.complete_retirement_to_done(req.plan_uuid).has_value());
    R16_CHECK(eng.unpin_source_snapshot_reader(req.plan_uuid).ok());
    pl = eng.complete_retirement_to_done(req.plan_uuid, false).value();
    R16_CHECK(pl.phase == HfptPhase::done);
    const Bytes rd = eng.read_authoritative_object("forge/a").value();
    R16_CHECK(rd == v2);
    R16_CHECK(compute_forge_logical_identity_witness(cid, oid, 2ULL, "a", v2)
                  .value() ==
              compute_forge_logical_identity_witness(cid, oid, 2ULL, "a", rd)
                  .value());
  }

  // --- 2C. 64-node 8x8 <-> 4x4x4 (d=2 <-> d=3) + Correlated Rack/AZ Outages ---
  const auto g8x8_55 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{8U, 8U},
          std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
          .value();
  const auto g8x8_66 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{8U, 8U},
          std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
          .value();
  const auto g444_555 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 3>{4U, 4U, 4U},
          std::array<std::uint8_t, 3>{1U, 1U, 1U}, 4096U)
          .value();
  const auto g444_565 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 3>{4U, 4U, 4U},
          std::array<std::uint8_t, 3>{1U, 2U, 1U}, 4096U)
          .value();
  R16_CHECK(g8x8_55.metrics().d_min == 4U && g8x8_55.metrics().f_any == 3U &&
            g8x8_55.metrics().r_repair == 7U);
  R16_CHECK(g8x8_66.metrics().d_min == 9U && g8x8_66.metrics().f_any == 8U &&
            g8x8_66.metrics().r_repair == 6U);
  R16_CHECK(g444_555.metrics().d_min == 8U && g444_555.metrics().f_any == 7U &&
            g444_555.metrics().r_repair == 3U);
  R16_CHECK(g444_565.metrics().d_min == 12U && g444_565.metrics().f_any == 11U &&
            g444_565.metrics().r_repair == 2U);

  // Correlated whole-rack & whole-AZ slice outages on 64-node 8x8 6/6:
  //   - Erase 2 entire racks (16 shards) -> survives byte-exact!
  //   - Erase 1 rack + 1 AZ (15 shards) -> survives byte-exact!
  //   - Erase 3 racks (24 shards, > p_0=2) -> E_DOMAIN_OVERLOAD & unrecoverable!
  {
    const Bytes p64 = make_payload(24U * 4096U + 919U, 2064ULL);
    const Digest256 ldig64 = compute_hfpx_logical_content_digest(p64);
    const auto sh = codec.encode_product_stripe(g8x8_66.wire(), p64).value();
    std::vector<Digest256> leaves(64U);
    for (std::uint32_t f = 0U; f != 64U; ++f) {
      leaves[f] = compute_hfpx_shard_leaf(f, sh[f]);
    }

    // 2 entire racks erased (coord[0] in {1, 5}):
    std::vector<std::optional<Bytes>> surv_2racks(64U);
    for (std::uint32_t f = 0U; f != 64U; ++f) {
      const auto c = g8x8_66.coord_from_flat_index(f).value();
      if (c[0] != 1U && c[0] != 5U) {
        surv_2racks[f] = sh[f];
      }
    }
    const auto d_2r =
        dec.decode_stripe(g8x8_66, p64.size(), ldig64, leaves, surv_2racks)
            .value();
    R16_CHECK(d_2r.outcome == ResidualDecodeOutcome::recovered &&
              d_2r.logical_payload == p64);

    // 1 rack + 1 AZ erased (coord[0] == 2 || coord[1] == 4):
    std::vector<std::optional<Bytes>> surv_raz(64U);
    for (std::uint32_t f = 0U; f != 64U; ++f) {
      const auto c = g8x8_66.coord_from_flat_index(f).value();
      if (c[0] != 2U && c[1] != 4U) {
        surv_raz[f] = sh[f];
      }
    }
    const auto d_raz =
        dec.decode_stripe(g8x8_66, p64.size(), ldig64, leaves, surv_raz).value();
    R16_CHECK(d_raz.outcome == ResidualDecodeOutcome::recovered &&
              d_raz.logical_payload == p64);

    // 3 racks erased -> exceeds p_0=2 -> unrecoverable!
    std::vector<std::uint8_t> bm_3r(64U, 1U);
    for (std::uint32_t f = 0U; f != 64U; ++f) {
      const auto c = g8x8_66.coord_from_flat_index(f).value();
      if (c[0] < 3U) {
        bm_3r[f] = 0U;
      }
    }
    R16_CHECK(!dec.evaluate_mask_recoverability(g8x8_66, bm_3r)
                   .value()
                   .recoverable_by_deployed_profile);
    R16_CHECK(verify_whole_domain_slice_losses(
                  g8x8_66, std::array<std::uint16_t, 2>{3U, 0U}) ==
              TopologyRejectionCode::e_domain_overload);

    // Measured repair read tuple on 8x8 6/6: (6, 6, 6)
    const auto t88 = verify_single_disk_repair_tuple(g8x8_66, sh, 19U);
    R16_CHECK(t88.r_theoretical_min == 6U && t88.r_selected_axis == 6U &&
              t88.actual_io_reads == 6U);
  }

  // Correlated 3D orthogonal slice outage on 64-node 4x4x4 5/5/5:
  //   1 full rack + 1 full AZ + 1 full power zone = 37/64 shards erased -> byte-exact!
  {
    const Bytes p3d = make_payload(20U * 4096U + 777U, 2444ULL);
    const Digest256 ldig3d = compute_hfpx_logical_content_digest(p3d);
    const auto sh = codec.encode_product_stripe(g444_555.wire(), p3d).value();
    std::vector<Digest256> leaves(64U);
    for (std::uint32_t f = 0U; f != 64U; ++f) {
      leaves[f] = compute_hfpx_shard_leaf(f, sh[f]);
    }

    R16_CHECK(verify_whole_domain_slice_losses(
                  g444_555, std::array<std::uint16_t, 3>{1U, 1U, 1U}) ==
              TopologyRejectionCode::none);
    R16_CHECK(verify_whole_domain_slice_losses(
                  g444_555, std::array<std::uint16_t, 3>{2U, 0U, 0U}) ==
              TopologyRejectionCode::e_domain_overload);

    std::vector<std::optional<Bytes>> surv_3slices(64U);
    std::uint32_t erased_cnt = 0U;
    for (std::uint32_t f = 0U; f != 64U; ++f) {
      const auto c = g444_555.coord_from_flat_index(f).value();
      if (c[0] == 0U || c[1] == 2U || c[2] == 1U) {
        ++erased_cnt;
      } else {
        surv_3slices[f] = sh[f];
      }
    }
    R16_CHECK(erased_cnt == 37U);  // 64 - 3*3*3 = 37 simultaneous erasures!
    const auto d3 =
        dec.decode_stripe(g444_555, p3d.size(), ldig3d, leaves, surv_3slices)
            .value();
    R16_CHECK(d3.outcome == ResidualDecodeOutcome::recovered &&
              d3.logical_payload == p3d);

    // Measured repair read tuple on 4x4x4 5/5/5: (3, 3, 3)
    const auto t444 = verify_single_disk_repair_tuple(g444_555, sh, 27U);
    R16_CHECK(t444.r_theoretical_min == 3U && t444.r_selected_axis == 3U &&
              t444.actual_io_reads == 3U);
  }

  // Locality-aware axis selection on 4x4x4 5/6/5 (p=[1,2,1], k=[3,2,3]):
  //   Default chooses axis 1 -> (2, 2, 2);
  //   With intra-rack locality tier 0 on axis 0 and WAN tier 2 on axis 1,
  //   reports (R_theoretical_min=2, R_selected_axis=3, actual_io_reads=3) separately!
  {
    const Bytes p565 = make_payload(12U * 4096U + 512U, 2565ULL);
    const auto sh = codec.encode_product_stripe(g444_565.wire(), p565).value();
    const auto t_min = verify_single_disk_repair_tuple(g444_565, sh, 10U);
    R16_CHECK(t_min.r_theoretical_min == 2U && t_min.r_selected_axis == 2U &&
              t_min.actual_io_reads == 2U);

    const std::array<AxisRepairLocalityCost, 3> loc_costs{{
        {0U, 0U, 0.0},  // intra-rack axis 0 (k_0 = 3)
        {1U, 2U, 1.0},  // cross-AZ axis 1 (k_1 = 2)
        {2U, 1U, 0.5},  // cross-rack axis 2 (k_2 = 3)
    }};
    const auto t_loc =
        verify_single_disk_repair_tuple(g444_565, sh, 10U, loc_costs);
    R16_CHECK(t_loc.r_theoretical_min == 2U && t_loc.r_selected_axis == 3U &&
              t_loc.actual_io_reads == 3U);
  }

  // Uneven domain overload checks (3/3/2 AZ, 5/1/1/1 rack, [3,3,3,3,2,2] bin-pack)
  {
    const DomainFailureRequirement az_332{
        FaultDomainAxisKind::az, 3U, 1U, {3U, 3U, 2U}};
    R16_CHECK(verify_geometry_domain_requirements(
                  g8_r6, std::span<const DomainFailureRequirement>(&az_332, 1U),
                  8U)
                  .rejection_code == TopologyRejectionCode::e_domain_overload);
    const DomainFailureRequirement rack_5111{
        FaultDomainAxisKind::rack, 4U, 1U, {5U, 1U, 1U, 1U}};
    R16_CHECK(verify_geometry_domain_requirements(
                  g8_r6,
                  std::span<const DomainFailureRequirement>(&rack_5111, 1U), 8U)
                  .rejection_code == TopologyRejectionCode::e_domain_overload);
    const DomainFailureRequirement rack_333322{
        FaultDomainAxisKind::rack, 6U, 1U, {3U, 3U, 3U, 3U, 2U, 2U}};
    R16_CHECK(verify_geometry_domain_requirements(
                  g4_55,
                  std::span<const DomainFailureRequirement>(&rack_333322, 1U),
                  16U)
                  .rejection_code == TopologyRejectionCode::e_domain_overload);
    R16_CHECK(verify_geometry_domain_requirements(
                  g4_66,
                  std::span<const DomainFailureRequirement>(&rack_333322, 1U),
                  16U)
                  .survives);
  }

  // --- 2D. Multi-Cell Federation (N = M * N_cell) + 8x8 <-> 4x4x4 CELL_MOVE 0x0323
  //         + All 9 HFPT Crash Cutpoints (0..8) ---
  {
    // Federation scale planning & honesty (128 = 2*64, 1025 = 16*64 + 1 spare).
    const std::vector<ProductGeometryDescriptor> two_64(2U, g8x8_55);
    const auto fp128 = plan_federation_scale_v22(128ULL, two_64, false, false).value();
    R16_CHECK(fp128.active_federated_nodes == 128ULL &&
              fp128.spare_nodes == 0ULL && fp128.is_strict_power_of_two_fleet &&
              !fp128.cross_cell_failure_durability);
    // Claiming cross-cell durability without separate DR MUST fail closed!
    R16_CHECK(!plan_federation_scale_v22(128ULL, two_64, true, false).has_value());

    const std::vector<ProductGeometryDescriptor> sixteen_64(16U, g444_555);
    const auto fp1025 =
        plan_federation_scale_v22(1025ULL, sixteen_64, false, false).value();
    R16_CHECK(fp1025.active_federated_nodes == 1024ULL &&
              fp1025.spare_nodes == 1ULL &&
              fp1025.cold_roster_page_hops == 5U &&
              fp1025.warm_roster_page_hops == 2U);

    // Checked uint64_t scoped scale aggregation tested above 2^32 (PLT-018)!
    const Uuid fed_cid = make_uuid(2800U);
    const std::array<ScopedCellScaleSummaryV22, 2> sc_cells{{
        {make_uuid(2801U), 10ULL, 64ULL, 1024ULL, 3000000000ULL,
         make_digest(2802U)},
        {make_uuid(2803U), 10ULL, 64ULL, 1024ULL, 2000000000ULL,
         make_digest(2804U)},
    }};
    const auto agg = compute_aggregate_cluster_scale(fed_cid, 1ULL, sc_cells).value();
    R16_CHECK(agg.federated_cells == 2ULL && agg.total_storage_nodes == 128ULL &&
              agg.total_objects == 5000000000ULL);  // > 2^32!

    // CowPagedHierarchicalRosterV22 cold vs warm hop verification across 16 cells.
    CowPagedHierarchicalRosterV22 roster;
    std::vector<RosterCellTemplateSpec> rspecs;
    rspecs.reserve(16U);
    for (std::uint32_t m = 0U; m != 16U; ++m) {
      rspecs.push_back(
          {make_uuid(2850U + m), 1ULL, 10000ULL + m * 100U, 1ULL, 8U, 8U, 1U});
    }
    const Digest256 rroot =
        roster.build_federated_roster(fed_cid, 1ULL, rspecs, true).value();
    const auto cold_lk = roster.lookup_device(rroot, 11ULL, 42ULL, false).value();
    R16_CHECK(cold_lk.actual_binary_pages_read == 5U);
    (void)roster.lookup_device(rroot, 11ULL, 42ULL, true).value();  // warm cache
    const auto warm_lk = roster.lookup_device(rroot, 11ULL, 43ULL, true).value();
    R16_CHECK(warm_lk.actual_binary_pages_read <= 2U);

    // Pre-commit crash & clean abort matrix across ALL phases 0..4 -> 8:ABORTED!
    for (std::uint8_t cut = 0U; cut <= 4U; ++cut) {
      const Uuid c_id = make_uuid(2900U + cut);
      const AuthorityScope ds{c_id, Uuid{}, make_digest(2910U + cut)};
      std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> dv;
      for (std::uint32_t i = 0U; i != 3U; ++i) {
        dv.push_back({3100ULL + cut * 10U + i, 1ULL,
                      make_seed(2920U + cut * 10U + i), false});
      }
      SmallRaftAuthorityGroupV22 dir_auth(AuthorityGroupKind::federation_directory,
                                          ds, 1ULL, dv);
      MultiCellFederationCoordinatorV22 fed(dir_auth);
      LiveCellEnv ca(c_id, 3000U + cut * 20U, g8x8_55);
      LiveCellEnv cb(c_id, 3010U + cut * 20U, g444_555);
      R16_CHECK(fed.register_cell({ca.cell_uuid, g8x8_55, ca.scope, 3U, 1ULL,
                                   1ULL, ca.membership_root},
                                  ca.authority.get())
                    .ok());
      R16_CHECK(fed.register_cell({cb.cell_uuid, g444_555, cb.scope, 3U, 1ULL,
                                   1ULL, cb.membership_root},
                                  cb.authority.get())
                    .ok());
      R16_CHECK(fed.assign_disjoint_namespace_range(
                       "cut/", "cut/~", ca.cell_uuid,
                       ca.scope.authority_scope_id)
                    .has_value());

      RangeReservationTableV22 resv;
      OnlineTransitionEngineV22 eng(resv, &fed);
      eng.register_cell_runtime(ca.runtime());
      eng.register_cell_runtime(cb.runtime());
      const Bytes orig = make_payload(10U * 4096U + cut * 17U, 2950ULL + cut);
      R16_CHECK(
          eng.write_authoritative_object("cut/obj", make_digest(2960U + cut),
                                         1ULL, orig)
              .ok());

      TransitionPlanCreateRequestV22 req{};
      req.cluster_uuid = c_id;
      req.authority_scope_id = ds.authority_scope_id;
      req.plan_uuid = make_uuid(2970U + cut);
      req.operation = HfptOperation::cell_move;
      req.range_start_key = "cut/";
      req.range_end_key = "cut/~";

      auto pl = eng.create_plan(ca.cell_uuid, cb.cell_uuid, req).value();
      R16_CHECK(encode_hfpt_v22(pl).value().size() == 416U);
      if (cut >= 1U) pl = eng.advance_to_pinned_and_fenced(req.plan_uuid).value();
      if (cut >= 2U) pl = eng.advance_to_copying_and_stage_base(req.plan_uuid).value();
      if (cut >= 3U) pl = eng.advance_to_drain_and_replay(req.plan_uuid).value();
      if (cut >= 4U) pl = eng.advance_to_verified_final(req.plan_uuid).value();

      const auto ab = eng.abort_pre_commit_plan(req.plan_uuid).value();
      R16_CHECK(ab.phase == HfptPhase::aborted);
      R16_CHECK(resv.active_reservation_count() == 0U);
      R16_CHECK(fed.resolve_fenced_range_owner("cut/obj").value().owner_cell_uuid ==
                ca.cell_uuid);
      R16_CHECK(eng.read_authoritative_object("cut/obj").value() == orig);
    }

    // Full end-to-end 64-node CELL_MOVE 0x0323: 8x8 5/5 (d=2) -> 4x4x4 5/5/5 (d=3)
    // -> 8x8 6/6 (d=2) with concurrent delta writes, uncertain CAS recovery,
    // Cross-Cell Vector GC Barrier, HFGP tag=6 (rejecting tag=2), & Forge invariance!
    const Uuid mv_cid = make_uuid(3500U);
    const AuthorityScope dir_scope{mv_cid, Uuid{}, make_digest(3501U)};
    std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> dir_voters;
    for (std::uint32_t i = 0U; i != 3U; ++i) {
      dir_voters.push_back({3500ULL + i, 1ULL, make_seed(3510U + i), false});
    }
    SmallRaftAuthorityGroupV22 dir_auth(AuthorityGroupKind::federation_directory,
                                        dir_scope, 1ULL, dir_voters);
    MultiCellFederationCoordinatorV22 fed(dir_auth);

    LiveCellEnv cell_8x8_55(mv_cid, 3600U, g8x8_55);
    LiveCellEnv cell_444_555(mv_cid, 3700U, g444_555);
    LiveCellEnv cell_8x8_66(mv_cid, 3800U, g8x8_66);
    for (auto* c : {&cell_8x8_55, &cell_444_555, &cell_8x8_66}) {
      R16_CHECK(fed.register_cell({c->cell_uuid, c->geom, c->scope, 3U, 1ULL,
                                   1ULL, c->membership_root},
                                  c->authority.get())
                    .ok());
    }
    R16_CHECK(fed.assign_disjoint_namespace_range(
                     "monorepo/", "monorepo/~", cell_8x8_55.cell_uuid,
                     cell_8x8_55.scope.authority_scope_id)
                  .has_value());

    RangeReservationTableV22 resv;
    OnlineTransitionEngineV22 eng(resv, &fed);
    eng.register_cell_runtime(cell_8x8_55.runtime());
    eng.register_cell_runtime(cell_444_555.runtime());
    eng.register_cell_runtime(cell_8x8_66.runtime());

    const Digest256 blob_oid = make_digest(3900U);
    const Bytes v1 = make_payload(18U * 4096U + 411U, 3901ULL);
    const Bytes v2 = make_payload(19U * 4096U + 733U, 3902ULL);
    R16_CHECK(
        eng.write_authoritative_object("monorepo/core.pack", blob_oid, 1ULL, v1)
            .ok());

    auto run_cell_move = [&](LiveCellEnv& src_c, LiveCellEnv& dst_c,
                             std::uint32_t plan_tag, const Bytes& delta_payload,
                             std::uint64_t delta_gen) {
      TransitionPlanCreateRequestV22 req{};
      req.cluster_uuid = mv_cid;
      req.authority_scope_id = dir_scope.authority_scope_id;
      req.plan_uuid = make_uuid(plan_tag);
      req.operation = HfptOperation::cell_move;
      req.range_start_key = "monorepo/";
      req.range_end_key = "monorepo/~";

      auto pl = eng.create_plan(src_c.cell_uuid, dst_c.cell_uuid, req).value();
      pl = eng.advance_to_pinned_and_fenced(req.plan_uuid).value();
      pl = eng.advance_to_copying_and_stage_base(req.plan_uuid).value();
      // Live delta write in (S0..S1] while copying across 64-node cells!
      R16_CHECK(eng.write_authoritative_object("monorepo/core.pack", blob_oid,
                                               delta_gen, delta_payload)
                    .ok());
      const auto fw_pre =
          compute_forge_logical_identity_witness(mv_cid, blob_oid, delta_gen,
                                                 "core.pack", delta_payload)
              .value();

      pl = eng.advance_to_drain_and_replay(req.plan_uuid, false).value();
      pl = eng.advance_to_verified_final(req.plan_uuid).value();
      const auto ready = eng.get_destination_ready_cert(req.plan_uuid).value();

      // Bypassing Federation Directory 0x0323 MUST fail closed!
      R16_CHECK(!eng.commit_cutover_cas(req.plan_uuid, false, true).has_value());
      // Uncertain CAS crash -> idempotent recovery to 5:COMMITTED!
      R16_CHECK(!eng.commit_cutover_cas(req.plan_uuid, true, false).has_value());
      pl = eng.recover_plan_after_crash(req.plan_uuid).value();
      R16_CHECK(pl.phase == HfptPhase::committed);
      R16_CHECK(fed.resolve_fenced_range_owner("monorepo/core.pack")
                    .value()
                    .owner_cell_uuid == dst_c.cell_uuid);

      pl = eng.advance_to_retiring(req.plan_uuid).value();
      // Premature deletion blocked before Cross-Cell Vector GC Barrier!
      R16_CHECK(eng.complete_retirement_to_done(req.plan_uuid).error().code ==
                PortErrc::permission_denied);
      (void)src_c.authority->submit_trust_command(src_c.scope, {});
      (void)dst_c.authority->submit_trust_command(dst_c.scope, {});
      const CrossCellGcVectorWatermark wm{
          pl.directory_epoch, src_c.cell_uuid,
          src_c.authority->last_applied_index(src_c.scope), dst_c.cell_uuid,
          std::max<std::uint64_t>(
              ready.fenced_seq_s1,
              dst_c.authority->last_applied_index(dst_c.scope))};
      R16_CHECK(
          fed.satisfy_cross_cell_gc_vector_barrier("monorepo/", "monorepo/~", wm)
              .ok());
      // Logical HFGP purpose_tag=2 MUST fail closed; physical tag=6 succeeds!
      R16_CHECK(
          eng.complete_retirement_to_done(req.plan_uuid, true).error().code ==
          PortErrc::permission_denied);
      pl = eng.complete_retirement_to_done(req.plan_uuid, false).value();
      R16_CHECK(pl.phase == HfptPhase::done);

      const Bytes readback =
          eng.read_authoritative_object("monorepo/core.pack").value();
      R16_CHECK(readback == delta_payload);
      const auto fw_post =
          compute_forge_logical_identity_witness(mv_cid, blob_oid, delta_gen,
                                                 "core.pack", readback)
              .value();
      R16_CHECK(fw_pre == fw_post);
    };

    run_cell_move(cell_8x8_55, cell_444_555, 3950U, v2, 2ULL);
    const Bytes v3 = make_payload(17U * 4096U + 109U, 3903ULL);
    run_cell_move(cell_444_555, cell_8x8_66, 3960U, v3, 3ULL);
  }

  std::printf(
      "[R-16 Pillar 2] Enterprise 8/16/64 & Multi-Cell Federation: APPEND_Q/DROP_Q/"
      "RESTRIPE/CELL_MOVE 0x0323, 37/64 3D slice outage, (R_min,R_sel,R_io) & "
      "9-phase HFPT crash cutpoints PASS\n");
}

// ============================================================================
// PILLAR 3: Entitlement Continuity Law (PLT-018)
// ============================================================================
void run_pillar3_entitlement_continuity_law() {
  const Uuid cluster = make_uuid(5000U);
  const Uuid other_cluster = make_uuid(5001U);
  const CellUuid cell = make_uuid(5002U);
  const Digest256 root1 = make_digest(5003U);
  const Digest256 root2 = make_digest(5004U);
  const Digest256 issuer_id = make_digest(5005U);

  const auto issuer_seed = make_seed(5006U);
  const auto issuer_kp = ed25519_from_seed(issuer_seed).value();

  ScaleAdmissionEngineV22 engine;
  R16_CHECK(
      engine.register_trusted_authority({issuer_id, 1ULL, issuer_kp.public_key})
          .ok());

  auto issue_cert = [&](const Uuid& cid, std::uint64_t node_ceil,
                        std::uint64_t cell_ceil, std::uint64_t fmask,
                        std::uint64_t nb, std::uint64_t exp) {
    EnterpriseEntitlementCertV22 c{};
    c.cluster_uuid = cid;
    c.entitlement_serial = make_uuid(5010U);
    c.issuer_key_id = issuer_id;
    c.issuer_key_epoch = 1ULL;
    c.licensed_storage_node_ceiling = node_ceil;
    c.licensed_cell_ceiling = cell_ceil;
    c.validated_qualification_ceiling = node_ceil;
    c.authorized_feature_mask = fmask;
    c.not_before_unix_s = nb;
    c.expires_at_unix_s = exp;
    return sign_entitlement_cert_v22(c, issuer_kp.seed.view()).value();
  };

  const auto expired_cert =
      issue_cert(cluster, 1024ULL, 16ULL, kFullV22Mask, 1000ULL, 2000ULL);
  const auto active_cert =
      issue_cert(cluster, 1024ULL, 16ULL, kFullV22Mask, 1000ULL, 9000ULL);

  // Wire round-trip + signature verification on signed entitlement certificate.
  const Bytes encoded = encode_entitlement_cert_v22(expired_cert).value();
  R16_CHECK(decode_entitlement_cert_v22(encoded).value() == expired_cert);
  R16_CHECK(
      verify_entitlement_cert_v22_signature(expired_cert, issuer_kp.public_key)
          .ok());

  const CommittedClusterBaselineV22 committed_ent{
      cluster, 12ULL, 40ULL, 64ULL, 64ULL, 2ULL, 2ULL, kFullV22Mask, root1, {}};

  auto make_prop = [&](ScaleOperationV22 op, std::uint64_t now_s) {
    ScaleAdmissionProposalV22 p{};
    p.operation = op;
    p.baseline = committed_ent;
    p.target_cell_uuid = cell;
    p.proposed_storage_nodes = 64ULL;
    p.proposed_federated_cells = 2ULL;
    p.proposed_feature_mask = kFullV22Mask;
    const bool mut = (op == ScaleOperationV22::replace ||
                      op == ScaleOperationV22::remove ||
                      op == ScaleOperationV22::shrink_decommission ||
                      op == ScaleOperationV22::role_conversion ||
                      op == ScaleOperationV22::join ||
                      op == ScaleOperationV22::add_federated_cell);
    p.proposed_roster_epoch = mut ? 41ULL : 40ULL;
    p.cell_scoped_devices = 32ULL;
    p.old_membership_root = root1;
    p.new_membership_root = mut ? root2 : root1;
    p.evaluation_unix_s = now_s;
    return p;
  };

  // 3a. EXPIRED & ABSENT entitlement MUST honor ALL continuity operations!
  for (ScaleOperationV22 op :
       {ScaleOperationV22::existing_membership_io, ScaleOperationV22::replace,
        ScaleOperationV22::rejoin, ScaleOperationV22::online_repair_scrub,
        ScaleOperationV22::evacuate, ScaleOperationV22::shrink_decommission,
        ScaleOperationV22::remove, ScaleOperationV22::backup_restore,
        ScaleOperationV22::recover_quorum,
        ScaleOperationV22::credential_rotation}) {
    auto p = make_prop(op, 5000ULL);  // > expires_at (2000)!
    if (op == ScaleOperationV22::replace) {
      p.replaced_identity_fenced = true;
      p.old_identity = "failed-nvme-node-19";
      p.new_identity = "replacement-nvme-node-19b";
    } else if (op == ScaleOperationV22::rejoin) {
      p.replaced_identity_fenced = true;
      p.old_identity = "fenced-node-04";
      p.new_identity = "fenced-node-04";
    } else if (op == ScaleOperationV22::shrink_decommission ||
               op == ScaleOperationV22::remove) {
      p.proposed_storage_nodes = 56ULL;
    }

    const auto d_exp = engine.decide(p, expired_cert);
    R16_CHECK(d_exp.admitted() && d_exp.continuity_operation &&
              !d_exp.net_expansion);
    R16_CHECK(d_exp.entitlement_status ==
              EntitlementStatusV22::expired_continuity_honored);

    const auto d_abs = engine.decide(p, std::nullopt);
    R16_CHECK(d_abs.admitted() && d_abs.continuity_operation &&
              !d_abs.net_expansion);
    R16_CHECK(d_abs.entitlement_status ==
              EntitlementStatusV22::absent_continuity_honored);
  }

  // 3b. EXPIRED entitlement MUST fail-closed on ALL net expansion!
  //   (i) Expanding storage nodes (> 4 or above committed baseline)
  {
    auto p_join = make_prop(ScaleOperationV22::join, 5000ULL);
    p_join.proposed_storage_nodes = 72ULL;
    p_join.cell_scoped_devices = 36ULL;
    p_join.new_identity = "net-expand-node-72";
    const auto d = engine.decide(p_join, expired_cert);
    R16_CHECK(!d.admitted() &&
              d.rejection_code ==
                  TopologyRejectionCode::e_entitlement_expansion_denied &&
              d.entitlement_status == EntitlementStatusV22::expired_denied);

    // Same net expansion SUCCEEDS with active signed entitlement!
    const auto d_ok = engine.decide(p_join, active_cert);
    R16_CHECK(d_ok.admitted() && d_ok.net_expansion &&
              d_ok.entitlement_status == EntitlementStatusV22::active_verified);
  }

  //   (ii) Activating Wave-6 bits 9..11
  {
    auto p_act = make_prop(ScaleOperationV22::activate_wave6_features, 5000ULL);
    p_act.baseline.committed_feature_mask = kCommunityMask;
    p_act.baseline.committed_federated_cells = 1ULL;
    p_act.baseline.committed_high_water_cells = 1ULL;
    p_act.proposed_federated_cells = 1ULL;
    p_act.cell_scoped_devices = 64ULL;
    p_act.proposed_feature_mask = kFullV22Mask;
    const auto d_exp = engine.decide(p_act, expired_cert);
    R16_CHECK(!d_exp.admitted() &&
              d_exp.entitlement_status == EntitlementStatusV22::expired_denied);
    const auto d_ok = engine.decide(p_act, active_cert);
    R16_CHECK(d_ok.admitted() &&
              d_ok.entitlement_status == EntitlementStatusV22::active_verified);
  }

  //   (iii) Adding federated cells
  {
    auto p_cell = make_prop(ScaleOperationV22::add_federated_cell, 5000ULL);
    p_cell.proposed_federated_cells = 3ULL;
    p_cell.proposed_storage_nodes = 96ULL;
    const auto d_exp = engine.decide(p_cell, expired_cert);
    R16_CHECK(!d_exp.admitted() &&
              d_exp.entitlement_status == EntitlementStatusV22::expired_denied);
    const auto d_ok = engine.decide(p_cell, active_cert);
    R16_CHECK(d_ok.admitted() &&
              d_ok.entitlement_status == EntitlementStatusV22::active_verified);
  }

  //   (iv) Forged certificate & wrong cluster UUID MUST fail closed!
  {
    auto p_join = make_prop(ScaleOperationV22::join, 1500ULL);
    p_join.proposed_storage_nodes = 72ULL;
    p_join.cell_scoped_devices = 36ULL;
    p_join.new_identity = "node-72";

    auto forged = active_cert;
    forged.licensed_storage_node_ceiling = 65536ULL;
    R16_CHECK(engine.decide(p_join, forged).entitlement_status ==
              EntitlementStatusV22::untrusted_or_forged);

    const auto wrong_cid =
        issue_cert(other_cluster, 1024ULL, 16ULL, kFullV22Mask, 1000ULL, 9000ULL);
    R16_CHECK(engine.decide(p_join, wrong_cid).entitlement_status ==
              EntitlementStatusV22::cluster_mismatch);
  }

  std::printf(
      "[R-16 Pillar 3] Entitlement Continuity Law (PLT-018): expired/absent "
      "honors writes/replace/repair/backup/shrink, denies net expansion, active "
      "authorizes expansion PASS\n");
}

// ============================================================================
// PILLAR 4: Logical Content Invariance & Cryptographic Qualification Binding
// ============================================================================
void run_pillar4_logical_invariance_and_qualification_binding(
    const std::filesystem::path& repo_root) {
  // 4a. Byte-exact Truth Source JSON & MD regeneration check.
  const auto regen = regenerate_truth_artifacts_in_memory(repo_root).value();
  R16_CHECK(regen.truth_json_bytes ==
            read_text_file(repo_root /
                           "Docs/refactor/Blueprint_Topology_Advisor_Truth.json"));
  R16_CHECK(regen.truth_markdown ==
            read_text_file(repo_root /
                           "Docs/refactor/Blueprint_Topology_Advisor_Truth.md"));

  // 4b. Verify REAL checked-in compatibility/w6/qualification_profiles.json
  //     cryptographically via src/raid/advisor (QUALIFIED_SIGNED vs tampered)!
  const std::filesystem::path qual_path =
      repo_root / "compatibility/w6/qualification_profiles.json";
  const std::string qual_raw = read_text_file(qual_path);
  const auto qual_json = parse_advisor_json(qual_raw).value();
  const auto* pub_pem_val = qual_json.find("signer_public_key_pem");
  R16_CHECK(pub_pem_val != nullptr && pub_pem_val->is_string());

  const std::filesystem::path tmp_dir =
      std::filesystem::temp_directory_path() / "hfs_r16_qual_check_v1";
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);
  struct Cleanup {
    std::filesystem::path p;
    ~Cleanup() {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } guard{tmp_dir};

  const std::filesystem::path pub_pem_path = tmp_dir / "m055_pub.pem";
  {
    std::ofstream ofs(pub_pem_path, std::ios::binary);
    R16_CHECK(ofs.good());
    ofs << pub_pem_val->as_string();
  }

  // Positive: real M-055 signed manifest MUST verify cryptographically!
  const auto ver_ok = load_and_verify_qualification_manifest(
      qual_path.string(), pub_pem_path.string());
  R16_CHECK(ver_ok.manifest.has_value() && ver_ok.crypto_verified &&
            !ver_ok.error.has_value());

  // Query advisor with signed M-055 manifest across Community 4 & Enterprise 8/16/64/128!
  for (const auto& [ed, nodes, wl] :
       std::array<std::tuple<const char*, std::int64_t, const char*>, 5>{{
           {"community", 4, "mixed"},
           {"enterprise", 8, "mixed"},
           {"enterprise", 16, "mixed"},
           {"enterprise", 64, "monorepo_forge"},
           {"enterprise", 128, "mixed"},
       }}) {
    AdvisorJsonValue req = AdvisorJsonValue::make_object();
    req.set("edition", ed);
    req.set("storage_nodes", nodes);
    req.set("workload", wl);
    req.set("require_signed_qualification", true);
    req.set("qualification_manifest", qual_path.string());
    req.set("qualification_public_key_pem", pub_pem_path.string());
    const auto resp = query_advisor_json(req, regen.truth_json_sha256, true);
    R16_CHECK(resp.find("status")->as_string() == "OK");
    const auto* primary = resp.find("recommended");
    R16_CHECK(primary != nullptr);
    R16_CHECK(primary->find("qualification_status")->as_string() ==
              "QUALIFIED_SIGNED");
  }

  // Negative 1: Tampered manifest_sha256 MUST fail closed with E_UNQUALIFIED_PROFILE!
  {
    AdvisorJsonValue bad_sha = qual_json;
    bad_sha.set("manifest_sha256", std::string(64U, '0'));
    const std::filesystem::path p_badsha = tmp_dir / "qual_badsha.json";
    {
      std::ofstream ofs(p_badsha, std::ios::binary);
      ofs << bad_sha.dump_compact_sorted();
    }
    const auto v_bad = load_and_verify_qualification_manifest(
        p_badsha.string(), pub_pem_path.string());
    R16_CHECK(!v_bad.crypto_verified && v_bad.error.has_value());

    AdvisorJsonValue req = AdvisorJsonValue::make_object();
    req.set("edition", "enterprise");
    req.set("storage_nodes", static_cast<std::int64_t>(64));
    req.set("workload", "mixed");
    req.set("require_signed_qualification", true);
    req.set("qualification_manifest", p_badsha.string());
    req.set("qualification_public_key_pem", pub_pem_path.string());
    const auto resp = query_advisor_json(req, regen.truth_json_sha256, true);
    R16_CHECK(resp.find("status")->as_string() == "REJECTED");
    const auto* rejs = resp.find("rejections");
    R16_CHECK(rejs != nullptr && !rejs->as_array().empty());
    R16_CHECK(rejs->as_array()[0].find("code")->as_string() ==
              "E_UNQUALIFIED_PROFILE");
  }

  // Negative 2: Tampered Ed25519 signature hex MUST fail closed with E_UNQUALIFIED_PROFILE!
  {
    AdvisorJsonValue bad_sig = qual_json;
    std::string sig_hex = qual_json.find("ed25519_signature_hex")->as_string();
    R16_CHECK(sig_hex.size() == 128U);
    sig_hex[0] = (sig_hex[0] == '0') ? 'f' : '0';
    bad_sig.set("ed25519_signature_hex", sig_hex);
    const std::filesystem::path p_badsig = tmp_dir / "qual_badsig.json";
    {
      std::ofstream ofs(p_badsig, std::ios::binary);
      ofs << bad_sig.dump_compact_sorted();
    }
    const auto v_bad = load_and_verify_qualification_manifest(
        p_badsig.string(), pub_pem_path.string());
    R16_CHECK(!v_bad.crypto_verified && v_bad.error.has_value());

    AdvisorJsonValue req = AdvisorJsonValue::make_object();
    req.set("edition", "enterprise");
    req.set("storage_nodes", static_cast<std::int64_t>(64));
    req.set("workload", "mixed");
    req.set("require_signed_qualification", true);
    req.set("qualification_manifest", p_badsig.string());
    req.set("qualification_public_key_pem", pub_pem_path.string());
    const auto resp = query_advisor_json(req, regen.truth_json_sha256, true);
    R16_CHECK(resp.find("status")->as_string() == "REJECTED");
    R16_CHECK(resp.find("rejections")->as_array()[0].find("code")->as_string() ==
              "E_UNQUALIFIED_PROFILE");
  }

  // 4c. Cross-geometry logical digest & Forge identity invariance matrix:
  //     Verify identical payload encoded across 4:1, 8:1, 8:2, 4x4 5/5, 4x4 5/6,
  //     4x4 6/6, 8x8 5/5, 8x8 6/6, 4x4x4 5/5/5 decodes to byte-identical
  //     logical payload, logical_content_digest, BlobCID, VersionID, TreeID, CommitID!
  {
    const Uuid repo_id = make_uuid(6000U);
    const Digest256 obj_id = make_digest(6001U);
    const Bytes master_payload = make_payload(2U * 4096U + 613U, 6002ULL);
    const Digest256 master_ldig =
        compute_hfpx_logical_content_digest(master_payload);
    const auto master_fw =
        compute_forge_logical_identity_witness(repo_id, obj_id, 7ULL,
                                               "README.md", master_payload)
            .value();

    const std::vector<ProductGeometryDescriptor> geoms = {
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 1>{4U}, std::array<std::uint8_t, 1>{1U},
            4096U)
            .value(),
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 1>{8U}, std::array<std::uint8_t, 1>{1U},
            4096U)
            .value(),
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 1>{8U}, std::array<std::uint8_t, 1>{2U},
            4096U)
            .value(),
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 2>{4U, 4U},
            std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
            .value(),
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 2>{4U, 4U},
            std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
            .value(),
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 2>{4U, 4U},
            std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
            .value(),
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 2>{8U, 8U},
            std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
            .value(),
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 2>{8U, 8U},
            std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
            .value(),
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 3>{4U, 4U, 4U},
            std::array<std::uint8_t, 3>{1U, 1U, 1U}, 4096U)
            .value(),
    };

    ProductErasureCodecV22 codec;
    PeelingAndResidualDecoder dec({true, 64U});
    for (const auto& g : geoms) {
      const auto sh =
          codec.encode_product_stripe(g.wire(), master_payload).value();
      const std::uint32_t n_c = g.total_positions();
      std::vector<Digest256> leaves(n_c);
      std::vector<std::optional<Bytes>> surv(n_c);
      for (std::uint32_t f = 0U; f != n_c; ++f) {
        leaves[f] = compute_hfpx_shard_leaf(f, sh[f]);
        surv[f] = sh[f];
      }
      surv[0].reset();  // Force real reconstruction on every geometry!
      const auto out =
          dec.decode_stripe(g, master_payload.size(), master_ldig, leaves, surv)
              .value();
      R16_CHECK(out.outcome == ResidualDecodeOutcome::recovered);
      R16_CHECK(out.logical_payload == master_payload);
      R16_CHECK(compute_hfpx_logical_content_digest(out.logical_payload) ==
                master_ldig);
      const auto fw =
          compute_forge_logical_identity_witness(repo_id, obj_id, 7ULL,
                                                 "README.md",
                                                 out.logical_payload)
              .value();
      R16_CHECK(fw == master_fw);
    }
  }

  std::printf(
      "[R-16 Pillar 4] Logical Content Invariance (9 geometries) & Signed "
      "M-055 Qualification Binding (QUALIFIED_SIGNED vs tampered "
      "E_UNQUALIFIED_PROFILE) PASS\n");
}

}  // namespace

int main(int argc, char** argv) {
  const std::filesystem::path repo_root = locate_repo_root(argc, argv);
  R16_CHECK(std::filesystem::exists(
      repo_root / "compatibility/w6/qualification_profiles.json"));
  R16_CHECK(std::filesystem::exists(
      repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json"));

  run_pillar1_community_4node_raid5_non_regression();
  run_pillar2_enterprise_scale_switching_and_federation();
  run_pillar3_entitlement_continuity_law();
  run_pillar4_logical_invariance_and_qualification_binding(repo_root);

  std::printf("HRAID-012 R-16 C++20 LIVE PRODUCT-RAID SUITE (4/4 PILLARS): ALL PASS\n");
  return 0;
}
