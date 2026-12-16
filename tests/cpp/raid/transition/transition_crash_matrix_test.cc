#include <harnessfs/raid/transition/transition.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::format;
using namespace harnessfs::format::w6;
using namespace harnessfs::platform::ports;
using namespace harnessfs::platform::ports::w6;
using namespace harnessfs::raid::federation;
using namespace harnessfs::raid::geometry;
using namespace harnessfs::raid::layout;
using namespace harnessfs::raid::placement;
using namespace harnessfs::raid::transition;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "HRAID-008 CHECK FAILED at %s:%d: %s\n", __FILE__,  \
                   __LINE__, #cond);                                           \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Uuid make_w6_uuid(Byte tag) {
  Uuid u{};
  for (std::size_t i = 0U; i != u.size(); ++i) {
    u[i] = static_cast<Byte>(tag + i);
  }
  return u;
}

Digest256 make_w6_digest(Byte tag) {
  Digest256 d{};
  for (std::size_t i = 0U; i != d.size(); ++i) {
    d[i] = static_cast<Byte>(tag + i * 3U + 1U);
  }
  return d;
}

Uuid make_uuid(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("TEST-UUID");
  h.update_le32(seed);
  const Digest256 d = h.finalize();
  Uuid u{};
  std::copy_n(d.begin(), u.size(), u.begin());
  return u;
}

Digest256 make_digest(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("TEST-DIGEST");
  h.update_le32(seed);
  return h.finalize();
}

std::array<Byte, 32> make_seed(std::uint32_t seed) {
  platform::crypto::Blake3Hasher h;
  h.update("TEST-SEED");
  h.update_le32(seed);
  return h.finalize();
}

Bytes make_pattern(std::size_t len, std::uint32_t tag) {
  Bytes b(len);
  for (std::size_t i = 0U; i != len; ++i) {
    b[i] = static_cast<Byte>((tag * 53U + i * 23U + 5U) & 0xFFU);
  }
  return b;
}

std::string to_hex(std::span<const Byte> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2U);
  for (const Byte b : data) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

struct ManagedCellEnv {
  Uuid cluster_uuid{};
  Uuid cell_uuid{};
  AuthorityScope scope{};
  ProductGeometryDescriptor geom{};
  std::unique_ptr<SmallRaftAuthorityGroupV22> authority{};
  OrthogonalDomainPlacementResolverV22 placement{};
  NodeReceiptSignerRegistry signers{};
  std::unique_ptr<PagedProductLayoutStoreV22> store{};
  std::vector<PhysicalDeviceInventoryEntry> devices{};
  Digest256 membership_root{};

  ManagedCellEnv(const Uuid& cluster_id, std::uint32_t tag_base,
                 const ProductGeometryDescriptor& g,
                 std::uint64_t per_dev_free = (1ULL << 36U))
      : cluster_uuid(cluster_id),
        cell_uuid(make_uuid(tag_base)),
        scope{cluster_id, cell_uuid, make_digest(tag_base + 1U)},
        geom(g) {
    std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> voters;
    for (std::uint32_t i = 0U; i != 3U; ++i) {
      voters.push_back({1000ULL + tag_base + i, 1ULL,
                        make_seed(tag_base + 10U + i), false});
    }
    authority = std::make_unique<SmallRaftAuthorityGroupV22>(
        AuthorityGroupKind::cell_placement, scope, 1ULL, voters);
    store = std::make_unique<PagedProductLayoutStoreV22>(
        cluster_uuid, scope.authority_scope_id,
        authority->resolved_voter_config());

    const std::uint32_t n_c = geom.total_positions();
    devices.resize(n_c);
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      const auto c = geom.coord_from_flat_index(f).value();
      PhysicalDeviceInventoryEntry d{};
      d.cell_scoped_device_id = 1ULL + f;
      d.node_id = 5000ULL + tag_base * 100ULL + f;
      d.device_uuid = make_uuid(tag_base * 1000U + 100U + f);
      d.device_incarnation = make_uuid(tag_base * 1000U + 500U + f);
      d.key_epoch = 1ULL;
      d.rack_id = "rack-" + std::to_string(c[0]);
      d.az_id = "az-" + std::to_string(c[1]);
      d.power_id = "pdu-" + std::to_string(f % 4U);
      d.capacity_bytes = per_dev_free * 2ULL;
      d.free_bytes = per_dev_free;
      devices[f] = d;

      const auto nseed = make_seed(tag_base * 1000U + 800U + f);
      const auto nkp = platform::crypto::ed25519_from_seed(nseed).value();
      HFS_CHECK(signers
                    .register_signer_key(
                        d.node_id, d.key_epoch, KeyRole::node_receipt, scope,
                        nkp.public_key,
                        make_digest(tag_base * 1000U + 900U + f))
                    .ok());
      store->configure_node_seal_credential(
          f, {d.node_id, d.key_epoch, d.device_incarnation, nseed});
    }

    CellPlacementConfigV22 pcfg{};
    pcfg.cell_uuid = cell_uuid;
    pcfg.edition = EditionKind::enterprise;
    pcfg.geometry = geom.wire();
    if (geom.dimensions() >= 2U) {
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
  }

  TransitionCellRuntimeV22 runtime() {
    std::vector<std::uint64_t> frees;
    frees.reserve(devices.size());
    for (const auto& d : devices) frees.push_back(d.free_bytes);
    return TransitionCellRuntimeV22{cell_uuid,        geom,
                                    scope,            authority.get(),
                                    &placement,       &signers,
                                    store.get(),      1ULL,
                                    1ULL,             membership_root,
                                    std::move(frees)};
  }
};

void test_r10_golden_hfpt_explicit_9phase_table_and_checked_headroom() {
  // 1. Exact golden-vectors.v22.schema.json HFPT plan_digest check!
  const auto g_4x4 = ProductGeometryDescriptor::from_axis_bits(
                         std::array<std::uint8_t, 2>{2U, 2U},
                         std::array<std::uint8_t, 2>{1U, 1U}, 65536U)
                         .value();
  const auto g_256_r6 = ProductGeometryDescriptor::from_axis_bits(
                            std::array<std::uint8_t, 1>{8U},
                            std::array<std::uint8_t, 1>{2U}, 65536U)
                            .value();
  const std::string_view sv = "HarnessFS-v2.2-Product-Stripe-Payload";
  const Bytes sample_data(reinterpret_cast<const Byte*>(sv.data()),
                          reinterpret_cast<const Byte*>(sv.data()) + sv.size());
  const std::array<std::pair<std::string_view, std::string_view>, 2> dom_path{
      {{"az", "az-1"}, {"rack", "r-01"}}};
  const Digest256 dom_dig = compute_hfs_domain_path_digest(dom_path);
  ProductStripeLayoutV22 hfpx{
      kProductRaidV22Version,
      kProductOnlyMask,
      make_w6_uuid(0x01),
      make_w6_digest(0x02),
      make_w6_uuid(0x09),
      HfpxContainerKind::single_object,
      {},
      make_w6_digest(0x44),
      1ULL,
      0ULL,
      0ULL,
      sample_data.size(),
      5ULL,
      2ULL,
      7ULL,
      3ULL,
      g_4x4.geometry_id(),
      compute_hfpx_logical_content_digest(sample_data),
      {},
      compute_hfpx_merkle_parent(1U, 0U, compute_hfpx_shard_leaf(0U, sample_data),
                                 compute_hfpx_shard_leaf(1U, sample_data)),
      compute_hfpx_placement_parent(
          1U, 0U,
          compute_hfpx_placement_leaf(0U, 101ULL, make_w6_uuid(0x70),
                                      make_w6_uuid(0x71), 1ULL, dom_dig),
          compute_hfpx_placement_leaf(1U, 102ULL, make_w6_uuid(0x72),
                                      make_w6_uuid(0x73), 1ULL, dom_dig)),
      compute_hfs_membership_root(make_w6_uuid(0x09), 3ULL,
                                  compute_hfs_roster_page_digest(sample_data))};
  const Digest256 layout_id = compute_hfpx_layout_digest(hfpx).value();

  ProductTransitionPlanV22 hfpt{
      kProductRaidV22Version,
      kProductSwitchMask,
      hfpx.cluster_uuid,
      hfpx.authority_scope_id,
      hfpx.cell_uuid,
      hfpx.cell_uuid,
      make_w6_uuid(0x66),
      HfptOperation::restripe,
      HfptPhase::planned,
      {},
      42ULL,
      0ULL,
      7ULL,
      8ULL,
      500ULL,
      520ULL,
      1ULL,
      16ULL * 65536ULL,
      g_4x4.geometry_id(),
      g_256_r6.geometry_id(),
      make_w6_digest(0x70),
      make_w6_digest(0x71),
      compute_hfpt_coverage_and_delta_root(
          make_w6_uuid(0x66), 1ULL, 520ULL, make_w6_digest(0x72),
          compute_hfwr_receipt_merkle_root(layout_id, 16U,
                                           make_w6_digest(0x73)),
          make_w6_digest(0x74)),
      make_w6_digest(0x75),
      {}};
  const auto plan_id = compute_hfpt_plan_digest(hfpt);
  HFS_CHECK(plan_id.has_value());
  HFS_CHECK(to_hex(plan_id.value()) ==
            "596a9e79a2cfe0767282bf78ec7edc5116900b27f9e3de2d4aad3401dd7523d9");
  const auto hfpt_wire = encode_hfpt_v22(hfpt);
  HFS_CHECK(hfpt_wire.has_value() && hfpt_wire.value().size() == 416U);

  // 2. Exhaustively verify all 9 x 9 explicit transition table entries and
  //    confirm 8:ABORTED NEVER looks post-commit or authoritative!
  const std::array<HfptPhase, 9> all_phases{
      HfptPhase::planned,          HfptPhase::pinned_and_fenced,
      HfptPhase::copying,          HfptPhase::drain_and_replay,
      HfptPhase::verified_final,   HfptPhase::committed,
      HfptPhase::retiring,         HfptPhase::done,
      HfptPhase::aborted};
  for (const auto f : all_phases) {
    for (const auto t : all_phases) {
      HFS_CHECK(can_transition_hfpt_phase(f, t) ==
                is_legal_hfpt_phase_transition(f, t));
    }
  }
  const auto aborted_sem = lookup_hfpt_phase_semantics(HfptPhase::aborted);
  HFS_CHECK(aborted_sem.is_terminal && !aborted_sem.target_is_authoritative &&
            !aborted_sem.pre_commit_abortable);

  // 3. Checked-integer per-device & aggregate headroom (V22-GRILL-R2-52)!
  const auto g_4x4_r6 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
                            .value();  // D_t = 4, N_t = 16, D_t*B = 16,384
  std::vector<std::uint64_t> dev_free(16U, 3ULL * 4096ULL);  // 12 KiB/dev
  // L = 32,768 -> stripes_t = 2 -> 8 KiB/dev <= 12 KiB/dev -> SUFFICIENT!
  const auto hr_ok =
      evaluate_checked_migration_headroom(32768ULL, g_4x4_r6, dev_free, 0ULL)
          .value();
  HFS_CHECK(hr_ok.sufficient && hr_ok.target_stripe_count == 2ULL);

  // L = 32,769 -> exact integer ceil stripes_t = 3 -> 12 KiB/dev; if 1 single
  // device has 12,287 B (< 12,288 B), MUST reject with E_MIGRATION_ENOSPC!
  dev_free[11] = 12287ULL;
  const auto hr_fail =
      evaluate_checked_migration_headroom(32769ULL, g_4x4_r6, dev_free, 0ULL)
          .value();
  HFS_CHECK(!hr_fail.sufficient && hr_fail.target_stripe_count == 3ULL &&
            hr_fail.rejection_code ==
                TopologyRejectionCode::e_migration_enospc);
}

void test_r10_r12_precommit_abort_matrix_and_intracell_cutover_crashes() {
  const Uuid cluster_uuid = make_uuid(1U);
  const Uuid repo_id = make_uuid(2U);
  const auto g_src = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 2>{4U, 4U},
                         std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                         .value();
  const auto g_dst = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 2>{4U, 4U},
                         std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
                         .value();

  // 1. Pre-commit crash & abort matrix across phases 0..4 proving ZERO write
  //    loss and ZERO source corruption!
  for (int abort_at_phase = 0; abort_at_phase <= 4; ++abort_at_phase) {
    ManagedCellEnv cell_src(cluster_uuid, 10U + abort_at_phase * 2U, g_src);
    RangeReservationTableV22 reservations;
    OnlineTransitionEngineV22 engine(reservations);
    auto rt = cell_src.runtime();
    engine.register_cell_runtime(rt);

    const Bytes init_bytes = make_pattern(10000U, 100U + abort_at_phase);
    const Digest256 obj_id = make_digest(200U + abort_at_phase);
    HFS_CHECK(engine
                  .write_authoritative_object("repo/svc/main.bin", obj_id, 1ULL,
                                              init_bytes)
                  .ok());
    Bytes expected_live = init_bytes;

    // Re-register target geometry view on same cell for intra-cell RESTRIPE
    // staging check, or switch geometry on target runtime!
    auto dst_rt = rt;
    dst_rt.geometry = g_dst;
    //Note: for intra-cell restripe on same cell_uuid, let's test pre-commit
    //abort on a 4x4 5/5 -> 4x4 5/5 re-layout or distinct cell_move so source
    //store and target staging exercise real shard erasure!
    TransitionPlanCreateRequestV22 req{};
    req.cluster_uuid = cluster_uuid;
    req.authority_scope_id = rt.authority_scope.authority_scope_id;
    req.plan_uuid = make_uuid(300U + abort_at_phase);
    req.operation = HfptOperation::restripe;
    req.range_start_key = "repo/svc/";
    req.range_end_key = "repo/svd/";
    req.source_layout_epoch = 1ULL;
    req.target_layout_epoch = 2ULL;

    const auto p0 = engine.create_plan(rt.cell_uuid, rt.cell_uuid, req).value();
    HFS_CHECK(p0.phase == HfptPhase::planned);

    // Competing plan on overlapping range MUST be rejected!
    auto race_req = req;
    race_req.plan_uuid = make_uuid(400U + abort_at_phase);
    race_req.range_start_key = "repo/svc/m";
    HFS_CHECK(engine.create_plan(rt.cell_uuid, rt.cell_uuid, race_req)
                  .error()
                  .code == PortErrc::already_exists);

    if (abort_at_phase >= 1) {
      const auto p1 = engine.advance_to_pinned_and_fenced(req.plan_uuid).value();
      HFS_CHECK(p1.phase == HfptPhase::pinned_and_fenced);
      // Raft log compaction at or past base_seq_S0 MUST be blocked!
      HFS_CHECK(engine
                    .verify_raft_compaction_allowed(rt.cell_uuid, p1.base_seq_S0)
                    .error()
                    .code == PortErrc::permission_denied);

      // Live foreground write during PINNED_AND_FENCED MUST succeed on source!
      expected_live = make_pattern(11000U, 500U + abort_at_phase);
      HFS_CHECK(engine
                    .write_authoritative_object("repo/svc/main.bin", obj_id,
                                                2ULL, expected_live)
                    .ok());
    }
    if (abort_at_phase >= 2) {
      HFS_CHECK(engine.advance_to_copying_and_stage_base(req.plan_uuid)
                    .value()
                    .phase == HfptPhase::copying);
      // Live foreground write during COPYING MUST also succeed on source!
      expected_live = make_pattern(12000U, 600U + abort_at_phase);
      HFS_CHECK(engine
                    .write_authoritative_object("repo/svc/main.bin", obj_id,
                                                3ULL, expected_live)
                    .ok());
    }
    if (abort_at_phase >= 3) {
      HFS_CHECK(engine.advance_to_drain_and_replay(req.plan_uuid)
                    .value()
                    .phase == HfptPhase::drain_and_replay);
      // Writers MUST be fenced during DRAIN_AND_REPLAY!
      HFS_CHECK(engine
                    .write_authoritative_object("repo/svc/main.bin", obj_id,
                                                4ULL, init_bytes)
                    .error()
                    .code == PortErrc::unavailable);
    }
    if (abort_at_phase >= 4) {
      HFS_CHECK(engine.advance_to_verified_final(req.plan_uuid).value().phase ==
                HfptPhase::verified_final);
    }

    const auto ab = engine.abort_pre_commit_plan(req.plan_uuid).value();
    HFS_CHECK(ab.phase == HfptPhase::aborted);
    HFS_CHECK(reservations.active_reservation_count() == 0U);
    // Authoritative source MUST return exact latest live bytes (0 write loss!)
    HFS_CHECK(engine.read_authoritative_object("repo/svc/main.bin").value() ==
              expected_live);
  }

  // 2. Full Intra-Cell Cutover with Replay-Before-Verify Gate, Uncertain Raft
  //    CAS Crash Reconciliation, Snapshot Reader Drain & Forge CID Invariance!
  ManagedCellEnv cell_intra(cluster_uuid, 50U, g_src);
  RangeReservationTableV22 reservations;
  OnlineTransitionEngineV22 engine(reservations);
  auto rt = cell_intra.runtime();
  engine.register_cell_runtime(rt);

  const Bytes v1_bytes = make_pattern(14000U, 701U);
  const Bytes v2_bytes = make_pattern(15500U, 702U);
  const Digest256 obj_id = make_digest(703U);
  HFS_CHECK(engine
                .write_authoritative_object("repo/core/lib.rs", obj_id, 1ULL,
                                            v1_bytes)
                .ok());

  TransitionPlanCreateRequestV22 req{};
  req.cluster_uuid = cluster_uuid;
  req.authority_scope_id = rt.authority_scope.authority_scope_id;
  req.plan_uuid = make_uuid(704U);
  req.operation = HfptOperation::restripe;
  req.range_start_key = "repo/core/";
  req.range_end_key = "repo/corf/";
  req.source_layout_epoch = 1ULL;
  req.target_layout_epoch = 2ULL;

  HFS_CHECK(engine.create_plan(rt.cell_uuid, rt.cell_uuid, req).has_value());
  HFS_CHECK(engine.advance_to_pinned_and_fenced(req.plan_uuid).has_value());
  HFS_CHECK(
      engine.advance_to_copying_and_stage_base(req.plan_uuid).has_value());

  // Live write during COPYING!
  HFS_CHECK(engine
                .write_authoritative_object("repo/core/lib.rs", obj_id, 2ULL,
                                            v2_bytes)
                .ok());
  const auto forge_before =
      compute_forge_logical_identity_witness(repo_id, obj_id, 2ULL, "lib.rs",
                                             v2_bytes)
          .value();

  // Negative test: skipping (S0..S1] replay MUST block VERIFIED_FINAL!
  {
    ManagedCellEnv neg_cell(cluster_uuid, 55U, g_src);
    RangeReservationTableV22 neg_res;
    OnlineTransitionEngineV22 neg_eng(neg_res);
    auto nrt = neg_cell.runtime();
    neg_eng.register_cell_runtime(nrt);
    HFS_CHECK(neg_eng
                  .write_authoritative_object("repo/core/lib.rs", obj_id, 1ULL,
                                              v1_bytes)
                  .ok());
    auto nreq = req;
    nreq.authority_scope_id = nrt.authority_scope.authority_scope_id;
    HFS_CHECK(
        neg_eng.create_plan(nrt.cell_uuid, nrt.cell_uuid, nreq).has_value());
    HFS_CHECK(neg_eng.advance_to_pinned_and_fenced(nreq.plan_uuid).has_value());
    HFS_CHECK(
        neg_eng.advance_to_copying_and_stage_base(nreq.plan_uuid).has_value());
    HFS_CHECK(neg_eng.advance_to_drain_and_replay(nreq.plan_uuid, true)
                  .has_value());
    HFS_CHECK(neg_eng.advance_to_verified_final(nreq.plan_uuid).error().code ==
              PortErrc::invalid_argument);
  }

  HFS_CHECK(engine.advance_to_drain_and_replay(req.plan_uuid).has_value());
  HFS_CHECK(engine.advance_to_verified_final(req.plan_uuid).has_value());

  // Inject uncertain Raft CAS crash at 4:VERIFIED_FINAL -> 5:COMMITTED!
  HFS_CHECK(engine.commit_cutover_cas(req.plan_uuid, true).error().code ==
            PortErrc::unavailable);
  // Attempting pre-commit abort after durable cutover MUST be rejected!
  HFS_CHECK(engine.abort_pre_commit_plan(req.plan_uuid).error().code ==
            PortErrc::permission_denied);

  // Crash recovery reconciles phase to 5:COMMITTED!
  const auto p5 = engine.recover_plan_after_crash(req.plan_uuid).value();
  HFS_CHECK(p5.phase == HfptPhase::committed);
  HFS_CHECK(engine.abort_pre_commit_plan(req.plan_uuid).error().code ==
            PortErrc::permission_denied);

  HFS_CHECK(engine.advance_to_retiring(req.plan_uuid).value().phase ==
            HfptPhase::retiring);

  // Active historical snapshot reader MUST block 6:RETIRING -> 7:DONE!
  HFS_CHECK(engine.pin_source_snapshot_reader(req.plan_uuid).ok());
  HFS_CHECK(engine.complete_retirement_to_done(req.plan_uuid).error().code ==
            PortErrc::already_exists);
  HFS_CHECK(engine.unpin_source_snapshot_reader(req.plan_uuid).ok());

  const auto p7 = engine.complete_retirement_to_done(req.plan_uuid).value();
  HFS_CHECK(p7.phase == HfptPhase::done);
  HFS_CHECK(reservations.active_reservation_count() == 0U);

  const Bytes after_bytes =
      engine.read_authoritative_object("repo/core/lib.rs").value();
  HFS_CHECK(after_bytes == v2_bytes);
  const auto forge_after =
      compute_forge_logical_identity_witness(repo_id, obj_id, 2ULL, "lib.rs",
                                             after_bytes)
          .value();
  HFS_CHECK(forge_after == forge_before);
}

void test_r10_r12_federated_cell_move_0x0323_and_mid_copy_replacement() {
  const Uuid cluster_uuid = make_uuid(80U);
  const Uuid repo_id = make_uuid(81U);
  const auto g_cell_a = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                            .value();  // 16-node 4x4 RAID-5/5
  const auto g_cell_b = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{8U, 4U},
                            std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
                            .value();  // 32-node 8x4 RAID-5/6

  const AuthorityScope dir_scope{cluster_uuid, Uuid{}, make_digest(82U)};
  std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> dir_voters;
  for (std::uint32_t i = 0U; i != 5U; ++i) {
    dir_voters.push_back({900ULL + i, 1ULL, make_seed(900U + i), false});
  }
  SmallRaftAuthorityGroupV22 dir_auth(AuthorityGroupKind::federation_directory,
                                      dir_scope, 1ULL, dir_voters);
  MultiCellFederationCoordinatorV22 fed_coord(dir_auth);

  ManagedCellEnv cell_a(cluster_uuid, 83U, g_cell_a);
  ManagedCellEnv cell_b(cluster_uuid, 84U, g_cell_b);

  HFS_CHECK(fed_coord
                .register_cell({cell_a.cell_uuid, g_cell_a, cell_a.scope, 3U,
                                1ULL, 1ULL, cell_a.membership_root},
                               cell_a.authority.get())
                .ok());
  HFS_CHECK(fed_coord
                .register_cell({cell_b.cell_uuid, g_cell_b, cell_b.scope, 3U,
                                1ULL, 1ULL, cell_b.membership_root},
                               cell_b.authority.get())
                .ok());

  HFS_CHECK(fed_coord
                .assign_disjoint_namespace_range("repo/forge/", "repo/forgf/",
                                                 cell_a.cell_uuid,
                                                 make_digest(85U))
                .has_value());
  HFS_CHECK(fed_coord
                .assign_disjoint_namespace_range("repo/stay_b/", "repo/stay_c/",
                                                 cell_b.cell_uuid,
                                                 make_digest(86U))
                .has_value());

  RangeReservationTableV22 reservations;
  OnlineTransitionEngineV22 engine(reservations, &fed_coord);
  engine.register_cell_runtime(cell_a.runtime());
  engine.register_cell_runtime(cell_b.runtime());

  // Seed objects in both cells for mixed-geometry concurrent reads!
  const Bytes forge_v1 = make_pattern(18000U, 801U);
  const Bytes forge_v2 = make_pattern(22000U, 802U);
  const Bytes stay_b_bytes = make_pattern(25000U, 803U);
  const Digest256 forge_obj = make_digest(804U);
  const Digest256 stay_obj = make_digest(805U);

  HFS_CHECK(engine
                .write_authoritative_object("repo/forge/monorepo.pack",
                                            forge_obj, 1ULL, forge_v1)
                .ok());
  HFS_CHECK(engine
                .write_authoritative_object("repo/stay_b/archive.tar", stay_obj,
                                            1ULL, stay_b_bytes)
                .ok());

  TransitionPlanCreateRequestV22 mreq{};
  mreq.cluster_uuid = cluster_uuid;
  mreq.authority_scope_id = dir_scope.authority_scope_id;
  mreq.plan_uuid = make_uuid(810U);
  mreq.operation = HfptOperation::cell_move;
  mreq.range_start_key = "repo/forge/";
  mreq.range_end_key = "repo/forgf/";
  mreq.source_layout_epoch = 1ULL;
  mreq.target_layout_epoch = 2ULL;

  const auto mp0 =
      engine.create_plan(cell_a.cell_uuid, cell_b.cell_uuid, mreq).value();
  HFS_CHECK(mp0.required_features == kProductSwitchFederationMask);
  HFS_CHECK(engine.advance_to_pinned_and_fenced(mreq.plan_uuid).has_value());
  HFS_CHECK(
      engine.advance_to_copying_and_stage_base(mreq.plan_uuid).has_value());

  // Mid-copy disk replacement on target Cell B (flat_index = 5)!
  PhysicalDeviceInventoryEntry repl_dev = cell_b.devices[5];
  repl_dev.device_uuid = make_uuid(9901U);
  repl_dev.device_incarnation = make_uuid(9902U);
  const auto repl_seed = make_seed(9903U);
  const auto repl_kp = platform::crypto::ed25519_from_seed(repl_seed).value();
  repl_dev.key_epoch = 2ULL;
  HFS_CHECK(cell_b.signers
                .register_signer_key(repl_dev.node_id, 2ULL,
                                     KeyRole::node_receipt, cell_b.scope,
                                     repl_kp.public_key, make_digest(9904U))
                .ok());
  const auto mp_repl = engine.handle_mid_copy_target_disk_replacement(
      mreq.plan_uuid, cell_b.devices[5].device_uuid, repl_dev, 5U,
      {repl_dev.node_id, 2ULL, repl_dev.device_incarnation, repl_seed});
  HFS_CHECK(mp_repl.has_value());
  HFS_CHECK(mp_repl.value().target_placement_root != mp0.target_placement_root);

  // Live foreground write during COPYING + concurrent mixed-geometry TSan reads!
  HFS_CHECK(engine
                .write_authoritative_object("repo/forge/monorepo.pack",
                                            forge_obj, 2ULL, forge_v2)
                .ok());
  const auto forge_witness_pre =
      compute_forge_logical_identity_witness(
          repo_id, forge_obj, 2ULL, "monorepo.pack", forge_v2)
          .value();

  std::vector<std::thread> readers;
  for (unsigned t = 0U; t != 4U; ++t) {
    readers.emplace_back([&, t]() {
      for (unsigned it = 0U; it != 15U; ++it) {
        if ((t + it) % 2U == 0U) {
          const auto a =
              engine.read_authoritative_object("repo/forge/monorepo.pack");
          HFS_CHECK(a.has_value() && a.value() == forge_v2);
        } else {
          const auto b =
              engine.read_authoritative_object("repo/stay_b/archive.tar");
          HFS_CHECK(b.has_value() && b.value() == stay_b_bytes);
        }
      }
    });
  }
  for (auto& th : readers) th.join();

  HFS_CHECK(engine.advance_to_drain_and_replay(mreq.plan_uuid).has_value());
  const auto mp4 = engine.advance_to_verified_final(mreq.plan_uuid).value();
  HFS_CHECK(mp4.phase == HfptPhase::verified_final);
  const auto ready_cert =
      engine.get_destination_ready_cert(mreq.plan_uuid).value();

  // Attempting CELL_MOVE cutover WITHOUT Federation Directory 0x0323 MUST FAIL!
  HFS_CHECK(engine.commit_cutover_cas(mreq.plan_uuid, false, true).error().code ==
            PortErrc::permission_denied);

  // Linearize CELL_MOVE strictly via Federation Directory 0x0323!
  const auto mp5 = engine.commit_cutover_cas(mreq.plan_uuid).value();
  HFS_CHECK(mp5.phase == HfptPhase::committed);
  HFS_CHECK(fed_coord.resolve_fenced_range_owner("repo/forge/monorepo.pack")
                .value()
                .owner_cell_uuid == cell_b.cell_uuid);

  HFS_CHECK(engine.advance_to_retiring(mreq.plan_uuid).has_value());

  // Source Cell A physical retirement MUST be blocked until Cross-Cell Vector
  // GC Barrier is satisfied!
  HFS_CHECK(engine.complete_retirement_to_done(mreq.plan_uuid).error().code ==
            PortErrc::permission_denied);

  // Satisfy Cross-Cell Vector GC Barrier across independent Cell A & Cell B logs!
  (void)cell_a.authority->submit_trust_command(cell_a.scope, {});
  (void)cell_b.authority->submit_trust_command(cell_b.scope, {});
  const CrossCellGcVectorWatermark wm{
      mp5.directory_epoch, cell_a.cell_uuid,
      cell_a.authority->last_applied_index(cell_a.scope), cell_b.cell_uuid,
      std::max<std::uint64_t>(
          ready_cert.fenced_seq_s1,
          cell_b.authority->last_applied_index(cell_b.scope))};
  HFS_CHECK(fed_coord
                .satisfy_cross_cell_gc_vector_barrier("repo/forge/",
                                                      "repo/forgf/", wm)
                .ok());

  // Attempting retirement with logical HFGP tag=2 MUST fail (R-12)!
  HFS_CHECK(
      engine.complete_retirement_to_done(mreq.plan_uuid, true).error().code ==
      PortErrc::permission_denied);

  // Complete retirement strictly via physical-layout HFGP tag=6 -> DONE!
  const auto mp7 = engine.complete_retirement_to_done(mreq.plan_uuid).value();
  HFS_CHECK(mp7.phase == HfptPhase::done);

  // Verify moved object reads cleanly from Cell B and Forge BlobCID / VersionID
  // / TreeID / CommitID are 100% byte-identical!
  const Bytes moved_bytes =
      engine.read_authoritative_object("repo/forge/monorepo.pack").value();
  HFS_CHECK(moved_bytes == forge_v2);
  const auto forge_witness_post =
      compute_forge_logical_identity_witness(
          repo_id, forge_obj, 2ULL, "monorepo.pack", moved_bytes)
          .value();
  HFS_CHECK(forge_witness_post == forge_witness_pre);
}

}  // namespace

int main() {
  test_r10_golden_hfpt_explicit_9phase_table_and_checked_headroom();
  test_r10_r12_precommit_abort_matrix_and_intracell_cutover_crashes();
  test_r10_r12_federated_cell_move_0x0323_and_mid_copy_replacement();
  std::printf("HRAID-008 T0 SUITE (R-10, R-12): ALL CHECKS PASSED\n");
  return 0;
}
