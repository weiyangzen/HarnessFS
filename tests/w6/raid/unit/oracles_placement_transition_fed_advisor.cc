#include "oracle_common.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace harnessfs::raid::w6_gate {

namespace {

using namespace harnessfs::format;
using namespace harnessfs::format::w6;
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

std::string read_file_bytes(const std::filesystem::path& p) {
  std::ifstream ifs(p, std::ios::binary);
  HFS_GATE_CHECK(ifs.good());
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

OracleReport run_r08_domain_overload_and_actual_occupancy_oracle() {
  // 1. Orthogonal whole-domain survival on 4x4x4 5/6/5 (p=[1,2,1]).
  const auto g444 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 3>{4U, 4U, 4U},
          std::array<std::uint8_t, 3>{1U, 2U, 1U}, 4096U)
          .value();
  HFS_GATE_CHECK(verify_whole_domain_slice_losses(
                     g444, std::array<std::uint16_t, 3>{1U, 2U, 1U}) ==
                 TopologyRejectionCode::none);
  HFS_GATE_CHECK(verify_whole_domain_slice_losses(
                     g444, std::array<std::uint16_t, 3>{2U, 0U, 0U}) ==
                 TopologyRejectionCode::e_domain_overload);

  // 2. 3/3/2 AZ overload on 8-node cell (BOTH RAID-5 & RAID-6 MUST REJECT!).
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
  const DomainFailureRequirement az_332{
      FaultDomainAxisKind::az, 3U, 1U, {3U, 3U, 2U}};
  const auto res_332_r5 = verify_geometry_domain_requirements(
      g8_r5, std::span<const DomainFailureRequirement>(&az_332, 1U), 8U);
  HFS_GATE_CHECK(!res_332_r5.survives &&
                 res_332_r5.rejection_code ==
                     TopologyRejectionCode::e_domain_overload);
  const auto res_332_r6 = verify_geometry_domain_requirements(
      g8_r6, std::span<const DomainFailureRequirement>(&az_332, 1U), 8U);
  HFS_GATE_CHECK(!res_332_r6.survives &&
                 res_332_r6.rejection_code ==
                     TopologyRejectionCode::e_domain_overload);

  // 3. 5/1/1/1 rack overload on 8-node cell (MUST REJECT!).
  const DomainFailureRequirement rack_5111{
      FaultDomainAxisKind::rack, 4U, 1U, {5U, 1U, 1U, 1U}};
  const auto res_5111_r6 = verify_geometry_domain_requirements(
      g8_r6, std::span<const DomainFailureRequirement>(&rack_5111, 1U), 8U);
  HFS_GATE_CHECK(!res_5111_r6.survives &&
                 res_5111_r6.rejection_code ==
                     TopologyRejectionCode::e_domain_overload);
  const auto g4x2 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 2U},
          std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
          .value();
  const auto res_5111_4x2 = verify_geometry_domain_requirements(
      g4x2, std::span<const DomainFailureRequirement>(&rack_5111, 1U), 8U);
  HFS_GATE_CHECK(!res_5111_4x2.survives &&
                 res_5111_4x2.rejection_code ==
                     TopologyRejectionCode::e_domain_overload);

  // 4. Constructive non-split bin-packing [3,3,3,3,2,2] on 4x4 (16 nodes):
  //    4x4 5/5 REJECTS (cannot pack without splitting >=2 slices in one rack),
  //    4x4 6/6 ADMITS for f=1!
  const auto g4x4_55 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
          .value();
  const auto g4x4_66 =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
          .value();
  const DomainFailureRequirement rack_333322{
      FaultDomainAxisKind::rack, 6U, 1U, {3U, 3U, 3U, 3U, 2U, 2U}};
  HFS_GATE_CHECK(
      verify_geometry_domain_requirements(
          g4x4_55, std::span<const DomainFailureRequirement>(&rack_333322, 1U),
          16U)
          .rejection_code == TopologyRejectionCode::e_domain_overload);
  HFS_GATE_CHECK(
      verify_geometry_domain_requirements(
          g4x4_66, std::span<const DomainFailureRequirement>(&rack_333322, 1U),
          16U)
          .survives);

  // 5. Anti-colocation, rack/ToR domain alias, Community 4-node 2-AZ Raft
  //    quorum survival, and fail-closed disk replacement revalidation!
  ManagedCellFixture cell(make_uuid(80U), 80U, g4x4_55);
  auto targets =
      cell.placement
          .resolve_product_stripe_targets(cell.cell_uuid, g4x4_55.wire(), 1ULL,
                                          0U)
          .value();
  HFS_GATE_CHECK(verify_stripe_anti_colocation(targets, true) ==
                 TopologyRejectionCode::none);
  targets[1].node_id = targets[0].node_id;
  HFS_GATE_CHECK(verify_stripe_anti_colocation(targets, true) ==
                 TopologyRejectionCode::e_node_colocation);

  auto aliased_devs = cell.devices;
  aliased_devs[1].tor_id = aliased_devs[0].tor_id;  // rack-1 shares tor-0!
  HFS_GATE_CHECK(detect_correlated_domain_alias(aliased_devs, true, false) ==
                 TopologyRejectionCode::e_domain_alias);

  const std::vector<RaftVoterDomainLocation> comm_2az{
      {1U, false, "az-0", "r-0", "p-0", ""},
      {2U, false, "az-0", "r-1", "p-1", ""},
      {3U, false, "az-1", "r-2", "p-2", ""},
  };
  const DomainFailureRequirement az2_f1{
      FaultDomainAxisKind::az, 2U, 1U, {2U, 2U}};
  HFS_GATE_CHECK(
      verify_raft_voter_quorum_survival(
          EditionKind::community, comm_2az, {},
          std::span<const DomainFailureRequirement>(&az2_f1, 1U)) ==
      TopologyRejectionCode::e_quorum_unavailable);

  // Replacing device 0 with a duplicate node_id MUST fail closed!
  auto bad_repl = cell.devices[0];
  bad_repl.device_uuid = make_uuid(8888U);
  bad_repl.device_incarnation = make_uuid(8889U);
  bad_repl.node_id = cell.devices[1].node_id;
  HFS_GATE_CHECK(!cell.placement
                      .replace_device_and_revalidate(
                          cell.cell_uuid, cell.devices[0].device_uuid, bad_repl)
                      .has_value());

  return {"R-08",
          "Orthogonal slice loss, 3/3/2 AZ & 5/1/1/1 rack overload, "
          "[3,3,3,3,2,2] bin-pack, anti-colocation, alias & Raft quorum PASS"};
}

OracleReport run_r09_r10_hfpt_crash_matrix_and_cell_move_oracle() {
  // 1. Explicit 9-phase HFPT table (0..8): 8:ABORTED is NOT authoritative!
  for (std::uint8_t ph = 0U; ph <= 8U; ++ph) {
    const auto row = lookup_hfpt_phase_semantics(static_cast<HfptPhase>(ph));
    HFS_GATE_CHECK(row.is_valid_known_phase);
    if (ph <= 4U) {
      HFS_GATE_CHECK(row.pre_commit_abortable && !row.target_is_authoritative &&
                     !row.is_terminal);
    } else if (ph == 5U || ph == 6U) {
      HFS_GATE_CHECK(!row.pre_commit_abortable && row.target_is_authoritative &&
                     !row.is_terminal);
    } else if (ph == 7U) {
      HFS_GATE_CHECK(!row.pre_commit_abortable && row.target_is_authoritative &&
                     row.is_terminal);
    } else {  // 8:ABORTED
      HFS_GATE_CHECK(!row.pre_commit_abortable && !row.target_is_authoritative &&
                     row.is_terminal);
    }
  }
  HFS_GATE_CHECK(!can_transition_hfpt_phase(HfptPhase::committed,
                                            HfptPhase::aborted));
  HFS_GATE_CHECK(can_transition_hfpt_phase(HfptPhase::verified_final,
                                           HfptPhase::aborted));

  const auto g_src =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
          .value();
  const auto g_dst =
      ProductGeometryDescriptor::from_sides(
          std::array<std::uint16_t, 2>{4U, 4U},
          std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
          .value();

  // Checked integer migration headroom check (reject low per-device free!).
  const std::vector<std::uint64_t> tiny_free(16U, 1024ULL);
  const auto hr_bad =
      evaluate_checked_migration_headroom(100000ULL, g_dst, tiny_free).value();
  HFS_GATE_CHECK(!hr_bad.sufficient &&
                 hr_bad.rejection_code ==
                     TopologyRejectionCode::e_migration_enospc);

  // 2. Pre-commit crash & abort matrix across ALL phases 0..4 -> 8:ABORTED!
  const Uuid cluster_uuid = make_uuid(90U);
  for (std::uint8_t abort_at = 0U; abort_at <= 4U; ++abort_at) {
    ManagedCellFixture src_cell(cluster_uuid, 100U + abort_at * 10U, g_src);
    ManagedCellFixture dst_cell(cluster_uuid, 105U + abort_at * 10U, g_dst,
                                (1ULL << 36U), src_cell.cell_uuid);
    RangeReservationTableV22 reservations;
    OnlineTransitionEngineV22 engine(reservations, nullptr);
    engine.register_cell_runtime(src_cell.runtime());

    const Bytes orig = make_pattern(6U * 4096U + 123U, 900U + abort_at);
    HFS_GATE_CHECK(engine
                       .write_authoritative_object("k/a", make_digest(901U),
                                                   1ULL, orig)
                       .ok());

    TransitionPlanCreateRequestV22 req{};
    req.cluster_uuid = cluster_uuid;
    req.authority_scope_id = src_cell.scope.authority_scope_id;
    req.plan_uuid = make_uuid(950U + abort_at);
    req.operation = HfptOperation::restripe;
    req.range_start_key = "k/";
    req.range_end_key = "k/~";

    auto plan =
        engine.create_plan(src_cell.cell_uuid, src_cell.cell_uuid, req).value();
    HFS_GATE_CHECK(plan.phase == HfptPhase::planned);
    const Bytes hfpt_wire = encode_hfpt_v22(plan).value();
    HFS_GATE_CHECK(hfpt_wire.size() == 416U &&
                   decode_hfpt_v22(hfpt_wire).value() == plan);

    if (abort_at >= 1U) {
      plan = engine.advance_to_pinned_and_fenced(req.plan_uuid).value();
      HFS_GATE_CHECK(plan.phase == HfptPhase::pinned_and_fenced);
    }
    if (abort_at >= 2U) {
      plan = engine.advance_to_copying_and_stage_base(req.plan_uuid).value();
      HFS_GATE_CHECK(plan.phase == HfptPhase::copying);
    }
    if (abort_at >= 3U) {
      plan = engine.advance_to_drain_and_replay(req.plan_uuid).value();
      HFS_GATE_CHECK(plan.phase == HfptPhase::drain_and_replay);
    }
    if (abort_at >= 4U) {
      plan = engine.advance_to_verified_final(req.plan_uuid).value();
      HFS_GATE_CHECK(plan.phase == HfptPhase::verified_final);
    }

    const auto ab = engine.abort_pre_commit_plan(req.plan_uuid).value();
    HFS_GATE_CHECK(ab.phase == HfptPhase::aborted);
    HFS_GATE_CHECK(reservations.active_reservation_count() == 0U);
    HFS_GATE_CHECK(engine.read_authoritative_object("k/a").value() == orig);
  }

  // 3. Full intra-cell 9-phase RESTRIPE with live delta (S0..S1], compaction
  //    pin, skipped-replay rejection, uncertain Raft CAS crash reconciliation,
  //    reader pin blocking premature delete, tag=2 rejection & Forge invariance!
  {
    ManagedCellFixture cell(cluster_uuid, 200U, g_src);
    RangeReservationTableV22 reservations;
    OnlineTransitionEngineV22 engine(reservations, nullptr);
    engine.register_cell_runtime(cell.runtime());

    const Bytes v1 = make_pattern(5U * 4096U + 511U, 201U);
    const Bytes v2 = make_pattern(4U * 4096U + 777U, 202U);
    HFS_GATE_CHECK(engine
                       .write_authoritative_object("repo/f1", make_digest(210U),
                                                   1ULL, v1)
                       .ok());

    TransitionPlanCreateRequestV22 req{};
    req.cluster_uuid = cluster_uuid;
    req.authority_scope_id = cell.scope.authority_scope_id;
    req.plan_uuid = make_uuid(220U);
    req.operation = HfptOperation::restripe;
    req.range_start_key = "repo/";
    req.range_end_key = "repo/~";

    auto pl = engine.create_plan(cell.cell_uuid, cell.cell_uuid, req).value();
    pl = engine.advance_to_pinned_and_fenced(req.plan_uuid).value();
    // Raft compaction at/past base_seq_S0 MUST be blocked while pinned!
    HFS_GATE_CHECK(!engine
                        .verify_raft_compaction_allowed(cell.cell_uuid,
                                                        pl.base_seq_S0)
                        .ok());

    pl = engine.advance_to_copying_and_stage_base(req.plan_uuid).value();
    // Live concurrent delta write in (S0..S1] during COPYING!
    HFS_GATE_CHECK(engine
                       .write_authoritative_object("repo/f1", make_digest(210U),
                                                   2ULL, v2)
                       .ok());
    const auto forge_before =
        compute_forge_logical_identity_witness(make_uuid(299U), make_digest(210U),
                                               2ULL, "f1.bin", v2)
            .value();

    // Negative sub-plan: skipping replay MUST fail closed at VERIFIED_FINAL!
    {
      ManagedCellFixture neg_cell(cluster_uuid, 250U, g_src);
      RangeReservationTableV22 neg_res;
      OnlineTransitionEngineV22 neg_eng(neg_res, nullptr);
      neg_eng.register_cell_runtime(neg_cell.runtime());
      HFS_GATE_CHECK(neg_eng
                         .write_authoritative_object("neg/f1", make_digest(251U),
                                                     1ULL, v1)
                         .ok());
      TransitionPlanCreateRequestV22 nreq = req;
      nreq.authority_scope_id = neg_cell.scope.authority_scope_id;
      nreq.plan_uuid = make_uuid(252U);
      nreq.range_start_key = "neg/";
      nreq.range_end_key = "neg/~";
      HFS_GATE_CHECK(
          neg_eng.create_plan(neg_cell.cell_uuid, neg_cell.cell_uuid, nreq)
              .has_value());
      HFS_GATE_CHECK(
          neg_eng.advance_to_pinned_and_fenced(nreq.plan_uuid).has_value());
      HFS_GATE_CHECK(
          neg_eng.advance_to_copying_and_stage_base(nreq.plan_uuid).has_value());
      HFS_GATE_CHECK(neg_eng
                         .write_authoritative_object("neg/f1", make_digest(251U),
                                                     2ULL, v2)
                         .ok());
      HFS_GATE_CHECK(
          neg_eng.advance_to_drain_and_replay(nreq.plan_uuid, true).has_value());
      // Writer fence active during DRAIN_AND_REPLAY!
      HFS_GATE_CHECK(!neg_eng
                          .write_authoritative_object("neg/f2", make_digest(253U),
                                                      1ULL, v1)
                          .ok());
      HFS_GATE_CHECK(
          neg_eng.advance_to_verified_final(nreq.plan_uuid).error().code ==
          PortErrc::invalid_argument);
      HFS_GATE_CHECK(
          neg_eng.abort_pre_commit_plan(nreq.plan_uuid).value().phase ==
          HfptPhase::aborted);
    }

    pl = engine.advance_to_drain_and_replay(req.plan_uuid, false).value();
    HFS_GATE_CHECK(pl.phase == HfptPhase::drain_and_replay);
    HFS_GATE_CHECK(!engine
                        .write_authoritative_object("repo/f2", make_digest(211U),
                                                    1ULL, v1)
                        .ok());
    pl = engine.advance_to_verified_final(req.plan_uuid).value();
    HFS_GATE_CHECK(pl.phase == HfptPhase::verified_final);

    // Uncertain Raft CAS crash at 4 -> 5, reconciled idempotently to 5:COMMITTED!
    const auto unc = engine.commit_cutover_cas(req.plan_uuid, true, false);
    HFS_GATE_CHECK(!unc.has_value());
    pl = engine.recover_plan_after_crash(req.plan_uuid).value();
    HFS_GATE_CHECK(pl.phase == HfptPhase::committed);
    HFS_GATE_CHECK(!engine.abort_pre_commit_plan(req.plan_uuid).has_value());

    // Pin source reader -> blocks 6:RETIRING -> 7:DONE premature delete!
    HFS_GATE_CHECK(engine.pin_source_snapshot_reader(req.plan_uuid).ok());
    pl = engine.advance_to_retiring(req.plan_uuid).value();
    HFS_GATE_CHECK(pl.phase == HfptPhase::retiring);
    HFS_GATE_CHECK(!engine.complete_retirement_to_done(req.plan_uuid).has_value());
    HFS_GATE_CHECK(engine.unpin_source_snapshot_reader(req.plan_uuid).ok());
    pl = engine.complete_retirement_to_done(req.plan_uuid, false).value();
    HFS_GATE_CHECK(pl.phase == HfptPhase::done);

    const Bytes after = engine.read_authoritative_object("repo/f1").value();
    HFS_GATE_CHECK(after == v2);
    const auto forge_after =
        compute_forge_logical_identity_witness(make_uuid(299U), make_digest(210U),
                                               2ULL, "f1.bin", after)
            .value();
    HFS_GATE_CHECK(forge_before == forge_after);
  }

  // 4. Full cross-cell CELL_MOVE through Federation Directory 0x0323!
  {
    const AuthorityScope dir_scope{cluster_uuid, Uuid{}, make_digest(300U)};
    std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> dir_voters;
    for (std::uint32_t i = 0U; i != 3U; ++i) {
      dir_voters.push_back({3000ULL + i, 1ULL, make_seed(300U + i), false});
    }
    SmallRaftAuthorityGroupV22 dir_auth(AuthorityGroupKind::federation_directory,
                                        dir_scope, 1ULL, dir_voters);
    MultiCellFederationCoordinatorV22 fed(dir_auth);

    const auto g_target_56 =
        ProductGeometryDescriptor::from_sides(
            std::array<std::uint16_t, 2>{4U, 4U},
            std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
            .value();
    ManagedCellFixture cell_a(cluster_uuid, 310U, g_src);
    ManagedCellFixture cell_b(cluster_uuid, 320U, g_target_56);
    HFS_GATE_CHECK(
        fed.register_cell(
               {cell_a.cell_uuid, g_src, cell_a.scope, 3U, 1ULL, 1ULL,
                cell_a.membership_root},
               cell_a.authority.get())
            .ok());
    HFS_GATE_CHECK(
        fed.register_cell(
               {cell_b.cell_uuid, g_target_56, cell_b.scope, 3U, 1ULL, 1ULL,
                cell_b.membership_root},
               cell_b.authority.get())
            .ok());
    HFS_GATE_CHECK(
        fed.assign_disjoint_namespace_range("mv/", "mv/~", cell_a.cell_uuid,
                                            cell_a.scope.authority_scope_id)
            .has_value());

    RangeReservationTableV22 reservations;
    OnlineTransitionEngineV22 engine(reservations, &fed);
    engine.register_cell_runtime(cell_a.runtime());
    engine.register_cell_runtime(cell_b.runtime());

    const Bytes mv_data = make_pattern(5U * 4096U + 321U, 333U);
    HFS_GATE_CHECK(engine
                       .write_authoritative_object("mv/blob", make_digest(333U),
                                                   1ULL, mv_data)
                       .ok());
    const auto fw_before =
        compute_forge_logical_identity_witness(make_uuid(399U), make_digest(333U),
                                               1ULL, "blob", mv_data)
            .value();

    TransitionPlanCreateRequestV22 req{};
    req.cluster_uuid = cluster_uuid;
    req.authority_scope_id = dir_scope.authority_scope_id;
    req.plan_uuid = make_uuid(340U);
    req.operation = HfptOperation::cell_move;
    req.range_start_key = "mv/";
    req.range_end_key = "mv/~";

    auto pl = engine.create_plan(cell_a.cell_uuid, cell_b.cell_uuid, req).value();
    pl = engine.advance_to_pinned_and_fenced(req.plan_uuid).value();
    pl = engine.advance_to_copying_and_stage_base(req.plan_uuid).value();
    pl = engine.advance_to_drain_and_replay(req.plan_uuid).value();
    pl = engine.advance_to_verified_final(req.plan_uuid).value();
    HFS_GATE_CHECK(engine.get_destination_ready_cert(req.plan_uuid).has_value());

    // Negative: bypassing Federation Directory 0x0323 MUST fail closed!
    HFS_GATE_CHECK(
        !engine.commit_cutover_cas(req.plan_uuid, false, true).has_value());
    pl = engine.commit_cutover_cas(req.plan_uuid, false, false).value();
    HFS_GATE_CHECK(pl.phase == HfptPhase::committed);
    HFS_GATE_CHECK(fed.resolve_fenced_range_owner("mv/blob").value().owner_cell_uuid ==
                   cell_b.cell_uuid);

    const auto ready_cert = engine.get_destination_ready_cert(req.plan_uuid).value();
    pl = engine.advance_to_retiring(req.plan_uuid).value();
    // Blocked until Cross-Cell Vector GC Barrier is satisfied!
    HFS_GATE_CHECK(
        engine.complete_retirement_to_done(req.plan_uuid).error().code ==
        PortErrc::permission_denied);
    (void)cell_a.authority->submit_trust_command(cell_a.scope, {});
    (void)cell_b.authority->submit_trust_command(cell_b.scope, {});
    const CrossCellGcVectorWatermark wm{
        pl.directory_epoch, cell_a.cell_uuid,
        cell_a.authority->last_applied_index(cell_a.scope), cell_b.cell_uuid,
        std::max<std::uint64_t>(
            ready_cert.fenced_seq_s1,
            cell_b.authority->last_applied_index(cell_b.scope))};
    HFS_GATE_CHECK(
        fed.satisfy_cross_cell_gc_vector_barrier("mv/", "mv/~", wm).ok());
    // Negative: logical HFGP purpose_tag=2 MUST be rejected!
    HFS_GATE_CHECK(
        engine.complete_retirement_to_done(req.plan_uuid, true).error().code ==
        PortErrc::permission_denied);
    // Positive: physical-layout HFGP purpose_tag=6 -> 7:DONE!
    pl = engine.complete_retirement_to_done(req.plan_uuid, false).value();
    HFS_GATE_CHECK(pl.phase == HfptPhase::done);

    const Bytes mv_after = engine.read_authoritative_object("mv/blob").value();
    HFS_GATE_CHECK(mv_after == mv_data);
    HFS_GATE_CHECK(compute_forge_logical_identity_witness(
                       make_uuid(399U), make_digest(333U), 1ULL, "blob",
                       mv_after)
                       .value() == fw_before);
  }

  return {"R-09..R-10",
          "9-phase HFPT (400B) crash/abort matrix (0..8), uncertain CAS "
          "recovery, tag6 retirement, CELL_MOVE 0x0323 & Forge CID invariance "
          "PASS"};
}

void verify_append_drop_q_case(std::uint32_t tag,
                               const ProductGeometryDescriptor& gs,
                               const ProductGeometryDescriptor& gt,
                               std::uint64_t live_bytes,
                               std::uint32_t exp_stat, std::uint32_t exp_reloc,
                               std::uint32_t exp_new_q,
                               std::uint32_t exp_synth_zero) {
  const Uuid cid = make_uuid(400U);
  const Uuid shared_cell = make_uuid(400U + tag);
  ManagedCellFixture src_env(cid, 410U + tag, gs, (1ULL << 36U), shared_cell);
  ManagedCellFixture dst_env(cid, 410U + tag, gt, (1ULL << 36U), shared_cell);

  const Bytes payload = make_pattern(live_bytes, 4000ULL + tag);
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
  const auto src_hfpx =
      build_validated_hfpx_layout_v22(
          gs, src_env.freshness, HfpxContainerKind::single_object,
          make_digest(450U + tag), 1ULL, 0ULL, 0ULL, payload.size(), 1ULL,
          compute_hfpx_logical_content_digest(payload), Digest256{},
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
  HFS_GATE_CHECK(out.plan.eligible_for_fast_path &&
                 out.plan.all_six_conditions_certified);
  HFS_GATE_CHECK(out.plan.stationary_data_shards == exp_stat &&
                 out.plan.relocated_p_or_pp_shards == exp_reloc &&
                 out.plan.newly_computed_q_shards == exp_new_q &&
                 out.plan.synthesized_zero_data_shards == exp_synth_zero);
  std::set<std::uint32_t> seen_src;
  for (const auto& e : out.plan.target_slot_map) {
    if (e.source_flat_index.has_value()) {
      HFS_GATE_CHECK(seen_src.insert(*e.source_flat_index).second);
    }
  }
  HFS_GATE_CHECK(out.target_shards == fresh_dst);
  HFS_GATE_CHECK(out.target_hfpx_layout.allocation_gen == 2ULL);
  HFS_GATE_CHECK(out.publication_bundle.commit_root.distinct_receipt_count ==
                 gt.total_positions());
}

OracleReport run_r11_compact_stride_append_drop_q_oracle() {
  const auto g4_55 = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 2>{4U, 4U},
                         std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                         .value();
  const auto g4_56 = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 2>{4U, 4U},
                         std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
                         .value();
  const auto g4_65 = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 2>{4U, 4U},
                         std::array<std::uint8_t, 2>{2U, 1U}, 4096U)
                         .value();
  const auto g4_66 = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 2>{4U, 4U},
                         std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
                         .value();
  const auto g8_r6 = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 1>{8U},
                         std::array<std::uint8_t, 1>{2U}, 4096U)
                         .value();
  const auto g8_r5 = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 1>{8U},
                         std::array<std::uint8_t, 1>{1U}, 4096U)
                         .value();

  // Certified fast-path cases (all byte-exact vs fresh GF(2^8) full encode!):
  verify_append_drop_q_case(1U, g4_55, g4_56, 6U * 4096U, 6U, 6U, 4U, 0U);
  verify_append_drop_q_case(2U, g4_55, g4_66, 2U * 4096U - 99U, 4U, 5U, 7U, 0U);
  verify_append_drop_q_case(3U, g4_66, g4_65, 4U * 4096U, 4U, 8U, 0U, 4U);
  verify_append_drop_q_case(4U, g8_r6, g8_r5, 6U * 4096U, 6U, 1U, 0U, 1U);

  // Rejections (MUST fail closed with E_APPEND_Q_INELIGIBLE!):
  // (a) Interior axis 0 upgrade 4x4 5/5 -> 6/5 with L > 2*4096 (stride shift!)
  AppendDropQValidationInputV22 in_int{};
  in_int.source_geometry = g4_55;
  in_int.target_geometry = g4_65;
  in_int.live_logical_bytes = 4U * 4096U;
  in_int.explicitly_requested_fast_path = HfptOperation::append_q;
  const auto r_int = evaluate_append_or_drop_q_6conditions(in_int);
  HFS_GATE_CHECK(!r_int.eligible_for_fast_path &&
                 r_int.rejection_code ==
                     TopologyRejectionCode::e_append_q_ineligible &&
                 !r_int.cond1_compact_stride_and_zero_tail_ok);

  // (b) Dual-axis 4x4 5/5 -> 6/6 with L = 4*4096 (shifts interior axis 0!)
  AppendDropQValidationInputV22 in_dual_bad = in_int;
  in_dual_bad.target_geometry = g4_66;
  const auto r_dual = evaluate_append_or_drop_q_6conditions(in_dual_bad);
  HFS_GATE_CHECK(!r_dual.eligible_for_fast_path &&
                 r_dual.rejection_code ==
                     TopologyRejectionCode::e_append_q_ineligible);

  // (c) Multi-stripe 8-node 6 -> 5 DROP_Q (L = 7*4096 > 6*4096) REJECTED!
  AppendDropQValidationInputV22 in_ms{};
  in_ms.source_geometry = g8_r6;
  in_ms.target_geometry = g8_r5;
  in_ms.live_logical_bytes = 7U * 4096U;
  in_ms.explicitly_requested_fast_path = HfptOperation::drop_q;
  const auto r_ms = evaluate_append_or_drop_q_6conditions(in_ms);
  HFS_GATE_CHECK(!r_ms.eligible_for_fast_path &&
                 r_ms.rejection_code ==
                     TopologyRejectionCode::e_append_q_ineligible);

  // (d) Nonzero bytes in removed systematic plane on 4x4 5/5 -> 5/6 REJECTED!
  ProductErasureCodecV22 codec;
  const Bytes full9 = make_pattern(9U * 4096U, 4999U);
  const auto sh9 = codec.encode_product_stripe(g4_55.wire(), full9).value();
  const auto st9 =
      CanonicalBinaryMerkleTreeV22::from_shard_payloads(g4_55, sh9).value();
  std::vector<MerkleInclusionProofV22> pr9(16U);
  for (std::uint32_t f = 0U; f != 16U; ++f) {
    pr9[f] = st9.build_inclusion_proof(f).value();
  }
  ProductStripeLayoutV22 lay9{};
  lay9.shard_merkle_root = st9.root();
  lay9.logical_bytes = 6U * 4096U;
  AppendDropQValidationInputV22 in_nz{};
  in_nz.source_geometry = g4_55;
  in_nz.target_geometry = g4_56;
  in_nz.live_logical_bytes = 6U * 4096U;
  in_nz.source_layout = lay9;
  in_nz.source_shards = sh9;
  in_nz.source_shard_proofs = pr9;
  in_nz.explicitly_requested_fast_path = HfptOperation::append_q;
  const auto r_nz = evaluate_append_or_drop_q_6conditions(in_nz);
  HFS_GATE_CHECK(!r_nz.eligible_for_fast_path &&
                 r_nz.rejection_code ==
                     TopologyRejectionCode::e_append_q_ineligible);

  return {"R-11",
          "6-cond APPEND_Q/DROP_Q (4x4 5/5->5/6, 5/5->6/6, 6/6->6/5, 8 6->5) "
          "byte-exact & interior-axis/multistripe/nonzero-plane "
          "E_APPEND_Q_INELIGIBLE PASS"};
}

OracleReport run_r12_1m_roster_and_federation_oracle() {
  // 1. 1,048,576-device (M = 4,096 cells x 256 devices/cell) CoW paged roster.
  CowPagedHierarchicalRosterV22 roster;
  const Uuid cluster_uuid = make_uuid(600U);
  std::vector<RosterCellTemplateSpec> cells4k(4096U);
  for (std::size_t i = 0U; i != 4096U; ++i) {
    cells4k[i].cell_uuid = make_uuid(static_cast<std::uint32_t>(6000U + i));
    cells4k[i].cell_roster_epoch = (1ULL << 33U) + 10ULL;
    cells4k[i].base_node_id = 500000ULL;
    cells4k[i].base_cell_scoped_device_id = (1ULL << 35U) + 1ULL;  // > 2^32!
    cells4k[i].domain_count = 16U;
    cells4k[i].nodes_per_domain = 16U;
    cells4k[i].devices_per_node = 1U;
  }
  const Digest256 root_1m =
      roster
          .build_federated_roster(cluster_uuid, (1ULL << 33U) + 99ULL, cells4k,
                                  true)
          .value();
  HFS_GATE_CHECK(roster.max_stored_page_bytes() <= kMaxRosterPageBytes);

  for (const std::uint64_t ci :
       std::array<std::uint64_t, 4>{0ULL, 255ULL, 2048ULL, 4095ULL}) {
    const std::uint64_t dev_id = (1ULL << 35U) + 1ULL + (ci % 256U);
    const auto cold = roster.lookup_device(root_1m, ci, dev_id, false).value();
    HFS_GATE_CHECK(cold.actual_binary_pages_read == 6U &&
                   cold.telemetry.cold_uncached_page_hops == 6U &&
                   cold.telemetry.federated_cell_count == 4096ULL);
    // Warm steady-state cache: <= 2 page reads (Domain -> Node -> Device)!
    (void)roster.lookup_device(root_1m, ci, dev_id, true).value();
    const auto warm =
        roster.lookup_device(root_1m, ci, (1ULL << 35U) + 200ULL, true).value();
    HFS_GATE_CHECK(warm.actual_binary_pages_read == 2U &&
                   warm.telemetry.warm_cached_page_hops == 2U);
  }

  // CoW single-device upsert at u64 > 2^32 preserves old root immutability!
  ProductShardPlacementTargetV22 updated{};
  updated.flat_index = 5U;
  updated.node_id = 9999999ULL;
  updated.device_uuid = make_uuid(6999U);
  updated.device_incarnation = make_uuid(6998U);
  updated.domain_path_digest = make_digest(6997U);
  const std::uint64_t u64_id = (1ULL << 36U) + 77ULL;
  const Digest256 root_1m_v2 =
      roster
          .cow_upsert_device(root_1m, (1ULL << 33U) + 100ULL, 4095ULL, 0U, 5U,
                             u64_id, updated)
          .value();
  HFS_GATE_CHECK(root_1m_v2 != root_1m);
  HFS_GATE_CHECK(!roster.lookup_device(root_1m, 4095ULL, u64_id, false).has_value());
  HFS_GATE_CHECK(
      roster.lookup_device(root_1m_v2, 4095ULL, u64_id, false).value().target.node_id ==
      9999999ULL);

  // 2. Unlimited 2^K & generalized sums federation planning + honesty!
  const auto g64 = ProductGeometryDescriptor::from_sides(
                       std::array<std::uint16_t, 2>{8U, 8U},
                       std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                       .value();
  const auto g32 = ProductGeometryDescriptor::from_sides(
                       std::array<std::uint16_t, 2>{8U, 4U},
                       std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                       .value();
  const auto g256 = ProductGeometryDescriptor::from_sides(
                        std::array<std::uint16_t, 2>{16U, 16U},
                        std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
                        .value();
  const std::vector<ProductGeometryDescriptor> fleet_1m(4096U, g256);
  const auto plan_1m = plan_federation_scale_v22(1048576ULL, fleet_1m).value();
  HFS_GATE_CHECK(plan_1m.is_strict_power_of_two_fleet &&
                 plan_1m.cold_roster_page_hops == 6U &&
                 plan_1m.warm_roster_page_hops == 2U &&
                 !plan_1m.cross_cell_failure_durability);
  // Federation Honesty: claiming cross-cell durability without DR MUST fail!
  HFS_GATE_CHECK(
      !plan_federation_scale_v22(1048576ULL, fleet_1m, true, false).has_value());
  const std::array<ProductGeometryDescriptor, 2> sum96{g64, g32};
  const auto plan_96 = plan_federation_scale_v22(96ULL, sum96).value();
  HFS_GATE_CHECK(plan_96.active_federated_nodes == 96ULL &&
                 plan_96.spare_nodes == 0ULL &&
                 !plan_96.is_strict_power_of_two_fleet);

  // 3. Single canonical namespace range ownership & ownership-scoped GC barrier!
  const AuthorityScope dscope{cluster_uuid, Uuid{}, make_digest(610U)};
  std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> dvoters{
      {6100ULL, 1ULL, make_seed(611U), false},
      {6101ULL, 1ULL, make_seed(612U), false},
      {6102ULL, 1ULL, make_seed(613U), false},
  };
  SmallRaftAuthorityGroupV22 dauth(AuthorityGroupKind::federation_directory,
                                   dscope, 1ULL, dvoters);
  MultiCellFederationCoordinatorV22 fed(dauth);
  ManagedCellFixture c1(cluster_uuid, 620U, g64);
  ManagedCellFixture c2(cluster_uuid, 630U, g64);
  HFS_GATE_CHECK(fed.register_cell({c1.cell_uuid, g64, c1.scope, 3U, 1ULL, 1ULL,
                                    c1.membership_root},
                                   c1.authority.get())
                     .ok());
  HFS_GATE_CHECK(fed.register_cell({c2.cell_uuid, g64, c2.scope, 3U, 1ULL, 1ULL,
                                    c2.membership_root},
                                   c2.authority.get())
                     .ok());
  HFS_GATE_CHECK(
      fed.assign_disjoint_namespace_range("a/", "m/", c1.cell_uuid,
                                          c1.scope.authority_scope_id)
          .has_value());
  // Overlapping range MUST be rejected!
  HFS_GATE_CHECK(
      !fed.assign_disjoint_namespace_range("k/", "z/", c2.cell_uuid,
                                           c2.scope.authority_scope_id)
           .has_value());
  // Foreign cell claiming GC on "a/obj" MUST be rejected!
  HFS_GATE_CHECK(!fed.verify_ownership_scoped_gc_barrier(
                         "a/obj", c2.cell_uuid, c2.scope, fed.directory_epoch(),
                         1ULL, 1ULL)
                      .ok());

  return {"R-12",
          "1,048,576-device paged roster (<=64KiB pages, cold=6/warm=2 hops, "
          "u64>2^32 CoW), 2^K/sum96 federation honesty & scoped GC PASS"};
}

OracleReport run_r13_sparse_65536_opcodes_and_feature_lattice_oracle() {
  static_assert(kFullV22Mask == 0x0E3FULL);
  static_assert(kWave6GcMandateMask == 0x0E30ULL);
  static_assert(kRetiredFeatureMask == 0x01C0ULL);
  static_assert((kWave6GcMandateMask & kRetiredFeatureMask) == 0ULL);
  static_assert((kCommunityMask | kWave6GcMandateMask) == kFullV22Mask);

  std::uint32_t retired_cnt = 0U;
  std::uint32_t gc_neutral_cnt = 0U;
  std::uint32_t activation_cnt = 0U;
  std::uint32_t product_cnt = 0U;
  std::uint32_t transition_cnt = 0U;
  std::uint32_t federation_cnt = 0U;
  std::uint32_t cell_move_cnt = 0U;
  std::uint32_t unassigned_cnt = 0U;
  std::uint32_t admitted_full_cnt = 0U;

  // Exhaustively scan ALL 65,536 uint16_t opcodes [0x0000 .. 0xFFFF]!
  for (std::uint32_t op = 0U; op != 65536U; ++op) {
    const auto v = validate_sparse_opcode_v22(
        static_cast<std::uint16_t>(op), kFullV22Mask, kFullV22Mask);
    if (op >= 0x0200U && op <= 0x023FU) {
      HFS_GATE_CHECK(v.status == W6OpcodeStatus::unsupported_retired_opcode);
      ++retired_cnt;
    } else if (v.category == HfscOpcodeCategory::w6_gc_neutral) {
      HFS_GATE_CHECK(v.status == W6OpcodeStatus::admitted);
      // MUST fail under Community 0x000F and admit under ANY bit in 0x0E30!
      HFS_GATE_CHECK(
          validate_sparse_opcode_v22(static_cast<std::uint16_t>(op),
                                     kFullV22Mask, kCommunityMask)
              .status == W6OpcodeStatus::unsupported_feature);
      HFS_GATE_CHECK(
          validate_sparse_opcode_v22(static_cast<std::uint16_t>(op),
                                     kFullV22Mask, kProductOnlyMask)
              .status == W6OpcodeStatus::admitted);
      ++gc_neutral_cnt;
      ++admitted_full_cnt;
    } else if (v.category == HfscOpcodeCategory::w6_activation_cas) {
      HFS_GATE_CHECK(op == 0x0083U && v.status == W6OpcodeStatus::admitted);
      ++activation_cnt;
      ++admitted_full_cnt;
    } else if (v.category == HfscOpcodeCategory::w6_product_raid) {
      HFS_GATE_CHECK(v.status == W6OpcodeStatus::admitted);
      ++product_cnt;
      ++admitted_full_cnt;
    } else if (v.category == HfscOpcodeCategory::w6_transition) {
      HFS_GATE_CHECK(v.status == W6OpcodeStatus::admitted);
      ++transition_cnt;
      ++admitted_full_cnt;
    } else if (v.category == HfscOpcodeCategory::w6_federation) {
      HFS_GATE_CHECK(v.status == W6OpcodeStatus::admitted);
      ++federation_cnt;
      ++admitted_full_cnt;
    } else if (v.category == HfscOpcodeCategory::w6_cell_move_commit) {
      HFS_GATE_CHECK(op == 0x0323U && v.status == W6OpcodeStatus::admitted);
      ++cell_move_cnt;
      ++admitted_full_cnt;
    } else if (v.category == HfscOpcodeCategory::unassigned) {
      HFS_GATE_CHECK(v.status == W6OpcodeStatus::unknown_command);
      ++unassigned_cnt;
    } else {
      HFS_GATE_CHECK(v.status == W6OpcodeStatus::admitted);
      ++admitted_full_cnt;
    }
  }
  HFS_GATE_CHECK(retired_cnt == 64U && gc_neutral_cnt == 3U &&
                 activation_cnt == 1U && product_cnt == 2U &&
                 transition_cnt == 4U && federation_cnt == 3U && cell_move_cnt == 1U &&
                 admitted_full_cnt > 0U && unassigned_cnt > 65000U);

  // CELL_MOVE (operation=4) requires BOTH bit 10 AND bit 11 (0x0E0F)!
  const W6TransitionDispatchContext move_ctx{4U, make_uuid(1U), make_uuid(2U)};
  HFS_GATE_CHECK(validate_sparse_opcode_v22(0x0302U, kFullV22Mask,
                                            kProductSwitchMask, move_ctx)
                     .status == W6OpcodeStatus::unsupported_feature);
  HFS_GATE_CHECK(validate_sparse_opcode_v22(0x0302U, kFullV22Mask,
                                            kProductSwitchFederationMask,
                                            move_ctx)
                     .status == W6OpcodeStatus::admitted);

  // Retired bits 6..8 (0x01C0) ALWAYS rejected fail-closed in lattice & CAS!
  for (std::uint64_t bit : std::array<std::uint64_t, 3>{6ULL, 7ULL, 8ULL}) {
    const std::uint64_t bad_mask = kProductOnlyMask | (1ULL << bit);
    HFS_GATE_CHECK(!is_hfgp_v21_mandated(bad_mask));
    HFS_GATE_CHECK(validate_sparse_opcode_v22(0x0300U, bad_mask, bad_mask).status ==
                   W6OpcodeStatus::unsupported_feature);
  }
  HFS_GATE_CHECK(is_hfgp_v21_mandated(kProductOnlyMask));
  HFS_GATE_CHECK(!is_hfgp_v21_mandated(kCommunityMask));

  // Monotonic feature-activation CAS chain 0x000F -> 0x020F -> 0x060F -> 0x0E3F.
  const auto s1 =
      evaluate_feature_activation_cas_v22(
          {kCommunityMask, kProductRaidFeature, 1ULL,
           Wave6ActivationState::activation_committed, true, {}},
          kCommunityMask, 0ULL, kFullV22Mask)
          .value();
  HFS_GATE_CHECK(s1 == kProductOnlyMask);
  // Undrained v2.0 erases MUST fail!
  HFS_GATE_CHECK(!evaluate_feature_activation_cas_v22(
                      {kCommunityMask, kProductRaidFeature, 1ULL,
                       Wave6ActivationState::activation_committed, false, {}},
                      kCommunityMask, 0ULL, kFullV22Mask)
                      .has_value());
  // Retired delta bits MUST fail!
  HFS_GATE_CHECK(!evaluate_feature_activation_cas_v22(
                      {s1, kRetiredFeatureMask, 2ULL,
                       Wave6ActivationState::activation_committed, true, {}},
                      s1, 1ULL, kFullV22Mask)
                      .has_value());

  // Zero-trust QuorumCertV21 Ed25519 verification via SmallRaftAuthorityGroupV22.
  const AuthorityScope qscope{make_uuid(700U), make_uuid(701U),
                              make_digest(702U)};
  std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> qv{
      {701ULL, 1ULL, make_seed(701U), false},
      {702ULL, 1ULL, make_seed(702U), false},
      {703ULL, 1ULL, make_seed(703U), false},
  };
  SmallRaftAuthorityGroupV22 qauth(AuthorityGroupKind::cell_placement, qscope,
                                   1ULL, qv);
  const auto qcert =
      qauth
          .certify_purpose_barrier(qscope,
                                   QuorumPurposeTag::gc_erase_v21_physical_layout,
                                   make_digest(777U))
          .value();
  const Digest256 expected_qtarget = make_digest(777U);
  HFS_GATE_CHECK(
      verify_quorum_cert_v21(qcert, expected_qtarget,
                             qauth.resolved_voter_config(), std::nullopt,
                             kFullV22Mask)
          .code == FormatErrc::none);
  auto tampered = qcert;
  tampered.target_digest[0] ^= 0xFFU;
  HFS_GATE_CHECK(
      verify_quorum_cert_v21(tampered, expected_qtarget,
                             qauth.resolved_voter_config(), std::nullopt,
                             kFullV22Mask)
          .code != FormatErrc::none);

  return {"R-13",
          "All 65,536 opcodes scanned (64 retired 0x0200..0x023F, 0x0E3F "
          "lattice, GC mask 0x0E30 disjoint from bits 6..8, QuorumCertV21) "
          "PASS"};
}

OracleReport run_r14_model_w6_certificate_oracle(
    const std::filesystem::path& repo_root) {
  const auto cert_path = repo_root / "model/w6/model_w6_certificate.json";
  const std::string raw = read_file_bytes(cert_path);
  const auto cert = parse_advisor_json(raw).value();
  HFS_GATE_CHECK(cert.is_object());
  HFS_GATE_CHECK(cert.find("schema_version")->as_string() ==
                 "harnessfs.model_w6_certificate.v1");
  HFS_GATE_CHECK(cert.find("verification_kind")->as_string() ==
                 "bounded_model_check");
  HFS_GATE_CHECK(cert.find("is_unbounded_proof")->as_bool() == false);

  const auto* summary = cert.find("summary");
  HFS_GATE_CHECK(summary != nullptr &&
                 summary->find("status")->as_string() == "PASS" &&
                 summary->find("total_violations")->as_int() == Int128(0));

  const auto* invs = cert.find("invariants");
  HFS_GATE_CHECK(invs != nullptr && invs->as_array().size() == 12U);
  bool saw_720 = false, saw_196860 = false, saw_9phases = false;
  for (const auto& inv : invs->as_array()) {
    const std::string& nm = inv.find("name")->as_string();
    HFS_GATE_CHECK(inv.find("status")->as_string() == "PASS");
    HFS_GATE_CHECK(inv.find("violations")->as_int() == Int128(0));
    HFS_GATE_CHECK(inv.find("explored_states")->as_int() > Int128(0));
    const auto* m = inv.find("metrics");
    if (nm == "CommutativeGF256ParityOfParities") {
      HFS_GATE_CHECK(m->find("permutations_6d_checked")->as_int() ==
                     Int128(720));
      saw_720 = true;
    } else if (nm == "ExactProductStoppingSetBound") {
      HFS_GATE_CHECK(m->find("exhaustive_masks_checked")->as_int() ==
                     Int128(196860));
      saw_196860 = true;
    } else if (nm == "NoPrematureSourceDeletionDuringRestripe") {
      HFS_GATE_CHECK(m->find("hfpt_crash_phases_verified")->as_int() ==
                     Int128(9));
      saw_9phases = true;
    }
  }
  HFS_GATE_CHECK(saw_720 && saw_196860 && saw_9phases);

  return {"R-14",
          "model/w6/model_w6_certificate.json verified in-process (12/12 "
          "invariants PASS, 0 violations, 720 perms, 196860 masks, 9 phases)"};
}

OracleReport run_r15_advisor_truth_and_tsan_oracle(
    const std::filesystem::path& repo_root) {
  // 1. Byte-exact Truth Source JSON & MD regeneration via C++ advisor!
  const auto regen = regenerate_truth_artifacts_in_memory(repo_root).value();
  const std::string disk_json =
      read_file_bytes(repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json");
  const std::string disk_md =
      read_file_bytes(repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.md");
  HFS_GATE_CHECK(regen.truth_json_bytes == disk_json);
  HFS_GATE_CHECK(regen.truth_markdown == disk_md);

  // 2. TopologyAdvisorEngineV22 DI Port + bounded DP + waterline + rejections.
  TopologyAdvisorEngineV22 engine(
      repo_root, repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json");
  TopologyAdvisorQueryV22 q{};
  q.edition = "enterprise";
  q.storage_nodes = 64ULL;
  q.workload = "monorepo_forge";
  q.objective = "balanced";
  const auto rec = engine.recommend(q).value();
  HFS_GATE_CHECK(rec.rejection == TopologyRejectionCode::none &&
                 rec.geometry.dimensions >= 1U && !rec.explanation.empty());

  const auto dp25 = compute_bounded_dp_non_p2_partition(25ULL);
  HFS_GATE_CHECK(dp25.active_nodes == 24ULL && dp25.spare_nodes == 1ULL);

  const auto ni = query_advisor_json(AdvisorJsonValue::make_object());
  HFS_GATE_CHECK(ni.find("status")->as_string() == "NEEDS_INPUT");

  // 3. Multithreaded TSan concurrency stress across codec, repair, roster & advisor.
  const auto g4_66 = ProductGeometryDescriptor::from_sides(
                         std::array<std::uint16_t, 2>{4U, 4U},
                         std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
                         .value();
  ProductErasureCodecV22 shared_codec;
  PeelingAndResidualDecoder shared_dec({true, 64U});
  const Bytes payload = make_pattern(3U * 4096U + 409U, 1515ULL);
  const auto full_sh = shared_codec.encode_product_stripe(g4_66.wire(), payload).value();
  std::vector<Digest256> leaves(16U);
  for (std::uint32_t f = 0U; f != 16U; ++f) {
    leaves[f] = compute_hfpx_shard_leaf(f, full_sh[f]);
  }
  const Digest256 ldig = compute_hfpx_logical_content_digest(payload);

  CowPagedHierarchicalRosterV22 shared_roster;
  RosterCellTemplateSpec rc{};
  rc.cell_uuid = make_uuid(1500U);
  rc.domain_count = 4U;
  rc.nodes_per_domain = 4U;
  rc.devices_per_node = 1U;
  const Digest256 rroot =
      shared_roster
          .build_federated_roster(make_uuid(1501U), 1ULL,
                                  std::span<const RosterCellTemplateSpec>(&rc, 1U))
          .value();

  std::atomic<std::uint32_t> ok_threads{0U};
  std::vector<std::thread> workers;
  workers.reserve(4U);
  for (std::uint32_t t = 0U; t != 4U; ++t) {
    workers.emplace_back([&, t]() {
      const auto sh = shared_codec.encode_product_stripe(g4_66.wire(), payload).value();
      HFS_GATE_CHECK(sh == full_sh);
      std::vector<std::optional<Bytes>> surv(16U);
      for (const auto [y0, y1] :
           std::array<std::pair<std::uint16_t, std::uint16_t>, 4>{
               {{0, 0}, {1, 1}, {2, 3}, {3, 2}}}) {
        const std::uint32_t f = g4_66.flat_index(Coord6{y0, y1, 0, 0, 0, 0}).value();
        surv[f] = sh[f];
      }
      const auto dec =
          shared_dec.decode_stripe(g4_66, payload.size(), ldig, leaves, surv)
              .value();
      HFS_GATE_CHECK(dec.outcome ==
                         ResidualDecodeOutcome::recovered &&
                     dec.logical_payload == payload);
      const auto lk =
          shared_roster.lookup_device(rroot, 0ULL, 1ULL + (t % 16U), true).value();
      HFS_GATE_CHECK(lk.actual_binary_pages_read <= 4U);
      const auto r = engine.recommend(q).value();
      HFS_GATE_CHECK(r.rejection == TopologyRejectionCode::none);
      ok_threads.fetch_add(1U, std::memory_order_relaxed);
    });
  }
  for (auto& w : workers) w.join();
  HFS_GATE_CHECK(ok_threads.load(std::memory_order_relaxed) == 4U);

  return {"R-15",
          "C++ advisor byte-exact Truth JSON/MD regen, DI port, DP/NEEDS_INPUT "
          "& 4-thread TSan concurrent codec/residual/roster/advisor PASS"};
}

}  // namespace

std::vector<OracleReport> run_oracles_r08_to_r15(
    const std::filesystem::path& repo_root) {
  std::vector<OracleReport> reports;
  reports.push_back(run_r08_domain_overload_and_actual_occupancy_oracle());
  reports.push_back(run_r09_r10_hfpt_crash_matrix_and_cell_move_oracle());
  reports.push_back(run_r11_compact_stride_append_drop_q_oracle());
  reports.push_back(run_r12_1m_roster_and_federation_oracle());
  reports.push_back(run_r13_sparse_65536_opcodes_and_feature_lattice_oracle());
  reports.push_back(run_r14_model_w6_certificate_oracle(repo_root));
  reports.push_back(run_r15_advisor_truth_and_tsan_oracle(repo_root));
  return reports;
}

}  // namespace harnessfs::raid::w6_gate
