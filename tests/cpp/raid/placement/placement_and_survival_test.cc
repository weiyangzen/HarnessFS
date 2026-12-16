#include <harnessfs/raid/placement/product_placement.hpp>

#include <harnessfs/raid/codec/product_erasure_codec.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::format;
using namespace harnessfs::format::w6;
using namespace harnessfs::platform::ports;
using namespace harnessfs::platform::ports::w6;
using namespace harnessfs::raid::codec;
using namespace harnessfs::raid::geometry;
using namespace harnessfs::raid::layout;
using namespace harnessfs::raid::placement;
using namespace harnessfs::raid::repair;

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "HRAID-005 CHECK FAILED at %s:%d: %s\n", __FILE__,  \
                   __LINE__, #cond);                                           \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Uuid make_uuid(std::uint32_t seed) {
  Uuid u{};
  for (std::size_t i = 0U; i != u.size(); ++i) {
    u[i] = static_cast<Byte>((seed * 31U + i * 17U + 5U) & 0xFFU);
  }
  return u;
}

PhysicalDeviceInventoryEntry make_grid_device(
    std::uint64_t dev_id, std::uint64_t node_id, std::string rack_id,
    std::string power_id, std::string az_id, std::string tor_id = {}) {
  PhysicalDeviceInventoryEntry d{};
  d.cell_scoped_device_id = dev_id;
  d.node_id = node_id;
  d.device_uuid = make_uuid(static_cast<std::uint32_t>(dev_id + 1000U));
  d.device_incarnation = make_uuid(static_cast<std::uint32_t>(dev_id + 5000U));
  d.key_epoch = 1ULL;
  d.rack_id = std::move(rack_id);
  d.power_id = std::move(power_id);
  d.az_id = std::move(az_id);
  d.tor_id = std::move(tor_id);
  d.capacity_bytes = 8ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
  d.free_bytes = 6ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL;
  return d;
}

void test_r07_4x4x4_565_orthogonal_domain_survival() {
  // 4x4x4 with axis parities (1, 2, 1) -> RAID-5 / RAID-6 / RAID-5:
  //   axis 0: rack (4 racks, p_0 = 1 -> survives 1 rack)
  //   axis 1: power (4 power buses, p_1 = 2 -> survives 2 power buses)
  //   axis 2: az (4 AZs, p_2 = 1 -> survives 1 AZ)
  const auto geom = ProductGeometryDescriptor::from_sides(
                        std::array<std::uint16_t, 3>{4U, 4U, 4U},
                        std::array<std::uint8_t, 3>{1U, 2U, 1U}, 4096U)
                        .value();
  HFS_CHECK(geom.total_positions() == 64U && geom.data_positions() == 18U);
  HFS_CHECK(geom.metrics().d_min == 12U && geom.metrics().f_any == 11U);

  CellPlacementConfigV22 cfg{};
  cfg.cell_uuid = make_uuid(77U);
  cfg.edition = EditionKind::enterprise;
  cfg.geometry = geom.wire();
  cfg.axis_domain_kinds = {FaultDomainAxisKind::rack,
                           FaultDomainAxisKind::power, FaultDomainAxisKind::az};
  cfg.placement_epoch = 1ULL;
  cfg.roster_epoch = 1ULL;
  cfg.federated_cell_count = 4ULL;  // M=4 -> cold hops = 4 + ceil(log_256 4) = 5

  cfg.active_grid_devices.resize(64U);
  for (std::uint32_t f = 0U; f != 64U; ++f) {
    const auto c = geom.coord_from_flat_index(f).value();
    cfg.active_grid_devices[f] = make_grid_device(
        1ULL + f, 1000ULL + f, "rack-" + std::to_string(c[0]),
        "pdu-" + std::to_string(c[1]), "az-" + std::to_string(c[2]),
        "tor-" + std::to_string((c[0] * 4U) + c[2]));
  }

  cfg.domain_requirements = {
      {FaultDomainAxisKind::rack, 4U, 1U, {16U, 16U, 16U, 16U}},
      {FaultDomainAxisKind::power, 4U, 2U, {16U, 16U, 16U, 16U}},
      {FaultDomainAxisKind::az, 4U, 1U, {16U, 16U, 16U, 16U}},
  };

  OrthogonalDomainPlacementResolverV22 resolver;

  // Placing 5 Raft voters across only 4 PDUs ([2, 1, 1, 1]) when f_power=2
  // loses 2 + 1 = 3 voters (< quorum 3) and MUST fail with E_QUORUM_UNAVAILABLE!
  cfg.old_voters = {
      {1000ULL, false, "az-0", "rack-0", "pdu-0", ""},
      {1021ULL, false, "az-1", "rack-1", "pdu-1", ""},
      {1042ULL, false, "az-2", "rack-2", "pdu-2", ""},
      {1063ULL, false, "az-3", "rack-3", "pdu-3", ""},
      {1004ULL, false, "az-0", "rack-0", "pdu-1", ""},
  };
  HFS_CHECK(resolver.bind_and_register_cell(cfg).error().code ==
            PortErrc::unavailable);

  // With the 5th voter placed as an arbiter/witness on independent power/rack/AZ
  // ([1, 1, 1, 1, 1]), losing any 1 rack, any 2 PDUs, or any 1 AZ loses <= 2
  // voters (leaving >= 3 of 5 voters -> Raft quorum survives!).
  cfg.old_voters[4] = {1999ULL, true, "az-witness", "rack-witness",
                       "pdu-witness", ""};

  const auto reg = resolver.bind_and_register_cell(cfg);
  HFS_CHECK(reg.has_value());
  HFS_CHECK(reg.value().pg0_targets.size() == 64U);

  // Verify whole-domain theorem directly: (1, 2, 1) passes; (2, 2, 1) fails!
  HFS_CHECK(verify_whole_domain_slice_losses(
                geom, std::array<std::uint16_t, 3>{1U, 2U, 1U}) ==
            TopologyRejectionCode::none);
  HFS_CHECK(verify_whole_domain_slice_losses(
                geom, std::array<std::uint16_t, 3>{2U, 2U, 1U}) ==
            TopologyRejectionCode::e_domain_overload);

  // Verify ProductPlacementResolverPort::verify_product_domain_survival on PG-3.
  const auto pg3 = resolver
                       .resolve_product_stripe_targets(cfg.cell_uuid,
                                                       geom.wire(), 1ULL, 3U)
                       .value();
  HFS_CHECK(pg3.size() == 64U && pg3 != reg.value().pg0_targets);
  const std::array<AxisDomainOccupancyCheck, 3> occ_checks{{
      {0U, 4U, 1U, 1U, {1U, 1U, 1U, 1U}},
      {1U, 4U, 2U, 2U, {1U, 1U, 1U, 1U}},
      {2U, 4U, 1U, 1U, {1U, 1U, 1U, 1U}},
  }};
  HFS_CHECK(resolver
                .verify_product_domain_survival(geom.wire(), pg3, occ_checks,
                                                true)
                .value() == TopologyRejectionCode::none);

  // Exhaustively verify ALL 4 * C(4,2) * 4 = 96 simultaneous
  // (1 rack + 2 power + 1 AZ) outage combinations against the deployed decoder!
  std::uint32_t combos = 0U;
  for (unsigned r = 0U; r != 4U; ++r) {
    for (unsigned p1 = 0U; p1 != 4U; ++p1) {
      for (unsigned p2 = p1 + 1U; p2 != 4U; ++p2) {
        for (unsigned az = 0U; az != 4U; ++az) {
          FailureScenarioSpec sc{};
          sc.failed_rack_ids = {"rack-" + std::to_string(r)};
          sc.failed_power_ids = {"pdu-" + std::to_string(p1),
                                 "pdu-" + std::to_string(p2)};
          sc.failed_az_ids = {"az-" + std::to_string(az)};
          const auto rep =
              resolver.evaluate_cell_failure_scenario(cfg.cell_uuid, sc);
          HFS_CHECK(rep.has_value());
          // Each combo erases 64 - (3 * 2 * 3) = 46 of 64 shards!
          HFS_CHECK(rep.value().initial_missing_count == 46U);
          HFS_CHECK(rep.value().recoverable_by_peeling);
          HFS_CHECK(rep.value().recoverable_by_deployed_profile);
          ++combos;
        }
      }
    }
  }
  HFS_CHECK(combos == 96U);

  // End-to-end encode -> erase 46 shards (1 rack + 2 power + 1 AZ) -> decode!
  Bytes payload(50000U);
  for (std::size_t i = 0U; i != payload.size(); ++i) {
    payload[i] = static_cast<Byte>((i * 41U + 13U) & 0xFFU);
  }
  ProductErasureCodecV22 codec;
  const auto shards =
      codec.encode_product_stripe(geom.wire(), payload).value();
  const auto shard_tree =
      CanonicalBinaryMerkleTreeV22::from_shard_payloads(geom, shards).value();

  std::vector<std::optional<Bytes>> surviving(64U);
  for (std::uint32_t f = 0U; f != 64U; ++f) {
    const auto& dev = cfg.active_grid_devices[f];
    if (dev.rack_id == "rack-2" || dev.power_id == "pdu-0" ||
        dev.power_id == "pdu-3" || dev.az_id == "az-1") {
      surviving[f] = std::nullopt;
    } else {
      surviving[f] = shards[f];
    }
  }
  PeelingAndResidualDecoder decoder;
  const auto dec = decoder.decode_stripe(
      geom, payload.size(), compute_hfpx_logical_content_digest(payload),
      shard_tree.leaves(), surviving);
  HFS_CHECK(dec.has_value() && dec.value().logical_payload == payload);

  // Losing 2 racks on RAID-5 axis 0 MUST fail deployed decoder!
  FailureScenarioSpec two_racks{};
  two_racks.failed_rack_ids = {"rack-0", "rack-3"};
  const auto bad_rep =
      resolver.evaluate_cell_failure_scenario(cfg.cell_uuid, two_racks);
  HFS_CHECK(bad_rep.has_value() &&
            !bad_rep.value().recoverable_by_deployed_profile);
}

void test_r07_actual_occupancy_uneven_and_bin_packing_rejections() {
  // 1. 8 slices across 3 AZs = 3/3/2 -> c_1 = 3 > p_i for BOTH RAID-5 and RAID-6!
  {
    const AxisDomainOccupancyCheck az_332_r5{0U, 8U, 1U, 1U, {3U, 3U, 2U}};
    const AxisDomainOccupancyCheck az_332_r6{0U, 8U, 2U, 1U, {3U, 3U, 2U}};
    HFS_CHECK(verify_axis_slice_occupancy_bound(az_332_r5) ==
              TopologyRejectionCode::e_domain_overload);
    HFS_CHECK(verify_axis_slice_occupancy_bound(az_332_r6) ==
              TopologyRejectionCode::e_domain_overload);

    const auto geom_8_r6 = ProductGeometryDescriptor::from_sides(
                               std::array<std::uint16_t, 1>{8U},
                               std::array<std::uint8_t, 1>{2U}, 4096U)
                               .value();
    const std::array<DomainFailureRequirement, 1> req_332{
        {{FaultDomainAxisKind::az, 3U, 1U, {3U, 3U, 2U}}}};
    const auto audit =
        verify_geometry_domain_requirements(geom_8_r6, req_332, 8U);
    HFS_CHECK(!audit.survives &&
              audit.rejection_code == TopologyRejectionCode::e_domain_overload);
  }

  // 2. Uneven 8 nodes across 4 racks = 5/1/1/1 on RAID-6 -> c_1 = 5 > 2
  //    MUST reject with E_DOMAIN_OVERLOAD (never fabricate uniform 2/2/2/2!).
  {
    const AxisDomainOccupancyCheck rack_5111{0U, 8U, 2U, 1U, {5U, 1U, 1U, 1U}};
    HFS_CHECK(verify_axis_slice_occupancy_bound(rack_5111) ==
              TopologyRejectionCode::e_domain_overload);

    const auto ev_uneven = evaluate_axis_actual_node_occupancy(
        std::array<std::uint32_t, 4>{5U, 1U, 1U, 1U}, 8U, 2U, 1U, 8U);
    HFS_CHECK(!ev_uneven.survives &&
              ev_uneven.rejection_code ==
                  TopologyRejectionCode::e_domain_overload &&
              ev_uneven.worst_lost_slices == 5U);

    // Contrast: actual balanced 2/2/2/2 passes!
    const auto ev_bal = evaluate_axis_actual_node_occupancy(
        std::array<std::uint32_t, 4>{2U, 2U, 2U, 2U}, 8U, 2U, 1U, 8U);
    HFS_CHECK(ev_bal.survives &&
              ev_bal.rejection_code == TopologyRejectionCode::none);
  }

  // 3. Capacity-bounded constructive bin-packing counterexample (V22-GRILL-R3-02):
  //    16 nodes across 6 racks = [3, 3, 3, 3, 2, 2] on 4x4 RAID-6 (s=4, cap=4)
  //    with f=2 rack losses: sum(top 2) = 6 <= 2*4, yet 4 items of size 3 force
  //    at least one size-2 rack to split across 2 slices, so losing 2 racks can
  //    destroy 3 slices (> p=2) -> E_DOMAIN_OVERLOAD!
  {
    const std::array<std::uint32_t, 6> occ_333322{3U, 3U, 3U, 3U, 2U, 2U};
    HFS_CHECK(!can_pack_domains_no_split(occ_333322, 4U, 4U));
    const auto ev_pack_fail =
        evaluate_axis_actual_node_occupancy(occ_333322, 4U, 2U, 2U, 16U);
    HFS_CHECK(!ev_pack_fail.survives &&
              ev_pack_fail.rejection_code ==
                  TopologyRejectionCode::e_domain_overload);

    // With 2 spare nodes water-level trimmed from [4, 3, 3, 3, 3, 2] (18 nodes,
    // 16 active + 2 spares -> trimmed to [3, 3, 3, 3, 2, 2]) still rejects;
    // whereas [2, 2, 2, 2, 2, 2, 2, 2] packs cleanly into 4 slices of cap 4!
    const std::array<std::uint32_t, 8> occ_8x2{2U, 2U, 2U, 2U, 2U, 2U, 2U, 2U};
    const auto ev_pack_ok =
        evaluate_axis_actual_node_occupancy(occ_8x2, 4U, 2U, 2U, 16U);
    HFS_CHECK(ev_pack_ok.survives &&
              ev_pack_ok.rejection_code == TopologyRejectionCode::none);
  }
}

void test_r07_community_colocation_alias_quorum_and_disk_replacement() {
  // 1. Community 4-node plain 1D RAID-5 (3+1):
  //    - Across 4 distinct hosts/AZs + 3 Raft voters across 3 AZs -> PASSES!
  //    - Across 2 AZs (2/2) claiming 1-AZ loss -> REJECTED (E_DOMAIN_OVERLOAD
  //      on data stripe AND E_QUORUM_UNAVAILABLE on 3-voter 2/1 Raft group)!
  {
    const std::array<RaftVoterDomainLocation, 3> comm_voters_4az{{
        {1ULL, false, "az-0", "r-0", "p-0", ""},
        {2ULL, false, "az-1", "r-1", "p-1", ""},
        {3ULL, false, "az-2", "r-2", "p-2", ""},
    }};
    const std::array<DomainFailureRequirement, 1> req_4az{
        {{FaultDomainAxisKind::az, 4U, 1U, {1U, 1U, 1U, 1U}}}};
    HFS_CHECK(verify_1d_stripe_and_quorum_survival(
                  EditionKind::community, 4U, 1U, req_4az, comm_voters_4az) ==
              TopologyRejectionCode::none);

    // Community 3-node (2+1) across 3 AZs also passes!
    const std::array<DomainFailureRequirement, 1> req_3az{
        {{FaultDomainAxisKind::az, 3U, 1U, {1U, 1U, 1U}}}};
    HFS_CHECK(verify_1d_stripe_and_quorum_survival(
                  EditionKind::community, 3U, 1U, req_3az, comm_voters_4az) ==
              TopologyRejectionCode::none);

    // Community 4-node across 2 AZs (2/2) with 1-AZ loss MUST FAIL!
    const std::array<RaftVoterDomainLocation, 3> comm_voters_2az{{
        {1ULL, false, "az-0", "r-0", "p-0", ""},
        {2ULL, false, "az-0", "r-1", "p-1", ""},
        {3ULL, false, "az-1", "r-2", "p-2", ""},
    }};
    const std::array<DomainFailureRequirement, 1> req_2az{
        {{FaultDomainAxisKind::az, 2U, 1U, {2U, 2U}}}};
    HFS_CHECK(verify_1d_stripe_and_quorum_survival(
                  EditionKind::community, 4U, 1U, req_2az, comm_voters_2az) ==
              TopologyRejectionCode::e_domain_overload);
    HFS_CHECK(verify_raft_voter_quorum_survival(
                  EditionKind::community, comm_voters_2az, {}, req_2az) ==
              TopologyRejectionCode::e_quorum_unavailable);
  }

  // 2. Enterprise joint-consensus Raft voter check: old_voters survives (2/2/1
  //    across 3 AZs), but joint_new_voters concentrates 3/1/1 in az-0 -> REJECT!
  {
    const std::array<RaftVoterDomainLocation, 5> old_v{{
        {11ULL, false, "az-0", "r-0", "p-0", ""},
        {12ULL, false, "az-0", "r-1", "p-1", ""},
        {13ULL, false, "az-1", "r-2", "p-0", ""},
        {14ULL, false, "az-1", "r-3", "p-1", ""},
        {15ULL, false, "az-2", "r-4", "p-0", ""},
    }};
    const std::array<RaftVoterDomainLocation, 5> bad_new_v{{
        {11ULL, false, "az-0", "r-0", "p-0", ""},
        {12ULL, false, "az-0", "r-1", "p-1", ""},
        {16ULL, false, "az-0", "r-2", "p-0", ""},
        {14ULL, false, "az-1", "r-3", "p-1", ""},
        {15ULL, false, "az-2", "r-4", "p-0", ""},
    }};
    const std::array<DomainFailureRequirement, 1> req_az{
        {{FaultDomainAxisKind::az, 3U, 1U, {}}}};
    HFS_CHECK(verify_raft_voter_quorum_survival(EditionKind::enterprise, old_v,
                                                {}, req_az) ==
              TopologyRejectionCode::none);
    HFS_CHECK(verify_raft_voter_quorum_survival(EditionKind::enterprise, old_v,
                                                bad_new_v, req_az) ==
              TopologyRejectionCode::e_quorum_unavailable);
  }

  // 3. Same-host multi-SSD colocation (4 hosts x 24 SSDs attempting 4x4 cell ->
  //    E_NODE_COLOCATION) & correlated rack/ToR alias (E_DOMAIN_ALIAS)!
  const auto geom_4x4 = ProductGeometryDescriptor::from_sides(
                            std::array<std::uint16_t, 2>{4U, 4U},
                            std::array<std::uint8_t, 2>{2U, 2U}, 4096U)
                            .value();
  {
    std::vector<ProductShardPlacementTargetV22> coloc_targets(16U);
    for (std::uint32_t f = 0U; f != 16U; ++f) {
      coloc_targets[f].flat_index = f;
      coloc_targets[f].axis_coordinates = geom_4x4.coord_from_flat_index(f).value();
      coloc_targets[f].node_id = 100ULL + (f % 4U);  // Only 4 distinct hosts!
      coloc_targets[f].device_uuid = make_uuid(200U + f);
      coloc_targets[f].device_incarnation = make_uuid(300U + f);
      coloc_targets[f].key_epoch = 1ULL;
      coloc_targets[f].domain_path_digest =
          make_grid_device(1ULL + f, coloc_targets[f].node_id, "r-0", "p-0", "az-0")
              .canonical_domain_path_digest();
    }
    HFS_CHECK(verify_stripe_anti_colocation(coloc_targets, true) ==
              TopologyRejectionCode::e_node_colocation);

    OrthogonalDomainPlacementResolverV22 resolver;
    HFS_CHECK(resolver
                  .verify_product_domain_survival(geom_4x4.wire(), coloc_targets,
                                                  {}, true)
                  .value() == TopologyRejectionCode::e_node_colocation);

    // Correlated 1:1 rack <-> exclusive ToR switch alias -> E_DOMAIN_ALIAS!
    std::vector<PhysicalDeviceInventoryEntry> aliased_devs(16U);
    for (std::uint32_t f = 0U; f != 16U; ++f) {
      const auto c = geom_4x4.coord_from_flat_index(f).value();
      aliased_devs[f] = make_grid_device(
          1ULL + f, 500ULL + f, "rack-" + std::to_string(c[0]),
          "pdu-" + std::to_string(c[1]), "az-0",
          "tor-exclusive-" + std::to_string(c[0]));  // 1:1 aliased with rack!
    }
    HFS_CHECK(detect_correlated_domain_alias(aliased_devs, true, false) ==
              TopologyRejectionCode::e_domain_alias);
  }

  // 4. Nonseparable scenario mask evaluation against deployed decoder profile
  //    (V22-GRILL-R2-04) + disk replacement re-validation + TSan roster lookup!
  CellPlacementConfigV22 cfg16{};
  cfg16.cell_uuid = make_uuid(88U);
  cfg16.edition = EditionKind::enterprise;
  cfg16.geometry = geom_4x4.wire();
  cfg16.axis_domain_kinds = {FaultDomainAxisKind::rack,
                             FaultDomainAxisKind::power};
  cfg16.placement_epoch = 1ULL;
  cfg16.roster_epoch = 1ULL;
  cfg16.federated_cell_count = 300ULL;  // M=300 > 256 -> cold hops = 4 + 2 = 6!
  cfg16.active_grid_devices.resize(16U);
  for (std::uint32_t f = 0U; f != 16U; ++f) {
    const auto c = geom_4x4.coord_from_flat_index(f).value();
    cfg16.active_grid_devices[f] = make_grid_device(
        10ULL + f, 700ULL + f, "rack-" + std::to_string(c[0]),
        "pdu-" + std::to_string(c[1]), "az-" + std::to_string(f % 4U),
        "tor-" + std::to_string(f));
  }
  cfg16.domain_requirements = {
      {FaultDomainAxisKind::rack, 4U, 2U, {4U, 4U, 4U, 4U}},
      {FaultDomainAxisKind::power, 4U, 2U, {4U, 4U, 4U, 4U}},
  };
  cfg16.old_voters = {
      {700ULL, false, "az-0", "rack-0", "pdu-0", ""},
      {705ULL, false, "az-1", "rack-1", "pdu-1", ""},
      {710ULL, false, "az-2", "rack-2", "pdu-2", ""},
      {715ULL, false, "az-3", "rack-3", "pdu-3", ""},
      {799ULL, true, "az-witness", "rack-witness", "pdu-witness", ""},
  };

  OrthogonalDomainPlacementResolverV22 resolver;
  const auto reg1 = resolver.bind_and_register_cell(cfg16).value();

  // Witness mask 1: retain (0,0)=0, (1,1)=5, (2,3)=14, (3,2)=11 (det=0x05 != 0).
  FailureScenarioSpec det05_scenario{};
  for (std::uint32_t f = 0U; f != 16U; ++f) {
    if (f != 0U && f != 5U && f != 11U && f != 14U) {
      det05_scenario.failed_flat_indices.push_back(f);
    }
  }
  const auto full_contract_rep =
      resolver.evaluate_cell_failure_scenario(cfg16.cell_uuid, det05_scenario)
          .value();
  HFS_CHECK(!full_contract_rep.recoverable_by_peeling);
  HFS_CHECK(full_contract_rep.recoverable_by_deployed_profile);

  // Under peeling-only deployed profile, the exact same scenario MUST be rejected!
  DeployedDecoderProfile peeling_only{};
  peeling_only.enable_residual_rank_solver = false;
  const auto peel_only_rep =
      evaluate_scenario_against_deployed_decoder(
          geom_4x4, cfg16.active_grid_devices, det05_scenario, peeling_only)
          .value();
  HFS_CHECK(!peel_only_rep.recoverable_by_deployed_profile);

  // Witness mask 2: main diagonal (0,0)=0, (1,1)=5, (2,2)=10, (3,3)=15 (det=0x00)
  // MUST be rejected even with residual rank solver enabled!
  FailureScenarioSpec diag_scenario{};
  for (std::uint32_t f = 0U; f != 16U; ++f) {
    if (f != 0U && f != 5U && f != 10U && f != 15U) {
      diag_scenario.failed_flat_indices.push_back(f);
    }
  }
  const auto diag_rep =
      resolver.evaluate_cell_failure_scenario(cfg16.cell_uuid, diag_scenario)
          .value();
  HFS_CHECK(!diag_rep.recoverable_by_deployed_profile &&
            diag_rep.outcome ==
                ResidualDecodeOutcome::unrecoverable_rank_deficient);

  // Disk replacement onto an already-occupied host (node_id=700) MUST fail closed!
  PhysicalDeviceInventoryEntry coloc_replacement = cfg16.active_grid_devices[3];
  coloc_replacement.node_id = 700ULL;  // collides with flat_index=0!
  coloc_replacement.device_uuid = make_uuid(9001U);
  coloc_replacement.device_incarnation = make_uuid(9002U);
  HFS_CHECK(!resolver.replace_device_and_revalidate(
      cfg16.cell_uuid, cfg16.active_grid_devices[3].device_uuid,
      coloc_replacement));

  // Valid 1-for-1 disk replacement on same host (703) with fresh incarnation
  // bumps placement_epoch (1 -> 2), updates placement_root, and revalidates!
  PhysicalDeviceInventoryEntry valid_replacement = cfg16.active_grid_devices[3];
  valid_replacement.device_uuid = make_uuid(9101U);
  valid_replacement.device_incarnation = make_uuid(9102U);
  const auto reg2 = resolver.replace_device_and_revalidate(
      cfg16.cell_uuid, cfg16.active_grid_devices[3].device_uuid,
      valid_replacement);
  HFS_CHECK(reg2.has_value());
  HFS_CHECK(reg2.value().placement_epoch == 2ULL &&
            reg2.value().roster_epoch == 2ULL);
  HFS_CHECK(reg2.value().placement_root_pg0 != reg1.placement_root_pg0);
  HFS_CHECK(reg2.value().membership_root != reg1.membership_root);
  // Stale placement_epoch=1 lookup must fail with stale_epoch.
  HFS_CHECK(resolver
                .resolve_product_stripe_targets(cfg16.cell_uuid,
                                                geom_4x4.wire(), 1ULL, 0U)
                .error()
                .code == PortErrc::stale_epoch);

  // Paged roster cold (6 hops for M=300) vs warm cached (2 hops) + TSan stress!
  const auto cold_res =
      resolver.lookup_paged_roster_device(cfg16.cell_uuid, 2ULL, 13ULL, true)
          .value();
  HFS_CHECK(cold_res.first.device_incarnation == make_uuid(9102U));
  HFS_CHECK(cold_res.second.cold_uncached_page_hops == 6U &&
            cold_res.second.warm_cached_page_hops == 6U);

  const auto warm_res =
      resolver.lookup_paged_roster_device(cfg16.cell_uuid, 2ULL, 13ULL, true)
          .value();
  HFS_CHECK(warm_res.second.cold_uncached_page_hops == 6U &&
            warm_res.second.warm_cached_page_hops == 2U);

  std::vector<std::thread> workers;
  for (unsigned t = 0U; t != 4U; ++t) {
    workers.emplace_back([&, t]() {
      for (unsigned iter = 0U; iter != 25U; ++iter) {
        const std::uint64_t dev_id = 10ULL + ((t * 4U + iter) % 16U);
        const auto lr = resolver.lookup_paged_roster_device(
            cfg16.cell_uuid, 2ULL, dev_id, (iter % 2U) == 0U);
        HFS_CHECK(lr.has_value());
        const auto pg = resolver.resolve_product_stripe_targets(
            cfg16.cell_uuid, geom_4x4.wire(), 2ULL, iter);
        HFS_CHECK(pg.has_value() && pg.value().size() == 16U);
      }
    });
  }
  for (auto& th : workers) th.join();
}

}  // namespace

int main() {
  test_r07_4x4x4_565_orthogonal_domain_survival();
  test_r07_actual_occupancy_uneven_and_bin_packing_rejections();
  test_r07_community_colocation_alias_quorum_and_disk_replacement();
  std::printf("HRAID-005 T0 SUITE (R-07): ALL CHECKS PASSED\n");
  return 0;
}
