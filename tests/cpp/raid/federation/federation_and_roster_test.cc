#include <harnessfs/raid/federation/federation.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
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

#define HFS_CHECK(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::fprintf(stderr, "HRAID-007 CHECK FAILED at %s:%d: %s\n", __FILE__,  \
                   __LINE__, #cond);                                           \
      std::abort();                                                            \
    }                                                                          \
  } while (false)

Uuid make_uuid(std::uint32_t seed) {
  Uuid u{};
  for (std::size_t i = 0U; i != u.size(); ++i) {
    u[i] = static_cast<Byte>((seed * 41U + i * 23U + 11U) & 0xFFU);
  }
  return u;
}

Digest256 make_digest(std::uint32_t seed) {
  Digest256 d{};
  for (std::size_t i = 0U; i != d.size(); ++i) {
    d[i] = static_cast<Byte>((seed * 31U + i * 17U + 5U) & 0xFFU);
  }
  return d;
}

std::array<Byte, 32> make_seed(std::uint32_t seed) {
  std::array<Byte, 32> s{};
  for (std::size_t i = 0U; i != s.size(); ++i) {
    s[i] = static_cast<Byte>((seed ^ (0x3CU + i * 7U)) & 0xFFU);
  }
  return s;
}

Bytes str_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> make_voters(
    std::uint32_t base_id, std::size_t count) {
  std::vector<SmallRaftAuthorityGroupV22::VoterSignerConfig> out;
  for (std::size_t i = 0U; i != count; ++i) {
    out.push_back({static_cast<std::uint64_t>(base_id + i), 1ULL,
                   make_seed(base_id + static_cast<std::uint32_t>(i)), false});
  }
  return out;
}

void test_r13_cow_paged_roster_1k_to_1m_devices_and_u64_ids() {
  CowPagedHierarchicalRosterV22 roster;
  const Uuid cluster_uuid = make_uuid(1U);

  // 1. Single-cell baseline (M = 1, 16 devices) -> cold = 4 hops, warm = 2 hops.
  {
    RosterCellTemplateSpec c0{};
    c0.cell_uuid = make_uuid(10U);
    c0.cell_roster_epoch = 1ULL;
    c0.base_node_id = 100ULL;
    c0.base_cell_scoped_device_id = (1ULL << 33U) + 1ULL;  // > 2^32!
    c0.domain_count = 4U;
    c0.nodes_per_domain = 4U;
    c0.devices_per_node = 1U;

    const Digest256 root_m1 =
        roster.build_federated_roster(cluster_uuid, 1ULL,
                                      std::span<const RosterCellTemplateSpec>(&c0, 1U))
            .value();
    const auto cold =
        roster.lookup_device(root_m1, 0ULL, (1ULL << 33U) + 9ULL, false).value();
    HFS_CHECK(cold.actual_binary_pages_read == 4U &&
              cold.telemetry.cold_uncached_page_hops == 4U);

    // Warm directory cache on first call, then verify 2-hop warm steady state!
    (void)roster.lookup_device(root_m1, 0ULL, (1ULL << 33U) + 9ULL, true)
        .value();
    const auto warm =
        roster.lookup_device(root_m1, 0ULL, (1ULL << 33U) + 14ULL, true).value();
    HFS_CHECK(warm.actual_binary_pages_read == 2U &&
              warm.telemetry.warm_cached_page_hops == 2U);
  }

  // 2. 1,024 devices across M = 64 distinct cells (64 x 16 = 1,024):
  //    ceil(log_256(64)) = 1 -> cold = 5 hops, warm = 2 hops!
  {
    std::vector<RosterCellTemplateSpec> cells64(64U);
    for (std::size_t i = 0U; i != 64U; ++i) {
      cells64[i].cell_uuid = make_uuid(static_cast<std::uint32_t>(100U + i));
      cells64[i].cell_roster_epoch = (1ULL << 32U) + 1ULL + i;
      cells64[i].base_node_id = 10000ULL + i * 16ULL;
      cells64[i].base_cell_scoped_device_id = (1ULL << 34U) + 100ULL;
      cells64[i].domain_count = 4U;
      cells64[i].nodes_per_domain = 4U;
      cells64[i].devices_per_node = 1U;
    }
    const Digest256 root_1k =
        roster.build_federated_roster(cluster_uuid, (1ULL << 32U) + 5ULL,
                                      cells64, false)
            .value();
    HFS_CHECK(roster.max_stored_page_bytes() <= kMaxRosterPageBytes);

    for (const std::uint64_t ci :
         std::array<std::uint64_t, 3>{0ULL, 31ULL, 63ULL}) {
      const auto cold = roster
                            .lookup_device(root_1k, ci, (1ULL << 34U) + 107ULL,
                                           false)
                            .value();
      HFS_CHECK(cold.actual_binary_pages_read == 5U);
      HFS_CHECK(cold.telemetry.cold_uncached_page_hops == 5U);
      HFS_CHECK(cold.telemetry.federated_cell_count == 64ULL);

      (void)roster.lookup_device(root_1k, ci, (1ULL << 34U) + 100ULL, true)
          .value();
      const auto warm = roster
                            .lookup_device(root_1k, ci, (1ULL << 34U) + 115ULL,
                                           true)
                            .value();
      HFS_CHECK(warm.actual_binary_pages_read == 2U &&
                warm.telemetry.warm_cached_page_hops == 2U);
    }
  }

  // 3. 1,048,576 (1M) simulated devices across M = 4,096 cells (4,096 x 256):
  //    ceil(log_256(4096)) = 2 -> cold = 6 hops, warm = 2 hops!
  std::vector<RosterCellTemplateSpec> cells4k(4096U);
  for (std::size_t i = 0U; i != 4096U; ++i) {
    cells4k[i].cell_uuid = make_uuid(static_cast<std::uint32_t>(5000U + i));
    cells4k[i].cell_roster_epoch = (1ULL << 33U) + 10ULL;
    cells4k[i].base_node_id = 500000ULL;
    cells4k[i].base_cell_scoped_device_id = (1ULL << 35U) + 1ULL;
    cells4k[i].domain_count = 16U;
    cells4k[i].nodes_per_domain = 16U;
    cells4k[i].devices_per_node = 1U;
  }
  const Digest256 root_1m =
      roster.build_federated_roster(cluster_uuid, (1ULL << 33U) + 99ULL,
                                    cells4k, true)
          .value();
  HFS_CHECK(roster.max_stored_page_bytes() <= kMaxRosterPageBytes);

  for (const std::uint64_t ci :
       std::array<std::uint64_t, 4>{0ULL, 255ULL, 2048ULL, 4095ULL}) {
    const auto cold =
        roster.lookup_device(root_1m, ci, (1ULL << 35U) + 200ULL, false).value();
    HFS_CHECK(cold.actual_binary_pages_read == 6U);
    HFS_CHECK(cold.telemetry.cold_uncached_page_hops == 6U);
    HFS_CHECK(cold.telemetry.federated_cell_count == 4096ULL);
    HFS_CHECK(cold.telemetry.cell_scoped_device_count == 256ULL);

    (void)roster.lookup_device(root_1m, ci, (1ULL << 35U) + 1ULL, true).value();
    const auto warm =
        roster.lookup_device(root_1m, ci, (1ULL << 35U) + 250ULL, true).value();
    HFS_CHECK(warm.actual_binary_pages_read == 2U &&
              warm.telemetry.warm_cached_page_hops == 2U);
  }

  // Copy-on-Write insert a new u64 device ID (> 2^36) into cell 3777:
  // MUST mint ONLY 6 new pages (Node, Domain, CellRoot, DirL0, DirL1, FedRoot)
  // and keep old root_1m 100% immutable!
  const std::size_t pages_before = roster.stored_page_count();
  ProductShardPlacementTargetV22 custom_tgt{};
  custom_tgt.flat_index = 42U;
  custom_tgt.axis_coordinates = {3U, 7U, 1U, 0U, 0U, 0U};
  custom_tgt.node_id = 999999ULL;
  custom_tgt.device_uuid = make_uuid(9991U);
  custom_tgt.device_incarnation = make_uuid(9992U);
  custom_tgt.key_epoch = 3ULL;
  custom_tgt.domain_path_digest = make_digest(9993U);
  custom_tgt.capacity_bytes = 16ULL << 40U;
  custom_tgt.free_bytes = 15ULL << 40U;

  const std::uint64_t custom_u64_id = (1ULL << 36U) + 777ULL;
  const Digest256 root_1m_v2 =
      roster
          .cow_upsert_device(root_1m, (1ULL << 33U) + 100ULL, 3777ULL, 3U, 7U,
                             custom_u64_id, custom_tgt)
          .value();
  HFS_CHECK(root_1m_v2 != root_1m);
  HFS_CHECK(roster.stored_page_count() - pages_before == 6U);
  HFS_CHECK(roster.max_stored_page_bytes() <= kMaxRosterPageBytes);

  // Old root_1m MUST NOT contain custom_u64_id (snapshot immutability)!
  HFS_CHECK(roster.lookup_device(root_1m, 3777ULL, custom_u64_id, false)
                .error()
                .code == PortErrc::not_found);
  // New root_1m_v2 resolves custom_u64_id in 6 cold hops and 2 warm hops!
  const auto cow_cold =
      roster.lookup_device(root_1m_v2, 3777ULL, custom_u64_id, false).value();
  HFS_CHECK(cow_cold.actual_binary_pages_read == 6U &&
            cow_cold.target == custom_tgt);
  (void)roster.lookup_device(root_1m_v2, 3777ULL, custom_u64_id, true).value();
  const auto cow_warm =
      roster.lookup_device(root_1m_v2, 3777ULL, custom_u64_id, true).value();
  HFS_CHECK(cow_warm.actual_binary_pages_read == 2U &&
            cow_warm.target == custom_tgt);

  // Concurrent TSan stress across 1M-device cold & warm lookups!
  std::vector<std::thread> workers;
  for (unsigned t = 0U; t != 4U; ++t) {
    workers.emplace_back([&, t]() {
      for (unsigned it = 0U; it != 25U; ++it) {
        const std::uint64_t ci = (t * 997ULL + it * 131ULL) % 4096ULL;
        const std::uint64_t did = (1ULL << 35U) + 1ULL + ((t + it) % 256ULL);
        const bool warm_flag = (it % 2U) == 0U;
        const auto lr = roster.lookup_device(root_1m_v2, ci, did, warm_flag);
        HFS_CHECK(lr.has_value());
        HFS_CHECK(warm_flag ? (lr.value().actual_binary_pages_read <= 6U)
                            : (lr.value().actual_binary_pages_read == 6U));
      }
    });
  }
  for (auto& th : workers) th.join();
}

void test_r13_scale_factorization_honesty_fencing_and_scoped_gc_barriers() {
  const auto g64 = ProductGeometryDescriptor::from_sides(
                       std::array<std::uint16_t, 2>{8U, 8U},
                       std::array<std::uint8_t, 2>{1U, 2U}, 4096U)
                       .value();  // N=64, F_any=5
  const auto g32 = ProductGeometryDescriptor::from_sides(
                       std::array<std::uint16_t, 2>{8U, 4U},
                       std::array<std::uint8_t, 2>{1U, 1U}, 4096U)
                       .value();  // N=32, F_any=3
  const auto g8 = ProductGeometryDescriptor::from_sides(
                      std::array<std::uint16_t, 1>{8U},
                      std::array<std::uint8_t, 1>{1U}, 4096U)
                      .value();  // N=8, F_any=1

  // 1. Scale Factorization & Federation Honesty Law.
  {
    // Strict 2^K: 4,096 = 64 x 64
    std::vector<ProductGeometryDescriptor> strict_64x64(64U, g64);
    const auto p_strict =
        plan_federation_scale_v22(4096ULL, strict_64x64, false, false).value();
    HFS_CHECK(p_strict.is_strict_power_of_two_fleet &&
              p_strict.spare_nodes == 0ULL &&
              !p_strict.cross_cell_failure_durability &&
              p_strict.min_intra_cell_cold_f_any == 5U &&
              p_strict.cold_roster_page_hops == 5U);

    // Generalized heterogeneous 2-cell: 96 = 64 + 32
    const std::array<ProductGeometryDescriptor, 2> het{{g64, g32}};
    const auto p_het =
        plan_federation_scale_v22(96ULL, het, false, false).value();
    HFS_CHECK(!p_het.is_strict_power_of_two_fleet &&
              p_het.active_federated_nodes == 96ULL &&
              p_het.min_intra_cell_cold_f_any == 3U);

    // Generalized + spares: 1,025 = 128 x 8 + 1 spare
    std::vector<ProductGeometryDescriptor> c128x8(128U, g8);
    const auto p_spares =
        plan_federation_scale_v22(1025ULL, c128x8, false, false).value();
    HFS_CHECK(p_spares.active_federated_nodes == 1024ULL &&
              p_spares.spare_nodes == 1ULL);

    // Claiming cross-cell failure durability without cross-cell DR MUST FAIL!
    HFS_CHECK(!plan_federation_scale_v22(4096ULL, strict_64x64, true, false)
                   .has_value());
    HFS_CHECK(plan_federation_scale_v22(4096ULL, strict_64x64, true, true)
                  .value()
                  .cross_cell_failure_durability);
  }

  // 2. Small 3/5-voter Raft Authorities, Monotonic Feature Activation,
  //    Single-Owner Range Fencing & Ownership-Scoped / Vector GC Barriers!
  const Uuid cluster_uuid = make_uuid(20U);
  const AuthorityScope dir_scope{cluster_uuid, Uuid{}, make_digest(21U)};
  SmallRaftAuthorityGroupV22 dir_auth(
      AuthorityGroupKind::federation_directory, dir_scope, 1ULL,
      make_voters(100U, 5U), kCommunityMask);

  // Before 0x0083 activation from kCommunityMask -> kFullV22Mask, W6 federation
  // opcode 0x0320 MUST be rejected!
  MultiCellFederationCoordinatorV22 coord(dir_auth);
  HFS_CHECK(coord.commit_federation_roster_root(make_digest(30U)).error().code ==
            PortErrc::unsupported_feature);

  // Activate kFullV22Mask via 0x0083 CAS!
  Wave6FeatureActivationCasV22 act{};
  act.expected_committed_mask = kCommunityMask;
  act.delta_bits = kWave6GcMandateMask;
  act.activation_epoch = 1ULL;
  act.state = Wave6ActivationState::activation_committed;
  act.pending_v20_erases_drained = true;
  HFS_CHECK(dir_auth.propose_feature_activation_cas(dir_scope, act).value() ==
            kFullV22Mask);
  HFS_CHECK(coord.commit_federation_roster_root(make_digest(30U)).ok());

  // Unsupported 4-voter group MUST fail closed!
  const AuthorityScope bad4_scope{cluster_uuid, make_uuid(99U),
                                  make_digest(99U)};
  SmallRaftAuthorityGroupV22 bad4_auth(AuthorityGroupKind::cell_placement,
                                       bad4_scope, 1ULL, make_voters(900U, 4U));
  HFS_CHECK(!bad4_auth
                 .propose({bad4_scope, make_uuid(1U), 1ULL, 1ULL,
                           static_cast<std::uint16_t>(
                               Wave6HfscOpcode::product_locator_publish),
                           kProductOnlyMask, {}})
                 .has_value());

  // Retired 0x0200 opcode MUST fail closed!
  HFS_CHECK(!dir_auth
                 .propose({dir_scope, make_uuid(1U), 1ULL, 1ULL, 0x0200U,
                           kCommunityMask, {}})
                 .has_value());

  // Register Cell A (committed Raft index bumped to 25) & Cell B (index at 4)
  // to prove Raft indices across independent groups are NEVER compared!
  const Uuid cell_a_id = make_uuid(40U);
  const Uuid cell_b_id = make_uuid(41U);
  const AuthorityScope scope_a{cluster_uuid, cell_a_id, make_digest(50U)};
  const AuthorityScope scope_b{cluster_uuid, cell_b_id, make_digest(51U)};
  SmallRaftAuthorityGroupV22 auth_a(AuthorityGroupKind::cell_placement, scope_a,
                                    1ULL, make_voters(200U, 3U));
  SmallRaftAuthorityGroupV22 auth_b(AuthorityGroupKind::cell_placement, scope_b,
                                    1ULL, make_voters(300U, 5U));

  for (unsigned i = 0U; i != 24U; ++i) {
    HFS_CHECK(auth_a.submit_trust_command(scope_a, {}).has_value());
  }
  for (unsigned i = 0U; i != 3U; ++i) {
    HFS_CHECK(auth_b.submit_trust_command(scope_b, {}).has_value());
  }
  HFS_CHECK(auth_a.last_applied_index(scope_a) == 25ULL);
  HFS_CHECK(auth_b.last_applied_index(scope_b) == 4ULL);

  // Test 0x0100 CertifiedRootTxnEntryV22 + TxnIdempotencyKeyV22 deduplication!
  {
    RefUpdateV2 upd{str_bytes("refs/heads/main"),
                    RefUpdateOp::create,
                    std::nullopt,
                    0ULL,
                    make_digest(60U),
                    make_digest(61U)};
    ApplyBundleV22 bundle{2U, 0U, make_digest(62U), 1ULL, {upd}, {}, {}, {}};
    const Digest256 uroot = compute_ref_updates_root_v21(bundle.updates).value();
    CertifiedRootTxnV2 hdr{make_uuid(63U),
                           scope_a.authority_scope_id,
                           1ULL,
                           make_uuid(64U),
                           1ULL,
                           make_digest(61U),
                           make_digest(65U),
                           uroot,
                           make_digest(66U),
                           make_digest(67U),
                           {},
                           {},
                           1U,
                           0U};
    const auto c1 =
        auth_a.propose_certified_root_txn(scope_a, {hdr, bundle}).value();
    // Exact idempotent replay returns identical committed_index!
    const auto c2 =
        auth_a.propose_certified_root_txn(scope_a, {hdr, bundle}).value();
    HFS_CHECK(c1 == c2);
    // Conflicting mutation with same TxnIdempotencyKeyV22 MUST reject!
    auto conflict_hdr = hdr;
    conflict_hdr.durability_proof_root = make_digest(68U);
    HFS_CHECK(
        auth_a.propose_certified_root_txn(scope_a, {conflict_hdr, bundle})
            .error()
            .code == PortErrc::replay_detected);
  }

  HFS_CHECK(coord
                .register_cell(
                    {cell_a_id, g32, scope_a, 3U, 1ULL, 1ULL, make_digest(70U)},
                    &auth_a)
                .ok());
  HFS_CHECK(coord
                .register_cell(
                    {cell_b_id, g64, scope_b, 5U, 1ULL, 1ULL, make_digest(71U)},
                    &auth_b)
                .ok());

  // Assign ["repo/alpha/", "repo/beta/") to Cell A.
  const auto own_a = coord
                         .assign_disjoint_namespace_range(
                             "repo/alpha/", "repo/beta/", cell_a_id,
                             make_digest(80U))
                         .value();

  // Overlapping dual-owner assignment MUST be rejected fail-closed!
  HFS_CHECK(coord
                .assign_disjoint_namespace_range("repo/alpha/sub/",
                                                 "repo/gamma/", cell_b_id,
                                                 make_digest(81U))
                .error()
                .code == PortErrc::already_exists);

  // Stale directory_epoch lookup MUST be fenced!
  HFS_CHECK(coord
                .resolve_fenced_range_owner("repo/alpha/obj1",
                                            own_a.directory_epoch - 1ULL)
                .error()
                .code == PortErrc::stale_epoch);

  // Cross-group Raft index comparison (supplying scope_b for Cell A) MUST FAIL!
  HFS_CHECK(coord
                .verify_ownership_scoped_gc_barrier(
                    "repo/alpha/obj1", cell_a_id, scope_b,
                    own_a.directory_epoch, 2ULL, 3ULL)
                .error()
                .code == PortErrc::permission_denied);

  // Same-group ownership-scoped GC on Cell A (10 < 20 <= 26) PASSES!
  HFS_CHECK(coord
                .verify_ownership_scoped_gc_barrier(
                    "repo/alpha/obj1", cell_a_id, scope_a,
                    own_a.directory_epoch, 10ULL, 20ULL)
                .ok());

  // Execute 0x0323 CELL_MOVE from Cell A -> Cell B!
  ProductTransitionPlanV22 move_plan{};
  move_plan.version = kProductRaidV22Version;
  move_plan.required_features = kProductSwitchFederationMask;
  move_plan.cluster_uuid = cluster_uuid;
  move_plan.authority_scope_id = dir_scope.authority_scope_id;
  move_plan.source_cell_uuid = cell_a_id;
  move_plan.target_cell_uuid = cell_b_id;
  move_plan.plan_uuid = make_uuid(85U);
  move_plan.operation = HfptOperation::cell_move;
  move_plan.phase = HfptPhase::verified_final;
  move_plan.reservation_token = 1001ULL;
  move_plan.directory_epoch = own_a.directory_epoch;
  move_plan.source_layout_epoch = 1ULL;
  move_plan.target_layout_epoch = 2ULL;
  move_plan.base_seq_S0 = 20ULL;
  move_plan.fenced_seq_S1 = 4ULL;  // Target cell B's sequence space (4 << 26)!
  move_plan.revision = 1ULL;
  move_plan.source_geometry_id = g32.geometry_id();
  move_plan.target_geometry_id = g64.geometry_id();
  move_plan.source_manifest_root = make_digest(86U);
  move_plan.target_manifest_root = make_digest(87U);
  move_plan.coverage_and_delta_root = make_digest(88U);
  move_plan.target_placement_root = make_digest(89U);

  const Digest256 plan_dig = compute_hfpt_plan_digest(move_plan).value();
  DestinationReadyCertV22 ready_cert{};
  ready_cert.plan_digest = plan_dig;
  ready_cert.target_cell_uuid = cell_b_id;
  ready_cert.target_layout_epoch = 2ULL;
  ready_cert.fenced_seq_s1 = 4ULL;
  ready_cert.target_manifest_root = move_plan.target_manifest_root;

  platform::crypto::Blake3Hasher th;
  th.update(kHfsHfptCutoverDomain);
  th.update(ready_cert.plan_digest);
  th.update(ready_cert.target_cell_uuid);
  th.update_le64(ready_cert.target_layout_epoch);
  th.update_le64(ready_cert.fenced_seq_s1);
  th.update(ready_cert.target_manifest_root);
  ready_cert.quorum_cert =
      auth_b
          .certify_purpose_barrier(scope_b, QuorumPurposeTag::hfpt_cutover,
                                   th.finalize())
          .value();

  const auto moved_own =
      coord
          .commit_cell_move_ownership_transfer("repo/alpha/", "repo/beta/",
                                               move_plan, ready_cert, 30ULL)
          .value();
  HFS_CHECK(moved_own.owner_cell_uuid == cell_b_id);

  // Old owner Cell A is immediately fenced; and single-cell GC on Cell B is
  // blocked until the Cross-Cell Vector-Watermark GC Barrier is satisfied!
  HFS_CHECK(coord
                .verify_ownership_scoped_gc_barrier(
                    "repo/alpha/obj1", cell_a_id, scope_a,
                    own_a.directory_epoch, 10ULL, 20ULL)
                .error()
                .code == PortErrc::stale_epoch);
  HFS_CHECK(coord
                .verify_ownership_scoped_gc_barrier(
                    "repo/alpha/obj1", cell_b_id, scope_b,
                    moved_own.directory_epoch, 2ULL, 4ULL)
                .error()
                .code == PortErrc::permission_denied);

  // Source Cell A is at index 26 < required_source_drain_seq 30 -> vector fails!
  const CrossCellGcVectorWatermark wm{moved_own.directory_epoch, cell_a_id,
                                      30ULL, cell_b_id, 4ULL};
  HFS_CHECK(coord
                .satisfy_cross_cell_gc_vector_barrier("repo/alpha/",
                                                      "repo/beta/", wm)
                .error()
                .code == PortErrc::stale_epoch);

  // Advance Cell A past 30 (while Cell B stays at 4 — proving independent
  // per-cell watermark validation!), then satisfy vector barrier -> PASSES!
  for (unsigned i = 0U; i != 5U; ++i) {
    HFS_CHECK(auth_a.submit_trust_command(scope_a, {}).has_value());
  }
  HFS_CHECK(coord
                .satisfy_cross_cell_gc_vector_barrier("repo/alpha/",
                                                      "repo/beta/", wm)
                .ok());
  HFS_CHECK(coord
                .verify_ownership_scoped_gc_barrier(
                    "repo/alpha/obj1", cell_b_id, scope_b,
                    moved_own.directory_epoch, 2ULL, 4ULL)
                .ok());
}

}  // namespace

int main() {
  test_r13_cow_paged_roster_1k_to_1m_devices_and_u64_ids();
  test_r13_scale_factorization_honesty_fencing_and_scoped_gc_barriers();
  std::printf("HRAID-007 T0 SUITE (R-13): ALL CHECKS PASSED\n");
  return 0;
}
