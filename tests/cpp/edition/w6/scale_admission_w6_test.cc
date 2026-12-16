#include <harnessfs/edition/w6/paged_scale_roster.hpp>
#include <harnessfs/edition/w6/scale_admission.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::edition;
using namespace harnessfs::edition::w6;

#define HFS_CHECK(cond)                                                                         \
  do {                                                                                          \
    if (!(cond)) {                                                                              \
      std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << " " << #cond << "\n";  \
      std::abort();                                                                             \
    }                                                                                           \
  } while (false)

Uuid make_uuid(std::uint8_t tag, std::uint64_t seq = 1ULL) {
  Uuid u{};
  u[0] = tag;
  for (unsigned i = 0; i < 8U; ++i) u[8U + i] = static_cast<Byte>((seq >> (i * 8U)) & 0xFFU);
  return u;
}

Digest256 make_digest(std::string_view label, std::uint64_t seq = 1ULL) {
  platform::crypto::Blake3Hasher h;
  h.update("PLT018-TEST-DIGEST");
  h.update(label);
  h.update_le64(seq);
  return h.finalize();
}

format::w6::ProductRaidGeometryV22 make_geometry(
    std::initializer_list<std::uint8_t> bits, std::initializer_list<std::uint8_t> parities,
    std::uint64_t req_features = format::w6::kProductOnlyMask) {
  format::w6::ProductRaidGeometryV22 g{};
  g.required_features = req_features;
  g.dimensions = static_cast<std::uint8_t>(bits.size());
  std::size_t idx = 0;
  for (auto b : bits) g.axis_bits[idx++] = b;
  idx = 0;
  for (auto p : parities) g.axis_parity[idx++] = p;
  auto m = format::w6::compute_product_geometry_metrics(g);
  HFS_CHECK(m.has_value());
  g.data_positions = m.value().data_positions;
  g.total_positions = m.value().total_positions;
  return g;
}

struct TestAuthorityBundle {
  platform::crypto::Ed25519KeyPair kp;
  Digest256 issuer_id;
  ScaleAdmissionEngineV22 engine;

  static TestAuthorityBundle make() {
    TestAuthorityBundle b;
    std::array<Byte, 32> seed{};
    for (std::size_t i = 0; i < 32U; ++i) seed[i] = static_cast<Byte>(0x31U + i);
    auto kp = platform::crypto::ed25519_from_seed(seed);
    HFS_CHECK(kp.has_value());
    b.kp = std::move(kp.value());
    b.issuer_id = make_digest("enterprise-entitlement-root", 1);
    HFS_CHECK(b.engine.register_trusted_authority({b.issuer_id, 2ULL, b.kp.public_key}).ok());
    return b;
  }

  EnterpriseEntitlementCertV22 issue_cert(
      const Uuid& cluster_uuid, std::uint64_t node_ceiling, std::uint64_t cell_ceiling,
      std::uint64_t feature_mask, std::uint64_t not_before_s, std::uint64_t expires_s,
      std::uint64_t qual_ceiling = 65536ULL) const {
    EnterpriseEntitlementCertV22 c{};
    c.cluster_uuid = cluster_uuid;
    c.entitlement_serial = make_uuid(0xAA, 77);
    c.issuer_key_id = issuer_id;
    c.issuer_key_epoch = 2ULL;
    c.licensed_storage_node_ceiling = node_ceiling;
    c.licensed_cell_ceiling = cell_ceiling;
    c.validated_qualification_ceiling = qual_ceiling;
    c.authorized_feature_mask = feature_mask;
    c.not_before_unix_s = not_before_s;
    c.expires_at_unix_s = expires_s;
    auto signed_cert = sign_entitlement_cert_v22(c, kp.seed.view());
    HFS_CHECK(signed_cert.has_value());
    return signed_cert.value();
  }
};

void test_checked_u64_and_paged_scale_boundaries() {
  constexpr std::uint64_t kTwoPow32Minus1 = (1ULL << 32U) - 1ULL;  // 4294967295
  constexpr std::uint64_t kTwoPow32 = (1ULL << 32U);               // 4294967296
  constexpr std::uint64_t kU64Max = std::numeric_limits<std::uint64_t>::max();

  HFS_CHECK(checked_add_u64(kTwoPow32Minus1, 1ULL).value() == kTwoPow32);
  HFS_CHECK(!checked_add_u64(kU64Max, 1ULL).has_value() && !checked_add_u64(kU64Max - 10ULL, 11ULL).has_value());
  HFS_CHECK(!checked_sub_u64(256ULL, 257ULL).has_value());
  HFS_CHECK(checked_mul_u64(65536ULL, 65536ULL).value() == kTwoPow32);
  HFS_CHECK(!checked_mul_u64(kTwoPow32, kTwoPow32).has_value());
  HFS_CHECK(!checked_federated_scale_u64(0ULL, 8ULL).has_value());
  const auto u128_huge = CheckedU128::mul64(kTwoPow32, kTwoPow32);
  HFS_CHECK(!u128_huge.fits_u64() && u128_huge.hi == 1ULL && u128_huge.lo == 0ULL);

  const Uuid cluster = make_uuid(0x11, 1);
  const CellUuid cell = make_uuid(0x22, 1);
  auto auth = TestAuthorityBundle::make();
  const auto cert = auth.issue_cert(cluster, 1ULL << 40U, 1ULL << 20U, format::w6::kFullV22Mask, 1000ULL, 2000ULL, 1ULL << 40U);

  for (const std::uint64_t scale : {257ULL, 4096ULL, 65536ULL, kTwoPow32Minus1, kTwoPow32}) {
    RosterDeviceEntryV22 boundary_dev{
        scale - 1ULL, std::min<std::uint64_t>(scale, 65536ULL), make_uuid(0x33, scale), make_uuid(0x44, scale),
        3ULL, make_digest("domain", scale), scale, 1ULL << 40U, 1ULL << 39U, true};
    const std::uint64_t cells_m = (scale > 65536ULL) ? (scale / 65536ULL + 1ULL) : 2ULL;
    auto roster = PagedScaleRosterV22::create(
        {cluster, cell, cells_m, 10ULL, std::max<std::uint64_t>(16ULL, cells_m * 8ULL), scale, scale},
        std::span<const RosterDeviceEntryV22>(&boundary_dev, 1U));
    HFS_CHECK(roster.has_value() && roster.value().scoped_devices() == scale && roster.value().scoped_objects() == scale);
    HFS_CHECK(roster.value().max_serialized_page_bytes() <= kRosterPageMaxBytes);

    auto cold = roster.value().lookup_device(scale - 1ULL, false);
    auto warm = roster.value().lookup_device(scale - 1ULL, true);
    HFS_CHECK(cold.has_value() && warm.has_value() && cold.value().first.cell_scoped_device_id == scale - 1ULL);
    HFS_CHECK(cold.value().second.cold_uncached_page_hops >= 5U && warm.value().second.warm_cached_page_hops == 2U);
    HFS_CHECK(!roster.value().lookup_device(scale, true).has_value());

    RosterDeviceEntryV22 repl = boundary_dev;
    repl.device_incarnation = make_uuid(0x55, scale + 1ULL);
    repl.fenced = false;
    auto replaced = roster.value().apply_one_for_one_replacement(scale - 1ULL, repl, 11ULL);
    HFS_CHECK(replaced.has_value());
    HFS_CHECK(verify_roster_transition_roots(replaced.value().second, roster.value().membership_root()).ok());

    const std::uint64_t sim_cells = std::min<std::uint64_t>(cells_m, 4ULL);
    const std::uint64_t base_nodes = std::max<std::uint64_t>(sim_cells * 8ULL, 16ULL);
    ScaleAdmissionProposalV22 prop{};
    prop.operation = ScaleOperationV22::join;
    prop.baseline = {cluster, 5ULL, 10ULL, base_nodes, base_nodes, sim_cells, sim_cells,
                     format::w6::kFullV22Mask, roster.value().membership_root(), {}};
    prop.target_cell_uuid = cell;
    prop.proposed_storage_nodes = base_nodes + 8ULL;
    prop.proposed_federated_cells = sim_cells;
    prop.proposed_feature_mask = format::w6::kFullV22Mask;
    prop.proposed_roster_epoch = 11ULL;
    prop.cell_scoped_devices = scale;
    prop.cell_scoped_objects = scale;
    prop.per_cell_device_counts.assign(static_cast<std::size_t>(sim_cells), 8ULL);
    prop.per_cell_device_counts[0] = scale;
    prop.per_cell_object_counts = prop.per_cell_device_counts;
    prop.old_membership_root = roster.value().membership_root();
    prop.new_membership_root = replaced.value().first.membership_root();
    prop.new_identity = "storage-node-scale";
    prop.evaluation_unix_s = 1500ULL;

    const auto dec = auth.engine.decide(prop, cert);
    HFS_CHECK(dec.admitted() && dec.aggregate_cluster_devices >= scale && dec.aggregate_cluster_objects >= scale);
  }

  std::vector<RosterDeviceEntryV22> many_devs;
  for (std::uint64_t i = 0; i < 300ULL; ++i) {
    many_devs.push_back({i, (i % 16ULL) + 1ULL, make_uuid(0x61, i + 1ULL), make_uuid(0x62, i + 1ULL),
                         1ULL, make_digest("rack", i), 10ULL, 1000ULL, 500ULL, false});
  }
  auto multi_page = PagedScaleRosterV22::create({cluster, cell, 300ULL, 1ULL}, many_devs);
  HFS_CHECK(multi_page.has_value() && multi_page.value().max_serialized_page_bytes() <= kRosterPageMaxBytes);
  HFS_CHECK(multi_page.value().lookup_device(299ULL, false).value().second.cold_uncached_page_hops == 6U);

  RosterDeviceEntryV22 overflow_dev = many_devs.front();
  overflow_dev.cell_scoped_device_id = kU64Max;
  HFS_CHECK(!PagedScaleRosterV22::create({cluster, cell}, std::span<const RosterDeviceEntryV22>(&overflow_dev, 1U)).has_value());

  ScaleAdmissionProposalV22 ovf_prop{};
  ovf_prop.operation = ScaleOperationV22::join;
  ovf_prop.baseline = {cluster, 1ULL, 1ULL, 8ULL, 8ULL, 1ULL, 1ULL, format::w6::kCommunityMask, make_digest("old", 1), {}};
  ovf_prop.old_membership_root = ovf_prop.baseline.committed_membership_root;
  ovf_prop.new_membership_root = make_digest("new", 2);
  ovf_prop.proposed_roster_epoch = 2ULL;
  ovf_prop.proposed_storage_nodes = kU64Max;
  ovf_prop.cell_scoped_devices = kU64Max;
  ovf_prop.new_identity = "overflow-node";
  ovf_prop.evaluation_unix_s = 1500ULL;
  HFS_CHECK(auth.engine.decide(ovf_prop, cert).outcome == Outcome::invalid_request);

  ovf_prop.proposed_storage_nodes = 16ULL;
  ovf_prop.proposed_federated_cells = 2ULL;
  ovf_prop.proposed_feature_mask = format::w6::kProductFederationMask;
  ovf_prop.cell_scoped_devices = (1ULL << 63U) + 1ULL;
  HFS_CHECK(auth.engine.decide(ovf_prop, cert).outcome == Outcome::invalid_request);
}

void test_tiered_topology_policy_and_legacy_5_to_7_migration() {
  const Uuid cluster = make_uuid(0x71, 1);
  const CellUuid cell = make_uuid(0x72, 1);
  const Digest256 root1 = make_digest("root", 1), root2 = make_digest("root", 2);
  auto auth = TestAuthorityBundle::make();

  for (std::uint64_t n : {2ULL, 3ULL, 4ULL}) {
    ScaleAdmissionProposalV22 p{};
    p.operation = ScaleOperationV22::join;
    const std::uint64_t base_n = std::max<std::uint64_t>(2ULL, n - 1ULL);
    p.baseline = {cluster, 1ULL, 1ULL, base_n, base_n, 1ULL, 1ULL, format::w6::kCommunityMask, root1, {}};
    p.target_cell_uuid = cell;
    p.proposed_storage_nodes = n;
    p.proposed_roster_epoch = 2ULL;
    p.cell_scoped_devices = n;
    p.old_membership_root = root1;
    p.new_membership_root = root2;
    p.new_identity = "comm-node";
    const auto d = auth.engine.decide(p);
    HFS_CHECK(d.admitted() && d.tier == EditionTierV22::community_2_to_4 && d.community_profile.has_value());
    HFS_CHECK(d.community_profile->data_shards == n - 1ULL && d.community_profile->parity_shards == 1U);
  }

  auto make_comm_base = [&]() {
    ScaleAdmissionProposalV22 p{};
    p.operation = ScaleOperationV22::join;
    p.baseline = {cluster, 1ULL, 1ULL, 4ULL, 4ULL, 1ULL, 1ULL, format::w6::kCommunityMask, root1, {}};
    p.target_cell_uuid = cell;
    p.proposed_storage_nodes = 4ULL;
    p.proposed_roster_epoch = 2ULL;
    p.cell_scoped_devices = 4ULL;
    p.old_membership_root = root1;
    p.new_membership_root = root2;
    p.new_identity = "node-5";
    return p;
  };

  {
    auto p = make_comm_base();
    p.proposed_storage_nodes = 5ULL;
    p.cell_scoped_devices = 5ULL;
    const auto d = auth.engine.decide(p);
    HFS_CHECK(!d.admitted() && d.outcome == Outcome::enterprise_required && d.rejection_code == TopologyRejectionCode::e_edition_limit);
  }
  {
    auto p = make_comm_base();
    p.community_policy_override = StoragePolicyOverride::legacy_raid6;
    HFS_CHECK(!auth.engine.decide(p).admitted());
  }
  {
    auto p = make_comm_base();
    p.operation = ScaleOperationV22::activate_wave6_features;
    p.proposed_feature_mask = format::w6::kProductOnlyMask;
    HFS_CHECK(auth.engine.decide(p).rejection_code == TopologyRejectionCode::e_edition_limit);
  }
  {
    auto p = make_comm_base();
    p.proposed_storage_nodes = 16ULL;
    p.cell_scoped_devices = 16ULL;
    p.proposed_federated_cells = 2ULL;
    p.proposed_feature_mask = format::w6::kProductFederationMask;
    HFS_CHECK(auth.engine.decide(p).outcome == Outcome::enterprise_required);
  }

  const auto ent_cert = auth.issue_cert(cluster, 8192ULL, 64ULL, format::w6::kFullV22Mask, 100ULL, 5000ULL, 4096ULL);
  for (std::uint64_t n : {5ULL, 6ULL, 7ULL}) {
    auto p = make_comm_base();
    p.proposed_storage_nodes = n;
    p.cell_scoped_devices = n;
    p.proposed_feature_mask = format::w6::kForgeCollabMask;
    p.evaluation_unix_s = 1000ULL;
    const auto d = auth.engine.decide(p, ent_cert);
    HFS_CHECK(d.admitted() && d.tier == EditionTierV22::legacy_enterprise_5_to_7 && d.legacy_enterprise_profile.has_value());
    HFS_CHECK(d.legacy_enterprise_profile->data_shards == 4U && d.legacy_enterprise_profile->parity_shards == (n >= 6ULL ? 2U : 1U));
  }

  {
    auto p = make_comm_base();
    p.proposed_storage_nodes = 6ULL;
    p.cell_scoped_devices = 6ULL;
    p.proposed_feature_mask = format::w6::kProductOnlyMask;
    p.evaluation_unix_s = 1000ULL;
    HFS_CHECK(auth.engine.decide(p, ent_cert).rejection_code == TopologyRejectionCode::e_edition_limit);
  }

  {
    ScaleAdmissionProposalV22 mig{};
    mig.operation = ScaleOperationV22::migrate_legacy_5_to_7_to_product_raid;
    mig.baseline = {cluster, 1ULL, 1ULL, 6ULL, 6ULL, 1ULL, 1ULL, format::w6::kForgeCollabMask, root1, {}};
    mig.target_cell_uuid = cell;
    mig.proposed_storage_nodes = 16ULL;
    mig.proposed_feature_mask = format::w6::kProductSwitchMask | format::w6::kForgeCollabMask;
    mig.proposed_roster_epoch = 2ULL;
    mig.cell_scoped_devices = 16ULL;
    mig.old_membership_root = root1;
    mig.new_membership_root = root2;
    mig.product_geometry = make_geometry({2, 2}, {2, 2});
    mig.evaluation_unix_s = 1000ULL;
    const auto d = auth.engine.decide(mig, ent_cert);
    HFS_CHECK(d.admitted() && d.tier == EditionTierV22::wave6_enterprise_single_cell && d.product_metrics.has_value());
    HFS_CHECK(d.product_metrics->data_positions == 4U && d.product_metrics->total_positions == 16U && d.product_metrics->f_any == 8U);
  }

  {
    auto p = make_comm_base();
    p.proposed_storage_nodes = 8ULL;
    p.cell_scoped_devices = 8ULL;
    p.proposed_feature_mask = format::w6::kProductOnlyMask;
    p.product_geometry = make_geometry({2, 1}, {1, 1});
    p.evaluation_unix_s = 1000ULL;
    const auto d = auth.engine.decide(p, ent_cert);
    HFS_CHECK(d.admitted() && d.contains_replication_axis);

    format::w6::ProductRaidGeometryV22 bad_g = *p.product_geometry;
    bad_g.axis_parity[1] = 2U;
    p.product_geometry = bad_g;
    HFS_CHECK(auth.engine.decide(p, ent_cert).rejection_code == TopologyRejectionCode::e_empty_axis);
  }

  {
    ScaleAdmissionProposalV22 p6{};
    p6.operation = ScaleOperationV22::hfpt_append_q;
    p6.baseline = {cluster, 1ULL, 1ULL, 4096ULL, 4096ULL, 1ULL, 1ULL, format::w6::kProductSwitchMask, root1, {}};
    p6.target_cell_uuid = cell;
    p6.proposed_storage_nodes = 4096ULL;
    p6.proposed_feature_mask = format::w6::kProductSwitchMask;
    p6.proposed_roster_epoch = 1ULL;
    p6.cell_scoped_devices = 4096ULL;
    p6.old_membership_root = root1;
    p6.new_membership_root = root1;
    p6.product_geometry = make_geometry({2, 2, 2, 2, 2, 2}, {1, 1, 1, 1, 1, 2}, format::w6::kProductSwitchMask);
    p6.evaluation_unix_s = 1000ULL;
    p6.require_qualified_release_profile = true;
    const auto d6 = auth.engine.decide(p6, ent_cert);
    HFS_CHECK(d6.admitted() && d6.qualified_release_profile);

    p6.operation = ScaleOperationV22::add_federated_cell;
    p6.proposed_federated_cells = 2ULL;
    p6.proposed_storage_nodes = 8192ULL;
    p6.proposed_feature_mask = format::w6::kFullV22Mask;
    p6.proposed_roster_epoch = 2ULL;
    p6.new_membership_root = root2;
    HFS_CHECK(auth.engine.decide(p6, ent_cert).rejection_code == TopologyRejectionCode::e_unvalidated_scale);

    p6.require_qualified_release_profile = false;
    const auto math_ok = auth.engine.decide(p6, ent_cert);
    HFS_CHECK(math_ok.admitted() && !math_ok.qualified_release_profile);
  }
}

void test_entitlement_continuity_law_and_cert_security() {
  const Uuid cluster = make_uuid(0x81, 1), other_cluster = make_uuid(0x82, 2);
  const CellUuid cell = make_uuid(0x83, 1);
  const Digest256 root1 = make_digest("committed-root", 1), root2 = make_digest("next-root", 2);
  auto auth = TestAuthorityBundle::make();

  const auto expired_cert = auth.issue_cert(cluster, 4096ULL, 64ULL, format::w6::kFullV22Mask, 1000ULL, 2000ULL);
  const CommittedClusterBaselineV22 committed{cluster, 12ULL, 25ULL, 64ULL, 64ULL, 2ULL, 2ULL, format::w6::kFullV22Mask, root1, {}};

  auto make_continuity_prop = [&](ScaleOperationV22 op) {
    ScaleAdmissionProposalV22 p{};
    p.operation = op;
    p.baseline = committed;
    p.target_cell_uuid = cell;
    p.proposed_storage_nodes = 64ULL;
    p.proposed_federated_cells = 2ULL;
    p.proposed_feature_mask = format::w6::kFullV22Mask;
    const bool mut = (op == ScaleOperationV22::replace || op == ScaleOperationV22::remove ||
                      op == ScaleOperationV22::shrink_decommission || op == ScaleOperationV22::role_conversion);
    p.proposed_roster_epoch = mut ? 26ULL : 25ULL;
    p.cell_scoped_devices = 32ULL;
    p.old_membership_root = root1;
    p.new_membership_root = mut ? root2 : root1;
    p.evaluation_unix_s = 5000ULL;
    return p;
  };

  for (const auto op : {ScaleOperationV22::existing_membership_io, ScaleOperationV22::replace,
                        ScaleOperationV22::rejoin, ScaleOperationV22::online_repair_scrub,
                        ScaleOperationV22::evacuate, ScaleOperationV22::shrink_decommission,
                        ScaleOperationV22::remove, ScaleOperationV22::role_conversion,
                        ScaleOperationV22::backup_restore, ScaleOperationV22::recover_quorum,
                        ScaleOperationV22::credential_rotation}) {
    auto p = make_continuity_prop(op);
    if (op == ScaleOperationV22::replace) {
      p.replaced_identity_fenced = true;
      p.old_identity = "failed-node-17";
      p.new_identity = "replacement-node-17b";
    } else if (op == ScaleOperationV22::rejoin) {
      p.replaced_identity_fenced = true;
      p.old_identity = "fenced-node-08";
      p.new_identity = "fenced-node-08";
    } else if (op == ScaleOperationV22::shrink_decommission || op == ScaleOperationV22::remove) {
      p.proposed_storage_nodes = 56ULL;
    } else if (op == ScaleOperationV22::role_conversion) {
      p.proposed_storage_nodes = 63ULL;
    }

    const auto d_exp = auth.engine.decide(p, expired_cert);
    HFS_CHECK(d_exp.admitted() && d_exp.continuity_operation && !d_exp.net_expansion);
    HFS_CHECK(d_exp.entitlement_status == EntitlementStatusV22::expired_continuity_honored);
    const auto d_abs = auth.engine.decide(p, std::nullopt);
    HFS_CHECK(d_abs.admitted() && d_abs.entitlement_status == EntitlementStatusV22::absent_continuity_honored);
  }

  {
    auto p = make_continuity_prop(ScaleOperationV22::join);
    p.proposed_storage_nodes = 65ULL;
    p.cell_scoped_devices = 65ULL;
    p.proposed_roster_epoch = 26ULL;
    p.new_membership_root = root2;
    p.new_identity = "node-65";
    const auto d = auth.engine.decide(p, expired_cert);
    HFS_CHECK(!d.admitted() && d.rejection_code == TopologyRejectionCode::e_entitlement_expansion_denied);
    HFS_CHECK(d.entitlement_status == EntitlementStatusV22::expired_denied);
  }
  {
    auto p = make_continuity_prop(ScaleOperationV22::add_federated_cell);
    p.proposed_federated_cells = 3ULL;
    p.proposed_storage_nodes = 96ULL;
    p.proposed_roster_epoch = 26ULL;
    p.new_membership_root = root2;
    HFS_CHECK(auth.engine.decide(p, expired_cert).entitlement_status == EntitlementStatusV22::expired_denied);
  }
  {
    auto p = make_continuity_prop(ScaleOperationV22::activate_wave6_features);
    p.baseline.committed_feature_mask = format::w6::kCommunityMask;
    p.baseline.committed_federated_cells = 1ULL;
    p.baseline.committed_high_water_cells = 1ULL;
    p.proposed_federated_cells = 1ULL;
    p.cell_scoped_devices = 64ULL;
    p.proposed_feature_mask = format::w6::kProductOnlyMask;
    HFS_CHECK(auth.engine.decide(p, expired_cert).entitlement_status == EntitlementStatusV22::expired_denied);
  }

  const auto encoded = encode_entitlement_cert_v22(expired_cert);
  HFS_CHECK(encoded.has_value());
  const auto decoded = decode_entitlement_cert_v22(encoded.value());
  HFS_CHECK(decoded.has_value() && decoded.value() == expired_cert);

  const auto wrong_cluster_cert = auth.issue_cert(other_cluster, 4096ULL, 64ULL, format::w6::kFullV22Mask, 1000ULL, 9000ULL);
  {
    auto p = make_continuity_prop(ScaleOperationV22::join);
    p.proposed_storage_nodes = 72ULL;
    p.cell_scoped_devices = 36ULL;
    p.proposed_roster_epoch = 26ULL;
    p.new_membership_root = root2;
    p.new_identity = "node-72";
    p.evaluation_unix_s = 1500ULL;
    HFS_CHECK(auth.engine.decide(p, wrong_cluster_cert).entitlement_status == EntitlementStatusV22::cluster_mismatch);

    EnterpriseEntitlementCertV22 forged = auth.issue_cert(cluster, 64ULL, 2ULL, format::w6::kFullV22Mask, 1000ULL, 9000ULL);
    forged.licensed_storage_node_ceiling = 8192ULL;
    HFS_CHECK(auth.engine.decide(p, forged).entitlement_status == EntitlementStatusV22::untrusted_or_forged);
  }
}

void test_c11_v22_extension_bridge_legacy_adapter_and_tsan() {
  const Uuid cluster = make_uuid(0x91, 1);
  const CellUuid cell = make_uuid(0x92, 1);
  const Digest256 root1 = make_digest("r1", 1), root2 = make_digest("r2", 2);
  auto auth = TestAuthorityBundle::make();
  const auto valid_cert = auth.issue_cert(cluster, 65536ULL, 256ULL, format::w6::kFullV22Mask, 100ULL, 9000ULL);

  ScaleAdmissionEngineV22::CertExtensionContextV22 ctx{&auth.engine, &valid_cert};
  const hfs_edition_extension_v22 ext_v22 = ScaleAdmissionEngineV22::make_signed_cert_extension_v22(&ctx);

  ScaleAdmissionProposalV22 p{};
  p.operation = ScaleOperationV22::join;
  p.baseline = {cluster, 1ULL, 1ULL, 256ULL, 256ULL, 1ULL, 1ULL, format::w6::kProductOnlyMask, root1, {}};
  p.target_cell_uuid = cell;
  p.proposed_storage_nodes = 257ULL;
  p.proposed_feature_mask = format::w6::kProductOnlyMask;
  p.proposed_roster_epoch = 2ULL;
  p.cell_scoped_devices = 257ULL;
  p.old_membership_root = root1;
  p.new_membership_root = root2;
  p.new_identity = "node-257";
  p.evaluation_unix_s = 1000ULL;

  HFS_CHECK(auth.engine.decide(p, std::nullopt, {&ext_v22, nullptr, ExtensionTrust::untrusted}).extension == ExtensionDisposition::untrusted);
  const auto trusted = auth.engine.decide(p, std::nullopt, {&ext_v22, nullptr, ExtensionTrust::trusted});
  HFS_CHECK(trusted.admitted() && trusted.extension == ExtensionDisposition::admitted);

  hfs_edition_extension_v1 legacy_ext{};
  legacy_ext.struct_size = HFS_EDITION_EXTENSION_V1_SIZE;
  legacy_ext.abi_version = HFS_EDITION_EXTENSION_ABI_V1;
  HFS_CHECK(auth.engine.decide(p, std::nullopt, {nullptr, &legacy_ext, ExtensionTrust::trusted}).extension == ExtensionDisposition::incompatible);

  Proposal leg_prop{Operation::join, {{"n1", NodeRole::storage}, {"n2", NodeRole::storage}, {"n3", NodeRole::storage}}, "n4", NodeRole::storage, "", false, 7ULL, StoragePolicyOverride::none};
  auto adapted = adapt_legacy_proposal_v1(leg_prop, cluster, cell, root1);
  HFS_CHECK(adapted.has_value());
  const auto comm_dec = auth.engine.decide(adapted.value());
  HFS_CHECK(comm_dec.admitted() && comm_dec.proposed_storage_nodes == 4ULL);

  std::vector<std::thread> workers;
  for (int t = 0; t < 4; ++t) {
    workers.emplace_back([&, t]() {
      for (int iter = 0; iter < 64; ++iter) {
        auto local = p;
        local.proposed_storage_nodes = 257ULL + static_cast<std::uint64_t>(t);
        local.cell_scoped_devices = local.proposed_storage_nodes;
        HFS_CHECK(auth.engine.decide(local, valid_cert).admitted());
      }
    });
  }
  for (auto& w : workers) w.join();
}

}  // namespace

int main() {
  test_checked_u64_and_paged_scale_boundaries();
  test_tiered_topology_policy_and_legacy_5_to_7_migration();
  test_entitlement_continuity_law_and_cert_security();
  test_c11_v22_extension_bridge_legacy_adapter_and_tsan();
  std::cout << "PLT-018 Wave-6 Scale Admission & Continuity Tests: ALL PASSED\n";
  return 0;
}
