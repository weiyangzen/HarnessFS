#include <harnessfs/raid/geometry/edition_policy.hpp>

#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>

#include <string>

namespace harnessfs::raid::geometry {

namespace {

template <class T>
GeometryResult<T> fail_ep(GeometryErrc code, std::string detail, std::uint64_t ctx = 0) {
  return GeometryResult<T>::failure(code, std::move(detail), 0, ctx);
}

}  // namespace

GeometryResult<CommunityDefaultProtection> resolve_community_protection(
    std::uint64_t storage_nodes, std::uint32_t drives_per_node,
    bool node_failure_profile, bool allow_node_colocation,
    std::optional<std::uint16_t> explicit_legacy_hfsp_parity,
    std::optional<std::uint16_t> raft_voters) {
  if (storage_nodes == 0U || drives_per_node == 0U)
    return fail_ep<CommunityDefaultProtection>(GeometryErrc::e_invalid_input, "storage_nodes/drives_per_node must be > 0");
  if (storage_nodes < 2U)
    return fail_ep<CommunityDefaultProtection>(GeometryErrc::e_empty_axis, "Community requires >= 2 storage nodes", storage_nodes);
  if (storage_nodes > 4U)
    return fail_ep<CommunityDefaultProtection>(GeometryErrc::e_edition_limit, "Community supports 2..4 independent storage nodes", storage_nodes);
  if (allow_node_colocation && drives_per_node > 1U && node_failure_profile)
    return fail_ep<CommunityDefaultProtection>(GeometryErrc::e_node_colocation, "same-host multi-drive stripe colocation forbidden", drives_per_node);

  const std::uint16_t voters = raft_voters.value_or(3U);
  if (voters != 3U)
    return fail_ep<CommunityDefaultProtection>(GeometryErrc::e_quorum_unavailable, "Community Raft requires exact 3 voters", voters);

  const auto n32 = static_cast<std::uint32_t>(storage_nodes);
  CommunityDefaultProtection plan{};
  plan.storage_nodes = n32;
  plan.drives_per_node = drives_per_node;
  plan.independent_host_domains = n32;
  plan.raft_voters = 3U;
  plan.witness_voters = (n32 == 2U) ? 1U : 0U;
  plan.non_voting_storage_nodes = (n32 == 4U) ? 1U : 0U;
  plan.hot_replication = 2U;
  plan.required_feature_mask = format::w6::kCommunityMask;

  if (explicit_legacy_hfsp_parity.has_value()) {
    const std::uint16_t m_leg = *explicit_legacy_hfsp_parity;
    if ((m_leg != 1U && m_leg != 2U) || n32 <= m_leg)
      return fail_ep<CommunityDefaultProtection>(
          m_leg > 2U ? GeometryErrc::e_invalid_parity : GeometryErrc::e_empty_axis,
          "invalid explicit legacy HFSP v2.0 parity", m_leg);
    const auto k_leg = static_cast<std::uint16_t>(n32 - m_leg);
    plan.tier = (m_leg == 2U) ? ProtectionLineageTier::community_legacy_hfsp_compat
                              : (n32 == 2U ? ProtectionLineageTier::community_rep2
                                           : ProtectionLineageTier::community_plain_raid5_1d);
    plan.k_data = k_leg;
    plan.m_parity = m_leg;
    plan.eta_exact = ExactRatioU64::make_reduced(k_leg, n32).value();
    plan.wa_cold_exact = ExactRatioU64::make_reduced(n32, k_leg).value();
    plan.d_min = static_cast<std::uint32_t>(m_leg) + 1U;
    plan.f_any = m_leg;
    plan.r_repair = k_leg;
    plan.protection_label = (m_leg == 2U)
                                ? ("HFSP-v2.0-compat (" + std::to_string(k_leg) + "+" + std::to_string(m_leg) + " RAID-6)")
                                : (n32 == 2U ? "REP2" : ("5 (" + std::to_string(k_leg) + "+1 plain RAID-5)"));
    return GeometryResult<CommunityDefaultProtection>::success(std::move(plan));
  }

  plan.m_parity = 1U;
  plan.k_data = static_cast<std::uint16_t>(n32 - 1U);
  plan.tier = (n32 == 2U) ? ProtectionLineageTier::community_rep2 : ProtectionLineageTier::community_plain_raid5_1d;
  plan.eta_exact = ExactRatioU64::make_reduced(plan.k_data, n32).value();
  plan.wa_cold_exact = ExactRatioU64::make_reduced(n32, plan.k_data).value();
  plan.d_min = 2U;
  plan.f_any = 1U;
  plan.r_repair = plan.k_data;
  plan.protection_label = (n32 == 2U) ? "REP2" : (n32 == 3U ? "5 (2+1 plain RAID-5)" : "5 (3+1 plain RAID-5)");
  return GeometryResult<CommunityDefaultProtection>::success(std::move(plan));
}

GeometryResult<std::vector<LegacyEnterprise1dOption>> resolve_legacy_enterprise_1d_continuity(
    std::uint64_t storage_nodes, bool has_monorepo_forge, std::optional<std::uint16_t> raft_voters) {
  if (storage_nodes < 5U || storage_nodes > 7U)
    return fail_ep<std::vector<LegacyEnterprise1dOption>>(
        GeometryErrc::e_not_power_of_two, "legacy Enterprise 1D EC continuity applies to 5..7 nodes", storage_nodes);
  const std::uint16_t voters = raft_voters.value_or(3U);
  if (!platform::ports::w6::is_admissible_small_raft_voters(voters))
    return fail_ep<std::vector<LegacyEnterprise1dOption>>(
        GeometryErrc::e_quorum_unavailable, "Enterprise Raft voters must be 3 or 5", voters);

  const auto n32 = static_cast<std::uint32_t>(storage_nodes);
  const std::uint64_t feat_mask = has_monorepo_forge ? format::w6::kForgeCollabMask : format::w6::kCommunityMask;
  std::vector<LegacyEnterprise1dOption> opts;
  opts.push_back({n32, 5U, 4U, 1U, n32 - 5U, voters, feat_mask,
                  ExactRatioU64::make_reduced(4U, 5U).value(),
                  ExactRatioU64::make_reduced(4U, n32).value(),
                  ExactRatioU64::make_reduced(5U, 4U).value(),
                  2U, 1U, 4U,
                  "Legacy Enterprise 1D HFSP v2.0 (4+1 RAID-5) + spares; migrate online to >=8-node Product RAID"});
  if (n32 >= 6U) {
    opts.push_back({n32, 6U, 4U, 2U, n32 - 6U, voters, feat_mask,
                    ExactRatioU64::make_reduced(4U, 6U).value(),
                    ExactRatioU64::make_reduced(4U, n32).value(),
                    ExactRatioU64::make_reduced(6U, 4U).value(),
                    3U, 2U, 4U,
                    "Legacy Enterprise 1D HFSP v2.0 (4+2 RAID-6) + spares; migrate online to >=8-node Product RAID"});
  }
  return GeometryResult<std::vector<LegacyEnterprise1dOption>>::success(std::move(opts));
}

GeometryError validate_enterprise_product_cell(
    const ProductGeometryDescriptor& geometry,
    std::optional<std::uint64_t> validated_scale_ceiling, bool require_validated_ceiling) {
  const auto& m = geometry.metrics();
  if (m.dimensions < 1U || m.dimensions > format::w6::kMaxProductDimensions)
    return {GeometryErrc::e_dimension_limit, 20, m.dimensions, "Enterprise Product-RAID requires 1 <= d <= 6"};
  if (m.total_positions < kMinEnterpriseProductCellNodes || m.cell_exponent_b < kMinEnterpriseCellExponentB)
    return {GeometryErrc::e_not_power_of_two, 32, m.total_positions, "Enterprise Product-RAID minimum cell size is 8 (2^3)"};
  if (m.total_positions > kMaxSingleCellProductNodes || m.cell_exponent_b > kMaxEnterpriseCellExponentB)
    return {GeometryErrc::e_stripe_too_large, 32, m.total_positions, "single-cell Product-RAID stripe exceeds 65,536; federate"};
  if (require_validated_ceiling && (!validated_scale_ceiling.has_value() || m.total_positions > *validated_scale_ceiling))
    return {GeometryErrc::e_unqualified_profile, 32, m.total_positions, "cell scale exceeds signed M-055 qualification ceiling"};
  return {};
}

GeometryResult<EditionGeometryPolicyVerdict> evaluate_edition_geometry_policy(
    const EditionGeometryPolicyInput& input) {
  if (input.storage_nodes == 0U || input.drives_per_node == 0U || input.requested_cell_count == 0U)
    return fail_ep<EditionGeometryPolicyVerdict>(GeometryErrc::e_invalid_input, "counts must be > 0");
  if (input.allow_node_colocation && input.drives_per_node > 1U && input.node_failure_profile)
    return fail_ep<EditionGeometryPolicyVerdict>(GeometryErrc::e_node_colocation, "same-host colocation forbidden", input.drives_per_node);

  if (input.edition == EditionKind::community) {
    if (input.requested_cell_geometry.has_value() || input.requested_cell_count > 1U ||
        input.has_online_switch || input.has_cell_move || input.has_monorepo_forge)
      return fail_ep<EditionGeometryPolicyVerdict>(
          GeometryErrc::e_edition_limit, "Community forbids Wave-6 Product RAID/Federation/Switch/Forge", input.storage_nodes);
    const auto comm = resolve_community_protection(
        input.storage_nodes, input.drives_per_node, input.node_failure_profile,
        input.allow_node_colocation, input.explicit_legacy_hfsp_parity, input.raft_voters);
    if (!comm) return GeometryResult<EditionGeometryPolicyVerdict>::failure(comm.error());
    EditionGeometryPolicyVerdict out{};
    out.tier = comm.value().tier;
    out.storage_nodes = input.storage_nodes;
    out.independent_host_domains = input.storage_nodes;
    out.active_cells = 1U;
    out.cell_nodes = comm.value().storage_nodes;
    out.raft_voters_per_group = comm.value().raft_voters;
    out.required_feature_mask = comm.value().required_feature_mask;
    out.community_plan = comm.value();
    out.policy_note = "Community 2..4-node plain 1D HFSP v2.0 protection";
    return GeometryResult<EditionGeometryPolicyVerdict>::success(std::move(out));
  }

  const std::uint16_t voters = input.raft_voters.value_or(input.storage_nodes < 16U ? 3U : 5U);
  if (!platform::ports::w6::is_admissible_small_raft_voters(voters))
    return fail_ep<EditionGeometryPolicyVerdict>(GeometryErrc::e_quorum_unavailable, "Enterprise Raft voters must be 3 or 5", voters);

  if (input.storage_nodes < kMinEnterpriseProductCellNodes) {
    if (input.allow_legacy_1d && input.storage_nodes >= 5U && input.storage_nodes <= 7U &&
        !input.requested_cell_geometry.has_value() && !input.has_cell_move) {
      const auto leg = resolve_legacy_enterprise_1d_continuity(input.storage_nodes, input.has_monorepo_forge, voters);
      if (!leg) return GeometryResult<EditionGeometryPolicyVerdict>::failure(leg.error());
      std::uint64_t req_mask = leg.value().front().required_feature_mask;
      if (input.has_online_switch) req_mask |= format::w6::kProductSwitchMask;
      EditionGeometryPolicyVerdict out{};
      out.tier = ProtectionLineageTier::enterprise_legacy_1d_ec;
      out.storage_nodes = input.storage_nodes;
      out.independent_host_domains = input.storage_nodes;
      out.active_cells = 1U;
      out.cell_nodes = leg.value().front().active_width_s;
      out.spare_nodes = leg.value().front().spare_nodes;
      out.raft_voters_per_group = voters;
      out.required_feature_mask = req_mask;
      out.legacy_enterprise_options = leg.value();
      out.policy_note = "Legacy Enterprise 5..7-node 1D EC continuity (migratable to >=8 Product RAID)";
      return GeometryResult<EditionGeometryPolicyVerdict>::success(std::move(out));
    }
    return fail_ep<EditionGeometryPolicyVerdict>(
        GeometryErrc::e_not_power_of_two, "Enterprise Product-RAID requires >= 8 storage nodes", input.storage_nodes);
  }

  ProductGeometryDescriptor cell_geom{};
  if (input.requested_cell_geometry.has_value()) {
    cell_geom = *input.requested_cell_geometry;
  } else {
    std::uint32_t target_cell = 8U;
    if (is_power_of_two_u64(input.storage_nodes) && input.storage_nodes <= 256U && input.requested_cell_count == 1U)
      target_cell = static_cast<std::uint32_t>(input.storage_nodes);
    else if (input.storage_nodes / input.requested_cell_count >= 64U)
      target_cell = 64U;
    else if (input.storage_nodes / input.requested_cell_count >= 16U)
      target_cell = 16U;
    if (target_cell == 8U) {
      const std::uint16_t s1[1] = {8U};
      const std::uint8_t p1[1] = {2U};
      cell_geom = ProductGeometryDescriptor::from_sides(s1, p1).value();
    } else if (target_cell == 16U) {
      const std::uint16_t s2[2] = {4U, 4U};
      const std::uint8_t p2[2] = {1U, 1U};
      cell_geom = ProductGeometryDescriptor::from_sides(s2, p2).value();
    } else {
      const std::uint16_t s2[2] = {8U, 8U};
      const std::uint8_t p2[2] = {1U, 1U};
      cell_geom = ProductGeometryDescriptor::from_sides(s2, p2).value();
    }
  }

  if (const auto cell_err = validate_enterprise_product_cell(
          cell_geom, input.validated_scale_ceiling, input.require_validated_ceiling);
      !cell_err.ok())
    return GeometryResult<EditionGeometryPolicyVerdict>::failure(cell_err);

  const std::uint32_t nc = cell_geom.total_positions();
  const auto active_total = checked_mul_u64(input.requested_cell_count, nc);
  if (!active_total || *active_total > input.storage_nodes)
    return fail_ep<EditionGeometryPolicyVerdict>(
        GeometryErrc::e_not_power_of_two, "M * N_cell exceeds storage_nodes", input.storage_nodes);
  if (input.require_validated_ceiling &&
      (!input.validated_scale_ceiling.has_value() || *active_total > *input.validated_scale_ceiling))
    return fail_ep<EditionGeometryPolicyVerdict>(
        GeometryErrc::e_unqualified_profile, "active fleet exceeds qualification ceiling", *active_total);

  const bool federated = (input.requested_cell_count > 1U) || input.has_cell_move;
  std::uint64_t req_mask = format::w6::kProductOnlyMask;
  if (input.has_monorepo_forge) req_mask |= format::w6::kForgeCollabMask;
  if (input.has_online_switch || input.has_cell_move) req_mask |= format::w6::kProductSwitchMask;
  if (federated) req_mask |= format::w6::kProductFederationMask;

  EditionGeometryPolicyVerdict out{};
  out.tier = federated ? ProtectionLineageTier::enterprise_federated_product_raid
                       : ProtectionLineageTier::enterprise_single_cell_product_raid;
  out.storage_nodes = input.storage_nodes;
  out.independent_host_domains = input.storage_nodes;
  out.active_cells = input.requested_cell_count;
  out.cell_nodes = nc;
  out.spare_nodes = input.storage_nodes - *active_total;
  out.raft_voters_per_group = voters;
  out.required_feature_mask = req_mask;
  out.uses_hfpr_v22 = true;
  out.cross_cell_failure_durability = false;
  out.product_cell_geometry = std::move(cell_geom);
  out.policy_note = federated
                        ? "Enterprise Multi-Cell Federation (N = M * N_cell; horizontal scale only)"
                        : "Enterprise Single-Cell Hypercube Product RAID";
  return GeometryResult<EditionGeometryPolicyVerdict>::success(std::move(out));
}

}  // namespace harnessfs::raid::geometry
