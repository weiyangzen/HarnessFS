#include <harnessfs/raid/placement/orthogonal_placement_resolver.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <set>

namespace harnessfs::raid::placement {

namespace {

using platform::ports::FailureDomainCheckRequest;
using platform::ports::PlacementDecision;
using platform::ports::PlacementTableSpec;
using platform::ports::PlacementTableView;
using platform::ports::PlacementTarget;
using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::Status;
using platform::ports::w6::AxisDomainOccupancyCheck;
using platform::ports::w6::ProductShardPlacementTargetV22;
using platform::ports::w6::RosterLookupTelemetry;

PortErrc rejection_to_port_errc(TopologyRejectionCode code) noexcept {
  switch (code) {
    case TopologyRejectionCode::none:
      return PortErrc::none;
    case TopologyRejectionCode::e_edition_limit:
    case TopologyRejectionCode::e_entitlement_expansion_denied:
      return PortErrc::permission_denied;
    case TopologyRejectionCode::e_quorum_unavailable:
      return PortErrc::unavailable;
    case TopologyRejectionCode::e_migration_enospc:
      return PortErrc::no_space;
    default:
      return PortErrc::invalid_argument;
  }
}

ProductShardPlacementTargetV22 make_target_from_device(
    std::uint32_t flat_index, const geometry::Coord6& coord,
    const PhysicalDeviceInventoryEntry& dev) {
  ProductShardPlacementTargetV22 t{};
  t.flat_index = flat_index;
  t.axis_coordinates = coord;
  t.node_id = dev.node_id;
  t.device_uuid = dev.device_uuid;
  t.device_incarnation = dev.device_incarnation;
  t.key_epoch = dev.key_epoch;
  t.domain_path_digest = dev.canonical_domain_path_digest();
  t.capacity_bytes = dev.capacity_bytes;
  t.free_bytes = dev.free_bytes;
  return t;
}

std::vector<ProductShardPlacementTargetV22> build_pg_rotated_targets(
    const Uuid& cell_uuid, const geometry::ProductGeometryDescriptor& desc,
    std::span<const PhysicalDeviceInventoryEntry> base_grid,
    std::uint64_t placement_epoch, std::uint32_t pg_index) {
  const std::uint8_t d = desc.dimensions();
  const std::uint32_t n_c = desc.total_positions();

  std::array<std::uint16_t, format::w6::kMaxProductDimensions> shifts{};
  if (pg_index != 0U) {
    platform::crypto::Blake3Hasher h;
    h.update("HFS-PG-ROT-v2.2");
    h.update(cell_uuid);
    h.update_le64(placement_epoch);
    h.update_le32(pg_index);
    const Digest256 seed = h.finalize();
    for (std::uint8_t ax = 0U; ax != d; ++ax) {
      const std::uint16_t s_i = desc.axis(ax).width_s;
      const std::uint16_t raw = static_cast<std::uint16_t>(
          static_cast<std::uint16_t>(seed[2U * ax]) |
          (static_cast<std::uint16_t>(seed[2U * ax + 1U]) << 8U));
      shifts[ax] = static_cast<std::uint16_t>(raw % s_i);
    }
  }

  std::vector<ProductShardPlacementTargetV22> out(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const geometry::Coord6 logical_coord = desc.coord_from_flat_index(f).value();
    geometry::Coord6 phys_coord{};
    for (std::uint8_t ax = 0U; ax != d; ++ax) {
      const std::uint16_t s_i = desc.axis(ax).width_s;
      phys_coord[ax] = static_cast<std::uint16_t>(
          (logical_coord[ax] + shifts[ax]) % s_i);
    }
    const std::uint32_t phys_flat = desc.flat_index(phys_coord).value();
    out[f] = make_target_from_device(f, logical_coord, base_grid[phys_flat]);
  }
  return out;
}

Digest256 compute_cell_roster_membership_root(
    const Uuid& cell_uuid, std::uint64_t roster_epoch,
    std::span<const PhysicalDeviceInventoryEntry> grid_devices) {
  format::Writer w(grid_devices.size() * 88U);
  for (const auto& dev : grid_devices) {
    w.u64(dev.cell_scoped_device_id);
    w.u64(dev.node_id);
    w.fixed(dev.device_uuid);
    w.fixed(dev.device_incarnation);
    w.u64(dev.key_epoch);
    w.fixed(dev.canonical_domain_path_digest());
  }
  const Digest256 page_dig =
      format::w6::compute_hfs_roster_page_digest(w.bytes());
  return format::w6::compute_hfs_membership_root(cell_uuid, roster_epoch,
                                                 page_dig);
}

}  // namespace

Result<std::pair<OrthogonalDomainPlacementResolverV22::CellState,
                 RegisteredCellPlacementSummary>>
OrthogonalDomainPlacementResolverV22::validate_and_build_cell_state(
    const CellPlacementConfigV22& config) const {
  using PairOut = std::pair<CellState, RegisteredCellPlacementSummary>;

  if (format::detail::all_zero(config.cell_uuid) ||
      config.placement_epoch == 0ULL || config.roster_epoch == 0ULL ||
      config.federated_cell_count == 0ULL) {
    return Result<PairOut>::failure(PortErrc::invalid_argument,
                                    "invalid cell_uuid or epoch=0");
  }

  const auto desc_res = geometry::ProductGeometryDescriptor::from_wire_struct(
      config.geometry);
  if (!desc_res) {
    return Result<PairOut>::failure(PortErrc::invalid_argument,
                                    desc_res.error().detail);
  }
  const auto& desc = desc_res.value();
  const std::uint32_t n_c = desc.total_positions();
  const std::uint8_t d = desc.dimensions();

  // Edition boundary enforcement (Community 2..4 1D vs Enterprise >= 8 d-D).
  if (config.edition == geometry::EditionKind::community) {
    if (n_c > 4U) {
      return Result<PairOut>::failure(PortErrc::permission_denied,
                                      "E_EDITION_LIMIT: Community > 4 nodes");
    }
    if (d != 1U || desc.axis(0).parity_p != 1U) {
      return Result<PairOut>::failure(
          PortErrc::permission_denied,
          "E_EDITION_LIMIT: Community requires 1D parity=1");
    }
  } else {
    if (n_c < 8U) {
      return Result<PairOut>::failure(
          PortErrc::invalid_argument,
          "E_NOT_POWER_OF_TWO: Enterprise Product-RAID cell requires >= 8 nodes");
    }
  }

  if (config.active_grid_devices.size() != n_c ||
      config.axis_domain_kinds.size() > d) {
    return Result<PairOut>::failure(
        PortErrc::invalid_argument,
        "active_grid_devices count must equal N_c and axis_domain_kinds <= d");
  }

  // Correlated rack/ToR or rack/power alias detection (E_DOMAIN_ALIAS).
  const bool has_rack_ax =
      std::find(config.axis_domain_kinds.begin(),
                config.axis_domain_kinds.end(),
                FaultDomainAxisKind::rack) != config.axis_domain_kinds.end();
  const bool has_tor_ax =
      std::find(config.axis_domain_kinds.begin(),
                config.axis_domain_kinds.end(),
                FaultDomainAxisKind::tor) != config.axis_domain_kinds.end();
  const bool has_power_ax =
      std::find(config.axis_domain_kinds.begin(),
                config.axis_domain_kinds.end(),
                FaultDomainAxisKind::power) != config.axis_domain_kinds.end();

  const auto alias_rc = detect_correlated_domain_alias(
      config.active_grid_devices,
      config.check_rack_tor_alias || (has_rack_ax && has_tor_ax),
      config.check_rack_power_alias || (has_rack_ax && has_power_ax));
  if (alias_rc != TopologyRejectionCode::none) {
    return Result<PairOut>::failure(
        rejection_to_port_errc(alias_rc),
        "E_DOMAIN_ALIAS: correlated physical domain infrastructure");
  }

  // Verify orthogonal axis-to-domain slice disjointness on the active grid:
  // along each bound axis i, distinct coordinates y_i != y'_i MUST map to
  // disjoint sets of domain values for axis_domain_kinds[i]!
  for (std::size_t ax = 0U; ax != config.axis_domain_kinds.size(); ++ax) {
    const FaultDomainAxisKind kind = config.axis_domain_kinds[ax];
    const std::uint16_t s_i = desc.axis(ax).width_s;
    std::vector<std::set<std::string>> slice_domains(s_i);
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      const auto coord = desc.coord_from_flat_index(f).value();
      const std::string dv = config.active_grid_devices[f].domain_value(kind);
      if (dv.empty()) {
        return Result<PairOut>::failure(
            PortErrc::invalid_argument,
            "E_NEEDS_INPUT: empty fault-domain label on bound axis");
      }
      slice_domains[coord[ax]].insert(dv);
    }
    // Check how many slices each physical domain touches on axis ax!
    std::map<std::string, std::uint16_t> domain_slice_span;
    for (std::uint16_t y = 0U; y != s_i; ++y) {
      for (const auto& dv : slice_domains[y]) domain_slice_span[dv] += 1U;
    }
    // Find matching DomainFailureRequirement for kind (defaulting to f=1 on bound axis).
    std::uint16_t req_f = 1U;
    for (const auto& dr : config.domain_requirements) {
      if (dr.kind == kind) {
        req_f = dr.required_failures_f;
        break;
      }
    }
    if (req_f > 0U) {
      std::vector<std::uint16_t> counts;
      counts.reserve(domain_slice_span.size());
      for (const auto& [_, span_cnt] : domain_slice_span) {
        counts.push_back(span_cnt);
      }
      std::sort(counts.begin(), counts.end(), std::greater<std::uint16_t>());
      if (counts.size() < req_f) {
        return Result<PairOut>::failure(
            PortErrc::invalid_argument,
            "E_DOMAIN_OVERLOAD: fewer physical domains than required failures");
      }
      std::uint32_t worst_slices = 0U;
      for (std::uint16_t j = 0U; j != req_f; ++j) worst_slices += counts[j];
      if (worst_slices > desc.axis(ax).parity_p) {
        return Result<PairOut>::failure(
            PortErrc::invalid_argument,
            "E_DOMAIN_OVERLOAD: physical domain spans > p_i coordinate slices");
      }
    }
  }

  // Build PG-0 targets and check same-host anti-colocation (E_NODE_COLOCATION).
  const auto pg0_targets = build_pg_rotated_targets(
      config.cell_uuid, desc, config.active_grid_devices,
      config.placement_epoch, 0U);
  const auto coloc_rc =
      verify_stripe_anti_colocation(pg0_targets, config.enforce_distinct_hosts);
  if (coloc_rc != TopologyRejectionCode::none) {
    return Result<PairOut>::failure(
        rejection_to_port_errc(coloc_rc),
        "E_NODE_COLOCATION: multiple stripe shards co-located on same host/device");
  }

  // Verify geometry-wide domain requirements & constructive bin-packing.
  const auto dom_audit = verify_geometry_domain_requirements(
      desc, config.domain_requirements, n_c, 1U, 0U);
  if (!dom_audit.survives) {
    return Result<PairOut>::failure(
        rejection_to_port_errc(dom_audit.rejection_code),
        "E_DOMAIN_OVERLOAD: " + dom_audit.detail);
  }

  // Verify actual Raft voter-group quorum survival (E_QUORUM_UNAVAILABLE).
  if (!config.old_voters.empty()) {
    const auto q_rc = verify_raft_voter_quorum_survival(
        config.edition, config.old_voters, config.joint_new_voters,
        config.domain_requirements);
    if (q_rc != TopologyRejectionCode::none) {
      return Result<PairOut>::failure(
          rejection_to_port_errc(q_rc),
          "E_QUORUM_UNAVAILABLE: Raft voter quorum lost under required domain outage");
    }
  }

  // Verify worst-case simultaneous whole-axis p_i slice losses against deployed decoder!
  {
    std::vector<std::uint8_t> worst_orthogonal_surviving(n_c, 1U);
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      const auto coord = desc.coord_from_flat_index(f).value();
      for (std::uint8_t ax = 0U; ax != d; ++ax) {
        if (coord[ax] < desc.axis(ax).parity_p) {
          worst_orthogonal_surviving[f] = 0U;
          break;
        }
      }
    }
    repair::PeelingAndResidualDecoder decoder(config.deployed_decoder_profile);
    const auto rep =
        decoder.evaluate_mask_recoverability(desc, worst_orthogonal_surviving);
    if (!rep || !rep.value().recoverable_by_deployed_profile) {
      return Result<PairOut>::failure(
          PortErrc::invalid_argument,
          "worst-case orthogonal p_i slice loss failed deployed decoder verification");
    }
  }

  const auto place_tree =
      layout::CanonicalBinaryMerkleTreeV22::from_placement_targets(desc,
                                                                   pg0_targets);
  if (!place_tree) {
    return Result<PairOut>::failure(place_tree.error());
  }

  CellState st{};
  st.config = config;
  st.descriptor = desc;
  st.membership_root = compute_cell_roster_membership_root(
      config.cell_uuid, config.roster_epoch, config.active_grid_devices);
  st.pg0_placement_root = place_tree.value().root();

  RegisteredCellPlacementSummary sum{};
  sum.cell_uuid = config.cell_uuid;
  sum.placement_epoch = config.placement_epoch;
  sum.roster_epoch = config.roster_epoch;
  sum.placement_root_pg0 = st.pg0_placement_root;
  sum.membership_root = st.membership_root;
  sum.pg0_targets = pg0_targets;
  return Result<PairOut>::success({std::move(st), std::move(sum)});
}

Result<RegisteredCellPlacementSummary>
OrthogonalDomainPlacementResolverV22::bind_and_register_cell(
    const CellPlacementConfigV22& config) {
  auto built = validate_and_build_cell_state(config);
  if (!built) {
    return Result<RegisteredCellPlacementSummary>::failure(built.error());
  }
  std::lock_guard<std::mutex> lock(mu_);
  cells_[config.cell_uuid] = std::move(built.value().first);
  warm_roster_cache_.clear();
  return Result<RegisteredCellPlacementSummary>::success(
      std::move(built.value().second));
}

Result<RegisteredCellPlacementSummary>
OrthogonalDomainPlacementResolverV22::replace_device_and_revalidate(
    const Uuid& cell_uuid, const Uuid& failed_device_uuid,
    const PhysicalDeviceInventoryEntry& replacement_device) {
  std::unique_lock<std::mutex> lock(mu_);
  const auto it = cells_.find(cell_uuid);
  if (it == cells_.end()) {
    return Result<RegisteredCellPlacementSummary>::failure(
        PortErrc::not_found, "cell_uuid not registered in placement resolver");
  }

  CellPlacementConfigV22 next_cfg = it->second.config;
  lock.unlock();

  bool found = false;
  for (auto& dev : next_cfg.active_grid_devices) {
    if (dev.device_uuid == failed_device_uuid) {
      if (replacement_device.device_incarnation == dev.device_incarnation) {
        return Result<RegisteredCellPlacementSummary>::failure(
            PortErrc::invalid_argument,
            "replacement device MUST carry a fresh device_incarnation");
      }
      dev = replacement_device;
      found = true;
      break;
    }
  }
  if (!found) {
    return Result<RegisteredCellPlacementSummary>::failure(
        PortErrc::not_found, "failed_device_uuid not found in active cell grid");
  }

  next_cfg.placement_epoch += 1ULL;
  next_cfg.roster_epoch += 1ULL;

  // Full fail-closed re-validation (anti-colocation, alias, actual occupancy,
  // Raft voter quorum, and deployed decoder) BEFORE mutating live cell state!
  auto built = validate_and_build_cell_state(next_cfg);
  if (!built) {
    return Result<RegisteredCellPlacementSummary>::failure(built.error());
  }

  lock.lock();
  cells_[cell_uuid] = std::move(built.value().first);
  warm_roster_cache_.clear();
  return Result<RegisteredCellPlacementSummary>::success(
      std::move(built.value().second));
}

Result<repair::MaskRecoverabilityReport>
OrthogonalDomainPlacementResolverV22::evaluate_cell_failure_scenario(
    const Uuid& cell_uuid, const FailureScenarioSpec& scenario) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = cells_.find(cell_uuid);
  if (it == cells_.end()) {
    return Result<repair::MaskRecoverabilityReport>::failure(
        PortErrc::not_found, "cell_uuid not registered");
  }
  return evaluate_scenario_against_deployed_decoder(
      it->second.descriptor, it->second.config.active_grid_devices, scenario,
      it->second.config.deployed_decoder_profile);
}

Status OrthogonalDomainPlacementResolverV22::install_legacy_1d_table(
    const PlacementTableSpec& spec) {
  const auto st = platform::ports::validate_placement_table_spec(spec);
  if (!st.ok()) return st;
  std::lock_guard<std::mutex> lock(mu_);
  legacy_table_ = spec;
  return Status::success();
}

Result<std::vector<ProductShardPlacementTargetV22>>
OrthogonalDomainPlacementResolverV22::resolve_product_stripe_targets(
    const platform::ports::CellUuid& cell_uuid,
    const format::w6::ProductRaidGeometryV22& geometry,
    std::uint64_t placement_epoch, std::uint32_t pg_index) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = cells_.find(cell_uuid);
  if (it == cells_.end()) {
    return Result<std::vector<ProductShardPlacementTargetV22>>::failure(
        PortErrc::not_found, "cell_uuid not registered");
  }
  if (it->second.config.placement_epoch != placement_epoch) {
    return Result<std::vector<ProductShardPlacementTargetV22>>::failure(
        PortErrc::stale_epoch, "placement_epoch mismatch against live cell");
  }
  if (it->second.descriptor.wire() != geometry) {
    return Result<std::vector<ProductShardPlacementTargetV22>>::failure(
        PortErrc::invalid_argument, "geometry mismatch against registered cell");
  }
  return Result<std::vector<ProductShardPlacementTargetV22>>::success(
      build_pg_rotated_targets(cell_uuid, it->second.descriptor,
                               it->second.config.active_grid_devices,
                               placement_epoch, pg_index));
}

Result<TopologyRejectionCode>
OrthogonalDomainPlacementResolverV22::verify_product_domain_survival(
    const format::w6::ProductRaidGeometryV22& geometry,
    std::span<const ProductShardPlacementTargetV22> targets,
    std::span<const AxisDomainOccupancyCheck> axis_occupancy_checks,
    bool raft_voter_quorum_survives) const {
  const auto desc_res =
      geometry::ProductGeometryDescriptor::from_wire_struct(geometry);
  if (!desc_res) {
    if (desc_res.error().code == geometry::GeometryErrc::e_empty_axis) {
      return Result<TopologyRejectionCode>::success(
          TopologyRejectionCode::e_empty_axis);
    }
    return Result<TopologyRejectionCode>::failure(PortErrc::invalid_argument,
                                                  desc_res.error().detail);
  }
  const auto& desc = desc_res.value();
  if (targets.size() != desc.total_positions()) {
    return Result<TopologyRejectionCode>::success(
        TopologyRejectionCode::e_needs_input);
  }
  for (std::uint32_t f = 0U; f != targets.size(); ++f) {
    const auto flat = desc.flat_index(targets[f].axis_coordinates);
    if (!flat || flat.value() != f || targets[f].flat_index != f ||
        format::detail::all_zero(targets[f].domain_path_digest)) {
      return Result<TopologyRejectionCode>::success(
          TopologyRejectionCode::e_needs_input);
    }
  }

  const auto coloc = verify_stripe_anti_colocation(targets, true);
  if (coloc != TopologyRejectionCode::none) {
    return Result<TopologyRejectionCode>::success(coloc);
  }

  for (const auto& chk : axis_occupancy_checks) {
    if (chk.axis_index >= desc.dimensions() ||
        chk.axis_width_s_i != desc.axis(chk.axis_index).width_s ||
        chk.axis_parity_p_i != desc.axis(chk.axis_index).parity_p) {
      return Result<TopologyRejectionCode>::success(
          TopologyRejectionCode::e_needs_input);
    }
    const auto rc = verify_axis_slice_occupancy_bound(chk);
    if (rc != TopologyRejectionCode::none) {
      return Result<TopologyRejectionCode>::success(rc);
    }
  }

  if (!raft_voter_quorum_survives) {
    return Result<TopologyRejectionCode>::success(
        TopologyRejectionCode::e_quorum_unavailable);
  }
  return Result<TopologyRejectionCode>::success(TopologyRejectionCode::none);
}

Result<std::pair<ProductShardPlacementTargetV22, RosterLookupTelemetry>>
OrthogonalDomainPlacementResolverV22::lookup_paged_roster_device(
    const platform::ports::CellUuid& cell_uuid, std::uint64_t roster_epoch,
    std::uint64_t cell_scoped_device_id, bool allow_warm_digest_cache) const {
  using Out = std::pair<ProductShardPlacementTargetV22, RosterLookupTelemetry>;

  std::lock_guard<std::mutex> lock(mu_);
  const auto it = cells_.find(cell_uuid);
  if (it == cells_.end()) {
    return Result<Out>::failure(PortErrc::not_found,
                                "cell_uuid not found in paged roster");
  }
  const auto& st = it->second;
  if (st.config.roster_epoch != roster_epoch) {
    return Result<Out>::failure(PortErrc::stale_epoch,
                                "roster_epoch mismatch in paged roster lookup");
  }

  const std::uint8_t cold_hops =
      platform::ports::w6::compute_cold_roster_page_hops(
          st.config.federated_cell_count);
  const RosterCacheKey ckey{cell_uuid, roster_epoch, cell_scoped_device_id};

  if (allow_warm_digest_cache) {
    const auto cit = warm_roster_cache_.find(ckey);
    if (cit != warm_roster_cache_.end()) {
      RosterLookupTelemetry tel{};
      tel.cold_uncached_page_hops = cold_hops;
      tel.warm_cached_page_hops = 2U;
      tel.federated_cell_count = st.config.federated_cell_count;
      tel.cell_scoped_device_count = st.config.active_grid_devices.size();
      tel.membership_root = st.membership_root;
      return Result<Out>::success({cit->second, tel});
    }
  }

  for (std::uint32_t f = 0U; f != st.config.active_grid_devices.size(); ++f) {
    const auto& dev = st.config.active_grid_devices[f];
    if (dev.cell_scoped_device_id == cell_scoped_device_id) {
      const auto coord = st.descriptor.coord_from_flat_index(f).value();
      const auto tgt = make_target_from_device(f, coord, dev);
      warm_roster_cache_[ckey] = tgt;

      RosterLookupTelemetry tel{};
      tel.cold_uncached_page_hops = cold_hops;
      tel.warm_cached_page_hops = cold_hops;
      tel.federated_cell_count = st.config.federated_cell_count;
      tel.cell_scoped_device_count = st.config.active_grid_devices.size();
      tel.membership_root = st.membership_root;
      return Result<Out>::success({tgt, tel});
    }
  }
  return Result<Out>::failure(PortErrc::not_found,
                              "cell_scoped_device_id not found in cell roster");
}

// --- Base PlacementResolverPort (PLT-011) ---

Result<PlacementDecision> OrthogonalDomainPlacementResolverV22::lookup_pg(
    const PlacementTableView& table, std::uint32_t pg_index,
    std::uint64_t map_generation, const Digest256& map_identity) const {
  if (table.map_generation != map_generation ||
      table.map_identity != map_identity) {
    return Result<PlacementDecision>::failure(
        PortErrc::stale_epoch, "PlacementTableView generation/identity mismatch");
  }
  for (const auto& row : table.rows) {
    if (row.pg_index == pg_index) {
      return Result<PlacementDecision>::success(
          {true, pg_index, map_generation, map_identity,
           row.shard_capacity_bytes, row.targets});
    }
  }
  return Result<PlacementDecision>::failure(PortErrc::not_found,
                                            "pg_index not found in table");
}

Result<PlacementDecision> OrthogonalDomainPlacementResolverV22::lookup_pg(
    std::uint32_t pg_index, std::uint64_t map_generation,
    const Digest256& map_identity) const {
  std::lock_guard<std::mutex> lock(mu_);
  if (!legacy_table_.has_value()) {
    return Result<PlacementDecision>::failure(
        PortErrc::not_found, "no legacy 1D placement table installed");
  }
  const PlacementTableView view{legacy_table_->map_generation,
                                legacy_table_->map_identity,
                                legacy_table_->rows};
  return lookup_pg(view, pg_index, map_generation, map_identity);
}

Result<std::vector<PlacementTarget>>
OrthogonalDomainPlacementResolverV22::resolve_object_targets(
    const Digest256& object_id, std::uint64_t epoch) const {
  std::lock_guard<std::mutex> lock(mu_);
  if (!legacy_table_.has_value() || legacy_table_->rows.empty()) {
    return Result<std::vector<PlacementTarget>>::failure(
        PortErrc::not_found, "no legacy 1D placement table installed");
  }
  if (legacy_table_->map_generation != epoch) {
    return Result<std::vector<PlacementTarget>>::failure(
        PortErrc::stale_epoch, "epoch mismatch against legacy 1D table");
  }
  const std::uint32_t hash32 =
      static_cast<std::uint32_t>(object_id[0]) |
      (static_cast<std::uint32_t>(object_id[1]) << 8U) |
      (static_cast<std::uint32_t>(object_id[2]) << 16U) |
      (static_cast<std::uint32_t>(object_id[3]) << 24U);
  const auto& row =
      legacy_table_->rows[hash32 % legacy_table_->rows.size()];
  return Result<std::vector<PlacementTarget>>::success(row.targets);
}

Status OrthogonalDomainPlacementResolverV22::validate_table(
    const PlacementTableSpec& spec) const {
  return platform::ports::validate_placement_table_spec(spec);
}

Status OrthogonalDomainPlacementResolverV22::verify_domain_isolation(
    const FailureDomainCheckRequest& request) const {
  return platform::ports::verify_failure_domain_isolation(request);
}

}  // namespace harnessfs::raid::placement
