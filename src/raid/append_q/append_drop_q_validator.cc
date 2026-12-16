#include <harnessfs/raid/append_q/append_drop_q_validator.hpp>

#include <harnessfs/raid/geometry/checked_math.hpp>

#include <algorithm>
#include <set>
#include <utility>

namespace harnessfs::raid::append_q {

namespace {

bool is_all_zero_bytes(std::span<const Byte> buf) noexcept {
  return std::all_of(buf.begin(), buf.end(), [](Byte b) { return b == 0U; });
}

std::uint64_t ceil_div_u64(std::uint64_t a, std::uint64_t b) noexcept {
  if (a == 0ULL || b == 0ULL) return 0ULL;
  return ((a - 1ULL) / b) + 1ULL;
}

}  // namespace

AppendDropQRelocationPlanV22 evaluate_append_or_drop_q_6conditions(
    const AppendDropQValidationInputV22& input) {
  AppendDropQRelocationPlanV22 plan{};
  const auto& gs = input.source_geometry;
  const auto& gt = input.target_geometry;

  const std::uint32_t b_t = gt.shard_bytes();
  const std::uint32_t d_t = gt.data_positions();
  const std::uint32_t n_t = gt.total_positions();
  if (b_t == 0U || d_t == 0U || n_t == 0U || gs.shard_bytes() == 0U) {
    plan.rejection_code = TopologyRejectionCode::e_needs_input;
    plan.diagnostic_detail = "uninitialized source or target geometry";
    return plan;
  }

  // Always compute exact integer RESTRIPE fallback capacity (V22-GRILL-R2-52).
  const std::uint64_t stripe_cap_t = gt.metrics().stripe_data_bytes;
  const std::uint64_t stripes_t =
      ceil_div_u64(input.live_logical_bytes, stripe_cap_t);
  plan.restripe_per_device_bytes =
      geometry::checked_mul_u64(stripes_t, b_t).value_or(UINT64_MAX);
  plan.restripe_target_capacity_bytes =
      geometry::checked_mul_u64(plan.restripe_per_device_bytes, n_t)
          .value_or(UINT64_MAX);

  auto fail_ineligible = [&](std::string reason) {
    plan.eligible_for_fast_path = false;
    plan.all_six_conditions_certified = false;
    plan.selected_operation = HfptOperation::restripe;
    plan.fallback_operation = HfptOperation::restripe;
    if (input.explicitly_requested_fast_path.has_value()) {
      plan.rejection_code = TopologyRejectionCode::e_append_q_ineligible;
    } else {
      plan.rejection_code = TopologyRejectionCode::none;
    }
    plan.diagnostic_detail = std::move(reason);
    return plan;
  };

  // Shape & fixed-width axis check: APPEND_Q / DROP_Q require identical d,
  // shard_bytes, field/matrix/order IDs, and identical axis widths s_i.
  if (gs.dimensions() != gt.dimensions() || gs.shard_bytes() != gt.shard_bytes() ||
      gs.wire().field_id != 1U || gt.wire().field_id != 1U ||
      gs.wire().matrix_id != 1U || gt.wire().matrix_id != 1U ||
      gs.wire().order_id != 1U || gt.wire().order_id != 1U) {
    return fail_ineligible(
        "source and target dimensions or shard_bytes differ; use RESTRIPE");
  }

  const std::uint8_t d = gs.dimensions();
  for (std::uint8_t ax = 0U; ax != d; ++ax) {
    if (gs.axis(ax).width_s != gt.axis(ax).width_s) {
      return fail_ineligible("axis width s_i changed; use immutable RESTRIPE");
    }
    const std::uint8_t ps = gs.axis(ax).parity_p;
    const std::uint8_t pt = gt.axis(ax).parity_p;
    if (pt > ps) plan.upgraded_axes.push_back(ax);
    if (pt < ps) plan.downgraded_axes.push_back(ax);
  }

  const bool is_append_q =
      !plan.upgraded_axes.empty() && plan.downgraded_axes.empty();
  const bool is_drop_q =
      !plan.downgraded_axes.empty() && plan.upgraded_axes.empty();
  if (!is_append_q && !is_drop_q) {
    return fail_ineligible(
        "no pure APPEND_Q or pure DROP_Q parity delta; use immutable RESTRIPE");
  }

  const HfptOperation candidate_op =
      is_append_q ? HfptOperation::append_q : HfptOperation::drop_q;
  if (input.explicitly_requested_fast_path.has_value() &&
      *input.explicitly_requested_fast_path != candidate_op) {
    return fail_ineligible(
        "explicitly requested fast-path direction mismatches parity delta");
  }

  // --- Condition 1: Compact-Stride Logical-Index Equivalence (V22-GRILL-R2-14,
  //     V22-GRILL-R3-03) ---
  // Require L <= min(D_s, D_t) * B_shard (rejecting occupied removed planes on
  // APPEND_Q AND multi-stripe boundary shifts on DROP_Q!).
  const std::uint32_t min_d_pos =
      std::min(gs.data_positions(), gt.data_positions());
  const std::uint64_t max_single_stripe_bytes =
      static_cast<std::uint64_t>(min_d_pos) * b_t;
  if (input.live_logical_bytes > max_single_stripe_bytes) {
    return fail_ineligible(
        "live_logical_bytes exceeds min(D_s, D_t) * B_shard (occupied removed plane or multi-stripe DROP_Q)");
  }

  // Verify every live occupied data chunk [0 .. ceil_div(L, B_shard)) maps to
  // the IDENTICAL systematic coordinate (x_0..x_{d-1}) in both gs and gt!
  // Note: this catches interior-axis stride shifts (e.g., 4x4 axis-0 5/5 -> 6/5
  // whenever L > 2 * B_shard) AND distinguishes live zero user bytes inside
  // [0..L) from unused tail padding >= L!
  const std::uint64_t occupied_chunks =
      ceil_div_u64(input.live_logical_bytes, b_t);
  for (std::uint64_t di = 0ULL; di != occupied_chunks; ++di) {
    const auto idx32 = static_cast<std::uint32_t>(di);
    const auto cs = gs.coord_from_data_index(idx32);
    const auto ct = gt.coord_from_data_index(idx32);
    if (!cs || !ct || cs.value() != ct.value()) {
      return fail_ineligible(
          "interior-axis parity change shifts compact systematic coordinates for live bytes [0..L)");
    }
  }

  // Enumerate removed systematic coordinates on APPEND_Q and verify each lies
  // strictly in the unused padding tail [L .. D_s * B_shard).
  for (std::uint32_t di = 0U; di != gs.data_positions(); ++di) {
    const auto sc = gs.coord_from_data_index(di).value();
    bool still_systematic_in_target = true;
    for (std::uint8_t ax = 0U; ax != d; ++ax) {
      if (sc[ax] >= gt.axis(ax).data_k) {
        still_systematic_in_target = false;
        break;
      }
    }
    if (!still_systematic_in_target) {
      if (static_cast<std::uint64_t>(di) * b_t < input.live_logical_bytes) {
        return fail_ineligible(
            "removed systematic coordinate overlaps live logical byte range [0..L)");
      }
      plan.removed_systematic_source_flats.push_back(
          gs.flat_index(sc).value());
    }
  }
  plan.cond1_compact_stride_and_zero_tail_ok = true;

  // --- Condition 2: GF(2^8) 0x11D (alpha=0x02) P/PP Coefficient Compatibility ---
  plan.cond2_gf256_p_coefficient_compatible = true;

  // --- Condition 4: Injective Relocation & Allocation Map (V22-GRILL-R2-15/16) ---
  plan.target_slot_map.resize(n_t);
  std::set<std::uint32_t> used_source_flats;

  for (std::uint32_t tf = 0U; tf != n_t; ++tf) {
    const geometry::Coord6 tc = gt.coord_from_flat_index(tf).value();
    TargetSlotRelocationEntryV22 entry{};
    entry.target_flat_index = tf;
    entry.target_coord = tc;

    bool all_below_k_min = true;
    bool has_zero_synth_axis = false;
    bool has_new_q_axis = false;
    geometry::Coord6 sc{};

    for (std::uint8_t ax = 0U; ax != d; ++ax) {
      const std::uint16_t k_s_ax = gs.axis(ax).data_k;
      const std::uint16_t k_t_ax = gt.axis(ax).data_k;
      const std::uint16_t k_min = std::min(k_s_ax, k_t_ax);
      const std::uint8_t p_s_ax = gs.axis(ax).parity_p;
      const std::uint8_t p_t_ax = gt.axis(ax).parity_p;

      if (tc[ax] < k_min) {
        sc[ax] = tc[ax];
      } else if (tc[ax] < k_t_ax) {
        // Newly exposed systematic plane on a downgraded (DROP_Q) axis.
        all_below_k_min = false;
        has_zero_synth_axis = true;
      } else if (tc[ax] == k_t_ax) {
        // Target P coordinate maps injectively from source P coordinate k_s_ax.
        all_below_k_min = false;
        sc[ax] = k_s_ax;
      } else {
        // Target Q coordinate (tc[ax] == k_t_ax + 1, p_t_ax == 2).
        all_below_k_min = false;
        if (p_s_ax == 2U && p_t_ax == 2U) {
          // Unchanged RAID-6 axis preserves its Q/QP coordinate from source.
          sc[ax] = static_cast<std::uint16_t>(k_s_ax + 1U);
        } else {
          has_new_q_axis = true;
        }
      }
    }

    if (all_below_k_min) {
      entry.kind = TargetSlotTransformKind::stationary_systematic_data;
      entry.source_coord = tc;
      entry.source_flat_index = tf;  // s_i identical => flat_index(tc) == tf
      entry.requires_physical_shard_allocation = false;
      if (!used_source_flats.insert(tf).second) {
        return fail_ineligible("non-injective stationary source_flat mapping");
      }
      ++plan.stationary_data_shards;
    } else if (has_zero_synth_axis) {
      // Newly exposed DROP_Q systematic zero plane and all linear parity
      // intersections crossing it are identically zero.
      entry.kind = TargetSlotTransformKind::synthesized_canonical_zero_data;
      entry.requires_physical_shard_allocation = true;
      ++plan.synthesized_zero_data_shards;
    } else if (has_new_q_axis) {
      entry.kind = TargetSlotTransformKind::newly_computed_q_or_intersection;
      entry.requires_physical_shard_allocation = true;
      ++plan.newly_computed_q_shards;
    } else {
      const std::uint32_t sf = gs.flat_index(sc).value();
      entry.kind = TargetSlotTransformKind::relocated_p_or_pp_parity;
      entry.source_coord = sc;
      entry.source_flat_index = sf;
      entry.requires_physical_shard_allocation = true;
      if (!used_source_flats.insert(sf).second) {
        return fail_ineligible("non-injective P/PP source_flat relocation map");
      }
      ++plan.relocated_p_or_pp_shards;
    }

    plan.target_slot_map[tf] = entry;
  }

  plan.newly_written_or_relocated_shards =
      plan.relocated_p_or_pp_shards + plan.newly_computed_q_shards +
      plan.synthesized_zero_data_shards;
  if (plan.stationary_data_shards + plan.newly_written_or_relocated_shards !=
      n_t) {
    return fail_ineligible("target slot partition did not sum to N_c");
  }

  const std::uint64_t stripes_s =
      (input.live_logical_bytes > 0ULL) ? 1ULL : 0ULL;
  plan.fast_path_per_device_bytes = stripes_s * b_t;
  plan.fast_path_extra_physical_bytes =
      stripes_s *
      static_cast<std::uint64_t>(plan.newly_written_or_relocated_shards) * b_t;

  // Enforce physical headroom check if free space bounds were supplied!
  if ((input.min_target_device_free_bytes.has_value() &&
       *input.min_target_device_free_bytes < plan.fast_path_per_device_bytes) ||
      (input.aggregate_target_free_bytes.has_value() &&
       *input.aggregate_target_free_bytes <
           plan.fast_path_extra_physical_bytes)) {
    plan.eligible_for_fast_path = false;
    plan.all_six_conditions_certified = false;
    plan.rejection_code = TopologyRejectionCode::e_migration_enospc;
    plan.selected_operation = candidate_op;
    plan.diagnostic_detail =
        "E_MIGRATION_ENOSPC: insufficient free capacity for relocated P/PP + new Q/zero shards";
    return plan;
  }
  plan.cond4_injective_relocation_and_budget_ok = true;

  // --- Condition 5: Target Domain Survival ---
  plan.cond5_target_domain_survival_ok = input.target_domain_survival_verified;
  if (!plan.cond5_target_domain_survival_ok) {
    plan.eligible_for_fast_path = false;
    plan.all_six_conditions_certified = false;
    plan.rejection_code = TopologyRejectionCode::e_domain_overload;
    plan.selected_operation = HfptOperation::restripe;
    plan.diagnostic_detail = "target placement failed domain survival validation";
    return plan;
  }

  // --- Condition 3: Independent Source Shard Merkle & Zero-Plane Verification ---
  if (!input.source_shards.empty()) {
    const std::uint32_t n_s = gs.total_positions();
    if (!input.source_layout.has_value() || input.source_shards.size() != n_s ||
        input.source_shard_proofs.size() != n_s ||
        input.source_layout->geometry_id != gs.geometry_id() ||
        input.source_layout->logical_bytes != input.live_logical_bytes) {
      return fail_ineligible(
          "incomplete source_layout, source_shards, or Merkle proofs for Condition 3");
    }

    auto verify_src_flat = [&](std::uint32_t sf) -> bool {
      if (sf >= n_s || input.source_shards[sf].size() != b_t) return false;
      const Digest256 leaf =
          format::w6::compute_hfpx_shard_leaf(sf, input.source_shards[sf]);
      const auto& prf = input.source_shard_proofs[sf];
      return prf.domain == layout::MerkleTreeDomainKind::shard_merkle &&
             prf.leaf_index == sf && prf.total_leaves == n_s &&
             prf.leaf_digest == leaf &&
             layout::CanonicalBinaryMerkleTreeV22::verify_inclusion_proof(
                 prf, input.source_layout->shard_merkle_root);
    };

    // Verify all stationary & relocated P/PP source shards against Merkle root!
    for (const auto& entry : plan.target_slot_map) {
      if (entry.source_flat_index.has_value() &&
          !verify_src_flat(*entry.source_flat_index)) {
        return fail_ineligible(
            "retained/relocated source shard failed BLAKE3 Merkle inclusion proof");
      }
    }

    // Verify all removed systematic planes on APPEND_Q are Merkle-authentic
    // AND contain 100% canonical 0x00 padding bytes!
    for (const std::uint32_t rf : plan.removed_systematic_source_flats) {
      if (!verify_src_flat(rf) || !is_all_zero_bytes(input.source_shards[rf])) {
        return fail_ineligible(
            "removed systematic plane failed Merkle proof or contains non-zero bytes");
      }
    }
    plan.cond3_source_shards_merkle_verified = true;
  }

  plan.eligible_for_fast_path = true;
  plan.selected_operation = candidate_op;
  plan.rejection_code = TopologyRejectionCode::none;
  plan.all_six_conditions_certified =
      plan.cond1_compact_stride_and_zero_tail_ok &&
      plan.cond2_gf256_p_coefficient_compatible &&
      plan.cond3_source_shards_merkle_verified &&
      plan.cond4_injective_relocation_and_budget_ok &&
      plan.cond5_target_domain_survival_ok &&
      plan.cond6_fresh_target_merkle_and_hfwr_required;
  plan.diagnostic_detail =
      plan.all_six_conditions_certified
          ? "ALL_6_CONDITIONS_CERTIFIED"
          : "CONDITIONAL_NEEDS_STRIPE_PROOF";
  return plan;
}

}  // namespace harnessfs::raid::append_q
