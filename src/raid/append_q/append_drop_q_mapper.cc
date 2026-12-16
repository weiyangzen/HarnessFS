#include <harnessfs/raid/append_q/append_drop_q_mapper.hpp>

#include <array>
#include <utility>

namespace harnessfs::raid::append_q {

namespace {

using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::w6::ProductShardAddressV22;
using platform::ports::w6::TopologyRejectionCode;

}  // namespace

Result<AppendDropQTransformOutputV22>
execute_append_or_drop_q_stripe_transform(
    const geometry::ProductGeometryDescriptor& source_geometry,
    const geometry::ProductGeometryDescriptor& target_geometry,
    const format::w6::ProductStripeLayoutV22& source_layout,
    std::span<const Bytes> source_shards,
    std::span<const layout::MerkleInclusionProofV22> source_shard_proofs,
    const layout::LiveStripeFreshnessContext& target_freshness,
    std::uint64_t target_layout_epoch, std::uint32_t pg_index,
    const placement::OrthogonalDomainPlacementResolverV22& placement_resolver,
    const layout::NodeReceiptSignerRegistry& signer_registry,
    layout::PagedProductLayoutStoreV22& target_store) {
  // Condition 6 freshness mandate: target allocation_gen & layout_epoch MUST
  // strictly advance past source_layout (zero transplanted signatures!).
  if (target_freshness.live_allocation_gen <= source_layout.allocation_gen ||
      target_layout_epoch <= source_layout.layout_epoch) {
    return Result<AppendDropQTransformOutputV22>::failure(
        PortErrc::stale_epoch,
        "APPEND_Q / DROP_Q requires bumped allocation_gen and target_layout_epoch");
  }

  const auto targets_res = placement_resolver.resolve_product_stripe_targets(
      target_freshness.cell_uuid, target_geometry.wire(),
      target_freshness.live_placement_epoch, pg_index);
  if (!targets_res) {
    return Result<AppendDropQTransformOutputV22>::failure(targets_res.error());
  }
  const auto survival_res = placement_resolver.verify_product_domain_survival(
      target_geometry.wire(), targets_res.value(), {}, true);
  const bool domain_ok =
      survival_res.has_value() &&
      survival_res.value() == TopologyRejectionCode::none;

  const HfptOperation req_op =
      (target_geometry.data_positions() < source_geometry.data_positions())
          ? HfptOperation::append_q
          : HfptOperation::drop_q;

  AppendDropQValidationInputV22 vin{};
  vin.source_geometry = source_geometry;
  vin.target_geometry = target_geometry;
  vin.live_logical_bytes = source_layout.logical_bytes;
  vin.source_layout = source_layout;
  vin.source_shards = source_shards;
  vin.source_shard_proofs = source_shard_proofs;
  vin.target_domain_survival_verified = domain_ok;
  vin.explicitly_requested_fast_path = req_op;

  const AppendDropQRelocationPlanV22 plan =
      evaluate_append_or_drop_q_6conditions(vin);
  if (!plan.eligible_for_fast_path || !plan.all_six_conditions_certified) {
    return Result<AppendDropQTransformOutputV22>::failure(
        PortErrc::invalid_argument,
        "E_APPEND_Q_INELIGIBLE: " + plan.diagnostic_detail);
  }

  const std::uint32_t n_c = target_geometry.total_positions();
  const std::uint32_t b_shard = target_geometry.shard_bytes();
  const std::uint8_t d = target_geometry.dimensions();

  std::vector<Bytes> target_shards(n_c);
  std::vector<std::uint8_t> populated(n_c, 0U);

  // Step 1: Populate stationary systematic data, relocated P/PP shards, and
  // synthesized canonical zero shards along the verified injective map!
  for (const auto& slot : plan.target_slot_map) {
    switch (slot.kind) {
      case TargetSlotTransformKind::stationary_systematic_data:
      case TargetSlotTransformKind::relocated_p_or_pp_parity:
        target_shards[slot.target_flat_index] =
            source_shards[*slot.source_flat_index];
        populated[slot.target_flat_index] = 1U;
        break;
      case TargetSlotTransformKind::synthesized_canonical_zero_data:
        target_shards[slot.target_flat_index].assign(b_shard, 0U);
        populated[slot.target_flat_index] = 1U;
        break;
      case TargetSlotTransformKind::newly_computed_q_or_intersection:
        target_shards[slot.target_flat_index].assign(b_shard, 0U);
        populated[slot.target_flat_index] = 0U;
        break;
    }
  }

  // Step 2: Incrementally synthesize newly added Q / PQ / QP / QQ parity planes
  // (and algebraically cross-check relocated P/PP shards!) axis-by-axis over
  // GF(2^8) 0x11D (alpha=0x02) using dedicated uint16_t CachedAxisTablesV22!
  Bytes verify_p_buf(b_shard, 0U);
  Bytes verify_q_buf(b_shard, 0U);
  for (std::uint8_t ax = 0U; ax != d; ++ax) {
    const auto& ax_desc = target_geometry.axis(ax);
    const std::uint16_t k_ax = ax_desc.data_k;
    const std::uint8_t p_ax = ax_desc.parity_p;
    const std::uint16_t s_ax = ax_desc.width_s;
    const std::uint32_t stride = ax_desc.flat_stride;
    const std::uint32_t block = stride * s_ax;

    const auto tbl_res =
        codec::lookup_cached_axis_tables_v22(1U, k_ax, p_ax);
    if (!tbl_res) {
      return Result<AppendDropQTransformOutputV22>::failure(tbl_res.error());
    }
    const auto& tbl = *tbl_res.value();

    std::vector<const Byte*> data_ptrs(k_ax);
    for (std::uint32_t outer = 0U; outer < n_c; outer += block) {
      for (std::uint32_t inner = 0U; inner != stride; ++inner) {
        const std::uint32_t base_flat = outer + inner;
        bool inputs_ready = true;
        for (std::uint16_t j = 0U; j != k_ax; ++j) {
          const std::uint32_t df = base_flat + j * stride;
          if (populated[df] == 0U) {
            inputs_ready = false;
            break;
          }
          data_ptrs[j] = target_shards[df].data();
        }
        if (!inputs_ready) continue;

        const std::uint32_t p_flat = base_flat + k_ax * stride;
        if (p_ax == 1U) {
          Byte* p_out = (populated[p_flat] != 0U)
                            ? verify_p_buf.data()
                            : target_shards[p_flat].data();
          std::array<Byte*, 1> p_span{p_out};
          const auto est =
              codec::encode_axis_fiber_v22(tbl, data_ptrs, p_span, b_shard);
          if (!est.ok()) {
            return Result<AppendDropQTransformOutputV22>::failure(est.error());
          }
          if (populated[p_flat] != 0U) {
            if (verify_p_buf != target_shards[p_flat]) {
              return Result<AppendDropQTransformOutputV22>::failure(
                  PortErrc::checksum_mismatch,
                  "relocated RAID-5 P shard failed GF(2^8) XOR consistency check");
            }
          } else {
            populated[p_flat] = 1U;
          }
        } else {
          const std::uint32_t q_flat = base_flat + (k_ax + 1U) * stride;
          Byte* p_out = (populated[p_flat] != 0U)
                            ? verify_p_buf.data()
                            : target_shards[p_flat].data();
          Byte* q_out = (populated[q_flat] != 0U)
                            ? verify_q_buf.data()
                            : target_shards[q_flat].data();
          std::array<Byte*, 2> pq_span{p_out, q_out};
          const auto est =
              codec::encode_axis_fiber_v22(tbl, data_ptrs, pq_span, b_shard);
          if (!est.ok()) {
            return Result<AppendDropQTransformOutputV22>::failure(est.error());
          }
          if (populated[p_flat] != 0U) {
            if (verify_p_buf != target_shards[p_flat]) {
              return Result<AppendDropQTransformOutputV22>::failure(
                  PortErrc::checksum_mismatch,
                  "relocated RAID-6 P/PP shard failed GF(2^8) consistency check");
            }
          } else {
            populated[p_flat] = 1U;
          }
          if (populated[q_flat] != 0U) {
            if (verify_q_buf != target_shards[q_flat]) {
              return Result<AppendDropQTransformOutputV22>::failure(
                  PortErrc::checksum_mismatch,
                  "retained RAID-6 Q/QP shard failed GF(2^8) consistency check");
            }
          } else {
            populated[q_flat] = 1U;
          }
        }
      }
    }
  }

  for (std::uint32_t f = 0U; f != n_c; ++f) {
    if (populated[f] == 0U) {
      return Result<AppendDropQTransformOutputV22>::failure(
          PortErrc::corrupt_data,
          "unpopulated target coordinate after APPEND_Q/DROP_Q axis sweep");
    }
  }

  // Step 3: Condition 6 — Mint fresh index-bound shard_leaf Merkle tree,
  // fresh placement Merkle tree, bumped allocation_gen HFPX layout, and ALL
  // N_c fresh target-bound HFWR v2.2 receipts!
  const auto shard_tree =
      layout::CanonicalBinaryMerkleTreeV22::from_shard_payloads(
          target_geometry, target_shards);
  if (!shard_tree) {
    return Result<AppendDropQTransformOutputV22>::failure(shard_tree.error());
  }
  const auto place_tree =
      layout::CanonicalBinaryMerkleTreeV22::from_placement_targets(
          target_geometry, targets_res.value());
  if (!place_tree) {
    return Result<AppendDropQTransformOutputV22>::failure(place_tree.error());
  }

  const auto target_hfpx = layout::build_validated_hfpx_layout_v22(
      target_geometry, target_freshness, source_layout.container_kind,
      source_layout.object_or_container_id, source_layout.object_generation,
      source_layout.stripe_index, source_layout.logical_offset,
      source_layout.logical_bytes, target_layout_epoch,
      source_layout.logical_content_digest, source_layout.packed_index_root,
      shard_tree.value().root(), place_tree.value().root());
  if (!target_hfpx) {
    return Result<AppendDropQTransformOutputV22>::failure(target_hfpx.error());
  }
  const Digest256 target_ldig =
      format::w6::compute_hfpx_layout_digest(target_hfpx.value()).value();

  std::vector<layout::ReceiptCandidateWithProofsV22> candidates(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const ProductShardAddressV22 addr{
        target_freshness.cell_uuid, target_ldig, f,
        target_freshness.live_placement_epoch,
        target_freshness.live_allocation_gen};
    if (const auto st = target_store.stage_product_shard(
            addr, target_geometry.wire(), target_shards[f]);
        !st.ok()) {
      return Result<AppendDropQTransformOutputV22>::failure(st.error());
    }
    const auto sealed = target_store.seal_product_shard(
        addr, target_geometry.wire(), target_shards[f]);
    if (!sealed) {
      return Result<AppendDropQTransformOutputV22>::failure(sealed.error());
    }
    candidates[f].framed_hfwr =
        format::w6::encode_hfwr_v22(sealed.value()).value();
    candidates[f].shard_merkle_proof =
        shard_tree.value().build_inclusion_proof(f).value();
    candidates[f].placement_merkle_proof =
        place_tree.value().build_inclusion_proof(f).value();
    candidates[f].expected_target = targets_res.value()[f];
  }

  const auto bundle = layout::verify_and_bundle_complete_stripe_receipts_v22(
      target_geometry, target_hfpx.value(), target_freshness, signer_registry,
      candidates);
  if (!bundle) {
    return Result<AppendDropQTransformOutputV22>::failure(bundle.error());
  }

  AppendDropQTransformOutputV22 out{};
  out.plan = plan;
  out.target_shards = std::move(target_shards);
  out.target_shard_merkle_tree = shard_tree.value();
  out.target_placement_merkle_tree = place_tree.value();
  out.target_hfpx_layout = target_hfpx.value();
  out.target_layout_digest = target_ldig;
  out.publication_bundle = bundle.value();
  return Result<AppendDropQTransformOutputV22>::success(std::move(out));
}

}  // namespace harnessfs::raid::append_q
