#include <harnessfs/raid/coldify/hot_to_cold_coalescer.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/raid/geometry/checked_math.hpp>

#include <algorithm>
#include <cstring>
#include <utility>

namespace harnessfs::raid::coldify {

namespace {

using format::Byte;
using format::Bytes;
using format::Digest256;
using format::w6::HfpxContainerKind;
using format::w6::PackedContainerV22;
using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::w6::ProductShardAddressV22;

Digest256 derive_hfpc_container_id(const format::Uuid& cell_uuid,
                                   std::uint64_t seq) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update("HFPC-CONTAINER-ID-v2.2");
  h.update(cell_uuid);
  h.update_le64(seq);
  return h.finalize();
}

}  // namespace

HotToColdHypercubeCoalescerV22::HotToColdHypercubeCoalescerV22(
    CoalescerConfigV22 config,
    const placement::OrthogonalDomainPlacementResolverV22& placement_resolver,
    const layout::NodeReceiptSignerRegistry& signer_registry,
    layout::PagedProductLayoutStoreV22& layout_store,
    HfpcSharedStripeLivenessTracker& liveness_tracker)
    : config_(std::move(config)),
      placement_resolver_(placement_resolver),
      signer_registry_(signer_registry),
      layout_store_(layout_store),
      liveness_tracker_(liveness_tracker) {}

ThreeLayerDurabilityVerdict
HotToColdHypercubeCoalescerV22::evaluate_durability_honesty() const {
  std::lock_guard<std::mutex> lock(mu_);
  auto pol = config_.durability_policy;
  pol.has_unflushed_hot_data = !hot_log_latest_.empty() || pol.has_unflushed_hot_data;
  return evaluate_three_layer_durability(config_.geometry, pol);
}

Result<ColdPublishedStripeSummaryV22>
HotToColdHypercubeCoalescerV22::encode_seal_verify_and_publish_stripe(
    HfpxContainerKind kind, const Digest256& object_or_container_id,
    std::uint64_t object_generation, std::uint64_t stripe_index,
    std::uint64_t logical_offset,
    std::span<const Byte> stripe_logical_payload,
    const Digest256& packed_index_root,
    const std::optional<PackedContainerV22>& hfpc_container) {
  const auto& geom = config_.geometry;
  const std::uint32_t n_c = geom.total_positions();

  // 1. Encode full stripe over GF(2^8) 0x11D via ProductErasureCodecV22.
  const auto shards_res =
      codec_.encode_product_stripe(geom.wire(), stripe_logical_payload);
  if (!shards_res) {
    return Result<ColdPublishedStripeSummaryV22>::failure(shards_res.error());
  }
  const auto& shards = shards_res.value();

  // 2. Build Shard & Placement Merkle trees.
  const auto shard_tree_res =
      layout::CanonicalBinaryMerkleTreeV22::from_shard_payloads(geom, shards);
  if (!shard_tree_res) {
    return Result<ColdPublishedStripeSummaryV22>::failure(
        shard_tree_res.error());
  }
  const auto targets_res = placement_resolver_.resolve_product_stripe_targets(
      config_.freshness.cell_uuid, geom.wire(),
      config_.freshness.live_placement_epoch, config_.pg_index);
  if (!targets_res) {
    return Result<ColdPublishedStripeSummaryV22>::failure(targets_res.error());
  }
  const auto place_tree_res =
      layout::CanonicalBinaryMerkleTreeV22::from_placement_targets(
          geom, targets_res.value());
  if (!place_tree_res) {
    return Result<ColdPublishedStripeSummaryV22>::failure(
        place_tree_res.error());
  }

  // 3. Construct immutable HFPX v2.2 (368 B) layout record.
  const Digest256 logical_dig =
      format::w6::compute_hfpx_logical_content_digest(stripe_logical_payload);
  const std::uint64_t layout_ep = next_layout_epoch_++;
  const auto hfpx_res = layout::build_validated_hfpx_layout_v22(
      geom, config_.freshness, kind, object_or_container_id, object_generation,
      stripe_index, logical_offset, stripe_logical_payload.size(), layout_ep,
      logical_dig, packed_index_root, shard_tree_res.value().root(),
      place_tree_res.value().root());
  if (!hfpx_res) {
    return Result<ColdPublishedStripeSummaryV22>::failure(hfpx_res.error());
  }
  const auto ldig_res = format::w6::compute_hfpx_layout_digest(hfpx_res.value());
  if (!ldig_res) {
    return Result<ColdPublishedStripeSummaryV22>::failure(
        PortErrc::corrupt_data, "failed to compute HFPX layout_digest");
  }
  const Digest256 layout_digest = ldig_res.value();

  // 4. Stage & seal all N_c shards, collecting N_c signed HFWR v2.2 receipts.
  std::vector<layout::ReceiptCandidateWithProofsV22> candidates(n_c);
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const ProductShardAddressV22 addr{
        config_.freshness.cell_uuid, layout_digest, f,
        config_.freshness.live_placement_epoch,
        config_.freshness.live_allocation_gen};
    if (const auto st =
            layout_store_.stage_product_shard(addr, geom.wire(), shards[f]);
        !st.ok()) {
      return Result<ColdPublishedStripeSummaryV22>::failure(st.error());
    }
    const auto sealed =
        layout_store_.seal_product_shard(addr, geom.wire(), shards[f]);
    if (!sealed) {
      return Result<ColdPublishedStripeSummaryV22>::failure(sealed.error());
    }
    const auto fw = format::w6::encode_hfwr_v22(sealed.value());
    if (!fw) {
      return Result<ColdPublishedStripeSummaryV22>::failure(
          PortErrc::corrupt_data, "HFWR v2.2 frame serialization failed");
    }
    candidates[f].framed_hfwr = fw.value();
    candidates[f].shard_merkle_proof =
        shard_tree_res.value().build_inclusion_proof(f).value();
    candidates[f].placement_merkle_proof =
        place_tree_res.value().build_inclusion_proof(f).value();
    candidates[f].expected_target = targets_res.value()[f];
  }

  // 5. Verify complete N_c distinct receipts (zero degraded publication!) and
  //    persist HFPC table (if packed) + bounded <= 1 KiB Raft commit root.
  const auto bundle_res =
      layout::verify_and_bundle_complete_stripe_receipts_v22(
          geom, hfpx_res.value(), config_.freshness, signer_registry_,
          candidates);
  if (!bundle_res) {
    return Result<ColdPublishedStripeSummaryV22>::failure(bundle_res.error());
  }
  const auto& bundle = bundle_res.value();

  if (kind == HfpxContainerKind::packed_container_hfpc) {
    if (!hfpc_container.has_value()) {
      return Result<ColdPublishedStripeSummaryV22>::failure(
          PortErrc::invalid_argument, "missing HFPC container struct");
    }
    if (const auto st = layout_store_.persist_packed_container(*hfpc_container);
        !st.ok()) {
      return Result<ColdPublishedStripeSummaryV22>::failure(st.error());
    }
  }

  if (const auto st = layout_store_.publish_product_locator_root(
          bundle.commit_root, bundle.ordered_receipts);
      !st.ok()) {
    return Result<ColdPublishedStripeSummaryV22>::failure(st.error());
  }

  if (kind == HfpxContainerKind::packed_container_hfpc) {
    if (const auto st = liveness_tracker_.register_published_hfpc_stripe(
            geom, hfpx_res.value(), layout_digest, *hfpc_container);
        !st.ok()) {
      return Result<ColdPublishedStripeSummaryV22>::failure(st.error());
    }
  }

  counters_.metadata_and_receipt_physical_bytes +=
      bundle.raft_root_only_command_frame.size() +
      static_cast<std::uint64_t>(n_c) * format::w6::kHfwrV22FrameSize;

  ColdPublishedStripeSummaryV22 sum{};
  sum.container_kind = kind;
  sum.object_or_container_id = object_or_container_id;
  sum.layout_digest = layout_digest;
  sum.receipt_merkle_root = bundle.commit_root.receipt_merkle_root;
  sum.packed_index_root = packed_index_root;
  sum.distinct_receipt_count = bundle.commit_root.distinct_receipt_count;
  sum.raft_publish_command_bytes = bundle.raft_root_only_command_frame.size();
  sum.logical_bytes = stripe_logical_payload.size();
  return Result<ColdPublishedStripeSummaryV22>::success(sum);
}

Result<ForegroundWriteResultV22> HotToColdHypercubeCoalescerV22::ingest_write(
    const Digest256& object_id, std::uint64_t object_generation,
    std::uint64_t logical_offset, std::span<const Byte> payload,
    bool allow_direct_bypass_for_stream) {
  if (format::detail::all_zero(object_id) || object_generation == 0ULL ||
      payload.empty() ||
      !geometry::checked_add_u64(logical_offset, payload.size())) {
    return Result<ForegroundWriteResultV22>::failure(
        PortErrc::invalid_argument, "invalid ingest_write arguments");
  }

  std::lock_guard<std::mutex> lock(mu_);
  // Enforce 3-layer durability & HOT-vs-COLD SLA gate (E_HOT_WEAKER_THAN_SLA).
  auto dpol = config_.durability_policy;
  dpol.has_unflushed_hot_data = true;
  const auto verdict = evaluate_three_layer_durability(config_.geometry, dpol);
  if (!verdict.admitted) {
    return Result<ForegroundWriteResultV22>::failure(
        PortErrc::permission_denied,
        "E_HOT_WEAKER_THAN_SLA: foreground write rejected by durability honesty policy");
  }

  // If object_generation advances on an object, retire any superseded extents
  // in both buffered HOT-Log and tracked shared HFPC containers.
  const auto gen_it = latest_gen_by_obj_.find(object_id);
  if (gen_it != latest_gen_by_obj_.end() &&
      object_generation > gen_it->second) {
    for (auto hit = hot_log_latest_.begin(); hit != hot_log_latest_.end();) {
      if (std::get<0>(hit->first) == object_id &&
          hit->second.object_generation < object_generation) {
        overwritten_hot_bytes_ += hit->second.payload.size();
        hit = hot_log_latest_.erase(hit);
      } else {
        ++hit;
      }
    }
    for (const auto& [ekey, cloc] : cold_directory_) {
      if (std::get<0>(ekey) == object_id &&
          std::get<1>(ekey) < object_generation &&
          cloc.kind == HfpxContainerKind::packed_container_hfpc) {
        (void)liveness_tracker_.mark_extent_unreferenced(
            cloc.stripe_or_container_id, std::get<0>(ekey), std::get<1>(ekey),
            std::get<2>(ekey));
      }
    }
  }
  latest_gen_by_obj_[object_id] =
      std::max(latest_gen_by_obj_[object_id], object_generation);

  const std::uint64_t stripe_cap = config_.geometry.metrics().stripe_data_bytes;
  ForegroundWriteResultV22 out{};
  std::size_t consumed = 0U;

  // V22-GRILL-R2-43: Direct full-stripe COLD bypass ONLY for exact aligned
  // D * B_shard multiples; any unaligned tail < D * B_shard is routed to HOT!
  if (config_.enable_direct_full_stripe_bypass &&
      allow_direct_bypass_for_stream && (logical_offset % stripe_cap) == 0ULL &&
      payload.size() >= stripe_cap) {
    const std::size_t full_stripes =
        static_cast<std::size_t>(payload.size() / stripe_cap);
    for (std::size_t s = 0U; s != full_stripes; ++s) {
      const std::uint64_t s_off = logical_offset + s * stripe_cap;
      const std::uint64_t s_idx = s_off / stripe_cap;
      const auto slice = payload.subspan(
          static_cast<std::size_t>(s * stripe_cap),
          static_cast<std::size_t>(stripe_cap));
      const auto pub = encode_seal_verify_and_publish_stripe(
          HfpxContainerKind::single_object, object_id, object_generation, s_idx,
          s_off, slice, Digest256{}, std::nullopt);
      if (!pub) return Result<ForegroundWriteResultV22>::failure(pub.error());

      cold_directory_[{object_id, object_generation, s_off}] =
          ColdExtentLocator{HfpxContainerKind::single_object, object_id,
                            object_generation, s_idx, stripe_cap};
      out.direct_cold_stripes.push_back(pub.value());
      out.direct_cold_bypassed_bytes += stripe_cap;
      counters_.direct_cold_bypass_logical_bytes += stripe_cap;
      counters_.direct_cold_bypass_capacity_bytes += stripe_cap;
      counters_.foreground_direct_cold_full_stripes += 1ULL;
      consumed += static_cast<std::size_t>(stripe_cap);
    }
  }

  // Remaining bytes (either a small 4 KiB random write or an unaligned tail of
  // a sequential stream) land in the replicated HOT-Log with 0 product RMWs!
  if (consumed < payload.size()) {
    const auto tail = payload.subspan(consumed);
    const std::uint64_t tail_off = logical_offset + consumed;
    const LogicalKey lkey{object_id, tail_off};
    const auto prev = hot_log_latest_.find(lkey);
    if (prev != hot_log_latest_.end()) {
      overwritten_hot_bytes_ += prev->second.payload.size();
    }
    // Also mark any superseded packed COLD extent at the exact same offset.
    for (const auto& [ekey, cloc] : cold_directory_) {
      if (std::get<0>(ekey) == object_id && std::get<2>(ekey) == tail_off &&
          std::get<1>(ekey) <= object_generation &&
          cloc.kind == HfpxContainerKind::packed_container_hfpc) {
        (void)liveness_tracker_.mark_extent_unreferenced(
            cloc.stripe_or_container_id, std::get<0>(ekey), std::get<1>(ekey),
            std::get<2>(ekey));
      }
    }

    hot_log_latest_[lkey] = HotExtentRecord{
        object_id, object_generation, tail_off, Bytes(tail.begin(), tail.end())};
    out.hot_logged_bytes = tail.size();
    counters_.hot_ingested_logical_bytes += tail.size();
    counters_.foreground_hot_append_ops += 1ULL;
  }

  out.foreground_product_rmw_ops = counters_.foreground_product_rmw_ops;
  return Result<ForegroundWriteResultV22>::success(std::move(out));
}

Result<ColdifyFlushResultV22>
HotToColdHypercubeCoalescerV22::flush_hot_log_to_cold(
    std::uint64_t single_object_threshold_bytes) {
  std::lock_guard<std::mutex> lock(mu_);
  ColdifyFlushResultV22 res{};
  res.overwritten_coalesced_away_bytes = overwritten_hot_bytes_;
  if (hot_log_latest_.empty()) {
    return Result<ColdifyFlushResultV22>::success(res);
  }

  const std::uint64_t stripe_cap = config_.geometry.metrics().stripe_data_bytes;
  const std::uint64_t single_thresh =
      (single_object_threshold_bytes == 0ULL ||
       single_object_threshold_bytes > stripe_cap)
          ? stripe_cap
          : single_object_threshold_bytes;

  std::vector<HotExtentRecord> small_extents;
  for (const auto& [_, rec] : hot_log_latest_) {
    if (rec.payload.size() >= single_thresh) {
      // Emit single-object HFPX stripe(s) (container_kind = 1).
      std::size_t pos = 0U;
      std::uint64_t s_idx = rec.logical_offset / stripe_cap;
      while (pos < rec.payload.size()) {
        const std::size_t chunk = std::min<std::size_t>(
            rec.payload.size() - pos, static_cast<std::size_t>(stripe_cap));
        const std::uint64_t c_off = rec.logical_offset + pos;
        const auto slice =
            std::span<const Byte>(rec.payload.data() + pos, chunk);
        const auto pub = encode_seal_verify_and_publish_stripe(
            HfpxContainerKind::single_object, rec.object_id,
            rec.object_generation, s_idx, c_off, slice, Digest256{},
            std::nullopt);
        if (!pub) return Result<ColdifyFlushResultV22>::failure(pub.error());

        cold_directory_[{rec.object_id, rec.object_generation, c_off}] =
            ColdExtentLocator{HfpxContainerKind::single_object, rec.object_id,
                              rec.object_generation, s_idx, chunk};
        res.single_object_stripes.push_back(pub.value());
        res.coldified_logical_bytes += chunk;
        counters_.coldified_from_hot_logical_bytes += chunk;
        counters_.coldified_stripe_capacity_bytes += stripe_cap;
        counters_.background_coldified_stripes += 1ULL;
        pos += chunk;
        ++s_idx;
      }
    } else {
      small_extents.push_back(rec);
    }
  }

  // Sort small extents canonically by (object_id, object_generation, logical_offset)
  // and pack into authenticated HFPC packed containers (container_kind = 2)!
  std::sort(small_extents.begin(), small_extents.end(),
            [](const HotExtentRecord& a, const HotExtentRecord& b) {
              if (a.object_id != b.object_id) return a.object_id < b.object_id;
              if (a.object_generation != b.object_generation) {
                return a.object_generation < b.object_generation;
              }
              return a.logical_offset < b.logical_offset;
            });

  std::size_t idx = 0U;
  while (idx < small_extents.size()) {
    const Digest256 cid = derive_hfpc_container_id(config_.freshness.cell_uuid,
                                                   next_container_seq_++);
    layout::HfpcPackedContainerBuilderV22 builder(cid, stripe_cap);
    std::vector<HotExtentRecord> packed_batch;
    std::uint64_t batch_logical = 0ULL;

    while (idx < small_extents.size() &&
           builder.entry_count() < format::w6::kMaxHfpcEntries) {
      const auto& ext = small_extents[idx];
      const auto app = builder.append_extent(
          ext.object_id, ext.object_generation, ext.logical_offset, ext.payload,
          config_.hfpc_extent_alignment);
      if (!app) {
        if (app.error().code == PortErrc::no_space && !packed_batch.empty()) {
          break;  // Seal current packed stripe and start next container!
        }
        return Result<ColdifyFlushResultV22>::failure(app.error());
      }
      batch_logical += ext.payload.size();
      packed_batch.push_back(ext);
      ++idx;
    }

    const auto fin = builder.finalize();
    if (!fin) return Result<ColdifyFlushResultV22>::failure(fin.error());

    const auto pub = encode_seal_verify_and_publish_stripe(
        HfpxContainerKind::packed_container_hfpc, cid, 1ULL, 0ULL, 0ULL,
        fin.value().stripe_logical_payload, fin.value().packed_index_root,
        fin.value().container);
    if (!pub) return Result<ColdifyFlushResultV22>::failure(pub.error());

    for (const auto& ext : packed_batch) {
      cold_directory_[{ext.object_id, ext.object_generation,
                       ext.logical_offset}] =
          ColdExtentLocator{HfpxContainerKind::packed_container_hfpc, cid, 1ULL,
                            0ULL, fin.value().stripe_logical_payload.size()};
    }
    res.packed_hfpc_stripes.push_back(pub.value());
    res.coldified_logical_bytes += batch_logical;
    counters_.coldified_from_hot_logical_bytes += batch_logical;
    counters_.coldified_stripe_capacity_bytes += stripe_cap;
    counters_.background_coldified_stripes += 1ULL;
  }

  hot_log_latest_.clear();
  overwritten_hot_bytes_ = 0ULL;
  return Result<ColdifyFlushResultV22>::success(std::move(res));
}

Result<Bytes> HotToColdHypercubeCoalescerV22::read_extent(
    const Digest256& object_id, std::uint64_t object_generation,
    std::uint64_t logical_offset, std::uint64_t expected_length) const {
  std::lock_guard<std::mutex> lock(mu_);

  // 1. Check unflushed HOT-Log first.
  const auto hit = hot_log_latest_.find({object_id, logical_offset});
  if (hit != hot_log_latest_.end() &&
      hit->second.object_generation == object_generation) {
    if (hit->second.payload.size() != expected_length) {
      return Result<Bytes>::failure(PortErrc::invalid_argument,
                                    "HOT extent length mismatch");
    }
    return Result<Bytes>::success(hit->second.payload);
  }

  // 2. Check published COLD directory (single-object HFPX or packed HFPC).
  const auto cit =
      cold_directory_.find({object_id, object_generation, logical_offset});
  if (cit == cold_directory_.end()) {
    return Result<Bytes>::failure(PortErrc::not_found,
                                  "extent not found in HOT or COLD directory");
  }

  const auto& cloc = cit->second;
  const auto loc_root = layout_store_.lookup_product_locator_root(
      cloc.stripe_or_container_id, cloc.stripe_generation, cloc.stripe_index);
  if (!loc_root) return Result<Bytes>::failure(loc_root.error());

  // Reconstruct logical stripe payload from systematic coordinates and verify
  // per-shard leaf + stripe logical_content_digest!
  const std::uint32_t d_pos = config_.geometry.data_positions();
  const std::uint32_t b_shard = config_.geometry.shard_bytes();
  Bytes full_systematic(static_cast<std::size_t>(d_pos) * b_shard, 0U);
  for (std::uint32_t di = 0U; di != d_pos; ++di) {
    const std::uint32_t flat =
        config_.geometry.data_index_to_flat_index(di).value();
    const ProductShardAddressV22 addr{
        loc_root.value().layout.cell_uuid, loc_root.value().layout_digest, flat,
        loc_root.value().layout.placement_epoch,
        loc_root.value().layout.allocation_gen};
    const auto sh = layout_store_.read_product_shard(addr);
    if (!sh) return Result<Bytes>::failure(sh.error());
    std::memcpy(full_systematic.data() + static_cast<std::size_t>(di) * b_shard,
                sh.value().data(), b_shard);
  }
  full_systematic.resize(
      static_cast<std::size_t>(loc_root.value().layout.logical_bytes));
  if (format::w6::compute_hfpx_logical_content_digest(full_systematic) !=
      loc_root.value().layout.logical_content_digest) {
    return Result<Bytes>::failure(
        PortErrc::checksum_mismatch,
        "stripe logical_content_digest mismatch on COLD read");
  }

  if (cloc.kind == HfpxContainerKind::single_object) {
    if (full_systematic.size() != expected_length) {
      return Result<Bytes>::failure(PortErrc::invalid_argument,
                                    "single-object COLD length mismatch");
    }
    return Result<Bytes>::success(std::move(full_systematic));
  }

  // Packed HFPC container: verify liveness & per-extent BLAKE3 digest!
  const auto ext = liveness_tracker_.read_and_verify_live_extent(
      cloc.stripe_or_container_id, layout_store_, full_systematic, object_id,
      object_generation, logical_offset);
  if (!ext) return ext;
  if (ext.value().size() != expected_length) {
    return Result<Bytes>::failure(PortErrc::invalid_argument,
                                  "packed HFPC extent length mismatch");
  }
  return ext;
}

void HotToColdHypercubeCoalescerV22::record_gc_and_meta_overhead(
    std::uint64_t gc_bytes, std::uint64_t meta_bytes) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  counters_.gc_reclaim_rewrite_physical_bytes += gc_bytes;
  counters_.metadata_and_receipt_physical_bytes += meta_bytes;
}

Result<LifecycleWaReport>
HotToColdHypercubeCoalescerV22::snapshot_wa_telemetry() const {
  std::lock_guard<std::mutex> lock(mu_);
  return compute_disjoint_lifecycle_wa(
      config_.geometry, config_.durability_policy.hot_replication_r, counters_);
}

std::size_t HotToColdHypercubeCoalescerV22::pending_hot_extent_count()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return hot_log_latest_.size();
}

}  // namespace harnessfs::raid::coldify
