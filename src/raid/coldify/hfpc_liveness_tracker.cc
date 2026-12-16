#include <harnessfs/raid/coldify/hfpc_liveness_tracker.hpp>

#include <utility>

namespace harnessfs::raid::coldify {

namespace {

using format::Byte;
using format::Bytes;
using format::Digest256;
using format::w6::GcProofV21;
using format::w6::HfpxContainerKind;
using format::w6::PackedContainerV22;
using format::w6::ProductStripeLayoutV22;
using platform::ports::PortErrc;
using platform::ports::Result;
using platform::ports::Status;
using platform::ports::w6::PhysicalLayoutEraseRequestV22;
using platform::ports::w6::ProductShardAddressV22;

}  // namespace

Status HfpcSharedStripeLivenessTracker::register_published_hfpc_stripe(
    const geometry::ProductGeometryDescriptor& geometry,
    const ProductStripeLayoutV22& published_layout,
    const Digest256& layout_digest, const PackedContainerV22& container) {
  if (published_layout.container_kind !=
          HfpxContainerKind::packed_container_hfpc ||
      published_layout.object_or_container_id != container.container_id ||
      container.entries.empty()) {
    return Status::failure(
        PortErrc::invalid_argument,
        "register_published_hfpc_stripe requires non-empty HFPC container");
  }
  const auto exp_ldig =
      format::w6::compute_hfpx_layout_digest(published_layout);
  const auto exp_proot = format::w6::compute_hfpx_packed_index_root(
      container.entries, container.stripe_capacity_bytes);
  if (!exp_ldig || exp_ldig.value() != layout_digest || !exp_proot ||
      exp_proot.value() != published_layout.packed_index_root) {
    return Status::failure(
        PortErrc::checksum_mismatch,
        "HFPC layout_digest or packed_index_root mismatch on registration");
  }

  std::lock_guard<std::mutex> lock(mu_);
  if (by_container_.find(container.container_id) != by_container_.end()) {
    return Status::failure(PortErrc::already_exists,
                           "HFPC container_id already registered");
  }

  TrackedPackedStripe st{};
  st.geometry = geometry;
  st.layout = published_layout;
  st.layout_digest = layout_digest;
  st.container = container;
  for (const auto& e : container.entries) {
    st.live_extents.insert(
        {e.object_id, e.object_generation, e.logical_offset});
  }
  by_container_.emplace(container.container_id, std::move(st));
  return Status::success();
}

Status HfpcSharedStripeLivenessTracker::mark_extent_unreferenced(
    const Digest256& container_id, const Digest256& object_id,
    std::uint64_t object_generation, std::uint64_t logical_offset) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = by_container_.find(container_id);
  if (it == by_container_.end()) {
    return Status::failure(PortErrc::not_found, "HFPC container_id not found");
  }
  const ExtentKeyV22 key{object_id, object_generation, logical_offset};
  if (it->second.retired_extents.find(key) != it->second.retired_extents.end()) {
    return Status::success();  // Idempotent retirement of an already-retired extent.
  }
  const auto lit = it->second.live_extents.find(key);
  if (lit == it->second.live_extents.end()) {
    return Status::failure(PortErrc::not_found,
                           "extent key not present in HFPC container");
  }
  it->second.live_extents.erase(lit);
  it->second.retired_extents.insert(key);
  return Status::success();
}

Result<SharedHfpcStripeLivenessStatus>
HfpcSharedStripeLivenessTracker::query_liveness(
    const Digest256& container_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = by_container_.find(container_id);
  if (it == by_container_.end()) {
    return Result<SharedHfpcStripeLivenessStatus>::failure(
        PortErrc::not_found, "HFPC container_id not found");
  }
  SharedHfpcStripeLivenessStatus out{};
  out.container_id = container_id;
  out.layout_digest = it->second.layout_digest;
  out.total_packed_extents = it->second.container.entries.size();
  out.live_extent_count = it->second.live_extents.size();
  out.retired_extent_count = it->second.retired_extents.size();
  out.physically_retired = it->second.physically_retired;
  out.eligible_for_physical_retirement =
      !it->second.physically_retired && it->second.live_extents.empty();
  return Result<SharedHfpcStripeLivenessStatus>::success(out);
}

Result<Bytes> HfpcSharedStripeLivenessTracker::read_and_verify_live_extent(
    const Digest256& container_id,
    const layout::PagedProductLayoutStoreV22& store,
    std::span<const Byte> decoded_stripe_logical_payload,
    const Digest256& object_id, std::uint64_t object_generation,
    std::uint64_t logical_offset) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = by_container_.find(container_id);
  if (it == by_container_.end()) {
    return Result<Bytes>::failure(PortErrc::not_found,
                                  "HFPC container_id not tracked");
  }
  if (it->second.physically_retired) {
    return Result<Bytes>::failure(PortErrc::not_found,
                                  "HFPC shared stripe already physically retired");
  }
  const ExtentKeyV22 key{object_id, object_generation, logical_offset};
  if (it->second.live_extents.find(key) == it->second.live_extents.end()) {
    return Result<Bytes>::failure(
        PortErrc::not_found,
        "requested HFPC extent has already been tombstoned/overwritten");
  }

  const auto persisted = store.read_packed_container(container_id);
  if (!persisted) return Result<Bytes>::failure(persisted.error());

  return layout::extract_verified_hfpc_extent(
      persisted.value(), it->second.layout.packed_index_root,
      decoded_stripe_logical_payload, object_id, object_generation,
      logical_offset);
}

Status HfpcSharedStripeLivenessTracker::retire_unreferenced_hfpc_stripe(
    const Digest256& container_id, layout::PagedProductLayoutStoreV22& store,
    const GcProofV21& physical_layout_gc_proof_v21) {
  std::unique_lock<std::mutex> lock(mu_);
  const auto it = by_container_.find(container_id);
  if (it == by_container_.end()) {
    return Status::failure(PortErrc::not_found, "HFPC container_id not found");
  }
  if (it->second.physically_retired) {
    return Status::success();
  }
  // V22-GRILL-R2-12: NEVER physically retire a shared HFPC stripe while ANY
  // packed extent remains live!
  if (!it->second.live_extents.empty()) {
    return Status::failure(
        PortErrc::already_exists,
        "cannot physically retire shared HFPC stripe while live extents remain");
  }

  const auto layout_copy = it->second.layout;
  const auto ldig_copy = it->second.layout_digest;
  const std::uint32_t n_c = it->second.geometry.total_positions();
  lock.unlock();

  // Erase all N_c physical shards strictly via HFGP v2.1 purpose_tag=6!
  for (std::uint32_t f = 0U; f != n_c; ++f) {
    const ProductShardAddressV22 addr{
        layout_copy.cell_uuid, ldig_copy, f, layout_copy.placement_epoch,
        layout_copy.allocation_gen};
    const auto st = store.erase_physical_layout(
        PhysicalLayoutEraseRequestV22{addr, physical_layout_gc_proof_v21});
    if (!st.ok()) return st;
  }

  lock.lock();
  by_container_[container_id].physically_retired = true;
  return Status::success();
}

}  // namespace harnessfs::raid::coldify
