#include <harnessfs/raid/layout/packed_container.hpp>

#include <harnessfs/raid/geometry/checked_math.hpp>

#include <cstring>
#include <utility>

namespace harnessfs::raid::layout {

namespace {

using format::Byte;
using format::Bytes;
using format::Digest256;
using format::w6::HfpcExtentEntryV22;
using format::w6::PackedContainerV22;
using platform::ports::PortErrc;
using platform::ports::Result;

}  // namespace

HfpcPackedContainerBuilderV22::HfpcPackedContainerBuilderV22(
    const Digest256& container_id, std::uint64_t stripe_capacity_bytes)
    : container_id_(container_id),
      stripe_capacity_bytes_(stripe_capacity_bytes) {}

Result<HfpcExtentEntryV22> HfpcPackedContainerBuilderV22::append_extent(
    const Digest256& object_id, std::uint64_t object_generation,
    std::uint64_t logical_offset, std::span<const Byte> extent_bytes,
    std::uint64_t alignment) {
  if (format::detail::all_zero(container_id_) || stripe_capacity_bytes_ == 0ULL) {
    return Result<HfpcExtentEntryV22>::failure(
        PortErrc::invalid_argument, "invalid HFPC container_id or capacity");
  }
  if (format::detail::all_zero(object_id) || object_generation == 0ULL ||
      extent_bytes.empty() || alignment == 0ULL) {
    return Result<HfpcExtentEntryV22>::failure(
        PortErrc::invalid_argument,
        "HFPC extent requires non-zero object_id, generation, and length");
  }
  if (entries_.size() >= format::w6::kMaxHfpcEntries) {
    return Result<HfpcExtentEntryV22>::failure(
        PortErrc::no_space, "HFPC container reached kMaxHfpcEntries (10922)");
  }
  if (!geometry::checked_add_u64(logical_offset, extent_bytes.size())) {
    return Result<HfpcExtentEntryV22>::failure(
        PortErrc::invalid_argument, "HFPC extent logical_offset + length overflow");
  }
  for (const auto& existing : entries_) {
    if (existing.object_id == object_id &&
        existing.object_generation == object_generation &&
        existing.logical_offset == logical_offset) {
      return Result<HfpcExtentEntryV22>::failure(
          PortErrc::already_exists, "duplicate extent key in HFPC container");
    }
  }

  const std::uint64_t cur_off = stripe_payload_.size();
  const std::uint64_t rem = cur_off % alignment;
  const std::uint64_t pad = (rem == 0ULL) ? 0ULL : (alignment - rem);
  const auto aligned_off = geometry::checked_add_u64(cur_off, pad);
  if (!aligned_off) {
    return Result<HfpcExtentEntryV22>::failure(PortErrc::no_space,
                                               "HFPC stripe offset overflow");
  }
  const auto stripe_end =
      geometry::checked_add_u64(*aligned_off, extent_bytes.size());
  if (!stripe_end || *stripe_end > stripe_capacity_bytes_) {
    return Result<HfpcExtentEntryV22>::failure(
        PortErrc::no_space,
        "HFPC extent exceeds stripe_capacity_bytes (D * B_shard)");
  }

  stripe_payload_.resize(static_cast<std::size_t>(*stripe_end), 0U);
  std::memcpy(stripe_payload_.data() + static_cast<std::size_t>(*aligned_off),
              extent_bytes.data(), extent_bytes.size());

  HfpcExtentEntryV22 entry{};
  entry.object_id = object_id;
  entry.object_generation = object_generation;
  entry.logical_offset = logical_offset;
  entry.logical_bytes = extent_bytes.size();
  entry.stripe_offset = *aligned_off;
  entry.extent_digest =
      format::w6::compute_hfpx_logical_content_digest(extent_bytes);
  entries_.push_back(entry);
  return Result<HfpcExtentEntryV22>::success(entry);
}

Result<PackedContainerBuildOutputV22>
HfpcPackedContainerBuilderV22::finalize() const {
  if (entries_.empty() || format::detail::all_zero(container_id_) ||
      stripe_capacity_bytes_ == 0ULL) {
    return Result<PackedContainerBuildOutputV22>::failure(
        PortErrc::invalid_argument, "cannot finalize empty HFPC container");
  }
  PackedContainerV22 container{};
  container.version = format::w6::kProductRaidV22Version;
  container.container_id = container_id_;
  container.stripe_capacity_bytes = stripe_capacity_bytes_;
  container.entries = entries_;

  const auto root = format::w6::compute_hfpx_packed_index_root(
      container.entries, container.stripe_capacity_bytes);
  if (!root) {
    return Result<PackedContainerBuildOutputV22>::failure(
        PortErrc::corrupt_data, "HFPC packed_index_root validation failed");
  }
  const auto frame = format::w6::encode_hfpc_v22(container);
  if (!frame) {
    return Result<PackedContainerBuildOutputV22>::failure(
        PortErrc::corrupt_data, "HFPC frame serialization failed");
  }

  PackedContainerBuildOutputV22 out{};
  out.container = std::move(container);
  out.packed_index_root = root.value();
  out.stripe_logical_payload = stripe_payload_;
  out.logical_content_digest =
      format::w6::compute_hfpx_logical_content_digest(stripe_payload_);
  out.encoded_hfpc_frame = frame.value();
  return Result<PackedContainerBuildOutputV22>::success(std::move(out));
}

Result<HfpcExtentEntryV22> resolve_hfpc_extent_entry(
    const PackedContainerV22& container, const Digest256& object_id,
    std::uint64_t object_generation, std::uint64_t logical_offset) {
  const auto root = format::w6::compute_hfpx_packed_index_root(
      container.entries, container.stripe_capacity_bytes);
  if (!root) {
    return Result<HfpcExtentEntryV22>::failure(
        PortErrc::corrupt_data, "noncanonical or corrupt HFPC extent table");
  }
  for (const auto& entry : container.entries) {
    if (entry.object_id == object_id &&
        entry.object_generation == object_generation &&
        entry.logical_offset == logical_offset) {
      return Result<HfpcExtentEntryV22>::success(entry);
    }
  }
  return Result<HfpcExtentEntryV22>::failure(
      PortErrc::not_found, "packed extent not found in HFPC container");
}

Result<Bytes> extract_verified_hfpc_extent(
    const PackedContainerV22& container,
    const Digest256& expected_packed_index_root,
    std::span<const Byte> stripe_logical_payload, const Digest256& object_id,
    std::uint64_t object_generation, std::uint64_t logical_offset) {
  const auto root = format::w6::compute_hfpx_packed_index_root(
      container.entries, container.stripe_capacity_bytes);
  if (!root || root.value() != expected_packed_index_root) {
    return Result<Bytes>::failure(
        PortErrc::checksum_mismatch,
        "HFPC container table does not match HFPX packed_index_root");
  }
  const auto entry_res = resolve_hfpc_extent_entry(
      container, object_id, object_generation, logical_offset);
  if (!entry_res) {
    return Result<Bytes>::failure(entry_res.error());
  }
  const auto& e = entry_res.value();
  const auto end_off = geometry::checked_add_u64(e.stripe_offset, e.logical_bytes);
  if (!end_off || *end_off > stripe_logical_payload.size()) {
    return Result<Bytes>::failure(
        PortErrc::corrupt_data,
        "HFPC extent stripe_offset + logical_bytes exceeds stripe payload");
  }
  const auto slice = stripe_logical_payload.subspan(
      static_cast<std::size_t>(e.stripe_offset),
      static_cast<std::size_t>(e.logical_bytes));
  if (format::w6::compute_hfpx_logical_content_digest(slice) !=
      e.extent_digest) {
    return Result<Bytes>::failure(
        PortErrc::checksum_mismatch,
        "extracted HFPC extent failed per-extent BLAKE3 digest verification");
  }
  return Result<Bytes>::success(Bytes(slice.begin(), slice.end()));
}

}  // namespace harnessfs::raid::layout
