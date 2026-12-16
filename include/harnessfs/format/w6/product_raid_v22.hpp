#pragma once

#include <harnessfs/format/w6/feature_and_opcodes.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace harnessfs::format::w6 {

inline constexpr std::array<Byte, 4> kHfprMagic{'H', 'F', 'P', 'R'};
inline constexpr std::array<Byte, 4> kHfpxMagic{'H', 'F', 'P', 'X'};
inline constexpr std::array<Byte, 4> kHfpcMagic{'H', 'F', 'P', 'C'};
inline constexpr std::array<Byte, 4> kHfwrMagic{'H', 'F', 'W', 'R'};
inline constexpr std::array<Byte, 4> kHfptMagic{'H', 'F', 'P', 'T'};

inline constexpr SchemaVersion kProductRaidV22Version{2, 2};
inline constexpr std::size_t kMaxProductDimensions = 6;

inline constexpr std::string_view kHfprV22Domain = domain_tag("HFPR-v2.2");
inline constexpr std::string_view kHfpxV22Domain = domain_tag("HFPX-v2.2");
inline constexpr std::string_view kHfpxDataV22Domain = domain_tag("HFPX-DATA-v2.2");
inline constexpr std::string_view kHfpxShardV22Domain = domain_tag("HFPX-SHARD-v2.2");
inline constexpr std::string_view kHfpxNodeV22Domain = domain_tag("HFPX-NODE-v2.2");
inline constexpr std::string_view kHfsDomainPathV22Domain = domain_tag("HFS-DOMAIN-PATH-v2.2");
inline constexpr std::string_view kHfpxPlaceV22Domain = domain_tag("HFPX-PLACE-v2.2");
inline constexpr std::string_view kHfpxPnodeV22Domain = domain_tag("HFPX-PNODE-v2.2");
inline constexpr std::string_view kHfsRosterRootV22Domain = domain_tag("HFS-ROSTER-ROOT-v2.2");
inline constexpr std::string_view kHfsRosterPageV22Domain = domain_tag("HFS-ROSTER-PAGE-v2.2");
inline constexpr std::string_view kHfpxPackV22Domain = domain_tag("HFPX-PACK-v2.2");
inline constexpr std::string_view kHfwrV22Domain = domain_tag("HFWR-v2.2");
inline constexpr std::string_view kHfwrRootV22Domain = domain_tag("HFWR-ROOT-v2.2");
inline constexpr std::string_view kHfptV22Domain = domain_tag("HFPT-v2.2");
inline constexpr std::string_view kHfptCovV22Domain = domain_tag("HFPT-COV-v2.2");

// 1. HFPR v2.2 (36 B payload / 52 B framed)
inline constexpr std::size_t kHfprV22PayloadSize = 36;
inline constexpr std::size_t kHfprV22FrameSize = 52;

struct HfprV22Wire {
  WireLe64 required_features;
  WireU8 dimensions, field_id, matrix_id, order_id;
  std::array<Byte, 6> axis_bits, axis_parity;
  WireLe32 shard_bytes, data_positions, total_positions;
};
static_assert(std::is_standard_layout_v<HfprV22Wire> && sizeof(HfprV22Wire) == kHfprV22PayloadSize);
static_assert(offsetof(HfprV22Wire, required_features) == 0 && offsetof(HfprV22Wire, dimensions) == 8);
static_assert(offsetof(HfprV22Wire, field_id) == 9 && offsetof(HfprV22Wire, matrix_id) == 10 && offsetof(HfprV22Wire, order_id) == 11);
static_assert(offsetof(HfprV22Wire, axis_bits) == 12 && offsetof(HfprV22Wire, axis_parity) == 18 && offsetof(HfprV22Wire, shard_bytes) == 24);
static_assert(offsetof(HfprV22Wire, data_positions) == 28 && offsetof(HfprV22Wire, total_positions) == 32);

struct ProductRaidGeometryV22 {
  SchemaVersion version{kProductRaidV22Version};
  std::uint64_t required_features{kProductOnlyMask};
  std::uint8_t dimensions{1}, field_id{1}, matrix_id{1}, order_id{1};
  std::array<std::uint8_t, kMaxProductDimensions> axis_bits{}, axis_parity{};
  std::uint32_t shard_bytes{65536}, data_positions{}, total_positions{};
  friend bool operator==(const ProductRaidGeometryV22&, const ProductRaidGeometryV22&) = default;
};

[[nodiscard]] inline constexpr bool is_admissible_shard_bytes(std::uint32_t b_shard) noexcept {
  return b_shard == 4096U || b_shard == 16384U || b_shard == 65536U || b_shard == 262144U ||
         b_shard == 1048576U || b_shard == 4194304U || b_shard == 16777216U;
}
[[nodiscard]] inline constexpr bool is_replication_axis(std::uint8_t b_i, std::uint8_t p_i) noexcept {
  return b_i == 1U && p_i == 1U;
}

struct DerivedProductMetrics {
  std::uint32_t data_positions{}, total_positions{}, d_min{}, f_any{};
  std::uint16_t r_repair{};
};

[[nodiscard]] inline constexpr Result<DerivedProductMetrics> compute_product_geometry_metrics(const ProductRaidGeometryV22& g) noexcept {
  if (g.dimensions < 1 || g.dimensions > kMaxProductDimensions || g.field_id != 1 || g.matrix_id != 1 || g.order_id != 1 || !is_admissible_shard_bytes(g.shard_bytes))
    return fail_res<DerivedProductMetrics>(FormatErrc::invalid_field, detail::kFramePrefixSize + 8);
  std::uint64_t d_acc = 1, n_acc = 1, dmin_acc = 1;
  std::uint16_t r_min = std::numeric_limits<std::uint16_t>::max();
  for (std::size_t i = 0; i != kMaxProductDimensions; ++i) {
    if (i < g.dimensions) {
      const auto b = g.axis_bits[i], p = g.axis_parity[i];
      if (b < 1 || b > 8 || (p != 1 && p != 2))
        return fail_res<DerivedProductMetrics>(FormatErrc::invalid_field, detail::kFramePrefixSize + 12 + i, i);
      const std::uint16_t s_i = static_cast<std::uint16_t>(1U << b);
      if (s_i <= p) return fail_res<DerivedProductMetrics>(FormatErrc::invalid_field, detail::kFramePrefixSize + 18 + i, i);
      const std::uint16_t k_i = static_cast<std::uint16_t>(s_i - p);
      if ((p == 1 && (k_i < 1 || k_i > 255)) || (p == 2 && (k_i < 2 || k_i > 254)))
        return fail_res<DerivedProductMetrics>(FormatErrc::invalid_field, detail::kFramePrefixSize + 12 + i, k_i);
      if (d_acc > std::numeric_limits<std::uint32_t>::max() / k_i || n_acc > std::numeric_limits<std::uint32_t>::max() / s_i)
        return fail_res<DerivedProductMetrics>(FormatErrc::size_limit, detail::kFramePrefixSize + 28);
      d_acc *= k_i; n_acc *= s_i; dmin_acc *= static_cast<std::uint64_t>(p + 1U);
      if (k_i < r_min) r_min = k_i;
    } else if (g.axis_bits[i] != 0 || g.axis_parity[i] != 0) {
      return fail_res<DerivedProductMetrics>(FormatErrc::noncanonical, detail::kFramePrefixSize + 12 + i, i);
    }
  }
  return Result<DerivedProductMetrics>::success(
      {static_cast<std::uint32_t>(d_acc), static_cast<std::uint32_t>(n_acc), static_cast<std::uint32_t>(dmin_acc), static_cast<std::uint32_t>(dmin_acc - 1U), r_min});
}

[[nodiscard]] inline Result<std::uint32_t> product_data_index(
    const std::array<std::uint16_t, kMaxProductDimensions>& x, const ProductRaidGeometryV22& g) noexcept {
  auto m = compute_product_geometry_metrics(g);
  if (!m) return fail_res<std::uint32_t>(m.error());
  std::uint64_t idx = 0, stride = 1;
  for (std::size_t i = 0; i != kMaxProductDimensions; ++i) {
    if (i < g.dimensions) {
      const std::uint16_t k_i = static_cast<std::uint16_t>((1U << g.axis_bits[i]) - g.axis_parity[i]);
      if (x[i] >= k_i) return fail_res<std::uint32_t>(FormatErrc::invalid_field, i);
      idx += static_cast<std::uint64_t>(x[i]) * stride; stride *= k_i;
    } else if (x[i] != 0) {
      return fail_res<std::uint32_t>(FormatErrc::noncanonical, i);
    }
  }
  return Result<std::uint32_t>::success(static_cast<std::uint32_t>(idx));
}

[[nodiscard]] inline Result<std::uint32_t> product_flat_index(
    const std::array<std::uint16_t, kMaxProductDimensions>& y, const ProductRaidGeometryV22& g) noexcept {
  auto m = compute_product_geometry_metrics(g);
  if (!m) return fail_res<std::uint32_t>(m.error());
  std::uint64_t idx = 0, stride = 1;
  for (std::size_t i = 0; i != kMaxProductDimensions; ++i) {
    if (i < g.dimensions) {
      const std::uint16_t s_i = static_cast<std::uint16_t>(1U << g.axis_bits[i]);
      if (y[i] >= s_i) return fail_res<std::uint32_t>(FormatErrc::invalid_field, i);
      idx += static_cast<std::uint64_t>(y[i]) * stride; stride *= s_i;
    } else if (y[i] != 0) {
      return fail_res<std::uint32_t>(FormatErrc::noncanonical, i);
    }
  }
  return Result<std::uint32_t>::success(static_cast<std::uint32_t>(idx));
}

[[nodiscard]] inline FormatError validate_hfpr_v22(
    const ProductRaidGeometryV22& g, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) noexcept {
  if (const auto err = detail::require_exact_version(g.version, kProductRaidV22Version); err.code != FormatErrc::none) return err;
  if ((g.required_features & kProductOnlyMask) != kProductOnlyMask) return {FormatErrc::unsupported_feature, detail::kFramePrefixSize, g.required_features};
  if (const auto err = validate_feature_lattice(g.required_features, supported_mask, committed_mask, detail::kFramePrefixSize); err.code != FormatErrc::none) return err;
  const auto metrics = compute_product_geometry_metrics(g);
  if (!metrics) return metrics.error();
  if (g.data_positions != metrics.value().data_positions) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 28, metrics.value().data_positions};
  if (g.total_positions != metrics.value().total_positions) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 32, metrics.value().total_positions};
  return {};
}

inline void write_hfpr_v22_payload(Writer& w, const ProductRaidGeometryV22& g) {
  w.u64(g.required_features); w.u8(g.dimensions); w.u8(g.field_id); w.u8(g.matrix_id); w.u8(g.order_id);
  w.fixed(g.axis_bits); w.fixed(g.axis_parity); w.u32(g.shard_bytes); w.u32(g.data_positions); w.u32(g.total_positions);
}

[[nodiscard]] inline Result<Digest256> compute_hfpr_geometry_id(const ProductRaidGeometryV22& g) {
  if (const auto err = validate_hfpr_v22(g); err.code != FormatErrc::none) return fail_res<Digest256>(err);
  Writer w(kHfprV22PayloadSize);
  write_hfpr_v22_payload(w, g);
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfprV22Domain); h.update(w.bytes());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<Bytes> encode_hfpr_v22(
    const ProductRaidGeometryV22& g, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (const auto err = validate_hfpr_v22(g, supported_mask, committed_mask); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  return Result<Bytes>::success(detail::encode_framed_with(kHfprMagic, g.version, kHfprV22PayloadSize, [&](Writer& w) { write_hfpr_v22_payload(w, g); }));
}

[[nodiscard]] inline Result<ProductRaidGeometryV22> decode_hfpr_v22(
    std::span<const Byte> input, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  auto frame = detail::decode_frame(input, kHfprMagic, {2, 2, 2}, kHfprV22PayloadSize);
  if (!frame) return fail_res<ProductRaidGeometryV22>(frame.error());
  if (frame.value().payload.size() != kHfprV22PayloadSize) return fail_res<ProductRaidGeometryV22>(FormatErrc::length_mismatch, 8, frame.value().payload.size());
  ProductRaidGeometryV22 g; g.version = frame.value().version;
  detail::Reader r(frame.value().payload);
  if (!r.u64(g.required_features) || !r.u8(g.dimensions) || !r.u8(g.field_id) || !r.u8(g.matrix_id) || !r.u8(g.order_id) ||
      !r.fixed(g.axis_bits) || !r.fixed(g.axis_parity) || !r.u32(g.shard_bytes) || !r.u32(g.data_positions) || !r.u32(g.total_positions))
    return detail::read_failure<ProductRaidGeometryV22>(r);
  if (const auto err = validate_hfpr_v22(g, supported_mask, committed_mask); err.code != FormatErrc::none) return detail::validation_failure<ProductRaidGeometryV22>(err);
  return Result<ProductRaidGeometryV22>::success(g);
}

// 2. HFPX v2.2 (368 B payload / 384 B framed) & HFPC Packed Container
inline constexpr std::size_t kHfpxV22PayloadSize = 368;
inline constexpr std::size_t kHfpxV22FrameSize = 384;
inline constexpr std::size_t kHfpcHeaderSize = 44;
inline constexpr std::size_t kHfpcEntrySize = 96;
inline constexpr std::size_t kMaxHfpcEntries = 10922;

struct HfpxV22Wire {
  WireLe64 required_features;
  WireUuid16 cluster_uuid;
  WireDigest32 authority_scope_id;
  WireUuid16 cell_uuid;
  WireU8 container_kind;
  std::array<Byte, 7> reserved_zero;
  WireDigest32 object_or_container_id;
  WireLe64 object_generation, stripe_index, logical_offset, logical_bytes;
  WireLe64 authority_epoch, allocation_gen, layout_epoch, placement_epoch;
  WireDigest32 geometry_id, logical_content_digest, packed_index_root;
  WireDigest32 shard_merkle_root, placement_root, membership_root;
};
static_assert(std::is_standard_layout_v<HfpxV22Wire> && sizeof(HfpxV22Wire) == kHfpxV22PayloadSize);
static_assert(offsetof(HfpxV22Wire, required_features) == 0 && offsetof(HfpxV22Wire, cluster_uuid) == 8 && offsetof(HfpxV22Wire, authority_scope_id) == 24);
static_assert(offsetof(HfpxV22Wire, cell_uuid) == 56 && offsetof(HfpxV22Wire, container_kind) == 72 && offsetof(HfpxV22Wire, reserved_zero) == 73);
static_assert(offsetof(HfpxV22Wire, object_or_container_id) == 80 && offsetof(HfpxV22Wire, object_generation) == 112 && offsetof(HfpxV22Wire, stripe_index) == 120);
static_assert(offsetof(HfpxV22Wire, logical_offset) == 128 && offsetof(HfpxV22Wire, logical_bytes) == 136 && offsetof(HfpxV22Wire, authority_epoch) == 144);
static_assert(offsetof(HfpxV22Wire, allocation_gen) == 152 && offsetof(HfpxV22Wire, layout_epoch) == 160 && offsetof(HfpxV22Wire, placement_epoch) == 168);
static_assert(offsetof(HfpxV22Wire, geometry_id) == 176 && offsetof(HfpxV22Wire, logical_content_digest) == 208 && offsetof(HfpxV22Wire, packed_index_root) == 240);
static_assert(offsetof(HfpxV22Wire, shard_merkle_root) == 272 && offsetof(HfpxV22Wire, placement_root) == 304 && offsetof(HfpxV22Wire, membership_root) == 336);

enum class HfpxContainerKind : std::uint8_t { single_object = 1, packed_container_hfpc = 2 };

struct HfpcExtentEntryV22 {
  Digest256 object_id{};
  std::uint64_t object_generation{}, logical_offset{}, logical_bytes{}, stripe_offset{};
  Digest256 extent_digest{};
  friend bool operator==(const HfpcExtentEntryV22&, const HfpcExtentEntryV22&) = default;
};

struct PackedContainerV22 {
  SchemaVersion version{kProductRaidV22Version};
  Digest256 container_id{};
  std::uint64_t stripe_capacity_bytes{};
  std::vector<HfpcExtentEntryV22> entries;
  friend bool operator==(const PackedContainerV22&, const PackedContainerV22&) = default;
};

[[nodiscard]] inline Result<Digest256> compute_hfpx_packed_index_root(
    std::span<const HfpcExtentEntryV22> entries, std::uint64_t max_stripe_bytes = std::numeric_limits<std::uint64_t>::max()) {
  if (entries.empty() || entries.size() > kMaxHfpcEntries) return fail_res<Digest256>(FormatErrc::invalid_field);
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfpxPackV22Domain); h.update_le32(static_cast<std::uint32_t>(entries.size()));
  std::uint64_t prev_end = 0;
  for (std::size_t i = 0; i != entries.size(); ++i) {
    const auto& e = entries[i];
    if (detail::all_zero(e.object_id) || e.object_generation == 0 || e.logical_bytes == 0 || detail::all_zero(e.extent_digest) ||
        e.logical_offset > std::numeric_limits<std::uint64_t>::max() - e.logical_bytes ||
        e.stripe_offset > std::numeric_limits<std::uint64_t>::max() - e.logical_bytes)
      return fail_res<Digest256>(FormatErrc::invalid_field, i);
    const std::uint64_t stripe_end = e.stripe_offset + e.logical_bytes;
    if (stripe_end > max_stripe_bytes || (i != 0 && e.stripe_offset < prev_end)) return fail_res<Digest256>(FormatErrc::noncanonical, i);
    prev_end = stripe_end;
    h.update(e.object_id); h.update_le64(e.object_generation); h.update_le64(e.logical_offset);
    h.update_le64(e.logical_bytes); h.update_le64(e.stripe_offset); h.update(e.extent_digest);
  }
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<Bytes> encode_hfpc_v22(const PackedContainerV22& c) {
  if (const auto err = detail::require_exact_version(c.version, kProductRaidV22Version); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  if (detail::all_zero(c.container_id) || c.stripe_capacity_bytes == 0) return fail_res<Bytes>(FormatErrc::invalid_field, detail::kFramePrefixSize);
  const auto root = compute_hfpx_packed_index_root(c.entries, c.stripe_capacity_bytes);
  if (!root) return fail_res<Bytes>(root.error());
  return Result<Bytes>::success(detail::encode_framed_with(kHfpcMagic, c.version, kHfpcHeaderSize + c.entries.size() * kHfpcEntrySize, [&](Writer& w) {
    w.fixed(c.container_id); w.u64(c.stripe_capacity_bytes); w.u32(static_cast<std::uint32_t>(c.entries.size()));
    for (const auto& e : c.entries) {
      w.fixed(e.object_id); w.u64(e.object_generation); w.u64(e.logical_offset);
      w.u64(e.logical_bytes); w.u64(e.stripe_offset); w.fixed(e.extent_digest);
    }
  }));
}

[[nodiscard]] inline Result<PackedContainerV22> decode_hfpc_v22(std::span<const Byte> input) {
  auto frame = detail::decode_frame(input, kHfpcMagic, {2, 2, 2}, kHfpcHeaderSize + kMaxHfpcEntries * kHfpcEntrySize);
  if (!frame) return fail_res<PackedContainerV22>(frame.error());
  if (frame.value().payload.size() < kHfpcHeaderSize)
    return fail_res<PackedContainerV22>(FormatErrc::truncated, detail::kFramePrefixSize + frame.value().payload.size());
  detail::Reader r(frame.value().payload);
  PackedContainerV22 c; c.version = frame.value().version;
  std::uint32_t count{};
  if (!r.fixed(c.container_id) || !r.u64(c.stripe_capacity_bytes) || !r.u32(count)) return detail::read_failure<PackedContainerV22>(r);
  if (count == 0 || count > kMaxHfpcEntries)
    return fail_res<PackedContainerV22>(count == 0 ? FormatErrc::invalid_field : FormatErrc::size_limit, detail::kFramePrefixSize + 40, count);
  if (r.remaining() != static_cast<std::size_t>(count) * kHfpcEntrySize)
    return fail_res<PackedContainerV22>(FormatErrc::length_mismatch, detail::kFramePrefixSize + 40, count);
  if (detail::all_zero(c.container_id) || c.stripe_capacity_bytes == 0) return fail_res<PackedContainerV22>(FormatErrc::invalid_field, detail::kFramePrefixSize);
  c.entries.reserve(count);
  for (std::uint32_t i = 0; i != count; ++i) {
    HfpcExtentEntryV22 e;
    if (!r.fixed(e.object_id) || !r.u64(e.object_generation) || !r.u64(e.logical_offset) || !r.u64(e.logical_bytes) ||
        !r.u64(e.stripe_offset) || !r.fixed(e.extent_digest))
      return detail::read_failure<PackedContainerV22>(r);
    c.entries.push_back(e);
  }
  const auto root = compute_hfpx_packed_index_root(c.entries, c.stripe_capacity_bytes);
  if (!root) return fail_res<PackedContainerV22>(root.error().code, detail::kFramePrefixSize + kHfpcHeaderSize, root.error().context);
  return Result<PackedContainerV22>::success(std::move(c));
}

[[nodiscard]] inline Digest256 compute_hfpx_logical_content_digest(std::span<const Byte> logical_payload) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfpxDataV22Domain); h.update_le64(logical_payload.size()); h.update(logical_payload);
  return h.finalize();
}
[[nodiscard]] inline Digest256 compute_hfpx_shard_leaf(std::uint32_t flat_index, std::span<const Byte> shard_payload) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfpxShardV22Domain); h.update_le32(flat_index); h.update_le32(static_cast<std::uint32_t>(shard_payload.size())); h.update(shard_payload);
  return h.finalize();
}
[[nodiscard]] inline Digest256 compute_hfpx_merkle_parent(std::uint16_t level, std::uint32_t parent_index, const Digest256& left, const Digest256& right) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfpxNodeV22Domain); h.update_le16(level); h.update_le32(parent_index); h.update(left); h.update(right);
  return h.finalize();
}
[[nodiscard]] inline Digest256 compute_hfs_domain_path_digest(std::span<const std::pair<std::string_view, std::string_view>> hierarchy) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsDomainPathV22Domain);
  for (const auto& [lvl, id] : hierarchy) {
    h.update_le16(static_cast<std::uint16_t>(lvl.size())); h.update(lvl);
    h.update_le16(static_cast<std::uint16_t>(id.size())); h.update(id);
  }
  return h.finalize();
}
[[nodiscard]] inline Digest256 compute_hfpx_placement_leaf(
    std::uint32_t flat_index, std::uint64_t node_id, const Uuid& device_uuid,
    const Uuid& device_incarnation, std::uint64_t key_epoch, const Digest256& domain_path_digest) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfpxPlaceV22Domain); h.update_le32(flat_index); h.update_le64(node_id);
  h.update(device_uuid); h.update(device_incarnation); h.update_le64(key_epoch); h.update(domain_path_digest);
  return h.finalize();
}
[[nodiscard]] inline Digest256 compute_hfpx_placement_parent(std::uint16_t level, std::uint32_t parent_index, const Digest256& left, const Digest256& right) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfpxPnodeV22Domain); h.update_le16(level); h.update_le32(parent_index); h.update(left); h.update(right);
  return h.finalize();
}
[[nodiscard]] inline Digest256 compute_hfs_roster_page_digest(std::span<const Byte> page_bytes) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsRosterPageV22Domain); h.update(page_bytes);
  return h.finalize();
}
[[nodiscard]] inline Digest256 compute_hfs_membership_root(const Uuid& cell_uuid, std::uint64_t roster_epoch, const Digest256& root_page_digest) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsRosterRootV22Domain); h.update(cell_uuid); h.update_le64(roster_epoch); h.update(root_page_digest);
  return h.finalize();
}

struct ProductStripeLayoutV22 {
  SchemaVersion version{kProductRaidV22Version};
  std::uint64_t required_features{kProductOnlyMask};
  Uuid cluster_uuid{};
  Digest256 authority_scope_id{};
  Uuid cell_uuid{};
  HfpxContainerKind container_kind{HfpxContainerKind::single_object};
  std::array<Byte, 7> reserved_zero{};
  Digest256 object_or_container_id{};
  std::uint64_t object_generation{}, stripe_index{}, logical_offset{}, logical_bytes{};
  std::uint64_t authority_epoch{}, allocation_gen{}, layout_epoch{}, placement_epoch{};
  Digest256 geometry_id{}, logical_content_digest{}, packed_index_root{};
  Digest256 shard_merkle_root{}, placement_root{}, membership_root{};
  friend bool operator==(const ProductStripeLayoutV22&, const ProductStripeLayoutV22&) = default;
};

[[nodiscard]] inline FormatError validate_hfpx_v22(
    const ProductStripeLayoutV22& x, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) noexcept {
  if (const auto err = detail::require_exact_version(x.version, kProductRaidV22Version); err.code != FormatErrc::none) return err;
  if ((x.required_features & kProductOnlyMask) != kProductOnlyMask) return {FormatErrc::unsupported_feature, detail::kFramePrefixSize, x.required_features};
  if (const auto err = validate_feature_lattice(x.required_features, supported_mask, committed_mask, detail::kFramePrefixSize); err.code != FormatErrc::none) return err;
  if (!detail::all_zero(x.reserved_zero)) return {FormatErrc::noncanonical, detail::kFramePrefixSize + 73};
  const auto kind = static_cast<std::uint8_t>(x.container_kind);
  if (kind != 1U && kind != 2U) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 72, kind};
  if (x.container_kind == HfpxContainerKind::single_object && !detail::all_zero(x.packed_index_root))
    return {FormatErrc::noncanonical, detail::kFramePrefixSize + 240};
  if (x.container_kind == HfpxContainerKind::packed_container_hfpc && detail::all_zero(x.packed_index_root))
    return {FormatErrc::invalid_field, detail::kFramePrefixSize + 240};
  if (detail::all_zero(x.cluster_uuid) || detail::all_zero(x.authority_scope_id) || detail::all_zero(x.cell_uuid) ||
      detail::all_zero(x.object_or_container_id) || x.object_generation == 0 || x.logical_bytes == 0 ||
      x.logical_offset > std::numeric_limits<std::uint64_t>::max() - x.logical_bytes ||
      x.authority_epoch == 0 || x.allocation_gen == 0 || x.layout_epoch == 0 || x.placement_epoch == 0 ||
      detail::all_zero(x.geometry_id) || detail::all_zero(x.logical_content_digest) ||
      detail::all_zero(x.shard_merkle_root) || detail::all_zero(x.placement_root) || detail::all_zero(x.membership_root))
    return {FormatErrc::invalid_field, detail::kFramePrefixSize};
  return {};
}

[[nodiscard]] inline FormatError validate_hfpx_against_geometry(const ProductStripeLayoutV22& x, const ProductRaidGeometryV22& g) {
  if (const auto err = validate_hfpx_v22(x); err.code != FormatErrc::none) return err;
  const auto gid = compute_hfpr_geometry_id(g);
  if (!gid) return gid.error();
  if (x.geometry_id != gid.value()) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 176};
  return x.logical_bytes > static_cast<std::uint64_t>(g.data_positions) * g.shard_bytes
             ? FormatError{FormatErrc::size_limit, detail::kFramePrefixSize + 136, x.logical_bytes}
             : FormatError{};
}

inline void write_hfpx_v22_payload(Writer& w, const ProductStripeLayoutV22& x) {
  w.u64(x.required_features); w.fixed(x.cluster_uuid); w.fixed(x.authority_scope_id); w.fixed(x.cell_uuid);
  w.u8(static_cast<Byte>(x.container_kind)); w.fixed(x.reserved_zero); w.fixed(x.object_or_container_id);
  w.u64(x.object_generation); w.u64(x.stripe_index); w.u64(x.logical_offset); w.u64(x.logical_bytes);
  w.u64(x.authority_epoch); w.u64(x.allocation_gen); w.u64(x.layout_epoch); w.u64(x.placement_epoch);
  w.fixed(x.geometry_id); w.fixed(x.logical_content_digest); w.fixed(x.packed_index_root);
  w.fixed(x.shard_merkle_root); w.fixed(x.placement_root); w.fixed(x.membership_root);
}

[[nodiscard]] inline Result<Digest256> compute_hfpx_layout_digest(const ProductStripeLayoutV22& x) {
  if (const auto err = validate_hfpx_v22(x); err.code != FormatErrc::none) return fail_res<Digest256>(err);
  Writer w(kHfpxV22PayloadSize);
  write_hfpx_v22_payload(w, x);
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfpxV22Domain); h.update(w.bytes());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<Bytes> encode_hfpx_v22(
    const ProductStripeLayoutV22& x, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (const auto err = validate_hfpx_v22(x, supported_mask, committed_mask); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  return Result<Bytes>::success(detail::encode_framed_with(kHfpxMagic, x.version, kHfpxV22PayloadSize, [&](Writer& w) { write_hfpx_v22_payload(w, x); }));
}

[[nodiscard]] inline Result<ProductStripeLayoutV22> decode_hfpx_v22(
    std::span<const Byte> input, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  auto frame = detail::decode_frame(input, kHfpxMagic, {2, 2, 2}, kHfpxV22PayloadSize);
  if (!frame) return fail_res<ProductStripeLayoutV22>(frame.error());
  if (frame.value().payload.size() != kHfpxV22PayloadSize)
    return fail_res<ProductStripeLayoutV22>(FormatErrc::length_mismatch, 8, frame.value().payload.size());
  ProductStripeLayoutV22 x; x.version = frame.value().version;
  detail::Reader r(frame.value().payload);
  Byte ckind{};
  if (!r.u64(x.required_features) || !r.fixed(x.cluster_uuid) || !r.fixed(x.authority_scope_id) || !r.fixed(x.cell_uuid) ||
      !r.u8(ckind) || !r.fixed(x.reserved_zero) || !r.fixed(x.object_or_container_id) || !r.u64(x.object_generation) ||
      !r.u64(x.stripe_index) || !r.u64(x.logical_offset) || !r.u64(x.logical_bytes) || !r.u64(x.authority_epoch) ||
      !r.u64(x.allocation_gen) || !r.u64(x.layout_epoch) || !r.u64(x.placement_epoch) || !r.fixed(x.geometry_id) ||
      !r.fixed(x.logical_content_digest) || !r.fixed(x.packed_index_root) || !r.fixed(x.shard_merkle_root) ||
      !r.fixed(x.placement_root) || !r.fixed(x.membership_root))
    return detail::read_failure<ProductStripeLayoutV22>(r);
  x.container_kind = static_cast<HfpxContainerKind>(ckind);
  if (const auto err = validate_hfpx_v22(x, supported_mask, committed_mask); err.code != FormatErrc::none)
    return detail::validation_failure<ProductStripeLayoutV22>(err);
  return Result<ProductStripeLayoutV22>::success(x);
}

// 3. HFWR v2.2 (260 B payload / 276 B framed, strictly major=2, minor=2)
inline constexpr std::size_t kHfwrV22SignedPrefixSize = 196;
inline constexpr std::size_t kHfwrV22PayloadSize = 260;
inline constexpr std::size_t kHfwrV22FrameSize = 276;

struct HfwrV22Wire {
  WireLe64 required_features;
  WireUuid16 cluster_uuid;
  WireDigest32 authority_scope_id;
  WireUuid16 cell_uuid;
  WireDigest32 layout_digest;
  WireLe64 placement_epoch;
  WireLe32 flat_index;
  std::array<Byte, 12> axis_coordinates;
  WireLe32 shard_bytes;
  WireDigest32 shard_leaf_digest;
  WireUuid16 device_incarnation;
  WireLe64 signer_node_id, signer_key_epoch;
  WireSig64 ed25519_signature;
};
static_assert(std::is_standard_layout_v<HfwrV22Wire> && sizeof(HfwrV22Wire) == kHfwrV22PayloadSize);
static_assert(offsetof(HfwrV22Wire, required_features) == 0 && offsetof(HfwrV22Wire, cluster_uuid) == 8 && offsetof(HfwrV22Wire, authority_scope_id) == 24);
static_assert(offsetof(HfwrV22Wire, cell_uuid) == 56 && offsetof(HfwrV22Wire, layout_digest) == 72 && offsetof(HfwrV22Wire, placement_epoch) == 104);
static_assert(offsetof(HfwrV22Wire, flat_index) == 112 && offsetof(HfwrV22Wire, axis_coordinates) == 116 && offsetof(HfwrV22Wire, shard_bytes) == 128);
static_assert(offsetof(HfwrV22Wire, shard_leaf_digest) == 132 && offsetof(HfwrV22Wire, device_incarnation) == 164 && offsetof(HfwrV22Wire, signer_node_id) == 180);
static_assert(offsetof(HfwrV22Wire, signer_key_epoch) == 188 && offsetof(HfwrV22Wire, ed25519_signature) == 196);

struct ProductWriteReceiptV22 {
  SchemaVersion version{kProductRaidV22Version};
  std::uint64_t required_features{kProductOnlyMask};
  Uuid cluster_uuid{};
  Digest256 authority_scope_id{};
  Uuid cell_uuid{};
  Digest256 layout_digest{};
  std::uint64_t placement_epoch{};
  std::uint32_t flat_index{};
  std::array<std::uint16_t, kMaxProductDimensions> axis_coordinates{};
  std::uint32_t shard_bytes{65536};
  Digest256 shard_leaf_digest{};
  Uuid device_incarnation{};
  std::uint64_t signer_node_id{}, signer_key_epoch{};
  Signature512 ed25519_signature{};
  friend bool operator==(const ProductWriteReceiptV22&, const ProductWriteReceiptV22&) = default;
};

[[nodiscard]] inline FormatError validate_hfwr_v22_body(
    const ProductWriteReceiptV22& r, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) noexcept {
  if (r.version.major == 2 && r.version.minor == 1) return {FormatErrc::unsupported_feature, 4, detail::packed_version(r.version)};
  if (const auto err = detail::require_exact_version(r.version, kProductRaidV22Version); err.code != FormatErrc::none) return err;
  if ((r.required_features & kProductOnlyMask) != kProductOnlyMask) return {FormatErrc::unsupported_feature, detail::kFramePrefixSize, r.required_features};
  if (const auto err = validate_feature_lattice(r.required_features, supported_mask, committed_mask, detail::kFramePrefixSize); err.code != FormatErrc::none) return err;
  if (detail::all_zero(r.cluster_uuid) || detail::all_zero(r.authority_scope_id) || detail::all_zero(r.cell_uuid) ||
      detail::all_zero(r.layout_digest) || r.placement_epoch == 0 || !is_admissible_shard_bytes(r.shard_bytes) ||
      detail::all_zero(r.shard_leaf_digest) || detail::all_zero(r.device_incarnation) ||
      r.signer_node_id == 0 || r.signer_key_epoch == 0)
    return {FormatErrc::invalid_field, detail::kFramePrefixSize};
  for (const auto coord : r.axis_coordinates)
    if (coord >= 256U) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 116, coord};
  return {};
}

inline void write_hfwr_v22_prefix(Writer& w, const ProductWriteReceiptV22& r) {
  w.u64(r.required_features); w.fixed(r.cluster_uuid); w.fixed(r.authority_scope_id); w.fixed(r.cell_uuid);
  w.fixed(r.layout_digest); w.u64(r.placement_epoch); w.u32(r.flat_index);
  for (const auto coord : r.axis_coordinates) w.u16(coord);
  w.u32(r.shard_bytes); w.fixed(r.shard_leaf_digest); w.fixed(r.device_incarnation);
  w.u64(r.signer_node_id); w.u64(r.signer_key_epoch);
}

[[nodiscard]] inline Result<Digest256> hfwr_v22_signing_digest(const ProductWriteReceiptV22& r) {
  if (const auto err = validate_hfwr_v22_body(r); err.code != FormatErrc::none) return fail_res<Digest256>(err);
  Writer w(kHfwrV22SignedPrefixSize);
  write_hfwr_v22_prefix(w, r);
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfwrV22Domain); h.update(w.bytes());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<ProductWriteReceiptV22> sign_hfwr_v22(ProductWriteReceiptV22 r, std::span<const Byte, 32> ed25519_seed) {
  const auto digest = hfwr_v22_signing_digest(r);
  if (!digest) return fail_res<ProductWriteReceiptV22>(digest.error());
  const auto sig = harnessfs::platform::crypto::ed25519_sign(ed25519_seed, std::span<const Byte>(digest.value()));
  if (!sig) return fail_res<ProductWriteReceiptV22>(FormatErrc::invalid_field, detail::kFramePrefixSize + 196);
  r.ed25519_signature = sig.value();
  return Result<ProductWriteReceiptV22>::success(r);
}

[[nodiscard]] inline bool verify_hfwr_v22_signature(const ProductWriteReceiptV22& r, std::span<const Byte, 32> public_key) {
  if (detail::all_zero(r.ed25519_signature)) return false;
  const auto digest = hfwr_v22_signing_digest(r);
  return digest.has_value() && harnessfs::platform::crypto::ed25519_verify(public_key, std::span<const Byte>(digest.value()), r.ed25519_signature);
}

[[nodiscard]] inline FormatError validate_hfwr_against_layout(
    const ProductWriteReceiptV22& r, const ProductRaidGeometryV22& g, const ProductStripeLayoutV22& x) {
  if (const auto err = validate_hfwr_v22_body(r); err.code != FormatErrc::none) return err;
  const auto ldigest = compute_hfpx_layout_digest(x);
  if (!ldigest) return ldigest.error();
  const auto flat = product_flat_index(r.axis_coordinates, g);
  if (!flat) return flat.error();
  if (r.flat_index != flat.value()) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 112, flat.value()};
  if (r.shard_bytes != g.shard_bytes || r.layout_digest != ldigest.value() || r.cluster_uuid != x.cluster_uuid ||
      r.authority_scope_id != x.authority_scope_id || r.cell_uuid != x.cell_uuid || r.placement_epoch != x.placement_epoch)
    return {FormatErrc::invalid_field, detail::kFramePrefixSize + 72};
  return {};
}

[[nodiscard]] inline Digest256 compute_hfwr_receipt_merkle_root(
    const Digest256& layout_digest, std::uint32_t total_positions, const Digest256& receipts_binary_tree_root) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfwrRootV22Domain); h.update(layout_digest); h.update_le32(total_positions); h.update(receipts_binary_tree_root);
  return h.finalize();
}

[[nodiscard]] inline Result<Bytes> encode_hfwr_v22(
    const ProductWriteReceiptV22& r, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (const auto err = validate_hfwr_v22_body(r, supported_mask, committed_mask); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  if (detail::all_zero(r.ed25519_signature)) return fail_res<Bytes>(FormatErrc::invalid_field, detail::kFramePrefixSize + 196);
  return Result<Bytes>::success(detail::encode_framed_with(kHfwrMagic, r.version, kHfwrV22PayloadSize, [&](Writer& w) {
    write_hfwr_v22_prefix(w, r); w.fixed(r.ed25519_signature);
  }));
}

[[nodiscard]] inline Result<ProductWriteReceiptV22> decode_hfwr_v22(
    std::span<const Byte> input, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (input.size() >= 8 && input[0] == 'H' && input[1] == 'F' && input[2] == 'W' && input[3] == 'R' &&
      detail::read_u16(input, 4) == 2 && detail::read_u16(input, 6) == 1)
    return fail_res<ProductWriteReceiptV22>(FormatErrc::unsupported_feature, 4, (2ULL << 16U) | 1ULL);
  auto frame = detail::decode_frame(input, kHfwrMagic, {2, 2, 2}, kHfwrV22PayloadSize);
  if (!frame) return fail_res<ProductWriteReceiptV22>(frame.error());
  if (frame.value().payload.size() != kHfwrV22PayloadSize)
    return fail_res<ProductWriteReceiptV22>(FormatErrc::length_mismatch, 8, frame.value().payload.size());
  ProductWriteReceiptV22 out; out.version = frame.value().version;
  detail::Reader rd(frame.value().payload);
  if (!rd.u64(out.required_features) || !rd.fixed(out.cluster_uuid) || !rd.fixed(out.authority_scope_id) ||
      !rd.fixed(out.cell_uuid) || !rd.fixed(out.layout_digest) || !rd.u64(out.placement_epoch) || !rd.u32(out.flat_index))
    return detail::read_failure<ProductWriteReceiptV22>(rd);
  for (auto& c : out.axis_coordinates)
    if (!rd.u16(c)) return detail::read_failure<ProductWriteReceiptV22>(rd);
  if (!rd.u32(out.shard_bytes) || !rd.fixed(out.shard_leaf_digest) || !rd.fixed(out.device_incarnation) ||
      !rd.u64(out.signer_node_id) || !rd.u64(out.signer_key_epoch) || !rd.fixed(out.ed25519_signature))
    return detail::read_failure<ProductWriteReceiptV22>(rd);
  if (const auto err = validate_hfwr_v22_body(out, supported_mask, committed_mask); err.code != FormatErrc::none)
    return detail::validation_failure<ProductWriteReceiptV22>(err);
  if (detail::all_zero(out.ed25519_signature)) return fail_res<ProductWriteReceiptV22>(FormatErrc::invalid_field, detail::kFramePrefixSize + 196);
  return Result<ProductWriteReceiptV22>::success(out);
}

[[nodiscard]] inline Result<ProductWriteReceiptV22> decode_hfwr_v22_verified(
    std::span<const Byte> input, std::span<const Byte, 32> public_key,
    std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  auto decoded = decode_hfwr_v22(input, supported_mask, committed_mask);
  if (!decoded) return decoded;
  return verify_hfwr_v22_signature(decoded.value(), public_key)
             ? decoded
             : fail_res<ProductWriteReceiptV22>(FormatErrc::invalid_field, detail::kFramePrefixSize + 196);
}

// 4. HFPT v2.2 (400 B payload / 416 B framed) — Online Geometry Transition Plan
inline constexpr std::size_t kHfptV22PayloadSize = 400;
inline constexpr std::size_t kHfptV22FrameSize = 416;

struct HfptV22Wire {
  WireLe64 required_features;
  WireUuid16 cluster_uuid;
  WireDigest32 authority_scope_id;
  WireUuid16 source_cell_uuid, target_cell_uuid, plan_uuid;
  WireU8 operation, phase;
  std::array<Byte, 6> reserved_zero;
  WireLe64 reservation_token, directory_epoch, source_layout_epoch, target_layout_epoch;
  WireLe64 base_seq_S0, fenced_seq_S1, revision, reserved_bytes;
  WireDigest32 source_geometry_id, target_geometry_id, source_manifest_root, target_manifest_root;
  WireDigest32 coverage_and_delta_root, target_placement_root, previous_plan_digest;
};
static_assert(std::is_standard_layout_v<HfptV22Wire> && sizeof(HfptV22Wire) == kHfptV22PayloadSize);
static_assert(offsetof(HfptV22Wire, required_features) == 0 && offsetof(HfptV22Wire, cluster_uuid) == 8 && offsetof(HfptV22Wire, authority_scope_id) == 24);
static_assert(offsetof(HfptV22Wire, source_cell_uuid) == 56 && offsetof(HfptV22Wire, target_cell_uuid) == 72 && offsetof(HfptV22Wire, plan_uuid) == 88);
static_assert(offsetof(HfptV22Wire, operation) == 104 && offsetof(HfptV22Wire, phase) == 105 && offsetof(HfptV22Wire, reserved_zero) == 106);
static_assert(offsetof(HfptV22Wire, reservation_token) == 112 && offsetof(HfptV22Wire, directory_epoch) == 120 && offsetof(HfptV22Wire, source_layout_epoch) == 128);
static_assert(offsetof(HfptV22Wire, target_layout_epoch) == 136 && offsetof(HfptV22Wire, base_seq_S0) == 144 && offsetof(HfptV22Wire, fenced_seq_S1) == 152);
static_assert(offsetof(HfptV22Wire, revision) == 160 && offsetof(HfptV22Wire, reserved_bytes) == 168 && offsetof(HfptV22Wire, source_geometry_id) == 176);
static_assert(offsetof(HfptV22Wire, target_geometry_id) == 208 && offsetof(HfptV22Wire, source_manifest_root) == 240 && offsetof(HfptV22Wire, target_manifest_root) == 272);
static_assert(offsetof(HfptV22Wire, coverage_and_delta_root) == 304 && offsetof(HfptV22Wire, target_placement_root) == 336 && offsetof(HfptV22Wire, previous_plan_digest) == 368);

enum class HfptOperation : std::uint8_t { restripe = 1, append_q = 2, drop_q = 3, cell_move = 4 };
enum class HfptPhase : std::uint8_t {
  planned = 0, pinned_and_fenced = 1, copying = 2, drain_and_replay = 3, verified_final = 4,
  committed = 5, retiring = 6, done = 7, aborted = 8,
};

inline constexpr std::array<std::uint16_t, 9> kHfptPhaseTransitionAdjMask = {
    (1U << 1U) | (1U << 8U), (1U << 2U) | (1U << 8U), (1U << 3U) | (1U << 8U),
    (1U << 4U) | (1U << 8U), (1U << 5U) | (1U << 8U), (1U << 6U), (1U << 7U), 0U, 0U,
};
[[nodiscard]] inline constexpr bool is_legal_hfpt_phase_transition(HfptPhase from, HfptPhase to) noexcept {
  const auto f = static_cast<std::uint8_t>(from), t = static_cast<std::uint8_t>(to);
  return f <= 8U && t <= 8U && (kHfptPhaseTransitionAdjMask[f] & static_cast<std::uint16_t>(1U << t)) != 0U;
}

struct ProductTransitionPlanV22 {
  SchemaVersion version{kProductRaidV22Version};
  std::uint64_t required_features{kProductSwitchMask};
  Uuid cluster_uuid{};
  Digest256 authority_scope_id{};
  Uuid source_cell_uuid{}, target_cell_uuid{}, plan_uuid{};
  HfptOperation operation{HfptOperation::restripe};
  HfptPhase phase{HfptPhase::planned};
  std::array<Byte, 6> reserved_zero{};
  std::uint64_t reservation_token{}, directory_epoch{}, source_layout_epoch{}, target_layout_epoch{};
  std::uint64_t base_seq_S0{}, fenced_seq_S1{}, revision{}, reserved_bytes{};
  Digest256 source_geometry_id{}, target_geometry_id{}, source_manifest_root{}, target_manifest_root{};
  Digest256 coverage_and_delta_root{}, target_placement_root{}, previous_plan_digest{};
  friend bool operator==(const ProductTransitionPlanV22&, const ProductTransitionPlanV22&) = default;
};

[[nodiscard]] inline Digest256 compute_hfpt_coverage_and_delta_root(
    const Uuid& plan_uuid, std::uint64_t revision, std::uint64_t fenced_seq_s1,
    const Digest256& completed_bitmap_root, const Digest256& receipt_merkle_root, const Digest256& delta_log_root) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfptCovV22Domain); h.update(plan_uuid); h.update_le64(revision); h.update_le64(fenced_seq_s1);
  h.update(completed_bitmap_root); h.update(receipt_merkle_root); h.update(delta_log_root);
  return h.finalize();
}

[[nodiscard]] inline FormatError validate_hfpt_v22(
    const ProductTransitionPlanV22& p, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) noexcept {
  if (const auto err = detail::require_exact_version(p.version, kProductRaidV22Version); err.code != FormatErrc::none) return err;
  if (!detail::all_zero(p.reserved_zero)) return {FormatErrc::noncanonical, detail::kFramePrefixSize + 106};
  const auto op_raw = static_cast<std::uint8_t>(p.operation), ph_raw = static_cast<std::uint8_t>(p.phase);
  if (op_raw < 1U || op_raw > 4U) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 104, op_raw};
  if (ph_raw > 8U) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 105, ph_raw};
  const bool needs_fed = (p.operation == HfptOperation::cell_move) || (p.target_cell_uuid != p.source_cell_uuid);
  const std::uint64_t min_floor = needs_fed ? kProductSwitchFederationMask : kProductSwitchMask;
  if ((p.required_features & min_floor) != min_floor)
    return {FormatErrc::unsupported_feature, detail::kFramePrefixSize, min_floor & ~p.required_features};
  if (const auto err = validate_feature_lattice(p.required_features, supported_mask, committed_mask, detail::kFramePrefixSize); err.code != FormatErrc::none)
    return err;
  if (detail::all_zero(p.cluster_uuid) || detail::all_zero(p.authority_scope_id) || detail::all_zero(p.source_cell_uuid) ||
      detail::all_zero(p.target_cell_uuid) || detail::all_zero(p.plan_uuid) || p.reservation_token == 0 ||
      p.source_layout_epoch == 0 || p.target_layout_epoch <= p.source_layout_epoch || p.revision == 0 ||
      detail::all_zero(p.source_geometry_id) || detail::all_zero(p.target_geometry_id) ||
      detail::all_zero(p.source_manifest_root) || detail::all_zero(p.target_placement_root))
    return {FormatErrc::invalid_field, detail::kFramePrefixSize};
  if (p.operation == HfptOperation::cell_move) {
    if (p.target_cell_uuid == p.source_cell_uuid || p.directory_epoch == 0) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 72};
  } else if (p.target_cell_uuid != p.source_cell_uuid) {
    return {FormatErrc::invalid_field, detail::kFramePrefixSize + 72};
  }
  if (p.revision == 1 && !detail::all_zero(p.previous_plan_digest)) return {FormatErrc::noncanonical, detail::kFramePrefixSize + 368};
  if (p.revision > 1 && detail::all_zero(p.previous_plan_digest)) return {FormatErrc::invalid_field, detail::kFramePrefixSize + 368};
  return {};
}

inline void write_hfpt_v22_payload(Writer& w, const ProductTransitionPlanV22& p) {
  w.u64(p.required_features); w.fixed(p.cluster_uuid); w.fixed(p.authority_scope_id);
  w.fixed(p.source_cell_uuid); w.fixed(p.target_cell_uuid); w.fixed(p.plan_uuid);
  w.u8(static_cast<Byte>(p.operation)); w.u8(static_cast<Byte>(p.phase)); w.fixed(p.reserved_zero);
  w.u64(p.reservation_token); w.u64(p.directory_epoch); w.u64(p.source_layout_epoch); w.u64(p.target_layout_epoch);
  w.u64(p.base_seq_S0); w.u64(p.fenced_seq_S1); w.u64(p.revision); w.u64(p.reserved_bytes);
  w.fixed(p.source_geometry_id); w.fixed(p.target_geometry_id); w.fixed(p.source_manifest_root); w.fixed(p.target_manifest_root);
  w.fixed(p.coverage_and_delta_root); w.fixed(p.target_placement_root); w.fixed(p.previous_plan_digest);
}

[[nodiscard]] inline Result<Digest256> compute_hfpt_plan_digest(const ProductTransitionPlanV22& p) {
  if (const auto err = validate_hfpt_v22(p); err.code != FormatErrc::none) return fail_res<Digest256>(err);
  Writer w(kHfptV22PayloadSize);
  write_hfpt_v22_payload(w, p);
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfptV22Domain); h.update(w.bytes());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<Bytes> encode_hfpt_v22(
    const ProductTransitionPlanV22& p, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (const auto err = validate_hfpt_v22(p, supported_mask, committed_mask); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  return Result<Bytes>::success(detail::encode_framed_with(kHfptMagic, p.version, kHfptV22PayloadSize, [&](Writer& w) { write_hfpt_v22_payload(w, p); }));
}

[[nodiscard]] inline Result<ProductTransitionPlanV22> decode_hfpt_v22(
    std::span<const Byte> input, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  auto frame = detail::decode_frame(input, kHfptMagic, {2, 2, 2}, kHfptV22PayloadSize);
  if (!frame) return fail_res<ProductTransitionPlanV22>(frame.error());
  if (frame.value().payload.size() != kHfptV22PayloadSize)
    return fail_res<ProductTransitionPlanV22>(FormatErrc::length_mismatch, 8, frame.value().payload.size());
  ProductTransitionPlanV22 p; p.version = frame.value().version;
  detail::Reader r(frame.value().payload);
  Byte op{}, ph{};
  if (!r.u64(p.required_features) || !r.fixed(p.cluster_uuid) || !r.fixed(p.authority_scope_id) ||
      !r.fixed(p.source_cell_uuid) || !r.fixed(p.target_cell_uuid) || !r.fixed(p.plan_uuid) ||
      !r.u8(op) || !r.u8(ph) || !r.fixed(p.reserved_zero) || !r.u64(p.reservation_token) ||
      !r.u64(p.directory_epoch) || !r.u64(p.source_layout_epoch) || !r.u64(p.target_layout_epoch) ||
      !r.u64(p.base_seq_S0) || !r.u64(p.fenced_seq_S1) || !r.u64(p.revision) || !r.u64(p.reserved_bytes) ||
      !r.fixed(p.source_geometry_id) || !r.fixed(p.target_geometry_id) || !r.fixed(p.source_manifest_root) ||
      !r.fixed(p.target_manifest_root) || !r.fixed(p.coverage_and_delta_root) || !r.fixed(p.target_placement_root) ||
      !r.fixed(p.previous_plan_digest))
    return detail::read_failure<ProductTransitionPlanV22>(r);
  p.operation = static_cast<HfptOperation>(op);
  p.phase = static_cast<HfptPhase>(ph);
  if (const auto err = validate_hfpt_v22(p, supported_mask, committed_mask); err.code != FormatErrc::none)
    return detail::validation_failure<ProductTransitionPlanV22>(err);
  return Result<ProductTransitionPlanV22>::success(p);
}

}  // namespace harnessfs::format::w6
