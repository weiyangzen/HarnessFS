#pragma once

#include <harnessfs/format/w6/feature_and_opcodes.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>

namespace harnessfs::format::w6 {

inline constexpr SchemaVersion kGcProofV21Version{2, 1};
inline constexpr std::size_t kGcProofV21ProofPrefixSize = 288;
inline constexpr std::size_t kGcProofV21FixedSize = 320;
inline constexpr std::size_t kPhysicalLayoutRetireExtSize = 56;

inline constexpr std::string_view kHfsGcFenceV21Domain = domain_tag("HFS-GC-FENCE-v2.1");
inline constexpr std::string_view kHfsGcTypedV21Domain = domain_tag("HFS-GC-TYPED-v2.1");
inline constexpr std::string_view kHfgpProofV21Domain = domain_tag("HFGP-PROOF-v2.1");
static_assert(kHfsGcFenceV21Domain.size() == 18 && kHfsGcTypedV21Domain.size() == 18 && kHfgpProofV21Domain.size() == 16);

struct PhysicalLayoutRetireExtWire {
  WireDigest32 layout_digest;
  WireLe64 layout_epoch;
  WireUuid16 device_incarnation;
};
static_assert(std::is_standard_layout_v<PhysicalLayoutRetireExtWire> && sizeof(PhysicalLayoutRetireExtWire) == 56);
static_assert(offsetof(PhysicalLayoutRetireExtWire, layout_digest) == 0 && offsetof(PhysicalLayoutRetireExtWire, layout_epoch) == 32);
static_assert(offsetof(PhysicalLayoutRetireExtWire, device_incarnation) == 40);

struct HfgpV21WireFixed {
  WireLe64 cluster_epoch, frozen_seq;
  WireDigest32 target_content_id;
  WireLe64 target_generation, grace_epoch;
  std::array<Byte, 96> ref_fences;
  WireLe64 required_features;
  WireUuid16 cluster_uuid;
  WireDigest32 authority_scope_id;
  WireLe64 tombstone_seq;
  WireDigest32 authority_config_digest, typed_fence_root, blake3_proof;
};
static_assert(std::is_standard_layout_v<HfgpV21WireFixed> && sizeof(HfgpV21WireFixed) == 320);
static_assert(offsetof(HfgpV21WireFixed, cluster_epoch) == 0 && offsetof(HfgpV21WireFixed, frozen_seq) == 8);
static_assert(offsetof(HfgpV21WireFixed, target_content_id) == 16 && offsetof(HfgpV21WireFixed, target_generation) == 48);
static_assert(offsetof(HfgpV21WireFixed, grace_epoch) == 56 && offsetof(HfgpV21WireFixed, ref_fences) == 64);
static_assert(offsetof(HfgpV21WireFixed, required_features) == 160 && offsetof(HfgpV21WireFixed, cluster_uuid) == 168);
static_assert(offsetof(HfgpV21WireFixed, authority_scope_id) == 184 && offsetof(HfgpV21WireFixed, tombstone_seq) == 216);
static_assert(offsetof(HfgpV21WireFixed, authority_config_digest) == 224 && offsetof(HfgpV21WireFixed, typed_fence_root) == 256);
static_assert(offsetof(HfgpV21WireFixed, blake3_proof) == 288);

struct PhysicalLayoutRetireExtV22 {
  Digest256 layout_digest{};
  std::uint64_t layout_epoch{};
  Uuid device_incarnation{};
  friend bool operator==(const PhysicalLayoutRetireExtV22&, const PhysicalLayoutRetireExtV22&) = default;
};

struct GcProofV21 {
  SchemaVersion version{kGcProofV21Version};
  std::uint64_t cluster_epoch{}, frozen_seq{};
  Digest256 target_content_id{};
  std::uint64_t target_generation{}, grace_epoch{};
  std::array<ReferenceFenceV2, kGcReferenceFenceCount> ref_fences{};
  std::uint64_t required_features{kForgeDagMask};
  Uuid cluster_uuid{};
  Digest256 authority_scope_id{};
  std::uint64_t tombstone_seq{};
  Digest256 authority_config_digest{}, typed_fence_root{}, blake3_proof{};
  std::optional<PhysicalLayoutRetireExtV22> layout_retire_ext{};
  QuorumCertV21 quorum_cert{};
  friend bool operator==(const GcProofV21&, const GcProofV21&) = default;
};

[[nodiscard]] inline Digest256 compute_gc_fence_slot_v21(
    std::uint16_t slot_index, std::uint64_t frozen_seq, const ReferenceFenceV2& fence, const Digest256& inv_merkle_root) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsGcFenceV21Domain); h.update_le16(slot_index); h.update_le64(frozen_seq);
  h.update_le64(fence.checked_at_sequence); h.update_le64(fence.references); h.update(inv_merkle_root);
  return h.finalize();
}

[[nodiscard]] inline Digest256 compute_gc_typed_fence_root_v21(const std::array<Digest256, kGcReferenceFenceCount>& slot_digests) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsGcTypedV21Domain);
  for (const auto& d : slot_digests) h.update(d);
  return h.finalize();
}

[[nodiscard]] inline Digest256 compute_gc_typed_fence_root_from_inventories_v21(
    std::uint64_t frozen_seq, const std::array<ReferenceFenceV2, kGcReferenceFenceCount>& fences,
    const std::array<Digest256, kGcReferenceFenceCount>& inv_merkle_roots) noexcept {
  std::array<Digest256, kGcReferenceFenceCount> slots{};
  for (std::uint16_t i = 0; i != kGcReferenceFenceCount; ++i)
    slots[i] = compute_gc_fence_slot_v21(i, frozen_seq, fences[i], inv_merkle_roots[i]);
  return compute_gc_typed_fence_root_v21(slots);
}

[[nodiscard]] inline Digest256 compute_gc_proof_v21_digest(const GcProofV21& p) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfgpProofV21Domain); h.update_le16(2); h.update_le16(1);
  h.update_le64(p.cluster_epoch); h.update_le64(p.frozen_seq); h.update(p.target_content_id);
  h.update_le64(p.target_generation); h.update_le64(p.grace_epoch);
  for (const auto& f : p.ref_fences) { h.update_le64(f.checked_at_sequence); h.update_le64(f.references); }
  h.update_le64(p.required_features); h.update(p.cluster_uuid); h.update(p.authority_scope_id);
  h.update_le64(p.tombstone_seq); h.update(p.authority_config_digest); h.update(p.typed_fence_root);
  return h.finalize();
}

[[nodiscard]] inline Digest256 compute_gc_target_v21_logical(
    const Uuid& cluster_uuid, const Digest256& authority_scope_id, std::uint64_t tombstone_seq, const Digest256& blake3_proof) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfgpTargetV21LogicalDomain); h.update(cluster_uuid); h.update(authority_scope_id);
  h.update_le64(tombstone_seq); h.update(blake3_proof);
  return h.finalize();
}

[[nodiscard]] inline Digest256 compute_gc_target_v22_physical_layout(
    const Uuid& cell_uuid, const PhysicalLayoutRetireExtV22& ext, const Digest256& blake3_proof) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfgpLayoutRetireDomain); h.update(cell_uuid); h.update(ext.layout_digest);
  h.update_le64(ext.layout_epoch); h.update(ext.device_incarnation); h.update(blake3_proof);
  return h.finalize();
}

[[nodiscard]] inline Digest256 compute_qc_target_cell_placement_v22(
    const Uuid& cell_uuid, std::uint64_t placement_epoch, const Digest256& placement_root, const Digest256& membership_root) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsCellPlaceDomain); h.update(cell_uuid); h.update_le64(placement_epoch);
  h.update(placement_root); h.update(membership_root);
  return h.finalize();
}

[[nodiscard]] inline Digest256 compute_qc_target_hfpt_cutover_v22(
    const Digest256& plan_digest, std::uint64_t fenced_seq_s1, const Digest256& target_manifest_root) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsHfptCutoverDomain); h.update(plan_digest); h.update_le64(fenced_seq_s1); h.update(target_manifest_root);
  return h.finalize();
}

[[nodiscard]] inline Digest256 compute_qc_target_federation_move_v22(
    const Digest256& plan_digest, const Uuid& source_cell_uuid, const Uuid& target_cell_uuid, std::uint64_t directory_epoch) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsFedMoveDomain); h.update(plan_digest); h.update(source_cell_uuid); h.update(target_cell_uuid); h.update_le64(directory_epoch);
  return h.finalize();
}

[[nodiscard]] inline FormatError validate_gc_proof_v21(
    const GcProofV21& p, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) noexcept {
  if (const auto err = detail::require_exact_version(p.version, kGcProofV21Version); err.code != FormatErrc::none) return err;
  if (!is_hfgp_v21_mandated(committed_mask) || (p.required_features & kWave6GcMandateMask) == 0)
    return {FormatErrc::unsupported_feature, detail::kFramePrefixSize + 160, committed_mask};
  if (const auto err = validate_feature_lattice(p.required_features, supported_mask, committed_mask, detail::kFramePrefixSize + 160); err.code != FormatErrc::none)
    return err;
  if (p.cluster_epoch == 0 || p.frozen_seq == 0 || detail::all_zero(p.target_content_id) || p.target_generation == 0 ||
      detail::all_zero(p.cluster_uuid) || detail::all_zero(p.authority_scope_id) || p.tombstone_seq < p.frozen_seq ||
      detail::all_zero(p.authority_config_digest) || detail::all_zero(p.typed_fence_root))
    return {FormatErrc::invalid_field, detail::kFramePrefixSize};
  for (std::size_t i = 0; i != p.ref_fences.size(); ++i)
    if (p.ref_fences[i].checked_at_sequence < p.frozen_seq || p.ref_fences[i].references != 0)
      return {FormatErrc::invalid_field, detail::kFramePrefixSize + 64 + i * 16, i};
  if (p.blake3_proof != compute_gc_proof_v21_digest(p)) return {FormatErrc::checksum_mismatch, detail::kFramePrefixSize + 288};
  const bool is_logical = (p.quorum_cert.purpose_tag == QuorumPurposeTag::gc_erase_v21_logical);
  const bool is_physical = (p.quorum_cert.purpose_tag == QuorumPurposeTag::gc_erase_v21_physical_layout);
  if (!is_logical && !is_physical)
    return {FormatErrc::invalid_field, detail::kFramePrefixSize + 321, static_cast<std::uint64_t>(p.quorum_cert.purpose_tag)};
  if (is_physical != p.layout_retire_ext.has_value()) return {FormatErrc::length_mismatch, detail::kFramePrefixSize + 320};
  const std::size_t qc_off = detail::kFramePrefixSize + kGcProofV21FixedSize + (is_physical ? kPhysicalLayoutRetireExtSize : 0U);
  if (const auto err = validate_quorum_cert_v21_structure(p.quorum_cert, committed_mask, qc_off); err.code != FormatErrc::none) return err;
  if (p.quorum_cert.cluster_uuid != p.cluster_uuid || p.quorum_cert.authority_scope_id != p.authority_scope_id ||
      p.quorum_cert.old_config_digest != p.authority_config_digest)
    return {FormatErrc::invalid_field, qc_off + 8};
  Digest256 expected_target{};
  if (is_logical) {
    expected_target = compute_gc_target_v21_logical(p.cluster_uuid, p.authority_scope_id, p.tombstone_seq, p.blake3_proof);
  } else {
    const auto& ext = *p.layout_retire_ext;
    if ((p.required_features & kProductRaidFeature) == 0)
      return {FormatErrc::unsupported_feature, detail::kFramePrefixSize + 160, kProductRaidFeature};
    if (detail::all_zero(p.quorum_cert.cell_uuid) || detail::all_zero(ext.layout_digest) || ext.layout_epoch == 0 || detail::all_zero(ext.device_incarnation))
      return {FormatErrc::invalid_field, detail::kFramePrefixSize + 320};
    expected_target = compute_gc_target_v22_physical_layout(p.quorum_cert.cell_uuid, ext, p.blake3_proof);
  }
  return p.quorum_cert.target_digest == expected_target ? FormatError{} : FormatError{FormatErrc::invalid_field, qc_off + 168};
}

[[nodiscard]] inline Result<Bytes> encode_gc_proof_v21(
    const GcProofV21& p, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (const auto err = validate_gc_proof_v21(p, supported_mask, committed_mask); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  const std::size_t ext_bytes = p.layout_retire_ext.has_value() ? kPhysicalLayoutRetireExtSize : 0U;
  const std::size_t payload_bytes = kGcProofV21FixedSize + ext_bytes + quorum_cert_serialized_size(p.quorum_cert);
  return Result<Bytes>::success(detail::encode_framed_with(kGcProofMagic, p.version, payload_bytes, [&](Writer& w) {
    w.u64(p.cluster_epoch); w.u64(p.frozen_seq); w.fixed(p.target_content_id); w.u64(p.target_generation); w.u64(p.grace_epoch);
    for (const auto& f : p.ref_fences) { w.u64(f.checked_at_sequence); w.u64(f.references); }
    w.u64(p.required_features); w.fixed(p.cluster_uuid); w.fixed(p.authority_scope_id);
    w.u64(p.tombstone_seq); w.fixed(p.authority_config_digest); w.fixed(p.typed_fence_root); w.fixed(p.blake3_proof);
    if (p.layout_retire_ext.has_value()) {
      w.fixed(p.layout_retire_ext->layout_digest); w.u64(p.layout_retire_ext->layout_epoch); w.fixed(p.layout_retire_ext->device_incarnation);
    }
    (void)write_quorum_cert_v21(w, p.quorum_cert, committed_mask);
  }));
}

[[nodiscard]] inline Result<GcProofV21> decode_gc_proof_v21(
    std::span<const Byte> input, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (!is_hfgp_v21_mandated(committed_mask)) return fail_res<GcProofV21>(FormatErrc::unsupported_feature, 0, committed_mask);
  auto frame = detail::decode_frame(input, kGcProofMagic, {2, 1, 1}, kGcProofV21FixedSize + kPhysicalLayoutRetireExtSize + kMaximumQuorumCertBytes);
  if (!frame) return fail_res<GcProofV21>(frame.error());
  const auto payload = frame.value().payload;
  if (payload.size() < kGcProofV21FixedSize + kQuorumCertHeaderSize)
    return fail_res<GcProofV21>(FormatErrc::truncated, detail::kFramePrefixSize + payload.size());
  const std::size_t rem_no_ext = payload.size() - (kGcProofV21FixedSize + kQuorumCertHeaderSize);
  bool has_ext = false;
  if (rem_no_ext % kQuorumCertEntrySize == 0) {
    has_ext = false;
  } else if (payload.size() >= kGcProofV21FixedSize + kPhysicalLayoutRetireExtSize + kQuorumCertHeaderSize &&
             (rem_no_ext - kPhysicalLayoutRetireExtSize) % kQuorumCertEntrySize == 0) {
    has_ext = true;
  } else {
    return fail_res<GcProofV21>(FormatErrc::length_mismatch, 8, payload.size());
  }
  GcProofV21 p;
  p.version = frame.value().version;
  detail::Reader r(payload);
  if (!r.u64(p.cluster_epoch) || !r.u64(p.frozen_seq) || !r.fixed(p.target_content_id) ||
      !r.u64(p.target_generation) || !r.u64(p.grace_epoch))
    return detail::read_failure<GcProofV21>(r);
  for (auto& f : p.ref_fences)
    if (!r.u64(f.checked_at_sequence) || !r.u64(f.references)) return detail::read_failure<GcProofV21>(r);
  if (!r.u64(p.required_features) || !r.fixed(p.cluster_uuid) || !r.fixed(p.authority_scope_id) ||
      !r.u64(p.tombstone_seq) || !r.fixed(p.authority_config_digest) || !r.fixed(p.typed_fence_root) || !r.fixed(p.blake3_proof))
    return detail::read_failure<GcProofV21>(r);
  if (has_ext) {
    PhysicalLayoutRetireExtV22 ext;
    if (!r.fixed(ext.layout_digest) || !r.u64(ext.layout_epoch) || !r.fixed(ext.device_incarnation))
      return detail::read_failure<GcProofV21>(r);
    p.layout_retire_ext = ext;
  }
  const std::size_t qc_pos = r.position();
  auto qc = decode_quorum_cert_v21(payload.subspan(qc_pos), committed_mask);
  if (!qc) return fail_res<GcProofV21>(qc.error().code, detail::kFramePrefixSize + qc_pos + qc.error().offset, qc.error().context);
  p.quorum_cert = std::move(qc.value());
  if (const auto err = validate_gc_proof_v21(p, supported_mask, committed_mask); err.code != FormatErrc::none)
    return detail::validation_failure<GcProofV21>(err);
  return Result<GcProofV21>::success(std::move(p));
}

[[nodiscard]] inline Result<GcProofV21> decode_and_verify_gc_proof_v21(
    std::span<const Byte> input, const ResolvedVoterConfig& old_cfg,
    const std::optional<ResolvedVoterConfig>& new_cfg = std::nullopt,
    std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  auto decoded = decode_gc_proof_v21(input, supported_mask, committed_mask);
  if (!decoded) return decoded;
  const auto& p = decoded.value();
  const Digest256 expected_target =
      p.layout_retire_ext.has_value()
          ? compute_gc_target_v22_physical_layout(p.quorum_cert.cell_uuid, *p.layout_retire_ext, p.blake3_proof)
          : compute_gc_target_v21_logical(p.cluster_uuid, p.authority_scope_id, p.tombstone_seq, p.blake3_proof);
  const std::size_t qc_off = detail::kFramePrefixSize + kGcProofV21FixedSize + (p.layout_retire_ext.has_value() ? kPhysicalLayoutRetireExtSize : 0U);
  if (const auto err = verify_quorum_cert_v21(p.quorum_cert, expected_target, old_cfg, new_cfg, committed_mask); err.code != FormatErrc::none)
    return fail_res<GcProofV21>(err.code, qc_off + err.offset, err.context);
  return decoded;
}

}  // namespace harnessfs::format::w6
