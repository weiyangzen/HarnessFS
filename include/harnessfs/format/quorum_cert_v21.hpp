#pragma once

#include "codec.hpp"
#include "schemas.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace harnessfs::format {

inline constexpr std::uint64_t kBaseV11Feature = 1ULL << 0U;
inline constexpr std::uint64_t kFileVersionControlFeature = 1ULL << 1U;
inline constexpr std::uint64_t kJointConsensusFeature = 1ULL << 2U;
inline constexpr std::uint64_t kAuthenticatedReceiptV2Feature = 1ULL << 3U;
inline constexpr std::uint64_t kCommunityV2FullMask =
    kBaseV11Feature | kFileVersionControlFeature | kJointConsensusFeature |
    kAuthenticatedReceiptV2Feature;  // 0x000000000000000FULL

inline constexpr std::uint64_t kRepositoryDagFeature = 1ULL << 4U;
inline constexpr std::uint64_t kSignedCollaborationFeature = 1ULL << 5U;
inline constexpr std::uint64_t kRetiredV21FeatureBits = 0x00000000000001C0ULL;
inline constexpr std::uint64_t kProductRaidFeature = 1ULL << 9U;
inline constexpr std::uint64_t kOnlineGeometryTransitionFeature = 1ULL << 10U;
inline constexpr std::uint64_t kMultiCellFederationFeature = 1ULL << 11U;
inline constexpr std::uint64_t kWave6ActiveFeatureBits = 0x0000000000000E30ULL;
inline constexpr std::uint64_t kWave6V22FullMask = 0x0000000000000E3FULL;

[[nodiscard]] inline constexpr bool feature_implications_satisfied(
    std::uint64_t mask) noexcept {
  if ((mask & kRetiredV21FeatureBits) != 0 || (mask & ~kWave6V22FullMask) != 0) {
    return false;
  }
  if ((mask & (kFileVersionControlFeature | kJointConsensusFeature |
               kAuthenticatedReceiptV2Feature)) != 0 &&
      (mask & kBaseV11Feature) != kBaseV11Feature) {
    return false;
  }
  if ((mask & kRepositoryDagFeature) != 0 &&
      (mask & kCommunityV2FullMask) != kCommunityV2FullMask) {
    return false;
  }
  if ((mask & kSignedCollaborationFeature) != 0 &&
      (mask & (kCommunityV2FullMask | kRepositoryDagFeature)) !=
          (kCommunityV2FullMask | kRepositoryDagFeature)) {
    return false;
  }
  if ((mask & kProductRaidFeature) != 0 &&
      (mask & kCommunityV2FullMask) != kCommunityV2FullMask) {
    return false;
  }
  if ((mask & (kOnlineGeometryTransitionFeature | kMultiCellFederationFeature)) !=
          0 &&
      (mask & (kCommunityV2FullMask | kProductRaidFeature)) !=
          (kCommunityV2FullMask | kProductRaidFeature)) {
    return false;
  }
  return true;
}

[[nodiscard]] inline FormatError validate_feature_lattice(
    std::uint64_t required_mask,
    std::uint64_t supported_mask = kCommunityV2FullMask,
    std::uint64_t committed_mask = kCommunityV2FullMask,
    std::size_t error_offset = 0) noexcept {
  if (const auto retired =
          (required_mask | supported_mask | committed_mask) &
          kRetiredV21FeatureBits;
      retired != 0) {
    return {FormatErrc::unsupported_feature, error_offset, retired};
  }
  if (const auto unknown_bits = required_mask & ~kWave6V22FullMask;
      unknown_bits != 0) {
    return {FormatErrc::unsupported_feature, error_offset, unknown_bits};
  }
  if (!feature_implications_satisfied(required_mask)) {
    return {FormatErrc::unsupported_feature, error_offset, required_mask};
  }
  if (committed_mask != 0 && !feature_implications_satisfied(committed_mask)) {
    return {FormatErrc::unsupported_feature, error_offset, committed_mask};
  }
  if (const auto unsupported = required_mask & ~supported_mask;
      unsupported != 0) {
    return {FormatErrc::unsupported_feature, error_offset, unsupported};
  }
  if (const auto uncommitted = required_mask & ~committed_mask;
      uncommitted != 0) {
    return {FormatErrc::unsupported_feature, error_offset, uncommitted};
  }
  return {};
}

[[nodiscard]] inline FormatError validate_feature_activation_transition(
    std::uint64_t old_committed, std::uint64_t new_committed,
    std::uint64_t supported_mask = kCommunityV2FullMask) noexcept {
  if ((old_committed & new_committed) != old_committed) {
    return {FormatErrc::invalid_field, 0, old_committed & ~new_committed};
  }
  return validate_feature_lattice(new_committed, supported_mask, new_committed);
}

inline constexpr std::size_t kQuorumCertHeaderSize = 200;
inline constexpr std::size_t kQuorumCertEntrySize = 81;
inline constexpr std::size_t kMaximumQuorumCertBytes = 8192;
inline constexpr std::size_t kMaximumQuorumCertSigners =
    (kMaximumQuorumCertBytes - kQuorumCertHeaderSize) / kQuorumCertEntrySize;

static_assert(1 + 1 + 2 + 2 + 2 + 16 + 16 + 32 + 8 + 8 + 8 + 8 + 32 + 32 +
                  32 ==
              kQuorumCertHeaderSize);
static_assert(8 + 8 + 1 + 64 == kQuorumCertEntrySize);

inline constexpr std::string_view kQuorumCertSigningDomain{"HFS-QC-v2.2\0", 12};
inline constexpr std::string_view kHfgpTargetV20Domain{"HFGP-TARGET-v2.0\0", 17};
inline constexpr std::string_view kHfgpTargetV21LogicalDomain{
    "HFGP-TARGET-v2.1-LOGICAL\0", 25};
inline constexpr std::string_view kHfsCellPlaceDomain{"HFS-CELL-PLACE-v2.2\0",
                                                      20};
inline constexpr std::string_view kHfsHfptCutoverDomain{
    "HFS-HFPT-CUTOVER-v2.2\0", 22};
inline constexpr std::string_view kHfsFedMoveDomain{"HFS-FED-MOVE-v2.2\0", 18};
inline constexpr std::string_view kHfgpLayoutRetireDomain{
    "HFGP-LAYOUT-RETIRE-v2.2\0", 24};

static_assert(kQuorumCertSigningDomain.size() == 12);
static_assert(kHfgpTargetV20Domain.size() == 17);

enum class QuorumCertKind : std::uint8_t {
  cft_single = 1,
  cft_joint_old_new = 2,
};

enum class QuorumPurposeTag : std::uint8_t {
  gc_erase_v20 = 1,
  gc_erase_v21_logical = 2,
  cell_placement = 3,
  hfpt_cutover = 4,
  federation_move = 5,
  gc_erase_v21_physical_layout = 6,
};

inline constexpr std::uint8_t kQuorumRoleOld = 1U << 0U;
inline constexpr std::uint8_t kQuorumRoleNew = 1U << 1U;

struct QuorumCertSignerEntry {
  std::uint64_t node_id{};
  std::uint64_t key_epoch{};
  std::uint8_t config_role_mask{};
  Signature512 ed25519_sig{};

  friend bool operator==(const QuorumCertSignerEntry&,
                         const QuorumCertSignerEntry&) = default;
};

struct QuorumCertV21 {
  QuorumCertKind cert_kind{QuorumCertKind::cft_single};
  QuorumPurposeTag purpose_tag{QuorumPurposeTag::gc_erase_v20};
  std::uint16_t old_quorum_min{};
  std::uint16_t new_quorum_min{};
  Uuid cluster_uuid{};
  Uuid cell_uuid{};
  Digest256 authority_scope_id{};
  std::uint64_t authority_epoch{};
  std::uint64_t raft_term{};
  std::uint64_t committed_index{};
  std::uint64_t config_epoch{};
  Digest256 old_config_digest{};
  Digest256 new_config_digest{};
  Digest256 target_digest{};
  std::vector<QuorumCertSignerEntry> signers;

  friend bool operator==(const QuorumCertV21&,
                         const QuorumCertV21&) = default;
};

[[nodiscard]] inline std::size_t quorum_cert_serialized_size(
    const QuorumCertV21& cert) noexcept {
  return kQuorumCertHeaderSize + cert.signers.size() * kQuorumCertEntrySize;
}

[[nodiscard]] inline Digest256 quorum_cert_signing_digest(
    const QuorumCertV21& cert) noexcept {
  harnessfs::platform::crypto::Blake3Hasher hasher;
  hasher.update(kQuorumCertSigningDomain);
  const std::array<Byte, 2> tags{
      static_cast<Byte>(cert.purpose_tag),
      static_cast<Byte>(cert.cert_kind),
  };
  hasher.update(tags);
  hasher.update(cert.cluster_uuid);
  hasher.update(cert.cell_uuid);
  hasher.update(cert.authority_scope_id);
  hasher.update_le64(cert.authority_epoch);
  hasher.update_le64(cert.raft_term);
  hasher.update_le64(cert.committed_index);
  hasher.update_le64(cert.config_epoch);
  hasher.update(cert.old_config_digest);
  hasher.update(cert.new_config_digest);
  hasher.update(cert.target_digest);
  return hasher.finalize();
}

[[nodiscard]] inline FormatError validate_quorum_cert_v21_structure(
    const QuorumCertV21& cert,
    std::uint64_t supported_features = kCommunityV2FullMask,
    std::size_t base_offset = 0) noexcept {
  if ((supported_features & kRetiredV21FeatureBits) != 0) {
    return {FormatErrc::unsupported_feature, base_offset,
            supported_features & kRetiredV21FeatureBits};
  }
  const auto kind_val = static_cast<std::uint8_t>(cert.cert_kind);
  const auto purpose_val = static_cast<std::uint8_t>(cert.purpose_tag);
  if (kind_val < 1 || kind_val > 2) {
    return {FormatErrc::invalid_field, base_offset, kind_val};
  }
  if (purpose_val < 1 || purpose_val > 6) {
    return {FormatErrc::invalid_field, base_offset + 1, purpose_val};
  }
  if (cert.purpose_tag == QuorumPurposeTag::gc_erase_v20) {
    if ((supported_features & kCommunityV2FullMask) != kCommunityV2FullMask) {
      return {FormatErrc::unsupported_feature, base_offset + 1,
              kCommunityV2FullMask & ~supported_features};
    }
  } else if ((supported_features & kWave6ActiveFeatureBits) == 0) {
    return {FormatErrc::unsupported_feature, base_offset + 1,
            kWave6ActiveFeatureBits};
  }

  if (cert.signers.empty()) {
    return {FormatErrc::invalid_field, base_offset + 6, 0};
  }
  if (cert.signers.size() > kMaximumQuorumCertSigners ||
      quorum_cert_serialized_size(cert) > kMaximumQuorumCertBytes) {
    return {FormatErrc::size_limit, base_offset + 6, cert.signers.size()};
  }
  if (cert.old_quorum_min == 0 || detail::all_zero(cert.cluster_uuid) ||
      cert.raft_term == 0 || cert.committed_index == 0 ||
      detail::all_zero(cert.old_config_digest) ||
      detail::all_zero(cert.target_digest)) {
    return {FormatErrc::invalid_field, base_offset + 8};
  }
  if (cert.cert_kind == QuorumCertKind::cft_joint_old_new &&
      (cert.new_quorum_min == 0 || detail::all_zero(cert.new_config_digest))) {
    return {FormatErrc::invalid_field, base_offset + 4};
  }

  std::uint64_t prev_node_id = 0;
  for (std::size_t i = 0; i != cert.signers.size(); ++i) {
    const auto& entry = cert.signers[i];
    const std::size_t entry_off =
        base_offset + kQuorumCertHeaderSize + i * kQuorumCertEntrySize;
    if (entry.node_id == 0 || entry.key_epoch == 0 ||
        entry.config_role_mask == 0 ||
        (entry.config_role_mask & ~(kQuorumRoleOld | kQuorumRoleNew)) != 0 ||
        detail::all_zero(entry.ed25519_sig)) {
      return {FormatErrc::invalid_field, entry_off, i};
    }
    if (i != 0 && entry.node_id <= prev_node_id) {
      return {FormatErrc::noncanonical, entry_off, entry.node_id};
    }
    prev_node_id = entry.node_id;
  }
  return {};
}

inline FormatError write_quorum_cert_v21(
    Writer& writer, const QuorumCertV21& cert,
    std::uint64_t supported_features = kCommunityV2FullMask) {
  if (const auto err =
          validate_quorum_cert_v21_structure(cert, supported_features, 0);
      err.code != FormatErrc::none) {
    return err;
  }
  writer.u8(static_cast<Byte>(cert.cert_kind));
  writer.u8(static_cast<Byte>(cert.purpose_tag));
  writer.u16(cert.old_quorum_min);
  writer.u16(cert.new_quorum_min);
  writer.u16(static_cast<std::uint16_t>(cert.signers.size()));
  writer.fixed(cert.cluster_uuid);
  writer.fixed(cert.cell_uuid);
  writer.fixed(cert.authority_scope_id);
  writer.u64(cert.authority_epoch);
  writer.u64(cert.raft_term);
  writer.u64(cert.committed_index);
  writer.u64(cert.config_epoch);
  writer.fixed(cert.old_config_digest);
  writer.fixed(cert.new_config_digest);
  writer.fixed(cert.target_digest);
  for (const auto& entry : cert.signers) {
    writer.u64(entry.node_id);
    writer.u64(entry.key_epoch);
    writer.u8(entry.config_role_mask);
    writer.fixed(entry.ed25519_sig);
  }
  return {};
}

[[nodiscard]] inline Result<Bytes> encode_quorum_cert_v21(
    const QuorumCertV21& cert,
    std::uint64_t supported_features = kCommunityV2FullMask) {
  if (const auto err =
          validate_quorum_cert_v21_structure(cert, supported_features, 0);
      err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  Writer writer(quorum_cert_serialized_size(cert));
  const auto err = write_quorum_cert_v21(writer, cert, supported_features);
  if (err.code != FormatErrc::none) {
    return Result<Bytes>::failure(err.code, err.offset, err.context);
  }
  return Result<Bytes>::success(std::move(writer).take());
}

[[nodiscard]] inline Result<QuorumCertV21> decode_quorum_cert_v21(
    std::span<const Byte> input,
    std::uint64_t supported_features = kCommunityV2FullMask) {
  if (input.size() > kMaximumQuorumCertBytes) {
    return Result<QuorumCertV21>::failure(FormatErrc::size_limit, 0,
                                          input.size());
  }
  if (input.size() < kQuorumCertHeaderSize) {
    return Result<QuorumCertV21>::failure(FormatErrc::truncated, input.size());
  }
  detail::Reader reader(input);
  QuorumCertV21 cert;
  std::uint8_t kind{};
  std::uint8_t purpose{};
  std::uint16_t signer_count{};
  if (!reader.u8(kind) || !reader.u8(purpose) ||
      !reader.u16(cert.old_quorum_min) || !reader.u16(cert.new_quorum_min) ||
      !reader.u16(signer_count) || !reader.fixed(cert.cluster_uuid) ||
      !reader.fixed(cert.cell_uuid) ||
      !reader.fixed(cert.authority_scope_id) ||
      !reader.u64(cert.authority_epoch) || !reader.u64(cert.raft_term) ||
      !reader.u64(cert.committed_index) || !reader.u64(cert.config_epoch) ||
      !reader.fixed(cert.old_config_digest) ||
      !reader.fixed(cert.new_config_digest) ||
      !reader.fixed(cert.target_digest)) {
    return Result<QuorumCertV21>::failure(FormatErrc::truncated,
                                          reader.position());
  }
  cert.cert_kind = static_cast<QuorumCertKind>(kind);
  cert.purpose_tag = static_cast<QuorumPurposeTag>(purpose);
  if (signer_count > kMaximumQuorumCertSigners) {
    return Result<QuorumCertV21>::failure(FormatErrc::size_limit, 6,
                                          signer_count);
  }
  const std::size_t expected_entries_bytes =
      static_cast<std::size_t>(signer_count) * kQuorumCertEntrySize;
  if (reader.remaining() < expected_entries_bytes) {
    return Result<QuorumCertV21>::failure(FormatErrc::truncated, input.size(),
                                          kQuorumCertHeaderSize +
                                              expected_entries_bytes);
  }
  if (reader.remaining() > expected_entries_bytes) {
    return Result<QuorumCertV21>::failure(
        FormatErrc::trailing_bytes,
        kQuorumCertHeaderSize + expected_entries_bytes,
        reader.remaining() - expected_entries_bytes);
  }
  cert.signers.reserve(signer_count);
  for (std::uint16_t i = 0; i != signer_count; ++i) {
    QuorumCertSignerEntry entry;
    if (!reader.u64(entry.node_id) || !reader.u64(entry.key_epoch) ||
        !reader.u8(entry.config_role_mask) ||
        !reader.fixed(entry.ed25519_sig)) {
      return Result<QuorumCertV21>::failure(FormatErrc::truncated,
                                            reader.position());
    }
    cert.signers.push_back(entry);
  }
  if (const auto err =
          validate_quorum_cert_v21_structure(cert, supported_features, 0);
      err.code != FormatErrc::none) {
    return Result<QuorumCertV21>::failure(err.code, err.offset, err.context);
  }
  return Result<QuorumCertV21>::success(std::move(cert));
}

struct QuorumVoterKey {
  std::uint64_t node_id{};
  std::uint64_t key_epoch{};
  harnessfs::platform::crypto::Ed25519PublicKey public_key{};
  bool revoked{false};
};

struct ResolvedVoterConfig {
  Digest256 config_digest{};
  std::vector<QuorumVoterKey> voters;
};

[[nodiscard]] inline Result<QuorumCertSignerEntry> sign_quorum_cert_entry(
    const QuorumCertV21& cert, std::uint64_t node_id, std::uint64_t key_epoch,
    std::uint8_t config_role_mask, std::span<const Byte, 32> ed25519_seed) {
  if (node_id == 0 || key_epoch == 0 || config_role_mask == 0 ||
      (config_role_mask & ~(kQuorumRoleOld | kQuorumRoleNew)) != 0) {
    return Result<QuorumCertSignerEntry>::failure(FormatErrc::invalid_field);
  }
  const auto digest = quorum_cert_signing_digest(cert);
  const auto sig = harnessfs::platform::crypto::ed25519_sign(
      ed25519_seed, std::span<const Byte>(digest));
  if (!sig) {
    return Result<QuorumCertSignerEntry>::failure(FormatErrc::invalid_field);
  }
  return Result<QuorumCertSignerEntry>::success(
      {node_id, key_epoch, config_role_mask, sig.value()});
}

[[nodiscard]] inline FormatError verify_quorum_cert_v21(
    const QuorumCertV21& cert, const Digest256& expected_target_digest,
    const ResolvedVoterConfig& old_cfg,
    const std::optional<ResolvedVoterConfig>& new_cfg = std::nullopt,
    std::uint64_t committed_features = kCommunityV2FullMask) {
  if (const auto err =
          validate_quorum_cert_v21_structure(cert, committed_features, 0);
      err.code != FormatErrc::none) {
    return err;
  }
  if (cert.target_digest != expected_target_digest) {
    return {FormatErrc::invalid_field, 168};
  }
  if (detail::all_zero(old_cfg.config_digest) || old_cfg.voters.empty() ||
      cert.old_config_digest != old_cfg.config_digest) {
    return {FormatErrc::invalid_field, 104};
  }
  const std::uint16_t expected_old_min =
      static_cast<std::uint16_t>(old_cfg.voters.size() / 2U + 1U);
  if (cert.old_quorum_min != expected_old_min) {
    return {FormatErrc::invalid_field, 2, expected_old_min};
  }

  std::uint16_t expected_new_min = 0;
  if (cert.cert_kind == QuorumCertKind::cft_joint_old_new) {
    if (!new_cfg.has_value() || detail::all_zero(new_cfg->config_digest) ||
        new_cfg->voters.empty() ||
        cert.new_config_digest != new_cfg->config_digest) {
      return {FormatErrc::invalid_field, 136};
    }
    expected_new_min =
        static_cast<std::uint16_t>(new_cfg->voters.size() / 2U + 1U);
    if (cert.new_quorum_min != expected_new_min) {
      return {FormatErrc::invalid_field, 4, expected_new_min};
    }
  } else {
    const bool zero_new = detail::all_zero(cert.new_config_digest);
    const bool same_new = cert.new_config_digest == old_cfg.config_digest;
    if (!zero_new && !same_new) {
      return {FormatErrc::invalid_field, 136};
    }
    if (zero_new && cert.new_quorum_min != 0) {
      return {FormatErrc::invalid_field, 4, 0};
    }
    if (same_new && cert.new_quorum_min != 0 &&
        cert.new_quorum_min != expected_old_min) {
      return {FormatErrc::invalid_field, 4, expected_old_min};
    }
  }

  const auto find_voter = [](const ResolvedVoterConfig& cfg,
                             std::uint64_t node_id) -> const QuorumVoterKey* {
    for (const auto& v : cfg.voters) {
      if (v.node_id == node_id) {
        return &v;
      }
    }
    return nullptr;
  };

  const Digest256 signing_digest = quorum_cert_signing_digest(cert);
  std::size_t old_votes = 0;
  std::size_t new_votes = 0;

  for (std::size_t i = 0; i != cert.signers.size(); ++i) {
    const auto& entry = cert.signers[i];
    const std::size_t entry_off =
        kQuorumCertHeaderSize + i * kQuorumCertEntrySize;
    const QuorumVoterKey* old_v = find_voter(old_cfg, entry.node_id);
    const QuorumVoterKey* new_v =
        (cert.cert_kind == QuorumCertKind::cft_joint_old_new && new_cfg)
            ? find_voter(*new_cfg, entry.node_id)
            : nullptr;

    std::uint8_t computed_mask = 0;
    const QuorumVoterKey* key_holder = nullptr;
    if (old_v != nullptr) {
      if (old_v->revoked || old_v->key_epoch != entry.key_epoch) {
        return {FormatErrc::invalid_field, entry_off + 8, entry.key_epoch};
      }
      computed_mask |= kQuorumRoleOld;
      key_holder = old_v;
    }
    if (new_v != nullptr) {
      if (new_v->revoked || new_v->key_epoch != entry.key_epoch) {
        return {FormatErrc::invalid_field, entry_off + 8, entry.key_epoch};
      }
      if (key_holder != nullptr && key_holder->public_key != new_v->public_key) {
        return {FormatErrc::invalid_field, entry_off, entry.node_id};
      }
      computed_mask |= kQuorumRoleNew;
      key_holder = new_v;
    }
    if (computed_mask == 0 || entry.config_role_mask != computed_mask ||
        key_holder == nullptr) {
      return {FormatErrc::invalid_field, entry_off + 16, computed_mask};
    }
    if (!harnessfs::platform::crypto::ed25519_verify(
            key_holder->public_key, std::span<const Byte>(signing_digest),
            entry.ed25519_sig)) {
      return {FormatErrc::invalid_field, entry_off + 17, entry.node_id};
    }
    if ((computed_mask & kQuorumRoleOld) != 0) {
      ++old_votes;
    }
    if ((computed_mask & kQuorumRoleNew) != 0) {
      ++new_votes;
    }
  }

  if (old_votes < expected_old_min) {
    return {FormatErrc::invalid_field, 2, old_votes};
  }
  if (cert.cert_kind == QuorumCertKind::cft_joint_old_new &&
      new_votes < expected_new_min) {
    return {FormatErrc::invalid_field, 4, new_votes};
  }
  return {};
}

}  // namespace harnessfs::format
