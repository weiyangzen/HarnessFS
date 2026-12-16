#pragma once

#include <harnessfs/edition/decision.hpp>
#include <harnessfs/edition/w6/extension_v22.h>
#include <harnessfs/edition/w6/paged_scale_roster.hpp>
#include <harnessfs/format/w6/feature_and_opcodes.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/w6/product_placement_resolver_port.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::edition::w6 {

using Ed25519PublicKey = platform::crypto::Ed25519PublicKey;
using Signature512 = format::Signature512;
using TopologyRejectionCode = platform::ports::w6::TopologyRejectionCode;

inline constexpr std::uint64_t kCommunityMinStorageNodesV22 = 2ULL;
inline constexpr std::uint64_t kCommunityMaxStorageNodesV22 = 4ULL;
inline constexpr std::uint64_t kLegacyEnterpriseMinStorageNodesV22 = 5ULL;
inline constexpr std::uint64_t kLegacyEnterpriseMaxStorageNodesV22 = 7ULL;
inline constexpr std::uint64_t kWave6ProductMinCellNodesV22 = 8ULL;
inline constexpr std::uint64_t kWave6ProductMaxSingleCellNodesV22 = 65536ULL;

inline constexpr std::array<Byte, 4> kEntitlementCertMagic{'H', 'F', 'E', 'C'};
inline constexpr format::SchemaVersion kEntitlementCertV22Version{2, 2};
inline constexpr std::size_t kEntitlementCertV22SignedPrefixSize = 128U;
inline constexpr std::size_t kEntitlementCertV22PayloadSize = 192U;
static_assert(16U + 16U + 32U + 7U * 8U + 1U + 7U == kEntitlementCertV22SignedPrefixSize);
static_assert(kEntitlementCertV22SignedPrefixSize + 64U == kEntitlementCertV22PayloadSize);
inline constexpr std::string_view kEntitlementCertV22Domain = format::w6::domain_tag("HFS-ENTITLEMENT-CERT-v2.2");

struct EnterpriseEntitlementCertV22 {
  format::SchemaVersion version{kEntitlementCertV22Version};
  Uuid cluster_uuid{}, entitlement_serial{};
  Digest256 issuer_key_id{};
  std::uint64_t issuer_key_epoch{1};
  std::uint64_t licensed_storage_node_ceiling{}, licensed_cell_ceiling{1}, validated_qualification_ceiling{};
  std::uint64_t authorized_feature_mask{format::w6::kCommunityMask};
  std::uint64_t not_before_unix_s{}, expires_at_unix_s{};
  bool allow_legacy_5_to_7_1d_ec{true};
  std::array<Byte, 7> reserved_zero{};
  Signature512 ed25519_signature{};
  friend bool operator==(const EnterpriseEntitlementCertV22&, const EnterpriseEntitlementCertV22&) = default;
};

[[nodiscard]] Result<Digest256> entitlement_cert_v22_signing_digest(const EnterpriseEntitlementCertV22& cert);
[[nodiscard]] Result<EnterpriseEntitlementCertV22> sign_entitlement_cert_v22(
    EnterpriseEntitlementCertV22 cert, std::span<const Byte, 32> issuer_ed25519_seed);
[[nodiscard]] Status verify_entitlement_cert_v22_signature(
    const EnterpriseEntitlementCertV22& cert, const Ed25519PublicKey& trusted_issuer_public_key);
[[nodiscard]] Result<Bytes> encode_entitlement_cert_v22(const EnterpriseEntitlementCertV22& cert);
[[nodiscard]] Result<EnterpriseEntitlementCertV22> decode_entitlement_cert_v22(std::span<const Byte> input);

enum class EditionTierV22 : std::uint8_t {
  community_2_to_4 = HFS_EDITION_TIER_V22_COMMUNITY_2_TO_4,
  legacy_enterprise_5_to_7 = HFS_EDITION_TIER_V22_LEGACY_ENTERPRISE_5_TO_7,
  wave6_enterprise_single_cell = HFS_EDITION_TIER_V22_WAVE6_SINGLE_CELL,
  wave6_enterprise_federated = HFS_EDITION_TIER_V22_WAVE6_FEDERATED,
};

enum class ScaleOperationV22 : std::uint32_t {
  join = HFS_EDITION_OP_V22_JOIN,
  rejoin = HFS_EDITION_OP_V22_REJOIN,
  replace = HFS_EDITION_OP_V22_REPLACE,
  role_conversion = HFS_EDITION_OP_V22_ROLE_CONVERSION,
  remove = HFS_EDITION_OP_V22_REMOVE,
  shrink_decommission = HFS_EDITION_OP_V22_SHRINK_DECOMMISSION,
  evacuate = HFS_EDITION_OP_V22_EVACUATE,
  online_repair_scrub = HFS_EDITION_OP_V22_ONLINE_REPAIR_SCRUB,
  backup_restore = HFS_EDITION_OP_V22_BACKUP_RESTORE,
  recover_quorum = HFS_EDITION_OP_V22_RECOVER_QUORUM,
  credential_rotation = HFS_EDITION_OP_V22_CREDENTIAL_ROTATION,
  existing_membership_io = HFS_EDITION_OP_V22_EXISTING_MEMBERSHIP_IO,
  activate_wave6_features = HFS_EDITION_OP_V22_ACTIVATE_WAVE6_FEATURES,
  hfpt_restripe = HFS_EDITION_OP_V22_HFPT_RESTRIPE,
  hfpt_append_q = HFS_EDITION_OP_V22_HFPT_APPEND_Q,
  hfpt_drop_q = HFS_EDITION_OP_V22_HFPT_DROP_Q,
  hfpt_cell_move = HFS_EDITION_OP_V22_HFPT_CELL_MOVE,
  add_federated_cell = HFS_EDITION_OP_V22_ADD_FEDERATED_CELL,
  migrate_legacy_5_to_7_to_product_raid = HFS_EDITION_OP_V22_MIGRATE_LEGACY_5_TO_7_PRODUCT,
};

enum class EntitlementStatusV22 : std::uint8_t {
  not_required = 0, active_verified = 1, expired_continuity_honored = 2, absent_continuity_honored = 3,
  absent_denied = 4, expired_denied = 5, not_yet_valid_denied = 6, untrusted_or_forged = 7,
  cluster_mismatch = 8, ceiling_or_feature_insufficient = 9,
};

struct CommittedClusterBaselineV22 {
  Uuid cluster_uuid{};
  std::uint64_t topology_epoch{1}, roster_epoch{1};
  std::uint64_t committed_storage_nodes{3}, committed_high_water_storage_nodes{3};
  std::uint64_t committed_federated_cells{1}, committed_high_water_cells{1};
  std::uint64_t committed_feature_mask{format::w6::kCommunityMask};
  Digest256 committed_membership_root{}, federation_directory_root{};
  friend bool operator==(const CommittedClusterBaselineV22&, const CommittedClusterBaselineV22&) = default;
};

struct LegacyEnterprise1DProfileV22 {
  std::uint8_t data_shards{4}, parity_shards{2}, hot_replicas{3};
  std::uint64_t spare_nodes{0};
  friend constexpr bool operator==(const LegacyEnterprise1DProfileV22&, const LegacyEnterprise1DProfileV22&) = default;
};

struct ScaleAdmissionProposalV22 {
  ScaleOperationV22 operation{ScaleOperationV22::join};
  CommittedClusterBaselineV22 baseline{};
  CellUuid target_cell_uuid{};
  std::uint64_t proposed_storage_nodes{3}, proposed_federated_cells{1};
  std::uint64_t proposed_feature_mask{format::w6::kCommunityMask};
  std::uint64_t proposed_roster_epoch{1}, cell_scoped_devices{3}, cell_scoped_objects{0};
  std::vector<std::uint64_t> per_cell_storage_nodes{}, per_cell_device_counts{}, per_cell_object_counts{};
  Digest256 old_membership_root{}, new_membership_root{};
  std::string old_identity{}, new_identity{};
  bool replaced_identity_fenced{false};
  StoragePolicyOverride community_policy_override{StoragePolicyOverride::none};
  std::optional<LegacyEnterprise1DProfileV22> legacy_1d_profile{};
  std::optional<format::w6::ProductRaidGeometryV22> product_geometry{};
  std::uint64_t evaluation_unix_s{0};
  bool require_qualified_release_profile{false};
};

struct ExtensionCandidateV22 {
  const hfs_edition_extension_v22* descriptor_v22{nullptr};
  const hfs_edition_extension_v1* descriptor_v1{nullptr};
  ExtensionTrust trust{ExtensionTrust::untrusted};
};

struct TrustedEntitlementAuthorityV22 {
  Digest256 issuer_key_id{};
  std::uint64_t min_key_epoch{1};
  Ed25519PublicKey public_key{};
};

struct ScaleAdmissionDecisionV22 {
  Outcome outcome{Outcome::invalid_request};
  ExtensionDisposition extension{ExtensionDisposition::not_needed};
  TopologyRejectionCode rejection_code{TopologyRejectionCode::none};
  EditionTierV22 tier{EditionTierV22::community_2_to_4};
  EntitlementStatusV22 entitlement_status{EntitlementStatusV22::not_required};
  std::uint64_t current_storage_nodes{}, proposed_storage_nodes{};
  std::uint64_t current_federated_cells{}, proposed_federated_cells{};
  std::uint64_t aggregate_cluster_devices{}, aggregate_cluster_objects{};
  bool net_expansion{false}, continuity_operation{false};
  bool qualified_release_profile{false}, contains_replication_axis{false};
  std::optional<CommunityStorageProfile> community_profile{};
  std::optional<LegacyEnterprise1DProfileV22> legacy_enterprise_profile{};
  std::optional<format::w6::DerivedProductMetrics> product_metrics{};
  std::string detail{};

  [[nodiscard]] bool admitted() const noexcept {
    return outcome == Outcome::admitted && rejection_code == TopologyRejectionCode::none;
  }
  [[nodiscard]] std::string_view stable_code() const noexcept { return to_string(outcome); }
};

class ScaleAdmissionEngineV22 final {
 public:
  ScaleAdmissionEngineV22() = default;
  [[nodiscard]] Status register_trusted_authority(const TrustedEntitlementAuthorityV22& authority);
  void clear_trusted_authorities() noexcept;

  [[nodiscard]] ScaleAdmissionDecisionV22 decide(
      const ScaleAdmissionProposalV22& proposal,
      const std::optional<EnterpriseEntitlementCertV22>& entitlement = std::nullopt,
      ExtensionCandidateV22 extension = {}) const noexcept;

  struct CertExtensionContextV22 {
    const ScaleAdmissionEngineV22* engine{nullptr};
    const EnterpriseEntitlementCertV22* cert{nullptr};
  };
  [[nodiscard]] static hfs_edition_extension_v22 make_signed_cert_extension_v22(CertExtensionContextV22* ctx) noexcept;

 private:
  [[nodiscard]] const TrustedEntitlementAuthorityV22* find_authority(const Digest256& issuer_key_id) const noexcept;
  std::vector<TrustedEntitlementAuthorityV22> trusted_authorities_;
};

[[nodiscard]] Result<ScaleAdmissionProposalV22> adapt_legacy_proposal_v1(
    const Proposal& legacy_proposal, const Uuid& cluster_uuid,
    const CellUuid& cell_uuid, const Digest256& membership_root);

[[nodiscard]] std::string_view to_string(EditionTierV22 tier) noexcept;
[[nodiscard]] std::string_view to_string(ScaleOperationV22 op) noexcept;
[[nodiscard]] std::string_view to_string(EntitlementStatusV22 status) noexcept;

}  // namespace harnessfs::edition::w6
