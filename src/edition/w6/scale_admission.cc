#include <harnessfs/edition/w6/scale_admission.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <algorithm>
#include <limits>
#include <new>
#include <set>
#include <type_traits>

namespace harnessfs::edition::w6 {
namespace {

static_assert(std::is_standard_layout_v<hfs_edition_scale_counters_v22>);
static_assert(std::is_standard_layout_v<hfs_edition_geometry_v22>);
static_assert(std::is_standard_layout_v<hfs_edition_request_v22>);
static_assert(std::is_standard_layout_v<hfs_edition_decision_v22>);
static_assert(std::is_standard_layout_v<hfs_edition_extension_v22>);

inline constexpr std::uint64_t kWave6EnterpriseFeatureBits = format::kWave6ActiveFeatureBits;  // 0x0E30
inline constexpr std::uint64_t kWave6ProductFeatureBits =
    format::kProductRaidFeature | format::kOnlineGeometryTransitionFeature | format::kMultiCellFederationFeature;

template <class Arr>
bool all_zero(const Arr& bytes) noexcept {
  return std::all_of(bytes.begin(), bytes.end(), [](Byte b) { return b == 0U; });
}

bool all_zero_span(std::span<const Byte> bytes) noexcept {
  return std::all_of(bytes.begin(), bytes.end(), [](Byte b) { return b == 0U; });
}

bool valid_printable_identity(std::string_view id) noexcept {
  return !id.empty() && id.size() <= kMaximumIdentityBytes &&
         std::all_of(id.begin(), id.end(), [](unsigned char ch) { return ch >= 0x21U && ch <= 0x7EU; });
}

bool valid_operation(ScaleOperationV22 op) noexcept {
  const auto raw = static_cast<std::uint32_t>(op);
  return raw >= HFS_EDITION_OP_V22_JOIN && raw <= HFS_EDITION_OP_V22_MIGRATE_LEGACY_5_TO_7_PRODUCT;
}

bool is_continuity_capable_operation(ScaleOperationV22 op) noexcept {
  switch (op) {
    case ScaleOperationV22::rejoin:
    case ScaleOperationV22::replace:
    case ScaleOperationV22::role_conversion:
    case ScaleOperationV22::remove:
    case ScaleOperationV22::shrink_decommission:
    case ScaleOperationV22::evacuate:
    case ScaleOperationV22::online_repair_scrub:
    case ScaleOperationV22::backup_restore:
    case ScaleOperationV22::recover_quorum:
    case ScaleOperationV22::credential_rotation:
    case ScaleOperationV22::existing_membership_io: return true;
    default: return false;
  }
}

bool operation_mutates_membership_root(ScaleOperationV22 op) noexcept {
  switch (op) {
    case ScaleOperationV22::join:
    case ScaleOperationV22::replace:
    case ScaleOperationV22::role_conversion:
    case ScaleOperationV22::remove:
    case ScaleOperationV22::shrink_decommission:
    case ScaleOperationV22::add_federated_cell:
    case ScaleOperationV22::migrate_legacy_5_to_7_to_product_raid: return true;
    default: return false;
  }
}

Status validate_entitlement_cert_fields(const EnterpriseEntitlementCertV22& cert) noexcept {
  if (cert.version != kEntitlementCertV22Version)
    return Status::failure(PortErrc::invalid_argument, "unsupported entitlement cert version");
  if (!all_zero(cert.reserved_zero))
    return Status::failure(PortErrc::invalid_argument, "non-zero reserved bytes in entitlement cert");
  if (all_zero(cert.cluster_uuid) || all_zero(cert.entitlement_serial) || all_zero(cert.issuer_key_id) ||
      cert.issuer_key_epoch == 0ULL || cert.licensed_storage_node_ceiling == 0ULL ||
      cert.licensed_cell_ceiling == 0ULL || cert.expires_at_unix_s <= cert.not_before_unix_s)
    return Status::failure(PortErrc::invalid_argument, "malformed entitlement certificate bounds");
  if ((cert.authorized_feature_mask & format::w6::kRetiredFeatureMask) != 0ULL ||
      (cert.authorized_feature_mask & ~format::w6::kFullV22Mask) != 0ULL ||
      !format::feature_implications_satisfied(cert.authorized_feature_mask))
    return Status::failure(PortErrc::unsupported_feature, "entitlement cert carries retired or invalid mask");
  return Status::success();
}

void write_entitlement_cert_prefix(format::Writer& w, const EnterpriseEntitlementCertV22& cert) {
  w.fixed(cert.cluster_uuid);
  w.fixed(cert.entitlement_serial);
  w.fixed(cert.issuer_key_id);
  w.u64(cert.issuer_key_epoch);
  w.u64(cert.licensed_storage_node_ceiling);
  w.u64(cert.licensed_cell_ceiling);
  w.u64(cert.validated_qualification_ceiling);
  w.u64(cert.authorized_feature_mask);
  w.u64(cert.not_before_unix_s);
  w.u64(cert.expires_at_unix_s);
  w.u8(cert.allow_legacy_5_to_7_1d_ec ? 1U : 0U);
  w.fixed(cert.reserved_zero);
}

ScaleAdmissionDecisionV22 reject_decision(
    Outcome outcome, TopologyRejectionCode code, std::string detail,
    EntitlementStatusV22 ent_status = EntitlementStatusV22::not_required,
    ExtensionDisposition ext_disp = ExtensionDisposition::not_needed) {
  ScaleAdmissionDecisionV22 d{};
  d.outcome = outcome;
  d.rejection_code = code;
  d.entitlement_status = ent_status;
  d.extension = ext_disp;
  d.detail = std::move(detail);
  return d;
}

bool has_empty_product_axis(const format::w6::ProductRaidGeometryV22& g) noexcept {
  const std::size_t limit = std::min<std::size_t>(g.dimensions, format::w6::kMaxProductDimensions);
  for (std::size_t i = 0; i < limit; ++i)
    if (g.axis_bits[i] >= 1U && g.axis_bits[i] <= 8U && (1U << g.axis_bits[i]) <= g.axis_parity[i]) return true;
  return false;
}

bool geometry_has_replication_axis(const format::w6::ProductRaidGeometryV22& g) noexcept {
  const std::size_t limit = std::min<std::size_t>(g.dimensions, format::w6::kMaxProductDimensions);
  for (std::size_t i = 0; i < limit; ++i)
    if (format::w6::is_replication_axis(g.axis_bits[i], g.axis_parity[i])) return true;
  return false;
}

std::int32_t signed_cert_decide_c11_v22(
    void* raw_ctx, const hfs_edition_request_v22* req, hfs_edition_decision_v22* out) noexcept {
  if (raw_ctx == nullptr || req == nullptr || out == nullptr) return -1;
  if (req->struct_size != HFS_EDITION_REQUEST_V22_SIZE || req->abi_version != HFS_EDITION_EXTENSION_ABI_V22 ||
      out->struct_size != HFS_EDITION_DECISION_V22_SIZE || out->abi_version != HFS_EDITION_EXTENSION_ABI_V22 ||
      req->reserved0 != 0U || !all_zero_span(std::span<const Byte>(req->reserved, 32U)))
    return -2;
  const auto* ctx = static_cast<const ScaleAdmissionEngineV22::CertExtensionContextV22*>(raw_ctx);
  if (ctx->engine == nullptr || ctx->cert == nullptr) return -3;

  out->outcome = HFS_EDITION_V22_ENTERPRISE_REQUIRED;
  out->reason = HFS_EDITION_V22_REASON_ENTITLEMENT_REQUIRED;
  out->rejection_code = static_cast<std::uint16_t>(TopologyRejectionCode::e_entitlement_expansion_denied);

  const auto& cert = *ctx->cert;
  if (!validate_entitlement_cert_fields(cert).ok()) return -4;

  ScaleAdmissionProposalV22 probe{};
  probe.operation = ScaleOperationV22::join;
  std::copy_n(req->cluster_uuid, 16U, probe.baseline.cluster_uuid.begin());
  std::copy_n(req->target_cell_uuid, 16U, probe.target_cell_uuid.begin());
  std::copy_n(req->old_membership_root, 32U, probe.baseline.committed_membership_root.begin());
  probe.old_membership_root = probe.baseline.committed_membership_root;
  std::copy_n(req->new_membership_root, 32U, probe.new_membership_root.begin());
  probe.baseline.topology_epoch = req->topology_epoch;
  probe.baseline.roster_epoch = req->roster_epoch;
  probe.proposed_roster_epoch = req->roster_epoch + 1ULL;
  probe.baseline.committed_storage_nodes = req->counters.current_storage_nodes;
  probe.baseline.committed_high_water_storage_nodes =
      std::max(req->counters.committed_high_water_storage_nodes, req->counters.current_storage_nodes);
  probe.baseline.committed_federated_cells = std::max<std::uint64_t>(1ULL, req->counters.current_federated_cells);
  probe.baseline.committed_high_water_cells =
      std::max(req->counters.committed_high_water_cells, probe.baseline.committed_federated_cells);
  probe.baseline.committed_feature_mask = req->current_committed_features;
  probe.proposed_storage_nodes = req->counters.proposed_storage_nodes;
  probe.proposed_federated_cells = req->counters.proposed_federated_cells;
  probe.proposed_feature_mask = req->proposed_committed_features;
  probe.cell_scoped_devices = std::max<std::uint64_t>(1ULL, req->counters.cell_scoped_devices);
  probe.cell_scoped_objects = req->counters.cell_scoped_objects;
  probe.evaluation_unix_s = req->evaluation_unix_s;
  probe.require_qualified_release_profile = (req->require_qualified_profile != 0U);
  probe.new_identity = "c11-probe-node";

  const auto eval = ctx->engine->decide(probe, cert, {});
  out->licensed_storage_node_ceiling = cert.licensed_storage_node_ceiling;
  out->licensed_cell_ceiling = cert.licensed_cell_ceiling;
  out->validated_qualification_ceiling = cert.validated_qualification_ceiling;
  out->authorized_feature_mask = cert.authorized_feature_mask;
  out->entitlement_expires_at_unix_s = cert.expires_at_unix_s;
  out->edition_tier = static_cast<std::uint8_t>(eval.tier);
  out->qualified_release_profile = eval.qualified_release_profile ? 1U : 0U;
  out->rejection_code = static_cast<std::uint16_t>(eval.rejection_code);

  if (eval.admitted()) {
    out->outcome = HFS_EDITION_V22_ADMITTED;
    out->reason = HFS_EDITION_V22_REASON_NONE;
    return 0;
  }
  if (eval.entitlement_status == EntitlementStatusV22::expired_denied ||
      eval.entitlement_status == EntitlementStatusV22::not_yet_valid_denied) {
    out->reason = HFS_EDITION_V22_REASON_ENTITLEMENT_EXPIRED;
  } else if (eval.entitlement_status == EntitlementStatusV22::cluster_mismatch) {
    out->reason = HFS_EDITION_V22_REASON_CLUSTER_UUID_MISMATCH;
  } else if (eval.rejection_code == TopologyRejectionCode::e_unvalidated_scale) {
    out->outcome = HFS_EDITION_V22_REJECTED_POLICY;
    out->reason = HFS_EDITION_V22_REASON_QUALIFICATION_CEILING;
  } else if (eval.entitlement_status == EntitlementStatusV22::ceiling_or_feature_insufficient) {
    out->reason = HFS_EDITION_V22_REASON_LICENSED_CEILING;
  }
  return 0;
}

}  // namespace

Result<Digest256> entitlement_cert_v22_signing_digest(const EnterpriseEntitlementCertV22& cert) {
  if (const auto st = validate_entitlement_cert_fields(cert); !st.ok())
    return Result<Digest256>::failure(st.error());
  format::Writer w(kEntitlementCertV22SignedPrefixSize);
  write_entitlement_cert_prefix(w, cert);
  platform::crypto::Blake3Hasher h;
  h.update(kEntitlementCertV22Domain);
  h.update_le16(cert.version.major);
  h.update_le16(cert.version.minor);
  h.update(w.bytes());
  return Result<Digest256>::success(h.finalize());
}

Result<EnterpriseEntitlementCertV22> sign_entitlement_cert_v22(
    EnterpriseEntitlementCertV22 cert, std::span<const Byte, 32> issuer_ed25519_seed) {
  const auto dig = entitlement_cert_v22_signing_digest(cert);
  if (!dig) return Result<EnterpriseEntitlementCertV22>::failure(dig.error());
  const auto sig = platform::crypto::ed25519_sign(issuer_ed25519_seed, std::span<const Byte>(dig.value()));
  if (!sig)
    return Result<EnterpriseEntitlementCertV22>::failure(PortErrc::invalid_argument, "Ed25519 signing failed");
  cert.ed25519_signature = sig.value();
  return Result<EnterpriseEntitlementCertV22>::success(cert);
}

Status verify_entitlement_cert_v22_signature(
    const EnterpriseEntitlementCertV22& cert, const Ed25519PublicKey& trusted_issuer_public_key) {
  if (all_zero(trusted_issuer_public_key) || all_zero(cert.ed25519_signature))
    return Status::failure(PortErrc::unauthenticated, "empty public key or entitlement signature");
  const auto dig = entitlement_cert_v22_signing_digest(cert);
  if (!dig) return Status::failure(dig.error());
  if (!platform::crypto::ed25519_verify(
          trusted_issuer_public_key, std::span<const Byte>(dig.value()), cert.ed25519_signature))
    return Status::failure(PortErrc::unauthenticated, "entitlement Ed25519 signature verification failed");
  return Status::success();
}

Result<Bytes> encode_entitlement_cert_v22(const EnterpriseEntitlementCertV22& cert) {
  if (const auto st = validate_entitlement_cert_fields(cert); !st.ok()) return Result<Bytes>::failure(st.error());
  if (all_zero(cert.ed25519_signature))
    return Result<Bytes>::failure(PortErrc::invalid_argument, "entitlement cert signature is all-zero");
  return Result<Bytes>::success(format::detail::encode_framed_with(
      kEntitlementCertMagic, cert.version, kEntitlementCertV22PayloadSize, [&](format::Writer& w) {
        write_entitlement_cert_prefix(w, cert);
        w.fixed(cert.ed25519_signature);
      }));
}

Result<EnterpriseEntitlementCertV22> decode_entitlement_cert_v22(std::span<const Byte> input) {
  auto frame = format::detail::decode_frame(input, kEntitlementCertMagic, {2, 2, 2}, kEntitlementCertV22PayloadSize);
  if (!frame || frame.value().payload.size() != kEntitlementCertV22PayloadSize)
    return Result<EnterpriseEntitlementCertV22>::failure(PortErrc::corrupt_data, "invalid framed HFEC v2.2 cert");
  EnterpriseEntitlementCertV22 cert;
  cert.version = frame.value().version;
  format::detail::Reader r(frame.value().payload);
  Byte allow_legacy{};
  if (!r.fixed(cert.cluster_uuid) || !r.fixed(cert.entitlement_serial) || !r.fixed(cert.issuer_key_id) ||
      !r.u64(cert.issuer_key_epoch) || !r.u64(cert.licensed_storage_node_ceiling) ||
      !r.u64(cert.licensed_cell_ceiling) || !r.u64(cert.validated_qualification_ceiling) ||
      !r.u64(cert.authorized_feature_mask) || !r.u64(cert.not_before_unix_s) || !r.u64(cert.expires_at_unix_s) ||
      !r.u8(allow_legacy) || !r.fixed(cert.reserved_zero) || !r.fixed(cert.ed25519_signature))
    return Result<EnterpriseEntitlementCertV22>::failure(PortErrc::corrupt_data, "truncated HFEC v2.2 payload");
  if (allow_legacy > 1U || all_zero(cert.ed25519_signature))
    return Result<EnterpriseEntitlementCertV22>::failure(PortErrc::corrupt_data, "noncanonical HFEC v2.2 flag/sig");
  cert.allow_legacy_5_to_7_1d_ec = (allow_legacy == 1U);
  if (const auto st = validate_entitlement_cert_fields(cert); !st.ok())
    return Result<EnterpriseEntitlementCertV22>::failure(st.error());
  return Result<EnterpriseEntitlementCertV22>::success(cert);
}

Status ScaleAdmissionEngineV22::register_trusted_authority(const TrustedEntitlementAuthorityV22& authority) {
  if (all_zero(authority.issuer_key_id) || all_zero(authority.public_key) || authority.min_key_epoch == 0ULL)
    return Status::failure(PortErrc::invalid_argument, "invalid trusted entitlement authority");
  for (auto& existing : trusted_authorities_) {
    if (platform::crypto::constant_time_equal(existing.issuer_key_id, authority.issuer_key_id)) {
      if (!platform::crypto::constant_time_equal(existing.public_key, authority.public_key))
        return Status::failure(PortErrc::conflict, "conflicting public key for issuer_key_id");
      if (authority.min_key_epoch < existing.min_key_epoch)
        return Status::failure(PortErrc::stale_epoch, "cannot downgrade authority min_key_epoch");
      existing.min_key_epoch = authority.min_key_epoch;
      return Status::success();
    }
  }
  trusted_authorities_.push_back(authority);
  return Status::success();
}

void ScaleAdmissionEngineV22::clear_trusted_authorities() noexcept { trusted_authorities_.clear(); }

const TrustedEntitlementAuthorityV22* ScaleAdmissionEngineV22::find_authority(
    const Digest256& issuer_key_id) const noexcept {
  for (const auto& auth : trusted_authorities_)
    if (platform::crypto::constant_time_equal(auth.issuer_key_id, issuer_key_id)) return &auth;
  return nullptr;
}

hfs_edition_extension_v22 ScaleAdmissionEngineV22::make_signed_cert_extension_v22(
    CertExtensionContextV22* ctx) noexcept {
  hfs_edition_extension_v22 ext{};
  ext.struct_size = HFS_EDITION_EXTENSION_V22_SIZE;
  ext.abi_version = HFS_EDITION_EXTENSION_ABI_V22;
  ext.context = ctx;
  ext.decide = &signed_cert_decide_c11_v22;
  return ext;
}

ScaleAdmissionDecisionV22 ScaleAdmissionEngineV22::decide(
    const ScaleAdmissionProposalV22& proposal,
    const std::optional<EnterpriseEntitlementCertV22>& entitlement,
    ExtensionCandidateV22 extension) const noexcept {
  try {
    const auto& base = proposal.baseline;
    constexpr std::uint64_t kU64Max = std::numeric_limits<std::uint64_t>::max();
    if (!valid_operation(proposal.operation) || all_zero(base.cluster_uuid) || base.topology_epoch == 0ULL ||
        base.roster_epoch == 0ULL || proposal.proposed_roster_epoch < base.roster_epoch ||
        base.committed_federated_cells == 0ULL || proposal.proposed_federated_cells == 0ULL ||
        base.committed_storage_nodes < kCommunityMinStorageNodesV22 ||
        proposal.proposed_storage_nodes < kCommunityMinStorageNodesV22 ||
        base.committed_high_water_storage_nodes < base.committed_storage_nodes ||
        base.committed_high_water_cells < base.committed_federated_cells || proposal.cell_scoped_devices == 0ULL ||
        proposal.proposed_storage_nodes == kU64Max || proposal.cell_scoped_devices == kU64Max ||
        proposal.proposed_federated_cells == kU64Max)
      return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input,
                             "invalid operation, zero/UINT64_MAX counter, or < 2 storage nodes");

    if (((base.committed_feature_mask | proposal.proposed_feature_mask) & format::w6::kRetiredFeatureMask) != 0ULL ||
        ((base.committed_feature_mask | proposal.proposed_feature_mask) & ~format::w6::kFullV22Mask) != 0ULL ||
        !format::feature_implications_satisfied(base.committed_feature_mask) ||
        !format::feature_implications_satisfied(proposal.proposed_feature_mask) ||
        (base.committed_feature_mask & proposal.proposed_feature_mask) != base.committed_feature_mask)
      return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_edition_limit,
                             "invalid, retired (0x01C0), or non-monotonic feature mask");

    if (all_zero(base.committed_membership_root) || all_zero(proposal.old_membership_root) ||
        all_zero(proposal.new_membership_root))
      return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "zero roster root");
    if (!platform::crypto::constant_time_equal(proposal.old_membership_root, base.committed_membership_root))
      return reject_decision(Outcome::stale_plan, TopologyRejectionCode::e_quorum_unavailable,
                             "old_membership_root mismatches committed baseline root");
    if (operation_mutates_membership_root(proposal.operation) &&
        (proposal.proposed_roster_epoch <= base.roster_epoch ||
         platform::crypto::constant_time_equal(proposal.old_membership_root, proposal.new_membership_root)))
      return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input,
                             "membership mutation requires advancing roster epoch & fresh root");

    if (!proposal.per_cell_storage_nodes.empty()) {
      if (proposal.per_cell_storage_nodes.size() != proposal.proposed_federated_cells ||
          std::any_of(proposal.per_cell_storage_nodes.begin(), proposal.per_cell_storage_nodes.end(),
                      [](std::uint64_t cn) { return cn == 0ULL; }))
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "invalid per_cell_nodes");
      const auto sum_nodes = checked_aggregate_sum_u64(proposal.per_cell_storage_nodes);
      if (!sum_nodes || sum_nodes.value() != proposal.proposed_storage_nodes)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "cell node sum mismatch");
    }

    std::uint64_t agg_devices = 0ULL;
    if (!proposal.per_cell_device_counts.empty()) {
      if (proposal.per_cell_device_counts.size() != proposal.proposed_federated_cells)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "bad cell device vec");
      const auto sum_devs = checked_aggregate_sum_u64(proposal.per_cell_device_counts);
      if (!sum_devs || sum_devs.value() == 0ULL)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "device sum overflow");
      agg_devices = sum_devs.value();
    } else {
      const auto prod_devs = checked_mul_u64(proposal.proposed_federated_cells, proposal.cell_scoped_devices);
      if (!prod_devs)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "device mul overflow");
      agg_devices = prod_devs.value();
    }
    if (agg_devices < proposal.proposed_storage_nodes)
      return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "devices < storage nodes");

    std::uint64_t agg_objects = 0ULL;
    if (!proposal.per_cell_object_counts.empty()) {
      if (proposal.per_cell_object_counts.size() != proposal.proposed_federated_cells)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "bad cell object vec");
      const auto sum_objs = checked_aggregate_sum_u64(proposal.per_cell_object_counts);
      if (!sum_objs)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "object sum overflow");
      agg_objects = sum_objs.value();
    } else {
      const auto prod_objs = checked_mul_u64(proposal.proposed_federated_cells, proposal.cell_scoped_objects);
      if (!prod_objs)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "object mul overflow");
      agg_objects = prod_objs.value();
    }

    switch (proposal.operation) {
      case ScaleOperationV22::join:
        if (proposal.proposed_storage_nodes < base.committed_storage_nodes || !proposal.old_identity.empty() ||
            !valid_printable_identity(proposal.new_identity))
          return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "invalid join args");
        break;
      case ScaleOperationV22::rejoin:
        if (proposal.proposed_storage_nodes != base.committed_storage_nodes ||
            proposal.proposed_federated_cells != base.committed_federated_cells || !proposal.replaced_identity_fenced ||
            !valid_printable_identity(proposal.old_identity) || proposal.old_identity != proposal.new_identity)
          return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "invalid rejoin args");
        break;
      case ScaleOperationV22::replace:
        if (proposal.proposed_storage_nodes != base.committed_storage_nodes ||
            proposal.proposed_federated_cells != base.committed_federated_cells || !proposal.replaced_identity_fenced ||
            !valid_printable_identity(proposal.old_identity) || !valid_printable_identity(proposal.new_identity) ||
            proposal.old_identity == proposal.new_identity)
          return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "invalid replace args");
        break;
      case ScaleOperationV22::remove:
      case ScaleOperationV22::shrink_decommission:
        if (proposal.proposed_storage_nodes > base.committed_storage_nodes ||
            proposal.proposed_federated_cells > base.committed_federated_cells ||
            (proposal.proposed_storage_nodes == base.committed_storage_nodes &&
             proposal.proposed_federated_cells == base.committed_federated_cells))
          return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "shrink must decrease");
        break;
      case ScaleOperationV22::add_federated_cell:
        if (proposal.proposed_federated_cells <= base.committed_federated_cells ||
            proposal.proposed_storage_nodes <= base.committed_storage_nodes)
          return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "cell add must grow");
        break;
      case ScaleOperationV22::migrate_legacy_5_to_7_to_product_raid:
        if (base.committed_storage_nodes < kLegacyEnterpriseMinStorageNodesV22 ||
            base.committed_storage_nodes > kLegacyEnterpriseMaxStorageNodesV22 ||
            proposal.proposed_storage_nodes < kWave6ProductMinCellNodesV22 ||
            (proposal.proposed_feature_mask & format::kProductRaidFeature) == 0ULL ||
            !proposal.product_geometry.has_value())
          return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_edition_limit,
                                 "5..7 migration requires 5..7 baseline, >= 8 target & HFPR");
        break;
      default: break;
    }

    const std::uint64_t delta_features = proposal.proposed_feature_mask & ~base.committed_feature_mask;
    const bool node_expansion = proposal.proposed_storage_nodes > base.committed_storage_nodes ||
                                proposal.proposed_storage_nodes > base.committed_high_water_storage_nodes;
    const bool cell_expansion = proposal.proposed_federated_cells > base.committed_federated_cells ||
                                proposal.proposed_federated_cells > base.committed_high_water_cells;
    const bool net_expansion =
        node_expansion || cell_expansion || (delta_features != 0ULL) || !is_continuity_capable_operation(proposal.operation);
    const bool continuity_op = !net_expansion && is_continuity_capable_operation(proposal.operation);

    ScaleAdmissionDecisionV22 decision{};
    decision.current_storage_nodes = base.committed_storage_nodes;
    decision.proposed_storage_nodes = proposal.proposed_storage_nodes;
    decision.current_federated_cells = base.committed_federated_cells;
    decision.proposed_federated_cells = proposal.proposed_federated_cells;
    decision.aggregate_cluster_devices = agg_devices;
    decision.aggregate_cluster_objects = agg_objects;
    decision.net_expansion = net_expansion;
    decision.continuity_operation = continuity_op;

    const bool uses_wave6_product =
        (proposal.proposed_feature_mask & kWave6ProductFeatureBits) != 0ULL || proposal.product_geometry.has_value();

    if (proposal.proposed_federated_cells > 1ULL || proposal.operation == ScaleOperationV22::hfpt_cell_move ||
        proposal.operation == ScaleOperationV22::add_federated_cell) {
      decision.tier = EditionTierV22::wave6_enterprise_federated;
      if (proposal.proposed_federated_cells < 2ULL)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_edition_limit, "need >= 2 cells");
      const std::uint64_t req_fed = (proposal.operation == ScaleOperationV22::hfpt_cell_move)
                                        ? format::w6::kProductSwitchFederationMask
                                        : format::w6::kProductFederationMask;
      if ((proposal.proposed_feature_mask & req_fed) != req_fed)
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_edition_limit, "missing fed bits");
      const auto min_fed_nodes = checked_mul_u64(proposal.proposed_federated_cells, kWave6ProductMinCellNodesV22);
      if (!min_fed_nodes || proposal.proposed_storage_nodes < min_fed_nodes.value() ||
          std::any_of(proposal.per_cell_storage_nodes.begin(), proposal.per_cell_storage_nodes.end(),
                      [](std::uint64_t cn) { return cn < kWave6ProductMinCellNodesV22; }))
        return reject_decision(Outcome::invariant_rejected, TopologyRejectionCode::e_edition_limit, "cell < 8 nodes");
    } else if (proposal.proposed_storage_nodes <= kCommunityMaxStorageNodesV22 && !uses_wave6_product &&
               (proposal.proposed_feature_mask & kWave6EnterpriseFeatureBits) == 0ULL &&
               proposal.community_policy_override != StoragePolicyOverride::legacy_raid6 &&
               !proposal.legacy_1d_profile.has_value()) {
      decision.tier = EditionTierV22::community_2_to_4;
      const auto profile = resolve_community_storage_profile(
          static_cast<std::uint32_t>(proposal.proposed_storage_nodes), StoragePolicyOverride::raid5);
      if (!profile.has_value())
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_edition_limit, "bad Community profile");
      decision.community_profile = profile;
      decision.outcome = Outcome::admitted;
      decision.extension = ExtensionDisposition::not_needed;
      decision.entitlement_status = EntitlementStatusV22::not_required;
      decision.detail = continuity_op ? "Community continuity admitted" : "Community 2..4-node plain 1D RAID-5 admitted";
      return decision;
    } else if (proposal.proposed_storage_nodes <= kCommunityMaxStorageNodesV22) {
      if (uses_wave6_product)
        return reject_decision(entitlement.has_value() ? Outcome::invariant_rejected : Outcome::enterprise_required,
                               TopologyRejectionCode::e_edition_limit, "Product RAID requires >= 8 storage nodes");
      if (proposal.proposed_storage_nodes == 2ULL &&
          proposal.community_policy_override == StoragePolicyOverride::legacy_raid6)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_edition_limit, "2-node RAID-6 invalid");
      decision.tier = EditionTierV22::community_2_to_4;
      decision.community_profile = resolve_community_storage_profile(
          static_cast<std::uint32_t>(proposal.proposed_storage_nodes), proposal.community_policy_override);
    } else if (proposal.proposed_storage_nodes <= kLegacyEnterpriseMaxStorageNodesV22) {
      decision.tier = EditionTierV22::legacy_enterprise_5_to_7;
      if (uses_wave6_product)
        return reject_decision(entitlement.has_value() ? Outcome::invariant_rejected : Outcome::enterprise_required,
                               TopologyRejectionCode::e_edition_limit, "5..7 Legacy Enterprise uses 1D EC; HFPR >= 8");
      LegacyEnterprise1DProfileV22 leg = proposal.legacy_1d_profile.value_or(LegacyEnterprise1DProfileV22{
          4U, static_cast<std::uint8_t>(proposal.proposed_storage_nodes >= 6ULL ? 2U : 1U), 3U, 0ULL});
      const std::uint64_t width = static_cast<std::uint64_t>(leg.data_shards) + leg.parity_shards;
      if (leg.data_shards == 0U || (leg.parity_shards != 1U && leg.parity_shards != 2U) ||
          (leg.hot_replicas != 2U && leg.hot_replicas != 3U) || width > proposal.proposed_storage_nodes)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_edition_limit, "bad 5..7 1D EC k+m");
      leg.spare_nodes = proposal.proposed_storage_nodes - width;
      decision.legacy_enterprise_profile = leg;
    } else {
      decision.tier = EditionTierV22::wave6_enterprise_single_cell;
    }

    if ((proposal.operation == ScaleOperationV22::hfpt_restripe ||
         proposal.operation == ScaleOperationV22::hfpt_append_q ||
         proposal.operation == ScaleOperationV22::hfpt_drop_q) &&
        (proposal.proposed_feature_mask & format::w6::kProductSwitchMask) != format::w6::kProductSwitchMask)
      return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_edition_limit, "HFPT needs 0x060F");

    if (proposal.product_geometry.has_value()) {
      const auto& geom = *proposal.product_geometry;
      if (has_empty_product_axis(geom))
        return reject_decision(Outcome::invariant_rejected, TopologyRejectionCode::e_empty_axis, "empty axis s_i<=p_i");
      if ((proposal.proposed_feature_mask & format::kProductRaidFeature) == 0ULL)
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_edition_limit, "HFPR needs bit 9");
      if (format::w6::validate_hfpr_v22(geom, format::w6::kFullV22Mask, proposal.proposed_feature_mask).code !=
          format::FormatErrc::none)
        return reject_decision(Outcome::invariant_rejected, TopologyRejectionCode::e_edition_limit, "invalid HFPR v2.2");
      const auto metrics = format::w6::compute_product_geometry_metrics(geom);
      if (!metrics || geom.total_positions < kWave6ProductMinCellNodesV22 ||
          geom.total_positions > kWave6ProductMaxSingleCellNodesV22)
        return reject_decision(Outcome::invariant_rejected, TopologyRejectionCode::e_edition_limit, "HFPR range [8,65536]");
      if (decision.tier == EditionTierV22::wave6_enterprise_single_cell &&
          proposal.proposed_storage_nodes < geom.total_positions)
        return reject_decision(Outcome::invariant_rejected, TopologyRejectionCode::e_edition_limit, "nodes < N_c");
      if (decision.tier == EditionTierV22::wave6_enterprise_federated) {
        const auto min_needed = checked_mul_u64(proposal.proposed_federated_cells, geom.total_positions);
        if (!min_needed || proposal.proposed_storage_nodes < min_needed.value() ||
            std::any_of(proposal.per_cell_storage_nodes.begin(), proposal.per_cell_storage_nodes.end(),
                        [&](std::uint64_t cn) { return cn < geom.total_positions; }))
          return reject_decision(Outcome::invariant_rejected, TopologyRejectionCode::e_edition_limit, "fed nodes < M*N_c");
      }
      decision.product_metrics = metrics.value();
      decision.contains_replication_axis = geometry_has_replication_axis(geom);
    }

    // ENTITLEMENT CONTINUITY LAW: committed-membership continuity ALWAYS authorized.
    if (continuity_op) {
      decision.outcome = Outcome::admitted;
      decision.rejection_code = TopologyRejectionCode::none;
      decision.extension = ExtensionDisposition::not_needed;
      if (!entitlement.has_value()) {
        decision.entitlement_status = EntitlementStatusV22::absent_continuity_honored;
      } else {
        const auto* auth = find_authority(entitlement->issuer_key_id);
        const bool sig_ok = auth != nullptr && entitlement->issuer_key_epoch >= auth->min_key_epoch &&
                            verify_entitlement_cert_v22_signature(*entitlement, auth->public_key).ok() &&
                            platform::crypto::constant_time_equal(entitlement->cluster_uuid, base.cluster_uuid);
        const bool time_ok = sig_ok && proposal.evaluation_unix_s >= entitlement->not_before_unix_s &&
                             proposal.evaluation_unix_s < entitlement->expires_at_unix_s;
        decision.entitlement_status =
            time_ok ? EntitlementStatusV22::active_verified : EntitlementStatusV22::expired_continuity_honored;
        decision.qualified_release_profile =
            sig_ok && entitlement->validated_qualification_ceiling > 0ULL &&
            proposal.proposed_storage_nodes <= entitlement->validated_qualification_ceiling;
      }
      decision.detail = "Entitlement Continuity Law: committed-membership continuity operation authorized";
      return decision;
    }

    // NET EXPANSION PATH: requires valid, unexpired signed Enterprise entitlement.
    const TopologyRejectionCode denial_code =
        (base.committed_storage_nodes <= kCommunityMaxStorageNodesV22 &&
         base.committed_feature_mask == format::w6::kCommunityMask && !entitlement.has_value())
            ? TopologyRejectionCode::e_edition_limit
            : TopologyRejectionCode::e_entitlement_expansion_denied;

    if (entitlement.has_value()) {
      const auto& cert = *entitlement;
      if (!validate_entitlement_cert_fields(cert).ok())
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "malformed Enterprise cert", EntitlementStatusV22::untrusted_or_forged);
      const auto* auth = find_authority(cert.issuer_key_id);
      if (auth == nullptr || cert.issuer_key_epoch < auth->min_key_epoch ||
          !verify_entitlement_cert_v22_signature(cert, auth->public_key).ok())
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "untrusted or forged Enterprise signature", EntitlementStatusV22::untrusted_or_forged);
      if (!platform::crypto::constant_time_equal(cert.cluster_uuid, base.cluster_uuid))
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "cluster_uuid mismatch", EntitlementStatusV22::cluster_mismatch);
      if (proposal.evaluation_unix_s < cert.not_before_unix_s)
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "entitlement not yet valid", EntitlementStatusV22::not_yet_valid_denied);
      if (proposal.evaluation_unix_s >= cert.expires_at_unix_s)
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "expired entitlement denies net expansion", EntitlementStatusV22::expired_denied);
      if (proposal.proposed_storage_nodes > cert.licensed_storage_node_ceiling ||
          proposal.proposed_federated_cells > cert.licensed_cell_ceiling ||
          (proposal.proposed_feature_mask & ~cert.authorized_feature_mask) != 0ULL ||
          (decision.tier == EditionTierV22::legacy_enterprise_5_to_7 && !cert.allow_legacy_5_to_7_1d_ec))
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "exceeds licensed ceiling/features", EntitlementStatusV22::ceiling_or_feature_insufficient);

      decision.qualified_release_profile =
          cert.validated_qualification_ceiling > 0ULL &&
          proposal.proposed_storage_nodes <= cert.validated_qualification_ceiling;
      if (proposal.require_qualified_release_profile && !decision.qualified_release_profile)
        return reject_decision(Outcome::invariant_rejected, TopologyRejectionCode::e_unvalidated_scale,
                               "exceeds M-055 qualification ceiling", EntitlementStatusV22::active_verified);

      decision.outcome = Outcome::admitted;
      decision.extension = ExtensionDisposition::admitted;
      decision.rejection_code = TopologyRejectionCode::none;
      decision.entitlement_status = EntitlementStatusV22::active_verified;
      decision.detail = decision.contains_replication_axis
                            ? "Enterprise net expansion admitted (includes 1+1 replication axis)"
                            : "Enterprise net expansion admitted via signed certificate";
      return decision;
    }

    if (extension.descriptor_v22 != nullptr) {
      if (extension.trust != ExtensionTrust::trusted)
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "untrusted C11 v2.2 extension", EntitlementStatusV22::untrusted_or_forged,
                               ExtensionDisposition::untrusted);
      const auto* ext = extension.descriptor_v22;
      if (ext->struct_size != HFS_EDITION_EXTENSION_V22_SIZE || ext->abi_version != HFS_EDITION_EXTENSION_ABI_V22 ||
          ext->flags != 0U || ext->reserved0 != 0U || ext->decide == nullptr ||
          !all_zero_span(std::span<const Byte>(ext->reserved, 32U)))
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "incompatible C11 v2.2 extension", EntitlementStatusV22::untrusted_or_forged,
                               ExtensionDisposition::incompatible);
      if (proposal.old_identity.size() > kMaximumIdentityBytes || proposal.new_identity.size() > kMaximumIdentityBytes)
        return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "identity > 128 B");

      hfs_edition_request_v22 req{};
      req.struct_size = HFS_EDITION_REQUEST_V22_SIZE;
      req.abi_version = HFS_EDITION_EXTENSION_ABI_V22;
      req.operation = static_cast<std::uint32_t>(proposal.operation);
      req.topology_epoch = base.topology_epoch;
      req.roster_epoch = proposal.proposed_roster_epoch;
      req.current_committed_features = base.committed_feature_mask;
      req.proposed_committed_features = proposal.proposed_feature_mask;
      req.evaluation_unix_s = proposal.evaluation_unix_s;
      req.net_expansion = net_expansion ? 1U : 0U;
      req.continuity_operation = continuity_op ? 1U : 0U;
      req.replaced_identity_fenced = proposal.replaced_identity_fenced ? 1U : 0U;
      req.require_qualified_profile = proposal.require_qualified_release_profile ? 1U : 0U;
      std::copy(base.cluster_uuid.begin(), base.cluster_uuid.end(), req.cluster_uuid);
      std::copy(proposal.target_cell_uuid.begin(), proposal.target_cell_uuid.end(), req.target_cell_uuid);
      std::copy(proposal.old_membership_root.begin(), proposal.old_membership_root.end(), req.old_membership_root);
      std::copy(proposal.new_membership_root.begin(), proposal.new_membership_root.end(), req.new_membership_root);
      std::copy(base.federation_directory_root.begin(), base.federation_directory_root.end(), req.federation_directory_root);
      req.counters = {base.committed_storage_nodes, proposal.proposed_storage_nodes,
                      base.committed_high_water_storage_nodes, base.committed_federated_cells,
                      proposal.proposed_federated_cells, base.committed_high_water_cells,
                      proposal.cell_scoped_devices, proposal.cell_scoped_objects, agg_devices, agg_objects};
      if (proposal.product_geometry.has_value()) {
        req.target_geometry.dimensions = proposal.product_geometry->dimensions;
        std::copy(proposal.product_geometry->axis_bits.begin(), proposal.product_geometry->axis_bits.end(),
                  req.target_geometry.axis_bits);
        std::copy(proposal.product_geometry->axis_parity.begin(), proposal.product_geometry->axis_parity.end(),
                  req.target_geometry.axis_parity);
        req.target_geometry.shard_bytes = proposal.product_geometry->shard_bytes;
      }
      req.old_identity_length = static_cast<std::uint32_t>(proposal.old_identity.size());
      req.new_identity_length = static_cast<std::uint32_t>(proposal.new_identity.size());
      std::copy(proposal.old_identity.begin(), proposal.old_identity.end(), req.old_identity);
      std::copy(proposal.new_identity.begin(), proposal.new_identity.end(), req.new_identity);

      hfs_edition_decision_v22 ans{};
      ans.struct_size = HFS_EDITION_DECISION_V22_SIZE;
      ans.abi_version = HFS_EDITION_EXTENSION_ABI_V22;
      if (ext->decide(ext->context, &req, &ans) != 0)
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "C11 v2.2 extension error", EntitlementStatusV22::untrusted_or_forged,
                               ExtensionDisposition::failed);
      const bool known_out = ans.outcome >= HFS_EDITION_V22_ADMITTED && ans.outcome <= HFS_EDITION_V22_REJECTED_POLICY;
      if (ans.struct_size != HFS_EDITION_DECISION_V22_SIZE || ans.abi_version != HFS_EDITION_EXTENSION_ABI_V22 ||
          ans.reserved0 != 0U || !all_zero_span(std::span<const Byte>(ans.reserved, 32U)) || !known_out ||
          ans.reason > HFS_EDITION_V22_REASON_GEOMETRY_INVALID)
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "malformed C11 v2.2 answer", EntitlementStatusV22::untrusted_or_forged,
                               ExtensionDisposition::malformed);
      if (ans.outcome != HFS_EDITION_V22_ADMITTED)
        return reject_decision(ans.outcome == HFS_EDITION_V22_REJECTED_POLICY ? Outcome::invariant_rejected
                                                                              : Outcome::enterprise_required,
                               ans.rejection_code != 0U ? static_cast<TopologyRejectionCode>(ans.rejection_code)
                                                        : TopologyRejectionCode::e_entitlement_expansion_denied,
                               "C11 v2.2 extension denied", EntitlementStatusV22::ceiling_or_feature_insufficient,
                               ExtensionDisposition::denied);
      if (ans.licensed_storage_node_ceiling < proposal.proposed_storage_nodes ||
          ans.licensed_cell_ceiling < proposal.proposed_federated_cells ||
          (proposal.proposed_feature_mask & ~ans.authorized_feature_mask) != 0ULL ||
          ans.entitlement_expires_at_unix_s <= proposal.evaluation_unix_s)
        return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_entitlement_expansion_denied,
                               "C11 v2.2 invalid ceiling/expiry", EntitlementStatusV22::ceiling_or_feature_insufficient,
                               ExtensionDisposition::malformed);
      decision.qualified_release_profile = (ans.qualified_release_profile == 1U);
      if (proposal.require_qualified_release_profile && !decision.qualified_release_profile)
        return reject_decision(Outcome::invariant_rejected, TopologyRejectionCode::e_unvalidated_scale,
                               "unqualified physical scale", EntitlementStatusV22::active_verified,
                               ExtensionDisposition::denied);
      decision.outcome = Outcome::admitted;
      decision.extension = ExtensionDisposition::admitted;
      decision.rejection_code = TopologyRejectionCode::none;
      decision.entitlement_status = EntitlementStatusV22::active_verified;
      decision.detail = "Enterprise net expansion admitted via C11 v2.2 ABI";
      return decision;
    }

    if (extension.descriptor_v1 != nullptr &&
        (proposal.proposed_storage_nodes > kMaximumNodes || base.committed_storage_nodes > kMaximumNodes ||
         proposal.proposed_federated_cells > 1ULL || agg_devices > std::numeric_limits<std::uint32_t>::max() ||
         agg_objects > std::numeric_limits<std::uint32_t>::max() ||
         proposal.proposed_feature_mask != format::w6::kCommunityMask))
      return reject_decision(Outcome::enterprise_required, TopologyRejectionCode::e_edition_limit,
                             "legacy v1 32-bit ABI cannot represent Wave-6 uint64_t scale",
                             EntitlementStatusV22::absent_denied, ExtensionDisposition::incompatible);

    return reject_decision(Outcome::enterprise_required, denial_code,
                           "net expansion beyond Community 4-node 1D RAID-5 requires signed Enterprise entitlement",
                           EntitlementStatusV22::absent_denied, ExtensionDisposition::absent);
  } catch (const std::bad_alloc&) {
    return reject_decision(Outcome::invalid_request, TopologyRejectionCode::e_needs_input, "allocation failed");
  }
}

Result<ScaleAdmissionProposalV22> adapt_legacy_proposal_v1(
    const Proposal& legacy_proposal, const Uuid& cluster_uuid,
    const CellUuid& cell_uuid, const Digest256& membership_root) {
  if (all_zero(cluster_uuid) || all_zero(cell_uuid) || all_zero(membership_root) ||
      legacy_proposal.topology_epoch == 0ULL || !valid_printable_identity(legacy_proposal.target_identity))
    return Result<ScaleAdmissionProposalV22>::failure(PortErrc::invalid_argument, "invalid legacy v1 proposal");

  std::set<std::string_view> seen;
  std::uint64_t current_storage = 0ULL;
  const Node* target = nullptr;
  const Node* replaced = nullptr;
  for (const auto& n : legacy_proposal.current_nodes) {
    if (!valid_printable_identity(n.identity) || !seen.insert(n.identity).second)
      return Result<ScaleAdmissionProposalV22>::failure(PortErrc::invalid_argument, "invalid/duplicate identity");
    if (n.role == NodeRole::storage) ++current_storage;
    if (n.identity == legacy_proposal.target_identity) target = &n;
    if (!legacy_proposal.replaced_identity.empty() && n.identity == legacy_proposal.replaced_identity) replaced = &n;
  }

  ScaleAdmissionProposalV22 out{};
  out.baseline = {cluster_uuid, legacy_proposal.topology_epoch, legacy_proposal.topology_epoch,
                  current_storage, current_storage, 1ULL, 1ULL, format::w6::kCommunityMask, membership_root, {}};
  out.target_cell_uuid = cell_uuid;
  out.old_membership_root = membership_root;
  out.proposed_storage_nodes = current_storage;
  out.proposed_federated_cells = 1ULL;
  out.proposed_feature_mask = format::w6::kCommunityMask;
  out.community_policy_override = legacy_proposal.policy_override;
  out.replaced_identity_fenced = legacy_proposal.replaced_identity_fenced;

  switch (legacy_proposal.operation) {
    case Operation::join:
      if (target != nullptr) return Result<ScaleAdmissionProposalV22>::failure(PortErrc::conflict, "join exists");
      out.operation = ScaleOperationV22::join;
      out.new_identity = legacy_proposal.target_identity;
      if (legacy_proposal.target_role == NodeRole::storage) ++out.proposed_storage_nodes;
      break;
    case Operation::rejoin:
      if (target == nullptr) return Result<ScaleAdmissionProposalV22>::failure(PortErrc::not_found, "rejoin missing");
      out.operation = ScaleOperationV22::rejoin;
      out.old_identity = target->identity;
      out.new_identity = target->identity;
      break;
    case Operation::replace:
      if (replaced == nullptr || target != nullptr)
        return Result<ScaleAdmissionProposalV22>::failure(PortErrc::invalid_argument, "bad replace");
      out.operation = ScaleOperationV22::replace;
      out.old_identity = replaced->identity;
      out.new_identity = legacy_proposal.target_identity;
      break;
    case Operation::role_conversion:
      if (target == nullptr || target->role == legacy_proposal.target_role)
        return Result<ScaleAdmissionProposalV22>::failure(PortErrc::invalid_argument, "bad role_conversion");
      out.operation = ScaleOperationV22::role_conversion;
      out.old_identity = target->identity;
      out.new_identity = target->identity;
      if (target->role == NodeRole::storage) --out.proposed_storage_nodes;
      if (legacy_proposal.target_role == NodeRole::storage) ++out.proposed_storage_nodes;
      break;
    case Operation::remove:
      if (target == nullptr) return Result<ScaleAdmissionProposalV22>::failure(PortErrc::not_found, "remove missing");
      out.operation = ScaleOperationV22::remove;
      out.old_identity = target->identity;
      if (target->role == NodeRole::storage && out.proposed_storage_nodes > 0) --out.proposed_storage_nodes;
      break;
  }

  out.cell_scoped_devices = std::max<std::uint64_t>(1ULL, out.proposed_storage_nodes);
  if (operation_mutates_membership_root(out.operation)) {
    out.proposed_roster_epoch = legacy_proposal.topology_epoch + 1ULL;
    platform::crypto::Blake3Hasher h;
    h.update("HFS-ADAPT-V1-ROOT-v2.2");
    h.update(membership_root);
    h.update_le64(out.proposed_roster_epoch);
    h.update(out.new_identity);
    out.new_membership_root = h.finalize();
  } else {
    out.proposed_roster_epoch = legacy_proposal.topology_epoch;
    out.new_membership_root = membership_root;
  }
  return Result<ScaleAdmissionProposalV22>::success(std::move(out));
}

std::string_view to_string(EditionTierV22 tier) noexcept {
  switch (tier) {
    case EditionTierV22::community_2_to_4: return "community_2_to_4";
    case EditionTierV22::legacy_enterprise_5_to_7: return "legacy_enterprise_5_to_7";
    case EditionTierV22::wave6_enterprise_single_cell: return "wave6_enterprise_single_cell";
    case EditionTierV22::wave6_enterprise_federated: return "wave6_enterprise_federated";
  }
  return "unknown";
}

std::string_view to_string(ScaleOperationV22 op) noexcept {
  switch (op) {
    case ScaleOperationV22::join: return "join";
    case ScaleOperationV22::rejoin: return "rejoin";
    case ScaleOperationV22::replace: return "replace";
    case ScaleOperationV22::role_conversion: return "role_conversion";
    case ScaleOperationV22::remove: return "remove";
    case ScaleOperationV22::shrink_decommission: return "shrink_decommission";
    case ScaleOperationV22::evacuate: return "evacuate";
    case ScaleOperationV22::online_repair_scrub: return "online_repair_scrub";
    case ScaleOperationV22::backup_restore: return "backup_restore";
    case ScaleOperationV22::recover_quorum: return "recover_quorum";
    case ScaleOperationV22::credential_rotation: return "credential_rotation";
    case ScaleOperationV22::existing_membership_io: return "existing_membership_io";
    case ScaleOperationV22::activate_wave6_features: return "activate_wave6_features";
    case ScaleOperationV22::hfpt_restripe: return "hfpt_restripe";
    case ScaleOperationV22::hfpt_append_q: return "hfpt_append_q";
    case ScaleOperationV22::hfpt_drop_q: return "hfpt_drop_q";
    case ScaleOperationV22::hfpt_cell_move: return "hfpt_cell_move";
    case ScaleOperationV22::add_federated_cell: return "add_federated_cell";
    case ScaleOperationV22::migrate_legacy_5_to_7_to_product_raid: return "migrate_legacy_5_to_7_to_product_raid";
  }
  return "unknown";
}

std::string_view to_string(EntitlementStatusV22 status) noexcept {
  switch (status) {
    case EntitlementStatusV22::not_required: return "not_required";
    case EntitlementStatusV22::active_verified: return "active_verified";
    case EntitlementStatusV22::expired_continuity_honored: return "expired_continuity_honored";
    case EntitlementStatusV22::absent_continuity_honored: return "absent_continuity_honored";
    case EntitlementStatusV22::absent_denied: return "absent_denied";
    case EntitlementStatusV22::expired_denied: return "expired_denied";
    case EntitlementStatusV22::not_yet_valid_denied: return "not_yet_valid_denied";
    case EntitlementStatusV22::untrusted_or_forged: return "untrusted_or_forged";
    case EntitlementStatusV22::cluster_mismatch: return "cluster_mismatch";
    case EntitlementStatusV22::ceiling_or_feature_insufficient: return "ceiling_or_feature_insufficient";
  }
  return "unknown";
}

}  // namespace harnessfs::edition::w6
