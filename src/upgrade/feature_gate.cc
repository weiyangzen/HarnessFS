#include <harnessfs/upgrade/feature_gate.hpp>

#include <algorithm>
#include <set>

namespace harnessfs::upgrade {
namespace {

constexpr bool schema_le(format::SchemaVersion lhs, format::SchemaVersion rhs) noexcept {
  return lhs.major < rhs.major || (lhs.major == rhs.major && lhs.minor <= rhs.minor);
}
constexpr format::SchemaVersion schema_max(format::SchemaVersion a, format::SchemaVersion b) noexcept {
  return schema_le(a, b) ? b : a;
}
constexpr format::SchemaVersion schema_min(format::SchemaVersion a, format::SchemaVersion b) noexcept {
  return schema_le(a, b) ? a : b;
}

constexpr std::array<format::Byte, 4> kFeatureCasMagic{'H', 'F', 'F', 'C'};
constexpr format::SchemaVersion kFeatureCasVersion{2, 0};
constexpr std::size_t kMaxFeatureCasPayload = 4096;

}  // namespace

WireVersionRange supported_wire_range(Version software_version) noexcept {
  if (software_version == kPreviousMinor) return {{1, 0}, {1, 0}};
  if (software_version == kCurrentMinor) return {{1, 0}, {1, 1}};
  if (software_version == kCommunityV2Version) return {{1, 1}, {2, 0}};
  if (software_version == kWave6V22Version) return {{2, 0}, {2, 2}};
  return {{0, 0}, {0, 0}};
}

WireNegotiationResult negotiate_wire_version(
    WireVersionRange local_range, std::uint64_t local_features,
    WireVersionRange peer_range, std::uint64_t peer_features) noexcept {
  if (local_range.oldest.major == 0 || peer_range.oldest.major == 0 ||
      !schema_le(local_range.oldest, local_range.newest) ||
      !schema_le(peer_range.oldest, peer_range.newest) ||
      (local_features & kRetiredV21FeatureBits) != 0 ||
      (peer_features & kRetiredV21FeatureBits) != 0) {
    return {};
  }
  const auto low = schema_max(local_range.oldest, peer_range.oldest);
  const auto high = schema_min(local_range.newest, peer_range.newest);
  if (!schema_le(low, high)) return {};
  return {true, high, (local_features & peer_features) & kWave6V22FullMask};
}

WireNegotiationResult negotiate_peer_wire(
    Version local_sw, std::uint64_t local_features, Version peer_sw, std::uint64_t peer_features) noexcept {
  return negotiate_wire_version(
      supported_wire_range(local_sw), local_features, supported_wire_range(peer_sw), peer_features);
}

Version minimum_version_for_features(std::uint64_t feature_mask) noexcept {
  if ((feature_mask & kRetiredV21FeatureBits) != 0 || (feature_mask & ~kWave6V22FullMask) != 0 ||
      (feature_mask != 0 && !format::feature_implications_satisfied(feature_mask))) {
    return {0xFFFFU, 0xFFFFU};
  }
  if ((feature_mask & kWave6ActiveFeatureBits) != 0) return kWave6V22Version;
  if ((feature_mask & (kCommunityV2FeatureMask & ~kCurrentFormatFeature)) != 0) return kCommunityV2Version;
  if ((feature_mask & kCurrentFormatFeature) != 0) return kCurrentMinor;
  return kPreviousMinor;
}

bool is_valid_version_for_features(Version version, std::uint64_t feature_mask) noexcept {
  if ((feature_mask & kRetiredV21FeatureBits) != 0 ||
      (feature_mask != 0 && !format::feature_implications_satisfied(feature_mask))) {
    return false;
  }
  const auto understood = understood_format_features(version);
  if (version != kPreviousMinor && understood == 0) return false;
  return (feature_mask & ~understood) == 0;
}

format::FormatError check_node_record_admission(
    Version node_version, std::uint64_t node_supported_mask,
    std::uint64_t cluster_committed_mask, std::uint64_t record_required_features) noexcept {
  const auto ceiling = understood_format_features(node_version);
  if (node_version != kPreviousMinor && ceiling == 0) {
    return {format::FormatErrc::unsupported_version, 0,
            format::detail::packed_version({node_version.major, node_version.minor})};
  }
  if ((node_supported_mask & kRetiredV21FeatureBits) != 0 || (node_supported_mask & ~ceiling) != 0) {
    return {format::FormatErrc::unsupported_feature, 0, node_supported_mask};
  }
  if (record_required_features == 0) {
    if ((cluster_committed_mask & kRetiredV21FeatureBits) != 0) {
      return {format::FormatErrc::unsupported_feature, 0, cluster_committed_mask};
    }
    return {};
  }
  return format::validate_feature_lattice(
      record_required_features, node_supported_mask, cluster_committed_mask);
}

format::FormatError check_snapshot_install_admission(
    std::uint64_t joining_node_supported_mask, std::uint64_t snapshot_required_features) noexcept {
  if ((joining_node_supported_mask & kRetiredV21FeatureBits) != 0 ||
      (snapshot_required_features & kRetiredV21FeatureBits) != 0) {
    return {format::FormatErrc::unsupported_feature, 0,
            (joining_node_supported_mask | snapshot_required_features) & kRetiredV21FeatureBits};
  }
  if (snapshot_required_features != 0 &&
      !format::feature_implications_satisfied(snapshot_required_features)) {
    return {format::FormatErrc::unsupported_feature, 0, snapshot_required_features};
  }
  if (const auto missing = snapshot_required_features & ~joining_node_supported_mask; missing != 0) {
    return {format::FormatErrc::unsupported_feature, 0, missing};
  }
  return {};
}

format::FormatError check_gc_proof_version_law(
    std::uint64_t committed_mask, format::SchemaVersion hfgp_version) noexcept {
  if ((committed_mask & kRetiredV21FeatureBits) != 0 ||
      (committed_mask != 0 && !format::feature_implications_satisfied(committed_mask))) {
    return {format::FormatErrc::unsupported_feature, 0, committed_mask};
  }
  if ((committed_mask & kWave6ActiveFeatureBits) != 0) {
    return hfgp_version == format::SchemaVersion{2, 1}
               ? format::FormatError{}
               : format::FormatError{format::FormatErrc::unsupported_version, 0,
                                     format::detail::packed_version(hfgp_version)};
  }
  if (committed_mask == kCommunityV2FeatureMask) {
    return hfgp_version == format::SchemaVersion{2, 0}
               ? format::FormatError{}
               : format::FormatError{format::FormatErrc::unsupported_version, 0,
                                     format::detail::packed_version(hfgp_version)};
  }
  return {format::FormatErrc::unsupported_feature, 0, committed_mask};
}

std::string_view to_string(FeatureActivationPhase phase) noexcept {
  switch (phase) {
    case FeatureActivationPhase::idle: return "IDLE";
    case FeatureActivationPhase::activation_preparing: return "ACTIVATION_PREPARING";
    case FeatureActivationPhase::draining_pending_v20_erases: return "DRAINING_PENDING_V20_ERASES";
    case FeatureActivationPhase::activation_committed: return "ACTIVATION_COMMITTED";
  }
  return "UNKNOWN";
}

Result<format::Bytes> encode_feature_activation_cas(const FeatureActivationCasPayload& payload) {
  if ((payload.expected_committed_mask & kRetiredV21FeatureBits) != 0 ||
      (payload.new_committed_mask & kRetiredV21FeatureBits) != 0 ||
      payload.activation_epoch == 0 || payload.fenced_offline_targets.size() > kMaximumParticipants) {
    return Result<format::Bytes>::failure(Errc::feature_gate_rejected, "invalid CAS payload");
  }
  format::Writer w;
  w.u64(payload.expected_committed_mask);
  w.u64(payload.new_committed_mask);
  w.u64(payload.activation_epoch);
  w.u32(payload.pending_v20_erases_remaining);
  w.u16(static_cast<std::uint16_t>(payload.fenced_offline_targets.size()));
  for (const auto& target : payload.fenced_offline_targets) {
    if (!is_safe_package_identity(target)) {
      return Result<format::Bytes>::failure(Errc::invalid_argument, "invalid fenced target identity");
    }
    w.var16({reinterpret_cast<const format::Byte*>(target.data()), target.size()});
  }
  return Result<format::Bytes>::success(
      format::detail::encode_frame(kFeatureCasMagic, kFeatureCasVersion, w.bytes()));
}

Result<FeatureActivationCasPayload> decode_feature_activation_cas(std::span<const format::Byte> bytes) {
  const auto frame =
      format::detail::decode_frame(bytes, kFeatureCasMagic, {2, 0, 0}, kMaxFeatureCasPayload);
  if (!frame) {
    return Result<FeatureActivationCasPayload>::failure(Errc::feature_gate_rejected, "corrupt CAS frame");
  }
  FeatureActivationCasPayload out;
  format::detail::Reader r(frame.value().payload);
  std::uint16_t count = 0;
  if (!r.u64(out.expected_committed_mask) || !r.u64(out.new_committed_mask) ||
      !r.u64(out.activation_epoch) || !r.u32(out.pending_v20_erases_remaining) ||
      !r.u16(count) || count > kMaximumParticipants) {
    return Result<FeatureActivationCasPayload>::failure(Errc::feature_gate_rejected, "truncated CAS");
  }
  out.fenced_offline_targets.reserve(count);
  for (std::uint16_t i = 0; i != count; ++i) {
    format::Bytes raw;
    if (!r.var16(raw, kMaximumIdentityBytes)) {
      return Result<FeatureActivationCasPayload>::failure(Errc::feature_gate_rejected, "truncated target");
    }
    std::string id(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (!is_safe_package_identity(id)) {
      return Result<FeatureActivationCasPayload>::failure(Errc::feature_gate_rejected, "bad target id");
    }
    out.fenced_offline_targets.push_back(std::move(id));
  }
  if (r.remaining() != 0 || (out.expected_committed_mask & kRetiredV21FeatureBits) != 0 ||
      (out.new_committed_mask & kRetiredV21FeatureBits) != 0 || out.activation_epoch == 0) {
    return Result<FeatureActivationCasPayload>::failure(Errc::feature_gate_rejected, "noncanonical CAS");
  }
  return Result<FeatureActivationCasPayload>::success(std::move(out));
}

FeatureActivationBarrier::FeatureActivationBarrier(FeatureActivationState initial) noexcept
    : state_(std::move(initial)) {
  if (state_.activation_epoch == 0) state_.activation_epoch = 1;
  if (state_.target_mask == 0) state_.target_mask = state_.committed_mask;
}

Result<std::uint64_t> FeatureActivationBarrier::compute_negotiated_mask(
    std::span<const VoterCapabilityAdvertisement> members) {
  if (members.empty()) {
    return Result<std::uint64_t>::failure(Errc::invalid_topology, "empty cluster member list");
  }
  std::size_t voter_count = 0;
  std::uint64_t mask = kWave6V22FullMask;
  std::set<std::string_view> seen;
  for (const auto& m : members) {
    if (m.node_identity.empty() || !seen.emplace(m.node_identity).second) {
      return Result<std::uint64_t>::failure(Errc::invalid_topology, "duplicate or empty member");
    }
    if ((m.supported_mask & kRetiredV21FeatureBits) != 0 ||
        (m.supported_mask & ~understood_format_features(m.software_version)) != 0) {
      return Result<std::uint64_t>::failure(
          Errc::feature_gate_rejected, "member advertises retired or incompatible features");
    }
    if (m.voter) {
      ++voter_count;
      if (!m.online) {
        return Result<std::uint64_t>::failure(
            Errc::feature_gate_rejected, "all voters must be online for feature negotiation");
      }
      mask &= m.supported_mask;
    } else if (m.storage && m.online) {
      mask &= m.supported_mask;
    }
  }
  if (voter_count < 2) {
    return Result<std::uint64_t>::failure(Errc::invalid_topology, "at least 2 voters required");
  }
  return Result<std::uint64_t>::success(mask);
}

bool FeatureActivationBarrier::can_downgrade_to(Version target_version) const noexcept {
  return is_valid_version_for_features(target_version, state_.committed_mask);
}

Result<FeatureActivationState> FeatureActivationBarrier::prepare_activation(
    std::uint64_t delta_bits, std::span<const VoterCapabilityAdvertisement> members,
    std::uint32_t queued_v20_erases, std::vector<std::string> offline_nonvoter_targets) {
  if (state_.phase == FeatureActivationPhase::activation_preparing ||
      state_.phase == FeatureActivationPhase::draining_pending_v20_erases) {
    return Result<FeatureActivationState>::failure(
        Errc::operation_in_progress, "feature activation transition already in progress");
  }
  if (delta_bits == 0 || (delta_bits & kRetiredV21FeatureBits) != 0) {
    return Result<FeatureActivationState>::failure(
        Errc::feature_gate_rejected, "delta is empty or contains permanently retired bits");
  }
  const std::uint64_t new_mask = state_.committed_mask | delta_bits;
  if (new_mask == state_.committed_mask) {
    return Result<FeatureActivationState>::failure(
        Errc::feature_gate_rejected, "requested feature bits already monotonically committed");
  }
  const auto negotiated = compute_negotiated_mask(members);
  if (!negotiated) {
    return Result<FeatureActivationState>::failure(negotiated.error().code, negotiated.error().detail);
  }
  if (const auto err = format::validate_feature_activation_transition(
          state_.committed_mask, new_mask, negotiated.value());
      err.code != format::FormatErrc::none) {
    return Result<FeatureActivationState>::failure(
        Errc::feature_gate_rejected, "transition violates monotonic lattice or voter capabilities");
  }
  const Version min_ver = minimum_version_for_features(new_mask);
  for (const auto& m : members) {
    if (m.voter) {
      if (!m.online || version_less(m.software_version, min_ver) ||
          (m.supported_mask & new_mask) != new_mask) {
        return Result<FeatureActivationState>::failure(
            Errc::feature_gate_rejected, "voter " + m.node_identity + " below minimum version/mask");
      }
    } else if (m.storage && !m.online) {
      if (std::find(offline_nonvoter_targets.begin(), offline_nonvoter_targets.end(),
                    m.node_identity) == offline_nonvoter_targets.end()) {
        offline_nonvoter_targets.push_back(m.node_identity);
      }
    } else if (m.storage &&
               (version_less(m.software_version, min_ver) || (m.supported_mask & new_mask) != new_mask)) {
      return Result<FeatureActivationState>::failure(
          Errc::feature_gate_rejected, "storage target " + m.node_identity + " lacks feature mask");
    }
  }
  for (const auto& t : offline_nonvoter_targets) {
    if (!is_safe_package_identity(t)) {
      return Result<FeatureActivationState>::failure(Errc::invalid_argument, "bad offline target id");
    }
  }

  state_.phase = FeatureActivationPhase::activation_preparing;
  state_.target_mask = new_mask;
  state_.pending_v20_erases = (delta_bits & kWave6ActiveFeatureBits) != 0 ? queued_v20_erases : 0;
  state_.fenced_offline_targets = std::move(offline_nonvoter_targets);
  ++state_.activation_epoch;
  return Result<FeatureActivationState>::success(state_);
}

Result<FeatureActivationState> FeatureActivationBarrier::begin_v20_erase_drain() {
  if (state_.phase != FeatureActivationPhase::activation_preparing &&
      state_.phase != FeatureActivationPhase::draining_pending_v20_erases) {
    return Result<FeatureActivationState>::failure(Errc::no_operation, "activation not prepared");
  }
  state_.phase = FeatureActivationPhase::draining_pending_v20_erases;
  return Result<FeatureActivationState>::success(state_);
}

Result<FeatureActivationState> FeatureActivationBarrier::update_pending_v20_erases(
    std::uint32_t remaining_erases) {
  if (state_.phase != FeatureActivationPhase::activation_preparing &&
      state_.phase != FeatureActivationPhase::draining_pending_v20_erases) {
    return Result<FeatureActivationState>::failure(Errc::no_operation, "activation not draining");
  }
  state_.phase = FeatureActivationPhase::draining_pending_v20_erases;
  state_.pending_v20_erases = remaining_erases;
  return Result<FeatureActivationState>::success(state_);
}

Result<FeatureActivationState> FeatureActivationBarrier::abort_uncommitted_activation() {
  if (state_.phase == FeatureActivationPhase::activation_committed) {
    return Result<FeatureActivationState>::failure(
        Errc::rollback_blocked, "monotonic feature mask committed; rollback/downgrade blocked");
  }
  state_.phase = FeatureActivationPhase::idle;
  state_.target_mask = state_.committed_mask;
  state_.pending_v20_erases = 0;
  state_.fenced_offline_targets.clear();
  return Result<FeatureActivationState>::success(state_);
}

Result<FeatureActivationState> FeatureActivationBarrier::commit_activation(
    platform::ports::RaftLogPort& raft, const platform::ports::AuthorityScope& scope,
    const format::Uuid& client_uuid, std::uint64_t session_epoch, std::uint64_t request_sequence) {
  if (state_.phase == FeatureActivationPhase::activation_preparing) {
    state_.phase = FeatureActivationPhase::draining_pending_v20_erases;
  }
  if (state_.phase != FeatureActivationPhase::draining_pending_v20_erases) {
    return Result<FeatureActivationState>::failure(
        Errc::feature_gate_rejected, "activation must traverse preparing -> draining before commit");
  }
  const std::uint64_t delta = state_.target_mask & ~state_.committed_mask;
  if (delta == 0 || (state_.target_mask & kRetiredV21FeatureBits) != 0) {
    return Result<FeatureActivationState>::failure(Errc::feature_gate_rejected, "invalid target delta");
  }
  if ((delta & kWave6ActiveFeatureBits) != 0 && state_.pending_v20_erases != 0) {
    return Result<FeatureActivationState>::failure(
        Errc::feature_gate_rejected, "queued v2.0 GC erases must drain to zero before Wave-6 commit");
  }

  const auto encoded_cas = encode_feature_activation_cas({
      .expected_committed_mask = state_.committed_mask,
      .new_committed_mask = state_.target_mask,
      .activation_epoch = state_.activation_epoch,
      .pending_v20_erases_remaining = state_.pending_v20_erases,
      .fenced_offline_targets = state_.fenced_offline_targets,
  });
  if (!encoded_cas) {
    return Result<FeatureActivationState>::failure(encoded_cas.error().code, encoded_cas.error().detail);
  }

  const bool uses_w6_cas = (delta & kWave6ActiveFeatureBits) != 0;
  const auto committed = raft.propose({
      .scope = scope,
      .client_uuid = client_uuid,
      .session_epoch = session_epoch,
      .request_sequence = request_sequence,
      .opcode = uses_w6_cas ? kHfscWave6FeatureActivationCasOpcode : kHfscCommitFormatFeatureOpcode,
      .required_features = uses_w6_cas ? format::kBaseV11Feature : 0ULL,
      .body = encoded_cas.value(),
  });
  if (!committed) {
    return Result<FeatureActivationState>::failure(
        Errc::port_failure, "Raft feature activation CAS failed: " + committed.error().message);
  }
  state_.committed_mask = state_.target_mask;
  state_.phase = FeatureActivationPhase::activation_committed;
  return Result<FeatureActivationState>::success(state_);
}

}  // namespace harnessfs::upgrade
