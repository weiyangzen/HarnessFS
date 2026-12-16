#pragma once

#include <harnessfs/format/v2.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace harnessfs::format::w6 {

using format::Byte; using format::Bytes; using format::Digest256;
using format::FormatErrc; using format::FormatError; using format::QuorumCertKind;
using format::QuorumCertSignerEntry; using format::QuorumCertV21; using format::QuorumPurposeTag;
using format::ReferenceFenceV2; using format::ResolvedVoterConfig; using format::Result;
using format::SchemaVersion; using format::Signature512; using format::Uuid; using format::Writer;

template <std::size_t N>
consteval std::string_view domain_tag(const char (&literal)[N]) noexcept {
  static_assert(N >= 2);
  return std::string_view(literal, N);
}

template <class T>
[[nodiscard]] inline Result<T> fail_res(FormatErrc code, std::size_t off = 0, std::uint64_t ctx = 0) {
  return Result<T>::failure(code, off, ctx);
}
template <class T>
[[nodiscard]] inline Result<T> fail_res(const FormatError& err) {
  return Result<T>::failure(err.code, err.offset, err.context);
}

using WireU8 = Byte;
using WireLe16 = std::array<Byte, 2>;
using WireI16 = std::array<Byte, 2>;
using WireLe32 = std::array<Byte, 4>;
using WireLe64 = std::array<Byte, 8>;
using WireI64 = std::array<Byte, 8>;
using WireUuid16 = std::array<Byte, 16>;
using WireDigest32 = std::array<Byte, 32>;
using WireSig64 = std::array<Byte, 64>;

struct QuorumCertV21WireHeader {
  WireU8 cert_kind, purpose_tag;
  WireLe16 old_quorum_min, new_quorum_min, signer_count;
  WireUuid16 cluster_uuid, cell_uuid;
  WireDigest32 authority_scope_id;
  WireLe64 authority_epoch, raft_term, committed_index, config_epoch;
  WireDigest32 old_config_digest, new_config_digest, target_digest;
};
static_assert(std::is_standard_layout_v<QuorumCertV21WireHeader> && sizeof(QuorumCertV21WireHeader) == 200);
static_assert(offsetof(QuorumCertV21WireHeader, cert_kind) == 0 && offsetof(QuorumCertV21WireHeader, purpose_tag) == 1);
static_assert(offsetof(QuorumCertV21WireHeader, old_quorum_min) == 2 && offsetof(QuorumCertV21WireHeader, new_quorum_min) == 4);
static_assert(offsetof(QuorumCertV21WireHeader, signer_count) == 6 && offsetof(QuorumCertV21WireHeader, cluster_uuid) == 8);
static_assert(offsetof(QuorumCertV21WireHeader, cell_uuid) == 24 && offsetof(QuorumCertV21WireHeader, authority_scope_id) == 40);
static_assert(offsetof(QuorumCertV21WireHeader, authority_epoch) == 72 && offsetof(QuorumCertV21WireHeader, raft_term) == 80);
static_assert(offsetof(QuorumCertV21WireHeader, committed_index) == 88 && offsetof(QuorumCertV21WireHeader, config_epoch) == 96);
static_assert(offsetof(QuorumCertV21WireHeader, old_config_digest) == 104 && offsetof(QuorumCertV21WireHeader, new_config_digest) == 136);
static_assert(offsetof(QuorumCertV21WireHeader, target_digest) == 168);

struct QuorumCertSignerWireEntry {
  WireLe64 node_id, key_epoch;
  WireU8 config_role_mask;
  WireSig64 ed25519_sig;
};
static_assert(std::is_standard_layout_v<QuorumCertSignerWireEntry> && sizeof(QuorumCertSignerWireEntry) == 81);
static_assert(offsetof(QuorumCertSignerWireEntry, node_id) == 0 && offsetof(QuorumCertSignerWireEntry, key_epoch) == 8);
static_assert(offsetof(QuorumCertSignerWireEntry, config_role_mask) == 16 && offsetof(QuorumCertSignerWireEntry, ed25519_sig) == 17);

inline constexpr std::uint64_t kCommunityMask = kCommunityV2FullMask;          // 0x000F
inline constexpr std::uint64_t kRetiredFeatureMask = kRetiredV21FeatureBits;   // 0x01C0
inline constexpr std::uint64_t kWave6GcMandateMask = kWave6ActiveFeatureBits;  // 0x0E30
inline constexpr std::uint64_t kForgeDagMask = kCommunityMask | kRepositoryDagFeature;                 // 0x001F
inline constexpr std::uint64_t kForgeCollabMask = kForgeDagMask | kSignedCollaborationFeature;         // 0x003F
inline constexpr std::uint64_t kProductOnlyMask = kCommunityMask | kProductRaidFeature;                // 0x020F
inline constexpr std::uint64_t kProductSwitchMask = kProductOnlyMask | kOnlineGeometryTransitionFeature;  // 0x060F
inline constexpr std::uint64_t kProductFederationMask = kProductOnlyMask | kMultiCellFederationFeature;   // 0x0A0F
inline constexpr std::uint64_t kProductSwitchFederationMask = kProductSwitchMask | kMultiCellFederationFeature;  // 0x0E0F
inline constexpr std::uint64_t kFullV22Mask = kWave6V22FullMask;                                       // 0x0E3F
static_assert((kFullV22Mask & kRetiredFeatureMask) == 0 && (kWave6GcMandateMask & kRetiredFeatureMask) == 0);
static_assert((kCommunityMask | kWave6GcMandateMask) == kFullV22Mask);

[[nodiscard]] inline constexpr bool is_hfgp_v21_mandated(std::uint64_t committed_mask) noexcept {
  return (committed_mask & kRetiredFeatureMask) == 0 && (committed_mask & kWave6GcMandateMask) != 0;
}

enum class Wave6ActivationState : std::uint8_t {
  idle = 0, activation_preparing = 1, draining_pending_v20_erases = 2, activation_committed = 3,
};

struct Wave6FeatureActivationCasV22 {
  std::uint64_t expected_committed_mask{kCommunityMask};
  std::uint64_t delta_bits{}, activation_epoch{};
  Wave6ActivationState state{Wave6ActivationState::activation_committed};
  bool pending_v20_erases_drained{true};
  std::array<Byte, 6> reserved_zero{};
  friend bool operator==(const Wave6FeatureActivationCasV22&, const Wave6FeatureActivationCasV22&) = default;
};
inline constexpr std::size_t kFeatureActivationCasV22Size = 32;

[[nodiscard]] inline Result<std::uint64_t> evaluate_feature_activation_cas_v22(
    const Wave6FeatureActivationCasV22& req, std::uint64_t current_committed,
    std::uint64_t current_activation_epoch, std::uint64_t supported_mask = kFullV22Mask) noexcept {
  if (!detail::all_zero(req.reserved_zero)) return fail_res<std::uint64_t>(FormatErrc::noncanonical, 26);
  if (static_cast<std::uint8_t>(req.state) > 3U) return fail_res<std::uint64_t>(FormatErrc::invalid_field, 24);
  if (const auto r = (current_committed | supported_mask | req.expected_committed_mask | req.delta_bits) & kRetiredFeatureMask; r != 0)
    return fail_res<std::uint64_t>(FormatErrc::unsupported_feature, 8, r);
  if (const auto u = req.delta_bits & ~kFullV22Mask; u != 0)
    return fail_res<std::uint64_t>(FormatErrc::unsupported_feature, 8, u);
  if (req.expected_committed_mask != current_committed || req.delta_bits == 0 || req.activation_epoch <= current_activation_epoch)
    return fail_res<std::uint64_t>(FormatErrc::invalid_field, 0);
  if ((req.delta_bits & kWave6GcMandateMask) != 0 && !req.pending_v20_erases_drained)
    return fail_res<std::uint64_t>(FormatErrc::invalid_field, 25);
  const std::uint64_t next_mask = current_committed | req.delta_bits;
  if (const auto err = validate_feature_activation_transition(current_committed, next_mask, supported_mask); err.code != FormatErrc::none)
    return fail_res<std::uint64_t>(err);
  return Result<std::uint64_t>::success(next_mask);
}

[[nodiscard]] inline Result<Bytes> encode_feature_activation_cas_v22(const Wave6FeatureActivationCasV22& req) {
  if (!detail::all_zero(req.reserved_zero)) return fail_res<Bytes>(FormatErrc::noncanonical, 26);
  if (((req.delta_bits | req.expected_committed_mask) & kRetiredFeatureMask) != 0 || (req.delta_bits & ~kFullV22Mask) != 0)
    return fail_res<Bytes>(FormatErrc::unsupported_feature, 8, req.delta_bits);
  if (static_cast<std::uint8_t>(req.state) > 3U) return fail_res<Bytes>(FormatErrc::invalid_field, 24);
  Writer w(kFeatureActivationCasV22Size);
  w.u64(req.expected_committed_mask); w.u64(req.delta_bits); w.u64(req.activation_epoch);
  w.u8(static_cast<Byte>(req.state)); w.u8(req.pending_v20_erases_drained ? 1U : 0U); w.fixed(req.reserved_zero);
  return Result<Bytes>::success(std::move(w).take());
}

[[nodiscard]] inline Result<Wave6FeatureActivationCasV22> decode_feature_activation_cas_v22(std::span<const Byte> input) {
  if (input.size() < kFeatureActivationCasV22Size) return fail_res<Wave6FeatureActivationCasV22>(FormatErrc::truncated, input.size());
  if (input.size() > kFeatureActivationCasV22Size)
    return fail_res<Wave6FeatureActivationCasV22>(FormatErrc::trailing_bytes, kFeatureActivationCasV22Size, input.size() - kFeatureActivationCasV22Size);
  detail::Reader r(input);
  Wave6FeatureActivationCasV22 out;
  Byte state_raw{}, drained_raw{};
  if (!r.u64(out.expected_committed_mask) || !r.u64(out.delta_bits) || !r.u64(out.activation_epoch) ||
      !r.u8(state_raw) || !r.u8(drained_raw) || !r.fixed(out.reserved_zero))
    return fail_res<Wave6FeatureActivationCasV22>(FormatErrc::truncated, r.position());
  if (drained_raw > 1U || !detail::all_zero(out.reserved_zero))
    return fail_res<Wave6FeatureActivationCasV22>(FormatErrc::noncanonical, drained_raw > 1U ? 25 : 26);
  if (state_raw > 3U) return fail_res<Wave6FeatureActivationCasV22>(FormatErrc::invalid_field, 24, state_raw);
  if (((out.expected_committed_mask | out.delta_bits) & kRetiredFeatureMask) != 0 || (out.delta_bits & ~kFullV22Mask) != 0)
    return fail_res<Wave6FeatureActivationCasV22>(FormatErrc::unsupported_feature, 8, out.delta_bits);
  out.state = static_cast<Wave6ActivationState>(state_raw);
  out.pending_v20_erases_drained = (drained_raw == 1U);
  return Result<Wave6FeatureActivationCasV22>::success(out);
}

enum class Wave6HfscOpcode : std::uint16_t {
  w6_gc_freeze_barrier = 0x0080, w6_gc_logical_tombstone = 0x0081,
  w6_gc_physical_layout_retire = 0x0082, w6_feature_activation_cas = 0x0083,
  certified_root_txn = 0x0100, repo_create = 0x0101, repo_workspace_create = 0x0102,
  repo_workspace_drop = 0x0103, repo_git_binding_batch = 0x0104, repo_gc_barrier_commit = 0x0105,
  collab_event_append = 0x0120, train_enqueue = 0x0121, train_advance = 0x0122,
  ci_lease_grant = 0x0123, ci_check_complete = 0x0124, outbox_ack = 0x0125,
  product_geometry_register = 0x0300, product_locator_publish = 0x0301,
  transition_plan_create = 0x0302, transition_phase_cas = 0x0303,
  transition_commit_cutover = 0x0304, transition_retire_or_abort = 0x0305,
  federation_roster_commit = 0x0320, cell_register_or_update = 0x0321,
  namespace_range_assign_owner = 0x0322, cell_move_commit = 0x0323,
};

enum class W6OpcodeStatus : std::uint8_t {
  admitted = 0, unsupported_retired_opcode = 1, unsupported_feature = 2,
  unknown_command = 3, invalid_transition_context = 4,
};

struct W6TransitionDispatchContext {
  std::uint8_t hfpt_operation{1};  // 1=RESTRIPE, 2=APPEND_Q, 3=DROP_Q, 4=CELL_MOVE
  Uuid source_cell_uuid{}, target_cell_uuid{};
};

struct W6OpcodeVerdict {
  W6OpcodeStatus status{W6OpcodeStatus::unknown_command};
  FormatErrc errc{FormatErrc::unknown_command};
  HfscOpcodeCategory category{HfscOpcodeCategory::unassigned};
  std::uint64_t required_mask{0};
};

[[nodiscard]] inline constexpr W6OpcodeVerdict validate_sparse_opcode_v22(
    std::uint16_t opcode, std::uint64_t supported_mask, std::uint64_t committed_mask,
    std::optional<W6TransitionDispatchContext> transition_ctx = std::nullopt) noexcept {
  if (((supported_mask | committed_mask) & kRetiredFeatureMask) != 0 ||
      ((supported_mask | committed_mask) & ~kFullV22Mask) != 0 ||
      (committed_mask != 0 && !feature_implications_satisfied(committed_mask)))
    return {W6OpcodeStatus::unsupported_feature, FormatErrc::unsupported_feature, HfscOpcodeCategory::unassigned, kRetiredFeatureMask};
  const auto info = classify_hfsc_opcode(opcode);
  if (info.category == HfscOpcodeCategory::unassigned)
    return {W6OpcodeStatus::unknown_command, FormatErrc::unknown_command, info.category, 0};
  if (info.category == HfscOpcodeCategory::retired_v21)
    return {W6OpcodeStatus::unsupported_retired_opcode, FormatErrc::unsupported_feature, info.category, 0};
  if (info.category == HfscOpcodeCategory::w6_gc_neutral) {
    if ((supported_mask & kWave6GcMandateMask) == 0 || (committed_mask & kWave6GcMandateMask) == 0)
      return {W6OpcodeStatus::unsupported_feature, FormatErrc::unsupported_feature, info.category, kWave6GcMandateMask};
    return {W6OpcodeStatus::admitted, FormatErrc::none, info.category, kWave6GcMandateMask};
  }
  if (info.category == HfscOpcodeCategory::w6_activation_cas) {
    if ((supported_mask & kBaseV11Feature) == 0 || (committed_mask & kBaseV11Feature) == 0 || (supported_mask & kWave6GcMandateMask) == 0)
      return {W6OpcodeStatus::unsupported_feature, FormatErrc::unsupported_feature, info.category, kBaseV11Feature};
    return {W6OpcodeStatus::admitted, FormatErrc::none, info.category, kBaseV11Feature};
  }
  std::uint64_t req_mask = info.required_feature_mask;
  if (info.category == HfscOpcodeCategory::w6_transition && transition_ctx.has_value()) {
    if (transition_ctx->hfpt_operation < 1 || transition_ctx->hfpt_operation > 4)
      return {W6OpcodeStatus::invalid_transition_context, FormatErrc::invalid_field, info.category, req_mask};
    if (transition_ctx->hfpt_operation == 4U || transition_ctx->target_cell_uuid != transition_ctx->source_cell_uuid)
      req_mask = kProductSwitchFederationMask;
  }
  if ((req_mask & ~supported_mask) != 0 || (req_mask & ~committed_mask) != 0)
    return {W6OpcodeStatus::unsupported_feature, FormatErrc::unsupported_feature, info.category, req_mask};
  if (info.category == HfscOpcodeCategory::w6_transition && transition_ctx.has_value()) {
    const bool same = (transition_ctx->target_cell_uuid == transition_ctx->source_cell_uuid);
    if ((transition_ctx->hfpt_operation == 4U && same) || (transition_ctx->hfpt_operation != 4U && !same))
      return {W6OpcodeStatus::invalid_transition_context, FormatErrc::invalid_field, info.category, req_mask};
  }
  return {W6OpcodeStatus::admitted, FormatErrc::none, info.category, req_mask};
}

}  // namespace harnessfs::format::w6
