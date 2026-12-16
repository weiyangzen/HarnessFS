#include <harnessfs/raft/w6/certified_authority.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <ctime>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>

namespace harnessfs::raft::w6 {
namespace {

namespace ports = harnessfs::platform::ports;
namespace ports_w6 = harnessfs::platform::ports::w6;
namespace fw6 = harnessfs::format::w6;

using format::Byte;
using format::Bytes;
using format::Digest256;
using format::Uuid;
using ports::AuthorityScope;
using ports::PortErrc;
using ports::Result;
using ports::Status;

inline constexpr std::array<Byte, 4> kW6AuthorityLogMagic{'H', 'F', 'A', '6'};
inline constexpr format::SchemaVersion kW6AuthorityLogVersion{2, 2};
inline constexpr std::size_t kRangeOwnerWireSize = 80U;

enum class W6LogSubkind : std::uint8_t {
  hfsc_command = 1,
  advance_authority_epoch = 2,
  bind_owned_repo_range = 3,
  fence_transferred_repo_range = 4,
  cell_move_commit_bundle = 5,
  hfpt_transition_bundle = 6,
  authority_barrier_noop = 7,
};

template <std::size_t N>
bool is_all_zero(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

void put_u16_le(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<Byte>(v & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 8U) & 0xFFU));
}
void put_u32_le(Bytes& out, std::uint32_t v) {
  for (unsigned s = 0; s != 32U; s += 8U) out.push_back(static_cast<Byte>((v >> s) & 0xFFU));
}
void put_u64_le(Bytes& out, std::uint64_t v) {
  for (unsigned s = 0; s != 64U; s += 8U) out.push_back(static_cast<Byte>((v >> s) & 0xFFU));
}
bool get_u8(std::span<const Byte> in, std::size_t& off, Byte& v) noexcept {
  if (off >= in.size()) return false;
  v = in[off++];
  return true;
}
bool get_u16_le(std::span<const Byte> in, std::size_t& off, std::uint16_t& v) noexcept {
  if (in.size() - off < 2U) return false;
  v = static_cast<std::uint16_t>(in[off]) | static_cast<std::uint16_t>(static_cast<std::uint16_t>(in[off + 1U]) << 8U);
  off += 2U;
  return true;
}
bool get_u32_le(std::span<const Byte> in, std::size_t& off, std::uint32_t& v) noexcept {
  if (in.size() - off < 4U) return false;
  v = 0U;
  for (unsigned s = 0; s != 32U; s += 8U) v |= static_cast<std::uint32_t>(in[off++]) << s;
  return true;
}
bool get_u64_le(std::span<const Byte> in, std::size_t& off, std::uint64_t& v) noexcept {
  if (in.size() - off < 8U) return false;
  v = 0U;
  for (unsigned s = 0; s != 64U; s += 8U) v |= static_cast<std::uint64_t>(in[off++]) << s;
  return true;
}
template <std::size_t N>
void put_fixed(Bytes& out, const std::array<Byte, N>& arr) {
  out.insert(out.end(), arr.begin(), arr.end());
}
template <std::size_t N>
bool get_fixed(std::span<const Byte> in, std::size_t& off, std::array<Byte, N>& arr) noexcept {
  if (in.size() - off < N) return false;
  std::copy_n(in.data() + off, N, arr.begin());
  off += N;
  return true;
}

Uuid make_synthetic_uuid(core::NodeId node_id, std::uint64_t seq) noexcept {
  Uuid u{};
  for (unsigned i = 0; i != 8U; ++i) {
    u[i] = static_cast<Byte>((node_id >> (i * 8U)) & 0xFFU);
    u[8U + i] = static_cast<Byte>((seq >> (i * 8U)) & 0xFFU);
  }
  if (is_all_zero(u)) u[0] = 1U;
  return u;
}

PortErrc map_fmt(format::FormatErrc code) noexcept {
  if (code == format::FormatErrc::none) return PortErrc::none;
  if (code == format::FormatErrc::unsupported_feature || code == format::FormatErrc::unsupported_version)
    return PortErrc::unsupported_feature;
  if (code == format::FormatErrc::checksum_mismatch) return PortErrc::checksum_mismatch;
  return PortErrc::invalid_argument;
}

struct W6AuthorityEnvelope {
  W6LogSubkind subkind{W6LogSubkind::hfsc_command};
  ports_w6::AuthorityGroupKind group_kind{ports_w6::AuthorityGroupKind::sharded_namespace};
  AuthorityScope scope{};
  Bytes inner{};
};

Bytes encode_authority_log_envelope(const W6AuthorityEnvelope& env) {
  return format::detail::encode_framed_with(
      kW6AuthorityLogMagic, kW6AuthorityLogVersion, 78U + env.inner.size(), [&](format::Writer& w) {
        w.u8(static_cast<Byte>(env.subkind));
        w.u8(static_cast<Byte>(env.group_kind));
        w.fixed(env.scope.cluster_uuid);
        w.fixed(env.scope.cell_uuid);
        w.fixed(env.scope.authority_scope_id);
        w.u64(env.scope.authority_epoch);
        w.u32(static_cast<std::uint32_t>(env.inner.size()));
        w.raw(env.inner);
      });
}

format::Result<W6AuthorityEnvelope> decode_authority_log_envelope(std::span<const Byte> input) {
  auto frame = format::detail::decode_frame(
      input, kW6AuthorityLogMagic, {2, 2, 2}, 78U + format::kMaximumRaftCommandBody + 16384U);
  if (!frame) return fw6::fail_res<W6AuthorityEnvelope>(frame.error());
  format::detail::Reader r(frame.value().payload);
  W6AuthorityEnvelope env;
  Byte sub{}, gk{};
  std::uint32_t inner_len{};
  if (!r.u8(sub) || !r.u8(gk) || !r.fixed(env.scope.cluster_uuid) || !r.fixed(env.scope.cell_uuid) ||
      !r.fixed(env.scope.authority_scope_id) || !r.u64(env.scope.authority_epoch) || !r.u32(inner_len))
    return fw6::fail_res<W6AuthorityEnvelope>(format::FormatErrc::truncated, r.position());
  if (sub < 1U || sub > 7U || gk < 1U || gk > 3U)
    return fw6::fail_res<W6AuthorityEnvelope>(format::FormatErrc::invalid_field);
  if (r.remaining() != inner_len || !r.raw(inner_len, env.inner))
    return fw6::fail_res<W6AuthorityEnvelope>(format::FormatErrc::length_mismatch);
  env.subkind = static_cast<W6LogSubkind>(sub);
  env.group_kind = static_cast<ports_w6::AuthorityGroupKind>(gk);
  return format::Result<W6AuthorityEnvelope>::success(std::move(env));
}

struct IdemKeyLess {
  bool operator()(const fw6::TxnIdempotencyKeyV22& a, const fw6::TxnIdempotencyKeyV22& b) const noexcept {
    if (a.authority_scope != b.authority_scope) return a.authority_scope < b.authority_scope;
    if (a.session_incarnation != b.session_incarnation) return a.session_incarnation < b.session_incarnation;
    if (a.principal_id != b.principal_id) return a.principal_id < b.principal_id;
    if (a.client_uuid != b.client_uuid) return a.client_uuid < b.client_uuid;
    return a.request_sequence < b.request_sequence;
  }
};

struct CfKey {
  std::uint8_t cf_id{};
  Bytes key{};
  bool operator<(const CfKey& o) const noexcept {
    return cf_id != o.cf_id ? (cf_id < o.cf_id)
                            : std::lexicographical_compare(key.begin(), key.end(), o.key.begin(), o.key.end());
  }
};

struct RepoRefKey {
  Uuid repository_id{};
  std::string ref_name{};
  bool operator<(const RepoRefKey& o) const noexcept {
    return repository_id != o.repository_id ? (repository_id < o.repository_id) : (ref_name < o.ref_name);
  }
};

struct IdemVal {
  Digest256 request_digest{};
  ports_w6::CertifiedRootTxnCommitResult committed_result{};
};

struct PlanRevRec {
  Digest256 plan_digest{};
  fw6::HfptPhase phase{fw6::HfptPhase::planned};
  ports::RaftLogIndex committed_index{};
  ports::RaftTerm term{};
};

struct ReplicatedPlanState {
  fw6::ProductTransitionPlanV22 current_plan{};
  Digest256 current_digest{};
  std::map<std::uint64_t, PlanRevRec> revisions{};
};

struct RepoOwnerLocal {
  bool owned{true};
  std::uint64_t directory_epoch{1};
};

struct CrossCellMoveRec {
  std::uint64_t directory_epoch{};
  ports::CellUuid source_cell_uuid{};
  std::uint64_t required_source_seq{};
  ports::CellUuid target_cell_uuid{};
  std::uint64_t required_target_seq{};
};

struct ApplyOutcome {
  Status status{Status::success()};
  Bytes response_bytes{};
  std::optional<ports_w6::CertifiedRootTxnCommitResult> root_txn_result{};
  std::optional<std::uint64_t> scalar_u64{};
  std::optional<HfptTransitionCasResult> hfpt_result{};
};

core::Result<Bytes> wrap_w6_wire(const Uuid& cluster_uuid, const Uuid& peer_uuid, const Uuid& req_uuid,
                                 std::uint64_t seq, std::uint16_t rpc_type, std::span<const Byte> body) {
  format::WireEnvelope env;
  env.cluster_uuid = cluster_uuid;
  env.peer_uuid = peer_uuid;
  env.request_uuid = req_uuid;
  env.sequence = seq == 0U ? 1U : seq;
  env.message_type = format::WireMessageType::control;
  env.required_features = format::kCommunityV2FullMask;
  env.body.reserve(2U + body.size());
  put_u16_le(env.body, rpc_type);
  env.body.insert(env.body.end(), body.begin(), body.end());
  auto enc = format::encode_wire(env);
  return enc ? core::Result<Bytes>::success(std::move(enc).value())
             : core::Result<Bytes>::failure(core::Errc::size_limit, "encode_wire failed");
}

core::Result<std::pair<std::uint16_t, Bytes>> unwrap_w6_wire(
    std::span<const Byte> frame, std::uint64_t supported_features, const Uuid& expected_cluster) {
  auto dec = format::decode_wire(frame, supported_features);
  if (!dec || dec.value().body.size() < 2U || dec.value().cluster_uuid != expected_cluster)
    return core::Result<std::pair<std::uint16_t, Bytes>>::failure(core::Errc::invalid_argument, "bad W6 wire");
  std::size_t off = 0U;
  std::uint16_t rtype = 0U;
  (void)get_u16_le(dec.value().body, off, rtype);
  return core::Result<std::pair<std::uint16_t, Bytes>>::success(
      {rtype, Bytes(dec.value().body.begin() + 2, dec.value().body.end())});
}

Status check_purpose_features(format::QuorumPurposeTag tag, std::uint64_t mask) {
  if ((mask & fw6::kRetiredFeatureMask) != 0U) return Status::failure(PortErrc::unsupported_feature, "retired bits");
  bool ok = false;
  switch (tag) {
    case format::QuorumPurposeTag::gc_erase_v20: ok = (mask == fw6::kCommunityMask); break;
    case format::QuorumPurposeTag::gc_erase_v21_logical: ok = ((mask & fw6::kWave6GcMandateMask) != 0U); break;
    case format::QuorumPurposeTag::cell_placement:
    case format::QuorumPurposeTag::gc_erase_v21_physical_layout:
      ok = ((mask & format::kProductRaidFeature) != 0U);
      break;
    case format::QuorumPurposeTag::hfpt_cutover: ok = ((mask & fw6::kProductSwitchMask) == fw6::kProductSwitchMask); break;
    case format::QuorumPurposeTag::federation_move:
      ok = ((mask & fw6::kProductSwitchFederationMask) == fw6::kProductSwitchFederationMask);
      break;
  }
  return ok ? Status::success() : Status::failure(PortErrc::unsupported_feature, "purpose_tag feature unactivated");
}

struct ReplicatedAuthorityState {
  const ports_w6::AuthorityGroupKind group_kind;
  const AuthorityScope base_raft_scope;
  const std::uint64_t supported_features;
  ports_w6::Wave6MetadataStateMachinePort* const w6_sm;
  ports::MetadataStateMachinePort* const base_sm;

  mutable std::mutex mu;
  AuthorityScope active_scope;
  std::uint64_t committed_features, activation_epoch, directory_epoch, applied_bundle_count{0};
  std::vector<format::QuorumVoterKey> voter_keys;

  std::map<fw6::TxnIdempotencyKeyV22, IdemVal, IdemKeyLess> idempotency_table;
  std::map<RepoRefKey, RefStateViewV22> replicated_refs;
  std::map<RepoRefKey, std::uint64_t> deleted_ref_gen_floor;
  std::map<CfKey, Bytes> replicated_kv;
  std::map<Uuid, RepoOwnerLocal> local_repo_ownership;
  bool strict_local_repo_ownership{false};

  std::map<Uuid, NamespaceRangeOwnershipV22> directory_range_owners;
  std::map<Uuid, ReplicatedPlanState> transition_plans;
  std::map<std::uint64_t, Uuid> active_reservation_tokens;
  std::map<ports::CellUuid, std::pair<format::ResolvedVoterConfig, std::optional<format::ResolvedVoterConfig>>>
      remote_cell_voters;
  std::vector<CrossCellMoveRec> cross_cell_moves;
  std::map<ports::CellUuid, std::uint64_t> drained_cell_watermarks;
  std::map<ports::RaftLogIndex, ApplyOutcome> outcomes;

  explicit ReplicatedAuthorityState(const SmallGroupAuthorityConfig& cfg)
      : group_kind(cfg.group_kind),
        base_raft_scope(cfg.scope),
        supported_features(cfg.supported_features),
        w6_sm(cfg.w6_state_machine),
        base_sm(cfg.base_state_machine != nullptr ? cfg.base_state_machine : cfg.w6_state_machine),
        active_scope(cfg.scope),
        committed_features(cfg.initial_committed_features),
        activation_epoch(cfg.initial_activation_epoch),
        directory_epoch(cfg.initial_directory_epoch == 0U ? 1U : cfg.initial_directory_epoch),
        voter_keys(cfg.voter_keys) {}

  Status check_scope_locked(const AuthorityScope& caller) const {
    if (caller.cluster_uuid != active_scope.cluster_uuid)
      return Status::failure(PortErrc::invalid_argument, "cluster_uuid mismatch");
    if (caller.cell_uuid != active_scope.cell_uuid || caller.authority_scope_id != active_scope.authority_scope_id)
      return Status::failure(PortErrc::permission_denied, "cell/authority_scope_id mismatch");
    if (caller.authority_epoch != active_scope.authority_epoch)
      return Status::failure(PortErrc::stale_epoch, "obsolete authority_epoch", active_scope.authority_epoch);
    return Status::success();
  }

  Status check_repo_owner_locked(const Uuid& repo_id) const {
    if (auto it = local_repo_ownership.find(repo_id); it != local_repo_ownership.end())
      return it->second.owned
                 ? Status::success()
                 : Status::failure(PortErrc::stale_epoch, "repository ownership fenced", it->second.directory_epoch);
    return strict_local_repo_ownership
               ? Status::failure(PortErrc::permission_denied, "repository range not assigned to authority")
               : Status::success();
  }

  void save_outcome(ports::RaftLogIndex idx, ApplyOutcome out) {
    outcomes[idx] = std::move(out);
    while (outcomes.size() > 8192U) outcomes.erase(outcomes.begin());
  }
  void fail_idx(ports::RaftLogIndex idx, PortErrc c, const char* msg, std::uint64_t d = 0U) {
    save_outcome(idx, {Status::failure(c, msg, d)});
  }
  void fail_idx(ports::RaftLogIndex idx, Status st) { save_outcome(idx, {std::move(st)}); }

  void apply_committed_entry(const core::LogEntry& le) {
    std::lock_guard<std::mutex> lk(mu);
    auto env_res = decode_authority_log_envelope(le.command);
    if (!env_res) return;
    const auto& env = env_res.value();
    if (env.group_kind != group_kind) return fail_idx(le.index, PortErrc::invalid_argument, "group_kind mismatch");
    if (auto st = check_scope_locked(env.scope); !st) return fail_idx(le.index, std::move(st));

    switch (env.subkind) {
      case W6LogSubkind::authority_barrier_noop:
        return save_outcome(le.index, {});
      case W6LogSubkind::advance_authority_epoch: {
        std::size_t off = 0U;
        std::uint64_t exp_ep = 0U, next_ep = 0U;
        if (!get_u64_le(env.inner, off, exp_ep) || !get_u64_le(env.inner, off, next_ep) || off != env.inner.size())
          return fail_idx(le.index, PortErrc::corrupt_data, "corrupt epoch payload");
        if (exp_ep != active_scope.authority_epoch || next_ep <= active_scope.authority_epoch)
          return fail_idx(le.index, PortErrc::stale_epoch, "authority_epoch conflict");
        active_scope.authority_epoch = next_ep;
        ApplyOutcome out;
        out.scalar_u64 = next_ep;
        return save_outcome(le.index, std::move(out));
      }
      case W6LogSubkind::bind_owned_repo_range:
      case W6LogSubkind::fence_transferred_repo_range: {
        std::size_t off = 0U;
        Uuid repo_id{};
        std::uint64_t dir_ep = 0U;
        if (!get_fixed(env.inner, off, repo_id) || !get_u64_le(env.inner, off, dir_ep) || off != env.inner.size() ||
            is_all_zero(repo_id) || dir_ep == 0U)
          return fail_idx(le.index, PortErrc::invalid_argument, "invalid repo fence");
        const bool own = (env.subkind == W6LogSubkind::bind_owned_repo_range);
        auto it = local_repo_ownership.find(repo_id);
        if (it != local_repo_ownership.end() && dir_ep < it->second.directory_epoch)
          return fail_idx(le.index, PortErrc::stale_epoch, "stale directory_epoch");
        if (it != local_repo_ownership.end() && dir_ep == it->second.directory_epoch && it->second.owned != own)
          return fail_idx(le.index, PortErrc::conflict, "dual-owner range conflict");
        strict_local_repo_ownership = true;
        local_repo_ownership[repo_id] = RepoOwnerLocal{own, dir_ep};
        directory_epoch = std::max(directory_epoch, dir_ep);
        return save_outcome(le.index, {});
      }
      case W6LogSubkind::hfpt_transition_bundle: return apply_hfpt_locked(le.index, le.term, env.inner);
      case W6LogSubkind::cell_move_commit_bundle: return apply_cell_move_locked(le.index, le.term, env.inner);
      case W6LogSubkind::hfsc_command: return apply_hfsc_locked(le.index, le.term, env.inner);
    }
  }

  void apply_hfsc_locked(ports::RaftLogIndex idx, ports::RaftTerm term, std::span<const Byte> hfsc_bytes) {
    auto cmd_res = format::decode_raft_command_v2(hfsc_bytes, supported_features, committed_features);
    if (!cmd_res) return fail_idx(idx, map_fmt(cmd_res.error().code), "HFSC decode failed");
    const auto& cmd = cmd_res.value();
    const auto verdict = fw6::validate_sparse_opcode_v22(cmd.opcode, supported_features, committed_features);
    if (verdict.status != fw6::W6OpcodeStatus::admitted) return fail_idx(idx, map_fmt(verdict.errc), "opcode rejected");

    if (cmd.opcode == static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::w6_feature_activation_cas)) {
      auto cas = fw6::decode_feature_activation_cas_v22(cmd.body);
      if (!cas) return fail_idx(idx, map_fmt(cas.error().code), "bad CAS body");
      auto eval = fw6::evaluate_feature_activation_cas_v22(
          cas.value(), committed_features, activation_epoch, supported_features);
      if (!eval)
        return fail_idx(idx,
                        eval.error().code == format::FormatErrc::unsupported_feature ? PortErrc::unsupported_feature
                                                                                     : PortErrc::conflict,
                        "feature activation CAS failed");
      committed_features = eval.value();
      activation_epoch = cas.value().activation_epoch;
      ApplyOutcome out;
      out.scalar_u64 = committed_features;
      return save_outcome(idx, std::move(out));
    }

    if (cmd.opcode == static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::certified_root_txn))
      return apply_root_txn_locked(idx, term, cmd.body);

    if (cmd.opcode == static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::namespace_range_assign_owner)) {
      if (group_kind != ports_w6::AuthorityGroupKind::federation_directory)
        return fail_idx(idx, PortErrc::permission_denied, "requires federation_directory");
      auto rec_res = decode_namespace_range_ownership_v22(cmd.body);
      if (!rec_res) return fail_idx(idx, PortErrc::invalid_argument, "bad ownership record");
      const auto& rec = rec_res.value();
      if (auto it = directory_range_owners.find(rec.repository_id); it != directory_range_owners.end()) {
        if (it->second == rec) {
          ApplyOutcome out;
          out.response_bytes.assign(cmd.body.begin(), cmd.body.end());
          return save_outcome(idx, std::move(out));
        }
        if (rec.directory_epoch <= it->second.directory_epoch ||
            rec.owner_authority_epoch <= it->second.owner_authority_epoch)
          return fail_idx(idx, PortErrc::conflict, "dual-owner assignment without epoch advance");
      }
      directory_range_owners[rec.repository_id] = rec;
      directory_epoch = std::max(directory_epoch, rec.directory_epoch);
      ApplyOutcome out;
      out.response_bytes.assign(cmd.body.begin(), cmd.body.end());
      return save_outcome(idx, std::move(out));
    }

    ApplyOutcome out;
    if (base_sm != nullptr) {
      auto sm = base_sm->apply_committed(ports::MetadataApplyRequest{active_scope, idx, term, cmd});
      if (!sm) return fail_idx(idx, Status::failure(sm.error()));
      out.response_bytes = std::move(sm.value().response_payload);
    }
    save_outcome(idx, std::move(out));
  }

  void apply_root_txn_locked(ports::RaftLogIndex idx, ports::RaftTerm term, std::span<const Byte> body) {
    if (group_kind != ports_w6::AuthorityGroupKind::sharded_namespace)
      return fail_idx(idx, PortErrc::permission_denied, "requires sharded_namespace");
    auto dec = fw6::decode_certified_root_txn_entry_v22(body);
    if (!dec) return fail_idx(idx, map_fmt(dec.error().code), "invalid CertifiedRootTxnEntryV22");
    const auto& entry = dec.value();
    auto rdig = fw6::compute_certified_root_txn_request_digest_v22(entry.header, entry.bundle);
    if (!rdig) return fail_idx(idx, PortErrc::invalid_argument, "request_digest failed");
    const auto idem_key = fw6::make_txn_idempotency_key_v22(entry.header, entry.bundle);

    if (auto it = idempotency_table.find(idem_key); it != idempotency_table.end()) {
      if (it->second.request_digest != rdig.value())
        return fail_idx(idx, PortErrc::conflict, "IDEMPOTENCY_PAYLOAD_MISMATCH");
      ApplyOutcome out;
      out.root_txn_result = it->second.committed_result;
      return save_outcome(idx, std::move(out));
    }
    if (w6_sm != nullptr) {
      if (auto s0 = w6_sm->lookup_txn_idempotency_step0(idem_key);
          s0 && s0.value().exists && s0.value().stored_request_digest != rdig.value())
        return fail_idx(idx, PortErrc::conflict, "IDEMPOTENCY_PAYLOAD_MISMATCH");
    }
    if (entry.header.authority_scope != active_scope.authority_scope_id)
      return fail_idx(idx, PortErrc::permission_denied, "authority_scope mismatch");
    if (entry.header.authority_epoch != active_scope.authority_epoch)
      return fail_idx(idx, PortErrc::stale_epoch, "authority_epoch obsolete", active_scope.authority_epoch);
    if (auto own = check_repo_owner_locked(entry.header.repository_id); !own)
      return fail_idx(idx, std::move(own));

    for (const auto& u : entry.bundle.updates) {
      const std::string ref_s(reinterpret_cast<const char*>(u.ref_name.data()), u.ref_name.size());
      const auto rit = replicated_refs.find(RepoRefKey{entry.header.repository_id, ref_s});
      const bool ok =
          (u.op == fw6::RefUpdateOp::create && rit == replicated_refs.end()) ||
          (u.op == fw6::RefUpdateOp::cas && rit != replicated_refs.end() &&
           rit->second.commit_id == *u.expected_old_commit && rit->second.ref_generation == u.expected_ref_gen) ||
          (u.op == fw6::RefUpdateOp::delete_ref && rit != replicated_refs.end() &&
           rit->second.commit_id == *u.expected_old_commit &&
           (u.expected_ref_gen == 0U || rit->second.ref_generation == u.expected_ref_gen));
      if (!ok) return fail_idx(idx, PortErrc::conflict, "REF_CAS_CONFLICT");
    }
    if (w6_sm != nullptr) {
      if (auto sm = w6_sm->apply_certified_root_txn(active_scope, idx, term, entry); !sm)
        return fail_idx(idx, Status::failure(sm.error()));
    }

    ports_w6::CertifiedRootTxnCommitResult cres{idx, term, rdig.value(), {}, {}};
    for (const auto& u : entry.bundle.updates) {
      const std::string ref_s(reinterpret_cast<const char*>(u.ref_name.data()), u.ref_name.size());
      const RepoRefKey rkey{entry.header.repository_id, ref_s};
      if (u.op == fw6::RefUpdateOp::create) {
        const auto dit = deleted_ref_gen_floor.find(rkey);
        const std::uint64_t ngen = (dit != deleted_ref_gen_floor.end() ? dit->second : 0ULL) + 1ULL;
        replicated_refs[rkey] = RefStateViewV22{*u.new_commit, ngen, u.expected_policy_root};
        cres.ref_generations.push_back(ngen);
        cres.commit_ids.push_back(*u.new_commit);
      } else if (u.op == fw6::RefUpdateOp::cas) {
        auto& cur = replicated_refs[rkey];
        cur.commit_id = *u.new_commit;
        cur.ref_generation += 1ULL;
        cur.policy_root = u.expected_policy_root;
        cres.ref_generations.push_back(cur.ref_generation);
        cres.commit_ids.push_back(cur.commit_id);
      } else {
        const std::uint64_t tgen = replicated_refs[rkey].ref_generation + 1ULL;
        deleted_ref_gen_floor[rkey] = tgen;
        replicated_refs.erase(rkey);
        cres.ref_generations.push_back(tgen);
        cres.commit_ids.push_back(Digest256{});
      }
    }
    for (const auto& kv : entry.bundle.kv_deltas) {
      const CfKey ckey{kv.cf_id, kv.key};
      if (kv.op == fw6::ApplyKvOp::put) replicated_kv[ckey] = kv.value;
      else replicated_kv.erase(ckey);
    }
    idempotency_table[idem_key] = IdemVal{rdig.value(), cres};
    ++applied_bundle_count;
    ApplyOutcome out;
    out.root_txn_result = std::move(cres);
    save_outcome(idx, std::move(out));
  }

  void apply_hfpt_locked(ports::RaftLogIndex idx, ports::RaftTerm term, std::span<const Byte> b) {
    std::size_t off = 0U;
    Byte has_exp = 0U, has_qc = 0U;
    std::optional<Digest256> expected_prev;
    std::optional<format::QuorumCertV21> cutover_qc;
    if (!get_u8(b, off, has_exp) || has_exp > 1U) return fail_idx(idx, PortErrc::corrupt_data, "bad HFPT prev flag");
    if (has_exp == 1U) {
      Digest256 d{};
      if (!get_fixed(b, off, d)) return fail_idx(idx, PortErrc::corrupt_data, "truncated HFPT prev");
      expected_prev = d;
    }
    if (!get_u8(b, off, has_qc) || has_qc > 1U) return fail_idx(idx, PortErrc::corrupt_data, "bad HFPT qc flag");
    if (has_qc == 1U) {
      std::uint32_t qlen = 0U;
      if (!get_u32_le(b, off, qlen) || b.size() - off < qlen)
        return fail_idx(idx, PortErrc::corrupt_data, "truncated HFPT qc");
      auto qdec = format::decode_quorum_cert_v21(b.subspan(off, qlen), supported_features);
      if (!qdec) return fail_idx(idx, PortErrc::invalid_argument, "invalid HFPT qc");
      cutover_qc = std::move(qdec).value();
      off += qlen;
    }

    auto cmd = format::decode_raft_command_v2(b.subspan(off), supported_features, committed_features);
    if (!cmd) return fail_idx(idx, map_fmt(cmd.error().code), "HFPT cmd invalid");
    auto plan_res = fw6::decode_hfpt_v22(cmd.value().body, supported_features, committed_features);
    if (!plan_res) return fail_idx(idx, map_fmt(plan_res.error().code), "HFPT body invalid");
    const auto& np = plan_res.value();
    const auto verdict = fw6::validate_sparse_opcode_v22(
        cmd.value().opcode, supported_features, committed_features,
        fw6::W6TransitionDispatchContext{static_cast<std::uint8_t>(np.operation), np.source_cell_uuid,
                                         np.target_cell_uuid});
    if (verdict.status != fw6::W6OpcodeStatus::admitted)
      return fail_idx(idx, map_fmt(verdict.errc), "HFPT opcode rejected");
    if (np.cluster_uuid != active_scope.cluster_uuid || np.authority_scope_id != active_scope.authority_scope_id ||
        (np.operation != fw6::HfptOperation::cell_move && np.source_cell_uuid != active_scope.cell_uuid))
      return fail_idx(idx, PortErrc::permission_denied, "HFPT scope/cell mismatch");
    if (np.operation == fw6::HfptOperation::cell_move && np.phase == fw6::HfptPhase::committed)
      return fail_idx(idx, PortErrc::invalid_argument, "CELL_MOVE cutover requires 0x0323");

    auto dig = fw6::compute_hfpt_plan_digest(np);
    if (!dig) return fail_idx(idx, PortErrc::invalid_argument, "HFPT digest error");

    auto pit = transition_plans.find(np.plan_uuid);
    if (pit != transition_plans.end()) {
      if (auto rvit = pit->second.revisions.find(np.revision); rvit != pit->second.revisions.end()) {
        if (rvit->second.plan_digest != dig.value())
          return fail_idx(idx, PortErrc::conflict, "HFPT_CAS_SUPERSEDED");
        ApplyOutcome out;
        out.hfpt_result = HfptTransitionCasResult{HfptCasOutcome::idempotent_already_committed,
                                                  rvit->second.committed_index, rvit->second.term,
                                                  rvit->second.plan_digest, rvit->second.phase};
        return save_outcome(idx, std::move(out));
      }
    }

    if (pit == transition_plans.end()) {
      if (expected_prev.has_value() && !is_all_zero(*expected_prev))
        return fail_idx(idx, PortErrc::not_found, "prior HFPT plan missing");
      if (np.revision != 1U || np.phase != fw6::HfptPhase::planned)
        return fail_idx(idx, PortErrc::invalid_argument, "new HFPT must be rev=1 PLANNED");
      if (auto tit = active_reservation_tokens.find(np.reservation_token);
          tit != active_reservation_tokens.end() && tit->second != np.plan_uuid)
        return fail_idx(idx, PortErrc::conflict, "reservation_token conflict");
      if (w6_sm != nullptr) {
        if (auto sm = w6_sm->advance_transition_plan_cas(active_scope, std::nullopt, np); !sm)
          return fail_idx(idx, Status::failure(sm.error()));
      }
      transition_plans.emplace(
          np.plan_uuid, ReplicatedPlanState{np, dig.value(), {{1U, {dig.value(), np.phase, idx, term}}}});
      active_reservation_tokens[np.reservation_token] = np.plan_uuid;
    } else {
      auto& st = pit->second;
      if ((expected_prev.has_value() && *expected_prev != st.current_digest) ||
          np.previous_plan_digest != st.current_digest || np.revision != st.current_plan.revision + 1U ||
          np.reservation_token != st.current_plan.reservation_token || np.operation != st.current_plan.operation ||
          !fw6::is_legal_hfpt_phase_transition(st.current_plan.phase, np.phase))
        return fail_idx(idx, PortErrc::conflict, "illegal HFPT CAS transition");
      if (np.phase == fw6::HfptPhase::committed) {
        if (is_all_zero(np.target_manifest_root) || np.fenced_seq_S1 < np.base_seq_S0)
          return fail_idx(idx, PortErrc::invalid_argument, "invalid HFPT cutover S1/root");
        if (cutover_qc.has_value()) {
          const auto exp_tgt =
              fw6::compute_qc_target_hfpt_cutover_v22(st.current_digest, np.fenced_seq_S1, np.target_manifest_root);
          if (cutover_qc->purpose_tag != format::QuorumPurposeTag::hfpt_cutover ||
              cutover_qc->cluster_uuid != active_scope.cluster_uuid ||
              cutover_qc->cell_uuid != active_scope.cell_uuid ||
              cutover_qc->authority_scope_id != active_scope.authority_scope_id ||
              cutover_qc->authority_epoch != active_scope.authority_epoch || cutover_qc->target_digest != exp_tgt)
            return fail_idx(idx, PortErrc::stale_epoch, "HFPT cutover QC mismatch");
        }
      }
      if (w6_sm != nullptr) {
        if (auto sm = w6_sm->advance_transition_plan_cas(active_scope, st.current_digest, np); !sm)
          return fail_idx(idx, Status::failure(sm.error()));
      }
      st.current_plan = np;
      st.current_digest = dig.value();
      st.revisions[np.revision] = PlanRevRec{dig.value(), np.phase, idx, term};
      if (np.phase == fw6::HfptPhase::done || np.phase == fw6::HfptPhase::aborted)
        active_reservation_tokens.erase(np.reservation_token);
    }

    ApplyOutcome out;
    out.hfpt_result = HfptTransitionCasResult{HfptCasOutcome::committed_new, idx, term, dig.value(), np.phase};
    save_outcome(idx, std::move(out));
  }

  void apply_cell_move_locked(ports::RaftLogIndex idx, ports::RaftTerm term, std::span<const Byte> b) {
    if (group_kind != ports_w6::AuthorityGroupKind::federation_directory)
      return fail_idx(idx, PortErrc::permission_denied, "requires federation_directory");
    std::size_t off = 0U;
    ports_w6::DestinationReadyCertV22 ready{};
    std::uint32_t qlen = 0U;
    if (!get_fixed(b, off, ready.plan_digest) || !get_fixed(b, off, ready.target_cell_uuid) ||
        !get_u64_le(b, off, ready.target_layout_epoch) || !get_u64_le(b, off, ready.fenced_seq_s1) ||
        !get_fixed(b, off, ready.target_manifest_root) || !get_u32_le(b, off, qlen) || b.size() - off < qlen)
      return fail_idx(idx, PortErrc::corrupt_data, "corrupt cell_move bundle");
    auto qres = format::decode_quorum_cert_v21(b.subspan(off, qlen), supported_features);
    if (!qres) return fail_idx(idx, PortErrc::invalid_argument, "invalid DestinationReady QC");
    ready.quorum_cert = std::move(qres).value();
    off += qlen;

    auto cmd = format::decode_raft_command_v2(b.subspan(off), supported_features, committed_features);
    if (!cmd || cmd.value().opcode != static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::cell_move_commit))
      return fail_idx(idx, PortErrc::unsupported_feature, "cell_move HFSC rejected");
    auto pres = fw6::decode_hfpt_v22(cmd.value().body, supported_features, committed_features);
    if (!pres) return fail_idx(idx, map_fmt(pres.error().code), "invalid CELL_MOVE HFPT");
    const auto& plan = pres.value();
    if (plan.operation != fw6::HfptOperation::cell_move || plan.phase != fw6::HfptPhase::committed ||
        plan.source_cell_uuid == plan.target_cell_uuid || plan.cluster_uuid != active_scope.cluster_uuid)
      return fail_idx(idx, PortErrc::invalid_argument, "invalid CELL_MOVE plan");
    auto pdig = fw6::compute_hfpt_plan_digest(plan);
    if (!pdig) return fail_idx(idx, PortErrc::invalid_argument, "CELL_MOVE digest failed");

    auto pit = transition_plans.find(plan.plan_uuid);
    if (pit != transition_plans.end()) {
      if (auto rvit = pit->second.revisions.find(plan.revision); rvit != pit->second.revisions.end()) {
        if (rvit->second.plan_digest != pdig.value())
          return fail_idx(idx, PortErrc::conflict, "CELL_MOVE revision superseded");
        ApplyOutcome out;
        out.response_bytes.assign(pdig.value().begin(), pdig.value().end());
        return save_outcome(idx, std::move(out));
      }
      if (!fw6::is_legal_hfpt_phase_transition(pit->second.current_plan.phase, fw6::HfptPhase::committed) ||
          pit->second.current_plan.phase != fw6::HfptPhase::verified_final ||
          plan.previous_plan_digest != pit->second.current_digest || ready.plan_digest != pit->second.current_digest)
        return fail_idx(idx, PortErrc::conflict, "CELL_MOVE predecessor mismatch");
    } else if (plan.revision < 2U || ready.plan_digest != plan.previous_plan_digest) {
      return fail_idx(idx, PortErrc::invalid_argument, "DestinationReadyCert must bind VERIFIED_FINAL");
    }

    if (plan.directory_epoch < directory_epoch)
      return fail_idx(idx, PortErrc::stale_epoch, "CELL_MOVE directory_epoch obsolete", directory_epoch);
    if (ready.target_cell_uuid != plan.target_cell_uuid || ready.target_layout_epoch != plan.target_layout_epoch ||
        ready.fenced_seq_s1 != plan.fenced_seq_S1 || ready.target_manifest_root != plan.target_manifest_root ||
        is_all_zero(ready.target_manifest_root))
      return fail_idx(idx, PortErrc::invalid_argument, "DestinationReadyCert mismatch");
    if (ready.quorum_cert.purpose_tag != format::QuorumPurposeTag::hfpt_cutover ||
        ready.quorum_cert.cluster_uuid != active_scope.cluster_uuid ||
        ready.quorum_cert.cell_uuid != plan.target_cell_uuid)
      return fail_idx(idx, PortErrc::permission_denied, "DestinationReady QC scope mismatch");

    const Digest256 exp_tgt =
        fw6::compute_qc_target_hfpt_cutover_v22(ready.plan_digest, plan.fenced_seq_S1, plan.target_manifest_root);
    auto rcit = remote_cell_voters.find(plan.target_cell_uuid);
    if (rcit == remote_cell_voters.end() ||
        format::verify_quorum_cert_v21(ready.quorum_cert, exp_tgt, rcit->second.first, rcit->second.second,
                                       committed_features)
                .code != format::FormatErrc::none)
      return fail_idx(idx, PortErrc::unauthenticated, "DestinationReady QC verification failed");

    const std::uint64_t next_dir_ep = std::max(directory_epoch + 1U, plan.directory_epoch);
    directory_epoch = next_dir_ep;
    auto& pst = transition_plans[plan.plan_uuid];
    pst.current_plan = plan;
    pst.current_digest = pdig.value();
    pst.revisions[plan.revision] = PlanRevRec{pdig.value(), plan.phase, idx, term};
    for (auto& [repo_id, owner] : directory_range_owners) {
      static_cast<void>(repo_id);
      if (owner.owner_cell_uuid == plan.source_cell_uuid && owner.owner_scope_id == plan.authority_scope_id) {
        owner.owner_cell_uuid = plan.target_cell_uuid;
        owner.owner_authority_epoch += 1U;
        owner.directory_epoch = next_dir_ep;
      }
    }
    cross_cell_moves.push_back(
        CrossCellMoveRec{next_dir_ep, plan.source_cell_uuid, plan.fenced_seq_S1, plan.target_cell_uuid, plan.fenced_seq_S1});
    ApplyOutcome out;
    out.response_bytes.assign(pdig.value().begin(), pdig.value().end());
    save_outcome(idx, std::move(out));
  }
};

}  // namespace

std::uint64_t suspend_aware_boottime_ns() noexcept {
  struct timespec ts {};
#if defined(__linux__)
  if (::clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0U;
#else
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0U;
#endif
  return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
}

Status validate_small_group_voters(ports_w6::AuthorityGroupKind group_kind, const membership::VoterSet& voters,
                                   std::span<const format::QuorumVoterKey> voter_keys) {
  const auto gk = static_cast<std::uint8_t>(group_kind);
  if (gk < 1U || gk > 3U) return Status::failure(PortErrc::invalid_argument, "unknown AuthorityGroupKind");
  const std::size_t count = voters.voter_count();
  if (count > kMaxSmallGroupVotersHardCap)
    return Status::failure(PortErrc::invalid_argument, "voter count exceeds 7-voter small-group ceiling", count);
  if (!ports_w6::is_admissible_small_raft_voters(static_cast<std::uint16_t>(count)))
    return Status::failure(PortErrc::invalid_argument, "Wave-6 requires 3-voter or 5-voter CFT Raft groups", count);

  std::set<std::uint64_t> seen;
  for (const auto& k : voter_keys)
    if (k.node_id == 0U || !seen.insert(k.node_id).second)
      return Status::failure(PortErrc::invalid_argument, "duplicate or zero voter key node_id");

  std::size_t active_signers = 0U;
  for (const auto& v : voters.voters()) {
    const format::QuorumVoterKey* found = nullptr;
    for (const auto& k : voter_keys)
      if (k.node_id == v.id) {
        found = &k;
        break;
      }
    if (found == nullptr || is_all_zero(found->public_key))
      return Status::failure(PortErrc::invalid_argument, "missing voter Ed25519 consensus public key", v.id);
    if (!found->revoked && found->key_epoch != 0U) ++active_signers;
  }
  return active_signers >= voters.quorum_size()
             ? Status::success()
             : Status::failure(PortErrc::quorum_unavailable, "insufficient non-revoked voter Ed25519 keys");
}

Result<membership::VoterSet> build_small_group_voter_set(
    ports_w6::AuthorityGroupKind group_kind, std::vector<membership::Voter> voters,
    std::span<const format::QuorumVoterKey> voter_keys) {
  const auto gk = static_cast<std::uint8_t>(group_kind);
  if (gk < 1U || gk > 3U)
    return Result<membership::VoterSet>::failure(PortErrc::invalid_argument, "unknown AuthorityGroupKind");
  if (voters.size() > kMaxSmallGroupVotersHardCap ||
      !ports_w6::is_admissible_small_raft_voters(static_cast<std::uint16_t>(voters.size())))
    return Result<membership::VoterSet>::failure(
        PortErrc::invalid_argument, "Wave-6 requires 3-voter or 5-voter CFT groups (<=7 ceiling)", voters.size());
  auto vs = membership::VoterSet::create_for_mode(std::move(voters), true);
  if (!vs) return Result<membership::VoterSet>::failure(PortErrc::invalid_argument, vs.error().message);
  if (auto st = validate_small_group_voters(group_kind, vs.value(), voter_keys); !st)
    return Result<membership::VoterSet>::failure(st.error());
  return Result<membership::VoterSet>::success(std::move(vs).value());
}

format::Result<Bytes> encode_namespace_range_ownership_v22(const NamespaceRangeOwnershipV22& rec) {
  if (is_all_zero(rec.repository_id) || is_all_zero(rec.owner_cell_uuid) || is_all_zero(rec.owner_scope_id) ||
      rec.owner_authority_epoch == 0U || rec.directory_epoch == 0U)
    return fw6::fail_res<Bytes>(format::FormatErrc::invalid_field);
  format::Writer w(kRangeOwnerWireSize);
  w.fixed(rec.repository_id);
  w.fixed(rec.owner_cell_uuid);
  w.fixed(rec.owner_scope_id);
  w.u64(rec.owner_authority_epoch);
  w.u64(rec.directory_epoch);
  return format::Result<Bytes>::success(std::move(w).take());
}

format::Result<NamespaceRangeOwnershipV22> decode_namespace_range_ownership_v22(std::span<const Byte> input) {
  if (input.size() < kRangeOwnerWireSize)
    return fw6::fail_res<NamespaceRangeOwnershipV22>(format::FormatErrc::truncated, input.size());
  if (input.size() > kRangeOwnerWireSize)
    return fw6::fail_res<NamespaceRangeOwnershipV22>(format::FormatErrc::trailing_bytes, kRangeOwnerWireSize);
  format::detail::Reader r(input);
  NamespaceRangeOwnershipV22 out;
  if (!r.fixed(out.repository_id) || !r.fixed(out.owner_cell_uuid) || !r.fixed(out.owner_scope_id) ||
      !r.u64(out.owner_authority_epoch) || !r.u64(out.directory_epoch))
    return fw6::fail_res<NamespaceRangeOwnershipV22>(format::FormatErrc::truncated, r.position());
  if (is_all_zero(out.repository_id) || is_all_zero(out.owner_cell_uuid) || is_all_zero(out.owner_scope_id) ||
      out.owner_authority_epoch == 0U || out.directory_epoch == 0U)
    return fw6::fail_res<NamespaceRangeOwnershipV22>(format::FormatErrc::invalid_field);
  return format::Result<NamespaceRangeOwnershipV22>::success(out);
}

struct SmallGroupCertifiedAuthority::Impl {
  struct QcSink final : public ports::RpcCompletionSink {
    Impl* owner{nullptr};
    void on_rpc_completion(ports::RpcCompletion c) noexcept override {
      if (owner != nullptr) owner->on_w6_qc_done(std::move(c));
    }
  };

  SmallGroupAuthorityConfig config;
  std::shared_ptr<ReplicatedAuthorityState> state;
  std::unique_ptr<core::RaftGroup> group;
  QcSink qc_sink;

  mutable std::mutex qc_mu;
  std::uint64_t next_w6_rpc_seq{1U}, active_w6_qc_round{0U};
  Digest256 active_w6_qc_digest{};
  std::map<std::uint64_t, std::pair<core::NodeId, std::uint64_t>> inflight_w6_qc;
  std::map<core::NodeId, format::QuorumCertSignerEntry> collected_signers;

  Impl(SmallGroupAuthorityConfig cfg, std::shared_ptr<ReplicatedAuthorityState> st)
      : config(std::move(cfg)), state(std::move(st)) {
    qc_sink.owner = this;
  }

  Uuid peer_uuid_for(core::NodeId id) const {
    for (const auto& ep : config.peers)
      if (ep.node_id == id) return ep.peer_uuid;
    return make_synthetic_uuid(id, 1U);
  }

  std::uint8_t role_mask(const membership::Membership& m, core::NodeId id) const noexcept {
    std::uint8_t mask = m.current().contains(id) ? format::kQuorumRoleOld : std::uint8_t{0U};
    if (const auto* p = m.pending(); p != nullptr && p->contains(id)) mask |= format::kQuorumRoleNew;
    return mask;
  }

  format::ResolvedVoterConfig resolved_cfg(
      const membership::VoterSet& vs, const std::vector<format::QuorumVoterKey>& keys) const {
    format::ResolvedVoterConfig out{vs.config_digest(), {}};
    for (const auto& v : vs.voters())
      for (const auto& k : keys)
        if (k.node_id == v.id) {
          out.voters.push_back(k);
          break;
        }
    return out;
  }

  bool verify_qc_signer(const membership::Membership& m, const std::vector<format::QuorumVoterKey>& keys,
                        const format::QuorumCertSignerEntry& s, const Digest256& dig) const noexcept {
    const std::uint8_t exp = role_mask(m, s.node_id);
    if (exp == 0U || s.config_role_mask != exp) return false;
    for (const auto& k : keys)
      if (k.node_id == s.node_id && !k.revoked && k.key_epoch == s.key_epoch)
        return platform::crypto::ed25519_verify(k.public_key, std::span<const Byte>(dig), s.ed25519_sig);
    return false;
  }

  void on_w6_qc_done(ports::RpcCompletion comp) noexcept {
    core::NodeId exp_peer = 0U;
    std::uint64_t round_id = 0U;
    {
      std::lock_guard<std::mutex> lk(qc_mu);
      auto it = inflight_w6_qc.find(comp.identity.sequence);
      if (it == inflight_w6_qc.end()) return;
      exp_peer = it->second.first;
      round_id = it->second.second;
      inflight_w6_qc.erase(it);
    }
    if (comp.status != PortErrc::none) return;
    AuthorityScope cur_scope;
    std::vector<format::QuorumVoterKey> keys;
    {
      std::lock_guard<std::mutex> lk(state->mu);
      cur_scope = state->active_scope;
      keys = state->voter_keys;
    }
    auto uw = unwrap_w6_wire(comp.response_payload, config.supported_features, cur_scope.cluster_uuid);
    if (!uw || uw.value.first != kRpcW6CertifyQcResponse) return;
    auto resp = core::decode_rpc_certify_qc_response(uw.value.second);
    if (!resp || !resp.value.granted || resp.value.signer.node_id != exp_peer) return;
    if (resp.value.term != group->current_term()) return;
    const auto memb = group->membership();
    std::lock_guard<std::mutex> lk(qc_mu);
    if (round_id != 0U && round_id == active_w6_qc_round &&
        verify_qc_signer(memb, keys, resp.value.signer, active_w6_qc_digest)) {
      collected_signers[exp_peer] = resp.value.signer;
    }
  }

  core::Result<Bytes> handle_w6_qc_req(std::span<const Byte> body, std::uint64_t now_ns) {
    std::size_t off = 0U;
    core::Term req_term = 0U;
    if (!get_u64_le(body, off, req_term))
      return core::Result<Bytes>::failure(core::Errc::invalid_argument, "truncated W6 QC req");
    AuthorityScope cur_scope;
    std::uint64_t cur_feat = 0U;
    std::vector<format::QuorumVoterKey> keys;
    {
      std::lock_guard<std::mutex> lk(state->mu);
      cur_scope = state->active_scope;
      cur_feat = state->committed_features;
      keys = state->voter_keys;
    }
    auto cert_res = format::decode_quorum_cert_v21(body.subspan(off), config.supported_features);
    if (!cert_res) return core::Result<Bytes>::failure(core::Errc::invalid_argument, "invalid W6 QC");
    const auto& cert = cert_res.value();

    group->tick(now_ns);
    const core::Term lterm = group->current_term();
    const core::LogIndex lcommit = group->commit_index();
    const auto memb = group->membership();

    core::RpcCertifyQcResponse resp{lterm, false, {}};
    const bool scope_ok = cert.cluster_uuid == cur_scope.cluster_uuid && cert.cell_uuid == cur_scope.cell_uuid &&
                          cert.authority_scope_id == cur_scope.authority_scope_id &&
                          cert.authority_epoch == cur_scope.authority_epoch && cert.raft_term == req_term &&
                          check_purpose_features(cert.purpose_tag, cur_feat).ok();
    bool sig_ok = false;
    if (scope_ok) {
      const Digest256 dig = format::quorum_cert_signing_digest(cert);
      for (const auto& s : cert.signers)
        if (verify_qc_signer(memb, keys, s, dig)) {
          sig_ok = true;
          break;
        }
    }
    if (scope_ok && sig_ok && req_term == lterm && cert.committed_index > 0U && cert.committed_index <= lcommit &&
        cert.config_epoch == memb.epoch() && cert.old_config_digest == memb.current().config_digest()) {
      const auto* pend = memb.pending();
      const Digest256 zero_d{};
      const bool kind_ok = pend != nullptr ? (cert.cert_kind == format::QuorumCertKind::cft_joint_old_new &&
                                              cert.new_config_digest == pend->config_digest())
                                           : (cert.cert_kind == format::QuorumCertKind::cft_single &&
                                              cert.new_config_digest == zero_d);
      if (const std::uint8_t rmask = role_mask(memb, config.self_id); kind_ok && rmask != 0U) {
        if (auto sig = format::sign_quorum_cert_entry(
                cert, config.self_id, config.key_epoch, rmask,
                std::span<const Byte, 32>(config.signing_key.seed.data(), 32U))) {
          resp.granted = true;
          resp.signer = sig.value();
        }
      }
    }
    std::uint64_t seq = 0U;
    {
      std::lock_guard<std::mutex> lk(qc_mu);
      seq = next_w6_rpc_seq++;
    }
    return wrap_w6_wire(cur_scope.cluster_uuid, config.self_peer_uuid, make_synthetic_uuid(config.self_id, seq),
                        seq, kRpcW6CertifyQcResponse, core::encode_rpc_certify_qc_response(resp));
  }

  Result<std::pair<ports::RaftLogIndex, ApplyOutcome>> propose_and_await(
      const AuthorityScope& exp_scope, W6LogSubkind subkind, Bytes inner) {
    {
      std::lock_guard<std::mutex> lk(state->mu);
      if (auto st = state->check_scope_locked(exp_scope); !st)
        return Result<std::pair<ports::RaftLogIndex, ApplyOutcome>>::failure(st.error());
    }
    if (!group->is_leader(state->base_raft_scope))
      return Result<std::pair<ports::RaftLogIndex, ApplyOutcome>>::failure(PortErrc::stale_epoch, "not leader");

    std::vector<Bytes> batch{
        encode_authority_log_envelope(W6AuthorityEnvelope{subkind, config.group_kind, exp_scope, std::move(inner)})};
    auto prop = group->propose_batch(batch);
    if (!prop) return Result<std::pair<ports::RaftLogIndex, ApplyOutcome>>::failure(prop.error());

    std::lock_guard<std::mutex> lk(state->mu);
    auto oit = state->outcomes.find(prop.value());
    if (oit == state->outcomes.end())
      return Result<std::pair<ports::RaftLogIndex, ApplyOutcome>>::failure(PortErrc::internal_error, "no outcome");
    ApplyOutcome out = oit->second;
    if (!out.status) return Result<std::pair<ports::RaftLogIndex, ApplyOutcome>>::failure(out.status.error());
    return Result<std::pair<ports::RaftLogIndex, ApplyOutcome>>::success({prop.value(), std::move(out)});
  }
};

SmallGroupCertifiedAuthority::SmallGroupCertifiedAuthority(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
SmallGroupCertifiedAuthority::~SmallGroupCertifiedAuthority() = default;

Result<std::unique_ptr<SmallGroupCertifiedAuthority>> SmallGroupCertifiedAuthority::open(
    SmallGroupAuthorityConfig config) {
  if (is_all_zero(config.scope.cluster_uuid) || is_all_zero(config.scope.authority_scope_id) ||
      config.scope.authority_epoch == 0U || config.self_id == 0U || is_all_zero(config.self_peer_uuid) ||
      config.state_dir.empty() || config.key_epoch == 0U || is_all_zero(config.signing_key.public_key))
    return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(
        PortErrc::invalid_argument, "missing required SmallGroupAuthorityConfig fields");
  if (config.group_kind == ports_w6::AuthorityGroupKind::cell_placement && is_all_zero(config.scope.cell_uuid))
    return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(
        PortErrc::invalid_argument, "cell_placement authority requires non-zero cell_uuid");
  if ((config.supported_features & fw6::kRetiredFeatureMask) != 0U ||
      (config.initial_committed_features & fw6::kRetiredFeatureMask) != 0U ||
      (config.supported_features & ~fw6::kFullV22Mask) != 0U ||
      format::validate_feature_lattice(config.initial_committed_features, config.supported_features,
                                       config.initial_committed_features)
              .code != format::FormatErrc::none)
    return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(
        PortErrc::unsupported_feature, "invalid Wave-6 feature lattice");

  if (!config.raw_initial_voters.empty()) {
    auto built = build_small_group_voter_set(config.group_kind, std::move(config.raw_initial_voters), config.voter_keys);
    config.raw_initial_voters.clear();
    if (!built) return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(built.error());
    config.initial_voters = std::move(built).value();
  }
  if (!config.initial_voters.has_value())
    return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(
        PortErrc::invalid_argument, "initial_voters required");
  if (auto vst = validate_small_group_voters(config.group_kind, *config.initial_voters, config.voter_keys); !vst)
    return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(vst.error());

  auto rg_kp = platform::crypto::ed25519_from_seed(config.signing_key.seed);
  if (!rg_kp || rg_kp.value().public_key != config.signing_key.public_key)
    return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(
        PortErrc::invalid_argument, "signing_key seed/public_key mismatch");

  auto state = std::make_shared<ReplicatedAuthorityState>(config);
  core::RaftGroupConfig rg_cfg;
  rg_cfg.scope = config.scope;
  rg_cfg.self_id = config.self_id;
  rg_cfg.self_peer_uuid = config.self_peer_uuid;
  rg_cfg.peers = config.peers;
  rg_cfg.initial_voters = config.initial_voters;
  rg_cfg.state_dir = config.state_dir;
  rg_cfg.signing_key = std::move(rg_kp).value();
  rg_cfg.key_epoch = config.key_epoch;
  rg_cfg.voter_keys = config.voter_keys;
  rg_cfg.edition_five_voter_admitted = true;
  rg_cfg.election_timeout_ns = config.election_timeout_ns;
  rg_cfg.lease_duration_ns = std::min(config.lease_duration_ns, core::kMaxLeaderLeaseNs);
  rg_cfg.max_snapshot_bytes_per_sec = config.max_snapshot_bytes_per_sec;
  rg_cfg.snapshot_chunk_bytes = config.snapshot_chunk_bytes;
  rg_cfg.clock = config.clock ? config.clock : suspend_aware_boottime_ns;
  rg_cfg.transport = config.transport;
  rg_cfg.snapshot_backend = config.snapshot_backend;
  rg_cfg.on_apply = [state](const core::LogEntry& e) { state->apply_committed_entry(e); };

  auto grp = core::RaftGroup::open(std::move(rg_cfg));
  if (!grp) return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(grp.error());
  const auto memb = grp.value()->membership();
  if (auto vst = validate_small_group_voters(config.group_kind, memb.current(), config.voter_keys); !vst)
    return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(vst.error());
  if (const auto* pend = memb.pending()) {
    if (auto vst = validate_small_group_voters(config.group_kind, *pend, config.voter_keys); !vst)
      return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::failure(vst.error());
  }

  auto impl = std::make_unique<Impl>(std::move(config), std::move(state));
  impl->group = std::move(grp).value();
  return Result<std::unique_ptr<SmallGroupCertifiedAuthority>>::success(
      std::unique_ptr<SmallGroupCertifiedAuthority>(new SmallGroupCertifiedAuthority(std::move(impl))));
}

ports_w6::AuthorityGroupKind SmallGroupCertifiedAuthority::authority_group_kind() const noexcept {
  return impl_->config.group_kind;
}

std::uint16_t SmallGroupCertifiedAuthority::configured_voter_count(const AuthorityScope& scope) const noexcept {
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (!impl_->state->check_scope_locked(scope)) return 0U;
  }
  return static_cast<std::uint16_t>(impl_->group->membership().current().voter_count());
}

Status SmallGroupCertifiedAuthority::verify_read_barrier(
    const AuthorityScope& scope, std::uint64_t now_boottime_ns) const {
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(scope); !st) return st;
  }
  return impl_->group->verify_read_barrier(impl_->state->base_raft_scope, now_boottime_ns);
}

Status SmallGroupCertifiedAuthority::verify_quorum_proof(
    const ports::QuorumProof& proof, std::uint64_t now_boottime_ns) const {
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(proof.scope); !st) return st;
  }
  if (!ports_w6::is_admissible_small_raft_voters(proof.voter_count))
    return Status::failure(PortErrc::invalid_argument, "QuorumProof voter_count is not 3 or 5");
  ports::QuorumProof tr = proof;
  tr.scope = impl_->state->base_raft_scope;
  return impl_->group->verify_quorum_proof(tr, now_boottime_ns);
}

bool SmallGroupCertifiedAuthority::is_leader(const AuthorityScope& scope) const noexcept {
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (!impl_->state->check_scope_locked(scope)) return false;
  }
  return impl_->group->is_leader(impl_->state->base_raft_scope);
}

Result<ports::RaftProposeResult> SmallGroupCertifiedAuthority::propose(const ports::RaftProposeRequest& req) {
  std::uint64_t cur_feat = 0U;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(req.scope); !st)
      return Result<ports::RaftProposeResult>::failure(st.error());
    cur_feat = impl_->state->committed_features;
  }
  if (req.opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::joint_config))
    return Result<ports::RaftProposeResult>::failure(PortErrc::invalid_argument, "use submit_joint_config");

  const auto info = format::classify_hfsc_opcode(req.opcode);
  const std::uint64_t rfeat = req.required_features != 0U
                                  ? req.required_features
                                  : (info.required_feature_mask != 0U ? info.required_feature_mask
                                                                      : format::kBaseV11Feature);
  format::RaftCommandV2 cmd{
      format::kRaftCommandV2Version,
      req.scope.cluster_uuid,
      is_all_zero(req.client_uuid)
          ? make_synthetic_uuid(impl_->config.self_id, req.request_sequence == 0U ? 1U : req.request_sequence)
          : req.client_uuid,
      req.session_epoch == 0U ? req.scope.authority_epoch : req.session_epoch,
      req.request_sequence == 0U ? 1U : req.request_sequence,
      req.opcode,
      rfeat,
      req.body};
  auto enc = format::encode_raft_command_v2(cmd, impl_->config.supported_features, cur_feat);
  if (!enc) return Result<ports::RaftProposeResult>::failure(map_fmt(enc.error().code), "RaftCommandV2 rejected");
  auto res = impl_->propose_and_await(req.scope, W6LogSubkind::hfsc_command, std::move(enc).value());
  if (!res) return Result<ports::RaftProposeResult>::failure(res.error());
  return Result<ports::RaftProposeResult>::success(
      {res.value().first, impl_->group->current_term(), std::move(res.value().second.response_bytes)});
}

Result<ports::RaftProgressSnapshot> SmallGroupCertifiedAuthority::current_progress(
    const AuthorityScope& scope) const {
  AuthorityScope active;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(scope); !st)
      return Result<ports::RaftProgressSnapshot>::failure(st.error());
    active = impl_->state->active_scope;
  }
  auto base = impl_->group->current_progress(impl_->state->base_raft_scope);
  if (!base) return base;
  base.value().scope = active;
  return base;
}

ports::RaftLogIndex SmallGroupCertifiedAuthority::last_applied_index(const AuthorityScope& scope) const noexcept {
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (!impl_->state->check_scope_locked(scope)) return 0U;
  }
  return impl_->group->last_applied_index(impl_->state->base_raft_scope);
}

Result<ports::RaftLogIndex> SmallGroupCertifiedAuthority::submit_trust_command(
    const AuthorityScope& scope, std::span<const Byte> command_bytes) {
  auto res = propose({scope, make_synthetic_uuid(impl_->config.self_id, 99U), scope.authority_epoch, 1U,
                      static_cast<std::uint16_t>(format::RaftCommandKindV2::rotate_ca),
                      format::kBaseV11Feature | format::kFileVersionControlFeature,
                      Bytes(command_bytes.begin(), command_bytes.end())});
  return res ? Result<ports::RaftLogIndex>::success(res.value().committed_index)
             : Result<ports::RaftLogIndex>::failure(res.error());
}

Result<ports::RaftLogIndex> SmallGroupCertifiedAuthority::submit_joint_config(
    const AuthorityScope& scope, std::span<const Byte> joint_config_bytes) {
  std::vector<format::QuorumVoterKey> keys;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(scope); !st)
      return Result<ports::RaftLogIndex>::failure(st.error());
    keys = impl_->state->voter_keys;
  }
  auto dec =
      format::decode_raft_command_v2(joint_config_bytes, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
  auto dm = membership::Membership::decode_binary(
      dec ? std::span<const Byte>(dec.value().body) : joint_config_bytes, true);
  if (!dm) return Result<ports::RaftLogIndex>::failure(PortErrc::invalid_argument, dm.error().message);
  if (auto vst = validate_small_group_voters(impl_->config.group_kind, dm.value().current(), keys); !vst)
    return Result<ports::RaftLogIndex>::failure(vst.error());
  if (const auto* pend = dm.value().pending()) {
    if (auto vst = validate_small_group_voters(impl_->config.group_kind, *pend, keys); !vst)
      return Result<ports::RaftLogIndex>::failure(vst.error());
  }
  return impl_->group->submit_joint_config(impl_->state->base_raft_scope, joint_config_bytes);
}

Result<format::QuorumCertV21> SmallGroupCertifiedAuthority::certify_quorum_cert(
    const AuthorityScope& scope, const format::QuorumCertV21& template_cert) {
  return certify_purpose_barrier(scope, template_cert.purpose_tag, template_cert.target_digest);
}

Result<ports_w6::CertifiedRootTxnCommitResult> SmallGroupCertifiedAuthority::propose_certified_root_txn(
    const AuthorityScope& scope, const fw6::CertifiedRootTxnEntryV22& entry) {
  if (impl_->config.group_kind != ports_w6::AuthorityGroupKind::sharded_namespace)
    return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(PortErrc::permission_denied, "not namespace group");
  if (is_all_zero(entry.header.authority_scope) || entry.header.authority_epoch == 0U)
    return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(PortErrc::invalid_argument, "missing txn scope");
  if (entry.header.authority_scope != scope.authority_scope_id)
    return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(PortErrc::permission_denied, "scope mismatch");
  if (entry.header.authority_epoch != scope.authority_epoch)
    return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(PortErrc::stale_epoch, "epoch mismatch");

  auto rdig = fw6::compute_certified_root_txn_request_digest_v22(entry.header, entry.bundle);
  if (!rdig)
    return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(map_fmt(rdig.error().code), "bad root txn");
  const auto idem_key = fw6::make_txn_idempotency_key_v22(entry.header, entry.bundle);

  std::uint64_t cur_feat = 0U;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(scope); !st)
      return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(st.error());
    if (auto it = impl_->state->idempotency_table.find(idem_key); it != impl_->state->idempotency_table.end()) {
      if (it->second.request_digest != rdig.value())
        return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(PortErrc::conflict,
                                                                       "IDEMPOTENCY_PAYLOAD_MISMATCH");
      return Result<ports_w6::CertifiedRootTxnCommitResult>::success(it->second.committed_result);
    }
    if (auto own = impl_->state->check_repo_owner_locked(entry.header.repository_id); !own)
      return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(own.error());
    cur_feat = impl_->state->committed_features;
  }

  auto enc_e = fw6::encode_certified_root_txn_entry_v22(entry);
  if (!enc_e)
    return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(map_fmt(enc_e.error().code), "encode txn failed");
  auto enc_cmd = format::encode_raft_command_v2(
      {format::kRaftCommandV2Version, scope.cluster_uuid, entry.header.client_uuid, scope.authority_epoch,
       entry.header.request_sequence, static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::certified_root_txn),
       fw6::kForgeDagMask, std::move(enc_e).value()},
      impl_->config.supported_features, cur_feat);
  if (!enc_cmd)
    return Result<ports_w6::CertifiedRootTxnCommitResult>::failure(map_fmt(enc_cmd.error().code),
                                                                   "0x0100 requires kRepositoryDagFeature");

  auto res = impl_->propose_and_await(scope, W6LogSubkind::hfsc_command, std::move(enc_cmd).value());
  return res ? Result<ports_w6::CertifiedRootTxnCommitResult>::success(std::move(*res.value().second.root_txn_result))
             : Result<ports_w6::CertifiedRootTxnCommitResult>::failure(res.error());
}

Result<std::uint64_t> SmallGroupCertifiedAuthority::propose_feature_activation_cas(
    const AuthorityScope& scope, const fw6::Wave6FeatureActivationCasV22& cas) {
  std::uint64_t cur_feat = 0U, cur_ep = 0U;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(scope); !st)
      return Result<std::uint64_t>::failure(st.error());
    cur_feat = impl_->state->committed_features;
    cur_ep = impl_->state->activation_epoch;
  }
  auto pre = fw6::evaluate_feature_activation_cas_v22(cas, cur_feat, cur_ep, impl_->config.supported_features);
  if (!pre)
    return Result<std::uint64_t>::failure(
        pre.error().code == format::FormatErrc::unsupported_feature ? PortErrc::unsupported_feature
                                                                    : PortErrc::conflict,
        "Wave6FeatureActivationCasV22 rejected");
  auto body = fw6::encode_feature_activation_cas_v22(cas);
  if (!body) return Result<std::uint64_t>::failure(map_fmt(body.error().code), "bad CAS body");
  auto enc_cmd = format::encode_raft_command_v2(
      {format::kRaftCommandV2Version, scope.cluster_uuid, make_synthetic_uuid(impl_->config.self_id, cas.activation_epoch),
       scope.authority_epoch, cas.activation_epoch,
       static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::w6_feature_activation_cas), format::kBaseV11Feature,
       std::move(body).value()},
      impl_->config.supported_features, cur_feat);
  if (!enc_cmd) return Result<std::uint64_t>::failure(map_fmt(enc_cmd.error().code), "encode 0x0083 failed");
  auto res = impl_->propose_and_await(scope, W6LogSubkind::hfsc_command, std::move(enc_cmd).value());
  return res ? Result<std::uint64_t>::success(res.value().second.scalar_u64.value_or(pre.value()))
             : Result<std::uint64_t>::failure(res.error());
}

Result<ports::RaftProposeResult> SmallGroupCertifiedAuthority::propose_cell_move_commit(
    const AuthorityScope& directory_scope, const fw6::ProductTransitionPlanV22& plan,
    const ports_w6::DestinationReadyCertV22& destination_ready) {
  if (impl_->config.group_kind != ports_w6::AuthorityGroupKind::federation_directory)
    return Result<ports::RaftProposeResult>::failure(PortErrc::permission_denied, "requires federation_directory");
  std::uint64_t cur_feat = 0U;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(directory_scope); !st)
      return Result<ports::RaftProposeResult>::failure(st.error());
    cur_feat = impl_->state->committed_features;
  }
  auto enc_p = fw6::encode_hfpt_v22(plan, impl_->config.supported_features, cur_feat);
  if (!enc_p) return Result<ports::RaftProposeResult>::failure(map_fmt(enc_p.error().code), "invalid HFPT");
  auto enc_cmd = format::encode_raft_command_v2(
      {format::kRaftCommandV2Version, directory_scope.cluster_uuid, plan.plan_uuid, directory_scope.authority_epoch,
       plan.revision, static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::cell_move_commit),
       fw6::kProductSwitchFederationMask, std::move(enc_p).value()},
      impl_->config.supported_features, cur_feat);
  if (!enc_cmd) return Result<ports::RaftProposeResult>::failure(map_fmt(enc_cmd.error().code), "0x0323 rejected");
  auto enc_qc = format::encode_quorum_cert_v21(destination_ready.quorum_cert, impl_->config.supported_features);
  if (!enc_qc) return Result<ports::RaftProposeResult>::failure(map_fmt(enc_qc.error().code), "invalid ready QC");

  Bytes bundle;
  put_fixed(bundle, destination_ready.plan_digest);
  put_fixed(bundle, destination_ready.target_cell_uuid);
  put_u64_le(bundle, destination_ready.target_layout_epoch);
  put_u64_le(bundle, destination_ready.fenced_seq_s1);
  put_fixed(bundle, destination_ready.target_manifest_root);
  put_u32_le(bundle, static_cast<std::uint32_t>(enc_qc.value().size()));
  bundle.insert(bundle.end(), enc_qc.value().begin(), enc_qc.value().end());
  bundle.insert(bundle.end(), enc_cmd.value().begin(), enc_cmd.value().end());

  auto res = impl_->propose_and_await(directory_scope, W6LogSubkind::cell_move_commit_bundle, std::move(bundle));
  return res ? Result<ports::RaftProposeResult>::success(
                   {res.value().first, impl_->group->current_term(), std::move(res.value().second.response_bytes)})
             : Result<ports::RaftProposeResult>::failure(res.error());
}

Result<format::QuorumCertV21> SmallGroupCertifiedAuthority::certify_purpose_barrier(
    const AuthorityScope& scope, format::QuorumPurposeTag purpose_tag, const Digest256& target_digest) {
  if (is_all_zero(target_digest))
    return Result<format::QuorumCertV21>::failure(PortErrc::invalid_argument, "zero target_digest");
  std::uint64_t cur_feat = 0U;
  std::vector<format::QuorumVoterKey> keys;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(scope); !st)
      return Result<format::QuorumCertV21>::failure(st.error());
    cur_feat = impl_->state->committed_features;
    keys = impl_->state->voter_keys;
  }
  if (auto pst = check_purpose_features(purpose_tag, cur_feat); !pst)
    return Result<format::QuorumCertV21>::failure(pst.error());
  if (!impl_->group->is_leader(impl_->state->base_raft_scope))
    return Result<format::QuorumCertV21>::failure(PortErrc::stale_epoch, "not leader");

  auto map_barrier_err = [](const ports::PortError& e) {
    return e.code == PortErrc::deadline_exceeded
               ? Result<format::QuorumCertV21>::failure(PortErrc::quorum_unavailable, "quorum unavailable for barrier")
               : Result<format::QuorumCertV21>::failure(e);
  };
  if (impl_->group->commit_index() == 0U) {
    if (auto b = impl_->propose_and_await(scope, W6LogSubkind::authority_barrier_noop, {}); !b)
      return map_barrier_err(b.error());
  }
  const auto cidx = impl_->group->commit_index();
  if (auto b2 = impl_->propose_and_await(scope, W6LogSubkind::authority_barrier_noop, {}); !b2)
    return map_barrier_err(b2.error());
  const auto memb = impl_->group->membership();
  const auto term = impl_->group->current_term();
  if (term == 0U || cidx == 0U)
    return Result<format::QuorumCertV21>::failure(PortErrc::quorum_unavailable, "no committed entry");

  format::QuorumCertV21 cert;
  cert.purpose_tag = purpose_tag;
  cert.cluster_uuid = scope.cluster_uuid;
  cert.cell_uuid = scope.cell_uuid;
  cert.authority_scope_id = scope.authority_scope_id;
  cert.authority_epoch = scope.authority_epoch;
  cert.raft_term = term;
  cert.committed_index = cidx;
  cert.config_epoch = memb.epoch();
  cert.old_quorum_min = static_cast<std::uint16_t>(memb.current().quorum_size());
  cert.old_config_digest = memb.current().config_digest();

  const auto old_cfg = impl_->resolved_cfg(memb.current(), keys);
  std::optional<format::ResolvedVoterConfig> new_cfg;
  if (const auto* pend = memb.pending(); memb.phase() == membership::MembershipPhase::joint && pend != nullptr) {
    cert.cert_kind = format::QuorumCertKind::cft_joint_old_new;
    cert.new_quorum_min = static_cast<std::uint16_t>(pend->quorum_size());
    cert.new_config_digest = pend->config_digest();
    new_cfg = impl_->resolved_cfg(*pend, keys);
  }
  cert.target_digest = target_digest;

  const Digest256 sig_dig = format::quorum_cert_signing_digest(cert);
  std::uint64_t round_id = 0U;
  Bytes req_inner;
  std::vector<std::pair<core::NodeId, Uuid>> peers;
  {
    std::lock_guard<std::mutex> lk(impl_->qc_mu);
    round_id = ++impl_->active_w6_qc_round;
    impl_->active_w6_qc_digest = sig_dig;
    impl_->collected_signers.clear();
    if (const std::uint8_t smask = impl_->role_mask(memb, impl_->config.self_id); smask != 0U) {
      auto sig = format::sign_quorum_cert_entry(
          cert, impl_->config.self_id, impl_->config.key_epoch, smask,
          std::span<const Byte, 32>(impl_->config.signing_key.seed.data(), 32U));
      if (sig && impl_->verify_qc_signer(memb, keys, sig.value(), sig_dig))
        impl_->collected_signers[impl_->config.self_id] = sig.value();
    }
    format::QuorumCertV21 rcert = cert;
    for (const auto& [nid, e] : impl_->collected_signers) {
      static_cast<void>(nid);
      rcert.signers.push_back(e);
    }
    if (rcert.signers.empty())
      return Result<format::QuorumCertV21>::failure(PortErrc::revoked_key, "leader key revoked");
    auto enc_qc = format::encode_quorum_cert_v21(rcert, impl_->config.supported_features);
    if (!enc_qc) return Result<format::QuorumCertV21>::failure(map_fmt(enc_qc.error().code), "encode QC failed");
    put_u64_le(req_inner, term);
    req_inner.insert(req_inner.end(), enc_qc.value().begin(), enc_qc.value().end());

    std::set<core::NodeId> vids;
    for (const auto& v : memb.current().voters()) vids.insert(v.id);
    if (const auto* pend = memb.pending())
      for (const auto& v : pend->voters()) vids.insert(v.id);
    for (const core::NodeId vid : vids)
      if (vid != impl_->config.self_id) peers.emplace_back(vid, impl_->peer_uuid_for(vid));
  }

  if (impl_->config.transport != nullptr) {
    impl_->group->tick(impl_->config.clock());
    for (const auto& [pid, puuid] : peers) {
      std::uint64_t seq = 0U;
      {
        std::lock_guard<std::mutex> lk(impl_->qc_mu);
        seq = impl_->next_w6_rpc_seq++;
        impl_->inflight_w6_qc[seq] = {pid, round_id};
      }
      auto frame = wrap_w6_wire(scope.cluster_uuid, puuid, make_synthetic_uuid(impl_->config.self_id, seq), seq,
                                kRpcW6CertifyQcRequest, req_inner);
      if (!frame) continue;
      ports::RpcRequestView rv{{puuid, make_synthetic_uuid(impl_->config.self_id, seq), seq},
                               ports::RpcLane::control,
                               kRpcW6CertifyQcRequest,
                               format::kCommunityV2FullMask,
                               impl_->config.clock() + impl_->config.election_timeout_ns,
                               frame.value};
      if (!impl_->config.transport->submit(rv, &impl_->qc_sink)) {
        std::lock_guard<std::mutex> lk(impl_->qc_mu);
        impl_->inflight_w6_qc.erase(seq);
      }
    }
  }

  for (int iter = 0; iter < 64; ++iter) {
    if (impl_->config.transport != nullptr) (void)impl_->config.transport->pump(impl_->config.clock(), 64U);
    {
      std::lock_guard<std::mutex> lk(impl_->qc_mu);
      cert.signers.clear();
      for (const auto& [nid, e] : impl_->collected_signers) {
        static_cast<void>(nid);
        cert.signers.push_back(e);
      }
    }
    if (!cert.signers.empty() &&
        format::verify_quorum_cert_v21(cert, target_digest, old_cfg, new_cfg, cur_feat).code ==
            format::FormatErrc::none) {
      return Result<format::QuorumCertV21>::success(std::move(cert));
    }
    if (impl_->config.transport == nullptr) break;
  }
  return Result<format::QuorumCertV21>::failure(PortErrc::quorum_unavailable, "insufficient voter QC signatures");
}

Status SmallGroupCertifiedAuthority::verify_cross_cell_gc_barrier(
    const ports_w6::CrossCellGcVectorWatermark& wm, std::uint64_t now_boottime_ns) const {
  if (is_all_zero(wm.source_cell_uuid) || is_all_zero(wm.target_cell_uuid) ||
      wm.source_cell_uuid == wm.target_cell_uuid || wm.directory_epoch == 0U)
    return Status::failure(PortErrc::invalid_argument, "invalid CrossCellGcVectorWatermark");
  AuthorityScope cur_scope;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    cur_scope = impl_->state->active_scope;
  }
  if (auto bst = verify_read_barrier(cur_scope, now_boottime_ns); !bst) return bst;

  std::lock_guard<std::mutex> lk(impl_->state->mu);
  if ((impl_->state->committed_features & fw6::kProductSwitchFederationMask) != fw6::kProductSwitchFederationMask)
    return Status::failure(PortErrc::unsupported_feature, "requires {9,10,11}");
  if (wm.directory_epoch < impl_->state->directory_epoch)
    return Status::failure(PortErrc::stale_epoch, "stale directory_epoch", impl_->state->directory_epoch);
  bool matched = false;
  for (const auto& mv : impl_->state->cross_cell_moves) {
    if (mv.source_cell_uuid == wm.source_cell_uuid && mv.target_cell_uuid == wm.target_cell_uuid &&
        wm.directory_epoch >= mv.directory_epoch) {
      if (wm.source_watermark_seq < mv.required_source_seq || wm.target_watermark_seq < mv.required_target_seq)
        return Status::failure(PortErrc::stale_epoch, "watermark precedes CELL_MOVE fenced_seq_S1");
      matched = true;
    }
  }
  if (!matched) return Status::failure(PortErrc::not_found, "no certified CELL_MOVE for cell pair");
  if (auto sit = impl_->state->drained_cell_watermarks.find(wm.source_cell_uuid);
      sit != impl_->state->drained_cell_watermarks.end() && sit->second < wm.source_watermark_seq)
    return Status::failure(PortErrc::quorum_unavailable, "source cell drain incomplete");
  if (auto tit = impl_->state->drained_cell_watermarks.find(wm.target_cell_uuid);
      tit != impl_->state->drained_cell_watermarks.end() && tit->second < wm.target_watermark_seq)
    return Status::failure(PortErrc::quorum_unavailable, "target cell drain incomplete");
  return Status::success();
}

Result<HfptTransitionCasResult> SmallGroupCertifiedAuthority::propose_hfpt_transition_cas(
    const AuthorityScope& scope, const std::optional<Digest256>& expected_previous_plan_digest,
    const fw6::ProductTransitionPlanV22& next_plan, const std::optional<format::QuorumCertV21>& cutover_cert) {
  std::uint64_t cur_feat = 0U;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(scope); !st)
      return Result<HfptTransitionCasResult>::failure(st.error());
    cur_feat = impl_->state->committed_features;
  }
  auto enc_p = fw6::encode_hfpt_v22(next_plan, impl_->config.supported_features, cur_feat);
  if (!enc_p) return Result<HfptTransitionCasResult>::failure(map_fmt(enc_p.error().code), "invalid HFPT");

  std::uint16_t op = static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::transition_phase_cas);
  if (next_plan.revision == 1U && next_plan.phase == fw6::HfptPhase::planned)
    op = static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::transition_plan_create);
  else if (next_plan.phase == fw6::HfptPhase::committed)
    op = static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::transition_commit_cutover);
  else if (next_plan.phase == fw6::HfptPhase::retiring || next_plan.phase == fw6::HfptPhase::done ||
           next_plan.phase == fw6::HfptPhase::aborted)
    op = static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::transition_retire_or_abort);

  auto enc_cmd = format::encode_raft_command_v2(
      {format::kRaftCommandV2Version, scope.cluster_uuid, next_plan.plan_uuid, scope.authority_epoch,
       next_plan.revision, op, next_plan.required_features, std::move(enc_p).value()},
      impl_->config.supported_features, cur_feat);
  if (!enc_cmd) return Result<HfptTransitionCasResult>::failure(map_fmt(enc_cmd.error().code), "HFPT opcode rejected");

  Bytes bundle;
  bundle.push_back(expected_previous_plan_digest.has_value() ? 1U : 0U);
  if (expected_previous_plan_digest.has_value()) put_fixed(bundle, *expected_previous_plan_digest);
  if (cutover_cert.has_value()) {
    auto enc_qc = format::encode_quorum_cert_v21(*cutover_cert, impl_->config.supported_features);
    if (!enc_qc) return Result<HfptTransitionCasResult>::failure(map_fmt(enc_qc.error().code), "bad cutover QC");
    bundle.push_back(1U);
    put_u32_le(bundle, static_cast<std::uint32_t>(enc_qc.value().size()));
    bundle.insert(bundle.end(), enc_qc.value().begin(), enc_qc.value().end());
  } else {
    bundle.push_back(0U);
  }
  bundle.insert(bundle.end(), enc_cmd.value().begin(), enc_cmd.value().end());

  auto res = impl_->propose_and_await(scope, W6LogSubkind::hfpt_transition_bundle, std::move(bundle));
  return res ? Result<HfptTransitionCasResult>::success(*res.value().second.hfpt_result)
             : Result<HfptTransitionCasResult>::failure(res.error());
}

Result<fw6::ProductTransitionPlanV22> SmallGroupCertifiedAuthority::query_committed_transition_plan(
    const AuthorityScope& scope, const Uuid& plan_uuid, std::uint64_t now_boottime_ns) {
  if (auto st = linearizable_read_barrier(scope, now_boottime_ns); !st)
    return Result<fw6::ProductTransitionPlanV22>::failure(st.error());
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  auto it = impl_->state->transition_plans.find(plan_uuid);
  return it == impl_->state->transition_plans.end()
             ? Result<fw6::ProductTransitionPlanV22>::failure(PortErrc::not_found, "HFPT plan not found")
             : Result<fw6::ProductTransitionPlanV22>::success(it->second.current_plan);
}

Result<ports::RaftProposeResult> SmallGroupCertifiedAuthority::propose_namespace_range_owner(
    const AuthorityScope& directory_scope, const NamespaceRangeOwnershipV22& assignment) {
  auto body = encode_namespace_range_ownership_v22(assignment);
  if (!body)
    return Result<ports::RaftProposeResult>::failure(PortErrc::invalid_argument, "bad NamespaceRangeOwnershipV22");
  return propose({directory_scope, assignment.repository_id, directory_scope.authority_epoch,
                  assignment.directory_epoch,
                  static_cast<std::uint16_t>(fw6::Wave6HfscOpcode::namespace_range_assign_owner),
                  fw6::kProductFederationMask, std::move(body).value()});
}

Result<NamespaceRangeOwnershipV22> SmallGroupCertifiedAuthority::query_namespace_range_owner(
    const AuthorityScope& directory_scope, const Uuid& repository_id, std::uint64_t now_boottime_ns) {
  if (auto st = linearizable_read_barrier(directory_scope, now_boottime_ns); !st)
    return Result<NamespaceRangeOwnershipV22>::failure(st.error());
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  auto it = impl_->state->directory_range_owners.find(repository_id);
  return it == impl_->state->directory_range_owners.end()
             ? Result<NamespaceRangeOwnershipV22>::failure(PortErrc::not_found, "range owner not assigned")
             : Result<NamespaceRangeOwnershipV22>::success(it->second);
}

Status SmallGroupCertifiedAuthority::bind_owned_repository_range(
    const AuthorityScope& scope, const Uuid& repository_id, std::uint64_t directory_epoch) {
  Bytes inner;
  put_fixed(inner, repository_id);
  put_u64_le(inner, directory_epoch);
  auto res = impl_->propose_and_await(scope, W6LogSubkind::bind_owned_repo_range, std::move(inner));
  return res ? Status::success() : Status::failure(res.error());
}

Status SmallGroupCertifiedAuthority::fence_transferred_repository_range(
    const AuthorityScope& scope, const Uuid& repository_id, std::uint64_t new_directory_epoch) {
  Bytes inner;
  put_fixed(inner, repository_id);
  put_u64_le(inner, new_directory_epoch);
  auto res = impl_->propose_and_await(scope, W6LogSubkind::fence_transferred_repo_range, std::move(inner));
  return res ? Status::success() : Status::failure(res.error());
}

Result<std::uint64_t> SmallGroupCertifiedAuthority::advance_authority_epoch(
    const AuthorityScope& current_scope, std::uint64_t next_authority_epoch) {
  if (next_authority_epoch <= current_scope.authority_epoch)
    return Result<std::uint64_t>::failure(PortErrc::invalid_argument, "next_authority_epoch must advance");
  Bytes inner;
  put_u64_le(inner, current_scope.authority_epoch);
  put_u64_le(inner, next_authority_epoch);
  auto res = impl_->propose_and_await(current_scope, W6LogSubkind::advance_authority_epoch, std::move(inner));
  return res ? Result<std::uint64_t>::success(res.value().second.scalar_u64.value_or(next_authority_epoch))
             : Result<std::uint64_t>::failure(res.error());
}

Status SmallGroupCertifiedAuthority::register_remote_cell_voter_config(
    const ports::CellUuid& cell_uuid, format::ResolvedVoterConfig old_cfg,
    std::optional<format::ResolvedVoterConfig> new_cfg) {
  if (is_all_zero(cell_uuid) || is_all_zero(old_cfg.config_digest) ||
      !ports_w6::is_admissible_small_raft_voters(static_cast<std::uint16_t>(old_cfg.voters.size())) ||
      (new_cfg.has_value() &&
       (is_all_zero(new_cfg->config_digest) ||
        !ports_w6::is_admissible_small_raft_voters(static_cast<std::uint16_t>(new_cfg->voters.size())))))
    return Status::failure(PortErrc::invalid_argument, "remote cell voter config must be 3 or 5 voters");
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  impl_->state->remote_cell_voters[cell_uuid] = {std::move(old_cfg), std::move(new_cfg)};
  return Status::success();
}

Status SmallGroupCertifiedAuthority::record_cross_cell_drain_watermark(
    const ports::CellUuid& cell_uuid, std::uint64_t drained_seq) {
  if (is_all_zero(cell_uuid)) return Status::failure(PortErrc::invalid_argument, "zero cell_uuid");
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  auto& cur = impl_->state->drained_cell_watermarks[cell_uuid];
  cur = std::max(cur, drained_seq);
  return Status::success();
}

Status SmallGroupCertifiedAuthority::linearizable_read_barrier(
    const AuthorityScope& scope, std::uint64_t now_boottime_ns) {
  if (auto fast = verify_read_barrier(scope, now_boottime_ns); fast) return fast;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    if (auto st = impl_->state->check_scope_locked(scope); !st) return st;
  }
  impl_->group->tick(now_boottime_ns);
  if (auto trig = impl_->group->trigger_read_index(now_boottime_ns); !trig) return trig;
  if (impl_->config.transport != nullptr) {
    for (int iter = 0; iter < 32; ++iter) {
      (void)impl_->config.transport->pump(now_boottime_ns, 64U);
      if (auto st = verify_read_barrier(scope, now_boottime_ns); st) return st;
    }
  }
  return verify_read_barrier(scope, now_boottime_ns);
}

core::Result<core::Bytes> SmallGroupCertifiedAuthority::handle_incoming_wire_frame(
    std::span<const std::uint8_t> frame, std::uint64_t now_ns) {
  AuthorityScope cur_scope;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    cur_scope = impl_->state->active_scope;
  }
  auto peek = unwrap_w6_wire(frame, impl_->config.supported_features, cur_scope.cluster_uuid);
  if (peek && peek.value.first == kRpcW6CertifyQcRequest) return impl_->handle_w6_qc_req(peek.value.second, now_ns);
  return impl_->group->handle_incoming_wire_frame(frame, now_ns);
}

void SmallGroupCertifiedAuthority::tick(std::uint64_t now_ns) { impl_->group->tick(now_ns); }
void SmallGroupCertifiedAuthority::start_election_or_prevote(std::uint64_t now_ns) {
  impl_->group->start_election_or_prevote(now_ns);
}
void SmallGroupCertifiedAuthority::invalidate_lease(std::uint64_t now_ns) noexcept {
  impl_->group->invalidate_lease(now_ns);
}
Status SmallGroupCertifiedAuthority::trigger_read_index(std::uint64_t now_ns) {
  return impl_->group->trigger_read_index(now_ns);
}

ports::QuorumProof SmallGroupCertifiedAuthority::current_quorum_proof() const noexcept {
  auto proof = impl_->group->current_quorum_proof();
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  proof.scope = impl_->state->active_scope;
  return proof;
}

AuthorityScope SmallGroupCertifiedAuthority::active_scope() const noexcept {
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  return impl_->state->active_scope;
}
std::uint64_t SmallGroupCertifiedAuthority::committed_features() const noexcept {
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  return impl_->state->committed_features;
}
std::uint64_t SmallGroupCertifiedAuthority::activation_epoch() const noexcept {
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  return impl_->state->activation_epoch;
}
std::uint64_t SmallGroupCertifiedAuthority::directory_epoch() const noexcept {
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  return impl_->state->directory_epoch;
}

std::optional<RefStateViewV22> SmallGroupCertifiedAuthority::lookup_replicated_ref(
    const Uuid& repository_id, std::string_view ref_name) const {
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  auto it = impl_->state->replicated_refs.find(RepoRefKey{repository_id, std::string(ref_name)});
  return it == impl_->state->replicated_refs.end() ? std::nullopt : std::optional<RefStateViewV22>{it->second};
}

std::optional<Bytes> SmallGroupCertifiedAuthority::lookup_replicated_kv(
    std::uint8_t cf_id, std::span<const Byte> key) const {
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  auto it = impl_->state->replicated_kv.find(CfKey{cf_id, Bytes(key.begin(), key.end())});
  return it == impl_->state->replicated_kv.end() ? std::nullopt : std::optional<Bytes>{it->second};
}

std::uint64_t SmallGroupCertifiedAuthority::applied_bundle_count() const noexcept {
  std::lock_guard<std::mutex> lk(impl_->state->mu);
  return impl_->state->applied_bundle_count;
}

format::ResolvedVoterConfig SmallGroupCertifiedAuthority::current_resolved_voter_config() const {
  std::vector<format::QuorumVoterKey> keys;
  {
    std::lock_guard<std::mutex> lk(impl_->state->mu);
    keys = impl_->state->voter_keys;
  }
  return impl_->resolved_cfg(impl_->group->membership().current(), keys);
}

core::RaftGroup& SmallGroupCertifiedAuthority::underlying_raft_group() noexcept { return *impl_->group; }
const core::RaftGroup& SmallGroupCertifiedAuthority::underlying_raft_group() const noexcept { return *impl_->group; }

}  // namespace harnessfs::raft::w6
