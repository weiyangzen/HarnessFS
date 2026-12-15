#include <harnessfs/raft/core/raft_group.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <cstring>
#include <limits>

namespace harnessfs::raft::core {
namespace {

namespace ports = harnessfs::platform::ports;
using namespace ports;
using PortStatus = ports::Status;
template <class T> using PortResult = ports::Result<T>;

PortStatus to_port_status(const Status& st) {
  if (st) return PortStatus::success();
  PortErrc c = PortErrc::internal_error;
  switch (st.code) {
    case Errc::invalid_argument: c = PortErrc::invalid_argument; break;
    case Errc::io_error: c = PortErrc::io_error; break;
    case Errc::corrupt_journal: c = PortErrc::corrupt_data; break;
    case Errc::stale_term: c = PortErrc::stale_term; break;
    case Errc::not_leader: c = PortErrc::stale_epoch; break;
    case Errc::quorum_unavailable: c = PortErrc::quorum_unavailable; break;
    default: break;
  }
  return PortStatus::failure(c, st.message);
}
bool same_membership(const membership::Membership& a, const membership::Membership& b) {
  return a.epoch() == b.epoch() && a.phase() == b.phase() && a.current() == b.current() &&
         ((!a.pending() && !b.pending()) || (a.pending() && b.pending() && *a.pending() == *b.pending()));
}
bool cert_matches_membership(const format::QuorumCertV21& c, const membership::Membership& m) {
  const auto& tgt = (m.phase() == membership::MembershipPhase::joint && m.pending()) ? *m.pending() : m.current();
  if (c.cert_kind != format::QuorumCertKind::cft_joint_old_new || c.new_config_digest != tgt.config_digest() || c.target_digest != tgt.config_digest()) return false;
  return m.phase() == membership::MembershipPhase::joint ? (c.config_epoch == m.epoch() && c.old_config_digest == m.current().config_digest()) : (c.config_epoch + 1 == m.epoch());
}
Uuid make_request_uuid(NodeId sender, std::uint64_t seq) {
  Uuid u{}; for (unsigned i = 0; i != 8; ++i) { u[i] = static_cast<Byte>(sender >> (i * 8U)); u[8 + i] = static_cast<Byte>(seq >> (i * 8U)); }
  if (std::all_of(u.begin(), u.end(), [](Byte b) { return b == 0; })) u[0] = 1;
  return u;
}
Result<Bytes> wrap_joint_command(const AuthorityScope& scope, NodeId self_id, std::uint64_t seq, std::span<const Byte> raw_or_hfsc,
                                 bool edition_five_admitted, const membership::Membership* expected_cur = nullptr, membership::Membership* out_memb = nullptr) {
  auto dec = format::decode_raft_command_v2(raw_or_hfsc, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
  if (dec && dec.value().opcode != static_cast<std::uint16_t>(format::RaftCommandKindV2::joint_config))
    return Result<Bytes>::failure(Errc::invalid_argument, "joint config must use HFSC opcode 22");
  auto m_res = membership::Membership::decode_binary(dec ? std::span<const Byte>(dec.value().body) : raw_or_hfsc, edition_five_admitted);
  if (!m_res) return Result<Bytes>::failure(Errc::invalid_argument, m_res.error().message);
  membership::Membership clean_m = std::move(m_res).value();
  if (expected_cur != nullptr) {
    if (expected_cur->phase() != membership::MembershipPhase::stable || clean_m.phase() != membership::MembershipPhase::joint ||
        clean_m.epoch() != expected_cur->epoch() || clean_m.current() != expected_cur->current() || clean_m.pending() == nullptr)
      return Result<Bytes>::failure(Errc::invalid_argument, "invalid joint transition from current membership");
    auto probe = *expected_cur;
    if (auto st = probe.begin_joint_transition(*clean_m.pending(), probe.epoch()); !st) return Result<Bytes>::failure(Errc::invalid_argument, st.error.message);
    clean_m = std::move(probe);
  }
  if (out_memb != nullptr) *out_memb = clean_m;
  format::RaftCommandV2 cmd = dec ? std::move(dec).value() : format::RaftCommandV2{
      format::kRaftCommandV2Version, scope.cluster_uuid, make_request_uuid(self_id, seq),
      scope.authority_epoch == 0 ? 1 : scope.authority_epoch, seq == 0 ? 1 : seq,
      static_cast<std::uint16_t>(format::RaftCommandKindV2::joint_config), format::kBaseV11Feature | format::kJointConsensusFeature, {}};
  cmd.body = clean_m.encode_binary();
  auto enc = format::encode_raft_command_v2(cmd, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
  return enc ? Result<Bytes>::success(std::move(enc).value()) : Result<Bytes>::failure(Errc::invalid_argument, "failed to encode HFSC opcode 22");
}
}  // namespace

struct RaftGroup::Impl {
  RaftGroupConfig config;
  std::unique_ptr<DurableLog> log;
  std::unique_ptr<checkpoint::DurableCheckpoint> checkpoint;
  std::optional<membership::Membership> checkpoint_membership;
  std::optional<membership::Membership> active_membership;
  checkpoint::SnapshotChunkAssembler snapshot_assembler;

  mutable std::mutex mu;
  RaftRole role{RaftRole::follower}; NodeId leader_id{}; LogIndex last_applied{};
  std::uint64_t next_rpc_seq{1}, next_cmd_seq{1}, last_tick_ns{}, became_leader_ns{}, last_heartbeat_sent_ns{};
  std::uint64_t last_leader_contact_ns{}, lease_deadline_boottime_ns{}, lease_invalidated_at_ns{};
  std::uint64_t active_read_seq{}, read_barrier_confirmed_seq{}, read_barrier_confirmed_at_ns{};
  LogIndex read_target_index{}, read_barrier_confirmed_index{};
  std::uint64_t active_qc_seq{}, snapshot_tokens_bytes{}, last_token_refill_ns{}, snapshot_bytes_sent{}, control_rpcs_sent{};
  Digest256 active_qc_signing_digest{};
  bool joint_c_new_proposed{false}; std::uint64_t joint_commit_ns{};
  Bytes pending_snapshot_membership_binary; Term pending_snapshot_term{}; NodeId pending_snapshot_leader{};
  std::optional<format::QuorumCertV21> pending_membership_cert, active_membership_cert, checkpoint_membership_cert;
  std::vector<PeerProgress> peers;
  std::map<std::uint64_t, NodeId> inflight_rpc_peer;
  std::map<std::uint64_t, std::uint16_t> inflight_rpc_type;
  std::map<std::uint64_t, std::uint64_t> inflight_rpc_sent_ns, inflight_qc_seq;
  std::map<std::uint64_t, format::QuorumCertSignerEntry> collected_qc_signers;
  std::vector<Bytes> simple_sm_entries;

  struct OutboundRpc { Uuid peer_uuid{}; RpcLane lane{RpcLane::control}; std::uint16_t msg_type{}; std::uint64_t seq{}; Bytes payload; NodeId target_node{}; std::uint64_t qc_seq{}; };
  PeerProgress* find_peer(NodeId id) { for (auto& p : peers) if (p.node_id == id) return &p; return nullptr; }
  Uuid peer_uuid_for(NodeId id) const { for (const auto& ep : config.peers) if (ep.node_id == id) return ep.peer_uuid; return make_request_uuid(id, 1); }
  void sync_peers_with_membership() {
    if (!active_membership) return;
    auto ensure_voter = [&](NodeId vid) {
      if (vid == config.self_id || find_peer(vid) != nullptr) return;
      peers.push_back(PeerProgress{vid, peer_uuid_for(vid), (role == RaftRole::leader && log->last_index() > 0) ? log->last_index() : log->last_index() + 1});
    };
    for (const auto& v : active_membership->current().voters()) ensure_voter(v.id);
    if (const auto* pend = active_membership->pending()) for (const auto& v : pend->voters()) ensure_voter(v.id);
  }
  void step_down_for_term(Term new_term, std::uint64_t now_ns) {
    (void)log->persist_hard_state(HardState{new_term, std::nullopt}); role = RaftRole::follower; leader_id = 0; invalidate_lease_locked(now_ns);
  }
  PortResult<LogIndex> wait_commit(RaftGroup* self, LogIndex target_index, Term target_term) {
    for (int iter = 0; iter < 64 && config.transport; ++iter) {
      if (iter > 0) {
        std::vector<OutboundRpc> more;
        {
          std::lock_guard<std::mutex> lk(mu);
          if (role != RaftRole::leader || log->hard_state().current_term != target_term) return PortResult<LogIndex>::failure(PortErrc::stale_term, "leadership lost");
          collect_append_or_snapshot_rpcs(config.clock(), more, false);
        }
        dispatch_outbound(std::move(more), config.clock(), self);
      }
      (void)config.transport->pump(config.clock(), 256);
      std::lock_guard<std::mutex> lk(mu);
      if (log->commit_index() >= target_index) { advance_apply_locked(); return PortResult<LogIndex>::success(target_index); }
    }
    std::lock_guard<std::mutex> lk(mu);
    if (log->commit_index() >= target_index) { advance_apply_locked(); return PortResult<LogIndex>::success(target_index); }
    return PortResult<LogIndex>::failure(PortErrc::deadline_exceeded, "commit timed out");
  }
  format::ResolvedVoterConfig build_resolved_cfg(const membership::VoterSet& vs) const {
    format::ResolvedVoterConfig cfg{vs.config_digest(), {}};
    for (const auto& v : vs.voters()) for (const auto& k : config.voter_keys) if (k.node_id == v.id) cfg.voters.push_back(k);
    return cfg;
  }
  std::uint8_t qc_role_mask(NodeId id) const {
    if (!active_membership) return 0;
    std::uint8_t m = active_membership->current().contains(id) ? format::kQuorumRoleOld : 0;
    if (const auto* p = active_membership->pending(); p != nullptr && p->contains(id)) m |= format::kQuorumRoleNew;
    return m;
  }

  bool verify_voter_qc_signer(const format::QuorumCertSignerEntry& s, const Digest256& digest) const {
    const std::uint8_t expected_mask = qc_role_mask(s.node_id);
    if (!is_voter(s.node_id) || expected_mask == 0 || s.config_role_mask != expected_mask) return false;
    for (const auto& k : config.voter_keys) {
      if (k.node_id == s.node_id && !k.revoked && k.key_epoch == s.key_epoch &&
          platform::crypto::ed25519_verify(k.public_key, std::span<const Byte>(digest), s.ed25519_sig)) return true;
    }
    return false;
  }
  bool has_voter_key(NodeId id) const {
    for (const auto& k : config.voter_keys) if (k.node_id == id) return true;
    return false;
  }
  bool verify_install_snapshot_sender(const RpcInstallSnapshotRequest& req) const {
    const auto digest = install_snapshot_signing_digest(config.scope.cluster_uuid, req);
    for (const auto& k : config.voter_keys) {
      if (k.node_id == req.leader_id && !k.revoked && k.key_epoch == req.signer_key_epoch &&
          platform::crypto::ed25519_verify(k.public_key, std::span<const Byte>(digest), req.sender_sig))
        return true;
    }
    return false;
  }
  std::size_t active_key_count(const membership::VoterSet& vs) const {
    std::size_t n = 0;
    for (const auto& v : vs.voters()) {
      for (const auto& k : config.voter_keys) if (k.node_id == v.id && !k.revoked && k.key_epoch != 0) { ++n; break; }
    }
    return n;
  }
  std::size_t count_verified_signers(const format::QuorumCertV21& cert, const membership::VoterSet& vs, std::uint8_t role_bit) const {
    const auto digest = format::quorum_cert_signing_digest(cert); std::vector<NodeId> seen;
    for (const auto& s : cert.signers) {
      if (!vs.contains(s.node_id) || (s.config_role_mask & role_bit) == 0 || std::find(seen.begin(), seen.end(), s.node_id) != seen.end()) continue;
      for (const auto& k : config.voter_keys)
        if (k.node_id == s.node_id && !k.revoked && k.key_epoch == s.key_epoch && platform::crypto::ed25519_verify(k.public_key, std::span<const Byte>(digest), s.ed25519_sig)) {
          seen.push_back(s.node_id); break;
        }
    }
    return seen.size();
  }
  bool verify_membership_cert_for(const membership::Membership& target_m, const format::QuorumCertV21& cert) const {
    if (format::validate_quorum_cert_v21_structure(cert).code != format::FormatErrc::none ||
        cert.cluster_uuid != config.scope.cluster_uuid || cert.cell_uuid != config.scope.cell_uuid ||
        cert.authority_scope_id != config.scope.authority_scope_id || !cert_matches_membership(cert, target_m) || !active_membership) return false;
    if (!same_membership(target_m, *active_membership) || target_m.phase() == membership::MembershipPhase::joint) {
      if (cert.config_epoch == active_membership->epoch() && cert.old_config_digest == active_membership->current().config_digest() &&
          count_verified_signers(cert, active_membership->current(), format::kQuorumRoleOld) >= active_membership->current().quorum_size())
        return true;
      return target_m.phase() == membership::MembershipPhase::joint && target_m.pending() && *target_m.pending() == active_membership->current() &&
             count_verified_signers(cert, active_membership->current(), format::kQuorumRoleNew) >= active_membership->current().quorum_size();
    }
    return count_verified_signers(cert, target_m.current(), format::kQuorumRoleNew) >= target_m.current().quorum_size();
  }
  void ensure_pending_membership_cert() {
    if (!active_membership || active_membership->phase() != membership::MembershipPhase::joint || !active_membership->pending()) return;
    if ((active_membership_cert && cert_matches_membership(*active_membership_cert, *active_membership)) ||
        (pending_membership_cert && cert_matches_membership(*pending_membership_cert, *active_membership))) return;
    format::QuorumCertV21 c{};
    c.cert_kind = format::QuorumCertKind::cft_joint_old_new; c.purpose_tag = format::QuorumPurposeTag::gc_erase_v20;
    c.cluster_uuid = config.scope.cluster_uuid; c.cell_uuid = config.scope.cell_uuid;
    c.authority_scope_id = config.scope.authority_scope_id; c.authority_epoch = config.scope.authority_epoch;
    c.raft_term = std::max<Term>(1, log->hard_state().current_term); c.committed_index = std::max<LogIndex>(1, last_joint_config_index());
    c.config_epoch = active_membership->epoch();
    c.old_quorum_min = static_cast<std::uint16_t>(active_membership->current().quorum_size());
    c.new_quorum_min = static_cast<std::uint16_t>(active_membership->pending()->quorum_size());
    c.old_config_digest = active_membership->current().config_digest();
    c.new_config_digest = active_membership->pending()->config_digest(); c.target_digest = c.new_config_digest;
    if (const std::uint8_t mask = qc_role_mask(config.self_id); mask != 0 && config.key_epoch != 0)
      if (auto sig = format::sign_quorum_cert_entry(c, config.self_id, config.key_epoch, mask, std::span<const Byte, 32>(config.signing_key.seed.data(), 32)))
        c.signers.push_back(sig.value());
    pending_membership_cert = std::move(c);
  }
  void persist_cert_file(const char* name, const std::optional<format::QuorumCertV21>& cert) {
    if (!cert) return;
    if (auto enc = format::encode_quorum_cert_v21(*cert))
      if (auto d = platform::wal::open_directory_nofollow(config.state_dir, true))
        (void)platform::wal::write_atomic_file(d.value().get(), name, std::as_bytes(std::span<const Byte>(enc.value())), "qcert");
  }
  LogIndex last_joint_config_index() const {
    for (auto it = log->entries().rbegin(); it != log->entries().rend(); ++it) {
      auto d = format::decode_raft_command_v2(it->command, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
      if (d && d.value().opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::joint_config)) return it->index;
    }
    return 0;
  }
  NodeId take_inflight(std::uint64_t seq, bool clear_snap, std::uint64_t* sent_ns = nullptr,
                       std::uint64_t* qc_seq = nullptr, std::uint16_t* req_type = nullptr) {
    NodeId peer_id = 0; std::uint16_t rt = 0;
    if (auto tit = inflight_rpc_type.find(seq); tit != inflight_rpc_type.end()) { rt = tit->second; if (req_type) *req_type = rt; inflight_rpc_type.erase(tit); }
    if (auto it = inflight_rpc_peer.find(seq); it != inflight_rpc_peer.end()) {
      peer_id = it->second; if (clear_snap || rt == kRpcInstallSnapshotRequest) { if (auto* p = find_peer(peer_id)) p->snapshot_inflight = false; } inflight_rpc_peer.erase(it);
    }
    if (auto sit = inflight_rpc_sent_ns.find(seq); sit != inflight_rpc_sent_ns.end()) { if (sent_ns) *sent_ns = sit->second; inflight_rpc_sent_ns.erase(sit); }
    if (auto qit = inflight_qc_seq.find(seq); qit != inflight_qc_seq.end()) { if (qc_seq) *qc_seq = qit->second; inflight_qc_seq.erase(qit); }
    return peer_id;
  }
  bool is_voter(NodeId id) const {
    return active_membership && (active_membership->current().contains(id) || (active_membership->pending() != nullptr && active_membership->pending()->contains(id)));
  }
  std::vector<NodeId> all_member_ids() const {
    std::vector<NodeId> ids; if (!active_membership) return ids;
    for (const auto& v : active_membership->current().voters()) ids.push_back(v.id);
    if (const auto* p = active_membership->pending()) for (const auto& v : p->voters()) ids.push_back(v.id);
    return ids;
  }
  std::optional<membership::Membership> membership_through(LogIndex max_index) const {
    auto m_cur = checkpoint_membership;
    for (const auto& entry : log->entries()) {
      if (entry.index > max_index) break;
      auto dec = format::decode_raft_command_v2(entry.command, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
      if (!dec || dec.value().opcode != static_cast<std::uint16_t>(format::RaftCommandKindV2::joint_config)) continue;
      auto m = membership::Membership::decode_binary(dec.value().body, config.edition_five_voter_admitted);
      if (!m) continue;
      m_cur = std::move(m).value();
      if (m_cur->phase() != membership::MembershipPhase::joint) continue;
      if (entry.index <= log->commit_index()) {
        std::vector<NodeId> ids; for (const auto& v : m_cur->current().voters()) ids.push_back(v.id);
        if (const auto* p = m_cur->pending()) for (const auto& v : p->voters()) ids.push_back(v.id);
        (void)m_cur->commit_joint_configuration(ids);
      } else if (m_cur->joint_configuration_committed() && m_cur->pending() != nullptr) {
        if (auto bm = membership::Membership::create(m_cur->current(), m_cur->epoch()); bm && bm.value().begin_joint_transition(*m_cur->pending(), m_cur->epoch()))
          m_cur = std::move(bm).value();
      }
    }
    return m_cur;
  }
  void rebuild_membership_from_log() {
    active_membership = membership_through(log->last_index());
    if (!active_membership || active_membership->phase() == membership::MembershipPhase::stable) {
      joint_c_new_proposed = false; joint_commit_ns = 0;
    }
    sync_peers_with_membership();
  }
  bool two_voter_cp_unavailable() const noexcept {
    if (!active_membership || active_membership->current().mode() != membership::ClusterMode::two_voter_cp || !config.transport) return false;
    for (const auto& p : peers) if (!config.transport->is_peer_connected(p.peer_uuid)) return true;
    return false;
  }
  void persist_checkpoint_membership_file() {
    if (!checkpoint_membership) return;
    const Bytes bin = checkpoint_membership->encode_binary();
    if (auto d = platform::wal::open_directory_nofollow(config.state_dir, true))
      (void)platform::wal::write_atomic_file(d.value().get(), "membership.bin", std::as_bytes(std::span<const std::uint8_t>(bin)), "mbin");
  }
  void advance_apply_locked() {
    while (last_applied < log->commit_index()) {
      const LogIndex next = last_applied + 1;
      auto entry = log->entry_at(next); if (!entry) break;
      auto dec = format::decode_raft_command_v2(entry->command, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
      if (dec && dec.value().opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::joint_config)) {
        if (active_membership && active_membership->phase() == membership::MembershipPhase::joint) (void)active_membership->commit_joint_configuration(all_member_ids());
      } else if (config.state_machine) {
        ports::MetadataApplyRequest req{config.scope, entry->index, entry->term, dec ? dec.value()
            : format::RaftCommandV2{format::kRaftCommandV2Version, config.scope.cluster_uuid, make_request_uuid(config.self_id, next), 1, next, 1, format::kBaseV11Feature, entry->command}};
        (void)config.state_machine->apply_committed(req);
      } else { simple_sm_entries.push_back(entry->command); }
      if (config.on_apply) config.on_apply(*entry);
      last_applied = next;
    }
  }
  void invalidate_lease_locked(std::uint64_t now_ns) noexcept {
    lease_deadline_boottime_ns = 0; lease_invalidated_at_ns = std::max(lease_invalidated_at_ns, now_ns);
    ++active_read_seq; read_barrier_confirmed_seq = 0; read_barrier_confirmed_index = 0; read_barrier_confirmed_at_ns = 0;
  }
  void update_lease_locked(std::uint64_t now_ns) noexcept {
    if (role != RaftRole::leader || !active_membership) { lease_deadline_boottime_ns = 0; return; }
    std::vector<std::uint64_t> times{now_ns};
    for (const auto& p : peers) if (p.last_ack_ns > lease_invalidated_at_ns) times.push_back(p.last_ack_ns);
    std::sort(times.begin(), times.end(), std::greater<std::uint64_t>{});
    std::uint64_t best_t = 0;
    for (std::uint64_t t : times) {
      if (t <= lease_invalidated_at_ns) continue;
      std::vector<NodeId> acked; if (is_voter(config.self_id)) acked.push_back(config.self_id);
      for (const auto& p : peers) if (p.last_ack_ns >= t) acked.push_back(p.node_id);
      if (active_membership->can_commit(acked)) { best_t = t; break; }
    }
    if (best_t > 0) { lease_deadline_boottime_ns = best_t + std::min(config.lease_duration_ns, kMaxLeaderLeaseNs); last_leader_contact_ns = std::max(last_leader_contact_ns, now_ns); }
    else { lease_deadline_boottime_ns = 0; }
  }
  void maybe_propose_c_new_locked(std::uint64_t now_ns) {
    if (role != RaftRole::leader || !active_membership || active_membership->phase() != membership::MembershipPhase::joint ||
        !active_membership->pending() || joint_c_new_proposed) return;
    const LogIndex joint_idx = last_joint_config_index();
    if (joint_idx > log->commit_index() || (joint_idx == 0 && !active_membership->joint_configuration_committed())) return;
    if (joint_commit_ns == 0) joint_commit_ns = now_ns;
    ensure_pending_membership_cert();
    const bool has_cert = active_membership_cert && cert_matches_membership(*active_membership_cert, *active_membership);
    if (!has_cert && !config.voter_keys.empty()) {
      const auto& cur_vs = active_membership->current(); const auto& new_vs = *active_membership->pending();
      const bool can_old = active_key_count(cur_vs) >= cur_vs.quorum_size();
      const bool can_new = active_key_count(new_vs) >= new_vs.quorum_size();
      const bool got_old = pending_membership_cert && cert_matches_membership(*pending_membership_cert, *active_membership) &&
          count_verified_signers(*pending_membership_cert, cur_vs, format::kQuorumRoleOld) >= cur_vs.quorum_size();
      const bool grace_expired = now_ns >= joint_commit_ns && (now_ns - joint_commit_ns) >= kHeartbeatIntervalNs;
      if ((can_old && !got_old && !grace_expired) || (can_old && can_new && !grace_expired)) return;
      if (got_old) { active_membership_cert = *pending_membership_cert; persist_cert_file("active_membership_cert.bin", active_membership_cert); }
    }
    auto next_m = *active_membership; auto ids = all_member_ids();
    if (!next_m.commit_joint_configuration(ids) || !next_m.finalize_change(ids)) return;
    auto cmd_res = wrap_joint_command(config.scope, config.self_id, next_cmd_seq++, next_m.encode_binary(), config.edition_five_voter_admitted);
    if (cmd_res && log->append({LogEntry{log->last_index() + 1, log->hard_state().current_term, std::move(cmd_res.value)}})) {
      joint_c_new_proposed = true; rebuild_membership_from_log();
    }
  }
  OutboundRpc make_outbound(NodeId target_node, const Uuid& peer_uuid, RpcLane lane, std::uint16_t rpc_type,
                            std::span<const std::uint8_t> inner_payload, std::uint64_t qc_seq = 0) {
    OutboundRpc out{peer_uuid, lane, rpc_type, next_rpc_seq++, {}, target_node, qc_seq};
    if (auto env = wrap_raft_wire_envelope(config.scope.cluster_uuid, peer_uuid, make_request_uuid(config.self_id, out.seq), out.seq, rpc_type, inner_payload))
      out.payload = std::move(env.value);
    return out;
  }
  void collect_append_or_snapshot_rpcs(std::uint64_t now_ns, std::vector<OutboundRpc>& out, bool force_heartbeat) {
    if (role != RaftRole::leader) return;
    if (active_membership && active_membership->phase() == membership::MembershipPhase::joint) {
      ensure_pending_membership_cert();
      maybe_propose_c_new_locked(now_ns);
    }
    const format::QuorumCertV21* append_cert = nullptr;
    if (active_membership && active_membership->phase() == membership::MembershipPhase::joint &&
        pending_membership_cert && cert_matches_membership(*pending_membership_cert, *active_membership) &&
        (!active_membership_cert || !cert_matches_membership(*active_membership_cert, *active_membership))) {
      append_cert = &*pending_membership_cert;
    } else if (active_membership_cert && active_membership && cert_matches_membership(*active_membership_cert, *active_membership)) {
      append_cert = &*active_membership_cert;
    }
    const bool hb_due = force_heartbeat || (now_ns >= last_heartbeat_sent_ns && now_ns - last_heartbeat_sent_ns >= kHeartbeatIntervalNs);
    if (hb_due) last_heartbeat_sent_ns = now_ns;
    for (auto& p : peers) {
      if (!is_voter(p.node_id)) continue;
      if (p.next_index <= log->base_index()) {
        if (p.snapshot_inflight || !checkpoint->installed()) continue;
        checkpoint::SnapshotBundle bundle{*checkpoint->installed(), {}, {}};
        auto chunks = checkpoint::make_snapshot_chunks(bundle, config.snapshot_chunk_bytes);
        if (chunks.empty()) continue;
        std::size_t idx = 0; while (idx < chunks.size() && chunks[idx].offset < p.snapshot_offset) ++idx;
        if (idx >= chunks.size()) { p.snapshot_offset = 0; idx = 0; }
        const auto& chunk = chunks[idx]; const std::size_t cost = std::max<std::size_t>(1, chunk.data.size());
        if (snapshot_tokens_bytes < cost) {
          if (hb_due) out.push_back(make_outbound(p.node_id, p.peer_uuid, RpcLane::control, kRpcAppendRequest,
              encode_rpc_append_request({log->hard_state().current_term, config.self_id, log->last_index(), log->last_term(), {}, log->commit_index()}, append_cert)));
          continue;
        }
        if (config.transport) { if (auto st = config.transport->peer_stats(p.peer_uuid); st && st.value().data_credits == 0) continue; }
        snapshot_tokens_bytes -= cost; snapshot_bytes_sent += chunk.data.size(); p.snapshot_inflight = true;
        RpcInstallSnapshotRequest sreq{log->hard_state().current_term, config.self_id, chunk, {}, config.key_epoch, {}, checkpoint_membership_cert};
        if (checkpoint_membership) sreq.membership_binary = checkpoint_membership->encode_binary();
        const auto sig_dig = install_snapshot_signing_digest(config.scope.cluster_uuid, sreq);
        if (auto sig = platform::crypto::ed25519_sign(config.signing_key.seed, std::span<const Byte>(sig_dig))) sreq.sender_sig = sig.value();
        out.push_back(make_outbound(p.node_id, p.peer_uuid, RpcLane::data, kRpcInstallSnapshotRequest, encode_rpc_install_snapshot_request(sreq)));
        continue;
      }
      if (!hb_due && p.next_index > log->last_index()) continue;
      AppendRequest req{log->hard_state().current_term, config.self_id, p.next_index - 1, log->term_at(p.next_index - 1).value_or(0), {}, log->commit_index()};
      for (LogIndex idx = p.next_index; idx <= log->last_index() && req.entries.size() < 128; ++idx) if (auto e = log->entry_at(idx)) req.entries.push_back(std::move(*e));
      out.push_back(make_outbound(p.node_id, p.peer_uuid, RpcLane::control, kRpcAppendRequest, encode_rpc_append_request(req, append_cert)));
    }
  }
  void dispatch_outbound(std::vector<OutboundRpc>&& out, std::uint64_t now_ns, RaftGroup* self_sink) {
    if (!config.transport || out.empty()) return;
    for (auto& msg : out) {
      if (msg.payload.empty()) continue;
      {
        std::lock_guard<std::mutex> lk(mu);
        if (msg.lane == RpcLane::control) ++control_rpcs_sent;
        inflight_rpc_peer[msg.seq] = msg.target_node; inflight_rpc_type[msg.seq] = msg.msg_type; inflight_rpc_sent_ns[msg.seq] = now_ns;
        if (msg.qc_seq != 0) inflight_qc_seq[msg.seq] = msg.qc_seq;
      }
      RpcRequestView view{RpcRequestIdentity{msg.peer_uuid, make_request_uuid(config.self_id, msg.seq), msg.seq},
                          msg.lane, msg.msg_type, format::kCommunityV2FullMask, now_ns + config.election_timeout_ns, msg.payload};
      if (!config.transport->submit(view, self_sink)) {
        std::lock_guard<std::mutex> lk(mu);
        inflight_rpc_peer.erase(msg.seq); inflight_rpc_type.erase(msg.seq); inflight_rpc_sent_ns.erase(msg.seq); inflight_qc_seq.erase(msg.seq);
        if (msg.lane == RpcLane::data) if (auto* p = find_peer(msg.target_node)) p->snapshot_inflight = false;
      }
    }
  }
  Status handle_vote_rpc(const RpcVoteRequest& req, std::uint64_t now_ns, RpcVoteResponse& resp_out) {
    resp_out.pre_vote = req.pre_vote; resp_out.response.voter_id = config.self_id; resp_out.response.granted = false;
    const Term cur_term = log->hard_state().current_term;
    if (!is_voter(req.request.candidate_id) || req.request.term == 0) { resp_out.response.term = cur_term; return Status::success(); }
    const bool up_to_date = req.request.last_log_term > log->last_term() ||
                            (req.request.last_log_term == log->last_term() && req.request.last_log_index >= log->last_index());
    const bool active_leader_window = (role == RaftRole::leader) ||
        (last_leader_contact_ns > 0 && now_ns >= last_leader_contact_ns && now_ns - last_leader_contact_ns < config.election_timeout_ns);
    if (req.pre_vote) {
      resp_out.response.term = cur_term;
      if (req.request.term > cur_term && !active_leader_window) resp_out.response.granted = up_to_date;
      return Status::success();
    }
    if (active_leader_window || req.request.term < cur_term) { resp_out.response.term = cur_term; return Status::success(); }
    if (req.request.term > cur_term) {
      if (auto st = log->persist_hard_state(HardState{req.request.term, std::nullopt}); !st) return st;
      step_down_for_term(req.request.term, now_ns);
    }
    resp_out.response.term = log->hard_state().current_term;
    const auto prior = log->hard_state().voted_for;
    if (!up_to_date || (prior && *prior != req.request.candidate_id)) return Status::success();
    if (auto st = log->persist_hard_state(HardState{log->hard_state().current_term, req.request.candidate_id}); !st) return st;
    resp_out.response.granted = true;
    return Status::success();
  }

  Status handle_append_rpc(const AppendRequest& req, std::uint64_t now_ns, AppendResponse& resp_out,
                           const std::optional<format::QuorumCertV21>& req_cert = std::nullopt,
                           std::optional<format::QuorumCertSignerEntry>* resp_sig = nullptr) {
    resp_out.voter_id = config.self_id;
    resp_out.term = log->hard_state().current_term;
    if (req.term == 0 || !is_voter(req.leader_id)) { resp_out.reason = Errc::invalid_argument; return Status::success(); }
    if (req.term < resp_out.term) { resp_out.conflict_index = log->last_index() + 1; resp_out.reason = Errc::stale_term; return Status::success(); }
    if (req.term > resp_out.term) {
      if (auto st = log->persist_hard_state(HardState{req.term, std::nullopt}); !st) return st;
      invalidate_lease_locked(now_ns);
    }
    role = RaftRole::follower; leader_id = req.leader_id; last_leader_contact_ns = now_ns; resp_out.term = log->hard_state().current_term;

    if (req.previous_log_index < log->base_index() || req.previous_log_index > log->last_index()) {
      resp_out.conflict_index = std::max(log->base_index() + 1, std::min(req.previous_log_index, log->last_index() + 1));
      resp_out.reason = Errc::log_mismatch; return Status::success();
    }
    const auto prev_term = log->term_at(req.previous_log_index);
    if (!prev_term || *prev_term != req.previous_log_term) {
      LogIndex conflict = req.previous_log_index;
      if (prev_term) while (conflict > log->base_index() + 1 && log->term_at(conflict - 1) == prev_term) --conflict;
      resp_out.conflict_index = std::max(conflict, log->base_index() + 1);
      resp_out.reason = Errc::log_mismatch; return Status::success();
    }

    std::size_t new_begin = req.entries.size(); bool truncated = false;
    for (std::size_t i = 0; i != req.entries.size(); ++i) {
      const auto& incoming = req.entries[i];
      if (incoming.index > log->last_index()) { new_begin = i; break; }
      const auto present = log->entry_at(incoming.index);
      if (!present || present->term != incoming.term || present->command != incoming.command) {
        if (incoming.index <= log->commit_index()) { resp_out.conflict_index = incoming.index; resp_out.reason = Errc::committed_conflict; return Status::success(); }
        if (auto st = log->truncate_suffix(incoming.index); !st) return st;
        truncated = true; new_begin = i; break;
      }
    }
    if (new_begin != req.entries.size()) {
      std::vector<LogEntry> suffix(req.entries.begin() + static_cast<std::ptrdiff_t>(new_begin), req.entries.end());
      if (auto st = log->append(suffix); !st) return st;
      rebuild_membership_from_log();
    } else if (truncated) { rebuild_membership_from_log(); }

    const LogIndex matched = req.previous_log_index + req.entries.size();
    const LogIndex new_commit = std::min(req.leader_commit, matched);
    if (new_commit > log->commit_index()) { if (auto st = log->persist_commit(new_commit); !st) return st; advance_apply_locked(); }
    if (req_cert && active_membership) {
      if (active_membership->phase() == membership::MembershipPhase::joint &&
          cert_matches_membership(*req_cert, *active_membership) && resp_sig != nullptr && config.key_epoch != 0) {
        if (const std::uint8_t mask = qc_role_mask(config.self_id); mask != 0) {
          if (auto sig = format::sign_quorum_cert_entry(*req_cert, config.self_id, config.key_epoch, mask,
                                                        std::span<const Byte, 32>(config.signing_key.seed.data(), 32)))
            *resp_sig = sig.value();
        }
      }
      if (verify_membership_cert_for(*active_membership, *req_cert)) {
        active_membership_cert = *req_cert;
        persist_cert_file("active_membership_cert.bin", active_membership_cert);
      }
    }
    resp_out.success = true; resp_out.match_index = matched; resp_out.reason = Errc::ok;
    return Status::success();
  }

  void handle_vote_completion(NodeId expected_peer_id, const RpcVoteResponse& resp, std::uint64_t now_ns, std::vector<OutboundRpc>& outbound) {
    if (expected_peer_id == 0 || resp.response.voter_id != expected_peer_id || !is_voter(expected_peer_id)) return;
    if (resp.pre_vote) {
      if (role != RaftRole::pre_candidate || resp.response.term != log->hard_state().current_term) return;
      auto* p = find_peer(resp.response.voter_id);
      if (!p || !resp.response.granted) return;
      p->pre_vote_granted = true;
      std::vector<NodeId> pre_voters{config.self_id};
      for (const auto& peer : peers) if (peer.pre_vote_granted) pre_voters.push_back(peer.node_id);
      if (active_membership && active_membership->can_commit(pre_voters)) {
        if (log->hard_state().current_term == std::numeric_limits<Term>::max()) return;
        const Term next_term = log->hard_state().current_term + 1;
        if (!log->persist_hard_state(HardState{next_term, config.self_id})) return;
        role = RaftRole::candidate; leader_id = 0;
        for (auto& peer : peers) peer.vote_granted = false;
        const Bytes enc = encode_rpc_vote_request(RpcVoteRequest{false, VoteRequest{next_term, config.self_id, log->last_index(), log->last_term()}});
        for (const auto& peer : peers) if (is_voter(peer.node_id)) outbound.push_back(make_outbound(peer.node_id, peer.peer_uuid, RpcLane::control, kRpcVoteRequest, enc));
      }
      return;
    }
    if (resp.response.term > log->hard_state().current_term) { step_down_for_term(resp.response.term, now_ns); return; }
    if (role != RaftRole::candidate || resp.response.term != log->hard_state().current_term) return;
    auto* p = find_peer(resp.response.voter_id);
    if (!p || !resp.response.granted) return;
    p->vote_granted = true;
    std::vector<NodeId> voters{config.self_id};
    for (const auto& peer : peers) if (peer.vote_granted) voters.push_back(peer.node_id);
    if (active_membership && active_membership->can_commit(voters)) {
      role = RaftRole::leader; leader_id = config.self_id; became_leader_ns = now_ns; joint_commit_ns = 0;
      last_leader_contact_ns = now_ns; invalidate_lease_locked(now_ns);
      for (auto& peer : peers) { peer.next_index = log->last_index() + 1; peer.match_index = 0; peer.snapshot_inflight = false; peer.snapshot_offset = 0; }
      collect_append_or_snapshot_rpcs(now_ns, outbound, true);
    }
  }

  void handle_append_completion(NodeId expected_peer_id, const AppendResponse& resp, std::uint64_t now_ns, std::uint64_t sent_ns,
                                std::vector<OutboundRpc>& outbound,
                                const std::optional<format::QuorumCertSignerEntry>& resp_sig = std::nullopt) {
    if (expected_peer_id == 0 || resp.voter_id != expected_peer_id || !is_voter(expected_peer_id)) return;
    if (resp.term > log->hard_state().current_term) { step_down_for_term(resp.term, now_ns); return; }
    if (role != RaftRole::leader) return;
    auto* p = find_peer(resp.voter_id);
    if (!p) return;
    if (resp.term != log->hard_state().current_term) {
      if (!resp.success && resp.reason == Errc::invalid_argument &&
          resp.term <= log->hard_state().current_term && sent_ns >= became_leader_ns) {
        const LogIndex target = resp.conflict_index > 0 ? resp.conflict_index : log->base_index();
        p->next_index = std::max<LogIndex>(log->base_index() > 0 ? 0 : 1, std::min(p->next_index > 1 ? p->next_index - 1 : 1, target));
      }
      return;
    }
    p->last_ack_ns = std::max(p->last_ack_ns, sent_ns); update_lease_locked(now_ns);
    if (!resp.success) {
      const LogIndex fallback = resp.conflict_index > 0 ? resp.conflict_index :
          (resp.reason == Errc::invalid_argument && log->base_index() > 0 ? log->base_index() : (p->next_index > 1 ? p->next_index - 1 : 1));
      const LogIndex floor_idx = (resp.reason == Errc::invalid_argument && log->base_index() > 0) ? 0 : 1;
      p->next_index = std::max(floor_idx, std::min(p->next_index > 1 ? p->next_index - 1 : 1, fallback));
      return;
    }
    p->match_index = std::max(p->match_index, resp.match_index);
    p->next_index = std::max(p->next_index, p->match_index + 1);
    if (!active_membership) return;
    bool sig_updated = false;
    if (resp_sig && resp_sig->node_id == expected_peer_id && pending_membership_cert &&
        active_membership->phase() == membership::MembershipPhase::joint && active_membership->pending() &&
        cert_matches_membership(*pending_membership_cert, *active_membership) &&
        verify_voter_qc_signer(*resp_sig, format::quorum_cert_signing_digest(*pending_membership_cert))) {
      auto& ss = pending_membership_cert->signers;
      auto it = std::lower_bound(ss.begin(), ss.end(), resp_sig->node_id,
                                 [](const auto& a, NodeId b) { return a.node_id < b; });
      if (it != ss.end() && it->node_id == resp_sig->node_id) *it = *resp_sig;
      else ss.insert(it, *resp_sig);
      sig_updated = true;
      if (count_verified_signers(*pending_membership_cert, active_membership->current(), format::kQuorumRoleOld) >= active_membership->current().quorum_size() &&
          count_verified_signers(*pending_membership_cert, *active_membership->pending(), format::kQuorumRoleNew) >= active_membership->pending()->quorum_size()) {
        active_membership_cert = *pending_membership_cert;
        persist_cert_file("active_membership_cert.bin", active_membership_cert);
      }
    }
    std::vector<std::pair<NodeId, LogIndex>> matches{{config.self_id, log->last_index()}};
    for (const auto& peer : peers) matches.emplace_back(peer.node_id, peer.match_index);
    LogIndex quorum_idx = active_membership->replication_quorum_index(matches);
    while (quorum_idx > log->commit_index() && log->term_at(quorum_idx) != log->hard_state().current_term) --quorum_idx;
    const bool committed_now = quorum_idx > log->commit_index() && log->persist_commit(quorum_idx);
    if (committed_now) advance_apply_locked();
    if (committed_now || sig_updated) {
      const bool was_proposed = joint_c_new_proposed;
      maybe_propose_c_new_locked(now_ns);
      if (!was_proposed && joint_c_new_proposed) collect_append_or_snapshot_rpcs(now_ns, outbound, false);
    }
    if (committed_now && role == RaftRole::leader && active_membership &&
        active_membership->phase() == membership::MembershipPhase::stable &&
        !active_membership->current().contains(config.self_id) &&
        last_joint_config_index() <= log->commit_index()) {
      collect_append_or_snapshot_rpcs(now_ns, outbound, true);
      role = RaftRole::follower; leader_id = 0; invalidate_lease_locked(now_ns);
    }
  }

  PortStatus compact_log_locked(LogIndex compact_through) {
    if (compact_through <= log->base_index() || compact_through > last_applied)
      return PortStatus::failure(PortErrc::invalid_argument, "compact_through out of range");
    const auto term = log->term_at(compact_through);
    if (!term || !config.snapshot_backend) return PortStatus::failure(PortErrc::invalid_argument, "missing term or snapshot backend");
    auto compact_memb = membership_through(compact_through);
    auto snap = config.snapshot_backend->create_snapshot(compact_through, *term, compact_memb ? compact_memb->epoch() : 1, config.state_dir / "snap_staging");
    if (!snap) return PortStatus::failure(PortErrc::io_error, snap.error().message);
    auto inst = checkpoint->install(snap.value().checkpoint, compact_through, *term);
    if (!inst) return PortStatus::failure(PortErrc::io_error, inst.error.message);
    checkpoint_membership = std::move(compact_memb); persist_checkpoint_membership_file();
    if (checkpoint_membership && active_membership_cert && cert_matches_membership(*active_membership_cert, *checkpoint_membership)) {
      checkpoint_membership_cert = active_membership_cert; persist_cert_file("membership_cert.bin", checkpoint_membership_cert);
    }
    return to_port_status(log->compact_prefix(compact_through, *term));
  }
};

RaftGroup::RaftGroup(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
RaftGroup::~RaftGroup() = default;

PortResult<std::unique_ptr<RaftGroup>> RaftGroup::open(RaftGroupConfig config) {
  if (config.self_id == 0 || config.state_dir.empty() || !config.initial_voters.has_value() || format::detail::all_zero(config.scope.cluster_uuid))
    return PortResult<std::unique_ptr<RaftGroup>>::failure(PortErrc::invalid_argument, "invalid RaftGroupConfig");
  auto dir_res = platform::wal::open_directory_nofollow(config.state_dir, true);
  if (!dir_res) return PortResult<std::unique_ptr<RaftGroup>>::failure(PortErrc::io_error, dir_res.error().message);
  auto log_res = DurableLog::open(config.state_dir / "raft.wal");
  if (!log_res) return PortResult<std::unique_ptr<RaftGroup>>::failure(PortErrc::io_error, log_res.status.message);
  if (!log_res.value->identity()) {
    if (auto id_st = log_res.value->bind_identity(config.initial_voters->to_journal_identity(config.self_id)); !id_st)
      return PortResult<std::unique_ptr<RaftGroup>>::failure(PortErrc::invalid_argument, id_st.message);
  }
  auto ckpt_res = checkpoint::DurableCheckpoint::open(config.state_dir / "state.ckpt");
  if (!ckpt_res) return PortResult<std::unique_ptr<RaftGroup>>::failure(PortErrc::io_error, ckpt_res.error().message);
  auto impl = std::make_unique<Impl>();
  impl->config = std::move(config); impl->log = std::move(log_res.value); impl->checkpoint = std::move(ckpt_res.value());
  if (!impl->config.clock) impl->config.clock = boottime_now_ns;
  if (!impl->config.snapshot_backend) {
    Impl* raw = impl.get();
    impl->config.snapshot_backend = std::make_shared<checkpoint::SerializedSnapshotBackend>(
        [raw]() -> checkpoint::Result<Bytes> {
          Bytes out;
          for (const auto& cmd : raw->simple_sm_entries) {
            const auto sz = static_cast<std::uint32_t>(cmd.size());
            for (unsigned s = 0; s != 32; s += 8) out.push_back(static_cast<std::uint8_t>(sz >> s));
            out.insert(out.end(), cmd.begin(), cmd.end());
          }
          return checkpoint::Result<Bytes>::success(std::move(out));
        },
        [raw](std::span<const std::uint8_t> data) -> checkpoint::Status {
          std::vector<Bytes> parsed; std::size_t off = 0;
          while (off < data.size()) {
            if (data.size() - off < 4) return {{checkpoint::CheckpointErrc::corrupt_checkpoint, 0, 0, "corrupt state"}};
            std::uint32_t sz = 0; for (unsigned s = 0; s != 32; s += 8) sz |= static_cast<std::uint32_t>(data[off++]) << s;
            if (data.size() - off < sz) return {{checkpoint::CheckpointErrc::corrupt_checkpoint, 0, 0, "truncated state"}};
            parsed.emplace_back(data.begin() + static_cast<std::ptrdiff_t>(off), data.begin() + static_cast<std::ptrdiff_t>(off + sz));
            off += sz;
          }
          raw->simple_sm_entries = std::move(parsed); return {};
        });
  }
  auto m_init = membership::Membership::create(*impl->config.initial_voters, 1);
  if (!m_init) return PortResult<std::unique_ptr<RaftGroup>>::failure(PortErrc::invalid_argument, m_init.error().message);
  impl->checkpoint_membership = std::move(m_init).value();
  auto read_dir_file = [&](const char* name, std::uint64_t max_sz) -> std::optional<Bytes> {
    auto fd = platform::wal::openat_readonly_nofollow(dir_res.value().get(), name); if (!fd) return std::nullopt;
    auto sz = platform::wal::regular_file_size(fd.value().get()); if (!sz || sz.value() == 0 || sz.value() > max_sz) return std::nullopt;
    Bytes buf(static_cast<std::size_t>(sz.value()));
    return platform::wal::pread_all(fd.value().get(), std::as_writable_bytes(std::span<Byte>(buf)), 0) ? std::optional<Bytes>{std::move(buf)} : std::nullopt;
  };
  if (auto b = read_dir_file("membership.bin", 65536)) if (auto m = membership::Membership::decode_binary(*b, impl->config.edition_five_voter_admitted)) impl->checkpoint_membership = std::move(m).value();
  if (auto b = read_dir_file("membership_cert.bin", format::kMaximumQuorumCertBytes)) if (auto d = format::decode_quorum_cert_v21(*b)) impl->checkpoint_membership_cert = std::move(d).value();
  if (auto b = read_dir_file("active_membership_cert.bin", format::kMaximumQuorumCertBytes)) if (auto d = format::decode_quorum_cert_v21(*b)) impl->active_membership_cert = std::move(d).value();
  if (impl->checkpoint->installed()) {
    const auto& cp = *impl->checkpoint->installed(); impl->last_applied = cp.last_included_index;
    checkpoint::SnapshotBundle b{cp, {}, {}}; platform::crypto::Blake3Hasher h;
    static constexpr std::string_view kDomain{"HFS-RAFT-SNAP-v2\0", 17};
    h.update(kDomain); h.update_le64(cp.last_included_index); h.update_le64(cp.last_included_term);
    h.update_le64(cp.membership_epoch); h.update_le64(cp.state.size()); h.update(cp.state); b.bundle_digest = h.finalize();
    if (auto rst = impl->config.snapshot_backend->restore_snapshot(b, impl->config.state_dir / "restored"); !rst)
      return PortResult<std::unique_ptr<RaftGroup>>::failure(PortErrc::corrupt_data, rst.error.message);
  }
  impl->last_applied = std::max(impl->last_applied, impl->log->base_index());
  impl->rebuild_membership_from_log(); impl->advance_apply_locked();
  impl->snapshot_tokens_bytes = impl->config.snapshot_chunk_bytes * 2; impl->last_token_refill_ns = impl->config.clock();
  return PortResult<std::unique_ptr<RaftGroup>>::success(std::unique_ptr<RaftGroup>(new RaftGroup(std::move(impl))));
}

PortStatus RaftGroup::verify_read_barrier(const AuthorityScope& scope, std::uint64_t now_boottime_ns) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  if (scope != impl_->config.scope || impl_->role != RaftRole::leader || now_boottime_ns == 0)
    return PortStatus::failure(PortErrc::stale_epoch, "not active scope leader");
  if (impl_->last_tick_ns != 0 && now_boottime_ns > impl_->last_tick_ns && now_boottime_ns - impl_->last_tick_ns > kSuspendPauseThresholdNs)
    return PortStatus::failure(PortErrc::quorum_unavailable, "suspend pause detected; ReadIndex required");
  if (impl_->lease_deadline_boottime_ns > 0 && now_boottime_ns <= impl_->lease_deadline_boottime_ns && impl_->last_applied >= impl_->log->commit_index())
    return PortStatus::success();
  if (impl_->read_barrier_confirmed_seq > 0 && impl_->read_barrier_confirmed_seq == impl_->active_read_seq &&
      impl_->last_applied >= impl_->read_barrier_confirmed_index && impl_->read_barrier_confirmed_at_ns > 0 &&
      now_boottime_ns >= impl_->read_barrier_confirmed_at_ns && (now_boottime_ns - impl_->read_barrier_confirmed_at_ns) <= kMaxLeaderLeaseNs)
    return PortStatus::success();
  return PortStatus::failure(PortErrc::quorum_unavailable, "leader lease invalidated; ReadIndex required");
}
PortStatus RaftGroup::verify_quorum_proof(const QuorumProof& proof, std::uint64_t now_boottime_ns) const {
  if (auto st = ports::validate_quorum_proof(proof, now_boottime_ns); !st) return st;
  std::lock_guard<std::mutex> lk(impl_->mu);
  if (impl_->role != RaftRole::leader || !impl_->active_membership || proof.scope != impl_->config.scope)
    return PortStatus::failure(PortErrc::stale_epoch, "not active scope leader");
  if (impl_->last_tick_ns != 0 && now_boottime_ns > impl_->last_tick_ns && (now_boottime_ns - impl_->last_tick_ns) > kSuspendPauseThresholdNs)
    return PortStatus::failure(PortErrc::stale_epoch, "suspend gap invalidated lease");
  if (proof.term != impl_->log->hard_state().current_term) return PortStatus::failure(PortErrc::stale_term, "quorum proof term mismatch");
  if (proof.voter_count != static_cast<std::uint16_t>(impl_->active_membership->current().voter_count()) ||
      proof.config_epoch != impl_->active_membership->epoch() || proof.commit_index > impl_->log->commit_index())
    return PortStatus::failure(PortErrc::invalid_argument, "quorum proof membership/commit mismatch");
  if (impl_->lease_deadline_boottime_ns == 0 || now_boottime_ns == 0 || now_boottime_ns > impl_->lease_deadline_boottime_ns ||
      proof.lease_deadline_boottime_ns == 0 || proof.lease_deadline_boottime_ns > impl_->lease_deadline_boottime_ns)
    return PortStatus::failure(PortErrc::stale_epoch, "quorum proof lease invalid or expired");
  return PortStatus::success();
}
bool RaftGroup::is_leader(const AuthorityScope& scope) const noexcept {
  std::lock_guard<std::mutex> lk(impl_->mu); return scope == impl_->config.scope && impl_->role == RaftRole::leader;
}
PortResult<RaftProposeResult> RaftGroup::propose(const RaftProposeRequest& req) {
  std::vector<Impl::OutboundRpc> outbound; LogIndex target_index = 0; Term target_term = 0; std::uint64_t now_ns = 0;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (req.scope != impl_->config.scope || impl_->role != RaftRole::leader) return PortResult<RaftProposeResult>::failure(PortErrc::stale_epoch, "node is not scope leader");
    if (req.opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::joint_config)) return PortResult<RaftProposeResult>::failure(PortErrc::invalid_argument, "joint_config requires submit_joint_config");
    if (impl_->two_voter_cp_unavailable()) return PortResult<RaftProposeResult>::failure(PortErrc::quorum_unavailable, "2/2 CP peer unavailable");
    format::RaftCommandV2 cmd{format::kRaftCommandV2Version, req.scope.cluster_uuid, req.client_uuid, req.session_epoch == 0 ? 1 : req.session_epoch,
        req.request_sequence == 0 ? impl_->next_cmd_seq++ : req.request_sequence, req.opcode == 0 ? std::uint16_t{1} : req.opcode,
        req.required_features == 0 ? format::kBaseV11Feature : req.required_features, req.body};
    auto enc = format::encode_raft_command_v2(cmd, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
    if (!enc) return PortResult<RaftProposeResult>::failure(PortErrc::invalid_argument, "invalid RaftCommandV2");
    target_term = impl_->log->hard_state().current_term; target_index = impl_->log->last_index() + 1;
    if (auto app = impl_->log->append({LogEntry{target_index, target_term, std::move(enc).value()}}); !app) return PortResult<RaftProposeResult>::failure(PortErrc::io_error, app.message);
    now_ns = impl_->config.clock(); impl_->collect_append_or_snapshot_rpcs(now_ns, outbound, false);
  }
  impl_->dispatch_outbound(std::move(outbound), now_ns, this);
  if (!impl_->config.transport) return PortResult<RaftProposeResult>::success(RaftProposeResult{target_index, target_term, {}});
  auto wait = impl_->wait_commit(this, target_index, target_term);
  return wait ? PortResult<RaftProposeResult>::success(RaftProposeResult{target_index, target_term, {}}) : PortResult<RaftProposeResult>::failure(wait.error());
}
PortResult<RaftProgressSnapshot> RaftGroup::current_progress(const AuthorityScope& scope) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  if (scope != impl_->config.scope) return PortResult<RaftProgressSnapshot>::failure(PortErrc::invalid_argument, "scope mismatch");
  const std::uint64_t now_ns = impl_->config.clock();
  return PortResult<RaftProgressSnapshot>::success(RaftProgressSnapshot{scope, impl_->role, impl_->log->hard_state().current_term, impl_->log->commit_index(),
      impl_->last_applied, impl_->leader_id, impl_->role == RaftRole::leader && impl_->lease_deadline_boottime_ns > 0 && now_ns > 0 && impl_->lease_deadline_boottime_ns >= now_ns});
}
RaftLogIndex RaftGroup::last_applied_index(const AuthorityScope& scope) const noexcept {
  std::lock_guard<std::mutex> lk(impl_->mu); return scope == impl_->config.scope ? impl_->last_applied : 0;
}
PortResult<RaftLogIndex> RaftGroup::submit_trust_command(const AuthorityScope& scope, std::span<const Byte> command_bytes) {
  RaftProposeRequest req{scope, make_request_uuid(impl_->config.self_id, 99), scope.authority_epoch == 0 ? 1 : scope.authority_epoch, 1,
      static_cast<std::uint16_t>(format::RaftCommandKindV2::rotate_ca), format::kBaseV11Feature | format::kFileVersionControlFeature, Bytes(command_bytes.begin(), command_bytes.end())};
  auto res = propose(req); return res ? PortResult<RaftLogIndex>::success(res.value().committed_index) : PortResult<RaftLogIndex>::failure(res.error());
}
PortResult<RaftLogIndex> RaftGroup::submit_joint_config(const AuthorityScope& scope, std::span<const Byte> joint_config_bytes) {
  std::vector<Impl::OutboundRpc> outbound; LogIndex target_index = 0; Term target_term = 0; std::uint64_t now_ns = 0;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (scope != impl_->config.scope || impl_->role != RaftRole::leader || !impl_->active_membership) return PortResult<RaftLogIndex>::failure(PortErrc::stale_epoch, "only leader may submit joint config");
    if (impl_->two_voter_cp_unavailable()) return PortResult<RaftLogIndex>::failure(PortErrc::quorum_unavailable, "2/2 CP peer unavailable");
    std::vector<NodeId> connected{impl_->config.self_id};
    if (impl_->config.transport != nullptr) {
      for (const auto& p : impl_->peers) if (impl_->config.transport->is_peer_connected(p.peer_uuid)) connected.push_back(p.node_id);
      if (!impl_->active_membership->can_commit(connected)) return PortResult<RaftLogIndex>::failure(PortErrc::quorum_unavailable, "quorum unavailable for joint config");
    }
    membership::Membership joint_m = *impl_->active_membership;
    auto cmd_res = wrap_joint_command(scope, impl_->config.self_id, impl_->next_cmd_seq++, joint_config_bytes, impl_->config.edition_five_voter_admitted, &*impl_->active_membership, &joint_m);
    if (!cmd_res) return PortResult<RaftLogIndex>::failure(PortErrc::invalid_argument, cmd_res.status.message);
    if (impl_->config.transport != nullptr) {
      if (const auto* pend = joint_m.pending()) {
        for (const auto& v : pend->voters()) {
          if (std::find(connected.begin(), connected.end(), v.id) != connected.end()) continue;
          for (const auto& ep : impl_->config.peers) if (ep.node_id == v.id && impl_->config.transport->is_peer_connected(ep.peer_uuid)) { connected.push_back(v.id); break; }
        }
      }
      if (!joint_m.can_commit(connected)) return PortResult<RaftLogIndex>::failure(PortErrc::quorum_unavailable, "pending quorum unavailable for joint config");
    }
    target_term = impl_->log->hard_state().current_term; target_index = impl_->log->last_index() + 1;
    if (auto app = impl_->log->append({LogEntry{target_index, target_term, std::move(cmd_res.value)}}); !app) return PortResult<RaftLogIndex>::failure(PortErrc::io_error, app.message);
    impl_->rebuild_membership_from_log(); now_ns = impl_->config.clock(); impl_->collect_append_or_snapshot_rpcs(now_ns, outbound, false);
  }
  impl_->dispatch_outbound(std::move(outbound), now_ns, this);
  return impl_->config.transport ? impl_->wait_commit(this, target_index, target_term) : PortResult<RaftLogIndex>::success(target_index);
}
PortResult<format::QuorumCertV21> RaftGroup::certify_quorum_cert(const AuthorityScope& scope, const format::QuorumCertV21& template_cert) {
  format::QuorumCertV21 cert = template_cert;
  cert.cluster_uuid = scope.cluster_uuid; cert.cell_uuid = scope.cell_uuid; cert.authority_scope_id = scope.authority_scope_id;
  std::vector<Impl::OutboundRpc> outbound; std::uint64_t now_ns = 0;
  format::ResolvedVoterConfig old_cfg; std::optional<format::ResolvedVoterConfig> new_cfg;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (scope != impl_->config.scope || impl_->role != RaftRole::leader || !impl_->active_membership) return PortResult<format::QuorumCertV21>::failure(PortErrc::stale_epoch, "leader + membership required");
    const auto& cur = impl_->active_membership->current();
    cert.raft_term = impl_->log->hard_state().current_term; cert.committed_index = std::max<std::uint64_t>(1, impl_->log->commit_index());
    cert.config_epoch = impl_->active_membership->epoch(); cert.old_quorum_min = static_cast<std::uint16_t>(cur.quorum_size());
    cert.old_config_digest = cur.config_digest(); old_cfg = impl_->build_resolved_cfg(cur);
    if (const auto* pend = impl_->active_membership->pending()) {
      cert.cert_kind = format::QuorumCertKind::cft_joint_old_new; cert.new_quorum_min = static_cast<std::uint16_t>(pend->quorum_size());
      cert.new_config_digest = pend->config_digest(); new_cfg = impl_->build_resolved_cfg(*pend);
    } else { cert.cert_kind = format::QuorumCertKind::cft_single; cert.new_quorum_min = 0; cert.new_config_digest.fill(0); }
    impl_->collected_qc_signers.clear(); impl_->active_qc_signing_digest = format::quorum_cert_signing_digest(cert);
    if (std::uint8_t self_mask = impl_->qc_role_mask(impl_->config.self_id); self_mask != 0) {
      if (auto sig = format::sign_quorum_cert_entry(cert, impl_->config.self_id, impl_->config.key_epoch, self_mask, std::span<const Byte, 32>(impl_->config.signing_key.seed.data(), 32)))
        impl_->collected_qc_signers[impl_->config.self_id] = sig.value();
    }
    if (impl_->config.transport) {
      const std::uint64_t qc_seq = ++impl_->active_qc_seq;
      RpcCertifyQcRequest creq{cert.raft_term, cert}; creq.cert.signers.clear();
      if (auto it = impl_->collected_qc_signers.find(impl_->config.self_id); it != impl_->collected_qc_signers.end()) creq.cert.signers.push_back(it->second);
      if (auto enc = encode_rpc_certify_qc_request(creq)) {
        now_ns = impl_->config.clock(); impl_->collect_append_or_snapshot_rpcs(now_ns, outbound, true);
        for (const auto& p : impl_->peers) if (impl_->is_voter(p.node_id)) outbound.push_back(impl_->make_outbound(p.node_id, p.peer_uuid, RpcLane::control, kRpcCertifyQcRequest, enc.value, qc_seq));
      }
    }
  }
  impl_->dispatch_outbound(std::move(outbound), now_ns, this);
  for (int iter = 0; iter < 64; ++iter) {
    if (impl_->config.transport) (void)impl_->config.transport->pump(impl_->config.clock(), 64);
    std::lock_guard<std::mutex> lk(impl_->mu); cert.signers.clear();
    for (const auto& [nid, entry] : impl_->collected_qc_signers) cert.signers.push_back(entry);
    if (format::verify_quorum_cert_v21(cert, cert.target_digest, old_cfg, new_cfg, format::kCommunityV2FullMask).code == format::FormatErrc::none)
      return PortResult<format::QuorumCertV21>::success(std::move(cert));
    if (!impl_->config.transport) break;
  }
  return PortResult<format::QuorumCertV21>::failure(PortErrc::quorum_unavailable, "insufficient QuorumCertV21 signers");
}

void RaftGroup::on_rpc_completion(RpcCompletion completion) noexcept {
  auto unwrapped = completion.status == PortErrc::none
      ? unwrap_raft_wire_envelope(completion.response_payload, format::kCommunityV2FullMask, &impl_->config.scope.cluster_uuid)
      : Result<std::pair<std::uint16_t, Bytes>>::failure(Errc::io_error, "rpc failed");
  if (!unwrapped) { std::lock_guard<std::mutex> lk(impl_->mu); (void)impl_->take_inflight(completion.identity.sequence, true); return; }
  const std::uint16_t rtype = unwrapped.value.first; const auto& body = unwrapped.value.second;
  const std::uint64_t now_ns = impl_->config.clock(); std::vector<Impl::OutboundRpc> outbound;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    std::uint64_t sent_ns = now_ns, rpc_qc_seq = 0; std::uint16_t exp_req = 0;
    const NodeId expected_peer_id = impl_->take_inflight(completion.identity.sequence, false, &sent_ns, &rpc_qc_seq, &exp_req);
    if (exp_req != 0 && rtype != exp_req + 1) return;
    if (rtype == kRpcVoteResponse) {
      if (auto dec = decode_rpc_vote_response(body)) impl_->handle_vote_completion(expected_peer_id, dec.value, now_ns, outbound);
    } else if (rtype == kRpcAppendResponse) {
      if (auto dec = decode_rpc_append_response_with_sig(body))
        impl_->handle_append_completion(expected_peer_id, dec.value.first, now_ns, sent_ns, outbound, dec.value.second);
    } else if (rtype == kRpcReadIndexResponse) {
      if (auto dec = decode_rpc_read_index_response(body);
          dec && expected_peer_id != 0 && dec.value.voter_id == expected_peer_id && impl_->is_voter(expected_peer_id)) {
        const auto& r = dec.value;
        if (r.term > impl_->log->hard_state().current_term) { impl_->step_down_for_term(r.term, now_ns); }
        else if (impl_->role == RaftRole::leader && r.term == impl_->log->hard_state().current_term && r.ok) {
          if (auto* p = impl_->find_peer(expected_peer_id)) { p->last_ack_ns = std::max(p->last_ack_ns, sent_ns); p->last_read_ack_seq = std::max(p->last_read_ack_seq, r.read_sequence); }
          impl_->update_lease_locked(now_ns);
          if (r.read_sequence == impl_->active_read_seq) {
            std::vector<NodeId> acked{impl_->config.self_id};
            for (const auto& p : impl_->peers) if (p.last_read_ack_seq == impl_->active_read_seq) acked.push_back(p.node_id);
            if (impl_->active_membership && impl_->active_membership->can_commit(acked)) {
              impl_->read_barrier_confirmed_seq = impl_->active_read_seq; impl_->read_barrier_confirmed_index = impl_->read_target_index; impl_->read_barrier_confirmed_at_ns = now_ns;
            }
          }
        }
      }
    } else if (rtype == kRpcInstallSnapshotResponse) {
      if (auto dec = decode_rpc_install_snapshot_response(body);
          dec && expected_peer_id != 0 && dec.value.voter_id == expected_peer_id && impl_->is_voter(expected_peer_id)) {
        const auto& r = dec.value;
        if (auto* p = impl_->find_peer(expected_peer_id)) {
          p->last_ack_ns = std::max(p->last_ack_ns, sent_ns);
          if (r.term > impl_->log->hard_state().current_term) { impl_->step_down_for_term(r.term, now_ns); }
          else if (impl_->role == RaftRole::leader) {
            if (r.accepted && r.term == impl_->log->hard_state().current_term && r.done && impl_->checkpoint->installed()) {
              const LogIndex sidx = impl_->checkpoint->installed()->last_included_index;
              p->match_index = std::max(p->match_index, sidx); p->next_index = std::max(p->next_index, sidx + 1); p->snapshot_offset = 0;
            } else if (!r.accepted || r.term == impl_->log->hard_state().current_term) { p->snapshot_offset = r.accepted_offset; }
          }
        }
      }
    } else if (rtype == kRpcCertifyQcResponse) {
      if (auto dec = decode_rpc_certify_qc_response(body);
          dec && dec.value.granted && dec.value.term == impl_->log->hard_state().current_term &&
          rpc_qc_seq != 0 && rpc_qc_seq == impl_->active_qc_seq &&
          expected_peer_id != 0 && dec.value.signer.node_id == expected_peer_id &&
          impl_->verify_voter_qc_signer(dec.value.signer, impl_->active_qc_signing_digest)) {
        impl_->collected_qc_signers[expected_peer_id] = dec.value.signer;
      }
    }
  }
  impl_->dispatch_outbound(std::move(outbound), now_ns, this);
}

Result<Bytes> RaftGroup::handle_incoming_rpc(std::uint16_t rpc_type, std::span<const std::uint8_t> payload, std::uint64_t now_ns) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto wrap = [&](std::uint16_t rt, std::span<const std::uint8_t> body) {
    return wrap_raft_wire_envelope(impl_->config.scope.cluster_uuid, impl_->config.self_peer_uuid,
                                   make_request_uuid(impl_->config.self_id, impl_->next_rpc_seq++), impl_->next_rpc_seq, rt, body);
  };
  if (rpc_type == kRpcVoteRequest) {
    auto req = decode_rpc_vote_request(payload);
    if (!req) return Result<Bytes>::failure(req.status.code, req.status.message);
    RpcVoteResponse resp;
    if (auto st = impl_->handle_vote_rpc(req.value, now_ns, resp); !st) return Result<Bytes>::failure(st.code, st.message);
    return wrap(kRpcVoteResponse, encode_rpc_vote_response(resp));
  }
  if (rpc_type == kRpcAppendRequest) {
    auto req = decode_rpc_append_request_with_cert(payload);
    if (!req) return Result<Bytes>::failure(req.status.code, req.status.message);
    AppendResponse resp; std::optional<format::QuorumCertSignerEntry> resp_sig;
    if (auto st = impl_->handle_append_rpc(req.value.first, now_ns, resp, req.value.second, &resp_sig); !st)
      return Result<Bytes>::failure(st.code, st.message);
    return wrap(kRpcAppendResponse, encode_rpc_append_response(resp, resp_sig ? &*resp_sig : nullptr));
  }
  if (rpc_type == kRpcReadIndexRequest) {
    auto req = decode_rpc_read_index_request(payload);
    if (!req) return Result<Bytes>::failure(req.status.code, req.status.message);
    const bool valid_sender = req.value.leader_id != 0 && impl_->is_voter(req.value.leader_id);
    if (valid_sender && req.value.term > impl_->log->hard_state().current_term) {
      impl_->step_down_for_term(req.value.term, now_ns); impl_->leader_id = req.value.leader_id;
    }
    const bool ok = valid_sender && req.value.term >= impl_->log->hard_state().current_term;
    if (ok) impl_->last_leader_contact_ns = now_ns;
    return wrap(kRpcReadIndexResponse, encode_rpc_read_index_response(RpcReadIndexResponse{
        impl_->log->hard_state().current_term, impl_->config.self_id, req.value.read_sequence, ok}));
  }
  if (rpc_type == kRpcInstallSnapshotRequest) {
    auto req = decode_rpc_install_snapshot_request(payload);
    if (!req) return Result<Bytes>::failure(req.status.code, req.status.message);
    RpcInstallSnapshotResponse resp{impl_->log->hard_state().current_term, impl_->config.self_id, 0, false, false};
    auto memb_has = [](const membership::Membership& m, NodeId id) {
      return m.current().contains(id) || (m.pending() != nullptr && m.pending()->contains(id));
    };
    const bool sender_is_voter = req.value.leader_id != 0 && impl_->is_voter(req.value.leader_id);
    const Bytes& auth_mbin = !req.value.membership_binary.empty()
        ? req.value.membership_binary : (req.value.chunk.offset > 0 ? impl_->pending_snapshot_membership_binary : Bytes{});
    std::optional<membership::Membership> dm; bool dm_ok = true;
    if (!auth_mbin.empty()) {
      if (auto dec_m = membership::Membership::decode_binary(auth_mbin, impl_->config.edition_five_voter_admitted)) dm = std::move(dec_m).value();
      else dm_ok = false;
    }
    const bool memb_changes = dm && (!impl_->active_membership || !same_membership(*dm, *impl_->active_membership));
    const membership::Membership* cert_target = dm ? &*dm : (impl_->active_membership ? &*impl_->active_membership : nullptr);
    const bool cert_verified = req.value.membership_cert && cert_target && impl_->verify_membership_cert_for(*cert_target, *req.value.membership_cert);
    const bool cert_ok = memb_changes ? (dm && cert_verified)
        : (!req.value.membership_cert || cert_verified ||
           (!impl_->config.voter_keys.empty() && cert_target &&
            impl_->active_key_count(cert_target->current()) < cert_target->current().quorum_size()));
    const bool sig_ok = impl_->has_voter_key(req.value.leader_id)
        ? impl_->verify_install_snapshot_sender(req.value)
        : (impl_->config.voter_keys.empty() ? (sender_is_voter && !memb_changes)
                                            : (!sender_is_voter && dm && memb_changes && cert_ok && memb_has(*dm, req.value.leader_id)));
    bool sender_ok = dm_ok && sig_ok && cert_ok;
    if (sender_ok && !sender_is_voter) {
      const auto& cur_m = impl_->active_membership;
      const bool mbin_advances = dm && (!cur_m || dm->epoch() > cur_m->epoch() ||
          (dm->epoch() == cur_m->epoch() && dm->phase() == membership::MembershipPhase::joint &&
           cur_m->phase() == membership::MembershipPhase::stable));
      sender_ok = mbin_advances && memb_has(*dm, req.value.leader_id) && memb_has(*dm, impl_->config.self_id);
    }
    const auto& ch = req.value.chunk;
    const bool chunk_pre_ok = ch.snapshot_index > impl_->log->commit_index() &&
        ch.snapshot_index > impl_->log->base_index() && ch.snapshot_term > 0 && ch.membership_epoch > 0 &&
        (!impl_->active_membership || ch.membership_epoch >= impl_->active_membership->epoch()) &&
        platform::crypto::blake3_256(ch.data) == ch.chunk_digest;
    const bool session_ok = (ch.offset == 0)
        ? (impl_->pending_snapshot_leader == 0 || req.value.term > impl_->pending_snapshot_term ||
           (req.value.term == impl_->pending_snapshot_term && req.value.leader_id == impl_->pending_snapshot_leader))
        : (req.value.leader_id == impl_->pending_snapshot_leader && req.value.term == impl_->pending_snapshot_term);
    if (sender_ok && chunk_pre_ok && session_ok && req.value.term >= impl_->log->hard_state().current_term) {
      if (impl_->snapshot_assembler.accept_chunk(ch)) {
        if (ch.offset == 0) {
          impl_->pending_snapshot_term = req.value.term; impl_->pending_snapshot_leader = req.value.leader_id;
          impl_->pending_snapshot_membership_binary = req.value.membership_binary;
        } else if (!req.value.membership_binary.empty() && impl_->pending_snapshot_membership_binary.empty()) {
          impl_->pending_snapshot_membership_binary = req.value.membership_binary;
        }
        if (sender_is_voter && !impl_->snapshot_assembler.complete()) {
          if (req.value.term > impl_->log->hard_state().current_term) impl_->step_down_for_term(req.value.term, now_ns);
          impl_->role = RaftRole::follower; impl_->leader_id = req.value.leader_id; impl_->last_leader_contact_ns = now_ns;
          resp.term = impl_->log->hard_state().current_term;
        }
        resp.accepted = true; resp.accepted_offset = ch.offset + ch.data.size();
        if (!sender_is_voter && !impl_->snapshot_assembler.complete()) resp.term = req.value.term;
        if (impl_->snapshot_assembler.complete()) {
          if (auto bundle = impl_->snapshot_assembler.finalize()) {
            const auto& cp = bundle.value().checkpoint;
            const Bytes& mbin = !req.value.membership_binary.empty() ? req.value.membership_binary : impl_->pending_snapshot_membership_binary;
            std::optional<membership::Membership> snap_memb; std::optional<JournalIdentity> new_id; bool mbin_ok = true;
            if (!mbin.empty()) {
              if (auto dm2 = membership::Membership::decode_binary(mbin, impl_->config.edition_five_voter_admitted)) {
                snap_memb = std::move(dm2).value();
                const auto& cur = snap_memb->current(); const auto* pend = snap_memb->pending();
                if (snap_memb->phase() == membership::MembershipPhase::joint && !cur.contains(impl_->config.self_id) && pend && pend->contains(impl_->config.self_id))
                  new_id = pend->to_journal_identity(impl_->config.self_id);
                else if (cur.contains(impl_->config.self_id)) new_id = cur.to_journal_identity(impl_->config.self_id);
                else mbin_ok = false;
              } else mbin_ok = false;
            }
            const auto& prev_cp = impl_->checkpoint->installed();
            const bool cp_ok = cp.last_included_index > impl_->log->commit_index() &&
                cp.last_included_index > impl_->log->base_index() && cp.last_included_term != 0 && cp.membership_epoch != 0 &&
                (!impl_->active_membership || cp.membership_epoch >= impl_->active_membership->epoch()) &&
                cp.state.size() <= checkpoint::DurableCheckpoint::kMaximumStateBytes &&
                (!prev_cp || (cp.last_included_index > prev_cp->last_included_index && cp.last_included_term >= prev_cp->last_included_term && cp.membership_epoch >= prev_cp->membership_epoch));
            const auto stage_dir = impl_->config.state_dir / "restore_staging", restored_dir = impl_->config.state_dir / "restored", old_dir = impl_->config.state_dir / "restored_old";
            std::error_code ec; std::filesystem::remove_all(stage_dir, ec); auto prev_sm = impl_->simple_sm_entries;
            if (mbin_ok && cp_ok && impl_->config.snapshot_backend &&
                impl_->config.snapshot_backend->restore_snapshot(bundle.value(), stage_dir) &&
                impl_->checkpoint->install(cp, cp.last_included_index, cp.last_included_term) &&
                impl_->log->install_snapshot_state(cp.last_included_index, cp.last_included_term, new_id)) {
              if (req.value.term > impl_->log->hard_state().current_term) impl_->step_down_for_term(req.value.term, now_ns);
              impl_->role = RaftRole::follower; impl_->leader_id = req.value.leader_id; impl_->last_leader_contact_ns = now_ns;
              resp.term = impl_->log->hard_state().current_term;
              std::filesystem::remove_all(old_dir, ec);
              if (std::filesystem::exists(stage_dir, ec)) {
                if (std::filesystem::exists(restored_dir, ec)) std::filesystem::rename(restored_dir, old_dir, ec);
                std::filesystem::rename(stage_dir, restored_dir, ec); std::filesystem::remove_all(old_dir, ec);
              }
              if (snap_memb) { impl_->checkpoint_membership = std::move(snap_memb); impl_->persist_checkpoint_membership_file(); }
              if (cert_verified) {
                impl_->active_membership_cert = req.value.membership_cert;
                impl_->checkpoint_membership_cert = req.value.membership_cert;
                impl_->persist_cert_file("active_membership_cert.bin", impl_->active_membership_cert);
                impl_->persist_cert_file("membership_cert.bin", impl_->checkpoint_membership_cert);
              }
              impl_->last_applied = std::max(impl_->last_applied, cp.last_included_index);
              impl_->rebuild_membership_from_log(); resp.done = true;
            } else { impl_->simple_sm_entries = std::move(prev_sm); resp.accepted = false; resp.accepted_offset = 0; }
            std::filesystem::remove_all(stage_dir, ec);
          } else { resp.accepted = false; resp.accepted_offset = 0; }
          impl_->snapshot_assembler.reset(); impl_->pending_snapshot_membership_binary.clear();
          impl_->pending_snapshot_term = 0; impl_->pending_snapshot_leader = 0;
        }
      } else if (ch.offset == 0) {
        impl_->pending_snapshot_membership_binary.clear();
        impl_->pending_snapshot_term = 0; impl_->pending_snapshot_leader = 0;
      }
    }
    return wrap(kRpcInstallSnapshotResponse, encode_rpc_install_snapshot_response(resp));
  }
  if (rpc_type == kRpcCertifyQcRequest) {
    auto req = decode_rpc_certify_qc_request(payload);
    if (!req) return Result<Bytes>::failure(req.status.code, req.status.message);
    const auto& cert = req.value.cert;
    const bool scope_ok = cert.cluster_uuid == impl_->config.scope.cluster_uuid && cert.cell_uuid == impl_->config.scope.cell_uuid &&
        cert.authority_scope_id == impl_->config.scope.authority_scope_id && cert.raft_term == req.value.term;
    bool signer_ok = false;
    if (scope_ok) {
      const auto digest = format::quorum_cert_signing_digest(cert);
      for (const auto& s : cert.signers) if (impl_->verify_voter_qc_signer(s, digest)) { signer_ok = true; break; }
    }
    if (scope_ok && signer_ok && req.value.term > impl_->log->hard_state().current_term) impl_->step_down_for_term(req.value.term, now_ns);
    const Term cur_term = impl_->log->hard_state().current_term;
    RpcCertifyQcResponse resp{cur_term, false, {}};
    if (scope_ok && signer_ok && req.value.term == cur_term && impl_->active_membership && cert.committed_index > 0 &&
        cert.committed_index <= impl_->log->commit_index() && cert.config_epoch == impl_->active_membership->epoch() &&
        cert.old_config_digest == impl_->active_membership->current().config_digest()) {
      const auto* p = impl_->active_membership->pending(); const std::array<Byte, 32> zero{};
      const bool kind_ok = p != nullptr ? (cert.cert_kind == format::QuorumCertKind::cft_joint_old_new && cert.new_config_digest == p->config_digest())
                                        : (cert.cert_kind == format::QuorumCertKind::cft_single && cert.new_config_digest == zero);
      if (const std::uint8_t mask = impl_->qc_role_mask(impl_->config.self_id); kind_ok && mask != 0) {
        if (auto sig = format::sign_quorum_cert_entry(cert, impl_->config.self_id, impl_->config.key_epoch, mask,
                                                     std::span<const Byte, 32>(impl_->config.signing_key.seed.data(), 32))) {
          resp.granted = true; resp.signer = sig.value();
        }
      }
    }
    return wrap(kRpcCertifyQcResponse, encode_rpc_certify_qc_response(resp));
  }
  return Result<Bytes>::failure(Errc::invalid_argument, "unknown Raft RPC");
}

Result<Bytes> RaftGroup::handle_incoming_wire_frame(std::span<const std::uint8_t> frame, std::uint64_t now_ns) {
  auto unwrapped = unwrap_raft_wire_envelope(frame, format::kCommunityV2FullMask, &impl_->config.scope.cluster_uuid);
  if (!unwrapped) return Result<Bytes>::failure(unwrapped.status.code, unwrapped.status.message);
  return handle_incoming_rpc(unwrapped.value.first, unwrapped.value.second, now_ns);
}

void RaftGroup::tick(std::uint64_t now_ns) {
  std::vector<Impl::OutboundRpc> outbound;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    if (impl_->last_tick_ns != 0 && now_ns > impl_->last_tick_ns && now_ns - impl_->last_tick_ns > kSuspendPauseThresholdNs) impl_->invalidate_lease_locked(now_ns);
    impl_->last_tick_ns = now_ns;
    if (now_ns > impl_->last_token_refill_ns) {
      __extension__ using u128 = unsigned __int128;
      const std::uint64_t add = static_cast<std::uint64_t>((static_cast<u128>(now_ns - impl_->last_token_refill_ns) * impl_->config.max_snapshot_bytes_per_sec) / 1'000'000'000ULL);
      if (add > 0) {
        const std::uint64_t cap = std::max<std::uint64_t>(impl_->config.max_snapshot_bytes_per_sec / 4ULL, impl_->config.snapshot_chunk_bytes * 2ULL);
        impl_->snapshot_tokens_bytes = std::min(cap, impl_->snapshot_tokens_bytes + add); impl_->last_token_refill_ns = now_ns;
      }
    }
    if (impl_->role == RaftRole::leader) {
      if (now_ns >= impl_->became_leader_ns + impl_->config.election_timeout_ns) {
        std::vector<NodeId> recent;
        if (impl_->is_voter(impl_->config.self_id)) recent.push_back(impl_->config.self_id);
        for (const auto& p : impl_->peers)
          if (p.last_ack_ns > 0 && now_ns >= p.last_ack_ns && now_ns - p.last_ack_ns <= impl_->config.election_timeout_ns) recent.push_back(p.node_id);
        if (impl_->active_membership && !impl_->active_membership->can_commit(recent)) {
          impl_->role = RaftRole::follower; impl_->leader_id = 0; impl_->invalidate_lease_locked(now_ns); return;
        }
      }
      impl_->collect_append_or_snapshot_rpcs(now_ns, outbound, false);
    }
  }
  impl_->dispatch_outbound(std::move(outbound), now_ns, this);
}
void RaftGroup::start_election_or_prevote(std::uint64_t now_ns) {
  std::vector<Impl::OutboundRpc> outbound;
  {
    std::lock_guard<std::mutex> lk(impl_->mu);
    const Term cur_term = impl_->log->hard_state().current_term;
    if (impl_->role == RaftRole::leader || cur_term == std::numeric_limits<Term>::max()) return;
    impl_->role = RaftRole::pre_candidate;
    for (auto& p : impl_->peers) p.pre_vote_granted = false;
    const Bytes enc = encode_rpc_vote_request(RpcVoteRequest{true, VoteRequest{cur_term + 1, impl_->config.self_id, impl_->log->last_index(), impl_->log->last_term()}});
    for (const auto& p : impl_->peers) if (impl_->is_voter(p.node_id)) outbound.push_back(impl_->make_outbound(p.node_id, p.peer_uuid, RpcLane::control, kRpcVoteRequest, enc));
  }
  impl_->dispatch_outbound(std::move(outbound), now_ns, this);
}
void RaftGroup::invalidate_lease(std::uint64_t now_ns) noexcept { std::lock_guard<std::mutex> lk(impl_->mu); impl_->invalidate_lease_locked(now_ns); }
PortStatus RaftGroup::trigger_read_index(std::uint64_t now_ns) {
  std::vector<Impl::OutboundRpc> outbound;
  { std::lock_guard<std::mutex> lk(impl_->mu);
    if (impl_->role != RaftRole::leader) return PortStatus::failure(PortErrc::stale_epoch, "not leader");
    impl_->active_read_seq++; impl_->read_target_index = impl_->log->commit_index();
    const Bytes enc = encode_rpc_read_index_request(RpcReadIndexRequest{impl_->log->hard_state().current_term, impl_->config.self_id, impl_->active_read_seq});
    for (const auto& p : impl_->peers) if (impl_->is_voter(p.node_id)) outbound.push_back(impl_->make_outbound(p.node_id, p.peer_uuid, RpcLane::control, kRpcReadIndexRequest, enc));
  }
  impl_->dispatch_outbound(std::move(outbound), now_ns, this); return PortStatus::success();
}
PortStatus RaftGroup::compact_log(LogIndex compact_through) { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->compact_log_locked(compact_through); }
PortResult<LogIndex> RaftGroup::propose_batch(const std::vector<Bytes>& commands) {
  if (commands.empty()) return PortResult<LogIndex>::failure(PortErrc::invalid_argument, "empty batch");
  std::vector<Impl::OutboundRpc> outbound; LogIndex target_index = 0; Term target_term = 0; std::uint64_t now_ns = 0;
  { std::lock_guard<std::mutex> lk(impl_->mu);
    if (impl_->role != RaftRole::leader) return PortResult<LogIndex>::failure(PortErrc::stale_epoch, "not leader");
    if (impl_->two_voter_cp_unavailable()) return PortResult<LogIndex>::failure(PortErrc::quorum_unavailable, "2/2 CP peer unavailable");
    target_term = impl_->log->hard_state().current_term; LogIndex idx = impl_->log->last_index();
    std::vector<LogEntry> batch; batch.reserve(commands.size());
    for (const auto& body : commands) {
      if (auto dec = format::decode_raft_command_v2(body, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
          dec && dec.value().opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::joint_config))
        return PortResult<LogIndex>::failure(PortErrc::invalid_argument, "joint_config requires submit_joint_config");
      batch.push_back(LogEntry{++idx, target_term, body});
    }
    if (auto app = impl_->log->append(batch); !app) return PortResult<LogIndex>::failure(PortErrc::io_error, app.message);
    target_index = idx; now_ns = impl_->config.clock(); impl_->collect_append_or_snapshot_rpcs(now_ns, outbound, false);
  }
  impl_->dispatch_outbound(std::move(outbound), now_ns, this);
  return impl_->config.transport ? impl_->wait_commit(this, target_index, target_term) : PortResult<LogIndex>::success(target_index);
}
PortStatus RaftGroup::propose_joint_replacement(const membership::VoterSet& replacement) {
  Bytes bin; AuthorityScope scope;
  { std::lock_guard<std::mutex> lk(impl_->mu);
    if (impl_->role != RaftRole::leader || !impl_->active_membership) return PortStatus::failure(PortErrc::stale_epoch, "not leader");
    auto next_m = *impl_->active_membership;
    if (auto st = next_m.begin_joint_transition(replacement, next_m.epoch()); !st) return PortStatus::failure(PortErrc::conflict, st.error.message);
    bin = next_m.encode_binary(); scope = impl_->config.scope;
  }
  auto res = submit_joint_config(scope, bin); return res ? PortStatus::success() : PortStatus::failure(res.error());
}
NodeId RaftGroup::self_id() const noexcept { return impl_->config.self_id; }
RaftRole RaftGroup::role() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->role; }
Term RaftGroup::current_term() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->log->hard_state().current_term; }
std::optional<NodeId> RaftGroup::voted_for() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->log->hard_state().voted_for; }
LogIndex RaftGroup::commit_index() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->log->commit_index(); }
LogIndex RaftGroup::last_index() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->log->last_index(); }
LogIndex RaftGroup::base_index() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->log->base_index(); }
bool RaftGroup::lease_valid(std::uint64_t now_ns) const noexcept {
  std::lock_guard<std::mutex> lk(impl_->mu); return impl_->role == RaftRole::leader && impl_->lease_deadline_boottime_ns >= now_ns && impl_->lease_deadline_boottime_ns > 0;
}
std::uint64_t RaftGroup::lease_deadline_ns() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->lease_deadline_boottime_ns; }
std::uint64_t RaftGroup::last_leader_contact_ns() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->last_leader_contact_ns; }
QuorumProof RaftGroup::current_quorum_proof() const noexcept {
  std::lock_guard<std::mutex> lk(impl_->mu);
  const bool is_ldr = impl_->role == RaftRole::leader && impl_->active_membership && impl_->active_membership->current().contains(impl_->config.self_id);
  QuorumProof p{impl_->config.scope, impl_->log->hard_state().current_term, impl_->log->commit_index(),
                impl_->active_membership ? impl_->active_membership->epoch() : 0,
                impl_->active_membership ? static_cast<std::uint16_t>(impl_->active_membership->current().voter_count()) : std::uint16_t{0},
                0, is_ldr ? impl_->lease_deadline_boottime_ns : 0};
  if (is_ldr) {
    std::uint16_t acks = 1;
    if (p.commit_index > 0) for (const auto& peer : impl_->peers)
      if (impl_->active_membership->current().contains(peer.node_id) && peer.match_index >= p.commit_index) ++acks;
    p.acks = acks;
  }
  return p;
}
membership::Membership RaftGroup::membership() const { std::lock_guard<std::mutex> lk(impl_->mu); return *impl_->active_membership; }
std::uint64_t RaftGroup::wal_file_size() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->log->wal_file_size(); }
std::uint64_t RaftGroup::snapshot_bytes_sent() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->snapshot_bytes_sent; }
std::uint64_t RaftGroup::control_rpcs_sent() const noexcept { std::lock_guard<std::mutex> lk(impl_->mu); return impl_->control_rpcs_sent; }

}  // namespace harnessfs::raft::core