#include <harnessfs/raft/core/raft_rpc.hpp>

#include <algorithm>

namespace harnessfs::raft::core {
namespace {

void put_u16(Bytes& out, std::uint16_t v) { out.push_back(static_cast<std::uint8_t>(v)); out.push_back(static_cast<std::uint8_t>(v >> 8U)); }
void put_u32(Bytes& out, std::uint32_t v) { for (unsigned s = 0; s != 32; s += 8) out.push_back(static_cast<std::uint8_t>(v >> s)); }
void put_u64(Bytes& out, std::uint64_t v) { for (unsigned s = 0; s != 64; s += 8) out.push_back(static_cast<std::uint8_t>(v >> s)); }
bool get_u8(std::span<const std::uint8_t> in, std::size_t& off, std::uint8_t& v) { if (off >= in.size()) return false; v = in[off++]; return true; }
bool get_u16(std::span<const std::uint8_t> in, std::size_t& off, std::uint16_t& v) {
  if (in.size() - off < 2) return false;
  v = static_cast<std::uint16_t>(in[off]) | static_cast<std::uint16_t>(in[off + 1]) << 8U; off += 2; return true;
}
bool get_u32(std::span<const std::uint8_t> in, std::size_t& off, std::uint32_t& v) {
  if (in.size() - off < 4) return false; v = 0;
  for (unsigned s = 0; s != 32; s += 8) v |= static_cast<std::uint32_t>(in[off++]) << s; return true;
}
bool get_u64(std::span<const std::uint8_t> in, std::size_t& off, std::uint64_t& v) {
  if (in.size() - off < 8) return false; v = 0;
  for (unsigned s = 0; s != 64; s += 8) v |= static_cast<std::uint64_t>(in[off++]) << s; return true;
}
template <std::size_t N> void put_fixed(Bytes& out, const std::array<std::uint8_t, N>& arr) { out.insert(out.end(), arr.begin(), arr.end()); }
template <std::size_t N> bool get_fixed(std::span<const std::uint8_t> in, std::size_t& off, std::array<std::uint8_t, N>& arr) {
  if (in.size() - off < N) return false; std::copy_n(in.data() + off, N, arr.begin()); off += N; return true;
}
void put_signer(Bytes& out, const format::QuorumCertSignerEntry& s) {
  put_u64(out, s.node_id); put_u64(out, s.key_epoch); out.push_back(s.config_role_mask); put_fixed(out, s.ed25519_sig);
}
bool get_signer(std::span<const std::uint8_t> in, std::size_t& off, format::QuorumCertSignerEntry& s) {
  return get_u64(in, off, s.node_id) && get_u64(in, off, s.key_epoch) && get_u8(in, off, s.config_role_mask) && get_fixed(in, off, s.ed25519_sig);
}
bool get_cert(std::span<const std::uint8_t> in, std::size_t& off, std::optional<format::QuorumCertV21>& out) {
  std::uint32_t clen = 0;
  if (!get_u32(in, off, clen) || clen > format::kMaximumQuorumCertBytes || in.size() - off != clen) return false;
  auto dec = format::decode_quorum_cert_v21(in.subspan(off, clen));
  if (!dec) return false;
  out = std::move(dec).value(); return true;
}
}  // namespace

Bytes encode_rpc_vote_request(const RpcVoteRequest& m) {
  Bytes out; out.reserve(33); out.push_back(m.pre_vote ? 1 : 0);
  put_u64(out, m.request.term); put_u64(out, m.request.candidate_id);
  put_u64(out, m.request.last_log_index); put_u64(out, m.request.last_log_term); return out;
}
Result<RpcVoteRequest> decode_rpc_vote_request(std::span<const std::uint8_t> in) {
  RpcVoteRequest m; std::size_t off = 0; std::uint8_t pv = 0;
  if (!get_u8(in, off, pv) || !get_u64(in, off, m.request.term) || !get_u64(in, off, m.request.candidate_id) ||
      !get_u64(in, off, m.request.last_log_index) || !get_u64(in, off, m.request.last_log_term) || off != in.size())
    return Result<RpcVoteRequest>::failure(Errc::invalid_argument, "corrupt RpcVoteRequest");
  m.pre_vote = (pv != 0); return Result<RpcVoteRequest>::success(m);
}
Bytes encode_rpc_vote_response(const RpcVoteResponse& m) {
  Bytes out; out.reserve(18); out.push_back(m.pre_vote ? 1 : 0);
  put_u64(out, m.response.term); put_u64(out, m.response.voter_id); out.push_back(m.response.granted ? 1 : 0); return out;
}
Result<RpcVoteResponse> decode_rpc_vote_response(std::span<const std::uint8_t> in) {
  RpcVoteResponse m; std::size_t off = 0; std::uint8_t pv = 0, gr = 0;
  if (!get_u8(in, off, pv) || !get_u64(in, off, m.response.term) || !get_u64(in, off, m.response.voter_id) ||
      !get_u8(in, off, gr) || off != in.size())
    return Result<RpcVoteResponse>::failure(Errc::invalid_argument, "corrupt RpcVoteResponse");
  m.pre_vote = (pv != 0); m.response.granted = (gr != 0); return Result<RpcVoteResponse>::success(m);
}
Bytes encode_rpc_append_request(const AppendRequest& m, const format::QuorumCertV21* cert) {
  Bytes out; put_u64(out, m.term); put_u64(out, m.leader_id); put_u64(out, m.previous_log_index);
  put_u64(out, m.previous_log_term); put_u64(out, m.leader_commit); put_u32(out, static_cast<std::uint32_t>(m.entries.size()));
  for (const auto& e : m.entries) {
    put_u64(out, e.index); put_u64(out, e.term); put_u32(out, static_cast<std::uint32_t>(e.command.size()));
    out.insert(out.end(), e.command.begin(), e.command.end());
  }
  if (cert != nullptr) {
    if (auto enc = format::encode_quorum_cert_v21(*cert)) {
      put_u32(out, static_cast<std::uint32_t>(enc.value().size()));
      out.insert(out.end(), enc.value().begin(), enc.value().end());
    }
  }
  return out;
}
Result<std::pair<AppendRequest, std::optional<format::QuorumCertV21>>> decode_rpc_append_request_with_cert(std::span<const std::uint8_t> in) {
  AppendRequest m; std::size_t off = 0; std::uint32_t count = 0;
  if (!get_u64(in, off, m.term) || !get_u64(in, off, m.leader_id) || !get_u64(in, off, m.previous_log_index) ||
      !get_u64(in, off, m.previous_log_term) || !get_u64(in, off, m.leader_commit) || !get_u32(in, off, count) || count > 4096)
    return Result<std::pair<AppendRequest, std::optional<format::QuorumCertV21>>>::failure(Errc::invalid_argument, "corrupt AppendRequest header");
  m.entries.reserve(count);
  for (std::uint32_t i = 0; i != count; ++i) {
    LogEntry e; std::uint32_t sz = 0;
    if (!get_u64(in, off, e.index) || !get_u64(in, off, e.term) || !get_u32(in, off, sz) ||
        sz > DurableLog::kMaximumCommandBytes || in.size() - off < sz)
      return Result<std::pair<AppendRequest, std::optional<format::QuorumCertV21>>>::failure(Errc::invalid_argument, "corrupt AppendRequest entry");
    e.command.assign(in.begin() + static_cast<std::ptrdiff_t>(off), in.begin() + static_cast<std::ptrdiff_t>(off + sz));
    off += sz; m.entries.push_back(std::move(e));
  }
  std::optional<format::QuorumCertV21> cert;
  if (off < in.size() && !get_cert(in, off, cert))
    return Result<std::pair<AppendRequest, std::optional<format::QuorumCertV21>>>::failure(Errc::invalid_argument, "corrupt AppendRequest cert");
  return Result<std::pair<AppendRequest, std::optional<format::QuorumCertV21>>>::success({std::move(m), std::move(cert)});
}
Result<AppendRequest> decode_rpc_append_request(std::span<const std::uint8_t> in) {
  auto r = decode_rpc_append_request_with_cert(in);
  return r ? Result<AppendRequest>::success(std::move(r.value.first)) : Result<AppendRequest>::failure(r.status.code, r.status.message);
}
Bytes encode_rpc_append_response(const AppendResponse& m, const format::QuorumCertSignerEntry* sig) {
  Bytes out; out.reserve(sig ? 116 : 35); put_u64(out, m.term); put_u64(out, m.voter_id); out.push_back(m.success ? 1 : 0);
  put_u64(out, m.match_index); put_u64(out, m.conflict_index); put_u16(out, static_cast<std::uint16_t>(m.reason));
  if (sig != nullptr) put_signer(out, *sig);
  return out;
}
Result<std::pair<AppendResponse, std::optional<format::QuorumCertSignerEntry>>> decode_rpc_append_response_with_sig(std::span<const std::uint8_t> in) {
  AppendResponse m; std::size_t off = 0; std::uint8_t ok = 0; std::uint16_t reason = 0;
  if (!get_u64(in, off, m.term) || !get_u64(in, off, m.voter_id) || !get_u8(in, off, ok) ||
      !get_u64(in, off, m.match_index) || !get_u64(in, off, m.conflict_index) || !get_u16(in, off, reason))
    return Result<std::pair<AppendResponse, std::optional<format::QuorumCertSignerEntry>>>::failure(Errc::invalid_argument, "corrupt AppendResponse");
  m.success = (ok != 0); m.reason = static_cast<Errc>(reason);
  std::optional<format::QuorumCertSignerEntry> sig;
  if (off < in.size()) {
    format::QuorumCertSignerEntry s;
    if (!get_signer(in, off, s) || off != in.size())
      return Result<std::pair<AppendResponse, std::optional<format::QuorumCertSignerEntry>>>::failure(Errc::invalid_argument, "corrupt AppendResponse sig");
    sig = s;
  }
  return Result<std::pair<AppendResponse, std::optional<format::QuorumCertSignerEntry>>>::success({m, sig});
}
Result<AppendResponse> decode_rpc_append_response(std::span<const std::uint8_t> in) {
  auto r = decode_rpc_append_response_with_sig(in);
  return r ? Result<AppendResponse>::success(r.value.first) : Result<AppendResponse>::failure(r.status.code, r.status.message);
}
Bytes encode_rpc_read_index_request(const RpcReadIndexRequest& m) {
  Bytes out; out.reserve(24); put_u64(out, m.term); put_u64(out, m.leader_id); put_u64(out, m.read_sequence); return out;
}
Result<RpcReadIndexRequest> decode_rpc_read_index_request(std::span<const std::uint8_t> in) {
  RpcReadIndexRequest m; std::size_t off = 0;
  if (!get_u64(in, off, m.term) || !get_u64(in, off, m.leader_id) || !get_u64(in, off, m.read_sequence) || off != in.size())
    return Result<RpcReadIndexRequest>::failure(Errc::invalid_argument, "corrupt RpcReadIndexRequest");
  return Result<RpcReadIndexRequest>::success(m);
}
Bytes encode_rpc_read_index_response(const RpcReadIndexResponse& m) {
  Bytes out; out.reserve(25); put_u64(out, m.term); put_u64(out, m.voter_id); put_u64(out, m.read_sequence);
  out.push_back(m.ok ? 1 : 0); return out;
}
Result<RpcReadIndexResponse> decode_rpc_read_index_response(std::span<const std::uint8_t> in) {
  RpcReadIndexResponse m; std::size_t off = 0; std::uint8_t ok = 0;
  if (!get_u64(in, off, m.term) || !get_u64(in, off, m.voter_id) || !get_u64(in, off, m.read_sequence) ||
      !get_u8(in, off, ok) || off != in.size())
    return Result<RpcReadIndexResponse>::failure(Errc::invalid_argument, "corrupt RpcReadIndexResponse");
  m.ok = (ok != 0); return Result<RpcReadIndexResponse>::success(m);
}
format::Digest256 install_snapshot_signing_digest(const format::Uuid& cluster_uuid, const RpcInstallSnapshotRequest& m) noexcept {
  platform::crypto::Blake3Hasher h;
  static constexpr std::string_view kDom{"HFS-RAFT-SNAP-RPC-v2\0", 21};
  h.update(kDom); h.update(cluster_uuid);
  h.update_le64(m.term); h.update_le64(m.leader_id); h.update_le64(m.signer_key_epoch);
  h.update_le64(m.chunk.snapshot_index); h.update_le64(m.chunk.snapshot_term);
  h.update_le64(m.chunk.membership_epoch); h.update_le64(m.chunk.total_bytes); h.update_le64(m.chunk.offset);
  const std::uint8_t d = m.chunk.done ? 1 : 0; h.update(std::span<const std::uint8_t>(&d, 1));
  h.update(m.chunk.chunk_digest); h.update(m.chunk.bundle_digest);
  h.update(platform::crypto::blake3_256(m.membership_binary));
  return h.finalize();
}
Bytes encode_rpc_install_snapshot_request(const RpcInstallSnapshotRequest& m) {
  Bytes out; put_u64(out, m.term); put_u64(out, m.leader_id); put_u64(out, m.chunk.snapshot_index);
  put_u64(out, m.chunk.snapshot_term); put_u64(out, m.chunk.membership_epoch); put_u64(out, m.chunk.total_bytes);
  put_u64(out, m.chunk.offset); out.push_back(m.chunk.done ? 1 : 0);
  put_fixed(out, m.chunk.chunk_digest); put_fixed(out, m.chunk.bundle_digest);
  put_u32(out, static_cast<std::uint32_t>(m.chunk.data.size())); out.insert(out.end(), m.chunk.data.begin(), m.chunk.data.end());
  put_u32(out, static_cast<std::uint32_t>(m.membership_binary.size())); out.insert(out.end(), m.membership_binary.begin(), m.membership_binary.end());
  put_u64(out, m.signer_key_epoch); put_fixed(out, m.sender_sig);
  if (m.membership_cert) {
    if (auto enc = format::encode_quorum_cert_v21(*m.membership_cert)) {
      out.push_back(1); put_u32(out, static_cast<std::uint32_t>(enc.value().size()));
      out.insert(out.end(), enc.value().begin(), enc.value().end());
      return out;
    }
  }
  out.push_back(0);
  return out;
}
Result<RpcInstallSnapshotRequest> decode_rpc_install_snapshot_request(std::span<const std::uint8_t> in) {
  RpcInstallSnapshotRequest m; std::size_t off = 0; std::uint8_t done = 0, has_cert = 0; std::uint32_t dlen = 0, mlen = 0;
  if (!get_u64(in, off, m.term) || !get_u64(in, off, m.leader_id) || !get_u64(in, off, m.chunk.snapshot_index) ||
      !get_u64(in, off, m.chunk.snapshot_term) || !get_u64(in, off, m.chunk.membership_epoch) ||
      !get_u64(in, off, m.chunk.total_bytes) || !get_u64(in, off, m.chunk.offset) || !get_u8(in, off, done) ||
      !get_fixed(in, off, m.chunk.chunk_digest) || !get_fixed(in, off, m.chunk.bundle_digest) ||
      !get_u32(in, off, dlen) || dlen > format::kMaximumWireBody || in.size() - off < dlen)
    return Result<RpcInstallSnapshotRequest>::failure(Errc::invalid_argument, "corrupt RpcInstallSnapshotRequest");
  m.chunk.done = (done != 0);
  m.chunk.data.assign(in.begin() + static_cast<std::ptrdiff_t>(off), in.begin() + static_cast<std::ptrdiff_t>(off + dlen));
  off += dlen;
  if (!get_u32(in, off, mlen) || mlen > 65536 || in.size() - off < mlen)
    return Result<RpcInstallSnapshotRequest>::failure(Errc::invalid_argument, "corrupt snapshot membership");
  m.membership_binary.assign(in.begin() + static_cast<std::ptrdiff_t>(off), in.begin() + static_cast<std::ptrdiff_t>(off + mlen));
  off += mlen;
  if (off < in.size()) {
    if (!get_u64(in, off, m.signer_key_epoch) || !get_fixed(in, off, m.sender_sig) || !get_u8(in, off, has_cert))
      return Result<RpcInstallSnapshotRequest>::failure(Errc::invalid_argument, "corrupt snapshot auth");
    if (has_cert != 0) {
      if (!get_cert(in, off, m.membership_cert)) return Result<RpcInstallSnapshotRequest>::failure(Errc::invalid_argument, "corrupt snapshot cert");
    } else if (off != in.size()) {
      return Result<RpcInstallSnapshotRequest>::failure(Errc::invalid_argument, "trailing snapshot auth bytes");
    }
  }
  return Result<RpcInstallSnapshotRequest>::success(std::move(m));
}
Bytes encode_rpc_install_snapshot_response(const RpcInstallSnapshotResponse& m) {
  Bytes out; out.reserve(26); put_u64(out, m.term); put_u64(out, m.voter_id); put_u64(out, m.accepted_offset);
  out.push_back(m.accepted ? 1 : 0); out.push_back(m.done ? 1 : 0); return out;
}
Result<RpcInstallSnapshotResponse> decode_rpc_install_snapshot_response(std::span<const std::uint8_t> in) {
  RpcInstallSnapshotResponse m; std::size_t off = 0; std::uint8_t acc = 0, done = 0;
  if (!get_u64(in, off, m.term) || !get_u64(in, off, m.voter_id) || !get_u64(in, off, m.accepted_offset) ||
      !get_u8(in, off, acc) || !get_u8(in, off, done) || off != in.size())
    return Result<RpcInstallSnapshotResponse>::failure(Errc::invalid_argument, "corrupt RpcInstallSnapshotResponse");
  m.accepted = (acc != 0); m.done = (done != 0); return Result<RpcInstallSnapshotResponse>::success(m);
}
Result<Bytes> encode_rpc_certify_qc_request(const RpcCertifyQcRequest& m) {
  auto enc = format::encode_quorum_cert_v21(m.cert);
  if (!enc) return Result<Bytes>::failure(Errc::invalid_argument, "invalid QuorumCertV21");
  Bytes out; put_u64(out, m.term); out.insert(out.end(), enc.value().begin(), enc.value().end());
  return Result<Bytes>::success(std::move(out));
}
Result<RpcCertifyQcRequest> decode_rpc_certify_qc_request(std::span<const std::uint8_t> in) {
  RpcCertifyQcRequest m; std::size_t off = 0;
  if (!get_u64(in, off, m.term)) return Result<RpcCertifyQcRequest>::failure(Errc::invalid_argument, "corrupt certify QC request");
  auto dec = format::decode_quorum_cert_v21(in.subspan(off));
  if (!dec) return Result<RpcCertifyQcRequest>::failure(Errc::invalid_argument, "invalid QuorumCertV21");
  m.cert = std::move(dec).value(); return Result<RpcCertifyQcRequest>::success(std::move(m));
}
Bytes encode_rpc_certify_qc_response(const RpcCertifyQcResponse& m) {
  Bytes out; out.reserve(90); put_u64(out, m.term); out.push_back(m.granted ? 1 : 0); put_signer(out, m.signer); return out;
}
Result<RpcCertifyQcResponse> decode_rpc_certify_qc_response(std::span<const std::uint8_t> in) {
  RpcCertifyQcResponse m; std::size_t off = 0; std::uint8_t gr = 0;
  if (!get_u64(in, off, m.term) || !get_u8(in, off, gr) || !get_signer(in, off, m.signer) || off != in.size())
    return Result<RpcCertifyQcResponse>::failure(Errc::invalid_argument, "corrupt certify QC response");
  m.granted = (gr != 0); return Result<RpcCertifyQcResponse>::success(m);
}
Result<Bytes> wrap_raft_wire_envelope(const format::Uuid& cluster_uuid, const format::Uuid& peer_uuid,
                                      const format::Uuid& request_uuid, std::uint64_t sequence,
                                      std::uint16_t rpc_type, std::span<const std::uint8_t> body) {
  format::WireEnvelope env; env.cluster_uuid = cluster_uuid; env.peer_uuid = peer_uuid; env.request_uuid = request_uuid;
  env.sequence = sequence == 0 ? 1 : sequence; env.message_type = format::WireMessageType::control;
  env.required_features = format::kCommunityV2FullMask; env.body.reserve(2 + body.size());
  put_u16(env.body, rpc_type); env.body.insert(env.body.end(), body.begin(), body.end());
  auto encoded = format::encode_wire(env);
  if (!encoded) return Result<Bytes>::failure(Errc::size_limit, "failed to encode Raft WireEnvelope");
  return Result<Bytes>::success(std::move(encoded).value());
}
Result<std::pair<std::uint16_t, Bytes>> unwrap_raft_wire_envelope(std::span<const std::uint8_t> frame, std::uint64_t supported_features,
                                                                  const format::Uuid* expected_cluster_uuid) {
  auto decoded = format::decode_wire(frame, supported_features);
  if (!decoded || decoded.value().body.size() < 2)
    return Result<std::pair<std::uint16_t, Bytes>>::failure(Errc::invalid_argument, "invalid Raft WireEnvelope");
  if (expected_cluster_uuid != nullptr && decoded.value().cluster_uuid != *expected_cluster_uuid)
    return Result<std::pair<std::uint16_t, Bytes>>::failure(Errc::invalid_argument, "cluster_uuid mismatch");
  std::size_t off = 0; std::uint16_t rpc_type = 0; (void)get_u16(decoded.value().body, off, rpc_type);
  return Result<std::pair<std::uint16_t, Bytes>>::success({rpc_type, Bytes(decoded.value().body.begin() + 2, decoded.value().body.end())});
}

}  // namespace harnessfs::raft::core