#pragma once

#include <harnessfs/format/formats.hpp>
#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/raft/checkpoint/snapshot_backend.hpp>
#include <harnessfs/raft/core/core.hpp>

#include <cstdint>
#include <optional>
#include <span>

namespace harnessfs::raft::core {

inline constexpr std::uint16_t kRpcVoteRequest = 0x1001;
inline constexpr std::uint16_t kRpcVoteResponse = 0x1002;
inline constexpr std::uint16_t kRpcAppendRequest = 0x1003;
inline constexpr std::uint16_t kRpcAppendResponse = 0x1004;
inline constexpr std::uint16_t kRpcReadIndexRequest = 0x1005;
inline constexpr std::uint16_t kRpcReadIndexResponse = 0x1006;
inline constexpr std::uint16_t kRpcInstallSnapshotRequest = 0x1007;
inline constexpr std::uint16_t kRpcInstallSnapshotResponse = 0x1008;
inline constexpr std::uint16_t kRpcCertifyQcRequest = 0x1009;
inline constexpr std::uint16_t kRpcCertifyQcResponse = 0x100A;

struct RpcVoteRequest {
  bool pre_vote{false};
  VoteRequest request;
};

struct RpcVoteResponse {
  bool pre_vote{false};
  VoteResponse response;
};

struct RpcReadIndexRequest {
  Term term{};
  NodeId leader_id{};
  std::uint64_t read_sequence{};
};

struct RpcReadIndexResponse {
  Term term{};
  NodeId voter_id{};
  std::uint64_t read_sequence{};
  bool ok{false};
};

struct RpcInstallSnapshotRequest {
  Term term{};
  NodeId leader_id{};
  checkpoint::SnapshotChunk chunk;
  Bytes membership_binary;
  std::uint64_t signer_key_epoch{};
  format::Signature512 sender_sig{};
  std::optional<format::QuorumCertV21> membership_cert;
  RpcInstallSnapshotRequest() = default;
  RpcInstallSnapshotRequest(Term t, NodeId ldr, checkpoint::SnapshotChunk ch, Bytes mb,
                            std::uint64_t ke = 0, format::Signature512 sig = {},
                            std::optional<format::QuorumCertV21> mc = std::nullopt)
      : term(t), leader_id(ldr), chunk(std::move(ch)), membership_binary(std::move(mb)),
        signer_key_epoch(ke), sender_sig(sig), membership_cert(std::move(mc)) {}
};

struct RpcInstallSnapshotResponse {
  Term term{};
  NodeId voter_id{};
  std::uint64_t accepted_offset{};
  bool accepted{false};
  bool done{false};
};

struct RpcCertifyQcRequest {
  Term term{};
  format::QuorumCertV21 cert;
};

struct RpcCertifyQcResponse {
  Term term{};
  bool granted{false};
  format::QuorumCertSignerEntry signer;
};

[[nodiscard]] Bytes encode_rpc_vote_request(const RpcVoteRequest& msg);
[[nodiscard]] Result<RpcVoteRequest> decode_rpc_vote_request(std::span<const std::uint8_t> in);
[[nodiscard]] Bytes encode_rpc_vote_response(const RpcVoteResponse& msg);
[[nodiscard]] Result<RpcVoteResponse> decode_rpc_vote_response(std::span<const std::uint8_t> in);
[[nodiscard]] Bytes encode_rpc_append_request(const AppendRequest& msg, const format::QuorumCertV21* cert = nullptr);
[[nodiscard]] Result<AppendRequest> decode_rpc_append_request(std::span<const std::uint8_t> in);
[[nodiscard]] Result<std::pair<AppendRequest, std::optional<format::QuorumCertV21>>> decode_rpc_append_request_with_cert(std::span<const std::uint8_t> in);
[[nodiscard]] Bytes encode_rpc_append_response(const AppendResponse& msg, const format::QuorumCertSignerEntry* sig = nullptr);
[[nodiscard]] Result<AppendResponse> decode_rpc_append_response(std::span<const std::uint8_t> in);
[[nodiscard]] Result<std::pair<AppendResponse, std::optional<format::QuorumCertSignerEntry>>> decode_rpc_append_response_with_sig(std::span<const std::uint8_t> in);
[[nodiscard]] Bytes encode_rpc_read_index_request(const RpcReadIndexRequest& msg);
[[nodiscard]] Result<RpcReadIndexRequest> decode_rpc_read_index_request(std::span<const std::uint8_t> in);
[[nodiscard]] Bytes encode_rpc_read_index_response(const RpcReadIndexResponse& msg);
[[nodiscard]] Result<RpcReadIndexResponse> decode_rpc_read_index_response(std::span<const std::uint8_t> in);
[[nodiscard]] format::Digest256 install_snapshot_signing_digest(const format::Uuid& cluster_uuid, const RpcInstallSnapshotRequest& msg) noexcept;
[[nodiscard]] Bytes encode_rpc_install_snapshot_request(const RpcInstallSnapshotRequest& msg);
[[nodiscard]] Result<RpcInstallSnapshotRequest> decode_rpc_install_snapshot_request(std::span<const std::uint8_t> in);
[[nodiscard]] Bytes encode_rpc_install_snapshot_response(const RpcInstallSnapshotResponse& msg);
[[nodiscard]] Result<RpcInstallSnapshotResponse> decode_rpc_install_snapshot_response(std::span<const std::uint8_t> in);
[[nodiscard]] Result<Bytes> encode_rpc_certify_qc_request(const RpcCertifyQcRequest& msg);
[[nodiscard]] Result<RpcCertifyQcRequest> decode_rpc_certify_qc_request(std::span<const std::uint8_t> in);
[[nodiscard]] Bytes encode_rpc_certify_qc_response(const RpcCertifyQcResponse& msg);
[[nodiscard]] Result<RpcCertifyQcResponse> decode_rpc_certify_qc_response(std::span<const std::uint8_t> in);
[[nodiscard]] Result<Bytes> wrap_raft_wire_envelope(const format::Uuid& cluster_uuid, const format::Uuid& peer_uuid,
    const format::Uuid& request_uuid, std::uint64_t sequence, std::uint16_t rpc_type, std::span<const std::uint8_t> body);
[[nodiscard]] Result<std::pair<std::uint16_t, Bytes>> unwrap_raft_wire_envelope(
    std::span<const std::uint8_t> frame, std::uint64_t supported_features = format::kCommunityV2FullMask,
    const format::Uuid* expected_cluster_uuid = nullptr);

}  // namespace harnessfs::raft::core