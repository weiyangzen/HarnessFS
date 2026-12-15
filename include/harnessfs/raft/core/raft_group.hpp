#pragma once

#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <harnessfs/platform/ports/rpc_transport_port.hpp>
#include <harnessfs/raft/checkpoint/checkpoint.hpp>
#include <harnessfs/raft/checkpoint/snapshot_backend.hpp>
#include <harnessfs/raft/core/core.hpp>
#include <harnessfs/raft/core/raft_clock.hpp>
#include <harnessfs/raft/core/raft_rpc.hpp>
#include <harnessfs/raft/membership/membership.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::raft::core {

struct PeerEndpoint {
  NodeId node_id{};
  platform::ports::Uuid peer_uuid{};
};

struct RaftGroupConfig {
  platform::ports::AuthorityScope scope{};
  NodeId self_id{};
  platform::ports::Uuid self_peer_uuid{};
  std::vector<PeerEndpoint> peers;
  std::optional<membership::VoterSet> initial_voters;
  std::filesystem::path state_dir;
  platform::crypto::Ed25519KeyPair signing_key{};
  std::uint64_t key_epoch{1};
  std::vector<format::QuorumVoterKey> voter_keys;
  bool edition_five_voter_admitted{false};
  std::uint64_t election_timeout_ns{kElectionTimeoutMinNs};
  std::uint64_t lease_duration_ns{300'000'000ULL};
  std::uint64_t max_snapshot_bytes_per_sec{4ULL * 1024ULL * 1024ULL};
  std::size_t snapshot_chunk_bytes{65536U};
  std::uint64_t compaction_threshold_entries{0};
  ClockFn clock{boottime_now_ns};
  platform::ports::RpcTransportPort* transport{nullptr};
  platform::ports::MetadataStateMachinePort* state_machine{nullptr};
  std::shared_ptr<checkpoint::StateMachineSnapshotBackend> snapshot_backend;
  std::function<void(const LogEntry&)> on_apply;
};

class RaftGroup final : public platform::ports::RaftLogPort,
                        public platform::ports::RpcCompletionSink {
 public:
  [[nodiscard]] static platform::ports::Result<std::unique_ptr<RaftGroup>> open(RaftGroupConfig config);
  ~RaftGroup() override;
  RaftGroup(const RaftGroup&) = delete;
  RaftGroup& operator=(const RaftGroup&) = delete;

  // QuorumProver / RaftLogPort overrides
  [[nodiscard]] platform::ports::Status verify_read_barrier(const platform::ports::AuthorityScope& scope, std::uint64_t now_boottime_ns) const override;
  [[nodiscard]] platform::ports::Status verify_quorum_proof(const platform::ports::QuorumProof& proof, std::uint64_t now_boottime_ns) const override;
  [[nodiscard]] bool is_leader(const platform::ports::AuthorityScope& scope) const noexcept override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftProposeResult> propose(const platform::ports::RaftProposeRequest& request) override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftProgressSnapshot> current_progress(const platform::ports::AuthorityScope& scope) const override;
  [[nodiscard]] platform::ports::RaftLogIndex last_applied_index(const platform::ports::AuthorityScope& scope) const noexcept override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftLogIndex> submit_trust_command(const platform::ports::AuthorityScope& scope, std::span<const platform::ports::Byte> command_bytes) override;
  [[nodiscard]] platform::ports::Result<platform::ports::RaftLogIndex> submit_joint_config(const platform::ports::AuthorityScope& scope, std::span<const platform::ports::Byte> joint_config_bytes) override;
  [[nodiscard]] platform::ports::Result<format::QuorumCertV21> certify_quorum_cert(const platform::ports::AuthorityScope& scope, const format::QuorumCertV21& template_cert) override;

  // RpcCompletionSink override & inbound RPC dispatch
  void on_rpc_completion(platform::ports::RpcCompletion completion) noexcept override;
  [[nodiscard]] Result<Bytes> handle_incoming_rpc(std::uint16_t rpc_type, std::span<const std::uint8_t> payload, std::uint64_t now_ns);
  [[nodiscard]] Result<Bytes> handle_incoming_wire_frame(std::span<const std::uint8_t> frame, std::uint64_t now_ns);

  // Periodic tick & replication driver
  void tick(std::uint64_t now_ns);
  void start_election_or_prevote(std::uint64_t now_ns);
  void invalidate_lease(std::uint64_t now_ns) noexcept;
  [[nodiscard]] platform::ports::Status trigger_read_index(std::uint64_t now_ns);
  [[nodiscard]] platform::ports::Status compact_log(LogIndex compact_through);
  [[nodiscard]] platform::ports::Result<LogIndex> propose_batch(const std::vector<Bytes>& commands);
  [[nodiscard]] platform::ports::Status propose_joint_replacement(const membership::VoterSet& replacement);

  // State inspection for diagnostics & deterministic tests
  [[nodiscard]] NodeId self_id() const noexcept;
  [[nodiscard]] platform::ports::RaftRole role() const noexcept;
  [[nodiscard]] Term current_term() const noexcept;
  [[nodiscard]] std::optional<NodeId> voted_for() const noexcept;
  [[nodiscard]] LogIndex commit_index() const noexcept;
  [[nodiscard]] LogIndex last_index() const noexcept;
  [[nodiscard]] LogIndex base_index() const noexcept;
  [[nodiscard]] bool lease_valid(std::uint64_t now_ns) const noexcept;
  [[nodiscard]] std::uint64_t lease_deadline_ns() const noexcept;
  [[nodiscard]] std::uint64_t last_leader_contact_ns() const noexcept;
  [[nodiscard]] platform::ports::QuorumProof current_quorum_proof() const noexcept;
  [[nodiscard]] membership::Membership membership() const;
  [[nodiscard]] std::uint64_t wal_file_size() const noexcept;
  [[nodiscard]] std::uint64_t snapshot_bytes_sent() const noexcept;
  [[nodiscard]] std::uint64_t control_rpcs_sent() const noexcept;

 private:
  struct PeerProgress {
    NodeId node_id{};
    platform::ports::Uuid peer_uuid{};
    LogIndex next_index{1};
    LogIndex match_index{0};
    bool pre_vote_granted{false};
    bool vote_granted{false};
    std::uint64_t last_ack_ns{0};
    bool snapshot_inflight{false};
    std::uint64_t snapshot_offset{0};
    std::uint64_t last_read_ack_seq{0};
  };

  struct Impl;
  explicit RaftGroup(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::raft::core