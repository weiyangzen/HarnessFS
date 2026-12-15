#pragma once

#include <harnessfs/platform/ports/port_types.hpp>

#include <cstdint>
#include <span>

namespace harnessfs::platform::ports {

using RaftNodeId = std::uint64_t;
using RaftTerm = std::uint64_t;
using RaftLogIndex = std::uint64_t;

enum class RaftRole : std::uint8_t {
  follower = 1,
  pre_candidate = 2,
  candidate = 3,
  leader = 4,
};

struct QuorumProof {
  AuthorityScope scope{};
  RaftTerm term{};
  RaftLogIndex commit_index{};
  std::uint64_t config_epoch{};
  std::uint16_t voter_count{};
  std::uint16_t acks{};
  std::uint64_t lease_deadline_boottime_ns{};

  friend bool operator==(const QuorumProof&, const QuorumProof&) = default;
};

struct RaftProgressSnapshot {
  AuthorityScope scope{};
  RaftRole role{RaftRole::follower};
  RaftTerm current_term{};
  RaftLogIndex commit_index{};
  RaftLogIndex last_applied{};
  RaftNodeId leader_id{};
  bool lease_valid{false};

  friend bool operator==(const RaftProgressSnapshot&,
                         const RaftProgressSnapshot&) = default;
};

struct RaftProposeRequest {
  AuthorityScope scope{};
  Uuid client_uuid{};
  std::uint64_t session_epoch{};
  std::uint64_t request_sequence{};
  std::uint16_t opcode{};
  std::uint64_t required_features{};
  Bytes body{};

  friend bool operator==(const RaftProposeRequest&,
                         const RaftProposeRequest&) = default;
};

struct RaftProposeResult {
  RaftLogIndex committed_index{};
  RaftTerm term{};
  Bytes result_bytes{};

  friend bool operator==(const RaftProposeResult&,
                         const RaftProposeResult&) = default;
};

[[nodiscard]] Status validate_quorum_proof(
    const QuorumProof& proof, std::uint64_t now_boottime_ns) noexcept;

class QuorumProver {
 public:
  virtual ~QuorumProver() = default;

  [[nodiscard]] virtual Status verify_read_barrier(
      const AuthorityScope& scope,
      std::uint64_t now_boottime_ns) const = 0;
  [[nodiscard]] virtual Status verify_quorum_proof(
      const QuorumProof& proof, std::uint64_t now_boottime_ns) const = 0;
  [[nodiscard]] virtual bool is_leader(
      const AuthorityScope& scope) const noexcept = 0;
};

class RaftLogPort : public QuorumProver {
 public:
  ~RaftLogPort() override = default;

  [[nodiscard]] virtual Result<RaftProposeResult> propose(
      const RaftProposeRequest& request) = 0;
  [[nodiscard]] virtual Result<RaftProgressSnapshot> current_progress(
      const AuthorityScope& scope) const = 0;
  [[nodiscard]] virtual RaftLogIndex last_applied_index(
      const AuthorityScope& scope) const noexcept = 0;
  [[nodiscard]] virtual Result<RaftLogIndex> submit_trust_command(
      const AuthorityScope& scope, std::span<const Byte> command_bytes) = 0;
  [[nodiscard]] virtual Result<RaftLogIndex> submit_joint_config(
      const AuthorityScope& scope,
      std::span<const Byte> joint_config_bytes) = 0;
  [[nodiscard]] virtual Result<format::QuorumCertV21> certify_quorum_cert(
      const AuthorityScope& scope,
      const format::QuorumCertV21& template_cert) = 0;
};

using CertifiedAuthorityPort = RaftLogPort;

}  // namespace harnessfs::platform::ports
