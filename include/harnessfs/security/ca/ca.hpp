#pragma once

#include "harnessfs/format/codec.hpp"
#include "harnessfs/format/v2.hpp"
#include "harnessfs/platform/ports/raft_log_port.hpp"
#include "harnessfs/platform/ports/rpc_transport_port.hpp"
#include "harnessfs/rpc/tls/tls.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace harnessfs::security::ca {

using Identity = rpc::tls::Identity;
using Fingerprint = std::array<std::uint8_t, 32>;
using CertificateSerial = std::vector<std::uint8_t>;
using Bytes = platform::ports::Bytes;
using LogIndex = platform::ports::RaftLogIndex;
using LogTerm = platform::ports::RaftTerm;

inline constexpr std::string_view kClusterSecurityColumnFamily =
    "cf_cluster_security";
inline constexpr std::string_view kTrustSnapshotStorageKey =
    "trust_snapshot";

struct Authority {
  std::uint64_t generation{};
  Fingerprint fingerprint{};

  friend constexpr bool operator==(const Authority&, const Authority&) =
      default;
};

struct RetiringAuthority {
  Authority authority;
  // The activation timestamp and rejection boundary are both committed plan
  // facts, retained so every consumer can independently verify overlap bounds.
  std::uint64_t activated_at_unix_seconds{};
  // The old authority is accepted strictly before this committed boundary.
  std::uint64_t accepted_before_unix_seconds{};

  friend constexpr bool operator==(const RetiringAuthority&,
                                   const RetiringAuthority&) = default;
};

// Complete cluster trust state replicated via Raft and persisted in
// RocksDB cf_cluster_security.
struct TrustSnapshot {
  Identity cluster_id{};
  Authority active_authority;
  std::optional<RetiringAuthority> retiring_authority;
  std::uint64_t maximum_certificate_lifetime_seconds{};
  std::uint64_t maximum_rotation_overlap_seconds{};
  LogIndex commit_index{};
  std::vector<Fingerprint> revoked_issuers{};
  std::vector<CertificateSerial> revoked_serials{};
  std::vector<std::string> trusted_ca_pems{};
  std::vector<std::string> crl_pems{};

  friend bool operator==(const TrustSnapshot&,
                         const TrustSnapshot&) = default;
};

[[nodiscard]] bool valid(const Authority& authority) noexcept;
[[nodiscard]] bool valid(const TrustSnapshot& snapshot) noexcept;

enum class CertificateEncoding : std::uint8_t {
  der = 1,
  pem = 2,
};

struct X509VerificationInput {
  std::vector<std::uint8_t> certificate_bytes{};
  CertificateEncoding encoding{CertificateEncoding::der};
  std::vector<std::vector<std::uint8_t>> intermediate_certificates{};
  std::vector<std::vector<std::uint8_t>> trust_anchors{};
  std::vector<std::vector<std::uint8_t>> crls{};
  rpc::tls::PeerPurpose expected_purpose{rpc::tls::PeerPurpose::rpc_client};
};

// Cryptographic and parsed certificate evidence. Policy verification always
// validates the underlying X.509 certificate via OpenSSL 3 X509_STORE_CTX;
// there is no caller-supplied boolean bypass.
struct CertificateEvidence {
  std::vector<std::uint8_t> certificate_bytes{};
  CertificateEncoding encoding{CertificateEncoding::der};
  std::vector<std::vector<std::uint8_t>> intermediate_certificates{};
  std::vector<std::vector<std::uint8_t>> trust_anchors{};
  std::vector<std::vector<std::uint8_t>> crls{};
  rpc::tls::PeerPurpose expected_purpose{rpc::tls::PeerPurpose::rpc_client};

  Identity cluster_id{};
  Identity subject_id{};
  CertificateSerial serial{};
  Authority issuer{};
  rpc::tls::ExtendedKeyUsage usages{rpc::tls::ExtendedKeyUsage::none};
  std::uint64_t not_before_unix_seconds{};
  std::uint64_t not_after_unix_seconds{};
};

enum class CertificateErrc {
  none = 0,
  invalid_trust_snapshot,
  certificate_absent,
  certificate_chain_unverified,
  malformed_certificate,
  wrong_cluster,
  certificate_not_yet_valid,
  certificate_expired,
  certificate_lifetime_too_long,
  untrusted_authority,
  retired_authority,
  wrong_extended_key_usage,
  revoked_certificate,
};

[[nodiscard]] constexpr std::string_view to_string(
    CertificateErrc error) noexcept {
  switch (error) {
    case CertificateErrc::none:
      return "none";
    case CertificateErrc::invalid_trust_snapshot:
      return "invalid_trust_snapshot";
    case CertificateErrc::certificate_absent:
      return "certificate_absent";
    case CertificateErrc::certificate_chain_unverified:
      return "certificate_chain_unverified";
    case CertificateErrc::malformed_certificate:
      return "malformed_certificate";
    case CertificateErrc::wrong_cluster:
      return "wrong_cluster";
    case CertificateErrc::certificate_not_yet_valid:
      return "certificate_not_yet_valid";
    case CertificateErrc::certificate_expired:
      return "certificate_expired";
    case CertificateErrc::certificate_lifetime_too_long:
      return "certificate_lifetime_too_long";
    case CertificateErrc::untrusted_authority:
      return "untrusted_authority";
    case CertificateErrc::retired_authority:
      return "retired_authority";
    case CertificateErrc::wrong_extended_key_usage:
      return "wrong_extended_key_usage";
    case CertificateErrc::revoked_certificate:
      return "revoked_certificate";
  }
  return "unknown";
}

struct CertificateStatus {
  CertificateErrc code{CertificateErrc::none};
  [[nodiscard]] explicit operator bool() const noexcept {
    return code == CertificateErrc::none;
  }
};

struct X509VerificationResult {
  CertificateStatus status{};
  std::optional<CertificateEvidence> evidence{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(status) && evidence.has_value();
  }
};

// Cryptographically verifies an X.509 DER or PEM certificate via OpenSSL 3
// X509_STORE / X509_STORE_CTX (including CRLs, EKU, SAN URI, validity,
// lifetime cap, 32-byte CA SHA-256 fingerprint pinning, and revocations).
[[nodiscard]] X509VerificationResult verify_x509(
    const TrustSnapshot& snapshot,
    const X509VerificationInput& input,
    std::uint64_t now_unix_seconds) noexcept;

// Re-verifies cryptographic X.509 chain, CRLs, EKU, and policy bounds, returning
// the verified CertificateEvidence when valid.
[[nodiscard]] X509VerificationResult verify_certificate_evidence(
    const TrustSnapshot& snapshot,
    const CertificateEvidence& certificate,
    std::uint64_t now_unix_seconds) noexcept;

// Re-verifies cryptographic X.509 chain, CRLs, EKU, and policy bounds.
[[nodiscard]] CertificateStatus verify_certificate(
    const TrustSnapshot& snapshot,
    const CertificateEvidence& certificate,
    std::uint64_t now_unix_seconds) noexcept;

struct BootstrapCommand {
  Identity cluster_id{};
  Authority authority;
  std::uint64_t maximum_certificate_lifetime_seconds{};
  std::uint64_t maximum_rotation_overlap_seconds{};

  friend constexpr bool operator==(const BootstrapCommand&,
                                   const BootstrapCommand&) = default;
};

struct RotateCommand {
  Identity cluster_id{};
  std::uint64_t expected_active_generation{};
  Authority next_authority;
  // Both timestamps are leader-selected plan facts committed in the command.
  // Their difference is checked against maximum_rotation_overlap_seconds
  // unless emergency is true.
  std::uint64_t activated_at_unix_seconds{};
  std::uint64_t old_accepted_before_unix_seconds{};
  bool emergency{false};

  friend constexpr bool operator==(const RotateCommand&,
                                   const RotateCommand&) = default;
};

struct RetireCommand {
  Identity cluster_id{};
  std::uint64_t expected_active_generation{};
  std::uint64_t retiring_generation{};
  // A retirement command is invalid unless this committed plan timestamp is
  // at or beyond the overlap boundary established by RotateCommand.
  std::uint64_t effective_at_unix_seconds{};

  friend constexpr bool operator==(const RetireCommand&,
                                   const RetireCommand&) = default;
};

struct RevokeIssuerCommand {
  Identity cluster_id{};
  Fingerprint issuer_fingerprint{};

  friend constexpr bool operator==(const RevokeIssuerCommand&,
                                   const RevokeIssuerCommand&) = default;
};

struct RevokeSerialCommand {
  Identity cluster_id{};
  CertificateSerial serial{};

  friend bool operator==(const RevokeSerialCommand&,
                         const RevokeSerialCommand&) = default;
};

using Command = std::variant<BootstrapCommand, RotateCommand, RetireCommand,
                             RevokeIssuerCommand, RevokeSerialCommand>;

[[nodiscard]] Bytes encode_command(const Command& command);

[[nodiscard]] format::Result<Bytes> encode_hfsc_command(
    const Command& command,
    const platform::ports::AuthorityScope& scope,
    const platform::ports::Uuid& client_uuid,
    std::uint64_t session_epoch,
    std::uint64_t request_sequence);

struct CommittedEntry {
  LogIndex index{};
  LogTerm term{};
  Bytes command{};
};

struct ClusterSecurityRecord {
  TrustSnapshot snapshot{};
  LogIndex last_applied_index{};

  friend bool operator==(const ClusterSecurityRecord&,
                         const ClusterSecurityRecord&) = default;
};

[[nodiscard]] Bytes encode_cluster_security_state(
    const TrustSnapshot& snapshot, LogIndex last_applied_index);

[[nodiscard]] format::Result<ClusterSecurityRecord>
decode_cluster_security_state(std::span<const std::uint8_t> encoded);

enum class StateErrc {
  none = 0,
  uncommitted_entry,
  stale_entry,
  malformed_command,
  invalid_command,
  not_bootstrapped,
  already_bootstrapped,
  wrong_cluster,
  authority_generation_mismatch,
  rotation_in_progress,
  no_rotation_in_progress,
  overlap_out_of_bounds,
};

[[nodiscard]] constexpr std::string_view to_string(StateErrc error) noexcept {
  switch (error) {
    case StateErrc::none:
      return "none";
    case StateErrc::uncommitted_entry:
      return "uncommitted_entry";
    case StateErrc::stale_entry:
      return "stale_entry";
    case StateErrc::malformed_command:
      return "malformed_command";
    case StateErrc::invalid_command:
      return "invalid_command";
    case StateErrc::not_bootstrapped:
      return "not_bootstrapped";
    case StateErrc::already_bootstrapped:
      return "already_bootstrapped";
    case StateErrc::wrong_cluster:
      return "wrong_cluster";
    case StateErrc::authority_generation_mismatch:
      return "authority_generation_mismatch";
    case StateErrc::rotation_in_progress:
      return "rotation_in_progress";
    case StateErrc::no_rotation_in_progress:
      return "no_rotation_in_progress";
    case StateErrc::overlap_out_of_bounds:
      return "overlap_out_of_bounds";
  }
  return "unknown";
}

struct StateStatus {
  StateErrc code{StateErrc::none};
  [[nodiscard]] explicit operator bool() const noexcept {
    return code == StateErrc::none;
  }
};

// Deterministic Raft state machine for cluster trust. Callers must pass the
// durable Raft commit index alongside an entry: proposals cannot mutate trust.
// Failed entries are atomic and never advance last_applied_index().
class StateMachine final {
 public:
  StateMachine();
  ~StateMachine();
  StateMachine(StateMachine&&) noexcept;
  StateMachine& operator=(StateMachine&&) noexcept;
  StateMachine(const StateMachine&) = delete;
  StateMachine& operator=(const StateMachine&) = delete;

  [[nodiscard]] StateStatus apply_committed(
      const CommittedEntry& entry, LogIndex durable_commit_index);
  [[nodiscard]] StateStatus apply_committed(
      const format::RaftCommandV2& hfsc_command,
      LogIndex index,
      LogTerm term,
      LogIndex durable_commit_index);

  [[nodiscard]] std::optional<TrustSnapshot> snapshot() const;
  [[nodiscard]] std::optional<rpc::tls::AuthenticationPolicy>
  authentication_policy() const;
  [[nodiscard]] LogIndex last_applied_index() const noexcept;

  [[nodiscard]] std::optional<Bytes> encode_persisted_state() const;
  [[nodiscard]] StateStatus restore_persisted_state(
      std::span<const std::uint8_t> encoded);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

struct RotationCoordinatorConfig {
  platform::ports::AuthorityScope scope{};
  platform::ports::Uuid client_uuid{};
  std::uint64_t session_epoch{1};
  std::function<void(const rpc::tls::AuthenticationPolicy&)>
      on_policy_committed{};
};

struct RotationOutcome {
  LogIndex committed_index{};
  LogTerm term{};
  rpc::tls::AuthenticationPolicy policy{};
  std::vector<Fingerprint> revoked_issuers{};
};

// Coordinates Raft-replicated CA lifecycle operations (HFSC rotate_ca=23 and
// revoke_issuer=24) over PLT-011 RaftLogPort and RpcTransportPort, enforcing
// immediate active-socket teardown on emergency CA compromise rotation.
class CaRotationCoordinator final {
 public:
  CaRotationCoordinator(platform::ports::RaftLogPort& raft_log,
                        StateMachine& state_machine,
                        RotationCoordinatorConfig config,
                        platform::ports::RpcTransportPort* transport = nullptr);

  [[nodiscard]] platform::ports::Result<RotationOutcome> bootstrap(
      const BootstrapCommand& command);
  [[nodiscard]] platform::ports::Result<RotationOutcome> rotate(
      const RotateCommand& command);
  [[nodiscard]] platform::ports::Result<RotationOutcome> retire(
      const RetireCommand& command);
  [[nodiscard]] platform::ports::Result<RotationOutcome> revoke_issuer(
      const RevokeIssuerCommand& command);
  [[nodiscard]] platform::ports::Result<RotationOutcome> revoke_serial(
      const RevokeSerialCommand& command);

 private:
  platform::ports::Result<RotationOutcome> execute(const Command& command,
                                                   std::uint16_t opcode);

  platform::ports::RaftLogPort& raft_log_;
  StateMachine& state_machine_;
  RotationCoordinatorConfig config_;
  platform::ports::RpcTransportPort* transport_{nullptr};
  std::atomic<std::uint64_t> next_sequence_{1};
  std::mutex execute_mutex_;
};

}  // namespace harnessfs::security::ca
