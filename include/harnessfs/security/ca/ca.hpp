#pragma once

#include "harnessfs/raft/core/core.hpp"
#include "harnessfs/rpc/tls/tls.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <variant>

namespace harnessfs::security::ca {

using Identity = rpc::tls::Identity;
using Fingerprint = std::array<std::uint8_t, 32>;
using CertificateSerial = std::array<std::uint8_t, 16>;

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

// This is the complete trust input installed from committed Raft state. The
// TLS implementation may use the fingerprints to build its trust store; the
// application gate must additionally enforce accepted_before on every request.
struct TrustSnapshot {
  Identity cluster_id{};
  Authority active_authority;
  std::optional<RetiringAuthority> retiring_authority;
  std::uint64_t maximum_certificate_lifetime_seconds{};
  std::uint64_t maximum_rotation_overlap_seconds{};
  raft::core::LogIndex commit_index{};

  friend constexpr bool operator==(const TrustSnapshot&,
                                   const TrustSnapshot&) = default;
};

[[nodiscard]] bool valid(const Authority& authority) noexcept;
[[nodiscard]] bool valid(const TrustSnapshot& snapshot) noexcept;

// Parsed, cryptographically checked facts supplied by the reviewed TLS
// library. This layer owns policy validation, not ASN.1 or signature parsing.
struct CertificateEvidence {
  bool presented{};
  bool chain_verified{};
  Identity cluster_id{};
  Identity subject_id{};
  CertificateSerial serial{};
  Authority issuer;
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
  }
  return "unknown";
}

struct CertificateStatus {
  CertificateErrc code{CertificateErrc::none};
  [[nodiscard]] explicit operator bool() const noexcept {
    return code == CertificateErrc::none;
  }
};

// Verifies all certificate policy before a subject can reach identity mapping.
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
  // Their difference is checked against maximum_rotation_overlap_seconds.
  std::uint64_t activated_at_unix_seconds{};
  std::uint64_t old_accepted_before_unix_seconds{};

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

using Command =
    std::variant<BootstrapCommand, RotateCommand, RetireCommand>;

[[nodiscard]] raft::core::Bytes encode_command(const Command& command);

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
      const raft::core::LogEntry& entry,
      raft::core::LogIndex durable_commit_index);
  [[nodiscard]] std::optional<TrustSnapshot> snapshot() const;
  [[nodiscard]] std::optional<rpc::tls::AuthenticationPolicy>
  authentication_policy() const;
  [[nodiscard]] raft::core::LogIndex last_applied_index() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::security::ca
