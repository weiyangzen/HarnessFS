#pragma once

#include "harnessfs/rpc/frame/frame.hpp"
#include "harnessfs/rpc/service/service.hpp"
#include "harnessfs/rpc/version/version.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <shared_mutex>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::rpc::tls {

using Identity = std::array<std::uint8_t, 16>;

enum class TransportSecurity {
  plaintext = 0,
  tls,
};

enum class TlsVersion {
  unknown = 0,
  tls_1_0,
  tls_1_1,
  tls_1_2,
  tls_1_3,
};

enum class PeerPurpose : std::uint8_t {
  rpc_client = 1,
  rpc_server = 2,
};

enum class ExtendedKeyUsage : std::uint8_t {
  none = 0,
  client_auth = 1U << 0U,
  server_auth = 1U << 1U,
};

constexpr ExtendedKeyUsage operator|(ExtendedKeyUsage left,
                                     ExtendedKeyUsage right) noexcept {
  return static_cast<ExtendedKeyUsage>(static_cast<std::uint8_t>(left) |
                                      static_cast<std::uint8_t>(right));
}

[[nodiscard]] constexpr bool has_usage(ExtendedKeyUsage usages,
                                       ExtendedKeyUsage required) noexcept {
  return (static_cast<std::uint8_t>(usages) &
          static_cast<std::uint8_t>(required)) != 0;
}

// These are authenticated facts obtained from the reviewed TLS library API.
// Certificate parsing and cryptographic chain validation do not belong here.
struct PeerCertificate {
  bool presented{};
  bool chain_verified{};
  Identity cluster_id{};
  Identity node_id{};
  ExtendedKeyUsage usages{ExtendedKeyUsage::none};
  std::uint64_t not_before_unix_seconds{};
  std::uint64_t not_after_unix_seconds{};
  std::uint64_t issuer_generation{};
  std::array<std::uint8_t, 32> issuer_fingerprint{};
  std::vector<std::uint8_t> serial{};
};

struct HandshakeEvidence {
  TransportSecurity transport{TransportSecurity::plaintext};
  TlsVersion tls_version{TlsVersion::unknown};
  bool handshake_complete{};
  bool mutual_authentication{};
  PeerCertificate peer_certificate{};
  std::optional<version::Version> negotiated_rpc_version;
  std::string negotiated_alpn;
};

struct RetiringAuthority {
  std::uint64_t generation{};
  // A credential from this authority is rejected at and after this committed
  // wall-clock boundary.
  std::uint64_t accepted_before_unix_seconds{};
  std::array<std::uint8_t, 32> issuer_fingerprint{};

  friend constexpr bool operator==(const RetiringAuthority&,
                                   const RetiringAuthority&) = default;
};

// A snapshot of the CA state committed through Raft. commit_index is monotonic
// and prevents an older trust snapshot from being installed over a newer one.
struct AuthenticationPolicy {
  Identity cluster_id{};
  std::uint64_t active_authority_generation{};
  std::optional<RetiringAuthority> retiring_authority;
  std::uint64_t maximum_certificate_lifetime_seconds{};
  std::uint64_t commit_index{};
  std::array<std::uint8_t, 32> active_issuer_fingerprint{};
  std::vector<std::array<std::uint8_t, 32>> revoked_issuers{};
  std::vector<std::vector<std::uint8_t>> revoked_serials{};

  friend bool operator==(const AuthenticationPolicy&,
                         const AuthenticationPolicy&) = default;
};

enum class AuthErrc {
  none = 0,
  invalid_policy,
  insecure_transport,
  handshake_incomplete,
  tls_version_not_1_3,
  mutual_authentication_required,
  certificate_absent,
  certificate_chain_unverified,
  invalid_certificate_identity,
  wrong_cluster,
  wrong_extended_key_usage,
  certificate_not_yet_valid,
  certificate_expired,
  certificate_lifetime_too_long,
  untrusted_certificate_authority,
  retired_certificate_authority,
  no_common_protocol,
  missing_protocol_binding,
  protocol_binding_mismatch,
  stale_policy,
  revoked_certificate,
  not_authenticated,
};

[[nodiscard]] constexpr std::string_view to_string(AuthErrc error) noexcept {
  switch (error) {
    case AuthErrc::none:
      return "none";
    case AuthErrc::invalid_policy:
      return "invalid_policy";
    case AuthErrc::insecure_transport:
      return "insecure_transport";
    case AuthErrc::handshake_incomplete:
      return "handshake_incomplete";
    case AuthErrc::tls_version_not_1_3:
      return "tls_version_not_1_3";
    case AuthErrc::mutual_authentication_required:
      return "mutual_authentication_required";
    case AuthErrc::certificate_absent:
      return "certificate_absent";
    case AuthErrc::certificate_chain_unverified:
      return "certificate_chain_unverified";
    case AuthErrc::invalid_certificate_identity:
      return "invalid_certificate_identity";
    case AuthErrc::wrong_cluster:
      return "wrong_cluster";
    case AuthErrc::wrong_extended_key_usage:
      return "wrong_extended_key_usage";
    case AuthErrc::certificate_not_yet_valid:
      return "certificate_not_yet_valid";
    case AuthErrc::certificate_expired:
      return "certificate_expired";
    case AuthErrc::certificate_lifetime_too_long:
      return "certificate_lifetime_too_long";
    case AuthErrc::untrusted_certificate_authority:
      return "untrusted_certificate_authority";
    case AuthErrc::retired_certificate_authority:
      return "retired_certificate_authority";
    case AuthErrc::no_common_protocol:
      return "no_common_protocol";
    case AuthErrc::missing_protocol_binding:
      return "missing_protocol_binding";
    case AuthErrc::protocol_binding_mismatch:
      return "protocol_binding_mismatch";
    case AuthErrc::stale_policy:
      return "stale_policy";
    case AuthErrc::revoked_certificate:
      return "revoked_certificate";
    case AuthErrc::not_authenticated:
      return "not_authenticated";
  }
  return "unknown";
}

struct AuthError {
  AuthErrc code{AuthErrc::none};
};

struct AuthenticatedPeer {
  Identity node_id{};
  version::Version protocol{};
  std::uint64_t credential_expires_at_unix_seconds{};
  std::uint64_t authority_generation{};
  std::uint64_t policy_commit_index{};
  std::array<std::uint8_t, 32> issuer_fingerprint{};
  std::vector<std::uint8_t> serial{};
};

struct AuthenticationResult {
  std::optional<AuthenticatedPeer> peer;
  AuthError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return peer.has_value();
  }
};

[[nodiscard]] bool valid(const AuthenticationPolicy& policy) noexcept;

// Canonical ALPN identifier. TLS protects the selected ALPN in its handshake
// transcript, binding the application protocol version to this session.
[[nodiscard]] std::string alpn_for(version::Version protocol);

[[nodiscard]] AuthenticationResult authenticate_peer(
    const HandshakeEvidence& evidence,
    const AuthenticationPolicy& policy,
    PeerPurpose expected_peer,
    version::Range local_supported,
    version::Range peer_supported,
    std::uint64_t now_unix_seconds);

class ServerGate;

struct SecureWireResult {
  std::optional<frame::Bytes> bytes;
  AuthError authentication_error{};
  service::ServiceError service_error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return bytes.has_value();
  }
};

class AuthenticatedConnection {
 public:
  AuthenticatedConnection(const AuthenticatedConnection&) = delete;
  AuthenticatedConnection& operator=(const AuthenticatedConnection&) = delete;
  AuthenticatedConnection(AuthenticatedConnection&& other) noexcept;
  AuthenticatedConnection& operator=(AuthenticatedConnection&& other) noexcept;

  [[nodiscard]] const AuthenticatedPeer& peer() const noexcept;
  [[nodiscard]] SecureWireResult dispatch(
      std::span<const frame::Byte> request,
      std::uint64_t now_unix_nanos,
      std::stop_token stop = {}) const;

 private:
  friend class ServerGate;

  AuthenticatedConnection(ServerGate& gate,
                          HandshakeEvidence evidence,
                          version::Range peer_supported,
                          AuthenticatedPeer peer);

  ServerGate* gate_{};
  HandshakeEvidence evidence_;
  version::Range peer_supported_{};
  AuthenticatedPeer peer_{};
};

struct AcceptResult {
  std::optional<AuthenticatedConnection> connection;
  AuthError error{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return connection.has_value();
  }
};

// The only path from an accepted connection to service::Server::dispatch.
// Authentication, expiry, CA retirement, and frame/version binding are checked
// again for every request so long-lived connections fail closed after rotation.
class ServerGate {
 public:
  ServerGate(service::Server& server,
             AuthenticationPolicy policy,
             PeerPurpose expected_peer = PeerPurpose::rpc_client);

  [[nodiscard]] AcceptResult accept(HandshakeEvidence evidence,
                                    version::Range peer_supported,
                                    std::uint64_t now_unix_seconds);

  // Installs only a valid, same-cluster policy with a newer committed index.
  [[nodiscard]] bool commit_policy(AuthenticationPolicy policy);
  void revoke_issuer(const std::array<std::uint8_t, 32>& issuer_fingerprint);
  void revoke_serial(std::span<const std::uint8_t> serial);
  [[nodiscard]] AuthenticationPolicy policy() const;

 private:
  friend class AuthenticatedConnection;

  [[nodiscard]] SecureWireResult dispatch(
      const AuthenticatedConnection& connection,
      std::span<const frame::Byte> request,
      std::uint64_t now_unix_nanos,
      std::stop_token stop) const;

  service::Server& server_;
  PeerPurpose expected_peer_;
  mutable std::shared_mutex policy_mutex_;
  AuthenticationPolicy policy_;
};

}  // namespace harnessfs::rpc::tls
