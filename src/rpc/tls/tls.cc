#include "harnessfs/rpc/tls/tls.hpp"

#include "harnessfs/platform/crypto/types.hpp"

#include <algorithm>
#include <mutex>
#include <utility>

namespace harnessfs::rpc::tls {
namespace {

bool zero_identity(const Identity& identity) noexcept {
  return std::all_of(identity.begin(), identity.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

bool zero_fingerprint(const std::array<std::uint8_t, 32>& fp) noexcept {
  return std::all_of(fp.begin(), fp.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

bool matches_fingerprint(const std::array<std::uint8_t, 32>& lhs,
                         const std::array<std::uint8_t, 32>& rhs) noexcept {
  return platform::crypto::constant_time_equal(lhs, rhs);
}

bool matches_serial(std::span<const std::uint8_t> lhs,
                    std::span<const std::uint8_t> rhs) noexcept {
  return !lhs.empty() && lhs.size() == rhs.size() &&
         platform::crypto::constant_time_equal(lhs, rhs);
}

AuthenticationResult failure(AuthErrc error) {
  return {std::nullopt, {error}};
}

ExtendedKeyUsage required_usage(PeerPurpose purpose) noexcept {
  return purpose == PeerPurpose::rpc_client
             ? ExtendedKeyUsage::client_auth
             : ExtendedKeyUsage::server_auth;
}

SecureWireResult secure_failure(AuthErrc error) {
  return {std::nullopt, {error}, {}};
}

}  // namespace

bool valid(const AuthenticationPolicy& policy) noexcept {
  if (zero_identity(policy.cluster_id) ||
      policy.active_authority_generation == 0 ||
      policy.maximum_certificate_lifetime_seconds == 0 ||
      policy.commit_index == 0) {
    return false;
  }
  if (!policy.retiring_authority) {
    return true;
  }
  return policy.retiring_authority->generation != 0 &&
         policy.retiring_authority->generation !=
             policy.active_authority_generation &&
         policy.retiring_authority->accepted_before_unix_seconds != 0;
}

std::string alpn_for(version::Version protocol) {
  return "harnessfs-rpc/" + std::to_string(protocol.major) + "." +
         std::to_string(protocol.minor);
}

AuthenticationResult authenticate_peer(
    const HandshakeEvidence& evidence,
    const AuthenticationPolicy& policy,
    PeerPurpose expected_peer,
    version::Range local_supported,
    version::Range peer_supported,
    std::uint64_t now_unix_seconds) {
  if (!valid(policy)) {
    return failure(AuthErrc::invalid_policy);
  }
  if (evidence.transport != TransportSecurity::tls) {
    return failure(AuthErrc::insecure_transport);
  }
  if (!evidence.handshake_complete) {
    return failure(AuthErrc::handshake_incomplete);
  }
  if (evidence.tls_version != TlsVersion::tls_1_3) {
    return failure(AuthErrc::tls_version_not_1_3);
  }
  if (!evidence.mutual_authentication) {
    return failure(AuthErrc::mutual_authentication_required);
  }

  const auto& credential = evidence.peer_certificate;
  if (!credential.presented) {
    return failure(AuthErrc::certificate_absent);
  }
  if (!credential.chain_verified) {
    return failure(AuthErrc::certificate_chain_unverified);
  }
  if (zero_identity(credential.cluster_id) || zero_identity(credential.node_id) ||
      credential.issuer_generation == 0 ||
      credential.not_after_unix_seconds <=
          credential.not_before_unix_seconds) {
    return failure(AuthErrc::invalid_certificate_identity);
  }
  if (credential.cluster_id != policy.cluster_id) {
    return failure(AuthErrc::wrong_cluster);
  }
  if (!has_usage(credential.usages, required_usage(expected_peer))) {
    return failure(AuthErrc::wrong_extended_key_usage);
  }
  if (now_unix_seconds < credential.not_before_unix_seconds) {
    return failure(AuthErrc::certificate_not_yet_valid);
  }
  if (now_unix_seconds >= credential.not_after_unix_seconds) {
    return failure(AuthErrc::certificate_expired);
  }
  if (credential.not_after_unix_seconds -
          credential.not_before_unix_seconds >
      policy.maximum_certificate_lifetime_seconds) {
    return failure(AuthErrc::certificate_lifetime_too_long);
  }

  if (credential.issuer_generation !=
      policy.active_authority_generation) {
    if (!policy.retiring_authority ||
        credential.issuer_generation !=
            policy.retiring_authority->generation) {
      return failure(AuthErrc::untrusted_certificate_authority);
    }
    if (!zero_fingerprint(policy.retiring_authority->issuer_fingerprint) &&
        !matches_fingerprint(credential.issuer_fingerprint,
                             policy.retiring_authority->issuer_fingerprint)) {
      return failure(AuthErrc::untrusted_certificate_authority);
    }
    if (now_unix_seconds >=
        policy.retiring_authority->accepted_before_unix_seconds) {
      return failure(AuthErrc::retired_certificate_authority);
    }
  } else if (!zero_fingerprint(policy.active_issuer_fingerprint) &&
             !matches_fingerprint(credential.issuer_fingerprint,
                                  policy.active_issuer_fingerprint)) {
    return failure(AuthErrc::untrusted_certificate_authority);
  }

  for (const auto& revoked_fp : policy.revoked_issuers) {
    if (!zero_fingerprint(revoked_fp) &&
        matches_fingerprint(credential.issuer_fingerprint, revoked_fp)) {
      return failure(AuthErrc::revoked_certificate);
    }
  }
  for (const auto& revoked_ser : policy.revoked_serials) {
    if (matches_serial(credential.serial, revoked_ser)) {
      return failure(AuthErrc::revoked_certificate);
    }
  }

  const auto negotiated = version::negotiate(local_supported, peer_supported);
  if (!negotiated) {
    return failure(AuthErrc::no_common_protocol);
  }
  if (!evidence.negotiated_rpc_version || evidence.negotiated_alpn.empty()) {
    return failure(AuthErrc::missing_protocol_binding);
  }
  if (*evidence.negotiated_rpc_version != *negotiated.selected ||
      evidence.negotiated_alpn != alpn_for(*negotiated.selected)) {
    return failure(AuthErrc::protocol_binding_mismatch);
  }

  return {AuthenticatedPeer{credential.node_id,
                            *negotiated.selected,
                            credential.not_after_unix_seconds,
                            credential.issuer_generation,
                            policy.commit_index,
                            credential.issuer_fingerprint,
                            credential.serial},
          {}};
}

AuthenticatedConnection::AuthenticatedConnection(
    ServerGate& gate,
    HandshakeEvidence evidence,
    version::Range peer_supported,
    AuthenticatedPeer peer)
    : gate_(&gate),
      evidence_(std::move(evidence)),
      peer_supported_(peer_supported),
      peer_(peer) {}

AuthenticatedConnection::AuthenticatedConnection(
    AuthenticatedConnection&& other) noexcept
    : gate_(std::exchange(other.gate_, nullptr)),
      evidence_(std::move(other.evidence_)),
      peer_supported_(other.peer_supported_),
      peer_(other.peer_) {}

AuthenticatedConnection& AuthenticatedConnection::operator=(
    AuthenticatedConnection&& other) noexcept {
  if (this != &other) {
    gate_ = std::exchange(other.gate_, nullptr);
    evidence_ = std::move(other.evidence_);
    peer_supported_ = other.peer_supported_;
    peer_ = other.peer_;
  }
  return *this;
}

const AuthenticatedPeer& AuthenticatedConnection::peer() const noexcept {
  return peer_;
}

SecureWireResult AuthenticatedConnection::dispatch(
    std::span<const frame::Byte> request,
    std::uint64_t now_unix_nanos,
    std::stop_token stop) const {
  if (gate_ == nullptr) {
    return secure_failure(AuthErrc::not_authenticated);
  }
  return gate_->dispatch(*this, request, now_unix_nanos, stop);
}

ServerGate::ServerGate(service::Server& server,
                       AuthenticationPolicy policy,
                       PeerPurpose expected_peer)
    : server_(server),
      expected_peer_(expected_peer),
      policy_(std::move(policy)) {}

AcceptResult ServerGate::accept(HandshakeEvidence evidence,
                                version::Range peer_supported,
                                std::uint64_t now_unix_seconds) {
  const auto current_policy = policy();
  auto authenticated = authenticate_peer(
      evidence, current_policy, expected_peer_, server_.supported_versions(),
      peer_supported, now_unix_seconds);
  if (!authenticated) {
    return {std::nullopt, authenticated.error};
  }
  AuthenticatedConnection connection(*this, std::move(evidence),
                                     peer_supported, *authenticated.peer);
  return {std::optional<AuthenticatedConnection>(std::move(connection)), {}};
}

bool ServerGate::commit_policy(AuthenticationPolicy policy) {
  if (!valid(policy)) {
    return false;
  }
  std::unique_lock lock(policy_mutex_);
  if (policy.cluster_id != policy_.cluster_id ||
      policy.commit_index <= policy_.commit_index) {
    return false;
  }
  policy_ = std::move(policy);
  return true;
}

void ServerGate::revoke_issuer(
    const std::array<std::uint8_t, 32>& issuer_fingerprint) {
  std::unique_lock lock(policy_mutex_);
  policy_.revoked_issuers.push_back(issuer_fingerprint);
}

void ServerGate::revoke_serial(std::span<const std::uint8_t> serial) {
  std::unique_lock lock(policy_mutex_);
  policy_.revoked_serials.emplace_back(serial.begin(), serial.end());
}

AuthenticationPolicy ServerGate::policy() const {
  std::shared_lock lock(policy_mutex_);
  return policy_;
}

SecureWireResult ServerGate::dispatch(
    const AuthenticatedConnection& connection,
    std::span<const frame::Byte> request,
    std::uint64_t now_unix_nanos,
    std::stop_token stop) const {
  // Successful revalidation under this shared lock is the dispatch admission
  // point. A committed rotation taking the exclusive lock is ordered before or
  // after admission; it can never land between policy inspection and admission.
  std::shared_lock policy_lock(policy_mutex_);
  const auto authenticated = authenticate_peer(
      connection.evidence_, policy_, expected_peer_,
      server_.supported_versions(), connection.peer_supported_,
      now_unix_nanos / 1'000'000'000ULL);
  if (!authenticated) {
    return secure_failure(authenticated.error.code);
  }
  if (authenticated.peer->protocol != connection.peer_.protocol) {
    return secure_failure(AuthErrc::protocol_binding_mismatch);
  }

  const version::Range bound{connection.peer_.protocol,
                             connection.peer_.protocol};
  const auto header =
      frame::decode_header(request, bound, server_.maximum_payload());
  if (!header) {
    return secure_failure(AuthErrc::protocol_binding_mismatch);
  }

  // Do not hold the policy lock in application code. In particular, a Raft
  // rotation handler may install the newly committed policy without deadlock.
  policy_lock.unlock();
  auto result = server_.dispatch(service::DispatchPasskey{}, request,
                                 now_unix_nanos, stop);
  if (!result) {
    return {std::nullopt, {}, result.error};
  }
  return {std::move(result.bytes), {}, {}};
}

}  // namespace harnessfs::rpc::tls
