#include "harnessfs/rpc/tls/tls.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <span>
#include <string_view>
#include <utility>

namespace {

namespace frame = harnessfs::rpc::frame;
namespace service = harnessfs::rpc::service;
namespace tls = harnessfs::rpc::tls;
namespace version = harnessfs::rpc::version;

constexpr std::uint64_t kSecond = 1'000'000'000ULL;
constexpr frame::Identifier kOperation{
    'h', 'f', 's', '-', 't', 'l', 's', '-', 'e', 'c', 'h', 'o', 1, 0, 0, 1};

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

tls::Identity identity(std::uint8_t byte) {
  tls::Identity result{};
  result.fill(byte);
  return result;
}

tls::AuthenticationPolicy policy() {
  return {
      identity(0x11),
      2,
      tls::RetiringAuthority{1, 500},
      3'600,
      10,
  };
}

tls::HandshakeEvidence valid_evidence(
    version::Version selected = version::kCurrent) {
  tls::HandshakeEvidence evidence;
  evidence.transport = tls::TransportSecurity::tls;
  evidence.tls_version = tls::TlsVersion::tls_1_3;
  evidence.handshake_complete = true;
  evidence.mutual_authentication = true;
  evidence.peer_certificate = {
      true,
      true,
      identity(0x11),
      identity(0x22),
      tls::ExtendedKeyUsage::client_auth,
      100,
      1'000,
      2,
  };
  evidence.negotiated_rpc_version = selected;
  evidence.negotiated_alpn = tls::alpn_for(selected);
  return evidence;
}

frame::Frame request(version::Version protocol = version::kCurrent) {
  frame::Frame value;
  value.header.protocol = protocol;
  value.header.message_type = frame::MessageType::request;
  value.header.cluster_epoch = 1;
  value.header.operation_id = kOperation;
  value.header.deadline_unix_nanos =
      std::numeric_limits<std::uint64_t>::max();
  value.header.session_id = identity(0x33);
  value.header.write_epoch = 2;
  value.header.object_generation = 3;
  value.payload = {1, 2, 3, 4};
  value.header.payload_length =
      static_cast<std::uint32_t>(value.payload.size());
  return value;
}

service::Server server_with_counter(int& dispatches) {
  service::Dispatcher dispatcher;
  expect(dispatcher.register_handler(
             kOperation,
             [&](const frame::Frame& value, std::stop_token) {
               ++dispatches;
               return service::HandlerResult::success(value.payload);
             }),
         "register TLS-gated handler");
  return service::Server(std::move(dispatcher));
}

tls::AuthErrc authenticate_error(const tls::HandshakeEvidence& evidence,
                                 std::uint64_t now = 200,
                                 tls::PeerPurpose purpose =
                                     tls::PeerPurpose::rpc_client,
                                 version::Range peer = version::kSupported) {
  return tls::authenticate_peer(evidence, policy(), purpose,
                                version::kSupported, peer, now)
      .error.code;
}

void test_valid_peer_and_dispatch_gate() {
  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::ServerGate gate(server, policy());
  auto accepted = gate.accept(valid_evidence(), version::kSupported, 200);
  expect(static_cast<bool>(accepted), "valid TLS 1.3 peer connects");
  if (!accepted) {
    return;
  }
  expect(accepted.connection->peer().node_id == identity(0x22) &&
             accepted.connection->peer().protocol == version::kCurrent &&
             accepted.connection->peer().policy_commit_index == 10,
         "authenticated connection exposes bound peer identity");

  const auto encoded = frame::encode(request());
  expect(static_cast<bool>(encoded), "valid request encodes");
  if (!encoded) {
    return;
  }
  const auto response = accepted.connection->dispatch(*encoded.bytes,
                                                      200 * kSecond);
  expect(response && dispatches == 1,
         "authenticated request reaches service dispatch once");
}

void test_transport_and_certificate_failures() {
  auto evidence = valid_evidence();
  evidence.transport = tls::TransportSecurity::plaintext;
  expect(authenticate_error(evidence) == tls::AuthErrc::insecure_transport,
         "plaintext is rejected");

  evidence = valid_evidence();
  evidence.tls_version = tls::TlsVersion::tls_1_2;
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::tls_version_not_1_3,
         "TLS 1.2 is rejected");

  evidence = valid_evidence();
  evidence.handshake_complete = false;
  expect(authenticate_error(evidence) == tls::AuthErrc::handshake_incomplete,
         "incomplete handshake is rejected");

  evidence = valid_evidence();
  evidence.mutual_authentication = false;
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::mutual_authentication_required,
         "one-way TLS is rejected");

  evidence = valid_evidence();
  evidence.peer_certificate.presented = false;
  expect(authenticate_error(evidence) == tls::AuthErrc::certificate_absent,
         "absent peer credential is rejected");

  evidence = valid_evidence();
  evidence.peer_certificate.chain_verified = false;
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::certificate_chain_unverified,
         "unverified certificate chain is rejected");

  evidence = valid_evidence();
  evidence.peer_certificate.cluster_id = identity(0x44);
  expect(authenticate_error(evidence) == tls::AuthErrc::wrong_cluster,
         "certificate for another cluster is rejected");

  evidence = valid_evidence();
  evidence.peer_certificate.usages = tls::ExtendedKeyUsage::server_auth;
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::wrong_extended_key_usage,
         "wrong peer EKU is rejected");
  expect(authenticate_error(evidence, 200, tls::PeerPurpose::rpc_server) ==
             tls::AuthErrc::none,
         "server EKU is accepted when authenticating an RPC server");
}

void test_accept_rejections_precede_service_dispatch() {
  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::ServerGate gate(server, policy());
  auto reject = [&](tls::HandshakeEvidence evidence,
                    tls::AuthErrc expected,
                    std::uint64_t now = 200) {
    const auto result = gate.accept(std::move(evidence),
                                    version::kSupported, now);
    expect(!result && result.error.code == expected && dispatches == 0,
           "invalid transport or credential is stopped before dispatch");
  };

  auto evidence = valid_evidence();
  evidence.transport = tls::TransportSecurity::plaintext;
  reject(std::move(evidence), tls::AuthErrc::insecure_transport);

  for (const auto legacy : {tls::TlsVersion::tls_1_0,
                            tls::TlsVersion::tls_1_1,
                            tls::TlsVersion::tls_1_2}) {
    evidence = valid_evidence();
    evidence.tls_version = legacy;
    reject(std::move(evidence), tls::AuthErrc::tls_version_not_1_3);
  }

  evidence = valid_evidence();
  evidence.peer_certificate.presented = false;
  reject(std::move(evidence), tls::AuthErrc::certificate_absent);

  evidence = valid_evidence();
  evidence.peer_certificate.cluster_id = identity(0x44);
  reject(std::move(evidence), tls::AuthErrc::wrong_cluster);

  evidence = valid_evidence();
  evidence.peer_certificate.usages = tls::ExtendedKeyUsage::server_auth;
  reject(std::move(evidence), tls::AuthErrc::wrong_extended_key_usage);

  evidence = valid_evidence();
  evidence.peer_certificate.not_after_unix_seconds = 200;
  reject(std::move(evidence), tls::AuthErrc::certificate_expired);

  evidence = valid_evidence();
  evidence.peer_certificate.issuer_generation = 1;
  reject(std::move(evidence),
         tls::AuthErrc::retired_certificate_authority, 500);
}

void test_short_lived_credentials() {
  auto evidence = valid_evidence();
  evidence.peer_certificate.not_before_unix_seconds = 201;
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::certificate_not_yet_valid,
         "not-yet-valid credential is rejected");

  evidence = valid_evidence();
  evidence.peer_certificate.not_after_unix_seconds = 200;
  expect(authenticate_error(evidence) == tls::AuthErrc::certificate_expired,
         "credential expires exactly at not-after");

  evidence = valid_evidence();
  evidence.peer_certificate.not_after_unix_seconds = 4'001;
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::certificate_lifetime_too_long,
         "credential exceeding the short-lived limit is rejected");

  evidence = valid_evidence();
  evidence.peer_certificate.not_after_unix_seconds = 100;
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::invalid_certificate_identity,
         "empty certificate validity interval is rejected");
}

void test_authority_rotation_and_live_recheck() {
  auto old_evidence = valid_evidence();
  old_evidence.peer_certificate.issuer_generation = 1;
  expect(authenticate_error(old_evidence, 499) == tls::AuthErrc::none,
         "retiring CA is accepted before committed boundary");
  expect(authenticate_error(old_evidence, 500) ==
             tls::AuthErrc::retired_certificate_authority,
         "retiring CA is rejected at committed boundary");

  auto unknown = valid_evidence();
  unknown.peer_certificate.issuer_generation = 99;
  expect(authenticate_error(unknown) ==
             tls::AuthErrc::untrusted_certificate_authority,
         "unknown CA generation is rejected");

  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::ServerGate gate(server, policy());
  auto accepted = gate.accept(old_evidence, version::kSupported, 200);
  expect(static_cast<bool>(accepted),
         "old-CA connection opens during committed overlap");

  auto rotated = policy();
  rotated.retiring_authority->accepted_before_unix_seconds = 250;
  rotated.commit_index = 11;
  expect(gate.commit_policy(rotated), "newer committed CA state installs");
  expect(!gate.commit_policy(policy()), "committed CA state cannot roll back");
  auto wrong_cluster_policy = rotated;
  wrong_cluster_policy.cluster_id = identity(0x55);
  wrong_cluster_policy.commit_index = 12;
  expect(!gate.commit_policy(wrong_cluster_policy),
         "trust state cannot switch clusters");

  const auto encoded = frame::encode(request());
  if (accepted && encoded) {
    const auto rejected =
        accepted.connection->dispatch(*encoded.bytes, 250 * kSecond);
    expect(!rejected &&
               rejected.authentication_error.code ==
                   tls::AuthErrc::retired_certificate_authority &&
               dispatches == 0,
           "committed retirement stops an existing connection before dispatch");
  }
}

void test_protocol_binding() {
  auto evidence = valid_evidence();
  evidence.negotiated_alpn = "harnessfs-rpc/1.0";
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::protocol_binding_mismatch,
         "ALPN mismatch is rejected");

  evidence = valid_evidence();
  evidence.negotiated_rpc_version.reset();
  expect(authenticate_error(evidence) ==
             tls::AuthErrc::missing_protocol_binding,
         "missing negotiated protocol is rejected");

  evidence = valid_evidence({1, 0});
  const version::Range legacy{{1, 0}, {1, 0}};
  expect(authenticate_error(evidence, 200, tls::PeerPurpose::rpc_client,
                            legacy) == tls::AuthErrc::none,
         "TLS ALPN binds a negotiated legacy minor");

  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::ServerGate gate(server, policy());
  auto accepted = gate.accept(evidence, legacy, 200);
  const auto wrong_version_frame = frame::encode(request(version::kCurrent));
  if (accepted && wrong_version_frame) {
    const auto rejected = accepted.connection->dispatch(
        *wrong_version_frame.bytes, 200 * kSecond);
    expect(!rejected &&
               rejected.authentication_error.code ==
                   tls::AuthErrc::protocol_binding_mismatch &&
               dispatches == 0,
           "frame on another minor is rejected before service dispatch");
  }

  const auto legacy_frame = frame::encode(request({1, 0}));
  if (accepted && legacy_frame) {
    const auto response =
        accepted.connection->dispatch(*legacy_frame.bytes, 200 * kSecond);
    expect(response && dispatches == 1,
           "frame matching the TLS-bound minor reaches service dispatch");
  }

  const version::Range incompatible{{2, 0}, {2, 0}};
  expect(authenticate_error(valid_evidence(), 200,
                            tls::PeerPurpose::rpc_client, incompatible) ==
             tls::AuthErrc::no_common_protocol,
         "incompatible RPC ranges fail closed");
}

void test_expiry_rechecked_before_dispatch() {
  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::ServerGate gate(server, policy());
  auto evidence = valid_evidence();
  evidence.peer_certificate.not_after_unix_seconds = 300;
  auto accepted = gate.accept(evidence, version::kSupported, 200);
  const auto encoded = frame::encode(request());
  if (accepted && encoded) {
    const auto rejected =
        accepted.connection->dispatch(*encoded.bytes, 300 * kSecond);
    expect(!rejected &&
               rejected.authentication_error.code ==
                   tls::AuthErrc::certificate_expired &&
               dispatches == 0,
           "expired live connection fails before service dispatch");
  }
}

}  // namespace

int main() {
  test_valid_peer_and_dispatch_gate();
  test_transport_and_certificate_failures();
  test_accept_rejections_precede_service_dispatch();
  test_short_lived_credentials();
  test_authority_rotation_and_live_recheck();
  test_protocol_binding();
  test_expiry_rechecked_before_dispatch();
  for (int value = static_cast<int>(tls::AuthErrc::none);
       value <= static_cast<int>(tls::AuthErrc::not_authenticated); ++value) {
    expect(tls::to_string(static_cast<tls::AuthErrc>(value)) != "unknown",
           "every authentication error has a stable name");
  }
  if (failures != 0) {
    std::cerr << failures << " RPC TLS contract checks failed\n";
    return 1;
  }
  std::cout << "RPC TLS contract checks passed\n";
  return 0;
}
