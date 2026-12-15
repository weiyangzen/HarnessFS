#include "harnessfs/rpc/tls/mtls.hpp"
#include "harnessfs/rpc/tls/tls.hpp"
#include "test_pki.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <span>
#include <string_view>
#include <thread>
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

std::uint64_t wall_now_seconds() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(now).count());
}

int tcp_connect_raw(std::uint16_t port) {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) !=
      0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

void test_live_mtls13_valid_handshake_and_dispatch() {
  const auto cluster = identity(0x11);
  const auto srv_id = identity(0x21);
  const auto cli_id = identity(0x22);
  const auto ca = tls::test_pki::create_ca("hfs-test-ca", 1, 2);
  const auto srv_leaf = tls::test_pki::create_leaf(
      ca, cluster, srv_id, 100, "serverAuth");
  const auto cli_leaf = tls::test_pki::create_leaf(
      ca, cluster, cli_id, 101, "clientAuth");

  tls::AuthenticationPolicy pol{
      cluster, 2, std::nullopt, 7200, 10, ca.fingerprint, {}, {}};

  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::MtlsServer::Config srv_cfg;
  srv_cfg.credentials = {ca.cert_pem, srv_leaf.cert_pem, srv_leaf.key_pem, {}, {}};
  srv_cfg.policy = pol;
  tls::MtlsServer mtls_server(server, std::move(srv_cfg));
  expect(mtls_server.start() && mtls_server.port() != 0,
         "MtlsServer binds and listens on ephemeral port");

  tls::MtlsClient::Config cli_cfg;
  cli_cfg.credentials = {ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
  cli_cfg.policy = pol;
  auto [conn, err] =
      tls::MtlsClient::connect("127.0.0.1", mtls_server.port(), cli_cfg);
  expect(static_cast<bool>(err) && conn && conn->is_open(),
         "MtlsClient completes real mTLS 1.3 handshake");
  if (conn) {
    const auto& info = conn->info();
    expect(info.tls_version == "TLSv1.3", "pinned to TLSv1.3");
    expect(info.cipher_name == "TLS_AES_256_GCM_SHA384" ||
               info.cipher_name == "TLS_CHACHA20_POLY1305_SHA256",
           "pinned to TLS 1.3 AEAD cipher suite");
    expect(info.alpn == "harnessfs-rpc/1.1",
           "ALPN negotiated harnessfs-rpc/1.1");
    expect(!info.session_reused && info.tickets_received == 0,
           "no TLS 1.3 resumption or session tickets issued");

    const auto enc = frame::encode(request());
    expect(static_cast<bool>(enc), "valid frame encodes for wire");
    if (enc) {
      auto [reply, ex_err] = conn->exchange_packet(*enc.bytes);
      expect(static_cast<bool>(ex_err) && reply && dispatches == 1,
             "mTLS 1.3 RPC round-trip dispatches through ServerGate");
      if (reply) {
        const auto dec = frame::decode(*reply);
        expect(dec && dec.frame->header.message_type ==
                          frame::MessageType::response &&
                   dec.frame->payload == request().payload,
               "mTLS 1.3 response frame decodes cleanly");
      }
    }
    conn->close();
  }
  mtls_server.stop();
}

void test_live_mtls13_rejects_plaintext_tls12_alpn_nocert_and_bad_certs() {
  const auto cluster = identity(0x11);
  const auto srv_id = identity(0x21);
  const auto cli_id = identity(0x22);
  const auto ca = tls::test_pki::create_ca("hfs-ca-1", 1, 2);
  const auto untrusted_ca = tls::test_pki::create_ca("hfs-untrusted", 2, 2);
  const auto srv_leaf = tls::test_pki::create_leaf(
      ca, cluster, srv_id, 100, "serverAuth");
  const auto untrusted_cli = tls::test_pki::create_leaf(
      untrusted_ca, cluster, cli_id, 102, "clientAuth");
  const auto expired_cli = tls::test_pki::create_leaf(
      ca, cluster, cli_id, 103, "clientAuth", -7200, -3600);
  const auto wrong_eku_cli = tls::test_pki::create_leaf(
      ca, cluster, cli_id, 104, "serverAuth");

  tls::AuthenticationPolicy pol{
      cluster, 2, std::nullopt, 7200, 10, ca.fingerprint, {}, {}};

  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::MtlsServer::Config srv_cfg;
  srv_cfg.credentials = {ca.cert_pem, srv_leaf.cert_pem, srv_leaf.key_pem, {}, {}};
  srv_cfg.policy = pol;
  tls::MtlsServer mtls_server(server, std::move(srv_cfg));
  expect(mtls_server.start(), "adversarial test MtlsServer starts");

  // 1. Plaintext TCP rejected.
  {
    const int fd = tcp_connect_raw(mtls_server.port());
    expect(fd >= 0, "raw TCP connects for plaintext rejection test");
    if (fd >= 0) {
      const char msg[] = "PLAINTEXT_RPC\r\n";
      (void)::send(fd, msg, sizeof(msg) - 1, 0);
      char buf[64]{};
      struct pollfd pfd{fd, POLLIN, 0};
      (void)::poll(&pfd, 1, 1000);
      const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      expect(n <= 0, "plaintext connection is closed or alerted by server");
      ::close(fd);
    }
  }

  // 2. TLS 1.2 client rejected by MtlsServer.
  {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    const int fd = tcp_connect_raw(mtls_server.port());
    if (fd >= 0) {
      SSL* ssl = SSL_new(ctx);
      SSL_set_fd(ssl, fd);
      expect(SSL_connect(ssl) != 1, "TLS 1.2 client is rejected");
      SSL_free(ssl);
      ::close(fd);
    }
    SSL_CTX_free(ctx);
  }

  // 3. Wrong ALPN rejected.
  {
    const auto cli_leaf = tls::test_pki::create_leaf(
        ca, cluster, cli_id, 105, "clientAuth");
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    BIO* cbio = BIO_new_mem_buf(cli_leaf.cert_pem.data(),
                                static_cast<int>(cli_leaf.cert_pem.size()));
    X509* xc = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
    SSL_CTX_use_certificate(ctx, xc);
    X509_free(xc);
    BIO_free(cbio);
    BIO* kbio = BIO_new_mem_buf(cli_leaf.key_pem.data(),
                                static_cast<int>(cli_leaf.key_pem.size()));
    EVP_PKEY* pk = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    SSL_CTX_use_PrivateKey(ctx, pk);
    EVP_PKEY_free(pk);
    BIO_free(kbio);
    const unsigned char bad_alpn[] = {2, 'h', '2'};
    SSL_CTX_set_alpn_protos(ctx, bad_alpn, sizeof(bad_alpn));
    const int fd = tcp_connect_raw(mtls_server.port());
    if (fd >= 0) {
      SSL* ssl = SSL_new(ctx);
      SSL_set_fd(ssl, fd);
      expect(SSL_connect(ssl) != 1, "wrong ALPN is rejected");
      SSL_free(ssl);
      ::close(fd);
    }
    SSL_CTX_free(ctx);
  }

  // 4. Missing client certificate rejected.
  {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    const unsigned char good_alpn[] = {17, 'h', 'a', 'r', 'n', 'e', 's',
                                       's', 'f', 's', '-', 'r', 'p', 'c',
                                       '/', '1', '.', '1'};
    SSL_CTX_set_alpn_protos(ctx, good_alpn, sizeof(good_alpn));
    const int fd = tcp_connect_raw(mtls_server.port());
    if (fd >= 0) {
      SSL* ssl = SSL_new(ctx);
      SSL_set_fd(ssl, fd);
      int rc = SSL_connect(ssl);
      if (rc == 1) {
        // TLS 1.3 post-handshake client cert failure shows up on first read.
        char tmp[16]{};
        rc = SSL_read(ssl, tmp, sizeof(tmp));
      }
      expect(rc <= 0, "missing client certificate is rejected");
      SSL_free(ssl);
      ::close(fd);
    }
    SSL_CTX_free(ctx);
  }

  // 5. Untrusted CA, expired cert, wrong EKU rejected via MtlsClient.
  for (const auto* bad_leaf :
       {&untrusted_cli, &expired_cli, &wrong_eku_cli}) {
    tls::MtlsClient::Config cli_cfg;
    cli_cfg.credentials = {
        ca.cert_pem, bad_leaf->cert_pem, bad_leaf->key_pem, {}, {}};
    cli_cfg.policy = pol;
    auto [conn, err] =
        tls::MtlsClient::connect("127.0.0.1", mtls_server.port(), cli_cfg);
    bool rejected = !err || !conn;
    if (conn) {
      const auto enc = frame::encode(request());
      if (enc) {
        auto [rep, ex_err] = conn->exchange_packet(*enc.bytes);
        rejected = !ex_err || !rep;
      }
      conn->close();
    }
    expect(rejected, "untrusted/expired/wrong-EKU client cert is rejected");
  }

  // 6. TLS 1.2 server rejected by MtlsClient.
  {
    int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    ::bind(lfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    ::listen(lfd, 4);
    socklen_t slen = sizeof(addr);
    ::getsockname(lfd, reinterpret_cast<struct sockaddr*>(&addr), &slen);
    const std::uint16_t tls12_port = ntohs(addr.sin_port);

    std::jthread tls12_srv([&]() {
      SSL_CTX* sctx = SSL_CTX_new(TLS_server_method());
      SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION);
      SSL_CTX_set_max_proto_version(sctx, TLS1_2_VERSION);
      BIO* cbio = BIO_new_mem_buf(srv_leaf.cert_pem.data(),
                                  static_cast<int>(srv_leaf.cert_pem.size()));
      X509* xc = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
      SSL_CTX_use_certificate(sctx, xc);
      X509_free(xc);
      BIO_free(cbio);
      BIO* kbio = BIO_new_mem_buf(srv_leaf.key_pem.data(),
                                  static_cast<int>(srv_leaf.key_pem.size()));
      EVP_PKEY* pk = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
      SSL_CTX_use_PrivateKey(sctx, pk);
      EVP_PKEY_free(pk);
      BIO_free(kbio);
      const int cfd = ::accept(lfd, nullptr, nullptr);
      if (cfd >= 0) {
        SSL* ssl = SSL_new(sctx);
        SSL_set_fd(ssl, cfd);
        (void)SSL_accept(ssl);
        SSL_free(ssl);
        ::close(cfd);
      }
      SSL_CTX_free(sctx);
    });

    const auto cli_leaf = tls::test_pki::create_leaf(
        ca, cluster, cli_id, 106, "clientAuth");
    tls::MtlsClient::Config cli_cfg;
    cli_cfg.credentials = {
        ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
    cli_cfg.policy = pol;
    auto [conn, err] =
        tls::MtlsClient::connect("127.0.0.1", tls12_port, cli_cfg);
    expect(!err && !conn, "MtlsClient rejects TLS 1.2 server");
    ::close(lfd);
  }

  expect(dispatches == 0,
         "zero adversarial connection attempts reach Server::dispatch");
  mtls_server.stop();
}

void test_live_mtls13_mitm_byte_flip_rejected() {
  const auto cluster = identity(0x11);
  const auto srv_id = identity(0x21);
  const auto cli_id = identity(0x22);
  const auto ca = tls::test_pki::create_ca("hfs-mitm-ca", 1, 2);
  const auto srv_leaf = tls::test_pki::create_leaf(
      ca, cluster, srv_id, 200, "serverAuth");
  const auto cli_leaf = tls::test_pki::create_leaf(
      ca, cluster, cli_id, 201, "clientAuth");
  tls::AuthenticationPolicy pol{
      cluster, 2, std::nullopt, 7200, 10, ca.fingerprint, {}, {}};

  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::MtlsServer::Config srv_cfg;
  srv_cfg.credentials = {ca.cert_pem, srv_leaf.cert_pem, srv_leaf.key_pem, {}, {}};
  srv_cfg.policy = pol;
  tls::MtlsServer mtls_server(server, std::move(srv_cfg));
  expect(mtls_server.start(), "MITM test MtlsServer starts");

  int pfd = ::socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = 0;
  ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  ::bind(pfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
  ::listen(pfd, 4);
  socklen_t slen = sizeof(addr);
  ::getsockname(pfd, reinterpret_cast<struct sockaddr*>(&addr), &slen);
  const std::uint16_t proxy_port = ntohs(addr.sin_port);

  std::atomic<bool> tamper_next{false};
  std::atomic<bool> stop_proxy{false};
  std::jthread proxy([&]() {
    const int cfd = ::accept(pfd, nullptr, nullptr);
    const int sfd = tcp_connect_raw(mtls_server.port());
    if (cfd < 0 || sfd < 0) {
      if (cfd >= 0) ::close(cfd);
      if (sfd >= 0) ::close(sfd);
      return;
    }
    while (!stop_proxy.load(std::memory_order_acquire)) {
      struct pollfd pfds[2]{{cfd, POLLIN, 0}, {sfd, POLLIN, 0}};
      const int rc = ::poll(pfds, 2, 50);
      if (rc <= 0) continue;
      char buf[4096];
      if ((pfds[0].revents & POLLIN) != 0) {
        const ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (tamper_next.exchange(false, std::memory_order_acq_rel) && n > 6) {
          buf[n - 2] ^= static_cast<char>(0x5A);
        }
        (void)::send(sfd, buf, static_cast<std::size_t>(n), 0);
      }
      if ((pfds[1].revents & POLLIN) != 0) {
        const ssize_t n = ::recv(sfd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        (void)::send(cfd, buf, static_cast<std::size_t>(n), 0);
      }
    }
    ::close(cfd);
    ::close(sfd);
  });

  tls::MtlsClient::Config cli_cfg;
  cli_cfg.credentials = {ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
  cli_cfg.policy = pol;
  cli_cfg.connect_timeout_ms = 2000;
  auto [conn, err] = tls::MtlsClient::connect("127.0.0.1", proxy_port, cli_cfg);
  expect(static_cast<bool>(err) && conn, "client connects through MITM proxy");
  if (conn) {
    tamper_next.store(true, std::memory_order_release);
    const auto enc = frame::encode(request());
    if (enc) {
      auto [reply, ex_err] = conn->exchange_packet(*enc.bytes, 1000);
      expect(!ex_err && !reply,
             "MITM ciphertext byte flip is rejected by TLS 1.3 AEAD");
    }
    conn->close();
  }
  stop_proxy.store(true, std::memory_order_release);
  ::close(pfd);
  expect(dispatches == 0, "MITM tampered frame never reaches dispatch");
  mtls_server.stop();
}

void test_live_mtls13_resumption_disabled_and_revocation_on_reconnect() {
  const auto cluster = identity(0x11);
  const auto srv_id = identity(0x21);
  const auto cli_id = identity(0x22);
  const auto ca = tls::test_pki::create_ca("hfs-resump-ca", 1, 2);
  const auto srv_leaf = tls::test_pki::create_leaf(
      ca, cluster, srv_id, 300, "serverAuth");
  const auto cli_leaf = tls::test_pki::create_leaf(
      ca, cluster, cli_id, 301, "clientAuth");
  tls::AuthenticationPolicy pol{
      cluster, 2, std::nullopt, 7200, 10, ca.fingerprint, {}, {}};

  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::MtlsServer::Config srv_cfg;
  srv_cfg.credentials = {ca.cert_pem, srv_leaf.cert_pem, srv_leaf.key_pem, {}, {}};
  srv_cfg.policy = pol;
  tls::MtlsServer mtls_server(server, std::move(srv_cfg));
  expect(mtls_server.start(), "resumption test MtlsServer starts");

  static std::atomic<int> tickets_observed{0};
  tickets_observed.store(0, std::memory_order_relaxed);
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(ctx, [](SSL*, SSL_SESSION*) -> int {
    tickets_observed.fetch_add(1, std::memory_order_relaxed);
    return 0;
  });
  {
    BIO* cbio = BIO_new_mem_buf(cli_leaf.cert_pem.data(),
                                static_cast<int>(cli_leaf.cert_pem.size()));
    X509* xc = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
    SSL_CTX_use_certificate(ctx, xc);
    X509_free(xc);
    BIO_free(cbio);
    BIO* kbio = BIO_new_mem_buf(cli_leaf.key_pem.data(),
                                static_cast<int>(cli_leaf.key_pem.size()));
    EVP_PKEY* pk = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    SSL_CTX_use_PrivateKey(ctx, pk);
    EVP_PKEY_free(pk);
    BIO_free(kbio);
    const unsigned char alpn[] = {17, 'h', 'a', 'r', 'n', 'e', 's', 's', 'f',
                                  's', '-', 'r', 'p', 'c', '/', '1', '.', '1'};
    SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn));
  }

  SSL_SESSION* saved = nullptr;
  {
    const int fd = tcp_connect_raw(mtls_server.port());
    SSL* ssl1 = SSL_new(ctx);
    SSL_set_fd(ssl1, fd);
    expect(SSL_connect(ssl1) == 1, "first TLS 1.3 handshake succeeds");
    // Drain any post-handshake data briefly so any ticket would arrive.
    struct pollfd pfd{fd, POLLIN, 0};
    (void)::poll(&pfd, 1, 30);
    saved = SSL_get1_session(ssl1);
    expect(tickets_observed.load() == 0,
           "server issues zero TLS 1.3 session tickets");
    SSL_shutdown(ssl1);
    SSL_free(ssl1);
    ::close(fd);
  }
  {
    const int fd2 = tcp_connect_raw(mtls_server.port());
    SSL* ssl2 = SSL_new(ctx);
    if (saved != nullptr) {
      SSL_set_session(ssl2, saved);
    }
    SSL_set_fd(ssl2, fd2);
    expect(SSL_connect(ssl2) == 1, "reconnect performs fresh handshake");
    expect(SSL_session_reused(ssl2) == 0,
           "neither stateless nor stateful session resumption is allowed");
    SSL_shutdown(ssl2);
    SSL_free(ssl2);
    ::close(fd2);
  }
  if (saved != nullptr) {
    SSL_SESSION_free(saved);
  }
  SSL_CTX_free(ctx);

  // Revoke serial and verify reconnect is rejected immediately.
  (void)mtls_server.close_connections_for_serial(cli_leaf.serial);
  tls::MtlsClient::Config cli_cfg;
  cli_cfg.credentials = {ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
  cli_cfg.policy = pol;
  auto [conn3, err3] =
      tls::MtlsClient::connect("127.0.0.1", mtls_server.port(), cli_cfg);
  bool rejected_after_revoke = !err3 || !conn3;
  if (conn3) {
    const auto enc = frame::encode(request());
    if (enc) {
      auto [rep, ex_err] = conn3->exchange_packet(*enc.bytes);
      rejected_after_revoke = !ex_err || !rep;
    }
    conn3->close();
  }
  expect(rejected_after_revoke && dispatches == 0,
         "revoked credential is rejected on reconnect without resumption");
  mtls_server.stop();
}

void test_live_mtls13_mid_packet_timeout_closes_and_crl_rejects() {
  // Non-zero policy issuer fingerprint must not be bypassed by all-zero credential fingerprint.
  {
    auto pol_fp = policy();
    pol_fp.active_issuer_fingerprint.fill(0xAA);
    expect(tls::authenticate_peer(valid_evidence(), pol_fp, tls::PeerPurpose::rpc_client,
                                  version::kSupported, version::kSupported, 200).error.code ==
               tls::AuthErrc::untrusted_certificate_authority,
           "zero credential fingerprint cannot bypass active_issuer_fingerprint");
    pol_fp.retiring_authority->issuer_fingerprint.fill(0xBB);
    auto ev_ret = valid_evidence();
    ev_ret.peer_certificate.issuer_generation = 1;
    expect(tls::authenticate_peer(ev_ret, pol_fp, tls::PeerPurpose::rpc_client,
                                  version::kSupported, version::kSupported, 200).error.code ==
               tls::AuthErrc::untrusted_certificate_authority,
           "zero credential fingerprint cannot bypass retiring_authority fingerprint");
  }

  const auto cluster = identity(0x11), srv_id = identity(0x21), cli_id = identity(0x22);
  const auto ca = tls::test_pki::create_ca("hfs-timeout-crl-ca", 1, 2);
  const auto srv_leaf = tls::test_pki::create_leaf(ca, cluster, srv_id, 400, "serverAuth");
  const auto cli_ok = tls::test_pki::create_leaf(ca, cluster, cli_id, 401, "clientAuth");
  const auto cli_revoked = tls::test_pki::create_leaf(ca, cluster, cli_id, 402, "clientAuth");
  const std::string crl_pem = tls::test_pki::create_crl(ca, 402);
  tls::AuthenticationPolicy pol{cluster, 2, std::nullopt, 7200, 10, ca.fingerprint, {}, {}};

  int dispatches = 0;
  auto server = server_with_counter(dispatches);
  tls::MtlsServer::Config srv_cfg;
  srv_cfg.credentials = {ca.cert_pem, srv_leaf.cert_pem, srv_leaf.key_pem, {}, {crl_pem}};
  srv_cfg.policy = pol;
  srv_cfg.io_timeout_ms = 100;
  tls::MtlsServer mtls_server(server, std::move(srv_cfg));
  expect(mtls_server.start(), "timeout/CRL test MtlsServer starts");

  // 1. Mid-packet timeout (4-byte len 100 + 10 bytes) closes server conn cleanly.
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  {
    BIO* cbio = BIO_new_mem_buf(cli_ok.cert_pem.data(), static_cast<int>(cli_ok.cert_pem.size()));
    X509* xc = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
    SSL_CTX_use_certificate(ctx, xc); X509_free(xc); BIO_free(cbio);
    BIO* kbio = BIO_new_mem_buf(cli_ok.key_pem.data(), static_cast<int>(cli_ok.key_pem.size()));
    EVP_PKEY* pk = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    SSL_CTX_use_PrivateKey(ctx, pk); EVP_PKEY_free(pk); BIO_free(kbio);
    const unsigned char alpn[] = {17,'h','a','r','n','e','s','s','f','s','-','r','p','c','/','1','.','1'};
    SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn));
  }
  if (const int fd = tcp_connect_raw(mtls_server.port()); fd >= 0) {
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    expect(SSL_connect(ssl) == 1, "raw client connects for mid-packet timeout test");
    std::array<unsigned char, 14> partial{};
    partial[0] = 100;
    std::fill(partial.begin() + 4, partial.end(), 0xAA);
    expect(SSL_write(ssl, partial.data(), 14) == 14, "partial frame written");
    for (int i = 0; i < 40 && mtls_server.active_connections() > 0; ++i)
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
    expect(mtls_server.active_connections() == 0, "mid-packet read timeout closes server connection");
    char tmp[8]{};
    expect(SSL_read(ssl, tmp, sizeof(tmp)) <= 0, "closed server stream rejects subsequent read");
    SSL_free(ssl); ::close(fd);
  }
  SSL_CTX_free(ctx);

  // 2. X.509 CRL PEM rejects CRL-revoked leaf cert at handshake while allowing non-revoked leaf.
  tls::MtlsClient::Config ok_cfg;
  ok_cfg.credentials = {ca.cert_pem, cli_ok.cert_pem, cli_ok.key_pem, {}, {}};
  ok_cfg.policy = pol;
  auto [ok_conn, ok_err] = tls::MtlsClient::connect("127.0.0.1", mtls_server.port(), ok_cfg);
  expect(static_cast<bool>(ok_err) && ok_conn, "non-CRL-revoked client accepted");
  if (ok_conn) ok_conn->close();

  tls::MtlsClient::Config rev_cfg;
  rev_cfg.credentials = {ca.cert_pem, cli_revoked.cert_pem, cli_revoked.key_pem, {}, {}};
  rev_cfg.policy = pol;
  auto [rev_conn, rev_err] = tls::MtlsClient::connect("127.0.0.1", mtls_server.port(), rev_cfg);
  bool crl_rejected = !rev_err || !rev_conn;
  if (rev_conn) {
    if (const auto enc = frame::encode(request())) {
      auto [rep, ex_err] = rev_conn->exchange_packet(*enc.bytes);
      crl_rejected = !ex_err || !rep;
    }
    rev_conn->close();
  }
  expect(crl_rejected && dispatches == 0, "CRL-revoked client cert rejected at handshake");
  mtls_server.stop();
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
  test_live_mtls13_valid_handshake_and_dispatch();
  test_live_mtls13_rejects_plaintext_tls12_alpn_nocert_and_bad_certs();
  test_live_mtls13_mitm_byte_flip_rejected();
  test_live_mtls13_resumption_disabled_and_revocation_on_reconnect();
  test_live_mtls13_mid_packet_timeout_closes_and_crl_rejects();
  (void)wall_now_seconds();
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
