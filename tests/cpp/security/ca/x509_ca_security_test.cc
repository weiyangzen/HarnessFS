#include "harnessfs/rpc/service/service.hpp"
#include "harnessfs/rpc/tls/mtls.hpp"
#include "harnessfs/rpc/transport/mtls_transport.hpp"
#include "harnessfs/security/ca/ca.hpp"
#include "test_pki.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <iostream>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace ca = harnessfs::security::ca;
namespace pki = harnessfs::security::ca::test_pki;
namespace ports = harnessfs::platform::ports;
namespace rpc_frame = harnessfs::rpc::frame;
namespace rpc_svc = harnessfs::rpc::service;
namespace rpc_tls = harnessfs::rpc::tls;
namespace rpc_tx = harnessfs::rpc::transport;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

ca::Identity make_id(std::uint8_t base) {
  ca::Identity id{};
  for (std::size_t i = 0; i < id.size(); ++i) {
    id[i] = static_cast<std::uint8_t>(base + i);
  }
  return id;
}

class InMemoryRaftLogPort final : public ports::RaftLogPort {
 public:
  explicit InMemoryRaftLogPort(ports::AuthorityScope scope)
      : scope_(scope) {}

  ports::Status verify_read_barrier(const ports::AuthorityScope& scope,
                                    std::uint64_t) const override {
    return scope == scope_
               ? ports::Status::success()
               : ports::Status::failure(ports::PortErrc::invalid_argument);
  }

  ports::Status verify_quorum_proof(const ports::QuorumProof& proof,
                                    std::uint64_t) const override {
    return proof.scope == scope_
               ? ports::Status::success()
               : ports::Status::failure(ports::PortErrc::invalid_argument);
  }

  bool is_leader(const ports::AuthorityScope& scope) const noexcept override {
    return scope == scope_;
  }

  ports::Result<ports::RaftProposeResult> propose(
      const ports::RaftProposeRequest& request) override {
    if (request.scope != scope_) {
      return ports::Result<ports::RaftProposeResult>::failure(
          ports::PortErrc::invalid_argument, "scope mismatch");
    }
    harnessfs::format::RaftCommandV2 hfsc;
    hfsc.cluster_uuid = request.scope.cluster_uuid;
    hfsc.client_uuid = request.client_uuid;
    hfsc.session_epoch = request.session_epoch;
    hfsc.request_sequence = request.request_sequence;
    hfsc.opcode = request.opcode;
    hfsc.required_features = request.required_features;
    hfsc.body = request.body;
    auto enc = harnessfs::format::encode_raft_command_v2(
        hfsc, harnessfs::format::kCommunityV2FullMask,
        harnessfs::format::kCommunityV2FullMask);
    if (!enc) {
      return ports::Result<ports::RaftProposeResult>::failure(
          ports::PortErrc::invalid_argument, "HFSC encode failed");
    }
    std::lock_guard<std::mutex> lock(mu_);
    ++index_;
    committed_log_.push_back({index_, term_, std::move(enc).value()});
    return ports::Result<ports::RaftProposeResult>::success(
        ports::RaftProposeResult{index_, term_, {}});
  }

  ports::Result<ports::RaftProgressSnapshot> current_progress(
      const ports::AuthorityScope& scope) const override {
    if (scope != scope_) {
      return ports::Result<ports::RaftProgressSnapshot>::failure(
          ports::PortErrc::invalid_argument);
    }
    std::lock_guard<std::mutex> lock(mu_);
    return ports::Result<ports::RaftProgressSnapshot>::success(
        ports::RaftProgressSnapshot{scope_, ports::RaftRole::leader, term_,
                                    index_, index_, 1, true});
  }

  ports::RaftLogIndex last_applied_index(
      const ports::AuthorityScope& scope) const noexcept override {
    if (scope != scope_) return 0;
    std::lock_guard<std::mutex> lock(mu_);
    return index_;
  }

  ports::Result<ports::RaftLogIndex> submit_trust_command(
      const ports::AuthorityScope& scope,
      std::span<const ports::Byte> command_bytes) override {
    ports::RaftProposeRequest req{
        scope,
        make_id(0x90),
        1,
        ++fallback_seq_,
        static_cast<std::uint16_t>(harnessfs::format::RaftCommandKindV2::rotate_ca),
        harnessfs::format::kBaseV11Feature |
            harnessfs::format::kFileVersionControlFeature,
        ports::Bytes(command_bytes.begin(), command_bytes.end())};
    auto res = propose(req);
    if (!res) return ports::Result<ports::RaftLogIndex>::failure(res.error());
    return ports::Result<ports::RaftLogIndex>::success(
        res.value().committed_index);
  }

  ports::Result<ports::RaftLogIndex> submit_joint_config(
      const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    return ports::Result<ports::RaftLogIndex>::failure(
        ports::PortErrc::unsupported_feature);
  }

  ports::Result<harnessfs::format::QuorumCertV21> certify_quorum_cert(
      const ports::AuthorityScope&,
      const harnessfs::format::QuorumCertV21&) override {
    return ports::Result<harnessfs::format::QuorumCertV21>::failure(
        ports::PortErrc::unsupported_feature);
  }

  const std::vector<ca::CommittedEntry>& log() const { return committed_log_; }

 private:
  ports::AuthorityScope scope_;
  mutable std::mutex mu_;
  ports::RaftLogIndex index_{0};
  ports::RaftTerm term_{1};
  std::atomic<std::uint64_t> fallback_seq_{0};
  std::vector<ca::CommittedEntry> committed_log_;
};

class SyncCompletionSink final : public ports::RpcCompletionSink {
 public:
  void on_rpc_completion(ports::RpcCompletion completion) noexcept override {
    std::lock_guard<std::mutex> lock(mu_);
    completions_.push_back(std::move(completion));
    cv_.notify_all();
  }

  ports::RpcCompletion wait_for_one(std::size_t idx,
                                    std::uint32_t timeout_ms = 3000) {
    std::unique_lock<std::mutex> lock(mu_);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    if (!cv_.wait_until(lock, deadline,
                        [&] { return completions_.size() > idx; })) {
      throw std::runtime_error("timed out waiting for RPC completion");
    }
    return completions_[idx];
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  std::vector<ports::RpcCompletion> completions_;
};

void verify_ec_p256_and_ed25519_der_pem_and_intermediate_chains() {
  const auto cluster_id = make_id(0x10);
  const auto node_id = make_id(0x20);

  for (auto algo :
       {pki::KeyAlgorithm::ec_p256, pki::KeyAlgorithm::ed25519}) {
    const auto root_ca = pki::create_ca("root-ca", 10, 1, algo);
    const auto inter_ca =
        pki::create_intermediate_ca(root_ca, "inter-ca", 11, 1, algo);
    const auto leaf_direct = pki::create_leaf(
        root_ca, cluster_id, node_id, 100, "clientAuth", 1'000, 1'250, true, algo);
    const auto leaf_inter = pki::create_leaf(
        inter_ca, cluster_id, node_id, 101, "serverAuth", 1'000, 1'250, true, algo);

    ca::TrustSnapshot snap{cluster_id, {1, root_ca.fingerprint}, std::nullopt,
                           300, 120, 1};

    // Direct DER & PEM client cert
    auto der_res = ca::verify_x509(
        snap,
        ca::X509VerificationInput{leaf_direct.cert_der,
                                  ca::CertificateEncoding::der,
                                  {},
                                  {root_ca.cert_der},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(der_res);
    REQUIRE((der_res.evidence->issuer == ca::Authority{1, root_ca.fingerprint}));
    REQUIRE(der_res.evidence->subject_id == node_id);
    REQUIRE(ca::verify_certificate(snap, *der_res.evidence, 1'100));

    auto pem_res = ca::verify_x509(
        snap,
        ca::X509VerificationInput{pki::pem_bytes(leaf_direct.cert_pem),
                                  ca::CertificateEncoding::pem,
                                  {},
                                  {pki::pem_bytes(root_ca.cert_pem)},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(pem_res);

    // Intermediate chain server cert
    auto inter_res = ca::verify_x509(
        snap,
        ca::X509VerificationInput{leaf_inter.cert_der,
                                  ca::CertificateEncoding::der,
                                  {inter_ca.cert_der},
                                  {root_ca.cert_der},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_server},
        1'100);
    REQUIRE(inter_res);

    // Wrong EKU: serverAuth presented as rpc_client
    auto wrong_eku = ca::verify_x509(
        snap,
        ca::X509VerificationInput{leaf_inter.cert_der,
                                  ca::CertificateEncoding::der,
                                  {inter_ca.cert_der},
                                  {root_ca.cert_der},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(!wrong_eku &&
            wrong_eku.status.code == ca::CertificateErrc::wrong_extended_key_usage);

    // Missing EKU fails closed
    const auto no_eku_leaf = pki::create_leaf(
        root_ca, cluster_id, node_id, 102, "", 1'000, 1'250, true, algo);
    auto no_eku = ca::verify_x509(
        snap,
        ca::X509VerificationInput{no_eku_leaf.cert_der,
                                  ca::CertificateEncoding::der,
                                  {},
                                  {root_ca.cert_der},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(!no_eku &&
            no_eku.status.code == ca::CertificateErrc::wrong_extended_key_usage);

    // CA:TRUE leaf fails closed
    const auto ca_leaf = pki::create_leaf(
        root_ca, cluster_id, node_id, 103, "clientAuth", 1'000, 1'250, true,
        algo, std::nullopt, true);
    auto ca_leaf_res = ca::verify_x509(
        snap,
        ca::X509VerificationInput{ca_leaf.cert_der,
                                  ca::CertificateEncoding::der,
                                  {},
                                  {root_ca.cert_der},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(!ca_leaf_res);

    // Tampered signature byte inside DER signature fails closed
    auto tampered_der = leaf_direct.cert_der;
    tampered_der[tampered_der.size() - 5] ^= 0x5AU;
    auto tampered_res = ca::verify_x509(
        snap,
        ca::X509VerificationInput{tampered_der,
                                  ca::CertificateEncoding::der,
                                  {},
                                  {root_ca.cert_der},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(!tampered_res);
    REQUIRE(tampered_res.status.code ==
                ca::CertificateErrc::certificate_chain_unverified ||
            tampered_res.status.code ==
                ca::CertificateErrc::malformed_certificate);

    // Rogue CA reusing active generation=1 fails with untrusted_authority even
    // when its own cert is passed as an anchor in the input!
    const auto rogue_ca = pki::create_ca("rogue-ca", 99, 1, algo);
    const auto rogue_leaf = pki::create_leaf(
        rogue_ca, cluster_id, node_id, 104, "clientAuth", 1'000, 1'250, true,
        algo, 1);
    auto rogue_res = ca::verify_x509(
        snap,
        ca::X509VerificationInput{rogue_leaf.cert_der,
                                  ca::CertificateEncoding::der,
                                  {},
                                  {rogue_ca.cert_der, root_ca.cert_der},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(!rogue_res &&
            rogue_res.status.code == ca::CertificateErrc::untrusted_authority);

    // CRL revocation (DER & PEM)
    const auto crl = pki::create_crl(root_ca, {leaf_direct.serial});
    auto crl_der_res = ca::verify_x509(
        snap,
        ca::X509VerificationInput{leaf_direct.cert_der,
                                  ca::CertificateEncoding::der,
                                  {},
                                  {root_ca.cert_der},
                                  {crl.der},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(!crl_der_res &&
            crl_der_res.status.code == ca::CertificateErrc::revoked_certificate);
    auto crl_pem_res = ca::verify_x509(
        snap,
        ca::X509VerificationInput{pki::pem_bytes(leaf_direct.cert_pem),
                                  ca::CertificateEncoding::pem,
                                  {},
                                  {pki::pem_bytes(root_ca.cert_pem)},
                                  {pki::pem_bytes(crl.pem)},
                                  rpc_tls::PeerPurpose::rpc_client},
        1'100);
    REQUIRE(!crl_pem_res &&
            crl_pem_res.status.code == ca::CertificateErrc::revoked_certificate);

    // Intermediate CA in revoked_issuers fails with revoked_certificate
    auto snap_rev_inter = snap;
    snap_rev_inter.revoked_issuers.push_back(inter_ca.fingerprint);
    auto rev_inter_res = ca::verify_x509(
        snap_rev_inter,
        ca::X509VerificationInput{leaf_inter.cert_der,
                                  ca::CertificateEncoding::der,
                                  {inter_ca.cert_der},
                                  {root_ca.cert_der},
                                  {},
                                  rpc_tls::PeerPurpose::rpc_server},
        1'100);
    REQUIRE(!rev_inter_res &&
            rev_inter_res.status.code == ca::CertificateErrc::revoked_certificate);

    // Field spoofing on CertificateEvidence cannot bypass OpenSSL verification
    ca::CertificateEvidence spoof = *der_res.evidence;
    spoof.subject_id = make_id(0x77);
    REQUIRE(ca::verify_certificate(snap, spoof, 1'100).code ==
            ca::CertificateErrc::malformed_certificate);
  }
}

void cf_cluster_security_persistence_round_trip_and_corruption() {
  const auto cluster_id = make_id(0x11);
  const auto ca1 = pki::create_ca("ca-1", 1, 1);
  const auto ca2 = pki::create_ca("ca-2", 2, 2);
  const auto ca3 = pki::create_ca("ca-3", 3, 3);

  ca::StateMachine sm;
  ports::AuthorityScope scope{cluster_id, make_id(0x01), {}, 1};
  InMemoryRaftLogPort raft(scope);
  ca::CaRotationCoordinator coord(raft, sm, {scope, make_id(0x02), 1, {}});

  REQUIRE(coord.bootstrap({cluster_id, {1, ca1.fingerprint}, 3600, 300}));
  REQUIRE(coord.rotate(
      {cluster_id, 1, {2, ca2.fingerprint}, 1'000, 1'200, false}));
  REQUIRE(coord.revoke_serial({cluster_id, {0x01, 0x02, 0x03, 0x7f}}));
  REQUIRE(coord.rotate(
      {cluster_id, 2, {3, ca3.fingerprint}, 1'050, 1'050, true}));

  const auto encoded = sm.encode_persisted_state();
  REQUIRE(encoded.has_value());

  ca::StateMachine restored;
  REQUIRE(restored.restore_persisted_state(*encoded));
  REQUIRE(restored.snapshot() == sm.snapshot());
  REQUIRE(restored.authentication_policy() == sm.authentication_policy());
  REQUIRE(restored.last_applied_index() == sm.last_applied_index());
  REQUIRE(restored.authentication_policy()->revoked_issuers.size() == 2);
  REQUIRE(restored.authentication_policy()->revoked_serials.size() == 1);

  // Corruption, truncation, and trailing bytes fail closed
  auto bad_crc = *encoded;
  bad_crc.back() ^= 0x01U;
  REQUIRE(!ca::decode_cluster_security_state(bad_crc));
  auto truncated = *encoded;
  truncated.pop_back();
  REQUIRE(!ca::decode_cluster_security_state(truncated));
  auto trailing = *encoded;
  trailing.push_back(0x00);
  REQUIRE(!ca::decode_cluster_security_state(trailing));
}

void emergency_rotation_mid_rotation_drops_live_mtls_sockets_under_500ms() {
  const auto cluster_id = make_id(0x31);
  const auto server_node = make_id(0x32);
  const auto client_node = make_id(0x33);
  const std::uint64_t now = static_cast<std::uint64_t>(std::time(nullptr));

  const auto ca1 = pki::create_ca("ca-1", 1, 1, pki::KeyAlgorithm::ec_p256,
                                  now - 100, now + 86400);
  const auto ca2 = pki::create_ca("ca-2", 2, 2, pki::KeyAlgorithm::ec_p256,
                                  now - 100, now + 86400);
  const auto ca3 = pki::create_ca("ca-3", 3, 3, pki::KeyAlgorithm::ec_p256,
                                  now - 100, now + 86400);

  const auto srv_ca2 = pki::create_leaf(ca2, cluster_id, server_node, 200,
                                        "serverAuth", now - 60, now + 1800);
  const auto cli_ca2 = pki::create_leaf(ca2, cluster_id, client_node, 201,
                                        "clientAuth", now - 60, now + 1800);
  const auto cli_ca1 = pki::create_leaf(ca1, cluster_id, client_node, 202,
                                        "clientAuth", now - 60, now + 1800);
  const auto cli_ca3 = pki::create_leaf(ca3, cluster_id, client_node, 203,
                                        "clientAuth", now - 60, now + 1800);

  ports::AuthorityScope scope{cluster_id, make_id(0x01), {}, 1};
  InMemoryRaftLogPort raft(scope);
  ca::StateMachine sm;

  rpc_svc::Dispatcher dispatcher;
  constexpr rpc_frame::Identifier kEchoOp{
      'h', 'f', 's', '-', 's', 'e', 'c', '-', 'e', 'c', 'h', 'o', 0, 0, 0, 1};
  REQUIRE(dispatcher.register_handler(
      kEchoOp, [](const rpc_frame::Frame& req, std::stop_token) {
        return rpc_svc::HandlerResult::success(req.payload);
      }));
  rpc_svc::Server rpc_server(std::move(dispatcher));

  ca::CaRotationCoordinator bootstrap_coord(raft, sm, {scope, make_id(0x05), 1, {}});
  REQUIRE(bootstrap_coord.bootstrap({cluster_id, {1, ca1.fingerprint}, 3600, 600}));
  REQUIRE(bootstrap_coord.rotate(
      {cluster_id, 1, {2, ca2.fingerprint}, now - 10, now + 300, false}));

  // Verify normal rotation is blocked while CA1 is retiring
  auto blocked_rot = bootstrap_coord.rotate(
      {cluster_id, 2, {3, ca3.fingerprint}, now, now + 300, false});
  REQUIRE(!blocked_rot &&
          blocked_rot.error().code == ports::PortErrc::conflict);

  const auto initial_policy = *sm.authentication_policy();
  REQUIRE(initial_policy.active_authority_generation == 2);
  REQUIRE(initial_policy.active_issuer_fingerprint == ca2.fingerprint);
  REQUIRE(initial_policy.retiring_authority);
  REQUIRE(initial_policy.retiring_authority->issuer_fingerprint ==
          ca1.fingerprint);

  rpc_tls::MtlsServer::Config srv_cfg;
  srv_cfg.bind_host = "127.0.0.1";
  srv_cfg.bind_port = 0;
  srv_cfg.credentials = {ca2.cert_pem, srv_ca2.cert_pem, srv_ca2.key_pem,
                         {ca1.cert_pem, ca3.cert_pem}, {}};
  srv_cfg.policy = initial_policy;
  srv_cfg.expected_peer = rpc_tls::PeerPurpose::rpc_client;
  srv_cfg.io_timeout_ms = 2000;

  rpc_tls::MtlsServer server(rpc_server, srv_cfg);
  REQUIRE(server.start());
  const std::uint16_t port = server.port();
  REQUIRE(port != 0);

  rpc_tx::MtlsTransportConfig tx_cfg;
  tx_cfg.credentials = {ca2.cert_pem, cli_ca2.cert_pem, cli_ca2.key_pem,
                        {ca1.cert_pem, ca3.cert_pem}, {}};
  tx_cfg.policy = initial_policy;
  tx_cfg.io_timeout_ms = 2000;
  tx_cfg.operation_mapper = [kEchoOp](std::uint16_t) { return kEchoOp; };

  rpc_tx::MtlsRpcTransport transport(tx_cfg);
  transport.register_peer(server_node, "127.0.0.1", port);
  transport.attach_server(&server);

  // Establish live mTLS 1.3 connection on CA2
  SyncCompletionSink sink;
  const std::vector<ports::Byte> payload{0xAA, 0xBB, 0xCC};
  const std::uint64_t deadline = std::numeric_limits<std::uint64_t>::max();
  REQUIRE(transport.submit(
      ports::RpcRequestView{{server_node, client_node, 1},
                            ports::RpcLane::control,
                            1,
                            1,
                            deadline,
                            payload},
      &sink));
  (void)transport.pump(now * 1'000'000'000ULL, 16);
  const auto c1 = sink.wait_for_one(0);
  REQUIRE(c1.status == ports::PortErrc::none);
  REQUIRE(c1.response_payload == payload);
  REQUIRE(transport.is_peer_connected(server_node));
  REQUIRE(server.active_connections() == 1);

  // Mid-rotation emergency rotation: CA3 replaces compromised CA2 and CA1
  ca::CaRotationCoordinator live_coord(
      raft, sm,
      {scope,
       make_id(0x06),
       1,
       [&](const rpc_tls::AuthenticationPolicy& pol) {
         REQUIRE(transport.commit_policy(pol));
         REQUIRE(server.commit_policy(pol));
       }},
      &transport);

  const auto t0 = std::chrono::steady_clock::now();
  auto emerg = live_coord.rotate(
      {cluster_id, 2, {3, ca3.fingerprint}, now, now, true});
  REQUIRE(emerg);
  REQUIRE(emerg.value().revoked_issuers.size() == 2);
  REQUIRE(!sm.snapshot()->retiring_authority);
  REQUIRE((sm.snapshot()->active_authority == ca::Authority{3, ca3.fingerprint}));

  // Poll until server active_connections drops to 0 (must be < 500 ms)
  while (server.active_connections() > 0) {
    if (std::chrono::steady_clock::now() - t0 > std::chrono::milliseconds(500)) {
      throw std::runtime_error("emergency socket teardown exceeded 500 ms");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0)
          .count();
  REQUIRE(elapsed_ms < 500);
  REQUIRE(!transport.is_peer_connected(server_node));

  // Subsequent request over transport with compromised CA2 cert fails with revoked_key
  REQUIRE(transport.submit(
      ports::RpcRequestView{{server_node, client_node, 2},
                            ports::RpcLane::control,
                            1,
                            1,
                            deadline,
                            payload},
      &sink));
  (void)transport.pump(now * 1'000'000'000ULL, 16);
  const auto c2 = sink.wait_for_one(1);
  REQUIRE(c2.status == ports::PortErrc::revoked_key);

  // Direct handshake attempt with compromised CA2 or CA1 cert is rejected
  const auto pol_after = server.policy();
  rpc_tls::MtlsClient::Config ca1_cli_cfg{
      {ca2.cert_pem, cli_ca1.cert_pem, cli_ca1.key_pem,
       {ca1.cert_pem, ca3.cert_pem}, {}},
      pol_after};
  auto [conn1, err1] =
      rpc_tls::MtlsClient::connect("127.0.0.1", port, ca1_cli_cfg, now);
  REQUIRE(!err1 &&
          (err1.auth_code == rpc_tls::AuthErrc::revoked_certificate ||
           err1.auth_code ==
               rpc_tls::AuthErrc::untrusted_certificate_authority));

  // Direct handshake with new CA3 cert (presenting server cert signed by CA2
  // fails client-side immediately against the rotated policy!)
  rpc_tls::MtlsClient::Config ca3_cli_cfg{
      {ca2.cert_pem, cli_ca3.cert_pem, cli_ca3.key_pem,
       {ca1.cert_pem, ca3.cert_pem}, {}},
      pol_after};
  auto [conn3, err3] =
      rpc_tls::MtlsClient::connect("127.0.0.1", port, ca3_cli_cfg, now);
  REQUIRE(!err3 &&
          (err3.auth_code == rpc_tls::AuthErrc::revoked_certificate ||
           err3.auth_code ==
               rpc_tls::AuthErrc::untrusted_certificate_authority));

  server.stop();

  // Server rotated to CA3 accepts CA3 client and rejects CA2/CA1 clients
  const auto srv_ca3_leaf = pki::create_leaf(ca3, cluster_id, server_node, 204,
                                             "serverAuth", now - 60, now + 1800);
  rpc_tls::MtlsServer::Config srv_ca3_cfg;
  srv_ca3_cfg.bind_host = "127.0.0.1";
  srv_ca3_cfg.bind_port = 0;
  srv_ca3_cfg.credentials = {ca3.cert_pem, srv_ca3_leaf.cert_pem,
                             srv_ca3_leaf.key_pem,
                             {ca1.cert_pem, ca2.cert_pem}, {}};
  srv_ca3_cfg.policy = pol_after;
  srv_ca3_cfg.expected_peer = rpc_tls::PeerPurpose::rpc_client;
  srv_ca3_cfg.io_timeout_ms = 2000;
  rpc_tls::MtlsServer server_ca3(rpc_server, srv_ca3_cfg);
  REQUIRE(server_ca3.start());
  const std::uint16_t port3 = server_ca3.port();

  auto [good_conn3, good_err3] =
      rpc_tls::MtlsClient::connect("127.0.0.1", port3, ca3_cli_cfg, now);
  REQUIRE(good_err3 && good_conn3 && good_conn3->is_open());
  good_conn3->close();

  rpc_tls::MtlsClient::Config ca2_cli_cfg{
      {ca3.cert_pem, cli_ca2.cert_pem, cli_ca2.key_pem,
       {ca1.cert_pem, ca2.cert_pem}, {}},
      pol_after};
  auto [bad_conn2, bad_err2] =
      rpc_tls::MtlsClient::connect("127.0.0.1", port3, ca2_cli_cfg, now);
  if (bad_err2 && bad_conn2) {
    // Wait briefly for server gate rejection to close socket on first read
    auto [pkt, rerr] = bad_conn2->recv_packet(500);
    REQUIRE(!rerr && !pkt);
  }
  server_ca3.stop();
}

class TrackingTransportPort final : public ports::RpcTransportPort {
 public:
  ports::Status submit(const ports::RpcRequestView&,
                       ports::RpcCompletionSink*) override {
    return ports::Status::success();
  }
  ports::Status cancel(const ports::RpcRequestIdentity&) override {
    return ports::Status::success();
  }
  ports::Result<std::size_t> pump(std::uint64_t, std::size_t) override {
    return ports::Result<std::size_t>::success(0);
  }
  bool is_peer_connected(const ports::Uuid&) const noexcept override {
    return false;
  }
  ports::Result<ports::RpcPeerStats> peer_stats(
      const ports::Uuid&) const override {
    return ports::Result<ports::RpcPeerStats>::success({});
  }
  ports::Status grant_credits(const ports::Uuid&, ports::RpcLane,
                              std::size_t) override {
    return ports::Status::success();
  }
  ports::Status close_connections_for_issuer(
      const ports::Digest256& issuer_id) override {
    std::lock_guard<std::mutex> lock(mu_);
    closed_issuers_.push_back(issuer_id);
    return ports::Status::success();
  }
  ports::Status close_connections_for_serial(
      std::span<const ports::Byte> cert_serial) override {
    std::lock_guard<std::mutex> lock(mu_);
    closed_serials_.emplace_back(cert_serial.begin(), cert_serial.end());
    return ports::Status::success();
  }
  std::vector<ports::Digest256> closed_issuers() const {
    std::lock_guard<std::mutex> lock(mu_);
    return closed_issuers_;
  }
  std::size_t closed_serial_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    return closed_serials_.size();
  }

 private:
  mutable std::mutex mu_;
  std::vector<ports::Digest256> closed_issuers_;
  std::vector<ports::Bytes> closed_serials_;
};

void san_multi_malformed_and_hfsc_feature_bits_fail_closed() {
  const auto cluster_id = make_id(0x41);
  const auto node_a = make_id(0x42);
  const auto node_b = make_id(0x43);
  const auto root_ca = pki::create_ca("san-ca", 1, 1);
  const ca::TrustSnapshot snap{
      cluster_id, {1, root_ca.fingerprint}, std::nullopt, 300, 120, 1};
  const std::string valid_uri = "harnessfs://cluster/" + pki::to_hex(cluster_id) +
                                "/node/" + pki::to_hex(node_a) + "/gen/1";
  const std::string second_uri = "harnessfs://cluster/" + pki::to_hex(cluster_id) +
                                 "/node/" + pki::to_hex(node_b) + "/gen/1";

  const auto multi_san = pki::create_leaf(
      root_ca, cluster_id, node_a, 10, "clientAuth", 1'000, 1'200, true,
      pki::KeyAlgorithm::ec_p256, std::nullopt, false,
      "URI:" + valid_uri + ",URI:" + second_uri);
  auto multi_res = ca::verify_x509(
      snap, {multi_san.cert_der, ca::CertificateEncoding::der, {},
             {root_ca.cert_der}, {}, rpc_tls::PeerPurpose::rpc_client},
      1'100);
  REQUIRE(!multi_res &&
          multi_res.status.code == ca::CertificateErrc::malformed_certificate);

  const auto malformed_first = pki::create_leaf(
      root_ca, cluster_id, node_a, 11, "clientAuth", 1'000, 1'200, true,
      pki::KeyAlgorithm::ec_p256, std::nullopt, false,
      "URI:harnessfs://cluster/evil,URI:" + valid_uri);
  auto mal_res = ca::verify_x509(
      snap, {malformed_first.cert_der, ca::CertificateEncoding::der, {},
             {root_ca.cert_der}, {}, rpc_tls::PeerPurpose::rpc_client},
      1'100);
  REQUIRE(!mal_res &&
          mal_res.status.code == ca::CertificateErrc::malformed_certificate);

  const auto non_hfs_plus_valid = pki::create_leaf(
      root_ca, cluster_id, node_a, 12, "clientAuth", 1'000, 1'200, true,
      pki::KeyAlgorithm::ec_p256, std::nullopt, false,
      "URI:https://spiffe.example/id,URI:" + valid_uri);
  REQUIRE(ca::verify_x509(
      snap, {non_hfs_plus_valid.cert_der, ca::CertificateEncoding::der, {},
             {root_ca.cert_der}, {}, rpc_tls::PeerPurpose::rpc_client},
      1'100));

  ca::StateMachine sm;
  harnessfs::format::RaftCommandV2 hfsc;
  hfsc.cluster_uuid = cluster_id;
  hfsc.client_uuid = make_id(0x09);
  hfsc.session_epoch = 1;
  hfsc.request_sequence = 1;
  hfsc.opcode =
      static_cast<std::uint16_t>(harnessfs::format::RaftCommandKindV2::rotate_ca);
  hfsc.required_features = 0;
  hfsc.body = ca::encode_command(
      ca::BootstrapCommand{cluster_id, {1, root_ca.fingerprint}, 300, 120});
  REQUIRE(sm.apply_committed(hfsc, 1, 1, 1).code ==
          ca::StateErrc::malformed_command);
  hfsc.opcode = static_cast<std::uint16_t>(
      harnessfs::format::RaftCommandKindV2::revoke_issuer);
  hfsc.body = ca::encode_command(
      ca::RevokeIssuerCommand{cluster_id, root_ca.fingerprint});
  REQUIRE(sm.apply_committed(hfsc, 1, 1, 1).code ==
          ca::StateErrc::malformed_command);
}

void concurrent_coordinator_revokes_all_and_tears_down_emergencies() {
  const auto cluster_id = make_id(0x51);
  const auto ca1 = pki::create_ca("c-ca1", 1, 1);
  const auto ca2 = pki::create_ca("c-ca2", 2, 2);
  const auto ca3 = pki::create_ca("c-ca3", 3, 3);
  ports::AuthorityScope scope{cluster_id, make_id(0x01), {}, 1};

  {
    InMemoryRaftLogPort raft(scope);
    ca::StateMachine sm;
    TrackingTransportPort transport;
    ca::CaRotationCoordinator coord(raft, sm, {scope, make_id(0x02), 1, {}},
                                    &transport);
    REQUIRE(coord.bootstrap({cluster_id, {1, ca1.fingerprint}, 3600, 300}));

    std::atomic<bool> go{false};
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
      workers.emplace_back([&, t]() {
        while (!go.load(std::memory_order_acquire)) {
        }
        for (int i = 0; i < 20; ++i) {
          ca::CertificateSerial ser{static_cast<std::uint8_t>(t + 1),
                                    static_cast<std::uint8_t>(i + 1)};
          auto res = coord.revoke_serial({cluster_id, std::move(ser)});
          REQUIRE(res);
        }
      });
    }
    go.store(true, std::memory_order_release);
    for (auto& w : workers) w.join();
    REQUIRE(sm.snapshot()->revoked_serials.size() == 80);
    REQUIRE(transport.closed_serial_count() == 80);
  }

  {
    InMemoryRaftLogPort raft(scope);
    ca::StateMachine sm;
    TrackingTransportPort transport;
    ca::CaRotationCoordinator coord(raft, sm, {scope, make_id(0x03), 1, {}},
                                    &transport);
    REQUIRE(coord.bootstrap({cluster_id, {1, ca1.fingerprint}, 3600, 300}));

    std::atomic<bool> go{false};
    ports::Result<ca::RotationOutcome> emerg_res =
        ports::Result<ca::RotationOutcome>::failure(ports::PortErrc::internal_error);
    std::thread t_norm([&]() {
      while (!go.load(std::memory_order_acquire)) {
      }
      REQUIRE(coord.rotate(
          {cluster_id, 1, {2, ca2.fingerprint}, 1'000, 1'200, false}));
    });
    std::thread t_emerg([&]() {
      while (!go.load(std::memory_order_acquire)) {
      }
      while (true) {
        auto r = coord.rotate(
            {cluster_id, 2, {3, ca3.fingerprint}, 1'010, 1'010, true});
        if (r) {
          emerg_res = std::move(r);
          break;
        }
        REQUIRE(r.error().code == ports::PortErrc::stale_epoch);
        std::this_thread::yield();
      }
    });
    go.store(true, std::memory_order_release);
    t_norm.join();
    t_emerg.join();

    REQUIRE(emerg_res);
    REQUIRE(emerg_res.value().revoked_issuers.size() == 2);
    const auto closed = transport.closed_issuers();
    REQUIRE(closed.size() == 2);
    REQUIRE(sm.snapshot()->revoked_issuers.size() == 2);

    // A separate coordinator seeing stale committed_index must fail, never succeed silently.
    InMemoryRaftLogPort stale_raft(scope);
    ca::CaRotationCoordinator stale_coord(stale_raft, sm,
                                          {scope, make_id(0x04), 1, {}});
    auto stale = stale_coord.revoke_serial({cluster_id, {0x99}});
    REQUIRE(!stale && stale.error().code == ports::PortErrc::stale_epoch);
  }
}

}  // namespace

int main() {
  try {
    verify_ec_p256_and_ed25519_der_pem_and_intermediate_chains();
    cf_cluster_security_persistence_round_trip_and_corruption();
    emergency_rotation_mid_rotation_drops_live_mtls_sockets_under_500ms();
    san_multi_malformed_and_hfsc_feature_bits_fail_closed();
    concurrent_coordinator_revokes_all_and_tears_down_emergencies();
  } catch (const std::exception& exception) {
    std::cerr << exception.what() << '\n';
    return 1;
  }
  return 0;
}
