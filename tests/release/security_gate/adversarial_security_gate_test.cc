#include "normalizer.hpp"

#include "harnessfs/capability/authorization/authorization.hpp"
#include "harnessfs/capability/token/token.hpp"
#include "harnessfs/client/security/security.hpp"
#include "harnessfs/edition/rpc.hpp"
#include "harnessfs/plan/operation_plan.hpp"
#include "harnessfs/platform/crypto/ed25519.hpp"
#include "harnessfs/platform/crypto/random.hpp"
#include "harnessfs/platform/crypto/sha256.hpp"
#include "harnessfs/rpc/service/service.hpp"
#include "harnessfs/rpc/tls/mtls.hpp"
#include "harnessfs/security/ca/ca.hpp"
#include "harnessfs/session/session.hpp"
#include "harnessfs/topology/device/block_device.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"
#include "tests/cpp/security/ca/test_pki.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <type_traits>
#include <unistd.h>
#include <vector>

namespace {

namespace authz = harnessfs::capability::authorization;
namespace boot = harnessfs::community::bootstrap;
namespace ca = harnessfs::security::ca;
namespace cap_tok = harnessfs::capability::token;
namespace cli_sec = harnessfs::client::security;
namespace crypto = harnessfs::platform::crypto;
namespace dev = harnessfs::topology::device;
namespace edition = harnessfs::edition;
namespace pki = harnessfs::security::ca::test_pki;
namespace plan = harnessfs::plan;
namespace ports = harnessfs::platform::ports;
namespace release = harnessfs::release;
namespace rpc_frame = harnessfs::rpc::frame;
namespace rpc_svc = harnessfs::rpc::service;
namespace rpc_tls = harnessfs::rpc::tls;
namespace sess = harnessfs::session;

static_assert(!std::is_default_constructible_v<rpc_svc::DispatchPasskey>,
              "SEC-002 DispatchPasskey must not be default-constructible");
static_assert(!std::is_copy_constructible_v<rpc_svc::DispatchPasskey>,
              "SEC-002 DispatchPasskey must not be copy-constructible");

#define CHECK_SEC(cond)                                                        \
  do {                                                                         \
    if (!(cond)) {                                                             \
      throw std::runtime_error(std::string("SEC-007 check failed: ") + #cond + \
                               " at line " + std::to_string(__LINE__));        \
    }                                                                          \
  } while (false)

struct ScopedTempDir {
  std::filesystem::path path;
  explicit ScopedTempDir(std::string_view label) {
    const auto rnd = crypto::random_u64();
    CHECK_SEC(static_cast<bool>(rnd));
    path = std::filesystem::temp_directory_path() /
           ("hfs_sec007_" + std::string(label) + "_" +
            std::to_string(static_cast<unsigned long>(::getpid())) + "_" +
            std::to_string(rnd.value()));
    CHECK_SEC(::mkdir(path.c_str(), 0700) == 0);
  }
  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

void put16(std::vector<std::uint8_t>& b, std::size_t at, std::uint16_t v) {
  b[at] = static_cast<std::uint8_t>(v & 0xffU);
  b[at + 1] = static_cast<std::uint8_t>((v >> 8U) & 0xffU);
}
void put32(std::vector<std::uint8_t>& b, std::size_t at, std::uint32_t v) {
  for (std::size_t i = 0; i < 4; ++i) b[at + i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xffU);
}
void put64(std::vector<std::uint8_t>& b, std::size_t at, std::uint64_t v) {
  for (std::size_t i = 0; i < 8; ++i) b[at + i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xffU);
}

void write_shdr64(std::vector<std::uint8_t>& buf, std::size_t base, std::uint32_t name_off,
                  std::uint32_t sh_type, std::uint64_t sh_flags, std::uint64_t sh_offset, std::uint64_t sh_size) {
  put32(buf, base + 0, name_off);
  put32(buf, base + 4, sh_type);
  put64(buf, base + 8, sh_flags);
  put64(buf, base + 24, sh_offset);
  put64(buf, base + 32, sh_size);
  put64(buf, base + 48, 1);
}

void write_phdr64(std::vector<std::uint8_t>& buf, std::size_t base, std::uint32_t p_type,
                  std::uint32_t p_flags, std::uint64_t p_offset, std::uint64_t p_filesz) {
  put32(buf, base + 0, p_type);
  put32(buf, base + 4, p_flags);
  put64(buf, base + 8, p_offset);
  put64(buf, base + 16, 0x400000ULL + p_offset);
  put64(buf, base + 24, 0x400000ULL + p_offset);
  put64(buf, base + 32, p_filesz);
  put64(buf, base + 40, p_filesz);
  put64(buf, base + 48, 0x1000ULL);
}

std::vector<std::uint8_t> make_valid_elf64(std::uint8_t comment_fill, std::uint8_t dbg_fill, std::uint8_t code_byte) {
  static constexpr char kNames[] = "\0.text\0.rodata\0.comment\0.gnu_debuglink\0.shstrtab";
  constexpr std::size_t kPhOff = 0x40, kShOff = 0x200;
  std::vector<std::uint8_t> elf(kShOff + 6 * 64, 0);
  elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
  elf[4] = 2; elf[5] = 1; elf[6] = 1;
  put16(elf, 16, 2); put16(elf, 18, 0x3e); put32(elf, 20, 1);
  put64(elf, 32, kPhOff); put64(elf, 40, kShOff);
  put16(elf, 52, 64); put16(elf, 54, 56); put16(elf, 56, 1);
  put16(elf, 58, 64); put16(elf, 60, 6); put16(elf, 62, 5);
  write_phdr64(elf, kPhOff, 1U, 5U, 0x0, 0x180);
  std::fill(elf.begin() + 0x100, elf.begin() + 0x140, code_byte);
  std::fill(elf.begin() + 0x140, elf.begin() + 0x160, std::uint8_t{0x5a});
  std::fill(elf.begin() + 0x180, elf.begin() + 0x1a0, comment_fill);
  std::fill(elf.begin() + 0x1a0, elf.begin() + 0x1b4, dbg_fill);
  std::memcpy(elf.data() + 0x1c0, kNames, sizeof(kNames));
  write_shdr64(elf, kShOff + 1 * 64, 1, 1, 0x6, 0x100, 0x40);
  write_shdr64(elf, kShOff + 2 * 64, 7, 1, 0x2, 0x140, 0x20);
  write_shdr64(elf, kShOff + 3 * 64, 15, 1, 0x0, 0x180, 0x20);
  write_shdr64(elf, kShOff + 4 * 64, 24, 1, 0x0, 0x1a0, 0x14);
  write_shdr64(elf, kShOff + 5 * 64, 39, 3, 0x0, 0x1c0, sizeof(kNames));
  return elf;
}

bool expect_normalizer_rejects(std::span<const std::uint8_t> image) {
  try { (void)release::normalize_image(image); } catch (const std::exception&) { return true; }
  return false;
}

// 1. SEC-007: Overlap-Safe & 64-Bit Overflow-Safe ELF64 Normalizer
void test_sec007_elf64_normalizer() {
  const auto n1 = release::normalize_image(make_valid_elf64(0x41, 0x42, 0x90));
  const auto n2 = release::normalize_image(make_valid_elf64(0xfe, 0x11, 0x90));
  const auto n_diff = release::normalize_image(make_valid_elf64(0x41, 0x42, 0xcc));
  CHECK_SEC(n1.bytes == n2.bytes && n1.bytes != n_diff.bytes);
  CHECK_SEC((n1.cleared_sections == std::vector<std::string>{".comment", ".gnu_debuglink"}));

  // Overlap with SHF_ALLOC (.text, .rodata), PT_LOAD, self-SHF_ALLOC, Ehdr, PHDR, .shstrtab, SHDR
  for (auto [flags, off, sz] : std::vector<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>>{
           {0x0, 0x130, 0x20}, {0x0, 0x150, 0x18}, {0x0, 0x168, 0x10}, {0x2, 0x180, 0x20},
           {0x0, 0x010, 0x10}, {0x0, 0x048, 0x10}, {0x0, 0x1c4, 0x10}, {0x0, 0x210, 0x10},
           {0x0, 0xfffffffffffffff0ULL, 0x20}}) {
    auto bad = make_valid_elf64(0x41, 0x42, 0x90);
    write_shdr64(bad, 0x200 + 3 * 64, 15, 1, flags, off, sz);
    CHECK_SEC(expect_normalizer_rejects(bad));
  }
  auto wrap_ph = make_valid_elf64(0x41, 0x42, 0x90);
  write_phdr64(wrap_ph, 0x40, 1U, 5U, 0xffffffffffffff00ULL, 0x200);
  CHECK_SEC(expect_normalizer_rejects(wrap_ph));
}

rpc_tls::Identity make_id16(std::uint8_t seed) {
  rpc_tls::Identity out{};
  for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(seed + i);
  return out;
}

// 2. SEC-002: mTLS 1.3 Cipher Pinning, Zero-Ticket/Zero-Cache Resumption Disabled & Socket Teardown
void test_sec002_mtls13_and_passkey() {
  const auto kNow = static_cast<std::uint64_t>(std::time(nullptr));
  const auto cluster_id = make_id16(0x10), srv_node = make_id16(0x20), cli_node = make_id16(0x30);
  auto root_ca = pki::create_ca("sec007-root-ca", 1, 1, pki::KeyAlgorithm::ec_p256, kNow - 300, kNow + 86'400);
  auto srv_leaf = pki::create_leaf(root_ca, cluster_id, srv_node, 10, "serverAuth", kNow - 60, kNow + 600);
  auto cli_leaf = pki::create_leaf(root_ca, cluster_id, cli_node, 11, "clientAuth", kNow - 60, kNow + 600);

  rpc_tls::AuthenticationPolicy pol{};
  pol.cluster_id = cluster_id;
  pol.active_authority_generation = 1;
  pol.active_issuer_fingerprint = root_ca.fingerprint;
  pol.maximum_certificate_lifetime_seconds = 3'600;
  pol.commit_index = 1;

  constexpr rpc_frame::Identifier kEchoOp{'s', 'e', 'c', '7', '-', 'e', 'c', 'h', 'o', 0, 0, 0, 0, 0, 0, 1};
  int dispatch_count = 0;
  rpc_svc::Dispatcher disp;
  CHECK_SEC(disp.register_handler(kEchoOp, [&](const rpc_frame::Frame& req, std::stop_token) {
    ++dispatch_count;
    return rpc_svc::HandlerResult::success(req.payload);
  }));
  rpc_svc::Server rpc_server(std::move(disp));

  rpc_tls::MtlsServer::Config scfg;
  scfg.bind_host = "127.0.0.1";
  scfg.bind_port = 0;
  scfg.credentials = {root_ca.cert_pem, srv_leaf.cert_pem, srv_leaf.key_pem};
  scfg.policy = pol;
  scfg.expected_peer = rpc_tls::PeerPurpose::rpc_client;
  scfg.clock_unix_nanos = [kNow]() { return kNow * 1'000'000'000ULL; };

  rpc_tls::MtlsServer server(rpc_server, std::move(scfg));
  CHECK_SEC(server.start());
  rpc_tls::MtlsClient::Config ccfg;
  ccfg.credentials = {root_ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem};
  ccfg.policy = pol;

  auto make_echo_wire = [&](std::uint8_t sid) {
    rpc_frame::Frame req;
    req.header.protocol = harnessfs::rpc::version::kCurrent;
    req.header.message_type = rpc_frame::MessageType::request;
    req.header.cluster_epoch = 1;
    req.header.operation_id = kEchoOp;
    req.header.deadline_unix_nanos = std::numeric_limits<std::uint64_t>::max();
    req.header.session_id = make_id16(sid);
    req.header.write_epoch = 2;
    req.header.object_generation = 3;
    req.payload = {0xde, 0xad, 0xbe, 0xef};
    req.header.payload_length = static_cast<std::uint32_t>(req.payload.size());
    auto wire = rpc_frame::encode(req);
    CHECK_SEC(wire.bytes.has_value());
    return *wire.bytes;
  };

  for (int attempt = 0; attempt < 2; ++attempt) {
    auto [conn, err] = rpc_tls::MtlsClient::connect("127.0.0.1", server.port(), ccfg, kNow);
    CHECK_SEC(static_cast<bool>(err) && conn != nullptr);
    CHECK_SEC(conn->info().tls_version == "TLSv1.3");
    CHECK_SEC(conn->info().cipher_name == "TLS_AES_256_GCM_SHA384" ||
              conn->info().cipher_name == "TLS_CHACHA20_POLY1305_SHA256");
    CHECK_SEC(!conn->info().session_reused && conn->info().tickets_received == 0);
    auto [resp, io_err] = conn->exchange_packet(make_echo_wire(0x40));
    CHECK_SEC(static_cast<bool>(io_err) && resp.has_value());
    if (attempt == 1) CHECK_SEC(server.close_connections_for_serial(cli_leaf.serial) >= 1);
    conn->close();
  }
  CHECK_SEC(dispatch_count == 2);

  // Plaintext TCP injection rejected at TLS record layer
  const int raw_fd = ::socket(AF_INET, SOCK_STREAM, 0);
  CHECK_SEC(raw_fd >= 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(server.port());
  CHECK_SEC(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
  CHECK_SEC(::connect(raw_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  const char plain[] = "GET / HTTP/1.1\r\n\r\n";
  (void)::send(raw_fd, plain, sizeof(plain) - 1, 0);
  char sink[64]{};
  (void)::recv(raw_fd, sink, sizeof(sink), 0);
  ::close(raw_fd);
  CHECK_SEC(dispatch_count == 2);

  // Rogue-CA client certificate rejected
  auto rogue_ca = pki::create_ca("rogue-ca", 99, 1, pki::KeyAlgorithm::ec_p256, kNow - 300, kNow + 86'400);
  auto rogue_leaf = pki::create_leaf(rogue_ca, cluster_id, cli_node, 77, "clientAuth", kNow - 60, kNow + 600);
  auto bad_cfg = ccfg;
  bad_cfg.credentials = {root_ca.cert_pem, rogue_leaf.cert_pem, rogue_leaf.key_pem};
  auto [bad_conn, bad_err] = rpc_tls::MtlsClient::connect("127.0.0.1", server.port(), bad_cfg, kNow);
  if (bad_err && bad_conn != nullptr) {
    auto [bad_resp, ex_err] = bad_conn->exchange_packet(make_echo_wire(0x41), 1500);
    CHECK_SEC(!static_cast<bool>(ex_err) && !bad_resp.has_value());
    bad_conn->close();
  }
  CHECK_SEC(dispatch_count == 2);
  server.stop();
}

class LocalRaftLogStub final : public ports::RaftLogPort {
 public:
  explicit LocalRaftLogStub(ports::AuthorityScope scope) : scope_(scope) {}
  ports::Status verify_read_barrier(const ports::AuthorityScope& s, std::uint64_t) const override {
    return s == scope_ ? ports::Status::success() : ports::Status::failure(ports::PortErrc::invalid_argument);
  }
  ports::Status verify_quorum_proof(const ports::QuorumProof& p, std::uint64_t) const override {
    return p.scope == scope_ ? ports::Status::success() : ports::Status::failure(ports::PortErrc::invalid_argument);
  }
  bool is_leader(const ports::AuthorityScope& s) const noexcept override { return s == scope_; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest&) override {
    std::lock_guard<std::mutex> lk(mu_);
    return ports::Result<ports::RaftProposeResult>::success({++idx_, term_, {}});
  }
  ports::Result<ports::RaftProgressSnapshot> current_progress(const ports::AuthorityScope&) const override {
    std::lock_guard<std::mutex> lk(mu_);
    return ports::Result<ports::RaftProgressSnapshot>::success({scope_, ports::RaftRole::leader, term_, idx_, idx_, 1, true});
  }
  ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override {
    std::lock_guard<std::mutex> lk(mu_);
    return idx_;
  }
  ports::Result<ports::RaftLogIndex> submit_trust_command(const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    std::lock_guard<std::mutex> lk(mu_);
    return ports::Result<ports::RaftLogIndex>::success(++idx_);
  }
  ports::Result<ports::RaftLogIndex> submit_joint_config(const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    std::lock_guard<std::mutex> lk(mu_);
    return ports::Result<ports::RaftLogIndex>::success(++idx_);
  }
  ports::Result<harnessfs::format::QuorumCertV21> certify_quorum_cert(
      const ports::AuthorityScope&, const harnessfs::format::QuorumCertV21& tmpl) override {
    return ports::Result<harnessfs::format::QuorumCertV21>::success(tmpl);
  }

 private:
  ports::AuthorityScope scope_;
  mutable std::mutex mu_;
  ports::RaftLogIndex idx_{0};
  ports::RaftTerm term_{1};
};

// 3. SEC-003: X.509 CA Chain, Fingerprint Pinning, EKU, CRL & Emergency Rotation
void test_sec003_x509_ca_and_emergency_rotation() {
  const auto cluster_id = make_id16(0x55), subj_id = make_id16(0x66);
  auto ca1 = pki::create_ca("ca-gen1", 1, 1), ca2 = pki::create_ca("ca-gen2", 2, 2);
  auto ca3 = pki::create_ca("ca-gen3", 3, 3), rogue_ca = pki::create_ca("ca-rogue-gen1", 9, 1);

  ca::TrustSnapshot snap{};
  snap.cluster_id = cluster_id;
  snap.active_authority = {1, ca1.fingerprint};
  snap.maximum_certificate_lifetime_seconds = 3'600;
  snap.maximum_rotation_overlap_seconds = 600;
  snap.commit_index = 1;
  snap.trusted_ca_pems = {ca1.cert_pem};

  auto valid_leaf = pki::create_leaf(ca1, cluster_id, subj_id, 101, "clientAuth", 1'000, 1'200);
  CHECK_SEC(static_cast<bool>(ca::verify_x509(
      snap, {valid_leaf.cert_der, ca::CertificateEncoding::der, {}, {ca1.cert_der}, {}, rpc_tls::PeerPurpose::rpc_client}, 1'100)));

  auto rogue_leaf = pki::create_leaf(rogue_ca, cluster_id, subj_id, 102, "clientAuth", 1'000, 1'200);
  CHECK_SEC(!static_cast<bool>(ca::verify_x509(
      snap, {rogue_leaf.cert_der, ca::CertificateEncoding::der, {}, {ca1.cert_der}, {}, rpc_tls::PeerPurpose::rpc_client}, 1'100)));

  auto wrong_eku = pki::create_leaf(ca1, cluster_id, subj_id, 103, "serverAuth", 1'000, 1'200);
  const auto eku_res = ca::verify_x509(
      snap, {wrong_eku.cert_der, ca::CertificateEncoding::der, {}, {ca1.cert_der}, {}, rpc_tls::PeerPurpose::rpc_client}, 1'100);
  CHECK_SEC(!static_cast<bool>(eku_res) && eku_res.status.code == ca::CertificateErrc::wrong_extended_key_usage);

  auto crl = pki::create_crl(ca1, {valid_leaf.serial}, 900, 2'000);
  CHECK_SEC(!static_cast<bool>(ca::verify_x509(
      snap, {valid_leaf.cert_der, ca::CertificateEncoding::der, {}, {ca1.cert_der}, {crl.der}, rpc_tls::PeerPurpose::rpc_client}, 1'100)));

  ports::AuthorityScope scope{};
  scope.cluster_uuid = cluster_id;
  LocalRaftLogStub raft_stub(scope);
  ca::StateMachine sm;
  ca::CaRotationCoordinator coord(raft_stub, sm, {scope, make_id16(0x77), 1, {}});
  CHECK_SEC(static_cast<bool>(coord.bootstrap({cluster_id, {1, ca1.fingerprint}, 3'600, 600})));
  CHECK_SEC(static_cast<bool>(coord.rotate({cluster_id, 1, {2, ca2.fingerprint}, 1'000, 1'300, false})));
  CHECK_SEC(!static_cast<bool>(coord.rotate({cluster_id, 2, {3, ca3.fingerprint}, 1'050, 1'350, false})));
  CHECK_SEC(static_cast<bool>(coord.rotate({cluster_id, 2, {3, ca3.fingerprint}, 1'050, 1'050, true})));
  const auto post_snap = sm.snapshot();
  CHECK_SEC(post_snap.has_value() && post_snap->active_authority.generation == 3 &&
            !post_snap->retiring_authority.has_value() && !post_snap->revoked_issuers.empty());
}

// 4. SEC-004: Ed25519 Capabilities, 5-Way Key Isolation, Replay Ledger & Session Fencing
void test_sec004_capabilities_replay_and_session_fencing() {
  cap_tok::IssuerId issuer_id{};
  issuer_id.fill(0xa1);
  ports::AuthorityScope scope{};
  scope.cluster_uuid = make_id16(0x11);
  scope.authority_epoch = 2;

  auto issuer = cap_tok::Issuer::generate(issuer_id, 1, scope);
  CHECK_SEC(issuer.has_value());
  cap_tok::Verifier verifier;
  CHECK_SEC(verifier.trust(issuer->trusted_issuer()));

  auto sm_res = sess::StateMachine::create({}, 5, 1'000);
  CHECK_SEC(static_cast<bool>(sm_res));
  auto sm = std::move(sm_res.value);
  auto open_res = sm.open_session(sess::ClientId{make_id16(0x42)}, 1'500, 1);
  CHECK_SEC(static_cast<bool>(open_res));
  const auto sess_tok = open_res.value;

  cap_tok::Grant grant{};
  grant.cluster = scope.cluster_uuid;
  grant.principal = make_id16(0x99);
  grant.object.fill(0x55);
  grant.operation = cap_tok::Operation::mutate_file;
  grant.term = 5;
  grant.session = sess_tok;
  grant.not_before_unix_seconds = 1'000;
  grant.expires_at_unix_seconds = 1'060;
  grant.token_id = make_id16(0x71);
  grant.scope = scope;
  grant.key_epoch = 1;
  grant.target_ino = 42;

  auto encoded = issuer->issue(grant);
  CHECK_SEC(encoded.has_value() && verifier.verify(*encoded, 1'010).has_value());
  auto tampered = *encoded;
  tampered[12] ^= std::byte{0x01};
  CHECK_SEC(!verifier.verify(tampered, 1'010).has_value());

  auto ledger = std::make_shared<cap_tok::ReplayLedger>(cap_tok::ReplayLedgerConfig{2, 5});
  authz::Gate gate(verifier, &sm, []() { return std::uint64_t{1'010}; }, ledger, scope);
  authz::Request auth_req{grant.cluster, grant.principal, grant.object, grant.operation, grant.term, grant.session};
  CHECK_SEC(gate.authorize(*encoded, auth_req) == authz::Decision::allow);
  CHECK_SEC(gate.authorize(*encoded, auth_req) == authz::Decision::deny);
  CHECK_SEC(static_cast<bool>(ledger->check_and_mark(make_id16(0x72), 1'060, 1'010)));
  const auto cap_status = ledger->check_and_mark(make_id16(0x73), 1'060, 1'010);
  CHECK_SEC(!static_cast<bool>(cap_status) && cap_status.error().code == ports::PortErrc::overloaded);

  CHECK_SEC(verifier.revoke_issuer(issuer_id, 3) && !verifier.verify(*encoded, 1'010).has_value());

  authz::CapabilityAuthService auth_svc;
  auto kp = crypto::ed25519_generate();
  CHECK_SEC(static_cast<bool>(kp));
  ports::ScopedKeyDescriptor desc{};
  desc.key_id.fill(0x33);
  desc.role = ports::KeyRole::capability_issuer;
  desc.key_epoch = 1;
  desc.scope = scope;
  desc.public_key = kp.value().public_key;
  CHECK_SEC(static_cast<bool>(auth_svc.register_key_role(desc)));
  auto cross_role = desc;
  cross_role.key_id.fill(0x34);
  cross_role.role = ports::KeyRole::node_receipt;
  CHECK_SEC(!static_cast<bool>(auth_svc.register_key_role(cross_role)));

  sess::Request sreq{sess_tok, 1, 5, {std::byte{0xaa}}};
  auto r1 = sm.apply(sreq, 2, [](std::span<const std::byte>) { return sess::Bytes{std::byte{0x01}}; });
  CHECK_SEC(static_cast<bool>(r1) && r1.value.disposition == sess::Disposition::committed);
  auto r_rep = sm.apply(sreq, 3, [](std::span<const std::byte>) { return sess::Bytes{std::byte{0x02}}; });
  CHECK_SEC(static_cast<bool>(r_rep) && r_rep.value.disposition == sess::Disposition::replayed);
  CHECK_SEC(static_cast<bool>(sm.advance_term(6, 4)));
  auto stale_rep = sm.apply(sreq, 5, [](std::span<const std::byte>) { return sess::Bytes{}; });
  CHECK_SEC(!static_cast<bool>(stale_rep) && stale_rep.status.code == sess::Errc::stale_term);
  CHECK_SEC(static_cast<bool>(sm.fence_session(sess_tok, sess::FenceReason::administrative, 6)));
  auto fenced_rep = sm.apply({sess_tok, 1, 6, {std::byte{0xaa}}}, 7, [](std::span<const std::byte>) { return sess::Bytes{}; });
  CHECK_SEC(!static_cast<bool>(fenced_rep) && fenced_rep.status.code == sess::Errc::session_fenced);
}

// 5. SEC-005: POSIX Mode, Supplementary Groups, SGID/SUID Clearing, ACL & Xattr Quotas
void test_sec005_posix_acl_sgid_and_xattr_quota() {
  const cli_sec::InodeHandle root{1, 1}, sgid_dir{2, 1}, priv_file{3, 1}, attempt_sgid{4, 1}, sym{5, 1};
  cli_sec::MemorySecurity sec(root, 0755, 0, 0);
  const auto root_caller = cli_sec::make_fuse_caller_identity(0, 0, {}).value();
  const auto u1000 = cli_sec::make_fuse_caller_identity(1000, 2000, {}).value();
  const auto u1001_outsider = cli_sec::make_fuse_caller_identity(1001, 1001, {}).value();
  const std::uint32_t supp[] = {2000U};
  const auto u1001_member = cli_sec::make_fuse_caller_identity(1001, 1001, supp).value();

  CHECK_SEC(static_cast<bool>(sec.create(root_caller, root, sgid_dir, cli_sec::NodeKind::directory, 02777)));
  CHECK_SEC(static_cast<bool>(sec.chown(root_caller, sgid_dir, 0, 3000)));
  CHECK_SEC(static_cast<bool>(sec.chmod(root_caller, sgid_dir, 02777)));
  CHECK_SEC(static_cast<bool>(sec.create(u1000, sgid_dir, priv_file, cli_sec::NodeKind::regular, 0640)));
  CHECK_SEC(static_cast<bool>(sec.chown(root_caller, priv_file, 1000, 2000)));
  CHECK_SEC(static_cast<bool>(sec.chmod(u1000, priv_file, 0640)));

  CHECK_SEC(!static_cast<bool>(sec.open(u1001_outsider, priv_file, {cli_sec::OpenMode::read_only})));
  CHECK_SEC(static_cast<bool>(sec.open(u1001_member, priv_file, {cli_sec::OpenMode::read_only})));

  auto created = sec.create(u1001_outsider, sgid_dir, attempt_sgid, cli_sec::NodeKind::regular, 02755);
  CHECK_SEC(static_cast<bool>(created) && (created.value().mode & 02000U) == 0U);

  CHECK_SEC(static_cast<bool>(sec.chmod(root_caller, priv_file, 06766)));
  auto post_write = sec.on_data_write(u1001_outsider, priv_file);
  CHECK_SEC(static_cast<bool>(post_write) && (post_write.value().mode & 06000U) == 0U);

  CHECK_SEC(static_cast<bool>(sec.create(u1000, sgid_dir, sym, cli_sec::NodeKind::symlink, 0777)));
  cli_sec::PosixAcl minimal_acl{{{cli_sec::AclEntryTag::user_obj, std::nullopt, 7},
                                 {cli_sec::AclEntryTag::group_obj, std::nullopt, 5},
                                 {cli_sec::AclEntryTag::other, std::nullopt, 0}}};
  CHECK_SEC(sec.set_acl(u1000, sym, cli_sec::AclType::access, minimal_acl).number == EOPNOTSUPP);

  for (std::size_t i = 0; i < 1024; ++i) {
    CHECK_SEC(!static_cast<bool>(sec.set_xattr(u1000, priv_file, "user.k" + std::to_string(i), {})));
  }
  CHECK_SEC(sec.set_xattr(u1000, priv_file, "user.overflow", {}).number == ENOSPC);
}

class FileBlockProbeOps final : public dev::DeviceProbeOps {
 public:
  dev::DeviceOpenStatus inspect_open_fd(int, const struct stat& st, dev::FdProbeInfo& out) const override {
    out.stable_id = "disk-uuid-sec007";
    out.capacity_bytes = static_cast<std::uint64_t>(st.st_size);
    out.is_block_device = true;
    return {};
  }
};

// 6. SEC-006: Device-FD TOCTOU O_NOFOLLOW, v0.1 1 MiB Guard & Plan Symlink/Bounds Guard
void test_sec006_device_nofollow_v01_guard_and_plan_io() {
  ScopedTempDir tmp("sec006");
  const auto disk_path = tmp.path / "golden_v01.img";
  {
    std::vector<char> zeros(2 * 1024 * 1024, '\0');
    std::memcpy(zeros.data() + dev::kLegacyV01FirstSlotOffset,
                dev::kLegacyV01OneHostMagic.data(), dev::kLegacyV01OneHostMagic.size());
    std::ofstream out(disk_path, std::ios::binary);
    out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
  }
  const auto sym_disk = tmp.path / "symlink_disk.img";
  std::filesystem::create_symlink(disk_path, sym_disk);
  const auto sym_res = dev::open_and_probe_device(sym_disk.string());
  CHECK_SEC(!static_cast<bool>(sym_res) && sym_res.status.error == dev::DeviceOpenErrc::symlink_rejected);

  const auto reg_res = dev::open_and_probe_device(disk_path.string());
  CHECK_SEC(!static_cast<bool>(reg_res) && reg_res.status.error == dev::DeviceOpenErrc::not_a_block_device);

  FileBlockProbeOps file_probe;
  const auto v01_res = dev::open_and_probe_device(disk_path.string(), {}, file_probe);
  CHECK_SEC(!static_cast<bool>(v01_res) &&
            v01_res.status.error == dev::DeviceOpenErrc::legacy_v01_one_host_format_detected);

  const auto target_catalog = tmp.path / "real_catalog.ndjson";
  { std::ofstream out(target_catalog, std::ios::binary); out << std::string(4096, 'A'); }
  const auto sym_catalog = tmp.path / "sym_catalog.ndjson";
  std::filesystem::create_symlink(target_catalog, sym_catalog);

  plan::PlanSpec spec{};
  spec.operation = "fsck";
  spec.cluster = {"cluster-sec007", 1};
  spec.devices = {{"node-1", "disk-1", 1024ULL * 1024ULL, 1}};
  spec.baseline = {1, "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"};
  spec.issued_at_unix_seconds = 100;
  spec.expires_at_unix_seconds = 200;
  auto created_plan = plan::OperationPlan::create(spec);
  CHECK_SEC(static_cast<bool>(created_plan));
  CHECK_SEC(plan::DurablePlanCatalog(sym_catalog).stage(*created_plan.plan).code != plan::Errc::none);
  CHECK_SEC(plan::DurablePlanCatalog(target_catalog, 512).check_staged(*created_plan.plan).code != plan::Errc::none);
}

class NoopBootstrapMutationPort final : public edition::MutationPort {
 public:
  bool raft_quorum_available(std::uint64_t) const noexcept override { return true; }
  bool commit_raft_membership(const edition::Proposal&) override { return true; }
  bool format_storage_devices(const edition::Proposal&) override { return true; }
  bool enable_shard_placement(const edition::Proposal&) override { return true; }
};

class OkDeviceFormatter final : public boot::DeviceFormatterPort {
 public:
  boot::Error format_and_promote(std::string_view, std::string_view) override { return {}; }
};

class StubClusterControlClient final : public harnessfs::platform::cluster::ClusterControlClient {
 public:
  using Cls = harnessfs::platform::cluster::ClusterStatus;
  template <typename T> using Res = harnessfs::platform::cluster::Result<T>;
  using Rcpt = harnessfs::platform::cluster::ControlReceipt;
  using Pol = harnessfs::platform::cluster::PolicySpec;
  using Rot = harnessfs::platform::cluster::SecurityRotationResult;

  Res<Cls> status() override {
    Cls s{};
    s.cluster_id = "cluster-live"; s.node_id = "node-1";
    s.phase = harnessfs::platform::cluster::ClusterPhase::serving;
    s.topology_epoch = 1; s.healthy_nodes = 1; s.total_nodes = 1;
    s.healthy_voters = 1; s.total_voters = 1; s.policy = "raid5";
    s.cold_layout = "2+1"; s.hot_layout = "REP2"; s.writable = true;
    return Res<Cls>::success(s);
  }
  Res<std::string> explain(std::string_view) override { return Res<std::string>::success({}); }
  Res<Pol> get_policy() override { return Res<Pol>::success({}); }
  Res<Rcpt> set_policy(const Pol&) override { return Res<Rcpt>::success({}); }
  Res<Rcpt> add_disk(std::string_view, std::string_view) override { return Res<Rcpt>::success({}); }
  Res<Rcpt> replace_disk(std::string_view, std::string_view, std::string_view) override { return Res<Rcpt>::success({}); }
  Res<Rcpt> trigger_scrub(bool) override { return Res<Rcpt>::success({}); }
  Res<Rcpt> trigger_fsck(bool, bool) override { return Res<Rcpt>::success({}); }
  Res<Rot> rotate_handle_key() override { return Res<Rot>::success({}); }
  Res<Rot> rotate_ca(bool) override { return Res<Rot>::success({}); }
  Res<Rcpt> revoke_issuer(const harnessfs::platform::cluster::Digest256&) override { return Res<Rcpt>::success({}); }
};

// 7. SEC-008: Bootstrap HKDF PSK, Server-Clock Expiry, Migration Grants & Concurrency
void test_sec008_bootstrap_hkdf_expiry_and_concurrency() {
  ScopedTempDir tmp("sec008");
  boot::FileStateStore store(tmp.path / "boot_state");
  NoopBootstrapMutationPort mutations;
  std::uint64_t server_clock = 1'000;
  boot::Service svc(store, mutations, [&]() { return server_clock; });
  CHECK_SEC(svc.initialize_pending("cluster-sec008", "node-1").code == boot::Errc::none);

  auto tok = svc.issue_token({"tok01", "0123456789abcdef0123456789abcdef", server_clock, server_clock + 30,
                              "fedcba9876543210fedcba9876543210", std::nullopt});
  CHECK_SEC(static_cast<bool>(tok));
  const auto loaded = store.load();
  CHECK_SEC(loaded.has_value() && loaded->tokens.size() == 1);
  CHECK_SEC(loaded->tokens[0].digest != loaded->tokens[0].psk_hex);

  server_clock = 1'050;
  boot::JoinRequest expired_req{};
  expired_req.target_identity = "node-2";
  expired_req.target_role = edition::NodeRole::storage;
  expired_req.token = tok.value->encoded;
  expired_req.now_unix_seconds = 1;
  const auto exp_plan = svc.plan_join(expired_req);
  CHECK_SEC(!static_cast<bool>(exp_plan) && exp_plan.error.code == boot::Errc::token_expired);

  ScopedTempDir live_dir("sec008_live");
  boot::FileStateStore live_store(live_dir.path / "bootstrap");
  const auto real_now = boot::system_unix_seconds();
  boot::Service live_svc(live_store, mutations);
  CHECK_SEC(live_svc.initialize_pending("cluster-live", "node-1").code == boot::Errc::none);
  auto live_tok = live_svc.issue_token({"livetok1", "abcdef0123456789abcdef0123456789", real_now, real_now + 120,
                                        "11223344556677889900aabbccddeeff", std::nullopt});
  CHECK_SEC(static_cast<bool>(live_tok));

  ports::AuthorityScope live_scope{};
  live_scope.cluster_uuid = make_id16(0x88);
  LocalRaftLogStub live_raft(live_scope);
  StubClusterControlClient live_cluster;

  boot::ServerConfig srv_cfg{};
  srv_cfg.address = "127.0.0.1:0";
  srv_cfg.state_directory = live_dir.path;
  srv_cfg.max_workers = 4;
  srv_cfg.handshake_timeout_ms = 1'500;
  srv_cfg.ports.raft_log = &live_raft;
  srv_cfg.ports.authority_scope = live_scope;
  srv_cfg.ports.control_client = &live_cluster;
  boot::BootstrapServer srv(std::move(srv_cfg));
  CHECK_SEC(srv.start());

  std::vector<int> stalled_fds;
  for (std::size_t i = 0; i < 4; ++i) {
    const int stalled = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK_SEC(stalled >= 0);
    sockaddr_in saddr{};
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(srv.bound_port());
    CHECK_SEC(::inet_pton(AF_INET, "127.0.0.1", &saddr.sin_addr) == 1);
    CHECK_SEC(::connect(stalled, reinterpret_cast<sockaddr*>(&saddr), sizeof(saddr)) == 0);
    stalled_fds.push_back(stalled);
  }

  const auto t0 = std::chrono::steady_clock::now();
  boot::EndpointRequest ep_req{};
  ep_req.address = "127.0.0.1:" + std::to_string(srv.bound_port());
  ep_req.mode = boot::RpcMode::plan_only;
  ep_req.join.target_identity = "node-2";
  ep_req.join.target_role = edition::NodeRole::storage;
  ep_req.join.token = live_tok.value->encoded;
  ep_req.disk = "/dev/null";
  OkDeviceFormatter fmt;
  const auto ep_res = boot::call_endpoint(ep_req, &fmt);
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0).count();
  for (int fd : stalled_fds) ::close(fd);
  srv.stop();

  CHECK_SEC(static_cast<bool>(ep_res) && ep_res.value->error.code == boot::Errc::none &&
            ep_res.value->has_plan && ep_res.value->decision == "admitted");
  CHECK_SEC(elapsed_ms < 1'000);
}

}  // namespace

int main() {
  try {
    test_sec007_elf64_normalizer();
    test_sec002_mtls13_and_passkey();
    test_sec003_x509_ca_and_emergency_rotation();
    test_sec004_capabilities_replay_and_session_fencing();
    test_sec005_posix_acl_sgid_and_xattr_quota();
    test_sec006_device_nofollow_v01_guard_and_plan_io();
    test_sec008_bootstrap_hkdf_expiry_and_concurrency();
    std::cout << "SEC-007 C++20 adversarial security matrix: ALL 7 DOMAINS PASSED\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "SEC-007 adversarial security matrix FAILED: " << ex.what() << '\n';
    return 1;
  }
}
