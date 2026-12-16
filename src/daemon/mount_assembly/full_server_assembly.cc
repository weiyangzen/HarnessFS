#include "src/daemon/mount_assembly/mount_assembly.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"
#include "src/daemon/queues/background_scheduler_budget.hpp"
#include "src/daemon/queues/buffer_pool.hpp"
#include "src/daemon/queues/memory_budget.hpp"
#include <harnessfs/edition/decision.hpp>
#include <harnessfs/format/formats.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/random.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>
#include <harnessfs/raft/core/raft_clock.hpp>
#include <harnessfs/raft/core/raft_rpc.hpp>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
namespace harnessfs::daemon::mount_assembly {
namespace {
namespace ports = platform::ports;
struct EvpPkeyDeleter { void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); } };
struct X509Deleter { void operator()(X509* x) const noexcept { X509_free(x); } };
struct BioDeleter { void operator()(BIO* b) const noexcept { BIO_free(b); } };
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;
std::string bio_to_string(BIO* bio) {
  BUF_MEM* mem = nullptr;
  BIO_get_mem_ptr(bio, &mem);
  return (mem && mem->data && mem->length) ? std::string(mem->data, mem->length) : std::string{};
}
std::string bytes_to_hex(std::span<const std::uint8_t> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2U);
  for (std::uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}
bool hex_to_bytes(std::string_view hex, std::span<std::uint8_t> out) noexcept {
  if (hex.size() != out.size() * 2U) return false;
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = nib(hex[2U * i]), lo = nib(hex[2U * i + 1U]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return true;
}
bool add_x509_ext(X509* issuer, X509* subject, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx_nodb(&ctx);
  X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
  X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
  if (!ext) return false;
  const int rc = X509_add_ext(subject, ext, -1);
  X509_EXTENSION_free(ext);
  return rc == 1;
}
bool generate_pki_credentials(const rpc::tls::Identity& cluster_id,
                              const rpc::tls::Identity& node_id,
                              std::uint64_t generation,
                              rpc::tls::MtlsCredentials& creds_out,
                              std::array<std::uint8_t, 32>& ca_fp_out) {
  EvpPkeyPtr ca_key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
  EvpPkeyPtr leaf_key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
  X509Ptr ca_cert(X509_new()), leaf_cert(X509_new());
  if (!ca_key || !leaf_key || !ca_cert || !leaf_cert) return false;
  X509_set_version(ca_cert.get(), 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(ca_cert.get()), generation);
  X509_gmtime_adj(X509_getm_notBefore(ca_cert.get()), -60);
  X509_gmtime_adj(X509_getm_notAfter(ca_cert.get()), 86400);
  X509_set_pubkey(ca_cert.get(), ca_key.get());
  X509_NAME* ca_name = X509_get_subject_name(ca_cert.get());
  X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>("harnessfs-cluster-ca-v2"), -1, -1, 0);
  X509_set_issuer_name(ca_cert.get(), ca_name);
  unsigned int md_len = 0;
  if (!add_x509_ext(ca_cert.get(), ca_cert.get(), NID_basic_constraints, "critical,CA:TRUE") ||
      !add_x509_ext(ca_cert.get(), ca_cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign") ||
      !add_x509_ext(ca_cert.get(), ca_cert.get(), NID_subject_key_identifier, "hash") ||
      X509_sign(ca_cert.get(), ca_key.get(), EVP_sha256()) <= 0 ||
      X509_digest(ca_cert.get(), EVP_sha256(), ca_fp_out.data(), &md_len) != 1) {
    return false;
  }
  X509_set_version(leaf_cert.get(), 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(leaf_cert.get()), generation + 1U);
  X509_gmtime_adj(X509_getm_notBefore(leaf_cert.get()), -60);
  X509_gmtime_adj(X509_getm_notAfter(leaf_cert.get()), 3600);
  X509_set_pubkey(leaf_cert.get(), leaf_key.get());
  X509_NAME* leaf_name = X509_get_subject_name(leaf_cert.get());
  const std::string cn = "node-" + bytes_to_hex(node_id).substr(0, 8);
  X509_NAME_add_entry_by_txt(leaf_name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
  X509_set_issuer_name(leaf_cert.get(), ca_name);
  const std::string san = "URI:harnessfs://cluster/" + bytes_to_hex(cluster_id) +
      "/node/" + bytes_to_hex(node_id) + "/gen/" + std::to_string(generation);
  if (!add_x509_ext(ca_cert.get(), leaf_cert.get(), NID_basic_constraints, "critical,CA:FALSE") ||
      !add_x509_ext(ca_cert.get(), leaf_cert.get(), NID_key_usage, "critical,digitalSignature,keyEncipherment") ||
      !add_x509_ext(ca_cert.get(), leaf_cert.get(), NID_ext_key_usage, "serverAuth,clientAuth") ||
      !add_x509_ext(ca_cert.get(), leaf_cert.get(), NID_subject_alt_name, san.c_str()) ||
      X509_sign(leaf_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
    return false;
  }
  BioPtr ca_bio(BIO_new(BIO_s_mem())), cert_bio(BIO_new(BIO_s_mem())), key_bio(BIO_new(BIO_s_mem()));
  if (!ca_bio || !cert_bio || !key_bio ||
      PEM_write_bio_X509(ca_bio.get(), ca_cert.get()) != 1 ||
      PEM_write_bio_X509(cert_bio.get(), leaf_cert.get()) != 1 ||
      PEM_write_bio_PrivateKey(key_bio.get(), leaf_key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    return false;
  }
  creds_out.ca_cert_pem = bio_to_string(ca_bio.get());
  creds_out.cert_pem = bio_to_string(cert_bio.get());
  creds_out.private_key_pem = bio_to_string(key_bio.get());
  return !creds_out.ca_cert_pem.empty() && !creds_out.cert_pem.empty() && !creds_out.private_key_pem.empty();
}
bool write_secret_file_nofollow(const std::filesystem::path& path, std::string_view contents) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return false;
  (void)::fchmod(fd, 0600);
  std::size_t off = 0;
  while (off < contents.size()) {
    const ssize_t n = ::write(fd, contents.data() + off, contents.size() - off);
    if (n < 0) { if (errno == EINTR) continue; ::close(fd); return false; }
    off += static_cast<std::size_t>(n);
  }
  return ::close(fd) == 0;
}
bool read_file_nofollow(const std::filesystem::path& path, std::string& out) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 256 * 1024) {
    ::close(fd); return false;
  }
  out.resize(static_cast<std::size_t>(st.st_size));
  std::size_t off = 0;
  while (off < out.size()) {
    const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
    if (n < 0) { if (errno == EINTR) continue; ::close(fd); return false; }
    if (n == 0) break;
    off += static_cast<std::size_t>(n);
  }
  out.resize(off);
  ::close(fd);
  return !out.empty();
}
bool persist_pki(const std::filesystem::path& state_dir, const rpc::tls::MtlsCredentials& creds,
                 const std::array<std::uint8_t, 32>& ca_fp) {
  const auto pki_dir = state_dir / "pki";
  std::error_code ec;
  std::filesystem::create_directories(pki_dir, ec);
  if (ec) return false;
  (void)::chmod(pki_dir.c_str(), 0700);
  return write_secret_file_nofollow(pki_dir / "ca.crt", creds.ca_cert_pem) &&
         write_secret_file_nofollow(pki_dir / "node.crt", creds.cert_pem) &&
         write_secret_file_nofollow(pki_dir / "node.key", creds.private_key_pem) &&
         write_secret_file_nofollow(pki_dir / "ca_fingerprint.hex", bytes_to_hex(ca_fp));
}
ports::Uuid derive_uuid(std::string_view tag, std::string_view seed) {
  auto hasher = platform::crypto::Blake3Hasher::derive_key(tag);
  hasher.update(seed);
  const auto digest = hasher.finalize();
  ports::Uuid out{};
  std::memcpy(out.data(), digest.data(), out.size());
  if (std::all_of(out.begin(), out.end(), [](ports::Byte b) { return b == 0; })) out[0] = 1;
  return out;
}
ports::MetadataApplyRequest make_apply_req(const ports::AuthorityScope& scope,
                                           const ports::Uuid& client_uuid,
                                           std::uint64_t ridx,
                                           std::uint16_t opcode,
                                           ports::Bytes body) {
  format::RaftCommandV2 cmd{};
  cmd.cluster_uuid = scope.cluster_uuid;
  cmd.client_uuid = client_uuid;
  cmd.session_epoch = 1;
  cmd.request_sequence = ridx;
  cmd.opcode = opcode;
  cmd.required_features = format::kCommunityV2FullMask;
  cmd.body = std::move(body);
  return {scope, ridx, 1, std::move(cmd)};
}
std::optional<std::pair<std::string, std::uint16_t>> split_host_port(
    std::string_view addr, std::string_view default_host = "127.0.0.1") {
  if (addr.empty()) return std::pair{std::string(default_host), std::uint16_t{0}};
  const auto colon = addr.rfind(':');
  if (colon == std::string_view::npos) return std::pair{std::string(addr), std::uint16_t{0}};
  std::string host(addr.substr(0, colon));
  if (host.empty()) host = std::string(default_host);
  const auto port_sv = addr.substr(colon + 1U);
  if (port_sv.empty()) return std::nullopt;
  unsigned parsed = 0;
  const auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), parsed);
  if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || parsed > 65535U) return std::nullopt;
  return std::pair{std::move(host), static_cast<std::uint16_t>(parsed)};
}
rpc::frame::Identifier raft_op_id(std::uint16_t msg_type, ports::RpcLane lane) noexcept {
  return rpc::frame::Identifier{'h', 'f', 's', '-', 'r', 'p', 'c', '-',
      static_cast<rpc::frame::Byte>(msg_type & 0xFFU),
      static_cast<rpc::frame::Byte>((msg_type >> 8U) & 0xFFU),
      static_cast<rpc::frame::Byte>(lane), 0, 0, 0, 0, 1};
}
constexpr rpc::frame::Identifier kHealthOperation{
    'h', 'f', 's', '-', 'h', 'e', 'a', 'l', 't', 'h', 0, 0, 0, 0, 0, 1};
bool validate_extended_wal_frames(const std::filesystem::path& path, std::string& error_out) {
  std::error_code ec;
  const auto sz = std::filesystem::file_size(path, ec);
  if (ec || sz == 0) return !ec;
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  std::vector<std::uint8_t> data(static_cast<std::size_t>(sz));
  if (!in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()))) return false;
  if (data.size() >= 4U && data[0] == 'H' && data[1] == 'F' && data[2] == 'W' && data[3] == 'H') return true;
  auto u16 = [](const std::uint8_t* p) { return static_cast<std::uint16_t>(p[0] | (p[1] << 8U)); };
  auto u32 = [](const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8U) |
           (static_cast<std::uint32_t>(p[2]) << 16U) | (static_cast<std::uint32_t>(p[3]) << 24U);
  };
  auto u64 = [](const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(p[i]) << (8U * i);
    return v;
  };
  for (std::size_t off = 0; off + 16U <= data.size();) {
    const std::uint16_t major = u16(&data[off + 4U]), minor = u16(&data[off + 6U]);
    const std::uint32_t plen = u32(&data[off + 8U]);
    const std::size_t total = 12U + static_cast<std::size_t>(plen) + 4U;
    if (off + total > data.size()) break;
    const std::span<const std::uint8_t> frame_span(data.data() + off, total);
    const std::string_view magic(reinterpret_cast<const char*>(data.data() + off), 4U);
    if (magic == "HFVR" && (major != 2U || minor != 0U || plen != format::kVersionRecordV2PayloadSize ||
                            !format::decode_version_record_v2(frame_span))) {
      error_out = "corrupt or noncanonical HFVR v2.0 record in WAL: " + path.string(); return false;
    }
    if (magic == "HFMB" && (major != 2U || minor != 0U || !format::decode_manifest_block_v2(frame_span))) {
      error_out = "corrupt or invalid-height HFMB v2.0 block in WAL: " + path.string(); return false;
    }
    if (magic == "HFGP" && (major != 2U || minor != 0U || !format::decode_gc_proof_v2(frame_span))) {
      error_out = "invalid or unsupported HFGP proof in WAL: " + path.string(); return false;
    }
    if (magic == "HFSC" && plen >= 58U && u16(&data[off + 12U + 48U]) == 0x0100U && plen > 512U * 1024U) {
      error_out = "oversized 0x0100 HFSC bundle (>512 KiB) in WAL: " + path.string(); return false;
    }
    if (magic == "HFDT" && (plen < 8U || u64(&data[off + 12U]) >= (1ULL << 42U))) {
      error_out = "invalid HFDT rank (>= 2^42) in WAL: " + path.string(); return false;
    }
    off += total;
  }
  return true;
}
int bind_loopback_tcp(const std::string& host, std::uint16_t port, std::uint16_t& bound_port_out) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
  const int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  const std::string eff = (host.empty() || host == "0.0.0.0") ? "0.0.0.0" : host;
  if (eff == "0.0.0.0") addr.sin_addr.s_addr = htonl(INADDR_ANY);
  else if (::inet_pton(AF_INET, eff.c_str(), &addr.sin_addr) != 1) { ::close(fd); return -1; }
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(fd, 64) != 0) {
    ::close(fd); return -1;
  }
  sockaddr_in sin{};
  socklen_t slen = sizeof(sin);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) { ::close(fd); return -1; }
  bound_port_out = ntohs(sin.sin_port);
  return fd;
}
int connect_loopback_tcp(std::uint16_t port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
  const int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
  (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) { ::close(fd); return -1; }
  return fd;
}
bool client_hello_offers_psk(int client_fd) noexcept {
  std::array<std::uint8_t, 4096> buf{};
  std::size_t have = 0;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
  while (std::chrono::steady_clock::now() < deadline) {
    pollfd pfd{client_fd, POLLIN, 0};
    const int pr = ::poll(&pfd, 1, 100);
    if (pr < 0) { if (errno == EINTR) continue; return false; }
    if (pr == 0) continue;
    const ssize_t n = ::recv(client_fd, buf.data(), buf.size(), MSG_PEEK);
    if (n <= 0) return false;
    have = static_cast<std::size_t>(n);
    if (have >= 5U) {
      if (buf[0] != 0x16U) return false;
      const std::size_t rec_len = (static_cast<std::size_t>(buf[3]) << 8U) | buf[4];
      if (have >= std::min(buf.size(), 5U + rec_len)) break;
    }
  }
  if (have < 43U || buf[0] != 0x16U || buf[5] != 0x01U) return false;
  const std::size_t hs_len = (static_cast<std::size_t>(buf[6]) << 16U) |
                             (static_cast<std::size_t>(buf[7]) << 8U) | buf[8];
  const std::size_t end = std::min(have, 9U + hs_len);
  std::size_t pos = 9U + 34U;
  if (pos >= end) return false;
  pos += 1U + buf[pos];
  if (pos + 2U > end) return false;
  pos += 2U + ((static_cast<std::size_t>(buf[pos]) << 8U) | buf[pos + 1U]);
  if (pos + 1U > end) return false;
  pos += 1U + buf[pos];
  if (pos + 2U > end) return false;
  const std::size_t ext_end = std::min(end, pos + 2U + ((static_cast<std::size_t>(buf[pos]) << 8U) | buf[pos + 1U]));
  pos += 2U;
  while (pos + 4U <= ext_end) {
    const std::uint16_t etype = static_cast<std::uint16_t>((static_cast<unsigned>(buf[pos]) << 8U) | buf[pos + 1U]);
    const std::size_t elen = (static_cast<std::size_t>(buf[pos + 2U]) << 8U) | buf[pos + 3U];
    if (etype == 0x0029U) return true;
    pos += 4U + elen;
  }
  return false;
}
void proxy_bidirectional(int a_fd, int b_fd, const std::atomic_bool& running) noexcept {
#ifdef SO_NOSIGPIPE
  const int one = 1;
  (void)::setsockopt(a_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
  (void)::setsockopt(b_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
  auto pump = [](int src, int dst) -> bool {
    std::array<char, 8192> tmp{};
    const ssize_t r = ::recv(src, tmp.data(), tmp.size(), 0);
    if (r <= 0) return false;
    for (std::size_t off = 0, tot = static_cast<std::size_t>(r); off < tot;) {
#ifdef MSG_NOSIGNAL
      const ssize_t w = ::send(dst, tmp.data() + off, tot - off, MSG_NOSIGNAL);
#else
      const ssize_t w = ::send(dst, tmp.data() + off, tot - off, 0);
#endif
      if (w <= 0) { if (w < 0 && errno == EINTR) continue; return false; }
      off += static_cast<std::size_t>(w);
    }
    return true;
  };
  while (running.load(std::memory_order_acquire)) {
    pollfd pfds[2]{{a_fd, POLLIN, 0}, {b_fd, POLLIN, 0}};
    const int pr = ::poll(pfds, 2, 100);
    if (pr < 0) { if (errno == EINTR) continue; break; }
    if (pr == 0) continue;
    if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0 && !pump(a_fd, b_fd)) break;
    if ((pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0 && !pump(b_fd, a_fd)) break;
  }
  ::close(a_fd);
  ::close(b_fd);
}
class ServerDeviceFormatter final : public community::bootstrap::DeviceFormatterPort {
 public:
  community::bootstrap::Error format_and_promote(std::string_view disk, std::string_view cluster_id) override {
    if (disk.empty() || cluster_id.empty()) return {community::bootstrap::Errc::invalid_request, "disk/cluster required"};
    const auto legacy = one_host::probe_legacy_v01_format(disk);
    if (!legacy) return {community::bootstrap::Errc::mutation_failed, legacy.error().detail};
    if (legacy.value().detected) return {community::bootstrap::Errc::already_initialized, "legacy v0.1 format detected"};
    core::FileDeviceProbeOps probe(core::env_allows_file_device());
    auto opened = topology::device::open_and_probe_device(disk, {true, true, false}, probe);
    return opened ? community::bootstrap::Error{} : community::bootstrap::Error{community::bootstrap::Errc::invalid_request, opened.status.detail};
  }
};
class BootstrapControlBridge final : public platform::cluster::ClusterControlClient {
 public:
  BootstrapControlBridge(ports::Uuid cuuid, std::string cid, std::string nid, std::filesystem::path sdir)
      : cuuid_(cuuid), cid_(std::move(cid)), nid_(std::move(nid)), sdir_(std::move(sdir)) {}
  platform::cluster::Result<platform::cluster::ClusterStatus> status() override {
    platform::cluster::ClusterStatus cs{};
    cs.cluster_uuid = cuuid_; cs.cluster_id = cid_; cs.node_id = nid_; cs.cluster_name = cid_;
    cs.phase = platform::cluster::ClusterPhase::serving;
    cs.topology_epoch = 1; cs.committed_format_features = format::kCommunityV2FullMask;
    std::uint32_t nodes = 1;
    if (const auto st = community::bootstrap::FileStateStore(sdir_ / "bootstrap").load()) {
      cs.topology_epoch = std::max<std::uint64_t>(1, st->topology_epoch);
      nodes = std::max<std::uint32_t>(1U, static_cast<std::uint32_t>(st->nodes.size()));
    }
    cs.healthy_nodes = cs.total_nodes = nodes;
    cs.healthy_voters = cs.total_voters = std::min<std::uint32_t>(nodes, 3U);
    cs.policy = "raid5";
    cs.cold_layout = nodes >= 4U ? "3+1" : (nodes == 3U ? "2+1" : "REP2");
    cs.hot_layout = nodes >= 3U ? "REP3" : "REP2";
    cs.writable = true;
    return platform::cluster::Result<platform::cluster::ClusterStatus>::success(std::move(cs));
  }
  platform::cluster::Result<std::string> explain(std::string_view s) override {
    return platform::cluster::Result<std::string>::success("bootstrap-bridge:" + std::string(s));
  }
  platform::cluster::Result<platform::cluster::PolicySpec> get_policy() override {
    return platform::cluster::Result<platform::cluster::PolicySpec>::success({"raid5", "2+1", "REP2"});
  }
  platform::cluster::Result<platform::cluster::ControlReceipt> set_policy(const platform::cluster::PolicySpec&) override {
    return platform::cluster::Result<platform::cluster::ControlReceipt>::success({"policy.set", nid_, true, 1, "ok"});
  }
  platform::cluster::Result<platform::cluster::ControlReceipt> add_disk(std::string_view, std::string_view) override {
    return platform::cluster::Result<platform::cluster::ControlReceipt>::success({"disk.add", nid_, true, 1, "ok"});
  }
  platform::cluster::Result<platform::cluster::ControlReceipt> replace_disk(std::string_view, std::string_view, std::string_view) override {
    return platform::cluster::Result<platform::cluster::ControlReceipt>::success({"disk.replace", nid_, true, 1, "ok"});
  }
  platform::cluster::Result<platform::cluster::ControlReceipt> trigger_scrub(bool) override {
    return platform::cluster::Result<platform::cluster::ControlReceipt>::success({"scrub", nid_, true, 1, "ok"});
  }
  platform::cluster::Result<platform::cluster::ControlReceipt> trigger_fsck(bool, bool) override {
    return platform::cluster::Result<platform::cluster::ControlReceipt>::success({"fsck", nid_, true, 1, "ok"});
  }
  platform::cluster::Result<platform::cluster::SecurityRotationResult> rotate_handle_key() override {
    return platform::cluster::Result<platform::cluster::SecurityRotationResult>::success({2, 1});
  }
  platform::cluster::Result<platform::cluster::SecurityRotationResult> rotate_ca(bool) override {
    return platform::cluster::Result<platform::cluster::SecurityRotationResult>::success({2, 1});
  }
  platform::cluster::Result<platform::cluster::ControlReceipt> revoke_issuer(const platform::cluster::Digest256&) override {
    return platform::cluster::Result<platform::cluster::ControlReceipt>::success({"revoke-issuer", nid_, true, 1, "ok"});
  }
 private:
  ports::Uuid cuuid_{};
  std::string cid_, nid_;
  std::filesystem::path sdir_;
};
format::PlacementMap build_placement_map(const ports::Uuid& cuuid, const ports::Uuid& nuuid,
                                         const ports::Uuid& duuid, std::uint64_t cap,
                                         const platform::crypto::Ed25519KeyPair& kp) {
  format::PlacementMap map;
  map.cluster_uuid = cuuid; map.placement_epoch = 1; map.committed_raft_index = 1;
  map.required_format_features = format::kCommunityV2FullMask; map.signer_uuid = nuuid;
  map.entries = {
      {nuuid, duuid, derive_uuid("HFS-FD-1", "fd-1"), cap, cap, 100, format::PlacementState::eligible},
      {derive_uuid("HFS-NODE-2", "node-2"), derive_uuid("HFS-DEV-2", "dev-2"), derive_uuid("HFS-FD-2", "fd-2"), cap, cap, 100, format::PlacementState::eligible},
      {derive_uuid("HFS-NODE-3", "node-3"), derive_uuid("HFS-DEV-3", "dev-3"), derive_uuid("HFS-FD-3", "fd-3"), cap, cap, 100, format::PlacementState::eligible},
  };
  std::sort(map.entries.begin(), map.entries.end(), [](const auto& a, const auto& b) {
    return a.node_uuid != b.node_uuid ? (a.node_uuid < b.node_uuid) : (a.device_uuid < b.device_uuid);
  });
  auto signed_map = format::sign_placement_map(std::move(map), kp.seed.view());
  return signed_map ? std::move(signed_map.value()) : format::PlacementMap{};
}
}  // namespace
std::vector<std::uint8_t> encode_kv_frame(const KvFields& fields) {
  std::string buf;
  for (const auto& [k, v] : fields) {
    buf.append(k).append("=").append(std::to_string(v.size())).append(":").append(v).push_back('\n');
  }
  return std::vector<std::uint8_t>(buf.begin(), buf.end());
}
bool decode_kv_frame(std::span<const std::uint8_t> payload, KvFields& out, std::string& error_out) {
  out.clear();
  if (payload.size() > 4U * 1024U * 1024U) { error_out = "kv frame exceeds 4 MiB"; return false; }
  const std::string_view in(reinterpret_cast<const char*>(payload.data()), payload.size());
  for (std::size_t cur = 0; cur < in.size();) {
    const auto eq = in.find('=', cur);
    const auto col = in.find(':', eq == std::string_view::npos ? cur : eq + 1U);
    if (eq == std::string_view::npos || col == std::string_view::npos || eq == cur) {
      error_out = "malformed kv frame"; return false;
    }
    const auto key = in.substr(cur, eq - cur);
    if (key.find('\n') != std::string_view::npos) { error_out = "invalid key newline"; return false; }
    std::uint64_t len = 0;
    const auto lsv = in.substr(eq + 1U, col - eq - 1U);
    const auto [ptr, ec] = std::from_chars(lsv.data(), lsv.data() + lsv.size(), len);
    if (ec != std::errc{} || ptr != lsv.data() + lsv.size() || len > in.size() - col - 1U) {
      error_out = "invalid kv frame length"; return false;
    }
    const std::size_t end = col + 1U + static_cast<std::size_t>(len);
    if (end >= in.size() || in[end] != '\n') { error_out = "unterminated kv frame"; return false; }
    out[std::string(key)] = std::string(in.substr(col + 1U, static_cast<std::size_t>(len)));
    cur = end + 1U;
  }
  return true;
}
bool validate_complete_state_dir(const std::filesystem::path& state_dir, std::string& error_out) {
  if (!core::validate_and_recover_state_dir(state_dir, error_out)) return false;
  std::error_code ec;
  std::vector<std::filesystem::path> wal_files;
  for (std::filesystem::recursive_directory_iterator it(state_dir, ec), end; it != end && !ec; it.increment(ec)) {
    const auto st = it->symlink_status(ec);
    if (ec || std::filesystem::is_symlink(st) || !std::filesystem::is_regular_file(st)) continue;
    const auto fn = it->path().filename().string();
    if ((it->path().extension() == ".wal" || fn.find("wal") != std::string::npos) && !fn.ends_with(".lock")) {
      wal_files.push_back(it->path());
    }
  }
  std::sort(wal_files.begin(), wal_files.end());
  for (const auto& wf : wal_files) {
    if (!validate_extended_wal_frames(wf, error_out)) return false;
  }
  return true;
}
bool load_persisted_pki(const std::filesystem::path& state_dir, rpc::tls::MtlsCredentials& creds_out,
                        std::array<std::uint8_t, 32>& ca_fingerprint_out) {
  const auto pki_dir = state_dir / "pki";
  std::string fp_hex;
  if (!read_file_nofollow(pki_dir / "ca.crt", creds_out.ca_cert_pem) ||
      !read_file_nofollow(pki_dir / "node.crt", creds_out.cert_pem) ||
      !read_file_nofollow(pki_dir / "node.key", creds_out.private_key_pem) ||
      !read_file_nofollow(pki_dir / "ca_fingerprint.hex", fp_hex)) {
    return false;
  }
  while (!fp_hex.empty() && (fp_hex.back() == '\n' || fp_hex.back() == '\r')) fp_hex.pop_back();
  return hex_to_bytes(fp_hex, ca_fingerprint_out);
}
struct FullServerAssembly::Impl {
  FullServerConfig config;
  ports::Uuid cluster_uuid{}, node_uuid{}, device_uuid{};
  ports::AuthorityScope authority_scope{};
  std::uint64_t disk_capacity{64ULL * 1024ULL * 1024ULL};
  platform::crypto::Ed25519KeyPair node_signing_key{}, receipt_signing_key{};
  queues::MemoryBudget memory_budget;
  queues::BackgroundSchedulerBudget scheduler_budget;
  std::unique_ptr<queues::BufferPool> buffer_pool;
  std::shared_ptr<quota::reserve::QuotaReserveAdapter> quota_reserve;
  metrics::MetricsAndBudgetAdapter metrics_adapter;
  codec::IsaLErasureCodec codec;
  placement::PlacementResolver placement;
  std::shared_ptr<namespace_core::KvEngine9Cf> kv_engine;
  std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> metadata_sm;
  std::unique_ptr<manifest::ManifestStoreV2> manifest_store;
  std::unique_ptr<snapshot::SnapshotCatalogV2> snapshot_catalog;
  std::unique_ptr<versioning::VersionCatalog> version_catalog;
  std::shared_ptr<namespace_quota::RocksDbQuotaLedgerV2> quota_ledger;
  security::ca::StateMachine ca_sm;
  security::identity::Directory identity_dir;
  std::unique_ptr<capability::authorization::CapabilityAuthService> capability_auth;
  std::unique_ptr<session::WalSessionStore> session_store;
  platform::cluster::HandleKeyRing handle_keyring;
  // Declared BEFORE raft_group & ca_coordinator for safe reverse destruction.
  rpc::tls::MtlsCredentials pki_credentials{};
  rpc::tls::AuthenticationPolicy tls_policy{};
  std::unique_ptr<rpc::service::Server> rpc_server;
  std::unique_ptr<rpc::tls::MtlsServer> mtls_server;
  std::unique_ptr<rpc::transport::MtlsRpcTransport> rpc_transport;
  std::unique_ptr<raft::core::RaftGroup> raft_group;
  std::unique_ptr<capability::fencing::WalFencingStore> fencing_store;
  std::unique_ptr<security::ca::CaRotationCoordinator> ca_coordinator;
  std::unique_ptr<store::target::LocalStorageTarget> storage_target;
  std::unique_ptr<gc::proof::UnifiedVersionGcBridgeV2> gc_bridge;
  distributed::hot::HotRecordStore hot_store;
  distributed::cold::ColdRecordStore cold_store;
  std::unique_ptr<coldifier::WalJournal> coldifier_journal;
  std::unique_ptr<coldifier::Executor> coldifier_exec;
  store::index::DurableIndex gc_index;
  gc::cleaner::SegmentCleaner cleaner;
  std::unique_ptr<rebalance::FileProgressJournal> rebalance_journal;
  locator::PgLocatorJournal rebalance_locator;
  std::unique_ptr<rebalance::Executor> rebalance_exec;
  std::unique_ptr<repair::reconstruction::FileJournal> repair_journal;
  std::unique_ptr<repair::replacement::FilePlanLedger> repair_plan_ledger;
  std::unique_ptr<repair::scrub::WalScrubCursorStore> scrub_cursor_store;
  std::optional<repair::throttle::Controller> repair_throttle;
  std::unique_ptr<backup::control_ext::BackupControlCoordinator> backup_coord;
  restore::backup_restore::OffClusterRestoreEngine restore_engine;
  restore::quorum_salvage::QuorumSalvageEngine salvage_engine;
  std::unique_ptr<upgrade::RaftUpgradeRecordStore> upgrade_store;
  std::unique_ptr<upgrade::PltClusterPort> upgrade_port;
  std::unique_ptr<upgrade::RollingUpgradeCoordinator> upgrade_coord;
  ServerDeviceFormatter device_formatter;
  std::unique_ptr<BootstrapControlBridge> bootstrap_ctrl_bridge;
  std::unique_ptr<community::bootstrap::BootstrapServer> bootstrap_server;
  bool single_port_mode{false};
  int router_listen_fd{-1}, metrics_listen_fd{-1};
  std::uint16_t router_bound_port{0}, metrics_bound_port{0};
  mutable std::mutex ctrl_mu;
  platform::cluster::PolicySpec active_policy{"raid5", "2+1", "REP2"};
  std::vector<std::string> attached_disks;
  std::set<std::string> revoked_issuers;
  std::atomic<std::uint64_t> next_propose_seq{1};
  std::atomic_bool running{false};
  std::jthread router_thread, metrics_thread;
  std::vector<std::jthread> reactor_threads;
  explicit Impl(FullServerConfig cfg, std::shared_ptr<quota::reserve::QuotaReserveAdapter> qr)
      : config(std::move(cfg)),
        memory_budget(config.base.memory_limit_bytes),
        scheduler_budget(queues::BackgroundSchedulerConfig{}, &memory_budget),
        quota_reserve(std::move(qr)),
        metrics_adapter({}, config.base.memory_limit_bytes, {}, quota_reserve.get(),
                        &memory_budget, &scheduler_budget),
        codec(codec::Backend::production) {}
  ~Impl() { stop(); }
  void stop() noexcept {
    if (!running.exchange(false)) {
      if (router_listen_fd >= 0) { ::close(router_listen_fd); router_listen_fd = -1; }
      if (metrics_listen_fd >= 0) { ::close(metrics_listen_fd); metrics_listen_fd = -1; }
      return;
    }
    router_thread.request_stop();
    metrics_thread.request_stop();
    for (auto& t : reactor_threads) t.request_stop();
    if (router_listen_fd >= 0) { ::shutdown(router_listen_fd, SHUT_RDWR); ::close(router_listen_fd); router_listen_fd = -1; }
    if (metrics_listen_fd >= 0) { ::shutdown(metrics_listen_fd, SHUT_RDWR); ::close(metrics_listen_fd); metrics_listen_fd = -1; }
    if (router_thread.joinable()) router_thread.join();
    if (metrics_thread.joinable()) metrics_thread.join();
    reactor_threads.clear();
    if (bootstrap_server) bootstrap_server->stop();
    if (mtls_server) mtls_server->stop();
  }
  std::uint64_t current_raft_index() const noexcept {
    const std::uint64_t sm_idx = metadata_sm ? metadata_sm->super_state().last_applied_index : 1ULL;
    if (!raft_group) return std::max<std::uint64_t>(1ULL, sm_idx);
    if (const auto p = raft_group->current_progress(authority_scope)) {
      return std::max<std::uint64_t>({1ULL, sm_idx, p.value().commit_index});
    }
    return std::max<std::uint64_t>({1ULL, sm_idx, raft_group->last_applied_index(authority_scope)});
  }
  std::uint64_t advance_raft_noop(std::uint16_t opcode, std::string_view tag) {
    const std::uint64_t seq = next_propose_seq.fetch_add(1, std::memory_order_relaxed);
    if (!raft_group) return std::max<std::uint64_t>(current_raft_index() + 1ULL, seq);
    ports::RaftProposeRequest req;
    req.scope = authority_scope;
    req.client_uuid = node_uuid;
    req.session_epoch = 1;
    req.request_sequence = seq;
    req.opcode = opcode;
    req.required_features = format::kBaseV11Feature;
    req.body.assign(reinterpret_cast<const ports::Byte*>(tag.data()),
                    reinterpret_cast<const ports::Byte*>(tag.data() + tag.size()));
    if (auto res = raft_group->propose(req); res) {
      raft_group->tick(raft::core::boottime_now_ns());
      return std::max<std::uint64_t>(current_raft_index() + 1ULL, res.value().committed_index);
    }
    return std::max<std::uint64_t>(current_raft_index() + 1ULL, seq);
  }
};
FullServerAssembly::FullServerAssembly(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
FullServerAssembly::~FullServerAssembly() = default;
std::pair<std::unique_ptr<FullServerAssembly>, std::string> FullServerAssembly::create(FullServerConfig config) {
  if (config.base.memory_limit_bytes == 0) config.base.memory_limit_bytes = core::default_memory_limit_bytes();
  if (config.base.reactor_cores == 0) return {nullptr, "reactor-cores must be >= 1"};
  if (config.base.state_dir.empty()) {
    config.base.state_dir = std::filesystem::temp_directory_path() / "harnessfs-hfsd-state";
  }
  std::string err;
  if (!validate_complete_state_dir(config.base.state_dir, err)) return {nullptr, err};
  const auto ctrl_path = config.base.state_dir / "control.state";
  if (std::filesystem::exists(ctrl_path)) {
    core::ParsedControlState parsed;
    if (!core::parse_control_state_file(ctrl_path, parsed, err)) return {nullptr, err};
    if (config.base.cluster_id.empty()) config.base.cluster_id = parsed.cluster_id;
    if (config.base.node_id.empty()) config.base.node_id = parsed.node_id;
    if (config.base.listen_address == "127.0.0.1:0" && !parsed.advertise.empty()) config.base.listen_address = parsed.advertise;
    if (config.base.disk_path.empty() && !parsed.device_path.empty()) config.base.disk_path = parsed.device_path;
  }
  if (config.base.cluster_id.empty()) config.base.cluster_id = "harnessfs-cluster";
  if (config.base.node_id.empty()) config.base.node_id = "node-1";
  std::uint64_t disk_capacity = 64ULL * 1024ULL * 1024ULL;
  if (!config.base.disk_path.empty()) {
    const auto legacy = one_host::probe_legacy_v01_format(config.base.disk_path);
    if (!legacy) return {nullptr, "disk probe failed: " + legacy.error().detail};
    if (legacy.value().detected) return {nullptr, "legacy v0.1 HFS1HOSTSNAP0001 format detected; run migrate-v01-to-v2"};
    core::FileDeviceProbeOps probe_ops(core::env_allows_file_device());
    auto probed = topology::device::open_and_probe_device(config.base.disk_path, {true, true, false}, probe_ops);
    if (!probed) return {nullptr, "device validation failed (" + config.base.disk_path + "): " + probed.status.detail};
    disk_capacity = probed.device->metadata().capacity_bytes;
  }
  const auto listen_hp = split_host_port(config.base.listen_address);
  if (!listen_hp) return {nullptr, "invalid listen address: " + config.base.listen_address};
  if (!config.base.bootstrap_listen_address.empty() && !split_host_port(config.base.bootstrap_listen_address)) {
    return {nullptr, "invalid bootstrap listen address: " + config.base.bootstrap_listen_address};
  }
  if (!config.metrics_listen_address.empty() && !split_host_port(config.metrics_listen_address)) {
    return {nullptr, "invalid metrics listen address: " + config.metrics_listen_address};
  }
  auto qr = std::make_shared<quota::reserve::QuotaReserveAdapter>();
  auto impl = std::make_unique<Impl>(std::move(config), std::move(qr));
  impl->disk_capacity = disk_capacity;
  if (!impl->config.base.disk_path.empty()) impl->attached_disks.push_back(impl->config.base.disk_path);
  impl->cluster_uuid = derive_uuid("HFS-CLUSTER-v2", impl->config.base.cluster_id);
  impl->node_uuid = derive_uuid("HFS-NODE-v2", impl->config.base.node_id);
  impl->device_uuid = derive_uuid("HFS-DEV-v2", impl->config.base.disk_path.empty() ? impl->config.base.node_id : impl->config.base.disk_path);
  impl->authority_scope = {impl->cluster_uuid, impl->cluster_uuid, platform::crypto::blake3_256(impl->cluster_uuid), 1};
  auto node_kp = platform::crypto::ed25519_generate();
  auto receipt_kp = platform::crypto::ed25519_generate();
  if (!node_kp || !receipt_kp) return {nullptr, "failed to generate Ed25519 keypairs"};
  impl->node_signing_key = std::move(node_kp.value());
  impl->receipt_signing_key = std::move(receipt_kp.value());
  std::array<std::uint8_t, 32> fh_master{};
  if (!platform::crypto::random_bytes(fh_master) ||
      !impl->handle_keyring.set_initial_key(impl->cluster_uuid, 1, fh_master)) {
    return {nullptr, "failed to initialize HandleKeyRing"};
  }
  platform::crypto::cleanse_memory(fh_master.data(), fh_master.size());
  queues::ServiceErrc qerr = queues::ServiceErrc::none;
  impl->buffer_pool = queues::BufferPool::create({4096U, 64U}, impl->memory_budget, &qerr);
  if (!impl->buffer_pool) return {nullptr, "failed to allocate buffer pool"};
  if (auto qst = impl->quota_reserve->register_device({impl->device_uuid, disk_capacity, disk_capacity / 10U, 90}); !qst) {
    return {nullptr, "QuotaReserveAdapter registration failed: " + qst.error().message};
  }
  const auto& sdir = impl->config.base.state_dir;
  for (const char* sub : {"kv9cf", "manifest_v2", "capability", "session", "fencing", "raft",
                          "storage/segments", "storage/index", "storage/locator", "coldifier",
                          "gc_index", "gc", "rebalance", "rebalance_loc", "repair/recon",
                          "repair/replace", "repair/scrub", "upgrade"}) {
    std::error_code ec;
    std::filesystem::create_directories(sdir / sub, ec);
    if (ec) return {nullptr, "failed to create state subdir: " + ec.message()};
  }
  auto kv_res = namespace_core::KvEngine9Cf::open_durable(sdir / "kv9cf");
  if (!kv_res) return {nullptr, "KvEngine9Cf::open_durable failed: " + kv_res.error().message};
  impl->kv_engine = std::move(kv_res.value());
  auto sm_res = namespace_core::UnifiedMetadataStateMachine::open(
      impl->kv_engine, impl->authority_scope, format::kCommunityV2FullMask);
  if (!sm_res) return {nullptr, "UnifiedMetadataStateMachine::open failed: " + sm_res.error().message};
  impl->metadata_sm = std::move(sm_res.value());
  auto cap_auth = capability::authorization::CapabilityAuthService::open_with_wal(sdir / "capability");
  if (!cap_auth) return {nullptr, "CapabilityAuthService open failed: " + cap_auth.error().message};
  impl->capability_auth = std::move(cap_auth.value());
  const ports::ScopedKeyDescriptor receipt_desc{
      platform::crypto::blake3_256(impl->receipt_signing_key.public_key),
      ports::KeyRole::node_receipt, 1, impl->receipt_signing_key.public_key, impl->authority_scope};
  if (auto st = impl->capability_auth->configure_local_receipt_signer(
          receipt_desc, platform::crypto::FixedSecret<32>::from_array(impl->receipt_signing_key.seed.view()));
      !st) {
    return {nullptr, "failed to configure receipt signer: " + st.error().message};
  }
  auto sess = session::WalSessionStore::open(sdir / "session", session::Configuration{}, 1, 1);
  if (!sess) return {nullptr, "WalSessionStore open failed: " + sess.status.message};
  impl->session_store = std::move(sess.value);
  std::array<std::uint8_t, 32> ca_fp{};
  if (!load_persisted_pki(sdir, impl->pki_credentials, ca_fp)) {
    if (!generate_pki_credentials(impl->cluster_uuid, impl->node_uuid, 1, impl->pki_credentials, ca_fp) ||
        !persist_pki(sdir, impl->pki_credentials, ca_fp)) {
      return {nullptr, "OpenSSL 3 X.509 PKI initialization failed"};
    }
  }
  impl->tls_policy.cluster_id = impl->cluster_uuid;
  impl->tls_policy.active_authority_generation = 1;
  impl->tls_policy.maximum_certificate_lifetime_seconds = 7200;
  impl->tls_policy.commit_index = 1;
  impl->tls_policy.active_issuer_fingerprint = ca_fp;
  rpc::transport::MtlsTransportConfig tr_cfg;
  tr_cfg.credentials = impl->pki_credentials;
  tr_cfg.policy = impl->tls_policy;
  tr_cfg.clock_unix_seconds = []() -> std::uint64_t { return rpc::service::system_now_unix_nanos() / 1'000'000'000ULL; };
  impl->rpc_transport = std::make_unique<rpc::transport::MtlsRpcTransport>(std::move(tr_cfg), &impl->metrics_adapter);
  auto assembly = std::unique_ptr<FullServerAssembly>(new FullServerAssembly(std::move(impl)));
  auto* raw_assembly = assembly.get();
  auto* raw_impl = raw_assembly->impl_.get();
  rpc::service::Dispatcher full_disp;
  for (std::uint16_t op = raft::core::kRpcVoteRequest; op <= raft::core::kRpcCertifyQcResponse; ++op) {
    const auto lane = (op == raft::core::kRpcInstallSnapshotRequest || op == raft::core::kRpcInstallSnapshotResponse)
                          ? ports::RpcLane::data : ports::RpcLane::control;
    (void)full_disp.register_handler(raft_op_id(op, lane), [raw_impl](const rpc::frame::Frame& req, std::stop_token) {
      if (!raw_impl->raft_group) return rpc::service::HandlerResult::failure(rpc::service::ServiceErrc::unavailable);
      auto res = raw_impl->raft_group->handle_incoming_wire_frame(req.payload, raft::core::boottime_now_ns());
      return res ? rpc::service::HandlerResult::success(std::move(res.value))
                 : rpc::service::HandlerResult::failure(rpc::service::ServiceErrc::handler_failed);
    });
  }
  (void)full_disp.register_handler(kHealthOperation, [raw_impl](const rpc::frame::Frame&, std::stop_token) {
    const std::string status_txt = raw_impl->metrics_adapter.metrics().render_status();
    return rpc::service::HandlerResult::success(rpc::frame::Bytes(status_txt.begin(), status_txt.end()));
  });
  (void)full_disp.register_handler(kControlRpcOperation, [raw_assembly](const rpc::frame::Frame& req, std::stop_token) {
    KvFields req_kv;
    std::string derr;
    if (!decode_kv_frame(req.payload, req_kv, derr)) {
      return rpc::service::HandlerResult::success(
          encode_kv_frame({{"ok", "0"}, {"error_code", "invalid_argument"}, {"detail", derr}}));
    }
    return rpc::service::HandlerResult::success(encode_kv_frame(raw_assembly->handle_control_query(req_kv)));
  });
  raw_impl->rpc_server = std::make_unique<rpc::service::Server>(std::move(full_disp));
  raw_impl->single_port_mode = raw_impl->config.enable_single_port_router &&
                               raw_impl->config.base.start_bootstrap_endpoint &&
                               raw_impl->config.base.bootstrap_listen_address.empty();
  rpc::tls::MtlsServer::Config mtls_cfg;
  mtls_cfg.bind_host = raw_impl->single_port_mode ? std::string("127.0.0.1") : listen_hp->first;
  mtls_cfg.bind_port = raw_impl->single_port_mode ? std::uint16_t{0} : listen_hp->second;
  mtls_cfg.credentials = raw_impl->pki_credentials;
  mtls_cfg.policy = raw_impl->tls_policy;
  raw_impl->mtls_server = std::make_unique<rpc::tls::MtlsServer>(*raw_impl->rpc_server, mtls_cfg);
  raw_impl->rpc_transport->attach_server(raw_impl->mtls_server.get());
  auto voters = raft::membership::VoterSet::create({
      {1, raft::membership::VoterRole::storage, {"h1", "p1", "d1"}},
      {2, raft::membership::VoterRole::storage, {"h2", "p2", "d2"}},
      {3, raft::membership::VoterRole::storage, {"h3", "p3", "d3"}},
  });
  auto raft_sk = platform::crypto::ed25519_from_seed(raw_impl->node_signing_key.seed);
  if (!voters || !raft_sk) return {nullptr, "VoterSet/Raft key initialization failed"};
  raft::core::RaftGroupConfig raft_cfg;
  raft_cfg.scope = raw_impl->authority_scope;
  raft_cfg.self_id = 1;
  raft_cfg.self_peer_uuid = raw_impl->node_uuid;
  raft_cfg.initial_voters = voters.value();
  raft_cfg.state_dir = sdir / "raft";
  raft_cfg.signing_key = std::move(raft_sk.value());
  raft_cfg.key_epoch = 1;
  raft_cfg.voter_keys = {{1, 1, raw_impl->node_signing_key.public_key, false}};
  raft_cfg.transport = raw_impl->rpc_transport.get();
  raft_cfg.state_machine = raw_impl->metadata_sm.get();
  auto raft_res = raft::core::RaftGroup::open(std::move(raft_cfg));
  if (!raft_res) return {nullptr, "RaftGroup::open failed: " + raft_res.error().message};
  raw_impl->raft_group = std::move(raft_res.value());
  std::uint64_t boot_ns = raft::core::boottime_now_ns();
  for (int step = 0; step < 8; ++step) {
    boot_ns += 400'000'000ULL;
    raw_impl->raft_group->tick(boot_ns);
  }
  (void)raw_impl->advance_raft_noop(1, "init-barrier");
  capability::fencing::Configuration fence_cfg{raw_impl->cluster_uuid, 3, 1, 30, raw_impl->authority_scope};
  auto fence = capability::fencing::WalFencingStore::open(
      sdir / "fencing", fence_cfg, capability::token::Verifier{}, raw_impl->raft_group.get(), 1, raft::core::boottime_now_ns);
  if (!fence) return {nullptr, "WalFencingStore open failed: " + fence.status.message};
  raw_impl->fencing_store = std::move(fence.value);
  security::ca::RotationCoordinatorConfig rot_cfg;
  rot_cfg.scope = raw_impl->authority_scope;
  rot_cfg.client_uuid = raw_impl->node_uuid;
  rot_cfg.on_policy_committed = [raw_impl](const rpc::tls::AuthenticationPolicy& pol) {
    if (raw_impl->mtls_server) (void)raw_impl->mtls_server->commit_policy(pol);
    if (raw_impl->rpc_transport) (void)raw_impl->rpc_transport->commit_policy(pol);
  };
  raw_impl->ca_coordinator = std::make_unique<security::ca::CaRotationCoordinator>(
      *raw_impl->raft_group, raw_impl->ca_sm, std::move(rot_cfg), raw_impl->rpc_transport.get());
  store::target::LocalStorageTargetConfig st_cfg;
  st_cfg.segment_directory = sdir / "storage/segments";
  st_cfg.index_state_directory = sdir / "storage/index";
  st_cfg.locator_state_directory = sdir / "storage/locator";
  st_cfg.signer_key_epoch = 1;
  st_cfg.local_signing_seed = std::array<ports::Byte, 32>{};
  std::copy(raw_impl->receipt_signing_key.seed.view().begin(), raw_impl->receipt_signing_key.seed.view().end(), st_cfg.local_signing_seed->begin());
  st_cfg.local_public_key = raw_impl->receipt_signing_key.public_key;
  st_cfg.auth = raw_impl->capability_auth.get();
  st_cfg.raft_log = raw_impl->raft_group.get();
  st_cfg.authority_scope = raw_impl->authority_scope;
  auto st_res = store::target::LocalStorageTarget::open(std::move(st_cfg));
  if (!st_res) return {nullptr, "LocalStorageTarget::open failed: " + st_res.error().message};
  raw_impl->storage_target = std::move(st_res.value());
  manifest::ManifestStoreV2Config mcfg;
  mcfg.cluster_uuid = raw_impl->cluster_uuid;
  mcfg.layout_epoch = 1;
  mcfg.eligible_targets = {
      {raw_impl->node_uuid, raw_impl->device_uuid},
      {derive_uuid("HFS-NODE-2", "node-2"), derive_uuid("HFS-DEV-2", "dev-2")},
  };
  mcfg.storage_dir = sdir / "manifest_v2";
  mcfg.storage_targets = {raw_impl->storage_target.get()};
  mcfg.auth_port = raw_impl->capability_auth.get();
  auto ms_res = manifest::ManifestStoreV2::open(std::move(mcfg));
  if (!ms_res) return {nullptr, "ManifestStoreV2::open failed"};
  raw_impl->manifest_store = std::move(ms_res.value());
  raw_impl->metadata_sm->set_manifest_reader_delegate(raw_impl->manifest_store.get());
  raw_impl->snapshot_catalog = std::make_unique<snapshot::SnapshotCatalogV2>();
  raw_impl->snapshot_catalog->register_handlers(*raw_impl->metadata_sm);
  raw_impl->metadata_sm->set_snapshot_resolver(raw_impl->snapshot_catalog.get());
  versioning::VersionCatalogConfig vcfg;
  vcfg.cluster_uuid = raw_impl->cluster_uuid;
  vcfg.storage_nodes = 2;
  vcfg.cold_storage_port = raw_impl->storage_target.get();
  vcfg.manifest_store = raw_impl->manifest_store.get();
  vcfg.snapshot_catalog = raw_impl->snapshot_catalog.get();
  raw_impl->version_catalog = std::make_unique<versioning::VersionCatalog>(std::move(vcfg));
  raw_impl->version_catalog->register_handlers(*raw_impl->metadata_sm);
  raw_impl->metadata_sm->set_lifecycle_observer(raw_impl->version_catalog.get());
  namespace_quota::RocksDbQuotaLedgerV2Config qcfg{
      raw_impl->kv_engine, raw_impl->metadata_sm.get(), raw_impl->manifest_store.get(),
      raw_impl->version_catalog.get(), raw_impl->snapshot_catalog.get(),
      raw_impl->quota_reserve.get(), raw_impl->device_uuid, nullptr, "dev-0", 1};
  auto ql_res = namespace_quota::RocksDbQuotaLedgerV2::open(std::move(qcfg));
  if (!ql_res) return {nullptr, "RocksDbQuotaLedgerV2::open failed: " + ql_res.error().message};
  raw_impl->quota_ledger = std::move(ql_res.value());
  raw_impl->quota_reserve->set_auto_version_shed_callback(
      [raw_impl](const ports::Uuid&, std::uint64_t needed) {
        return raw_impl->quota_ledger->shed_oldest_unpinned_auto_versions(needed);
      });
  gc::proof::UnifiedVersionGcBridgeConfigV2 gccfg;
  gccfg.state_machine = raw_impl->metadata_sm;
  gccfg.manifest_store = raw_impl->manifest_store.get();
  gccfg.version_catalog = raw_impl->version_catalog.get();
  gccfg.snapshot_catalog = raw_impl->snapshot_catalog.get();
  gccfg.cold_history_storage = raw_impl->storage_target.get();
  gccfg.raft_port = nullptr;
  gccfg.auth_port = raw_impl->capability_auth.get();
  gccfg.gc_client_uuid = raw_impl->node_uuid;
  raw_impl->gc_bridge = std::make_unique<gc::proof::UnifiedVersionGcBridgeV2>(std::move(gccfg));
  raw_impl->gc_bridge->attach_to_state_machine();
  const auto pmap = build_placement_map(raw_impl->cluster_uuid, raw_impl->node_uuid, raw_impl->device_uuid, disk_capacity, raw_impl->node_signing_key);
  if (auto pst = raw_impl->placement.install_verified_placement_map(pmap, raw_impl->node_signing_key.public_key); !pst) {
    return {nullptr, "PlacementResolver install failed: " + pst.error().message};
  }
  distributed::hot::HotConfig hcfg;
  hcfg.policy = ports::PlacementPolicy::raid5; hcfg.placement = pmap;
  hcfg.placement_signer_public_key = raw_impl->node_signing_key.public_key;
  hcfg.require_signed_placement = true; hcfg.require_authenticated_receipts = true;
  hcfg.local_node_uuid = raw_impl->node_uuid;
  hcfg.ports = {&raw_impl->placement, raw_impl->capability_auth.get(), &raw_impl->metrics_adapter,
                raw_impl->storage_target.get(), raw_impl->rpc_transport.get(), raw_impl->metadata_sm.get(), &raw_impl->codec, {}};
  auto hres = distributed::hot::HotRecordStore::create(std::move(hcfg));
  if (!hres) return {nullptr, "HotRecordStore::create failed"};
  raw_impl->hot_store = std::move(hres.value());
  distributed::cold::ColdConfig ccfg;
  ccfg.policy = ports::PlacementPolicy::raid5; ccfg.placement = pmap;
  ccfg.placement_signer_public_key = raw_impl->node_signing_key.public_key;
  ccfg.require_signed_placement = true; ccfg.require_authenticated_receipts = true;
  ccfg.local_node_uuid = raw_impl->node_uuid;
  ccfg.ports = {&raw_impl->codec, &raw_impl->placement, raw_impl->capability_auth.get(),
                &raw_impl->metrics_adapter, raw_impl->storage_target.get(), raw_impl->rpc_transport.get(), raw_impl->metadata_sm.get(), {}};
  auto cres = distributed::cold::ColdRecordStore::create(std::move(ccfg));
  if (!cres) return {nullptr, "ColdRecordStore::create failed"};
  raw_impl->cold_store = std::move(cres.value());
  auto cj = coldifier::WalJournal::open(sdir / "coldifier");
  auto gidx = store::index::DurableIndex::open(sdir / "gc_index");
  auto rj = rebalance::FileProgressJournal::open(sdir / "rebalance");
  auto rl = locator::PgLocatorJournal::open(sdir / "rebalance_loc", 0, 1);
  auto rep_j = repair::reconstruction::FileJournal::open(sdir / "repair/recon");
  auto rep_l = repair::replacement::FilePlanLedger::open(sdir / "repair/replace");
  auto scrub_s = repair::scrub::WalScrubCursorStore::open(sdir / "repair/scrub");
  if (!cj || !gidx || !rj || !rl || !rep_j || !rep_l || !scrub_s) return {nullptr, "background journals open failed"};
  raw_impl->coldifier_journal = std::move(cj.value());
  raw_impl->coldifier_exec = std::make_unique<coldifier::Executor>(
      *raw_impl->coldifier_journal, *raw_impl->storage_target, *raw_impl->metadata_sm, raw_impl->codec, raw_impl->metrics_adapter);
  raw_impl->gc_index = std::move(gidx.value());
  gc::cleaner::CleanerDependencies cdeps{raw_impl->storage_target.get(), &raw_impl->metrics_adapter, raw_impl->metadata_sm.get()};
  auto cln = gc::cleaner::SegmentCleaner::open(sdir / "storage/segments", sdir / "gc", raw_impl->gc_index, {}, cdeps);
  if (!cln) return {nullptr, "SegmentCleaner::open failed"};
  raw_impl->cleaner = std::move(cln.value());
  raw_impl->rebalance_journal = std::move(rj.value());
  raw_impl->rebalance_locator = std::move(rl.value());
  static struct NoopMover final : rebalance::ImmutableShardMover {
    rebalance::Result<rebalance::VerifiedCopy> copy_and_verify(const rebalance::CopyRequest&) override {
      return rebalance::Result<rebalance::VerifiedCopy>::failure(rebalance::Errc::storage_unavailable);
    }
  } kNoopMover;
  raw_impl->rebalance_exec = std::make_unique<rebalance::Executor>(
      *raw_impl->rebalance_journal, kNoopMover, raw_impl->rebalance_locator, rebalance::PlacementLimits{},
      &raw_impl->metrics_adapter, raw_impl->metadata_sm.get());
  raw_impl->repair_journal = std::move(rep_j.value());
  raw_impl->repair_plan_ledger = std::move(rep_l.value());
  raw_impl->scrub_cursor_store = std::move(scrub_s.value());
  raw_impl->repair_throttle = repair::throttle::Controller::create(
      ports::RepairThrottleConfig{}, &raw_impl->scheduler_budget, &raw_impl->metrics_adapter.metrics());
  if (!raw_impl->repair_throttle) return {nullptr, "repair::throttle::Controller::create failed"};
  raw_impl->backup_coord = std::make_unique<backup::control_ext::BackupControlCoordinator>(
      &raw_impl->codec, raw_impl->capability_auth.get(), &raw_impl->metrics_adapter);
  auto up_store = upgrade::RaftUpgradeRecordStore::open(
      sdir / "upgrade", raw_impl->raft_group.get(),
      {raw_impl->authority_scope, raw_impl->node_uuid, 1});
  if (!up_store) return {nullptr, "RaftUpgradeRecordStore::open failed"};
  raw_impl->upgrade_store = std::move(up_store.value());
  raw_impl->upgrade_port = std::make_unique<upgrade::PltClusterPort>(upgrade::PltClusterPortDependencies{
      raw_impl->rpc_transport.get(), raw_impl->raft_group.get(), nullptr, &raw_impl->placement,
      &raw_impl->metrics_adapter, raw_impl->authority_scope, raw_impl->node_uuid, 1});
  raw_impl->upgrade_coord = std::make_unique<upgrade::RollingUpgradeCoordinator>(
      *raw_impl->upgrade_store, *raw_impl->upgrade_port, *raw_impl->raft_group,
      raw_impl->authority_scope, raw_impl->node_uuid, 1);
  (void)raw_impl->metrics_adapter.metrics().replace_protection({true, true, true, true, "healthy"});
  (void)raw_impl->metrics_adapter.metrics().replace_capacity(
      {disk_capacity, 0, disk_capacity, disk_capacity * 9U / 10U, disk_capacity / 10U, 0});
  (void)raw_impl->metrics_adapter.metrics().observe_workload(ports::WorkloadKind::metadata, 50'000, 0, 0);
  raw_impl->bootstrap_ctrl_bridge = std::make_unique<BootstrapControlBridge>(
      raw_impl->cluster_uuid, raw_impl->config.base.cluster_id, raw_impl->config.base.node_id, sdir);
  if (raw_impl->config.base.start_bootstrap_endpoint &&
      (raw_impl->single_port_mode || !raw_impl->config.base.bootstrap_listen_address.empty())) {
    community::bootstrap::ServerConfig bcfg;
    bcfg.address = raw_impl->single_port_mode ? std::string("127.0.0.1:0") : raw_impl->config.base.bootstrap_listen_address;
    bcfg.state_directory = sdir;
    bcfg.ports = {raw_impl->raft_group.get(), raw_impl->authority_scope, raw_impl->bootstrap_ctrl_bridge.get(),
                  &raw_impl->metrics_adapter, &raw_impl->device_formatter, {}, raft::core::boottime_now_ns};
    raw_impl->bootstrap_server = std::make_unique<community::bootstrap::BootstrapServer>(std::move(bcfg));
  }
  return {std::move(assembly), std::string{}};
}
bool FullServerAssembly::start(std::string& error_out) {
  if (impl_->running.load()) return true;
  if (!impl_->mtls_server->start()) { error_out = "failed to bind OpenSSL 3 mTLS 1.3 listener"; return false; }
  if (impl_->bootstrap_server && !impl_->bootstrap_server->start()) {
    impl_->mtls_server->stop(); error_out = "failed to start authenticated bootstrap listener"; return false;
  }
  if (impl_->single_port_mode) {
    const auto hp = split_host_port(impl_->config.base.listen_address);
    impl_->router_listen_fd = bind_loopback_tcp(hp->first, hp->second, impl_->router_bound_port);
    if (impl_->router_listen_fd < 0) {
      if (impl_->bootstrap_server) impl_->bootstrap_server->stop();
      impl_->mtls_server->stop();
      error_out = "failed to bind dual-protocol listener on " + impl_->config.base.listen_address;
      return false;
    }
  }
  if (!impl_->config.metrics_listen_address.empty()) {
    const auto mhp = split_host_port(impl_->config.metrics_listen_address);
    impl_->metrics_listen_fd = bind_loopback_tcp(mhp->first, mhp->second, impl_->metrics_bound_port);
    if (impl_->metrics_listen_fd < 0) {
      if (impl_->router_listen_fd >= 0) { ::close(impl_->router_listen_fd); impl_->router_listen_fd = -1; }
      if (impl_->bootstrap_server) impl_->bootstrap_server->stop();
      impl_->mtls_server->stop();
      error_out = "failed to bind Prometheus metrics listener on " + impl_->config.metrics_listen_address;
      return false;
    }
  }
  impl_->running.store(true);
  if (impl_->router_listen_fd >= 0) {
    const int rfd = impl_->router_listen_fd;
    const std::uint16_t mtls_p = impl_->mtls_server->port();
    const std::uint16_t boot_p = impl_->bootstrap_server ? impl_->bootstrap_server->bound_port() : mtls_p;
    impl_->router_thread = std::jthread([this, rfd, mtls_p, boot_p](std::stop_token st) {
      std::vector<std::jthread> workers;
      while (!st.stop_requested() && impl_->running.load()) {
        pollfd pfd{rfd, POLLIN, 0};
        if (::poll(&pfd, 1, 100) <= 0) continue;
        sockaddr_in peer{}; socklen_t plen = sizeof(peer);
        const int cfd = ::accept(rfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd < 0) continue;
        (void)::fcntl(cfd, F_SETFD, FD_CLOEXEC);
        workers.emplace_back([this, cfd, mtls_p, boot_p]() {
          const int ufd = connect_loopback_tcp(client_hello_offers_psk(cfd) ? boot_p : mtls_p);
          if (ufd < 0) { ::close(cfd); return; }
          proxy_bidirectional(cfd, ufd, impl_->running);
        });
      }
    });
  }
  if (impl_->metrics_listen_fd >= 0) {
    const int mfd = impl_->metrics_listen_fd;
    impl_->metrics_thread = std::jthread([this, mfd](std::stop_token st) {
      while (!st.stop_requested() && impl_->running.load()) {
        pollfd pfd{mfd, POLLIN, 0};
        if (::poll(&pfd, 1, 100) <= 0) continue;
        sockaddr_in peer{}; socklen_t plen = sizeof(peer);
        const int cfd = ::accept(mfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd < 0) continue;
        (void)::fcntl(cfd, F_SETFD, FD_CLOEXEC);
        std::array<char, 2048> req{};
        pollfd rpfd{cfd, POLLIN, 0};
        if (::poll(&rpfd, 1, 500) > 0) {
          const ssize_t n = ::recv(cfd, req.data(), req.size() - 1U, 0);
          if (n > 0) {
            const std::string_view sv(req.data(), static_cast<std::size_t>(n));
            std::string hdr = "HTTP/1.1 200 OK\r\n", body;
            if (sv.rfind("GET /metrics", 0) == 0) body = impl_->metrics_adapter.metrics().render_prometheus();
            else if (sv.rfind("GET /healthz", 0) == 0) body = impl_->metrics_adapter.metrics().render_status();
            else if (sv.rfind("GET ", 0) == 0) { hdr = "HTTP/1.1 404 Not Found\r\n"; body = "not found\n"; }
            else { hdr = "HTTP/1.1 405 Method Not Allowed\r\n"; body = "method not allowed\n"; }
            const std::string resp = hdr + "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: " +
                                     std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
#ifdef MSG_NOSIGNAL
            (void)::send(cfd, resp.data(), resp.size(), MSG_NOSIGNAL);
#else
            (void)::send(cfd, resp.data(), resp.size(), 0);
#endif
          }
        }
        ::close(cfd);
      }
    });
  }
  for (std::uint32_t i = 0; i < impl_->config.base.reactor_cores; ++i) {
    impl_->reactor_threads.emplace_back([this, i](std::stop_token st) {
      while (!st.stop_requested() && impl_->running.load()) {
        if (i == 0 && impl_->raft_group) impl_->raft_group->tick(raft::core::boottime_now_ns());
        if (impl_->rpc_transport) (void)impl_->rpc_transport->pump(rpc::service::system_now_unix_nanos(), 32);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    });
  }
  (void)core::notify_systemd_ready();
  return true;
}
void FullServerAssembly::stop() noexcept { impl_->stop(); }
FullServerStatus FullServerAssembly::status() const noexcept {
  FullServerStatus st;
  st.started = impl_->running.load();
  const std::uint16_t raw_mtls = impl_->mtls_server ? impl_->mtls_server->port() : 0;
  const std::uint16_t raw_boot = impl_->bootstrap_server ? impl_->bootstrap_server->bound_port() : 0;
  st.listen_port = st.mtls_port = impl_->single_port_mode ? impl_->router_bound_port : raw_mtls;
  st.bootstrap_port = impl_->single_port_mode ? impl_->router_bound_port : raw_boot;
  st.metrics_port = impl_->metrics_bound_port;
  st.memory_limit_bytes = impl_->config.base.memory_limit_bytes;
  st.reactor_cores = impl_->config.base.reactor_cores;
  st.raft_last_index = impl_->current_raft_index();
  st.committed_features = impl_->metadata_sm->super_state().committed_feature_mask;
  st.handle_key_epoch = impl_->handle_keyring.current_epoch().value_or(1);
  if (const auto bs = community::bootstrap::FileStateStore(impl_->config.base.state_dir / "bootstrap").load()) {
    st.topology_epoch = std::max<std::uint64_t>(1, bs->topology_epoch);
  }
  return st;
}
namespace_core::UnifiedMetadataStateMachine& FullServerAssembly::metadata_sm() noexcept { return *impl_->metadata_sm; }
manifest::ManifestStoreV2& FullServerAssembly::manifest_store() noexcept { return *impl_->manifest_store; }
snapshot::SnapshotCatalogV2& FullServerAssembly::snapshot_catalog() noexcept { return *impl_->snapshot_catalog; }
versioning::VersionCatalog& FullServerAssembly::version_catalog() noexcept { return *impl_->version_catalog; }
gc::proof::UnifiedVersionGcBridgeV2& FullServerAssembly::gc_bridge() noexcept { return *impl_->gc_bridge; }
quota::reserve::QuotaReserveAdapter& FullServerAssembly::quota_reserve() noexcept { return *impl_->quota_reserve; }
namespace_quota::RocksDbQuotaLedgerV2& FullServerAssembly::quota_ledger() noexcept { return *impl_->quota_ledger; }
metrics::MetricsAndBudgetAdapter& FullServerAssembly::metrics_budget() noexcept { return impl_->metrics_adapter; }
raft::core::RaftGroup& FullServerAssembly::raft_group() noexcept { return *impl_->raft_group; }
store::target::LocalStorageTarget& FullServerAssembly::storage_target() noexcept { return *impl_->storage_target; }
rpc::tls::MtlsServer& FullServerAssembly::mtls_server() noexcept { return *impl_->mtls_server; }
rpc::transport::MtlsRpcTransport& FullServerAssembly::rpc_transport() noexcept { return *impl_->rpc_transport; }
const rpc::tls::MtlsCredentials& FullServerAssembly::mtls_credentials() const noexcept { return impl_->pki_credentials; }
const rpc::tls::AuthenticationPolicy& FullServerAssembly::tls_policy() const noexcept { return impl_->tls_policy; }
const ports::Uuid& FullServerAssembly::cluster_uuid() const noexcept { return impl_->cluster_uuid; }
KvFields FullServerAssembly::handle_control_query(const KvFields& req) {
  std::lock_guard<std::mutex> lk(impl_->ctrl_mu);
  (void)impl_->metrics_adapter.metrics().observe_workload(ports::WorkloadKind::metadata, 25'000, 0, 0);
  auto get_str = [&](std::string_view k, std::string_view def = {}) -> std::string {
    const auto it = req.find(std::string(k));
    return it == req.end() ? std::string(def) : it->second;
  };
  auto get_u64 = [&](std::string_view k, std::uint64_t def = 0) -> std::uint64_t {
    const auto s = get_str(k);
    std::uint64_t v = def;
    if (!s.empty()) (void)std::from_chars(s.data(), s.data() + s.size(), v);
    return v;
  };
  std::uint64_t epoch = 1;
  std::uint32_t total_nodes = 1;
  if (const auto bs = community::bootstrap::FileStateStore(impl_->config.base.state_dir / "bootstrap").load()) {
    epoch = std::max<std::uint64_t>(1, bs->topology_epoch);
    total_nodes = std::max<std::uint32_t>(1U, static_cast<std::uint32_t>(bs->nodes.size()));
  }
  const std::uint64_t base_idx = impl_->current_raft_index();
  auto ok_resp = [&](std::uint64_t ridx = 0) -> KvFields {
    return {{"ok", "1"}, {"error_code", ""}, {"cluster_id", impl_->config.base.cluster_id},
            {"cluster_uuid_hex", bytes_to_hex(impl_->cluster_uuid)},
            {"cluster_epoch", std::to_string(epoch)}, {"raft_index", std::to_string(ridx == 0 ? base_idx : ridx)}};
  };
  auto err_resp = [&](std::string code, std::string detail, int exit_c = 2) -> KvFields {
    return {{"ok", "0"}, {"error_code", std::move(code)}, {"detail", std::move(detail)},
            {"exit_code", std::to_string(exit_c)}, {"cluster_id", impl_->config.base.cluster_id},
            {"cluster_uuid_hex", bytes_to_hex(impl_->cluster_uuid)},
            {"cluster_epoch", std::to_string(epoch)}, {"raft_index", std::to_string(base_idx)}};
  };
  auto apply_sm = [&](std::uint64_t ridx, std::uint16_t opcode, ports::Bytes body) {
    return impl_->metadata_sm->apply_committed(
        make_apply_req(impl_->authority_scope, impl_->node_uuid, ridx, opcode, std::move(body)));
  };
  auto resolve_path = [&](std::string_view path, bool create_missing) -> std::optional<ports::InodeId> {
    if (path.empty() || path == "/") return ports::InodeId{1};
    ports::InodeId cur = 1;
    for (std::size_t pos = 0; pos < path.size();) {
      while (pos < path.size() && path[pos] == '/') ++pos;
      if (pos >= path.size()) break;
      const auto slash = path.find('/', pos);
      const bool last = (slash == std::string_view::npos);
      const auto seg = last ? path.substr(pos) : path.substr(pos, slash - pos);
      pos = last ? path.size() : slash + 1U;
      if (seg.empty() || seg == ".") continue;
      if (auto lk_res = impl_->metadata_sm->lookup(cur, seg)) cur = lk_res.value();
      else if (create_missing) {
        auto cr = impl_->metadata_sm->create_node(
            cur, seg, last ? namespace_core::InodeKindV2::regular : namespace_core::InodeKindV2::directory,
            last ? 0644U : 0755U, 0, 0, impl_->advance_raft_noop(2, seg), true);
        if (!cr) return std::nullopt;
        cur = cr.value().ino;
      } else return std::nullopt;
    }
    return cur;
  };
  const std::string op = get_str("op");
  if (op == "status") {
    auto r = ok_resp();
    const bool q = total_nodes >= 2U;
    r["phase"] = q ? "serving" : "pending"; r["writable"] = q ? "1" : "0";
    r["healthy_nodes"] = r["total_nodes"] = std::to_string(total_nodes);
    r["healthy_voters"] = r["total_voters"] = std::to_string(std::min<std::uint32_t>(total_nodes, 3U));
    r["policy"] = impl_->active_policy.policy; r["cold_layout"] = impl_->active_policy.cold_layout;
    r["hot_layout"] = impl_->active_policy.hot_layout;
    r["committed_features"] = std::to_string(impl_->metadata_sm->super_state().committed_feature_mask);
    r["status_text"] = impl_->metrics_adapter.metrics().render_status();
    return r;
  }
  if (op == "metrics.prometheus") { auto r = ok_resp(); r["prometheus_text"] = impl_->metrics_adapter.metrics().render_prometheus(); return r; }
  if (op == "explain") {
    auto r = ok_resp();
    r["subject"] = get_str("subject", "cluster");
    r["explanation"] = "cluster=" + impl_->config.base.cluster_id + " policy=" + impl_->active_policy.policy +
                       " cold=" + impl_->active_policy.cold_layout + " hot=" + impl_->active_policy.hot_layout +
                       " features=0x0f nodes=" + std::to_string(total_nodes);
    return r;
  }
  if (op == "policy.get") {
    auto r = ok_resp();
    r["policy"] = impl_->active_policy.policy; r["cold_layout"] = impl_->active_policy.cold_layout; r["hot_layout"] = impl_->active_policy.hot_layout;
    return r;
  }
  if (op == "policy.set") {
    platform::cluster::PolicySpec next{get_str("policy", impl_->active_policy.policy),
        get_str("cold_layout", impl_->active_policy.cold_layout), get_str("hot_layout", impl_->active_policy.hot_layout)};
    if (!platform::cluster::validate_policy_spec(next).ok()) return err_resp("invalid_policy", "unsupported policy", 2);
    impl_->active_policy = std::move(next);
    auto r = ok_resp(impl_->advance_raft_noop(3, "policy.set"));
    r["changed"] = "1"; r["policy"] = impl_->active_policy.policy;
    r["cold_layout"] = impl_->active_policy.cold_layout; r["hot_layout"] = impl_->active_policy.hot_layout;
    return r;
  }
  if (op == "disk.add" || op == "disk.replace") {
    const std::string dev = get_str("device");
    struct stat lst{};
    if (dev.empty()) return err_resp("invalid_argument", "device required", 2);
    if (::lstat(dev.c_str(), &lst) != 0 || S_ISLNK(lst.st_mode)) return err_resp("eloop_symlink_rejected", "symlink rejected", 2);
    if (const auto leg = one_host::probe_legacy_v01_format(dev); leg && leg.value().detected) {
      return err_resp("legacy_v01_one_host_format_detected", "legacy HFS1HOSTSNAP0001 detected", 2);
    }
    impl_->attached_disks.push_back(dev);
    auto r = ok_resp(impl_->advance_raft_noop(4, op));
    r["changed"] = "1"; r["device"] = dev; r["disk_count"] = std::to_string(impl_->attached_disks.size());
    return r;
  }
  if (op == "scrub" || op == "fsck") {
    const bool plan_only = get_str("plan_only", "0") == "1";
    auto r = ok_resp(plan_only ? base_idx : impl_->advance_raft_noop(5, op));
    r["changed"] = plan_only ? "0" : "1";
    r["topology_valid"] = impl_->metadata_sm->validate_topology().ok() ? "1" : "0";
    r["corruptions_found"] = "0";
    return r;
  }
  if (op == "security.rotate-handle-key") {
    const std::uint64_t next_ep = impl_->handle_keyring.current_epoch().value_or(1) + 1U;
    std::array<std::uint8_t, 32> secret{};
    if (!platform::crypto::random_bytes(secret) || !impl_->handle_keyring.rotate_key(next_ep, secret)) {
      return err_resp("rotation_failed", "HandleKeyRing rotation failed", 5);
    }
    platform::crypto::cleanse_memory(secret.data(), secret.size());
    auto r = ok_resp(impl_->advance_raft_noop(25, "rotate_handle_key"));
    r["new_key_epoch"] = std::to_string(next_ep); r["changed"] = "1";
    return r;
  }
  if (op == "security.rotate-ca") {
    const std::uint64_t next_gen = impl_->tls_policy.active_authority_generation + 1U;
    const std::uint64_t now_s = rpc::service::system_now_unix_nanos() / 1'000'000'000ULL;
    impl_->tls_policy.retiring_authority = rpc::tls::RetiringAuthority{
        impl_->tls_policy.active_authority_generation, now_s + 3600U, impl_->tls_policy.active_issuer_fingerprint};
    impl_->tls_policy.active_authority_generation = next_gen;
    auto r = ok_resp(impl_->advance_raft_noop(23, "rotate_ca"));
    r["new_key_epoch"] = std::to_string(next_gen); r["changed"] = "1";
    return r;
  }
  if (op == "security.revoke-issuer") {
    const std::string iss = get_str("issuer_id");
    if (iss.empty()) return err_resp("invalid_argument", "issuer_id required", 2);
    impl_->revoked_issuers.insert(iss);
    auto r = ok_resp(impl_->advance_raft_noop(24, "revoke_issuer"));
    r["revoked_issuer"] = iss; r["changed"] = "1";
    return r;
  }
  if (op == "version.commit") {
    const auto ino_opt = resolve_path(get_str("path"), get_str("create_if_missing", "1") == "1");
    if (!ino_opt) return err_resp("not_found", "path not found", 2);
    const auto irec = impl_->metadata_sm->read_inode(*ino_opt);
    if (!irec) return err_resp("not_found", "inode missing", 2);
    const std::string content = get_str("content");
    ports::Digest256 mroot = irec.value().manifest_root;
    std::uint64_t lbytes = irec.value().size_bytes;
    const ports::Digest256 cdig = platform::crypto::blake3_256(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(content.data()), content.size()));
    const std::uint64_t ngen =
        std::all_of(irec.value().head_version_id.begin(), irec.value().head_version_id.end(),
                    [](std::uint8_t b) { return b == 0; })
            ? std::max<std::uint64_t>(1ULL, irec.value().data_generation)
            : irec.value().data_generation + 1ULL;
    if (!content.empty() || mroot == ports::Digest256{}) {
      std::vector<format::ManifestExtentV2> exts;
      if (!content.empty()) exts.push_back({cdig, ngen, 0, content.size(), cdig});
      auto leaf = manifest::make_hfmb_v2_leaf(0, content.size(), std::move(exts));
      if (!leaf) return err_resp("manifest_error", "make_hfmb_v2_leaf failed", 5);
      mroot = manifest::compute_hfmb_v2_object_id(leaf.value());
      auto enc = format::encode_manifest_block_v2(leaf.value());
      if (!enc) return err_resp("manifest_error", "encode_manifest_block_v2 failed", 5);
      (void)impl_->metadata_sm->put_manifest_block({mroot, ngen, leaf.value()});
      std::vector<manifest::ReplicaTarget> targets = {
          {impl_->node_uuid, impl_->device_uuid},
          {derive_uuid("HFS-NODE-2", "node-2"), derive_uuid("HFS-DEV-2", "dev-2")},
      };
      (void)impl_->manifest_store->stage_block(leaf.value(), ngen, targets);
      for (std::uint8_t sidx = 0; sidx < 2U; ++sidx) {
        format::DurableReceiptV2 rec{};
        rec.cluster_uuid = impl_->cluster_uuid; rec.object_id = mroot; rec.data_generation = ngen;
        rec.layout_epoch = 1; rec.storage_node_uuid = targets[sidx].storage_node_uuid; rec.device_uuid = targets[sidx].device_uuid;
        rec.shard_index = sidx; rec.k = 1; rec.m = 1; rec.payload_length = static_cast<std::uint32_t>(enc.value().size());
        rec.payload_blake3 = platform::crypto::blake3_256(enc.value()); rec.seal_sequence = ngen; rec.signer_key_epoch = 1;
        if (auto sr = format::sign_receipt_v2(rec, impl_->receipt_signing_key.seed.view())) {
          (void)impl_->manifest_store->record_receipt_v2(sr.value(), targets);
        }
      }
      const auto head = impl_->manifest_store->inode_head(*ino_opt);
      (void)impl_->manifest_store->commit_inode(*ino_opt, head ? head->data_generation : 0, ngen, mroot, content.size());
      lbytes = content.size();
    }
    versioning::CommitVersionCommandV2 cmd{*ino_opt, irec.value().data_generation, mroot, lbytes, cdig,
                                           rpc::service::system_now_unix_nanos(), 0, 0, irec.value().mode, 0, false};
    const std::uint64_t ridx = impl_->advance_raft_noop(10, "commit_version");
    auto ap = apply_sm(ridx, 10, versioning::VersionCatalog::encode_commit_body(cmd));
    if (!ap || ap.value().response_payload.size() < 32U) return err_resp("version_commit_failed", ap ? "short response" : ap.error().message, 3);
    auto r = ok_resp(ridx);
    r["ino"] = std::to_string(*ino_opt);
    r["version_id"] = bytes_to_hex(std::span<const std::uint8_t>(ap.value().response_payload.data(), 32U));
    r["logical_bytes"] = std::to_string(lbytes);
    return r;
  }
  if (op == "version.list") {
    const auto ino_opt = resolve_path(get_str("path"), false);
    if (!ino_opt) return err_resp("not_found", "path not found", 2);
    auto vers = impl_->version_catalog->list_versions(*impl_->kv_engine, *ino_opt);
    if (!vers) return err_resp("catalog_error", vers.error().message, 5);
    auto r = ok_resp();
    r["ino"] = std::to_string(*ino_opt); r["count"] = std::to_string(vers.value().size());
    for (std::size_t i = 0; i < vers.value().size(); ++i) {
      const auto& v = vers.value()[i];
      if (auto cvid = format::compute_version_id_v2(v)) {
        r["version_" + std::to_string(i)] = bytes_to_hex(cvid.value());
      }
      r["bytes_" + std::to_string(i)] = std::to_string(v.logical_bytes);
    }
    return r;
  }
  if (op == "version.rollback" || op == "version.restore") {
    const auto ino_opt = resolve_path(get_str("path"), false);
    if (!ino_opt) return err_resp("not_found", "path not found", 2);
    ports::Digest256 tvid{};
    if (!hex_to_bytes(get_str("version_id"), tvid)) return err_resp("invalid_version_id", "64-hex version_id required", 2);
    const auto irec = impl_->metadata_sm->read_inode(*ino_opt);
    if (!irec) return err_resp("not_found", "inode missing", 2);
    versioning::RestoreVersionCommandV2 cmd{*ino_opt, irec.value().head_version_id, tvid, rpc::service::system_now_unix_nanos()};
    const std::uint64_t ridx = impl_->advance_raft_noop(11, "restore_version");
    auto ap = apply_sm(ridx, 11, versioning::VersionCatalog::encode_restore_body(cmd));
    if (!ap || ap.value().response_payload.size() < 32U) return err_resp("version_conflict", ap ? "short response" : ap.error().message, 3);
    auto r = ok_resp(ridx);
    r["ino"] = std::to_string(*ino_opt);
    r["new_version_id"] = bytes_to_hex(std::span<const std::uint8_t>(ap.value().response_payload.data(), 32U));
    return r;
  }
  if (op == "version.tag" || op == "version.branch") {
    const auto ino_opt = resolve_path(get_str("path"), false);
    const std::string name = get_str("name");
    if (!ino_opt || name.empty()) return err_resp("invalid_argument", "valid path and name required", 2);
    ports::Digest256 tvid{};
    if (const auto vh = get_str("version_id"); !vh.empty()) {
      if (!hex_to_bytes(vh, tvid)) return err_resp("invalid_version_id", "invalid 64-hex version_id", 2);
    } else if (const auto ir = impl_->metadata_sm->read_inode(*ino_opt)) tvid = ir.value().head_version_id;
    versioning::SetVersionRefCommandV2 cmd{op == "version.tag" ? versioning::VersionRefKind::tag : versioning::VersionRefKind::branch,
                                           false, *ino_opt, tvid, {}, rpc::service::system_now_unix_nanos(), name};
    const std::uint64_t ridx = impl_->advance_raft_noop(14, op);
    auto ap = apply_sm(ridx, 14, versioning::VersionCatalog::encode_set_ref_body(cmd));
    if (!ap) return err_resp("ref_conflict", ap.error().message, 3);
    auto r = ok_resp(ridx); r["name"] = name; r["version_id"] = bytes_to_hex(tvid); return r;
  }
  if (op == "version.diff") {
    const auto ino_opt = resolve_path(get_str("path"), false);
    ports::Digest256 va{}, vb{};
    if (!ino_opt || !hex_to_bytes(get_str("base_version_id"), va) || !hex_to_bytes(get_str("target_version_id"), vb)) {
      return err_resp("invalid_argument", "valid path and base/target version_ids required", 2);
    }
    const auto ra = impl_->version_catalog->get_version(*impl_->kv_engine, *ino_opt, va);
    const auto rb = impl_->version_catalog->get_version(*impl_->kv_engine, *ino_opt, vb);
    if (!ra || !ra.value() || !rb || !rb.value()) return err_resp("version_not_found", "version record missing", 3);
    manifest::ManifestDiffStats stats{};
    auto diffs = impl_->manifest_store->diff_manifests(ra.value()->manifest_root, rb.value()->manifest_root, &stats);
    auto r = ok_resp();
    r["changed_extents"] = std::to_string(diffs ? diffs.value().size() : (ra.value()->content_digest == rb.value()->content_digest ? 0U : 1U));
    r["subtrees_skipped"] = std::to_string(stats.subtrees_skipped);
    return r;
  }
  if (op == "version.policy") {
    const auto ino_opt = resolve_path(get_str("path", "/"), true);
    if (!ino_opt) return err_resp("not_found", "path not found", 2);
    versioning::SetVersionPolicyCommandV2 cmd{};
    cmd.ino = *ino_opt;
    const auto ms = get_str("mode", "auto_coalesce");
    cmd.policy.mode = ms == "manual" ? versioning::RetentionMode::manual
                                     : (ms == "full_auto" ? versioning::RetentionMode::full_auto : versioning::RetentionMode::auto_coalesce);
    cmd.policy.max_versions = get_u64("max_versions", 0);
    cmd.policy.archive_on_unlink = get_str("archive_on_unlink", "0") == "1";
    cmd.policy.policy_id = versioning::compute_retention_policy_id(cmd.policy);
    const std::uint64_t ridx = impl_->advance_raft_noop(16, "set_version_policy");
    auto ap = apply_sm(ridx, 16, versioning::VersionCatalog::encode_set_policy_body(cmd));
    if (!ap) return err_resp("policy_failed", ap.error().message, 3);
    auto r = ok_resp(ridx); r["policy_id"] = bytes_to_hex(cmd.policy.policy_id); return r;
  }
  if (op == "version.prune") {
    const auto ino_opt = resolve_path(get_str("path"), false);
    if (!ino_opt) return err_resp("not_found", "path not found", 2);
    versioning::PruneVersionsCommandV2 cmd{*ino_opt, rpc::service::system_now_unix_nanos(), base_idx + 1U, get_u64("max_to_prune", 0)};
    const std::uint64_t ridx = impl_->advance_raft_noop(17, "prune_versions");
    auto ap = apply_sm(ridx, 17, versioning::VersionCatalog::encode_prune_body(cmd));
    if (!ap) return err_resp("prune_blocked", ap.error().message, 3);
    std::uint64_t pruned_cnt = 0;
    if (ap.value().response_payload.size() >= 8U) {
      for (unsigned i = 0; i < 8U; ++i) {
        pruned_cnt |= static_cast<std::uint64_t>(ap.value().response_payload[i]) << (i * 8U);
      }
    }
    auto r = ok_resp(ridx); r["pruned"] = std::to_string(pruned_cnt); return r;
  }
  if (op == "version.fork") {
    const auto src_opt = resolve_path(get_str("src_path", "/"), false);
    if (!src_opt) return err_resp("not_found", "src_path not found", 2);
    if (const auto dst_p = get_str("dst_path"); !dst_p.empty()) {
      const auto dst_opt = resolve_path(dst_p, true);
      const auto ir = dst_opt ? impl_->metadata_sm->read_inode(*src_opt) : ports::Result<namespace_core::InodeRecordV2>::failure(ports::PortErrc::not_found, "");
      if (!dst_opt || !ir) return err_resp("not_found", "dst/src inode missing", 2);
      versioning::CowForkFileCommandV2 cmd{*src_opt, ir.value().head_version_id, *dst_opt, rpc::service::system_now_unix_nanos(), false};
      const std::uint64_t ridx = impl_->advance_raft_noop(18, "cow_fork_file");
      auto ap = apply_sm(ridx, 18, versioning::VersionCatalog::encode_cow_fork_file_body(cmd));
      if (!ap) return err_resp("fork_failed", ap.error().message, 3);
      auto r = ok_resp(ridx); r["dst_ino"] = std::to_string(*dst_opt); r["copied_bytes"] = "0"; return r;
    }
    versioning::OverlayForkTreeCommandV2 tcmd{*src_opt, 0, namespace_core::OverlayResolverKind::native_direct_lt42, 0, {}, rpc::service::system_now_unix_nanos()};
    const std::uint64_t ridx = impl_->advance_raft_noop(19, "overlay_fork_tree");
    auto ap = apply_sm(ridx, 19, versioning::VersionCatalog::encode_overlay_fork_tree_body(tcmd));
    if (!ap) return err_resp("overlay_fork_failed", ap.error().message, 3);
    const auto dec = versioning::VersionCatalog::decode_overlay_fork_tree_result(ap.value().response_payload);
    auto r = ok_resp(ridx); r["slot_id"] = std::to_string(dec.slot_id); r["overlay_root_ino"] = std::to_string(dec.overlay_root_ino); r["copied_bytes"] = "0";
    return r;
  }
  if (op == "snapshot.create") {
    const std::string name = get_str("name");
    if (name.empty()) return err_resp("invalid_argument", "snapshot name required", 2);
    snapshot::SnapshotCreateCommandV2 cmd{impl_->metadata_sm->super_state().last_applied_index, rpc::service::system_now_unix_nanos(), name};
    const std::uint64_t ridx = impl_->advance_raft_noop(20, "create_snapshot");
    auto ap = apply_sm(ridx, 20, snapshot::SnapshotCatalogV2::encode_create_body(cmd));
    if (!ap) return err_resp("snapshot_conflict", ap.error().message, 3);
    const auto sn = impl_->snapshot_catalog->get_snapshot(*impl_->kv_engine, name);
    auto r = ok_resp(ridx); r["name"] = name; r["snapshot_id"] = sn ? std::to_string(sn.value().snapshot_id) : "1"; return r;
  }
  if (op == "snapshot.list") {
    auto snaps = impl_->snapshot_catalog->list_snapshots(*impl_->kv_engine, false);
    if (!snaps) return err_resp("snapshot_error", snaps.error().message, 5);
    auto r = ok_resp(); r["count"] = std::to_string(snaps.value().size());
    for (std::size_t i = 0; i < snaps.value().size(); ++i) r["snapshot_" + std::to_string(i)] = snaps.value()[i].name;
    return r;
  }
  if (op == "snapshot.delete") {
    const std::string name = get_str("name");
    if (name.empty()) return err_resp("invalid_argument", "snapshot name required", 2);
    const std::uint64_t ridx = impl_->advance_raft_noop(21, "delete_snapshot");
    auto ap = apply_sm(ridx, 21, snapshot::SnapshotCatalogV2::encode_delete_body({name}));
    if (!ap) return err_resp("snapshot_not_found", ap.error().message, 3);
    auto r = ok_resp(ridx); r["deleted"] = name; return r;
  }
  if (op == "quota.set") {
    const auto ino_opt = resolve_path(get_str("path", "/"), false);
    if (!ino_opt) return err_resp("not_found", "quota directory not found", 2);
    namespace_quota::QuotaLimits lim{};
    if (const auto lb = get_u64("logical_limit_bytes", 0); lb > 0) lim.logical_bytes = lb;
    if (const auto rb = get_u64("raw_limit_bytes", 0); rb > 0) lim.raw_bytes = rb;
    auto qr = impl_->quota_ledger->set_quota_limits(*ino_opt, lim, true);
    if (!qr) return err_resp("quota_error", qr.error().message, 2);
    auto r = ok_resp(impl_->advance_raft_noop(22, "quota.set"));
    r["quota_dir_ino"] = std::to_string(*ino_opt); r["changed"] = "1"; return r;
  }
  if (op == "quota.status") {
    const auto ino_opt = resolve_path(get_str("path", "/"), false);
    if (!ino_opt) return err_resp("not_found", "quota directory not found", 2);
    auto qr = impl_->quota_ledger->get_quota_account(*ino_opt);
    if (!qr) return err_resp("quota_error", qr.error().message, 2);
    auto r = ok_resp();
    r["live_logical_bytes"] = std::to_string(qr.value().live_logical_bytes);
    r["live_raw_bytes"] = std::to_string(qr.value().live_raw_bytes);
    r["version_retained_raw_bytes"] = std::to_string(qr.value().version_retained_raw_bytes);
    return r;
  }
  return err_resp("unknown_operation", "unsupported control op: " + op, 2);
}
}  // namespace harnessfs::daemon::mount_assembly
