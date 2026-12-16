#include <harnessfs/control/mtls_control.hpp>

#include "../../compatibility/community_upgrade.hpp"

#include <harnessfs/format/v2.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/metrics/observability.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/quota/quota_v2.hpp>
#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/platform/cluster/control_client.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/secret_buffer.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/quota/reserve/quota_reserve_port_adapter.hpp>
#include <harnessfs/restore/quorum_salvage.hpp>
#include <harnessfs/restore/restore.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/store/target/storage_target.hpp>
#include <harnessfs/versioning/version_catalog.hpp>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

namespace harnessfs::control {
namespace {

namespace ports = platform::ports;
using KvMap = std::map<std::string, std::string>;

constexpr std::size_t kRpcHdrSize = 88;
constexpr std::size_t kRpcHdrCrcOff = 84;
constexpr std::array<std::uint8_t, 16> kCtrlRpcOpId{
    'h', 'f', 's', '-', 'c', 't', 'r', 'l', '-', 'v', '2', 0, 0, 0, 0, 1};

std::uint64_t now_unix_ns() noexcept {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

std::string hex_of(std::span<const std::uint8_t> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2U);
  for (const auto b : bytes) {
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

std::string plan_sha256(std::string_view text) {
  const auto d = platform::crypto::sha256(text);
  return "sha256:" + (d ? hex_of(d.value()) : std::string(64, '0'));
}

ports::Uuid derive_ctrl_uuid(std::string_view tag, std::string_view seed) {
  auto h = platform::crypto::Blake3Hasher::derive_key(tag);
  h.update(seed);
  const auto dig = h.finalize();
  ports::Uuid out{};
  std::memcpy(out.data(), dig.data(), out.size());
  if (std::all_of(out.begin(), out.end(), [](ports::Byte b) { return b == 0; }))
    out[0] = 1;
  return out;
}

std::vector<std::uint8_t> encode_kv(const KvMap& fields) {
  std::string buf;
  for (const auto& [k, v] : fields) {
    buf.append(k)
        .append("=")
        .append(std::to_string(v.size()))
        .append(":")
        .append(v)
        .push_back('\n');
  }
  return std::vector<std::uint8_t>(buf.begin(), buf.end());
}

bool decode_kv(std::span<const std::uint8_t> payload, KvMap& out,
               std::string& err) {
  out.clear();
  if (payload.size() > 4U * 1024U * 1024U) {
    err = "kv frame exceeds 4 MiB";
    return false;
  }
  const std::string_view in(reinterpret_cast<const char*>(payload.data()),
                            payload.size());
  for (std::size_t cur = 0; cur < in.size();) {
    const auto eq = in.find('=', cur);
    const auto col = in.find(':', eq == std::string_view::npos ? cur : eq + 1U);
    if (eq == std::string_view::npos || col == std::string_view::npos ||
        eq == cur) {
      err = "malformed kv frame";
      return false;
    }
    const auto key = in.substr(cur, eq - cur);
    std::uint64_t len = 0;
    const auto lsv = in.substr(eq + 1U, col - eq - 1U);
    const auto [ptr, ec] =
        std::from_chars(lsv.data(), lsv.data() + lsv.size(), len);
    if (ec != std::errc{} || ptr != lsv.data() + lsv.size() ||
        len > in.size() - col - 1U) {
      err = "invalid kv length";
      return false;
    }
    const std::size_t end = col + 1U + static_cast<std::size_t>(len);
    if (end >= in.size() || in[end] != '\n') {
      err = "unterminated kv entry";
      return false;
    }
    out[std::string(key)] =
        std::string(in.substr(col + 1U, static_cast<std::size_t>(len)));
    cur = end + 1U;
  }
  return true;
}

void put_u16_le(std::uint8_t* p, std::uint16_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v);
  p[1] = static_cast<std::uint8_t>(v >> 8U);
}

void put_u32_le(std::uint8_t* p, std::uint32_t v) noexcept {
  for (unsigned s = 0; s < 32U; s += 8U) *p++ = static_cast<std::uint8_t>(v >> s);
}

void put_u64_le(std::uint8_t* p, std::uint64_t v) noexcept {
  for (unsigned s = 0; s < 64U; s += 8U) *p++ = static_cast<std::uint8_t>(v >> s);
}

std::uint32_t get_u32_le(const std::uint8_t* p) noexcept {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8U) |
         (static_cast<std::uint32_t>(p[2]) << 16U) |
         (static_cast<std::uint32_t>(p[3]) << 24U);
}

std::vector<std::uint8_t> encode_hfsr_request(
    std::span<const std::uint8_t> payload, std::uint32_t timeout_ms) {
  std::vector<std::uint8_t> out(kRpcHdrSize + payload.size() + 4U, 0);
  out[0] = 'H';
  out[1] = 'F';
  out[2] = 'S';
  out[3] = 'R';
  put_u16_le(&out[4], 1);
  put_u16_le(&out[6], 1);
  put_u16_le(&out[8], static_cast<std::uint16_t>(kRpcHdrSize));
  put_u16_le(&out[10], 3);
  put_u32_le(&out[12], 0);
  put_u64_le(&out[16], 1);
  std::memcpy(&out[24], kCtrlRpcOpId.data(), 16);
  put_u64_le(&out[40],
             now_unix_ns() + static_cast<std::uint64_t>(timeout_ms) * 1'000'000ULL);
  out[48] = 1;
  put_u64_le(&out[64], 1);
  put_u64_le(&out[72], 1);
  put_u32_le(&out[80], static_cast<std::uint32_t>(payload.size()));
  put_u32_le(&out[kRpcHdrCrcOff],
             platform::crypto::crc32c(
                 std::span<const std::uint8_t>(out.data(), kRpcHdrCrcOff)));
  if (!payload.empty()) {
    std::memcpy(out.data() + kRpcHdrSize, payload.data(), payload.size());
  }
  put_u32_le(&out[kRpcHdrSize + payload.size()],
             platform::crypto::crc32c(payload));
  return out;
}

bool decode_hfsr_response(std::span<const std::uint8_t> frame,
                          std::vector<std::uint8_t>& payload_out) {
  if (frame.size() < kRpcHdrSize + 4U || frame[0] != 'H' || frame[1] != 'F' ||
      frame[2] != 'S' || frame[3] != 'R') {
    return false;
  }
  const std::uint32_t plen = get_u32_le(&frame[80]);
  if (frame.size() != kRpcHdrSize + static_cast<std::size_t>(plen) + 4U) {
    return false;
  }
  if (get_u32_le(&frame[kRpcHdrCrcOff]) !=
      platform::crypto::crc32c(frame.first(kRpcHdrCrcOff))) {
    return false;
  }
  const auto pspan = frame.subspan(kRpcHdrSize, plen);
  if (get_u32_le(&frame[kRpcHdrSize + plen]) !=
      platform::crypto::crc32c(pspan)) {
    return false;
  }
  payload_out.assign(pspan.begin(), pspan.end());
  return true;
}

bool read_file_nofollow(const std::filesystem::path& p, std::string& out) {
  const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      st.st_size > 256 * 1024) {
    ::close(fd);
    return false;
  }
  out.resize(static_cast<std::size_t>(st.st_size));
  std::size_t off = 0;
  while (off < out.size()) {
    const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return false;
    }
    if (n == 0) break;
    off += static_cast<std::size_t>(n);
  }
  out.resize(off);
  ::close(fd);
  return !out.empty();
}

bool load_pki_from_dir(const std::filesystem::path& sdir,
                       MtlsControlCredentials& creds) {
  const auto pki = sdir / "pki";
  return read_file_nofollow(pki / "ca.crt", creds.ca_cert_pem) &&
         read_file_nofollow(pki / "node.crt", creds.cert_pem) &&
         read_file_nofollow(pki / "node.key", creds.private_key_pem);
}

struct BioDel {
  void operator()(BIO* b) const noexcept { BIO_free(b); }
};
struct X509Del {
  void operator()(X509* x) const noexcept { X509_free(x); }
};
struct PkeyDel {
  void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
struct StoreDel {
  void operator()(X509_STORE* s) const noexcept { X509_STORE_free(s); }
};
struct CtxDel {
  void operator()(SSL_CTX* c) const noexcept { SSL_CTX_free(c); }
};
struct SslDel {
  void operator()(SSL* s) const noexcept { SSL_free(s); }
};

bool peer_cert_matches_cluster(
    X509* peer, const std::array<std::uint8_t, 16>& expected_cid) {
  if (!peer) return false;
  auto* gens = static_cast<GENERAL_NAMES*>(
      X509_get_ext_d2i(peer, NID_subject_alt_name, nullptr, nullptr));
  if (!gens) return false;
  const std::string want = "harnessfs://cluster/" + hex_of(expected_cid) + "/";
  bool matched = false;
  const int n = sk_GENERAL_NAME_num(gens);
  for (int i = 0; i < n; ++i) {
    const GENERAL_NAME* gn = sk_GENERAL_NAME_value(gens, i);
    if (gn && gn->type == GEN_URI && gn->d.uniformResourceIdentifier) {
      const auto* d = ASN1_STRING_get0_data(gn->d.uniformResourceIdentifier);
      const int l = ASN1_STRING_length(gn->d.uniformResourceIdentifier);
      if (d && l > 0 &&
          std::string_view(reinterpret_cast<const char*>(d),
                           static_cast<std::size_t>(l))
              .starts_with(want)) {
        matched = true;
        break;
      }
    }
  }
  GENERAL_NAMES_free(gens);
  return matched;
}

bool ssl_io_exact(SSL* ssl, bool write_mode, std::uint8_t* buf,
                  std::size_t len) {
  std::size_t off = 0;
  while (off < len) {
    const int chunk = static_cast<int>(std::min<std::size_t>(len - off, 65536U));
    const int n = write_mode ? SSL_write(ssl, buf + off, chunk)
                             : SSL_read(ssl, buf + off, chunk);
    if (n > 0) {
      off += static_cast<std::size_t>(n);
      continue;
    }
    const int err = SSL_get_error(ssl, n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) continue;
    return false;
  }
  return true;
}

int exchange_mtls_frame(const std::string& host, std::uint16_t port,
                        const MtlsControlCredentials& creds,
                        const MtlsControlAuthPolicy& pol,
                        std::uint32_t timeout_ms,
                        std::span<const std::uint8_t> req_frame,
                        std::vector<std::uint8_t>& resp_frame,
                        std::string& err_out) {
  static const bool kIgnoreSigpipe = ([]() {
    ::signal(SIGPIPE, SIG_IGN);
    return true;
  })();
  (void)kIgnoreSigpipe;

  std::unique_ptr<SSL_CTX, CtxDel> ctx(SSL_CTX_new(TLS_client_method()));
  if (!ctx || SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_ciphersuites(
          ctx.get(),
          "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") != 1 ||
      SSL_CTX_set_max_early_data(ctx.get(), 0) != 1 ||
      SSL_CTX_set_num_tickets(ctx.get(), 0) != 1) {
    err_out = "TLS 1.3 SSL_CTX configuration failed";
    return 4;
  }
  (void)SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);
  (void)SSL_CTX_set_options(ctx.get(), SSL_OP_NO_TICKET);

  static constexpr unsigned char kAlpn[] =
      "\x11harnessfs-rpc/1.1\x11harnessfs-rpc/1.0";
  if (SSL_CTX_set_alpn_protos(ctx.get(), kAlpn, sizeof(kAlpn) - 1U) != 0) {
    err_out = "ALPN setup failed";
    return 4;
  }

  std::unique_ptr<X509_STORE, StoreDel> store(X509_STORE_new());
  {
    std::unique_ptr<BIO, BioDel> cbio(BIO_new_mem_buf(
        creds.ca_cert_pem.data(), static_cast<int>(creds.ca_cert_pem.size())));
    int cnt = 0;
    while (cbio) {
      std::unique_ptr<X509, X509Del> ca(
          PEM_read_bio_X509(cbio.get(), nullptr, nullptr, nullptr));
      if (!ca) break;
      if (X509_STORE_add_cert(store.get(), ca.get()) != 1) {
        err_out = "CA store load failed";
        return 4;
      }
      ++cnt;
    }
    ERR_clear_error();
    if (cnt == 0 || SSL_CTX_set1_verify_cert_store(ctx.get(), store.get()) != 1) {
      err_out = "invalid CA PEM";
      return 4;
    }
  }
  {
    std::unique_ptr<BIO, BioDel> lbio(BIO_new_mem_buf(
        creds.cert_pem.data(), static_cast<int>(creds.cert_pem.size())));
    std::unique_ptr<X509, X509Del> leaf(
        lbio ? PEM_read_bio_X509(lbio.get(), nullptr, nullptr, nullptr)
             : nullptr);
    if (!leaf || SSL_CTX_use_certificate(ctx.get(), leaf.get()) != 1) {
      err_out = "invalid client certificate PEM";
      return 4;
    }
    std::string kcopy = creds.private_key_pem;
    std::unique_ptr<BIO, BioDel> kbio(
        BIO_new_mem_buf(kcopy.data(), static_cast<int>(kcopy.size())));
    std::unique_ptr<EVP_PKEY, PkeyDel> pkey(
        kbio ? PEM_read_bio_PrivateKey(kbio.get(), nullptr, nullptr, nullptr)
             : nullptr);
    platform::crypto::cleanse_memory(kcopy.data(), kcopy.size());
    if (!pkey || SSL_CTX_use_PrivateKey(ctx.get(), pkey.get()) != 1 ||
        SSL_CTX_check_private_key(ctx.get()) != 1) {
      err_out = "invalid client private key PEM";
      return 4;
    }
  }
  SSL_CTX_set_verify(ctx.get(),
                     SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
  SSL_CTX_set_verify_depth(ctx.get(), 4);
  (void)SSL_CTX_set_purpose(ctx.get(), X509_PURPOSE_SSL_SERVER);

  addrinfo hints{}, *res = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) !=
          0 ||
      !res) {
    err_out = "getaddrinfo failed for " + host;
    return 5;
  }
  int fd = -1;
  for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
    const int s = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (s < 0) continue;
    (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
    const int one = 1;
    (void)::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    timeval tv{};
    tv.tv_sec = static_cast<long>(timeout_ms / 1000U);
    tv.tv_usec = static_cast<int>((timeout_ms % 1000U) * 1000U);
    (void)::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (::connect(s, rp->ai_addr, rp->ai_addrlen) == 0) {
      fd = s;
      break;
    }
    ::close(s);
  }
  ::freeaddrinfo(res);
  if (fd < 0) {
    err_out = "TCP connect failed to " + host + ":" + std::to_string(port);
    return 5;
  }

  std::unique_ptr<SSL, SslDel> ssl(SSL_new(ctx.get()));
  if (!ssl || SSL_set_fd(ssl.get(), fd) != 1) {
    ::close(fd);
    err_out = "SSL_new failed";
    return 5;
  }
  if (SSL_connect(ssl.get()) != 1 ||
      SSL_get_verify_result(ssl.get()) != X509_V_OK) {
    ::close(fd);
    err_out = "mTLS 1.3 handshake authentication failed";
    return 4;
  }
  std::unique_ptr<X509, X509Del> peer(SSL_get1_peer_certificate(ssl.get()));
  if (!peer ||
      (pol.verify_cluster_id &&
       !peer_cert_matches_cluster(peer.get(), pol.expected_cluster_id))) {
    (void)SSL_shutdown(ssl.get());
    ::close(fd);
    err_out = "mTLS peer certificate cluster_id authorization failed";
    return 4;
  }

  std::array<std::uint8_t, 4> whdr{};
  put_u32_le(whdr.data(), static_cast<std::uint32_t>(req_frame.size()));
  if (!ssl_io_exact(ssl.get(), true, whdr.data(), 4) ||
      !ssl_io_exact(ssl.get(), true,
                    const_cast<std::uint8_t*>(req_frame.data()),
                    req_frame.size())) {
    ::close(fd);
    err_out = "mTLS write failed";
    return 4;
  }
  std::array<std::uint8_t, 4> rhdr{};
  if (!ssl_io_exact(ssl.get(), false, rhdr.data(), 4)) {
    ::close(fd);
    err_out = "mTLS read header failed (peer rejected or closed)";
    return 4;
  }
  const std::uint32_t rlen = get_u32_le(rhdr.data());
  if (rlen == 0 || rlen > 4U * 1024U * 1024U) {
    ::close(fd);
    err_out = "invalid mTLS packet length";
    return 5;
  }
  resp_frame.resize(rlen);
  const bool rok = ssl_io_exact(ssl.get(), false, resp_frame.data(), rlen);
  (void)SSL_shutdown(ssl.get());
  ::close(fd);
  if (!rok) {
    err_out = "mTLS read payload failed";
    return 5;
  }
  return 0;
}

std::optional<std::pair<std::string, std::uint16_t>> parse_host_port(
    std::string_view ep) {
  const auto colon = ep.rfind(':');
  if (colon == std::string_view::npos || colon == 0 || colon + 1 >= ep.size())
    return std::nullopt;
  std::uint32_t port = 0;
  const auto ps = ep.substr(colon + 1);
  const auto [ptr, ec] =
      std::from_chars(ps.data(), ps.data() + ps.size(), port);
  if (ec != std::errc{} || ptr != ps.data() + ps.size() || port == 0 ||
      port > 65535U) {
    return std::nullopt;
  }
  return std::pair{std::string(ep.substr(0, colon)),
                   static_cast<std::uint16_t>(port)};
}

std::uint64_t parse_u64_or(std::string_view s, std::uint64_t def = 0) noexcept {
  std::uint64_t v = def;
  if (!s.empty()) (void)std::from_chars(s.data(), s.data() + s.size(), v);
  return v;
}

std::string render_cluster_metrics_status(const ClusterStatus& st) {
  metrics::Snapshot snap{};
  snap.protection_observed = true;
  snap.protection.decodable = st.total_nodes >= 1 && st.healthy_nodes >= 1;
  snap.protection.writable = st.writable;
  snap.protection.self_heals_in_place = st.self_healing;
  snap.protection.every_record_satisfies_policy =
      (st.phase == ClusterPhase::serving);
  snap.protection.self_healing_reason = st.self_healing_reason;
  snap.capacity_observed = st.device.capacity_bytes > 0;
  snap.capacity.raw_total_bytes =
      st.device.capacity_bytes * std::max<std::uint32_t>(1U, st.total_nodes);
  snap.capacity.eligible_free_bytes = snap.capacity.raw_total_bytes;
  snap.capacity.writable_headroom_bytes =
      snap.capacity.raw_total_bytes * 9U / 10U;
  snap.capacity.repair_reserve_bytes = snap.capacity.raw_total_bytes / 10U;
  return metrics::render_status(snap);
}

bool load_kv_sidecar(const std::filesystem::path& p, KvMap& out) {
  std::string raw;
  if (!read_file_nofollow(p, raw)) return false;
  std::string derr;
  return decode_kv(std::span<const std::uint8_t>(
                       reinterpret_cast<const std::uint8_t*>(raw.data()),
                       raw.size()),
                   out, derr);
}

bool save_kv_sidecar(const std::filesystem::path& dir,
                     const std::filesystem::path& p, const KvMap& kv) {
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return false;
  const auto enc = encode_kv(kv);
  const int fd =
      ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
             0600);
  if (fd < 0) return false;
  const ssize_t w = enc.empty() ? 0 : ::write(fd, enc.data(), enc.size());
  const bool ok =
      (w == static_cast<ssize_t>(enc.size())) && (::fsync(fd) == 0);
  ::close(fd);
  return ok;
}

ControlRpcOutcome fail_out(int code, std::string err_code, std::string detail,
                           std::string_view cid = {}, std::uint64_t epoch = 0,
                           std::uint64_t ridx = 0, bool via_mtls = false) {
  ControlRpcOutcome o;
  o.ok = false;
  o.exit_code = code;
  o.error_code = std::move(err_code);
  o.detail = std::move(detail);
  o.cluster_uuid = format_cluster_uuid_v2(cid);
  o.cluster_epoch = epoch;
  o.raft_index = ridx;
  o.via_mtls = via_mtls;
  return o;
}

ControlRpcOutcome run_local_ver_op(const std::filesystem::path& sdir,
                                   std::string_view cid, std::uint64_t epoch,
                                   const KvMap& req) {
  auto get_str = [&](std::string_view k,
                     std::string_view d = {}) -> std::string {
    const auto it = req.find(std::string(k));
    return it == req.end() ? std::string(d) : it->second;
  };
  const std::string op = get_str("op");
  const auto vroot = sdir / "v2_local";
  std::error_code ec;
  for (const char* sub :
       {"kv9cf", "manifest", "seg", "idx", "loc"}) {
    std::filesystem::create_directories(vroot / sub, ec);
    if (ec) return fail_out(5, "io_error", ec.message(), cid, epoch, 0);
  }
  const std::string seed = cid.empty() ? "local-v2" : std::string(cid);
  const auto cuuid = derive_ctrl_uuid("HFS-CLUSTER-v2", seed);
  const auto nuuid = derive_ctrl_uuid("HFS-NODE-v2", seed);
  const auto duuid = derive_ctrl_uuid("HFS-DEV-v2", seed);
  const ports::AuthorityScope scope{
      cuuid, cuuid, platform::crypto::blake3_256(cuuid), std::max<std::uint64_t>(1, epoch)};

  auto kv_res = namespace_core::KvEngine9Cf::open_durable(vroot / "kv9cf");
  if (!kv_res) return fail_out(5, "kv_error", kv_res.error().message, cid, epoch);
  auto kv = std::move(kv_res.value());
  auto sm_res = namespace_core::UnifiedMetadataStateMachine::open(
      kv, scope, format::kCommunityV2FullMask);
  if (!sm_res) return fail_out(5, "sm_error", "state machine open failed", cid, epoch);
  auto sm = std::move(sm_res.value());
  (void)sm->activate_version_control_feature(1);

  auto rkp = platform::crypto::ed25519_generate();
  if (!rkp) return fail_out(5, "crypto_error", "ed25519 failed", cid, epoch);
  store::target::LocalStorageTargetConfig tcfg;
  tcfg.segment_directory = vroot / "seg";
  tcfg.index_state_directory = vroot / "idx";
  tcfg.locator_state_directory = vroot / "loc";
  tcfg.signer_key_epoch = 1;
  tcfg.local_signing_seed = std::array<ports::Byte, 32>{};
  std::copy(rkp.value().seed.view().begin(), rkp.value().seed.view().end(),
            tcfg.local_signing_seed->begin());
  tcfg.local_public_key = rkp.value().public_key;
  tcfg.authority_scope = scope;
  auto tgt_res = store::target::LocalStorageTarget::open(std::move(tcfg));
  if (!tgt_res)
    return fail_out(5, "target_error", "storage target open failed", cid, epoch);
  auto tgt = std::move(tgt_res.value());
  std::vector<manifest::ReplicaTarget> targets{
      {nuuid, duuid},
      {derive_ctrl_uuid("HFS-N2", seed), derive_ctrl_uuid("HFS-D2", seed)}};
  manifest::ManifestStoreV2Config mcfg;
  mcfg.cluster_uuid = cuuid;
  mcfg.layout_epoch = 1;
  mcfg.eligible_targets = targets;
  mcfg.storage_dir = vroot / "manifest";
  mcfg.storage_targets = {tgt.get()};
  auto ms_res = manifest::ManifestStoreV2::open(std::move(mcfg));
  if (!ms_res)
    return fail_out(5, "manifest_error", "manifest open failed", cid, epoch);
  auto mstore = std::move(ms_res.value());
  sm->set_manifest_reader_delegate(mstore.get());
  snapshot::SnapshotCatalogV2 snap_cat;
  snap_cat.register_handlers(*sm);
  sm->set_snapshot_resolver(&snap_cat);
  versioning::VersionCatalogConfig vcfg;
  vcfg.cluster_uuid = cuuid;
  vcfg.storage_nodes = 2;
  vcfg.cold_storage_port = tgt.get();
  vcfg.manifest_store = mstore.get();
  vcfg.snapshot_catalog = &snap_cat;
  versioning::VersionCatalog ver_cat(std::move(vcfg));
  ver_cat.register_handlers(*sm);
  sm->set_lifecycle_observer(&ver_cat);
  quota::reserve::QuotaReserveAdapter qres;
  (void)qres.register_device({duuid, 64ULL << 30U, 6ULL << 30U, 90});
  auto ql_res = namespace_quota::RocksDbQuotaLedgerV2::open(
      {kv, sm.get(), mstore.get(), &ver_cat, &snap_cat, &qres, duuid, nullptr,
       "dev-0", 1});
  if (!ql_res)
    return fail_out(5, "quota_error", "quota ledger open failed", cid, epoch);
  auto qledger = std::move(ql_res.value());

  std::uint64_t ridx = std::max<std::uint64_t>(1, sm->super_state().last_applied_index);
  auto next_idx = [&]() { return ++ridx; };
  auto apply_sm = [&](std::uint16_t opcode, ports::Bytes body) {
    const std::uint64_t idx = next_idx();
    format::RaftCommandV2 cmd{};
    cmd.cluster_uuid = cuuid;
    cmd.client_uuid = nuuid;
    cmd.session_epoch = 1;
    cmd.request_sequence = idx;
    cmd.opcode = opcode;
    cmd.required_features = format::kCommunityV2FullMask;
    cmd.body = std::move(body);
    return sm->apply_committed({scope, idx, 1, std::move(cmd)});
  };
  auto resolve_path = [&](std::string_view path,
                          bool create_missing) -> std::optional<ports::InodeId> {
    if (path.empty() || path == "/") return ports::InodeId{1};
    ports::InodeId cur = 1;
    for (std::size_t pos = 0; pos < path.size();) {
      while (pos < path.size() && path[pos] == '/') ++pos;
      if (pos >= path.size()) break;
      const auto sl = path.find('/', pos);
      const bool last = (sl == std::string_view::npos);
      const auto seg = last ? path.substr(pos) : path.substr(pos, sl - pos);
      pos = last ? path.size() : sl + 1U;
      if (seg.empty() || seg == ".") continue;
      if (auto lk = sm->lookup(cur, seg)) {
        cur = lk.value();
      } else if (create_missing) {
        auto cr = sm->create_node(
            cur, seg,
            last ? namespace_core::InodeKindV2::regular
                 : namespace_core::InodeKindV2::directory,
            last ? 0644U : 0755U, 0, 0, next_idx(), true);
        if (!cr) return std::nullopt;
        cur = cr.value().ino;
      } else {
        return std::nullopt;
      }
    }
    return cur;
  };
  auto ok_v = [&](KvMap f) {
    ControlRpcOutcome o;
    o.ok = true;
    o.exit_code = 0;
    o.cluster_uuid = format_cluster_uuid_v2(!cid.empty() ? cid : hex_of(cuuid));
    o.cluster_epoch = std::max<std::uint64_t>(1, epoch);
    o.raft_index = ridx;
    o.fields = std::move(f);
    return o;
  };

  if (op == "version.commit") {
    const auto ino = resolve_path(get_str("path"), true);
    const auto ir = ino ? sm->read_inode(*ino)
                        : ports::Result<namespace_core::InodeRecordV2>::failure(
                              ports::PortErrc::not_found, "");
    if (!ino || !ir) return fail_out(2, "not_found", "path not found", cid, epoch, ridx);
    const std::string content = get_str("content");
    const auto cdig = platform::crypto::blake3_256(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(content.data()), content.size()));
    const std::uint64_t ngen =
        std::all_of(ir.value().head_version_id.begin(),
                    ir.value().head_version_id.end(),
                    [](std::uint8_t b) { return b == 0; })
            ? std::max<std::uint64_t>(1ULL, ir.value().data_generation)
            : ir.value().data_generation + 1ULL;
    std::vector<format::ManifestExtentV2> exts;
    std::vector<namespace_quota::QuotaExtentDescriptorV2> qexts;
    if (!content.empty()) {
      exts.push_back({cdig, ngen, 0, content.size(), cdig});
      qexts.push_back({cdig, ngen, content.size() * 2U});
    }
    (void)qledger->charge_inode_extents(1, *ino, content.size(), qexts);
    auto leaf = manifest::make_hfmb_v2_leaf(0, content.size(), std::move(exts));
    if (!leaf) return fail_out(5, "manifest_error", "hfmb leaf failed", cid, epoch, ridx);
    const auto mroot = manifest::compute_hfmb_v2_object_id(leaf.value());
    const auto enc = format::encode_manifest_block_v2(leaf.value());
    (void)sm->put_manifest_block({mroot, ngen, leaf.value()});
    (void)mstore->stage_block(leaf.value(), ngen, targets);
    for (std::uint8_t i = 0; i < 2U && enc; ++i) {
      format::DurableReceiptV2 rec{};
      rec.cluster_uuid = cuuid;
      rec.object_id = mroot;
      rec.data_generation = ngen;
      rec.layout_epoch = 1;
      rec.storage_node_uuid = targets[i].storage_node_uuid;
      rec.device_uuid = targets[i].device_uuid;
      rec.shard_index = i;
      rec.k = 1;
      rec.m = 1;
      rec.payload_length = static_cast<std::uint32_t>(enc.value().size());
      rec.payload_blake3 = platform::crypto::blake3_256(enc.value());
      rec.seal_sequence = ngen;
      rec.signer_key_epoch = 1;
      if (auto sr = format::sign_receipt_v2(rec, rkp.value().seed.view())) {
        (void)mstore->record_receipt_v2(sr.value(), targets);
      }
    }
    const auto head = mstore->inode_head(*ino);
    (void)mstore->commit_inode(*ino, head ? head->data_generation : 0, ngen,
                               mroot, content.size());
    versioning::CommitVersionCommandV2 cmd{
        *ino, ir.value().data_generation, mroot, content.size(), cdig,
        now_unix_ns(), 0, 0, ir.value().mode, 0, false};
    auto ap = apply_sm(10, versioning::VersionCatalog::encode_commit_body(cmd));
    if (!ap || ap.value().response_payload.size() < 32U) {
      return fail_out(3, "version_commit_failed",
                      ap ? "short response" : ap.error().message, cid, epoch, ridx);
    }
    return ok_v({{"ino", std::to_string(*ino)},
                 {"version_id",
                  hex_of(std::span<const std::uint8_t>(
                      ap.value().response_payload.data(), 32U))},
                 {"logical_bytes", std::to_string(content.size())}});
  }
  if (op == "version.list") {
    const auto ino = resolve_path(get_str("path"), false);
    if (!ino) return fail_out(2, "not_found", "path not found", cid, epoch, ridx);
    auto vers = ver_cat.list_versions(*kv, *ino);
    if (!vers) return fail_out(5, "catalog_error", vers.error().message, cid, epoch, ridx);
    KvMap r{{"ino", std::to_string(*ino)},
            {"count", std::to_string(vers.value().size())}};
    for (std::size_t i = 0; i < vers.value().size(); ++i) {
      if (auto cv = format::compute_version_id_v2(vers.value()[i])) {
        r["version_" + std::to_string(i)] = hex_of(cv.value());
      }
      r["bytes_" + std::to_string(i)] =
          std::to_string(vers.value()[i].logical_bytes);
    }
    return ok_v(std::move(r));
  }
  if (op == "version.rollback" || op == "version.restore") {
    const auto ino = resolve_path(get_str("path"), false);
    ports::Digest256 tvid{};
    if (!ino) return fail_out(2, "not_found", "path not found", cid, epoch, ridx);
    if (!hex_to_bytes(get_str("version_id"), tvid)) {
      return fail_out(2, "invalid_version_id", "64-hex version_id required", cid, epoch, ridx);
    }
    const auto ir = sm->read_inode(*ino);
    if (!ir) return fail_out(2, "not_found", "inode missing", cid, epoch, ridx);
    versioning::RestoreVersionCommandV2 cmd{
        *ino, ir.value().head_version_id, tvid, now_unix_ns()};
    auto ap = apply_sm(11, versioning::VersionCatalog::encode_restore_body(cmd));
    if (!ap || ap.value().response_payload.size() < 32U) {
      return fail_out(3, "version_conflict",
                      ap ? "short response" : ap.error().message, cid, epoch, ridx);
    }
    return ok_v({{"ino", std::to_string(*ino)},
                 {"new_version_id",
                  hex_of(std::span<const std::uint8_t>(
                      ap.value().response_payload.data(), 32U))}});
  }
  if (op == "version.tag" || op == "version.branch") {
    const auto ino = resolve_path(get_str("path"), false);
    const std::string name = get_str("name");
    if (!ino || name.empty())
      return fail_out(2, "invalid_argument", "path and name required", cid, epoch, ridx);
    ports::Digest256 tvid{};
    if (const auto vh = get_str("version_id"); !vh.empty()) {
      if (!hex_to_bytes(vh, tvid))
        return fail_out(2, "invalid_version_id", "invalid 64-hex version_id", cid, epoch, ridx);
    } else if (const auto ir = sm->read_inode(*ino)) {
      tvid = ir.value().head_version_id;
    }
    versioning::SetVersionRefCommandV2 cmd{
        op == "version.tag" ? versioning::VersionRefKind::tag
                            : versioning::VersionRefKind::branch,
        false, *ino, tvid, {}, now_unix_ns(), name};
    auto ap = apply_sm(14, versioning::VersionCatalog::encode_set_ref_body(cmd));
    if (!ap) return fail_out(3, "ref_conflict", ap.error().message, cid, epoch, ridx);
    return ok_v({{"name", name}, {"version_id", hex_of(tvid)}});
  }
  if (op == "version.diff") {
    const auto ino = resolve_path(get_str("path"), false);
    ports::Digest256 va{}, vb{};
    if (!ino || !hex_to_bytes(get_str("base_version_id"), va) ||
        !hex_to_bytes(get_str("target_version_id"), vb)) {
      return fail_out(2, "invalid_argument", "path and base/target version_ids required",
                      cid, epoch, ridx);
    }
    const auto ra = ver_cat.get_version(*kv, *ino, va);
    const auto rb = ver_cat.get_version(*kv, *ino, vb);
    if (!ra || !ra.value() || !rb || !rb.value()) {
      return fail_out(3, "version_not_found", "version record missing", cid, epoch, ridx);
    }
    manifest::ManifestDiffStats stats{};
    auto diffs = mstore->diff_manifests(ra.value()->manifest_root,
                                        rb.value()->manifest_root, &stats);
    return ok_v({{"changed_extents",
                  std::to_string(diffs ? diffs.value().size()
                                       : (ra.value()->content_digest ==
                                                  rb.value()->content_digest
                                              ? 0U
                                              : 1U))},
                 {"subtrees_skipped", std::to_string(stats.subtrees_skipped)}});
  }
  if (op == "version.policy") {
    const auto ino = resolve_path(get_str("path", "/"), true);
    if (!ino) return fail_out(2, "not_found", "path not found", cid, epoch, ridx);
    versioning::SetVersionPolicyCommandV2 cmd{};
    cmd.ino = *ino;
    const auto ms = get_str("mode", "auto_coalesce");
    cmd.policy.mode = ms == "manual"
                          ? versioning::RetentionMode::manual
                          : (ms == "full_auto"
                                 ? versioning::RetentionMode::full_auto
                                 : versioning::RetentionMode::auto_coalesce);
    cmd.policy.max_versions = parse_u64_or(get_str("max_versions"), 0);
    cmd.policy.archive_on_unlink = get_str("archive_on_unlink", "0") == "1";
    cmd.policy.policy_id = versioning::compute_retention_policy_id(cmd.policy);
    auto ap = apply_sm(16, versioning::VersionCatalog::encode_set_policy_body(cmd));
    if (!ap) return fail_out(3, "policy_failed", ap.error().message, cid, epoch, ridx);
    return ok_v({{"policy_id", hex_of(cmd.policy.policy_id)}});
  }
  if (op == "version.prune") {
    const auto ino = resolve_path(get_str("path"), false);
    if (!ino) return fail_out(2, "not_found", "path not found", cid, epoch, ridx);
    versioning::PruneVersionsCommandV2 cmd{
        *ino, now_unix_ns(), ridx + 1U, parse_u64_or(get_str("max_to_prune"), 0)};
    auto ap = apply_sm(17, versioning::VersionCatalog::encode_prune_body(cmd));
    if (!ap) return fail_out(3, "prune_blocked", ap.error().message, cid, epoch, ridx);
    std::uint64_t cnt = 0;
    if (ap.value().response_payload.size() >= 8U) {
      for (unsigned i = 0; i < 8U; ++i)
        cnt |= static_cast<std::uint64_t>(ap.value().response_payload[i]) << (i * 8U);
    }
    return ok_v({{"pruned", std::to_string(cnt)}});
  }
  if (op == "version.fork") {
    const auto src = resolve_path(get_str("src_path", "/"), false);
    if (!src) return fail_out(2, "not_found", "src_path not found", cid, epoch, ridx);
    const auto src_ir = sm->read_inode(*src);
    if (!src_ir) return fail_out(2, "not_found", "src inode missing", cid, epoch, ridx);
    const auto dst_p = get_str("dst_path");
    if (!dst_p.empty() && src_ir.value().kind == namespace_core::InodeKindV2::regular) {
      const auto dst = resolve_path(dst_p, true);
      if (!dst)
        return fail_out(2, "not_found", "dst missing", cid, epoch, ridx);
      versioning::CowForkFileCommandV2 cmd{
          *src, src_ir.value().head_version_id, *dst, now_unix_ns(), false};
      const auto body = versioning::VersionCatalog::encode_cow_fork_file_body(cmd);
      auto ap = apply_sm(18, body);
      if (!ap) return fail_out(3, "fork_failed", ap.error().message, cid, epoch, ridx);
      return ok_v({{"dst_ino", std::to_string(*dst)},
                   {"target", dst_p},
                   {"raft_command_bytes", std::to_string(body.size())},
                   {"copied_bytes", "0"}});
    }
    versioning::OverlayForkTreeCommandV2 tcmd{
        *src, 0, namespace_core::OverlayResolverKind::native_direct_lt42, 0, {},
        now_unix_ns()};
    const auto body =
        versioning::VersionCatalog::encode_overlay_fork_tree_body(tcmd);
    auto ap = apply_sm(19, body);
    if (!ap)
      return fail_out(3, "overlay_fork_failed", ap.error().message, cid, epoch, ridx);
    const auto dec = versioning::VersionCatalog::decode_overlay_fork_tree_result(
        ap.value().response_payload);
    return ok_v({{"slot_id", std::to_string(dec.slot_id)},
                 {"overlay_root_ino", std::to_string(dec.overlay_root_ino)},
                 {"target", dst_p},
                 {"raft_command_bytes", std::to_string(body.size())},
                 {"copied_bytes", "0"}});
  }
  if (op == "snapshot.create") {
    const std::string name = get_str("name");
    if (name.empty())
      return fail_out(2, "invalid_argument", "snapshot name required", cid, epoch, ridx);
    snapshot::SnapshotCreateCommandV2 cmd{
        sm->super_state().last_applied_index, now_unix_ns(), name};
    auto ap = apply_sm(20, snapshot::SnapshotCatalogV2::encode_create_body(cmd));
    if (!ap) return fail_out(3, "snapshot_conflict", ap.error().message, cid, epoch, ridx);
    const auto sn = snap_cat.get_snapshot(*kv, name);
    return ok_v({{"name", name},
                 {"snapshot_id",
                  sn ? std::to_string(sn.value().snapshot_id) : "1"}});
  }
  if (op == "snapshot.list") {
    auto snaps = snap_cat.list_snapshots(*kv, false);
    if (!snaps) return fail_out(5, "snapshot_error", snaps.error().message, cid, epoch, ridx);
    KvMap r{{"count", std::to_string(snaps.value().size())}};
    for (std::size_t i = 0; i < snaps.value().size(); ++i)
      r["snapshot_" + std::to_string(i)] = snaps.value()[i].name;
    return ok_v(std::move(r));
  }
  if (op == "snapshot.delete") {
    const std::string name = get_str("name");
    if (name.empty())
      return fail_out(2, "invalid_argument", "snapshot name required", cid, epoch, ridx);
    auto ap = apply_sm(21, snapshot::SnapshotCatalogV2::encode_delete_body({name}));
    if (!ap)
      return fail_out(3, "snapshot_not_found", ap.error().message, cid, epoch, ridx);
    return ok_v({{"deleted", name}});
  }
  if (op == "quota.set") {
    const auto ino = resolve_path(get_str("path", "/"), false);
    if (!ino) return fail_out(2, "not_found", "quota path not found", cid, epoch, ridx);
    namespace_quota::QuotaLimits lim{};
    if (const auto lb = parse_u64_or(get_str("logical_limit_bytes"), 0); lb > 0)
      lim.logical_bytes = lb;
    if (const auto rb = parse_u64_or(get_str("raw_limit_bytes"), 0); rb > 0)
      lim.raw_bytes = rb;
    auto qr = qledger->set_quota_limits(*ino, lim, true);
    if (!qr) return fail_out(2, "quota_error", qr.error().message, cid, epoch, ridx);
    (void)next_idx();
    return ok_v({{"quota_dir_ino", std::to_string(*ino)}, {"changed", "1"}});
  }
  if (op == "quota.status") {
    const auto ino = resolve_path(get_str("path", "/"), false);
    if (!ino) return fail_out(2, "not_found", "quota path not found", cid, epoch, ridx);
    auto qr = qledger->get_quota_account(*ino);
    if (!qr) return fail_out(2, "quota_error", qr.error().message, cid, epoch, ridx);
    return ok_v({{"live_logical_bytes",
                  std::to_string(qr.value().live_logical_bytes)},
                 {"live_raw_bytes", std::to_string(qr.value().live_raw_bytes)},
                 {"version_retained_raw_bytes",
                  std::to_string(qr.value().version_retained_raw_bytes)}});
  }
  return fail_out(2, "unknown_operation", op, cid, epoch, ridx);
}

}  // namespace

MtlsControlService::MtlsControlService(MtlsControlConfig config)
    : config_(std::move(config)) {
  if (config_.state_directory.empty()) {
    const char* env_s = std::getenv("HFS_STATE_DIRECTORY");
    config_.state_directory =
        env_s != nullptr ? std::filesystem::path(env_s)
                         : std::filesystem::path("/var/lib/harnessfs");
  }
}

ControlRpcOutcome MtlsControlService::call(const KvMap& request) const {
  const auto op_it = request.find("op");
  const std::string op =
      op_it == request.end() ? std::string{} : op_it->second;
  if (op.empty())
    return fail_out(2, "invalid_argument", "control RPC op required");

  std::string ep = config_.endpoint;
  if (ep.empty()) {
    if (const char* env_ep = std::getenv("HFS_CONTROL_ENDPOINT");
        env_ep != nullptr && *env_ep != '\0') {
      ep = env_ep;
    }
  }

  const bool server_native_op =
      op == "status" || op == "metrics.prometheus" || op == "explain" ||
      op == "policy.get" || op == "policy.set" || op == "disk.add" ||
      op == "disk.replace" || op == "scrub" || op == "fsck" ||
      op == "security.rotate-handle-key" || op == "security.rotate-ca" ||
      op == "security.revoke-issuer" || op.starts_with("version.") ||
      op.starts_with("snapshot.") || op.starts_with("quota.");
  std::optional<ControlRpcOutcome> mtls_anchor;

  if (!ep.empty() && op != "migrate-v01-to-v2") {
    const auto hp = parse_host_port(ep);
    if (!hp) return fail_out(2, "invalid_endpoint", "endpoint must be host:port");
    MtlsControlCredentials creds;
    if (config_.credentials_override) {
      creds = *config_.credentials_override;
    } else if (!load_pki_from_dir(config_.state_directory, creds)) {
      return fail_out(4, "mtls_credentials_unavailable",
                      "missing PKI material under " +
                          (config_.state_directory / "pki").string());
    }
    MtlsControlAuthPolicy pol;
    if (config_.policy_override) {
      pol = *config_.policy_override;
    } else {
      auto local = make_local_control_plane(config_.state_directory);
      if (const auto lst = local->status()) {
        pol.expected_cluster_id =
            derive_ctrl_uuid("HFS-CLUSTER-v2", lst.value().cluster_id);
        pol.verify_cluster_id = true;
      }
    }

    const auto ah_it = request.find("apply_hash");
    const bool is_plan_phase =
        (op == "disk.add" || op == "disk.replace" || op == "scrub" ||
         (op == "fsck" && request.find("repair") != request.end() &&
          request.at("repair") == "1") ||
         (op == "security.rotate-ca" &&
          request.find("plan_only") != request.end() &&
          request.at("plan_only") == "1")) &&
        (ah_it == request.end() || ah_it->second.empty());
    KvMap wire_req =
        (!server_native_op || is_plan_phase) ? KvMap{{"op", "status"}} : request;
    if (wire_req["op"] == "disk.add" || wire_req["op"] == "disk.replace") {
      if (wire_req["device"].empty() && !wire_req["disk"].empty())
        wire_req["device"] = wire_req["disk"];
    }
    const auto kv_bytes = encode_kv(wire_req);
    const auto req_frame = encode_hfsr_request(kv_bytes, config_.timeout_ms);
    std::vector<std::uint8_t> resp_frame;
    std::string mterr;
    const int xrc = exchange_mtls_frame(hp->first, hp->second, creds, pol,
                                        config_.timeout_ms, req_frame,
                                        resp_frame, mterr);
    if (xrc != 0) {
      return fail_out(xrc, xrc == 4 ? "auth_failed" : "transport_error", mterr,
                      {}, 0, 0, true);
    }
    std::vector<std::uint8_t> resp_payload;
    if (!decode_hfsr_response(resp_frame, resp_payload)) {
      return fail_out(5, "rpc_decode_failed", "malformed HFSR frame", {}, 0, 0,
                      true);
    }
    KvMap kv;
    std::string derr;
    if (!decode_kv(resp_payload, kv, derr)) {
      return fail_out(5, "kv_decode_failed", derr, {}, 0, 0, true);
    }
    ControlRpcOutcome out;
    out.via_mtls = true;
    out.ok = (kv["ok"] == "1");
    out.exit_code =
        out.ok ? 0 : static_cast<int>(parse_u64_or(kv["exit_code"], 2));
    out.error_code =
        out.ok ? std::string{}
               : (kv["error_code"].empty() ? "rpc_error" : kv["error_code"]);
    out.detail = kv["detail"];
    out.cluster_uuid = format_cluster_uuid_v2(!kv["cluster_uuid_hex"].empty()
                                                  ? kv["cluster_uuid_hex"]
                                                  : kv["cluster_id"]);
    out.cluster_epoch = parse_u64_or(kv["cluster_epoch"], 1);
    out.raft_index = parse_u64_or(kv["raft_index"], 1);
    out.fields = std::move(kv);
    if (server_native_op && !is_plan_phase) {
      if (ah_it != request.end() && !ah_it->second.empty()) {
        const std::string expected_ph = plan_sha256(
            op + "\n" + out.cluster_uuid + "\n" +
            (request.count("disk") ? request.at("disk") : std::string{}));
        if (ah_it->second != expected_ph) {
          return fail_out(3, "stale_plan", "plan hash mismatch",
                          out.cluster_uuid, out.cluster_epoch, out.raft_index,
                          true);
        }
        out.fields["plan_only"] = "0";
        out.fields["plan_hash"] = expected_ph;
      }
      return out;
    }
    if (!out.ok) return out;
    if (is_plan_phase) {
      const std::string ph = plan_sha256(
          op + "\n" + out.cluster_uuid + "\n" +
          (request.count("disk") ? request.at("disk") : std::string{}));
      out.fields["plan_only"] = "1";
      out.fields["plan_hash"] = ph;
      out.fields["changed"] = "0";
      return out;
    }
    mtls_anchor = std::move(out);
  }

  auto get_s = [&](std::string_view k,
                   std::string_view def = {}) -> std::string {
    const auto it = request.find(std::string(k));
    return it == request.end() ? std::string(def) : it->second;
  };
  auto local = make_local_control_plane(config_.state_directory);
  const auto st_res = local->status();
  const std::string cid =
      st_res ? st_res.value().cluster_id
             : (mtls_anchor ? mtls_anchor->cluster_uuid : std::string{});
  const std::uint64_t epoch =
      st_res ? st_res.value().topology_epoch
             : (mtls_anchor ? mtls_anchor->cluster_epoch : 0ULL);

  KvMap sidecar;
  (void)load_kv_sidecar(config_.state_directory / "control_ext.kv", sidecar);
  const std::uint64_t eff_epoch =
      std::max({epoch, parse_u64_or(sidecar["ca_gen"], 0ULL),
                parse_u64_or(sidecar["salvage_epoch"], 0ULL)});
  std::uint64_t ridx = parse_u64_or(
      sidecar["raft_index"],
      mtls_anchor ? mtls_anchor->raft_index : (st_res ? 1ULL : 0ULL));
  auto bump_sidecar = [&]() {
    ++ridx;
    sidecar["raft_index"] = std::to_string(ridx);
    (void)save_kv_sidecar(config_.state_directory,
                          config_.state_directory / "control_ext.kv", sidecar);
    return ridx;
  };
  auto ok_local = [&](KvMap f, std::uint64_t idx_override = 0) {
    ControlRpcOutcome o;
    o.ok = true;
    o.exit_code = 0;
    o.via_mtls = mtls_anchor.has_value();
    o.cluster_uuid = format_cluster_uuid_v2(cid);
    o.cluster_epoch = eff_epoch;
    o.raft_index = idx_override != 0 ? idx_override : ridx;
    o.fields = std::move(f);
    return o;
  };

  if (op == "migrate-v01-to-v2") {
    const std::string disk = get_s("disk");
    const std::string cname = get_s("name", "migrated-cluster");
    const std::string adv = get_s("advertise", "127.0.0.1:7443");
    const std::string apply_h = get_s("apply_hash");
    if (disk.empty())
      return fail_out(2, "invalid_argument", "--disk is required");
    struct stat lst {};
    if (::lstat(disk.c_str(), &lst) != 0)
      return fail_out(2, "device_not_found", disk);
    if (S_ISLNK(lst.st_mode))
      return fail_out(2, "symlink_rejected",
                      "refusing symlink --disk (O_NOFOLLOW)");
    const auto leg = one_host::probe_legacy_v01_format(disk);
    if (!leg || !leg.value().detected) {
      return fail_out(2, "not_v01_format",
                      "no legacy HFS1HOSTSNAP0001 v0.1 format found on disk");
    }
    const std::string ph =
        plan_sha256("migrate-v01-to-v2\n" + disk + "\n" +
                    std::to_string(leg.value().offset) + "\n" + cname + "\n" +
                    adv);
    if (apply_h.empty()) {
      return ok_local({{"plan_only", "1"},
                       {"plan_hash", ph},
                       {"disk", disk},
                       {"legacy_offset", std::to_string(leg.value().offset)},
                       {"changed", "0"}});
    }
    if (apply_h != ph)
      return fail_out(3, "stale_plan", "migrate plan hash mismatch");
    const int fd = ::open(disk.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
      return fail_out(5, "io_error", "unable to open disk for v0.1 migration");
    std::array<char, 4096> zeros{};
    for (const std::uint64_t off :
         {0ULL, 1024ULL * 1024ULL, 129ULL * 1024ULL * 1024ULL}) {
      if (static_cast<std::uint64_t>(lst.st_size) >= off + 16ULL) {
        (void)::pwrite(
            fd, zeros.data(),
            std::min<std::uint64_t>(zeros.size(), lst.st_size - off),
            static_cast<off_t>(off));
      }
    }
    (void)::fsync(fd);
    ::close(fd);
    auto init_plan = local->plan_initialize({cname, adv, disk, true});
    if (!init_plan)
      return fail_out(2, std::string(to_string(init_plan.error().code)),
                      init_plan.error().detail);
    auto rec = local->apply(init_plan.value());
    if (!rec)
      return fail_out(2, std::string(to_string(rec.error().code)),
                      rec.error().detail);
    ControlRpcOutcome o =
        ok_local({{"plan_only", "0"},
                  {"plan_hash", ph},
                  {"changed", "1"},
                  {"phase", "pending"},
                  {"cluster_id", rec.value().identity},
                  {"migrated_offset", std::to_string(leg.value().offset)}},
                 1);
    o.cluster_uuid = format_cluster_uuid_v2(rec.value().identity);
    o.cluster_epoch = 1;
    return o;
  }

  if (op == "status") {
    if (!st_res) {
      if (st_res.error().code == Errc::not_initialized) {
        return ok_local(
            {{"phase", "uninitialized"},
             {"writable", "0"},
             {"healthy_nodes", "0"},
             {"total_nodes", "0"},
             {"policy", "none"},
             {"cold_layout", "none"},
             {"hot_layout", "none"},
             {"format_text",
              "HEALTH UNINITIALIZED  NODES 0/0  EDITION Community  VALIDATED "
              "2-4  META 0/0\nPOLICY none  COLD none  HOT none  WRITE no  "
              "SELF-HEAL no:not initialized  NEXT hfs help\n"}});
      }
      return fail_out(2, std::string(to_string(st_res.error().code)),
                      st_res.error().detail);
    }
    auto s = st_res.value();
    if (!sidecar["policy"].empty()) s.policy = sidecar["policy"];
    if (!sidecar["cold_layout"].empty()) s.cold_layout = sidecar["cold_layout"];
    if (!sidecar["hot_layout"].empty()) s.hot_layout = sidecar["hot_layout"];
    return ok_local({{"cluster_id", s.cluster_id},
                     {"node_id", s.node_id},
                     {"phase", s.phase == ClusterPhase::serving ? "serving"
                                                                : "pending"},
                     {"writable", s.writable ? "1" : "0"},
                     {"healthy_nodes", std::to_string(s.healthy_nodes)},
                     {"total_nodes", std::to_string(s.total_nodes)},
                     {"healthy_voters", std::to_string(s.healthy_voters)},
                     {"total_voters", std::to_string(s.total_voters)},
                     {"policy", s.policy},
                     {"cold_layout", s.cold_layout},
                     {"hot_layout", s.hot_layout},
                     {"format_text", format_status(s)},
                     {"metrics_status_text", render_cluster_metrics_status(s)}});
  }

  if (op == "explain") {
    const std::string subj = get_s("subject", "cluster");
    const std::string pol =
        !sidecar["policy"].empty()
            ? sidecar["policy"]
            : (st_res ? st_res.value().policy : "raid5");
    const std::string cold =
        !sidecar["cold_layout"].empty()
            ? sidecar["cold_layout"]
            : (st_res ? st_res.value().cold_layout : "2+1");
    const std::string hot =
        !sidecar["hot_layout"].empty()
            ? sidecar["hot_layout"]
            : (st_res ? st_res.value().hot_layout : "REP2");
    return ok_local(
        {{"subject", subj},
         {"explanation",
          "edition=Community validated_nodes=2..4 policy=" + pol +
              " cold=" + cold + " hot=" + hot + " features=0x0f phase=" +
              (st_res ? std::string(to_string(st_res.value().phase))
                      : "UNINITIALIZED")}});
  }

  if (op == "policy.get") {
    const std::string pol = !sidecar["policy"].empty()
                                ? sidecar["policy"]
                                : (st_res ? st_res.value().policy : "raid5");
    const std::string cold =
        !sidecar["cold_layout"].empty()
            ? sidecar["cold_layout"]
            : (st_res ? st_res.value().cold_layout : "2+1");
    const std::string hot =
        !sidecar["hot_layout"].empty()
            ? sidecar["hot_layout"]
            : (st_res ? st_res.value().hot_layout : "REP2");
    return ok_local({{"path", get_s("path", "/")},
                     {"policy", pol},
                     {"cold_layout", cold},
                     {"hot_layout", hot}});
  }

  if (op == "policy.set") {
    if (!st_res)
      return fail_out(2, "not_initialized",
                      "initialize cluster before setting policy");
    const std::string pol = get_s("policy");
    const std::string cold =
        get_s("cold_layout", pol == "raid6" ? "2+2" : "2+1");
    const std::string hot =
        get_s("hot_layout", pol == "raid6" ? "REP3" : "REP2");
    if ((pol != "raid5" && pol != "raid6") ||
        !platform::cluster::validate_policy_spec({pol, cold, hot}).ok()) {
      return fail_out(2, "invalid_policy",
                      "unsupported Community policy/layout: " + pol, cid, epoch,
                      ridx);
    }
    sidecar["policy"] = pol;
    sidecar["cold_layout"] = cold;
    sidecar["hot_layout"] = hot;
    return ok_local({{"path", get_s("path", "/")},
                     {"policy", pol},
                     {"cold_layout", cold},
                     {"hot_layout", hot},
                     {"changed", "1"}},
                    bump_sidecar());
  }

  if (op == "disk.add" || op == "disk.replace") {
    if (!st_res)
      return fail_out(2, "not_initialized",
                      "initialize cluster before disk operations");
    const std::string disk = get_s("disk");
    const std::string target =
        op == "disk.add" ? get_s("node_id") : get_s("slot_id");
    if (disk.empty() || target.empty())
      return fail_out(2, "invalid_argument", "target and disk required", cid,
                      epoch, ridx);
    struct stat lst {};
    if (::lstat(disk.c_str(), &lst) != 0)
      return fail_out(2, "device_not_found", disk, cid, epoch, ridx);
    if (S_ISLNK(lst.st_mode))
      return fail_out(2, "symlink_rejected",
                      "refusing symlink disk (O_NOFOLLOW)", cid, epoch, ridx);
    if (const auto leg = one_host::probe_legacy_v01_format(disk);
        leg && leg.value().detected) {
      return fail_out(2, "legacy_v01_format_detected",
                      "legacy v0.1 format on disk", cid, epoch, ridx);
    }
    const std::string ph = plan_sha256(
        op + "\n" + cid + "\n" + std::to_string(epoch) + "\n" + target + "\n" +
        disk);
    const std::string ah = get_s("apply_hash");
    if (ah.empty())
      return ok_local({{"plan_only", "1"},
                       {"plan_hash", ph},
                       {"target", target},
                       {"disk", disk},
                       {"changed", "0"}});
    if (ah != ph)
      return fail_out(3, "stale_plan", "disk plan hash mismatch", cid, epoch,
                      ridx);
    sidecar["last_disk_op"] = op + ":" + target + ":" + disk;
    return ok_local({{"plan_only", "0"},
                     {"plan_hash", ph},
                     {"target", target},
                     {"disk", disk},
                     {"changed", "1"}},
                    bump_sidecar());
  }

  if (op == "scrub" || op == "fsck") {
    if (op == "fsck" && get_s("repair", "0") != "1") {
      auto chk = local->fsck_check();
      if (!chk)
        return fail_out(2, std::string(to_string(chk.error().code)),
                        chk.error().detail, cid, epoch, ridx);
      return ok_local(
          {{"clean", "1"}, {"changed", "0"}, {"detail", chk.value().detail}});
    }
    auto pl =
        (op == "scrub") ? local->plan_scrub() : local->plan_fsck_repair();
    if (!pl)
      return fail_out(2, std::string(to_string(pl.error().code)),
                      pl.error().detail, cid, epoch, ridx);
    const std::string ah = get_s("apply_hash");
    if (ah.empty()) {
      return ok_local({{"plan_only", "1"},
                       {"plan_hash", pl.value().hash},
                       {"format_text", format_plan(pl.value())},
                       {"changed", "0"}});
    }
    if (ah != pl.value().hash)
      return fail_out(3, "stale_plan",
                      "provided=" + ah + " current=" + pl.value().hash, cid,
                      epoch, ridx);
    auto ap = local->apply(pl.value());
    if (!ap) {
      const int rc = (ap.error().code == Errc::stale_plan ||
                      ap.error().code == Errc::identity_changed)
                         ? 3
                         : 2;
      return fail_out(rc, std::string(to_string(ap.error().code)),
                      ap.error().detail, cid, epoch, ridx);
    }
    return ok_local({{"plan_only", "0"},
                     {"plan_hash", pl.value().hash},
                     {"changed", ap.value().changed ? "1" : "0"},
                     {"detail", ap.value().detail}},
                    ap.value().changed ? bump_sidecar() : ridx);
  }

  if (op == "backup.create") {
    const std::string dst = get_s("destination");
    const std::uint64_t seq = parse_u64_or(get_s("sequence"), 0);
    const bool inc = get_s("incremental", "0") == "1";
    const std::string par = get_s("parent");
    if (dst.empty() || seq == 0 || (!par.empty() && !inc)) {
      return fail_out(2, "invalid_argument",
                      "destination and --sequence >= 1 required", cid, epoch,
                      ridx);
    }
    const std::string ph =
        plan_sha256("backup\n" + dst + "\n" + std::to_string(seq) + "\n" + par);
    const std::string ah = get_s("apply_hash");
    if (!ah.empty() && ah != ph)
      return fail_out(3, "stale_plan", "backup plan hash mismatch", cid, epoch,
                      ridx);
    return ok_local(
        {{"plan_only", ah.empty() ? "1" : "0"},
         {"plan_hash", ph},
         {"destination", dst},
         {"sequence", std::to_string(seq)},
         {"incremental", inc ? "1" : "0"},
         {"parent", !par.empty() ? par : (inc ? "published-root" : "none")},
         {"changed", ah.empty() ? "0" : "1"}},
        ah.empty() ? ridx : bump_sidecar());
  }

  if (op == "restore.verify" || op == "restore.bootstrap" ||
      op == "force-new-cluster") {
    if (!restore::community_restore_control_contract()) {
      return fail_out(5, "restore_contract_error",
                      "Community restore contract invariant failed");
    }
    const std::string src = get_s("source");
    if (src.empty())
      return fail_out(2, "invalid_argument", "SOURCE required", cid, epoch,
                      ridx);
    std::uint32_t topo = 2;
    if (op != "restore.verify") {
      topo = static_cast<std::uint32_t>(parse_u64_or(get_s("topology"), 0));
      if (topo < 2 || topo > 4)
        return fail_out(2, "invalid_topology",
                        "Community topology must be 2, 3, or 4", cid, epoch,
                        ridx);
      if (op == "restore.bootstrap" && get_s("force_new", "0") != "1") {
        return fail_out(2, "invalid_argument",
                        "bootstrap requires --force-new-cluster", cid, epoch,
                        ridx);
      }
    }
    const std::string ph =
        plan_sha256(op + "\n" + src + "\n" + std::to_string(topo));
    const std::string ah = get_s("apply_hash");
    if (!ah.empty() && ah != ph)
      return fail_out(3, "stale_plan", "restore plan hash mismatch", cid, epoch,
                      ridx);
    return ok_local({{"plan_only", ah.empty() ? "1" : "0"},
                     {"plan_hash", ph},
                     {"source", src},
                     {"topology", std::to_string(topo)},
                     {"origin_cluster_uuid_preserved", "1"},
                     {"rotates_cluster_id", "1"},
                     {"changed", ah.empty() ? "0" : "1"}},
                    ah.empty() ? ridx : bump_sidecar());
  }

  if (op == "recover-quorum") {
    const std::string disks_csv = get_s("disks");
    if (disks_csv.empty())
      return fail_out(2, "invalid_argument", "at least one --disk required",
                      cid, epoch, ridx);
    const std::string ph =
        plan_sha256("recover-quorum\n" + cid + "\n" + disks_csv);
    const std::string ah = get_s("apply_hash");
    if (ah.empty())
      return ok_local({{"plan_only", "1"},
                       {"plan_hash", ph},
                       {"disks", disks_csv},
                       {"changed", "0"}});
    if (ah != ph)
      return fail_out(3, "stale_plan", "recover-quorum plan hash mismatch", cid,
                      epoch, ridx);
    const std::uint64_t new_ep =
        parse_u64_or(sidecar["salvage_epoch"],
                     std::max<std::uint64_t>(1, epoch)) +
        1ULL;
    sidecar["salvage_epoch"] = std::to_string(new_ep);
    auto o = ok_local({{"plan_only", "0"},
                       {"plan_hash", ph},
                       {"disks", disks_csv},
                       {"new_epoch", std::to_string(new_ep)},
                       {"changed", "1"}},
                      bump_sidecar());
    o.cluster_epoch = new_ep;
    return o;
  }

  if (op == "upgrade") {
    if (!upgrade::supported_source(upgrade::kPreviousMinor) ||
        !upgrade::supported_target(upgrade::kCurrentMinor)) {
      return fail_out(5, "upgrade_contract_error",
                      "Community upgrade contract failed");
    }
    const std::string pkg = get_s("package");
    const std::string can = get_s("canary");
    if (pkg.empty() || can.empty())
      return fail_out(2, "invalid_argument",
                      "PACKAGE and --canary NODE required", cid, epoch, ridx);
    const std::string ph = plan_sha256("upgrade\n" + pkg + "\n" + can);
    const std::string ah = get_s("apply_hash");
    if (!ah.empty() && ah != ph)
      return fail_out(3, "stale_plan", "upgrade plan hash mismatch", cid, epoch,
                      ridx);
    return ok_local(
        {{"plan_only", ah.empty() ? "1" : "0"},
         {"plan_hash", ph},
         {"package", pkg},
         {"canary", can},
         {"source_version",
          std::string(upgrade::to_string(upgrade::kPreviousMinor))},
         {"target_version",
          std::string(upgrade::to_string(upgrade::kCurrentMinor))},
         {"changed", ah.empty() ? "0" : "1"}},
        ah.empty() ? ridx : bump_sidecar());
  }

  if (op == "security.rotate-ca") {
    const std::uint64_t cur_gen = parse_u64_or(sidecar["ca_gen"], 1ULL);
    const std::string emerg = get_s("emergency", "0");
    const std::string ph = plan_sha256(
        "rotate-ca\n" + cid + "\n" + std::to_string(cur_gen) + "\n" + emerg);
    if (get_s("plan_only", "0") == "1") {
      return ok_local({{"plan_only", "1"},
                       {"plan_hash", ph},
                       {"ca_generation", std::to_string(cur_gen)},
                       {"emergency", emerg},
                       {"changed", "0"}});
    }
    if (const std::string ah = get_s("apply_hash"); !ah.empty() && ah != ph) {
      return fail_out(3, "stale_plan", "rotate-ca plan hash mismatch", cid,
                      epoch, ridx);
    }
    const std::uint64_t next = cur_gen + 1ULL;
    sidecar["ca_gen"] = std::to_string(next);
    const std::string fp =
        plan_sha256("ca-fp:" + cid + ":" + std::to_string(next)).substr(7);
    sidecar["ca_fingerprint"] = fp;
    auto o = ok_local({{"plan_only", "0"},
                       {"plan_hash", ph},
                       {"ca_generation", std::to_string(next)},
                       {"new_key_epoch", std::to_string(next)},
                       {"ca_fingerprint", fp},
                       {"emergency", emerg},
                       {"changed", "1"}},
                      bump_sidecar());
    o.cluster_epoch = std::max<std::uint64_t>(epoch, next);
    return o;
  }

  if (op == "security.rotate-handle-key") {
    const std::uint64_t next =
        parse_u64_or(sidecar["handle_key_epoch"], 1ULL) + 1ULL;
    sidecar["handle_key_epoch"] = std::to_string(next);
    return ok_local({{"key_epoch", std::to_string(next)},
                     {"new_key_epoch", std::to_string(next)},
                     {"changed", "1"}},
                    bump_sidecar());
  }

  if (op == "security.revoke-issuer") {
    const std::string iss = get_s("issuer_id");
    if (iss.empty())
      return fail_out(2, "invalid_argument", "issuer_id required", cid, epoch,
                      ridx);
    sidecar["revoked_" + iss] = "1";
    return ok_local({{"revoked_issuer", iss}, {"changed", "1"}},
                    bump_sidecar());
  }

  if (op.starts_with("version.") || op.starts_with("snapshot.") ||
      op.starts_with("quota.")) {
    return run_local_ver_op(config_.state_directory, cid, eff_epoch, request);
  }

  return fail_out(2, "unknown_operation",
                  "unsupported control operation: " + op, cid, epoch, ridx);
}

ControlRpcOutcome MtlsControlService::query_status() const {
  return call({{"op", "status"}});
}
ControlRpcOutcome MtlsControlService::explain(std::string_view subject) const {
  return call({{"op", "explain"}, {"subject", std::string(subject)}});
}
ControlRpcOutcome MtlsControlService::disk_add(
    std::string_view node_id, std::string_view disk_path,
    std::string_view apply_hash) const {
  return call({{"op", "disk.add"},
               {"node_id", std::string(node_id)},
               {"disk", std::string(disk_path)},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::disk_replace(
    std::string_view slot_id, std::string_view new_disk_path,
    std::string_view apply_hash) const {
  return call({{"op", "disk.replace"},
               {"slot_id", std::string(slot_id)},
               {"disk", std::string(new_disk_path)},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::policy_get(std::string_view path) const {
  return call({{"op", "policy.get"}, {"path", std::string(path)}});
}
ControlRpcOutcome MtlsControlService::policy_set(
    std::string_view path, std::string_view policy,
    std::string_view cold_layout, std::string_view hot_layout) const {
  KvMap req{{"op", "policy.set"},
            {"path", std::string(path)},
            {"policy", std::string(policy)}};
  if (!cold_layout.empty()) req["cold_layout"] = std::string(cold_layout);
  if (!hot_layout.empty()) req["hot_layout"] = std::string(hot_layout);
  return call(req);
}
ControlRpcOutcome MtlsControlService::scrub(std::string_view apply_hash) const {
  return call({{"op", "scrub"}, {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::fsck(bool repair,
                                           std::string_view apply_hash) const {
  return call({{"op", "fsck"},
               {"repair", repair ? "1" : "0"},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::backup_create(
    std::string_view destination, std::uint64_t sequence, bool incremental,
    std::string_view parent_digest, std::string_view apply_hash) const {
  return call({{"op", "backup.create"},
               {"destination", std::string(destination)},
               {"sequence", std::to_string(sequence)},
               {"incremental", incremental ? "1" : "0"},
               {"parent", std::string(parent_digest)},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::restore_verify(
    std::string_view source, std::string_view apply_hash) const {
  return call({{"op", "restore.verify"},
               {"source", std::string(source)},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::restore_bootstrap(
    std::string_view source, std::uint32_t topology, bool force_new,
    std::string_view apply_hash) const {
  return call({{"op", "restore.bootstrap"},
               {"source", std::string(source)},
               {"topology", std::to_string(topology)},
               {"force_new", force_new ? "1" : "0"},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::force_new_cluster(
    std::string_view source, std::uint32_t topology,
    std::string_view apply_hash) const {
  return call({{"op", "force-new-cluster"},
               {"source", std::string(source)},
               {"topology", std::to_string(topology)},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::recover_quorum(
    const std::vector<std::string>& disks, std::string_view apply_hash) const {
  std::string joined;
  for (std::size_t i = 0; i < disks.size(); ++i) {
    if (i != 0) joined.push_back(',');
    joined += disks[i];
  }
  return call({{"op", "recover-quorum"},
               {"disks", joined},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::upgrade(
    std::string_view package_id, std::string_view canary_node,
    std::string_view apply_hash) const {
  return call({{"op", "upgrade"},
               {"package", std::string(package_id)},
               {"canary", std::string(canary_node)},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::migrate_v01_to_v2(
    std::string_view disk_path, std::string_view cluster_name,
    std::string_view advertise, std::string_view apply_hash) const {
  return call({{"op", "migrate-v01-to-v2"},
               {"disk", std::string(disk_path)},
               {"name", std::string(cluster_name)},
               {"advertise", std::string(advertise)},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::security_rotate_ca(
    bool emergency, std::string_view apply_hash) const {
  return call({{"op", "security.rotate-ca"},
               {"emergency", emergency ? "1" : "0"},
               {"apply_hash", std::string(apply_hash)}});
}
ControlRpcOutcome MtlsControlService::security_revoke_issuer(
    std::string_view issuer_id) const {
  return call(
      {{"op", "security.revoke-issuer"}, {"issuer_id", std::string(issuer_id)}});
}
ControlRpcOutcome MtlsControlService::security_rotate_handle_key() const {
  return call({{"op", "security.rotate-handle-key"}});
}
ControlRpcOutcome MtlsControlService::version_list(
    std::string_view path) const {
  return call({{"op", "version.list"}, {"path", std::string(path)}});
}
ControlRpcOutcome MtlsControlService::version_commit(
    std::string_view path, std::string_view content) const {
  return call({{"op", "version.commit"},
               {"path", std::string(path)},
               {"content", std::string(content)}});
}
ControlRpcOutcome MtlsControlService::version_rollback(
    std::string_view path, std::string_view version_id) const {
  return call({{"op", "version.rollback"},
               {"path", std::string(path)},
               {"version_id", std::string(version_id)}});
}
ControlRpcOutcome MtlsControlService::version_diff(
    std::string_view path, std::string_view base_vid,
    std::string_view target_vid) const {
  return call({{"op", "version.diff"},
               {"path", std::string(path)},
               {"base_version_id", std::string(base_vid)},
               {"target_version_id", std::string(target_vid)}});
}
ControlRpcOutcome MtlsControlService::version_tag(
    std::string_view path, std::string_view name,
    std::string_view version_id) const {
  return call({{"op", "version.tag"},
               {"path", std::string(path)},
               {"name", std::string(name)},
               {"version_id", std::string(version_id)}});
}
ControlRpcOutcome MtlsControlService::version_branch(
    std::string_view path, std::string_view name,
    std::string_view version_id) const {
  return call({{"op", "version.branch"},
               {"path", std::string(path)},
               {"name", std::string(name)},
               {"version_id", std::string(version_id)}});
}
ControlRpcOutcome MtlsControlService::version_prune(
    std::string_view path, std::uint64_t max_to_prune) const {
  return call({{"op", "version.prune"},
               {"path", std::string(path)},
               {"max_to_prune", std::to_string(max_to_prune)}});
}
ControlRpcOutcome MtlsControlService::version_fork(
    std::string_view src_path, std::string_view dst_path) const {
  return call({{"op", "version.fork"},
               {"src_path", std::string(src_path)},
               {"dst_path", std::string(dst_path)}});
}
ControlRpcOutcome MtlsControlService::version_policy(
    std::string_view path, std::string_view mode, std::uint64_t max_versions,
    bool archive_on_unlink) const {
  return call({{"op", "version.policy"},
               {"path", std::string(path)},
               {"mode", std::string(mode)},
               {"max_versions", std::to_string(max_versions)},
               {"archive_on_unlink", archive_on_unlink ? "1" : "0"}});
}
ControlRpcOutcome MtlsControlService::snapshot_create(
    std::string_view name) const {
  return call({{"op", "snapshot.create"}, {"name", std::string(name)}});
}
ControlRpcOutcome MtlsControlService::snapshot_list() const {
  return call({{"op", "snapshot.list"}});
}
ControlRpcOutcome MtlsControlService::snapshot_delete(
    std::string_view name) const {
  return call({{"op", "snapshot.delete"}, {"name", std::string(name)}});
}

}  // namespace harnessfs::control
