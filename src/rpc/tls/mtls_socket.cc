#include "harnessfs/rpc/tls/mtls.hpp"

#include "harnessfs/platform/crypto/types.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <ctime>
#include <limits>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace harnessfs::rpc::tls {
namespace {

template <auto Fn>
struct OpenSslDeleter {
  template <class T>
  void operator()(T* p) const noexcept {
    if (p != nullptr) {
      Fn(p);
    }
  }
};

using BioPtr = std::unique_ptr<BIO, OpenSslDeleter<BIO_free>>;
using X509Ptr = std::unique_ptr<X509, OpenSslDeleter<X509_free>>;
using X509StorePtr =
    std::unique_ptr<X509_STORE, OpenSslDeleter<X509_STORE_free>>;
using X509CrlPtr = std::unique_ptr<X509_CRL, OpenSslDeleter<X509_CRL_free>>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, OpenSslDeleter<EVP_PKEY_free>>;
using SslCtxPtr = std::unique_ptr<SSL_CTX, OpenSslDeleter<SSL_CTX_free>>;
using SslPtr = std::unique_ptr<SSL, OpenSslDeleter<SSL_free>>;
using GeneralNamesPtr =
    std::unique_ptr<GENERAL_NAMES, OpenSslDeleter<GENERAL_NAMES_free>>;

constexpr const char* kPinnedCiphers =
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

void ensure_sigpipe_ignored() noexcept {
  static std::once_flag once;
  std::call_once(once, []() { std::signal(SIGPIPE, SIG_IGN); });
}

std::string last_openssl_error() {
  std::string out;
  unsigned long err = 0;
  while ((err = ERR_get_error()) != 0) {
    char buf[256]{};
    ERR_error_string_n(err, buf, sizeof(buf));
    if (!out.empty()) out += "; ";
    out += buf;
  }
  return out;
}

bool set_nonblocking_cloexec(int fd) noexcept {
  const int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return false;
  const int fdfl = ::fcntl(fd, F_GETFD, 0);
  if (fdfl >= 0) (void)::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
  return true;
}

void configure_socket_options(int fd) noexcept {
  const int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
  (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

std::vector<std::uint8_t> build_alpn_wire_list(version::Range supported) {
  std::vector<std::uint8_t> wire;
  if (!version::valid(supported)) return wire;
  for (std::uint32_t m = supported.maximum.minor + 1U;
       m > supported.minimum.minor; --m) {
    const std::string label =
        alpn_for({supported.maximum.major, static_cast<std::uint16_t>(m - 1U)});
    if (label.size() <= 255U) {
      wire.push_back(static_cast<std::uint8_t>(label.size()));
      wire.insert(wire.end(), label.begin(), label.end());
    }
  }
  return wire;
}

std::optional<version::Version> parse_alpn(std::string_view alpn) noexcept {
  constexpr std::string_view kPrefix = "harnessfs-rpc/";
  if (!alpn.starts_with(kPrefix)) return std::nullopt;
  const std::string_view rest = alpn.substr(kPrefix.size());
  const std::size_t dot = rest.find('.');
  if (dot == std::string_view::npos || dot == 0 || dot + 1 >= rest.size()) {
    return std::nullopt;
  }
  auto parse_u16 = [](std::string_view sv) -> std::optional<std::uint16_t> {
    std::uint32_t acc = 0;
    for (const char ch : sv) {
      if (ch < '0' || ch > '9') return std::nullopt;
      acc = acc * 10U + static_cast<std::uint32_t>(ch - '0');
      if (acc > std::numeric_limits<std::uint16_t>::max()) return std::nullopt;
    }
    return static_cast<std::uint16_t>(acc);
  };
  const auto maj = parse_u16(rest.substr(0, dot));
  const auto min = parse_u16(rest.substr(dot + 1));
  if (!maj || !min) return std::nullopt;
  return version::Version{*maj, *min};
}

int server_alpn_select_cb(SSL*, const unsigned char** out,
                          unsigned char* outlen, const unsigned char* in,
                          unsigned int inlen, void* arg) {
  const auto* supported = static_cast<const version::Range*>(arg);
  if (supported == nullptr || !version::valid(*supported)) {
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  for (std::uint32_t m = supported->maximum.minor + 1U;
       m > supported->minimum.minor; --m) {
    const std::string label = alpn_for(
        {supported->maximum.major, static_cast<std::uint16_t>(m - 1U)});
    unsigned int pos = 0;
    while (pos < inlen) {
      const unsigned int item_len = in[pos++];
      if (pos + item_len > inlen) return SSL_TLSEXT_ERR_ALERT_FATAL;
      if (std::string_view(reinterpret_cast<const char*>(in + pos), item_len) ==
          label) {
        *out = in + pos;
        *outlen = static_cast<unsigned char>(item_len);
        return SSL_TLSEXT_ERR_OK;
      }
      pos += item_len;
    }
  }
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

bool configure_common_tls13_ctx(SSL_CTX* ctx, const MtlsCredentials& creds,
                                bool is_server, std::string& err_out) {
  if (ctx == nullptr) { err_out = "null SSL_CTX"; return false; }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_ciphersuites(ctx, kPinnedCiphers) != 1 ||
      SSL_CTX_set_max_early_data(ctx, 0) != 1 ||
      SSL_CTX_set_num_tickets(ctx, 0) != 1) {
    err_out = "failed TLS 1.3 baseline config: " + last_openssl_error();
    return false;
  }
  // Strictly disable BOTH stateless and stateful TLS 1.3 resumption + 0-RTT.
  (void)SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  (void)SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);

  X509StorePtr store(X509_STORE_new());
  if (!store) return false;
  auto add_ca_pem = [&](const std::string& pem) -> bool {
    if (pem.empty()) return false;
    BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) return false;
    int count = 0;
    while (X509Ptr cert{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)}) {
      if (X509_STORE_add_cert(store.get(), cert.get()) != 1) return false;
      ++count;
    }
    ERR_clear_error();
    return count > 0;
  };
  if (!add_ca_pem(creds.ca_cert_pem)) { err_out = "invalid primary CA PEM"; return false; }
  for (const auto& extra_ca : creds.extra_ca_certs_pem) {
    if (!extra_ca.empty() && !add_ca_pem(extra_ca)) {
      err_out = "invalid extra CA PEM";
      return false;
    }
  }
  if (!creds.crl_pems.empty()) {
    for (const auto& crl_pem : creds.crl_pems) {
      BioPtr bio(BIO_new_mem_buf(crl_pem.data(), static_cast<int>(crl_pem.size())));
      X509CrlPtr crl(bio ? PEM_read_bio_X509_CRL(bio.get(), nullptr, nullptr, nullptr) : nullptr);
      if (!crl || X509_STORE_add_crl(store.get(), crl.get()) != 1) {
        err_out = "invalid CRL PEM: " + last_openssl_error();
        return false;
      }
    }
    if (X509_STORE_set_flags(store.get(), X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) != 1)
      return false;
  }
  if (SSL_CTX_set1_verify_cert_store(ctx, store.get()) != 1) {
    err_out = "SSL_CTX_set1_verify_cert_store failed: " + last_openssl_error();
    return false;
  }
  if (creds.cert_pem.empty() || creds.private_key_pem.empty()) {
    err_out = "missing entity certificate or private key PEM";
    return false;
  }
  {
    BioPtr bio(BIO_new_mem_buf(creds.cert_pem.data(), static_cast<int>(creds.cert_pem.size())));
    X509Ptr leaf(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    if (!leaf || SSL_CTX_use_certificate(ctx, leaf.get()) != 1) {
      err_out = "failed to load entity certificate: " + last_openssl_error();
      return false;
    }
    while (X509Ptr extra{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)}) {
      if (SSL_CTX_add_extra_chain_cert(ctx, extra.get()) != 1) return false;
      (void)extra.release();
    }
    ERR_clear_error();
  }
  {
    std::string key_copy = creds.private_key_pem;
    BioPtr bio(BIO_new_mem_buf(key_copy.data(), static_cast<int>(key_copy.size())));
    EvpPkeyPtr pkey(bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    platform::crypto::cleanse_memory(key_copy.data(), key_copy.size());
    if (!pkey || SSL_CTX_use_PrivateKey(ctx, pkey.get()) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
      err_out = "failed to load/verify private key: " + last_openssl_error();
      return false;
    }
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
  SSL_CTX_set_verify_depth(ctx, 4);
  if (SSL_CTX_set_purpose(ctx, is_server ? X509_PURPOSE_SSL_CLIENT : X509_PURPOSE_SSL_SERVER) != 1) {
    err_out = "SSL_CTX_set_purpose failed: " + last_openssl_error();
    return false;
  }
  return true;
}

bool parse_hex_16(std::string_view hex, Identity& out) noexcept {
  if (hex.size() != 32U) return false;
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (std::size_t i = 0; i < 16; ++i) {
    const int hi = nibble(hex[i * 2]);
    const int lo = nibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return true;
}

bool parse_harnessfs_uri(std::string_view uri, Identity& cluster_id,
                         Identity& node_id, std::uint64_t& issuer_gen) noexcept {
  constexpr std::string_view kHead = "harnessfs://cluster/";
  constexpr std::string_view kNode = "/node/";
  constexpr std::string_view kGen = "/gen/";
  if (!uri.starts_with(kHead)) return false;
  uri.remove_prefix(kHead.size());
  if (uri.size() < 32U || !parse_hex_16(uri.substr(0, 32U), cluster_id)) {
    return false;
  }
  uri.remove_prefix(32U);
  if (!uri.starts_with(kNode)) return false;
  uri.remove_prefix(kNode.size());
  if (uri.size() < 32U || !parse_hex_16(uri.substr(0, 32U), node_id)) {
    return false;
  }
  uri.remove_prefix(32U);
  if (!uri.starts_with(kGen)) return false;
  uri.remove_prefix(kGen.size());
  if (uri.empty()) return false;
  std::uint64_t g = 0;
  for (const char ch : uri) {
    if (ch < '0' || ch > '9') return false;
    const std::uint64_t d = static_cast<std::uint64_t>(ch - '0');
    if (g > (std::numeric_limits<std::uint64_t>::max() - d) / 10ULL) {
      return false;
    }
    g = g * 10ULL + d;
  }
  issuer_gen = g;
  return true;
}

std::uint64_t asn1_time_to_unix(const ASN1_TIME* t) noexcept {
  if (t == nullptr) return 0;
  std::tm tm_val{};
  if (ASN1_TIME_to_tm(t, &tm_val) != 1) return 0;
  const std::time_t epoch = ::timegm(&tm_val);
  return epoch <= 0 ? 0 : static_cast<std::uint64_t>(epoch);
}

HandshakeEvidence extract_evidence(SSL* ssl, MtlsSessionInfo& info_out) {
  HandshakeEvidence ev;
  ev.transport = TransportSecurity::tls;
  ev.handshake_complete = SSL_is_init_finished(ssl) == 1;

  const int ver = SSL_version(ssl);
  if (ver == TLS1_3_VERSION) ev.tls_version = TlsVersion::tls_1_3;
  else if (ver == TLS1_2_VERSION) ev.tls_version = TlsVersion::tls_1_2;
  else if (ver == TLS1_1_VERSION) ev.tls_version = TlsVersion::tls_1_1;
  else if (ver == TLS1_VERSION) ev.tls_version = TlsVersion::tls_1_0;
  info_out.tls_version = SSL_get_version(ssl);
  const char* cipher = SSL_get_cipher_name(ssl);
  info_out.cipher_name = cipher != nullptr ? cipher : "";
  info_out.session_reused = SSL_session_reused(ssl) == 1;

  const unsigned char* alpn_ptr = nullptr;
  unsigned int alpn_len = 0;
  SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
  if (alpn_ptr != nullptr && alpn_len > 0) {
    ev.negotiated_alpn.assign(reinterpret_cast<const char*>(alpn_ptr), alpn_len);
    ev.negotiated_rpc_version = parse_alpn(ev.negotiated_alpn);
    info_out.alpn = ev.negotiated_alpn;
    if (ev.negotiated_rpc_version) info_out.negotiated_version = *ev.negotiated_rpc_version;
  }

  X509Ptr peer_cert(SSL_get1_peer_certificate(ssl));
  if (peer_cert) {
    ev.mutual_authentication = true;
    ev.peer_certificate.presented = true;
    ev.peer_certificate.chain_verified = (SSL_get_verify_result(ssl) == X509_V_OK);

    const std::uint32_t ext_flags = X509_get_extension_flags(peer_cert.get());
    const std::uint32_t eku = X509_get_extended_key_usage(peer_cert.get());
    if ((ext_flags & EXFLAG_XKUSAGE) != 0U) {
      if ((eku & XKU_SSL_CLIENT) != 0U) {
        ev.peer_certificate.usages =
            ev.peer_certificate.usages | ExtendedKeyUsage::client_auth;
      }
      if ((eku & XKU_SSL_SERVER) != 0U) {
        ev.peer_certificate.usages =
            ev.peer_certificate.usages | ExtendedKeyUsage::server_auth;
      }
    }

    ev.peer_certificate.not_before_unix_seconds =
        asn1_time_to_unix(X509_get0_notBefore(peer_cert.get()));
    ev.peer_certificate.not_after_unix_seconds =
        asn1_time_to_unix(X509_get0_notAfter(peer_cert.get()));

    const ASN1_INTEGER* ser = X509_get0_serialNumber(peer_cert.get());
    if (ser != nullptr && ASN1_STRING_length(ser) > 0) {
      const unsigned char* sdata = ASN1_STRING_get0_data(ser);
      ev.peer_certificate.serial.assign(sdata, sdata + ASN1_STRING_length(ser));
    }

    STACK_OF(X509)* chain = SSL_get0_verified_chain(ssl);
    if (chain != nullptr && sk_X509_num(chain) >= 1) {
      X509* issuer = sk_X509_num(chain) >= 2 ? sk_X509_value(chain, 1)
                                             : sk_X509_value(chain, 0);
      unsigned int md_len = 0;
      if (issuer != nullptr) {
        (void)X509_digest(issuer, EVP_sha256(),
                          ev.peer_certificate.issuer_fingerprint.data(), &md_len);
      }
    }

    bool parsed_id = false;
    GeneralNamesPtr sans(static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(peer_cert.get(), NID_subject_alt_name, nullptr, nullptr)));
    if (sans) {
      for (int i = 0; i < sk_GENERAL_NAME_num(sans.get()); ++i) {
        const GENERAL_NAME* gn = sk_GENERAL_NAME_value(sans.get(), i);
        if (gn != nullptr && gn->type == GEN_URI && gn->d.uniformResourceIdentifier) {
          const char* uptr = reinterpret_cast<const char*>(
              ASN1_STRING_get0_data(gn->d.uniformResourceIdentifier));
          const int ulen = ASN1_STRING_length(gn->d.uniformResourceIdentifier);
          if (uptr != nullptr && ulen > 0 &&
              parse_harnessfs_uri(
                  std::string_view(uptr, static_cast<std::size_t>(ulen)),
                  ev.peer_certificate.cluster_id, ev.peer_certificate.node_id,
                  ev.peer_certificate.issuer_generation)) {
            parsed_id = true;
            break;
          }
        }
      }
    }
    if (!parsed_id) {
      X509_NAME* subj = X509_get_subject_name(peer_cert.get());
      char cn_buf[256]{};
      const int cn_len =
          subj ? X509_NAME_get_text_by_NID(subj, NID_commonName, cn_buf, sizeof(cn_buf)) : 0;
      if (cn_len > 0) {
        (void)parse_harnessfs_uri(
            std::string_view(cn_buf, static_cast<std::size_t>(cn_len)),
            ev.peer_certificate.cluster_id, ev.peer_certificate.node_id,
            ev.peer_certificate.issuer_generation);
      }
    }
  }
  info_out.peer_cert = ev.peer_certificate;
  return ev;
}

enum class PollOutcome { ready, wakeup_closed, timeout, io_error };

PollOutcome wait_fd(int sock_fd, int wakeup_r, short events,
                    std::uint32_t timeout_ms,
                    const std::atomic<bool>& closed) noexcept {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (true) {
    if (closed.load(std::memory_order_acquire)) return PollOutcome::wakeup_closed;
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return PollOutcome::timeout;
    const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            deadline - now).count();
    const int wait_ms = static_cast<int>(
        std::clamp<long long>(rem_ms, 1LL, std::numeric_limits<int>::max()));
    struct pollfd fds[2]{{sock_fd, events, 0}, {wakeup_r, POLLIN, 0}};
    const int rc = ::poll(fds, wakeup_r >= 0 ? 2 : 1, wait_ms);
    if (rc < 0) {
      if (errno == EINTR) continue;
      return PollOutcome::io_error;
    }
    if (rc == 0) return PollOutcome::timeout;
    if (closed.load(std::memory_order_acquire) ||
        (wakeup_r >= 0 && (fds[1].revents & POLLIN) != 0)) {
      return PollOutcome::wakeup_closed;
    }
    if ((fds[0].revents & (POLLERR | POLLNVAL)) != 0) return PollOutcome::io_error;
    if ((fds[0].revents & (events | POLLHUP)) != 0) return PollOutcome::ready;
  }
}

MtlsError poll_ssl_step(SSL* ssl, int rc, int sock_fd, int wakeup_r,
                        std::chrono::steady_clock::time_point deadline,
                        const std::atomic<bool>& closed, bool& eof_clean) {
  eof_clean = false;
  const int ssl_err = SSL_get_error(ssl, rc);
  if (ssl_err == SSL_ERROR_ZERO_RETURN) {
    eof_clean = true;
    return {MtlsErrc::closed, AuthErrc::none, "peer closed TLS stream"};
  }
  short ev = 0;
  if (ssl_err == SSL_ERROR_WANT_READ) ev = POLLIN;
  else if (ssl_err == SSL_ERROR_WANT_WRITE) ev = POLLOUT;
  else return {MtlsErrc::io_error, AuthErrc::none, last_openssl_error()};

  const auto now = std::chrono::steady_clock::now();
  if (now >= deadline) return {MtlsErrc::timeout, AuthErrc::none, "I/O timeout"};
  const auto rem = static_cast<std::uint32_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
  const PollOutcome po = wait_fd(sock_fd, wakeup_r, ev, std::max(1U, rem), closed);
  if (po == PollOutcome::wakeup_closed) return {MtlsErrc::closed, AuthErrc::none, "closed"};
  if (po == PollOutcome::timeout) return {MtlsErrc::timeout, AuthErrc::none, "poll timeout"};
  if (po == PollOutcome::io_error) return {MtlsErrc::io_error, AuthErrc::none, "socket error"};
  return {};
}

MtlsError run_ssl_handshake(SSL* ssl, int sock_fd, int wakeup_r, bool is_server,
                            std::uint32_t timeout_ms,
                            const std::atomic<bool>& closed) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (true) {
    if (closed.load(std::memory_order_acquire)) {
      return {MtlsErrc::closed, AuthErrc::none, "closed during handshake"};
    }
    ERR_clear_error();
    const int rc = is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (rc == 1) return {};
    bool eof_clean = false;
    auto err = poll_ssl_step(ssl, rc, sock_fd, wakeup_r, deadline, closed, eof_clean);
    if (!err) {
      if (err.code == MtlsErrc::io_error) err.code = MtlsErrc::tls_handshake_failed;
      return err;
    }
  }
}

bool make_wakeup_pipe(int fds[2]) noexcept {
  if (::pipe(fds) != 0) {
    fds[0] = fds[1] = -1;
    return false;
  }
  if (!set_nonblocking_cloexec(fds[0]) || !set_nonblocking_cloexec(fds[1])) {
    ::close(fds[0]);
    ::close(fds[1]);
    fds[0] = fds[1] = -1;
    return false;
  }
  return true;
}

int client_new_session_cb(SSL* ssl, SSL_SESSION* sess) {
  (void)sess;
  auto* counter = static_cast<std::atomic<std::uint64_t>*>(SSL_get_app_data(ssl));
  if (counter != nullptr) counter->fetch_add(1U, std::memory_order_relaxed);
  return 0;
}

}  // namespace

struct MtlsConnection::Impl {
  Impl(int sock_fd, SslCtxPtr ctx, SslPtr ssl, int wakeup_r, int wakeup_w)
      : sock_fd_(sock_fd),
        wakeup_r_(wakeup_r),
        wakeup_w_(wakeup_w),
        ctx_(std::move(ctx)),
        ssl_(std::move(ssl)) {}

  ~Impl() {
    request_close(false);
    std::lock_guard<std::mutex> lock(io_mutex_);
    if (ssl_) {
      if (SSL_is_init_finished(ssl_.get()) == 1) (void)SSL_shutdown(ssl_.get());
      ssl_.reset();
    }
    ctx_.reset();
    if (sock_fd_ >= 0) { ::close(sock_fd_); sock_fd_ = -1; }
    if (wakeup_r_ >= 0) { ::close(wakeup_r_); wakeup_r_ = -1; }
    if (wakeup_w_ >= 0) { ::close(wakeup_w_); wakeup_w_ = -1; }
  }

  void request_close(bool revoked) noexcept {
    if (revoked) revoked_.store(true, std::memory_order_release);
    if (!closed_.exchange(true, std::memory_order_acq_rel)) {
      if (wakeup_w_ >= 0) {
        const std::uint8_t b = 1;
        (void)::write(wakeup_w_, &b, 1);
      }
      if (sock_fd_ >= 0) (void)::shutdown(sock_fd_, SHUT_RDWR);
    }
  }

  MtlsError io_exact(bool is_write, std::uint8_t* buf, std::size_t size,
                     std::chrono::steady_clock::time_point deadline) {
    std::size_t off = 0;
    while (off < size) {
      if (closed_.load(std::memory_order_acquire)) {
        return {revoked_.load(std::memory_order_acquire) ? MtlsErrc::revoked
                                                         : MtlsErrc::closed,
                AuthErrc::none, "connection closed"};
      }
      ERR_clear_error();
      const int chunk = static_cast<int>(std::min<std::size_t>(size - off, 65536U));
      const int rc = is_write ? SSL_write(ssl_.get(), buf + off, chunk)
                              : SSL_read(ssl_.get(), buf + off, chunk);
      if (rc > 0) {
        off += static_cast<std::size_t>(rc);
        continue;
      }
      bool eof_clean = false;
      auto err = poll_ssl_step(ssl_.get(), rc, sock_fd_, wakeup_r_, deadline,
                               closed_, eof_clean);
      if (!err) {
        if (err.code == MtlsErrc::io_error || eof_clean ||
            (err.code == MtlsErrc::timeout && (is_write || off > 0))) {
          request_close(false);
        }
        if ((err.code == MtlsErrc::closed || err.code == MtlsErrc::io_error) &&
            revoked_.load(std::memory_order_acquire)) {
          err.code = MtlsErrc::revoked;
        }
        return err;
      }
    }
    return {};
  }

  int sock_fd_{-1};
  int wakeup_r_{-1};
  int wakeup_w_{-1};
  std::atomic<bool> closed_{false};
  std::atomic<bool> revoked_{false};
  std::atomic<std::uint64_t> tickets_received_{0};
  std::mutex exchange_mutex_;
  std::mutex io_mutex_;
  SslCtxPtr ctx_;
  SslPtr ssl_;
  MtlsSessionInfo info_{};
};

MtlsConnection::MtlsConnection(std::shared_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
MtlsConnection::~MtlsConnection() = default;

bool MtlsConnection::is_open() const noexcept {
  return impl_ && !impl_->closed_.load(std::memory_order_acquire);
}

const MtlsSessionInfo& MtlsConnection::info() const noexcept {
  static const MtlsSessionInfo kEmpty{};
  return impl_ ? impl_->info_ : kEmpty;
}

std::array<std::uint8_t, 32> MtlsConnection::issuer_fingerprint() const noexcept {
  return impl_ ? impl_->info_.peer_cert.issuer_fingerprint
               : std::array<std::uint8_t, 32>{};
}

std::span<const std::uint8_t> MtlsConnection::serial() const noexcept {
  return impl_ ? std::span<const std::uint8_t>(impl_->info_.peer_cert.serial)
               : std::span<const std::uint8_t>{};
}

int MtlsConnection::socket_fd() const noexcept {
  return impl_ ? impl_->sock_fd_ : -1;
}

MtlsError MtlsConnection::send_packet(std::span<const frame::Byte> packet,
                                      std::uint32_t timeout_ms) {
  if (!impl_ || !is_open()) {
    return {MtlsErrc::closed, AuthErrc::none, "connection closed"};
  }
  if (packet.empty() || packet.size() > kMaxWirePacketSize) {
    return {MtlsErrc::protocol_error, AuthErrc::none, "invalid packet size"};
  }
  std::lock_guard<std::mutex> lock(impl_->io_mutex_);
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  const std::uint32_t len = static_cast<std::uint32_t>(packet.size());
  std::array<std::uint8_t, 4> hdr{
      static_cast<std::uint8_t>(len), static_cast<std::uint8_t>(len >> 8U),
      static_cast<std::uint8_t>(len >> 16U),
      static_cast<std::uint8_t>(len >> 24U)};
  if (auto err = impl_->io_exact(true, hdr.data(), hdr.size(), deadline); !err) {
    return err;
  }
  auto err = impl_->io_exact(true, const_cast<std::uint8_t*>(packet.data()),
                            packet.size(), deadline);
  if (!err) impl_->request_close(false);
  return err;
}

std::pair<std::optional<frame::Bytes>, MtlsError> MtlsConnection::recv_packet(
    std::uint32_t timeout_ms) {
  if (!impl_ || !is_open()) {
    return {std::nullopt, {MtlsErrc::closed, AuthErrc::none, "closed"}};
  }
  std::lock_guard<std::mutex> lock(impl_->io_mutex_);
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  std::array<std::uint8_t, 4> hdr{};
  if (auto err = impl_->io_exact(false, hdr.data(), hdr.size(), deadline); !err) {
    return {std::nullopt, std::move(err)};
  }
  const std::uint32_t len = static_cast<std::uint32_t>(hdr[0]) |
                            (static_cast<std::uint32_t>(hdr[1]) << 8U) |
                            (static_cast<std::uint32_t>(hdr[2]) << 16U) |
                            (static_cast<std::uint32_t>(hdr[3]) << 24U);
  if (len == 0 || len > kMaxWirePacketSize) {
    impl_->request_close(false);
    return {std::nullopt, {MtlsErrc::protocol_error, AuthErrc::none, "bad len"}};
  }
  frame::Bytes payload(len);
  if (auto err = impl_->io_exact(false, payload.data(), payload.size(), deadline);
      !err) {
    impl_->request_close(false);
    return {std::nullopt, std::move(err)};
  }
  return {std::move(payload), {}};
}

std::pair<std::optional<frame::Bytes>, MtlsError>
MtlsConnection::exchange_packet(std::span<const frame::Byte> request,
                                std::uint32_t timeout_ms) {
  if (!impl_) {
    return {std::nullopt, {MtlsErrc::closed, AuthErrc::none, "closed"}};
  }
  std::lock_guard<std::mutex> ex_lock(impl_->exchange_mutex_);
  if (auto err = send_packet(request, timeout_ms); !err) {
    return {std::nullopt, std::move(err)};
  }
  return recv_packet(timeout_ms);
}

void MtlsConnection::request_close(bool revoked) noexcept {
  if (impl_) impl_->request_close(revoked);
}

void MtlsConnection::close() noexcept {
  if (impl_) impl_->request_close(false);
  impl_.reset();
}

std::pair<std::shared_ptr<MtlsConnection>, MtlsError> MtlsClient::connect(
    const std::string& host, std::uint16_t port, const Config& config) {
  return connect(host, port, config,
                 service::system_now_unix_nanos() / 1'000'000'000ULL);
}

std::pair<std::shared_ptr<MtlsConnection>, MtlsError> MtlsClient::connect(
    const std::string& host, std::uint16_t port, const Config& config,
    std::uint64_t now_unix_seconds) {
  ensure_sigpipe_ignored();
  if (!valid(config.policy) || !version::valid(config.supported_versions) ||
      host.empty() || port == 0) {
    return {nullptr, {MtlsErrc::invalid_config, AuthErrc::invalid_policy, "bad config"}};
  }
  SslCtxPtr ctx(SSL_CTX_new(TLS_client_method()));
  std::string err_detail;
  if (!configure_common_tls13_ctx(ctx.get(), config.credentials, false, err_detail)) {
    return {nullptr, {MtlsErrc::invalid_config, AuthErrc::none, err_detail}};
  }
  SSL_CTX_sess_set_new_cb(ctx.get(), client_new_session_cb);
  const auto alpn_wire = build_alpn_wire_list(config.supported_versions);
  if (alpn_wire.empty() ||
      SSL_CTX_set_alpn_protos(ctx.get(), alpn_wire.data(),
                              static_cast<unsigned int>(alpn_wire.size())) != 0) {
    return {nullptr, {MtlsErrc::invalid_config, AuthErrc::none, "ALPN fail"}};
  }
  struct addrinfo hints{}, *res = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || !res) {
    return {nullptr, {MtlsErrc::io_error, AuthErrc::none, "getaddrinfo failed"}};
  }
  int sock_fd = -1;
  for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
    const int fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (fd < 0) continue;
    configure_socket_options(fd);
    if (!set_nonblocking_cloexec(fd)) { ::close(fd); continue; }
    if (::connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) { sock_fd = fd; break; }
    if (errno == EINPROGRESS) {
      std::atomic<bool> never_closed{false};
      if (wait_fd(fd, -1, POLLOUT, config.connect_timeout_ms, never_closed) == PollOutcome::ready) {
        int so_err = 0; socklen_t slen = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
          sock_fd = fd; break;
        }
      }
    }
    ::close(fd);
  }
  ::freeaddrinfo(res);
  if (sock_fd < 0) return {nullptr, {MtlsErrc::io_error, AuthErrc::none, "TCP connect failed"}};
  int wpipe[2]{-1, -1};
  if (!make_wakeup_pipe(wpipe)) {
    ::close(sock_fd);
    return {nullptr, {MtlsErrc::io_error, AuthErrc::none, "pipe failed"}};
  }
  SslPtr ssl(SSL_new(ctx.get()));
  if (!ssl || SSL_set_fd(ssl.get(), sock_fd) != 1) {
    ::close(wpipe[0]); ::close(wpipe[1]); ::close(sock_fd);
    return {nullptr, {MtlsErrc::tls_handshake_failed, AuthErrc::none, "SSL_new"}};
  }
  auto impl = std::make_shared<MtlsConnection::Impl>(
      sock_fd, std::move(ctx), std::move(ssl), wpipe[0], wpipe[1]);
  SSL_set_app_data(impl->ssl_.get(), &impl->tickets_received_);
  if (auto hs_err = run_ssl_handshake(impl->ssl_.get(), impl->sock_fd_, impl->wakeup_r_,
                                      false, config.connect_timeout_ms, impl->closed_);
      !hs_err) {
    return {nullptr, hs_err};
  }
  const auto evidence = extract_evidence(impl->ssl_.get(), impl->info_);
  impl->info_.tickets_received = impl->tickets_received_.load(std::memory_order_relaxed);
  if (impl->info_.cipher_name != "TLS_AES_256_GCM_SHA384" &&
      impl->info_.cipher_name != "TLS_CHACHA20_POLY1305_SHA256") {
    return {nullptr, {MtlsErrc::tls_handshake_failed, AuthErrc::none, "bad cipher"}};
  }
  const auto peer_range = evidence.negotiated_rpc_version
                              ? version::Range{*evidence.negotiated_rpc_version, *evidence.negotiated_rpc_version}
                              : config.supported_versions;
  const auto auth = authenticate_peer(evidence, config.policy, PeerPurpose::rpc_server,
                                      config.supported_versions, peer_range, now_unix_seconds);
  if (!auth) {
    return {nullptr, {MtlsErrc::auth_failed, auth.error.code, std::string(to_string(auth.error.code))}};
  }
  return {std::make_shared<MtlsConnection>(std::move(impl)), {}};
}

struct MtlsServer::ServerImpl {
  struct ActiveConn {
    std::shared_ptr<MtlsConnection> conn;
    std::jthread thread;
    std::atomic<bool> done{false};
    bool authenticated{false};
    std::array<std::uint8_t, 32> issuer_fingerprint{};
    std::vector<std::uint8_t> serial{};
  };

  ServerImpl(service::Server& server, Config cfg)
      : server_(server),
        config_(std::move(cfg)),
        gate_(server_, config_.policy, config_.expected_peer) {}

  ~ServerImpl() { stop(); }

  bool start() {
    ensure_sigpipe_ignored();
    if (running_.load(std::memory_order_acquire) || !valid(config_.policy)) {
      return false;
    }
    SslCtxPtr ctx(SSL_CTX_new(TLS_server_method()));
    std::string err_detail;
    if (!configure_common_tls13_ctx(ctx.get(), config_.credentials, true,
                                    err_detail)) {
      return false;
    }
    supported_versions_ = server_.supported_versions();
    SSL_CTX_set_alpn_select_cb(ctx.get(), server_alpn_select_cb,
                               &supported_versions_);

    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    const int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    configure_socket_options(fd);
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.bind_port);
    if (!set_nonblocking_cloexec(fd) ||
        ::inet_pton(AF_INET, config_.bind_host.c_str(), &addr.sin_addr) != 1 ||
        ::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(fd, 64) != 0) {
      ::close(fd);
      return false;
    }
    struct sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    int wpipe[2]{-1, -1};
    if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&bound), &blen) != 0 ||
        !make_wakeup_pipe(wpipe)) {
      ::close(fd);
      return false;
    }
    listen_fd_ = fd;
    listen_wakeup_r_ = wpipe[0];
    listen_wakeup_w_ = wpipe[1];
    port_.store(ntohs(bound.sin_port), std::memory_order_release);
    ctx_ = std::move(ctx);
    stop_flag_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    accept_thread_ = std::jthread([this](std::stop_token st) { accept_loop(st); });
    return true;
  }

  void stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) return;
    stop_flag_.store(true, std::memory_order_release);
    if (listen_wakeup_w_ >= 0) { const std::uint8_t b = 1; (void)::write(listen_wakeup_w_, &b, 1); }
    if (accept_thread_.joinable()) { accept_thread_.request_stop(); accept_thread_.join(); }
    std::vector<std::shared_ptr<ActiveConn>> snapshot;
    { std::lock_guard<std::mutex> lock(conns_mutex_); snapshot.swap(conns_); }
    for (auto& entry : snapshot) {
      if (entry->conn) entry->conn->request_close(false);
      if (entry->thread.joinable()) { entry->thread.request_stop(); entry->thread.join(); }
    }
    if (listen_fd_ >= 0) { ::close(listen_fd_); listen_fd_ = -1; }
    if (listen_wakeup_r_ >= 0) { ::close(listen_wakeup_r_); listen_wakeup_r_ = -1; }
    if (listen_wakeup_w_ >= 0) { ::close(listen_wakeup_w_); listen_wakeup_w_ = -1; }
    ctx_.reset();
    port_.store(0, std::memory_order_release);
  }

  std::uint64_t now_nanos() const noexcept {
    return config_.clock_unix_nanos ? config_.clock_unix_nanos() : service::system_now_unix_nanos();
  }

  void reap_finished_locked() {
    for (auto it = conns_.begin(); it != conns_.end();) {
      if ((*it)->done.load(std::memory_order_acquire)) {
        if ((*it)->thread.joinable()) (*it)->thread.join();
        it = conns_.erase(it);
      } else ++it;
    }
  }

  void accept_loop(std::stop_token st) {
    while (!st.stop_requested() && !stop_flag_.load(std::memory_order_acquire)) {
      struct pollfd fds[2]{{listen_fd_, POLLIN, 0}, {listen_wakeup_r_, POLLIN, 0}};
      const int rc = ::poll(fds, 2, 100);
      if (rc < 0) { if (errno == EINTR) continue; break; }
      if (stop_flag_.load(std::memory_order_acquire) || st.stop_requested() ||
          (fds[1].revents & POLLIN) != 0) break;
      if ((fds[0].revents & POLLIN) == 0) {
        std::lock_guard<std::mutex> lock(conns_mutex_);
        reap_finished_locked();
        continue;
      }
      while (true) {
        struct sockaddr_storage ss{};
        socklen_t slen = sizeof(ss);
        const int cfd = ::accept(listen_fd_, reinterpret_cast<struct sockaddr*>(&ss), &slen);
        if (cfd < 0) break;
        configure_socket_options(cfd);
        int wpipe[2]{-1, -1};
        if (!set_nonblocking_cloexec(cfd) || !make_wakeup_pipe(wpipe)) { ::close(cfd); continue; }
        SslPtr ssl(SSL_new(ctx_.get()));
        if (!ssl || SSL_set_fd(ssl.get(), cfd) != 1) {
          ::close(wpipe[0]); ::close(wpipe[1]); ::close(cfd); continue;
        }
        auto impl = std::make_shared<MtlsConnection::Impl>(
            cfd, nullptr, std::move(ssl), wpipe[0], wpipe[1]);
        auto entry = std::make_shared<ActiveConn>();
        entry->conn = std::make_shared<MtlsConnection>(impl);
        {
          std::lock_guard<std::mutex> lock(conns_mutex_);
          reap_finished_locked();
          conns_.push_back(entry);
        }
        entry->thread = std::jthread([this, entry, impl](std::stop_token cst) {
          serve_connection(std::move(entry), std::move(impl), cst);
        });
      }
    }
  }

  void serve_connection(std::shared_ptr<ActiveConn> entry,
                        std::shared_ptr<MtlsConnection::Impl> impl,
                        std::stop_token cst) {
    struct DoneGuard {
      ActiveConn& e;
      ~DoneGuard() { e.done.store(true, std::memory_order_release); }
    } done_guard{*entry};

    if (!run_ssl_handshake(impl->ssl_.get(), impl->sock_fd_, impl->wakeup_r_,
                           true, config_.io_timeout_ms, impl->closed_)) {
      handshake_failures_.fetch_add(1U, std::memory_order_relaxed);
      impl->request_close(false);
      return;
    }
    const auto evidence = extract_evidence(impl->ssl_.get(), impl->info_);
    if (impl->info_.cipher_name != "TLS_AES_256_GCM_SHA384" &&
        impl->info_.cipher_name != "TLS_CHACHA20_POLY1305_SHA256") {
      handshake_failures_.fetch_add(1U, std::memory_order_relaxed);
      impl->request_close(false);
      return;
    }
    const auto peer_range = evidence.negotiated_rpc_version
                                ? version::Range{*evidence.negotiated_rpc_version, *evidence.negotiated_rpc_version}
                                : version::Range{};
    auto accepted = gate_.accept(evidence, peer_range, now_nanos() / 1'000'000'000ULL);
    if (!accepted) {
      handshake_failures_.fetch_add(1U, std::memory_order_relaxed);
      impl->request_close(false);
      return;
    }
    {
      std::lock_guard<std::mutex> lock(conns_mutex_);
      entry->issuer_fingerprint = evidence.peer_certificate.issuer_fingerprint;
      entry->serial = evidence.peer_certificate.serial;
      entry->authenticated = true;
      const auto cur_pol = gate_.policy();
      for (const auto& fp : cur_pol.revoked_issuers) {
        if (platform::crypto::constant_time_equal(entry->issuer_fingerprint, fp)) {
          entry->conn->request_close(true);
          return;
        }
      }
      for (const auto& ser : cur_pol.revoked_serials) {
        if (!entry->serial.empty() && entry->serial.size() == ser.size() &&
            platform::crypto::constant_time_equal(entry->serial, ser)) {
          entry->conn->request_close(true);
          return;
        }
      }
    }
    while (!cst.stop_requested() && !stop_flag_.load(std::memory_order_acquire) &&
           entry->conn->is_open()) {
      auto [packet, recv_err] = entry->conn->recv_packet(config_.io_timeout_ms);
      if (!recv_err) {
        if (recv_err.code == MtlsErrc::timeout && entry->conn->is_open()) continue;
        break;
      }
      if (!packet) break;
      const auto wire_res = accepted.connection->dispatch(*packet, now_nanos(), cst);
      if (wire_res) {
        if (!entry->conn->send_packet(*wire_res.bytes, config_.io_timeout_ms)) break;
      } else if (wire_res.authentication_error.code != AuthErrc::none) {
        entry->conn->request_close(wire_res.authentication_error.code == AuthErrc::revoked_certificate);
        break;
      } else {
        const auto hdr = frame::decode_header(*packet, version::kSupported, server_.maximum_payload());
        if (!hdr) break;
        frame::Frame err_frame;
        err_frame.header = *hdr.header;
        err_frame.header.message_type = frame::MessageType::error;
        err_frame.header.flags = 0;
        err_frame.payload = {static_cast<frame::Byte>(wire_res.service_error.code)};
        err_frame.header.payload_length = 1;
        if (const auto enc = frame::encode(err_frame, server_.maximum_payload())) {
          (void)entry->conn->send_packet(*enc.bytes, config_.io_timeout_ms);
        }
      }
    }
    entry->conn->request_close(false);
  }

  std::size_t close_connections_for_issuer(
      const std::array<std::uint8_t, 32>& issuer_id) {
    gate_.revoke_issuer(issuer_id);
    std::lock_guard<std::mutex> lock(conns_mutex_);
    std::size_t closed_count = 0;
    for (auto& entry : conns_) {
      if (entry->authenticated && entry->conn && entry->conn->is_open() &&
          platform::crypto::constant_time_equal(entry->issuer_fingerprint,
                                                issuer_id)) {
        entry->conn->request_close(true);
        ++closed_count;
      }
    }
    return closed_count;
  }

  std::size_t close_connections_for_serial(
      std::span<const std::uint8_t> cert_serial) {
    gate_.revoke_serial(cert_serial);
    std::lock_guard<std::mutex> lock(conns_mutex_);
    std::size_t closed_count = 0;
    for (auto& entry : conns_) {
      if (entry->authenticated && entry->conn && entry->conn->is_open() &&
          !entry->serial.empty() && entry->serial.size() == cert_serial.size() &&
          platform::crypto::constant_time_equal(entry->serial, cert_serial)) {
        entry->conn->request_close(true);
        ++closed_count;
      }
    }
    return closed_count;
  }

  service::Server& server_;
  Config config_;
  ServerGate gate_;
  version::Range supported_versions_{version::kSupported};
  SslCtxPtr ctx_;
  int listen_fd_{-1};
  int listen_wakeup_r_{-1};
  int listen_wakeup_w_{-1};
  std::atomic<std::uint16_t> port_{0};
  std::atomic<bool> running_{false};
  std::atomic<bool> stop_flag_{false};
  std::atomic<std::uint64_t> handshake_failures_{0};
  std::jthread accept_thread_;
  std::mutex conns_mutex_;
  std::vector<std::shared_ptr<ActiveConn>> conns_;
};

MtlsServer::MtlsServer(service::Server& server, Config config)
    : impl_(std::make_unique<ServerImpl>(server, std::move(config))) {}
MtlsServer::~MtlsServer() = default;
bool MtlsServer::start() { return impl_->start(); }
void MtlsServer::stop() { impl_->stop(); }
std::uint16_t MtlsServer::port() const noexcept {
  return impl_->port_.load(std::memory_order_acquire);
}
bool MtlsServer::commit_policy(AuthenticationPolicy policy) {
  return impl_->gate_.commit_policy(std::move(policy));
}
AuthenticationPolicy MtlsServer::policy() const { return impl_->gate_.policy(); }
std::size_t MtlsServer::close_connections_for_issuer(
    const std::array<std::uint8_t, 32>& issuer_id) {
  return impl_->close_connections_for_issuer(issuer_id);
}
std::size_t MtlsServer::close_connections_for_serial(
    std::span<const std::uint8_t> cert_serial) {
  return impl_->close_connections_for_serial(cert_serial);
}
std::size_t MtlsServer::active_connections() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->conns_mutex_);
  std::size_t count = 0;
  for (const auto& entry : impl_->conns_) {
    if (entry->conn && entry->conn->is_open()) ++count;
  }
  return count;
}
std::uint64_t MtlsServer::handshake_failures() const noexcept {
  return impl_->handshake_failures_.load(std::memory_order_acquire);
}

}  // namespace harnessfs::rpc::tls
