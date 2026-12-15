#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"

#include <harnessfs/platform/crypto/types.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <iomanip>
#include <limits>
#include <locale>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <sstream>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace harnessfs::community::bootstrap {
namespace {

constexpr std::size_t kMaximumFrame = 16 * 1024;
constexpr std::size_t kConnectionBudgetBytes = 64 * 1024;
constexpr const char* kPinnedCiphers =
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
constexpr std::array<unsigned char, 2> kTlsAes256GcmSha384Id{0x13, 0x02};
constexpr std::array<unsigned char, 2> kTlsChacha20Poly1305Sha256Id{0x13, 0x03};

struct ContextDeleter { void operator()(SSL_CTX* v) const { SSL_CTX_free(v); } };
struct SessionDeleter { void operator()(SSL* v) const { SSL_free(v); } };
struct UniqueFdDeleter {
  void operator()(int* v) const {
    if (v != nullptr) { if (*v >= 0) ::close(*v); delete v; }
  }
};
using Context = std::unique_ptr<SSL_CTX, ContextDeleter>;
using Session = std::unique_ptr<SSL, SessionDeleter>;
using Descriptor = std::unique_ptr<int, UniqueFdDeleter>;

std::uint64_t steady_now_ns() noexcept {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
}

bool set_nonblocking_cloexec(int fd) noexcept {
  const int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return false;
  const int fdfl = ::fcntl(fd, F_GETFD, 0);
  if (fdfl < 0 || ::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) < 0) return false;
  const int one = 1;
  (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
  (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
  return true;
}

bool make_wakeup_pipe(int fds[2]) noexcept {
  if (::pipe(fds) != 0) { fds[0] = fds[1] = -1; return false; }
  if (!set_nonblocking_cloexec(fds[0]) || !set_nonblocking_cloexec(fds[1])) {
    ::close(fds[0]); ::close(fds[1]); fds[0] = fds[1] = -1; return false;
  }
  return true;
}

struct ClientPskContext { const TokenCredential* credential{nullptr}; };
struct ServerPskContext {
  const State* state{nullptr};
  std::uint64_t server_now_s{};
  std::string authenticated_identity;
  Errc reject_reason{Errc::token_unknown};
  bool client_hello_seen{false};
  bool offers_aes256_gcm_sha384{false};
  bool offers_chacha20_poly1305_sha256{false};
  std::vector<std::pair<std::string, std::size_t>> offered_psk_binders;
};

int client_hello_cb(SSL* ssl, int* /*al*/, void* /*arg*/) {
  auto* ctx = static_cast<ServerPskContext*>(SSL_get_app_data(ssl));
  if (!ctx) return SSL_CLIENT_HELLO_SUCCESS;
  ctx->client_hello_seen = true;
  ctx->offers_aes256_gcm_sha384 = false;
  ctx->offers_chacha20_poly1305_sha256 = false;
  ctx->offered_psk_binders.clear();
  const unsigned char* ciphers = nullptr;
  const std::size_t cipher_len = SSL_client_hello_get0_ciphers(ssl, &ciphers);
  for (std::size_t i = 0; ciphers != nullptr && i + 1 < cipher_len; i += 2) {
    if (ciphers[i] == kTlsAes256GcmSha384Id[0] && ciphers[i + 1] == kTlsAes256GcmSha384Id[1])
      ctx->offers_aes256_gcm_sha384 = true;
    else if (ciphers[i] == kTlsChacha20Poly1305Sha256Id[0] && ciphers[i + 1] == kTlsChacha20Poly1305Sha256Id[1])
      ctx->offers_chacha20_poly1305_sha256 = true;
  }
  const unsigned char* ext = nullptr;
  std::size_t ext_len = 0;
  if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_psk, &ext, &ext_len) == 1 && ext != nullptr && ext_len >= 4) {
    auto u16 = [&](std::size_t off) {
      return static_cast<std::size_t>((static_cast<unsigned>(ext[off]) << 8U) | ext[off + 1]);
    };
    const std::size_t ids_len = u16(0);
    if (2 + ids_len + 2 <= ext_len) {
      std::vector<std::string> ids;
      std::size_t pos = 2;
      while (pos + 2 <= 2 + ids_len) {
        const std::size_t id_len = u16(pos);
        pos += 2;
        if (pos + id_len + 4 > 2 + ids_len) { ids.clear(); break; }
        ids.emplace_back(reinterpret_cast<const char*>(ext + pos), id_len);
        pos += id_len + 4;
      }
      const std::size_t binders_len = u16(2 + ids_len);
      std::size_t bpos = 2 + ids_len + 2;
      if (pos == 2 + ids_len && bpos + binders_len == ext_len) {
        bool has32 = false, has48 = false;
        for (const auto& id : ids) {
          if (bpos >= ext_len) break;
          const std::size_t blen = ext[bpos++];
          if (bpos + blen > ext_len) break;
          ctx->offered_psk_binders.emplace_back(id, blen);
          if (blen == 32) has32 = true;
          else if (blen == 48) has48 = true;
          bpos += blen;
        }
        if (has32 && !has48 && ctx->offers_chacha20_poly1305_sha256)
          (void)SSL_set_ciphersuites(ssl, "TLS_CHACHA20_POLY1305_SHA256");
        else if (has48 && !has32 && ctx->offers_aes256_gcm_sha384)
          (void)SSL_set_ciphersuites(ssl, "TLS_AES_256_GCM_SHA384");
      }
    }
  }
  return SSL_CLIENT_HELLO_SUCCESS;
}

const SSL_CIPHER* pick_psk_cipher(SSL* ssl, const EVP_MD* md) {
  const bool is_srv = SSL_is_server(ssl) != 0;
  const auto* srv_ctx = is_srv ? static_cast<const ServerPskContext*>(SSL_get_app_data(ssl)) : nullptr;
  const STACK_OF(SSL_CIPHER)* offered = is_srv ? SSL_get_client_ciphers(ssl) : SSL_get_ciphers(ssl);
  for (const auto& cid : {kTlsAes256GcmSha384Id, kTlsChacha20Poly1305Sha256Id}) {
    const SSL_CIPHER* c = SSL_CIPHER_find(ssl, cid.data());
    if (c == nullptr || (md != nullptr && SSL_CIPHER_get_handshake_digest(c) != md)) continue;
    if (is_srv && srv_ctx != nullptr && srv_ctx->client_hello_seen) {
      if ((cid == kTlsAes256GcmSha384Id && srv_ctx->offers_aes256_gcm_sha384) ||
          (cid == kTlsChacha20Poly1305Sha256Id && srv_ctx->offers_chacha20_poly1305_sha256))
        return c;
      continue;
    }
    if (offered == nullptr) { if (!is_srv) return c; continue; }
    const std::uint32_t target_id = SSL_CIPHER_get_id(c);
    for (int i = 0; i < sk_SSL_CIPHER_num(offered); ++i) {
      if (SSL_CIPHER_get_id(sk_SSL_CIPHER_value(offered, i)) == target_id) return c;
    }
  }
  return nullptr;
}

SSL_SESSION* build_psk_session(SSL* ssl, const EVP_MD* md,
                               std::span<const unsigned char> key) {
  const SSL_CIPHER* cipher = pick_psk_cipher(ssl, md);
  if (cipher == nullptr) return nullptr;
  SSL_SESSION* s = SSL_SESSION_new();
  if (s == nullptr) return nullptr;
  if (SSL_SESSION_set_protocol_version(s, TLS1_3_VERSION) != 1 ||
      SSL_SESSION_set1_master_key(s, key.data(), key.size()) != 1 ||
      SSL_SESSION_set_cipher(s, cipher) != 1 ||
      SSL_SESSION_set_max_early_data(s, 0) != 1) {
    SSL_SESSION_free(s);
    return nullptr;
  }
  return s;
}

int psk_use_session_cb(SSL* ssl, const EVP_MD* md, const unsigned char** id,
                       std::size_t* idlen, SSL_SESSION** sess) {
  *sess = nullptr;
  const auto* ctx = static_cast<const ClientPskContext*>(SSL_get_app_data(ssl));
  if (!ctx || !ctx->credential || ctx->credential->id.empty()) return 0;
  if (pick_psk_cipher(ssl, md) == nullptr) return 1;
  SSL_SESSION* s = build_psk_session(ssl, md, ctx->credential->psk.span());
  if (s == nullptr) return 0;
  *id = reinterpret_cast<const unsigned char*>(ctx->credential->id.data());
  *idlen = ctx->credential->id.size();
  *sess = s;
  return 1;
}

int psk_find_session_cb(SSL* ssl, const unsigned char* identity,
                        std::size_t identity_len, SSL_SESSION** sess) {
  *sess = nullptr;
  auto* ctx = static_cast<ServerPskContext*>(SSL_get_app_data(ssl));
  if (!ctx || !ctx->state || !identity || identity_len == 0 || identity_len > 64)
    return 0;
  const std::string_view req_id(reinterpret_cast<const char*>(identity), identity_len);
  const auto tok = std::find_if(ctx->state->tokens.begin(), ctx->state->tokens.end(),
                                [&](const auto& r) { return r.id == req_id; });
  if (tok == ctx->state->tokens.end()) {
    ctx->reject_reason = Errc::token_unknown;
    return 0;
  }
  if (ctx->server_now_s == 0 || ctx->server_now_s >= tok->expires_at_unix_seconds) {
    ctx->reject_reason = Errc::token_expired;
    return 0;
  }
  if (tok->consumed) { ctx->reject_reason = Errc::token_consumed; return 0; }
  if (tok->psk_hex.empty()) { ctx->reject_reason = Errc::token_unknown; return 0; }
  if (tok->migration.has_value() &&
      tok->migration->roster_generation != ctx->state->roster_generation) {
    ctx->reject_reason = Errc::token_consumed;
    return 0;
  }
  auto psk = decode_psk_hex(tok->psk_hex);
  if (!psk) { ctx->reject_reason = Errc::token_unknown; return 0; }
  const EVP_MD* binder_md = nullptr;
  for (const auto& [oid, blen] : ctx->offered_psk_binders) {
    if (oid == req_id) {
      if (blen == 32) binder_md = EVP_sha256();
      else if (blen == 48) binder_md = EVP_sha384();
      else return 0;
      break;
    }
  }
  SSL_SESSION* s = build_psk_session(ssl, binder_md, psk->span());
  if (s == nullptr) return 0;
  ctx->authenticated_identity = std::string(req_id);
  *sess = s;
  return 1;
}

Context create_tls13_ctx(bool server) {
  Context res(SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()));
  if (!res ||
      SSL_CTX_set_min_proto_version(res.get(), TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_max_proto_version(res.get(), TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_ciphersuites(res.get(), kPinnedCiphers) != 1 ||
      SSL_CTX_set_max_early_data(res.get(), 0) != 1 ||
      SSL_CTX_set_num_tickets(res.get(), 0) != 1) {
    return {};
  }
  (void)SSL_CTX_set_session_cache_mode(res.get(), SSL_SESS_CACHE_OFF);
  (void)SSL_CTX_set_options(res.get(), SSL_OP_NO_TICKET);
  if (server) {
    SSL_CTX_set_client_hello_cb(res.get(), client_hello_cb, nullptr);
    SSL_CTX_set_psk_find_session_callback(res.get(), psk_find_session_cb);
  } else {
    SSL_CTX_set_psk_use_session_callback(res.get(), psk_use_session_cb);
  }
  return res;
}

bool wait_fd(int sock_fd, int wakeup_r, short events,
             std::chrono::steady_clock::time_point deadline,
             const std::atomic_bool& stop) noexcept {
  while (true) {
    if (stop.load(std::memory_order_acquire)) return false;
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return false;
    const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    const int wait_ms = static_cast<int>(std::clamp<long long>(rem_ms, 1LL, std::numeric_limits<int>::max()));
    pollfd fds[2]{{sock_fd, events, 0}, {wakeup_r, POLLIN, 0}};
    const int rc = ::poll(fds, wakeup_r >= 0 ? 2 : 1, wait_ms);
    if (rc < 0) { if (errno == EINTR) continue; return false; }
    if (rc == 0) return false;
    if (stop.load(std::memory_order_acquire) || (wakeup_r >= 0 && (fds[1].revents & POLLIN) != 0))
      return false;
    if ((fds[0].revents & (POLLERR | POLLNVAL)) != 0) return false;
    if ((fds[0].revents & (events | POLLHUP)) != 0) return true;
  }
}

bool poll_ssl_step(SSL* ssl, int rc, int sock_fd, int wakeup_r,
                   std::chrono::steady_clock::time_point deadline,
                   const std::atomic_bool& stop) noexcept {
  const int ssl_err = SSL_get_error(ssl, rc);
  if (ssl_err != SSL_ERROR_WANT_READ && ssl_err != SSL_ERROR_WANT_WRITE) return false;
  return wait_fd(sock_fd, wakeup_r, ssl_err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, deadline, stop);
}

bool run_ssl_handshake(SSL* ssl, int sock_fd, int wakeup_r, bool is_server,
                       std::chrono::steady_clock::time_point deadline,
                       const std::atomic_bool& stop) noexcept {
  while (true) {
    if (stop.load(std::memory_order_acquire)) return false;
    ERR_clear_error();
    const int rc = is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (rc == 1) return true;
    if (!poll_ssl_step(ssl, rc, sock_fd, wakeup_r, deadline, stop)) return false;
  }
}

bool verify_tls13_psk_session(SSL* ssl) noexcept {
  if (SSL_version(ssl) != TLS1_3_VERSION || SSL_session_reused(ssl) != 1) return false;
  const char* cipher = SSL_get_cipher_name(ssl);
  if (!cipher) return false;
  const std::string_view cname(cipher);
  return cname == "TLS_AES_256_GCM_SHA384" || cname == "TLS_CHACHA20_POLY1305_SHA256";
}

class SecureChannel final {
 public:
  SecureChannel(Descriptor descriptor, Session session, int wakeup_r,
                std::uint32_t io_timeout_ms, const std::atomic_bool& stop)
      : descriptor_(std::move(descriptor)), session_(std::move(session)),
        wakeup_r_(wakeup_r), io_timeout_ms_(io_timeout_ms), stop_(stop) {}

  [[nodiscard]] bool send(std::string_view frame) {
    if (frame.empty() || frame.size() > kMaximumFrame) return false;
    std::array<unsigned char, 4> hdr{
        static_cast<unsigned char>(frame.size() >> 24U),
        static_cast<unsigned char>(frame.size() >> 16U),
        static_cast<unsigned char>(frame.size() >> 8U),
        static_cast<unsigned char>(frame.size())};
    return io_loop(false, nullptr, hdr.data(), hdr.size()) &&
           io_loop(false, nullptr, frame.data(), frame.size());
  }

  [[nodiscard]] std::optional<std::string> receive() {
    std::array<unsigned char, 4> hdr{};
    if (!io_loop(true, hdr.data(), nullptr, hdr.size())) return std::nullopt;
    const auto sz = (static_cast<std::size_t>(hdr[0]) << 24U) |
                    (static_cast<std::size_t>(hdr[1]) << 16U) |
                    (static_cast<std::size_t>(hdr[2]) << 8U) | hdr[3];
    if (sz == 0 || sz > kMaximumFrame) return std::nullopt;
    std::string out(sz, '\0');
    return io_loop(true, out.data(), nullptr, out.size())
               ? std::optional{std::move(out)}
               : std::nullopt;
  }

  [[nodiscard]] bool tls13() const noexcept {
    return SSL_version(session_.get()) == TLS1_3_VERSION && SSL_session_reused(session_.get()) == 1;
  }

  ~SecureChannel() { if (session_) (void)SSL_shutdown(session_.get()); }

 private:
  bool io_loop(bool is_read, void* rbuf, const void* wbuf, std::size_t size) {
    auto* rbytes = static_cast<unsigned char*>(rbuf);
    const auto* wbytes = static_cast<const unsigned char*>(wbuf);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(io_timeout_ms_);
    std::size_t done = 0;
    while (done != size) {
      ERR_clear_error();
      const int n = is_read ? SSL_read(session_.get(), rbytes + done, static_cast<int>(size - done))
                            : SSL_write(session_.get(), wbytes + done, static_cast<int>(size - done));
      if (n > 0) { done += static_cast<std::size_t>(n); continue; }
      if (!poll_ssl_step(session_.get(), n, *descriptor_, wakeup_r_, deadline, stop_)) return false;
    }
    return true;
  }

  Descriptor descriptor_;
  Session session_;
  int wakeup_r_{-1};
  std::uint32_t io_timeout_ms_{5000};
  const std::atomic_bool& stop_;
};

std::optional<std::pair<std::string, std::string>> address_parts(std::string_view address) {
  if (address.empty() || address.size() > 512) return std::nullopt;
  const auto sep = address.rfind(':');
  std::string host = sep == std::string_view::npos ? std::string(address) : std::string(address.substr(0, sep));
  std::string port = sep == std::string_view::npos ? std::string("7420") : std::string(address.substr(sep + 1));
  if (host.empty() || port.empty() || port.size() > 5 ||
      !std::all_of(port.begin(), port.end(), [](char b) { return b >= '0' && b <= '9'; })) {
    return std::nullopt;
  }
  return std::pair{std::move(host), std::move(port)};
}

Descriptor connect_socket(std::string_view address, std::uint32_t timeout_ms) {
  const auto parts = address_parts(address);
  if (!parts) return {};
  addrinfo hints{}; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
  addrinfo* resolved = nullptr;
  if (::getaddrinfo(parts->first.c_str(), parts->second.c_str(), &hints, &resolved) != 0) return {};
  const std::atomic_bool never_stop{false};
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  Descriptor desc;
  for (auto* c = resolved; c != nullptr; c = c->ai_next) {
    const int fd = ::socket(c->ai_family, c->ai_socktype, c->ai_protocol);
    if (fd < 0) continue;
    if (!set_nonblocking_cloexec(fd)) { ::close(fd); continue; }
    if (::connect(fd, c->ai_addr, c->ai_addrlen) == 0) { desc.reset(new int(fd)); break; }
    if (errno == EINPROGRESS && wait_fd(fd, -1, POLLOUT, deadline, never_stop)) {
      int so_err = 0; socklen_t len = sizeof(so_err);
      if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
        desc.reset(new int(fd)); break;
      }
    }
    ::close(fd);
  }
  ::freeaddrinfo(resolved);
  return desc;
}

Descriptor listen_socket(std::string_view address, std::uint16_t& port_out) {
  port_out = 0;
  const auto parts = address_parts(address);
  if (!parts) return {};
  addrinfo hints{}; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_PASSIVE;
  addrinfo* resolved = nullptr;
  const char* host = parts->first == "*" ? nullptr : parts->first.c_str();
  if (::getaddrinfo(host, parts->second.c_str(), &hints, &resolved) != 0) return {};
  Descriptor desc;
  for (auto* c = resolved; c != nullptr; c = c->ai_next) {
    const int fd = ::socket(c->ai_family, c->ai_socktype, c->ai_protocol);
    if (fd < 0) continue;
    int enabled = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled));
    if (set_nonblocking_cloexec(fd) && ::bind(fd, c->ai_addr, c->ai_addrlen) == 0 && ::listen(fd, 64) == 0) {
      sockaddr_storage bound{}; socklen_t len = sizeof(bound);
      if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
        if (bound.ss_family == AF_INET) port_out = ntohs(reinterpret_cast<sockaddr_in*>(&bound)->sin_port);
        else if (bound.ss_family == AF_INET6) port_out = ntohs(reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
      }
      desc.reset(new int(fd)); break;
    }
    ::close(fd);
  }
  ::freeaddrinfo(resolved);
  return desc;
}

std::string request_frame(const EndpointRequest& r) {
  std::ostringstream o;
  o.imbue(std::locale::classic());
  o << "HFS_JOIN_REQUEST_V2\n" << static_cast<unsigned>(r.mode) << ' '
    << static_cast<unsigned>(r.join.operation) << ' ' << static_cast<unsigned>(r.join.target_role) << ' '
    << r.join.now_unix_seconds << ' ' << r.join.replaced_identity_fenced << ' '
    << std::quoted(r.join.target_identity) << ' ' << std::quoted(r.join.replaced_identity) << ' '
    << std::quoted(r.join.token) << ' ' << std::quoted(r.disk) << ' '
    << std::quoted(r.confirmation) << ' ' << (r.join.migration.has_value() ? 1 : 0);
  if (r.join.migration.has_value()) {
    o << ' ' << std::quoted(r.join.migration->migration_id) << ' '
      << r.join.migration->roster_generation << ' ' << r.join.migration->node_incarnation << ' '
      << r.join.migration->non_voter_only;
  }
  o << '\n';
  return o.str();
}

std::optional<EndpointRequest> parse_request(std::string_view frame) {
  std::istringstream in{std::string(frame)};
  in.imbue(std::locale::classic());
  std::string magic;
  unsigned mode = 0, op = 0, role = 0;
  int hm = 0;
  EndpointRequest res;
  if (!(in >> magic) || magic != "HFS_JOIN_REQUEST_V2" ||
      !(in >> mode >> op >> role >> res.join.now_unix_seconds >> res.join.replaced_identity_fenced >>
        std::quoted(res.join.target_identity) >> std::quoted(res.join.replaced_identity) >>
        std::quoted(res.join.token) >> std::quoted(res.disk) >> std::quoted(res.confirmation) >> hm) ||
      mode < 1 || mode > 2 || op < 1 || op > 5 || role < 1 || role > 3 || (hm != 0 && hm != 1) ||
      res.join.target_identity.empty() || res.join.target_identity.size() > 128 ||
      res.join.token.empty() || res.join.token.size() > 384 ||
      res.disk.empty() || res.disk.size() > 512 || res.confirmation.size() > 512) {
    return std::nullopt;
  }
  if (hm == 1) {
    MigrationGrantScope sc;
    if (!(in >> std::quoted(sc.migration_id) >> sc.roster_generation >> sc.node_incarnation >>
          sc.non_voter_only) || sc.migration_id.empty() || sc.migration_id.size() > 64) {
      return std::nullopt;
    }
    res.join.migration = std::move(sc);
  }
  in >> std::ws;
  if (!in.eof()) return std::nullopt;
  res.mode = static_cast<RpcMode>(mode);
  res.join.operation = static_cast<edition::Operation>(op);
  res.join.target_role = static_cast<edition::NodeRole>(role);
  return res;
}

std::string reply_frame(const EndpointReply& r) {
  std::ostringstream o;
  o.imbue(std::locale::classic());
  o << "HFS_JOIN_REPLY_V2\n" << static_cast<unsigned>(r.error.code) << ' '
    << std::quoted(r.cluster_id) << ' ' << std::quoted(r.error.detail) << ' ' << r.has_plan << ' '
    << std::quoted(r.plan_id) << ' ' << std::quoted(r.decision) << ' '
    << r.current_storage_nodes << ' ' << r.proposed_storage_nodes << ' '
    << r.topology_epoch << ' ' << r.total_nodes << ' ' << r.changed << ' '
    << r.token_consumed << ' ' << r.membership_committed << ' ' << r.devices_formatted << ' '
    << r.shard_placement_enabled << '\n';
  return o.str();
}

std::optional<EndpointReply> parse_reply(std::string_view frame) {
  std::istringstream in{std::string(frame)};
  in.imbue(std::locale::classic());
  std::string magic;
  unsigned err = 0;
  EndpointReply res;
  if (!(in >> magic) || magic != "HFS_JOIN_REPLY_V2" ||
      !(in >> err >> std::quoted(res.cluster_id) >> std::quoted(res.error.detail) >> res.has_plan >>
        std::quoted(res.plan_id) >> std::quoted(res.decision) >> res.current_storage_nodes >>
        res.proposed_storage_nodes >> res.topology_epoch >> res.total_nodes >> res.changed >>
        res.token_consumed >> res.membership_committed >> res.devices_formatted >>
        res.shard_placement_enabled) || err > static_cast<unsigned>(Errc::mutation_failed)) {
    return std::nullopt;
  }
  in >> std::ws;
  if (!in.eof()) return std::nullopt;
  res.error.code = static_cast<Errc>(err);
  return res;
}

class EndpointMutations final : public edition::MutationPort {
 public:
  EndpointMutations(FileStateStore& store, SecureChannel& channel,
                    const BootstrapHostPorts& ports, std::filesystem::path dir,
                    std::string disk, std::string cluster)
      : store_(store), channel_(channel), ports_(ports), directory_(std::move(dir)),
        disk_(std::move(disk)), cluster_(std::move(cluster)) {}

  bool raft_quorum_available(std::uint64_t epoch) const noexcept override {
    const auto state = store_.load();
    if (!state || state->topology_epoch != epoch || state->nodes.empty() || !ports_.raft_log)
      return false;
    const auto now_ns = ports_.clock_boottime_ns ? ports_.clock_boottime_ns() : steady_now_ns();
    if (!ports_.raft_log->verify_read_barrier(ports_.authority_scope, now_ns).ok()) return false;
    const auto prog = ports_.raft_log->current_progress(ports_.authority_scope);
    return prog && prog.value().lease_valid && prog.value().commit_index > 0;
  }

  bool commit_raft_membership(const edition::Proposal& p) override {
    if (!ports_.raft_log) return false;
    std::ostringstream payload;
    payload.imbue(std::locale::classic());
    payload << static_cast<unsigned>(p.operation) << ':' << p.topology_epoch << ':'
            << p.target_identity << ':' << static_cast<unsigned>(p.target_role);
    const std::string body = payload.str();
    platform::ports::RaftProposeRequest req;
    req.scope = ports_.authority_scope;
    req.session_epoch = p.topology_epoch;
    static std::atomic<std::uint64_t> next_seq{0};
    req.request_sequence = next_seq.fetch_add(1, std::memory_order_relaxed) + 1;
    req.opcode = 0x0010;
    req.body.assign(reinterpret_cast<const platform::ports::Byte*>(body.data()),
                    reinterpret_cast<const platform::ports::Byte*>(body.data() + body.size()));
    if (!ports_.raft_log->propose(req)) return false;
    stage_receipt("MEMBERSHIP", p);
    return true;
  }

  bool format_storage_devices(const edition::Proposal& p) override {
    std::ostringstream req;
    req.imbue(std::locale::classic());
    req << "HFS_FORMAT_REQUEST_V1\n" << std::quoted(disk_) << ' ' << std::quoted(cluster_) << '\n';
    if (!channel_.send(req.str())) return false;
    const auto frame = channel_.receive();
    if (!frame) return false;
    std::istringstream resp(*frame);
    resp.imbue(std::locale::classic());
    std::string magic, detail;
    bool formatted = false;
    if (!(resp >> magic >> formatted >> std::quoted(detail)) || magic != "HFS_FORMAT_REPLY_V1")
      return false;
    resp >> std::ws;
    if (!resp.eof() || !formatted) return false;
    stage_receipt("DEVICE", p);
    return true;
  }

  bool enable_shard_placement(const edition::Proposal& p) override {
    stage_receipt("PLACEMENT", p);
    return true;
  }

  void rollback() noexcept { staged_.clear(); }
  bool finalize_if_needed() { return staged_.empty() ? true : flush_staged(); }

 private:
  void stage_receipt(std::string_view stage, const edition::Proposal& p) {
    std::ostringstream line;
    line.imbue(std::locale::classic());
    line << stage << ' ' << p.topology_epoch << ' ' << std::quoted(p.target_identity) << '\n';
    staged_.push_back(line.str());
  }

  bool flush_staged() {
    auto dir = platform::wal::open_directory_nofollow(directory_, true);
    if (!dir) return false;
    auto lock = platform::wal::FileLock::acquire(
        dir.value().get(), "bootstrap.lock", platform::wal::LockMode::exclusive_blocking);
    if (!lock) return false;
    std::string existing;
    if (auto rd = platform::wal::openat_readonly_nofollow(dir.value().get(), "mutation.receipts")) {
      if (auto sz = platform::wal::regular_file_size(rd.value().get());
          sz && sz.value() > 0 && sz.value() <= 4 * 1024 * 1024) {
        existing.resize(static_cast<std::size_t>(sz.value()));
        if (!platform::wal::read_all(rd.value().get(), std::as_writable_bytes(std::span{existing})))
          return false;
      }
    }
    for (const auto& l : staged_) existing.append(l);
    const auto st = platform::wal::write_atomic_file(
        dir.value().get(), "mutation.receipts",
        std::as_bytes(std::span{existing.data(), existing.size()}), "mr");
    if (!st.ok()) return false;
    staged_.clear();
    return true;
  }

  FileStateStore& store_;
  SecureChannel& channel_;
  const BootstrapHostPorts& ports_;
  std::filesystem::path directory_;
  std::string disk_;
  std::string cluster_;
  std::vector<std::string> staged_;
};

std::string format_reply(bool ok, std::string_view detail) {
  std::ostringstream o;
  o.imbue(std::locale::classic());
  o << "HFS_FORMAT_REPLY_V1\n" << ok << ' ' << std::quoted(detail) << '\n';
  return o.str();
}

bool perform_format(std::string_view frame, const EndpointRequest& req,
                    SecureChannel& ch, DeviceFormatterPort* fmt) {
  std::istringstream in{std::string(frame)};
  in.imbue(std::locale::classic());
  std::string magic, disk, cluster;
  if (!(in >> magic >> std::quoted(disk) >> std::quoted(cluster)) || magic != "HFS_FORMAT_REQUEST_V1")
    return false;
  in >> std::ws;
  if (!in.eof() || disk != req.disk || cluster.empty() || cluster.size() > 128)
    return ch.send(format_reply(false, "server device request mismatch"));
  if (!fmt) return ch.send(format_reply(false, "device formatter port unavailable"));
  const auto res = fmt->format_and_promote(disk, cluster);
  return ch.send(format_reply(res.code == Errc::none,
                              res.code == Errc::none ? std::string_view("checksummed device reopened SERVING")
                                                     : std::string_view(res.detail)));
}

edition::SafetyProof compute_safety_proof(const EndpointRequest& req, const SecureChannel& ch,
                                          std::string_view auth_id, const BootstrapHostPorts& ports) {
  edition::SafetyProof proof;
  proof.mutual_tls_authenticated = ch.tls13() && !auth_id.empty();
  bool ctrl_ok = false;
  platform::cluster::ClusterStatus cs{};
  if (ports.control_client) {
    if (auto st = ports.control_client->status(); st) { cs = st.value(); ctrl_ok = true; }
  }
  proof.checksum_policy_preserved = ctrl_ok && !cs.policy.empty() &&
      (!cs.cold_layout.empty() || !cs.hot_layout.empty());
  bool quorum_ok = false;
  if (ports.raft_log) {
    const auto ns = ports.clock_boottime_ns ? ports.clock_boottime_ns() : steady_now_ns();
    const auto bar = ports.raft_log->verify_read_barrier(ports.authority_scope, ns);
    const auto prog = ports.raft_log->current_progress(ports.authority_scope);
    quorum_ok = bar.ok() && prog && prog.value().lease_valid && prog.value().commit_index > 0;
  }
  proof.fencing_current = quorum_ok &&
      (req.join.operation != edition::Operation::replace || req.join.replaced_identity_fenced);
  const bool budget_ok = ports.budget_port != nullptr &&
      ports.budget_port->memory_budget().reserved_bytes() <= ports.budget_port->memory_budget().limit_bytes();
  proof.repair_reserve_preserved = ctrl_ok && !cs.self_healing && budget_ok;
  proof.backup_recovery_preserved = ctrl_ok && cs.writable &&
      cs.phase == platform::cluster::ClusterPhase::serving &&
      cs.healthy_nodes > 0 && cs.healthy_nodes == cs.total_nodes &&
      cs.total_voters > 0 && cs.healthy_voters == cs.total_voters;
  proof.plan_first_confirmation = req.mode == RpcMode::apply && !req.confirmation.empty();
  return proof;
}

EndpointReply handle_request(const EndpointRequest& req, SecureChannel& ch,
                             std::string_view auth_id, const std::filesystem::path& state_dir,
                             const BootstrapHostPorts& ports, std::uint64_t server_now_s) {
  EndpointReply reply;
  const auto cred = token_credential(req.join.token);
  if (!cred || cred.value->id != auth_id) {
    reply.error = {Errc::token_unknown, "request token does not bind authenticated TLS peer"};
    return reply;
  }
  FileStateStore store(state_dir / "bootstrap");
  const auto initial = store.load();
  if (!initial) { reply.error = {Errc::state_unavailable, "bootstrap state is unavailable"}; return reply; }
  EndpointMutations mutations(store, ch, ports, state_dir / "bootstrap", req.disk, initial->cluster_id);
  reply.cluster_id = initial->cluster_id;
  ClockFn clock = [server_now_s]() { return server_now_s; };
  RollbackFn rollback = [&mutations]() { mutations.rollback(); };
  const edition::DecisionEngine decisions;
  Service service(store, decisions, mutations, clock, rollback);
  DirectRpc rpc(service);
  EndpointRequest effective = req;
  effective.join.now_unix_seconds = server_now_s;
  const auto safety = compute_safety_proof(effective, ch, auth_id, ports);
  const auto resp = rpc.handle({effective.mode, effective.join, effective.confirmation}, safety);
  if (resp.changed) (void)mutations.finalize_if_needed();
  else mutations.rollback();
  reply.error = resp.error;
  reply.has_plan = resp.plan.has_value();
  if (resp.plan) {
    reply.plan_id = resp.plan->id;
    reply.decision = resp.plan->admission.decision.stable_code();
    reply.current_storage_nodes = resp.plan->admission.decision.current_storage_nodes;
    reply.proposed_storage_nodes = resp.plan->admission.decision.proposed_storage_nodes;
  }
  reply.changed = resp.changed;
  reply.token_consumed = resp.token_consumed;
  reply.membership_committed = resp.apply.membership_committed;
  reply.devices_formatted = resp.apply.devices_formatted;
  reply.shard_placement_enabled = resp.apply.shard_placement_enabled;
  if (const auto completed = store.load()) {
    reply.cluster_id = completed->cluster_id;
    reply.topology_epoch = completed->topology_epoch;
    reply.total_nodes = static_cast<std::uint32_t>(completed->nodes.size());
  }
  return reply;
}

void cleanse_state_tokens(std::optional<State>& st) noexcept {
  if (!st) return;
  for (auto& t : st->tokens) {
    if (!t.psk_hex.empty()) {
      platform::crypto::cleanse_memory(t.psk_hex.data(), t.psk_hex.size());
      t.psk_hex.clear();
    }
  }
}

void serve_connection(int accepted, int wakeup_r, const ServerConfig& cfg,
                      SSL_CTX* tls_ctx, std::mutex& state_mutex, const std::atomic_bool& stop,
                      std::chrono::steady_clock::time_point handshake_deadline) {
  Descriptor descriptor(new int(accepted));
  if (!set_nonblocking_cloexec(accepted)) return;
  std::optional<State> auth_state;
  std::uint64_t server_now_s = 0;
  {
    std::lock_guard<std::mutex> lock(state_mutex);
    auth_state = FileStateStore(cfg.state_directory / "bootstrap").load();
    server_now_s = cfg.ports.clock_unix_seconds ? cfg.ports.clock_unix_seconds() : system_unix_seconds();
  }
  if (!auth_state) return;
  struct AuthCleanse { std::optional<State>& s; ~AuthCleanse() { cleanse_state_tokens(s); } } auth_cleanse{auth_state};
  Session session(SSL_new(tls_ctx));
  if (!session || SSL_set_fd(session.get(), accepted) != 1) return;
  ServerPskContext psk_ctx{};
  psk_ctx.state = &*auth_state;
  psk_ctx.server_now_s = server_now_s;
  SSL_set_app_data(session.get(), &psk_ctx);
  const bool ok = run_ssl_handshake(session.get(), accepted, wakeup_r, true, handshake_deadline, stop);
  SSL_set_app_data(session.get(), nullptr);
  cleanse_state_tokens(auth_state);
  if (!ok) {
    if (psk_ctx.reject_reason == Errc::token_expired) {
      std::lock_guard<std::mutex> lock(state_mutex);
      FileStateStore store(cfg.state_directory / "bootstrap");
      scrub_expired_tokens(store, server_now_s);
    }
    return;
  }
  if (psk_ctx.authenticated_identity.empty() || !verify_tls13_psk_session(session.get())) return;
  SecureChannel ch(std::move(descriptor), std::move(session), wakeup_r, cfg.io_timeout_ms, stop);
  auto req = ch.receive();
  if (!req) return;
  auto parsed = parse_request(*req);
  platform::crypto::cleanse_memory(req->data(), req->size());
  req->clear();
  EndpointReply reply;
  if (!parsed) {
    reply.error = {Errc::invalid_request, "malformed bounded join RPC"};
  } else {
    struct ReqCleanse {
      std::string& t;
      ~ReqCleanse() { platform::crypto::cleanse_memory(t.data(), t.size()); t.clear(); }
    } req_cleanse{parsed->join.token};
    std::lock_guard<std::mutex> lock(state_mutex);
    const std::uint64_t now_s = cfg.ports.clock_unix_seconds ? cfg.ports.clock_unix_seconds() : system_unix_seconds();
    reply = handle_request(*parsed, ch, psk_ctx.authenticated_identity, cfg.state_directory, cfg.ports, now_s);
  }
  (void)ch.send(reply_frame(reply));
}

std::atomic<DeviceFormatterPort*>& default_formatter_slot() noexcept {
  static std::atomic<DeviceFormatterPort*> slot{nullptr};
  return slot;
}

}  // namespace

void set_default_device_formatter(DeviceFormatterPort* formatter) noexcept {
  default_formatter_slot().store(formatter, std::memory_order_release);
}
DeviceFormatterPort* default_device_formatter() noexcept {
  return default_formatter_slot().load(std::memory_order_acquire);
}

struct BootstrapServer::Impl {
  explicit Impl(ServerConfig cfg) : config(std::move(cfg)) {
    if (config.max_workers == 0) config.max_workers = 1;
    if (config.max_pending == 0) config.max_pending = 1;
    if (config.handshake_timeout_ms == 0) config.handshake_timeout_ms = 3000;
    if (config.io_timeout_ms == 0) config.io_timeout_ms = 5000;
  }
  ~Impl() { stop(); }

  bool start() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex);
    if (running_.load(std::memory_order_acquire)) return false;
    tls_context = create_tls13_ctx(true);
    std::uint16_t port = 0;
    listener = listen_socket(config.address, port);
    int wpipe[2]{-1, -1};
    if (!tls_context || !listener || !make_wakeup_pipe(wpipe)) {
      listener.reset(); tls_context.reset();
      for (int fd : wpipe) if (fd >= 0) ::close(fd);
      return false;
    }
    {
      std::lock_guard<std::mutex> lock(queue_mutex);
      wakeup_pipe[0] = wpipe[0]; wakeup_pipe[1] = wpipe[1];
      stop_.store(false, std::memory_order_release);
    }
    bound_port_.store(port, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    for (std::size_t i = 0; i != config.max_workers; ++i) workers.emplace_back([this] { worker_loop(); });
    accept_thread = std::thread([this] { accept_loop(); });
    return true;
  }

  void stop() noexcept {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex);
    {
      std::lock_guard<std::mutex> lock(queue_mutex);
      stop_.store(true, std::memory_order_release);
      if (wakeup_pipe[1] >= 0) { const char b = 1; (void)::write(wakeup_pipe[1], &b, 1); }
    }
    cv.notify_all();
    if (accept_thread.joinable()) accept_thread.join();
    for (auto& w : workers) if (w.joinable()) w.join();
    workers.clear();
    {
      std::lock_guard<std::mutex> lock(queue_mutex);
      while (!pending_fds.empty()) {
        ::close(pending_fds.front().fd); pending_fds.pop_front(); release_conn_budget();
      }
      close_wakeup();
    }
    listener.reset(); tls_context.reset();
    running_.store(false, std::memory_order_release);
  }

  void close_wakeup() noexcept {
    for (int& fd : wakeup_pipe) if (fd >= 0) { ::close(fd); fd = -1; }
  }
  bool try_reserve_conn_budget() noexcept {
    return !config.ports.budget_port ||
           config.ports.budget_port->memory_budget().try_reserve_bytes(kConnectionBudgetBytes).ok();
  }
  void release_conn_budget() noexcept {
    if (config.ports.budget_port)
      config.ports.budget_port->memory_budget().release_bytes(kConnectionBudgetBytes);
  }

  struct PendingConn { int fd{-1}; std::chrono::steady_clock::time_point deadline; };

  void enqueue_ready(PendingConn conn) {
    { std::lock_guard<std::mutex> lock(queue_mutex); pending_fds.push_back(conn); }
    cv.notify_one();
  }

  void accept_loop() {
    std::vector<PendingConn> pre;
    auto close_pre = [&](int fd) { ::close(fd); release_conn_budget(); };
    auto try_promote = [&](PendingConn c) -> int {
      char b = 0;
      const ssize_t pk = ::recv(c.fd, &b, 1, MSG_PEEK);
      if (pk > 0) { enqueue_ready(c); return 1; }
      if (pk == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) { close_pre(c.fd); return -1; }
      return 0;
    };
    while (!stop_.load(std::memory_order_acquire)) {
      const auto now = std::chrono::steady_clock::now();
      int poll_ms = 100;
      for (std::size_t i = 0; i < pre.size();) {
        if (now >= pre[i].deadline) { close_pre(pre[i].fd); pre[i] = pre.back(); pre.pop_back(); continue; }
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(pre[i].deadline - now).count();
        poll_ms = std::min(poll_ms, static_cast<int>(std::max(1LL, rem)));
        ++i;
      }
      std::vector<pollfd> fds{{*listener, POLLIN, 0}, {wakeup_pipe[0], POLLIN, 0}};
      for (const auto& c : pre) fds.push_back({c.fd, POLLIN, 0});
      const int rc = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), poll_ms);
      if (rc < 0) { if (errno == EINTR) continue; break; }
      if (stop_.load(std::memory_order_acquire) || (fds[1].revents & POLLIN) != 0) break;
      const auto after = std::chrono::steady_clock::now();
      std::vector<PendingConn> next_pre;
      for (std::size_t i = 0; i < pre.size(); ++i) {
        const short rev = fds[2 + i].revents;
        if ((rev & (POLLERR | POLLNVAL)) != 0) { close_pre(pre[i].fd); continue; }
        if ((rev & POLLIN) != 0) { if (try_promote(pre[i]) != 0) continue; }
        else if ((rev & POLLHUP) != 0) { close_pre(pre[i].fd); continue; }
        if (after >= pre[i].deadline) close_pre(pre[i].fd);
        else next_pre.push_back(pre[i]);
      }
      pre.swap(next_pre);
      if ((fds[0].revents & POLLIN) == 0) continue;
      while (!stop_.load(std::memory_order_acquire)) {
        const int accepted = ::accept(*listener, nullptr, nullptr);
        if (accepted < 0) break;
        if (!set_nonblocking_cloexec(accepted)) { ::close(accepted); continue; }
        bool admitted = false;
        {
          std::lock_guard<std::mutex> lock(queue_mutex);
          admitted = (pending_fds.size() + pre.size() < config.max_pending) && try_reserve_conn_budget();
        }
        if (!admitted) { overload_rejections_.fetch_add(1, std::memory_order_relaxed); ::close(accepted); continue; }
        const PendingConn conn{accepted, std::chrono::steady_clock::now() + std::chrono::milliseconds(config.handshake_timeout_ms)};
        if (try_promote(conn) == 0) pre.push_back(conn);
      }
    }
    for (const auto& c : pre) close_pre(c.fd);
  }

  void worker_loop() {
    while (true) {
      PendingConn conn{};
      int wake_r = -1;
      {
        std::unique_lock<std::mutex> lock(queue_mutex);
        cv.wait(lock, [this] { return stop_.load(std::memory_order_acquire) || !pending_fds.empty(); });
        if (stop_.load(std::memory_order_acquire) && pending_fds.empty()) return;
        conn = pending_fds.front();
        pending_fds.pop_front();
        wake_r = wakeup_pipe[0];
      }
      serve_connection(conn.fd, wake_r, config, tls_context.get(), state_mutex, stop_, conn.deadline);
      release_conn_budget();
    }
  }

  ServerConfig config;
  Context tls_context;
  Descriptor listener;
  int wakeup_pipe[2]{-1, -1};
  std::atomic_bool stop_{false};
  std::atomic_bool running_{false};
  std::atomic<std::uint16_t> bound_port_{0};
  std::atomic<std::uint64_t> overload_rejections_{0};
  std::mutex lifecycle_mutex, queue_mutex, state_mutex;
  std::condition_variable cv;
  std::deque<PendingConn> pending_fds;
  std::thread accept_thread;
  std::vector<std::thread> workers;
};

BootstrapServer::BootstrapServer(ServerConfig cfg) : impl_(std::make_unique<Impl>(std::move(cfg))) {}
BootstrapServer::~BootstrapServer() = default;
bool BootstrapServer::start() { return impl_->start(); }
void BootstrapServer::stop() noexcept { impl_->stop(); }
bool BootstrapServer::running() const noexcept { return impl_->running_.load(std::memory_order_acquire); }
std::uint16_t BootstrapServer::bound_port() const noexcept { return impl_->bound_port_.load(std::memory_order_acquire); }
std::uint64_t BootstrapServer::overload_rejections() const noexcept {
  return impl_->overload_rejections_.load(std::memory_order_relaxed);
}

Result<EndpointReply> call_endpoint(const EndpointRequest& request, DeviceFormatterPort* formatter) {
  if (!formatter) formatter = default_device_formatter();
  const auto cred = token_credential(request.join.token);
  if (!cred) return {std::nullopt, cred.error};
  auto desc = connect_socket(request.address, request.connect_timeout_ms);
  auto tls_ctx = create_tls13_ctx(false);
  if (!desc || !tls_ctx)
    return {std::nullopt, {Errc::state_unavailable, "authenticated endpoint unavailable"}};
  Session session(SSL_new(tls_ctx.get()));
  if (!session || SSL_set_fd(session.get(), *desc) != 1)
    return {std::nullopt, {Errc::state_unavailable, "TLS client initialization failed"}};
  ClientPskContext client_ctx{&*cred.value};
  SSL_set_app_data(session.get(), &client_ctx);
  const std::atomic_bool never_stop{false};
  const auto hs_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(request.handshake_timeout_ms);
  const bool ok = run_ssl_handshake(session.get(), *desc, -1, false, hs_deadline, never_stop);
  SSL_set_app_data(session.get(), nullptr);
  if (!ok || !verify_tls13_psk_session(session.get()))
    return {std::nullopt, {Errc::token_unknown, "mutual TLS token authentication failed"}};
  SecureChannel ch(std::move(desc), std::move(session), -1, 5000, never_stop);
  std::string req_frame = request_frame(request);
  const bool sent = ch.send(req_frame);
  platform::crypto::cleanse_memory(req_frame.data(), req_frame.size());
  req_frame.clear();
  if (!sent)
    return {std::nullopt, {Errc::state_unavailable, "join RPC request failed"}};
  while (true) {
    auto frame = ch.receive();
    if (!frame) return {std::nullopt, {Errc::state_unavailable, "join RPC response failed"}};
    if (frame->starts_with("HFS_FORMAT_REQUEST_V1\n")) {
      if (!perform_format(*frame, request, ch, formatter))
        return {std::nullopt, {Errc::mutation_failed, "remote device stage failed"}};
      continue;
    }
    auto reply = parse_reply(*frame);
    if (!reply) return {std::nullopt, {Errc::invalid_request, "malformed bounded join RPC reply"}};
    return {std::move(*reply), {}};
  }
}

void serve_endpoint(std::string address, std::filesystem::path state_directory,
                    const std::atomic_bool& stop, BootstrapHostPorts ports) noexcept {
  try {
    ServerConfig cfg{std::move(address), std::move(state_directory), 8, 32, 3000, 5000, std::move(ports)};
    BootstrapServer server(std::move(cfg));
    if (!server.start()) return;
    while (!stop.load(std::memory_order_acquire)) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    server.stop();
  } catch (...) {
  }
}

}  // namespace harnessfs::community::bootstrap
