#include <harnessfs/git/gateway/smart_http_gateway.hpp>

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <set>
#include <sstream>
#include <utility>

namespace harnessfs::git::gateway {
namespace {

inline constexpr Byte kAnnotatedTagKvPrefix0x47 = 0x47U;
inline constexpr std::uint32_t kCfVersionRefsId = 4U;

template <auto Fn>
struct SslObjDeleter {
  template <class T>
  void operator()(T* ptr) const noexcept {
    if (ptr != nullptr) Fn(ptr);
  }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, SslObjDeleter<EVP_PKEY_free>>;
using X509Ptr = std::unique_ptr<X509, SslObjDeleter<X509_free>>;
using X509ExtPtr =
    std::unique_ptr<X509_EXTENSION, SslObjDeleter<X509_EXTENSION_free>>;
using SslCtxPtr = std::unique_ptr<SSL_CTX, SslObjDeleter<SSL_CTX_free>>;
using SslPtr = std::unique_ptr<SSL, SslObjDeleter<SSL_free>>;

void ignore_sigpipe_once() noexcept {
  static std::once_flag once;
  std::call_once(once, []() { std::signal(SIGPIPE, SIG_IGN); });
}

[[nodiscard]] std::string lower_ascii(std::string_view sv) {
  std::string s;
  s.reserve(sv.size());
  for (const unsigned char c : sv) {
    s.push_back(static_cast<char>(std::tolower(c)));
  }
  return s;
}

[[nodiscard]] std::string_view trim_ws(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
    sv.remove_prefix(1U);
  }
  while (!sv.empty() &&
         (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r')) {
    sv.remove_suffix(1U);
  }
  return sv;
}

[[nodiscard]] Bytes make_tag_kv_key_0x47(const Uuid& repo_id,
                                         std::string_view ref_name) {
  Bytes k;
  k.reserve(1U + repo_id.size() + ref_name.size());
  k.push_back(kAnnotatedTagKvPrefix0x47);
  k.insert(k.end(), repo_id.begin(), repo_id.end());
  k.insert(k.end(), reinterpret_cast<const Byte*>(ref_name.data()),
           reinterpret_cast<const Byte*>(ref_name.data()) + ref_name.size());
  return k;
}

[[nodiscard]] std::optional<std::string> decode_base64_str(
    std::string_view b64) {
  auto val = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  std::string out;
  int buf = 0;
  int bits = 0;
  for (const unsigned char c : b64) {
    if (c == '=') break;
    const int v = val(c);
    if (v < 0) return std::nullopt;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((buf >> bits) & 0xFF));
    }
  }
  return out;
}

[[nodiscard]] std::optional<Bytes> gunzip_bounded(std::span<const Byte> gz,
                                                  std::size_t max_bytes) {
  z_stream zs{};
  if (::inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) return std::nullopt;
  zs.next_in = const_cast<Bytef*>(gz.data());
  zs.avail_in = static_cast<uInt>(gz.size());

  Bytes out;
  std::array<Byte, 16384> chunk{};
  int rc = Z_OK;
  while (rc == Z_OK) {
    zs.next_out = chunk.data();
    zs.avail_out = static_cast<uInt>(chunk.size());
    rc = ::inflate(&zs, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END) {
      ::inflateEnd(&zs);
      return std::nullopt;
    }
    const std::size_t have = chunk.size() - zs.avail_out;
    if (have > max_bytes - out.size()) {
      ::inflateEnd(&zs);
      return std::nullopt;
    }
    out.insert(out.end(), chunk.data(), chunk.data() + have);
  }
  ::inflateEnd(&zs);
  return out;
}

[[nodiscard]] bool add_x509_ext(X509* issuer,
                                X509* subject,
                                int nid,
                                const char* val) {
  X509V3_CTX v3ctx;
  X509V3_set_ctx_nodb(&v3ctx);
  X509V3_set_ctx(&v3ctx, issuer, subject, nullptr, nullptr, 0);
  X509ExtPtr ext(
      X509V3_EXT_conf_nid(nullptr, &v3ctx, nid, const_cast<char*>(val)));
  if (!ext) return false;
  return X509_add_ext(subject, ext.get(), -1) == 1;
}

struct GeneratedCertPair {
  EvpPkeyPtr pkey;
  X509Ptr cert;
};

[[nodiscard]] std::optional<GeneratedCertPair> generate_ecdsa_x509(
    std::string_view cn,
    std::uint64_t serial,
    bool is_ca,
    X509* issuer_cert,
    EVP_PKEY* issuer_key) {
  EvpPkeyPtr pkey(EVP_EC_gen("P-256"));
  if (!pkey) return std::nullopt;
  X509Ptr cert(X509_new());
  if (!cert) return std::nullopt;
  if (X509_set_version(cert.get(), 2L) != 1) return std::nullopt;
  if (ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert.get()), serial) != 1) {
    return std::nullopt;
  }
  if (!X509_gmtime_adj(X509_getm_notBefore(cert.get()), -300L) ||
      !X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400L)) {
    return std::nullopt;
  }
  if (X509_set_pubkey(cert.get(), pkey.get()) != 1) return std::nullopt;

  X509_NAME* subj = X509_get_subject_name(cert.get());
  const std::string cn_s(cn);
  if (X509_NAME_add_entry_by_txt(
          subj, "CN", MBSTRING_ASC,
          reinterpret_cast<const unsigned char*>(cn_s.c_str()), -1, -1,
          0) != 1) {
    return std::nullopt;
  }
  X509* eff_issuer = (issuer_cert != nullptr) ? issuer_cert : cert.get();
  EVP_PKEY* eff_key = (issuer_key != nullptr) ? issuer_key : pkey.get();
  if (X509_set_issuer_name(cert.get(), X509_get_subject_name(eff_issuer)) != 1) {
    return std::nullopt;
  }

  if (is_ca) {
    if (!add_x509_ext(eff_issuer, cert.get(), NID_basic_constraints,
                      "critical,CA:TRUE") ||
        !add_x509_ext(eff_issuer, cert.get(), NID_key_usage,
                      "critical,keyCertSign,cRLSign")) {
      return std::nullopt;
    }
  } else {
    if (!add_x509_ext(eff_issuer, cert.get(), NID_basic_constraints,
                      "critical,CA:FALSE") ||
        !add_x509_ext(eff_issuer, cert.get(), NID_key_usage,
                      "critical,digitalSignature") ||
        !add_x509_ext(eff_issuer, cert.get(), NID_subject_alt_name,
                      "IP:127.0.0.1,DNS:localhost")) {
      return std::nullopt;
    }
  }

  if (X509_sign(cert.get(), eff_key, EVP_sha256()) <= 0) return std::nullopt;
  return GeneratedCertPair{std::move(pkey), std::move(cert)};
}

[[nodiscard]] std::optional<Digest256> compute_x509_spki_sha256(X509* cert) {
  if (cert == nullptr) return std::nullopt;
  X509_PUBKEY* pub = X509_get_X509_PUBKEY(cert);
  if (pub == nullptr) return std::nullopt;
  unsigned char* der = nullptr;
  const int len = i2d_X509_PUBKEY(pub, &der);
  if (len <= 0 || der == nullptr) return std::nullopt;
  const auto res = platform::crypto::sha256(
      std::span<const Byte>(der, static_cast<std::size_t>(len)));
  OPENSSL_free(der);
  if (!res) return std::nullopt;
  return res.value();
}

// Strict external HTTPS ALPN selector: ONLY selects "http/1.1" and rejects
// internal cluster RPC ALPNs ("harnessfs-rpc/*") with a fatal TLS alert!
int external_https_alpn_select_cb(SSL*,
                                  const unsigned char** out,
                                  unsigned char* outlen,
                                  const unsigned char* in,
                                  unsigned int inlen,
                                  void*) {
  unsigned int pos = 0U;
  while (pos < inlen) {
    const unsigned int plen = in[pos];
    if (plen == 0U || pos + 1U + plen > inlen) {
      return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    const std::string_view proto(
        reinterpret_cast<const char*>(in + pos + 1U), plen);
    if (proto == "http/1.1") {
      *out = in + pos + 1U;
      *outlen = static_cast<unsigned char>(plen);
      return SSL_TLSEXT_ERR_OK;
    }
    pos += 1U + plen;
  }
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

class GatewayLoopbackStorage final : public platform::ports::StorageTargetPort {
 public:
  GatewayLoopbackStorage() {
    seed_.fill(0x6BU);
    pubkey_ = platform::crypto::ed25519_from_seed(seed_).value().public_key;
  }
  platform::ports::Status stage_shard(
      const platform::ports::StageShardRequest&) override {
    return platform::ports::Status::success();
  }
  platform::ports::Result<platform::ports::SealedShardInfo> seal_shard(
      const platform::ports::StageShardRequest& req) override {
    std::lock_guard<std::mutex> lock(mu_);
    format::DurableReceiptV2 r;
    r.cluster_uuid = req.cluster_uuid;
    r.object_id = req.key.content_id;
    r.data_generation = req.key.generation;
    r.extent_index = req.key.extent_index;
    r.layout_epoch = req.layout_epoch;
    r.storage_node_uuid = req.target.node_uuid;
    r.device_uuid = req.target.device_uuid;
    r.shard_index = req.header.shard_index;
    r.k = req.header.k;
    r.m = req.header.m;
    r.payload_length = req.header.payload_length;
    r.payload_blake3 = req.header.payload_blake3;
    r.seal_sequence = ++seq_;
    r.signer_key_epoch = 1ULL;
    const auto sr = format::sign_receipt_v2(r, seed_).value();
    return platform::ports::Result<platform::ports::SealedShardInfo>::success(
        {req.target, r.seal_sequence, sr});
  }
  platform::ports::Status verify_receipt(
      const format::DurableReceiptV2& r) const override {
    return format::verify_receipt_v2_signature(r, pubkey_)
               ? platform::ports::Status::success()
               : platform::ports::Status::failure(
                     platform::ports::PortErrc::corrupt_data, "bad receipt");
  }
  platform::ports::Result<platform::ports::ReadShardResult> read_shard(
      const platform::ports::ReadShardRequest&) const override {
    return platform::ports::Result<platform::ports::ReadShardResult>::failure(
        platform::ports::PortErrc::not_found);
  }
  platform::ports::Status publish_locator(
      const platform::ports::LocatorRecord&) override {
    return platform::ports::Status::success();
  }
  platform::ports::Result<platform::ports::LocatorRecord> lookup_locator(
      const platform::ports::StorageObjectKey&) const override {
    return platform::ports::Result<platform::ports::LocatorRecord>::failure(
        platform::ports::PortErrc::not_found);
  }
  platform::ports::Status erase(
      const platform::ports::EraseProofRequest&) override {
    return platform::ports::Status::success();
  }
  platform::ports::Status forget_segment(std::uint64_t) override {
    return platform::ports::Status::success();
  }

 private:
  mutable std::mutex mu_;
  std::array<Byte, 32> seed_{};
  platform::crypto::Ed25519PublicKey pubkey_{};
  std::uint64_t seq_{0ULL};
};

class GatewayLoopbackAuthority final
    : public platform::ports::w6::CertifiedAuthorityPort {
 public:
  explicit GatewayLoopbackAuthority(
      publication::RepositoryTxnStateMachine& sm) noexcept
      : sm_(sm) {}

  platform::ports::w6::AuthorityGroupKind authority_group_kind()
      const noexcept override {
    return platform::ports::w6::AuthorityGroupKind::sharded_namespace;
  }
  std::uint16_t configured_voter_count(
      const AuthorityScope&) const noexcept override {
    return 3U;
  }
  platform::ports::Result<platform::ports::w6::CertifiedRootTxnCommitResult>
  propose_certified_root_txn(
      const AuthorityScope& scope,
      const format::w6::CertifiedRootTxnEntryV22& entry) override {
    std::lock_guard<std::mutex> lock(mu_);
    const auto idx = next_idx_ + 1ULL;
    auto applied = sm_.apply_certified_root_txn(scope, idx, 1ULL, entry);
    if (!applied) {
      return platform::ports::Result<
          platform::ports::w6::CertifiedRootTxnCommitResult>::failure(
          applied.error());
    }
    next_idx_ = idx;
    auto dec = publication::decode_committed_txn_result(
        applied.value().response_payload);
    if (!dec) {
      return platform::ports::Result<
          platform::ports::w6::CertifiedRootTxnCommitResult>::failure(
          platform::ports::PortErrc::corrupt_data, dec.error().detail);
    }
    return platform::ports::Result<
        platform::ports::w6::CertifiedRootTxnCommitResult>::success(
        std::move(dec.value()));
  }
  platform::ports::Result<platform::ports::RaftProposeResult> propose(
      const platform::ports::RaftProposeRequest& req) override {
    std::lock_guard<std::mutex> lock(mu_);
    format::RaftCommandV2 cmd;
    cmd.cluster_uuid = req.scope.cluster_uuid;
    cmd.client_uuid = req.client_uuid;
    cmd.session_epoch = req.session_epoch;
    cmd.request_sequence = req.request_sequence;
    cmd.opcode = req.opcode;
    cmd.required_features = req.required_features;
    cmd.body = req.body;
    const auto idx = next_idx_ + 1ULL;
    auto applied = sm_.apply_committed({req.scope, idx, 1ULL, cmd});
    if (!applied) {
      return platform::ports::Result<
          platform::ports::RaftProposeResult>::failure(applied.error());
    }
    next_idx_ = idx;
    return platform::ports::Result<platform::ports::RaftProposeResult>::success(
        {idx, 1ULL, std::move(applied.value().response_payload)});
  }
  platform::ports::Status verify_read_barrier(const AuthorityScope&,
                                              std::uint64_t) const override {
    return platform::ports::Status::success();
  }
  platform::ports::Status verify_quorum_proof(
      const platform::ports::QuorumProof&, std::uint64_t) const override {
    return platform::ports::Status::success();
  }
  bool is_leader(const AuthorityScope&) const noexcept override { return true; }
  platform::ports::Result<platform::ports::RaftProgressSnapshot>
  current_progress(const AuthorityScope& s) const override {
    return platform::ports::Result<platform::ports::RaftProgressSnapshot>::
        success({s, platform::ports::RaftRole::leader, 1ULL, next_idx_,
                 next_idx_, 1ULL, true});
  }
  platform::ports::RaftLogIndex last_applied_index(
      const AuthorityScope&) const noexcept override {
    return next_idx_;
  }
  platform::ports::Result<platform::ports::RaftLogIndex> submit_trust_command(
      const AuthorityScope&, std::span<const Byte>) override {
    return platform::ports::Result<platform::ports::RaftLogIndex>::failure(
        platform::ports::PortErrc::unsupported_feature);
  }
  platform::ports::Result<platform::ports::RaftLogIndex> submit_joint_config(
      const AuthorityScope&, std::span<const Byte>) override {
    return platform::ports::Result<platform::ports::RaftLogIndex>::failure(
        platform::ports::PortErrc::unsupported_feature);
  }
  platform::ports::Result<format::QuorumCertV21> certify_quorum_cert(
      const AuthorityScope&, const format::QuorumCertV21& c) override {
    return platform::ports::Result<format::QuorumCertV21>::success(c);
  }
  platform::ports::Result<std::uint64_t> propose_feature_activation_cas(
      const AuthorityScope&,
      const format::w6::Wave6FeatureActivationCasV22&) override {
    return platform::ports::Result<std::uint64_t>::failure(
        platform::ports::PortErrc::unsupported_feature);
  }
  platform::ports::Result<platform::ports::RaftProposeResult>
  propose_cell_move_commit(
      const AuthorityScope&,
      const format::w6::ProductTransitionPlanV22&,
      const platform::ports::w6::DestinationReadyCertV22&) override {
    return platform::ports::Result<platform::ports::RaftProposeResult>::failure(
        platform::ports::PortErrc::unsupported_feature);
  }
  platform::ports::Result<format::QuorumCertV21> certify_purpose_barrier(
      const AuthorityScope&,
      format::QuorumPurposeTag,
      const Digest256&) override {
    return platform::ports::Result<format::QuorumCertV21>::failure(
        platform::ports::PortErrc::unsupported_feature);
  }
  platform::ports::Status verify_cross_cell_gc_barrier(
      const platform::ports::w6::CrossCellGcVectorWatermark&,
      std::uint64_t) const override {
    return platform::ports::Status::success();
  }

 private:
  std::mutex mu_;
  publication::RepositoryTxnStateMachine& sm_;
  std::uint64_t next_idx_{0ULL};
};

struct ByteStreamIo {
  std::function<ssize_t(Byte*, std::size_t)> read_fn;
  std::function<bool(const Byte*, std::size_t)> write_all_fn;
};

[[nodiscard]] bool write_all_fd(int fd, const Byte* p, std::size_t n) noexcept {
  std::size_t off = 0U;
  while (off < n) {
    const ssize_t w = ::send(fd, p + off, n - off, 0);
    if (w <= 0) return false;
    off += static_cast<std::size_t>(w);
  }
  return true;
}

[[nodiscard]] bool write_all_ssl(SSL* ssl,
                                 const Byte* p,
                                 std::size_t n) noexcept {
  std::size_t off = 0U;
  while (off < n) {
    const int chunk =
        static_cast<int>(std::min<std::size_t>(n - off, 16384U));
    const int w = SSL_write(ssl, p + off, chunk);
    if (w <= 0) return false;
    off += static_cast<std::size_t>(w);
  }
  return true;
}

[[nodiscard]] std::optional<SmartHttpRequest> read_http11_request(
    const ByteStreamIo& io, std::size_t max_body_bytes) {
  static constexpr std::size_t kMaxHeaderBytes = 65536U;
  Bytes raw;
  raw.reserve(4096U);
  std::size_t hdr_end = std::string::npos;

  std::array<Byte, 4096> buf{};
  while (raw.size() < kMaxHeaderBytes) {
    const std::string_view sv(reinterpret_cast<const char*>(raw.data()),
                              raw.size());
    const std::size_t pos = sv.find("\r\n\r\n");
    if (pos != std::string_view::npos) {
      hdr_end = pos;
      break;
    }
    const ssize_t r = io.read_fn(buf.data(), buf.size());
    if (r <= 0) return std::nullopt;
    raw.insert(raw.end(), buf.data(), buf.data() + static_cast<std::size_t>(r));
  }
  if (hdr_end == std::string::npos) return std::nullopt;

  SmartHttpRequest req;
  const std::string_view hdr_block(reinterpret_cast<const char*>(raw.data()),
                                   hdr_end);
  const std::size_t first_crlf = hdr_block.find("\r\n");
  const std::string_view req_line =
      (first_crlf == std::string_view::npos) ? hdr_block
                                             : hdr_block.substr(0U, first_crlf);
  const std::size_t sp1 = req_line.find(' ');
  if (sp1 == std::string_view::npos) return std::nullopt;
  const std::size_t sp2 = req_line.find(' ', sp1 + 1U);
  if (sp2 == std::string_view::npos) return std::nullopt;
  req.method = std::string(req_line.substr(0U, sp1));
  req.target_path_and_query =
      std::string(req_line.substr(sp1 + 1U, sp2 - (sp1 + 1U)));

  std::size_t hpos =
      (first_crlf == std::string_view::npos) ? hdr_block.size() : first_crlf + 2U;
  while (hpos < hdr_block.size()) {
    const std::size_t nl = hdr_block.find("\r\n", hpos);
    const std::string_view hline =
        (nl == std::string_view::npos) ? hdr_block.substr(hpos)
                                       : hdr_block.substr(hpos, nl - hpos);
    hpos = (nl == std::string_view::npos) ? hdr_block.size() : nl + 2U;
    const std::size_t col = hline.find(':');
    if (col == std::string_view::npos || col == 0U) continue;
    req.headers[lower_ascii(trim_ws(hline.substr(0U, col)))] =
        std::string(trim_ws(hline.substr(col + 1U)));
  }

  if (const auto exp_it = req.headers.find("expect");
      exp_it != req.headers.end() &&
      lower_ascii(exp_it->second).find("100-continue") != std::string::npos) {
    static constexpr std::string_view k100 = "HTTP/1.1 100 Continue\r\n\r\n";
    if (!io.write_all_fn(reinterpret_cast<const Byte*>(k100.data()),
                         k100.size())) {
      return std::nullopt;
    }
  }

  Bytes leftover(raw.begin() + static_cast<std::ptrdiff_t>(hdr_end + 4U),
                 raw.end());
  std::size_t lcursor = 0U;

  auto pull_more = [&]() -> bool {
    const ssize_t r = io.read_fn(buf.data(), buf.size());
    if (r <= 0) return false;
    leftover.insert(leftover.end(), buf.data(),
                    buf.data() + static_cast<std::size_t>(r));
    return true;
  };

  bool is_chunked = false;
  if (const auto te = req.headers.find("transfer-encoding");
      te != req.headers.end() &&
      lower_ascii(te->second).find("chunked") != std::string::npos) {
    is_chunked = true;
  }

  Bytes raw_body;
  if (is_chunked) {
    for (;;) {
      std::size_t line_crlf = std::string::npos;
      for (;;) {
        const std::string_view lsv(
            reinterpret_cast<const char*>(leftover.data() + lcursor),
            leftover.size() - lcursor);
        const std::size_t p = lsv.find("\r\n");
        if (p != std::string_view::npos) {
          line_crlf = lcursor + p;
          break;
        }
        if (leftover.size() - lcursor > 128U || !pull_more()) {
          return std::nullopt;
        }
      }
      std::string_view csz_sv(
          reinterpret_cast<const char*>(leftover.data() + lcursor),
          line_crlf - lcursor);
      const std::size_t semi = csz_sv.find(';');
      if (semi != std::string_view::npos) csz_sv = csz_sv.substr(0U, semi);
      csz_sv = trim_ws(csz_sv);
      std::size_t chunk_len = 0U;
      const auto [ptr, ec] = std::from_chars(
          csz_sv.data(), csz_sv.data() + csz_sv.size(), chunk_len, 16);
      if (ec != std::errc{} || ptr != csz_sv.data() + csz_sv.size()) {
        return std::nullopt;
      }
      lcursor = line_crlf + 2U;
      if (chunk_len > max_body_bytes - raw_body.size()) return std::nullopt;
      while (leftover.size() - lcursor < chunk_len + 2U) {
        if (!pull_more()) return std::nullopt;
      }
      if (leftover[lcursor + chunk_len] != '\r' ||
          leftover[lcursor + chunk_len + 1U] != '\n') {
        return std::nullopt;
      }
      if (chunk_len == 0U) {
        break;
      }
      raw_body.insert(
          raw_body.end(),
          leftover.begin() + static_cast<std::ptrdiff_t>(lcursor),
          leftover.begin() + static_cast<std::ptrdiff_t>(lcursor + chunk_len));
      lcursor += chunk_len + 2U;
    }
  } else if (const auto cl = req.headers.find("content-length");
             cl != req.headers.end()) {
    std::size_t content_len = 0U;
    const std::string_view cl_sv = trim_ws(cl->second);
    const auto [ptr, ec] = std::from_chars(
        cl_sv.data(), cl_sv.data() + cl_sv.size(), content_len, 10);
    if (ec != std::errc{} || ptr != cl_sv.data() + cl_sv.size() ||
        content_len > max_body_bytes) {
      return std::nullopt;
    }
    while (leftover.size() - lcursor < content_len) {
      if (!pull_more()) return std::nullopt;
    }
    raw_body.assign(
        leftover.begin() + static_cast<std::ptrdiff_t>(lcursor),
        leftover.begin() + static_cast<std::ptrdiff_t>(lcursor + content_len));
  }

  if (const auto ce = req.headers.find("content-encoding");
      ce != req.headers.end() && lower_ascii(ce->second) == "gzip") {
    auto unz = gunzip_bounded(raw_body, max_body_bytes);
    if (!unz.has_value()) return std::nullopt;
    req.body = std::move(*unz);
  } else {
    req.body = std::move(raw_body);
  }
  return req;
}

[[nodiscard]] Bytes serialize_http11_response(const SmartHttpResponse& resp) {
  std::ostringstream hdr;
  hdr << "HTTP/1.1 " << resp.status_code << " " << resp.reason_phrase << "\r\n";
  for (const auto& [k, v] : resp.headers) {
    hdr << k << ": " << v << "\r\n";
  }
  hdr << "Content-Length: " << resp.body.size() << "\r\n"
      << "Connection: close\r\n\r\n";
  const std::string hs = hdr.str();
  Bytes out;
  out.reserve(hs.size() + resp.body.size());
  out.insert(out.end(), reinterpret_cast<const Byte*>(hs.data()),
             reinterpret_cast<const Byte*>(hs.data()) + hs.size());
  out.insert(out.end(), resp.body.begin(), resp.body.end());
  return out;
}

}  // namespace

struct GatewayRepositoryRouter::RepoInstance {
  Uuid repository_id{};
  AuthorityScope authority_scope{};
  Digest256 policy_root{};
  Digest256 security_root{};
  bool expose_readonly_sha256{true};

  ingest::QuarantineAdmissionTracker qtracker{};
  ingest::QuarantinedRepositoryCasStore cas_store{};
  publication::RepositoryTxnStateMachine state_machine;
  GatewayLoopbackStorage storage_port{};
  GatewayLoopbackAuthority raft_port;
  publication::PublicationCoordinatorV2 pub_coordinator;
  receive::ReceivePolicyRegistry policy_reg{};
  receive::ReceivePackService receive_service;

  pack::NativeRepositoryPackSource pack_source{};
  pack::BoundedPackBudgetController budget_ctrl{};
  pack::SecurityPartitionedBitmapRegistry bitmap_reg{};
  pack::SecurityPartitionedPackCache pack_cache{
      32ULL * 1024ULL * 1024ULL, 8ULL * 1024ULL * 1024ULL, &budget_ctrl};
  fetch::FetchRepositoryCatalog catalog_sha1{};
  fetch::FetchRepositoryCatalog catalog_sha256{};
  fetch::InMemoryOpenPinGcCoordinator pin_coord{};

  std::set<std::string> synced_refs{};
  std::atomic<std::uint64_t> next_seq{1ULL};
  std::mutex op_mu{};

  RepoInstance(ExternalDeveloperAuthRegistry& auth,
               const Uuid& repo_id,
               const AuthorityScope& scope,
               const Digest256& pol_root,
               const Digest256& sec_root,
               bool expose_sha256)
      : repository_id(repo_id),
        authority_scope(scope),
        policy_root(pol_root),
        security_root(sec_root),
        expose_readonly_sha256(expose_sha256),
        state_machine(scope, pol_root, sec_root),
        raft_port(state_machine),
        pub_coordinator(auth,
                        storage_port,
                        state_machine,
                        raft_port,
                        cas_store.trees(),
                        cas_store.commits()),
        receive_service(qtracker,
                        cas_store,
                        state_machine,
                        pub_coordinator,
                        policy_reg) {}
};

GatewayRepositoryRouter::GatewayRepositoryRouter(
    ExternalDeveloperAuthRegistry& auth_registry)
    : auth_(auth_registry) {}

GatewayRepositoryRouter::~GatewayRepositoryRouter() = default;

bool GatewayRepositoryRouter::register_repository(
    std::string_view canonical_repo_path,
    const Uuid& repository_id,
    const AuthorityScope& authority_scope,
    const Digest256& initial_policy_root,
    const Digest256& initial_security_root,
    bool expose_readonly_sha256) {
  if (canonical_repo_path.empty() || canonical_repo_path.front() != '/' ||
      canonical_repo_path.starts_with("/sha256/")) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  const std::string key(canonical_repo_path);
  if (repos_.find(key) != repos_.end()) return false;
  repos_.emplace(
      key, std::make_shared<RepoInstance>(
               auth_, repository_id, authority_scope, initial_policy_root,
               initial_security_root, expose_readonly_sha256));
  return true;
}

void GatewayRepositoryRouter::grant_developer_access(
    std::string_view canonical_repo_path,
    const Digest256& principal_id,
    bool can_read,
    bool can_push) {
  std::shared_ptr<RepoInstance> inst;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = repos_.find(std::string(canonical_repo_path));
    if (it == repos_.end()) return;
    inst = it->second;
  }
  std::lock_guard<std::mutex> op_lock(inst->op_mu);
  inst->cas_store.grant_repository_access(principal_id, inst->authority_scope,
                                          inst->repository_id, can_read,
                                          can_push);
  if (can_read) {
    inst->catalog_sha1.grant_repository_read(
        inst->repository_id, inst->authority_scope, principal_id);
    inst->catalog_sha256.grant_repository_read(
        inst->repository_id, inst->authority_scope, principal_id);
  }
}

receive::ReceivePolicyRegistry* GatewayRepositoryRouter::policy_registry(
    std::string_view canonical_repo_path) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = repos_.find(std::string(canonical_repo_path));
  return (it == repos_.end()) ? nullptr : &it->second->policy_reg;
}

void GatewayRepositoryRouter::sync_instance_locked(RepoInstance& inst) {
  const auto live_refs = inst.state_machine.list_refs(inst.repository_id);
  std::set<Digest256> seen_commits;
  std::set<Digest256> seen_dirs;
  std::deque<Digest256> commit_q;

  for (const auto& lr : live_refs) {
    if (seen_commits.insert(lr.commit_id).second) {
      commit_q.push_back(lr.commit_id);
    }
    const std::string rname(reinterpret_cast<const char*>(lr.ref_name.data()),
                            lr.ref_name.size());
    if (const auto tkv = inst.state_machine.get_projected_kv(
            kCfVersionRefsId, make_tag_kv_key_0x47(inst.repository_id, rname));
        tkv.has_value() && tkv->size() == 32U) {
      Digest256 tid{};
      std::copy_n(tkv->begin(), 32U, tid.begin());
      for (int depth = 0; depth < 16; ++depth) {
        const auto env = inst.cas_store.envelopes().find(tid);
        if (!env.has_value()) break;
        (void)inst.pack_source.envelopes().ingest_raw_tag(env->original_alg,
                                                          env->raw_body);
        if (const auto tb = inst.cas_store.bindings().find_by_native(
                oid::GitObjectKind::tag, tid);
            tb.has_value()) {
          (void)inst.pack_source.bindings().register_binding(*tb);
        }
        const auto pt = oid::parse_git_tag_body(env->original_alg, env->raw_body);
        if (!pt || pt.value().target_kind != oid::GitObjectKind::tag) break;
        const auto nb =
            inst.cas_store.bindings().find_by_git_oid(pt.value().target_oid);
        if (!nb.has_value()) break;
        tid = nb->native_id;
      }
    }
  }

  while (!commit_q.empty()) {
    const Digest256 cid = commit_q.front();
    commit_q.pop_front();
    const auto cr = inst.cas_store.commits().get_commit(cid);
    if (!cr) continue;
    const auto& rec = cr.value();

    if (rec.imported_git_envelope.has_value()) {
      if (const auto env =
              inst.cas_store.envelopes().find(*rec.imported_git_envelope);
          env.has_value()) {
        (void)inst.pack_source.envelopes().ingest_raw_commit(env->original_alg,
                                                             env->raw_body);
      }
    }
    if (const auto cb = inst.cas_store.bindings().find_by_native(
            oid::GitObjectKind::commit, cid);
        cb.has_value()) {
      (void)inst.pack_source.bindings().register_binding(*cb);
    }

    std::deque<Digest256> dir_q;
    if (seen_dirs.insert(rec.tree_root).second) dir_q.push_back(rec.tree_root);
    while (!dir_q.empty()) {
      const Digest256 did = dir_q.front();
      dir_q.pop_front();
      if (const auto nodes =
              inst.cas_store.trees().export_reachable_nodes(did, false);
          nodes) {
        for (const auto& n : nodes.value()) {
          (void)inst.pack_source.trees().ingest_node(n);
        }
      }
      if (const auto trb = inst.cas_store.bindings().find_by_native(
              oid::GitObjectKind::tree, did);
          trb.has_value()) {
        (void)inst.pack_source.bindings().register_binding(*trb);
      }
      if (const auto ents = inst.cas_store.trees().list_entries(did); ents) {
        for (const auto& ev : ents.value()) {
          if (ev.entry_kind == format::w6::HfdtEntryKind::dir) {
            if (seen_dirs.insert(ev.target_digest).second) {
              dir_q.push_back(ev.target_digest);
            }
          } else if (ev.entry_kind != format::w6::HfdtEntryKind::gitlink) {
            if (auto b = inst.cas_store.find_blob_payload(ev.target_digest);
                b.has_value()) {
              inst.pack_source.put_blob(ev.target_digest, std::move(*b));
            } else {
              inst.pack_source.put_blob(ev.target_digest, Bytes{});
            }
            if (const auto bb = inst.cas_store.bindings().find_by_native(
                    oid::GitObjectKind::blob, ev.target_digest);
                bb.has_value()) {
              (void)inst.pack_source.bindings().register_binding(*bb);
            }
          }
        }
      }
    }

    (void)inst.pack_source.commits().ingest_commit(rec, false);
    for (const auto& p : rec.parents) {
      if (seen_commits.insert(p).second) commit_q.push_back(p);
    }
  }

  std::set<std::string> current_names;
  std::optional<std::pair<std::string, oid::GitObjectBindingV2>> default_branch;

  for (const auto& lr : live_refs) {
    const std::string rname(reinterpret_cast<const char*>(lr.ref_name.data()),
                            lr.ref_name.size());
    const auto cb = inst.cas_store.bindings().find_by_native(
        oid::GitObjectKind::commit, lr.commit_id);
    if (!cb.has_value()) continue;

    std::optional<oid::GitObjectBindingV2> tag_bnd;
    if (const auto tkv = inst.state_machine.get_projected_kv(
            kCfVersionRefsId, make_tag_kv_key_0x47(inst.repository_id, rname));
        tkv.has_value() && tkv->size() == 32U) {
      Digest256 tid{};
      std::copy_n(tkv->begin(), 32U, tid.begin());
      tag_bnd =
          inst.cas_store.bindings().find_by_native(oid::GitObjectKind::tag, tid);
    }

    auto build_rec = [&](format::w6::GitOidAlg alg) -> fetch::RepositoryRefRecord {
      fetch::RepositoryRefRecord rr;
      rr.ref_name = rname;
      if (tag_bnd.has_value()) {
        rr.target_oid = tag_bnd->oid_for(alg);
        rr.target_kind = oid::GitObjectKind::tag;
        rr.peeled_oid = cb->oid_for(alg);
      } else {
        rr.target_oid = cb->oid_for(alg);
        rr.target_kind = oid::GitObjectKind::commit;
      }
      return rr;
    };

    inst.catalog_sha1.upsert_ref(inst.repository_id,
                                 build_rec(format::w6::GitOidAlg::sha1));
    inst.catalog_sha256.upsert_ref(inst.repository_id,
                                   build_rec(format::w6::GitOidAlg::sha256));
    current_names.insert(rname);

    if (rname.starts_with("refs/heads/")) {
      if (!default_branch.has_value() || rname == "refs/heads/main") {
        default_branch = {rname, *cb};
      }
    }
  }

  if (default_branch.has_value()) {
    fetch::RepositoryRefRecord head1;
    head1.ref_name = "HEAD";
    head1.target_oid = default_branch->second.oid_for(format::w6::GitOidAlg::sha1);
    head1.target_kind = oid::GitObjectKind::commit;
    head1.symref_target = default_branch->first;
    inst.catalog_sha1.upsert_ref(inst.repository_id, std::move(head1));

    fetch::RepositoryRefRecord head2;
    head2.ref_name = "HEAD";
    head2.target_oid =
        default_branch->second.oid_for(format::w6::GitOidAlg::sha256);
    head2.target_kind = oid::GitObjectKind::commit;
    head2.symref_target = default_branch->first;
    inst.catalog_sha256.upsert_ref(inst.repository_id, std::move(head2));
    current_names.insert("HEAD");
  }

  for (const auto& prev : inst.synced_refs) {
    if (current_names.find(prev) == current_names.end()) {
      inst.catalog_sha1.delete_ref(inst.repository_id, prev);
      inst.catalog_sha256.delete_ref(inst.repository_id, prev);
    }
  }
  inst.synced_refs = std::move(current_names);
}

void GatewayRepositoryRouter::sync_repository_to_fetch_plane(
    std::string_view canonical_repo_path) {
  std::shared_ptr<RepoInstance> inst;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = repos_.find(std::string(canonical_repo_path));
    if (it == repos_.end()) return;
    inst = it->second;
  }
  std::lock_guard<std::mutex> op_lock(inst->op_mu);
  sync_instance_locked(*inst);
}

std::optional<GatewayRepositoryRouter::ResolvedEndpoint>
GatewayRepositoryRouter::resolve_endpoint(
    std::string_view request_repo_path) const {
  bool sha256_mode = false;
  std::string base(request_repo_path);
  if (base.starts_with("/sha256/")) {
    sha256_mode = true;
    base.erase(0U, 7U);
  }
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = repos_.find(base);
  if (it == repos_.end()) return std::nullopt;
  if (sha256_mode && !it->second->expose_readonly_sha256) return std::nullopt;
  return ResolvedEndpoint{
      base, it->second->repository_id, it->second->authority_scope,
      sha256_mode ? format::w6::GitOidAlg::sha256 : format::w6::GitOidAlg::sha1,
      sha256_mode};
}

GatewayErrc GatewayRepositoryRouter::execute_info_refs(
    const ResolvedEndpoint& endpoint,
    const Digest256& principal_id,
    GitIngressServiceKind service,
    bool git_protocol_v2,
    std::uint64_t now_unix_s,
    Bytes& out_body,
    std::string& out_content_type,
    bool include_http_service_preamble) {
  if (endpoint.read_only && service == GitIngressServiceKind::receive_pack) {
    return GatewayErrc::read_only_endpoint;
  }
  std::shared_ptr<RepoInstance> inst;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = repos_.find(endpoint.base_repo_path);
    if (it == repos_.end()) return GatewayErrc::repository_not_found;
    inst = it->second;
  }

  const auto req_op =
      (service == GitIngressServiceKind::receive_pack)
          ? platform::ports::CapabilityOperation::write_metadata
          : platform::ports::CapabilityOperation::read_metadata;
  const auto cap_tok = auth_.mint_short_lived_repo_capability(
      principal_id, inst->repository_id, inst->authority_scope, req_op,
      now_unix_s, 120ULL);
  if (!cap_tok) return GatewayErrc::permission_denied;
  const auto verified = auth_.verify_capability(cap_tok.value(), now_unix_s,
                                                inst->authority_scope);
  const Digest256 expected_target =
      ExternalDeveloperAuthRegistry::compute_repo_capability_target(
          inst->repository_id, principal_id);
  if (!verified || verified.value().grant.target_object_id != expected_target ||
      !auth_.authorize_fenced_action(verified.value(), req_op,
                                     inst->authority_scope.authority_epoch)
           .ok()) {
    return GatewayErrc::permission_denied;
  }

  std::lock_guard<std::mutex> op_lock(inst->op_mu);
  if (service == GitIngressServiceKind::upload_pack) {
    const auto& cat =
        (endpoint.oid_alg == format::w6::GitOidAlg::sha1) ? inst->catalog_sha1
                                                          : inst->catalog_sha256;
    if (!cat.is_authorized_reader(inst->repository_id, inst->authority_scope,
                                  principal_id)) {
      return GatewayErrc::permission_denied;
    }
    out_content_type = "application/x-git-upload-pack-advertisement";
    out_body.clear();
    if (include_http_service_preamble) {
      static constexpr std::string_view kPfx =
          "001e# service=git-upload-pack\n0000";
      out_body.insert(out_body.end(),
                      reinterpret_cast<const Byte*>(kPfx.data()),
                      reinterpret_cast<const Byte*>(kPfx.data()) + kPfx.size());
    }
    if (git_protocol_v2) {
      const Bytes v2 =
          fetch::UploadPackNegotiationSession::advertise_capabilities_v2(
              endpoint.oid_alg);
      out_body.insert(out_body.end(), v2.begin(), v2.end());
      return GatewayErrc::none;
    }
    fetch::UploadPackNegotiationSession sess(
        inst->repository_id, inst->authority_scope, principal_id,
        endpoint.oid_alg, inst->pack_source, cat, inst->pin_coord,
        &inst->bitmap_reg, &inst->pack_cache, &inst->budget_ctrl);
    auto adv = sess.advertise_refs_v0_v1(false);
    if (!adv) return GatewayErrc::protocol_execution_failed;
    out_body.insert(out_body.end(), adv.value().begin(), adv.value().end());
    return GatewayErrc::none;
  }

  if (!inst->cas_store.authorize_repository_ingest(
          principal_id, inst->authority_scope, inst->repository_id)) {
    return GatewayErrc::permission_denied;
  }
  out_content_type = "application/x-git-receive-pack-advertisement";
  receive::ReceivePackContext rctx;
  rctx.repository_id = inst->repository_id;
  rctx.authority_scope = inst->authority_scope;
  rctx.principal_id = principal_id;
  rctx.capability_token = cap_tok.value();
  rctx.now_unix_s = now_unix_s;
  rctx.oid_alg = endpoint.oid_alg;
  rctx.expected_policy_root = inst->policy_root;
  rctx.expected_security_root = inst->security_root;

  const auto adv = inst->receive_service.advertise_refs(rctx);
  out_body.clear();
  if (include_http_service_preamble) {
    static constexpr std::string_view kRpPfx =
        "001f# service=git-receive-pack\n0000";
    out_body.insert(
        out_body.end(), reinterpret_cast<const Byte*>(kRpPfx.data()),
        reinterpret_cast<const Byte*>(kRpPfx.data()) + kRpPfx.size());
  }
  out_body.insert(out_body.end(), adv.wire_advertisement.begin(),
                  adv.wire_advertisement.end());
  return GatewayErrc::none;
}

GatewayErrc GatewayRepositoryRouter::execute_service_rpc(
    const ResolvedEndpoint& endpoint,
    const Digest256& principal_id,
    GitIngressServiceKind service,
    bool git_protocol_v2,
    std::span<const Byte> request_body,
    std::uint64_t now_unix_s,
    Bytes& out_body,
    std::string& out_content_type) {
  if (endpoint.read_only && service == GitIngressServiceKind::receive_pack) {
    return GatewayErrc::read_only_endpoint;
  }
  std::shared_ptr<RepoInstance> inst;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = repos_.find(endpoint.base_repo_path);
    if (it == repos_.end()) return GatewayErrc::repository_not_found;
    inst = it->second;
  }

  const auto req_op =
      (service == GitIngressServiceKind::receive_pack)
          ? platform::ports::CapabilityOperation::write_metadata
          : platform::ports::CapabilityOperation::read_metadata;
  const auto cap_tok = auth_.mint_short_lived_repo_capability(
      principal_id, inst->repository_id, inst->authority_scope, req_op,
      now_unix_s, 120ULL);
  if (!cap_tok) return GatewayErrc::permission_denied;
  const auto verified = auth_.verify_capability(cap_tok.value(), now_unix_s,
                                                inst->authority_scope);
  const Digest256 expected_target =
      ExternalDeveloperAuthRegistry::compute_repo_capability_target(
          inst->repository_id, principal_id);
  if (!verified || verified.value().grant.target_object_id != expected_target ||
      !auth_.authorize_fenced_action(verified.value(), req_op,
                                     inst->authority_scope.authority_epoch)
           .ok()) {
    return GatewayErrc::permission_denied;
  }

  std::lock_guard<std::mutex> op_lock(inst->op_mu);
  if (service == GitIngressServiceKind::upload_pack) {
    const auto& cat =
        (endpoint.oid_alg == format::w6::GitOidAlg::sha1) ? inst->catalog_sha1
                                                          : inst->catalog_sha256;
    if (!cat.is_authorized_reader(inst->repository_id, inst->authority_scope,
                                  principal_id)) {
      return GatewayErrc::permission_denied;
    }
    out_content_type = "application/x-git-upload-pack-result";
    out_body.clear();
    fetch::UploadPackNegotiationSession sess(
        inst->repository_id, inst->authority_scope, principal_id,
        endpoint.oid_alg, inst->pack_source, cat, inst->pin_coord,
        &inst->bitmap_reg, &inst->pack_cache, &inst->budget_ctrl);
    const fetch::WireOutputSink sink = [&](std::span<const Byte> chunk) {
      out_body.insert(out_body.end(), chunk.begin(), chunk.end());
      return true;
    };
    const auto res = git_protocol_v2 ? sess.handle_v2_command(request_body, sink)
                                     : sess.handle_v0_v1_round(request_body, sink);
    return res ? GatewayErrc::none : GatewayErrc::protocol_execution_failed;
  }

  if (!inst->cas_store.authorize_repository_ingest(
          principal_id, inst->authority_scope, inst->repository_id)) {
    return GatewayErrc::permission_denied;
  }
  out_content_type = "application/x-git-receive-pack-result";
  const std::uint64_t seq = inst->next_seq.fetch_add(1ULL);
  receive::ReceivePackContext rctx;
  rctx.repository_id = inst->repository_id;
  rctx.authority_scope = inst->authority_scope;
  rctx.principal_id = principal_id;
  rctx.session_incarnation = 1ULL;
  rctx.client_uuid = inst->repository_id;
  rctx.client_uuid[0] ^= 0x5AU;
  for (std::size_t i = 0U; i < 8U; ++i) {
    rctx.client_uuid[8U + i] ^= static_cast<Byte>((seq >> (i * 8U)) & 0xFFU);
  }
  rctx.next_request_sequence = seq;
  rctx.capability_token = cap_tok.value();
  rctx.now_unix_s = now_unix_s;
  rctx.oid_alg = endpoint.oid_alg;
  rctx.expected_policy_root = inst->policy_root;
  rctx.expected_security_root = inst->security_root;

  const auto outcome =
      inst->receive_service.handle_receive_pack(rctx, request_body);
  if (outcome.code == receive::ReceivePackErrc::malformed_pkt_stream ||
      outcome.code == receive::ReceivePackErrc::invalid_argument) {
    return GatewayErrc::malformed_http_request;
  }
  if (outcome.committed_raft_index > 0ULL) {
    sync_instance_locked(*inst);
  }
  // Ensure stock-Git report-status-v2 framing emits `ok`/`ng` before any
  // `option` lines per git protocol-capabilities (send-pack.c).
  bool req_v2_status = false;
  bool req_sideband = false;
  if (request_body.size() >= 4U) {
    std::size_t flen = 0U;
    const auto [ptr, ec] = std::from_chars(
        reinterpret_cast<const char*>(request_body.data()),
        reinterpret_cast<const char*>(request_body.data()) + 4U, flen, 16);
    if (ec == std::errc{} && ptr == reinterpret_cast<const char*>(request_body.data()) + 4U &&
        flen >= 4U && flen <= request_body.size()) {
      const std::string_view first_pkt(
          reinterpret_cast<const char*>(request_body.data() + 4U), flen - 4U);
      const std::size_t nul = first_pkt.find('\0');
      if (nul != std::string_view::npos) {
        const std::string_view caps = first_pkt.substr(nul + 1U);
        req_v2_status = caps.find("report-status-v2") != std::string_view::npos;
        req_sideband = caps.find("side-band-64k") != std::string_view::npos;
      }
    }
  }
  if (req_v2_status) {
    auto append_pkt = [](Bytes& dst, std::string_view text) {
      char h[5];
      std::snprintf(h, sizeof(h), "%04x", static_cast<unsigned>(text.size() + 4U));
      dst.insert(dst.end(), reinterpret_cast<const Byte*>(h),
                 reinterpret_cast<const Byte*>(h) + 4U);
      dst.insert(dst.end(), reinterpret_cast<const Byte*>(text.data()),
                 reinterpret_cast<const Byte*>(text.data()) + text.size());
    };
    Bytes st_pkts;
    append_pkt(st_pkts, "unpack " + outcome.unpack_message + "\n");
    for (const auto& st : outcome.ref_statuses) {
      if (st.accepted) {
        append_pkt(st_pkts, "ok " + st.ref_name + "\n");
        append_pkt(st_pkts, "option refname " + st.ref_name + "\n");
        append_pkt(st_pkts, "option old-oid " + oid::format_git_oid_hex(st.old_oid) + "\n");
        append_pkt(st_pkts, "option new-oid " + oid::format_git_oid_hex(st.new_oid) + "\n");
        if (st.forced_update) {
          append_pkt(st_pkts, "option forced-update\n");
        }
      } else {
        append_pkt(st_pkts, "ng " + st.ref_name + " " + st.rejection_reason + "\n");
      }
    }
    st_pkts.insert(st_pkts.end(), {Byte{'0'}, Byte{'0'}, Byte{'0'}, Byte{'0'}});
    out_body.clear();
    if (req_sideband) {
      std::size_t off = 0U;
      while (off < st_pkts.size()) {
        const std::size_t n = std::min<std::size_t>(st_pkts.size() - off, 65515U);
        char h[5];
        std::snprintf(h, sizeof(h), "%04x", static_cast<unsigned>(n + 5U));
        out_body.insert(out_body.end(), reinterpret_cast<const Byte*>(h),
                        reinterpret_cast<const Byte*>(h) + 4U);
        out_body.push_back(static_cast<Byte>(1U));
        out_body.insert(out_body.end(), st_pkts.begin() + static_cast<std::ptrdiff_t>(off),
                        st_pkts.begin() + static_cast<std::ptrdiff_t>(off + n));
        off += n;
      }
      out_body.insert(out_body.end(), {Byte{'0'}, Byte{'0'}, Byte{'0'}, Byte{'0'}});
    } else {
      out_body = std::move(st_pkts);
    }
  } else {
    out_body = outcome.wire_response;
  }
  return GatewayErrc::none;
}

struct SmartHttpGitGateway::TlsRuntimeState {
  GeneratedCertPair ca_pair;
  GeneratedCertPair server_pair;
  std::optional<GeneratedCertPair> provisioned_client_pair;
  SslCtxPtr server_ctx;
  mutable std::mutex client_mu;
  std::uint64_t next_serial{10ULL};
};

SmartHttpGitGateway::SmartHttpGitGateway(SmartHttpGatewayConfig config,
                                         ExternalDeveloperAuthRegistry& auth,
                                         GatewayRepositoryRouter& router)
    : config_(std::move(config)), auth_(auth), router_(router) {
  ignore_sigpipe_once();
}

SmartHttpGitGateway::~SmartHttpGitGateway() { stop_listener(); }

SmartHttpResponse SmartHttpGitGateway::handle_http_exchange(
    const SmartHttpRequest& req) {
  auto make_err = [](int code, const char* phrase, std::string_view msg) {
    SmartHttpResponse r;
    r.status_code = code;
    r.reason_phrase = phrase;
    r.headers["Content-Type"] = "text/plain; charset=utf-8";
    r.headers["Cache-Control"] = "no-cache";
    r.body.assign(reinterpret_cast<const Byte*>(msg.data()),
                  reinterpret_cast<const Byte*>(msg.data()) + msg.size());
    return r;
  };

  if (!config_.enable_git_gateway) {
    return make_err(503, "Service Unavailable",
                    "--git-gateway is disabled by default on hfsd\n");
  }
  if (req.body.size() > config_.max_request_body_bytes) {
    return make_err(413, "Payload Too Large", "request body exceeds gateway cap\n");
  }

  std::optional<Digest256> principal;
  if (req.verified_mtls_client_spki.has_value()) {
    principal = auth_.authenticate_mtls_spki(*req.verified_mtls_client_spki);
  }
  if (config_.require_client_mtls && !principal.has_value()) {
    return make_err(401, "Unauthorized",
                    "verified external client mTLS certificate required\n");
  }
  if (!principal.has_value()) {
    for (const auto& [hk, hv] : req.headers) {
      if (lower_ascii(hk) == "authorization") {
        const std::string_view v = trim_ws(hv);
        if (v.size() > 7U && lower_ascii(v.substr(0U, 7U)) == "bearer ") {
          principal = auth_.authenticate_bearer(trim_ws(v.substr(7U)));
        } else if (v.size() > 6U && lower_ascii(v.substr(0U, 6U)) == "basic ") {
          if (const auto dec = decode_base64_str(trim_ws(v.substr(6U)));
              dec.has_value()) {
            const std::size_t col = dec->find(':');
            const std::string_view secret =
                (col == std::string::npos) ? std::string_view(*dec)
                                           : std::string_view(*dec).substr(col + 1U);
            principal = auth_.authenticate_bearer(secret);
          }
        }
        break;
      }
    }
  }
  if (!principal.has_value()) {
    auto r = make_err(401, "Unauthorized", "authentication required\n");
    r.headers["WWW-Authenticate"] = "Basic realm=\"HarnessFS Git Gateway\", Bearer realm=\"HarnessFS Git Gateway\"";
    return r;
  }

  bool git_v2 = false;
  for (const auto& [hk, hv] : req.headers) {
    if (lower_ascii(hk) == "git-protocol" &&
        hv.find("version=2") != std::string::npos) {
      git_v2 = true;
    }
  }

  const std::size_t qpos = req.target_path_and_query.find('?');
  const std::string_view path_sv =
      (qpos == std::string::npos)
          ? std::string_view(req.target_path_and_query)
          : std::string_view(req.target_path_and_query).substr(0U, qpos);
  const std::string_view query_sv =
      (qpos == std::string::npos)
          ? std::string_view{}
          : std::string_view(req.target_path_and_query).substr(qpos + 1U);

  if (path_sv.find("..") != std::string_view::npos) {
    return make_err(400, "Bad Request", "path traversal rejected\n");
  }

  bool is_info_refs = false;
  GitIngressServiceKind svc = GitIngressServiceKind::upload_pack;
  std::string_view repo_path_sv;

  if (req.method == "GET" && path_sv.ends_with("/info/refs")) {
    is_info_refs = true;
    repo_path_sv = path_sv.substr(0U, path_sv.size() - 10U);
    if (query_sv == "service=git-upload-pack") {
      svc = GitIngressServiceKind::upload_pack;
    } else if (query_sv == "service=git-receive-pack") {
      svc = GitIngressServiceKind::receive_pack;
    } else {
      return make_err(403, "Forbidden", "dumb HTTP transport is prohibited\n");
    }
  } else if (req.method == "POST" && path_sv.ends_with("/git-upload-pack")) {
    repo_path_sv = path_sv.substr(0U, path_sv.size() - 16U);
    svc = GitIngressServiceKind::upload_pack;
  } else if (req.method == "POST" && path_sv.ends_with("/git-receive-pack")) {
    repo_path_sv = path_sv.substr(0U, path_sv.size() - 17U);
    svc = GitIngressServiceKind::receive_pack;
  } else {
    return make_err(405, "Method Not Allowed", "unsupported Smart HTTP route\n");
  }

  const auto endpoint = router_.resolve_endpoint(repo_path_sv);
  if (!endpoint.has_value()) {
    return make_err(404, "Not Found", "repository not found\n");
  }

  Bytes resp_body;
  std::string content_type;
  const GatewayErrc rc =
      is_info_refs
          ? router_.execute_info_refs(*endpoint, *principal, svc, git_v2,
                                      req.now_unix_s, resp_body, content_type)
          : router_.execute_service_rpc(*endpoint, *principal, svc, git_v2,
                                        req.body, req.now_unix_s, resp_body,
                                        content_type);
  if (rc == GatewayErrc::read_only_endpoint) {
    return make_err(403, "Forbidden",
                    "SHA-256 projection endpoint is strictly read-only\n");
  }
  if (rc == GatewayErrc::permission_denied) {
    return make_err(403, "Forbidden", "repository permission denied\n");
  }
  if (rc == GatewayErrc::malformed_http_request) {
    return make_err(400, "Bad Request", "malformed Git wire payload\n");
  }
  if (rc != GatewayErrc::none) {
    return make_err(500, "Internal Server Error",
                    "Git protocol execution failed\n");
  }

  SmartHttpResponse ok;
  ok.status_code = 200;
  ok.reason_phrase = "OK";
  ok.headers["Content-Type"] = content_type;
  ok.headers["Cache-Control"] = "no-cache, max-age=0, must-revalidate";
  ok.headers["Pragma"] = "no-cache";
  ok.body = std::move(resp_body);
  return ok;
}

std::optional<Digest256>
SmartHttpGitGateway::provision_ephemeral_mtls_client_identity(
    std::string_view common_name) {
  if (!tls_state_) return std::nullopt;
  std::lock_guard<std::mutex> lock(tls_state_->client_mu);
  auto cp = generate_ecdsa_x509(
      common_name, ++tls_state_->next_serial, false,
      tls_state_->ca_pair.cert.get(), tls_state_->ca_pair.pkey.get());
  if (!cp.has_value()) return std::nullopt;
  const auto spki = compute_x509_spki_sha256(cp->cert.get());
  tls_state_->provisioned_client_pair = std::move(*cp);
  return spki;
}

GatewayErrc SmartHttpGitGateway::start_listener() {
  if (!config_.enable_git_gateway) return GatewayErrc::gateway_disabled;
  if (running_.load()) return GatewayErrc::none;

  if (config_.enable_tls13) {
    auto ca =
        generate_ecdsa_x509("HarnessFS External Git Ingress CA", 1ULL, true,
                            nullptr, nullptr);
    if (!ca.has_value()) return GatewayErrc::tls_setup_failed;
    auto srv = generate_ecdsa_x509("127.0.0.1", 2ULL, false, ca->cert.get(),
                                   ca->pkey.get());
    if (!srv.has_value()) return GatewayErrc::tls_setup_failed;

    SslCtxPtr ctx(SSL_CTX_new(TLS_server_method()));
    if (!ctx) return GatewayErrc::tls_setup_failed;
    if (SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION) != 1) {
      return GatewayErrc::tls_setup_failed;
    }
    if (SSL_CTX_use_certificate(ctx.get(), srv->cert.get()) != 1 ||
        SSL_CTX_use_PrivateKey(ctx.get(), srv->pkey.get()) != 1 ||
        SSL_CTX_check_private_key(ctx.get()) != 1) {
      return GatewayErrc::tls_setup_failed;
    }
    X509_STORE* store = SSL_CTX_get_cert_store(ctx.get());
    if (store == nullptr || X509_STORE_add_cert(store, ca->cert.get()) != 1) {
      return GatewayErrc::tls_setup_failed;
    }
    const int vmode =
        SSL_VERIFY_PEER |
        (config_.require_client_mtls ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0);
    SSL_CTX_set_verify(ctx.get(), vmode, nullptr);
    SSL_CTX_set_alpn_select_cb(ctx.get(), external_https_alpn_select_cb,
                               nullptr);

    tls_state_ = std::make_unique<TlsRuntimeState>();
    tls_state_->ca_pair = std::move(*ca);
    tls_state_->server_pair = std::move(*srv);
    tls_state_->server_ctx = std::move(ctx);
  }

  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return GatewayErrc::socket_bind_failed;
  const int one = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(config_.bind_port);
  if (::inet_pton(AF_INET, config_.bind_address.c_str(), &addr.sin_addr) != 1) {
    ::close(fd);
    return GatewayErrc::socket_bind_failed;
  }
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(fd, 64) != 0) {
    ::close(fd);
    return GatewayErrc::socket_bind_failed;
  }

  sockaddr_in bound{};
  socklen_t blen = sizeof(bound);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) != 0) {
    ::close(fd);
    return GatewayErrc::socket_bind_failed;
  }
  listen_fd_ = fd;
  bound_port_.store(ntohs(bound.sin_port));
  running_.store(true);
  accept_thread_ = std::thread([this]() { accept_loop(); });
  return GatewayErrc::none;
}

void SmartHttpGitGateway::stop_listener() noexcept {
  if (!running_.exchange(false)) return;
  if (accept_thread_.joinable()) {
    accept_thread_.join();
  }
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  bound_port_.store(0U);
}

void SmartHttpGitGateway::accept_loop() {
  while (running_.load()) {
    pollfd pfd{};
    pfd.fd = listen_fd_;
    pfd.events = POLLIN;
    const int pr = ::poll(&pfd, 1, 20);
    if (pr <= 0 || !running_.load()) continue;
    sockaddr_in caddr{};
    socklen_t clen = sizeof(caddr);
    const int cfd =
        ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&caddr), &clen);
    if (cfd < 0) continue;
    handle_Accepted_connection(cfd);
  }
}

void SmartHttpGitGateway::handle_Accepted_connection(int client_fd) {
  const int one = 1;
  (void)::setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
  (void)::setsockopt(client_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
  timeval tv{};
  tv.tv_sec = 10;
  (void)::setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)::setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  if (config_.enable_tls13 && tls_state_ && tls_state_->server_ctx) {
    SslPtr ssl(SSL_new(tls_state_->server_ctx.get()));
    if (!ssl || SSL_set_fd(ssl.get(), client_fd) != 1 ||
        SSL_accept(ssl.get()) != 1) {
      ::close(client_fd);
      return;
    }
    const unsigned char* alpn = nullptr;
    unsigned int alpn_len = 0U;
    SSL_get0_alpn_selected(ssl.get(), &alpn, &alpn_len);
    if (alpn == nullptr ||
        std::string_view(reinterpret_cast<const char*>(alpn), alpn_len) !=
            "http/1.1") {
      (void)SSL_shutdown(ssl.get());
      ::close(client_fd);
      return;
    }

    std::optional<Digest256> peer_spki;
    if (X509Ptr peer_cert{SSL_get1_peer_certificate(ssl.get())}; peer_cert) {
      peer_spki = compute_x509_spki_sha256(peer_cert.get());
    }

    ByteStreamIo io{
        [&](Byte* dst, std::size_t cap) -> ssize_t {
          return SSL_read(ssl.get(), dst, static_cast<int>(cap));
        },
        [&](const Byte* src, std::size_t n) -> bool {
          return write_all_ssl(ssl.get(), src, n);
        }};
    if (auto req = read_http11_request(io, config_.max_request_body_bytes);
        req.has_value()) {
      req->verified_mtls_client_spki = peer_spki;
      const auto resp = handle_http_exchange(*req);
      const Bytes wire = serialize_http11_response(resp);
      (void)io.write_all_fn(wire.data(), wire.size());
    }
    (void)SSL_shutdown(ssl.get());
    ::close(client_fd);
    return;
  }

  ByteStreamIo io{
      [&](Byte* dst, std::size_t cap) -> ssize_t {
        return ::recv(client_fd, dst, cap, 0);
      },
      [&](const Byte* src, std::size_t n) -> bool {
        return write_all_fd(client_fd, src, n);
      }};
  if (auto req = read_http11_request(io, config_.max_request_body_bytes);
      req.has_value()) {
    const auto resp = handle_http_exchange(*req);
    const Bytes wire = serialize_http11_response(resp);
    (void)io.write_all_fn(wire.data(), wire.size());
  }
  ::close(client_fd);
}

TlsClientProbeOutcome SmartHttpGitGateway::probe_tls13_endpoint(
    std::span<const std::string> offered_alpns,
    bool present_provisioned_client_cert,
    std::string_view http_path_and_query,
    std::string_view authorization_header) const {
  TlsClientProbeOutcome out;
  const std::uint16_t port = bound_port_.load();
  if (!config_.enable_tls13 || !tls_state_ || port == 0U) return out;

  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return out;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  (void)::inet_pton(AF_INET, config_.bind_address.c_str(), &addr.sin_addr);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return out;
  }
  out.tcp_connected = true;

  SslCtxPtr cctx(SSL_CTX_new(TLS_client_method()));
  if (!cctx) {
    ::close(fd);
    return out;
  }
  (void)SSL_CTX_set_min_proto_version(cctx.get(), TLS1_3_VERSION);
  (void)SSL_CTX_set_max_proto_version(cctx.get(), TLS1_3_VERSION);
  X509_STORE* store = SSL_CTX_get_cert_store(cctx.get());
  if (store != nullptr) {
    (void)X509_STORE_add_cert(store, tls_state_->ca_pair.cert.get());
  }
  SSL_CTX_set_verify(cctx.get(), SSL_VERIFY_PEER, nullptr);

  if (present_provisioned_client_cert) {
    std::lock_guard<std::mutex> lock(tls_state_->client_mu);
    if (tls_state_->provisioned_client_pair.has_value()) {
      (void)SSL_CTX_use_certificate(
          cctx.get(), tls_state_->provisioned_client_pair->cert.get());
      (void)SSL_CTX_use_PrivateKey(
          cctx.get(), tls_state_->provisioned_client_pair->pkey.get());
    }
  }

  Bytes alpn_wire;
  for (const auto& p : offered_alpns) {
    if (!p.empty() && p.size() <= 255U) {
      alpn_wire.push_back(static_cast<Byte>(p.size()));
      alpn_wire.insert(alpn_wire.end(),
                       reinterpret_cast<const Byte*>(p.data()),
                       reinterpret_cast<const Byte*>(p.data()) + p.size());
    }
  }
  if (!alpn_wire.empty()) {
    (void)SSL_CTX_set_alpn_protos(cctx.get(), alpn_wire.data(),
                                  static_cast<unsigned int>(alpn_wire.size()));
  }

  SslPtr ssl(SSL_new(cctx.get()));
  if (!ssl || SSL_set_fd(ssl.get(), fd) != 1 || SSL_connect(ssl.get()) != 1) {
    ::close(fd);
    return out;
  }
  out.tls_handshake_ok = true;
  if (const char* v = SSL_get_version(ssl.get()); v != nullptr) {
    out.negotiated_tls_version = v;
  }
  const unsigned char* sel = nullptr;
  unsigned int sel_len = 0U;
  SSL_get0_alpn_selected(ssl.get(), &sel, &sel_len);
  if (sel != nullptr && sel_len > 0U) {
    out.negotiated_alpn.assign(reinterpret_cast<const char*>(sel), sel_len);
  }

  if (!http_path_and_query.empty()) {
    std::ostringstream req_os;
    req_os << "GET " << http_path_and_query << " HTTP/1.1\r\n"
           << "Host: 127.0.0.1\r\n"
           << "Git-Protocol: version=2\r\n";
    if (!authorization_header.empty()) {
      req_os << "Authorization: " << authorization_header << "\r\n";
    }
    req_os << "Connection: close\r\n\r\n";
    const std::string rs = req_os.str();
    if (!write_all_ssl(ssl.get(), reinterpret_cast<const Byte*>(rs.data()),
                       rs.size())) {
      out.tls_handshake_ok = false;
    } else {
      Bytes raw_resp;
      std::array<Byte, 4096> rbuf{};
      for (;;) {
        const int r = SSL_read(ssl.get(), rbuf.data(),
                               static_cast<int>(rbuf.size()));
        if (r <= 0) break;
        raw_resp.insert(raw_resp.end(), rbuf.data(),
                        rbuf.data() + static_cast<std::size_t>(r));
      }
      if (raw_resp.empty()) {
        out.tls_handshake_ok = false;
      }
      const std::string_view rsv(
          reinterpret_cast<const char*>(raw_resp.data()), raw_resp.size());
      const std::size_t sp1 = rsv.find(' ');
      if (sp1 != std::string_view::npos && sp1 + 4U <= rsv.size()) {
        int code = 0;
        (void)std::from_chars(rsv.data() + sp1 + 1U, rsv.data() + sp1 + 4U,
                              code);
        out.http_status_code = code;
      }
      const std::size_t bpos = rsv.find("\r\n\r\n");
      if (bpos != std::string_view::npos) {
        out.http_response_body.assign(
            raw_resp.begin() + static_cast<std::ptrdiff_t>(bpos + 4U),
            raw_resp.end());
      }
    }
  }

  (void)SSL_shutdown(ssl.get());
  ::close(fd);
  return out;
}

}  // namespace harnessfs::git::gateway
