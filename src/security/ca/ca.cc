#include "harnessfs/security/ca/ca.hpp"

#include "harnessfs/platform/crypto/types.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <ctime>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <type_traits>
#include <utility>

namespace harnessfs::security::ca {
namespace {

constexpr std::array<std::uint8_t, 4> kCommandMagic{'H', 'C', 'A', 2};
constexpr std::array<std::uint8_t, 4> kLegacyCommandMagic{'H', 'C', 'A', 1};
constexpr std::array<std::uint8_t, 4> kSecurityStateMagic{'H', 'F', 'C', 'S'};
constexpr format::SchemaVersion kSecurityStateVersion{2, 0};

constexpr std::uint8_t kBootstrap = 1;
constexpr std::uint8_t kRotate = 2;
constexpr std::uint8_t kRetire = 3;
constexpr std::uint8_t kRevokeIssuer = 4;
constexpr std::uint8_t kRevokeSerial = 5;

constexpr std::size_t kMaxSerialLength = 20;
constexpr std::size_t kMaxRevocations = 4096;
constexpr std::size_t kMaxPemEntries = 64;
constexpr std::size_t kMaxPemLength = 262144;
constexpr std::size_t kMaxStatePayload = 4U * 1024U * 1024U;

struct BioDeleter {
  void operator()(BIO* b) const noexcept { BIO_free(b); }
};
struct X509Deleter {
  void operator()(X509* x) const noexcept { X509_free(x); }
};
struct X509CrlDeleter {
  void operator()(X509_CRL* c) const noexcept { X509_CRL_free(c); }
};
struct X509StoreDeleter {
  void operator()(X509_STORE* s) const noexcept { X509_STORE_free(s); }
};
struct X509StoreCtxDeleter {
  void operator()(X509_STORE_CTX* c) const noexcept { X509_STORE_CTX_free(c); }
};
struct GeneralNamesDeleter {
  void operator()(GENERAL_NAMES* g) const noexcept { GENERAL_NAMES_free(g); }
};
struct X509StackDeleter {
  void operator()(STACK_OF(X509) * s) const noexcept {
    sk_X509_pop_free(s, X509_free);
  }
};

using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using X509CrlPtr = std::unique_ptr<X509_CRL, X509CrlDeleter>;
using X509StorePtr = std::unique_ptr<X509_STORE, X509StoreDeleter>;
using X509StoreCtxPtr = std::unique_ptr<X509_STORE_CTX, X509StoreCtxDeleter>;
using GeneralNamesPtr = std::unique_ptr<GENERAL_NAMES, GeneralNamesDeleter>;
using X509StackPtr = std::unique_ptr<STACK_OF(X509), X509StackDeleter>;

template <std::size_t Size>
bool all_zero(const std::array<std::uint8_t, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

bool valid_serial(std::span<const std::uint8_t> serial) noexcept {
  if (serial.empty() || serial.size() > kMaxSerialLength) return false;
  return std::any_of(serial.begin(), serial.end(),
                     [](std::uint8_t byte) { return byte != 0; });
}

bool fp_equal(const Fingerprint& a, const Fingerprint& b) noexcept {
  return platform::crypto::constant_time_equal(a, b);
}

bool serial_equal(std::span<const std::uint8_t> a,
                  std::span<const std::uint8_t> b) noexcept {
  return !a.empty() && a.size() == b.size() &&
         platform::crypto::constant_time_equal(a, b);
}

bool contains_fp(std::span<const Fingerprint> list,
                 const Fingerprint& target) noexcept {
  for (const auto& item : list) {
    if (fp_equal(item, target)) return true;
  }
  return false;
}

bool contains_serial(std::span<const CertificateSerial> list,
                     std::span<const std::uint8_t> target) noexcept {
  for (const auto& item : list) {
    if (serial_equal(item, target)) return true;
  }
  return false;
}

void add_unique_fp(std::vector<Fingerprint>& list, const Fingerprint& fp) {
  if (!all_zero(fp) && !contains_fp(list, fp)) {
    list.push_back(fp);
  }
}

void add_unique_serial(std::vector<CertificateSerial>& list,
                       const CertificateSerial& serial) {
  if (valid_serial(serial) && !contains_serial(list, serial)) {
    list.push_back(serial);
  }
}

bool looks_like_pem(std::span<const std::uint8_t> bytes) noexcept {
  std::string_view sv(reinterpret_cast<const char*>(bytes.data()),
                      bytes.size());
  while (!sv.empty() &&
         (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' ||
          sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  return sv.starts_with("-----BEGIN ");
}

X509Ptr parse_single_x509(std::span<const std::uint8_t> bytes,
                          CertificateEncoding encoding) {
  if (bytes.empty() ||
      bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return nullptr;
  }
  if (encoding == CertificateEncoding::pem) {
    BioPtr bio(BIO_new_mem_buf(bytes.data(), static_cast<int>(bytes.size())));
    if (!bio) return nullptr;
    X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    ERR_clear_error();
    return cert;
  }
  const unsigned char* p = bytes.data();
  X509Ptr cert(d2i_X509(nullptr, &p, static_cast<long>(bytes.size())));
  if (!cert || p != bytes.data() + bytes.size()) {
    ERR_clear_error();
    return nullptr;
  }
  return cert;
}

bool append_x509_from_bytes(std::span<const std::uint8_t> bytes,
                            std::vector<X509Ptr>& out) {
  if (bytes.empty() ||
      bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return false;
  }
  if (looks_like_pem(bytes)) {
    BioPtr bio(BIO_new_mem_buf(bytes.data(), static_cast<int>(bytes.size())));
    if (!bio) return false;
    std::size_t count = 0;
    while (X509Ptr cert{
        PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)}) {
      out.push_back(std::move(cert));
      ++count;
    }
    ERR_clear_error();
    return count > 0;
  }
  const unsigned char* p = bytes.data();
  X509Ptr cert(d2i_X509(nullptr, &p, static_cast<long>(bytes.size())));
  if (!cert || p != bytes.data() + bytes.size()) {
    ERR_clear_error();
    return false;
  }
  out.push_back(std::move(cert));
  return true;
}

bool append_crl_from_bytes(std::span<const std::uint8_t> bytes,
                           std::vector<X509CrlPtr>& out) {
  if (bytes.empty() ||
      bytes.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return false;
  }
  if (looks_like_pem(bytes)) {
    BioPtr bio(BIO_new_mem_buf(bytes.data(), static_cast<int>(bytes.size())));
    if (!bio) return false;
    std::size_t count = 0;
    while (X509CrlPtr crl{
        PEM_read_bio_X509_CRL(bio.get(), nullptr, nullptr, nullptr)}) {
      out.push_back(std::move(crl));
      ++count;
    }
    ERR_clear_error();
    return count > 0;
  }
  const unsigned char* p = bytes.data();
  X509CrlPtr crl(d2i_X509_CRL(nullptr, &p, static_cast<long>(bytes.size())));
  if (!crl || p != bytes.data() + bytes.size()) {
    ERR_clear_error();
    return false;
  }
  out.push_back(std::move(crl));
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
                         Identity& node_id,
                         std::uint64_t& issuer_gen) noexcept {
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

bool asn1_time_to_unix(const ASN1_TIME* t, std::uint64_t& out) noexcept {
  if (t == nullptr) return false;
  std::tm tm_val{};
  if (ASN1_TIME_to_tm(t, &tm_val) != 1) return false;
  const std::time_t epoch = ::timegm(&tm_val);
  if (epoch < 0) return false;
  out = static_cast<std::uint64_t>(epoch);
  return true;
}

CertificateErrc map_x509_verify_error(int err) noexcept {
  switch (err) {
    case X509_V_ERR_CERT_REVOKED:
      return CertificateErrc::revoked_certificate;
    case X509_V_ERR_CERT_HAS_EXPIRED:
      return CertificateErrc::certificate_expired;
    case X509_V_ERR_CERT_NOT_YET_VALID:
      return CertificateErrc::certificate_not_yet_valid;
    case X509_V_ERR_INVALID_PURPOSE:
      return CertificateErrc::wrong_extended_key_usage;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
    case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
    case X509_V_ERR_CERT_UNTRUSTED:
      return CertificateErrc::untrusted_authority;
    default:
      return CertificateErrc::certificate_chain_unverified;
  }
}

void put_authority(format::Writer& w, const Authority& authority) {
  w.u64(authority.generation);
  w.fixed(authority.fingerprint);
}

bool read_authority(format::detail::Reader& r, Authority& authority) {
  return r.u64(authority.generation) && r.fixed(authority.fingerprint);
}

std::optional<Command> decode_command(std::span<const std::uint8_t> encoded) {
  format::detail::Reader reader(encoded);
  std::array<std::uint8_t, 4> magic{};
  std::uint8_t type = 0;
  if (!reader.fixed(magic) || !reader.u8(type)) {
    return std::nullopt;
  }
  const bool is_v2 = (magic == kCommandMagic);
  const bool is_legacy = (magic == kLegacyCommandMagic);
  if (!is_v2 && !is_legacy) {
    return std::nullopt;
  }
  if (type == kBootstrap) {
    BootstrapCommand command;
    if (!reader.fixed(command.cluster_id) ||
        !read_authority(reader, command.authority) ||
        !reader.u64(command.maximum_certificate_lifetime_seconds) ||
        !reader.u64(command.maximum_rotation_overlap_seconds) ||
        reader.remaining() != 0) {
      return std::nullopt;
    }
    return command;
  }
  if (type == kRotate) {
    RotateCommand command;
    if (!reader.fixed(command.cluster_id) ||
        !reader.u64(command.expected_active_generation) ||
        !read_authority(reader, command.next_authority) ||
        !reader.u64(command.activated_at_unix_seconds) ||
        !reader.u64(command.old_accepted_before_unix_seconds)) {
      return std::nullopt;
    }
    if (is_v2) {
      std::uint8_t emerg = 0;
      if (!reader.u8(emerg) || (emerg != 0 && emerg != 1)) {
        return std::nullopt;
      }
      command.emergency = (emerg == 1);
    }
    if (reader.remaining() != 0) return std::nullopt;
    return command;
  }
  if (type == kRetire) {
    RetireCommand command;
    if (!reader.fixed(command.cluster_id) ||
        !reader.u64(command.expected_active_generation) ||
        !reader.u64(command.retiring_generation) ||
        !reader.u64(command.effective_at_unix_seconds) ||
        reader.remaining() != 0) {
      return std::nullopt;
    }
    return command;
  }
  if (is_v2 && type == kRevokeIssuer) {
    RevokeIssuerCommand command;
    if (!reader.fixed(command.cluster_id) ||
        !reader.fixed(command.issuer_fingerprint) ||
        reader.remaining() != 0) {
      return std::nullopt;
    }
    return command;
  }
  if (is_v2 && type == kRevokeSerial) {
    RevokeSerialCommand command;
    if (!reader.fixed(command.cluster_id) ||
        !reader.var16(command.serial, kMaxSerialLength) ||
        reader.remaining() != 0) {
      return std::nullopt;
    }
    return command;
  }
  return std::nullopt;
}

std::uint16_t expected_opcode_for(const Command& command) noexcept {
  return std::visit(
      [](const auto& value) -> std::uint16_t {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, RevokeIssuerCommand> ||
                      std::is_same_v<T, RevokeSerialCommand>) {
          return static_cast<std::uint16_t>(
              format::RaftCommandKindV2::revoke_issuer);
        }
        return static_cast<std::uint16_t>(format::RaftCommandKindV2::rotate_ca);
      },
      command);
}

Identity command_cluster_id(const Command& command) noexcept {
  return std::visit([](const auto& value) { return value.cluster_id; },
                    command);
}

StateStatus failure(StateErrc code) { return {code}; }

StateStatus apply(TrustSnapshot& state, bool& bootstrapped,
                  const BootstrapCommand& command) {
  if (bootstrapped) return failure(StateErrc::already_bootstrapped);
  TrustSnapshot candidate{command.cluster_id,
                          command.authority,
                          std::nullopt,
                          command.maximum_certificate_lifetime_seconds,
                          command.maximum_rotation_overlap_seconds,
                          1};
  if (!valid(candidate)) return failure(StateErrc::invalid_command);
  state = std::move(candidate);
  bootstrapped = true;
  return {};
}

StateStatus require_cluster(const TrustSnapshot& state,
                            const Identity& cluster_id) {
  if (cluster_id != state.cluster_id) return failure(StateErrc::wrong_cluster);
  return {};
}

StateStatus apply(TrustSnapshot& state, bool bootstrapped,
                  const RotateCommand& command) {
  if (!bootstrapped) return failure(StateErrc::not_bootstrapped);
  if (auto status = require_cluster(state, command.cluster_id); !status) {
    return status;
  }
  if (!command.emergency && state.retiring_authority) {
    return failure(StateErrc::rotation_in_progress);
  }
  if (command.expected_active_generation !=
      state.active_authority.generation) {
    return failure(StateErrc::authority_generation_mismatch);
  }
  if (!valid(command.next_authority) ||
      state.active_authority.generation ==
          std::numeric_limits<std::uint64_t>::max() ||
      command.next_authority.generation !=
          state.active_authority.generation + 1 ||
      fp_equal(command.next_authority.fingerprint,
               state.active_authority.fingerprint) ||
      contains_fp(state.revoked_issuers, command.next_authority.fingerprint)) {
    return failure(StateErrc::invalid_command);
  }
  if (command.emergency) {
    if (command.activated_at_unix_seconds == 0) {
      return failure(StateErrc::invalid_command);
    }
    add_unique_fp(state.revoked_issuers, state.active_authority.fingerprint);
    if (state.retiring_authority) {
      add_unique_fp(state.revoked_issuers,
                    state.retiring_authority->authority.fingerprint);
      state.retiring_authority.reset();
    }
    state.active_authority = command.next_authority;
    return {};
  }
  if (command.activated_at_unix_seconds == 0 ||
      command.old_accepted_before_unix_seconds <=
          command.activated_at_unix_seconds ||
      command.old_accepted_before_unix_seconds -
              command.activated_at_unix_seconds >
          state.maximum_rotation_overlap_seconds) {
    return failure(StateErrc::overlap_out_of_bounds);
  }
  state.retiring_authority = RetiringAuthority{
      state.active_authority, command.activated_at_unix_seconds,
      command.old_accepted_before_unix_seconds};
  state.active_authority = command.next_authority;
  return {};
}

StateStatus apply(TrustSnapshot& state, bool bootstrapped,
                  const RetireCommand& command) {
  if (!bootstrapped) return failure(StateErrc::not_bootstrapped);
  if (auto status = require_cluster(state, command.cluster_id); !status) {
    return status;
  }
  if (!state.retiring_authority) {
    return failure(StateErrc::no_rotation_in_progress);
  }
  if (command.expected_active_generation !=
          state.active_authority.generation ||
      command.retiring_generation !=
          state.retiring_authority->authority.generation) {
    return failure(StateErrc::authority_generation_mismatch);
  }
  if (command.effective_at_unix_seconds <
      state.retiring_authority->accepted_before_unix_seconds) {
    return failure(StateErrc::overlap_out_of_bounds);
  }
  state.retiring_authority.reset();
  return {};
}

StateStatus apply(TrustSnapshot& state, bool bootstrapped,
                  const RevokeIssuerCommand& command) {
  if (!bootstrapped) return failure(StateErrc::not_bootstrapped);
  if (auto status = require_cluster(state, command.cluster_id); !status) {
    return status;
  }
  if (all_zero(command.issuer_fingerprint) ||
      fp_equal(command.issuer_fingerprint,
               state.active_authority.fingerprint)) {
    return failure(StateErrc::invalid_command);
  }
  if (state.retiring_authority &&
      fp_equal(command.issuer_fingerprint,
               state.retiring_authority->authority.fingerprint)) {
    state.retiring_authority.reset();
  }
  add_unique_fp(state.revoked_issuers, command.issuer_fingerprint);
  return {};
}

StateStatus apply(TrustSnapshot& state, bool bootstrapped,
                  const RevokeSerialCommand& command) {
  if (!bootstrapped) return failure(StateErrc::not_bootstrapped);
  if (auto status = require_cluster(state, command.cluster_id); !status) {
    return status;
  }
  if (!valid_serial(command.serial)) {
    return failure(StateErrc::invalid_command);
  }
  add_unique_serial(state.revoked_serials, command.serial);
  return {};
}

platform::ports::PortErrc map_state_errc(StateErrc err) noexcept {
  switch (err) {
    case StateErrc::none:
      return platform::ports::PortErrc::none;
    case StateErrc::rotation_in_progress:
      return platform::ports::PortErrc::conflict;
    case StateErrc::authority_generation_mismatch:
    case StateErrc::stale_entry:
      return platform::ports::PortErrc::stale_epoch;
    case StateErrc::uncommitted_entry:
      return platform::ports::PortErrc::quorum_unavailable;
    default:
      return platform::ports::PortErrc::invalid_argument;
  }
}

X509VerificationResult verify_x509_impl(const TrustSnapshot& snapshot,
                                        const X509VerificationInput& input,
                                        std::uint64_t now_unix_seconds) noexcept {
  if (!valid(snapshot)) {
    return {{CertificateErrc::invalid_trust_snapshot}, std::nullopt};
  }
  if (input.certificate_bytes.empty()) {
    return {{CertificateErrc::certificate_absent}, std::nullopt};
  }

  X509Ptr leaf = parse_single_x509(input.certificate_bytes, input.encoding);
  if (!leaf) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }

  X509StorePtr store(X509_STORE_new());
  if (!store) {
    return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
  }

  std::vector<X509Ptr> anchors;
  for (const auto& anchor_bytes : input.trust_anchors) {
    if (!append_x509_from_bytes(anchor_bytes, anchors)) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
  }
  for (const auto& ca_pem : snapshot.trusted_ca_pems) {
    std::span<const std::uint8_t> span_bytes(
        reinterpret_cast<const std::uint8_t*>(ca_pem.data()), ca_pem.size());
    if (!append_x509_from_bytes(span_bytes, anchors)) {
      return {{CertificateErrc::invalid_trust_snapshot}, std::nullopt};
    }
  }
  if (anchors.empty()) {
    return {{CertificateErrc::untrusted_authority}, std::nullopt};
  }
  for (const auto& ca_cert : anchors) {
    if (X509_STORE_add_cert(store.get(), ca_cert.get()) != 1) {
      ERR_clear_error();
      return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
    }
  }

  std::vector<X509CrlPtr> crls;
  for (const auto& crl_bytes : input.crls) {
    if (!append_crl_from_bytes(crl_bytes, crls)) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
  }
  for (const auto& crl_pem : snapshot.crl_pems) {
    std::span<const std::uint8_t> span_bytes(
        reinterpret_cast<const std::uint8_t*>(crl_pem.data()), crl_pem.size());
    if (!append_crl_from_bytes(span_bytes, crls)) {
      return {{CertificateErrc::invalid_trust_snapshot}, std::nullopt};
    }
  }
  if (!crls.empty()) {
    for (const auto& crl : crls) {
      if (X509_STORE_add_crl(store.get(), crl.get()) != 1) {
        ERR_clear_error();
        return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
      }
    }
    if (X509_STORE_set_flags(
            store.get(), X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) !=
        1) {
      ERR_clear_error();
      return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
    }
  }

  std::vector<X509Ptr> intermediate_certs;
  for (const auto& inter_bytes : input.intermediate_certificates) {
    if (!append_x509_from_bytes(inter_bytes, intermediate_certs)) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
  }
  X509StackPtr untrusted_stack(sk_X509_new_null());
  if (!untrusted_stack) {
    return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
  }
  for (const auto& inter : intermediate_certs) {
    if (X509_up_ref(inter.get()) != 1) {
      ERR_clear_error();
      return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
    }
    if (sk_X509_push(untrusted_stack.get(), inter.get()) <= 0) {
      X509_free(inter.get());
      ERR_clear_error();
      return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
    }
  }

  X509StoreCtxPtr ctx(X509_STORE_CTX_new());
  if (!ctx ||
      X509_STORE_CTX_init(ctx.get(), store.get(), leaf.get(),
                          untrusted_stack.get()) != 1) {
    ERR_clear_error();
    return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
  }
  X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(ctx.get());
  if (param == nullptr) {
    return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
  }
  X509_VERIFY_PARAM_set_time(param, static_cast<std::time_t>(now_unix_seconds));
  if (X509_STORE_CTX_set_purpose(
          ctx.get(), input.expected_purpose == rpc::tls::PeerPurpose::rpc_client
                         ? X509_PURPOSE_SSL_CLIENT
                         : X509_PURPOSE_SSL_SERVER) != 1) {
    ERR_clear_error();
    return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
  }

  if (X509_verify_cert(ctx.get()) != 1) {
    const int verify_err = X509_STORE_CTX_get_error(ctx.get());
    ERR_clear_error();
    return {{map_x509_verify_error(verify_err)}, std::nullopt};
  }

  STACK_OF(X509)* chain = X509_STORE_CTX_get0_chain(ctx.get());
  if (chain == nullptr || sk_X509_num(chain) < 2) {
    return {{CertificateErrc::untrusted_authority}, std::nullopt};
  }

  const std::uint32_t ext_flags = X509_get_extension_flags(leaf.get());
  if ((ext_flags & EXFLAG_CA) != 0U) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }
  if ((ext_flags & EXFLAG_XKUSAGE) == 0U) {
    return {{CertificateErrc::wrong_extended_key_usage}, std::nullopt};
  }
  const std::uint32_t eku = X509_get_extended_key_usage(leaf.get());
  rpc::tls::ExtendedKeyUsage usages = rpc::tls::ExtendedKeyUsage::none;
  if ((eku & XKU_SSL_CLIENT) != 0U) {
    usages = usages | rpc::tls::ExtendedKeyUsage::client_auth;
  }
  if ((eku & XKU_SSL_SERVER) != 0U) {
    usages = usages | rpc::tls::ExtendedKeyUsage::server_auth;
  }
  const rpc::tls::ExtendedKeyUsage required_usage =
      input.expected_purpose == rpc::tls::PeerPurpose::rpc_client
          ? rpc::tls::ExtendedKeyUsage::client_auth
          : rpc::tls::ExtendedKeyUsage::server_auth;
  if (!rpc::tls::has_usage(usages, required_usage)) {
    return {{CertificateErrc::wrong_extended_key_usage}, std::nullopt};
  }

  std::uint64_t not_before = 0;
  std::uint64_t not_after = 0;
  if (!asn1_time_to_unix(X509_get0_notBefore(leaf.get()), not_before) ||
      !asn1_time_to_unix(X509_get0_notAfter(leaf.get()), not_after) ||
      not_after <= not_before) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }
  if (now_unix_seconds < not_before) {
    return {{CertificateErrc::certificate_not_yet_valid}, std::nullopt};
  }
  if (now_unix_seconds >= not_after) {
    return {{CertificateErrc::certificate_expired}, std::nullopt};
  }
  if (not_after - not_before > snapshot.maximum_certificate_lifetime_seconds) {
    return {{CertificateErrc::certificate_lifetime_too_long}, std::nullopt};
  }

  const ASN1_INTEGER* ser = X509_get0_serialNumber(leaf.get());
  if (ser == nullptr || ser->type == V_ASN1_NEG_INTEGER ||
      ASN1_STRING_length(ser) <= 0) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }
  const unsigned char* sdata = ASN1_STRING_get0_data(ser);
  const int slen = ASN1_STRING_length(ser);
  CertificateSerial serial(sdata, sdata + slen);
  if (!valid_serial(serial)) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }

  Identity cluster_id{};
  Identity subject_id{};
  std::uint64_t issuer_generation = 0;
  bool parsed_san = false;
  const int san_ext_idx =
      X509_get_ext_by_NID(leaf.get(), NID_subject_alt_name, -1);
  if (san_ext_idx >= 0 &&
      X509_get_ext_by_NID(leaf.get(), NID_subject_alt_name, san_ext_idx) >= 0) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }
  GeneralNamesPtr sans(static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(
      leaf.get(), NID_subject_alt_name, nullptr, nullptr)));
  if (sans) {
    for (int i = 0; i < sk_GENERAL_NAME_num(sans.get()); ++i) {
      const GENERAL_NAME* gn = sk_GENERAL_NAME_value(sans.get(), i);
      if (gn != nullptr && gn->type == GEN_URI &&
          gn->d.uniformResourceIdentifier != nullptr) {
        const char* uptr = reinterpret_cast<const char*>(
            ASN1_STRING_get0_data(gn->d.uniformResourceIdentifier));
        const int ulen = ASN1_STRING_length(gn->d.uniformResourceIdentifier);
        if (uptr != nullptr && ulen > 0) {
          const std::string_view uri(uptr, static_cast<std::size_t>(ulen));
          if (uri.starts_with("harnessfs://")) {
            if (parsed_san ||
                !parse_harnessfs_uri(uri, cluster_id, subject_id,
                                     issuer_generation)) {
              return {{CertificateErrc::malformed_certificate}, std::nullopt};
            }
            parsed_san = true;
          }
        }
      }
    }
  }
  if (!parsed_san || all_zero(cluster_id) || all_zero(subject_id) ||
      issuer_generation == 0) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }
  if (cluster_id != snapshot.cluster_id) {
    return {{CertificateErrc::wrong_cluster}, std::nullopt};
  }

  const int chain_len = sk_X509_num(chain);
  std::vector<Fingerprint> chain_ca_fps;
  chain_ca_fps.reserve(static_cast<std::size_t>(chain_len - 1));
  for (int i = 1; i < chain_len; ++i) {
    X509* ca_node = sk_X509_value(chain, i);
    Fingerprint fp{};
    unsigned int md_len = 0;
    if (ca_node == nullptr ||
        X509_digest(ca_node, EVP_sha256(), fp.data(), &md_len) != 1 ||
        md_len != fp.size()) {
      ERR_clear_error();
      return {{CertificateErrc::certificate_chain_unverified}, std::nullopt};
    }
    if (contains_fp(snapshot.revoked_issuers, fp)) {
      return {{CertificateErrc::revoked_certificate}, std::nullopt};
    }
    chain_ca_fps.push_back(fp);
  }
  if (contains_serial(snapshot.revoked_serials, serial)) {
    return {{CertificateErrc::revoked_certificate}, std::nullopt};
  }

  const Fingerprint& immediate_issuer_fp = chain_ca_fps.front();
  const Fingerprint& root_issuer_fp = chain_ca_fps.back();
  auto matches_authority = [&](const Authority& auth) noexcept -> bool {
    if (issuer_generation != auth.generation) return false;
    return fp_equal(immediate_issuer_fp, auth.fingerprint) ||
           fp_equal(root_issuer_fp, auth.fingerprint);
  };

  Authority matched_issuer{issuer_generation, immediate_issuer_fp};
  if (matches_authority(snapshot.active_authority)) {
    matched_issuer = snapshot.active_authority;
  } else if (snapshot.retiring_authority &&
             matches_authority(snapshot.retiring_authority->authority)) {
    if (now_unix_seconds >=
        snapshot.retiring_authority->accepted_before_unix_seconds) {
      return {{CertificateErrc::retired_authority}, std::nullopt};
    }
    matched_issuer = snapshot.retiring_authority->authority;
  } else {
    return {{CertificateErrc::untrusted_authority}, std::nullopt};
  }

  CertificateEvidence ev;
  ev.certificate_bytes = input.certificate_bytes;
  ev.encoding = input.encoding;
  ev.intermediate_certificates = input.intermediate_certificates;
  ev.trust_anchors = input.trust_anchors;
  ev.crls = input.crls;
  ev.expected_purpose = input.expected_purpose;
  ev.cluster_id = cluster_id;
  ev.subject_id = subject_id;
  ev.serial = std::move(serial);
  ev.issuer = matched_issuer;
  ev.usages = usages;
  ev.not_before_unix_seconds = not_before;
  ev.not_after_unix_seconds = not_after;
  return {{CertificateErrc::none}, std::move(ev)};
}

}  // namespace

bool valid(const Authority& authority) noexcept {
  return authority.generation != 0 && !all_zero(authority.fingerprint);
}

bool valid(const TrustSnapshot& snapshot) noexcept {
  if (all_zero(snapshot.cluster_id) || !valid(snapshot.active_authority) ||
      snapshot.maximum_certificate_lifetime_seconds == 0 ||
      snapshot.maximum_rotation_overlap_seconds == 0 ||
      snapshot.commit_index == 0) {
    return false;
  }
  for (const auto& fp : snapshot.revoked_issuers) {
    if (all_zero(fp) || fp_equal(fp, snapshot.active_authority.fingerprint)) {
      return false;
    }
  }
  for (const auto& ser : snapshot.revoked_serials) {
    if (!valid_serial(ser)) return false;
  }
  if (!snapshot.retiring_authority) return true;
  return valid(snapshot.retiring_authority->authority) &&
         snapshot.retiring_authority->authority.generation !=
             snapshot.active_authority.generation &&
         !fp_equal(snapshot.retiring_authority->authority.fingerprint,
                   snapshot.active_authority.fingerprint) &&
         !contains_fp(snapshot.revoked_issuers,
                      snapshot.retiring_authority->authority.fingerprint) &&
         snapshot.retiring_authority->activated_at_unix_seconds != 0 &&
         snapshot.retiring_authority->accepted_before_unix_seconds >
             snapshot.retiring_authority->activated_at_unix_seconds &&
         snapshot.retiring_authority->accepted_before_unix_seconds -
                 snapshot.retiring_authority->activated_at_unix_seconds <=
             snapshot.maximum_rotation_overlap_seconds;
}

X509VerificationResult verify_x509(const TrustSnapshot& snapshot,
                                   const X509VerificationInput& input,
                                   std::uint64_t now_unix_seconds) noexcept {
  try {
    return verify_x509_impl(snapshot, input, now_unix_seconds);
  } catch (...) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }
}

X509VerificationResult verify_certificate_evidence(
    const TrustSnapshot& snapshot, const CertificateEvidence& certificate,
    std::uint64_t now_unix_seconds) noexcept {
  try {
    X509VerificationInput input{certificate.certificate_bytes,
                                certificate.encoding,
                                certificate.intermediate_certificates,
                                certificate.trust_anchors,
                                certificate.crls,
                                certificate.expected_purpose};
    auto res = verify_x509_impl(snapshot, input, now_unix_seconds);
    if (!res) return res;

    const auto& verified = *res.evidence;
    if (!all_zero(certificate.cluster_id) &&
        certificate.cluster_id != verified.cluster_id) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
    if (!all_zero(certificate.subject_id) &&
        certificate.subject_id != verified.subject_id) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
    if (!certificate.serial.empty() &&
        !serial_equal(certificate.serial, verified.serial)) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
    if ((certificate.issuer.generation != 0 ||
         !all_zero(certificate.issuer.fingerprint)) &&
        certificate.issuer != verified.issuer) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
    if (certificate.usages != rpc::tls::ExtendedKeyUsage::none &&
        certificate.usages != verified.usages) {
      return {{CertificateErrc::wrong_extended_key_usage}, std::nullopt};
    }
    if (certificate.not_before_unix_seconds != 0 &&
        certificate.not_before_unix_seconds !=
            verified.not_before_unix_seconds) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
    if (certificate.not_after_unix_seconds != 0 &&
        certificate.not_after_unix_seconds !=
            verified.not_after_unix_seconds) {
      return {{CertificateErrc::malformed_certificate}, std::nullopt};
    }
    return res;
  } catch (...) {
    return {{CertificateErrc::malformed_certificate}, std::nullopt};
  }
}

CertificateStatus verify_certificate(const TrustSnapshot& snapshot,
                                     const CertificateEvidence& certificate,
                                     std::uint64_t now_unix_seconds) noexcept {
  return verify_certificate_evidence(snapshot, certificate, now_unix_seconds)
      .status;
}

Bytes encode_command(const Command& command) {
  format::Writer w;
  w.fixed(kCommandMagic);
  std::visit(
      [&w](const auto& value) {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, BootstrapCommand>) {
          w.u8(kBootstrap);
          w.fixed(value.cluster_id);
          put_authority(w, value.authority);
          w.u64(value.maximum_certificate_lifetime_seconds);
          w.u64(value.maximum_rotation_overlap_seconds);
        } else if constexpr (std::is_same_v<T, RotateCommand>) {
          w.u8(kRotate);
          w.fixed(value.cluster_id);
          w.u64(value.expected_active_generation);
          put_authority(w, value.next_authority);
          w.u64(value.activated_at_unix_seconds);
          w.u64(value.old_accepted_before_unix_seconds);
          w.u8(value.emergency ? 1U : 0U);
        } else if constexpr (std::is_same_v<T, RetireCommand>) {
          w.u8(kRetire);
          w.fixed(value.cluster_id);
          w.u64(value.expected_active_generation);
          w.u64(value.retiring_generation);
          w.u64(value.effective_at_unix_seconds);
        } else if constexpr (std::is_same_v<T, RevokeIssuerCommand>) {
          w.u8(kRevokeIssuer);
          w.fixed(value.cluster_id);
          w.fixed(value.issuer_fingerprint);
        } else {
          w.u8(kRevokeSerial);
          w.fixed(value.cluster_id);
          w.var16(value.serial);
        }
      },
      command);
  return std::move(w).take();
}

format::Result<Bytes> encode_hfsc_command(
    const Command& command, const platform::ports::AuthorityScope& scope,
    const platform::ports::Uuid& client_uuid, std::uint64_t session_epoch,
    std::uint64_t request_sequence) {
  format::RaftCommandV2 hfsc;
  hfsc.cluster_uuid = scope.cluster_uuid;
  hfsc.client_uuid = client_uuid;
  hfsc.session_epoch = session_epoch == 0 ? 1 : session_epoch;
  hfsc.request_sequence = request_sequence == 0 ? 1 : request_sequence;
  hfsc.opcode = expected_opcode_for(command);
  hfsc.required_features =
      format::kBaseV11Feature | format::kFileVersionControlFeature;
  hfsc.body = encode_command(command);
  return format::encode_raft_command_v2(hfsc, format::kCommunityV2FullMask,
                                        format::kCommunityV2FullMask);
}

Bytes encode_cluster_security_state(const TrustSnapshot& snapshot,
                                    LogIndex last_applied_index) {
  format::Writer payload;
  payload.u64(last_applied_index);
  payload.fixed(snapshot.cluster_id);
  put_authority(payload, snapshot.active_authority);
  if (snapshot.retiring_authority) {
    payload.u8(1U);
    put_authority(payload, snapshot.retiring_authority->authority);
    payload.u64(snapshot.retiring_authority->activated_at_unix_seconds);
    payload.u64(snapshot.retiring_authority->accepted_before_unix_seconds);
  } else {
    payload.u8(0U);
  }
  payload.u64(snapshot.maximum_certificate_lifetime_seconds);
  payload.u64(snapshot.maximum_rotation_overlap_seconds);
  payload.u64(snapshot.commit_index);

  payload.u32(static_cast<std::uint32_t>(snapshot.revoked_issuers.size()));
  for (const auto& fp : snapshot.revoked_issuers) {
    payload.fixed(fp);
  }
  payload.u32(static_cast<std::uint32_t>(snapshot.revoked_serials.size()));
  for (const auto& ser : snapshot.revoked_serials) {
    payload.var16(ser);
  }
  payload.u32(static_cast<std::uint32_t>(snapshot.trusted_ca_pems.size()));
  for (const auto& pem : snapshot.trusted_ca_pems) {
    std::span<const std::uint8_t> pem_bytes(
        reinterpret_cast<const std::uint8_t*>(pem.data()), pem.size());
    payload.var32(pem_bytes);
  }
  payload.u32(static_cast<std::uint32_t>(snapshot.crl_pems.size()));
  for (const auto& pem : snapshot.crl_pems) {
    std::span<const std::uint8_t> pem_bytes(
        reinterpret_cast<const std::uint8_t*>(pem.data()), pem.size());
    payload.var32(pem_bytes);
  }

  return format::detail::encode_frame(kSecurityStateMagic, kSecurityStateVersion,
                                      payload.bytes());
}

format::Result<ClusterSecurityRecord> decode_cluster_security_state(
    std::span<const std::uint8_t> encoded) {
  auto frame = format::detail::decode_frame(
      encoded, kSecurityStateMagic,
      {kSecurityStateVersion.major, kSecurityStateVersion.minor,
       kSecurityStateVersion.minor},
      kMaxStatePayload);
  if (!frame) {
    return format::Result<ClusterSecurityRecord>::failure(
        frame.error().code, frame.error().offset, frame.error().context);
  }

  format::detail::Reader r(frame.value().payload);
  ClusterSecurityRecord out;
  std::uint8_t has_retiring = 0;
  if (!r.u64(out.last_applied_index) || !r.fixed(out.snapshot.cluster_id) ||
      !read_authority(r, out.snapshot.active_authority) || !r.u8(has_retiring)) {
    return format::Result<ClusterSecurityRecord>::failure(
        format::FormatErrc::truncated, r.position());
  }
  if (has_retiring == 1U) {
    RetiringAuthority ret;
    if (!read_authority(r, ret.authority) ||
        !r.u64(ret.activated_at_unix_seconds) ||
        !r.u64(ret.accepted_before_unix_seconds)) {
      return format::Result<ClusterSecurityRecord>::failure(
          format::FormatErrc::truncated, r.position());
    }
    out.snapshot.retiring_authority = ret;
  } else if (has_retiring != 0U) {
    return format::Result<ClusterSecurityRecord>::failure(
        format::FormatErrc::noncanonical, r.position());
  }

  std::uint32_t issuer_cnt = 0;
  std::uint32_t serial_cnt = 0;
  std::uint32_t ca_cnt = 0;
  std::uint32_t crl_cnt = 0;
  if (!r.u64(out.snapshot.maximum_certificate_lifetime_seconds) ||
      !r.u64(out.snapshot.maximum_rotation_overlap_seconds) ||
      !r.u64(out.snapshot.commit_index) || !r.u32(issuer_cnt) ||
      issuer_cnt > kMaxRevocations) {
    return format::Result<ClusterSecurityRecord>::failure(
        format::FormatErrc::invalid_field, r.position());
  }
  out.snapshot.revoked_issuers.resize(issuer_cnt);
  for (std::uint32_t i = 0; i < issuer_cnt; ++i) {
    if (!r.fixed(out.snapshot.revoked_issuers[i])) {
      return format::Result<ClusterSecurityRecord>::failure(
          format::FormatErrc::truncated, r.position());
    }
  }
  if (!r.u32(serial_cnt) || serial_cnt > kMaxRevocations) {
    return format::Result<ClusterSecurityRecord>::failure(
        format::FormatErrc::size_limit, r.position());
  }
  out.snapshot.revoked_serials.resize(serial_cnt);
  for (std::uint32_t i = 0; i < serial_cnt; ++i) {
    if (!r.var16(out.snapshot.revoked_serials[i], kMaxSerialLength)) {
      return format::Result<ClusterSecurityRecord>::failure(
          format::FormatErrc::invalid_field, r.position());
    }
  }
  if (!r.u32(ca_cnt) || ca_cnt > kMaxPemEntries) {
    return format::Result<ClusterSecurityRecord>::failure(
        format::FormatErrc::size_limit, r.position());
  }
  out.snapshot.trusted_ca_pems.reserve(ca_cnt);
  for (std::uint32_t i = 0; i < ca_cnt; ++i) {
    Bytes pem;
    if (!r.var32(pem, kMaxPemLength)) {
      return format::Result<ClusterSecurityRecord>::failure(
          format::FormatErrc::invalid_field, r.position());
    }
    out.snapshot.trusted_ca_pems.emplace_back(
        reinterpret_cast<const char*>(pem.data()), pem.size());
  }
  if (!r.u32(crl_cnt) || crl_cnt > kMaxPemEntries) {
    return format::Result<ClusterSecurityRecord>::failure(
        format::FormatErrc::size_limit, r.position());
  }
  out.snapshot.crl_pems.reserve(crl_cnt);
  for (std::uint32_t i = 0; i < crl_cnt; ++i) {
    Bytes pem;
    if (!r.var32(pem, kMaxPemLength)) {
      return format::Result<ClusterSecurityRecord>::failure(
          format::FormatErrc::invalid_field, r.position());
    }
    out.snapshot.crl_pems.emplace_back(
        reinterpret_cast<const char*>(pem.data()), pem.size());
  }
  if (r.remaining() != 0) {
    return format::Result<ClusterSecurityRecord>::failure(
        format::FormatErrc::trailing_bytes, r.position());
  }
  if (out.last_applied_index < out.snapshot.commit_index ||
      !valid(out.snapshot)) {
    return format::Result<ClusterSecurityRecord>::failure(
        format::FormatErrc::invalid_field, r.position());
  }
  return format::Result<ClusterSecurityRecord>::success(std::move(out));
}

struct StateMachine::Impl {
  mutable std::shared_mutex mutex;
  TrustSnapshot state;
  bool bootstrapped{};
  LogIndex last_applied{};
};

StateMachine::StateMachine() : impl_(std::make_unique<Impl>()) {}
StateMachine::~StateMachine() = default;
StateMachine::StateMachine(StateMachine&&) noexcept = default;
StateMachine& StateMachine::operator=(StateMachine&&) noexcept = default;

StateStatus StateMachine::apply_committed(const CommittedEntry& entry,
                                          LogIndex durable_commit_index) {
  if (entry.index == 0 || entry.term == 0 ||
      entry.index > durable_commit_index) {
    return failure(StateErrc::uncommitted_entry);
  }

  std::span<const std::uint8_t> cmd_bytes = entry.command;
  std::optional<format::RaftCommandV2> hfsc_envelope;
  if (cmd_bytes.size() >= 4 &&
      std::equal(format::kRaftCommandMagic.begin(),
                 format::kRaftCommandMagic.end(), cmd_bytes.begin())) {
    auto decoded_hfsc = format::decode_raft_command_v2(
        cmd_bytes, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
    if (!decoded_hfsc) {
      return failure(StateErrc::malformed_command);
    }
    hfsc_envelope = std::move(decoded_hfsc).value();
    constexpr std::uint64_t kExpectedFeatures =
        format::kBaseV11Feature | format::kFileVersionControlFeature;
    if ((hfsc_envelope->required_features & kExpectedFeatures) !=
        kExpectedFeatures) {
      return failure(StateErrc::malformed_command);
    }
    if (hfsc_envelope->opcode !=
            static_cast<std::uint16_t>(format::RaftCommandKindV2::rotate_ca) &&
        hfsc_envelope->opcode !=
            static_cast<std::uint16_t>(
                format::RaftCommandKindV2::revoke_issuer)) {
      return failure(StateErrc::malformed_command);
    }
    cmd_bytes = hfsc_envelope->body;
  }

  const auto command = decode_command(cmd_bytes);
  if (!command) return failure(StateErrc::malformed_command);
  if (hfsc_envelope) {
    if (hfsc_envelope->opcode != expected_opcode_for(*command)) {
      return failure(StateErrc::malformed_command);
    }
    if (hfsc_envelope->cluster_uuid != command_cluster_id(*command)) {
      return failure(StateErrc::wrong_cluster);
    }
  }

  std::unique_lock lock(impl_->mutex);
  if (entry.index <= impl_->last_applied) {
    return failure(StateErrc::stale_entry);
  }

  TrustSnapshot candidate = impl_->state;
  bool bootstrapped = impl_->bootstrapped;
  StateStatus status = std::visit(
      [&](const auto& value) { return apply(candidate, bootstrapped, value); },
      *command);
  if (!status) return status;

  candidate.commit_index = entry.index;
  impl_->state = std::move(candidate);
  impl_->bootstrapped = bootstrapped;
  impl_->last_applied = entry.index;
  return {};
}

StateStatus StateMachine::apply_committed(
    const format::RaftCommandV2& hfsc_command, LogIndex index, LogTerm term,
    LogIndex durable_commit_index) {
  auto enc = format::encode_raft_command_v2(
      hfsc_command, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
  if (!enc) return failure(StateErrc::malformed_command);
  return apply_committed(CommittedEntry{index, term, std::move(enc).value()},
                         durable_commit_index);
}

std::optional<TrustSnapshot> StateMachine::snapshot() const {
  std::shared_lock lock(impl_->mutex);
  if (!impl_->bootstrapped) return std::nullopt;
  return impl_->state;
}

std::optional<rpc::tls::AuthenticationPolicy>
StateMachine::authentication_policy() const {
  const auto current = snapshot();
  if (!current) return std::nullopt;
  rpc::tls::AuthenticationPolicy policy;
  policy.cluster_id = current->cluster_id;
  policy.active_authority_generation = current->active_authority.generation;
  if (current->retiring_authority) {
    rpc::tls::RetiringAuthority retiring;
    retiring.generation = current->retiring_authority->authority.generation;
    retiring.accepted_before_unix_seconds =
        current->retiring_authority->accepted_before_unix_seconds;
    retiring.issuer_fingerprint =
        current->retiring_authority->authority.fingerprint;
    policy.retiring_authority = retiring;
  }
  policy.maximum_certificate_lifetime_seconds =
      current->maximum_certificate_lifetime_seconds;
  policy.commit_index = current->commit_index;
  policy.active_issuer_fingerprint = current->active_authority.fingerprint;
  policy.revoked_issuers = current->revoked_issuers;
  policy.revoked_serials = current->revoked_serials;
  return policy;
}

LogIndex StateMachine::last_applied_index() const noexcept {
  std::shared_lock lock(impl_->mutex);
  return impl_->last_applied;
}

std::optional<Bytes> StateMachine::encode_persisted_state() const {
  std::shared_lock lock(impl_->mutex);
  if (!impl_->bootstrapped) return std::nullopt;
  return encode_cluster_security_state(impl_->state, impl_->last_applied);
}

StateStatus StateMachine::restore_persisted_state(
    std::span<const std::uint8_t> encoded) {
  auto decoded = decode_cluster_security_state(encoded);
  if (!decoded) return failure(StateErrc::malformed_command);
  std::unique_lock lock(impl_->mutex);
  impl_->state = std::move(decoded.value().snapshot);
  impl_->bootstrapped = true;
  impl_->last_applied = decoded.value().last_applied_index;
  return {};
}

CaRotationCoordinator::CaRotationCoordinator(
    platform::ports::RaftLogPort& raft_log, StateMachine& state_machine,
    RotationCoordinatorConfig config,
    platform::ports::RpcTransportPort* transport)
    : raft_log_(raft_log),
      state_machine_(state_machine),
      config_(std::move(config)),
      transport_(transport) {}

platform::ports::Result<RotationOutcome> CaRotationCoordinator::bootstrap(
    const BootstrapCommand& command) {
  return execute(
      command,
      static_cast<std::uint16_t>(format::RaftCommandKindV2::rotate_ca));
}

platform::ports::Result<RotationOutcome> CaRotationCoordinator::rotate(
    const RotateCommand& command) {
  return execute(
      command,
      static_cast<std::uint16_t>(format::RaftCommandKindV2::rotate_ca));
}

platform::ports::Result<RotationOutcome> CaRotationCoordinator::retire(
    const RetireCommand& command) {
  return execute(
      command,
      static_cast<std::uint16_t>(format::RaftCommandKindV2::rotate_ca));
}

platform::ports::Result<RotationOutcome> CaRotationCoordinator::revoke_issuer(
    const RevokeIssuerCommand& command) {
  return execute(
      command,
      static_cast<std::uint16_t>(format::RaftCommandKindV2::revoke_issuer));
}

platform::ports::Result<RotationOutcome> CaRotationCoordinator::revoke_serial(
    const RevokeSerialCommand& command) {
  return execute(
      command,
      static_cast<std::uint16_t>(format::RaftCommandKindV2::revoke_issuer));
}

platform::ports::Result<RotationOutcome> CaRotationCoordinator::execute(
    const Command& command, std::uint16_t opcode) {
  using Res = platform::ports::Result<RotationOutcome>;
  std::lock_guard<std::mutex> exec_lock(execute_mutex_);

  Bytes payload = encode_command(command);
  platform::ports::RaftProposeRequest req;
  req.scope = config_.scope;
  req.client_uuid = config_.client_uuid;
  req.session_epoch = config_.session_epoch == 0 ? 1 : config_.session_epoch;
  req.request_sequence = next_sequence_.fetch_add(1, std::memory_order_relaxed);
  req.opcode = opcode;
  req.required_features =
      format::kBaseV11Feature | format::kFileVersionControlFeature;
  req.body = payload;

  auto proposed = raft_log_.propose(req);
  if (!proposed) {
    return Res::failure(proposed.error());
  }

  const auto before = state_machine_.snapshot();
  auto apply_st = state_machine_.apply_committed(
      CommittedEntry{proposed.value().committed_index, proposed.value().term,
                     std::move(payload)},
      proposed.value().committed_index);
  if (!apply_st) {
    return Res::failure(map_state_errc(apply_st.code),
                        std::string(to_string(apply_st.code)));
  }

  const auto after = state_machine_.snapshot();
  const auto policy = state_machine_.authentication_policy();
  if (!after || !policy) {
    return Res::failure(platform::ports::PortErrc::internal_error,
                        "missing authentication policy after commit");
  }
  if (config_.on_policy_committed) {
    config_.on_policy_committed(*policy);
  }

  std::vector<Fingerprint> newly_revoked;
  for (const auto& fp : after->revoked_issuers) {
    if (!before || !contains_fp(before->revoked_issuers, fp)) {
      add_unique_fp(newly_revoked, fp);
    }
  }
  if (transport_ != nullptr) {
    for (const auto& fp : newly_revoked) {
      (void)transport_->close_connections_for_issuer(fp);
    }
    if (const auto* rev_iss = std::get_if<RevokeIssuerCommand>(&command)) {
      if (!contains_fp(newly_revoked, rev_iss->issuer_fingerprint)) {
        (void)transport_->close_connections_for_issuer(
            rev_iss->issuer_fingerprint);
      }
    } else if (const auto* rev_ser =
                   std::get_if<RevokeSerialCommand>(&command)) {
      (void)transport_->close_connections_for_serial(rev_ser->serial);
    }
  }

  return Res::success(RotationOutcome{proposed.value().committed_index,
                                      proposed.value().term, *policy,
                                      std::move(newly_revoked)});
}

}  // namespace harnessfs::security::ca
