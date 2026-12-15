#pragma once

#include "harnessfs/security/ca/ca.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstdint>
#include <ctime>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace harnessfs::security::ca::test_pki {

enum class KeyAlgorithm {
  ec_p256 = 1,
  ed25519 = 2,
};

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
struct X509Deleter {
  void operator()(X509* x) const noexcept { X509_free(x); }
};
struct X509CrlDeleter {
  void operator()(X509_CRL* c) const noexcept { X509_CRL_free(c); }
};
struct BioDeleter {
  void operator()(BIO* b) const noexcept { BIO_free(b); }
};
struct Asn1IntegerDeleter {
  void operator()(ASN1_INTEGER* a) const noexcept { ASN1_INTEGER_free(a); }
};
struct Asn1TimeDeleter {
  void operator()(ASN1_TIME* t) const noexcept { ASN1_TIME_free(t); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using X509CrlPtr = std::unique_ptr<X509_CRL, X509CrlDeleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using Asn1IntegerPtr = std::unique_ptr<ASN1_INTEGER, Asn1IntegerDeleter>;
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeDeleter>;

inline std::string to_hex(const Identity& id) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(32);
  for (std::uint8_t b : id) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

inline std::string bio_to_string(BIO* bio) {
  BUF_MEM* mem = nullptr;
  BIO_get_mem_ptr(bio, &mem);
  if (mem == nullptr || mem->data == nullptr || mem->length == 0) {
    return {};
  }
  return std::string(mem->data, mem->length);
}

inline EvpPkeyPtr generate_key(KeyAlgorithm algo) {
  EvpPkeyPtr key(algo == KeyAlgorithm::ec_p256
                     ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")
                     : EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
  if (!key) {
    throw std::runtime_error("EVP_PKEY_Q_keygen failed");
  }
  return key;
}

inline std::string export_key_pem(EVP_PKEY* key) {
  BioPtr bio(BIO_new(BIO_s_mem()));
  if (!bio || PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0,
                                       nullptr, nullptr) != 1) {
    throw std::runtime_error("PEM_write_bio_PrivateKey failed");
  }
  return bio_to_string(bio.get());
}

inline std::string export_cert_pem(X509* cert) {
  BioPtr bio(BIO_new(BIO_s_mem()));
  if (!bio || PEM_write_bio_X509(bio.get(), cert) != 1) {
    throw std::runtime_error("PEM_write_bio_X509 failed");
  }
  return bio_to_string(bio.get());
}

inline std::vector<std::uint8_t> export_cert_der(X509* cert) {
  const int len = i2d_X509(cert, nullptr);
  if (len <= 0) {
    throw std::runtime_error("i2d_X509 length failed");
  }
  std::vector<std::uint8_t> out(static_cast<std::size_t>(len));
  unsigned char* p = out.data();
  if (i2d_X509(cert, &p) != len) {
    throw std::runtime_error("i2d_X509 encode failed");
  }
  return out;
}

inline std::vector<std::uint8_t> pem_bytes(const std::string& pem) {
  return std::vector<std::uint8_t>(pem.begin(), pem.end());
}

inline void add_ext(X509* issuer, X509* subject, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx_nodb(&ctx);
  X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
  X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
  if (ext == nullptr) {
    throw std::runtime_error("X509V3_EXT_conf_nid failed");
  }
  if (X509_add_ext(subject, ext, -1) != 1) {
    X509_EXTENSION_free(ext);
    throw std::runtime_error("X509_add_ext failed");
  }
  X509_EXTENSION_free(ext);
}

inline void sign_x509(X509* cert, EVP_PKEY* key, KeyAlgorithm algo) {
  const EVP_MD* md = (algo == KeyAlgorithm::ec_p256) ? EVP_sha256() : nullptr;
  if (X509_sign(cert, key, md) <= 0) {
    throw std::runtime_error("X509_sign failed");
  }
}

inline void set_validity_epoch(X509* cert, std::uint64_t not_before_epoch,
                               std::uint64_t not_after_epoch) {
  Asn1TimePtr t0(ASN1_TIME_new());
  Asn1TimePtr t1(ASN1_TIME_new());
  if (!t0 || !t1 ||
      ASN1_TIME_set(t0.get(), static_cast<std::time_t>(not_before_epoch)) ==
          nullptr ||
      ASN1_TIME_set(t1.get(), static_cast<std::time_t>(not_after_epoch)) ==
          nullptr ||
      X509_set1_notBefore(cert, t0.get()) != 1 ||
      X509_set1_notAfter(cert, t1.get()) != 1) {
    throw std::runtime_error("ASN1_TIME_set validity failed");
  }
}

struct GeneratedCa {
  KeyAlgorithm algo{KeyAlgorithm::ec_p256};
  EvpPkeyPtr key;
  X509Ptr cert;
  std::string cert_pem;
  std::vector<std::uint8_t> cert_der;
  Fingerprint fingerprint{};
  std::uint64_t generation{};
};

struct GeneratedLeaf {
  std::string cert_pem;
  std::vector<std::uint8_t> cert_der;
  std::string key_pem;
  CertificateSerial serial;
};

struct GeneratedCrl {
  std::string pem;
  std::vector<std::uint8_t> der;
};

inline GeneratedCa create_ca(
    const char* common_name, std::uint64_t serial_num, std::uint64_t generation,
    KeyAlgorithm algo = KeyAlgorithm::ec_p256,
    std::uint64_t not_before_epoch = 500,
    std::uint64_t not_after_epoch = 100'000) {
  GeneratedCa ca;
  ca.algo = algo;
  ca.key = generate_key(algo);
  ca.cert.reset(X509_new());
  ca.generation = generation;
  X509* x = ca.cert.get();
  X509_set_version(x, 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), serial_num);
  set_validity_epoch(x, not_before_epoch, not_after_epoch);
  X509_set_pubkey(x, ca.key.get());

  X509_NAME* name = X509_get_subject_name(x);
  X509_NAME_add_entry_by_txt(
      name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0);
  X509_set_issuer_name(x, name);

  add_ext(x, x, NID_basic_constraints, "critical,CA:TRUE");
  add_ext(x, x, NID_key_usage, "critical,keyCertSign,cRLSign");
  add_ext(x, x, NID_subject_key_identifier, "hash");

  sign_x509(x, ca.key.get(), algo);
  unsigned int md_len = 0;
  if (X509_digest(x, EVP_sha256(), ca.fingerprint.data(), &md_len) != 1 ||
      md_len != ca.fingerprint.size()) {
    throw std::runtime_error("X509_digest CA failed");
  }
  ca.cert_pem = export_cert_pem(x);
  ca.cert_der = export_cert_der(x);
  return ca;
}

inline GeneratedCa create_intermediate_ca(
    const GeneratedCa& parent_ca, const char* common_name,
    std::uint64_t serial_num, std::uint64_t generation,
    KeyAlgorithm algo = KeyAlgorithm::ec_p256,
    std::uint64_t not_before_epoch = 500,
    std::uint64_t not_after_epoch = 100'000) {
  GeneratedCa inter;
  inter.algo = algo;
  inter.key = generate_key(algo);
  inter.cert.reset(X509_new());
  inter.generation = generation;
  X509* x = inter.cert.get();
  X509_set_version(x, 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), serial_num);
  set_validity_epoch(x, not_before_epoch, not_after_epoch);
  X509_set_pubkey(x, inter.key.get());

  X509_NAME* name = X509_get_subject_name(x);
  X509_NAME_add_entry_by_txt(
      name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0);
  X509_set_issuer_name(x, X509_get_subject_name(parent_ca.cert.get()));

  add_ext(parent_ca.cert.get(), x, NID_basic_constraints,
          "critical,CA:TRUE,pathlen:0");
  add_ext(parent_ca.cert.get(), x, NID_key_usage,
          "critical,keyCertSign,cRLSign");
  add_ext(parent_ca.cert.get(), x, NID_subject_key_identifier, "hash");

  sign_x509(x, parent_ca.key.get(), parent_ca.algo);
  unsigned int md_len = 0;
  if (X509_digest(x, EVP_sha256(), inter.fingerprint.data(), &md_len) != 1) {
    throw std::runtime_error("X509_digest intermediate failed");
  }
  inter.cert_pem = export_cert_pem(x);
  inter.cert_der = export_cert_der(x);
  return inter;
}

inline GeneratedLeaf create_leaf(
    const GeneratedCa& ca, const Identity& cluster_id, const Identity& node_id,
    std::uint64_t serial_num, const char* eku_spec = "clientAuth",
    std::uint64_t not_before_epoch = 1'000,
    std::uint64_t not_after_epoch = 1'200,
    bool include_san = true, KeyAlgorithm leaf_algo = KeyAlgorithm::ec_p256,
    std::optional<std::uint64_t> override_gen = std::nullopt,
    bool mark_ca = false, std::string_view san_override = {}) {
  EvpPkeyPtr key = generate_key(leaf_algo);
  X509Ptr x(X509_new());
  X509_set_version(x.get(), 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(x.get()), serial_num);
  set_validity_epoch(x.get(), not_before_epoch, not_after_epoch);
  X509_set_pubkey(x.get(), key.get());

  const std::uint64_t gen = override_gen.value_or(ca.generation);
  const std::string uri = "harnessfs://cluster/" + to_hex(cluster_id) +
                          "/node/" + to_hex(node_id) + "/gen/" +
                          std::to_string(gen);
  X509_NAME* subj = X509_get_subject_name(x.get());
  const std::string cn = "node-" + to_hex(node_id).substr(0, 8);
  X509_NAME_add_entry_by_txt(
      subj, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
  X509_set_issuer_name(x.get(), X509_get_subject_name(ca.cert.get()));

  add_ext(ca.cert.get(), x.get(), NID_basic_constraints,
          mark_ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
  add_ext(ca.cert.get(), x.get(), NID_key_usage,
          "critical,digitalSignature,keyEncipherment");
  if (eku_spec != nullptr && *eku_spec != '\0') {
    add_ext(ca.cert.get(), x.get(), NID_ext_key_usage, eku_spec);
  }
  if (include_san) {
    const std::string san_val =
        san_override.empty() ? ("URI:" + uri) : std::string(san_override);
    add_ext(ca.cert.get(), x.get(), NID_subject_alt_name, san_val.c_str());
  }

  sign_x509(x.get(), ca.key.get(), ca.algo);

  GeneratedLeaf leaf;
  leaf.cert_pem = export_cert_pem(x.get());
  leaf.cert_der = export_cert_der(x.get());
  leaf.key_pem = export_key_pem(key.get());
  const ASN1_INTEGER* ser = X509_get0_serialNumber(x.get());
  const unsigned char* sdata = ASN1_STRING_get0_data(ser);
  const int slen = ASN1_STRING_length(ser);
  leaf.serial.assign(sdata, sdata + slen);
  return leaf;
}

inline GeneratedCrl create_crl(
    const GeneratedCa& ca,
    const std::vector<CertificateSerial>& revoked_serials,
    std::uint64_t last_update_epoch = 500,
    std::uint64_t next_update_epoch = 100'000) {
  X509CrlPtr crl(X509_CRL_new());
  if (!crl || X509_CRL_set_version(crl.get(), 1) != 1 ||
      X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(ca.cert.get())) !=
          1) {
    throw std::runtime_error("X509_CRL init failed");
  }
  Asn1TimePtr t0(ASN1_TIME_new());
  Asn1TimePtr t1(ASN1_TIME_new());
  ASN1_TIME_set(t0.get(), static_cast<std::time_t>(last_update_epoch));
  ASN1_TIME_set(t1.get(), static_cast<std::time_t>(next_update_epoch));
  X509_CRL_set1_lastUpdate(crl.get(), t0.get());
  X509_CRL_set1_nextUpdate(crl.get(), t1.get());

  for (const auto& s : revoked_serials) {
    X509_REVOKED* rev = X509_REVOKED_new();
    Asn1IntegerPtr ser(ASN1_INTEGER_new());
    ASN1_STRING_set(ser.get(), s.data(), static_cast<int>(s.size()));
    X509_REVOKED_set_serialNumber(rev, ser.get());
    X509_REVOKED_set_revocationDate(rev, t0.get());
    X509_CRL_add0_revoked(crl.get(), rev);
  }
  X509_CRL_sort(crl.get());

  const EVP_MD* md = (ca.algo == KeyAlgorithm::ec_p256) ? EVP_sha256() : nullptr;
  if (X509_CRL_sign(crl.get(), ca.key.get(), md) <= 0) {
    throw std::runtime_error("X509_CRL_sign failed");
  }

  GeneratedCrl out;
  BioPtr bio(BIO_new(BIO_s_mem()));
  if (!bio || PEM_write_bio_X509_CRL(bio.get(), crl.get()) != 1) {
    throw std::runtime_error("PEM_write_bio_X509_CRL failed");
  }
  out.pem = bio_to_string(bio.get());

  const int dlen = i2d_X509_CRL(crl.get(), nullptr);
  if (dlen <= 0) throw std::runtime_error("i2d_X509_CRL length failed");
  out.der.resize(static_cast<std::size_t>(dlen));
  unsigned char* p = out.der.data();
  if (i2d_X509_CRL(crl.get(), &p) != dlen) {
    throw std::runtime_error("i2d_X509_CRL encode failed");
  }
  return out;
}

inline ca::CertificateEvidence make_evidence(
    const GeneratedLeaf& leaf, const GeneratedCa& ca,
    ca::CertificateEncoding encoding = ca::CertificateEncoding::der,
    rpc::tls::PeerPurpose purpose = rpc::tls::PeerPurpose::rpc_client,
    std::vector<std::vector<std::uint8_t>> crls = {},
    std::vector<std::vector<std::uint8_t>> intermediates = {}) {
  ca::CertificateEvidence ev;
  ev.certificate_bytes =
      (encoding == ca::CertificateEncoding::der) ? leaf.cert_der
                                                 : pem_bytes(leaf.cert_pem);
  ev.encoding = encoding;
  ev.intermediate_certificates = std::move(intermediates);
  ev.trust_anchors = {
      (encoding == ca::CertificateEncoding::der) ? ca.cert_der
                                                 : pem_bytes(ca.cert_pem)};
  ev.crls = std::move(crls);
  ev.expected_purpose = purpose;
  return ev;
}

}  // namespace harnessfs::security::ca::test_pki
