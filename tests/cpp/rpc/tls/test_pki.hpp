#pragma once

#include "harnessfs/rpc/tls/tls.hpp"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace harnessfs::rpc::tls::test_pki {

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); }
};
struct X509Deleter {
  void operator()(X509* x) const noexcept { X509_free(x); }
};
struct BioDeleter {
  void operator()(BIO* b) const noexcept { BIO_free(b); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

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

inline EvpPkeyPtr generate_ec_key() {
  EvpPkeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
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

struct GeneratedCa {
  EvpPkeyPtr key;
  X509Ptr cert;
  std::string cert_pem;
  std::array<std::uint8_t, 32> fingerprint{};
  std::uint64_t generation{};
};

struct GeneratedLeaf {
  std::string cert_pem;
  std::string key_pem;
  std::vector<std::uint8_t> serial;
};

inline GeneratedCa create_ca(const char* common_name, std::uint64_t serial_num,
                             std::uint64_t generation,
                             long not_before_offset = -60,
                             long not_after_offset = 86400) {
  GeneratedCa ca;
  ca.key = generate_ec_key();
  ca.cert.reset(X509_new());
  ca.generation = generation;
  X509* x = ca.cert.get();
  X509_set_version(x, 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), serial_num);
  X509_gmtime_adj(X509_getm_notBefore(x), not_before_offset);
  X509_gmtime_adj(X509_getm_notAfter(x), not_after_offset);
  X509_set_pubkey(x, ca.key.get());

  X509_NAME* name = X509_get_subject_name(x);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>(common_name),
                             -1, -1, 0);
  X509_set_issuer_name(x, name);

  add_ext(x, x, NID_basic_constraints, "critical,CA:TRUE");
  add_ext(x, x, NID_key_usage, "critical,keyCertSign,cRLSign");
  add_ext(x, x, NID_subject_key_identifier, "hash");

  if (X509_sign(x, ca.key.get(), EVP_sha256()) <= 0) {
    throw std::runtime_error("X509_sign CA failed");
  }
  unsigned int md_len = 0;
  if (X509_digest(x, EVP_sha256(), ca.fingerprint.data(), &md_len) != 1) {
    throw std::runtime_error("X509_digest CA failed");
  }
  ca.cert_pem = export_cert_pem(x);
  return ca;
}

inline GeneratedLeaf create_leaf(
    const GeneratedCa& ca, const Identity& cluster_id, const Identity& node_id,
    std::uint64_t serial_num, const char* eku_spec,
    long not_before_offset = -60, long not_after_offset = 1800,
    bool include_san = true) {
  EvpPkeyPtr key = generate_ec_key();
  X509Ptr x(X509_new());
  X509_set_version(x.get(), 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(x.get()), serial_num);
  X509_gmtime_adj(X509_getm_notBefore(x.get()), not_before_offset);
  X509_gmtime_adj(X509_getm_notAfter(x.get()), not_after_offset);
  X509_set_pubkey(x.get(), key.get());

  const std::string uri = "harnessfs://cluster/" + to_hex(cluster_id) +
                          "/node/" + to_hex(node_id) + "/gen/" +
                          std::to_string(ca.generation);
  X509_NAME* subj = X509_get_subject_name(x.get());
  const std::string cn = "node-" + to_hex(node_id).substr(0, 8);
  X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>(cn.c_str()),
                             -1, -1, 0);
  X509_set_issuer_name(x.get(), X509_get_subject_name(ca.cert.get()));

  add_ext(ca.cert.get(), x.get(), NID_basic_constraints, "critical,CA:FALSE");
  add_ext(ca.cert.get(), x.get(), NID_key_usage,
          "critical,digitalSignature,keyEncipherment");
  if (eku_spec != nullptr && *eku_spec != '\0') {
    add_ext(ca.cert.get(), x.get(), NID_ext_key_usage, eku_spec);
  }
  if (include_san) {
    const std::string san_val = "URI:" + uri;
    add_ext(ca.cert.get(), x.get(), NID_subject_alt_name, san_val.c_str());
  }

  if (X509_sign(x.get(), ca.key.get(), EVP_sha256()) <= 0) {
    throw std::runtime_error("X509_sign leaf failed");
  }

  GeneratedLeaf leaf;
  leaf.cert_pem = export_cert_pem(x.get());
  leaf.key_pem = export_key_pem(key.get());
  const ASN1_INTEGER* ser = X509_get0_serialNumber(x.get());
  const unsigned char* sdata = ASN1_STRING_get0_data(ser);
  const int slen = ASN1_STRING_length(ser);
  leaf.serial.assign(sdata, sdata + slen);
  return leaf;
}

inline std::string create_crl(const GeneratedCa& ca, std::uint64_t revoked_serial) {
  std::unique_ptr<X509_CRL, decltype(&X509_CRL_free)> crl(X509_CRL_new(), &X509_CRL_free);
  if (!crl || X509_CRL_set_version(crl.get(), 1) != 1 ||
      X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(ca.cert.get())) != 1)
    throw std::runtime_error("X509_CRL init failed");
  std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> t0(ASN1_TIME_new(), &ASN1_TIME_free),
      t1(ASN1_TIME_new(), &ASN1_TIME_free);
  X509_gmtime_adj(t0.get(), -60); X509_gmtime_adj(t1.get(), 3600);
  X509_CRL_set1_lastUpdate(crl.get(), t0.get()); X509_CRL_set1_nextUpdate(crl.get(), t1.get());
  X509_REVOKED* rev = X509_REVOKED_new();
  std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> ser(ASN1_INTEGER_new(), &ASN1_INTEGER_free);
  ASN1_INTEGER_set_uint64(ser.get(), revoked_serial);
  X509_REVOKED_set_serialNumber(rev, ser.get()); X509_REVOKED_set_revocationDate(rev, t0.get());
  X509_CRL_add0_revoked(crl.get(), rev); X509_CRL_sort(crl.get());
  if (X509_CRL_sign(crl.get(), ca.key.get(), EVP_sha256()) <= 0)
    throw std::runtime_error("X509_CRL_sign failed");
  BioPtr bio(BIO_new(BIO_s_mem()));
  if (!bio || PEM_write_bio_X509_CRL(bio.get(), crl.get()) != 1)
    throw std::runtime_error("PEM_write_bio_X509_CRL failed");
  return bio_to_string(bio.get());
}

}  // namespace harnessfs::rpc::tls::test_pki
