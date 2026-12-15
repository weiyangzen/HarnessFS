#include "harnessfs/platform/crypto/ed25519.hpp"
#include "harnessfs/platform/crypto/hkdf.hpp"
#include "harnessfs/platform/crypto/hmac.hpp"
#include "harnessfs/platform/crypto/random.hpp"
#include "harnessfs/platform/crypto/secret_buffer.hpp"
#include "harnessfs/platform/crypto/sha256.hpp"
#include "harnessfs/platform/crypto/types.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>

namespace harnessfs::platform::crypto {
namespace {

inline constexpr Byte kEmptyDummy = 0;

inline const Byte* non_null_ptr(std::span<const Byte> s) noexcept {
  return s.empty() ? &kEmptyDummy : s.data();
}

inline void* non_null_mut(std::span<const Byte> s) noexcept {
  return const_cast<Byte*>(non_null_ptr(s));
}

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
struct EvpMacDeleter {
  void operator()(EVP_MAC* p) const noexcept { EVP_MAC_free(p); }
};
struct EvpMacCtxDeleter {
  void operator()(EVP_MAC_CTX* p) const noexcept { EVP_MAC_CTX_free(p); }
};
struct EvpKdfDeleter {
  void operator()(EVP_KDF* p) const noexcept { EVP_KDF_free(p); }
};
struct EvpKdfCtxDeleter {
  void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); }
};
struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};

using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using MacPtr = std::unique_ptr<EVP_MAC, EvpMacDeleter>;
using MacCtxPtr = std::unique_ptr<EVP_MAC_CTX, EvpMacCtxDeleter>;
using KdfPtr = std::unique_ptr<EVP_KDF, EvpKdfDeleter>;
using KdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, EvpKdfCtxDeleter>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

constexpr std::size_t kHkdfMaxLen = 255U * 32U;

Status hkdf_derive_impl(int mode, std::span<const Byte> salt,
                        std::span<const Byte> ikm_or_prk,
                        std::span<const Byte> info,
                        std::span<Byte> out) noexcept {
  KdfPtr kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
  if (!kdf) {
    return Status::failure(CryptoErrc::crypto_backend_error);
  }
  KdfCtxPtr ctx(EVP_KDF_CTX_new(kdf.get()));
  if (!ctx) {
    return Status::failure(CryptoErrc::allocation_failed);
  }

  char digest_name[] = "SHA256";
  OSSL_PARAM params[6]{};
  std::size_t idx = 0;
  params[idx++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
  params[idx++] =
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0);
  params[idx++] = OSSL_PARAM_construct_octet_string(
      OSSL_KDF_PARAM_KEY, non_null_mut(ikm_or_prk), ikm_or_prk.size());
  if (mode != EVP_KDF_HKDF_MODE_EXPAND_ONLY) {
    params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT, non_null_mut(salt), salt.size());
  }
  if (mode != EVP_KDF_HKDF_MODE_EXTRACT_ONLY) {
    params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_INFO, non_null_mut(info), info.size());
  }
  params[idx] = OSSL_PARAM_construct_end();

  if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) != 1) {
    cleanse_memory(out.data(), out.size());
    return Status::failure(CryptoErrc::crypto_backend_error);
  }
  return Status::success();
}

}  // namespace

void cleanse_memory(void* ptr, std::size_t len) noexcept {
  if (ptr != nullptr && len > 0) {
    OPENSSL_cleanse(ptr, len);
  }
}

bool constant_time_equal(std::span<const Byte> a,
                         std::span<const Byte> b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  if (a.empty()) {
    return true;
  }
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

Status random_bytes(std::span<Byte> out) noexcept {
  std::size_t offset = 0;
  while (offset < out.size()) {
    const std::size_t rem = out.size() - offset;
    const int chunk =
        rem > static_cast<std::size_t>(std::numeric_limits<int>::max())
            ? std::numeric_limits<int>::max()
            : static_cast<int>(rem);
    if (RAND_bytes(out.data() + offset, chunk) != 1) {
      cleanse_memory(out.data(), out.size());
      return Status::failure(CryptoErrc::rng_failure);
    }
    offset += static_cast<std::size_t>(chunk);
  }
  return Status::success();
}

Result<SecretBuffer> random_secret(std::size_t size) noexcept {
  auto buf = SecretBuffer::allocate(size);
  if (!buf) {
    return buf;
  }
  const Status st = random_bytes(buf.value().mutable_view());
  if (!st) {
    return Result<SecretBuffer>::failure(st.error().code, st.error().detail);
  }
  return buf;
}

Result<std::uint64_t> random_u64() noexcept {
  std::uint64_t val = 0;
  std::array<Byte, 8> bytes{};
  const Status st = random_bytes(bytes);
  if (!st) {
    cleanse_memory(bytes.data(), bytes.size());
    return Result<std::uint64_t>::failure(st.error().code, st.error().detail);
  }
  std::memcpy(&val, bytes.data(), sizeof(val));
  cleanse_memory(bytes.data(), bytes.size());
  return Result<std::uint64_t>::success(val);
}

Result<Digest256> sha256(std::span<const Byte> data) noexcept {
  Digest256 out{};
  unsigned int out_len = 0;
  if (EVP_Digest(non_null_ptr(data), data.size(), out.data(), &out_len,
                 EVP_sha256(), nullptr) != 1 ||
      out_len != out.size()) {
    return Result<Digest256>::failure(CryptoErrc::crypto_backend_error);
  }
  return Result<Digest256>::success(out);
}

Sha256Hasher::~Sha256Hasher() {
  if (ctx_ != nullptr) {
    EVP_MD_CTX_free(static_cast<EVP_MD_CTX*>(ctx_));
    ctx_ = nullptr;
  }
}

Sha256Hasher& Sha256Hasher::operator=(Sha256Hasher&& other) noexcept {
  if (this != &other) {
    if (ctx_ != nullptr) {
      EVP_MD_CTX_free(static_cast<EVP_MD_CTX*>(ctx_));
    }
    ctx_ = other.ctx_;
    other.ctx_ = nullptr;
  }
  return *this;
}

Result<Sha256Hasher> Sha256Hasher::create() noexcept {
  Sha256Hasher hasher;
  const Status st = hasher.init();
  if (!st) {
    return Result<Sha256Hasher>::failure(st.error().code, st.error().detail);
  }
  return Result<Sha256Hasher>::success(std::move(hasher));
}

Status Sha256Hasher::init() noexcept {
  if (ctx_ == nullptr) {
    ctx_ = EVP_MD_CTX_new();
    if (ctx_ == nullptr) {
      return Status::failure(CryptoErrc::allocation_failed);
    }
  }
  if (EVP_DigestInit_ex(static_cast<EVP_MD_CTX*>(ctx_), EVP_sha256(),
                        nullptr) != 1) {
    return Status::failure(CryptoErrc::crypto_backend_error);
  }
  return Status::success();
}

Status Sha256Hasher::update(std::span<const Byte> data) noexcept {
  if (ctx_ == nullptr) {
    return Status::failure(CryptoErrc::invalid_argument);
  }
  if (!data.empty() &&
      EVP_DigestUpdate(static_cast<EVP_MD_CTX*>(ctx_), data.data(),
                       data.size()) != 1) {
    return Status::failure(CryptoErrc::crypto_backend_error);
  }
  return Status::success();
}

Result<Digest256> Sha256Hasher::finalize() noexcept {
  if (ctx_ == nullptr) {
    return Result<Digest256>::failure(CryptoErrc::invalid_argument);
  }
  Digest256 out{};
  unsigned int out_len = 0;
  if (EVP_DigestFinal_ex(static_cast<EVP_MD_CTX*>(ctx_), out.data(),
                         &out_len) != 1 ||
      out_len != out.size()) {
    return Result<Digest256>::failure(CryptoErrc::crypto_backend_error);
  }
  return Result<Digest256>::success(out);
}

Result<Digest256> hmac_sha256(std::span<const Byte> key,
                              std::span<const Byte> data) noexcept {
  HmacSha256 mac;
  Status st = mac.init(key);
  if (!st) {
    return Result<Digest256>::failure(st.error().code, st.error().detail);
  }
  st = mac.update(data);
  if (!st) {
    return Result<Digest256>::failure(st.error().code, st.error().detail);
  }
  return mac.finalize();
}

HmacSha256::~HmacSha256() {
  if (ctx_ != nullptr) {
    EVP_MAC_CTX_free(static_cast<EVP_MAC_CTX*>(ctx_));
    ctx_ = nullptr;
  }
}

HmacSha256& HmacSha256::operator=(HmacSha256&& other) noexcept {
  if (this != &other) {
    if (ctx_ != nullptr) {
      EVP_MAC_CTX_free(static_cast<EVP_MAC_CTX*>(ctx_));
    }
    ctx_ = other.ctx_;
    other.ctx_ = nullptr;
  }
  return *this;
}

Status HmacSha256::init(std::span<const Byte> key) noexcept {
  if (ctx_ == nullptr) {
    MacPtr mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
    if (!mac) {
      return Status::failure(CryptoErrc::crypto_backend_error);
    }
    ctx_ = EVP_MAC_CTX_new(mac.get());
    if (ctx_ == nullptr) {
      return Status::failure(CryptoErrc::allocation_failed);
    }
  }
  char digest_name[] = "SHA256";
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest_name, 0),
      OSSL_PARAM_construct_end(),
  };
  if (EVP_MAC_init(static_cast<EVP_MAC_CTX*>(ctx_), non_null_ptr(key),
                   key.size(), params) != 1) {
    return Status::failure(CryptoErrc::crypto_backend_error);
  }
  return Status::success();
}

Status HmacSha256::update(std::span<const Byte> data) noexcept {
  if (ctx_ == nullptr) {
    return Status::failure(CryptoErrc::invalid_argument);
  }
  if (!data.empty() &&
      EVP_MAC_update(static_cast<EVP_MAC_CTX*>(ctx_), data.data(),
                     data.size()) != 1) {
    return Status::failure(CryptoErrc::crypto_backend_error);
  }
  return Status::success();
}

Result<Digest256> HmacSha256::finalize() noexcept {
  if (ctx_ == nullptr) {
    return Result<Digest256>::failure(CryptoErrc::invalid_argument);
  }
  Digest256 out{};
  std::size_t out_len = 0;
  if (EVP_MAC_final(static_cast<EVP_MAC_CTX*>(ctx_), out.data(), &out_len,
                    out.size()) != 1 ||
      out_len != out.size()) {
    return Result<Digest256>::failure(CryptoErrc::crypto_backend_error);
  }
  return Result<Digest256>::success(out);
}

Result<Digest256> hkdf_sha256_extract(std::span<const Byte> salt,
                                      std::span<const Byte> ikm) noexcept {
  Digest256 prk{};
  const Status st = hkdf_derive_impl(EVP_KDF_HKDF_MODE_EXTRACT_ONLY, salt, ikm,
                                     {}, prk);
  if (!st) {
    return Result<Digest256>::failure(st.error().code, st.error().detail);
  }
  return Result<Digest256>::success(prk);
}

Status hkdf_sha256_expand_into(std::span<const Byte> prk,
                               std::span<const Byte> info,
                               std::span<Byte> out) noexcept {
  if (prk.size() < 32) {
    return Status::failure(CryptoErrc::invalid_length, prk.size());
  }
  if (out.size() > kHkdfMaxLen) {
    return Status::failure(CryptoErrc::invalid_length, out.size());
  }
  if (out.empty()) {
    return Status::success();
  }
  return hkdf_derive_impl(EVP_KDF_HKDF_MODE_EXPAND_ONLY, {}, prk, info, out);
}

Result<SecretBuffer> hkdf_sha256_expand(std::span<const Byte> prk,
                                        std::span<const Byte> info,
                                        std::size_t out_len) noexcept {
  if (prk.size() < 32) {
    return Result<SecretBuffer>::failure(CryptoErrc::invalid_length, prk.size());
  }
  if (out_len > kHkdfMaxLen) {
    return Result<SecretBuffer>::failure(CryptoErrc::invalid_length, out_len);
  }
  auto buf = SecretBuffer::allocate(out_len);
  if (!buf) {
    return buf;
  }
  const Status st = hkdf_sha256_expand_into(prk, info, buf.value().mutable_view());
  if (!st) {
    return Result<SecretBuffer>::failure(st.error().code, st.error().detail);
  }
  return buf;
}

Result<SecretBuffer> hkdf_sha256(std::span<const Byte> salt,
                                 std::span<const Byte> ikm,
                                 std::span<const Byte> info,
                                 std::size_t out_len) noexcept {
  if (out_len > kHkdfMaxLen) {
    return Result<SecretBuffer>::failure(CryptoErrc::invalid_length, out_len);
  }
  auto buf = SecretBuffer::allocate(out_len);
  if (!buf) {
    return buf;
  }
  if (out_len == 0) {
    return buf;
  }
  const Status st = hkdf_derive_impl(EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND, salt,
                                     ikm, info, buf.value().mutable_view());
  if (!st) {
    return Result<SecretBuffer>::failure(st.error().code, st.error().detail);
  }
  return buf;
}

Result<Ed25519KeyPair> ed25519_generate() noexcept {
  PkeyCtxPtr pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
  if (!pctx) {
    return Result<Ed25519KeyPair>::failure(CryptoErrc::allocation_failed);
  }
  EVP_PKEY* raw_pkey = nullptr;
  if (EVP_PKEY_keygen_init(pctx.get()) != 1 ||
      EVP_PKEY_keygen(pctx.get(), &raw_pkey) != 1 || raw_pkey == nullptr) {
    return Result<Ed25519KeyPair>::failure(CryptoErrc::crypto_backend_error);
  }
  PkeyPtr pkey(raw_pkey);

  Ed25519KeyPair kp;
  std::size_t seed_len = kp.seed.size();
  std::size_t pub_len = kp.public_key.size();
  if (EVP_PKEY_get_raw_private_key(pkey.get(), kp.seed.mutable_data(),
                                   &seed_len) != 1 ||
      seed_len != 32 ||
      EVP_PKEY_get_raw_public_key(pkey.get(), kp.public_key.data(),
                                  &pub_len) != 1 ||
      pub_len != 32) {
    kp.seed.reset();
    return Result<Ed25519KeyPair>::failure(CryptoErrc::crypto_backend_error);
  }
  return Result<Ed25519KeyPair>::success(std::move(kp));
}

Result<Ed25519KeyPair> ed25519_from_seed(
    std::span<const Byte, 32> seed) noexcept {
  PkeyPtr pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                            seed.data(), seed.size()));
  if (!pkey) {
    return Result<Ed25519KeyPair>::failure(CryptoErrc::invalid_key);
  }
  Ed25519KeyPair kp;
  kp.seed = FixedSecret<32>::from_array(seed);
  std::size_t pub_len = kp.public_key.size();
  if (EVP_PKEY_get_raw_public_key(pkey.get(), kp.public_key.data(),
                                  &pub_len) != 1 ||
      pub_len != 32) {
    kp.seed.reset();
    return Result<Ed25519KeyPair>::failure(CryptoErrc::crypto_backend_error);
  }
  return Result<Ed25519KeyPair>::success(std::move(kp));
}

Result<Ed25519Signature> ed25519_sign(
    std::span<const Byte, 32> seed, std::span<const Byte> message) noexcept {
  PkeyPtr pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                            seed.data(), seed.size()));
  if (!pkey) {
    return Result<Ed25519Signature>::failure(CryptoErrc::invalid_key);
  }
  MdCtxPtr mdctx(EVP_MD_CTX_new());
  if (!mdctx) {
    return Result<Ed25519Signature>::failure(CryptoErrc::allocation_failed);
  }
  if (EVP_DigestSignInit(mdctx.get(), nullptr, nullptr, nullptr, pkey.get()) !=
      1) {
    return Result<Ed25519Signature>::failure(CryptoErrc::crypto_backend_error);
  }
  Ed25519Signature sig{};
  std::size_t sig_len = sig.size();
  if (EVP_DigestSign(mdctx.get(), sig.data(), &sig_len, non_null_ptr(message),
                     message.size()) != 1 ||
      sig_len != sig.size()) {
    return Result<Ed25519Signature>::failure(CryptoErrc::crypto_backend_error);
  }
  return Result<Ed25519Signature>::success(sig);
}

bool ed25519_verify(std::span<const Byte, 32> public_key,
                    std::span<const Byte> message,
                    std::span<const Byte, 64> signature) noexcept {
  PkeyPtr pkey(EVP_PKEY_new_raw_public_key(
      EVP_PKEY_ED25519, nullptr, public_key.data(), public_key.size()));
  if (!pkey) {
    return false;
  }
  MdCtxPtr mdctx(EVP_MD_CTX_new());
  if (!mdctx) {
    return false;
  }
  if (EVP_DigestVerifyInit(mdctx.get(), nullptr, nullptr, nullptr,
                           pkey.get()) != 1) {
    return false;
  }
  return EVP_DigestVerify(mdctx.get(), signature.data(), signature.size(),
                          non_null_ptr(message), message.size()) == 1;
}

}  // namespace harnessfs::platform::crypto
