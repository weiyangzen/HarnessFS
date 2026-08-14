#include "harnessfs/capability/token/token.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <utility>

namespace harnessfs::capability::token {
namespace {

constexpr std::array<std::byte, 4> kMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'C'}, std::byte{'T'}};
constexpr std::uint8_t kVersion = 1;
constexpr std::uint8_t kHmacSha256 = 1;
constexpr std::size_t kSignatureSize = 32;
constexpr std::size_t kSignedSize = kEncodedSize - kSignatureSize;
static_assert(ClusterId{}.size() == 16);
static_assert(PrincipalId{}.size() == 16);
static_assert(kSignedSize == 176);

template <class T>
bool all_zero(const T& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](auto byte) { return byte == 0; });
}

bool valid_key(const SigningKey& key) noexcept { return !all_zero(key); }

bool valid_grant(const Grant& grant, const Policy& policy) noexcept {
  return policy.maximum_lifetime_seconds != 0 && !all_zero(grant.cluster) &&
         !all_zero(grant.principal) && !all_zero(grant.object) &&
         valid(grant.operation) && grant.term != 0 &&
         !grant.session.client.nil() && grant.session.fencing_epoch != 0 &&
         grant.not_before_unix_seconds != 0 &&
         grant.expires_at_unix_seconds > grant.not_before_unix_seconds &&
         grant.expires_at_unix_seconds - grant.not_before_unix_seconds <=
             policy.maximum_lifetime_seconds &&
         !all_zero(grant.token_id);
}

class Writer {
 public:
  explicit Writer(std::span<std::byte> output) : output_(output) {}

  void u8(std::uint8_t value) { output_[offset_++] = std::byte{value}; }

  void u64(std::uint64_t value) {
    for (unsigned shift = 64; shift != 0; shift -= 8) {
      u8(static_cast<std::uint8_t>(value >> (shift - 8)));
    }
  }

  template <class T>
  void bytes(const T& value) {
    for (const auto byte : value) u8(static_cast<std::uint8_t>(byte));
  }

 private:
  std::span<std::byte> output_;
  std::size_t offset_{};
};

class Reader {
 public:
  explicit Reader(std::span<const std::byte> input) : input_(input) {}

  bool u8(std::uint8_t& value) {
    if (offset_ == input_.size()) return false;
    value = std::to_integer<std::uint8_t>(input_[offset_++]);
    return true;
  }

  bool u64(std::uint64_t& value) {
    if (input_.size() - offset_ < sizeof(value)) return false;
    value = 0;
    for (unsigned index = 0; index != sizeof(value); ++index) {
      value = (value << 8U) |
              std::to_integer<std::uint8_t>(input_[offset_++]);
    }
    return true;
  }

  template <class T>
  bool bytes(T& value) {
    if (input_.size() - offset_ < value.size()) return false;
    for (auto& byte : value) {
      byte = std::to_integer<std::uint8_t>(input_[offset_++]);
    }
    return true;
  }

  [[nodiscard]] bool empty() const noexcept { return offset_ == input_.size(); }

 private:
  std::span<const std::byte> input_;
  std::size_t offset_{};
};

constexpr std::array<std::uint32_t, 64> kSha256RoundConstants{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

class Sha256 {
 public:
  void update(std::span<const std::byte> input) noexcept {
    for (const auto byte : input) {
      block_[block_size_++] = std::to_integer<std::uint8_t>(byte);
      ++message_size_;
      if (block_size_ == block_.size()) {
        compress();
        block_size_ = 0;
      }
    }
  }

  std::array<std::uint8_t, 32> finish() noexcept {
    const std::uint64_t bit_size = message_size_ * 8U;
    block_[block_size_++] = 0x80U;
    if (block_size_ > 56) {
      std::fill(block_.begin() + static_cast<std::ptrdiff_t>(block_size_),
                block_.end(), 0);
      compress();
      block_size_ = 0;
    }
    std::fill(block_.begin() + static_cast<std::ptrdiff_t>(block_size_),
              block_.begin() + 56, 0);
    for (unsigned index = 0; index != 8; ++index) {
      block_[63 - index] = static_cast<std::uint8_t>(bit_size >> (index * 8U));
    }
    compress();

    std::array<std::uint8_t, 32> digest{};
    for (std::size_t index = 0; index != state_.size(); ++index) {
      for (unsigned byte = 0; byte != 4; ++byte) {
        digest[index * 4 + byte] = static_cast<std::uint8_t>(
            state_[index] >> ((3U - byte) * 8U));
      }
    }
    return digest;
  }

 private:
  static std::uint32_t choose(std::uint32_t x, std::uint32_t y,
                              std::uint32_t z) noexcept {
    return (x & y) ^ (~x & z);
  }

  static std::uint32_t majority(std::uint32_t x, std::uint32_t y,
                                std::uint32_t z) noexcept {
    return (x & y) ^ (x & z) ^ (y & z);
  }

  void compress() noexcept {
    std::array<std::uint32_t, 64> words{};
    for (std::size_t index = 0; index != 16; ++index) {
      const auto offset = index * 4;
      words[index] = (static_cast<std::uint32_t>(block_[offset]) << 24U) |
                     (static_cast<std::uint32_t>(block_[offset + 1]) << 16U) |
                     (static_cast<std::uint32_t>(block_[offset + 2]) << 8U) |
                     static_cast<std::uint32_t>(block_[offset + 3]);
    }
    for (std::size_t index = 16; index != words.size(); ++index) {
      const auto s0 = std::rotr(words[index - 15], 7) ^
                      std::rotr(words[index - 15], 18) ^
                      (words[index - 15] >> 3U);
      const auto s1 = std::rotr(words[index - 2], 17) ^
                      std::rotr(words[index - 2], 19) ^
                      (words[index - 2] >> 10U);
      words[index] = words[index - 16] + s0 + words[index - 7] + s1;
    }

    auto a = state_[0];
    auto b = state_[1];
    auto c = state_[2];
    auto d = state_[3];
    auto e = state_[4];
    auto f = state_[5];
    auto g = state_[6];
    auto h = state_[7];
    for (std::size_t index = 0; index != words.size(); ++index) {
      const auto sum1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
      const auto temporary1 =
          h + sum1 + choose(e, f, g) + kSha256RoundConstants[index] +
          words[index];
      const auto sum0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
      const auto temporary2 = sum0 + majority(a, b, c);
      h = g;
      g = f;
      f = e;
      e = d + temporary1;
      d = c;
      c = b;
      b = a;
      a = temporary1 + temporary2;
    }
    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
  }

  std::array<std::uint32_t, 8> state_{
      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
      0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
  std::array<std::uint8_t, 64> block_{};
  std::size_t block_size_{};
  std::uint64_t message_size_{};
};

std::array<std::uint8_t, 32> hmac_sha256(
    const SigningKey& key, std::span<const std::byte> message) noexcept {
  std::array<std::byte, 64> inner_pad{};
  std::array<std::byte, 64> outer_pad{};
  for (std::size_t index = 0; index != inner_pad.size(); ++index) {
    const auto key_byte = index < key.size() ? key[index] : 0U;
    inner_pad[index] = std::byte{static_cast<std::uint8_t>(key_byte ^ 0x36U)};
    outer_pad[index] = std::byte{static_cast<std::uint8_t>(key_byte ^ 0x5cU)};
  }

  Sha256 inner;
  inner.update(inner_pad);
  inner.update(message);
  const auto inner_digest = inner.finish();
  Sha256 outer;
  outer.update(outer_pad);
  outer.update(std::as_bytes(std::span{inner_digest}));
  return outer.finish();
}

bool constant_time_equal(std::span<const std::byte> left,
                         const std::array<std::uint8_t, 32>& right) noexcept {
  if (left.size() != right.size()) return false;
  std::uint8_t difference{};
  for (std::size_t index = 0; index != right.size(); ++index) {
    difference |= std::to_integer<std::uint8_t>(left[index]) ^ right[index];
  }
  return difference == 0;
}

void encode_payload(EncodedToken& encoded, const IssuerId& issuer,
                    const Grant& grant) {
  Writer writer(std::span<std::byte>{encoded}.first(kSignedSize));
  writer.bytes(kMagic);
  writer.u8(kVersion);
  writer.u8(kHmacSha256);
  writer.u8(0);
  writer.u8(0);
  writer.bytes(grant.cluster);
  writer.bytes(issuer);
  writer.bytes(grant.principal);
  writer.bytes(grant.object);
  writer.u8(static_cast<std::uint8_t>(grant.operation));
  for (unsigned index = 0; index != 7; ++index) writer.u8(0);
  writer.u64(grant.term);
  writer.bytes(grant.session.client.bytes);
  writer.u64(grant.session.fencing_epoch);
  writer.u64(grant.not_before_unix_seconds);
  writer.u64(grant.expires_at_unix_seconds);
  writer.bytes(grant.token_id);
}

std::optional<VerifiedCapability> decode_payload(
    std::span<const std::byte> payload) noexcept {
  Reader reader(payload);
  std::array<std::uint8_t, 4> magic{};
  std::uint8_t version{};
  std::uint8_t algorithm{};
  std::uint8_t reserved{};
  VerifiedCapability capability;
  std::uint8_t operation{};
  if (!reader.bytes(magic) || magic != std::array<std::uint8_t, 4>{'H', 'F', 'C', 'T'} ||
      !reader.u8(version) || version != kVersion ||
      !reader.u8(algorithm) || algorithm != kHmacSha256 ||
      !reader.u8(reserved) || reserved != 0 ||
      !reader.u8(reserved) || reserved != 0 ||
      !reader.bytes(capability.grant.cluster) ||
      !reader.bytes(capability.issuer) ||
      !reader.bytes(capability.grant.principal) ||
      !reader.bytes(capability.grant.object) || !reader.u8(operation)) {
    return std::nullopt;
  }
  for (unsigned index = 0; index != 7; ++index) {
    if (!reader.u8(reserved) || reserved != 0) return std::nullopt;
  }
  capability.grant.operation = static_cast<Operation>(operation);
  if (!reader.u64(capability.grant.term) ||
      !reader.bytes(capability.grant.session.client.bytes) ||
      !reader.u64(capability.grant.session.fencing_epoch) ||
      !reader.u64(capability.grant.not_before_unix_seconds) ||
      !reader.u64(capability.grant.expires_at_unix_seconds) ||
      !reader.bytes(capability.grant.token_id) || !reader.empty()) {
    return std::nullopt;
  }
  return capability;
}

}  // namespace

bool valid(Operation operation) noexcept {
  const auto value = static_cast<std::uint8_t>(operation);
  return value >= static_cast<std::uint8_t>(Operation::lookup) &&
         value <= static_cast<std::uint8_t>(Operation::remove_extent);
}

Issuer::Issuer(IssuerId issuer, SigningKey key, Policy policy) noexcept
    : issuer_(issuer), key_(key), policy_(policy) {}

std::optional<EncodedToken> Issuer::issue(const Grant& grant) const noexcept {
  if (all_zero(issuer_) || !valid_key(key_) ||
      !valid_grant(grant, policy_)) {
    return std::nullopt;
  }
  EncodedToken encoded{};
  encode_payload(encoded, issuer_, grant);
  const auto signature = hmac_sha256(
      key_, std::span<const std::byte>{encoded}.first(kSignedSize));
  std::transform(signature.begin(), signature.end(),
                 encoded.begin() + static_cast<std::ptrdiff_t>(kSignedSize),
                 [](std::uint8_t byte) { return std::byte{byte}; });
  return encoded;
}

Verifier::Verifier(Policy policy) noexcept : policy_(policy) {}

bool Verifier::trust(TrustedIssuer issuer) {
  if (trusted_issuers_.size() == kMaximumTrustedIssuers ||
      all_zero(issuer.issuer) || !valid_key(issuer.key) ||
      std::any_of(trusted_issuers_.begin(), trusted_issuers_.end(),
                  [&issuer](const auto& present) {
                    return present.issuer == issuer.issuer;
                  })) {
    return false;
  }
  trusted_issuers_.push_back(std::move(issuer));
  return true;
}

std::size_t Verifier::trusted_issuer_count() const noexcept {
  return trusted_issuers_.size();
}

std::optional<VerifiedCapability> Verifier::verify(
    std::span<const std::byte> encoded,
    std::uint64_t now_unix_seconds) const noexcept {
  if (encoded.size() != kEncodedSize || policy_.maximum_lifetime_seconds == 0) {
    return std::nullopt;
  }
  const auto payload = encoded.first(kSignedSize);
  const auto decoded = decode_payload(payload);
  if (!decoded) return std::nullopt;

  const auto trusted = std::find_if(
      trusted_issuers_.begin(), trusted_issuers_.end(),
      [&decoded](const auto& candidate) {
        return candidate.issuer == decoded->issuer;
      });
  if (trusted == trusted_issuers_.end()) return std::nullopt;
  const auto expected = hmac_sha256(trusted->key, payload);
  if (!constant_time_equal(encoded.last(kSignatureSize), expected) ||
      !valid_grant(decoded->grant, policy_) ||
      now_unix_seconds < decoded->grant.not_before_unix_seconds ||
      now_unix_seconds >= decoded->grant.expires_at_unix_seconds) {
    return std::nullopt;
  }
  return decoded;
}

}  // namespace harnessfs::capability::token
