#pragma once

#include "harnessfs/security/ca/ca.hpp"
#include "harnessfs/session/session.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace harnessfs::capability::token {

using ClusterId = security::ca::Identity;
using PrincipalId = security::ca::Identity;
using IssuerId = std::array<std::uint8_t, 32>;
using ObjectId = std::array<std::uint8_t, 32>;
using TokenId = std::array<std::uint8_t, 16>;
using SigningKey = std::array<std::uint8_t, 32>;

// Operations are deliberately closed rather than bit flags: a signed token
// can name one operation and cannot encode a wildcard or an accidental union.
enum class Operation : std::uint8_t {
  lookup = 1,
  enumerate_directory = 2,
  read_attributes = 3,
  read_data = 4,
  mutate_directory = 5,
  mutate_file = 6,
  store_extent = 7,
  repair_extent = 8,
  remove_extent = 9,
};

[[nodiscard]] bool valid(Operation operation) noexcept;

struct Grant {
  ClusterId cluster{};
  PrincipalId principal{};
  ObjectId object{};
  Operation operation{};
  session::Term term{};
  session::SessionToken session{};
  std::uint64_t not_before_unix_seconds{};
  std::uint64_t expires_at_unix_seconds{};
  TokenId token_id{};

  friend constexpr bool operator==(const Grant&, const Grant&) = default;
};

struct Policy {
  // Every verifier independently enforces this bound, including for a token
  // carrying an otherwise authentic signature from a trusted issuer.
  std::uint64_t maximum_lifetime_seconds{300};
};

// V1 is a single canonical representation. Exact length and all reserved bits
// are checked before a token can become a VerifiedCapability.
inline constexpr std::size_t kEncodedSize = 208;
using EncodedToken = std::array<std::byte, kEncodedSize>;

struct TrustedIssuer {
  IssuerId issuer{};
  SigningKey key{};
};

struct VerifiedCapability {
  IssuerId issuer{};
  Grant grant{};

  friend constexpr bool operator==(const VerifiedCapability&,
                                   const VerifiedCapability&) = default;
};

// Uses RFC 2104 HMAC-SHA-256 over the complete canonical V1 payload. The key
// is symmetric and must remain secret on both issuer and verifier hosts.
class Issuer final {
 public:
  Issuer(IssuerId issuer, SigningKey key, Policy policy = {}) noexcept;

  // Invalid scopes, empty identities, and unbounded/empty lifetimes all fail
  // without producing a partially usable token.
  [[nodiscard]] std::optional<EncodedToken> issue(
      const Grant& grant) const noexcept;

 private:
  IssuerId issuer_{};
  SigningKey key_{};
  Policy policy_{};
};

class Verifier final {
 public:
  static constexpr std::size_t kMaximumTrustedIssuers = 32;

  explicit Verifier(Policy policy = {}) noexcept;

  // Issuers cannot be silently replaced. Rotation constructs a new verifier
  // or adds a distinct ID, and an empty trust set remains default-deny.
  [[nodiscard]] bool trust(TrustedIssuer issuer);
  [[nodiscard]] std::size_t trusted_issuer_count() const noexcept;

  // All failures are the same empty result. In particular, no unverified
  // claims are returned for malformed input, an unknown issuer, or a bad MAC.
  [[nodiscard]] std::optional<VerifiedCapability> verify(
      std::span<const std::byte> encoded,
      std::uint64_t now_unix_seconds) const noexcept;

 private:
  Policy policy_{};
  std::vector<TrustedIssuer> trusted_issuers_;
};

}  // namespace harnessfs::capability::token
