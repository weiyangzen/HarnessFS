#pragma once

#include "harnessfs/format/v2.hpp"
#include "harnessfs/platform/crypto/ed25519.hpp"
#include "harnessfs/platform/crypto/secret_buffer.hpp"
#include "harnessfs/platform/crypto/types.hpp"
#include "harnessfs/platform/ports/capability_auth_port.hpp"
#include "harnessfs/platform/ports/port_types.hpp"
#include "harnessfs/security/ca/ca.hpp"
#include "harnessfs/session/session.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace harnessfs::capability::token {

using ClusterId = platform::ports::Uuid;
using PrincipalId = platform::ports::Uuid;
using IssuerId = std::array<std::uint8_t, 32>;
using ObjectId = std::array<std::uint8_t, 32>;
using TokenId = std::array<std::uint8_t, 16>;
using PublicKey = platform::crypto::Ed25519PublicKey;
using Ed25519Seed = platform::crypto::Ed25519Seed;
using Ed25519Signature = platform::crypto::Ed25519Signature;
using KeyEpoch = platform::ports::KeyEpoch;
using AuthorityScope = platform::ports::AuthorityScope;
using InodeId = platform::ports::InodeId;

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

enum class HfscRevokeKind : std::uint8_t {
  invalid = 0,
  revoke_issuer = 1,
  revoke_serial = 2,
};

struct ParsedHfscRevoke {
  HfscRevokeKind kind{HfscRevokeKind::invalid};
  IssuerId issuer_id{};
};

[[nodiscard]] ParsedHfscRevoke parse_hfsc_revoke_command(
    const format::RaftCommandV2& cmd) noexcept;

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
  AuthorityScope scope{};
  KeyEpoch key_epoch{1};
  InodeId target_ino{};

  friend constexpr bool operator==(const Grant&, const Grant&) = default;
};

struct Policy {
  static constexpr std::uint64_t kDefaultLifetimeSeconds = 60;
  static constexpr std::uint64_t kHardMaxLifetimeSeconds = 300;
  static constexpr std::uint64_t kDefaultClockSkewSeconds = 5;

  // Defaults <= 60s; verifiers enforce hard ceiling <= 300s and skew <= 5s.
  std::uint64_t default_lifetime_seconds{kDefaultLifetimeSeconds};
  std::uint64_t maximum_lifetime_seconds{kHardMaxLifetimeSeconds};
  std::uint64_t max_clock_skew_seconds{kDefaultClockSkewSeconds};
};

[[nodiscard]] bool valid_grant(const Grant& grant, const Policy& policy) noexcept;
[[nodiscard]] bool within_clock_window(const Grant& grant, std::uint64_t now_s,
                                       std::uint64_t skew_s) noexcept;

// HFCT v2 canonical Ed25519 representation: 248 B signed prefix + 64 B Ed25519 sig.
inline constexpr std::size_t kSignedSize = 248;
inline constexpr std::size_t kSignatureSize = 64;
inline constexpr std::size_t kEncodedSize = kSignedSize + kSignatureSize;
using EncodedToken = std::array<std::byte, kEncodedSize>;

// Verifiers hold ONLY public keys and scope metadata; zero private/symmetric keys.
struct TrustedIssuer {
  IssuerId issuer{};
  PublicKey public_key{};
  KeyEpoch key_epoch{1};
  AuthorityScope scope{};

  friend bool operator==(const TrustedIssuer&, const TrustedIssuer&) = default;
};

struct VerifiedCapability {
  IssuerId issuer{};
  Grant grant{};

  friend constexpr bool operator==(const VerifiedCapability&,
                                   const VerifiedCapability&) = default;
};

// Computes the domain-separated BLAKE3 signing digest over a 248-byte HFCT v2 prefix.
[[nodiscard]] platform::crypto::Digest256 capability_v2_signing_digest(
    std::span<const std::byte> signed_prefix) noexcept;

// Decodes an HFCT v2 token without verifying its signature.
[[nodiscard]] std::optional<VerifiedCapability> decode_token_v2(
    std::span<const std::byte> encoded,
    Ed25519Signature& signature_out) noexcept;

// Asymmetric Ed25519 issuer: holds a cleansed FixedSecret<32> seed on leaders only.
class Issuer final {
 public:
  Issuer(const Issuer&) = delete;
  Issuer& operator=(const Issuer&) = delete;
  Issuer(Issuer&&) noexcept = default;
  Issuer& operator=(Issuer&&) noexcept = default;
  ~Issuer() = default;

  [[nodiscard]] static std::optional<Issuer> create(
      IssuerId issuer, platform::crypto::Ed25519KeyPair keypair,
      KeyEpoch key_epoch = 1, AuthorityScope scope = {},
      Policy policy = {}) noexcept;

  [[nodiscard]] static std::optional<Issuer> from_seed(
      IssuerId issuer, std::span<const std::uint8_t, 32> seed,
      KeyEpoch key_epoch = 1, AuthorityScope scope = {},
      Policy policy = {}) noexcept;

  [[nodiscard]] static std::optional<Issuer> generate(
      IssuerId issuer, KeyEpoch key_epoch = 1, AuthorityScope scope = {},
      Policy policy = {}) noexcept;

  [[nodiscard]] const IssuerId& issuer_id() const noexcept { return issuer_; }
  [[nodiscard]] const PublicKey& public_key() const noexcept {
    return public_key_;
  }
  [[nodiscard]] KeyEpoch key_epoch() const noexcept { return key_epoch_; }
  [[nodiscard]] const AuthorityScope& scope() const noexcept { return scope_; }
  [[nodiscard]] TrustedIssuer trusted_issuer() const noexcept;

  [[nodiscard]] std::optional<EncodedToken> issue(
      const Grant& grant) const noexcept;
  [[nodiscard]] std::optional<EncodedToken> issue_default_ttl(
      Grant grant, std::uint64_t issued_at_unix_seconds) const noexcept;

 private:
  Issuer(IssuerId issuer, PublicKey public_key,
         platform::crypto::FixedSecret<32> seed, KeyEpoch key_epoch,
         AuthorityScope scope, Policy policy) noexcept;

  IssuerId issuer_{};
  PublicKey public_key_{};
  platform::crypto::FixedSecret<32> seed_{};
  KeyEpoch key_epoch_{1};
  AuthorityScope scope_{};
  Policy policy_{};
};

// Public-key-only capability verifier with monotonic revocation and cluster epoch fencing.
class Verifier final {
 public:
  static constexpr std::size_t kMaximumTrustedIssuers = 64;

  explicit Verifier(Policy policy = {}) noexcept;

  [[nodiscard]] bool trust(TrustedIssuer issuer);
  [[nodiscard]] bool revoke_issuer(const IssuerId& issuer,
                                   std::uint64_t revoke_epoch) noexcept;
  [[nodiscard]] bool is_issuer_revoked(const IssuerId& issuer) const noexcept;
  [[nodiscard]] std::uint64_t min_cluster_epoch() const noexcept {
    return min_cluster_epoch_;
  }
  [[nodiscard]] std::size_t trusted_issuer_count() const noexcept;
  [[nodiscard]] const Policy& policy() const noexcept { return policy_; }

  [[nodiscard]] std::optional<VerifiedCapability> verify(
      std::span<const std::byte> encoded,
      std::uint64_t now_unix_seconds) const noexcept;

  [[nodiscard]] platform::ports::Result<VerifiedCapability> verify_checked(
      std::span<const std::byte> encoded, std::uint64_t now_unix_seconds,
      const AuthorityScope* expected_scope = nullptr) const noexcept;

 private:
  struct DigestHash {
    std::size_t operator()(const IssuerId& id) const noexcept;
  };

  Policy policy_{};
  std::vector<TrustedIssuer> trusted_issuers_;
  std::unordered_map<IssuerId, std::uint64_t, DigestHash> revoked_issuers_;
  std::uint64_t min_cluster_epoch_{0};
};

struct ReplayLedgerConfig {
  std::size_t capacity{65536};
  std::uint64_t max_clock_skew_seconds{Policy::kDefaultClockSkewSeconds};
};

// Thread-safe time-bucketed bounded replay ledger retaining spent token_ids
// until expires_at_s + max_clock_skew_seconds and failing closed at capacity.
class ReplayLedger final {
 public:
  using Config = ReplayLedgerConfig;

  explicit ReplayLedger(Config config = {}) noexcept;

  [[nodiscard]] platform::ports::Status check_and_mark(
      std::span<const std::uint8_t, 16> token_id, std::uint64_t expires_at_s,
      std::uint64_t now_s);
  void prune(std::uint64_t now_s);
  [[nodiscard]] platform::ports::ReplayLedgerStats stats() const noexcept;

 private:
  struct TokenIdHash {
    std::size_t operator()(const TokenId& id) const noexcept;
  };

  Config config_{};
  mutable std::mutex mutex_;
  std::unordered_set<TokenId, TokenIdHash> active_;
  std::map<std::uint64_t, std::vector<TokenId>> buckets_;
  std::uint64_t rejected_replays_{0};
  std::uint64_t overload_rejections_{0};
};

// WAL-backed durable revocation & epoch-fence store integrated with HFSC 24.
class WalRevocationLog final {
 public:
  [[nodiscard]] static platform::ports::Result<std::unique_ptr<WalRevocationLog>>
  open(const std::filesystem::path& dir);

  ~WalRevocationLog();
  WalRevocationLog(const WalRevocationLog&) = delete;
  WalRevocationLog& operator=(const WalRevocationLog&) = delete;
  WalRevocationLog(WalRevocationLog&&) noexcept;
  WalRevocationLog& operator=(WalRevocationLog&&) noexcept;

  [[nodiscard]] platform::ports::Status record_revocation(
      const IssuerId& issuer_id, std::uint64_t revoke_epoch);

  // Applies a committed HFSC revoke_issuer (opcode 24) command, optionally
  // advancing security::ca::StateMachine (cf_cluster_security) atomically.
  [[nodiscard]] platform::ports::Status apply_committed_hfsc_revoke(
      const format::RaftCommandV2& cmd, std::uint64_t commit_index,
      std::uint64_t term, std::uint64_t durable_commit_index,
      security::ca::StateMachine* ca_sm = nullptr);

  [[nodiscard]] bool is_revoked(const IssuerId& issuer_id) const noexcept;
  [[nodiscard]] std::uint64_t min_cluster_epoch() const noexcept;
  [[nodiscard]] std::vector<std::pair<IssuerId, std::uint64_t>>
  revoked_issuers() const;
  [[nodiscard]] platform::ports::Status compact_superblock();
  [[nodiscard]] platform::ports::Status close() noexcept;

 private:
  struct Impl;
  explicit WalRevocationLog(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::capability::token
