#include "harnessfs/capability/token/token.hpp"

#include "harnessfs/platform/crypto/blake3.hpp"
#include "harnessfs/platform/wal/superblock.hpp"
#include "harnessfs/platform/wal/wal_log.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <string_view>
#include <utility>

namespace harnessfs::capability::token {
namespace ports = platform::ports;

namespace {

constexpr std::array<std::byte, 4> kMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'C'}, std::byte{'T'}};
constexpr std::uint8_t kVersion = 2;
constexpr std::uint8_t kEd25519 = 2;
constexpr std::string_view kCapV2Domain{"HFS-CAP-v2\0", 11};
constexpr std::uint32_t kRevWalRecordType = 1;
constexpr std::uint32_t kRevSbMagic = 0x52434648U;  // HFCR
constexpr std::uint16_t kRevSbVersion = 1;

static_assert(ClusterId{}.size() == 16 && PrincipalId{}.size() == 16);
static_assert(kSignedSize == 248 && kSignatureSize == 64 && kEncodedSize == 312);

template <class T>
bool all_zero(const T& value) noexcept {
  return std::all_of(value.begin(), value.end(), [](auto b) { return b == 0; });
}

bool valid_policy(const Policy& p) noexcept {
  return p.default_lifetime_seconds >= 1 &&
         p.default_lifetime_seconds <= Policy::kDefaultLifetimeSeconds &&
         p.maximum_lifetime_seconds >= 1 &&
         p.max_clock_skew_seconds <= Policy::kDefaultClockSkewSeconds;
}

std::uint64_t effective_max_lifetime(const Policy& p) noexcept {
  return std::min(p.maximum_lifetime_seconds, Policy::kHardMaxLifetimeSeconds);
}

std::uint64_t effective_skew(const Policy& p) noexcept {
  return std::min(p.max_clock_skew_seconds, Policy::kDefaultClockSkewSeconds);
}

template <std::size_t N>
bool ct_equal_arr(const std::array<std::uint8_t, N>& a,
                  const std::array<std::uint8_t, N>& b) noexcept {
  return platform::crypto::constant_time_equal(
      std::span<const platform::crypto::Byte>(a),
      std::span<const platform::crypto::Byte>(b));
}

class Writer {
 public:
  explicit Writer(std::span<std::byte> out) : out_(out) {}
  void u8(std::uint8_t v) { out_[off_++] = std::byte{v}; }
  void u16(std::uint16_t v) {
    for (unsigned s = 0; s != 16; s += 8) u8(static_cast<std::uint8_t>(v >> s));
  }
  void u64(std::uint64_t v) {
    for (unsigned s = 0; s != 64; s += 8) u8(static_cast<std::uint8_t>(v >> s));
  }
  template <class T>
  void bytes(const T& v) {
    for (const auto b : v) u8(static_cast<std::uint8_t>(b));
  }

 private:
  std::span<std::byte> out_;
  std::size_t off_{};
};

class Reader {
 public:
  explicit Reader(std::span<const std::byte> in) : in_(in) {}
  bool u8(std::uint8_t& v) {
    if (remaining() < 1) return false;
    v = std::to_integer<std::uint8_t>(in_[off_++]);
    return true;
  }
  bool u16(std::uint16_t& v) {
    std::uint64_t w{};
    if (!integer(2, w)) return false;
    v = static_cast<std::uint16_t>(w);
    return true;
  }
  bool u64(std::uint64_t& v) { return integer(8, v); }
  template <class T>
  bool bytes(T& v) {
    if (remaining() < v.size()) return false;
    for (auto& b : v) b = std::to_integer<std::uint8_t>(in_[off_++]);
    return true;
  }
  [[nodiscard]] bool empty() const noexcept { return off_ == in_.size(); }

 private:
  [[nodiscard]] std::size_t remaining() const noexcept { return in_.size() - off_; }
  bool integer(std::size_t count, std::uint64_t& v) {
    if (remaining() < count) return false;
    v = 0;
    for (std::size_t i = 0; i != count; ++i) {
      v |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(in_[off_++]))
           << (i * 8U);
    }
    return true;
  }
  std::span<const std::byte> in_;
  std::size_t off_{};
};

void encode_prefix(std::span<std::byte, kSignedSize> prefix,
                   const IssuerId& issuer, const Grant& g) noexcept {
  Writer w(prefix);
  w.bytes(kMagic);
  w.u8(kVersion);
  w.u8(kEd25519);
  w.u16(0);
  w.bytes(g.scope.cluster_uuid);
  w.bytes(g.scope.cell_uuid);
  w.bytes(g.scope.authority_scope_id);
  w.u64(g.scope.authority_epoch);
  w.bytes(issuer);
  w.u64(g.key_epoch);
  w.bytes(g.principal);
  w.bytes(g.object);
  w.u64(g.target_ino);
  w.u8(static_cast<std::uint8_t>(g.operation));
  for (unsigned i = 0; i != 7; ++i) w.u8(0);
  w.u64(g.term);
  w.bytes(g.session.client.bytes);
  w.u64(g.session.fencing_epoch);
  w.u64(g.not_before_unix_seconds);
  w.u64(g.expires_at_unix_seconds);
  w.bytes(g.token_id);
}

bool scope_compatible(const AuthorityScope& a, const AuthorityScope& b) noexcept {
  return ct_equal_arr(a.cluster_uuid, b.cluster_uuid) &&
         ct_equal_arr(a.cell_uuid, b.cell_uuid) &&
         ct_equal_arr(a.authority_scope_id, b.authority_scope_id);
}

}  // namespace

bool valid(Operation operation) noexcept {
  const auto v = static_cast<std::uint8_t>(operation);
  return v >= static_cast<std::uint8_t>(Operation::lookup) &&
         v <= static_cast<std::uint8_t>(Operation::remove_extent);
}

bool valid_grant(const Grant& g, const Policy& p) noexcept {
  return valid_policy(p) && !all_zero(g.cluster) && !all_zero(g.principal) &&
         !all_zero(g.object) && valid(g.operation) && g.term != 0 &&
         !g.session.client.nil() && g.session.fencing_epoch != 0 &&
         g.not_before_unix_seconds != 0 &&
         g.expires_at_unix_seconds > g.not_before_unix_seconds &&
         g.key_epoch != 0 && !all_zero(g.token_id) &&
         (g.expires_at_unix_seconds - g.not_before_unix_seconds) <=
             effective_max_lifetime(p);
}

bool within_clock_window(const Grant& g, std::uint64_t now_s,
                         std::uint64_t skew_s) noexcept {
  const std::uint64_t lhs =
      now_s > std::numeric_limits<std::uint64_t>::max() - skew_s
          ? std::numeric_limits<std::uint64_t>::max()
          : now_s + skew_s;
  const std::uint64_t upper =
      g.expires_at_unix_seconds > std::numeric_limits<std::uint64_t>::max() - skew_s
          ? std::numeric_limits<std::uint64_t>::max()
          : g.expires_at_unix_seconds + skew_s;
  return lhs >= g.not_before_unix_seconds && now_s < upper;
}

ParsedHfscRevoke parse_hfsc_revoke_command(
    const format::RaftCommandV2& cmd) noexcept {
  if (cmd.opcode !=
      static_cast<std::uint16_t>(format::RaftCommandKindV2::revoke_issuer)) {
    return {};
  }
  const auto& b = cmd.body;
  if (b.size() >= 5 && b[0] == 'H' && b[1] == 'C' && b[2] == 'A' &&
      b[3] == 2) {
    if (b.size() < 21 ||
        !platform::crypto::constant_time_equal(
            std::span<const std::uint8_t>(b.data() + 5, 16),
            std::span<const std::uint8_t>(cmd.cluster_uuid))) {
      return {};
    }
    if (b[4] == 4) {
      if (b.size() != 53) return {};
      IssuerId id{};
      std::copy_n(b.begin() + 21, 32, id.begin());
      if (all_zero(id)) return {};
      return {HfscRevokeKind::revoke_issuer, id};
    }
    if (b[4] == 5) {
      if (b.size() < 24) return {};
      const std::size_t slen = static_cast<std::size_t>(b[21]) |
                               (static_cast<std::size_t>(b[22]) << 8U);
      if (slen == 0 || slen > 20 || b.size() != 23 + slen) return {};
      const bool non_zero = std::any_of(
          b.begin() + 23, b.end(), [](std::uint8_t v) { return v != 0; });
      return non_zero ? ParsedHfscRevoke{HfscRevokeKind::revoke_serial, {}}
                      : ParsedHfscRevoke{};
    }
    return {};
  }
  if (b.size() == 32) {
    IssuerId id{};
    std::copy_n(b.begin(), 32, id.begin());
    if (all_zero(id)) return {};
    return {HfscRevokeKind::revoke_issuer, id};
  }
  return {};
}

platform::crypto::Digest256 capability_v2_signing_digest(
    std::span<const std::byte> signed_prefix) noexcept {
  platform::crypto::Blake3Hasher hasher;
  hasher.update(kCapV2Domain);
  hasher.update(signed_prefix);
  return hasher.finalize();
}

std::optional<VerifiedCapability> decode_token_v2(
    std::span<const std::byte> encoded,
    Ed25519Signature& signature_out) noexcept {
  if (encoded.size() != kEncodedSize) return std::nullopt;
  Reader reader(encoded.first(kSignedSize));
  std::array<std::uint8_t, 4> magic{};
  std::uint8_t version{}, algorithm{}, op{}, rb{};
  std::uint16_t res0{};
  VerifiedCapability cap;
  if (!reader.bytes(magic) ||
      magic != std::array<std::uint8_t, 4>{'H', 'F', 'C', 'T'} ||
      !reader.u8(version) || version != kVersion || !reader.u8(algorithm) ||
      algorithm != kEd25519 || !reader.u16(res0) || res0 != 0 ||
      !reader.bytes(cap.grant.scope.cluster_uuid) ||
      !reader.bytes(cap.grant.scope.cell_uuid) ||
      !reader.bytes(cap.grant.scope.authority_scope_id) ||
      !reader.u64(cap.grant.scope.authority_epoch) || !reader.bytes(cap.issuer) ||
      !reader.u64(cap.grant.key_epoch) || !reader.bytes(cap.grant.principal) ||
      !reader.bytes(cap.grant.object) || !reader.u64(cap.grant.target_ino) ||
      !reader.u8(op)) {
    return std::nullopt;
  }
  for (unsigned i = 0; i != 7; ++i) {
    if (!reader.u8(rb) || rb != 0) return std::nullopt;
  }
  cap.grant.operation = static_cast<Operation>(op);
  if (!reader.u64(cap.grant.term) || !reader.bytes(cap.grant.session.client.bytes) ||
      !reader.u64(cap.grant.session.fencing_epoch) ||
      !reader.u64(cap.grant.not_before_unix_seconds) ||
      !reader.u64(cap.grant.expires_at_unix_seconds) ||
      !reader.bytes(cap.grant.token_id) || !reader.empty()) {
    return std::nullopt;
  }
  cap.grant.cluster = cap.grant.scope.cluster_uuid;
  const auto sig_span = encoded.last(kSignatureSize);
  for (std::size_t i = 0; i != kSignatureSize; ++i) {
    signature_out[i] = std::to_integer<std::uint8_t>(sig_span[i]);
  }
  return all_zero(signature_out) ? std::nullopt : std::optional{std::move(cap)};
}

Issuer::Issuer(IssuerId issuer, PublicKey public_key,
               platform::crypto::FixedSecret<32> seed, KeyEpoch key_epoch,
               AuthorityScope scope, Policy policy) noexcept
    : issuer_(issuer),
      public_key_(public_key),
      seed_(std::move(seed)),
      key_epoch_(key_epoch),
      scope_(scope),
      policy_(policy) {}

std::optional<Issuer> Issuer::create(IssuerId issuer,
                                     platform::crypto::Ed25519KeyPair kp,
                                     KeyEpoch key_epoch, AuthorityScope scope,
                                     Policy policy) noexcept {
  if (all_zero(issuer) || all_zero(kp.public_key) || all_zero(kp.seed.view()) ||
      key_epoch == 0 || !valid_policy(policy)) {
    return std::nullopt;
  }
  auto derived = platform::crypto::ed25519_from_seed(kp.seed);
  if (!derived || !ct_equal_arr(derived.value().public_key, kp.public_key)) {
    return std::nullopt;
  }
  return Issuer(issuer, kp.public_key, std::move(kp.seed), key_epoch, scope, policy);
}

std::optional<Issuer> Issuer::from_seed(IssuerId issuer,
                                        std::span<const std::uint8_t, 32> seed,
                                        KeyEpoch key_epoch, AuthorityScope scope,
                                        Policy policy) noexcept {
  if (all_zero(issuer) || key_epoch == 0 || !valid_policy(policy) ||
      std::all_of(seed.begin(), seed.end(), [](auto b) { return b == 0; })) {
    return std::nullopt;
  }
  auto kp = platform::crypto::ed25519_from_seed(seed);
  if (!kp) return std::nullopt;
  return Issuer(issuer, kp.value().public_key, std::move(kp.value().seed),
                key_epoch, scope, policy);
}

std::optional<Issuer> Issuer::generate(IssuerId issuer, KeyEpoch key_epoch,
                                       AuthorityScope scope, Policy policy) noexcept {
  if (all_zero(issuer) || key_epoch == 0 || !valid_policy(policy)) return std::nullopt;
  auto kp = platform::crypto::ed25519_generate();
  if (!kp) return std::nullopt;
  return Issuer(issuer, kp.value().public_key, std::move(kp.value().seed),
                key_epoch, scope, policy);
}

TrustedIssuer Issuer::trusted_issuer() const noexcept {
  return {issuer_, public_key_, key_epoch_, scope_};
}

std::optional<EncodedToken> Issuer::issue(const Grant& grant) const noexcept {
  if (all_zero(issuer_) || all_zero(seed_.view()) || !valid_grant(grant, policy_)) {
    return std::nullopt;
  }
  Grant normalized = grant;
  if (all_zero(normalized.scope.cluster_uuid)) {
    normalized.scope = scope_;
    normalized.scope.cluster_uuid = normalized.cluster;
  } else if (!ct_equal_arr(normalized.scope.cluster_uuid, normalized.cluster)) {
    return std::nullopt;
  }
  if (!all_zero(scope_.cluster_uuid) &&
      (!scope_compatible(normalized.scope, scope_) ||
       normalized.scope.authority_epoch < scope_.authority_epoch)) {
    return std::nullopt;
  }
  if (normalized.key_epoch != key_epoch_) return std::nullopt;

  EncodedToken encoded{};
  const auto prefix_span = std::span<std::byte, kSignedSize>{encoded.data(), kSignedSize};
  encode_prefix(prefix_span, issuer_, normalized);
  const auto digest = capability_v2_signing_digest(prefix_span);
  const auto sig = platform::crypto::ed25519_sign(
      seed_, std::span<const platform::crypto::Byte>(digest));
  if (!sig) return std::nullopt;
  for (std::size_t i = 0; i != kSignatureSize; ++i) {
    encoded[kSignedSize + i] = std::byte{sig.value()[i]};
  }
  return encoded;
}

std::optional<EncodedToken> Issuer::issue_default_ttl(
    Grant grant, std::uint64_t issued_at_s) const noexcept {
  if (issued_at_s == 0 || !valid_policy(policy_)) return std::nullopt;
  const std::uint64_t ttl =
      std::min(policy_.default_lifetime_seconds, Policy::kDefaultLifetimeSeconds);
  if (issued_at_s > std::numeric_limits<std::uint64_t>::max() - ttl) return std::nullopt;
  grant.not_before_unix_seconds = issued_at_s;
  grant.expires_at_unix_seconds = issued_at_s + ttl;
  return issue(grant);
}

std::size_t Verifier::DigestHash::operator()(const IssuerId& id) const noexcept {
  return std::hash<std::string_view>{}(
      std::string_view(reinterpret_cast<const char*>(id.data()), id.size()));
}

Verifier::Verifier(Policy policy) noexcept : policy_(policy) {}

bool Verifier::trust(TrustedIssuer issuer) {
  if (trusted_issuers_.size() >= kMaximumTrustedIssuers ||
      all_zero(issuer.issuer) || all_zero(issuer.public_key) ||
      issuer.key_epoch == 0 || is_issuer_revoked(issuer.issuer) ||
      std::any_of(trusted_issuers_.begin(), trusted_issuers_.end(),
                  [&](const auto& p) { return ct_equal_arr(p.issuer, issuer.issuer); })) {
    return false;
  }
  trusted_issuers_.push_back(std::move(issuer));
  return true;
}

bool Verifier::revoke_issuer(const IssuerId& issuer,
                             std::uint64_t revoke_epoch) noexcept {
  if (all_zero(issuer) || revoke_epoch == 0) return false;
  auto& slot = revoked_issuers_[issuer];
  if (revoke_epoch > slot) slot = revoke_epoch;
  if (revoke_epoch > min_cluster_epoch_) min_cluster_epoch_ = revoke_epoch;
  return true;
}

bool Verifier::is_issuer_revoked(const IssuerId& issuer) const noexcept {
  return revoked_issuers_.contains(issuer);
}

std::size_t Verifier::trusted_issuer_count() const noexcept {
  return trusted_issuers_.size();
}

std::optional<VerifiedCapability> Verifier::verify(
    std::span<const std::byte> encoded,
    std::uint64_t now_unix_seconds) const noexcept {
  auto res = verify_checked(encoded, now_unix_seconds, nullptr);
  return res ? std::optional{std::move(res).value()} : std::nullopt;
}

ports::Result<VerifiedCapability> Verifier::verify_checked(
    std::span<const std::byte> encoded, std::uint64_t now_unix_seconds,
    const AuthorityScope* expected_scope) const noexcept {
  using Res = ports::Result<VerifiedCapability>;
  if (!valid_policy(policy_) || encoded.size() != kEncodedSize) {
    return Res::failure(ports::PortErrc::unauthenticated, "invalid capability format");
  }
  Ed25519Signature sig{};
  auto decoded = decode_token_v2(encoded, sig);
  if (!decoded) return Res::failure(ports::PortErrc::unauthenticated, "malformed token");
  if (is_issuer_revoked(decoded->issuer)) {
    return Res::failure(ports::PortErrc::revoked_key, "capability issuer revoked");
  }
  if (min_cluster_epoch_ != 0 &&
      decoded->grant.scope.authority_epoch < min_cluster_epoch_) {
    return Res::failure(ports::PortErrc::stale_epoch, "authority epoch fenced");
  }
  const auto trusted = std::find_if(
      trusted_issuers_.begin(), trusted_issuers_.end(),
      [&](const auto& c) { return ct_equal_arr(c.issuer, decoded->issuer); });
  if (trusted == trusted_issuers_.end()) {
    return Res::failure(ports::PortErrc::unauthenticated, "untrusted issuer");
  }
  if (decoded->grant.key_epoch != trusted->key_epoch) {
    return Res::failure(ports::PortErrc::stale_epoch, "key epoch mismatch");
  }
  if (!all_zero(trusted->scope.cluster_uuid) &&
      (!scope_compatible(decoded->grant.scope, trusted->scope) ||
       decoded->grant.scope.authority_epoch < trusted->scope.authority_epoch)) {
    return Res::failure(ports::PortErrc::permission_denied, "trusted scope mismatch");
  }
  if (expected_scope != nullptr) {
    if (!scope_compatible(decoded->grant.scope, *expected_scope)) {
      return Res::failure(ports::PortErrc::permission_denied, "expected scope mismatch");
    }
    if (decoded->grant.scope.authority_epoch < expected_scope->authority_epoch) {
      return Res::failure(ports::PortErrc::stale_epoch, "authority epoch stale");
    }
  }
  const auto digest = capability_v2_signing_digest(encoded.first(kSignedSize));
  if (!platform::crypto::ed25519_verify(
          trusted->public_key, std::span<const platform::crypto::Byte>(digest), sig)) {
    return Res::failure(ports::PortErrc::unauthenticated, "invalid Ed25519 signature");
  }
  if (!valid_grant(decoded->grant, policy_)) {
    return Res::failure(ports::PortErrc::permission_denied, "grant violates policy");
  }
  if (!within_clock_window(decoded->grant, now_unix_seconds, effective_skew(policy_))) {
    return Res::failure(ports::PortErrc::stale_epoch, "outside clock skew window");
  }
  return Res::success(std::move(*decoded));
}

std::size_t ReplayLedger::TokenIdHash::operator()(const TokenId& id) const noexcept {
  std::size_t h = 0;
  std::memcpy(&h, id.data(), sizeof(h));
  return h;
}

ReplayLedger::ReplayLedger(Config config) noexcept : config_(config) {
  config_.max_clock_skew_seconds =
      std::min(config_.max_clock_skew_seconds, Policy::kDefaultClockSkewSeconds);
}

void ReplayLedger::prune(std::uint64_t now_s) {
  std::lock_guard<std::mutex> lock(mutex_);
  while (!buckets_.empty() && buckets_.begin()->first <= now_s) {
    for (const auto& id : buckets_.begin()->second) active_.erase(id);
    buckets_.erase(buckets_.begin());
  }
}

ports::Status ReplayLedger::check_and_mark(
    std::span<const std::uint8_t, 16> token_id, std::uint64_t expires_at_s,
    std::uint64_t now_s) {
  TokenId id{};
  std::copy(token_id.begin(), token_id.end(), id.begin());
  if (all_zero(id) || expires_at_s == 0) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid token_id");
  }
  const std::uint64_t skew = config_.max_clock_skew_seconds;
  const std::uint64_t retain_until =
      expires_at_s > std::numeric_limits<std::uint64_t>::max() - skew
          ? std::numeric_limits<std::uint64_t>::max()
          : expires_at_s + skew;
  std::lock_guard<std::mutex> lock(mutex_);
  while (!buckets_.empty() && buckets_.begin()->first <= now_s) {
    for (const auto& eid : buckets_.begin()->second) active_.erase(eid);
    buckets_.erase(buckets_.begin());
  }
  if (active_.contains(id)) {
    ++rejected_replays_;
    return ports::Status::failure(ports::PortErrc::replay_detected, "replay detected");
  }
  if (now_s >= retain_until) {
    return ports::Status::failure(ports::PortErrc::stale_epoch, "token expired");
  }
  if (config_.capacity == 0 || active_.size() >= config_.capacity) {
    ++overload_rejections_;
    return ports::Status::failure(ports::PortErrc::overloaded, "replay ledger overloaded");
  }
  auto& bucket = buckets_[retain_until];
  bucket.push_back(id);
  try {
    active_.insert(id);
  } catch (...) {
    bucket.pop_back();
    if (bucket.empty()) buckets_.erase(retain_until);
    throw;
  }
  return ports::Status::success();
}

ports::ReplayLedgerStats ReplayLedger::stats() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return {active_.size(), config_.capacity, rejected_replays_, overload_rejections_};
}

struct WalRevocationLog::Impl {
  struct DigestHash {
    std::size_t operator()(const IssuerId& id) const noexcept {
      return std::hash<std::string_view>{}(
          std::string_view(reinterpret_cast<const char*>(id.data()), id.size()));
    }
  };

  mutable std::mutex mutex;
  std::unique_ptr<platform::wal::DualSlotSuperblock> superblock;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::unordered_map<IssuerId, std::uint64_t, DigestHash> revoked;
  std::uint64_t min_cluster_epoch{0};
  std::uint64_t sb_generation{0};

  static std::vector<std::byte> encode_sb(std::uint64_t epoch) {
    std::vector<std::byte> out(16);
    Writer w(out);
    w.u16(static_cast<std::uint16_t>(kRevSbMagic & 0xFFFFU));
    w.u16(static_cast<std::uint16_t>(kRevSbMagic >> 16U));
    w.u16(kRevSbVersion);
    w.u16(0);
    w.u64(epoch);
    return out;
  }

  static bool decode_sb(std::span<const std::byte> data, std::uint64_t& epoch) {
    Reader r(data);
    std::uint16_t lo{}, hi{}, ver{}, res{};
    return r.u16(lo) && r.u16(hi) &&
           ((static_cast<std::uint32_t>(hi) << 16U) | lo) == kRevSbMagic &&
           r.u16(ver) && ver == kRevSbVersion && r.u16(res) && res == 0 &&
           r.u64(epoch) && r.empty();
  }
};

WalRevocationLog::WalRevocationLog(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}
WalRevocationLog::~WalRevocationLog() = default;
WalRevocationLog::WalRevocationLog(WalRevocationLog&&) noexcept = default;
WalRevocationLog& WalRevocationLog::operator=(WalRevocationLog&&) noexcept = default;

ports::Result<std::unique_ptr<WalRevocationLog>> WalRevocationLog::open(
    const std::filesystem::path& dir) {
  using Res = ports::Result<std::unique_ptr<WalRevocationLog>>;
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return Res::failure(ports::PortErrc::io_error, "create dir failed");
  auto impl = std::make_unique<Impl>();

  platform::wal::SuperblockOptions sb_opts;
  sb_opts.lock_filename = "revocations_sb.lock";
  sb_opts.slot_a_filename = "revocations_sb.a";
  sb_opts.slot_b_filename = "revocations_sb.b";
  auto sb = platform::wal::DualSlotSuperblock::open(dir, sb_opts);
  if (!sb) return Res::failure(ports::PortErrc::io_error, "open sb failed");
  impl->superblock = std::move(sb.value());
  auto sb_loaded = impl->superblock->load();
  if (!sb_loaded) return Res::failure(ports::PortErrc::corrupt_data, "load sb failed");
  if (sb_loaded.value().has_value()) {
    impl->sb_generation = sb_loaded.value()->generation;
    if (!Impl::decode_sb(sb_loaded.value()->payload, impl->min_cluster_epoch)) {
      return Res::failure(ports::PortErrc::corrupt_data, "corrupt revocation sb");
    }
  }

  platform::wal::WalOptions wal_opts;
  wal_opts.lock_filename = "revocations_wal.lock";
  wal_opts.wal_filename = "revocations_wal.log";
  auto replay_cb = [&](const platform::wal::WalRecordView& rec)
      -> platform::wal::Status {
    Reader r(rec.payload);
    IssuerId id{};
    std::uint64_t epoch{};
    if (rec.record_type != kRevWalRecordType || !r.bytes(id) ||
        !r.u64(epoch) || !r.empty() || all_zero(id) || epoch == 0) {
      return platform::wal::Status::failure(platform::wal::WalErrc::corrupt_wal);
    }
    impl->revoked[id] = std::max(impl->revoked[id], epoch);
    impl->min_cluster_epoch = std::max(impl->min_cluster_epoch, epoch);
    return platform::wal::Status::success();
  };
  auto wal = platform::wal::WalLog::open(dir, wal_opts, replay_cb);
  if (!wal) return Res::failure(ports::PortErrc::io_error, "open revocation WAL failed");
  impl->wal = std::move(wal.value());
  return Res::success(
      std::unique_ptr<WalRevocationLog>(new WalRevocationLog(std::move(impl))));
}

ports::Status WalRevocationLog::record_revocation(const IssuerId& issuer_id,
                                                 std::uint64_t revoke_epoch) {
  if (all_zero(issuer_id) || revoke_epoch == 0) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid revoke");
  }
  std::lock_guard<std::mutex> lock(impl_->mutex);
  std::vector<std::byte> payload(40);
  Writer w(payload);
  w.bytes(issuer_id);
  w.u64(revoke_epoch);
  if (!impl_->wal->append(kRevWalRecordType, payload)) {
    return ports::Status::failure(ports::PortErrc::io_error, "WAL append failed");
  }
  impl_->revoked[issuer_id] = std::max(impl_->revoked[issuer_id], revoke_epoch);
  impl_->min_cluster_epoch = std::max(impl_->min_cluster_epoch, revoke_epoch);
  return ports::Status::success();
}

ports::Status WalRevocationLog::apply_committed_hfsc_revoke(
    const format::RaftCommandV2& cmd, std::uint64_t commit_index,
    std::uint64_t term, std::uint64_t durable_commit_index,
    security::ca::StateMachine* ca_sm) {
  if (commit_index == 0 || term == 0 || commit_index > durable_commit_index) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid HFSC 24");
  }
  const auto parsed = parse_hfsc_revoke_command(cmd);
  if (parsed.kind == HfscRevokeKind::invalid) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "malformed HFSC 24");
  }
  if (ca_sm != nullptr) {
    const auto st = ca_sm->apply_committed(cmd, commit_index, term, durable_commit_index);
    if (!st) {
      return ports::Status::failure(ports::PortErrc::conflict,
                                    std::string(security::ca::to_string(st.code)));
    }
  }
  if (parsed.kind == HfscRevokeKind::revoke_serial) {
    return ports::Status::success();
  }
  return record_revocation(parsed.issuer_id, commit_index);
}

bool WalRevocationLog::is_revoked(const IssuerId& issuer_id) const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->revoked.contains(issuer_id);
}

std::uint64_t WalRevocationLog::min_cluster_epoch() const noexcept {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->min_cluster_epoch;
}

std::vector<std::pair<IssuerId, std::uint64_t>> WalRevocationLog::revoked_issuers() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return {impl_->revoked.begin(), impl_->revoked.end()};
}

ports::Status WalRevocationLog::compact_superblock() {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const std::uint64_t next_gen = impl_->sb_generation + 1;
  if (!impl_->superblock->commit(next_gen, Impl::encode_sb(impl_->min_cluster_epoch))) {
    return ports::Status::failure(ports::PortErrc::io_error, "commit revocation sb failed");
  }
  impl_->sb_generation = next_gen;
  return ports::Status::success();
}

ports::Status WalRevocationLog::close() noexcept {
  if (!impl_) return ports::Status::success();
  std::lock_guard<std::mutex> lock(impl_->mutex);
  if (impl_->wal) (void)impl_->wal->close();
  if (impl_->superblock) (void)impl_->superblock->close();
  return ports::Status::success();
}

}  // namespace harnessfs::capability::token
