#include "harnessfs/capability/token/token.hpp"

#include "harnessfs/platform/crypto/ed25519.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace token = harnessfs::capability::token;
namespace crypto = harnessfs::platform::crypto;
namespace ports = harnessfs::platform::ports;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

template <class T>
T filled(std::uint8_t value) {
  T result{};
  result.fill(value);
  return result;
}

token::IssuerId issuer_id(std::uint8_t value = 0x11) {
  return filled<token::IssuerId>(value);
}

crypto::Ed25519Seed test_seed(std::uint8_t tag = 0x91) {
  auto s = filled<crypto::Ed25519Seed>(tag);
  s[0] ^= 0x5a;
  return s;
}

token::AuthorityScope make_scope(std::uint64_t epoch = 1) {
  token::AuthorityScope s{};
  s.cluster_uuid = filled<token::ClusterId>(0x21);
  s.cell_uuid = filled<ports::CellUuid>(0x22);
  s.authority_scope_id = filled<ports::AuthorityScopeId>(0x23);
  s.authority_epoch = epoch;
  return s;
}

token::Grant grant(token::Operation operation = token::Operation::store_extent,
                   std::uint64_t nbf = 1'000, std::uint64_t exp = 1'060,
                   std::uint64_t epoch = 1, token::KeyEpoch key_epoch = 1) {
  return {filled<token::ClusterId>(0x21),
          filled<token::PrincipalId>(0x31),
          filled<token::ObjectId>(0x41),
          operation,
          7,
          {harnessfs::session::ClientId{filled<std::array<std::uint8_t, 16>>(0x51)},
           9},
          nbf,
          exp,
          filled<token::TokenId>(0x61),
          make_scope(epoch),
          key_epoch,
          4096};
}

void ed25519_asymmetric_round_trip_and_zero_private_key_on_verifier() {
  // Compile-time guarantee: TrustedIssuer carries only public key & metadata.
  static_assert(sizeof(token::TrustedIssuer) ==
                sizeof(token::IssuerId) + sizeof(token::PublicKey) +
                    sizeof(token::KeyEpoch) + sizeof(token::AuthorityScope));

  const auto issuer =
      token::Issuer::from_seed(issuer_id(), test_seed(), 1, make_scope(1));
  REQUIRE(issuer.has_value());
  const auto encoded = issuer->issue(grant());
  REQUIRE(encoded);
  REQUIRE(encoded->size() == token::kEncodedSize);

  token::Verifier verifier;
  REQUIRE(verifier.trust(issuer->trusted_issuer()));

  // Exact [not_before - 5s, expires_at + 5s) skew window.
  REQUIRE(!verifier.verify(*encoded, 994));
  const auto at_skew_start = verifier.verify(*encoded, 995);
  REQUIRE(at_skew_start && at_skew_start->issuer == issuer_id() &&
          at_skew_start->grant == grant());
  REQUIRE(verifier.verify(*encoded, 1'000));
  REQUIRE(verifier.verify(*encoded, 1'059));
  REQUIRE(verifier.verify(*encoded, 1'064));
  REQUIRE(!verifier.verify(*encoded, 1'065));

  // Verify default TTL helper issues <= 60s tokens.
  const auto def_tok = issuer->issue_default_ttl(grant(), 2'000);
  REQUIRE(def_tok);
  const auto def_ver = verifier.verify(*def_tok, 2'059);
  REQUIRE(def_ver &&
          def_ver->grant.expires_at_unix_seconds -
                  def_ver->grant.not_before_unix_seconds ==
              60);
}

void every_operation_is_nonempty_and_exactly_encodable() {
  constexpr std::array operations{
      token::Operation::lookup,
      token::Operation::enumerate_directory,
      token::Operation::read_attributes,
      token::Operation::read_data,
      token::Operation::mutate_directory,
      token::Operation::mutate_file,
      token::Operation::store_extent,
      token::Operation::repair_extent,
      token::Operation::remove_extent};
  const auto issuer =
      token::Issuer::generate(issuer_id(), 1, make_scope(1));
  REQUIRE(issuer);
  token::Verifier verifier;
  REQUIRE(verifier.trust(issuer->trusted_issuer()));
  for (const auto operation : operations) {
    REQUIRE(token::valid(operation));
    const auto candidate = grant(operation);
    const auto encoded = issuer->issue(candidate);
    REQUIRE(encoded);
    const auto verified = verifier.verify(*encoded, 1'030);
    REQUIRE(verified && verified->grant == candidate);
  }
  REQUIRE(!token::valid(static_cast<token::Operation>(0)));
  REQUIRE(!token::valid(static_cast<token::Operation>(10)));
}

void invalid_or_overlong_ttl_grants_and_policies_fail_closed() {
  const auto issuer =
      token::Issuer::from_seed(issuer_id(), test_seed(), 1, make_scope(1));
  REQUIRE(issuer);

  auto candidate = grant();
  candidate.cluster = {};
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.principal = {};
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.object = {};
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.operation = static_cast<token::Operation>(0);
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.term = 0;
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.session.client = {};
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.session.fencing_epoch = 0;
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.not_before_unix_seconds = 0;
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.expires_at_unix_seconds = candidate.not_before_unix_seconds;
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.expires_at_unix_seconds = 1'301;  // > 300s hard cap!
  REQUIRE(!issuer->issue(candidate));
  candidate = grant();
  candidate.token_id = {};
  REQUIRE(!issuer->issue(candidate));

  // Even a custom Policy claiming > 300s or > 60s default is rejected/clamped.
  REQUIRE(!token::Issuer::from_seed({}, test_seed(), 1, make_scope(1)));
  REQUIRE(!token::Issuer::from_seed(issuer_id(), filled<crypto::Ed25519Seed>(0),
                                    1, make_scope(1)));
  REQUIRE(!token::Issuer::from_seed(issuer_id(), test_seed(), 1, make_scope(1),
                                    {61, 300, 5}));
  REQUIRE(!token::Issuer::from_seed(issuer_id(), test_seed(), 1, make_scope(1),
                                    {60, 300, 6}));

  // Verifier hard-caps at 300s even if Policy.maximum_lifetime_seconds > 300.
  const auto permissive_issuer = token::Issuer::from_seed(
      issuer_id(), test_seed(), 1, make_scope(1), {60, 1'000, 5});
  REQUIRE(permissive_issuer);
  REQUIRE(!permissive_issuer->issue(grant(token::Operation::read_data, 1'000, 1'301)));
  const auto valid_300 =
      permissive_issuer->issue(grant(token::Operation::read_data, 1'000, 1'300));
  REQUIRE(valid_300);

  token::Verifier strict_verifier({60, 120, 5});
  REQUIRE(strict_verifier.trust(permissive_issuer->trusted_issuer()));
  REQUIRE(!strict_verifier.verify(*valid_300, 1'050));
}

void alteration_unknown_issuers_and_malformed_lengths_fail_closed() {
  const auto issuer =
      token::Issuer::generate(issuer_id(), 1, make_scope(1));
  REQUIRE(issuer);
  const auto encoded = issuer->issue(grant());
  REQUIRE(encoded);

  token::Verifier verifier;
  REQUIRE(verifier.trust(issuer->trusted_issuer()));

  for (std::size_t index = 0; index != encoded->size(); ++index) {
    auto altered = *encoded;
    altered[index] ^= std::byte{1};
    REQUIRE(!verifier.verify(altered, 1'030));
  }
  for (std::size_t size = 0; size != encoded->size(); ++size) {
    REQUIRE(!verifier.verify(
        std::span<const std::byte>{*encoded}.first(size), 1'030));
  }
  std::vector<std::byte> extended(encoded->begin(), encoded->end());
  extended.push_back(std::byte{0});
  REQUIRE(!verifier.verify(extended, 1'030));

  token::Verifier no_trust;
  REQUIRE(!no_trust.verify(*encoded, 1'030));

  const auto other_issuer =
      token::Issuer::generate(issuer_id(), 1, make_scope(1));
  REQUIRE(other_issuer);
  token::Verifier wrong_key;
  REQUIRE(wrong_key.trust(other_issuer->trusted_issuer()));
  REQUIRE(!wrong_key.verify(*encoded, 1'030));

  token::Verifier wrong_issuer_id;
  auto ti = issuer->trusted_issuer();
  ti.issuer = issuer_id(0x12);
  REQUIRE(wrong_issuer_id.trust(ti));
  REQUIRE(!wrong_issuer_id.verify(*encoded, 1'030));
}

void bounded_time_bucketed_replay_ledger_evicts_only_after_skew_and_fails_closed() {
  token::ReplayLedger ledger({2, 5});
  const auto id1 = filled<token::TokenId>(0x01);
  const auto id2 = filled<token::TokenId>(0x02);
  const auto id3 = filled<token::TokenId>(0x03);

  // Retain strictly until expires_at_s + 5s (1000 + 5 = 1005).
  REQUIRE(ledger.check_and_mark(id1, 1'000, 990).ok());
  const auto dup1 = ledger.check_and_mark(id1, 1'000, 1'004);
  REQUIRE(!dup1.ok() && dup1.error().code == ports::PortErrc::replay_detected);

  // Fill capacity = 2 with id2 expiring at 1010 (retained until 1015).
  REQUIRE(ledger.check_and_mark(id2, 1'010, 1'004).ok());
  REQUIRE(ledger.stats().active_entries == 2);

  // At capacity with both unexpired -> fail closed with PortErrc::overloaded,
  // and do NOT evict unexpired id1 or id2!
  const auto full = ledger.check_and_mark(id3, 1'020, 1'004);
  REQUIRE(!full.ok() && full.error().code == ports::PortErrc::overloaded);
  REQUIRE(ledger.stats().overload_rejections == 1);
  const auto still_dup1 = ledger.check_and_mark(id1, 1'000, 1'004);
  REQUIRE(!still_dup1.ok() &&
          still_dup1.error().code == ports::PortErrc::replay_detected);

  // At now = 1005, id1's bucket expires and is pruned, freeing capacity!
  REQUIRE(ledger.check_and_mark(id3, 1'020, 1'005).ok());
  REQUIRE(ledger.stats().active_entries == 2);
  const auto still_dup2 = ledger.check_and_mark(id2, 1'010, 1'014);
  REQUIRE(!still_dup2.ok() &&
          still_dup2.error().code == ports::PortErrc::replay_detected);
}

void hfsc24_revocation_cluster_epoch_fence_and_wal_persistence() {
  const auto dir = std::filesystem::temp_directory_path() /
                   "hfs_sec004_token_revocation_wal_test";
  std::filesystem::remove_all(dir);

  const auto iss1_id = issuer_id(0x11);
  const auto iss2_id = issuer_id(0x12);
  const auto iss1 = token::Issuer::generate(iss1_id, 1, make_scope(1));
  const auto iss2 = token::Issuer::generate(iss2_id, 1, make_scope(1));
  const auto iss2_e5 = token::Issuer::generate(iss2_id, 2, make_scope(5));
  REQUIRE(iss1 && iss2 && iss2_e5);

  const auto tok1 = iss1->issue(grant(token::Operation::read_data, 1'000, 1'060, 1));
  const auto tok2_e1 = iss2->issue(grant(token::Operation::read_data, 1'000, 1'060, 1));
  const auto tok2_e5 =
      iss2_e5->issue(grant(token::Operation::read_data, 1'000, 1'060, 5, 2));
  REQUIRE(tok1 && tok2_e1 && tok2_e5);

  token::Verifier verifier;
  REQUIRE(verifier.trust(iss1->trusted_issuer()));
  REQUIRE(verifier.trust(iss2_e5->trusted_issuer()));
  REQUIRE(verifier.verify(*tok1, 1'010));

  // Revoke issuer 1 at cluster epoch 5.
  REQUIRE(verifier.revoke_issuer(iss1_id, 5));
  const auto res1 = verifier.verify_checked(*tok1, 1'010);
  REQUIRE(!res1 && res1.error().code == ports::PortErrc::revoked_key);
  // Pre-fence epoch token from another issuer is fenced by min_cluster_epoch=5.
  const auto res2_e1 = verifier.verify_checked(*tok2_e1, 1'010);
  REQUIRE(!res2_e1 && res2_e1.error().code == ports::PortErrc::stale_epoch);
  // Post-fence epoch token from active issuer 2 succeeds.
  REQUIRE(verifier.verify_checked(*tok2_e5, 1'010));
  // Re-trusting a revoked issuer fails closed.
  REQUIRE(!verifier.trust(iss1->trusted_issuer()));

  // Test HFSC 24 RaftCommandV2 + ca::StateMachine + WalRevocationLog durability.
  namespace ca = harnessfs::security::ca;
  ca::StateMachine ca_sm;
  const auto scope = make_scope(1);
  const ca::Authority ca_auth{1, filled<ca::Fingerprint>(0xaa)};
  REQUIRE(ca_sm.apply_committed(
      {1, 1, ca::encode_command(ca::BootstrapCommand{scope.cluster_uuid, ca_auth, 3600, 60})},
      1));

  {
    auto rev_wal = token::WalRevocationLog::open(dir);
    REQUIRE(rev_wal);
    const auto hfsc_bytes = ca::encode_hfsc_command(
        ca::RevokeIssuerCommand{scope.cluster_uuid, iss1_id}, scope,
        filled<ports::Uuid>(0x77), 1, 1);
    REQUIRE(hfsc_bytes);
    const auto cmd =
        harnessfs::format::decode_raft_command_v2(hfsc_bytes.value());
    REQUIRE(cmd);
    REQUIRE(rev_wal.value()
                ->apply_committed_hfsc_revoke(cmd.value(), 5, 2, 5, &ca_sm)
                .ok());
    REQUIRE(rev_wal.value()->is_revoked(iss1_id));
    REQUIRE(rev_wal.value()->min_cluster_epoch() == 5);
    const auto apply_rev = [&](const ca::Command& c, std::uint64_t idx) {
      const auto enc = ca::encode_hfsc_command(c, scope, filled<ports::Uuid>(0x77), 1, idx);
      REQUIRE(enc);
      const auto cmd = harnessfs::format::decode_raft_command_v2(enc.value());
      REQUIRE(cmd);
      return rev_wal.value()->apply_committed_hfsc_revoke(cmd.value(), idx, 2, idx, &ca_sm);
    };
    REQUIRE(apply_rev(ca::RevokeIssuerCommand{scope.cluster_uuid, iss2_id}, 6).ok());
    REQUIRE(apply_rev(ca::RevokeSerialCommand{scope.cluster_uuid, {1, 2, 3, 4, 5, 6, 7, 8, 9}}, 7).ok());
    REQUIRE(rev_wal.value()->min_cluster_epoch() == 6);
    REQUIRE(!rev_wal.value()->is_revoked(issuer_id(0x13)));
    REQUIRE(apply_rev(ca::RevokeIssuerCommand{scope.cluster_uuid, iss1_id}, 8).ok());
    REQUIRE(rev_wal.value()->compact_superblock().ok());
    REQUIRE(rev_wal.value()->compact_superblock().ok());
    (void)rev_wal.value()->close();
  }
  {
    const auto wal_path = dir / "revocations_wal.log";
    const auto orig_sz = std::filesystem::file_size(wal_path);
    std::ofstream(wal_path, std::ios::binary | std::ios::app).write("\1\2\3\4\5", 5);
    auto reopened = token::WalRevocationLog::open(dir);
    REQUIRE(reopened && reopened.value()->is_revoked(iss1_id) &&
            reopened.value()->is_revoked(iss2_id) &&
            reopened.value()->min_cluster_epoch() == 8 &&
            std::filesystem::file_size(wal_path) == orig_sz);
    (void)reopened.value()->close();
  }

  std::filesystem::remove_all(dir);
}

}  // namespace

int main() {
  ed25519_asymmetric_round_trip_and_zero_private_key_on_verifier();
  every_operation_is_nonempty_and_exactly_encodable();
  invalid_or_overlong_ttl_grants_and_policies_fail_closed();
  alteration_unknown_issuers_and_malformed_lengths_fail_closed();
  bounded_time_bucketed_replay_ledger_evicts_only_after_skew_and_fails_closed();
  hfsc24_revocation_cluster_epoch_fence_and_wal_persistence();
  std::cout << "capability token contract: ok\n";
  return 0;
}
