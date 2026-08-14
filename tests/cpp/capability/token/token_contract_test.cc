#include "harnessfs/capability/token/token.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace token = harnessfs::capability::token;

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

token::SigningKey signing_key(std::uint8_t value = 0x91) {
  return filled<token::SigningKey>(value);
}

token::Grant grant(token::Operation operation = token::Operation::store_extent) {
  return {filled<token::ClusterId>(0x21),
          filled<token::PrincipalId>(0x31),
          filled<token::ObjectId>(0x41),
          operation,
          7,
          {harnessfs::session::ClientId{filled<std::array<std::uint8_t, 16>>(0x51)},
           9},
          1'000,
          1'100,
          filled<token::TokenId>(0x61)};
}

token::Verifier trusted_verifier(token::Policy policy = {120}) {
  token::Verifier verifier(policy);
  REQUIRE(verifier.trust({issuer_id(), signing_key()}));
  return verifier;
}

void canonical_token_round_trips_only_inside_its_lifetime() {
  const token::Issuer issuer(issuer_id(), signing_key(), {120});
  const auto encoded = issuer.issue(grant());
  REQUIRE(encoded);
  REQUIRE(encoded->size() == token::kEncodedSize);

  const auto verifier = trusted_verifier();
  const auto at_start = verifier.verify(*encoded, 1'000);
  REQUIRE(at_start);
  REQUIRE(at_start->issuer == issuer_id());
  REQUIRE(at_start->grant == grant());
  REQUIRE(verifier.verify(*encoded, 1'099));
  REQUIRE(!verifier.verify(*encoded, 999));
  REQUIRE(!verifier.verify(*encoded, 1'100));

  // This pins the implementation to standard HMAC-SHA-256 rather than a
  // self-consistent issuer/verifier pair using a different digest.
  const std::array<std::uint8_t, 32> expected_signature{
      0xd5, 0x7d, 0x23, 0xac, 0x1e, 0x27, 0xd6, 0xb8,
      0x87, 0x20, 0xab, 0x6f, 0xf9, 0x60, 0xee, 0xa0,
      0x6a, 0xf1, 0xc0, 0xe9, 0x47, 0x94, 0xfc, 0xb7,
      0x86, 0xe7, 0xc3, 0xf4, 0x91, 0x5d, 0xe8, 0x55};
  for (std::size_t index = 0; index != expected_signature.size(); ++index) {
    REQUIRE(std::to_integer<std::uint8_t>(
                (*encoded)[token::kEncodedSize - expected_signature.size() +
                           index]) == expected_signature[index]);
  }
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
  const token::Issuer issuer(issuer_id(), signing_key(), {120});
  const auto verifier = trusted_verifier();
  for (const auto operation : operations) {
    REQUIRE(token::valid(operation));
    const auto candidate = grant(operation);
    const auto encoded = issuer.issue(candidate);
    REQUIRE(encoded);
    const auto verified = verifier.verify(*encoded, 1'050);
    REQUIRE(verified && verified->grant == candidate);
  }
  REQUIRE(!token::valid(static_cast<token::Operation>(0)));
  REQUIRE(!token::valid(static_cast<token::Operation>(10)));
}

void invalid_or_unbounded_grants_never_produce_tokens() {
  const token::Issuer issuer(issuer_id(), signing_key(), {120});
  auto candidate = grant();
  candidate.cluster = {};
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.principal = {};
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.object = {};
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.operation = static_cast<token::Operation>(0);
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.term = 0;
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.session.client = {};
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.session.fencing_epoch = 0;
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.not_before_unix_seconds = 0;
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.expires_at_unix_seconds = candidate.not_before_unix_seconds;
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.expires_at_unix_seconds = 1'121;
  REQUIRE(!issuer.issue(candidate));
  candidate = grant();
  candidate.token_id = {};
  REQUIRE(!issuer.issue(candidate));

  REQUIRE(!token::Issuer({}, signing_key(), {120}).issue(grant()));
  REQUIRE(!token::Issuer(issuer_id(), {}, {120}).issue(grant()));
  REQUIRE(!token::Issuer(issuer_id(), signing_key(), {0}).issue(grant()));
}

void alteration_unknown_issuers_and_malformed_lengths_fail_closed() {
  const token::Issuer issuer(issuer_id(), signing_key(), {120});
  const auto encoded = issuer.issue(grant());
  REQUIRE(encoded);
  const auto verifier = trusted_verifier();

  // Every payload and signature byte is authority-bearing. No single-byte
  // alteration can retain authorization.
  for (std::size_t index = 0; index != encoded->size(); ++index) {
    auto altered = *encoded;
    altered[index] ^= std::byte{1};
    REQUIRE(!verifier.verify(altered, 1'050));
  }

  for (std::size_t size = 0; size != encoded->size(); ++size) {
    REQUIRE(!verifier.verify(
        std::span<const std::byte>{*encoded}.first(size), 1'050));
  }
  std::vector<std::byte> extended(encoded->begin(), encoded->end());
  extended.push_back(std::byte{0});
  REQUIRE(!verifier.verify(extended, 1'050));

  token::Verifier no_trust({120});
  REQUIRE(!no_trust.verify(*encoded, 1'050));
  token::Verifier wrong_key({120});
  REQUIRE(wrong_key.trust({issuer_id(), signing_key(0x92)}));
  REQUIRE(!wrong_key.verify(*encoded, 1'050));
  token::Verifier wrong_issuer({120});
  REQUIRE(wrong_issuer.trust({issuer_id(0x12), signing_key()}));
  REQUIRE(!wrong_issuer.verify(*encoded, 1'050));
}

void every_verifier_enforces_its_own_bound_and_trust_is_bounded() {
  const token::Issuer permissive_issuer(issuer_id(), signing_key(), {1'000});
  auto long_grant = grant();
  long_grant.expires_at_unix_seconds = 1'500;
  const auto long_token = permissive_issuer.issue(long_grant);
  REQUIRE(long_token);
  const auto verifier = trusted_verifier({120});
  REQUIRE(!verifier.verify(*long_token, 1'050));

  token::Verifier trust_set({120});
  REQUIRE(!trust_set.trust({{}, signing_key()}));
  REQUIRE(!trust_set.trust({issuer_id(), {}}));
  for (std::size_t index = 0; index != token::Verifier::kMaximumTrustedIssuers;
       ++index) {
    REQUIRE(trust_set.trust(
        {issuer_id(static_cast<std::uint8_t>(index + 1)), signing_key()}));
  }
  REQUIRE(trust_set.trusted_issuer_count() ==
          token::Verifier::kMaximumTrustedIssuers);
  REQUIRE(!trust_set.trust({issuer_id(1), signing_key(0x92)}));
  REQUIRE(!trust_set.trust({issuer_id(0xfe), signing_key()}));
  REQUIRE(trust_set.trusted_issuer_count() ==
          token::Verifier::kMaximumTrustedIssuers);
}

}  // namespace

int main() {
  canonical_token_round_trips_only_inside_its_lifetime();
  every_operation_is_nonempty_and_exactly_encodable();
  invalid_or_unbounded_grants_never_produce_tokens();
  alteration_unknown_issuers_and_malformed_lengths_fail_closed();
  every_verifier_enforces_its_own_bound_and_trust_is_bounded();
  return 0;
}
