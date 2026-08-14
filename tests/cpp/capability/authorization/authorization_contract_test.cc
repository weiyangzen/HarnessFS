#include "harnessfs/capability/authorization/authorization.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace authorization = harnessfs::capability::authorization;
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

const token::IssuerId kIssuer = filled<token::IssuerId>(0x11);
const token::SigningKey kKey = filled<token::SigningKey>(0x91);

token::Grant grant() {
  return {filled<token::ClusterId>(0x21),
          filled<token::PrincipalId>(0x31),
          filled<token::ObjectId>(0x41),
          token::Operation::store_extent,
          7,
          {harnessfs::session::ClientId{filled<std::array<std::uint8_t, 16>>(0x51)},
           9},
          1'000,
          1'100,
          filled<token::TokenId>(0x61)};
}

authorization::Request request() {
  const auto scope = grant();
  return {scope.cluster, scope.principal, scope.object, scope.operation,
          scope.term, scope.session, true, 1'200, 1'050};
}

token::EncodedToken encoded(const token::Grant& scope = grant(),
                            token::IssuerId issuer_id = kIssuer,
                            token::SigningKey key = kKey,
                            token::Policy policy = {120}) {
  const auto result = token::Issuer(issuer_id, key, policy).issue(scope);
  REQUIRE(result);
  return *result;
}

authorization::Gate gate(token::Policy policy = {120}) {
  token::Verifier verifier(policy);
  REQUIRE(verifier.trust({kIssuer, kKey}));
  return authorization::Gate(std::move(verifier));
}

void exact_scope_allows_once_and_every_mismatch_denies_without_mutation() {
  const auto capability = encoded();
  const auto authority = gate();
  std::uint64_t mutations{};
  REQUIRE(authority.authorize_and_apply(capability, request(), [&] {
            ++mutations;
          }) == authorization::Decision::allow);
  REQUIRE(mutations == 1);

  auto deny = [&](authorization::Request attempted) {
    REQUIRE(authority.authorize_and_apply(capability, attempted, [&] {
              ++mutations;
            }) == authorization::Decision::deny);
    REQUIRE(mutations == 1);
  };

  auto attempted = request();
  attempted.cluster[0] ^= 1;
  deny(attempted);
  attempted = request();
  attempted.principal[0] ^= 1;
  deny(attempted);
  attempted = request();
  attempted.object[0] ^= 1;
  deny(attempted);
  attempted = request();
  attempted.operation = token::Operation::repair_extent;
  deny(attempted);
  attempted = request();
  ++attempted.term;
  deny(attempted);
  attempted = request();
  attempted.session.client.bytes[0] ^= 1;
  deny(attempted);
  attempted = request();
  ++attempted.session.fencing_epoch;
  deny(attempted);
  attempted = request();
  attempted.session_active = false;
  deny(attempted);
  attempted = request();
  attempted.session_expires_at_unix_seconds = 1'050;
  deny(attempted);
  attempted = request();
  attempted.now_unix_seconds = 999;
  deny(attempted);
  attempted = request();
  attempted.now_unix_seconds = 1'100;
  deny(attempted);
}

void no_token_no_trust_unknown_issuer_and_malformed_input_are_one_denial() {
  const auto capability = encoded();
  const auto attempted = request();
  std::uint64_t mutations{};
  auto never = [&] { ++mutations; };

  authorization::Gate default_deny;
  REQUIRE(default_deny.authorize_and_apply(capability, attempted, never) ==
          authorization::Decision::deny);
  REQUIRE(default_deny.authorize({}, attempted) ==
          authorization::Decision::deny);

  const auto authority = gate();
  for (std::size_t size = 0; size != capability.size(); ++size) {
    REQUIRE(authority.authorize_and_apply(
                std::span<const std::byte>{capability}.first(size), attempted,
                never) == authorization::Decision::deny);
  }
  for (std::size_t index = 0; index != capability.size(); ++index) {
    auto altered = capability;
    altered[index] ^= std::byte{1};
    REQUIRE(authority.authorize_and_apply(altered, attempted, never) ==
            authorization::Decision::deny);
  }
  const auto foreign = encoded(grant(), filled<token::IssuerId>(0x12), kKey);
  REQUIRE(authority.authorize_and_apply(foreign, attempted, never) ==
          authorization::Decision::deny);
  REQUIRE(mutations == 0);
}

void signed_widening_and_replay_outside_scope_remain_denied() {
  const auto authority = gate();
  const auto expected = request();
  std::uint64_t mutations{};
  auto never = [&] { ++mutations; };

  auto wider = grant();
  wider.object.fill(0xff);
  REQUIRE(authority.authorize_and_apply(encoded(wider), expected, never) ==
          authorization::Decision::deny);
  wider = grant();
  wider.operation = token::Operation::repair_extent;
  REQUIRE(authority.authorize_and_apply(encoded(wider), expected, never) ==
          authorization::Decision::deny);
  wider = grant();
  wider.principal.fill(0xff);
  REQUIRE(authority.authorize_and_apply(encoded(wider), expected, never) ==
          authorization::Decision::deny);

  // An authentic token minted under a more permissive issuer policy is still
  // rejected by the verifier's independently bounded lifetime policy.
  auto long_lived = grant();
  long_lived.expires_at_unix_seconds = 1'500;
  const auto long_token = encoded(long_lived, kIssuer, kKey, {1'000});
  REQUIRE(authority.authorize_and_apply(long_token, expected, never) ==
          authorization::Decision::deny);

  auto replay = expected;
  ++replay.term;
  REQUIRE(authority.authorize_and_apply(encoded(), replay, never) ==
          authorization::Decision::deny);
  replay = expected;
  ++replay.session.fencing_epoch;
  REQUIRE(authority.authorize_and_apply(encoded(), replay, never) ==
          authorization::Decision::deny);
  REQUIRE(mutations == 0);
}

}  // namespace

int main() {
  exact_scope_allows_once_and_every_mismatch_denies_without_mutation();
  no_token_no_trust_unknown_issuer_and_malformed_input_are_one_denial();
  signed_widening_and_replay_outside_scope_remain_denied();
  return 0;
}
