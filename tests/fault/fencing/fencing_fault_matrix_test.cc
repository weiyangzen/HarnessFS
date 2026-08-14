#include "harnessfs/capability/fencing/fencing.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace fencing = harnessfs::capability::fencing;
namespace session = harnessfs::session;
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

const auto kCluster = filled<token::ClusterId>(0x81);
const auto kPrincipal = filled<token::PrincipalId>(0x82);
const auto kObject = filled<token::ObjectId>(0x83);
const auto kIssuer = filled<token::IssuerId>(0x84);
const auto kKey = filled<token::SigningKey>(0x85);

session::SessionToken session_token(std::uint64_t epoch) {
  session::ClientId client;
  client.bytes.back() = 1;
  return {client, epoch};
}

fencing::CommitProof proof(std::uint64_t term, std::uint64_t index,
                           std::uint32_t acknowledgements = 2) {
  return {term, index, 19, 3, acknowledgements};
}

token::Operation operation_for(fencing::Action action) {
  switch (action) {
    case fencing::Action::cached_read:
      return token::Operation::read_data;
    case fencing::Action::write:
      return token::Operation::store_extent;
    case fencing::Action::repair:
      return token::Operation::repair_extent;
    case fencing::Action::deletion:
      return token::Operation::remove_extent;
    case fencing::Action::publication:
      return token::Operation::mutate_file;
  }
  return static_cast<token::Operation>(0);
}

std::vector<std::byte> signed_capability(fencing::Action action,
                                         const fencing::Lease& lease,
                                         std::uint64_t expires_at = 1'900) {
  const auto id = fencing::epoch_token_id(
      lease.epoch,
      static_cast<std::uint64_t>(0x90 + static_cast<unsigned>(action)));
  const token::Grant grant{kCluster,
                           kPrincipal,
                           lease.object,
                           operation_for(action),
                           lease.term,
                           lease.session,
                           1'000,
                           expires_at,
                           id};
  const auto encoded = token::Issuer(kIssuer, kKey, {1'000}).issue(grant);
  REQUIRE(encoded);
  return {encoded->begin(), encoded->end()};
}

fencing::Credential credential(const fencing::Lease& lease,
                               fencing::CallbackConnection callback,
                               fencing::Action action,
                               std::uint64_t capability_expiry = 1'900) {
  return {kPrincipal,
          lease.object,
          lease.session,
          lease.term,
          lease.epoch,
          callback.generation,
          action,
          signed_capability(action, lease, capability_expiry)};
}

fencing::Authority authority() {
  token::Verifier verifier({1'000});
  REQUIRE(verifier.trust({kIssuer, kKey}));
  auto created = fencing::Authority::create(
      {kCluster, 3, 19, 100}, std::move(verifier), 1'000);
  REQUIRE(created);
  return std::move(created.value);
}

constexpr std::array kActions{
    fencing::Action::cached_read, fencing::Action::write,
    fencing::Action::repair, fencing::Action::deletion,
    fencing::Action::publication};

void require_denied_matrix(const fencing::Authority& authority,
                           const fencing::Lease& lease,
                           fencing::CallbackConnection callback,
                           std::size_t& effects) {
  for (const auto action : kActions) {
    REQUIRE(authority.authorize_and_apply(
                credential(lease, callback, action), [&] { ++effects; }) ==
            fencing::Decision::deny);
  }
}

void delayed_partition_traffic_never_revives_old_authority() {
  auto state = authority();
  const auto old_session = session_token(1);
  REQUIRE(state.commit_session(old_session, 2'000, proof(7, 1)));
  const auto old_callback = state.connect_callbacks(old_session, 40);
  REQUIRE(old_callback);
  const auto old_lease =
      state.commit_lease(old_session, kObject, 1'950, proof(7, 2));
  REQUIRE(old_lease);

  std::size_t effects{};
  for (const auto action : kActions) {
    REQUIRE(state.authorize_and_apply(
                credential(old_lease.value, old_callback.value, action),
                [&] { ++effects; }) == fencing::Decision::allow);
  }
  REQUIRE(effects == kActions.size());

  REQUIRE(state.observe_voters(1));
  require_denied_matrix(state, old_lease.value, old_callback.value, effects);
  REQUIRE(effects == kActions.size());

  // Peer visibility and a delayed old callback are observations, not grants.
  REQUIRE(state.observe_voters(3));
  REQUIRE(!state.receive_callback(old_callback.value, 500));
  require_denied_matrix(state, old_lease.value, old_callback.value, effects);

  // Even a current-term quorum barrier cannot revive partitioned sessions or
  // their epochs. A committed replacement plus a new callback and epoch can.
  REQUIRE(state.commit_barrier(proof(7, 3)));
  require_denied_matrix(state, old_lease.value, old_callback.value, effects);
  const auto replacement = session_token(2);
  REQUIRE(state.commit_session(replacement, 2'000, proof(7, 4)));
  const auto current_callback = state.connect_callbacks(replacement, 41);
  REQUIRE(current_callback);
  const auto current_lease =
      state.commit_lease(replacement, kObject, 1'950, proof(7, 5));
  REQUIRE(current_lease && current_lease.value.epoch == 2);

  require_denied_matrix(state, old_lease.value, old_callback.value, effects);
  for (const auto action : kActions) {
    REQUIRE(state.authorize_and_apply(
                credential(current_lease.value, current_callback.value, action),
                [&] { ++effects; }) == fencing::Decision::allow);
  }
  REQUIRE(effects == kActions.size() * 2);

  // Packets delayed across the reconnect boundary cannot alter the successor.
  REQUIRE(!state.report_callback_loss(old_callback.value).value);
  REQUIRE(!state.commit_barrier(proof(7, 3)));
  REQUIRE(state.authorize(credential(current_lease.value,
                                     current_callback.value,
                                     fencing::Action::publication)) ==
          fencing::Decision::allow);
}

void lost_callback_and_expired_credential_matrix_has_zero_effects() {
  auto state = authority();
  const auto owner = session_token(1);
  REQUIRE(state.commit_session(owner, 2'000, proof(4, 1)));
  const auto callback = state.connect_callbacks(owner, 9);
  REQUIRE(callback);
  const auto lease = state.commit_lease(owner, kObject, 1'950, proof(4, 2));
  REQUIRE(lease);

  REQUIRE(state.report_callback_loss(callback.value).value);
  std::size_t effects{};
  require_denied_matrix(state, lease.value, callback.value, effects);
  REQUIRE(effects == 0);
  REQUIRE(!state.connect_callbacks(owner, 10));

  auto expiry_state = authority();
  REQUIRE(expiry_state.commit_session(owner, 2'000, proof(4, 1)));
  const auto expiry_callback = expiry_state.connect_callbacks(owner, 9);
  const auto expiry_lease =
      expiry_state.commit_lease(owner, kObject, 1'950, proof(4, 2));
  REQUIRE(expiry_callback && expiry_lease);
  REQUIRE(expiry_state.advance_time(1'099));
  REQUIRE(expiry_state.receive_callback(expiry_callback.value, 1));
  REQUIRE(expiry_state.advance_time(1'100));
  for (const auto action : kActions) {
    REQUIRE(expiry_state.authorize_and_apply(
                credential(expiry_lease.value, expiry_callback.value, action,
                           1'100),
                [&] { ++effects; }) == fencing::Decision::deny);
  }
  REQUIRE(effects == 0);
}

}  // namespace

int main() {
  delayed_partition_traffic_never_revives_old_authority();
  lost_callback_and_expired_credential_matrix_has_zero_effects();
  return 0;
}
