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

const auto kCluster = filled<token::ClusterId>(0x11);
const auto kPrincipal = filled<token::PrincipalId>(0x22);
const auto kObject = filled<token::ObjectId>(0x33);
const auto kOtherObject = filled<token::ObjectId>(0x34);
const auto kIssuerId = filled<token::IssuerId>(0x44);
const auto kSigningKey = filled<token::SigningKey>(0x55);

session::SessionToken client(std::uint8_t tag, std::uint64_t epoch = 1) {
  session::ClientId id;
  id.bytes.back() = tag;
  return {id, epoch};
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

token::Verifier verifier() {
  token::Verifier value({600});
  REQUIRE(value.trust({kIssuerId, kSigningKey}));
  return value;
}

fencing::Authority authority() {
  auto created = fencing::Authority::create(
      {kCluster, 3, 7, 500}, verifier(), 1'000);
  REQUIRE(created);
  return std::move(created.value);
}

fencing::CommitProof proof(std::uint64_t term, std::uint64_t index,
                           std::uint32_t acknowledgements = 2) {
  return {term, index, 7, 3, acknowledgements};
}

std::vector<std::byte> capability(
    fencing::Action action, session::SessionToken owner, std::uint64_t term,
    fencing::WriteEpoch epoch, token::ObjectId object = kObject,
    std::uint64_t expires_at = 1'400,
    std::uint8_t token_tag = 0x66) {
  const token::Grant grant{kCluster,
                           kPrincipal,
                           object,
                           operation_for(action),
                           term,
                           owner,
                           1'000,
                           expires_at,
                           fencing::epoch_token_id(
                               epoch, static_cast<std::uint64_t>(token_tag))};
  const auto encoded = token::Issuer(kIssuerId, kSigningKey, {600}).issue(grant);
  REQUIRE(encoded);
  return {encoded->begin(), encoded->end()};
}

fencing::Credential credential(
    const fencing::Lease& lease,
    const fencing::CallbackConnection& connection, fencing::Action action,
    std::uint64_t capability_expiry = 1'400) {
  return {kPrincipal,
          lease.object,
          lease.session,
          lease.term,
          lease.epoch,
          connection.generation,
          action,
          capability(action, lease.session, lease.term, lease.epoch,
                     lease.object,
                     capability_expiry,
                     static_cast<std::uint8_t>(0x70 +
                                               static_cast<unsigned>(action)))};
}

struct LiveAuthority {
  fencing::Authority state;
  session::SessionToken owner;
  fencing::CallbackConnection callback;
  fencing::Lease lease;
  std::uint64_t next_index{3};
};

LiveAuthority live() {
  auto state = authority();
  const auto owner = client(1);
  REQUIRE(state.commit_session(owner, 1'900, proof(5, 1)));
  const auto callback = state.connect_callbacks(owner, 10);
  REQUIRE(callback);
  const auto lease = state.commit_lease(owner, kObject, 1'800, proof(5, 2));
  REQUIRE(lease && lease.value.epoch == 1);
  return {std::move(state), owner, callback.value, lease.value, 3};
}

constexpr std::array kActions{
    fencing::Action::cached_read, fencing::Action::write,
    fencing::Action::repair, fencing::Action::deletion,
    fencing::Action::publication};

void all_positive_paths_share_one_exclusive_committed_epoch() {
  auto active = live();
  std::size_t progress{};
  for (const auto action : kActions) {
    const auto request = credential(active.lease, active.callback, action);
    REQUIRE(active.state.authorize_and_apply(request, [&] { ++progress; }) ==
            fencing::Decision::allow);
  }
  REQUIRE(progress == kActions.size());

  const auto other = client(2);
  REQUIRE(active.state.commit_session(other, 1'900, proof(5, 3)));
  const auto other_callback = active.state.connect_callbacks(other, 1);
  REQUIRE(other_callback);
  const auto conflict =
      active.state.commit_lease(other, kObject, 1'800, proof(5, 4));
  REQUIRE(!conflict && conflict.status.code == fencing::Errc::lease_conflict &&
          active.state.last_commit_index() == 3);

  const auto rotated =
      active.state.commit_lease(active.owner, kObject, 1'800, proof(5, 4));
  REQUIRE(rotated && rotated.value.epoch == 2);
  for (const auto action : kActions) {
    std::size_t forbidden{};
    REQUIRE(active.state.authorize_and_apply(
                credential(active.lease, active.callback, action),
                [&] { ++forbidden; }) == fencing::Decision::deny);
    REQUIRE(forbidden == 0);
  }
  auto relabeled_old_token =
      credential(rotated.value, active.callback, fencing::Action::write);
  relabeled_old_token.capability =
      capability(fencing::Action::write, active.owner, 5, 1);
  REQUIRE(active.state.authorize(relabeled_old_token) ==
          fencing::Decision::deny);
}

void stale_term_session_epoch_and_capability_all_fail_closed() {
  auto active = live();
  const auto original = credential(active.lease, active.callback,
                                   fencing::Action::publication);
  REQUIRE(active.state.commit_barrier(proof(6, 3)));
  REQUIRE(active.state.authorize(original) == fencing::Decision::deny);

  const auto current_term_lease =
      active.state.commit_lease(active.owner, kObject, 1'800, proof(6, 4));
  REQUIRE(current_term_lease && current_term_lease.value.epoch == 2);
  const auto current = credential(current_term_lease.value, active.callback,
                                  fencing::Action::publication);
  REQUIRE(active.state.authorize(current) == fencing::Decision::allow);
  REQUIRE(!active.state.commit_release(current_term_lease.value,
                                       proof(7, 5)));

  const auto replacement = client(1, 2);
  REQUIRE(active.state.commit_session(replacement, 1'900, proof(6, 5)));
  const auto replacement_callback =
      active.state.connect_callbacks(replacement, 11);
  REQUIRE(replacement_callback);
  const auto replacement_lease =
      active.state.commit_lease(replacement, kObject, 1'800, proof(6, 6));
  REQUIRE(replacement_lease && replacement_lease.value.epoch == 3);
  REQUIRE(active.state.authorize(current) == fencing::Decision::deny);

  for (const auto action : kActions) {
    auto stale_epoch = credential(replacement_lease.value,
                                  replacement_callback.value, action);
    --stale_epoch.epoch;
    REQUIRE(active.state.authorize(stale_epoch) == fencing::Decision::deny);
  }

  auto short_lived = credential(replacement_lease.value,
                                replacement_callback.value,
                                fencing::Action::write, 1'010);
  REQUIRE(active.state.authorize(short_lived) == fencing::Decision::allow);
  REQUIRE(active.state.advance_time(1'010));
  std::size_t mutations{};
  REQUIRE(active.state.authorize_and_apply(short_lived,
                                           [&] { ++mutations; }) ==
          fencing::Decision::deny);
  REQUIRE(mutations == 0);
}

void callback_loss_is_irreversible_for_that_session() {
  auto active = live();
  const auto old_read = credential(active.lease, active.callback,
                                   fencing::Action::cached_read);
  REQUIRE(active.state.report_callback_loss(active.callback).value);
  for (const auto action : kActions) {
    REQUIRE(active.state.authorize(
                credential(active.lease, active.callback, action)) ==
            fencing::Decision::deny);
  }
  REQUIRE(!active.state.connect_callbacks(active.owner, 11));

  const auto replacement = client(1, 2);
  REQUIRE(active.state.commit_session(replacement, 1'900, proof(5, 3)));
  const auto new_callback = active.state.connect_callbacks(replacement, 11);
  REQUIRE(new_callback);
  const auto new_lease =
      active.state.commit_lease(replacement, kObject, 1'800, proof(5, 4));
  REQUIRE(new_lease && new_lease.value.epoch == 2);
  const auto fresh = credential(new_lease.value, new_callback.value,
                                fencing::Action::cached_read);
  REQUIRE(active.state.authorize(fresh) == fencing::Decision::allow);

  // Loss and callback messages delayed from the pre-reconnect generation are
  // inert and cannot either revoke or revive the current authority.
  REQUIRE(!active.state.report_callback_loss(active.callback).value);
  REQUIRE(!active.state.receive_callback(active.callback, 99));
  REQUIRE(active.state.authorize(old_read) == fencing::Decision::deny);
  REQUIRE(active.state.authorize(fresh) == fencing::Decision::allow);
}

void callback_deadline_and_minority_partition_require_fresh_authority() {
  auto timed_out = live();
  REQUIRE(timed_out.state.advance_time(1'500));
  REQUIRE(timed_out.state.authorize(
              credential(timed_out.lease, timed_out.callback,
                         fencing::Action::cached_read)) ==
          fencing::Decision::deny);
  REQUIRE(!timed_out.state.connect_callbacks(timed_out.owner, 11));

  auto partitioned = live();
  const auto stale = credential(partitioned.lease, partitioned.callback,
                                fencing::Action::write);
  REQUIRE(partitioned.state.observe_voters(1));
  REQUIRE(!partitioned.state.quorum_confirmed());
  for (const auto action : kActions) {
    REQUIRE(partitioned.state.authorize(
                credential(partitioned.lease, partitioned.callback, action)) ==
            fencing::Decision::deny);
  }
  REQUIRE(partitioned.state.observe_voters(3));
  REQUIRE(!partitioned.state.quorum_confirmed());
  REQUIRE(partitioned.state.commit_barrier(proof(5, 3)));
  REQUIRE(partitioned.state.quorum_confirmed());
  REQUIRE(partitioned.state.authorize(stale) == fencing::Decision::deny);

  const auto replacement = client(1, 2);
  REQUIRE(partitioned.state.commit_session(replacement, 1'900, proof(5, 4)));
  const auto callback = partitioned.state.connect_callbacks(replacement, 11);
  REQUIRE(callback);
  const auto lease =
      partitioned.state.commit_lease(replacement, kObject, 1'800, proof(5, 5));
  REQUIRE(lease && lease.value.epoch == 2);
  REQUIRE(partitioned.state.authorize(
              credential(lease.value, callback.value,
                         fencing::Action::write)) ==
          fencing::Decision::allow);
  REQUIRE(!partitioned.state.commit_barrier(proof(5, 3)));
}

void proof_validation_and_exact_capability_scope_deny_before_apply() {
  auto active = live();
  const auto last = active.state.last_commit_index();
  REQUIRE(!active.state.commit_barrier(proof(5, 3, 1)));
  auto wrong_configuration = proof(5, 3);
  ++wrong_configuration.configuration_epoch;
  REQUIRE(!active.state.commit_barrier(wrong_configuration));
  REQUIRE(active.state.last_commit_index() == last);

  auto request = credential(active.lease, active.callback,
                            fencing::Action::repair);
  request.principal[0] ^= 1;
  std::size_t mutations{};
  REQUIRE(active.state.authorize_and_apply(request, [&] { ++mutations; }) ==
          fencing::Decision::deny);
  request = credential(active.lease, active.callback,
                       fencing::Action::repair);
  request.capability.pop_back();
  REQUIRE(active.state.authorize_and_apply(request, [&] { ++mutations; }) ==
          fencing::Decision::deny);
  request = credential(active.lease, active.callback,
                       fencing::Action::repair);
  request.action = fencing::Action::deletion;
  REQUIRE(active.state.authorize_and_apply(request, [&] { ++mutations; }) ==
          fencing::Decision::deny);
  REQUIRE(mutations == 0);
}

void checkpoint_preserves_counters_but_restores_without_authority() {
  auto active = live();
  const auto old = credential(active.lease, active.callback,
                              fencing::Action::write);
  auto image = active.state.checkpoint();
  auto restored = fencing::Authority::restore(image, verifier());
  REQUIRE(restored && restored.value.term() == 5 &&
          restored.value.last_commit_index() == 2 &&
          !restored.value.quorum_confirmed());
  REQUIRE(restored.value.authorize(old) == fencing::Decision::deny);
  REQUIRE(restored.value.commit_barrier(proof(5, 3)));
  REQUIRE(restored.value.authorize(old) == fencing::Decision::deny);

  const auto replacement = client(1, 2);
  REQUIRE(restored.value.commit_session(replacement, 1'900, proof(5, 4)));
  const auto callback = restored.value.connect_callbacks(replacement, 1);
  REQUIRE(callback);
  const auto lease = restored.value.commit_lease(
      replacement, kObject, 1'800, proof(5, 5));
  REQUIRE(lease && lease.value.epoch == 2);
  REQUIRE(restored.value.authorize(
              credential(lease.value, callback.value,
                         fencing::Action::write)) ==
          fencing::Decision::allow);

  image[12] ^= std::byte{0x80};
  auto corrupt = fencing::Authority::restore(image, verifier());
  REQUIRE(!corrupt && corrupt.status.code == fencing::Errc::corrupt_checkpoint);
  REQUIRE(!fencing::Authority::restore(
      std::span<const std::byte>{image}.first(image.size() - 1), verifier()));

  auto empty_trust = fencing::Authority::create(
      {kCluster, 3, 7, 500}, token::Verifier({600}), 1'000);
  REQUIRE(empty_trust);
  REQUIRE(empty_trust.value.commit_session(client(8), 1'900, proof(1, 1)));
  const auto no_trust_callback =
      empty_trust.value.connect_callbacks(client(8), 1);
  const auto no_trust_lease = empty_trust.value.commit_lease(
      client(8), kOtherObject, 1'800, proof(1, 2));
  REQUIRE(no_trust_callback && no_trust_lease);
  REQUIRE(empty_trust.value.authorize(
              credential(no_trust_lease.value, no_trust_callback.value,
                         fencing::Action::write)) ==
          fencing::Decision::deny);
}

}  // namespace

int main() {
  all_positive_paths_share_one_exclusive_committed_epoch();
  stale_term_session_epoch_and_capability_all_fail_closed();
  callback_loss_is_irreversible_for_that_session();
  callback_deadline_and_minority_partition_require_fresh_authority();
  proof_validation_and_exact_capability_scope_deny_before_apply();
  checkpoint_preserves_counters_but_restores_without_authority();
  return 0;
}
