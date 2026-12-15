#include "harnessfs/capability/fencing/fencing.hpp"

#include "harnessfs/platform/crypto/ed25519.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace fencing = harnessfs::capability::fencing;
namespace session = harnessfs::session;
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

const auto kCluster = filled<token::ClusterId>(0x11);
const auto kPrincipal = filled<token::PrincipalId>(0x22);
const auto kObject = filled<token::ObjectId>(0x33);
const auto kOtherObject = filled<token::ObjectId>(0x34);
const auto kIssuerId = filled<token::IssuerId>(0x44);

crypto::Ed25519Seed test_seed() {
  auto s = filled<crypto::Ed25519Seed>(0x55);
  s[0] ^= 0x33;
  return s;
}

token::AuthorityScope make_scope() {
  token::AuthorityScope s{};
  s.cluster_uuid = kCluster;
  return s;
}

class MockQuorumProver final : public ports::QuorumProver {
 public:
  bool leader{true};
  bool allow_quorum_proof{true};
  bool allow_read_barrier{true};
  std::uint64_t min_valid_term{0};

  ports::Status verify_read_barrier(const ports::AuthorityScope&,
                                    std::uint64_t) const override {
    if (!allow_read_barrier) {
      return ports::Status::failure(ports::PortErrc::quorum_unavailable,
                                    "read barrier denied");
    }
    return ports::Status::success();
  }

  ports::Status verify_quorum_proof(const ports::QuorumProof& proof,
                                    std::uint64_t now_ns) const override {
    if (!allow_quorum_proof || proof.term < min_valid_term) {
      return ports::Status::failure(ports::PortErrc::quorum_unavailable,
                                    "quorum proof rejected");
    }
    return ports::validate_quorum_proof(proof, now_ns);
  }

  bool is_leader(const ports::AuthorityScope&) const noexcept override {
    return leader;
  }
};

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

token::Issuer make_issuer() {
  auto iss = token::Issuer::from_seed(kIssuerId, test_seed(), 1, make_scope());
  REQUIRE(iss);
  return std::move(*iss);
}

token::Verifier verifier() {
  token::Verifier value;
  REQUIRE(value.trust(make_issuer().trusted_issuer()));
  return value;
}

fencing::Authority authority(const ports::QuorumProver* prover) {
  auto created = fencing::Authority::create(
      {kCluster, 3, 7, 500, make_scope()}, verifier(), prover, 1'000,
      []() { return 500ULL; });
  REQUIRE(created);
  return std::move(created.value);
}

fencing::CommitProof proof(std::uint64_t term, std::uint64_t index,
                           std::uint32_t acknowledgements = 2) {
  return {term, index, 7, 3, acknowledgements, 10'000};
}

std::vector<std::byte> capability(
    fencing::Action action, session::SessionToken owner, std::uint64_t term,
    fencing::WriteEpoch epoch, token::ObjectId object = kObject,
    std::uint64_t expires_at = 1'300,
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
                               epoch, static_cast<std::uint64_t>(token_tag)),
                           make_scope(),
                           1,
                           0};
  const auto encoded = make_issuer().issue(grant);
  REQUIRE(encoded);
  return {encoded->begin(), encoded->end()};
}

fencing::Credential credential(
    const fencing::Lease& lease,
    const fencing::CallbackConnection& connection, fencing::Action action,
    std::uint64_t capability_expiry = 1'300) {
  return {kPrincipal,
          lease.object,
          lease.session,
          lease.term,
          lease.epoch,
          connection.generation,
          action,
          capability(action, lease.session, lease.term, lease.epoch,
                     lease.object, capability_expiry,
                     static_cast<std::uint8_t>(0x70 +
                                               static_cast<unsigned>(action)))};
}

struct LiveAuthority {
  fencing::Authority state;
  session::SessionToken owner;
  fencing::CallbackConnection callback;
  fencing::Lease lease;
};

LiveAuthority live(const ports::QuorumProver* prover) {
  auto state = authority(prover);
  const auto owner = client(1);
  REQUIRE(state.commit_session(owner, 1'900, proof(5, 1)));
  const auto callback = state.connect_callbacks(owner, 10);
  REQUIRE(callback);
  const auto lease = state.commit_lease(owner, kObject, 1'800, proof(5, 2));
  REQUIRE(lease && lease.value.epoch == 1);
  return {std::move(state), owner, callback.value, lease.value};
}

constexpr std::array kActions{
    fencing::Action::cached_read, fencing::Action::write,
    fencing::Action::repair, fencing::Action::deletion,
    fencing::Action::publication};

void quorum_prover_authentication_and_split_brain_fence() {
  // Null QuorumProver and voter_count > UINT16_MAX fail closed; default steady_clock rejects past deadline.
  MockQuorumProver prover;
  REQUIRE(!fencing::Authority::create({kCluster, 3, 7, 500, make_scope()},
                                      verifier(), nullptr, 1'000));
  REQUIRE(!fencing::Authority::create({kCluster, 70'000, 7, 500, make_scope()},
                                      verifier(), &prover, 1'000));
  auto default_clk = fencing::Authority::create(
      {kCluster, 3, 7, 500, make_scope()}, verifier(), &prover, 1'000);
  REQUIRE(default_clk &&
          default_clk.value.commit_barrier({5, 1, 7, 3, 2, 1}).code ==
              fencing::Errc::no_quorum);
  auto active = live(&prover);
  const auto cred = credential(active.lease, active.callback,
                               fencing::Action::write);
  REQUIRE(active.state.authorize(cred) == fencing::Decision::allow);

  // Split-brain: losing Raft leadership or read barrier denies immediately!
  prover.leader = false;
  REQUIRE(active.state.authorize(cred) == fencing::Decision::deny);
  prover.leader = true;
  prover.allow_read_barrier = false;
  REQUIRE(active.state.authorize(cred) == fencing::Decision::deny);
  REQUIRE(!active.state.commit_barrier(proof(5, 3)));
  prover.allow_read_barrier = true;

  // Forged CommitProof rejected by QuorumProver cannot advance term/index.
  prover.allow_quorum_proof = false;
  const auto rejected = active.state.commit_barrier(proof(6, 3));
  REQUIRE(!rejected && rejected.code == fencing::Errc::no_quorum);
  REQUIRE(active.state.term() == 5 && active.state.last_commit_index() == 2);
}

void all_positive_paths_share_one_exclusive_committed_epoch() {
  MockQuorumProver prover;
  auto active = live(&prover);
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
  MockQuorumProver prover;
  auto active = live(&prover);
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
  // Clock skew of 5s: at 1010..1014 within [nbf-5, exp+5), at 1015 expired.
  REQUIRE(active.state.advance_time(1'015));
  std::size_t mutations{};
  REQUIRE(active.state.authorize_and_apply(short_lived,
                                           [&] { ++mutations; }) ==
          fencing::Decision::deny);
  REQUIRE(mutations == 0);
}

void callback_loss_and_partition_require_fresh_authority() {
  MockQuorumProver prover;
  auto active = live(&prover);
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

  REQUIRE(!active.state.report_callback_loss(active.callback).value);
  REQUIRE(!active.state.receive_callback(active.callback, 99));
  REQUIRE(active.state.authorize(old_read) == fencing::Decision::deny);
  REQUIRE(active.state.authorize(fresh) == fencing::Decision::allow);

  auto partitioned = live(&prover);
  const auto stale = credential(partitioned.lease, partitioned.callback,
                                fencing::Action::write);
  REQUIRE(partitioned.state.observe_voters(1));
  REQUIRE(!partitioned.state.quorum_confirmed());
  REQUIRE(partitioned.state.authorize(stale) == fencing::Decision::deny);
  REQUIRE(partitioned.state.observe_voters(3));
  REQUIRE(!partitioned.state.quorum_confirmed());
  REQUIRE(partitioned.state.commit_barrier(proof(5, 3)));
  REQUIRE(partitioned.state.quorum_confirmed());
  REQUIRE(partitioned.state.authorize(stale) == fencing::Decision::deny);
}

void checkpoint_and_wal_fencing_store_preserve_monotonic_epochs() {
  MockQuorumProver prover;
  auto active = live(&prover);
  const auto old = credential(active.lease, active.callback,
                              fencing::Action::write);
  auto image = active.state.checkpoint();
  REQUIRE(!fencing::Authority::restore(image, verifier(), nullptr));
  auto restored = fencing::Authority::restore(image, verifier(), &prover,
                                              []() { return 500ULL; });
  REQUIRE(restored && restored.value.term() == 5 &&
          restored.value.last_commit_index() == 2 &&
          !restored.value.quorum_confirmed());
  REQUIRE(restored.value.authorize(old) == fencing::Decision::deny);
  REQUIRE(restored.value.commit_barrier(proof(5, 3)));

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
  auto corrupt = fencing::Authority::restore(image, verifier(), &prover);
  REQUIRE(!corrupt && corrupt.status.code == fencing::Errc::corrupt_checkpoint);

  // WalFencingStore crash recovery + checkpoint compaction.
  const auto dir = std::filesystem::temp_directory_path() /
                   "hfs_sec004_fencing_wal_test";
  std::filesystem::remove_all(dir);
  {
    auto store = fencing::WalFencingStore::open(
        dir, {kCluster, 3, 7, 500, make_scope()}, verifier(), &prover, 1'000,
        []() { return 500ULL; });
    REQUIRE(store);
    REQUIRE(store.value->commit_session(client(1), 1'900, proof(5, 1)));
    REQUIRE(store.value->mutable_authority().connect_callbacks(client(1), 1));
    const auto l1 =
        store.value->commit_lease(client(1), kOtherObject, 1'800, proof(5, 2));
    REQUIRE(l1 && l1.value.epoch == 1);
    REQUIRE(store.value->checkpoint_and_compact());
    REQUIRE(store.value->commit_barrier(proof(6, 3)));
    (void)store.value->close();
  }
  {
    auto reopened = fencing::WalFencingStore::open(
        dir, {kCluster, 3, 7, 500, make_scope()}, verifier(), &prover, 0,
        []() { return 500ULL; });
    REQUIRE(reopened);
    REQUIRE(reopened.value->authority().term() == 6 &&
            reopened.value->authority().last_commit_index() == 3 &&
            reopened.value->authority().now() == 1'000 &&
            !reopened.value->authority().quorum_confirmed());
    REQUIRE(reopened.value->commit_session(client(1, 2), 1'900, proof(6, 4)));
    REQUIRE(reopened.value->mutable_authority().connect_callbacks(client(1, 2), 2));
    const auto l2 = reopened.value->commit_lease(
        client(1, 2), kOtherObject, 1'800, proof(6, 5));
    REQUIRE(l2 && l2.value.epoch == 2);
    (void)reopened.value->close();
  }
  std::filesystem::remove_all(dir);
  // Pre-checkpoint WalFencingStore WAL replay without checkpoint_and_compact().
  const auto pre_dir = std::filesystem::temp_directory_path() /
                       "hfs_sec004_fencing_preckpt_test";
  std::filesystem::remove_all(pre_dir);
  {
    auto st = fencing::WalFencingStore::open(
        pre_dir, {kCluster, 3, 7, 500, make_scope()}, verifier(), &prover,
        1'000, []() { return 500ULL; });
    REQUIRE(st && st.value->commit_session(client(1), 1'900, proof(5, 1)));
    REQUIRE(st.value->mutable_authority().connect_callbacks(client(1), 1));
    REQUIRE(st.value->commit_lease(client(1), kOtherObject, 1'800, proof(5, 2)));
    REQUIRE(st.value->advance_time(1'100));
    (void)st.value->close();
  }
  {
    auto re = fencing::WalFencingStore::open(
        pre_dir, {kCluster, 3, 7, 500, make_scope()}, verifier(), &prover,
        1'500, []() { return 500ULL; });
    REQUIRE(re && re.value->authority().term() == 5 &&
            re.value->authority().last_commit_index() == 2 &&
            re.value->authority().now() == 1'100 &&
            !re.value->authority().quorum_confirmed());
    (void)re.value->close();
  }
  std::filesystem::remove_all(pre_dir);
  // Pre-checkpoint WalFencingStore preserves initial_time when reopened with 0.
  {
    auto st = fencing::WalFencingStore::open(
        pre_dir, {kCluster, 3, 7, 500, make_scope()}, verifier(), &prover,
        1'000, []() { return 500ULL; });
    REQUIRE(st && st.value->commit_session(client(1), 1'900, proof(5, 1)));
    (void)st.value->close();
  }
  {
    auto re = fencing::WalFencingStore::open(
        pre_dir, {kCluster, 3, 7, 500, make_scope()}, verifier(), &prover,
        0, []() { return 500ULL; });
    REQUIRE(re && re.value->authority().term() == 5 &&
            re.value->authority().last_commit_index() == 1 &&
            re.value->authority().now() == 1'000);
    (void)re.value->close();
  }
  std::filesystem::remove_all(pre_dir);
}

}  // namespace

int main() {
  quorum_prover_authentication_and_split_brain_fence();
  all_positive_paths_share_one_exclusive_committed_epoch();
  stale_term_session_epoch_and_capability_all_fail_closed();
  callback_loss_and_partition_require_fresh_authority();
  checkpoint_and_wal_fencing_store_preserve_monotonic_epochs();
  std::cout << "capability fencing contract: ok\n";
  return 0;
}
