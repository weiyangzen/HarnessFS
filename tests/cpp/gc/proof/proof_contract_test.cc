#include <harnessfs/gc/proof/proof.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <optional>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

namespace proof = harnessfs::gc::proof;

[[noreturn]] void fail(const std::string& message) {
  std::cerr << "gc proof contract failure: " << message << '\n';
  std::exit(1);
}

void expect(bool condition, const std::string& message) {
  if (!condition) fail(message);
}

template <std::size_t Size>
std::array<std::uint8_t, Size> bytes(std::uint8_t seed) {
  std::array<std::uint8_t, Size> result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>(seed + index * 13U);
  }
  return result;
}

struct TemporaryDirectory {
  std::filesystem::path path;

  explicit TemporaryDirectory(std::string_view label) {
    static std::atomic<std::uint64_t> serial{1};
    path = std::filesystem::temp_directory_path() /
           ("hfs-gc-proof-" + std::string(label) + "-" +
            std::to_string(::getpid()) + "-" +
            std::to_string(serial.fetch_add(1)));
    std::filesystem::create_directories(path);
  }
  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path, ignored);
  }
};

proof::Tombstone tombstone(std::uint8_t seed = 3) {
  return {{bytes<32>(seed), 9}, 30, 35, 4};
}

proof::ReachabilityProof complete_proof(
    const proof::Tombstone& tombstone, std::uint64_t membership = 7,
    std::uint64_t term = 11) {
  proof::ReachabilityProof result;
  result.target = tombstone.target;
  result.tombstone_sequence = tombstone.tombstone_sequence;
  result.cluster_epoch = tombstone.cluster_epoch;
  result.membership_epoch = membership;
  result.metadata_term = term;
  result.frozen_sequence = 40;
  result.reader_epoch = 17;
  result.grace_drained_epoch = 17;
  result.snapshots.checked_at_sequence = result.frozen_sequence;
  result.open_pins.checked_at_sequence = result.frozen_sequence;
  result.directory_versions.checked_at_sequence = result.frozen_sequence;
  result.manifests.checked_at_sequence = result.frozen_sequence;
  result.locators.checked_at_sequence = result.frozen_sequence;
  result.frozen_state_digest = bytes<32>(91);
  return result;
}

class Metadata final : public proof::MetadataQuorum {
 public:
  explicit Metadata(proof::ReachabilityProof frozen)
      : frozen(std::move(frozen)) {}

  proof::Result<proof::ReachabilityProof> freeze(
      const proof::Tombstone&) override {
    ++freeze_calls;
    if (freeze_error != proof::Errc::none) {
      return proof::Result<proof::ReachabilityProof>::failure(freeze_error);
    }
    return proof::Result<proof::ReachabilityProof>::success(frozen);
  }

  proof::Result<proof::QuorumAuthorization> commit(
      const proof::IntentId& intent_id,
      const proof::ReachabilityProof& candidate) override {
    ++commit_calls;
    if (commit_error != proof::Errc::none) {
      return proof::Result<proof::QuorumAuthorization>::failure(commit_error);
    }
    proof::QuorumAuthorization authorization;
    authorization.intent_id = intent_id;
    authorization.proof_digest = proof::fingerprint(candidate);
    authorization.cluster_epoch = candidate.cluster_epoch;
    authorization.membership_epoch = candidate.membership_epoch;
    authorization.metadata_term = candidate.metadata_term;
    authorization.commit_sequence = candidate.frozen_sequence + 1;
    authorization.voter_bitmap = voter_bitmap;
    authorization.voter_count = voter_count;
    authorization.configuration_voters = configuration_voters;
    authorization.quorum_size =
        static_cast<std::uint8_t>(configuration_voters / 2U + 1U);
    authorization.configuration_digest = bytes<32>(67);
    return proof::Result<proof::QuorumAuthorization>::success(authorization);
  }

  proof::Result<bool> confirm_current(
      const proof::Tombstone&, const proof::ReachabilityProof&,
      const proof::QuorumAuthorization&) override {
    ++confirm_calls;
    return proof::Result<bool>::success(current);
  }

  proof::ReachabilityProof frozen;
  proof::Errc freeze_error{proof::Errc::none};
  proof::Errc commit_error{proof::Errc::none};
  bool current{true};
  std::uint64_t voter_bitmap{0b111};
  std::uint8_t voter_count{3};
  std::uint8_t configuration_voters{3};
  unsigned freeze_calls{};
  unsigned commit_calls{};
  unsigned confirm_calls{};
};

class Target final : public proof::DeletionTarget {
 public:
  proof::Result<proof::DeletionReceipt> erase_once(
      const proof::DeleteCommand& command) override {
    ++calls;
    if (error != proof::Errc::none) {
      return proof::Result<proof::DeletionReceipt>::failure(error);
    }
    if (!receipt) {
      ++physical_deletions;
      receipt = proof::DeletionReceipt{
          command.authorization.intent_id, command.tombstone.target,
          proof::fingerprint(command.authorization), bytes<16>(44), 81,
          proof::ReceiptOutcome::deleted};
    } else {
      receipt->outcome = proof::ReceiptOutcome::already_deleted;
    }
    auto result = *receipt;
    if (mismatch) ++result.target.generation;
    return proof::Result<proof::DeletionReceipt>::success(result);
  }

  proof::Errc error{proof::Errc::none};
  bool mismatch{};
  unsigned calls{};
  unsigned physical_deletions{};
  std::optional<proof::DeletionReceipt> receipt;
};

proof::FileIntentJournal journal(const std::filesystem::path& path) {
  auto opened = proof::FileIntentJournal::open(path);
  expect(static_cast<bool>(opened), "journal opens");
  return std::move(opened).value();
}

void positive_case_is_reclaimed_and_receipted_once() {
  TemporaryDirectory directory("positive");
  const auto id = bytes<32>(7);
  const auto dead = tombstone();
  Metadata metadata(complete_proof(dead));
  Target target;
  {
    auto state = journal(directory.path);
    auto second = proof::FileIntentJournal::open(directory.path);
    expect(!second && second.error().code == proof::Errc::busy,
           "one process owns the durable intent journal at a time");
    proof::Coordinator coordinator(state, metadata, target);
    auto completed = coordinator.start(id, dead);
    expect(completed && completed.value().reclaimed &&
               completed.value().phase == proof::IntentPhase::complete,
           "complete unreachable generation is reclaimed");
    auto stored = state.load(id);
    expect(stored && stored.value() &&
               stored.value()->phase == proof::IntentPhase::complete &&
               stored.value()->receipt.receipt_sequence == 81,
           "authorization and deletion receipt are durable");
    auto rollback = *stored.value();
    rollback.phase = proof::IntentPhase::authorized;
    rollback.receipt = {};
    auto rejected = state.store(rollback);
    expect(!rejected &&
               rejected.error.code == proof::Errc::intent_conflict,
           "the journal rejects phase rollback after a receipt");
  }
  {
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto replay = coordinator.resume(id);
    expect(replay && replay.value().resumed && replay.value().reclaimed,
           "completed intent survives restart");
  }
  expect(target.calls == 1 && target.physical_deletions == 1,
         "completion retry never reaches or repeats physical deletion");

  auto different = dead;
  ++different.tombstone_sequence;
  different.not_before_sequence = different.tombstone_sequence;
  auto state = journal(directory.path);
  proof::Coordinator coordinator(state, metadata, target);
  auto conflict = coordinator.start(id, different);
  expect(!conflict && conflict.error().code == proof::Errc::intent_conflict,
         "an old operation id cannot be rebound by a stale retry");
}

void every_reachability_and_grace_source_fails_closed() {
  using Mutation = std::function<void(proof::ReachabilityProof&)>;
  const std::vector<Mutation> blockers{
      [](auto& value) { value.snapshots.references = 1; },
      [](auto& value) { value.open_pins.references = 1; },
      [](auto& value) { value.directory_versions.references = 1; },
      [](auto& value) { value.manifests.references = 1; },
      [](auto& value) { value.locators.references = 1; },
      [](auto& value) { value.grace_drained_epoch = value.reader_epoch - 1; },
      [](auto& value) { value.frozen_sequence = 34; },
  };
  for (std::size_t index = 0; index != blockers.size(); ++index) {
    TemporaryDirectory directory("block-" + std::to_string(index));
    const auto dead = tombstone(static_cast<std::uint8_t>(10 + index));
    auto candidate = complete_proof(dead);
    blockers[index](candidate);
    if (index == blockers.size() - 1) {
      candidate.snapshots.checked_at_sequence = candidate.frozen_sequence;
      candidate.open_pins.checked_at_sequence = candidate.frozen_sequence;
      candidate.directory_versions.checked_at_sequence =
          candidate.frozen_sequence;
      candidate.manifests.checked_at_sequence = candidate.frozen_sequence;
      candidate.locators.checked_at_sequence = candidate.frozen_sequence;
    }
    Metadata metadata(candidate);
    Target target;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto denied = coordinator.start(bytes<32>(static_cast<std::uint8_t>(31 + index)),
                                    dead);
    expect(!denied && denied.error().code == proof::Errc::incomplete_proof,
           "reachable or ungraced candidate is denied");
    expect(metadata.commit_calls == 0 && target.calls == 0,
           "incomplete proof cannot become an intent authorization");
  }

  TemporaryDirectory directory("mixed-freeze");
  const auto dead = tombstone(25);
  auto mixed = complete_proof(dead);
  --mixed.locators.checked_at_sequence;
  Metadata metadata(mixed);
  Target target;
  auto state = journal(directory.path);
  proof::Coordinator coordinator(state, metadata, target);
  auto stale = coordinator.start(bytes<32>(52), dead);
  expect(!stale && stale.error().code == proof::Errc::stale_proof &&
             target.calls == 0,
         "catalog scans from mixed namespace versions are rejected");
}

void quorum_membership_and_receipts_fail_closed() {
  const auto dead = tombstone(41);
  {
    TemporaryDirectory directory("uncommitted");
    Metadata metadata(complete_proof(dead));
    metadata.commit_error = proof::Errc::quorum_rejected;
    Target target;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto denied = coordinator.start(bytes<32>(60), dead);
    expect(!denied && denied.error().code == proof::Errc::quorum_rejected &&
               target.calls == 0,
           "an uncommitted leader request has no deletion authority");
    auto stored = state.load(bytes<32>(60));
    expect(stored && stored.value() &&
               stored.value()->phase == proof::IntentPhase::prepared,
           "failed quorum commit leaves only a non-authoritative intent");
  }
  {
    TemporaryDirectory directory("minority");
    Metadata metadata(complete_proof(dead));
    metadata.voter_bitmap = 0b001;
    metadata.voter_count = 1;
    Target target;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto denied = coordinator.start(bytes<32>(61), dead);
    expect(!denied && denied.error().code == proof::Errc::quorum_rejected &&
               target.calls == 0,
           "a leader or minority cannot authorize deletion");
  }
  {
    TemporaryDirectory directory("membership");
    Metadata metadata(complete_proof(dead, 8));
    metadata.current = false;
    Target target;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto stale = coordinator.start(bytes<32>(62), dead);
    expect(!stale &&
               stale.error().code == proof::Errc::stale_authorization &&
               target.calls == 0,
           "membership movement after commit stops the target");
    metadata.frozen = complete_proof(dead, 9, 12);
    metadata.current = true;
    auto renewed = coordinator.resume(bytes<32>(62));
    expect(renewed && target.physical_deletions == 1,
           "current membership re-proves and authorizes the same intent");
  }
  {
    TemporaryDirectory directory("receipt");
    Metadata metadata(complete_proof(dead));
    Target target;
    target.mismatch = true;
    auto state = journal(directory.path);
    proof::Coordinator coordinator(state, metadata, target);
    auto rejected = coordinator.start(bytes<32>(63), dead);
    expect(!rejected &&
               rejected.error().code == proof::Errc::receipt_mismatch,
           "a receipt for another generation is never persisted");
  }
}

void corrupt_durable_state_is_not_interpreted_as_authority() {
  TemporaryDirectory directory("corrupt");
  const auto id = bytes<32>(71);
  const auto dead = tombstone(72);
  Metadata metadata(complete_proof(dead));
  Target target;
  std::filesystem::path path;
  {
    auto state = journal(directory.path);
    path = state.state_path(id);
    proof::Coordinator coordinator(state, metadata, target);
    auto interrupted = coordinator.start(
        id, dead, [](proof::CutPoint point) {
          return point == proof::CutPoint::intent_durable;
        });
    expect(!interrupted &&
               interrupted.error().code == proof::Errc::injected_crash,
           "prepared intent is durable before further work");
  }
  std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
  expect(static_cast<bool>(file), "durable intent file can be faulted");
  file.seekp(120);
  file.put(static_cast<char>(0xa5));
  file.close();
  auto state = journal(directory.path);
  auto loaded = state.load(id);
  expect(!loaded && loaded.error().code == proof::Errc::corrupt_state,
         "checksum damage fails closed");
  expect(target.calls == 0, "corruption cannot reach storage deletion");
}

}  // namespace

int main() {
  positive_case_is_reclaimed_and_receipted_once();
  every_reachability_and_grace_source_fails_closed();
  quorum_membership_and_receipts_fail_closed();
  corrupt_durable_state_is_not_interpreted_as_authority();
  return 0;
}
