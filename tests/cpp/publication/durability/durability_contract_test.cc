#include "test_support.hpp"

#include <array>
#include <iostream>
#include <string>

namespace {

namespace core = harnessfs::file::core;
namespace durability = harnessfs::file::durability;
namespace mutation = harnessfs::file::mutation;
namespace support = harnessfs::file::durability::testing;

int failures = 0;

void expect(bool condition, const std::string& description) {
  if (!condition) {
    std::cerr << "FAIL: " << description << '\n';
    ++failures;
  }
}

struct Fixture {
  support::TestIntegrity integrity;
  durability::DurabilityCoordinator coordinator;
  core::WriteAuthority writer;
  std::array<std::uint64_t, 2> domains{11, 12};
  std::uint64_t inode{17};
  std::uint64_t next{1};

  Fixture() {
    auto created = durability::DurabilityCoordinator::create(integrity);
    expect(static_cast<bool>(created), "durability coordinator creates");
    if (!created) return;
    coordinator = std::move(created).value();
    auto acquired = coordinator.acquire_write(inode);
    expect(static_cast<bool>(acquired), "writer authority acquires");
    if (acquired) writer = acquired.value();
  }

  durability::Result<durability::PreparedPublication> stage(
      mutation::MutationRequest request,
      durability::OpenMode mode = durability::OpenMode::ordinary,
      durability::Metadata metadata = support::all_metadata()) {
    return coordinator.stage(support::operation(next++), std::move(request),
                             writer, domains, metadata, mode);
  }

  void protect(const durability::PreparedPublication& prepared) {
    for (const auto domain : domains) {
      expect(static_cast<bool>(coordinator.submit_receipt(
                 support::receipt(prepared, domain))),
             "complete receipt package records");
    }
  }

  durability::BoundaryResult initialize() {
    auto prepared = stage(mutation::MutationRequest::open_truncate(inode));
    expect(static_cast<bool>(prepared), "empty generation stages");
    if (!prepared) return {};
    protect(prepared.value());
    auto committed = coordinator.complete(prepared.value().operation,
                                          durability::Boundary::fsync);
    expect(static_cast<bool>(committed), "empty generation fsyncs");
    return committed ? committed.value() : durability::BoundaryResult{};
  }
};

void receipts_bind_the_complete_generation() {
  Fixture fixture;
  auto prepared = fixture.stage(
      mutation::MutationRequest::open_truncate(fixture.inode));
  expect(prepared && prepared.value().data_generation == 1 &&
             prepared.value().expected_extents.empty(),
         "staging identifies the exact next empty manifest generation");
  if (!prepared) return;

  const auto no_visible = fixture.coordinator.visible(fixture.inode);
  auto premature = fixture.coordinator.complete(
      prepared.value().operation, durability::Boundary::fsync);
  expect(!no_visible && !premature &&
             premature.error().code ==
                 durability::DurabilityErrc::incomplete_receipts &&
             premature.error().details ==
                 std::vector<std::uint64_t>({11, 12}),
         "a staged root and a premature fsync expose no generation");

  auto wrong_root = support::receipt(prepared.value(), 11);
  ++wrong_root.manifest_root[0];
  auto rejected_root = fixture.coordinator.submit_receipt(wrong_root);
  expect(!rejected_root && rejected_root.error().code ==
                               durability::DurabilityErrc::receipt_mismatch,
         "receipt for another manifest root is rejected");

  auto first = support::receipt(prepared.value(), 11);
  auto accepted = fixture.coordinator.submit_receipt(first);
  auto duplicate = fixture.coordinator.submit_receipt(first);
  auto incomplete = fixture.coordinator.complete(
      prepared.value().operation, durability::Boundary::fsync);
  expect(accepted && accepted.value() && duplicate && !duplicate.value() &&
             !incomplete && incomplete.error().details ==
                                std::vector<std::uint64_t>({12}) &&
             !fixture.coordinator.visible(fixture.inode),
         "one domain and duplicate receipts cannot publish");

  expect(static_cast<bool>(fixture.coordinator.submit_receipt(
             support::receipt(prepared.value(), 12))),
         "last required receipt records");
  auto committed = fixture.coordinator.complete(
      prepared.value().operation, durability::Boundary::fsync);
  expect(committed && committed.value().data_durable &&
             committed.value().manifest_root_durable &&
             committed.value().manifest_root_quorum_committed &&
             committed.value().application_durability_confirmed &&
             committed.value().data_generation == 1 &&
             committed.value().manifest_root == prepared.value().manifest_root,
         "fsync success crosses data, receipt, manifest, and quorum boundaries");

  auto next = fixture.stage(mutation::MutationRequest::sparse_write(
      fixture.inode, 0, support::bytes("new")));
  auto overlapping = fixture.stage(mutation::MutationRequest::append(
      fixture.inode, support::bytes("mixed")));
  expect(next && !overlapping &&
             overlapping.error().code ==
                 durability::DurabilityErrc::dirty_generation_exists,
         "a second candidate cannot mix with one dirty inode generation");
  if (!next) return;
  auto missing_extent = support::receipt(next.value(), 11);
  missing_extent.sealed_extents.clear();
  expect(!fixture.coordinator.submit_receipt(missing_extent),
         "receipt omitting a candidate extent is rejected");
}

void every_posix_boundary_has_its_documented_scope() {
  Fixture fixture;
  fixture.initialize();

  auto fdatasync = fixture.stage(mutation::MutationRequest::sparse_write(
      fixture.inode, 0, support::bytes("data")));
  expect(static_cast<bool>(fdatasync), "fdatasync generation stages");
  if (!fdatasync) return;
  fixture.protect(fdatasync.value());
  auto data_result = fixture.coordinator.complete(
      fdatasync.value().operation, durability::Boundary::fdatasync);
  const auto deferred = durability::Metadata::timestamps |
                        durability::Metadata::independent_attributes;
  expect(data_result && data_result.value().committed_metadata ==
                            durability::Metadata::data_dependent &&
             data_result.value().deferred_metadata == deferred &&
             data_result.value().application_durability_confirmed,
         "fdatasync commits data-required metadata and may defer unrelated metadata");

  auto dsync = fixture.stage(
      mutation::MutationRequest::append(fixture.inode,
                                        support::bytes("-dsync")),
      durability::OpenMode::dsync);
  expect(static_cast<bool>(dsync), "O_DSYNC write stages");
  if (!dsync) return;
  fixture.protect(dsync.value());
  auto wrong_boundary = fixture.coordinator.complete(
      dsync.value().operation, durability::Boundary::fdatasync);
  auto dsync_result = fixture.coordinator.complete(
      dsync.value().operation, durability::Boundary::dsync_write);
  expect(!wrong_boundary && dsync_result &&
             dsync_result.value().committed_metadata ==
                 durability::Metadata::data_dependent &&
             dsync_result.value().deferred_metadata == deferred,
         "O_DSYNC write cannot return through a weaker or different boundary");

  auto sync = fixture.stage(
      mutation::MutationRequest::append(fixture.inode,
                                        support::bytes("-sync")),
      durability::OpenMode::sync,
      durability::Metadata::data_dependent);
  expect(static_cast<bool>(sync), "O_SYNC write stages");
  if (!sync) return;
  expect(static_cast<bool>(fixture.coordinator.submit_receipt(
             support::receipt(sync.value(), 11))),
         "one O_SYNC receipt records");
  auto early_sync = fixture.coordinator.complete(
      sync.value().operation, durability::Boundary::sync_write);
  expect(!early_sync && early_sync.error().code ==
                            durability::DurabilityErrc::incomplete_receipts,
         "O_SYNC write cannot return after only one layout receipt");
  expect(static_cast<bool>(fixture.coordinator.submit_receipt(
             support::receipt(sync.value(), 12))),
         "second O_SYNC receipt records");
  auto sync_result = fixture.coordinator.complete(
      sync.value().operation, durability::Boundary::sync_write);
  expect(sync_result && sync_result.value().committed_metadata ==
                            support::all_metadata() &&
             sync_result.value().deferred_metadata ==
                 durability::Metadata::none,
         "O_SYNC write includes previously deferred and newly dirty metadata");

  auto closing = fixture.stage(mutation::MutationRequest::append(
      fixture.inode, support::bytes("-close")));
  expect(static_cast<bool>(closing), "close generation stages");
  if (!closing) return;
  expect(static_cast<bool>(fixture.coordinator.submit_receipt(
             support::receipt(closing.value(), 11))),
         "first close receipt records");
  auto close_error = fixture.coordinator.complete(
      closing.value().operation, durability::Boundary::close);
  expect(!close_error && close_error.error().code ==
                             durability::DurabilityErrc::incomplete_receipts,
         "close surfaces an incomplete-protection error");
  expect(static_cast<bool>(fixture.coordinator.submit_receipt(
             support::receipt(closing.value(), 12))),
         "second close receipt records");
  auto close_result = fixture.coordinator.complete(
      closing.value().operation, durability::Boundary::close);
  expect(close_result && close_result.value().data_durable &&
             close_result.value().manifest_root_quorum_committed &&
             close_result.value().committed_metadata ==
                 support::all_metadata() &&
             !close_result.value().application_durability_confirmed,
         "close publishes and surfaces errors without claiming fsync acknowledgement");
}

void every_boundary_survives_lost_reply_and_restart() {
  struct Case {
    durability::Boundary boundary;
    durability::OpenMode mode;
    bool application_confirmed;
  };
  constexpr std::array cases{
      Case{durability::Boundary::fsync, durability::OpenMode::ordinary, true},
      Case{durability::Boundary::fdatasync, durability::OpenMode::ordinary,
           true},
      Case{durability::Boundary::sync_write, durability::OpenMode::sync, true},
      Case{durability::Boundary::dsync_write, durability::OpenMode::dsync,
           true},
      Case{durability::Boundary::close, durability::OpenMode::ordinary,
           false},
  };
  for (std::size_t index = 0; index != cases.size(); ++index) {
    Fixture fixture;
    fixture.initialize();
    auto prepared = fixture.stage(
        mutation::MutationRequest::append(
            fixture.inode,
            support::bytes("boundary-" + std::to_string(index))),
        cases[index].mode);
    expect(static_cast<bool>(prepared),
           "fault-matrix boundary generation stages");
    if (!prepared) continue;
    fixture.protect(prepared.value());
    auto lost = fixture.coordinator.complete(
        prepared.value().operation, cases[index].boundary,
        durability::ReplyDisposition::lost);
    auto retry = fixture.coordinator.complete(prepared.value().operation,
                                              cases[index].boundary);
    expect(!lost &&
               lost.error().code == durability::DurabilityErrc::reply_lost &&
               retry && retry.value().replayed &&
               retry.value().application_durability_confirmed ==
                   cases[index].application_confirmed,
           "boundary lost reply retries to its exact committed result");
    const auto image = fixture.coordinator.recovery_image();
    auto restarted = durability::DurabilityCoordinator::restart(
        fixture.integrity, {}, image, 2);
    expect(static_cast<bool>(restarted),
           "boundary committed before a crash restarts");
    if (!restarted || !retry) continue;
    auto visible = restarted.value().visible(fixture.inode);
    expect(visible && visible.value().generation.data_generation ==
                          retry.value().data_generation &&
               visible.value().generation.manifest.root ==
                   retry.value().manifest_root,
           "boundary restart exposes the same whole generation and root");
  }
}

void lost_replies_crashes_and_restarts_are_whole() {
  Fixture fixture;
  const auto initial = fixture.initialize();
  auto pending = fixture.stage(mutation::MutationRequest::append(
      fixture.inode, support::bytes("orphan")));
  expect(static_cast<bool>(pending), "pre-crash orphan stages");
  if (!pending) return;
  fixture.protect(pending.value());
  const auto crash_image = fixture.coordinator.recovery_image();
  expect(crash_image.committed.size() == 1,
         "uncommitted protected stage is absent from recovery root");

  auto restarted = durability::DurabilityCoordinator::restart(
      fixture.integrity, {}, crash_image, 2);
  expect(static_cast<bool>(restarted), "old committed root restarts");
  if (!restarted) return;
  fixture.coordinator = std::move(restarted).value();
  auto after_crash = fixture.coordinator.visible(fixture.inode);
  expect(after_crash && after_crash.value().generation.data_generation ==
                            initial.data_generation &&
             after_crash.value().generation.manifest.root ==
                 initial.manifest_root,
         "crash before root commit recovers exactly the old generation");

  auto authority = fixture.coordinator.acquire_write(fixture.inode);
  expect(static_cast<bool>(authority), "post-restart writer acquires");
  if (!authority) return;
  fixture.writer = authority.value();
  auto next = fixture.stage(mutation::MutationRequest::sparse_write(
      fixture.inode, 0, support::bytes("committed")));
  expect(static_cast<bool>(next), "post-restart generation stages");
  if (!next) return;
  fixture.protect(next.value());
  auto lost = fixture.coordinator.complete(
      next.value().operation, durability::Boundary::fsync,
      durability::ReplyDisposition::lost);
  auto visible_after_lost = fixture.coordinator.visible(fixture.inode);
  auto retry = fixture.coordinator.complete(
      next.value().operation, durability::Boundary::fsync);
  expect(!lost && lost.error().code == durability::DurabilityErrc::reply_lost &&
             visible_after_lost && retry && retry.value().replayed &&
             visible_after_lost.value().generation.data_generation ==
                 next.value().data_generation,
         "lost fsync reply has unknown outcome and retry returns one commit");

  const auto committed_image = fixture.coordinator.recovery_image();
  auto second_restart = durability::DurabilityCoordinator::restart(
      fixture.integrity, {}, committed_image, 3);
  expect(static_cast<bool>(second_restart),
         "committed lost-reply generation restarts");
  if (!second_restart) return;
  auto bytes = second_restart.value().read(fixture.inode, 0, 9);
  auto recovered_retry = second_restart.value().complete(
      next.value().operation, durability::Boundary::fsync);
  expect(bytes && bytes.value() == support::bytes("committed") &&
             second_restart.value().cluster_epoch() == 3 && recovered_retry &&
             recovered_retry.value().replayed,
         "restart recovers the complete new bytes, retry result, and fencing epoch");

  auto mixed = committed_image;
  ++mixed.committed.back().committed.manifest_root[0];
  auto rejected = durability::DurabilityCoordinator::restart(
      fixture.integrity, {}, mixed, 3);
  expect(!rejected && rejected.error().code ==
                          durability::DurabilityErrc::mixed_generation,
         "restart rejects a generation paired with another manifest root");
  auto stale = durability::DurabilityCoordinator::restart(
      fixture.integrity, {}, committed_image, 2);
  expect(!stale && stale.error().code ==
                       durability::DurabilityErrc::stale_recovery_epoch,
         "restart requires a strictly newer fencing epoch");
}

}  // namespace

int main() {
  receipts_bind_the_complete_generation();
  every_posix_boundary_has_its_documented_scope();
  every_boundary_survives_lost_reply_and_restart();
  lost_replies_crashes_and_restarts_are_whole();
  if (failures != 0) {
    std::cerr << failures << " durability contract checks failed\n";
    return 1;
  }
  std::cout << "durability contract checks passed\n";
  return 0;
}
