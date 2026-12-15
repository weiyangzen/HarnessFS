#include <harnessfs/namespace/topology/topology.hpp>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

namespace topology = harnessfs::namespace_topology;
namespace core = harnessfs::namespace_core;

namespace {

int failures{};

void expect(bool condition, const char* message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <class T>
void expect_error(const core::Result<T>& result, int error,
                  const char* message) {
  expect(!result && result.error() == error, message);
}

template <class T>
void expect_mutation_error(const core::MutationResult<T>& result, int error,
                           bool committed, const char* message) {
  expect(!result && result.error == error &&
             (result.committed_sequence != 0) == committed,
         message);
}

core::RequestId request(std::uint8_t client, std::uint64_t sequence) {
  return {core::ClientId::tagged(client), sequence};
}

core::CreateCommand create_command(std::uint8_t client, std::uint64_t sequence,
                                   core::InodeHandle parent, std::string name,
                                   core::InodeKind kind = core::InodeKind::regular) {
  core::CreateCommand command;
  command.request = request(client, sequence);
  command.parent = parent;
  command.name = std::move(name);
  command.inode = kind == core::InodeKind::directory
                      ? core::CreateSpec::directory(0755, 1000, 1000)
                      : core::CreateSpec::regular(0640, 1000, 1000);
  return command;
}

std::shared_ptr<topology::Topology> open(
    const std::shared_ptr<core::MemoryStorage>& storage) {
  auto result = topology::Topology::open(storage);
  expect(static_cast<bool>(result), "topology storage opens");
  return result ? std::move(result).value() : nullptr;
}

core::InodeHandle created(const core::MutationResult<core::VersionedInode>& result,
                          const char* message) {
  expect(static_cast<bool>(result), message);
  return result ? result.value.inode.handle : core::InodeHandle{};
}

void positive_link_rename_unlink_history_is_atomic_and_versioned() {
  auto storage = std::make_shared<core::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto root = model->root();
  const auto left = created(
      model->create(1, create_command(1, 1, root, "left",
                                      core::InodeKind::directory)),
      "left directory commits");
  const auto right = created(
      model->create(1, create_command(1, 2, root, "right",
                                      core::InodeKind::directory)),
      "right directory commits");
  const auto file = created(
      model->create(1, create_command(1, 3, left, "alpha")),
      "source file commits");
  const auto before_link = model->snapshot();

  topology::LinkCommand link{request(1, 4), file, right, "hard"};
  const auto linked = model->link(1, link);
  expect(linked && linked.value.inode.nlink == 2 &&
             linked.value.version_sequence == linked.committed_sequence,
         "hard link and inode link count share one version");
  expect_error(model->lookup(right, "hard", before_link), ENOENT,
               "pre-link snapshot cannot observe the hard link");

  const auto before_rename = model->snapshot();
  topology::RenameCommand rename{request(1, 5), left, "alpha", right,
                                 "moved", 0, file};
  const auto renamed = model->rename(1, rename);
  expect(renamed && renamed.value.inode == file && !renamed.value.replaced,
         "cross-directory rename commits its stable inode identity");
  expect_error(model->lookup(left, "alpha"), ENOENT,
               "latest sequence removes the old name");
  const auto moved = model->lookup(right, "moved");
  expect(moved && moved.value().inode.handle == file,
         "latest sequence publishes the new name");
  const auto historical = model->lookup(left, "alpha", before_rename);
  expect(historical && historical.value().inode.handle == file,
         "pre-rename snapshot retains the old name");
  expect_error(model->lookup(right, "moved", before_rename), ENOENT,
               "pre-rename snapshot cannot see the destination");

  topology::UnlinkCommand unlink{request(1, 6), right, "hard", file};
  const auto unlinked = model->unlink(1, unlink);
  expect(unlinked && !unlinked.value.reclaimed,
         "unlink of one hard link retains the inode");
  const auto attributes = model->getattr(file);
  expect(attributes && attributes.value().inode.nlink == 1,
         "unlink decrements exactly one hard-link reference");
  expect(model->validate() == 0,
         "positive link/rename/unlink history has consistent topology");
}

void renameat2_flags_replace_and_exchange_match_posix_topology() {
  auto model = open(std::make_shared<core::MemoryStorage>());
  if (!model) return;
  const auto root = model->root();
  const auto source = created(model->create(1, create_command(2, 1, root, "source")),
                              "rename source commits");
  const auto target = created(model->create(1, create_command(2, 2, root, "target")),
                              "rename target commits");
  const auto before_failure = model->snapshot();

  topology::RenameCommand no_replace{request(2, 3), root, "source", root,
                                     "target", topology::kRenameNoReplace,
                                     source};
  const auto occupied = model->renameat2(1, no_replace);
  expect_mutation_error(occupied, EEXIST, true,
                        "NOREPLACE durably rejects an occupied target");
  expect(model->lookup(root, "source").value().inode.handle == source &&
             model->lookup(root, "target").value().inode.handle == target,
         "failed NOREPLACE exposes no partial dentry changes");
  expect(model->lookup(root, "source", before_failure) &&
             model->lookup(root, "target", before_failure),
         "failed rename preserves its earlier namespace snapshot");

  topology::RenameCommand exchange{request(2, 4), root, "source", root,
                                   "target", topology::kRenameExchange,
                                   source};
  const auto exchanged = model->renameat2(1, exchange);
  expect(exchanged && exchanged.value.inode == source &&
             exchanged.value.replaced == target,
         "EXCHANGE reports both stable identities");
  expect(model->lookup(root, "source").value().inode.handle == target &&
             model->lookup(root, "target").value().inode.handle == source,
         "EXCHANGE swaps both dentries at one sequence");

  topology::LinkCommand alias{request(2, 5), source, root, "alias"};
  expect(static_cast<bool>(model->link(1, alias)),
         "same-inode rename fixture creates a hard link");
  const auto before_no_op = model->getattr(source).value().inode.nlink;
  topology::RenameCommand same_inode{request(2, 6), root, "target", root,
                                    "alias", 0, source};
  const auto no_op = model->renameat2(1, same_inode);
  expect(no_op && !no_op.value.replaced &&
             model->getattr(source).value().inode.nlink == before_no_op &&
             model->lookup(root, "target") && model->lookup(root, "alias"),
         "rename over another hard link is a successful namespace no-op");

  topology::RenameCommand replace{request(2, 7), root, "source", root,
                                  "target", 0, target};
  const auto replaced = model->renameat2(1, replace);
  expect(replaced && replaced.value.replaced == source &&
             !replaced.value.replaced_reclaimed,
         "replacement removes only the destination dentry when it has aliases");
  expect(model->lookup(root, "target").value().inode.handle == target &&
             model->getattr(source).value().inode.nlink == 1,
         "replacement installs source and preserves target aliases");

  topology::RenameCommand unsupported{request(2, 8), root, "target", root,
                                      "other", 4U, target};
  expect_mutation_error(model->renameat2(1, unsupported), EOPNOTSUPP, true,
                        "unknown renameat2 flags fail with EOPNOTSUPP");
  topology::RenameCommand conflicting{
      request(2, 9), root, "target", root, "other",
      topology::kRenameNoReplace | topology::kRenameExchange, target};
  expect_mutation_error(model->renameat2(1, conflicting), EINVAL, true,
                        "NOREPLACE and EXCHANGE cannot be combined");
  expect(model->validate() == 0,
         "renameat2 flag histories preserve link and dentry invariants");
}

void directory_cycles_nonempty_replacement_and_conflicts_fail_atomically() {
  auto model = open(std::make_shared<core::MemoryStorage>());
  if (!model) return;
  const auto root = model->root();
  const auto parent = created(
      model->create(1, create_command(3, 1, root, "parent",
                                      core::InodeKind::directory)),
      "cycle parent commits");
  const auto child = created(
      model->create(1, create_command(3, 2, parent, "child",
                                      core::InodeKind::directory)),
      "cycle child commits");
  const auto destination = created(
      model->create(1, create_command(3, 3, root, "destination",
                                      core::InodeKind::directory)),
      "destination directory commits");
  created(model->create(1, create_command(3, 4, destination, "occupied")),
          "nonempty destination fixture commits");

  topology::RenameCommand cycle{request(3, 5), root, "parent", child,
                                "loop", 0, parent};
  expect_mutation_error(model->renameat2(1, cycle), EINVAL, true,
                        "moving a directory below itself rejects a cycle");
  expect(model->lookup(root, "parent") && model->lookup(parent, "child") &&
             !model->lookup(child, "loop"),
         "cycle rejection leaves the full tree unchanged");

  topology::RenameCommand nonempty{request(3, 6), parent, "child", root,
                                   "destination", 0, child};
  expect_mutation_error(model->renameat2(1, nonempty), ENOTEMPTY, true,
                        "nonempty directory replacement is rejected");
  topology::RenameCommand wrong_source{
      request(3, 7), parent, "child", root, "renamed", 0,
      core::InodeHandle{child.inode, child.generation + 1}};
  expect_mutation_error(model->renameat2(1, wrong_source), EAGAIN, true,
                        "rename compare-and-swap rejects a stale source");

  topology::LinkCommand directory_link{request(3, 8), child, root, "hard-dir"};
  expect_mutation_error(model->link(1, directory_link), EPERM, true,
                        "hard links to directories are forbidden");
  topology::UnlinkCommand wrong_unlink{
      request(3, 9), parent, "child",
      core::InodeHandle{child.inode, child.generation + 1}};
  expect_mutation_error(model->unlink(1, wrong_unlink), EAGAIN, true,
                        "unlink compare-and-swap rejects a stale dentry");
  expect(model->validate() == 0,
         "rejected directory and conflict histories preserve an acyclic tree");
}

void open_pin_retains_unlinked_inode_across_restart_until_final_close() {
  auto storage = std::make_shared<core::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto root = model->root();
  const auto inode = created(model->create(1, create_command(4, 1, root, "temporary")),
                             "open-pin file commits");
  const auto before_unlink = model->snapshot();
  topology::OpenCommand open_command{request(4, 2), inode};
  const auto opened = model->open_inode(1, open_command);
  expect(opened && opened.value.id != 0 && opened.value.inode == inode,
         "open commits a stable Raft-tracked pin");
  topology::UnlinkCommand unlink{request(4, 3), root, "temporary", inode};
  const auto unlinked = model->unlink(1, unlink);
  expect(unlinked && !unlinked.value.reclaimed,
         "last unlink does not reclaim an open inode");
  expect_error(model->lookup(root, "temporary"), ENOENT,
               "unlinked name immediately disappears");
  const auto retained = model->getattr(inode);
  const auto pins = model->open_pin_count(inode);
  expect(retained && retained.value().inode.nlink == 0 && pins &&
             pins.value() == 1,
         "open pin retains a zero-link inode without resurrecting its dentry");
  const auto after_unlink = model->snapshot();

  model.reset();
  model = open(storage);
  if (!model) return;
  expect(model->getattr(inode) && model->open_pin_count(inode).value() == 1,
         "restart restores the unlinked inode and its exact open pin");
  topology::CloseCommand close{request(4, 4), opened.value};
  const auto closed = model->close_inode(1, close);
  expect(closed && closed.value.reclaimed,
         "final close reclaims the zero-link inode");
  expect_error(model->getattr(inode), ESTALE,
               "reclaimed inode is stale in the latest namespace");
  expect(model->getattr(inode, before_unlink) &&
             model->getattr(inode, after_unlink).value().inode.nlink == 0,
         "MVCC snapshots retain both linked and open-after-unlink versions");
  expect_error(model->lookup(root, "temporary", after_unlink), ENOENT,
               "post-unlink snapshot never resurrects the deleted name");
  topology::CloseCommand second_close{request(4, 5), opened.value};
  expect_mutation_error(model->close_inode(1, second_close), EBADF, true,
                        "closing an already consumed pin fails durably");
  expect(model->validate() == 0,
         "open-after-unlink and reclamation history remains consistent");
}

void lost_reply_election_explicit_apply_and_storage_failure_are_idempotent() {
  auto storage = std::make_shared<core::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto root = model->root();
  const auto file = created(model->create(1, create_command(5, 1, root, "once")),
                            "lost-reply file commits");
  topology::LinkCommand link{request(5, 2), file, root, "alias"};
  const auto first = model->link(1, link);
  expect(first && first.committed_sequence == 2,
         "lost-reply fixture commits exactly once");
  expect(model->elect(7) == 0 && model->leader_term() == 7,
         "higher election term is durable");
  const auto retry = model->link(1, link);
  expect(retry && retry.replayed &&
             retry.committed_sequence == first.committed_sequence &&
             retry.value.inode == first.value.inode &&
             model->latest_sequence() == 2,
         "old-term retry after election returns the exact stored result");

  topology::LinkCommand conflicting = link;
  conflicting.name = "different";
  expect_mutation_error(model->link(7, conflicting), EPROTO, false,
                        "request-key reuse for another mutation fails closed");
  topology::RenameCommand stale{request(5, 3), root, "once", root,
                                "moved", 0, file};
  expect_mutation_error(model->renameat2(1, stale), EAGAIN, false,
                        "stale leader cannot allocate a namespace sequence");
  const auto applied = model->apply_rename(7, 20, stale);
  expect(applied && applied.committed_sequence == 20 &&
             model->latest_sequence() == 20,
         "Raft apply uses the supplied sequence and permits log gaps");

  topology::UnlinkCommand unlink{request(5, 4), root, "alias", file};
  storage->fail_next_replace(EIO);
  const auto failed = model->unlink(7, unlink);
  expect_mutation_error(failed, EIO, false,
                        "failed durable replace publishes no mutation");
  expect(model->lookup(root, "alias") && model->latest_sequence() == 20,
         "storage failure preserves the old visible state and sequence");
  const auto retried = model->unlink(7, unlink);
  expect(retried && retried.committed_sequence == 21,
         "uncommitted storage failure can retry with the same request key");

  model.reset();
  model = open(storage);
  if (!model) return;
  const auto recovered_retry = model->unlink(1, unlink);
  expect(recovered_retry && recovered_retry.replayed &&
             recovered_retry.committed_sequence == 21 &&
             model->leader_term() == 7 && model->latest_sequence() == 21,
         "restart restores term, topology versions, and lost-reply result");
  expect(model->validate() == 0,
         "election, retry, and failure history validates after restart");
}

void concurrent_conflicting_renames_have_one_winner_and_no_lost_name() {
  auto model = open(std::make_shared<core::MemoryStorage>());
  if (!model) return;
  const auto root = model->root();
  const auto file = created(model->create(1, create_command(6, 1, root, "source")),
                            "concurrent rename source commits");
  topology::RenameCommand left{request(7, 1), root, "source", root,
                               "left", topology::kRenameNoReplace, file};
  topology::RenameCommand right{request(8, 1), root, "source", root,
                                "right", topology::kRenameNoReplace, file};
  core::MutationResult<topology::RenameResult> left_result;
  core::MutationResult<topology::RenameResult> right_result;
  std::atomic<bool> start{false};
  std::thread first([&] {
    while (!start.load(std::memory_order_acquire)) {
    }
    left_result = model->renameat2(1, left);
  });
  std::thread second([&] {
    while (!start.load(std::memory_order_acquire)) {
    }
    right_result = model->renameat2(1, right);
  });
  start.store(true, std::memory_order_release);
  first.join();
  second.join();

  const int successes = static_cast<int>(static_cast<bool>(left_result)) +
                        static_cast<int>(static_cast<bool>(right_result));
  expect(successes == 1 &&
             ((!left_result && left_result.error == ENOENT) ||
              (!right_result && right_result.error == ENOENT)),
         "serialized conflicting renames have exactly one winner");
  const auto left_lookup = model->lookup(root, "left");
  const auto right_lookup = model->lookup(root, "right");
  expect(static_cast<bool>(left_lookup) != static_cast<bool>(right_lookup) &&
             (left_lookup ? left_lookup.value().inode.handle
                          : right_lookup.value().inode.handle) == file,
         "winner retains the only name and stable inode identity");
  expect_error(model->lookup(root, "source"), ENOENT,
               "conflicting history cannot resurrect the source dentry");
  expect(model->validate() == 0,
         "concurrent conflict leaves no cycle, lost name, or link mismatch");
}

void unified_9cf_topology_persists_pins_and_rejects_cycles() {
  const auto dir =
      std::filesystem::temp_directory_path() / "hfs_ver001_topo9cf_test";
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);

  core::InodeHandle pinned_file{};
  topology::OpenPin pin{};
  {
    auto kv = core::KvEngine9Cf::open_durable(dir).value();
    auto model = topology::Topology::open(kv).value();
    const auto root = model->root();
    const auto d1 = created(
        model->create(1, create_command(10, 1, root, "d1",
                                        core::InodeKind::directory)),
        "9-CF dir d1 commits");
    const auto d2 = created(
        model->create(1, create_command(10, 2, d1, "d2",
                                        core::InodeKind::directory)),
        "9-CF dir d2 commits");
    pinned_file = created(
        model->create(1, create_command(10, 3, d2, "temp")),
        "9-CF file commits");

    expect_mutation_error(
        model->renameat2(1, {request(10, 4), root, "d1", d2, "bad", 0, d1}),
        EINVAL, true, "9-CF topology rejects directory cycle");

    auto opened = model->open_inode(1, {request(10, 5), pinned_file});
    expect(static_cast<bool>(opened), "9-CF open pin created");
    pin = opened.value;

    auto unlinked =
        model->unlink(1, {request(10, 6), d2, "temp", pinned_file});
    expect(unlinked && !unlinked.value.reclaimed,
           "9-CF unlink retains open-pinned inode");
    const auto snap_unlinked = model->snapshot();
    expect(model->lookup(d2, "temp", core::Snapshot{3}).value().inode.handle == pinned_file &&
               !model->lookup(d2, "temp", snap_unlinked),
           "9-CF Topology Snapshot lookup reflects pre/post-unlink history");
    expect(model->getattr(pinned_file, core::Snapshot{3}).value().inode.nlink == 1 &&
               model->getattr(pinned_file, snap_unlinked).value().inode.nlink == 0,
           "9-CF Topology Snapshot getattr reflects nlink 1->0");
    const auto seq_before_fail = model->latest_sequence();
    expect_mutation_error(model->create(1, create_command(10, 99, {d2.inode, d2.generation + 1}, "badgen")),
                          ESTALE, true, "9-CF stale parent generation rejected");
    auto bad_epv = create_command(10, 98, d2, "badepv"); bad_epv.expected_parent_version = 9999;
    expect_mutation_error(model->create(1, bad_epv), EAGAIN, true, "9-CF expected_parent_version mismatch rejected");
    expect(model->latest_sequence() == seq_before_fail, "9-CF failed ops do not advance latest_sequence");
    expect_mutation_error(model->apply_create(1, seq_before_fail, create_command(10, 97, d2, "reg")),
                          ERANGE, false, "9-CF regressed committed sequence fails ERANGE");
    auto retry_open = model->open_inode(1, {request(10, 5), pinned_file});
    expect(retry_open && retry_open.replayed && retry_open.value.id == pin.id, "9-CF RequestId idempotent replay");
    expect_mutation_error(model->unlink(1, {request(10, 5), d2, "temp", pinned_file}),
                          EPROTO, false, "9-CF RequestId conflict fails EPROTO");
    expect(model->elect(7) == 0 && model->leader_term() == 7, "9-CF elect(7) updates leader_term");
    expect(model->validate() == 0, "9-CF topology validates");
  }

  {
    auto kv = core::KvEngine9Cf::open_durable(dir).value();
    auto model = topology::Topology::open(kv).value();
    expect(model->leader_term() == 7, "9-CF restart preserves elected leader term");
    expect(model->getattr(pinned_file) &&
               model->open_pin_count(pinned_file).value() == 1,
           "9-CF restart restores unlinked pinned inode and open pin");
    auto closed = model->close_inode(7, {request(10, 7), pin});
    expect(closed && closed.value.reclaimed,
           "9-CF final close reclaims unlinked inode");
    expect_error(model->getattr(pinned_file), ESTALE,
                 "9-CF reclaimed inode returns ESTALE");
    expect(model->getattr(pinned_file, core::Snapshot{3}).value().inode.nlink == 1,
           "9-CF pre-reclaim Snapshot getattr still resolves after reclaim");
    expect(model->validate() == 0, "9-CF post-reclaim topology validates");
  }
  std::filesystem::remove_all(dir, ec);
}

}  // namespace

int main() {
  positive_link_rename_unlink_history_is_atomic_and_versioned();
  renameat2_flags_replace_and_exchange_match_posix_topology();
  directory_cycles_nonempty_replacement_and_conflicts_fail_atomically();
  open_pin_retains_unlinked_inode_across_restart_until_final_close();
  lost_reply_election_explicit_apply_and_storage_failure_are_idempotent();
  concurrent_conflicting_renames_have_one_winner_and_no_lost_name();
  unified_9cf_topology_persists_pins_and_rejects_cycles();
  if (failures != 0) {
    std::cerr << failures << " namespace topology contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "namespace topology mutation contract passed\n";
  return 0;
}
