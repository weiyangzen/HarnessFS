#include <harnessfs/namespace/core/client_backend.hpp>
#include <harnessfs/namespace/core/core.hpp>

#include <cerrno>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>

namespace metadata = harnessfs::namespace_core;
namespace client = harnessfs::client::core;

namespace {

int failures{};

void expect(bool condition, const char* message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

template <class T>
void expect_error(const metadata::Result<T>& result, int error,
                  const char* message) {
  expect(!result && result.error() == error, message);
}

std::shared_ptr<metadata::MvccNamespace> open(
    const std::shared_ptr<metadata::Storage>& storage) {
  auto result = metadata::MvccNamespace::open(storage);
  expect(static_cast<bool>(result), "namespace storage opens");
  return result ? result.value() : nullptr;
}

metadata::CreateCommand create_command(std::uint8_t client_tag,
                                       std::uint64_t request_sequence,
                                       metadata::InodeHandle parent,
                                       std::string name,
                                       std::uint32_t mode = 0644) {
  return {{metadata::ClientId::tagged(client_tag), request_sequence},
          parent,
          std::move(name),
          metadata::CreateSpec::regular(mode, 1000, 1000),
          std::nullopt};
}

void create_lookup_and_mvcc_visibility_are_one_atomic_sequence() {
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto root = model->root();
  const metadata::Snapshot before = model->snapshot();
  const auto parent_before = model->getattr(root, before);
  expect(parent_before && parent_before.value().inode.directory_generation == 1,
         "root begins at directory generation one");
  expect_error(model->lookup(root, "alpha", before), ENOENT,
               "pre-create snapshot has no dentry");

  auto command = create_command(1, 1, root, "alpha", 0640);
  command.expected_parent_version = 0;
  const auto created = model->create(1, command);
  expect(created && !created.replayed && created.committed_sequence == 1 &&
             created.value.version_sequence == 1 &&
             created.value.inode.handle.inode == 2,
         "create binds its inode to exactly Raft sequence one");
  const auto found = model->lookup(root, "alpha");
  expect(found && found.value().inode == created.value.inode &&
             found.value().version_sequence == created.committed_sequence,
         "latest lookup exposes the atomically created inode");
  expect_error(model->lookup(root, "alpha", before), ENOENT,
               "old snapshot never observes a partial create");
  const auto parent_after = model->getattr(root);
  expect(parent_after && parent_after.value().version_sequence == 1 &&
             parent_after.value().inode.directory_generation == 2,
         "parent inode and dentry change at the same Raft sequence");
}

void raft_apply_uses_the_supplied_commit_sequence() {
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto command =
      create_command(10, 1, model->root(), "raft-indexed", 0644);
  const auto applied = model->apply_create(1, 41, command);
  expect(applied && applied.committed_sequence == 41 &&
             applied.value.version_sequence == 41 &&
             model->latest_sequence() == 41,
         "Raft apply binds every created version to its supplied index");
  expect_error(model->lookup(model->root(), "raft-indexed",
                             metadata::Snapshot{40}),
               ENOENT, "pre-index view cannot observe the applied mutation");
  const auto replay = model->apply_create(1, 41, command);
  expect(replay && replay.replayed && replay.committed_sequence == 41 &&
             model->latest_sequence() == 41,
         "replayed apply index recovers its sole committed result");
  const auto regressed = model->apply_create(
      1, 40, create_command(10, 2, model->root(), "regressed"));
  expect(!regressed && regressed.error == ERANGE &&
             regressed.committed_sequence == 0,
         "a new request cannot regress the applied Raft sequence");
}

void concurrent_compare_and_swap_has_one_winner_and_stable_history() {
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto created = model->create(
      1, create_command(2, 1, model->root(), "contended", 0600));
  expect(static_cast<bool>(created), "concurrent fixture is created");
  if (!created) return;

  metadata::UpdateCommand left;
  left.request = {metadata::ClientId::tagged(3), 1};
  left.inode = created.value.inode.handle;
  left.expected_version = created.value.version_sequence;
  left.mode = 0640;
  metadata::UpdateCommand right = left;
  right.request.client = metadata::ClientId::tagged(4);
  right.mode = 0660;

  metadata::MutationResult<metadata::VersionedInode> left_result;
  metadata::MutationResult<metadata::VersionedInode> right_result;
  std::thread first([&] { left_result = model->update(1, left); });
  std::thread second([&] { right_result = model->update(1, right); });
  first.join();
  second.join();

  const int winners = static_cast<int>(static_cast<bool>(left_result)) +
                      static_cast<int>(static_cast<bool>(right_result));
  const auto& winner = left_result ? left_result : right_result;
  const auto& loser = left_result ? right_result : left_result;
  expect(winners == 1 && winner.committed_sequence == 2 &&
             loser.error == EAGAIN && loser.committed_sequence == 3,
         "two concurrent updates commit one value and one CAS rejection");
  const auto current = model->getattr(created.value.inode.handle);
  expect(current && current.value().version_sequence == 2 &&
             current.value().inode.mode == winner.value.inode.mode,
         "failed concurrent update creates no inode version");
  const auto historical = model->getattr(created.value.inode.handle,
                                         metadata::Snapshot{1});
  expect(historical && historical.value().inode.mode == 0600 &&
             historical.value().version_sequence == 1,
         "snapshot visibility retains the pre-update inode");
  expect(model->latest_sequence() == 3,
         "semantic rejection still has one durable Raft result sequence");
}

void lost_reply_and_leader_change_never_double_commit() {
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto command = create_command(5, 1, model->root(), "once");
  const auto first = model->create(1, command);
  expect(first && first.committed_sequence == 1,
         "lost-reply fixture commits once");
  expect(model->elect(7) == 0 && model->leader_term() == 7,
         "higher leader term is durably installed");

  const auto retry = model->create(1, command);
  expect(retry && retry.replayed &&
             retry.committed_sequence == first.committed_sequence &&
             retry.value.inode == first.value.inode &&
             model->latest_sequence() == 1,
         "old-term retry recovers the exact result without a second commit");
  auto conflicting = command;
  conflicting.name = "different";
  const auto conflict = model->create(7, conflicting);
  expect(!conflict && conflict.error == EPROTO &&
             conflict.committed_sequence == 0 &&
             model->latest_sequence() == 1,
         "same request identity with different bytes fails uncommitted");

  const auto next = create_command(5, 2, model->root(), "new-leader");
  const auto stale = model->create(1, next);
  expect(!stale && stale.error == EAGAIN && stale.committed_sequence == 0,
         "stale leader cannot allocate a namespace sequence");
  const auto current = model->create(7, next);
  expect(current && current.committed_sequence == 2 &&
             model->latest_sequence() == 2,
         "current leader commits the request exactly once");
}

void stale_generations_and_failed_storage_do_not_publish() {
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto root = model->root();
  expect_error(model->lookup({root.inode, root.generation + 1}, "x"), ESTALE,
               "lookup rejects a stale parent generation");
  auto stale_parent = create_command(6, 1,
                                     {root.inode, root.generation + 1}, "x");
  const auto rejected = model->create(1, stale_parent);
  expect(!rejected && rejected.error == ESTALE &&
             rejected.committed_sequence == 1,
         "stale generation rejection is a durable retry result");
  const auto rejected_retry = model->create(1, stale_parent);
  expect(!rejected_retry && rejected_retry.replayed &&
             rejected_retry.committed_sequence == 1,
         "stale result retry preserves its single committed sequence");

  const auto command = create_command(7, 1, root, "durable");
  storage->fail_next_replace(EIO);
  const auto failed = model->create(1, command);
  expect(!failed && failed.error == EIO && failed.committed_sequence == 0 &&
             model->latest_sequence() == 1,
         "storage failure exposes no in-memory namespace commit");
  expect_error(model->lookup(root, "durable"), ENOENT,
               "failed durable replacement leaks no dentry");
  const auto retried = model->create(1, command);
  expect(retried && retried.committed_sequence == 2,
         "request safely retries after an uncommitted storage failure");
}

void restart_recovers_versions_term_dedup_and_monotonic_identity() {
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto first = open(storage);
  if (!first) return;
  const auto initial =
      first->create(1, create_command(8, 1, first->root(), "before"));
  expect(static_cast<bool>(initial), "restart fixture commits");
  expect(first->elect(9) == 0, "restart fixture elects a new leader");

  first.reset();
  auto recovered = open(storage);
  if (!recovered) return;
  expect(recovered->leader_term() == 9 && recovered->latest_sequence() == 1,
         "restart restores durable term and applied sequence");
  const auto found = recovered->lookup(recovered->root(), "before");
  expect(found && found.value().inode == initial.value.inode,
         "restart restores inode and dentry versions");
  const auto replay = recovered->create(
      1, create_command(8, 1, recovered->root(), "before"));
  expect(replay && replay.replayed && replay.committed_sequence == 1,
         "restart restores exact lost-reply result before term validation");
  const auto after = recovered->create(
      9, create_command(8, 2, recovered->root(), "after"));
  expect(after && after.value.inode.handle.inode > initial.value.inode.handle.inode &&
             after.value.inode.handle.generation >
                 initial.value.inode.handle.generation,
         "restart preserves monotonic inode and generation allocation");

  metadata::Bytes corrupt = storage->bytes();
  corrupt[corrupt.size() / 2] ^= std::byte{1};
  auto corrupt_storage =
      std::make_shared<metadata::MemoryStorage>(std::move(corrupt));
  auto refused = metadata::MvccNamespace::open(corrupt_storage);
  expect(!refused && refused.error() == EIO,
         "restart fails closed on noncanonical or corrupt state");
}

struct ReplyState {
  int error{};
  std::vector<client::Inode> entries;
  std::vector<client::Inode> attributes;
};

class Reply final : public client::ReplySink {
 public:
  explicit Reply(std::shared_ptr<ReplyState> state) : state_(std::move(state)) {}
  void error(int number) noexcept override { state_->error = number; }
  void entry(const client::Inode& inode) noexcept override {
    state_->entries.push_back(inode);
  }
  void attributes(const client::Inode& inode) noexcept override {
    state_->attributes.push_back(inode);
  }
  void opened(const client::OpenReply&) noexcept override { state_->error = EIO; }
  void data(std::span<const std::byte>) noexcept override { state_->error = EIO; }
  void written(std::size_t) noexcept override { state_->error = EIO; }
  void empty() noexcept override { state_->error = EIO; }

 private:
  std::shared_ptr<ReplyState> state_;
};

void client_dispatcher_reads_the_committed_namespace_backend() {
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto model = open(storage);
  if (!model) return;
  const auto created = model->create(
      1, create_command(9, 1, model->root(), "dispatch", 0604));
  expect(static_cast<bool>(created), "dispatch fixture commits");
  auto backend = std::make_shared<metadata::NamespaceBackend>(model);
  client::Dispatcher dispatcher(backend);

  auto lookup_state = std::make_shared<ReplyState>();
  dispatcher.lookup(client::Request(1, std::make_unique<Reply>(lookup_state)),
                    model->root().inode, "dispatch");
  expect(lookup_state->error == 0 && lookup_state->entries.size() == 1 &&
             lookup_state->entries.front().number ==
                 created.value.inode.handle.inode &&
             lookup_state->entries.front().generation ==
                 created.value.inode.handle.generation,
         "low-level dispatcher receives the committed inode identity");

  auto getattr_state = std::make_shared<ReplyState>();
  dispatcher.getattr(
      client::Request(2, std::make_unique<Reply>(getattr_state)),
      created.value.inode.handle.inode);
  expect(getattr_state->error == 0 && getattr_state->attributes.size() == 1 &&
             getattr_state->attributes.front().mode == 0604,
         "client getattr dispatches to the latest MVCC inode version");

  const auto stale_open = backend->open(created.value.inode.handle.inode,
                                        created.value.inode.handle.generation + 1,
                                        O_RDONLY);
  expect(!stale_open && stale_open.error().number == ESTALE,
         "client backend preserves generation fencing");
  const auto write_open = backend->open(created.value.inode.handle.inode,
                                        created.value.inode.handle.generation,
                                        O_WRONLY);
  expect(!write_open && write_open.error().number == EROFS,
         "metadata-only backend cannot bypass publication ownership");
}

}  // namespace

int main() {
  create_lookup_and_mvcc_visibility_are_one_atomic_sequence();
  raft_apply_uses_the_supplied_commit_sequence();
  concurrent_compare_and_swap_has_one_winner_and_stable_history();
  lost_reply_and_leader_change_never_double_commit();
  stale_generations_and_failed_storage_do_not_publish();
  restart_recovers_versions_term_dedup_and_monotonic_identity();
  client_dispatcher_reads_the_committed_namespace_backend();
  if (failures != 0) {
    std::cerr << failures << " namespace core contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "namespace MVCC core contract passed\n";
  return 0;
}
