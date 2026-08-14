#include <harnessfs/namespace/quota/quota.hpp>

#include <cerrno>
#include <cstddef>
#include <iostream>
#include <memory>

namespace attributes = harnessfs::namespace_attributes;
namespace core = harnessfs::namespace_core;
namespace handles = harnessfs::namespace_handles;
namespace quota = harnessfs::namespace_quota;

namespace {

int failures;

void expect(bool condition, const char* message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expect(const quota::MutationResult& result, const char* message) {
  expect(static_cast<bool>(result), message);
}

core::RequestId request(std::uint8_t client, std::uint64_t sequence) {
  return {core::ClientId::tagged(client), sequence};
}

handles::FileHandle handle(handles::ClusterId cluster, std::uint64_t inode,
                           std::uint64_t generation = 1) {
  return {cluster, inode, generation};
}

std::shared_ptr<quota::NamespaceLedger> open(
    handles::FileHandle root,
    const std::shared_ptr<core::MemoryStorage>& storage) {
  auto opened = quota::NamespaceLedger::open(root, storage);
  expect(static_cast<bool>(opened), "quota ledger opens");
  return opened ? opened.value() : nullptr;
}

quota::CreateCommand create(core::RequestId id, handles::FileHandle parent,
                            std::string name, handles::FileHandle child,
                            std::uint64_t logical = 0,
                            std::uint64_t raw = 0,
                            attributes::InodeKind kind =
                                attributes::InodeKind::regular) {
  return {id, parent, std::move(name), child, kind, 0644, 1000, 1000,
          logical, raw};
}

attributes::AccessControlList access_acl() {
  using Tag = attributes::AclTag;
  return {{{Tag::user_object, std::nullopt, 7},
           {Tag::group_object, std::nullopt, 5},
           {Tag::other, std::nullopt, 0}}};
}

void charge_release_transfer_and_resize_are_atomic() {
  const auto cluster = handles::ClusterId::tagged(1);
  const auto root = handle(cluster, 1);
  const auto left = handle(cluster, 2);
  const auto right = handle(cluster, 3);
  const auto file = handle(cluster, 4);
  auto storage = std::make_shared<core::MemoryStorage>();
  auto ledger = open(root, storage);
  if (!ledger) return;

  expect(ledger->apply_create(
             1, 1, create(request(1, 1), root, "left", left, 0, 0,
                          attributes::InodeKind::directory)),
         "left quota directory is created");
  expect(ledger->apply_create(
             1, 2, create(request(2, 1), root, "right", right, 0, 0,
                          attributes::InodeKind::directory)),
         "right quota directory is created");
  expect(ledger->apply_set_quota(
             1, 3, {request(3, 1), left, {{10}, {16}}}),
         "left quota installs");
  expect(ledger->apply_set_quota(
             1, 4, {request(4, 1), right, {{6}, {9}}}),
         "right quota installs");
  auto made = ledger->apply_create(
      1, 5, create(request(5, 1), left, "file", file, 6, 9));
  expect(made && ledger->get_quota(left).value().usage == quota::QuotaUsage{6, 9},
         "create charges logical and raw usage together");

  auto over = ledger->apply_link(
      1, 6, {request(6, 1), file, left, "too-much"});
  expect(!over && over.error == EDQUOT && over.committed_sequence == 6 &&
             !ledger->lookup(left, "too-much") &&
             ledger->get_quota(left).value().usage == quota::QuotaUsage{6, 9},
         "over-limit hard link publishes neither dentry nor charge");
  auto over_retry = ledger->apply_link(
      1, 99, {request(6, 1), file, left, "too-much"});
  expect(!over_retry && over_retry.error == EDQUOT && over_retry.replayed &&
             over_retry.committed_sequence == 6 &&
             ledger->latest_sequence() == 6,
         "a rejected mutation retries as the same result without charging");

  expect(ledger->apply_link(1, 7,
                            {request(7, 1), file, right, "linked"}) &&
             ledger->get_quota(right).value().usage == quota::QuotaUsage{6, 9},
         "hard link charges its destination quota");
  expect(ledger->apply_unlink(
             1, 8, {request(8, 1), left, "file", file}) &&
             ledger->get_quota(left).value().usage == quota::QuotaUsage{} &&
             ledger->get_quota(right).value().usage == quota::QuotaUsage{6, 9},
         "unlink releases exactly one direct-directory charge");
  expect(ledger->apply_rename(
             1, 9, {request(9, 1), right, "linked", left, "moved",
                    quota::RenameMode::replace, file}) &&
             ledger->get_quota(right).value().usage == quota::QuotaUsage{} &&
             ledger->get_quota(left).value().usage == quota::QuotaUsage{6, 9},
         "rename transfers quota atomically between directories");

  auto current = ledger->getattr(file).value();
  quota::SetAttributesCommand resize{request(10, 1), file,
                                     current.attribute_generation, {}};
  resize.change.logical_bytes = 11;
  resize.change.raw_bytes = 15;
  auto denied = ledger->apply_set_attributes(1, 10, resize);
  expect(!denied && denied.error == EDQUOT &&
             ledger->getattr(file).value().logical_bytes == 6 &&
             ledger->get_quota(left).value().usage == quota::QuotaUsage{6, 9},
         "over-limit resize leaves both attributes and quota unchanged");
}

void persistence_failure_retry_and_recovery_never_double_charge() {
  const auto cluster = handles::ClusterId::tagged(2);
  const auto root = handle(cluster, 1);
  const auto file = handle(cluster, 2);
  auto storage = std::make_shared<core::MemoryStorage>();
  auto ledger = open(root, storage);
  if (!ledger) return;
  expect(ledger->apply_set_quota(
             1, 1, {request(20, 1), root, {{100}, {200}}}),
         "root quota installs");
  const auto command = create(request(21, 1), root, "once", file, 7, 11);
  storage->fail_next_replace(EIO);
  auto failed = ledger->apply_create(1, 2, command);
  expect(!failed && failed.error == EIO && failed.committed_sequence == 0 &&
             ledger->latest_sequence() == 1 &&
             ledger->get_quota(root).value().usage == quota::QuotaUsage{},
         "failed atomic replacement publishes no charge or retry record");
  auto applied = ledger->apply_create(1, 2, command);
  auto retried = ledger->apply_create(1, 20, command);
  expect(applied && retried && retried.replayed &&
             retried.committed_sequence == 2 && ledger->latest_sequence() == 2 &&
             ledger->get_quota(root).value().usage == quota::QuotaUsage{7, 11},
         "safe retry commits and charges exactly once");

  auto attributes_now = ledger->getattr(file).value();
  quota::SetAttributesCommand mutate{request(22, 1), file,
                                     attributes_now.attribute_generation, {}};
  mutate.change.mode = 0600;
  mutate.change.uid = 42;
  mutate.change.xattrs.push_back(
      {"user.marker", attributes::Bytes{std::byte{0x7f}}});
  mutate.change.access_acl = {attributes::AclAction::replace, access_acl()};
  expect(ledger->apply_set_attributes(1, 3, mutate),
         "mode uid and xattr commit with one sequence");

  ledger.reset();
  ledger = open(root, storage);
  if (!ledger) return;
  auto recovered = ledger->getattr(file);
  expect(recovered && recovered.value().mode == 0600 &&
             recovered.value().uid == 42 &&
             recovered.value().changed_sequence == 3 &&
             recovered.value().access_acl == access_acl() &&
             ledger->getxattr(file, "user.marker").value().size() == 1 &&
             ledger->get_quota(root).value().usage == quota::QuotaUsage{7, 11},
         "crash reopen restores one sequence-consistent aggregate");
  auto restart_retry = ledger->apply_create(1, 50, command);
  expect(restart_retry && restart_retry.replayed &&
             ledger->get_quota(root).value().usage == quota::QuotaUsage{7, 11},
         "restart preserves durable dedup without a second charge");
}

void stale_election_and_open_unlink_histories_fail_closed() {
  const auto cluster = handles::ClusterId::tagged(3);
  const auto root = handle(cluster, 1);
  const auto file = handle(cluster, 2);
  auto storage = std::make_shared<core::MemoryStorage>();
  auto ledger = open(root, storage);
  if (!ledger) return;
  const auto command = create(request(30, 1), root, "open", file, 1, 2);
  expect(ledger->apply_create(1, 1, command), "open fixture is created");
  auto opened = ledger->apply_open(1, 2, {request(31, 1), file});
  expect(opened && opened.pin, "open pin commits");
  expect(ledger->apply_unlink(1, 3,
                              {request(32, 1), root, "open", file}) &&
             ledger->getattr(file),
         "unlinked inode remains reachable through its committed pin");
  expect(ledger->elect(2) == 0 && ledger->leader_term() == 2,
         "higher election term persists");
  auto stale_term = ledger->apply_close(1, 4,
                                        {request(33, 1), *opened.pin});
  expect(!stale_term && stale_term.error == ESTALE &&
             ledger->latest_sequence() == 3,
         "old leader cannot publish after election");
  expect(ledger->apply_close(2, 4, {request(33, 1), *opened.pin}) &&
             !ledger->getattr(file) && ledger->getattr(file).error() == ESTALE,
         "last close reclaims an unlinked inode in the elected term");
  expect(!ledger->getattr(handle(cluster, 2, 2)) &&
             ledger->getattr(handle(cluster, 2, 2)).error() == ESTALE,
         "wrong-generation handles fail explicitly");

  ledger.reset();
  ledger = open(root, storage);
  expect(ledger && ledger->leader_term() == 2 &&
             ledger->latest_sequence() == 4,
         "crash recovery retains the elected term and sequence");
}

}  // namespace

int main() {
  charge_release_transfer_and_resize_are_atomic();
  persistence_failure_retry_and_recovery_never_double_charge();
  stale_election_and_open_unlink_histories_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " quota contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "namespace quota contract passed\n";
  return 0;
}
