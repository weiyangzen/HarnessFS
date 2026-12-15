#include <harnessfs/namespace/directory/directory.hpp>

#include <cerrno>
#include <iostream>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace directory = harnessfs::namespace_directory;
namespace handles = harnessfs::namespace_handles;
namespace metadata = harnessfs::namespace_core;

namespace {

int failures;

void expect(bool condition, const char* message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void expect(const directory::MutationResult& result, const char* message) {
  expect(static_cast<bool>(result), message);
}

metadata::RequestId request(std::uint8_t client, std::uint64_t sequence) {
  return {metadata::ClientId::tagged(client), sequence};
}

handles::FileHandle handle(handles::ClusterId cluster, std::uint64_t inode,
                           std::uint64_t generation = 1) {
  return {cluster, inode, generation};
}

std::shared_ptr<directory::DirectoryIndex> open(
    handles::FileHandle root,
    const std::shared_ptr<metadata::MemoryStorage>& storage) {
  auto result = directory::DirectoryIndex::open(root, storage);
  expect(static_cast<bool>(result), "directory index opens");
  return result ? result.value() : nullptr;
}

directory::MutationResult put(
    const std::shared_ptr<directory::DirectoryIndex>& index,
    std::uint64_t raft_sequence, std::uint8_t client, std::string name,
    handles::FileHandle child, bool replace = false,
    std::uint64_t request_sequence = 1) {
  return index->apply_put(
      raft_sequence,
      {request(client, request_sequence), index->root(),
       {std::move(name), child, directory::EntryKind::regular}, replace});
}

void pagination_is_frozen_byte_sorted_and_complete() {
  const handles::ClusterId cluster = handles::ClusterId::tagged(1);
  const handles::FileHandle root = handle(cluster, 1);
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto index = open(root, storage);
  if (!index) return;

  expect(put(index, 1, 1, "z", handle(cluster, 10)),
         "z is committed");
  expect(put(index, 2, 2, std::string(1, '\xff'), handle(cluster, 11)),
         "high-byte name is committed");
  expect(put(index, 3, 3, "a", handle(cluster, 12)),
         "a is committed");
  expect(put(index, 4, 4, "m", handle(cluster, 13)),
         "m is committed");

  const auto first = index->readdir(root, std::nullopt, 2);
  expect(first && first.value().snapshot_sequence == 4 &&
             first.value().entries.size() == 2 &&
             first.value().entries[0].name == "a" &&
             first.value().entries[1].name == "m" &&
             first.value().next_cookie.has_value(),
         "first page freezes sequence four in unsigned-byte order");
  if (!first || !first.value().next_cookie) return;
  const directory::DirectoryCookie cookie = *first.value().next_cookie;

  expect(put(index, 5, 5, "b", handle(cluster, 14)),
         "concurrent insertion commits after the frozen page");
  const auto erased = index->apply_erase(
      6, {request(6, 1), root, "z", handle(cluster, 10)});
  expect(static_cast<bool>(erased),
         "concurrent removal commits after the frozen page");

  index = open(root, storage);
  if (!index) return;
  const auto second = index->readdir(root, cookie, 2);
  expect(second && second.value().snapshot_sequence == 4 &&
             second.value().entries.size() == 2 &&
             second.value().entries[0].name == "z" &&
             second.value().entries[1].name == std::string(1, '\xff') &&
             !second.value().next_cookie,
         "continuation neither skips nor duplicates entries in its snapshot");
  if (second) {
    std::set<std::string> all;
    for (const auto& entry : first.value().entries) all.insert(entry.name);
    for (const auto& entry : second.value().entries) all.insert(entry.name);
    expect(all.size() == 4, "all frozen entries appear exactly once");
  }

  const auto current = index->readdir(root, std::nullopt, 10);
  expect(current && current.value().snapshot_sequence == 6 &&
             current.value().entries.size() == 4 &&
             current.value().entries[0].name == "a" &&
             current.value().entries[1].name == "b" &&
             current.value().entries[2].name == "m",
         "a fresh enumeration sees the later namespace sequence");

  auto altered = cookie;
  ++altered.position;
  expect(!index->readdir(root, altered, 2) &&
             index->readdir(root, altered, 2).error() == ESTALE,
         "an altered continuation fails explicitly");
  auto forged_tag = cookie;
  forged_tag.authenticator[0] ^= 0x01;
  expect(!index->readdir(root, forged_tag, 2) &&
             index->readdir(root, forged_tag, 2).error() == ESTALE,
         "a forged cookie HMAC tag fails explicitly");
  expect(!index->readdir(handle(cluster, 1, 2), std::nullopt, 2) &&
             index->readdir(handle(cluster, 1, 2), std::nullopt, 2).error() ==
                 ESTALE,
         "a stale directory generation fails explicitly");
  expect(index->expire_cookies_before(5) == 0 &&
             index->readdir(root, cookie, 2).error() == ESTALE,
         "retention expiry makes an otherwise authentic cookie stale");
}

void retries_are_durable_idempotent_results() {
  const handles::ClusterId cluster = handles::ClusterId::tagged(2);
  const handles::FileHandle root = handle(cluster, 1);
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto index = open(root, storage);
  if (!index) return;

  const directory::PutCommand command{
      request(20, 1), root,
      {"once", handle(cluster, 2), directory::EntryKind::regular}, false};
  const auto first = index->apply_put(11, command);
  const auto retry = index->apply_put(99, command);
  expect(first && first.committed_sequence == 11 && !first.replayed && retry &&
             retry.committed_sequence == 11 && retry.replayed &&
             index->latest_sequence() == 11,
         "lost-reply retry returns the sole original commit");
  auto conflict = command;
  conflict.entry.name = "different";
  const auto conflicting = index->apply_put(12, conflict);
  expect(!conflicting && conflicting.error == EPROTO &&
             conflicting.committed_sequence == 0 &&
             index->latest_sequence() == 11,
         "same request identity with different bytes cannot mutate state");

  const directory::PutCommand stale{
      request(21, 1), handle(cluster, 1, 2),
      {"stale", handle(cluster, 3), directory::EntryKind::regular}, false};
  const auto rejected = index->apply_put(12, stale);
  const auto rejected_retry = index->apply_put(12, stale);
  expect(!rejected && rejected.error == ESTALE &&
             rejected.committed_sequence == 12 && !rejected_retry &&
             rejected_retry.error == ESTALE && rejected_retry.replayed &&
             rejected_retry.committed_sequence == 12,
         "semantic ESTALE is itself one durable idempotent result");

  storage->fail_next_replace(EIO);
  const directory::PutCommand after_failure{
      request(22, 1), root,
      {"retryable", handle(cluster, 4), directory::EntryKind::regular}, false};
  const auto failed = index->apply_put(13, after_failure);
  const auto succeeded = index->apply_put(13, after_failure);
  expect(!failed && failed.error == EIO && failed.committed_sequence == 0 &&
             succeeded && succeeded.committed_sequence == 13,
         "failed atomic persistence leaves the request safely retryable");

  auto recovered = open(root, storage);
  if (!recovered) return;
  const auto restart_retry = recovered->apply_put(100, command);
  const auto page = recovered->readdir(root, std::nullopt, 10);
  expect(restart_retry && restart_retry.replayed &&
             restart_retry.committed_sequence == 11 && page &&
             page.value().entries.size() == 2,
         "restart restores dedup results without duplicating directory entries");
}

void fsync_receipt_recovers_exact_acknowledged_sequence() {
  const handles::ClusterId cluster = handles::ClusterId::tagged(3);
  const handles::FileHandle root = handle(cluster, 1);
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto index = open(root, storage);
  if (!index) return;
  expect(put(index, 1, 30, "acknowledged", handle(cluster, 2)),
         "receipt fixture mutation commits");

  const auto undershot = index->fsync({request(30, 2), root, 0});
  expect(!undershot && undershot.error == EINVAL,
         "fsync cannot acknowledge before a preceding local mutation");
  const directory::FsyncCommand sync{request(30, 3), root, 1};
  storage->fail_next_replace(EIO);
  const auto failed_sync = index->fsync(sync);
  expect(!failed_sync && failed_sync.error == EIO &&
             index->durable_sequence(root) &&
             index->durable_sequence(root).value() == 0,
         "failed fsync persistence acknowledges no namespace sequence");
  const auto receipt = index->fsync(sync);
  expect(receipt && !receipt.replayed &&
             receipt.receipt.namespace_sequence == 1 &&
             index->durable_sequence(root) &&
             index->durable_sequence(root).value() == 1,
         "directory fsync acknowledges exactly the requested committed sequence");
  if (!receipt) return;

  expect(put(index, 2, 30, "later", handle(cluster, 3), false, 4),
         "a later committed mutation survives independently");
  auto recovered = open(root, storage);
  if (!recovered) return;
  const auto exact = recovered->recover(receipt.receipt);
  const auto latest = recovered->readdir(root, std::nullopt, 10);
  expect(exact && exact.value().namespace_sequence == 1 &&
             exact.value().entries.size() == 1 &&
             exact.value().entries[0].name == "acknowledged" && latest &&
             latest.value().snapshot_sequence == 2 &&
             latest.value().entries.size() == 2,
         "crash recovery opens the exact receipt view, not an inferred latest view");

  const auto replay = recovered->fsync(sync);
  expect(replay && replay.replayed && replay.receipt == receipt.receipt,
         "fsync retry after restart returns the identical receipt");
  auto forged = receipt.receipt;
  ++forged.namespace_sequence;
  expect(!recovered->recover(forged) &&
             recovered->recover(forged).error() == ESTALE,
         "a forged receipt fails explicitly");

  // Cross-domain substitution: cookie authenticator copied into receipt must fail.
  const auto page_for_cross = recovered->readdir(root, std::nullopt, 1);
  if (page_for_cross && page_for_cross.value().next_cookie) {
    auto cross = receipt.receipt;
    cross.authenticator = page_for_cross.value().next_cookie->authenticator;
    expect(!recovered->recover(cross) &&
               recovered->recover(cross).error() == ESTALE,
           "cookie HMAC tag cannot authenticate a directory receipt");
  }
}

void directory_reincarnation_stales_handles_and_cookies() {
  const handles::ClusterId cluster = handles::ClusterId::tagged(4);
  const handles::FileHandle root = handle(cluster, 1);
  auto index = open(root, std::make_shared<metadata::MemoryStorage>());
  if (!index) return;
  const handles::FileHandle old_directory = handle(cluster, 50, 7);
  const handles::FileHandle new_directory = handle(cluster, 50, 8);
  expect(index->apply_install(1, {request(40, 1), old_directory}),
         "first directory incarnation installs");
  expect(index->apply_put(
             2, {request(41, 1), old_directory,
                 {"entry", handle(cluster, 51), directory::EntryKind::regular},
                 false}),
         "entry is placed in first incarnation");
  const auto page = index->readdir(old_directory, std::nullopt, 1);
  expect(page && page.value().entries.size() == 1,
         "first directory incarnation enumerates");
  expect(index->apply_retire(3, {request(42, 1), old_directory}),
         "first directory incarnation retires");
  expect(index->apply_install(4, {request(43, 1), new_directory}),
         "newer directory incarnation installs");
  expect(index->readdir(old_directory, std::nullopt, 1).error() == ESTALE &&
             index->readdir(new_directory, std::nullopt, 1) &&
             index->readdir(new_directory, std::nullopt, 1)
                 .value()
                 .entries.empty(),
         "old handle cannot alias the empty replacement incarnation");
}

void dual_active_epoch_rotation_and_storage_recovery() {
  const handles::ClusterId cluster = handles::ClusterId::tagged(5);
  const handles::FileHandle root = handle(cluster, 1);
  auto storage = std::make_shared<metadata::MemoryStorage>();
  auto index = open(root, storage);
  if (!index) return;

  expect(put(index, 1, 50, "a", handle(cluster, 10)), "put a commits");
  expect(put(index, 2, 51, "b", handle(cluster, 11)), "put b commits");
  expect(put(index, 3, 52, "c", handle(cluster, 12)), "put c commits");

  const auto page_e1 = index->readdir(root, std::nullopt, 1);
  const auto fsync_e1 = index->fsync({request(53, 1), root, 3});
  expect(page_e1 && page_e1.value().next_cookie &&
             page_e1.value().next_cookie->key_epoch == 1 && fsync_e1 &&
             fsync_e1.receipt.key_epoch == 1,
         "initial cookies and receipts carry key_epoch 1");
  if (!page_e1 || !page_e1.value().next_cookie || !fsync_e1) return;

  const auto cookie_e1 = *page_e1.value().next_cookie;
  const auto receipt_e1 = fsync_e1.receipt;

  expect(index->rotate_handle_key(1) == EINVAL &&
             index->rotate_handle_key(0) == EINVAL,
         "non-advancing or zero key_epoch rotation is rejected");
  expect(index->rotate_handle_key(2) == 0 &&
             index->current_key_epoch() == std::optional<std::uint64_t>{2} &&
             index->previous_key_epoch() == std::optional<std::uint64_t>{1},
         "key_epoch advances from 1 to 2 with dual-active slots");

  expect(index->readdir(root, cookie_e1, 1) &&
             index->recover(receipt_e1),
         "epoch 1 cookies and receipts remain valid while previous_ is active");

  auto reopened = open(root, storage);
  expect(reopened &&
             reopened->current_key_epoch() == std::optional<std::uint64_t>{2} &&
             reopened->previous_key_epoch() == std::optional<std::uint64_t>{1},
         "reopen restores both current and previous epochs");
  if (!reopened) return;
  expect(reopened->readdir(root, cookie_e1, 1) &&
             reopened->recover(receipt_e1),
         "reopened DirectoryIndex accepts previous epoch 1");

  const auto page_e2 = reopened->readdir(root, std::nullopt, 1);
  expect(page_e2 && page_e2.value().next_cookie &&
             page_e2.value().next_cookie->key_epoch == 2,
         "newly minted cookies use current key_epoch 2");
  if (!page_e2 || !page_e2.value().next_cookie) return;
  const auto cookie_e2 = *page_e2.value().next_cookie;

  expect(reopened->rotate_handle_key(3) == 0 &&
             reopened->current_key_epoch() == std::optional<std::uint64_t>{3} &&
             reopened->previous_key_epoch() == std::optional<std::uint64_t>{2},
         "second rotation promotes epoch 2 to previous and evicts epoch 1");
  expect(reopened->readdir(root, cookie_e1, 1).error() == ESTALE &&
             reopened->recover(receipt_e1).error() == ESTALE &&
             reopened->readdir(root, cookie_e2, 1),
         "retired epoch 1 fails with ESTALE while epoch 2 remains accepted");

  expect(reopened->retire_previous_handle_key() == 0 &&
             !reopened->previous_key_epoch().has_value() &&
             reopened->readdir(root, cookie_e2, 1).error() == ESTALE,
         "retire_previous_handle_key immediately invalidates previous epoch");

  // Tampering with persisted state blob must fail BLAKE3 integrity check.
  auto raw = storage->bytes();
  if (!raw.empty()) {
    raw[raw.size() / 2] ^= std::byte{0x55};
    auto corrupt_storage = std::make_shared<metadata::MemoryStorage>(raw);
    auto corrupt_open = directory::DirectoryIndex::open(root, corrupt_storage);
    expect(!corrupt_open && corrupt_open.error() == EIO,
           "corrupt persisted directory state fails BLAKE3 check");
  }
}

}  // namespace

int main() {
  pagination_is_frozen_byte_sorted_and_complete();
  retries_are_durable_idempotent_results();
  fsync_receipt_recovers_exact_acknowledged_sequence();
  directory_reincarnation_stales_handles_and_cookies();
  dual_active_epoch_rotation_and_storage_recovery();
  if (failures != 0) {
    std::cerr << failures << " directory contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "namespace directory contract passed\n";
  return 0;
}
