#include <harnessfs/namespace/core/core.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace metadata = harnessfs::namespace_core;
namespace ports = harnessfs::platform::ports;
namespace cluster = harnessfs::platform::cluster;
namespace format = harnessfs::format;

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

void wal_9cf_durability_torn_tail_and_checkpoint_recovery() {
  const auto dir = std::filesystem::temp_directory_path() / "hfs_ver001_wal9cf_test";
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  {
    auto kv_res = metadata::KvEngine9Cf::open_durable(dir);
    expect(static_cast<bool>(kv_res), "WalKvEngine9Cf opens cleanly");
    if (!kv_res) return;
    metadata::KvWriteBatch b1;
    const std::string k1 = "inode_1", v1 = "val_1", k2 = "pin_1", v2 = "pinned";
    b1.put(metadata::CfId::cf_inodes, std::as_bytes(std::span<const char>(k1)), std::as_bytes(std::span<const char>(v1)));
    b1.put(metadata::CfId::cf_open_pins, std::as_bytes(std::span<const char>(k2)), std::as_bytes(std::span<const char>(v2)));
    expect(static_cast<bool>(kv_res.value()->write_batch(b1, true)), "atomic 9-CF batch commits to WalLog");
  }
  {
    std::ofstream wal_out(dir / "kv9cf.wal", std::ios::binary | std::ios::app);
    const char garbage[] = "TORN_TAIL_BYTES";
    wal_out.write(garbage, sizeof(garbage));
  }
  {
    auto kv_res = metadata::KvEngine9Cf::open_durable(dir);
    expect(static_cast<bool>(kv_res), "WalKvEngine9Cf truncates torn tail");
    if (!kv_res) return;
    const std::string k1 = "inode_1", k2 = "pin_1";
    auto g1 = kv_res.value()->get(metadata::CfId::cf_inodes, std::as_bytes(std::span<const char>(k1)));
    auto g2 = kv_res.value()->get(metadata::CfId::cf_open_pins, std::as_bytes(std::span<const char>(k2)));
    expect(g1 && g1.value().has_value() && g2 && g2.value().has_value(), "committed multi-CF keys survive torn-tail recovery");
    expect(static_cast<bool>(kv_res.value()->checkpoint()), "CheckpointStore + DualSlotSuperblock compaction succeeds");
  }
  {
    auto kv_res = metadata::KvEngine9Cf::open_durable(dir);
    expect(static_cast<bool>(kv_res), "WalKvEngine9Cf reopens cleanly after checkpoint");
    if (kv_res) {
      const std::string k2 = "pin_1";
      auto g2 = kv_res.value()->get(metadata::CfId::cf_open_pins, std::as_bytes(std::span<const char>(k2)));
      expect(g2 && g2.value().has_value(), "checkpointed CF entries persist across restart");
    }
  }
  std::filesystem::remove_all(dir, ec);
}

class TestLifecycleObserver final : public metadata::NamespaceLifecycleObserver {
 public:
  ports::Status on_before_write_or_truncate(ports::InodeId, std::uint64_t, metadata::ScopedKvAccessor&, std::uint64_t) override {
    return ports::Status::success();
  }
  ports::Status on_unlink_nlink_zero(ports::InodeId ino, ports::InodeId, std::string_view, std::uint64_t seq,
                                     const metadata::InodeRecordV2&, metadata::ScopedKvAccessor& kv) override {
    ++nlink_zero_calls; last_unlinked = ino;
    metadata::KvBytes k; metadata::kv_codec::append_u8(k, 0x01); metadata::kv_codec::append_be64(k, ino); metadata::kv_codec::append_be64(k, seq);
    return kv.put_versioning_cf(metadata::CfId::cf_versions_hot, k, std::array<std::byte, 1>{std::byte{1}});
  }
  bool can_reclaim_inode(ports::InodeId, const metadata::KvReader&) const override { return allow_reclaim; }
  int nlink_zero_calls{0}; ports::InodeId last_unlinked{0}; bool allow_reclaim{true};
};

class TestRecallHook final : public metadata::FileWriteRecallHook {
 public:
  metadata::RecallResult recall_and_invalidate(ports::InodeId target, bool, bool) override {
    ++calls; last_target = target; return {ports::Status::success(), 42};
  }
  int calls{0}; ports::InodeId last_target{0};
};

void unified_state_machine_partition_hfs_preflight_cycle_and_hooks() {
  expect(metadata::is_canonical_inode(1) && metadata::is_canonical_inode(metadata::kCanonicalInodeMax) &&
             !metadata::is_canonical_inode(metadata::kOverlayExposedBit) && !metadata::is_canonical_inode(metadata::kVirtualInodeBit),
         "canonical inode predicate strictly covers 1..2^62-1");
  const auto ov_ino = cluster::encode_overlay_exposed_inode(7, 99).value();
  expect(metadata::is_overlay_exposed_inode(ov_ino) && !metadata::is_canonical_inode(ov_ino) && !metadata::is_virtual_inode(ov_ino),
         "overlay exposed predicate strictly matches 01:20:42");
  expect(metadata::is_virtual_inode(metadata::kVirtualInodeBit | 5ULL) && !metadata::is_canonical_inode(metadata::kVirtualInodeBit | 5ULL),
         "virtual inode predicate strictly matches bit 63");

  auto kv = metadata::KvEngine9Cf::open_in_memory();
  ports::AuthorityScope scope; scope.cluster_uuid[0] = 0xAA;
  auto sm_res = metadata::UnifiedMetadataStateMachine::open(kv, scope, format::kBaseV11Feature);
  expect(static_cast<bool>(sm_res), "state machine opens in v1.1 mode");
  if (!sm_res) return;
  auto sm = sm_res.value();

  expect(static_cast<bool>(sm->create_node(1, ".hfs", metadata::InodeKindV2::directory, 0755, 0, 0, 1)),
         "v1.1 namespace allows pre-upgrade .hfs directory");
  auto act_fail = sm->activate_version_control_feature(2);
  expect(!act_fail && act_fail.error().sys_errno == EEXIST, ".hfs preflight blocks upgrade with EEXIST");
  auto scan = sm->scan_hfs_upgrade_conflicts();
  expect(scan && scan.value().conflicts.size() == 1 && scan.value().conflicts.front().name == ".hfs", "conflict scan reports .hfs");
  expect(static_cast<bool>(sm->unlink_node(1, ".hfs", std::nullopt, 3)), "removing conflicting .hfs succeeds");
  expect(static_cast<bool>(sm->activate_version_control_feature(4)), ".hfs preflight activates kFileVersionControlFeature");
  auto post_hfs = sm->create_node(1, ".hfs", metadata::InodeKindV2::directory, 0755, 0, 0, 5);
  expect(!post_hfs && post_hfs.error().sys_errno == EEXIST, "literal .hfs creation rejected after activation");

  auto dir_a = sm->create_node(1, "a", metadata::InodeKindV2::directory, 0755, 0, 0, 6);
  auto dir_b = sm->create_node(dir_a.value().ino, "b", metadata::InodeKindV2::directory, 0755, 0, 0, 7);
  expect(static_cast<bool>(dir_a) && static_cast<bool>(dir_b), "nested directories created");
  auto cyc = sm->renameat2_nodes(1, "a", dir_b.value().ino, "loop", 0, std::nullopt, 8);
  expect(!cyc && cyc.error().sys_errno == EINVAL, "rename(a, a/b) fails with EINVAL cycle check");

  TestLifecycleObserver obs; TestRecallHook recall;
  sm->set_lifecycle_observer(&obs); sm->set_file_write_recall_hook(&recall);
  auto f1 = sm->create_node(1, "file1", metadata::InodeKindV2::regular, 0644, 0, 0, 9);
  expect(static_cast<bool>(f1), "regular file created");
  expect(static_cast<bool>(sm->link_node(f1.value().ino, 1, "file1_link", 10)), "hardlink increments nlink to 2");
  expect(static_cast<bool>(sm->unlink_node(1, "file1_link", std::nullopt, 11)), "unlink 2->1 succeeds");
  expect(obs.nlink_zero_calls == 0, "nlink 2->1 never triggers archive-on-unlink observer");
  expect(static_cast<bool>(sm->unlink_node(1, "file1", std::nullopt, 12)), "unlink 1->0 succeeds");
  expect(obs.nlink_zero_calls == 1 && obs.last_unlinked == f1.value().ino, "nlink 1->0 triggers observer");

  bool wave6_blocked = false;
  sm->register_command_handler(10, [&](const ports::MetadataApplyRequest&, metadata::ScopedKvAccessor& acc,
                                       std::uint64_t) -> ports::Result<ports::Bytes> {
    std::array<std::byte, 2> w6k{std::byte{0x40}, std::byte{0x01}}, v3k{std::byte{0x01}, std::byte{0x02}};
    wave6_blocked = !acc.put_versioning_cf(metadata::CfId::cf_version_refs, w6k, std::array<std::byte, 1>{std::byte{9}});
    auto ok = acc.put_versioning_cf(metadata::CfId::cf_versions_hot, v3k, std::array<std::byte, 1>{std::byte{7}});
    return ok ? ports::Result<ports::Bytes>::success({0x01}) : ports::Result<ports::Bytes>::failure(ok.error());
  });

  ports::MetadataApplyRequest req;
  req.scope = scope; req.raft_index = 20; req.term = 1;
  req.command.cluster_uuid = scope.cluster_uuid; req.command.client_uuid[0] = 1;
  req.command.session_epoch = 1; req.command.request_sequence = 1; req.command.opcode = 10;
  req.command.required_features = format::kBaseV11Feature | format::kFileVersionControlFeature;
  auto applied = sm->apply_committed(req);
  expect(applied && wave6_blocked && applied.value().response_payload == ports::Bytes{0x01},
         "VER-003 opcode 10 commits via ScopedKvAccessor respecting 0x40..0x48 reservation");
  auto replayed = sm->apply_committed(req);
  expect(replayed && replayed.value().applied_index == 20, "apply_committed replays idempotently");
  expect(static_cast<bool>(sm->register_locator_epoch(3)), "register_locator_epoch persists");
  expect(static_cast<bool>(sm->record_dirty_root({1, {}, 21})), "record_dirty_root persists");
  auto ts_blocked = sm->check_tombstone_safe({}, 1, 15);
  expect(ts_blocked && !ts_blocked.value(), "check_tombstone_safe blocks when dirty root seq > frozen_seq");
}

void overlay_dir_zero_write_copy_up_redirect_collapse_and_slot_reuse() {
  auto kv = metadata::KvEngine9Cf::open_in_memory();
  ports::AuthorityScope scope; scope.cluster_uuid[0] = 0xBB;
  auto sm = metadata::UnifiedMetadataStateMachine::open(kv, scope).value();
  auto base_dir = sm->create_node(1, "base", metadata::InodeKindV2::directory, 0755, 0, 0, 1).value();
  auto sub_dir = sm->create_node(base_dir.ino, "sub", metadata::InodeKindV2::directory, 0755, 0, 0, 2).value();
  (void)sm->create_node(sub_dir.ino, "doc.txt", metadata::InodeKindV2::regular, 0644, 100, 100, 3).value();

  auto ov = sm->create_overlay(base_dir.ino, 0, 3, metadata::OverlayResolverKind::native_direct_lt42, 10, {}, 4);
  expect(static_cast<bool>(ov), "OverlayDirInode created");
  if (!ov) return;
  expect(static_cast<bool>(sm->create_node(base_dir.ino, "post_fork_leak", metadata::InodeKindV2::regular, 0644, 0, 0, 5)),
         "post-fork creation in base_dir succeeds");

  const std::uint64_t writes_before_cold = kv->stats().write_batches_committed;
  auto exp_sub = sm->lookup(ov.value().overlay_root_ino, "sub");
  expect(static_cast<bool>(exp_sub) && metadata::is_overlay_exposed_inode(exp_sub.value()), "cold overlay lookup succeeds");
  expect(!sm->lookup(ov.value().overlay_root_ino, "post_fork_leak"), "post-fork base mutation does not leak into overlay");
  auto exp_doc = sm->lookup(exp_sub.value(), "doc.txt");
  expect(static_cast<bool>(exp_doc), "nested cold lookup succeeds");
  auto doc_attr = sm->getattr(exp_doc.value());
  expect(doc_attr && doc_attr.value().ino == exp_doc.value() && doc_attr.value().inode_gen == 1, "cold getattr returns exposed_ino/gen=1");
  auto rd = sm->readdir(ov.value().overlay_root_ino);
  expect(rd && rd.value().size() == 1 && rd.value().front().name == "sub", "cold readdir excludes post-fork base mutation");

  ports::Uuid sess{}; sess[0] = 9;
  auto ro_open = sm->open_overlay_entry(sess, exp_doc.value(), false, 6);
  expect(ro_open && !ro_open.value().acquired_new_pin, "pinned read-only open acquires no extra pin");
  expect(kv->stats().write_batches_committed == writes_before_cold, "cold lookup/getattr/readdir/pinned-open perform ZERO KV writes");

  auto pin_open = sm->open_overlay_entry(sess, exp_doc.value(), true, 7);
  expect(pin_open && pin_open.value().acquired_new_pin && pin_open.value().pin_id != 0,
         "historical/unlink-sensitive open acquires durable cf_open_pins");

  auto cu = sm->copy_up_overlay_entry(exp_doc.value(), 8);
  expect(cu && cu.value().exposed_ino == exp_doc.value() && cu.value().exposed_gen == doc_attr.value().inode_gen &&
             metadata::is_canonical_inode(cu.value().backing_ino),
         "copy-up allocates canonical backing_ino and preserves exposed_ino/gen");
  auto hl = sm->hardlink_overlay_entry(exp_doc.value(), ov.value().overlay_root_ino, "doc_hardlink", 9);
  expect(hl && hl.value().exposed_ino == cu.value().exposed_ino && hl.value().exposed_gen == cu.value().exposed_gen &&
             hl.value().backing_ino == cu.value().backing_ino,
         "hardlink inside overlay preserves exposed_ino and exposed_generation");
  expect(static_cast<bool>(sm->close_pin(pin_open.value().pin_id, std::nullopt, 10)), "overlay pin released");

  expect(static_cast<bool>(sm->rename_overlay_lower_dir(ov.value().overlay_root_ino, "sub", ov.value().overlay_root_ino, "sub_1", 11)),
         "O(1) lower-dir rename redirect succeeds");
  for (int i = 1; i < 16; ++i) {
    auto rs = sm->rename_overlay_lower_dir(ov.value().overlay_root_ino, "sub_" + std::to_string(i),
                                           ov.value().overlay_root_ino, "sub_" + std::to_string(i + 1),
                                           static_cast<std::uint64_t>(11 + i));
    expect(static_cast<bool>(rs), "redirect chain collapses <= 512 KiB at depth 16");
  }
  auto moved_sub = sm->lookup(ov.value().overlay_root_ino, "sub_16");
  expect(moved_sub && moved_sub.value() == exp_sub.value(), "redirected lower dir keeps stable exposed_ino after depth-16 collapse");

  metadata::KvWriteBatch big; metadata::OverlayDirDelta big_d; big_d.op = metadata::OverlayDeltaOp::create;
  big_d.collapsed_delta.assign(600U * 1024U, std::byte{0x42});
  big.put(metadata::CfId::cf_overlays, metadata::OverlayDirManager::delta_key(ov.value().slot_id, ov.value().slot_generation, 999999ULL, "huge"),
          metadata::OverlayDirManager::encode_delta(big_d));
  expect(static_cast<bool>(kv->write_batch(big, false)), "seed oversized delta for ELOOP test");
  for (int i = 0; i < 15; ++i) {
    const std::string src = (i == 0) ? "sub_16" : ("eloop_" + std::to_string(i));
    auto rs = sm->rename_overlay_lower_dir(ov.value().overlay_root_ino, src, ov.value().overlay_root_ino,
                                           "eloop_" + std::to_string(i + 1), static_cast<std::uint64_t>(40 + i));
    if (i == 14) expect(!rs && rs.error().sys_errno == ELOOP, "depth==16 collapse > 512 KiB rejects with ELOOP");
    else expect(static_cast<bool>(rs), "redirect step before depth==16 succeeds");
  }

  expect(static_cast<bool>(sm->retire_overlay(ov.value().slot_id, 100)), "overlay slot transitions to RETIRED");
  expect(!sm->reuse_overlay_slot(ov.value().slot_id, base_dir.ino, 0, 5, metadata::OverlayResolverKind::native_direct_lt42, 10, {}, 101),
         "slot reuse blocked while copied-up backref still exists");
  {
    metadata::KvWriteBatch drain;
    drain.del(metadata::CfId::cf_overlays, metadata::OverlayDirManager::backref_key(cu.value().backing_ino));
    expect(static_cast<bool>(kv->write_batch(drain, false)), "drain overlay backref");
  }
  auto reused = sm->reuse_overlay_slot(ov.value().slot_id, base_dir.ino, 0, 5, metadata::OverlayResolverKind::native_direct_lt42, 10, {}, 102);
  expect(reused && reused.value().slot_generation == 2, "drained slot reuse increments slot_generation");
  auto stale_chk = sm->verify_overlay_handle(exp_doc.value(), 1);
  expect(!stale_chk && stale_chk.error().sys_errno == ESTALE, "stale handle from previous slot incarnation fails with ESTALE");
  auto new_cu = sm->copy_up_overlay_entry(exp_doc.value(), 103);
  expect(new_cu && new_cu.value().exposed_gen == 2, "exposed_generation advances monotonically across slot reuse");
}

void incremental_9cf_commit_latency_under_100us() {
  auto kv = metadata::KvEngine9Cf::open_in_memory();
  ports::AuthorityScope scope; scope.cluster_uuid[0] = 1;
  auto sm = metadata::UnifiedMetadataStateMachine::open(kv, scope).value();
  {
    metadata::KvWriteBatch bulk;
    for (std::uint64_t i = 2; i <= 10001; ++i) {
      metadata::InodeRecordV2 rec; rec.ino = i; rec.inode_gen = i; rec.nlink = 1;
      bulk.put(metadata::CfId::cf_inodes, metadata::UnifiedMetadataStateMachine::inode_key(i),
               metadata::UnifiedMetadataStateMachine::encode_inode(rec));
    }
    expect(static_cast<bool>(kv->write_batch(bulk, false)), "10k pre-populated inodes committed");
  }
  constexpr int kOps = 200;
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < kOps; ++i) {
    if (!sm->create_node(1, "bench_" + std::to_string(i), metadata::InodeKindV2::regular, 0644, 0, 0,
                         static_cast<std::uint64_t>(10002 + i), false)) {
      expect(false, "benchmark create_node failed"); break;
    }
  }
  const double avg_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count() / kOps;
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
  constexpr double kMaxCommitUs = 5000.0;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
  constexpr double kMaxCommitUs = 5000.0;
#else
  constexpr double kMaxCommitUs = 100.0;
#endif
#else
  constexpr double kMaxCommitUs = 100.0;
#endif
  expect(avg_us < kMaxCommitUs, "incremental 9-CF commit latency within budget with 10k+ inodes");
}

void verifier_regressions_and_tsan_stress() {
  auto kv = metadata::KvEngine9Cf::open_in_memory();
  ports::AuthorityScope scope; scope.cluster_uuid[0] = 0xCC;
  auto sm = metadata::UnifiedMetadataStateMachine::open(kv, scope, format::kBaseV11Feature).value();
  TestRecallHook recall; sm->set_file_write_recall_hook(&recall);
  expect(sm->file_write_recall_hook() == &recall, "file_write_recall_hook getter returns registered hook");

  // 1. Atomic commit_format_feature + ScopedKvAccessor del_versioning_cf 0x40..0x48 + put_overlay_cf + recall hook
  ports::MetadataApplyRequest feat_req; feat_req.scope = scope; feat_req.raft_index = 1; feat_req.term = 1;
  feat_req.command.cluster_uuid = scope.cluster_uuid; feat_req.command.client_uuid[0] = 2; feat_req.command.session_epoch = 1; feat_req.command.request_sequence = 1;
  feat_req.command.opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::commit_format_feature);
  feat_req.command.required_features = format::kBaseV11Feature;
  for (int i = 0; i < 8; ++i) feat_req.command.body.push_back(static_cast<std::uint8_t>((format::kFileVersionControlFeature >> (i * 8)) & 0xffU));
  expect(static_cast<bool>(sm->apply_committed(feat_req)) &&
             (sm->super_state().committed_feature_mask & format::kFileVersionControlFeature) != 0,
         "apply_committed atomically commits kFileVersionControlFeature");

  bool del_w6_blocked = false, ov_cf_ok = false;
  sm->register_command_handler(19, [&](const ports::MetadataApplyRequest&, metadata::ScopedKvAccessor& acc, std::uint64_t) -> ports::Result<ports::Bytes> {
    std::array<std::byte, 2> w6k{std::byte{0x44}, std::byte{0x01}}, ovk{std::byte{0x7f}, std::byte{0x01}};
    del_w6_blocked = !acc.del_versioning_cf(metadata::CfId::cf_version_refs, w6k);
    ov_cf_ok = static_cast<bool>(acc.put_overlay_cf(ovk, w6k)) && static_cast<bool>(acc.del_overlay_cf(ovk));
    return ports::Result<ports::Bytes>::success({0x19});
  });
  ports::MetadataApplyRequest ov_req = feat_req; ov_req.raft_index = 2; ov_req.command.request_sequence = 2;
  ov_req.command.opcode = 19; ov_req.command.required_features = format::kBaseV11Feature | format::kFileVersionControlFeature;
  ov_req.command.body.assign(8, 0); ov_req.command.body[0] = 42;
  auto ov_app = sm->apply_committed(ov_req);
  expect(ov_app && del_w6_blocked && ov_cf_ok && recall.calls == 1 && recall.last_target == 42,
         "HFSC 19 invokes recall hook, blocks 0x40..0x48 del, and allows cf_overlays batch write");

  // 2. check_tombstone_safe false on live referenced extent + unlinked open-pinned dir validate_topology
  ports::Digest256 obj{}; obj[0] = 0x55;
  format::ManifestBlockV2 mb{}; mb.kind = format::ManifestBlockKindV2::leaf; mb.object_id = obj; mb.logical_end = 4096;
  mb.extents.push_back({obj, 7, 0, 4096, obj});
  expect(static_cast<bool>(sm->put_manifest_block({obj, 1, mb})), "manifest block stored");
  auto ts_ref = sm->check_tombstone_safe(obj, 7, 100);
  expect(ts_ref && !ts_ref.value(), "check_tombstone_safe returns false for live referenced extent");
  auto pdir = sm->create_node(1, "pdir", metadata::InodeKindV2::directory, 0755, 0, 0, 3).value();
  auto dpin = sm->open_pin(ports::Uuid{1}, pdir.ino, 4).value();
  expect(static_cast<bool>(sm->unlink_node(1, "pdir", std::nullopt, 5)) && static_cast<bool>(sm->validate_topology()),
         "validate_topology accepts unlinked open-pinned directory");
  expect(static_cast<bool>(sm->close_pin(dpin.pin_id, std::nullopt, 6)), "dir open pin closed");

  // 3. OverlayDirManager: readdir unlink isolation + real kind, hardlink dir EPERM, multi-hop cycle, un-copied ABA & UINT64_MAX verify
  auto base = sm->create_node(1, "ovb", metadata::InodeKindV2::directory, 0755, 0, 0, 7).value();
  auto sub_a = sm->create_node(base.ino, "a", metadata::InodeKindV2::directory, 0755, 0, 0, 8).value();
  auto sub_b = sm->create_node(sub_a.ino, "b", metadata::InodeKindV2::directory, 0755, 0, 0, 9).value();
  (void)sm->create_node(base.ino, "gone.txt", metadata::InodeKindV2::regular, 0644, 0, 0, 10).value();
  auto ov = sm->create_overlay(base.ino, 0, 10, metadata::OverlayResolverKind::native_direct_lt42, 4, {}, 11).value();
  expect(static_cast<bool>(sm->unlink_node(base.ino, "gone.txt", std::nullopt, 12)), "post-fork base unlink");
  auto rd = sm->readdir(ov.overlay_root_ino);
  bool saw_gone = false, saw_dir = false;
  if (rd) for (const auto& e : rd.value()) { if (e.name == "gone.txt") saw_gone = true; if (e.name == "a" && e.kind == metadata::InodeKindV2::directory) saw_dir = true; }
  expect(saw_gone && saw_dir, "overlay readdir preserves pre-fork unlinked entries and real InodeKindV2");
  auto exp_a = sm->lookup(ov.overlay_root_ino, "a").value();
  auto exp_b = sm->lookup(exp_a, "b").value();
  auto hl_dir = sm->hardlink_overlay_entry(exp_a, ov.overlay_root_ino, "a_hl", 13);
  expect(!hl_dir && hl_dir.error().sys_errno == EPERM, "overlay hardlink on directory rejected with EPERM");
  auto cyc = sm->rename_overlay_lower_dir(ov.overlay_root_ino, "a", exp_b, "loop", 14);
  expect(!cyc && cyc.error().sys_errno == EINVAL, "overlay multi-hop rename_lower_dir cycle rejected with EINVAL");
  expect(sm->getattr(exp_a).value().inode_gen == 1, "cold un-copied-up entry gets gen=1");
  expect(static_cast<bool>(sm->retire_overlay(ov.slot_id, 15)) &&
             static_cast<bool>(sm->reuse_overlay_slot(ov.slot_id, base.ino, 0, 12, metadata::OverlayResolverKind::native_direct_lt42, 4, {}, 16)),
         "un-copied-up slot reused");
  auto aba = sm->verify_overlay_handle(exp_a, 1);
  expect(!aba && aba.error().sys_errno == ESTALE, "un-copied-up stale handle fails ESTALE after slot reuse");
  {
    metadata::KvWriteBatch wb; metadata::KvBytes mv; metadata::kv_codec::append_le64(mv, std::numeric_limits<std::uint64_t>::max());
    wb.put(metadata::CfId::cf_inodes, metadata::OverlayDirManager::exposed_gen_key(exp_a), mv);
    expect(static_cast<bool>(kv->write_batch(wb, false)), "seed max exposed_gen");
    auto ovf = sm->verify_overlay_handle(exp_a, 0);
    expect(!ovf && ovf.error().sys_errno == EOVERFLOW, "verify_overlay_handle rejects UINT64_MAX without wrap");
  }

  // 4. Multi-threaded TSan stress on MemoryKvEngine9Cf & WalKvEngine9Cf
  const auto wdir = std::filesystem::temp_directory_path() / "hfs_ver001_tsan_stress";
  std::error_code ec; std::filesystem::remove_all(wdir, ec);
  for (int pass = 0; pass < 2; ++pass) {
    auto ekv = (pass == 0) ? metadata::KvEngine9Cf::open_in_memory() : metadata::KvEngine9Cf::open_durable(wdir).value();
    auto esm = metadata::UnifiedMetadataStateMachine::open(ekv, scope).value();
    std::atomic<bool> stop{false}; std::vector<std::thread> threads;
    for (int r = 0; r < 4; ++r) threads.emplace_back([&] {
      while (!stop.load(std::memory_order_relaxed)) { (void)esm->lookup(1, "k0"); (void)esm->getattr(1); (void)esm->readdir(1); (void)esm->open_pin_count(1); }
    });
    for (int w = 0; w < 2; ++w) threads.emplace_back([&, w] {
      for (int i = 0; i < 20; ++i) {
        (void)esm->create_node(1, "t_" + std::to_string(w) + "_" + std::to_string(i), metadata::InodeKindV2::regular, 0644, 0, 0, static_cast<std::uint64_t>(w * 20 + i + 1));
      }
    });
    for (std::size_t i = 4; i < threads.size(); ++i) threads[i].join();
    stop.store(true, std::memory_order_relaxed);
    for (std::size_t i = 0; i < 4; ++i) threads[i].join();
  }
  std::filesystem::remove_all(wdir, ec);
}

}  // namespace

int main() {
  create_lookup_and_mvcc_visibility_are_one_atomic_sequence();
  raft_apply_uses_the_supplied_commit_sequence();
  concurrent_compare_and_swap_has_one_winner_and_stable_history();
  lost_reply_and_leader_change_never_double_commit();
  stale_generations_and_failed_storage_do_not_publish();
  restart_recovers_versions_term_dedup_and_monotonic_identity();
  wal_9cf_durability_torn_tail_and_checkpoint_recovery();
  unified_state_machine_partition_hfs_preflight_cycle_and_hooks();
  overlay_dir_zero_write_copy_up_redirect_collapse_and_slot_reuse();
  incremental_9cf_commit_latency_under_100us();
  verifier_regressions_and_tsan_stress();
  if (failures != 0) {
    std::cerr << failures << " namespace core contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "namespace MVCC core + VER-001 9-CF contract passed\n";
  return 0;
}
