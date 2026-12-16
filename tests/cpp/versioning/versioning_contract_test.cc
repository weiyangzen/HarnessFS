#include <harnessfs/namespace/attributes/attributes_v2.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/versioning/version_catalog.hpp>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace ver = harnessfs::versioning;
namespace snap = harnessfs::snapshot;
namespace core = harnessfs::namespace_core;
namespace attrs = harnessfs::namespace_attributes;
namespace fmt = harnessfs::format;
namespace ports = harnessfs::platform::ports;
namespace cluster = harnessfs::platform::cluster;
namespace crypto = harnessfs::platform::crypto;

namespace {

#define REQUIRE(cond)                                                          \
  do {                                                                         \
    if (!(cond)) {                                                             \
      throw std::runtime_error(std::string("requirement failed: ") + #cond +   \
                               " at line " + std::to_string(__LINE__));        \
    }                                                                          \
  } while (false)

ports::Uuid make_uuid(std::uint8_t seed) {
  ports::Uuid u{};
  for (std::size_t i = 0; i != u.size(); ++i) {
    u[i] = static_cast<std::uint8_t>(seed + i);
  }
  return u;
}

ports::Digest256 make_digest(std::uint8_t seed, std::uint64_t tag = 0) {
  crypto::Blake3Hasher h;
  h.update_le64(seed);
  h.update_le64(tag);
  return h.finalize();
}

class RecordingRecallHook final : public core::FileWriteRecallHook {
 public:
  struct Call {
    ports::InodeId target_ino{};
    bool recall_children{};
    bool flush_dirty{};
  };

  core::RecallResult recall_and_invalidate(ports::InodeId target_ino,
                                           bool recall_children_if_dir,
                                           bool flush_dirty_data) override {
    calls.push_back({target_ino, recall_children_if_dir, flush_dirty_data});
    if (fail_next) {
      fail_next = false;
      return {ports::Status::failure(ports::PortErrc::conflict, "recall busy"),
              fenced_epoch};
    }
    return {ports::Status::success(), ++fenced_epoch};
  }

  std::vector<Call> calls;
  std::uint64_t fenced_epoch{0};
  bool fail_next{false};
};

class DirectKvAccessor final : public core::ScopedKvAccessor {
 public:
  explicit DirectKvAccessor(std::shared_ptr<core::KvEngine9Cf> kv)
      : kv_(std::move(kv)) {}

  const core::KvReader& reader() const noexcept override { return *kv_; }

  ports::Status put_versioning_cf(core::CfId cf, std::span<const std::byte> key,
                                  std::span<const std::byte> value) override {
    batch_.put(cf, key, value);
    return ports::Status::success();
  }
  ports::Status del_versioning_cf(core::CfId cf,
                                  std::span<const std::byte> key) override {
    batch_.del(cf, key);
    return ports::Status::success();
  }
  ports::Status put_overlay_cf(std::span<const std::byte> key,
                               std::span<const std::byte> value) override {
    batch_.put(core::CfId::cf_overlays, key, value);
    return ports::Status::success();
  }
  ports::Status del_overlay_cf(std::span<const std::byte> key) override {
    batch_.del(core::CfId::cf_overlays, key);
    return ports::Status::success();
  }
  ports::Status update_inode_version_fields(
      ports::InodeId ino, const core::InodeVersionFieldsUpdate& upd,
      std::uint64_t seq) override {
    auto r = read_inode(ino);
    if (!r) return ports::Status::failure(r.error());
    auto rec = std::move(r).value();
    if (upd.manifest_root) rec.manifest_root = *upd.manifest_root;
    if (upd.head_version_id) rec.head_version_id = *upd.head_version_id;
    if (upd.history_chain_root) {
      rec.history_chain_root = *upd.history_chain_root;
    }
    if (upd.retention_policy_id) {
      rec.retention_policy_id = *upd.retention_policy_id;
    }
    if (upd.retained_version_count) {
      rec.retained_version_count = *upd.retained_version_count;
    }
    if (upd.data_generation) rec.data_generation = *upd.data_generation;
    if (upd.size_bytes) rec.size_bytes = *upd.size_bytes;
    ++rec.attribute_generation;
    rec.changed_seq = seq;
    batch_.put(core::CfId::cf_inodes,
               core::UnifiedMetadataStateMachine::inode_key(ino),
               core::UnifiedMetadataStateMachine::encode_inode(rec));
    return ports::Status::success();
  }
  ports::Result<core::InodeRecordV2> read_inode(
      ports::InodeId ino) const override {
    auto raw = kv_->get(core::CfId::cf_inodes,
                        core::UnifiedMetadataStateMachine::inode_key(ino));
    if (!raw) return ports::Result<core::InodeRecordV2>::failure(raw.error());
    if (!raw.value().has_value()) {
      return ports::Result<core::InodeRecordV2>::failure(ports::PortErrc::not_found);
    }
    return core::UnifiedMetadataStateMachine::decode_inode(*raw.value());
  }

  ports::Status flush() {
    auto st = kv_->write_batch(batch_, false);
    batch_ = core::KvWriteBatch{};
    return st;
  }

 private:
  std::shared_ptr<core::KvEngine9Cf> kv_;
  core::KvWriteBatch batch_;
};

ports::AuthorityScope make_scope(const ports::Uuid& cluster_id) {
  ports::AuthorityScope s{};
  s.cluster_uuid = cluster_id;
  s.authority_epoch = 1;
  return s;
}

ports::Result<ports::MetadataApplyResult> apply_cmd(
    core::UnifiedMetadataStateMachine& sm, const ports::Uuid& cluster_id,
    const ports::Uuid& client_id, std::uint64_t raft_idx,
    std::uint64_t req_seq, fmt::RaftCommandKindV2 opcode, ports::Bytes body,
    std::uint64_t required_features = fmt::kBaseV11Feature |
                                      fmt::kFileVersionControlFeature) {
  ports::MetadataApplyRequest req{};
  req.raft_index = raft_idx;
  req.term = 1;
  req.scope = make_scope(cluster_id);
  req.command.version = fmt::kRaftCommandV2Version;
  req.command.cluster_uuid = cluster_id;
  req.command.client_uuid = client_id;
  req.command.session_epoch = 1;
  req.command.request_sequence = req_seq;
  req.command.opcode = static_cast<std::uint16_t>(opcode);
  req.command.required_features = required_features;
  req.command.body = std::move(body);
  return sm.apply_committed(req);
}

ports::Digest256 as_digest(std::span<const std::uint8_t> bytes) {
  REQUIRE(bytes.size() == 32);
  ports::Digest256 d{};
  std::copy_n(bytes.begin(), 32, d.begin());
  return d;
}

std::uint64_t as_u64(std::span<const std::uint8_t> bytes) {
  REQUIRE(bytes.size() >= 8);
  std::uint64_t v = 0;
  for (unsigned i = 0; i < 8; ++i) {
    v |= static_cast<std::uint64_t>(bytes[i]) << (i * 8U);
  }
  return v;
}

void feature_gate_and_wave6_key_guard_enforced() {
  const auto cluster_id = make_uuid(1);
  const auto client_id = make_uuid(2);
  auto kv = core::KvEngine9Cf::open_in_memory();
  REQUIRE(kv);
  auto sm_res = core::UnifiedMetadataStateMachine::open(
      kv, make_scope(cluster_id), fmt::kBaseV11Feature);
  REQUIRE(sm_res);
  auto sm = sm_res.value();

  snap::SnapshotCatalogV2 snap_cat;
  ver::VersionCatalogConfig cfg{};
  cfg.cluster_uuid = cluster_id;
  cfg.snapshot_catalog = &snap_cat;
  ver::VersionCatalog vc(cfg);
  vc.register_handlers(*sm);

  auto f = sm->create_node(1, "gated.txt", core::InodeKindV2::regular, 0644,
                           1000, 1000, 1);
  REQUIRE(f);

  // Before kFileVersionControlFeature is activated, HFSC 10..21, 26..27 fail.
  ver::CommitVersionCommandV2 ccmd{
      f.value().ino, 1, make_digest(10), 4096, make_digest(11), 100, 1000, 1000,
      0644, 0, false};
  auto denied = apply_cmd(*sm, cluster_id, client_id, 2, 1,
                          fmt::RaftCommandKindV2::commit_version,
                          ver::VersionCatalog::encode_commit_body(ccmd));
  REQUIRE(!denied &&
          denied.error().code == ports::PortErrc::unsupported_feature);

  auto snap_denied =
      apply_cmd(*sm, cluster_id, client_id, 3, 2,
                fmt::RaftCommandKindV2::snapshot_create,
                snap::SnapshotCatalogV2::encode_create_body({1, 100, "s0"}));
  REQUIRE(!snap_denied &&
          snap_denied.error().code == ports::PortErrc::unsupported_feature);

  // Activate kFileVersionControlFeature.
  auto act = sm->activate_version_control_feature(4);
  REQUIRE(act && act.value().status == core::HfsPreflightStatus::clean);

  auto ok = apply_cmd(*sm, cluster_id, client_id, 5, 3,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(ccmd));
  REQUIRE(ok && ok.value().response_payload.size() == 32);

  // Verify ScopedKvAccessor rejects 0x40..0x48 in cf_version_refs.
  sm->register_command_handler(
      static_cast<std::uint16_t>(fmt::RaftCommandKindV2::pin_version),
      [](const ports::MetadataApplyRequest&, core::ScopedKvAccessor& acc,
         std::uint64_t) -> ports::Result<ports::Bytes> {
        std::array<std::byte, 2> bad_key{std::byte{0x42}, std::byte{0x01}};
        std::array<std::byte, 1> val{std::byte{1}};
        auto st = acc.put_versioning_cf(core::CfId::cf_version_refs, bad_key,
                                        val);
        REQUIRE(!st && st.error().code == ports::PortErrc::permission_denied);
        return ports::Result<ports::Bytes>::success({});
      });
  auto guard = apply_cmd(*sm, cluster_id, client_id, 6, 4,
                         fmt::RaftCommandKindV2::pin_version, {});
  REQUIRE(guard);
}

void two_tier_hfvr_cold_hfvh_spill_and_ver008_xattr_compat() {
  const auto dir =
      std::filesystem::temp_directory_path() /
      ("hfs_ver003_tier_" + std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);

  const auto cluster_id = make_uuid(3);
  const auto client_id = make_uuid(4);
  ver::InMemoryColdStorageTarget cold_target;
  snap::SnapshotCatalogV2 snap_cat;
  ver::VersionCatalogConfig cfg{};
  cfg.cluster_uuid = cluster_id;
  cfg.storage_nodes = 3;
  cfg.hot_window_limit = 16;
  cfg.spill_batch_size = 1;
  cfg.cold_storage_port = &cold_target;
  cfg.snapshot_catalog = &snap_cat;

  ver::VersionCatalog vc(cfg);
  ports::InodeId ino = 0;
  {
    auto sm_res = core::UnifiedMetadataStateMachine::open_path(
        dir, make_scope(cluster_id), {}, fmt::kCommunityV2FullMask);
    REQUIRE(sm_res);
    auto sm = std::move(sm_res).value();
    vc.register_handlers(*sm);

    auto f = sm->create_node(1, "history.bin", core::InodeKindV2::regular, 0644,
                             1000, 1000, 1);
    REQUIRE(f);
    ino = f.value().ino;

    std::vector<ports::Digest256> vids;
    std::uint64_t raft_idx = 2;
    std::uint64_t req_seq = 1;
    for (std::uint64_t i = 1; i <= 35; ++i) {
      ver::CommitVersionCommandV2 cmd{};
      cmd.ino = ino;
      cmd.manifest_root = make_digest(20, i);
      cmd.logical_bytes = i * 4096ULL;
      cmd.content_digest = make_digest(30, i);
      cmd.created_ns = i * 1'000'000ULL;
      cmd.uid = 1000;
      cmd.gid = 1000;
      cmd.mode = 0644;
      auto res = apply_cmd(*sm, cluster_id, client_id, raft_idx++, req_seq++,
                           fmt::RaftCommandKindV2::commit_version,
                           ver::VersionCatalog::encode_commit_body(cmd));
      REQUIRE(res);
      vids.push_back(as_digest(res.value().response_payload));
    }

    // Hot window strictly <= K=16; older 19 versions spilled to REP3 HFVH blocks.
    auto hot = vc.list_hot_versions(*sm->kv_engine(), ino);
    REQUIRE(hot && hot.value().size() <= 16);
    auto irec = sm->read_inode(ino);
    REQUIRE(irec && !cluster::is_all_zero(irec.value().history_chain_root));
    REQUIRE(irec.value().retained_version_count == 35);
    REQUIRE(cold_target.stored_block_count() == 19);

    // All 35 versions (cold + hot) readable in ascending data_gen order.
    auto all = vc.list_versions(*sm->kv_engine(), ino);
    REQUIRE(all && all.value().size() == 35);
    for (std::size_t i = 0; i != 35; ++i) {
      REQUIRE(all.value()[i].data_gen == i + 1);
      REQUIRE(all.value()[i].origin_cluster_uuid == cluster_id);
    }
    auto oldest = vc.get_version(*sm->kv_engine(), ino, vids.front());
    REQUIRE(oldest && oldest.value().has_value() &&
            oldest.value()->data_gen == 1);

    // Tag & verify VER-008 DefaultVersionMetadataReader compatibility!
    ver::SetVersionRefCommandV2 tcmd{ver::VersionRefKind::tag, false, ino,
                                     vids.back(), {}, 999, "v35-release"};
    REQUIRE(apply_cmd(*sm, cluster_id, client_id, raft_idx++, req_seq++,
                      fmt::RaftCommandKindV2::set_version_ref,
                      ver::VersionCatalog::encode_set_ref_body(tcmd)));

    auto xhead = attrs::get_xattr(*sm, ino, attrs::kVersionHeadXattr);
    auto xparent = attrs::get_xattr(*sm, ino, attrs::kVersionParentXattr);
    auto xtags = attrs::get_xattr(*sm, ino, attrs::kVersionTagsXattr);
    REQUIRE(xhead && xhead.value().size() == 64);
    REQUIRE(xparent && xparent.value().size() == 64);
    REQUIRE(xtags);
    std::string tags_str(reinterpret_cast<const char*>(xtags.value().data()),
                         xtags.value().size());
    REQUIRE(tags_str == "v35-release");
  }

  // Reopen from disk and verify full 9-CF persistence with zero second WAL.
  auto reopened = core::UnifiedMetadataStateMachine::open_path(
      dir, make_scope(cluster_id), {}, fmt::kCommunityV2FullMask);
  if (!reopened) {
    throw std::runtime_error(std::string("reopen failed: ") +
                             reopened.error().message);
  }
  REQUIRE(reopened);
  auto all2 = vc.list_versions(*reopened.value()->kv_engine(), ino);
  REQUIRE(all2 && all2.value().size() == 35);
  std::filesystem::remove_all(dir, ec);
}

void multi_block_hfvh_churn_keeps_hot_tier_bounded() {
  const auto cluster_id = make_uuid(5);
  auto kv = core::KvEngine9Cf::open_in_memory();
  REQUIRE(kv);
  auto sm_res = core::UnifiedMetadataStateMachine::open(
      kv, make_scope(cluster_id), fmt::kCommunityV2FullMask);
  REQUIRE(sm_res);
  auto sm = sm_res.value();

  ver::InMemoryColdStorageTarget cold_target;
  ver::VersionCatalogConfig cfg{};
  cfg.cluster_uuid = cluster_id;
  cfg.hot_window_limit = 16;
  cfg.spill_batch_size = 277;
  cfg.cold_storage_port = &cold_target;
  ver::VersionCatalog vc(cfg);
  vc.register_handlers(*sm);

  auto f = sm->create_node(1, "churn.dat", core::InodeKindV2::regular, 0644,
                           1000, 1000, 1);
  REQUIRE(f);
  const ports::InodeId ino = f.value().ino;

  DirectKvAccessor acc(kv);
  constexpr std::uint64_t kTotalVersions = 2000;
  for (std::uint64_t i = 1; i <= kTotalVersions; ++i) {
    ver::CommitVersionCommandV2 cmd{};
    cmd.ino = ino;
    cmd.manifest_root = make_digest(40, i);
    cmd.logical_bytes = 4096;
    cmd.content_digest = make_digest(41, i);
    cmd.created_ns = i * 1000ULL;
    cmd.uid = 1000;
    cmd.gid = 1000;
    cmd.mode = 0644;
    auto vid = vc.commit_version(cmd, cluster_id, acc, i + 1);
    REQUIRE(vid);
    REQUIRE(acc.flush());
  }

  auto hot = vc.list_hot_versions(*kv, ino);
  REQUIRE(hot && hot.value().size() <= 16 + 277);
  auto cold_blocks = vc.list_cold_history_blocks(*kv, ino);
  REQUIRE(cold_blocks && cold_blocks.value().size() >= 6);
  auto all = vc.list_versions(*kv, ino);
  REQUIRE(all && all.value().size() == kTotalVersions);
  REQUIRE(all.value().front().data_gen == 1);
  REQUIRE(all.value().back().data_gen == kTotalVersions);
}

void monotonic_restore_version_enforces_filewrite_recall_and_cas() {
  const auto cluster_id = make_uuid(6);
  const auto client_id = make_uuid(7);
  auto kv = core::KvEngine9Cf::open_in_memory();
  REQUIRE(kv);
  auto sm_res = core::UnifiedMetadataStateMachine::open(
      kv, make_scope(cluster_id), fmt::kCommunityV2FullMask);
  REQUIRE(sm_res);
  auto sm = sm_res.value();

  RecordingRecallHook recall;
  sm->set_file_write_recall_hook(&recall);
  ver::VersionCatalog vc({cluster_id, 1, 1, 2});
  vc.register_handlers(*sm);

  auto f = sm->create_node(1, "doc.md", core::InodeKindV2::regular, 0644, 1000,
                           1000, 1);
  REQUIRE(f);
  const ports::InodeId ino = f.value().ino;

  const auto root1 = make_digest(50, 1);
  const auto root2 = make_digest(50, 2);
  auto r1 = apply_cmd(*sm, cluster_id, client_id, 2, 1,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(
                          {ino, 1, root1, 1024, root1, 100, 1000, 1000, 0644, 0,
                           false}));
  REQUIRE(r1);
  const auto v1 = as_digest(r1.value().response_payload);

  auto r2 = apply_cmd(*sm, cluster_id, client_id, 3, 2,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(
                          {ino, 1, root2, 2048, root2, 200, 1000, 1000, 0644, 0,
                           false}));
  REQUIRE(r2);
  const auto v2 = as_digest(r2.value().response_payload);

  // Stale CAS rejected, even though recall hook ran first.
  auto stale = apply_cmd(
      *sm, cluster_id, client_id, 4, 3, fmt::RaftCommandKindV2::restore_version,
      ver::VersionCatalog::encode_restore_body({ino, v1, v1, 300}));
  REQUIRE(!stale && stale.error().code == ports::PortErrc::conflict);
  REQUIRE(recall.calls.size() == 1 && recall.calls[0].target_ino == ino &&
          !recall.calls[0].recall_children && recall.calls[0].flush_dirty);

  // Failed recall aborts restore_version before mutating metadata.
  recall.fail_next = true;
  auto blocked = apply_cmd(
      *sm, cluster_id, client_id, 5, 4, fmt::RaftCommandKindV2::restore_version,
      ver::VersionCatalog::encode_restore_body({ino, v2, v1, 300}));
  REQUIRE(!blocked && blocked.error().code == ports::PortErrc::conflict);

  // Valid CAS succeeds monotonically with data_gen=3, parent=v2, origin=v1.
  auto ok = apply_cmd(
      *sm, cluster_id, client_id, 6, 5, fmt::RaftCommandKindV2::restore_version,
      ver::VersionCatalog::encode_restore_body({ino, v2, v1, 400}));
  REQUIRE(ok);
  const auto v3 = as_digest(ok.value().response_payload);
  auto rec3 = vc.get_version(*kv, ino, v3);
  REQUIRE(rec3 && rec3.value().has_value());
  REQUIRE(rec3.value()->data_gen == 3);
  REQUIRE(rec3.value()->parent_vid == v2);
  REQUIRE(rec3.value()->origin_vid == v1);
  REQUIRE(rec3.value()->manifest_root == root1);
  REQUIRE(rec3.value()->logical_bytes == 1024);

  auto irec = sm->read_inode(ino);
  REQUIRE(irec && irec.value().head_version_id == v3 &&
          irec.value().data_generation == 3 &&
          irec.value().manifest_root == root1);
}

void cow_fork_file_and_100k_file_overlay_fork_tree_meet_slo() {
  const auto cluster_id = make_uuid(8);
  const auto client_id = make_uuid(9);
  auto kv = core::KvEngine9Cf::open_in_memory();
  REQUIRE(kv);
  auto sm_res = core::UnifiedMetadataStateMachine::open(
      kv, make_scope(cluster_id), fmt::kCommunityV2FullMask);
  REQUIRE(sm_res);
  auto sm = sm_res.value();

  RecordingRecallHook recall;
  sm->set_file_write_recall_hook(&recall);
  snap::SnapshotCatalogV2 snap_cat;
  ver::VersionCatalogConfig cfg{};
  cfg.cluster_uuid = cluster_id;
  cfg.snapshot_catalog = &snap_cat;
  ver::VersionCatalog vc(cfg);
  vc.register_handlers(*sm);

  // 1. O(1) cow_fork_file
  auto src_f = sm->create_node(1, "src.bin", core::InodeKindV2::regular, 0644,
                               1000, 1000, 1);
  auto dst_f = sm->create_node(1, "dst.bin", core::InodeKindV2::regular, 0644,
                               1000, 1000, 2);
  REQUIRE(src_f && dst_f);
  const auto sroot = make_digest(60, 1);
  auto sc = apply_cmd(*sm, cluster_id, client_id, 3, 1,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(
                          {src_f.value().ino, 1, sroot, 8192, sroot, 50, 1000,
                           1000, 0644, 0, false}));
  REQUIRE(sc);
  const auto svid = as_digest(sc.value().response_payload);

  auto fc = apply_cmd(*sm, cluster_id, client_id, 4, 2,
                      fmt::RaftCommandKindV2::cow_fork_file,
                      ver::VersionCatalog::encode_cow_fork_file_body(
                          {src_f.value().ino, {}, dst_f.value().ino, 60, true}));
  REQUIRE(fc);
  auto dst_rec = sm->read_inode(dst_f.value().ino);
  REQUIRE(dst_rec && dst_rec.value().manifest_root == sroot &&
          dst_rec.value().size_bytes == 8192);
  auto dst_ver = vc.get_version(*kv, dst_f.value().ino,
                                dst_rec.value().head_version_id);
  REQUIRE(dst_ver && dst_ver.value().has_value() &&
          dst_ver.value()->origin_vid == svid);

  // 2. Lazy 100,000-file cow_fork_tree (< 5 ms, <= 512 B body, 0 bytes copied)
  auto repo_dir = sm->create_node(1, "monorepo", core::InodeKindV2::directory,
                                  0755, 1000, 1000, 5);
  REQUIRE(repo_dir);
  const ports::InodeId dir_ino = repo_dir.value().ino;

  core::KvWriteBatch bulk;
  constexpr std::uint64_t kNumFiles = 100'000;
  for (std::uint64_t i = 0; i != kNumFiles; ++i) {
    const ports::InodeId cino = 1000ULL + i;
    core::InodeRecordV2 rec{};
    rec.ino = cino;
    rec.inode_gen = cino;
    rec.kind = core::InodeKindV2::regular;
    rec.mode = 0644;
    rec.nlink = 1;
    rec.size_bytes = 4096;
    rec.changed_seq = 5;
    rec.manifest_root = make_digest(61, i);
    bulk.put(core::CfId::cf_inodes,
             core::UnifiedMetadataStateMachine::inode_key(cino),
             core::UnifiedMetadataStateMachine::encode_inode(rec));
    core::KvBytes dval;
    core::kv_codec::append_le64(dval, cino);
    core::kv_codec::append_le64(dval, cino);
    core::kv_codec::append_u8(dval,
                              static_cast<std::uint8_t>(core::InodeKindV2::regular));
    bulk.put(core::CfId::cf_dentries,
             core::UnifiedMetadataStateMachine::dentry_key(
                 dir_ino, "file_" + std::to_string(i)),
             dval);
  }
  REQUIRE(kv->write_batch(bulk, false));

  // Reject oversized > 512 B overlay_fork_tree command body.
  ports::Bytes oversized_body(513, 0);
  auto too_big = apply_cmd(*sm, cluster_id, client_id, 6, 3,
                           fmt::RaftCommandKindV2::overlay_fork_tree,
                           std::move(oversized_body));
  REQUIRE(!too_big && too_big.error().code == ports::PortErrc::invalid_argument);

  const auto fork_body = ver::VersionCatalog::encode_overlay_fork_tree_body(
      {dir_ino, 5, core::OverlayResolverKind::native_direct_lt42, kNumFiles,
       make_digest(62, 1), 700});
  REQUIRE(fork_body.size() <= 512);

  recall.calls.clear();
  const auto t0 = std::chrono::steady_clock::now();
  auto forked = apply_cmd(*sm, cluster_id, client_id, 7, 4,
                          fmt::RaftCommandKindV2::overlay_fork_tree, fork_body);
  const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
                              std::chrono::steady_clock::now() - t0)
                              .count();
  REQUIRE(forked);
  REQUIRE(elapsed_us < 5000);
  REQUIRE(recall.calls.size() == 1 && recall.calls[0].target_ino == dir_ino &&
          recall.calls[0].recall_children && recall.calls[0].flush_dirty);

  const auto f_res =
      ver::VersionCatalog::decode_overlay_fork_tree_result(forked.value().response_payload);
  REQUIRE(f_res.slot_id >= 1 &&
          cluster::is_overlay_exposed_inode(f_res.overlay_root_ino));
  REQUIRE(snap_cat.is_snapshot_alive(f_res.base_snapshot_id, *kv));

  // Lazy lookup & getattr work through UnifiedMetadataStateMachine without copying.
  auto lk = sm->lookup(f_res.overlay_root_ino, "file_42");
  REQUIRE(lk && cluster::is_overlay_exposed_inode(lk.value()));
  auto ga = sm->getattr(lk.value());
  REQUIRE(ga && ga.value().size_bytes == 4096 &&
          ga.value().manifest_root == make_digest(61, 42));
}

void named_refs_cas_race_and_checkout_recall() {
  const auto cluster_id = make_uuid(10);
  const auto client_id = make_uuid(11);
  auto kv = core::KvEngine9Cf::open_in_memory();
  REQUIRE(kv);
  auto sm_res = core::UnifiedMetadataStateMachine::open(
      kv, make_scope(cluster_id), fmt::kCommunityV2FullMask);
  REQUIRE(sm_res);
  auto sm = sm_res.value();

  RecordingRecallHook recall;
  sm->set_file_write_recall_hook(&recall);
  ver::VersionCatalog vc({cluster_id, 1, 1, 2});
  vc.register_handlers(*sm);

  auto f = sm->create_node(1, "refs.txt", core::InodeKindV2::regular, 0644,
                           1000, 1000, 1);
  REQUIRE(f);
  const ports::InodeId ino = f.value().ino;

  const auto r1 = apply_cmd(*sm, cluster_id, client_id, 2, 1,
                            fmt::RaftCommandKindV2::commit_version,
                            ver::VersionCatalog::encode_commit_body(
                                {ino, 1, make_digest(70, 1), 100,
                                 make_digest(70, 1), 10, 1000, 1000, 0644, 0,
                                 false}));
  const auto r2 = apply_cmd(*sm, cluster_id, client_id, 3, 2,
                            fmt::RaftCommandKindV2::commit_version,
                            ver::VersionCatalog::encode_commit_body(
                                {ino, 1, make_digest(70, 2), 200,
                                 make_digest(70, 2), 20, 1000, 1000, 0644, 0,
                                 false}));
  const auto r3 = apply_cmd(*sm, cluster_id, client_id, 4, 3,
                            fmt::RaftCommandKindV2::commit_version,
                            ver::VersionCatalog::encode_commit_body(
                                {ino, 2, make_digest(70, 3), 300,
                                 make_digest(70, 3), 30, 1000, 1000, 0644, 0,
                                 false}));
  REQUIRE(r1 && r2 && r3);
  const auto v1 = as_digest(r1.value().response_payload);
  const auto v2 = as_digest(r2.value().response_payload);
  const auto v3 = as_digest(r3.value().response_payload);

  // Immutable tag rejects overwrite with EEXIST.
  REQUIRE(apply_cmd(*sm, cluster_id, client_id, 5, 4,
                    fmt::RaftCommandKindV2::set_version_ref,
                    ver::VersionCatalog::encode_set_ref_body(
                        {ver::VersionRefKind::tag, false, ino, v1, {}, 40,
                         "rel-1.0"})));
  auto dup_tag = apply_cmd(*sm, cluster_id, client_id, 6, 5,
                           fmt::RaftCommandKindV2::set_version_ref,
                           ver::VersionCatalog::encode_set_ref_body(
                               {ver::VersionRefKind::tag, false, ino, v2, {},
                                41, "rel-1.0"}));
  REQUIRE(!dup_tag &&
          dup_tag.error().code == ports::PortErrc::already_exists);

  // Concurrent branch_move CAS: two clients read v1 concurrently and race to
  // commit with expected_old_vid == v1; strictly one wins, stale CAS fails.
  REQUIRE(apply_cmd(*sm, cluster_id, client_id, 7, 6,
                    fmt::RaftCommandKindV2::set_version_ref,
                    ver::VersionCatalog::encode_set_ref_body(
                        {ver::VersionRefKind::branch, false, ino, v1, {}, 50,
                         "main"})));
  std::atomic<int> winners{0};
  std::atomic<int> conflicts{0};
  std::atomic<bool> go{false};
  std::mutex raft_order_mu;
  std::uint64_t next_raft_idx = 8;
  auto racer = [&](std::uint64_t rseq, const ports::Digest256& target) {
    while (!go.load(std::memory_order_acquire)) {
    }
    auto cur = vc.resolve_ref(*kv, ino, ver::VersionRefKind::branch,
                              "main");
    (void)cur;
    std::lock_guard qlock(raft_order_mu);
    const std::uint64_t ridx = next_raft_idx++;
    auto res = apply_cmd(
        *sm, cluster_id, make_uuid(static_cast<std::uint8_t>(20 + rseq)), ridx,
        rseq, fmt::RaftCommandKindV2::set_version_ref,
        ver::VersionCatalog::encode_set_ref_body(
            {ver::VersionRefKind::branch, false, ino, target, v1, 60, "main"}));
    if (res) {
      winners.fetch_add(1, std::memory_order_relaxed);
    } else if (res.error().code == ports::PortErrc::conflict) {
      conflicts.fetch_add(1, std::memory_order_relaxed);
    }
  };
  std::thread t1(racer, 7, v2);
  std::thread t2(racer, 8, v3);
  go.store(true, std::memory_order_release);
  t1.join();
  t2.join();
  REQUIRE(winners.load() == 1 && conflicts.load() == 1);

  // Branch checkout triggers FILEWRITE recall and updates head monotonically.
  recall.calls.clear();
  auto br = vc.resolve_ref(*kv, ino, ver::VersionRefKind::branch, "main");
  REQUIRE(br);
  auto co = apply_cmd(*sm, cluster_id, client_id, 10, 9,
                      fmt::RaftCommandKindV2::set_version_ref,
                      ver::VersionCatalog::encode_set_ref_body(
                          {ver::VersionRefKind::branch, true, ino, v1,
                           br.value().version_id, 70, "main"}));
  REQUIRE(co);
  REQUIRE(recall.calls.size() == 1 && recall.calls[0].target_ino == ino);
  auto irec = sm->read_inode(ino);
  REQUIRE(irec && irec.value().data_generation == 4 &&
          irec.value().manifest_root == make_digest(70, 1));
}

int hold_v2_eval(void* ctx, const hfs_retention_request_v2* req,
                 hfs_retention_decision_v2* dec) {
  auto* held_vid = static_cast<ports::Digest256*>(ctx);
  if (std::memcmp(req->version_id, held_vid->data(), 32) == 0) {
    dec->outcome = HFS_RETENTION_OUTCOME_HOLD;
    dec->reason = HFS_RETENTION_REASON_LEGAL_HOLD;
  } else {
    dec->outcome = HFS_RETENTION_OUTCOME_ALLOW;
    dec->reason = HFS_RETENTION_REASON_COMMUNITY_DEFAULT;
  }
  return 0;
}

void retention_coalesce_hardlink_unlink_archive_and_open_version_pin() {
  const auto cluster_id = make_uuid(12);
  const auto client_id = make_uuid(13);
  const auto session_id = make_uuid(14);
  auto kv = core::KvEngine9Cf::open_in_memory();
  REQUIRE(kv);
  auto sm_res = core::UnifiedMetadataStateMachine::open(
      kv, make_scope(cluster_id), fmt::kCommunityV2FullMask);
  REQUIRE(sm_res);
  auto sm = sm_res.value();

  snap::SnapshotCatalogV2 snap_cat;
  ver::VersionCatalogConfig cfg{};
  cfg.cluster_uuid = cluster_id;
  cfg.snapshot_catalog = &snap_cat;
  ver::VersionCatalog vc(cfg);
  vc.register_handlers(*sm);

  auto f = sm->create_node(1, "archive.dat", core::InodeKindV2::regular, 0644,
                           1000, 1000, 1);
  REQUIRE(f);
  const ports::InodeId ino = f.value().ino;

  // Policy: 5000ms coalescing, max_versions=2, archive_on_unlink=true.
  ver::VersionRetentionPolicy pol{};
  pol.mode = ver::RetentionMode::auto_coalesce;
  pol.min_interval_ms = 5000;
  pol.max_versions = 2;
  pol.archive_on_unlink = true;
  REQUIRE(apply_cmd(*sm, cluster_id, client_id, 2, 1,
                    fmt::RaftCommandKindV2::set_version_policy,
                    ver::VersionCatalog::encode_set_policy_body({ino, pol})));

  // Auto-writes at t=1s, t=2s (coalesced!), t=7s (new), t=13s (new).
  auto a1 = apply_cmd(*sm, cluster_id, client_id, 3, 2,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(
                          {ino, 1, make_digest(80, 1), 100, make_digest(80, 1),
                           1'000'000'000ULL, 1000, 1000, 0644, 0, true}));
  auto a2 = apply_cmd(*sm, cluster_id, client_id, 4, 3,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(
                          {ino, 1, make_digest(80, 2), 200, make_digest(80, 2),
                           2'000'000'000ULL, 1000, 1000, 0644, 0, true}));
  REQUIRE(a1 && a2);
  REQUIRE(sm->read_inode(ino).value().retained_version_count == 1);

  auto a3 = apply_cmd(*sm, cluster_id, client_id, 5, 4,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(
                          {ino, 2, make_digest(80, 3), 300, make_digest(80, 3),
                           7'000'000'000ULL, 1000, 1000, 0644, 0, true}));
  auto a4 = apply_cmd(*sm, cluster_id, client_id, 6, 5,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(
                          {ino, 3, make_digest(80, 4), 400, make_digest(80, 4),
                           13'000'000'000ULL, 1000, 1000, 0644, 0, true}));
  REQUIRE(a3 && a4);
  const auto v_first = as_digest(a2.value().response_payload);
  const auto v_mid = as_digest(a3.value().response_payload);
  REQUIRE(sm->read_inode(ino).value().retained_version_count == 3);

  // Acquire OpenVersionPin on v_first and hold v_mid via PLT-004 extension!
  auto pin_res = apply_cmd(
      *sm, cluster_id, client_id, 7, 6,
      fmt::RaftCommandKindV2::open_version_pin,
      ver::VersionCatalog::encode_open_version_pin_body({session_id, ino, v_first}));
  REQUIRE(pin_res);
  const std::uint64_t pin_id = as_u64(pin_res.value().response_payload);

  ports::Digest256 held_vid = v_mid;
  hfs_retention_policy_v2 ext_pol{};
  ext_pol.struct_size = HFS_RETENTION_POLICY_V2_SIZE;
  ext_pol.abi_version = HFS_RETENTION_POLICY_ABI_V2;
  ext_pol.maximum_call_nanoseconds = HFS_RETENTION_MAX_CALL_NANOSECONDS_V2;
  ext_pol.context = &held_vid;
  ext_pol.evaluate = &hold_v2_eval;
  harnessfs::extensions::retention::Registration reg(ext_pol);
  REQUIRE(reg.registered());

  // Prune: both v_first (OpenVersionPin) and v_mid (PLT-004 hold) protected!
  auto p0 = apply_cmd(*sm, cluster_id, client_id, 8, 7,
                      fmt::RaftCommandKindV2::prune_versions,
                      ver::VersionCatalog::encode_prune_body(
                          {ino, 20'000'000'000ULL, 8, 0}));
  REQUIRE(p0 && as_u64(p0.value().response_payload) == 0);

  // Release OpenVersionPin via release_version_pin -> v_first can now be pruned!
  REQUIRE(apply_cmd(*sm, cluster_id, client_id, 9, 8,
                    fmt::RaftCommandKindV2::release_version_pin,
                    ver::VersionCatalog::encode_release_version_pin_body(
                        {session_id, pin_id})));
  auto p1 = apply_cmd(*sm, cluster_id, client_id, 10, 9,
                      fmt::RaftCommandKindV2::prune_versions,
                      ver::VersionCatalog::encode_prune_body(
                          {ino, 20'000'000'000ULL, 10, 0}));
  REQUIRE(p1 && as_u64(p1.value().response_payload) == 1);

  // Hardlink nlink 2 -> 1 MUST NOT archive; final nlink 1 -> 0 archives!
  REQUIRE(sm->link_node(ino, 1, "archive.hardlink", 11));
  auto u1 = sm->unlink_node(1, "archive.dat", std::nullopt, 12);
  REQUIRE(u1 && !u1.value().reclaimed);
  auto arch1 = vc.list_archived_unlinks(*kv, 1);
  REQUIRE(arch1 && arch1.value().empty());

  auto u2 = sm->unlink_node(1, "archive.hardlink", std::nullopt, 13);
  REQUIRE(u2 && !u2.value().reclaimed);  // archive_on_unlink blocked reclaim!
  auto arch2 = vc.list_archived_unlinks(*kv, 1);
  REQUIRE(arch2 && arch2.value().size() == 1 &&
          arch2.value()[0].ino == ino &&
          arch2.value()[0].name == "archive.hardlink" &&
          arch2.value()[0].unlink_seq == 13);
  REQUIRE(!vc.can_reclaim_inode(ino, *kv));

  // Re-test expire_session clearing OpenVersionPin on another inode.
  auto f2 = sm->create_node(1, "sess.dat", core::InodeKindV2::regular, 0644,
                            1000, 1000, 14);
  REQUIRE(f2);
  auto c2 = apply_cmd(*sm, cluster_id, client_id, 15, 10,
                      fmt::RaftCommandKindV2::commit_version,
                      ver::VersionCatalog::encode_commit_body(
                          {f2.value().ino, 1, make_digest(81, 1), 64,
                           make_digest(81, 1), 100, 1000, 1000, 0644, 0,
                           false}));
  REQUIRE(c2);
  const auto v_sess = as_digest(c2.value().response_payload);
  REQUIRE(apply_cmd(*sm, cluster_id, client_id, 16, 11,
                    fmt::RaftCommandKindV2::open_version_pin,
                    ver::VersionCatalog::encode_open_version_pin_body(
                        {session_id, f2.value().ino, v_sess})));
  REQUIRE(!vc.can_reclaim_inode(f2.value().ino, *kv));
  REQUIRE(apply_cmd(*sm, cluster_id, client_id, 17, 12,
                    fmt::RaftCommandKindV2::expire_session,
                    ports::Bytes(session_id.begin(), session_id.end()),
                    fmt::kBaseV11Feature));
  REQUIRE(vc.list_open_version_pins(*kv, f2.value().ino).value().empty());
  REQUIRE(vc.can_reclaim_inode(f2.value().ino, *kv));
}

void snapshot_catalog_v2_9cf_lifecycle_and_resolver() {
  const auto cluster_id = make_uuid(15);
  const auto client_id = make_uuid(16);
  auto kv = core::KvEngine9Cf::open_in_memory();
  REQUIRE(kv);
  auto sm_res = core::UnifiedMetadataStateMachine::open(
      kv, make_scope(cluster_id), fmt::kCommunityV2FullMask);
  REQUIRE(sm_res);
  auto sm = sm_res.value();

  snap::SnapshotCatalogV2 snap_cat;
  snap_cat.register_handlers(*sm);

  auto d1 = sm->create_node(1, "alpha", core::InodeKindV2::regular, 0644, 1000,
                            1000, 1);
  REQUIRE(d1);

  // Stale expected_sequence rejected
  auto stale = apply_cmd(*sm, cluster_id, client_id, 2, 1,
                         fmt::RaftCommandKindV2::snapshot_create,
                         snap::SnapshotCatalogV2::encode_create_body(
                             {999, 1000, "snap-bad"}));
  REQUIRE(!stale && stale.error().code == ports::PortErrc::conflict);

  // Valid snapshot_create at seq=1
  auto s1 = apply_cmd(*sm, cluster_id, client_id, 3, 2,
                      fmt::RaftCommandKindV2::snapshot_create,
                      snap::SnapshotCatalogV2::encode_create_body(
                          {1, 1000, "snap-1"}));
  REQUIRE(s1);
  const std::uint64_t snap_id = as_u64(s1.value().response_payload);

  // Mutate namespace after snapshot
  REQUIRE(sm->unlink_node(1, "alpha", std::nullopt, 4));
  REQUIRE(snap_cat.is_snapshot_alive(snap_id, *kv));
  auto old_lk = snap_cat.lookup_at_snapshot(snap_id, 1, 1, "alpha", *kv);
  REQUIRE(old_lk && old_lk.value() == d1.value().ino);

  auto list1 = snap_cat.list_snapshots(*kv);
  REQUIRE(list1 && list1.value().size() == 1 &&
          list1.value()[0].name == "snap-1");

  // Delete snapshot -> ESTALE on lookup_at_snapshot
  REQUIRE(apply_cmd(*sm, cluster_id, client_id, 5, 3,
                    fmt::RaftCommandKindV2::snapshot_delete,
                    snap::SnapshotCatalogV2::encode_delete_body({"snap-1"})));
  REQUIRE(!snap_cat.is_snapshot_alive(snap_id, *kv));
  auto gone = snap_cat.lookup_at_snapshot(snap_id, 1, 1, "alpha", *kv);
  REQUIRE(!gone && gone.error().code == ports::PortErrc::stale_epoch);
  REQUIRE(snap_cat.list_snapshots(*kv).value().empty());
}

using TestFn = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<TestFn> tests{
      {"feature gate and Wave-6 0x40..0x48 guard",
       feature_gate_and_wave6_key_guard_enforced},
      {"two-tier HFVR/HFVH spill and VER-008 xattr compat",
       two_tier_hfvr_cold_hfvh_spill_and_ver008_xattr_compat},
      {"multi-block HFVH churn bounded hot tier",
       multi_block_hfvh_churn_keeps_hot_tier_bounded},
      {"monotonic restore_version FILEWRITE recall and CAS",
       monotonic_restore_version_enforces_filewrite_recall_and_cas},
      {"cow_fork_file and 100k-file overlay_fork_tree SLO",
       cow_fork_file_and_100k_file_overlay_fork_tree_meet_slo},
      {"named refs CAS race and checkout recall",
       named_refs_cas_race_and_checkout_recall},
      {"retention coalesce, hardlink archive, PLT-004 hold & OpenVersionPin",
       retention_coalesce_hardlink_unlink_archive_and_open_version_pin},
      {"SnapshotCatalogV2 9-CF lifecycle and OverlaySnapshotResolver",
       snapshot_catalog_v2_9cf_lifecycle_and_resolver},
  };
  for (const auto& [name, fn] : tests) {
    try {
      fn();
    } catch (const std::exception& e) {
      std::cerr << "FAIL [" << name << "]: " << e.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " versioning contract tests passed\n";
  return 0;
}
