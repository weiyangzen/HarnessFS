#include "src/daemon/mount_assembly/mount_assembly.hpp"
#include "hedged_read.hpp"
#include "io_uring.hpp"
#include "passthrough.hpp"
#include "src/daemon/queues/background_scheduler_budget.hpp"
#include "src/daemon/queues/memory_budget.hpp"
#include <harnessfs/format/v2.hpp>
#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raft/core/raft_clock.hpp>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
namespace harnessfs::daemon::mount_assembly {
namespace {
namespace ports = platform::ports;
namespace ccore = client::core;
ports::Uuid derive_mount_uuid(std::string_view tag, std::string_view seed) {
  auto hasher = platform::crypto::Blake3Hasher::derive_key(tag);
  hasher.update(seed);
  const auto digest = hasher.finalize();
  ports::Uuid out{};
  std::memcpy(out.data(), digest.data(), out.size());
  if (std::all_of(out.begin(), out.end(), [](ports::Byte b) { return b == 0; })) out[0] = 1;
  return out;
}
ports::MetadataApplyRequest make_mount_apply_req(const ports::AuthorityScope& scope,
                                                 const ports::Uuid& client_uuid,
                                                 std::uint64_t ridx,
                                                 std::uint16_t opcode,
                                                 ports::Bytes body) {
  format::RaftCommandV2 cmd{};
  cmd.cluster_uuid = scope.cluster_uuid;
  cmd.client_uuid = client_uuid;
  cmd.session_epoch = 1;
  cmd.request_sequence = ridx;
  cmd.opcode = opcode;
  cmd.required_features = format::kCommunityV2FullMask;
  cmd.body = std::move(body);
  return {scope, ridx, 1, std::move(cmd)};
}
ccore::Inode to_client_inode(const namespace_core::InodeRecordV2& rec) noexcept {
  ccore::Inode out{};
  out.number = rec.ino;
  out.generation = rec.inode_gen;
  out.data_generation = rec.data_generation;
  out.size = rec.size_bytes;
  std::uint32_t type_bits = S_IFREG;
  if (rec.kind == namespace_core::InodeKindV2::directory) type_bits = S_IFDIR;
  else if (rec.kind == namespace_core::InodeKindV2::symlink) type_bits = S_IFLNK;
  out.mode = type_bits | (rec.mode & 07777U);
  out.uid = rec.uid;
  out.gid = rec.gid;
  out.links = static_cast<std::uint32_t>(std::min<std::uint64_t>(rec.nlink, 0xFFFFFFFFULL));
  out.blocks = (rec.size_bytes + 511ULL) / 512ULL;
  out.atime_ns = rec.atime_ns != 0 ? rec.atime_ns : rec.mtime_ns;
  out.mtime_ns = rec.mtime_ns;
  out.ctime_ns = rec.ctime_ns;
  return out;
}
class PassthroughWriteRecallBridge final : public namespace_core::FileWriteRecallHook {
 public:
  explicit PassthroughWriteRecallBridge(client::passthrough::FastPathDispatch& fp) noexcept : fp_(fp) {}
  void note_published(client::passthrough::GenerationKey key) {
    std::lock_guard<std::mutex> lk(mu_);
    published_[key.inode] = key;
  }
  namespace_core::RecallResult recall_and_invalidate(
      ports::InodeId target_ino, bool /*recall_children_if_dir*/, bool /*flush_dirty_data*/) override {
    const std::uint64_t seq = ++recall_seq_;
    std::optional<client::passthrough::GenerationKey> key;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (const auto it = published_.find(target_ino); it != published_.end()) {
        key = it->second;
        published_.erase(it);
      }
    }
    if (key) {
      const auto err = fp_.recall(seq, *key);
      if (err && err.number != ENOENT) {
        return {ports::Status::failure(ports::PortErrc::conflict, "passthrough recall blocked"), seq};
      }
    }
    return {ports::Status::success(), seq};
  }
 private:
  client::passthrough::FastPathDispatch& fp_;
  std::mutex mu_;
  std::map<ports::InodeId, client::passthrough::GenerationKey> published_;
  std::atomic<std::uint64_t> recall_seq_{0};
};
class VersionedDistributedFileModel final : public ccore::FileModel {
 public:
  struct Deps {
    ports::Uuid cluster_uuid{}, node_uuid{}, device_uuid{};
    ports::AuthorityScope scope{};
    std::filesystem::path extent_dir;
    std::array<std::uint8_t, 32> receipt_seed{}, receipt_pubkey{};
    std::vector<manifest::ReplicaTarget> targets;
    namespace_core::KvEngine9Cf* kv{nullptr};
    namespace_core::UnifiedMetadataStateMachine* sm{nullptr};
    manifest::ManifestStoreV2* manifest_store{nullptr};
    versioning::VersionCatalog* version_catalog{nullptr};
    namespace_quota::RocksDbQuotaLedgerV2* quota_ledger{nullptr};
    client::passthrough::FastPathDispatch* fast_path{nullptr};
    PassthroughWriteRecallBridge* recall_bridge{nullptr};
    client::hedged_read::Coordinator* hedged_coord{nullptr};
    client::locking::SessionLockManager* lock_mgr{nullptr};
    client::statfs::CapacityTracker* cap_tracker{nullptr};
  };
  explicit VersionedDistributedFileModel(Deps deps) : d_(std::move(deps)) {
    std::error_code ec;
    std::filesystem::create_directories(d_.extent_dir, ec);
    if (d_.lock_mgr) {
      if (auto tok = d_.lock_mgr->connect(1, raft::core::boottime_now_ns())) lock_session_ = tok.value();
    }
  }
  [[nodiscard]] ports::Result<ports::Bytes> read_extent_bytes(
      const format::ManifestExtentV2& ext, std::uint64_t rel_off, std::size_t len) const {
    if (len == 0) return ports::Result<ports::Bytes>::success({});
    const auto fpath = d_.extent_dir / ext_filename(ext.content_id, ext.object_generation);
    client::hedged_read::ReadRequest hreq{};
    hreq.layout = client::hedged_read::Layout::hot;
    hreq.logical_bytes = ext.logical_length;
    hreq.required_shards = 1;
    auto read_cb = [fpath, expected = ext.logical_length](std::uint64_t) {
      client::hedged_read::AttemptReply rep{};
      std::ifstream in(fpath, std::ios::binary);
      if (!in) { rep.transport_ok = false; return rep; }
      rep.payload.resize(expected);
      in.read(reinterpret_cast<char*>(rep.payload.data()), static_cast<std::streamsize>(expected));
      const auto got = static_cast<std::size_t>(in.gcount());
      rep.payload.resize(got); rep.physical_bytes = got; rep.service_time_us = 20;
      rep.transport_ok = (got == expected);
      return rep;
    };
    hreq.candidates.push_back({"replica-primary", 0, ext.logical_length, read_cb});
    hreq.candidates.push_back({"replica-hedge", 0, ext.logical_length, read_cb});
    hreq.verify = [eb3 = ext.content_root](const client::hedged_read::Candidate&,
                                           const client::hedged_read::AttemptReply& rep) {
      client::hedged_read::Verification v{};
      if (!rep.transport_ok) return v;
      const auto su8 = std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(rep.payload.data()), rep.payload.size());
      v.accepted = (platform::crypto::blake3_256(su8) == eb3);
      if (v.accepted) { v.payload = rep.payload; v.physical_bytes = rep.physical_bytes; }
      return v;
    };
    auto hres = d_.hedged_coord->read(hreq);
    if (!hres) return ports::Result<ports::Bytes>::failure(ports::PortErrc::io_error, "hedged read failed");
    const auto& full = hres.value().payload;
    if (rel_off >= full.size()) return ports::Result<ports::Bytes>::success({});
    const std::size_t take = std::min<std::size_t>(len, full.size() - static_cast<std::size_t>(rel_off));
    ports::Bytes slice(take);
    std::memcpy(slice.data(), full.data() + rel_off, take);
    return ports::Result<ports::Bytes>::success(std::move(slice));
  }
  [[nodiscard]] ports::Result<format::ManifestExtentV2> stage_extent_bytes(
      ports::InodeId, std::uint64_t data_gen, std::uint64_t loff, std::span<const std::uint8_t> bytes) {
    const auto digest = platform::crypto::blake3_256(bytes);
    std::ofstream out(d_.extent_dir / ext_filename(digest, data_gen), std::ios::binary | std::ios::trunc);
    if (!out || (!bytes.empty() && !out.write(reinterpret_cast<const char*>(bytes.data()),
                                              static_cast<std::streamsize>(bytes.size())))) {
      return ports::Result<format::ManifestExtentV2>::failure(ports::PortErrc::io_error, "stage extent io");
    }
    return ports::Result<format::ManifestExtentV2>::success({digest, data_gen, loff, bytes.size(), digest});
  }
  [[nodiscard]] ports::Status stage_and_certify_manifest_block(
      const format::ManifestBlockV2& block, std::uint64_t data_gen) {
    const auto blk_id = manifest::compute_hfmb_v2_object_id(block);
    const auto enc = format::encode_manifest_block_v2(block);
    if (!enc) return ports::Status::failure(ports::PortErrc::invalid_argument, "encode hfmb failed");
    if (auto st = d_.sm->put_manifest_block({blk_id, data_gen, block}); !st) return st;
    if (!d_.manifest_store->stage_block(block, data_gen, d_.targets)) {
      return ports::Status::failure(ports::PortErrc::io_error, "stage_block failed");
    }
    const auto blk_b3 = platform::crypto::blake3_256(enc.value());
    for (std::size_t i = 0; i < d_.targets.size(); ++i) {
      format::DurableReceiptV2 rec{};
      rec.cluster_uuid = d_.cluster_uuid; rec.object_id = blk_id; rec.data_generation = data_gen;
      rec.layout_epoch = 1; rec.storage_node_uuid = d_.targets[i].storage_node_uuid; rec.device_uuid = d_.targets[i].device_uuid;
      rec.shard_index = static_cast<std::uint8_t>(i); rec.k = 1; rec.m = 1;
      rec.payload_length = static_cast<std::uint32_t>(enc.value().size());
      rec.payload_blake3 = blk_b3; rec.seal_sequence = data_gen; rec.signer_key_epoch = 1;
      auto sr = format::sign_receipt_v2(rec, d_.receipt_seed);
      if (!sr || !d_.manifest_store->record_receipt_v2(sr.value(), d_.targets)) {
        return ports::Status::failure(ports::PortErrc::io_error, "record_receipt_v2 failed");
      }
    }
    return ports::Status::success();
  }
  ccore::Result<ccore::Inode> lookup(std::uint64_t parent, std::string_view name) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto child = d_.sm->lookup(parent, name);
    if (!child) return ccore::Result<ccore::Inode>::failure(ENOENT);
    auto rec = d_.sm->read_inode(child.value());
    return rec ? ccore::Result<ccore::Inode>::success(to_client_inode(rec.value()))
               : ccore::Result<ccore::Inode>::failure(ENOENT);
  }
  ccore::Result<ccore::Inode> getattr(std::uint64_t inode) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto rec = d_.sm->read_inode(inode);
    return rec ? ccore::Result<ccore::Inode>::success(to_client_inode(rec.value()))
               : ccore::Result<ccore::Inode>::failure(ENOENT);
  }
  ccore::Result<ccore::ModelOpen> open(std::uint64_t inode, std::uint64_t generation, int flags) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto rec = d_.sm->read_inode(inode);
    if (!rec) return ccore::Result<ccore::ModelOpen>::failure(ENOENT);
    if (generation != 0 && rec.value().inode_gen != generation) return ccore::Result<ccore::ModelOpen>::failure(ESTALE);
    if (rec.value().kind == namespace_core::InodeKindV2::directory && ((flags & (O_WRONLY | O_RDWR)) != 0)) {
      return ccore::Result<ccore::ModelOpen>::failure(EISDIR);
    }
    const bool writable = ((flags & O_ACCMODE) == O_WRONLY) || ((flags & O_ACCMODE) == O_RDWR);
    OpenHandle oh{inode, rec.value().inode_gen, writable, false, {}};
    if ((flags & O_TRUNC) != 0 && writable) {
      oh.dirty = true;
    } else {
      auto loaded = load_current_bytes_locked(rec.value());
      if (!loaded) return ccore::Result<ccore::ModelOpen>::failure(EIO);
      oh.buffer = std::move(*loaded);
    }
    const std::uint64_t tok = next_token_++;
    handles_[tok] = std::move(oh);
    (void)d_.quota_ledger->acquire_open_pin(inode);
    if ((flags & O_TRUNC) != 0 && writable) {
      auto pub = publish_handle_locked(handles_[tok]);
      return pub ? ccore::Result<ccore::ModelOpen>::success({tok, pub.value()})
                 : ccore::Result<ccore::ModelOpen>::failure(pub.error().number);
    }
    return ccore::Result<ccore::ModelOpen>::success({tok, to_client_inode(rec.value())});
  }
  ccore::Result<ccore::ModelCreate> create(std::uint64_t parent, std::string_view name, std::uint32_t mode,
                                           int flags, std::uint32_t uid, std::uint32_t gid) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (name == ".hfs") return ccore::Result<ccore::ModelCreate>::failure(EROFS);
    if (d_.sm->lookup(parent, name)) return ccore::Result<ccore::ModelCreate>::failure(EEXIST);
    const std::uint64_t seq = next_seq_locked();
    seq_cursor_ = seq;
    auto created = d_.sm->create_node(parent, name, namespace_core::InodeKindV2::regular, mode & 07777U, uid, gid, seq, true);
    if (!created) return ccore::Result<ccore::ModelCreate>::failure(EINVAL);
    if (const auto ppol = d_.version_catalog->get_effective_policy(*d_.kv, parent);
        ppol && ppol.value() && ppol.value()->inheritable) {
      const std::uint64_t pseq = next_seq_locked();
      seq_cursor_ = pseq;
      versioning::SetVersionPolicyCommandV2 pcmd{created.value().ino, *ppol.value()};
      (void)d_.sm->apply_committed(make_mount_apply_req(
          d_.scope, d_.node_uuid, pseq, 16, versioning::VersionCatalog::encode_set_policy_body(pcmd)));
    }
    const std::uint64_t tok = next_token_++;
    handles_[tok] = {created.value().ino, created.value().inode_gen, (flags & O_ACCMODE) != O_RDONLY, false, {}};
    (void)d_.quota_ledger->acquire_open_pin(created.value().ino);
    return ccore::Result<ccore::ModelCreate>::success({tok, to_client_inode(created.value())});
  }
  ccore::Result<ccore::ModelRead> read(std::uint64_t token, std::uint64_t offset, std::size_t size) override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = handles_.find(token);
    if (it == handles_.end()) return ccore::Result<ccore::ModelRead>::failure(EBADF);
    auto rec = d_.sm->read_inode(it->second.ino);
    if (!rec) return ccore::Result<ccore::ModelRead>::failure(ENOENT);
    ccore::Bytes data;
    if (it->second.dirty) {
      if (offset < it->second.buffer.size()) {
        const std::size_t n = std::min<std::size_t>(size, it->second.buffer.size() - static_cast<std::size_t>(offset));
        data.assign(it->second.buffer.begin() + static_cast<std::ptrdiff_t>(offset),
                    it->second.buffer.begin() + static_cast<std::ptrdiff_t>(offset + n));
      }
    } else {
      const client::passthrough::GenerationKey gkey{rec.value().ino, rec.value().inode_gen, rec.value().data_generation};
      if (d_.fast_path && d_.fast_path->size() > 0) {
        if (auto fp = d_.fast_path->read(gkey, offset, size)) {
          return ccore::Result<ccore::ModelRead>::success({std::move(fp.value().bytes), to_client_inode(rec.value())});
        }
      }
      auto loaded = load_current_bytes_locked(rec.value());
      if (!loaded) return ccore::Result<ccore::ModelRead>::failure(EIO);
      if (offset < loaded->size()) {
        const std::size_t n = std::min<std::size_t>(size, loaded->size() - static_cast<std::size_t>(offset));
        data.assign(loaded->begin() + static_cast<std::ptrdiff_t>(offset),
                    loaded->begin() + static_cast<std::ptrdiff_t>(offset + n));
      }
    }
    return ccore::Result<ccore::ModelRead>::success({std::move(data), to_client_inode(rec.value())});
  }
  ccore::Result<ccore::ModelWrite> write(std::uint64_t token, std::uint64_t offset,
                                         std::span<const std::byte> data, bool append, bool synchronous) override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = handles_.find(token);
    if (it == handles_.end() || !it->second.writable) return ccore::Result<ccore::ModelWrite>::failure(EBADF);
    auto& oh = it->second;
    if (!oh.dirty) {
      if (auto rec = d_.sm->read_inode(oh.ino)) {
        if (auto loaded = load_current_bytes_locked(rec.value())) oh.buffer = std::move(*loaded);
      }
    }
    const std::uint64_t pos = append ? oh.buffer.size() : offset;
    if (pos + data.size() > 64ULL * 1024ULL * 1024ULL) return ccore::Result<ccore::ModelWrite>::failure(EFBIG);
    if (pos + data.size() > oh.buffer.size()) oh.buffer.resize(static_cast<std::size_t>(pos + data.size()), std::byte{0});
    if (!data.empty()) std::memcpy(oh.buffer.data() + pos, data.data(), data.size());
    oh.dirty = true;
    if (synchronous) {
      auto pub = publish_handle_locked(oh);
      return pub ? ccore::Result<ccore::ModelWrite>::success({data.size(), pub.value(), true})
                 : ccore::Result<ccore::ModelWrite>::failure(pub.error().number);
    }
    auto rec = d_.sm->read_inode(oh.ino);
    if (!rec) return ccore::Result<ccore::ModelWrite>::failure(ENOENT);
    auto view = to_client_inode(rec.value());
    view.size = oh.buffer.size();
    return ccore::Result<ccore::ModelWrite>::success({data.size(), view, false});
  }
  ccore::Result<ccore::Inode> flush(std::uint64_t token, bool) override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = handles_.find(token);
    if (it == handles_.end()) return ccore::Result<ccore::Inode>::failure(EBADF);
    if (it->second.dirty) return publish_handle_locked(it->second);
    auto rec = d_.sm->read_inode(it->second.ino);
    return rec ? ccore::Result<ccore::Inode>::success(to_client_inode(rec.value()))
               : ccore::Result<ccore::Inode>::failure(ENOENT);
  }
  ccore::Result<ccore::Inode> close(std::uint64_t token) override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = handles_.find(token);
    if (it == handles_.end()) return ccore::Result<ccore::Inode>::failure(EBADF);
    auto out = ccore::Result<ccore::Inode>::failure(ENOENT);
    if (it->second.dirty) out = publish_handle_locked(it->second);
    else if (auto rec = d_.sm->read_inode(it->second.ino)) out = ccore::Result<ccore::Inode>::success(to_client_inode(rec.value()));
    (void)d_.quota_ledger->release_open_pin(it->second.ino);
    handles_.erase(it);
    return out;
  }
  ccore::Result<ccore::Inode> truncate(std::uint64_t inode, std::uint64_t size, std::uint64_t) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto rec = d_.sm->read_inode(inode);
    if (!rec) return ccore::Result<ccore::Inode>::failure(ENOENT);
    if (rec.value().kind == namespace_core::InodeKindV2::directory) return ccore::Result<ccore::Inode>::failure(EISDIR);
    auto loaded = load_current_bytes_locked(rec.value());
    if (!loaded) return ccore::Result<ccore::Inode>::failure(EIO);
    loaded->resize(static_cast<std::size_t>(size), std::byte{0});
    OpenHandle tmp{inode, rec.value().inode_gen, true, true, std::move(*loaded)};
    return publish_handle_locked(tmp);
  }
  ccore::Result<ccore::Inode> make_node(std::uint64_t parent, std::string_view name, std::uint32_t mode,
                                        std::uint64_t, std::span<const std::byte> target,
                                        std::uint32_t uid, std::uint32_t gid) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (name == ".hfs") return ccore::Result<ccore::Inode>::failure(EROFS);
    if (d_.sm->lookup(parent, name)) return ccore::Result<ccore::Inode>::failure(EEXIST);
    auto kind = namespace_core::InodeKindV2::regular;
    if (S_ISDIR(mode)) kind = namespace_core::InodeKindV2::directory;
    else if (S_ISLNK(mode)) kind = namespace_core::InodeKindV2::symlink;
    const std::uint64_t seq = next_seq_locked();
    seq_cursor_ = seq;
    auto created = d_.sm->create_node(parent, name, kind, mode & 07777U, uid, gid, seq, true);
    if (!created) return ccore::Result<ccore::Inode>::failure(EINVAL);
    if (kind == namespace_core::InodeKindV2::symlink) symlinks_[created.value().ino].assign(target.begin(), target.end());
    return ccore::Result<ccore::Inode>::success(to_client_inode(created.value()));
  }
  ccore::Result<ccore::Bytes> readlink(std::uint64_t inode) override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = symlinks_.find(inode);
    return it == symlinks_.end() ? ccore::Result<ccore::Bytes>::failure(EINVAL)
                                 : ccore::Result<ccore::Bytes>::success(it->second);
  }
  ccore::Result<ccore::Inode> link(std::uint64_t inode, std::uint64_t parent, std::string_view name) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (name == ".hfs") return ccore::Result<ccore::Inode>::failure(EROFS);
    const std::uint64_t seq = next_seq_locked();
    seq_cursor_ = seq;
    auto res = d_.sm->link_node(inode, parent, name, seq, true);
    if (!res) return ccore::Result<ccore::Inode>::failure(EPERM);
    (void)d_.quota_ledger->link_inode(1, inode);
    return ccore::Result<ccore::Inode>::success(to_client_inode(res.value()));
  }
  ccore::Result<ccore::Inode> unlink(std::uint64_t parent, std::string_view name) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (name == ".hfs") return ccore::Result<ccore::Inode>::failure(EROFS);
    auto child = d_.sm->lookup(parent, name);
    if (!child) return ccore::Result<ccore::Inode>::failure(ENOENT);
    auto rec_before = d_.sm->read_inode(child.value());
    if (!rec_before) return ccore::Result<ccore::Inode>::failure(ENOENT);
    if (rec_before.value().kind == namespace_core::InodeKindV2::directory) return ccore::Result<ccore::Inode>::failure(EISDIR);
    const std::uint64_t seq = next_seq_locked();
    seq_cursor_ = seq;
    if (!d_.sm->unlink_node(parent, name, std::nullopt, seq, true)) return ccore::Result<ccore::Inode>::failure(ENOENT);
    (void)d_.quota_ledger->unlink_inode_link(1, child.value());
    auto out = to_client_inode(rec_before.value());
    out.links = out.links > 0 ? out.links - 1U : 0U;
    return ccore::Result<ccore::Inode>::success(out);
  }
  ccore::Result<ccore::Inode> rmdir(std::uint64_t parent, std::string_view name) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (name == ".hfs") return ccore::Result<ccore::Inode>::failure(EROFS);
    auto child = d_.sm->lookup(parent, name);
    if (!child) return ccore::Result<ccore::Inode>::failure(ENOENT);
    auto rec = d_.sm->read_inode(child.value());
    if (!rec || rec.value().kind != namespace_core::InodeKindV2::directory) return ccore::Result<ccore::Inode>::failure(ENOTDIR);
    if (auto entries = d_.sm->readdir(child.value()); entries && !entries.value().empty()) {
      return ccore::Result<ccore::Inode>::failure(ENOTEMPTY);
    }
    const std::uint64_t seq = next_seq_locked();
    seq_cursor_ = seq;
    return d_.sm->unlink_node(parent, name, std::nullopt, seq, true)
               ? ccore::Result<ccore::Inode>::success(to_client_inode(rec.value()))
               : ccore::Result<ccore::Inode>::failure(ENOTEMPTY);
  }
  ccore::Result<ccore::Inode> rename(std::uint64_t parent, std::string_view name, std::uint64_t new_parent,
                                     std::string_view new_name, unsigned flags) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (name == ".hfs" || new_name == ".hfs") return ccore::Result<ccore::Inode>::failure(EROFS);
    const std::uint64_t seq = next_seq_locked();
    seq_cursor_ = seq;
    auto ren = d_.sm->renameat2_nodes(parent, name, new_parent, new_name, flags, std::nullopt, seq, true);
    if (!ren) return ccore::Result<ccore::Inode>::failure(EINVAL);
    auto rec = d_.sm->read_inode(ren.value().inode.inode);
    return rec ? ccore::Result<ccore::Inode>::success(to_client_inode(rec.value()))
               : ccore::Result<ccore::Inode>::failure(ENOENT);
  }
  ccore::Result<ccore::Inode> setattr(std::uint64_t inode, const ccore::ModelSetattr& changes, std::uint64_t token) override {
    if ((changes.fields & ccore::ModelSetattr::size) != 0) {
      if (auto tr = truncate(inode, changes.values.size, token); !tr) return tr;
    }
    std::lock_guard<std::mutex> lk(mu_);
    auto rec = d_.sm->read_inode(inode);
    if (!rec) return ccore::Result<ccore::Inode>::failure(ENOENT);
    auto mut = rec.value();
    if ((changes.fields & ccore::ModelSetattr::mode) != 0) mut.mode = changes.values.mode & 07777U;
    if ((changes.fields & ccore::ModelSetattr::uid) != 0) mut.uid = changes.values.uid;
    if ((changes.fields & ccore::ModelSetattr::gid) != 0) mut.gid = changes.values.gid;
    if ((changes.fields & ccore::ModelSetattr::mtime) != 0) mut.mtime_ns = changes.values.mtime_ns;
    namespace_core::KvWriteBatch batch;
    batch.put(namespace_core::CfId::cf_inodes, namespace_core::UnifiedMetadataStateMachine::inode_key(inode),
              namespace_core::UnifiedMetadataStateMachine::encode_inode(mut));
    return d_.kv->write_batch(batch, true) ? ccore::Result<ccore::Inode>::success(to_client_inode(mut))
                                           : ccore::Result<ccore::Inode>::failure(EIO);
  }
  ccore::Result<ccore::ModelDirectory> directory(std::uint64_t inode) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto rec = d_.sm->read_inode(inode);
    if (!rec) return ccore::Result<ccore::ModelDirectory>::failure(ENOENT);
    if (rec.value().kind != namespace_core::InodeKindV2::directory) return ccore::Result<ccore::ModelDirectory>::failure(ENOTDIR);
    auto entries = d_.sm->readdir(inode);
    if (!entries) return ccore::Result<ccore::ModelDirectory>::failure(EIO);
    ccore::ModelDirectory dir{inode, rec.value().inode_gen, {}};
    for (const auto& e : entries.value()) {
      if (e.name == ".hfs") continue;
      if (auto child_rec = d_.sm->read_inode(e.exposed_ino)) {
        dir.entries.push_back({e.name, to_client_inode(child_rec.value()), 0});
      }
    }
    return ccore::Result<ccore::ModelDirectory>::success(std::move(dir));
  }
  ccore::Result<ccore::Inode> setxattr(std::uint64_t inode, std::string_view name, std::span<const std::byte> val, int flags) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto rec = d_.sm->read_inode(inode);
    if (!rec) return ccore::Result<ccore::Inode>::failure(ENOENT);
    if (name.empty() || name.size() > 255U) return ccore::Result<ccore::Inode>::failure(ERANGE);
    if (val.size() > 65536U) return ccore::Result<ccore::Inode>::failure(E2BIG);
    auto& xmap = xattrs_[inode];
    const bool ex = xmap.find(std::string(name)) != xmap.end();
    if (flags == 1 && ex) return ccore::Result<ccore::Inode>::failure(EEXIST);
    if (flags == 2 && !ex) return ccore::Result<ccore::Inode>::failure(ENOATTR_ERRNO);
    xmap[std::string(name)].assign(val.begin(), val.end());
    return ccore::Result<ccore::Inode>::success(to_client_inode(rec.value()));
  }
  ccore::Result<ccore::Bytes> getxattr(std::uint64_t inode, std::string_view name) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (!d_.sm->read_inode(inode)) return ccore::Result<ccore::Bytes>::failure(ENOENT);
    const auto it = xattrs_.find(inode);
    if (it == xattrs_.end()) return ccore::Result<ccore::Bytes>::failure(ENOATTR_ERRNO);
    const auto xit = it->second.find(std::string(name));
    return xit == it->second.end() ? ccore::Result<ccore::Bytes>::failure(ENOATTR_ERRNO)
                                   : ccore::Result<ccore::Bytes>::success(xit->second);
  }
  ccore::Result<ccore::Bytes> listxattr(std::uint64_t inode) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (!d_.sm->read_inode(inode)) return ccore::Result<ccore::Bytes>::failure(ENOENT);
    ccore::Bytes out;
    if (const auto it = xattrs_.find(inode); it != xattrs_.end()) {
      for (const auto& [k, _] : it->second) {
        for (char c : k) out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
        out.push_back(std::byte{0});
      }
    }
    return ccore::Result<ccore::Bytes>::success(std::move(out));
  }
  ccore::Result<ccore::Inode> removexattr(std::uint64_t inode, std::string_view name) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto rec = d_.sm->read_inode(inode);
    if (!rec) return ccore::Result<ccore::Inode>::failure(ENOENT);
    const auto it = xattrs_.find(inode);
    return (it == xattrs_.end() || it->second.erase(std::string(name)) == 0U)
               ? ccore::Result<ccore::Inode>::failure(ENOATTR_ERRNO)
               : ccore::Result<ccore::Inode>::success(to_client_inode(rec.value()));
  }
  ccore::Result<ccore::ModelStatfs> statfs() override {
    return d_.cap_tracker ? ccore::Result<ccore::ModelStatfs>::success(d_.cap_tracker->report().mount)
                          : ccore::Result<ccore::ModelStatfs>::failure(EIO);
  }
  ccore::Result<ccore::ModelLock> get_lock(std::uint64_t inode, const ccore::ModelLock& lock) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (!d_.sm->read_inode(inode)) return ccore::Result<ccore::ModelLock>::failure(ENOENT);
    ccore::ModelLock out = lock;
    out.type = F_UNLCK;
    for (const auto& held : d_.lock_mgr->locks()) {
      if (held.file.inode != inode || held.owner == lock.owner) continue;
      if (held.mode == client::locking::LockMode::exclusive || lock.type == F_WRLCK) {
        out.type = held.mode == client::locking::LockMode::exclusive ? F_WRLCK : F_RDLCK;
        out.start = held.range.start; out.length = held.range.length; out.owner = held.owner;
        break;
      }
    }
    return ccore::Result<ccore::ModelLock>::success(out);
  }
  ccore::Error set_lock(std::uint64_t inode, const ccore::ModelLock& lock, bool wait) override {
    std::lock_guard<std::mutex> lk(mu_);
    auto rec = d_.sm->read_inode(inode);
    if (!rec) return {ENOENT};
    const client::locking::FileIdentity fid{inode, rec.value().inode_gen};
    const client::locking::ByteRange rng{lock.start, lock.length};
    if (lock.type == F_UNLCK) return d_.lock_mgr->unlock(lock_session_, fid, lock.owner, rng);
    auto res = d_.lock_mgr->request(
        lock_session_, {fid, lock.owner, rng,
                        lock.type == F_WRLCK ? client::locking::LockMode::exclusive : client::locking::LockMode::shared,
                        wait});
    if (!res) return res.error();
    return res.value().state == client::locking::LockState::granted ? ccore::Error{0} : ccore::Error{EAGAIN};
  }
 private:
#ifdef ENODATA
  static constexpr int ENOATTR_ERRNO = ENODATA;
#else
  static constexpr int ENOATTR_ERRNO = ENOATTR;
#endif
  struct OpenHandle { ports::InodeId ino{}; std::uint64_t inode_gen{}; bool writable{}, dirty{}; ccore::Bytes buffer{}; };
  static std::string ext_filename(const ports::Digest256& d, std::uint64_t gen) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(72);
    for (std::uint8_t b : d) { s.push_back(kHex[(b >> 4U) & 0x0FU]); s.push_back(kHex[b & 0x0FU]); }
    return s + "_" + std::to_string(gen);
  }
  std::uint64_t next_seq_locked() noexcept {
    return std::max<std::uint64_t>(seq_cursor_ + 1U, d_.sm->super_state().last_applied_index + 1U);
  }
  std::optional<ccore::Bytes> load_current_bytes_locked(const namespace_core::InodeRecordV2& rec) const {
    if (rec.size_bytes == 0 || rec.manifest_root == ports::Digest256{}) return ccore::Bytes{};
    auto rd = d_.manifest_store->read_root(
        rec.manifest_root, rec.size_bytes, 0, static_cast<std::size_t>(rec.size_bytes),
        [this](const format::ManifestExtentV2& ext, std::uint64_t roff, std::size_t len) {
          return read_extent_bytes(ext, roff, len);
        });
    if (!rd) return std::nullopt;
    ccore::Bytes out(rd.value().size());
    if (!out.empty()) std::memcpy(out.data(), rd.value().data(), out.size());
    return out;
  }
  ccore::Result<ccore::Inode> publish_handle_locked(OpenHandle& oh) {
    auto rec_res = d_.sm->read_inode(oh.ino);
    if (!rec_res) return ccore::Result<ccore::Inode>::failure(ENOENT);
    const auto prev = rec_res.value();
    const std::uint64_t seq = next_seq_locked();
    seq_cursor_ = seq;
    if (auto* rh = d_.sm->file_write_recall_hook()) (void)rh->recall_and_invalidate(oh.ino, false, false);
    const auto su8 = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(oh.buffer.data()), oh.buffer.size());
    const auto cdig = platform::crypto::blake3_256(su8);
    const std::uint64_t ngen =
        std::all_of(prev.head_version_id.begin(), prev.head_version_id.end(),
                    [](std::uint8_t b) { return b == 0; })
            ? std::max<std::uint64_t>(1ULL, prev.data_generation)
            : prev.data_generation + 1ULL;
    std::vector<format::ManifestExtentV2> exts;
    std::vector<namespace_quota::QuotaExtentDescriptorV2> qexts;
    if (!oh.buffer.empty()) {
      auto se = stage_extent_bytes(oh.ino, ngen, 0, su8);
      if (!se) return ccore::Result<ccore::Inode>::failure(EIO);
      exts.push_back(se.value());
      qexts.push_back({se.value().content_id, ngen, oh.buffer.size() * 2U});
    }
    if (auto qres = d_.quota_ledger->charge_inode_extents(1, oh.ino, oh.buffer.size(), qexts); !qres) {
      return ccore::Result<ccore::Inode>::failure(qres.error().code == ports::PortErrc::no_space ? EDQUOT : ENOSPC);
    }
    auto leaf = manifest::make_hfmb_v2_leaf(0, oh.buffer.size(), std::move(exts));
    if (!leaf || !stage_and_certify_manifest_block(leaf.value(), ngen).ok()) return ccore::Result<ccore::Inode>::failure(EIO);
    const auto nroot = manifest::compute_hfmb_v2_object_id(leaf.value());
    const auto head = d_.manifest_store->inode_head(oh.ino);
    if (!d_.manifest_store->commit_inode(oh.ino, head ? head->data_generation : 0, ngen, nroot, oh.buffer.size())) {
      return ccore::Result<ccore::Inode>::failure(EIO);
    }
    versioning::CommitVersionCommandV2 vcmd{oh.ino, prev.data_generation, nroot, oh.buffer.size(), cdig,
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count()),
        prev.uid, prev.gid, prev.mode, 0, true};
    if (!d_.sm->apply_committed(make_mount_apply_req(
            d_.scope, d_.node_uuid, seq, 10, versioning::VersionCatalog::encode_commit_body(vcmd)))) {
      return ccore::Result<ccore::Inode>::failure(EIO);
    }
    if (d_.fast_path && !oh.buffer.empty()) {
      const auto fp = d_.extent_dir / ext_filename(cdig, ngen);
      const client::passthrough::GenerationKey gkey{oh.ino, prev.inode_gen, ngen};
      if (auto gobj = client::passthrough::make_generation_verified(gkey, fp.string(), cdig)) {
        if (!d_.fast_path->publish(std::move(gobj.value())) && d_.recall_bridge) {
          d_.recall_bridge->note_published(gkey);
        }
      }
    }
    oh.dirty = false;
    auto updated = d_.sm->read_inode(oh.ino);
    return updated ? ccore::Result<ccore::Inode>::success(to_client_inode(updated.value()))
                   : ccore::Result<ccore::Inode>::failure(EIO);
  }
  Deps d_;
  mutable std::mutex mu_;
  std::uint64_t next_token_{1}, seq_cursor_{1};
  client::locking::SessionToken lock_session_{};
  std::map<std::uint64_t, OpenHandle> handles_;
  std::map<std::uint64_t, ccore::Bytes> symlinks_;
  std::map<std::uint64_t, std::map<std::string, ccore::Bytes>> xattrs_;
};
}  // namespace
struct MountAssembly::Impl {
  MountAssemblyConfig config;
  ports::Uuid cluster_uuid{}, node_uuid{}, device_uuid{};
  ports::AuthorityScope authority_scope{};
  platform::crypto::Ed25519KeyPair receipt_key{};
  queues::MemoryBudget memory_budget{64ULL * 1024ULL * 1024ULL};
  queues::BackgroundSchedulerBudget scheduler_budget;
  std::shared_ptr<quota::reserve::QuotaReserveAdapter> quota_reserve;
  metrics::MetricsAndBudgetAdapter metrics_adapter;
  std::shared_ptr<namespace_core::KvEngine9Cf> kv_engine;
  std::shared_ptr<namespace_core::UnifiedMetadataStateMachine> metadata_sm;
  std::unique_ptr<store::target::LocalStorageTarget> storage_target;
  std::unique_ptr<manifest::ManifestStoreV2> manifest_store;
  std::unique_ptr<snapshot::SnapshotCatalogV2> snapshot_catalog;
  std::unique_ptr<versioning::VersionCatalog> version_catalog;
  std::shared_ptr<namespace_quota::RocksDbQuotaLedgerV2> quota_ledger;
  std::unique_ptr<gc::proof::UnifiedVersionGcBridgeV2> gc_bridge;
  client::security::ClientPosixAuthEnforcer auth_enforcer;
  client::passthrough::PassthroughCapabilities passthrough_caps{};
  client::passthrough::PassthroughSelection passthrough_sel{};
  std::unique_ptr<client::passthrough::FastPathDispatch> fast_path;
  std::unique_ptr<PassthroughWriteRecallBridge> recall_bridge;
  client::io_uring::DispatchPlan uring_plan{};
  std::unique_ptr<client::hedged_read::Coordinator> hedged_coord;
  std::unique_ptr<client::locking::SessionLockManager> lock_manager;
  std::shared_ptr<client::statfs::CapacityTracker> capacity_tracker;
  std::shared_ptr<VersionedDistributedFileModel> file_model;
  std::shared_ptr<versioning::MountVersionShadowHook> shadow_hook;
  std::shared_ptr<ccore::InodeCache> inode_cache;
  std::unique_ptr<ccore::Dispatcher> dispatcher;
  ccore::MountOptions fuse_mount_options{};
  std::shared_ptr<ccore::LowLevelSession> fuse_session;
  std::unique_ptr<ccore::LowLevelMount> low_level_mount;
  explicit Impl(MountAssemblyConfig cfg, std::shared_ptr<quota::reserve::QuotaReserveAdapter> qr)
      : config(std::move(cfg)),
        scheduler_budget(queues::BackgroundSchedulerConfig{}, &memory_budget),
        quota_reserve(std::move(qr)),
        metrics_adapter({}, 64ULL * 1024ULL * 1024ULL, {}, quota_reserve.get(), &memory_budget, &scheduler_budget),
        auth_enforcer(config.root_squash) {}
};
MountAssembly::MountAssembly(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
MountAssembly::~MountAssembly() {
  if (impl_ && impl_->low_level_mount) (void)impl_->low_level_mount->stop();
}
std::pair<std::unique_ptr<MountAssembly>, std::string> MountAssembly::create(MountAssemblyConfig config) {
  if (config.cluster_id.empty()) return {nullptr, "cluster_id required"};
  ccore::MountOptions mopts{};
  mopts.allow_other = config.allow_other;
  if (config.has_allowed_uid_range) mopts.allowed_uid_range = ccore::UidRange{config.allowed_uid_min, config.allowed_uid_max};
  mopts.root_squash = config.root_squash.enabled;
  mopts.squash_uid = config.root_squash.squash_uid;
  mopts.squash_gid = config.root_squash.squash_gid;
  if (const auto verr = ccore::validate_mount_options(mopts); verr) {
    return {nullptr, "invalid FUSE mount security options (errno=" + std::to_string(verr.number) + ")"};
  }
  if (!config.device_path.empty()) {
    if (const auto leg = one_host::probe_legacy_v01_format(config.device_path); leg && leg.value().detected) {
      return {nullptr, "legacy v0.1 HFS1HOSTSNAP0001 format detected on mount device"};
    }
  }
  if (config.state_dir.empty()) {
    config.state_dir = std::filesystem::temp_directory_path() / ("harnessfs-mount-" + config.cluster_id);
  }
  const auto sdir = config.state_dir;
  for (const char* sub : {"kv9cf", "manifest_v2", "storage/segments", "storage/index", "storage/locator", "extents"}) {
    std::error_code ec;
    std::filesystem::create_directories(sdir / sub, ec);
    if (ec) return {nullptr, "failed to create mount state directory: " + ec.message()};
  }
  auto qr = std::make_shared<quota::reserve::QuotaReserveAdapter>();
  auto impl = std::make_unique<Impl>(std::move(config), std::move(qr));
  impl->fuse_mount_options = mopts;
  impl->cluster_uuid = derive_mount_uuid("HFS-CLUSTER-v2", impl->config.cluster_id);
  impl->node_uuid = derive_mount_uuid("HFS-MNT-NODE-v2", impl->config.cluster_id);
  impl->device_uuid = derive_mount_uuid("HFS-MNT-DEV-v2", impl->config.device_path.empty() ? impl->config.cluster_id : impl->config.device_path);
  impl->authority_scope = {impl->cluster_uuid, impl->cluster_uuid, platform::crypto::blake3_256(impl->cluster_uuid), 1};
  auto rkp = platform::crypto::ed25519_generate();
  if (!rkp) return {nullptr, "Ed25519 receipt key generation failed"};
  impl->receipt_key = std::move(rkp.value());
  const std::uint64_t cap_bytes = std::max<std::uint64_t>(4ULL * 1024ULL * 1024ULL, impl->config.capacity_bytes);
  if (!impl->quota_reserve->register_device({impl->device_uuid, cap_bytes, cap_bytes / 10U, 90})) {
    return {nullptr, "QuotaReserveAdapter registration failed"};
  }
  auto kv_res = namespace_core::KvEngine9Cf::open_durable(sdir / "kv9cf");
  if (!kv_res) return {nullptr, "KvEngine9Cf open failed: " + kv_res.error().message};
  impl->kv_engine = std::move(kv_res.value());
  auto sm_res = namespace_core::UnifiedMetadataStateMachine::open(
      impl->kv_engine, impl->authority_scope, format::kCommunityV2FullMask);
  if (!sm_res) return {nullptr, "UnifiedMetadataStateMachine open failed"};
  impl->metadata_sm = std::move(sm_res.value());
  (void)impl->metadata_sm->activate_version_control_feature(1);
  store::target::LocalStorageTargetConfig st_cfg;
  st_cfg.segment_directory = sdir / "storage/segments";
  st_cfg.index_state_directory = sdir / "storage/index";
  st_cfg.locator_state_directory = sdir / "storage/locator";
  st_cfg.signer_key_epoch = 1;
  st_cfg.local_signing_seed = std::array<ports::Byte, 32>{};
  std::copy(impl->receipt_key.seed.view().begin(), impl->receipt_key.seed.view().end(), st_cfg.local_signing_seed->begin());
  st_cfg.local_public_key = impl->receipt_key.public_key;
  st_cfg.authority_scope = impl->authority_scope;
  auto st_res = store::target::LocalStorageTarget::open(std::move(st_cfg));
  if (!st_res) return {nullptr, "LocalStorageTarget open failed"};
  impl->storage_target = std::move(st_res.value());
  std::vector<manifest::ReplicaTarget> targets = {
      {impl->node_uuid, impl->device_uuid},
      {derive_mount_uuid("HFS-MNT-N2", "n2"), derive_mount_uuid("HFS-MNT-D2", "d2")},
  };
  manifest::ManifestStoreV2Config mcfg;
  mcfg.cluster_uuid = impl->cluster_uuid; mcfg.layout_epoch = 1; mcfg.eligible_targets = targets;
  mcfg.storage_dir = sdir / "manifest_v2"; mcfg.storage_targets = {impl->storage_target.get()};
  auto ms_res = manifest::ManifestStoreV2::open(std::move(mcfg));
  if (!ms_res) return {nullptr, "ManifestStoreV2 open failed"};
  impl->manifest_store = std::move(ms_res.value());
  impl->metadata_sm->set_manifest_reader_delegate(impl->manifest_store.get());
  impl->snapshot_catalog = std::make_unique<snapshot::SnapshotCatalogV2>();
  impl->snapshot_catalog->register_handlers(*impl->metadata_sm);
  impl->metadata_sm->set_snapshot_resolver(impl->snapshot_catalog.get());
  versioning::VersionCatalogConfig vcfg;
  vcfg.cluster_uuid = impl->cluster_uuid; vcfg.storage_nodes = 2;
  vcfg.cold_storage_port = impl->storage_target.get();
  vcfg.manifest_store = impl->manifest_store.get();
  vcfg.snapshot_catalog = impl->snapshot_catalog.get();
  impl->version_catalog = std::make_unique<versioning::VersionCatalog>(std::move(vcfg));
  impl->version_catalog->register_handlers(*impl->metadata_sm);
  impl->metadata_sm->set_lifecycle_observer(impl->version_catalog.get());
  auto ql_res = namespace_quota::RocksDbQuotaLedgerV2::open(
      {impl->kv_engine, impl->metadata_sm.get(), impl->manifest_store.get(),
       impl->version_catalog.get(), impl->snapshot_catalog.get(),
       impl->quota_reserve.get(), impl->device_uuid, nullptr, "dev-0", 1});
  if (!ql_res) return {nullptr, "RocksDbQuotaLedgerV2 open failed"};
  impl->quota_ledger = std::move(ql_res.value());
  gc::proof::UnifiedVersionGcBridgeConfigV2 gccfg;
  gccfg.state_machine = impl->metadata_sm;
  gccfg.manifest_store = impl->manifest_store.get();
  gccfg.version_catalog = impl->version_catalog.get();
  gccfg.snapshot_catalog = impl->snapshot_catalog.get();
  gccfg.cold_history_storage = impl->storage_target.get();
  gccfg.gc_client_uuid = impl->node_uuid;
  impl->gc_bridge = std::make_unique<gc::proof::UnifiedVersionGcBridgeV2>(std::move(gccfg));
  impl->gc_bridge->attach_to_state_machine();
  impl->passthrough_caps = client::passthrough::probe_passthrough_capabilities();
  impl->passthrough_sel = client::passthrough::select_passthrough_mode(impl->passthrough_caps, impl->config.request_passthrough);
  client::passthrough::FastPathOptions fp_opts{&impl->metrics_adapter, -1, impl->config.request_passthrough, impl->passthrough_caps, {}};
  impl->fast_path = std::make_unique<client::passthrough::FastPathDispatch>(client::passthrough::FallbackRead{}, std::move(fp_opts));
  (void)impl->fast_path->restore(1);
  impl->recall_bridge = std::make_unique<PassthroughWriteRecallBridge>(*impl->fast_path);
  impl->metadata_sm->set_file_write_recall_hook(impl->recall_bridge.get());
  impl->version_catalog->set_file_write_recall_hook(impl->recall_bridge.get());
  impl->uring_plan = client::io_uring::probe_dispatch_plan(impl->config.request_io_uring, impl->passthrough_sel.enabled);
  client::hedged_read::Policy hpol;
  hpol.metrics_and_budget = &impl->metrics_adapter;
  impl->hedged_coord = std::make_unique<client::hedged_read::Coordinator>(hpol);
  impl->lock_manager = std::make_unique<client::locking::SessionLockManager>(10'000'000'000ULL, &impl->metrics_adapter);
  client::statfs::CapacitySnapshot init_cap{};
  init_cap.event_sequence = 1; init_cap.topology.generation = 1;
  init_cap.topology.hot = {1, 1}; init_cap.topology.cold = {2, 1};
  init_cap.topology.devices = {
      {"n1", "d1", cap_bytes, 0, cap_bytes / 10U, 90, true},
      {"n2", "d2", cap_bytes, 0, cap_bytes / 10U, 90, true},
      {"n3", "d3", cap_bytes, 0, cap_bytes / 10U, 90, true},
  };
  auto tracker_res = client::statfs::CapacityTracker::open(std::move(init_cap), {}, &impl->metrics_adapter);
  if (!tracker_res) return {nullptr, "CapacityTracker::open failed"};
  impl->capacity_tracker = std::move(tracker_res.tracker);
  std::array<std::uint8_t, 32> rseed{};
  std::copy(impl->receipt_key.seed.view().begin(), impl->receipt_key.seed.view().end(), rseed.begin());
  impl->file_model = std::make_shared<VersionedDistributedFileModel>(VersionedDistributedFileModel::Deps{
      impl->cluster_uuid, impl->node_uuid, impl->device_uuid, impl->authority_scope,
      sdir / "extents", rseed, impl->receipt_key.public_key, targets,
      impl->kv_engine.get(), impl->metadata_sm.get(), impl->manifest_store.get(),
      impl->version_catalog.get(), impl->quota_ledger.get(), impl->fast_path.get(),
      impl->recall_bridge.get(), impl->hedged_coord.get(), impl->lock_manager.get(), impl->capacity_tracker.get()});
  auto* raw_fm = impl->file_model.get();
  versioning::VersionShadowHookConfig sh_cfg{};
  sh_cfg.state_machine = impl->metadata_sm.get();
  sh_cfg.version_catalog = impl->version_catalog.get();
  sh_cfg.snapshot_catalog = impl->snapshot_catalog.get();
  sh_cfg.manifest_store = impl->manifest_store.get();
  sh_cfg.quota_ledger = impl->quota_ledger.get();
  sh_cfg.auth_enforcer = &impl->auth_enforcer;
  sh_cfg.authority_scope = impl->authority_scope;
  sh_cfg.session_id = derive_mount_uuid("HFS-MNT-SESS-v2", impl->config.cluster_id);
  sh_cfg.placement_targets = targets;
  sh_cfg.ed25519_receipt_seed = rseed;
  sh_cfg.extent_reader = [raw_fm](const format::ManifestExtentV2& ext, std::uint64_t roff, std::size_t len) {
    return raw_fm->read_extent_bytes(ext, roff, len);
  };
  sh_cfg.extent_stager = [raw_fm](ports::InodeId dst_ino, std::uint64_t gen, std::uint64_t loff,
                                  std::span<const std::uint8_t> bytes) {
    return raw_fm->stage_extent_bytes(dst_ino, gen, loff, bytes);
  };
  sh_cfg.manifest_block_stager = [raw_fm](const format::ManifestBlockV2& blk, std::uint64_t gen) {
    return raw_fm->stage_and_certify_manifest_block(blk, gen);
  };
  auto sh_res = versioning::MountVersionShadowHook::open(std::move(sh_cfg));
  if (!sh_res) return {nullptr, "MountVersionShadowHook::open failed"};
  impl->shadow_hook = std::move(sh_res.value());
  impl->inode_cache = std::make_shared<ccore::InodeCache>();
  ccore::DispatcherOptions dopts{};
  dopts.auth_enforcer = &impl->auth_enforcer;
  dopts.version_shadow = impl->shadow_hook.get();
  dopts.metadata_port = impl->metadata_sm.get();
  dopts.metrics_and_budget = &impl->metrics_adapter;
  dopts.authority_scope = impl->authority_scope;
  impl->dispatcher = std::make_unique<ccore::Dispatcher>(impl->file_model, impl->inode_cache, std::move(dopts));
  auto base_fuse = ccore::make_libfuse_session(impl->fuse_mount_options);
  impl->fuse_session = std::make_shared<client::io_uring::Session>(
      std::move(base_fuse), impl->uring_plan.capabilities,
      client::io_uring::SessionOptions{impl->config.request_io_uring, impl->passthrough_sel.enabled, 64U, {}});
  impl->low_level_mount = std::make_unique<ccore::LowLevelMount>(
      *impl->dispatcher, impl->fuse_mount_options, impl->fuse_session);
  return {std::unique_ptr<MountAssembly>(new MountAssembly(std::move(impl))), std::string{}};
}
ccore::Error MountAssembly::start_fuse_mount() { return impl_->low_level_mount->start(impl_->config.mountpoint); }
ccore::Error MountAssembly::stop_fuse_mount() noexcept { return impl_->low_level_mount->stop(); }
ccore::MountState MountAssembly::mount_state() const noexcept { return impl_->low_level_mount->state(); }
ccore::Dispatcher& MountAssembly::dispatcher() noexcept { return *impl_->dispatcher; }
ccore::FileModel& MountAssembly::file_model() noexcept { return *impl_->file_model; }
namespace_core::UnifiedMetadataStateMachine& MountAssembly::metadata_sm() noexcept { return *impl_->metadata_sm; }
manifest::ManifestStoreV2& MountAssembly::manifest_store() noexcept { return *impl_->manifest_store; }
snapshot::SnapshotCatalogV2& MountAssembly::snapshot_catalog() noexcept { return *impl_->snapshot_catalog; }
versioning::VersionCatalog& MountAssembly::version_catalog() noexcept { return *impl_->version_catalog; }
gc::proof::UnifiedVersionGcBridgeV2& MountAssembly::gc_bridge() noexcept { return *impl_->gc_bridge; }
namespace_quota::RocksDbQuotaLedgerV2& MountAssembly::quota_ledger() noexcept { return *impl_->quota_ledger; }
versioning::MountVersionShadowHook& MountAssembly::shadow_hook() noexcept { return *impl_->shadow_hook; }
client::security::ClientPosixAuthEnforcer& MountAssembly::auth_enforcer() noexcept { return impl_->auth_enforcer; }
client::locking::SessionLockManager& MountAssembly::lock_manager() noexcept { return *impl_->lock_manager; }
client::statfs::CapacityTracker& MountAssembly::capacity_tracker() noexcept { return *impl_->capacity_tracker; }
MountTransportStatus MountAssembly::transport_status() const {
  MountTransportStatus st{};
  switch (impl_->uring_plan.tier()) {
    case client::io_uring::TransportTier::tier_c_io_uring: st.tier_name = "tier_c_io_uring"; break;
    case client::io_uring::TransportTier::tier_b_passthrough: st.tier_name = "tier_b_passthrough"; break;
    case client::io_uring::TransportTier::tier_a_dev_fuse: st.tier_name = "tier_a_dev_fuse"; break;
  }
  st.tier_reason = impl_->uring_plan.status_reason();
  st.passthrough_status = impl_->fast_path->passthrough_status();
  st.passthrough_enabled = impl_->passthrough_sel.enabled;
  st.io_uring_enabled = impl_->uring_plan.selection.accelerated();
  return st;
}
bool check_cpp_module_reachability(const std::filesystem::path& repo_root,
                                   std::size_t& linked_out, std::size_t& total_out) {
  linked_out = total_out = 0;
  const auto src_dir = repo_root / "src";
  std::error_code ec;
  if (!std::filesystem::is_directory(src_dir, ec)) return false;
  std::map<std::string, std::vector<std::string>> adj;
  std::set<std::string> all_libs;
  std::set<std::string> roots{"hfsd", "daemon_mount_assembly", "hfs",
                              "control_status", "edition_admission_rpc",
                              "community_upgrade_control", "restore_control"};
  for (std::filesystem::recursive_directory_iterator it(src_dir, ec), end; it != end && !ec; it.increment(ec)) {
    if (it->path().filename() != "hfs-module.cmake") continue;
    std::ifstream in(it->path());
    std::string txt((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    for (std::size_t pos = 0; (pos = txt.find("hfs_add_cpp_module(", pos)) != std::string::npos;) {
      const auto close = txt.find(')', pos);
      if (close == std::string::npos) break;
      const std::string_view blk(txt.data() + pos, close - pos);
      pos = close + 1U;
      auto next_tok = [](std::string_view sv, std::string_view kw) -> std::string {
        const auto p = sv.find(kw);
        if (p == std::string_view::npos) return {};
        std::size_t i = p + kw.size();
        while (i < sv.size() && (sv[i] == ' ' || sv[i] == '\t' || sv[i] == '\n' || sv[i] == '\r')) ++i;
        std::size_t j = i;
        while (j < sv.size() && sv[j] != ' ' && sv[j] != '\t' && sv[j] != '\n' && sv[j] != '\r') ++j;
        return std::string(sv.substr(i, j - i));
      };
      const std::string name = next_tok(blk, "NAME"), type = next_tok(blk, "TYPE");
      if (name.empty()) continue;
      if (type == "STATIC_LIBRARY" || type == "INTERFACE_LIBRARY") all_libs.insert(name);
      if (const auto dp = blk.find("MODULE_DEPENDENCIES"); dp != std::string_view::npos) {
        std::size_t i = dp + std::string_view("MODULE_DEPENDENCIES").size();
        while (i < blk.size()) {
          while (i < blk.size() && (blk[i] == ' ' || blk[i] == '\t' || blk[i] == '\n' || blk[i] == '\r')) ++i;
          std::size_t j = i;
          while (j < blk.size() && blk[j] != ' ' && blk[j] != '\t' && blk[j] != '\n' && blk[j] != '\r') ++j;
          const std::string dep(blk.substr(i, j - i));
          i = j;
          if (dep.empty() || dep == "LOCKED_DEPENDENCIES" || dep == "ROOT_RELATIVE" ||
              dep == "SOURCES" || dep == "TYPE" || dep == "NAME") break;
          adj[name].push_back(dep);
        }
      }
    }
  }
  std::set<std::string> visited;
  std::vector<std::string> stack(roots.begin(), roots.end());
  while (!stack.empty()) {
    const std::string cur = std::move(stack.back());
    stack.pop_back();
    if (!visited.insert(cur).second) continue;
    if (const auto it = adj.find(cur); it != adj.end()) {
      for (const auto& d : it->second) stack.push_back(d);
    }
  }
  total_out = all_libs.size();
  for (const auto& lib : all_libs) {
    if (visited.count(lib) != 0U) ++linked_out;
  }
  return total_out > 0 && (linked_out * 100U >= total_out * 95U);
}
int run_full_self_test(std::ostream& out, std::ostream& err) {
  const auto tmp_dir = std::filesystem::temp_directory_path() /
                       ("hfs_plt009_selftest_" + std::to_string(::getpid()));
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
  MountAssemblyConfig mcfg{};
  mcfg.cluster_id = "selftest-cluster";
  mcfg.state_dir = tmp_dir / "mnt";
  auto [mnt, merr] = MountAssembly::create(std::move(mcfg));
  if (!mnt) {
    err << "MountAssembly self-test failed: " << merr << '\n';
    std::filesystem::remove_all(tmp_dir, ec);
    return 1;
  }
  const auto created = mnt->file_model().create(1, "probe.txt", 0644, O_RDWR, 0, 0);
  if (!created) {
    err << "MountAssembly file create failed\n";
    std::filesystem::remove_all(tmp_dir, ec);
    return 1;
  }
  const std::string_view msg = "harnessfs-v2-mount-selftest";
  const auto wres = mnt->file_model().write(
      created.value().token, 0, std::as_bytes(std::span<const char>(msg.data(), msg.size())), false, true);
  if (!wres || !wres.value().published) {
    err << "MountAssembly write publication failed\n";
    std::filesystem::remove_all(tmp_dir, ec);
    return 1;
  }
  (void)mnt->file_model().close(created.value().token);
  const auto sh_root = mnt->shadow_hook().lookup({0, 0, {}}, 1, ".hfs");
  if (!sh_root || !versioning::is_virtual(sh_root.value().ino)) {
    err << "MountVersionShadowHook .hfs bit-63 lookup failed\n";
    std::filesystem::remove_all(tmp_dir, ec);
    return 1;
  }
  const auto ts = mnt->transport_status();
  mnt.reset();
  std::filesystem::remove_all(tmp_dir, ec);
  out << "hfsd Wave-4 mount+versioning self-test (" << ts.tier_name << "): PASSED\n";
  return 0;
}
}  // namespace harnessfs::daemon::mount_assembly
