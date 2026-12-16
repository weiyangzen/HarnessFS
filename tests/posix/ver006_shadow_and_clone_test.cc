#include <harnessfs/client/core/core.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/quota/quota_v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/versioning/shadow_hook.hpp>
#include <harnessfs/versioning/version_catalog.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace ver = harnessfs::versioning;
namespace snap = harnessfs::snapshot;
namespace core = harnessfs::namespace_core;
namespace nsq = harnessfs::namespace_quota;
namespace man = harnessfs::manifest;
namespace fmt = harnessfs::format;
namespace ports = harnessfs::platform::ports;
namespace cluster = harnessfs::platform::cluster;
namespace crypto = harnessfs::platform::crypto;
namespace ccore = harnessfs::client::core;

namespace {

#define REQUIRE(cond)                                                          \
  do {                                                                         \
    if (!(cond)) {                                                             \
      throw std::runtime_error(std::string("REQUIRE failed: ") + #cond +       \
                               " at line " + std::to_string(__LINE__));        \
    }                                                                          \
  } while (false)

ports::Uuid make_uuid(std::uint8_t seed) {
  ports::Uuid u{};
  for (std::size_t i = 0; i < u.size(); ++i) {
    u[i] = static_cast<std::uint8_t>(seed + i);
  }
  return u;
}

std::string hex_of(const ports::Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(64, '0');
  for (std::size_t i = 0; i < 32; ++i) {
    out[2 * i] = kHex[(d[i] >> 4U) & 0x0FU];
    out[2 * i + 1] = kHex[d[i] & 0x0FU];
  }
  return out;
}

std::vector<std::uint8_t> to_u8(std::string_view s) {
  return std::vector<std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(s.data()),
      reinterpret_cast<const std::uint8_t*>(s.data()) + s.size());
}

std::string to_str(std::span<const std::byte> b) {
  return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

std::string to_str_u8(std::span<const std::uint8_t> b) {
  return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

struct CapturedState {
  int err{0};
  bool got_empty{false};
  std::optional<ccore::Inode> entry_inode;
  std::optional<ccore::Inode> attr_inode;
  std::optional<ccore::OpenReply> opened_reply;
  ccore::Bytes read_bytes;
  std::optional<std::size_t> written_count;
  std::optional<std::size_t> copied_count;
  std::optional<ccore::ModelDirectoryPage> dir_page;
};

struct CapturedReply final : ccore::ReplySink {
  explicit CapturedReply(std::shared_ptr<CapturedState> st) : st_(std::move(st)) {}
  std::shared_ptr<CapturedState> st_;

  void error(int number) noexcept override { st_->err = number; }
  void entry(const ccore::Inode& inode) noexcept override { st_->entry_inode = inode; }
  void attributes(const ccore::Inode& inode) noexcept override { st_->attr_inode = inode; }
  void opened(const ccore::OpenReply& r) noexcept override { st_->opened_reply = r; }
  void data(std::span<const std::byte> b) noexcept override {
    st_->read_bytes.assign(b.begin(), b.end());
  }
  void written(std::size_t c) noexcept override { st_->written_count = c; }
  void copied(std::size_t c) noexcept override { st_->copied_count = c; }
  void empty() noexcept override { st_->got_empty = true; }
  std::size_t directory_page(const ccore::ModelDirectoryPage& page,
                             std::size_t /*max_bytes*/,
                             bool /*plus*/) noexcept override {
    st_->dir_page = page;
    return page.entries.size();
  }
};

struct ReplyCall {
  std::shared_ptr<CapturedState> sink;
  ccore::Request req;
};

ReplyCall make_req(std::uint64_t id = 1) {
  auto st = std::make_shared<CapturedState>();
  return ReplyCall{st, ccore::Request{id, std::make_unique<CapturedReply>(st)}};
}

class InMemoryExtentBlobStore {
 public:
  ports::Result<fmt::ManifestExtentV2> stage(
      cluster::InodeId /*dst_ino*/, std::uint64_t data_gen,
      std::uint64_t logical_off, std::span<const std::uint8_t> bytes) {
    const auto cid = crypto::blake3_256(bytes);
    {
      std::lock_guard lock(mu_);
      blobs_[cid].assign(bytes.begin(), bytes.end());
      ++staged_blocks_;
    }
    return ports::Result<fmt::ManifestExtentV2>::success(
        fmt::ManifestExtentV2{cid, data_gen, logical_off, bytes.size(), cid});
  }

  ports::Result<ports::Bytes> read(
      const fmt::ManifestExtentV2& ext, std::uint64_t rel_off,
      std::size_t len) {
    std::lock_guard lock(mu_);
    ++read_calls_;
    bytes_read_ += len;
    const auto it = blobs_.find(ext.content_id);
    if (it == blobs_.end()) {
      return ports::Result<ports::Bytes>::failure(ports::PortErrc::not_found, "missing extent blob");
    }
    if (rel_off + len > it->second.size()) {
      return ports::Result<ports::Bytes>::failure(ports::PortErrc::invalid_argument, "extent read OOB");
    }
    return ports::Result<ports::Bytes>::success(ports::Bytes(
        it->second.begin() + static_cast<std::ptrdiff_t>(rel_off),
        it->second.begin() + static_cast<std::ptrdiff_t>(rel_off + len)));
  }

  void reset_counters() {
    std::lock_guard lock(mu_);
    read_calls_ = 0;
    bytes_read_ = 0;
    staged_blocks_ = 0;
  }

  std::size_t read_calls() const {
    std::lock_guard lock(mu_);
    return read_calls_;
  }
  std::size_t bytes_read() const {
    std::lock_guard lock(mu_);
    return bytes_read_;
  }
  std::size_t staged_blocks() const {
    std::lock_guard lock(mu_);
    return staged_blocks_;
  }

 private:
  mutable std::mutex mu_;
  std::map<ports::Digest256, ports::Bytes> blobs_;
  std::size_t read_calls_{0};
  std::size_t bytes_read_{0};
  std::size_t staged_blocks_{0};
};

// FileModel adapter bridging `client::core::Dispatcher` to
// `UnifiedMetadataStateMachine` + `ManifestStoreV2` + `MountVersionShadowHook`.
class LiveNamespaceFileModel final : public ccore::FileModel {
 public:
  LiveNamespaceFileModel(core::UnifiedMetadataStateMachine* sm,
                         man::ManifestStoreV2* ms,
                         InMemoryExtentBlobStore* blobs,
                         ver::MountVersionShadowHook* shadow)
      : sm_(sm), ms_(ms), blobs_(blobs), shadow_(shadow) {}

  bool inject_synthetic_dot_hfs_in_readdir{false};

  static ccore::Inode to_ccore_inode(const core::InodeRecordV2& r) {
    ccore::Inode out{};
    out.number = r.ino;
    out.generation = std::max<std::uint64_t>(1ULL, r.inode_gen);
    out.data_generation = std::max<std::uint64_t>(1ULL, r.data_generation);
    out.size = r.size_bytes;
    const std::uint32_t ftype =
        (r.kind == core::InodeKindV2::directory)
            ? static_cast<std::uint32_t>(S_IFDIR)
            : static_cast<std::uint32_t>(S_IFREG);
    out.mode = ftype | (r.mode & 07777U);
    out.uid = r.uid;
    out.gid = r.gid;
    out.links = static_cast<std::uint32_t>(r.nlink);
    out.atime_ns = r.mtime_ns;
    out.mtime_ns = r.mtime_ns;
    out.ctime_ns = r.ctime_ns;
    return out;
  }

  ccore::Result<ccore::Inode> lookup(std::uint64_t parent,
                                     std::string_view name) override {
    auto id = sm_->lookup(parent, name);
    if (!id) return ccore::Result<ccore::Inode>::failure(ENOENT);
    return getattr(id.value());
  }

  ccore::Result<ccore::Inode> getattr(std::uint64_t inode) override {
    auto rec = sm_->read_inode(inode);
    if (!rec) return ccore::Result<ccore::Inode>::failure(ENOENT);
    return ccore::Result<ccore::Inode>::success(to_ccore_inode(rec.value()));
  }

  ccore::Result<ccore::ModelOpen> open(std::uint64_t inode,
                                       std::uint64_t /*generation*/,
                                       int /*flags*/) override {
    auto ino = getattr(inode);
    if (!ino) return ccore::Result<ccore::ModelOpen>::failure(ino.error().number);
    std::lock_guard lock(mu_);
    const std::uint64_t tok = next_tok_++;
    tokens_[tok] = inode;
    return ccore::Result<ccore::ModelOpen>::success({tok, ino.value()});
  }

  ccore::Result<ccore::ModelRead> read(std::uint64_t token,
                                       std::uint64_t offset,
                                       std::size_t size) override {
    std::uint64_t ino_id = 0;
    {
      std::lock_guard lock(mu_);
      const auto it = tokens_.find(token);
      if (it == tokens_.end()) return ccore::Result<ccore::ModelRead>::failure(EBADF);
      ino_id = it->second;
    }
    auto rec = sm_->read_inode(ino_id);
    if (!rec) return ccore::Result<ccore::ModelRead>::failure(ENOENT);
    const auto& r = rec.value();
    if (size == 0 || offset >= r.size_bytes) {
      return ccore::Result<ccore::ModelRead>::success({{}, to_ccore_inode(r)});
    }
    const std::size_t clamped =
        static_cast<std::size_t>(std::min<std::uint64_t>(size, r.size_bytes - offset));
    auto data = ms_->read_root(
        r.manifest_root, r.size_bytes, offset, clamped,
        [this](const fmt::ManifestExtentV2& e, std::uint64_t rel, std::size_t len) {
          return blobs_->read(e, rel, len);
        });
    if (!data) return ccore::Result<ccore::ModelRead>::failure(EIO);
    ccore::Bytes out(data.value().size());
    if (!out.empty()) {
      std::memcpy(out.data(), data.value().data(), out.size());
    }
    return ccore::Result<ccore::ModelRead>::success({std::move(out), to_ccore_inode(r)});
  }

  ccore::Result<ccore::ModelWrite> write(
      std::uint64_t, std::uint64_t, std::span<const std::byte>, bool, bool) override {
    return ccore::Result<ccore::ModelWrite>::failure(EOPNOTSUPP);
  }

  ccore::Result<ccore::Inode> flush(std::uint64_t token, bool) override {
    std::lock_guard lock(mu_);
    const auto it = tokens_.find(token);
    if (it == tokens_.end()) return ccore::Result<ccore::Inode>::failure(EBADF);
    auto rec = sm_->read_inode(it->second);
    if (!rec) return ccore::Result<ccore::Inode>::failure(ENOENT);
    return ccore::Result<ccore::Inode>::success(to_ccore_inode(rec.value()));
  }

  ccore::Result<ccore::Inode> close(std::uint64_t token) override {
    std::uint64_t ino = 0;
    {
      std::lock_guard lock(mu_);
      const auto it = tokens_.find(token);
      if (it == tokens_.end()) return ccore::Result<ccore::Inode>::failure(EBADF);
      ino = it->second;
      tokens_.erase(it);
    }
    return getattr(ino);
  }

  ccore::Result<ccore::Inode> unlink(std::uint64_t parent,
                                     std::string_view name) override {
    if (shadow_ != nullptr && !shadow_->reject_mutation_if_virtual(parent, name)) {
      return ccore::Result<ccore::Inode>::failure(EROFS);
    }
    const auto seq = sm_->super_state().last_applied_index + 1ULL;
    auto target = sm_->lookup(parent, name);
    if (!target) return ccore::Result<ccore::Inode>::failure(ENOENT);
    auto st = sm_->unlink_node(parent, name, std::nullopt, seq);
    if (!st) return ccore::Result<ccore::Inode>::failure(EIO);
    ccore::Inode ghost{};
    ghost.number = target.value();
    ghost.links = 0;
    return ccore::Result<ccore::Inode>::success(ghost);
  }

  ccore::Result<ccore::Inode> rename(std::uint64_t old_parent,
                                     std::string_view old_name,
                                     std::uint64_t new_parent,
                                     std::string_view new_name,
                                     unsigned /*flags*/) override {
    if (shadow_ != nullptr) {
      auto st = shadow_->rename(old_parent, old_name, new_parent, new_name);
      if (!st && st.error().code == cluster::ClusterErrc::read_only_fs) {
        return ccore::Result<ccore::Inode>::failure(EROFS);
      }
    }
    return ccore::Result<ccore::Inode>::failure(EOPNOTSUPP);
  }

  ccore::Result<ccore::ModelDirectory> directory(std::uint64_t inode) override {
    auto rec = sm_->read_inode(inode);
    if (!rec) return ccore::Result<ccore::ModelDirectory>::failure(ENOENT);
    if (rec.value().kind != core::InodeKindV2::directory) {
      return ccore::Result<ccore::ModelDirectory>::failure(ENOTDIR);
    }
    auto list = sm_->readdir(inode);
    if (!list) return ccore::Result<ccore::ModelDirectory>::failure(EIO);
    ccore::ModelDirectory dir{};
    dir.parent = inode;
    dir.generation = 1ULL;
    if (inject_synthetic_dot_hfs_in_readdir) {
      ccore::Inode fake_hfs{};
      fake_hfs.number = cluster::kVirtualInodeBit | 99ULL;
      fake_hfs.generation = 1;
      fake_hfs.mode = S_IFDIR | 0555U;
      dir.entries.push_back({".hfs", fake_hfs, 0});
    }
    for (const auto& e : list.value()) {
      auto child = getattr(e.exposed_ino);
      if (!child) continue;
      dir.entries.push_back({e.name, child.value(), 0});
    }
    return ccore::Result<ccore::ModelDirectory>::success(std::move(dir));
  }

 private:
  core::UnifiedMetadataStateMachine* sm_;
  man::ManifestStoreV2* ms_;
  InMemoryExtentBlobStore* blobs_;
  ver::MountVersionShadowHook* shadow_;
  std::mutex mu_;
  std::uint64_t next_tok_{1};
  std::unordered_map<std::uint64_t, std::uint64_t> tokens_;
};

struct HarnessMount {
  std::filesystem::path tmp_dir;
  ports::Uuid cluster_id{};
  ports::Uuid session_id{};
  std::shared_ptr<core::KvEngine9Cf> kv;
  std::shared_ptr<core::UnifiedMetadataStateMachine> sm;
  std::unique_ptr<snap::SnapshotCatalogV2> snap_cat;
  std::unique_ptr<ver::VersionCatalog> ver_cat;
  std::unique_ptr<man::ManifestStoreV2> manifest_store;
  std::shared_ptr<nsq::RocksDbQuotaLedgerV2> quota_ledger;
  InMemoryExtentBlobStore blobs;
  std::vector<man::ReplicaTarget> placement;
  std::shared_ptr<ver::MountVersionShadowHook> hook;
  std::shared_ptr<LiveNamespaceFileModel> model;
  std::shared_ptr<ccore::InodeCache> cache;
  std::unique_ptr<ccore::Dispatcher> dispatcher;
  std::uint64_t next_req_seq{100};
  std::uint64_t next_seal_seq{1};

  static std::unique_ptr<HarnessMount> create(
      std::string_view tag,
      std::size_t max_virtual_nodes = ver::kDefaultMaxVirtualShadowNodes,
      std::uint64_t payload_mask = (1ULL << 63) - 1ULL) {
    auto m = std::make_unique<HarnessMount>();
    m->tmp_dir = std::filesystem::temp_directory_path() /
                 ("hfs_ver006_" + std::string(tag) + "_" +
                  std::to_string(static_cast<unsigned long>(::getpid())));
    std::error_code ec;
    std::filesystem::remove_all(m->tmp_dir, ec);
    std::filesystem::create_directories(m->tmp_dir);

    m->cluster_id = make_uuid(0x11);
    m->session_id = make_uuid(0x33);
    m->kv = core::KvEngine9Cf::open_in_memory();
    REQUIRE(m->kv != nullptr);

    ports::AuthorityScope scope{};
    scope.cluster_uuid = m->cluster_id;
    scope.authority_epoch = 1;
    auto sm_res = core::UnifiedMetadataStateMachine::open(
        m->kv, scope, fmt::kBaseV11Feature | fmt::kFileVersionControlFeature);
    REQUIRE(sm_res.has_value());
    m->sm = sm_res.value();

    m->snap_cat = std::make_unique<snap::SnapshotCatalogV2>();
    m->snap_cat->register_handlers(*m->sm);
    m->sm->set_snapshot_resolver(m->snap_cat.get());

    ver::VersionCatalogConfig vcfg{};
    vcfg.cluster_uuid = m->cluster_id;
    vcfg.snapshot_catalog = m->snap_cat.get();
    m->ver_cat = std::make_unique<ver::VersionCatalog>(vcfg);
    m->ver_cat->register_handlers(*m->sm);
    m->sm->set_lifecycle_observer(m->ver_cat.get());

    m->placement = {
        {make_uuid(0x41), make_uuid(0x51)},
        {make_uuid(0x44), make_uuid(0x54)},
    };
    man::ManifestStoreV2Config mcfg{};
    mcfg.cluster_uuid = m->cluster_id;
    mcfg.layout_epoch = 1;
    mcfg.eligible_targets = m->placement;
    mcfg.storage_dir = m->tmp_dir / "manifests";
    auto ms_res = man::ManifestStoreV2::open(mcfg);
    REQUIRE(ms_res.has_value());
    m->manifest_store = std::move(ms_res).value();
    m->sm->set_manifest_reader_delegate(m->manifest_store.get());

    nsq::RocksDbQuotaLedgerV2Config qcfg{};
    qcfg.kv = m->kv;
    qcfg.state_machine = m->sm.get();
    qcfg.manifest_store = m->manifest_store.get();
    qcfg.version_catalog = m->ver_cat.get();
    qcfg.snapshot_catalog = m->snap_cat.get();
    auto ql_res = nsq::RocksDbQuotaLedgerV2::open(qcfg);
    REQUIRE(ql_res.has_value());
    m->quota_ledger = ql_res.value();
    REQUIRE(m->quota_ledger->set_quota_limits(
                1, nsq::QuotaLimits{50ULL * (1ULL << 30), 50ULL * (1ULL << 30)})
                .has_value());

    ver::VersionShadowHookConfig hcfg{};
    hcfg.state_machine = m->sm.get();
    hcfg.version_catalog = m->ver_cat.get();
    hcfg.snapshot_catalog = m->snap_cat.get();
    hcfg.manifest_store = m->manifest_store.get();
    hcfg.quota_ledger = m->quota_ledger.get();
    hcfg.authority_scope = scope;
    hcfg.session_id = m->session_id;
    hcfg.mount_root_ino = 1;
    hcfg.default_quota_dir_ino = 1;
    hcfg.max_virtual_nodes = max_virtual_nodes;
    hcfg.virtual_inode_payload_mask = payload_mask;
    hcfg.placement_targets = m->placement;
    hcfg.layout_epoch = 1;
    hcfg.extent_reader = [raw = &m->blobs](const fmt::ManifestExtentV2& e,
                                           std::uint64_t rel, std::size_t len) {
      return raw->read(e, rel, len);
    };
    hcfg.extent_stager = [raw = &m->blobs](cluster::InodeId dst,
                                           std::uint64_t gen,
                                           std::uint64_t off,
                                           std::span<const std::uint8_t> b) {
      return raw->stage(dst, gen, off, b);
    };
    auto hres = ver::MountVersionShadowHook::open(std::move(hcfg));
    REQUIRE(hres.has_value());
    m->hook = hres.value();

    m->model = std::make_shared<LiveNamespaceFileModel>(
        m->sm.get(), m->manifest_store.get(), &m->blobs, m->hook.get());
    m->cache = std::make_shared<ccore::InodeCache>();
    ccore::DispatcherOptions dopts{};
    dopts.version_shadow = m->hook.get();
    m->dispatcher = std::make_unique<ccore::Dispatcher>(m->model, m->cache, dopts);
    return m;
  }

  ~HarnessMount() {
    dispatcher.reset();
    hook.reset();
    manifest_store.reset();
    std::error_code ec;
    if (!tmp_dir.empty()) std::filesystem::remove_all(tmp_dir, ec);
  }

  ports::Bytes apply_hfsc(fmt::RaftCommandKindV2 op, ports::Bytes body) {
    const auto super = sm->super_state();
    ports::MetadataApplyRequest req{};
    req.raft_index = super.last_applied_index + 1ULL;
    req.term = 1;
    req.scope.cluster_uuid = cluster_id;
    req.scope.authority_epoch = 1;
    req.command.version = fmt::kRaftCommandV2Version;
    req.command.cluster_uuid = cluster_id;
    req.command.client_uuid = session_id;
    req.command.session_epoch = 1;
    req.command.request_sequence = next_req_seq++;
    req.command.opcode = static_cast<std::uint16_t>(op);
    req.command.required_features =
        fmt::kBaseV11Feature | fmt::kFileVersionControlFeature;
    req.command.body = std::move(body);
    auto res = sm->apply_committed(req);
    REQUIRE(res.has_value());
    return std::move(res.value().response_payload);
  }

  ports::Digest256 stage_and_protect_block(const fmt::ManifestBlockV2& blk,
                                           std::uint64_t data_gen) {
    auto st = manifest_store->stage_block(blk, data_gen, placement, 1000);
    REQUIRE(st.has_value());
    const auto bs = manifest_store->block_state(st.value(), data_gen, placement);
    REQUIRE(bs.has_value());
    for (std::size_t i = 0; i < bs->targets.size(); ++i) {
      fmt::DurableReceiptV2 r{};
      r.cluster_uuid = cluster_id;
      r.object_id = bs->object_id;
      r.data_generation = bs->data_generation;
      r.extent_index = bs->extent_index;
      r.layout_epoch = 1;
      r.storage_node_uuid = bs->targets[i].storage_node_uuid;
      r.device_uuid = bs->targets[i].device_uuid;
      r.shard_index = static_cast<std::uint8_t>(i);
      r.k = 1;
      r.m = 1;
      r.payload_length = bs->payload_length;
      r.payload_blake3 = bs->payload_blake3;
      r.seal_sequence = next_seal_seq++;
      r.signer_key_epoch = 1;
      r.ed25519_sig[0] = 0x5AU;
      auto rec_ok = manifest_store->record_receipt_v2(r, placement);
      REQUIRE(rec_ok.has_value() && rec_ok.value());
    }
    REQUIRE(manifest_store->fully_protected(st.value(), data_gen, placement));
    return st.value();
  }

  ports::Digest256 commit_file_extents(
      cluster::InodeId ino, std::uint64_t logical_size,
      const std::vector<fmt::ManifestExtentV2>& extents,
      bool is_auto_version = false, std::uint64_t created_ns = 1000) {
    auto irec = sm->read_inode(ino);
    REQUIRE(irec.has_value());
    const std::uint64_t next_gen =
        cluster::is_all_zero(irec.value().head_version_id)
            ? std::max<std::uint64_t>(1ULL, irec.value().data_generation)
            : (irec.value().data_generation + 1ULL);
    auto leaf = man::make_hfmb_v2_leaf(0, logical_size, extents);
    REQUIRE(leaf.has_value());
    const auto root_id = stage_and_protect_block(leaf.value(), next_gen);

    const auto resp = apply_hfsc(
        fmt::RaftCommandKindV2::commit_version,
        ver::VersionCatalog::encode_commit_body(
            {ino, irec.value().data_generation, root_id, logical_size, root_id,
             created_ns, irec.value().uid, irec.value().gid, irec.value().mode,
             0, is_auto_version}));
    REQUIRE(resp.size() == 32);
    ports::Digest256 vid{};
    std::copy_n(resp.begin(), 32, vid.begin());

    const std::uint64_t exp_mgen =
        manifest_store->inode_head(ino).has_value()
            ? manifest_store->inode_head(ino)->data_generation
            : 0ULL;
    const std::uint64_t new_mgen = std::max<std::uint64_t>(next_gen, exp_mgen + 1ULL);
    auto mc = manifest_store->commit_inode(ino, exp_mgen, new_mgen, root_id,
                                           logical_size, vid);
    REQUIRE(mc.has_value());

    std::vector<nsq::QuotaExtentDescriptorV2> qexts;
    for (const auto& e : extents) {
      qexts.push_back({e.content_id, e.object_generation, e.logical_length});
    }
    REQUIRE(quota_ledger->charge_inode_extents(1, ino, logical_size, qexts).has_value());
    return vid;
  }

  ports::Digest256 commit_file_bytes(cluster::InodeId ino, std::string_view payload,
                                     bool is_auto = false,
                                     std::uint64_t created_ns = 1000) {
    auto irec = sm->read_inode(ino);
    REQUIRE(irec.has_value());
    const std::uint64_t next_gen =
        cluster::is_all_zero(irec.value().head_version_id)
            ? std::max<std::uint64_t>(1ULL, irec.value().data_generation)
            : (irec.value().data_generation + 1ULL);
    std::vector<fmt::ManifestExtentV2> exts;
    if (!payload.empty()) {
      const auto bytes = to_u8(payload);
      auto st = blobs.stage(ino, next_gen, 0, bytes);
      REQUIRE(st.has_value());
      exts.push_back(st.value());
    }
    return commit_file_extents(ino, payload.size(), exts, is_auto, created_ns);
  }

  std::size_t count_cf_overlays_entries() const {
    std::size_t count = 0;
    auto st = kv->scan_prefix(
        core::CfId::cf_overlays, {},
        [&](std::span<const std::byte>, std::span<const std::byte>) {
          ++count;
          return true;
        });
    REQUIRE(st.ok());
    return count;
  }

  ccore::Inode fuse_lookup(std::uint64_t parent, std::string_view name,
                           int* err_out = nullptr) {
    auto c = make_req();
    dispatcher->lookup(std::move(c.req), parent, name);
    if (err_out) *err_out = c.sink->err;
    if (c.sink->err != 0) return {};
    REQUIRE(c.sink->entry_inode.has_value());
    return *c.sink->entry_inode;
  }

  std::vector<ccore::ModelDirectory::Entry> fuse_readdir(std::uint64_t dir_ino,
                                                         bool plus = false) {
    auto o = make_req();
    dispatcher->opendir(std::move(o.req), dir_ino);
    REQUIRE(o.sink->err == 0 && o.sink->opened_reply.has_value());
    const std::uint64_t dh = o.sink->opened_reply->handle;

    auto r = make_req();
    if (plus) {
      dispatcher->readdirplus(std::move(r.req), dir_ino, 0, 65536, dh);
    } else {
      dispatcher->readdir(std::move(r.req), dir_ino, 0, 65536, dh);
    }
    REQUIRE(r.sink->err == 0 && r.sink->dir_page.has_value());
    auto entries = r.sink->dir_page->entries;

    auto rel = make_req();
    dispatcher->releasedir(std::move(rel.req), dir_ino, dh);
    REQUIRE(rel.sink->err == 0);
    return entries;
  }

  std::string fuse_read_all(std::uint64_t ino, std::size_t max_bytes = 262144) {
    auto o = make_req();
    dispatcher->open(std::move(o.req), ino, O_RDONLY);
    REQUIRE(o.sink->err == 0 && o.sink->opened_reply.has_value());
    const std::uint64_t fh = o.sink->opened_reply->handle;

    auto r = make_req();
    dispatcher->read(std::move(r.req), ino, fh, 0, max_bytes);
    REQUIRE(r.sink->err == 0);
    std::string out = to_str(r.sink->read_bytes);

    auto rel = make_req();
    dispatcher->release(std::move(rel.req), ino, fh);
    REQUIRE(rel.sink->err == 0);
    return out;
  }
};

void test_three_predicate_inode_partition() {
  constexpr std::uint64_t kBit62 = 1ULL << 62;
  constexpr std::uint64_t kBit63 = 1ULL << 63;
  constexpr std::uint64_t kMax = std::numeric_limits<std::uint64_t>::max();

  REQUIRE(!ver::is_canonical(0) && !ver::is_overlay_exposed(0) && !ver::is_virtual(0));
  REQUIRE(ver::classify_inode_partition(0) == ver::InodePartitionKind::invalid);

  const std::array<std::uint64_t, 9> samples{
      1ULL, 2ULL, kBit62 - 1ULL, kBit62, kBit62 + 42ULL,
      kBit63 - 1ULL, kBit63, kBit63 + 99ULL, kMax};
  for (std::uint64_t ino : samples) {
    const int count = static_cast<int>(ver::is_canonical(ino)) +
                      static_cast<int>(ver::is_overlay_exposed(ino)) +
                      static_cast<int>(ver::is_virtual(ino));
    REQUIRE(count == 1);
  }

  REQUIRE(ver::is_canonical(1ULL) && ver::is_canonical(kBit62 - 1ULL));
  REQUIRE(!ver::is_canonical(kBit62) && !ver::is_canonical(kBit63));
  REQUIRE(ver::is_overlay_exposed(kBit62) && ver::is_overlay_exposed(kBit63 - 1ULL));
  REQUIRE(!ver::is_overlay_exposed(kBit62 - 1ULL) && !ver::is_overlay_exposed(kBit63));
  REQUIRE(ver::is_virtual(kBit63) && ver::is_virtual(kMax));
  REQUIRE(ver::classify_inode_partition(kBit63) == ver::InodePartitionKind::virtual_shadow);
}

void test_dispatcher_shadow_views_zero_overlay_writes_and_erofs() {
  auto m = HarnessMount::create("shadow_views");

  auto work_dir = m->sm->create_node(1, "work", core::InodeKindV2::directory,
                                     0755, 1000, 1000, 2);
  REQUIRE(work_dir.has_value());
  const std::uint64_t work_ino = work_dir.value().ino;

  // Enable archive_on_unlink on `/work` so unlinked files appear in `.hfs/deleted/`.
  ver::VersionRetentionPolicy pol{};
  pol.mode = ver::RetentionMode::manual;
  pol.archive_on_unlink = true;
  pol.inheritable = true;
  pol.policy_id = ver::compute_retention_policy_id(pol);
  (void)m->apply_hfsc(fmt::RaftCommandKindV2::set_version_policy,
                      ver::VersionCatalog::encode_set_policy_body({work_ino, pol}));

  auto app = m->sm->create_node(
      work_ino, "app.cc", core::InodeKindV2::regular, 0644, 1000, 1000,
      m->sm->super_state().last_applied_index + 1ULL);
  REQUIRE(app.has_value());
  const std::uint64_t app_ino = app.value().ino;

  const std::string v1_src = "int main() { return 1; }\n";
  const auto vid1 = m->commit_file_bytes(app_ino, v1_src, false, 10'000);

  // Create immutable tag `v1.0` and branch `stable` pointing to `vid1`.
  (void)m->apply_hfsc(
      fmt::RaftCommandKindV2::set_version_ref,
      ver::VersionCatalog::encode_set_ref_body(
          {ver::VersionRefKind::tag, false, app_ino, vid1, {}, 11'000, "v1.0"}));
  (void)m->apply_hfsc(
      fmt::RaftCommandKindV2::set_version_ref,
      ver::VersionCatalog::encode_set_ref_body(
          {ver::VersionRefKind::branch, false, app_ino, vid1, {}, 11'500, "stable"}));

  // Take mount snapshot `snap-v1` capturing V1 of `/work/app.cc`.
  const std::uint64_t snap_seq = m->sm->super_state().last_applied_index;
  (void)m->apply_hfsc(
      fmt::RaftCommandKindV2::snapshot_create,
      snap::SnapshotCatalogV2::encode_create_body({snap_seq, 12'000, "snap-v1"}));

  // Overwrite live `/work/app.cc` with V2.
  const std::string v2_src = "int main() { return 222; }\n";
  const auto vid2 = m->commit_file_bytes(app_ino, v2_src, false, 20'000);
  REQUIRE(vid2 != vid1);

  // Create and unlink `/work/obsolete.txt` post-snapshot to populate `.hfs/deleted/`.
  auto obs = m->sm->create_node(
      work_ino, "obsolete.txt", core::InodeKindV2::regular, 0640, 1000, 1000,
      m->sm->super_state().last_applied_index + 1ULL);
  REQUIRE(obs.has_value());
  (void)m->commit_file_bytes(obs.value().ino, "archived-secret-payload", false, 25'000);
  const std::uint64_t unlink_seq = m->sm->super_state().last_applied_index + 1ULL;
  REQUIRE(m->sm->unlink_node(work_ino, "obsolete.txt", std::nullopt, unlink_seq).has_value());

  // 1. Normal readdir & readdirplus on `/` and `/work` MUST omit `.hfs/` (even
  // if underlying directory source emits `.hfs`).
  m->model->inject_synthetic_dot_hfs_in_readdir = true;
  for (bool plus : {false, true}) {
    for (std::uint64_t d : {std::uint64_t{1}, work_ino}) {
      const auto entries = m->fuse_readdir(d, plus);
      for (const auto& e : entries) {
        REQUIRE(e.name != ".hfs");
      }
    }
  }
  m->model->inject_synthetic_dot_hfs_in_readdir = false;

  // Live `/work/app.cc` returns V2.
  REQUIRE(m->fuse_read_all(app_ino) == v2_src);

  // Record `cf_overlays` state BEFORE virtual `.hfs/` traversal (`V21-GRILL-R2-38`).
  const std::size_t overlays_before = m->count_cf_overlays_entries();
  REQUIRE(overlays_before == 0);

  // 2. Explicit lookup(".hfs") on `/work`:
  const auto work_hfs = m->fuse_lookup(work_ino, ".hfs");
  REQUIRE(ver::is_virtual(work_hfs.number) && work_hfs.number >= (1ULL << 63));
  REQUIRE(S_ISDIR(work_hfs.mode));

  const auto work_hfs_entries = m->fuse_readdir(work_hfs.number);
  REQUIRE(work_hfs_entries.size() == 2);  // `versions`, `deleted` (no `snapshots` below root)
  for (const auto& e : work_hfs_entries) {
    REQUIRE(ver::is_virtual(e.inode.number));
    REQUIRE(e.name == "versions" || e.name == "deleted");
  }

  // `/work/.hfs/versions/app.cc/{HEAD, v1, @v1, v2, <vid1>, tags/v1.0, branches/stable}`
  const auto ver_dir = m->fuse_lookup(work_hfs.number, "versions");
  const auto app_vdir = m->fuse_lookup(ver_dir.number, "app.cc");
  REQUIRE(ver::is_virtual(ver_dir.number) && ver::is_virtual(app_vdir.number));
  const auto app_ventries = m->fuse_readdir(app_vdir.number, true);
  REQUIRE(!app_ventries.empty());
  for (const auto& e : app_ventries) REQUIRE(ver::is_virtual(e.inode.number));

  const auto v1_node = m->fuse_lookup(app_vdir.number, "v1");
  const auto at_v1_node = m->fuse_lookup(app_vdir.number, "@v1");
  const auto hex_v1_node = m->fuse_lookup(app_vdir.number, hex_of(vid1));
  const auto head_node = m->fuse_lookup(app_vdir.number, "HEAD");
  const auto tags_dir = m->fuse_lookup(app_vdir.number, "tags");
  const auto tag_v1 = m->fuse_lookup(tags_dir.number, "v1.0");
  const auto branches_dir = m->fuse_lookup(app_vdir.number, "branches");
  const auto branch_v1 = m->fuse_lookup(branches_dir.number, "stable");

  for (std::uint64_t vino :
       {v1_node.number, at_v1_node.number, hex_v1_node.number, head_node.number,
        tags_dir.number, tag_v1.number, branches_dir.number, branch_v1.number}) {
    REQUIRE(ver::is_virtual(vino) && !ver::is_canonical(vino) &&
            !ver::is_overlay_exposed(vino));
  }

  // Verify `0` `cf_overlays` writes across all virtual lookups & readdirs!
  REQUIRE(m->count_cf_overlays_entries() == overlays_before);

  REQUIRE(m->fuse_read_all(v1_node.number) == v1_src);
  REQUIRE(m->fuse_read_all(at_v1_node.number) == v1_src);
  REQUIRE(m->fuse_read_all(hex_v1_node.number) == v1_src);
  REQUIRE(m->fuse_read_all(tag_v1.number) == v1_src);
  REQUIRE(m->fuse_read_all(branch_v1.number) == v1_src);
  REQUIRE(m->fuse_read_all(head_node.number) == v2_src);

  // 3. `/work/.hfs/deleted/obsolete.txt@<unlink_seq>`:
  const auto del_dir = m->fuse_lookup(work_hfs.number, "deleted");
  const auto del_entries = m->fuse_readdir(del_dir.number);
  REQUIRE(del_entries.size() == 1);
  const std::string expected_del_name = "obsolete.txt@" + std::to_string(unlink_seq);
  REQUIRE(del_entries[0].name == expected_del_name);
  const auto del_file = m->fuse_lookup(del_dir.number, expected_del_name);
  REQUIRE(ver::is_virtual(del_file.number));
  REQUIRE(m->fuse_read_all(del_file.number) == "archived-secret-payload");

  // 4. `<mount>/.hfs/snapshots/snap-v1/work/app.cc`:
  const auto root_hfs = m->fuse_lookup(1, ".hfs");
  const auto snaps_root = m->fuse_lookup(root_hfs.number, "snapshots");
  const auto snaps_list = m->fuse_readdir(snaps_root.number);
  REQUIRE(snaps_list.size() == 1 && snaps_list[0].name == "snap-v1");
  const auto snap_v1_root = m->fuse_lookup(snaps_root.number, "snap-v1");
  const auto snap_work = m->fuse_lookup(snap_v1_root.number, "work");
  const auto snap_work_entries = m->fuse_readdir(snap_work.number);
  REQUIRE(snap_work_entries.size() == 1 && snap_work_entries[0].name == "app.cc");
  int snap_obs_err = 0;
  (void)m->fuse_lookup(snap_work.number, "obsolete.txt", &snap_obs_err);
  REQUIRE(snap_obs_err == ENOENT);
  const auto snap_app = m->fuse_lookup(snap_work.number, "app.cc");
  REQUIRE(ver::is_virtual(snap_app.number));
  REQUIRE(m->fuse_read_all(snap_app.number) == v1_src);

  // Still `0` `cf_overlays` writes!
  REQUIRE(m->count_cf_overlays_entries() == 0);

  // 5. All write/mutation attempts on bit-63 virtual inodes fail with `EROFS`:
  {
    auto ow = make_req();
    m->dispatcher->open(std::move(ow.req), v1_node.number, O_WRONLY);
    REQUIRE(ow.sink->err == EROFS);

    auto orw = make_req();
    m->dispatcher->open(std::move(orw.req), v1_node.number, O_RDWR);
    REQUIRE(orw.sink->err == EROFS);

    auto oro = make_req();
    m->dispatcher->open(std::move(oro.req), v1_node.number, O_RDONLY);
    REQUIRE(oro.sink->err == 0 && oro.sink->opened_reply.has_value());
    const std::uint64_t fh = oro.sink->opened_reply->handle;

    const std::array<std::byte, 4> payload{std::byte{'x'}, std::byte{'y'},
                                           std::byte{'z'}, std::byte{'\n'}};
    auto wr = make_req();
    m->dispatcher->write(std::move(wr.req), v1_node.number, fh, 0, payload);
    REQUIRE(wr.sink->err == EROFS);

    ccore::ModelSetattr sa{};
    sa.fields = ccore::ModelSetattr::mode;
    sa.values.mode = 0777;
    auto st_fh = make_req();
    m->dispatcher->setattr(std::move(st_fh.req), v1_node.number, sa, fh);
    REQUIRE(st_fh.sink->err == EROFS);

    auto st_ino = make_req();
    m->dispatcher->setattr(std::move(st_ino.req), v1_node.number, sa, 0);
    REQUIRE(st_ino.sink->err == EROFS);

    auto tr = make_req();
    m->dispatcher->truncate(std::move(tr.req), v1_node.number, 0, fh);
    REQUIRE(tr.sink->err == EROFS);

    auto ul1 = make_req();
    m->dispatcher->unlink(std::move(ul1.req), app_vdir.number, "v1");
    REQUIRE(ul1.sink->err == EROFS);

    auto ul2 = make_req();
    m->dispatcher->unlink(std::move(ul2.req), work_ino, ".hfs");
    REQUIRE(ul2.sink->err == EROFS);

    auto rn1 = make_req();
    m->dispatcher->rename(std::move(rn1.req), app_vdir.number, "v1", work_ino, "x", 0);
    REQUIRE(rn1.sink->err == EROFS);

    auto rn2 = make_req();
    m->dispatcher->rename(std::move(rn2.req), work_ino, "app.cc", app_vdir.number, "x", 0);
    REQUIRE(rn2.sink->err == EROFS);

    cluster::CallerIdentity root_caller{0, 0, {}};
    auto fc = make_req();
    m->dispatcher->ficlone(std::move(fc.req), app_ino, v1_node.number, root_caller);
    REQUIRE(fc.sink->err == EROFS);

    auto cfr = make_req();
    m->dispatcher->copy_file_range(
        std::move(cfr.req), {app_ino, 0, 0, v1_node.number, 0, 0, 8, 0}, root_caller);
    REQUIRE(cfr.sink->err == EROFS);

    auto rel = make_req();
    m->dispatcher->release(std::move(rel.req), v1_node.number, fh);
    REQUIRE(rel.sink->err == 0);
  }
}

void test_durable_open_version_pin_blocks_prune_until_release() {
  auto m = HarnessMount::create("open_pin_prune");

  auto f = m->sm->create_node(1, "pinned.log", core::InodeKindV2::regular,
                              0644, 0, 0, 2);
  REQUIRE(f.has_value());
  const std::uint64_t ino = f.value().ino;

  ver::VersionRetentionPolicy pol{};
  pol.mode = ver::RetentionMode::full_auto;
  pol.max_versions = 1;
  pol.min_interval_ms = 0;
  pol.policy_id = ver::compute_retention_policy_id(pol);
  (void)m->apply_hfsc(fmt::RaftCommandKindV2::set_version_policy,
                      ver::VersionCatalog::encode_set_policy_body({ino, pol}));

  const auto vid1 = m->commit_file_bytes(ino, "version-one-durable", true, 100'000);
  const auto vid2 = m->commit_file_bytes(ino, "version-two-ephemeral", true, 200'000);
  const auto vid3 = m->commit_file_bytes(ino, "version-three-head", true, 300'000);

  const auto hfs = m->fuse_lookup(1, ".hfs");
  const auto vdir = m->fuse_lookup(hfs.number, "versions");
  const auto fdir = m->fuse_lookup(vdir.number, "pinned.log");
  const auto v1_virtual = m->fuse_lookup(fdir.number, "v1");

  // Open `v1`: durable `OpenVersionPin` MUST exist in `cf_open_pins` BEFORE
  // `open()` returns (`V21-GRILL-R2-33`).
  auto o = make_req();
  m->dispatcher->open(std::move(o.req), v1_virtual.number, O_RDONLY);
  REQUIRE(o.sink->err == 0 && o.sink->opened_reply.has_value());
  const std::uint64_t fh = o.sink->opened_reply->handle;

  auto pins_while_open = m->ver_cat->list_open_version_pins(*m->kv, ino);
  REQUIRE(pins_while_open.has_value() && pins_while_open.value().size() == 1);
  REQUIRE(pins_while_open.value()[0].pin_id != 0);
  REQUIRE(pins_while_open.value()[0].version_id == vid1);

  // Prune with `max_versions = 1`: V2 is pruned, V3 (HEAD) and V1 (pinned!) survive!
  (void)m->apply_hfsc(
      fmt::RaftCommandKindV2::prune_versions,
      ver::VersionCatalog::encode_prune_body(
          {ino, 900'000, m->sm->super_state().last_applied_index, 16}));

  auto v1_still = m->ver_cat->get_version(*m->kv, ino, vid1);
  auto v2_gone = m->ver_cat->get_version(*m->kv, ino, vid2);
  auto v3_head = m->ver_cat->get_version(*m->kv, ino, vid3);
  REQUIRE(v1_still.has_value() && v1_still.value().has_value());
  REQUIRE(v2_gone.has_value() && !v2_gone.value().has_value());
  REQUIRE(v3_head.has_value() && v3_head.value().has_value());

  // Reading through the open handle returns V1 intact.
  auto rd = make_req();
  m->dispatcher->read(std::move(rd.req), v1_virtual.number, fh, 0, 4096);
  REQUIRE(rd.sink->err == 0 && to_str(rd.sink->read_bytes) == "version-one-durable");

  // Release handle -> durable pin is removed -> subsequent prune reclaims V1!
  auto rel = make_req();
  m->dispatcher->release(std::move(rel.req), v1_virtual.number, fh);
  REQUIRE(rel.sink->err == 0);

  auto pins_after_close = m->ver_cat->list_open_version_pins(*m->kv, ino);
  REQUIRE(pins_after_close.has_value() && pins_after_close.value().empty());

  (void)m->apply_hfsc(
      fmt::RaftCommandKindV2::prune_versions,
      ver::VersionCatalog::encode_prune_body(
          {ino, 1'000'000, m->sm->super_state().last_applied_index, 16}));
  auto v1_pruned = m->ver_cat->get_version(*m->kv, ino, vid1);
  REQUIRE(v1_pruned.has_value() && !v1_pruned.value().has_value());
}

void test_bounded_virtual_table_eviction_collision_and_generation_fencing() {
  // Capacity = 8 virtual nodes, 4-bit payload mask (15 non-zero bit-63 slots)
  // to deterministically exercise collision probing AND LRU eviction.
  auto m = HarnessMount::create("bounded_table", /*max_virtual_nodes=*/8,
                                /*payload_mask=*/0xFULL);
  cluster::CallerIdentity caller{0, 0, {}};

  std::vector<std::uint64_t> real_inos;
  for (int i = 0; i < 20; ++i) {
    const std::string nm = "item_" + std::to_string(i) + ".txt";
    auto f = m->sm->create_node(
        1, nm, core::InodeKindV2::regular, 0644, 0, 0,
        m->sm->super_state().last_applied_index + 1ULL);
    REQUIRE(f.has_value());
    (void)m->commit_file_bytes(f.value().ino, "payload-" + std::to_string(i));
    real_inos.push_back(f.value().ino);
  }

  auto hfs = m->hook->lookup(caller, 1, ".hfs");
  REQUIRE(hfs.has_value());
  auto vdir = m->hook->lookup(caller, hfs.value().ino, "versions");
  REQUIRE(vdir.has_value());

  std::optional<cluster::ShadowInodeAttr> first_f0;
  for (int i = 0; i < 20; ++i) {
    // Re-lookup `/.hfs` -> `versions` -> `item_i.txt` -> `v1` across narrow cap=8.
    auto h = m->hook->lookup(caller, 1, ".hfs");
    REQUIRE(h.has_value());
    auto vd = m->hook->lookup(caller, h.value().ino, "versions");
    REQUIRE(vd.has_value());
    const std::string nm = "item_" + std::to_string(i) + ".txt";
    auto fd = m->hook->lookup(caller, vd.value().ino, nm);
    REQUIRE(fd.has_value() && ver::is_virtual(fd.value().ino));
    auto vf = m->hook->lookup(caller, fd.value().ino, "v1");
    REQUIRE(vf.has_value() && ver::is_virtual(vf.value().ino));
    if (i == 0) first_f0 = vf.value();
    const auto st = m->hook->virtual_table_stats();
    REQUIRE(st.active_entries <= 8);
  }

  const auto stats_after_scan = m->hook->virtual_table_stats();
  REQUIRE(stats_after_scan.total_evictions >= 20);
  REQUIRE(stats_after_scan.collision_probes > 0);
  REQUIRE(m->count_cf_overlays_entries() == 0);

  // Re-resolve `item_0.txt/v1` after eviction: generation MUST strictly advance
  // and `getattr_fenced` with pre-eviction generation MUST fail with `ESTALE`!
  REQUIRE(first_f0.has_value());
  auto h2 = m->hook->lookup(caller, 1, ".hfs");
  auto vd2 = m->hook->lookup(caller, h2.value().ino, "versions");
  auto fd0 = m->hook->lookup(caller, vd2.value().ino, "item_0.txt");
  auto vf0_re = m->hook->lookup(caller, fd0.value().ino, "v1");
  REQUIRE(vf0_re.has_value());
  REQUIRE(vf0_re.value().generation > first_f0->generation);

  auto stale_check = m->hook->getattr_fenced(
      caller, vf0_re.value().ino, first_f0->generation);
  REQUIRE(!stale_check &&
          stale_check.error().code == cluster::ClusterErrc::stale_handle);
  auto fresh_check = m->hook->getattr_fenced(
      caller, vf0_re.value().ino, vf0_re.value().generation);
  REQUIRE(fresh_check.has_value());

  // Pin all 8 slots with open handles -> 9th cold lookup returns `no_space`,
  // never evicting an open-pinned virtual entry!
  std::vector<std::uint64_t> pinned_handles;
  for (int i = 0; i < 8; ++i) {
    auto hi = m->hook->lookup(caller, 1, ".hfs");
    auto vi = m->hook->lookup(caller, hi.value().ino, "versions");
    auto fdi = m->hook->lookup(caller, vi.value().ino,
                               "item_" + std::to_string(i) + ".txt");
    auto vfi = m->hook->lookup(caller, fdi.value().ino, "v1");
    REQUIRE(vfi.has_value());
    auto op = m->hook->open(caller, vfi.value().ino, false);
    REQUIRE(op.has_value());
    pinned_handles.push_back(op.value().handle);
  }
  REQUIRE(m->hook->virtual_table_stats().pinned_entries == 8);

  auto full_lookup = m->hook->lookup(caller, 1, ".hfs");
  REQUIRE(!full_lookup &&
          full_lookup.error().code == cluster::ClusterErrc::no_space);

  // Release one handle -> table immediately has an evictable slot again!
  REQUIRE(m->hook->release(pinned_handles.back()).ok());
  pinned_handles.pop_back();
  auto recovered = m->hook->lookup(caller, 1, ".hfs");
  REQUIRE(recovered.has_value());

  for (std::uint64_t h : pinned_handles) {
    REQUIRE(m->hook->release(h).ok());
  }
  REQUIRE(m->hook->virtual_table_stats().open_handles == 0);
}

void test_whole_file_ficlone_o1_cow_and_10gib_zero_delta_quota() {
  auto m = HarnessMount::create("whole_ficlone");
  cluster::CallerIdentity caller{0, 0, {}};

  constexpr std::uint64_t k10GiB = 10ULL * (1ULL << 30);
  constexpr std::uint64_t k4KiB = 4096ULL;

  auto src = m->sm->create_node(1, "ten_gib_src.img", core::InodeKindV2::regular,
                                0644, 0, 0, 2);
  auto dst = m->sm->create_node(1, "ten_gib_dst.img", core::InodeKindV2::regular,
                                0644, 0, 0, 3);
  auto dst_hist = m->sm->create_node(
      1, "from_shadow_v1.img", core::InodeKindV2::regular, 0644, 0, 0, 4);
  REQUIRE(src.has_value() && dst.has_value() && dst_hist.has_value());

  std::vector<fmt::ManifestExtentV2> exts;
  for (std::uint64_t i = 0; i < 32; ++i) {
    const std::uint64_t off = i * (k10GiB / 32ULL);
    std::vector<std::uint8_t> block(k4KiB, static_cast<std::uint8_t>('A' + (i % 26)));
    auto staged = m->blobs.stage(src.value().ino, 1, off, block);
    REQUIRE(staged.has_value());
    exts.push_back(staged.value());
  }
  (void)m->commit_file_extents(src.value().ino, k10GiB, exts, false, 50'000);

  const auto q_before = m->quota_ledger->get_quota_account(1);
  REQUIRE(q_before.has_value());
  const std::uint64_t raw_before = q_before.value().total_raw_bytes();
  m->blobs.reset_counters();

  // Whole-file `Dispatcher::ficlone`: O(1) metadata COW, 0 payload bytes read!
  auto fc = make_req();
  m->dispatcher->ficlone(std::move(fc.req), src.value().ino, dst.value().ino, caller);
  REQUIRE(fc.sink->err == 0 && fc.sink->got_empty);
  REQUIRE(m->blobs.read_calls() == 0 && m->blobs.bytes_read() == 0);
  REQUIRE(m->hook->range_clone_stats().whole_file_cow_clones == 1);

  const auto src_after = m->sm->read_inode(src.value().ino);
  const auto dst_after = m->sm->read_inode(dst.value().ino);
  REQUIRE(src_after.has_value() && dst_after.has_value());
  REQUIRE(dst_after.value().size_bytes == k10GiB);
  REQUIRE(dst_after.value().manifest_root == src_after.value().manifest_root);
  REQUIRE(dst_after.value().head_version_id != src_after.value().head_version_id);

  // Quota raw delta for 10 GiB COW clone MUST be `< 1 MiB` (0 B shared extents)!
  const auto q_after = m->quota_ledger->get_quota_account(1);
  REQUIRE(q_after.has_value());
  REQUIRE(q_after.value().total_raw_bytes() - raw_before < (1ULL << 20));
  REQUIRE(q_after.value().total_raw_bytes() == raw_before);
  REQUIRE(q_after.value().live_logical_bytes == 2ULL * k10GiB);

  // Also test `ficlone` from a virtual `.hfs/versions/ten_gib_src.img/v1` inode!
  const auto hfs = m->fuse_lookup(1, ".hfs");
  const auto vdir = m->fuse_lookup(hfs.number, "versions");
  const auto fdir = m->fuse_lookup(vdir.number, "ten_gib_src.img");
  const auto v1_ino = m->fuse_lookup(fdir.number, "v1");
  auto fc_virt = make_req();
  m->dispatcher->ficlone(
      std::move(fc_virt.req), v1_ino.number, dst_hist.value().ino, caller);
  REQUIRE(fc_virt.sink->err == 0);
  const auto dh_after = m->sm->read_inode(dst_hist.value().ino);
  REQUIRE(dh_after.has_value() && dh_after.value().size_bytes == k10GiB &&
          dh_after.value().manifest_root == src_after.value().manifest_root);
}

void test_partial_copy_file_range_and_ficlonerange_splicing_holes_eof_overlap() {
  auto m = HarnessMount::create("range_splice");
  cluster::CallerIdentity caller{0, 0, {}};
  constexpr std::uint64_t k4K = 4096ULL;

  auto src = m->sm->create_node(1, "src.bin", core::InodeKindV2::regular, 0644, 0, 0, 2);
  auto dst = m->sm->create_node(1, "dst.bin", core::InodeKindV2::regular, 0644, 0, 0, 3);
  auto sparse_src = m->sm->create_node(1, "sparse.bin", core::InodeKindV2::regular, 0644, 0, 0, 4);
  auto sparse_dst = m->sm->create_node(1, "sparse_dst.bin", core::InodeKindV2::regular, 0644, 0, 0, 5);
  REQUIRE(src && dst && sparse_src && sparse_dst);

  // Populate `src.bin` with 4 x 4 KiB blocks ('A', 'B', 'C', 'D') and `dst.bin`
  // with 4 x 4 KiB blocks ('w', 'x', 'y', 'z').
  std::vector<fmt::ManifestExtentV2> src_exts, dst_exts;
  for (std::uint64_t i = 0; i < 4; ++i) {
    std::vector<std::uint8_t> sb(k4K, static_cast<std::uint8_t>('A' + i));
    std::vector<std::uint8_t> db(k4K, static_cast<std::uint8_t>('w' + i));
    src_exts.push_back(m->blobs.stage(src.value().ino, 1, i * k4K, sb).value());
    dst_exts.push_back(m->blobs.stage(dst.value().ino, 1, i * k4K, db).value());
  }
  (void)m->commit_file_extents(src.value().ino, 4 * k4K, src_exts);
  (void)m->commit_file_extents(dst.value().ino, 4 * k4K, dst_exts);

  // 1. Aligned interior splice [4 KiB, 12 KiB) -> dst offset 4 KiB:
  // ZERO payload bytes read or boundary-copied!
  m->blobs.reset_counters();
  auto strict_aligned = m->hook->ficlone_range(
      caller, {src.value().ino, k4K, dst.value().ino, k4K, 2 * k4K, 0},
      /*allow_boundary_fallback=*/false);
  REQUIRE(strict_aligned.has_value() && strict_aligned.value() == 2 * k4K);
  REQUIRE(m->blobs.bytes_read() == 0 && m->blobs.staged_blocks() == 0);
  REQUIRE(m->hook->range_clone_stats().extents_spliced_zero_copy == 2);
  REQUIRE(m->hook->range_clone_stats().boundary_fallback_bytes_copied == 0);

  const std::string aligned_res = m->fuse_read_all(dst.value().ino);
  REQUIRE(aligned_res.size() == 4 * k4K);
  REQUIRE(aligned_res.substr(0, k4K) == std::string(k4K, 'w'));
  REQUIRE(aligned_res.substr(k4K, k4K) == std::string(k4K, 'B'));
  REQUIRE(aligned_res.substr(2 * k4K, k4K) == std::string(k4K, 'C'));
  REQUIRE(aligned_res.substr(3 * k4K, k4K) == std::string(k4K, 'z'));

  // 2. Unaligned range [1000, 11200) (length 10200):
  // - Strict `ficlone_range(..., false)` MUST reject with `invalid_argument` (`EINVAL`).
  // - `Dispatcher::copy_file_range` splices the aligned middle [4096..8192) block
  //   zero-copy AND boundary-copies ONLY the straddling head/tail sub-blocks!
  auto strict_unaligned = m->hook->ficlone_range(
      caller, {src.value().ino, 1000, dst.value().ino, 1000, 10200, 0}, false);
  REQUIRE(!strict_unaligned &&
          strict_unaligned.error().code == cluster::ClusterErrc::invalid_argument);

  const auto spliced_before = m->hook->range_clone_stats().extents_spliced_zero_copy;
  std::string expected_dst = aligned_res;
  const std::string full_src = m->fuse_read_all(src.value().ino);
  expected_dst.replace(1000, 10200, full_src.substr(1000, 10200));

  auto cfr_unaligned = make_req();
  m->dispatcher->copy_file_range(
      std::move(cfr_unaligned.req),
      {src.value().ino, 0, 1000, dst.value().ino, 0, 1000, 10200, 0}, caller);
  REQUIRE(cfr_unaligned.sink->err == 0 &&
          cfr_unaligned.sink->copied_count == 10200U);
  const auto st_unaligned = m->hook->range_clone_stats();
  REQUIRE(st_unaligned.extents_spliced_zero_copy == spliced_before + 1);
  REQUIRE(st_unaligned.boundary_fallback_bytes_copied > 0 &&
          st_unaligned.boundary_fallback_bytes_copied < 4 * k4K);
  REQUIRE(m->fuse_read_all(dst.value().ino) == expected_dst);

  // 3. Sparse-hole preservation: `[0..4096)='H'`, `[4096..69632)=64 KiB HOLE`,
  // `[69632..73728)='T'`.
  std::vector<fmt::ManifestExtentV2> sp_exts;
  sp_exts.push_back(m->blobs.stage(
      sparse_src.value().ino, 1, 0, std::vector<std::uint8_t>(k4K, 'H')).value());
  sp_exts.push_back(m->blobs.stage(
      sparse_src.value().ino, 1, 17 * k4K, std::vector<std::uint8_t>(k4K, 'T')).value());
  (void)m->commit_file_extents(sparse_src.value().ino, 18 * k4K, sp_exts);
  (void)m->commit_file_extents(sparse_dst.value().ino, 0, {});

  m->blobs.reset_counters();
  auto cfr_sparse = make_req();
  m->dispatcher->copy_file_range(
      std::move(cfr_sparse.req),
      {sparse_src.value().ino, 0, 0, sparse_dst.value().ino, 0, k4K, 18 * k4K, 0},
      caller);
  REQUIRE(cfr_sparse.sink->err == 0 &&
          cfr_sparse.sink->copied_count == 18 * k4K);
  REQUIRE(m->blobs.staged_blocks() == 0);
  REQUIRE(m->hook->range_clone_stats().sparse_hole_bytes_preserved >= 16 * k4K);

  const std::string sp_read = m->fuse_read_all(sparse_dst.value().ino);
  REQUIRE(sp_read.size() == 19 * k4K);
  REQUIRE(sp_read.substr(0, k4K) == std::string(k4K, '\0'));
  REQUIRE(sp_read.substr(k4K, k4K) == std::string(k4K, 'H'));
  REQUIRE(sp_read.substr(2 * k4K, 16 * k4K) == std::string(16 * k4K, '\0'));
  REQUIRE(sp_read.substr(18 * k4K, k4K) == std::string(k4K, 'T'));

  // 4. EOF clamping: `src_offset >= src_size` -> 0; `src_offset + len > src_size` -> clamped.
  auto cfr_past_eof = make_req();
  m->dispatcher->copy_file_range(
      std::move(cfr_past_eof.req),
      {src.value().ino, 0, 99 * k4K, dst.value().ino, 0, 0, k4K, 0}, caller);
  REQUIRE(cfr_past_eof.sink->err == 0 && cfr_past_eof.sink->copied_count == 0U);

  auto cfr_clamp = make_req();
  m->dispatcher->copy_file_range(
      std::move(cfr_clamp.req),
      {src.value().ino, 0, 4 * k4K - 777, dst.value().ino, 0, 0, 64 * k4K, 0},
      caller);
  REQUIRE(cfr_clamp.sink->err == 0 && cfr_clamp.sink->copied_count == 777U);

  // 5. Same-inode overlap rejection (`EINVAL`) vs non-overlapping success:
  auto cfr_overlap = make_req();
  m->dispatcher->copy_file_range(
      std::move(cfr_overlap.req),
      {src.value().ino, 0, 2048, src.value().ino, 0, 4096, 8192, 0}, caller);
  REQUIRE(cfr_overlap.sink->err == EINVAL);

  auto cfr_self_disjoint = make_req();
  m->dispatcher->copy_file_range(
      std::move(cfr_self_disjoint.req),
      {src.value().ino, 0, 0, src.value().ino, 0, 3 * k4K, k4K, 0}, caller);
  REQUIRE(cfr_self_disjoint.sink->err == 0 &&
          cfr_self_disjoint.sink->copied_count == k4K);
  const std::string self_after = m->fuse_read_all(src.value().ino);
  REQUIRE(self_after.substr(3 * k4K, k4K) == std::string(k4K, 'A'));
}

void test_concurrent_shadow_traversal_and_eviction_tsan() {
  auto m = HarnessMount::create("tsan_stress", /*max_virtual_nodes=*/12);
  cluster::CallerIdentity caller{0, 0, {}};

  for (int i = 0; i < 12; ++i) {
    const std::string nm = "conc_" + std::to_string(i) + ".dat";
    auto f = m->sm->create_node(
        1, nm, core::InodeKindV2::regular, 0644, 0, 0,
        m->sm->super_state().last_applied_index + 1ULL);
    REQUIRE(f.has_value());
    (void)m->commit_file_bytes(f.value().ino, "v1-" + nm, false, 1000);
    (void)m->commit_file_bytes(f.value().ino, "v2-" + nm, false, 2000);
  }

  std::atomic<bool> failed{false};
  std::vector<std::thread> workers;
  for (int t = 0; t < 6; ++t) {
    workers.emplace_back([&, t]() {
      for (int iter = 0; iter < 25; ++iter) {
        const int idx = (t * 7 + iter) % 12;
        const std::string nm = "conc_" + std::to_string(idx) + ".dat";
        auto h = m->hook->lookup(caller, 1, ".hfs");
        if (!h) continue;
        auto vd = m->hook->lookup(caller, h.value().ino, "versions");
        if (!vd) continue;
        auto fd = m->hook->lookup(caller, vd.value().ino, nm);
        if (!fd) continue;
        auto vf = m->hook->lookup(caller, fd.value().ino, "v1");
        if (!vf) continue;
        if (!ver::is_virtual(vf.value().ino)) {
          failed.store(true);
          return;
        }
        auto op = m->hook->open(caller, vf.value().ino, false);
        if (!op) continue;
        auto rd = m->hook->read(op.value().handle, 0, 64);
        if (!rd || to_str_u8(rd.value()) != ("v1-" + nm)) {
          failed.store(true);
        }
        if (!m->hook->release(op.value().handle).ok()) {
          failed.store(true);
        }
      }
    });
  }
  for (auto& th : workers) th.join();

  REQUIRE(!failed.load());
  REQUIRE(m->hook->virtual_table_stats().open_handles == 0);
  REQUIRE(m->count_cf_overlays_entries() == 0);
}

}  // namespace

int main() {
  try {
    test_three_predicate_inode_partition();
    test_dispatcher_shadow_views_zero_overlay_writes_and_erofs();
    test_durable_open_version_pin_blocks_prune_until_release();
    test_bounded_virtual_table_eviction_collision_and_generation_fencing();
    test_whole_file_ficlone_o1_cow_and_10gib_zero_delta_quota();
    test_partial_copy_file_range_and_ficlonerange_splicing_holes_eof_overlap();
    test_concurrent_shadow_traversal_and_eviction_tsan();
  } catch (const std::exception& ex) {
    std::cerr << "[VER-006] FAIL: " << ex.what() << "\n";
    return 1;
  }
  std::cout << "[VER-006] all POSIX shadow-tree & FICLONE/copy_file_range tests passed\n";
  return 0;
}
