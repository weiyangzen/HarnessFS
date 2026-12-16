#include <harnessfs/file/manifest_publication.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <tuple>
#include <unistd.h>
#include <unordered_map>
#include <utility>

namespace harnessfs::file {
namespace {

namespace ports = platform::ports;
namespace fmt = format;

constexpr std::array<core::Byte, 4> kPubStateMagic{'H', 'F', 'P', 'S'};
constexpr std::uint16_t kPubStateVersion = 2;

template <std::size_t N>
bool all_zero(const std::array<core::Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](core::Byte b) { return b == 0; });
}

struct ExtKey {
  manifest::Digest256 content_id{};
  std::uint64_t gen{};
  friend bool operator==(const ExtKey&, const ExtKey&) = default;
};

struct ExtKeyHash {
  std::size_t operator()(const ExtKey& k) const noexcept {
    std::size_t h = 0;
    std::memcpy(&h, k.content_id.data(), sizeof(h));
    return h ^ static_cast<std::size_t>(k.gen * 0x9e3779b97f4a7c15ULL);
  }
};

std::string hex_id(const manifest::Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string s; s.reserve(64);
  for (core::Byte b : d) { s.push_back(kHex[(b >> 4U) & 0x0FU]); s.push_back(kHex[b & 0x0FU]); }
  return s;
}

bool write_atomic(const std::filesystem::path& path, std::span<const core::Byte> data) {
  const auto tmp = path.string() + ".tmp";
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return false;
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n <= 0) { ::close(fd); std::error_code ec; std::filesystem::remove(tmp, ec); return false; }
    off += static_cast<std::size_t>(n);
  }
  const bool ok = ::fsync(fd) == 0;
  ::close(fd);
  if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) { std::error_code ec; std::filesystem::remove(tmp, ec); return false; }
  return true;
}

std::optional<core::Bytes> read_file_all(const std::filesystem::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) return std::nullopt;
  core::Bytes out; std::array<core::Byte, 8192> buf{};
  for (;;) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) { ::close(fd); return std::nullopt; }
    if (n == 0) break;
    out.insert(out.end(), buf.begin(), buf.begin() + n);
  }
  ::close(fd); return out;
}

bool boundary_matches(durability::OpenMode mode, durability::Boundary boundary) noexcept {
  switch (mode) {
    case durability::OpenMode::ordinary:
      return boundary == durability::Boundary::fsync || boundary == durability::Boundary::fdatasync ||
             boundary == durability::Boundary::close;
    case durability::OpenMode::sync: return boundary == durability::Boundary::sync_write;
    case durability::OpenMode::dsync: return boundary == durability::Boundary::dsync_write;
  }
  return false;
}

bool valid_metadata(durability::Metadata m) noexcept {
  const auto k = static_cast<std::uint8_t>(
      durability::Metadata::data_dependent | durability::Metadata::timestamps | durability::Metadata::independent_attributes);
  return (static_cast<std::uint8_t>(m) & static_cast<std::uint8_t>(~k)) == 0 &&
         (m & durability::Metadata::data_dependent) == durability::Metadata::data_dependent;
}

}  // namespace

struct FilePublicationCoordinator::Impl {
  struct PendingOp {
    UnifiedStageRequest request;
    UnifiedPrepared prepared;
    std::set<std::pair<manifest::Digest256, std::uint8_t>> required_extent_receipts;
    std::map<std::pair<manifest::Digest256, std::uint8_t>, fmt::DurableReceiptV2> received_extent_receipts;
    std::map<std::tuple<manifest::Digest256, std::uint64_t, std::uint8_t>, fmt::DurableReceiptV2> received_block_receipts;
    bool committed{false};
    bool aborted{false};
    durability::Boundary boundary{durability::Boundary::fsync};
    UnifiedCommitResult commit_result{};
  };

  Impl(FilePublicationConfig cfg, std::unique_ptr<manifest::ManifestStoreV2> st)
      : config(std::move(cfg)), store(std::move(st)),
        cluster_epoch(config.cluster_epoch), term(config.term) {}

  FilePublicationConfig config;
  std::unique_ptr<manifest::ManifestStoreV2> store;
  mutable std::mutex mutex;
  std::uint64_t cluster_epoch{1};
  std::uint64_t term{1};
  std::map<ports::InodeId, std::uint64_t> write_epochs;
  std::map<ports::InodeId, mutation::OperationId> pending_inodes;
  std::map<mutation::OperationId, PendingOp> operations;
  std::map<ports::InodeId, durability::Metadata> deferred_metadata;
  std::unordered_map<ExtKey, core::Bytes, ExtKeyHash> inline_extents;

  [[nodiscard]] bool disk_backed() const noexcept {
    return !config.store_config.storage_dir.empty();
  }
  [[nodiscard]] std::filesystem::path extent_path(
      const manifest::Digest256& id, std::uint64_t gen) const {
    return config.store_config.storage_dir / "extents" /
           (hex_id(id) + "_" + std::to_string(gen) + ".bin");
  }
  [[nodiscard]] std::filesystem::path state_path() const {
    return config.store_config.storage_dir / "pub_state.bin";
  }

  void persist_state_locked() const {
    if (!disk_backed()) return;
    core::Bytes buf;
    auto push_le = [&](std::uint64_t v, int n) {
      for (int i = 0; i < n; ++i) buf.push_back(static_cast<core::Byte>((v >> (i * 8)) & 0xffU));
    };
    buf.insert(buf.end(), kPubStateMagic.begin(), kPubStateMagic.end());
    push_le(kPubStateVersion, 2); push_le(cluster_epoch, 8); push_le(term, 8);
    push_le(write_epochs.size(), 4);
    for (const auto& [ino, ep] : write_epochs) { push_le(ino, 8); push_le(ep, 8); }
    push_le(deferred_metadata.size(), 4);
    for (const auto& [ino, dm] : deferred_metadata) { push_le(ino, 8); buf.push_back(static_cast<core::Byte>(dm)); }
    push_le(platform::crypto::crc32c(buf), 4);
    (void)write_atomic(state_path(), buf);
  }

  bool load_state_locked() {
    if (!disk_backed() || !std::filesystem::exists(state_path())) return true;
    auto raw = read_file_all(state_path());
    if (!raw || raw->size() < 34) return false;
    const std::size_t body = raw->size() - 4;
    std::size_t off = 0;
    auto take_le = [&](int n) {
      std::uint64_t v = 0;
      for (int i = 0; i < n; ++i) v |= static_cast<std::uint64_t>((*raw)[off++]) << (i * 8);
      return v;
    };
    std::uint32_t stored_crc = 0;
    for (int i = 0; i < 4; ++i) stored_crc |= static_cast<std::uint32_t>((*raw)[body + i]) << (i * 8);
    if (platform::crypto::crc32c(std::span<const core::Byte>(raw->data(), body)) != stored_crc) return false;
    if (!std::equal(kPubStateMagic.begin(), kPubStateMagic.end(), raw->begin())) return false;
    off += 4;
    if (take_le(2) != kPubStateVersion) return false;
    cluster_epoch = take_le(8); term = take_le(8);
    const auto cnt = static_cast<std::uint32_t>(take_le(4));
    if (cnt > (body - off) / 16) return false;
    for (std::uint32_t i = 0; i != cnt; ++i) {
      const auto ino = take_le(8);
      write_epochs[ino] = take_le(8);
    }
    if (off + 4 > body) return false;
    const auto def_cnt = static_cast<std::uint32_t>(take_le(4));
    if (def_cnt > (body - off) / 9 || off + def_cnt * 9 != body) return false;
    for (std::uint32_t i = 0; i != def_cnt; ++i) {
      const auto ino = take_le(8);
      const auto dm = (*raw)[off++];
      if ((dm & ~7U) != 0) return false;
      deferred_metadata[ino] = static_cast<durability::Metadata>(dm);
    }
    return true;
  }

  std::size_t evict_expired_locked(std::uint64_t now_ns) {
    if (now_ns == 0) return 0;
    std::vector<ports::InodeId> expired;
    for (const auto& [ino, op_id] : pending_inodes) {
      auto oit = operations.find(op_id);
      if (oit != operations.end() && !oit->second.committed && !oit->second.aborted &&
          oit->second.prepared.lease_expires_at_ns != 0 &&
          now_ns >= oit->second.prepared.lease_expires_at_ns) {
        expired.push_back(ino);
      }
    }
    for (const auto ino : expired) {
      auto oit = operations.find(pending_inodes.at(ino));
      if (oit != operations.end()) {
        for (const auto& blk_id : oit->second.prepared.staged_block_ids) {
          (void)store->abort_stage(blk_id, oit->second.prepared.data_generation, oit->second.request.placement);
        }
        oit->second.aborted = true;
      }
      pending_inodes.erase(ino);
    }
    (void)store->evict_expired_stages(now_ns);
    return expired.size();
  }

  [[nodiscard]] ports::StorageTargetPort* target_for_replica(
      const manifest::ReplicaTarget& target, std::size_t replica_idx) const noexcept {
    const auto& tgts = config.store_config.storage_targets;
    const auto& elig = config.store_config.eligible_targets;
    if (tgts.empty()) return nullptr;
    if (tgts.size() == elig.size()) {
      for (std::size_t i = 0; i != elig.size(); ++i) {
        if (elig[i] == target) return tgts[i];
      }
    }
    return tgts[replica_idx % tgts.size()];
  }

  bool stage_extent_object_locked(const core::Bytes& payload, std::uint64_t gen,
                                  std::span<const manifest::ReplicaTarget> placement,
                                  manifest::Digest256& out_cid,
                                  durability::DurabilityErrc& out_err) {
    out_cid = platform::crypto::blake3_256(payload);
    if (disk_backed()) {
      if (!write_atomic(extent_path(out_cid, gen), payload)) {
        out_err = durability::DurabilityErrc::invalid_config;
        return false;
      }
    } else {
      inline_extents[{out_cid, gen}] = payload;
    }
    if (!config.store_config.storage_targets.empty()) {
      const std::uint8_t m = store->protection() == manifest::Protection::rep2 ? 1 : 2;
      const fmt::Codec codec = store->protection() == manifest::Protection::rep2
                                   ? fmt::Codec::rep2 : fmt::Codec::rep3;
      for (std::size_t idx = 0; idx != placement.size(); ++idx) {
        auto* st = target_for_replica(placement[idx], idx);
        if (!st) continue;
        fmt::PersistentHeaderV2 hdr{fmt::kPersistentV2Version, config.store_config.cluster_uuid,
            out_cid, gen, 0, config.store_config.layout_epoch, 1, m,
            static_cast<std::uint8_t>(idx), codec, static_cast<std::uint32_t>(payload.size()),
            static_cast<std::uint32_t>(payload.size()), out_cid,
            fmt::kBaseV11Feature | fmt::kFileVersionControlFeature | fmt::kAuthenticatedReceiptV2Feature};
        ports::StageShardRequest sreq{config.store_config.cluster_uuid,
            {out_cid, gen, 0, static_cast<std::uint8_t>(idx)},
            {placement[idx].storage_node_uuid, placement[idx].device_uuid},
            hdr, payload, config.store_config.layout_epoch};
        if (!st->stage_shard(sreq).ok()) {
          out_err = durability::DurabilityErrc::incomplete_receipts;
          return false;
        }
      }
    }
    return true;
  }

  ports::Result<core::Bytes> read_extent_slice_locked(
      const fmt::ManifestExtentV2& ext, std::uint64_t rel_off, std::size_t cnt) const {
    std::optional<core::Bytes> full;
    if (!config.store_config.storage_targets.empty()) {
      for (std::size_t idx = 0; idx != config.store_config.storage_targets.size(); ++idx) {
        auto* st = config.store_config.storage_targets[idx];
        if (!st) continue;
        auto res = st->read_shard(
            {{ext.content_id, ext.object_generation, 0, static_cast<std::uint8_t>(idx)},
             config.store_config.layout_epoch, true});
        if (res) { full = std::move(res).value().payload; break; }
      }
    }
    if (!full && disk_backed()) full = read_file_all(extent_path(ext.content_id, ext.object_generation));
    if (!full) {
      if (auto it = inline_extents.find({ext.content_id, ext.object_generation});
          it != inline_extents.end()) full = it->second;
    }
    if (!full || rel_off + cnt > full->size()) {
      return ports::Result<core::Bytes>::failure(ports::PortErrc::not_found, "extent payload missing");
    }
    return ports::Result<core::Bytes>::success(core::Bytes(
        full->begin() + static_cast<std::ptrdiff_t>(rel_off),
        full->begin() + static_cast<std::ptrdiff_t>(rel_off + cnt)));
  }

  ports::Result<core::Bytes> read_extent_slice(
      const fmt::ManifestExtentV2& ext, std::uint64_t rel_off, std::size_t cnt) const {
    std::lock_guard lock(mutex);
    return read_extent_slice_locked(ext, rel_off, cnt);
  }

  bool validate_authority_locked(const core::WriteAuthority& auth, ports::InodeId inode) const {
    if (auth.cluster_epoch != cluster_epoch || auth.term != term || auth.inode != inode) return false;
    auto it = write_epochs.find(inode);
    return it != write_epochs.end() && it->second == auth.write_epoch;
  }
};

FilePublicationCoordinator::FilePublicationCoordinator(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
FilePublicationCoordinator::~FilePublicationCoordinator() = default;
FilePublicationCoordinator::FilePublicationCoordinator(FilePublicationCoordinator&&) noexcept = default;
FilePublicationCoordinator& FilePublicationCoordinator::operator=(
    FilePublicationCoordinator&&) noexcept = default;

durability::Result<std::unique_ptr<FilePublicationCoordinator>> FilePublicationCoordinator::open(FilePublicationConfig config) {
  if (config.cluster_epoch == 0 || config.term == 0 || config.max_branch_fanout < 2)
    return durability::Result<std::unique_ptr<FilePublicationCoordinator>>::failure(durability::DurabilityErrc::invalid_config);
  if (!config.store_config.storage_dir.empty()) {
    std::error_code ec; std::filesystem::create_directories(config.store_config.storage_dir / "extents", ec);
    if (ec) return durability::Result<std::unique_ptr<FilePublicationCoordinator>>::failure(durability::DurabilityErrc::invalid_config);
  }
  auto store_res = manifest::ManifestStoreV2::open(config.store_config);
  if (!store_res) return durability::Result<std::unique_ptr<FilePublicationCoordinator>>::failure(durability::DurabilityErrc::invalid_config);
  auto impl = std::make_unique<Impl>(std::move(config), std::move(store_res).value());
  if (!impl->load_state_locked())
    return durability::Result<std::unique_ptr<FilePublicationCoordinator>>::failure(durability::DurabilityErrc::invalid_recovery_image);
  return durability::Result<std::unique_ptr<FilePublicationCoordinator>>::success(
      std::unique_ptr<FilePublicationCoordinator>(new FilePublicationCoordinator(std::move(impl))));
}

core::Result<core::WriteAuthority> FilePublicationCoordinator::acquire_write(ports::InodeId inode) {
  if (!impl_ || (!platform::cluster::is_canonical_inode(inode) && !platform::cluster::is_overlay_exposed_inode(inode)))
    return core::Result<core::WriteAuthority>::failure(core::PublicationErrc::invalid_inode, inode);
  std::lock_guard lock(impl_->mutex);
  auto& ep = impl_->write_epochs[inode];
  if (ep == std::numeric_limits<std::uint64_t>::max())
    return core::Result<core::WriteAuthority>::failure(core::PublicationErrc::counter_exhausted, inode);
  ++ep; impl_->persist_state_locked();
  return core::Result<core::WriteAuthority>::success({impl_->cluster_epoch, impl_->term, inode, ep});
}

core::Status FilePublicationCoordinator::elect(std::uint64_t proposed_term) {
  if (!impl_) return {{core::PublicationErrc::invalid_config, 0, 0, 0, {}}};
  std::lock_guard lock(impl_->mutex);
  if (proposed_term <= impl_->term) return {{core::PublicationErrc::term_not_increasing, 0, impl_->term + 1, proposed_term, {}}};
  impl_->term = proposed_term; impl_->persist_state_locked();
  return {};
}

core::Status FilePublicationCoordinator::recover(std::uint64_t proposed_cluster_epoch) {
  if (!impl_) return {{core::PublicationErrc::invalid_config, 0, 0, 0, {}}};
  std::lock_guard lock(impl_->mutex);
  if (proposed_cluster_epoch <= impl_->cluster_epoch)
    return {{core::PublicationErrc::cluster_epoch_not_increasing, 0, impl_->cluster_epoch + 1, proposed_cluster_epoch, {}}};
  impl_->cluster_epoch = proposed_cluster_epoch; impl_->persist_state_locked();
  return {};
}

durability::Result<UnifiedPrepared> FilePublicationCoordinator::stage_write(const UnifiedStageRequest& request) {
  if (!impl_) return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::invalid_config);
  if (all_zero(request.operation) || request.inode == 0 || (!request.is_open_truncate && request.payload.empty()))
    return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::mutation_failure, request.inode);
  if (!valid_metadata(request.dirty_metadata))
    return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::invalid_metadata, request.inode);
  std::lock_guard lock(impl_->mutex);
  impl_->evict_expired_locked(request.now_ns);
  if (auto rep_it = impl_->operations.find(request.operation); rep_it != impl_->operations.end()) {
    const auto& prev = rep_it->second;
    if (prev.aborted || prev.request.inode != request.inode || prev.request.offset != request.offset ||
        prev.request.payload != request.payload || prev.request.is_open_truncate != request.is_open_truncate ||
        prev.request.placement != request.placement || prev.request.dirty_metadata != request.dirty_metadata ||
        prev.request.mode != request.mode || (!prev.committed && prev.request.authority != request.authority))
      return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::operation_conflict, request.inode);
    if (!prev.committed && !impl_->validate_authority_locked(request.authority, request.inode))
      return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::mutation_failure, request.inode);
    return durability::Result<UnifiedPrepared>::success(prev.prepared);
  }
  if (!impl_->validate_authority_locked(request.authority, request.inode))
    return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::mutation_failure, request.inode);
  if (impl_->pending_inodes.contains(request.inode))
    return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::dirty_generation_exists, request.inode);
  if (impl_->config.require_capability_tokens ||
      (!request.capability_token.empty() && impl_->config.store_config.auth_port != nullptr)) {
    auto auth_st = impl_->store->authorize_fenced_mutation(
        request.capability_token, request.replay_token_id, request.token_expires_at_s,
        request.token_now_s, request.authority_scope, ports::CapabilityOperation::write_data, impl_->cluster_epoch);
    if (!auth_st.ok()) {
      return durability::Result<UnifiedPrepared>::failure(
          durability::DurabilityErrc::mutation_failure, request.inode, 0, static_cast<std::uint64_t>(auth_st.error().code));
    }
  }
  const auto head = impl_->store->inode_head(request.inode);
  const std::uint64_t expected_gen = head ? head->data_generation : 0, next_gen = expected_gen + 1;
  const manifest::Digest256 base_root = (head && !request.is_open_truncate) ? head->manifest_root : manifest::Digest256{};
  const std::uint64_t base_size = (head && !request.is_open_truncate) ? head->logical_size : 0;
  std::vector<fmt::ManifestBlockV2> new_blocks; std::vector<fmt::ManifestExtentV2> staged_extents;
  manifest::Digest256 new_root{}; std::uint64_t new_size = 0;

  if (request.is_open_truncate) {
    auto leaf_res = manifest::make_hfmb_v2_leaf(0, 0, {});
    if (!leaf_res) return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::mutation_failure, request.inode);
    new_root = leaf_res.value().object_id; new_blocks.push_back(std::move(leaf_res).value());
  } else {
    manifest::Digest256 content_id{}; durability::DurabilityErrc stage_err = durability::DurabilityErrc::mutation_failure;
    if (!impl_->stage_extent_object_locked(request.payload, next_gen, request.placement, content_id, stage_err))
      return durability::Result<UnifiedPrepared>::failure(stage_err, request.inode);
    fmt::ManifestExtentV2 ext{content_id, next_gen, request.offset, request.payload.size(), content_id};
    staged_extents.push_back(ext);
    auto slice_fn = [&](const fmt::ManifestExtentV2& old_ext, std::uint64_t sb, std::uint64_t se) -> manifest::Result<fmt::ManifestExtentV2> {
      auto bytes_res = impl_->read_extent_slice_locked(old_ext, sb - old_ext.logical_offset, static_cast<std::size_t>(se - sb));
      if (!bytes_res) return manifest::Result<fmt::ManifestExtentV2>::failure(manifest::ManifestErrc::unreachable_root);
      manifest::Digest256 scid{}; durability::DurabilityErrc serr = durability::DurabilityErrc::mutation_failure;
      if (!impl_->stage_extent_object_locked(bytes_res.value(), next_gen, request.placement, scid, serr))
        return manifest::Result<fmt::ManifestExtentV2>::failure(manifest::ManifestErrc::incomplete_protection);
      fmt::ManifestExtentV2 sliced{scid, next_gen, sb, se - sb, scid};
      if (std::none_of(staged_extents.begin(), staged_extents.end(), [&](const auto& e) { return e.content_id == scid; }))
        staged_extents.push_back(sliced);
      return manifest::Result<fmt::ManifestExtentV2>::success(sliced);
    };
    auto plan = impl_->store->build_cow_overwrite(base_root, base_size, request.offset, request.payload.size(), ext, impl_->config.max_branch_fanout, slice_fn);
    if (!plan) return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::mutation_failure, request.inode);
    new_root = plan.value().new_root; new_size = plan.value().new_logical_size; new_blocks = std::move(plan.value().created_blocks);
  }

  const std::uint64_t ttl = request.lease_ns != 0 ? request.lease_ns : impl_->config.default_stage_lease_ns;
  const std::uint64_t exp = (request.now_ns != 0 && ttl != 0)
      ? (ttl > std::numeric_limits<std::uint64_t>::max() - request.now_ns ? std::numeric_limits<std::uint64_t>::max() : request.now_ns + ttl) : 0;
  std::vector<manifest::Digest256> staged_block_ids; staged_block_ids.reserve(new_blocks.size());
  for (std::size_t i = 0; i != new_blocks.size(); ++i) {
    if (impl_->store->block_refcount(new_blocks[i].object_id) > 0 &&
        impl_->store->fully_protected(new_blocks[i].object_id, 0, request.placement)) continue;
    auto st = impl_->store->stage_block(new_blocks[i], next_gen, request.placement, request.now_ns, ttl, i);
    if (!st) {
      for (const auto& pid : staged_block_ids) (void)impl_->store->abort_stage(pid, next_gen, request.placement);
      return durability::Result<UnifiedPrepared>::failure(durability::DurabilityErrc::mutation_failure, request.inode);
    }
    staged_block_ids.push_back(st.value());
  }
  UnifiedPrepared prep{request.operation, request.inode, expected_gen, next_gen, new_root, new_size,
                       std::move(staged_block_ids), std::move(staged_extents), exp};
  Impl::PendingOp pending{request, prep, {}, {}, {}, false, false, durability::Boundary::fsync, {}};
  if (!request.is_open_truncate) {
    for (const auto& e : prep.staged_extents)
      for (std::size_t i = 0; i != request.placement.size(); ++i)
        pending.required_extent_receipts.emplace(e.content_id, static_cast<std::uint8_t>(i));
  }
  impl_->operations.emplace(request.operation, std::move(pending));
  impl_->pending_inodes.emplace(request.inode, request.operation);
  return durability::Result<UnifiedPrepared>::success(std::move(prep));
}

durability::Result<bool> FilePublicationCoordinator::submit_receipt_v2(
    const mutation::OperationId& operation, const fmt::DurableReceiptV2& receipt) {
  if (!impl_) return durability::Result<bool>::failure(durability::DurabilityErrc::invalid_config);
  std::lock_guard lock(impl_->mutex);
  auto oit = impl_->operations.find(operation);
  if (oit == impl_->operations.end() || oit->second.aborted) {
    return durability::Result<bool>::failure(durability::DurabilityErrc::unknown_operation);
  }
  auto& op = oit->second;
  for (const auto& blk_id : op.prepared.staged_block_ids) {
    if (receipt.object_id == blk_id && receipt.data_generation == op.prepared.data_generation) {
      const auto bkey = std::make_tuple(blk_id, receipt.extent_index, receipt.shard_index);
      if (auto bit = op.received_block_receipts.find(bkey); bit != op.received_block_receipts.end()) {
        if (bit->second == receipt) return durability::Result<bool>::success(false);
        return durability::Result<bool>::failure(durability::DurabilityErrc::receipt_mismatch, op.prepared.inode);
      }
      auto rec = impl_->store->record_receipt_v2(receipt, op.request.placement);
      if (rec || rec.error().code == manifest::ManifestErrc::receipt_conflict) {
        op.received_block_receipts.emplace(bkey, receipt);
        return durability::Result<bool>::success(true);
      }
      return durability::Result<bool>::failure(durability::DurabilityErrc::receipt_mismatch, op.prepared.inode);
    }
  }
  const std::uint8_t expected_m = impl_->store->protection() == manifest::Protection::rep2 ? 1 : 2;
  for (const auto& ext : op.prepared.staged_extents) {
    if (receipt.object_id == ext.content_id && receipt.data_generation == op.prepared.data_generation) {
      if (receipt.version != fmt::kReceiptV2Version ||
          receipt.cluster_uuid != impl_->config.store_config.cluster_uuid ||
          receipt.layout_epoch != impl_->config.store_config.layout_epoch ||
          receipt.extent_index != 0 || receipt.k != 1 || receipt.m != expected_m ||
          receipt.shard_index >= op.request.placement.size() ||
          receipt.storage_node_uuid != op.request.placement[receipt.shard_index].storage_node_uuid ||
          receipt.device_uuid != op.request.placement[receipt.shard_index].device_uuid ||
          receipt.payload_length != ext.logical_length ||
          receipt.payload_blake3 != ext.content_id || receipt.seal_sequence == 0 ||
          receipt.signer_key_epoch == 0 || all_zero(receipt.ed25519_sig)) {
        return durability::Result<bool>::failure(
            durability::DurabilityErrc::receipt_mismatch, op.prepared.inode);
      }
      if (impl_->config.store_config.auth_port != nullptr &&
          !impl_->config.store_config.auth_port->verify_receipt_v2(receipt).ok()) {
        return durability::Result<bool>::failure(
            durability::DurabilityErrc::receipt_mismatch, op.prepared.inode);
      }
      if (!impl_->config.store_config.storage_targets.empty()) {
        auto* st = impl_->target_for_replica(op.request.placement[receipt.shard_index],
                                             receipt.shard_index);
        if (st && !st->verify_receipt(receipt).ok()) {
          return durability::Result<bool>::failure(
              durability::DurabilityErrc::receipt_mismatch, op.prepared.inode);
        }
      }
      const auto key = std::make_pair(ext.content_id, receipt.shard_index);
      if (auto eit = op.received_extent_receipts.find(key); eit != op.received_extent_receipts.end()) {
        if (eit->second == receipt) return durability::Result<bool>::success(false);
        return durability::Result<bool>::failure(
            durability::DurabilityErrc::receipt_mismatch, op.prepared.inode);
      }
      op.received_extent_receipts.emplace(key, receipt);
      return durability::Result<bool>::success(true);
    }
  }
  return durability::Result<bool>::failure(durability::DurabilityErrc::receipt_mismatch, op.prepared.inode);
}

durability::Result<bool> FilePublicationCoordinator::abort(const mutation::OperationId& operation) {
  if (!impl_) return durability::Result<bool>::failure(durability::DurabilityErrc::invalid_config);
  std::lock_guard lock(impl_->mutex);
  auto oit = impl_->operations.find(operation);
  if (oit == impl_->operations.end()) {
    return durability::Result<bool>::failure(durability::DurabilityErrc::unknown_operation);
  }
  if (oit->second.committed || oit->second.aborted) return durability::Result<bool>::success(false);
  for (const auto& blk_id : oit->second.prepared.staged_block_ids) {
    (void)impl_->store->abort_stage(blk_id, oit->second.prepared.data_generation, oit->second.request.placement);
  }
  oit->second.aborted = true;
  impl_->pending_inodes.erase(oit->second.prepared.inode);
  return durability::Result<bool>::success(true);
}

std::size_t FilePublicationCoordinator::evict_expired_pending(std::uint64_t now_ns) {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->evict_expired_locked(now_ns);
}

durability::Result<UnifiedCommitResult> FilePublicationCoordinator::complete(
    const mutation::OperationId& operation, durability::Boundary boundary, std::uint64_t now_ns) {
  if (!impl_) {
    return durability::Result<UnifiedCommitResult>::failure(durability::DurabilityErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  impl_->evict_expired_locked(now_ns);
  auto oit = impl_->operations.find(operation);
  if (oit == impl_->operations.end() || oit->second.aborted) {
    return durability::Result<UnifiedCommitResult>::failure(durability::DurabilityErrc::unknown_operation);
  }
  auto& op = oit->second;
  if (op.committed) {
    if (op.boundary != boundary) {
      return durability::Result<UnifiedCommitResult>::failure(
          durability::DurabilityErrc::boundary_conflict, op.prepared.inode);
    }
    auto replay = op.commit_result;
    replay.replayed = true;
    return durability::Result<UnifiedCommitResult>::success(std::move(replay));
  }
  if (!boundary_matches(op.request.mode, boundary)) {
    return durability::Result<UnifiedCommitResult>::failure(
        durability::DurabilityErrc::boundary_conflict, op.prepared.inode);
  }
  if (op.received_extent_receipts.size() != op.required_extent_receipts.size()) {
    return durability::Result<UnifiedCommitResult>::failure(
        durability::DurabilityErrc::incomplete_receipts, op.prepared.inode);
  }
  for (const auto& blk_id : op.prepared.staged_block_ids) {
    if (!impl_->store->fully_protected(blk_id, op.prepared.data_generation, op.request.placement)) {
      return durability::Result<UnifiedCommitResult>::failure(
          durability::DurabilityErrc::incomplete_receipts, op.prepared.inode);
    }
  }
  auto committed = impl_->store->commit_inode(
      op.prepared.inode, op.prepared.expected_generation, op.prepared.data_generation,
      op.prepared.manifest_root, op.prepared.logical_size);
  if (!committed) {
    return durability::Result<UnifiedCommitResult>::failure(
        durability::DurabilityErrc::mixed_generation, op.prepared.inode);
  }
  const bool data_only = boundary == durability::Boundary::fdatasync ||
                         boundary == durability::Boundary::dsync_write;
  constexpr auto kDeferred = durability::Metadata::timestamps |
                             durability::Metadata::independent_attributes;
  const auto prior = impl_->deferred_metadata.contains(op.prepared.inode)
                         ? impl_->deferred_metadata.at(op.prepared.inode)
                         : durability::Metadata::none;
  const auto comm_meta = data_only ? durability::Metadata::data_dependent
                                   : (op.request.dirty_metadata | prior);
  const auto def_meta = data_only ? (prior | (op.request.dirty_metadata & kDeferred))
                                  : durability::Metadata::none;
  if (def_meta == durability::Metadata::none) impl_->deferred_metadata.erase(op.prepared.inode);
  else impl_->deferred_metadata[op.prepared.inode] = def_meta;
  UnifiedCommitResult res{op.prepared.inode, committed.value().data_generation,
                          committed.value().version_id, committed.value().manifest_root,
                          committed.value().logical_size, boundary,
                          comm_meta, def_meta, true, true, false};
  op.committed = true;
  op.boundary = boundary;
  op.commit_result = res;
  impl_->pending_inodes.erase(op.prepared.inode);
  impl_->persist_state_locked();
  return durability::Result<UnifiedCommitResult>::success(std::move(res));
}

durability::Result<manifest::InodeVersionEntry> FilePublicationCoordinator::cow_fork(
    ports::InodeId src_inode, ports::InodeId dst_inode, core::WriteAuthority dst_authority) {
  if (!impl_) return durability::Result<manifest::InodeVersionEntry>::failure(durability::DurabilityErrc::invalid_config);
  std::lock_guard lock(impl_->mutex);
  if (!impl_->validate_authority_locked(dst_authority, dst_inode))
    return durability::Result<manifest::InodeVersionEntry>::failure(durability::DurabilityErrc::mutation_failure, dst_inode);
  if (impl_->pending_inodes.contains(dst_inode))
    return durability::Result<manifest::InodeVersionEntry>::failure(durability::DurabilityErrc::dirty_generation_exists, dst_inode);
  const auto dst_head = impl_->store->inode_head(dst_inode);
  const std::uint64_t expected_gen = dst_head ? dst_head->data_generation : 0;
  auto forked = impl_->store->cow_fork_inode(src_inode, dst_inode, expected_gen, expected_gen + 1);
  return forked ? durability::Result<manifest::InodeVersionEntry>::success(std::move(forked).value())
                : durability::Result<manifest::InodeVersionEntry>::failure(durability::DurabilityErrc::mutation_failure, dst_inode);
}

ports::Result<core::Bytes> FilePublicationCoordinator::read(
    ports::InodeId inode, std::uint64_t offset, std::size_t length) const {
  if (!impl_) return ports::Result<core::Bytes>::failure(ports::PortErrc::invalid_argument, "uninitialized");
  return impl_->store->read_range(inode, offset, length,
      [this](const fmt::ManifestExtentV2& ext, std::uint64_t ro, std::size_t c) { return impl_->read_extent_slice(ext, ro, c); });
}
ports::Result<core::Bytes> FilePublicationCoordinator::read_version(
    ports::InodeId inode, const manifest::Digest256& version_id, std::uint64_t offset, std::size_t length) const {
  if (!impl_) return ports::Result<core::Bytes>::failure(ports::PortErrc::invalid_argument, "uninitialized");
  return impl_->store->read_version(inode, version_id, offset, length,
      [this](const fmt::ManifestExtentV2& ext, std::uint64_t ro, std::size_t c) { return impl_->read_extent_slice(ext, ro, c); });
}
ports::Result<core::Bytes> FilePublicationCoordinator::read_generation(
    ports::InodeId inode, std::uint64_t data_generation, std::uint64_t offset, std::size_t length) const {
  if (!impl_) return ports::Result<core::Bytes>::failure(ports::PortErrc::invalid_argument, "uninitialized");
  return impl_->store->read_generation(inode, data_generation, offset, length,
      [this](const fmt::ManifestExtentV2& ext, std::uint64_t ro, std::size_t c) { return impl_->read_extent_slice(ext, ro, c); });
}
ports::Result<std::vector<manifest::ManifestDiffEntry>> FilePublicationCoordinator::diff_manifests(
    const manifest::Digest256& root_a, const manifest::Digest256& root_b, manifest::ManifestDiffStats* stats) const {
  if (!impl_) return ports::Result<std::vector<manifest::ManifestDiffEntry>>::failure(ports::PortErrc::invalid_argument, "uninitialized");
  return impl_->store->diff_manifests(root_a, root_b, stats);
}
bool FilePublicationCoordinator::has_pending_inode(ports::InodeId inode) const {
  if (!impl_) return false;
  std::lock_guard lock(impl_->mutex); return impl_->pending_inodes.contains(inode);
}
ports::ManifestReader* FilePublicationCoordinator::manifest_reader() noexcept { return impl_ ? impl_->store.get() : nullptr; }
manifest::ManifestStoreV2* FilePublicationCoordinator::manifest_store() noexcept { return impl_ ? impl_->store.get() : nullptr; }

}  // namespace harnessfs::file
