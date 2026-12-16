#include <harnessfs/versioning/version_catalog.hpp>

#include <harnessfs/edition/decision.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <set>

namespace harnessfs::versioning {
namespace {

using namespace_core::CfId;
using namespace_core::InodeKindV2;
using namespace_core::InodeRecordV2;
using namespace_core::InodeVersionFieldsUpdate;
using namespace_core::KvBytes;
using namespace_core::KvReader;
using namespace_core::OverlayDescriptorV21;
using namespace_core::OverlayDirManager;
using namespace_core::OverlayResolverKind;
using namespace_core::OverlayState;
using namespace_core::ScopedKvAccessor;
using namespace_core::UnifiedMetadataStateMachine;
using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;
using platform::ports::Bytes;
using platform::ports::Digest256;
using platform::ports::InodeId;
using platform::ports::Uuid;
using namespace namespace_core::kv_codec;

constexpr std::uint8_t kTagHotRecord = 0x01, kTagHotGenIdx = 0x02, kTagHotCoalesce = 0x03;
constexpr std::uint8_t kTagRefTag = 0x01, kTagRefBranch = 0x02, kTagRefInodePolicy = 0x03,
                       kTagRefPolicyById = 0x04, kTagRefPinCount = 0x05, kTagRefArchiveDir = 0x06,
                       kTagRefArchivedIno = 0x07, kTagRefColdBlockGen = 0x09;
constexpr std::uint8_t kTagVerPinSession = 0x05, kTagVerPinInode = 0x06, kTagVerPinMeta = 0x07;
constexpr std::uint8_t kTagOverlayNextSlot = 0x05;
constexpr std::size_t kMaxRefNameBytes = 255;

template <class T> PR<T> err_res(PE code, int err, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err));
  pe.sys_errno = err;
  return PR<T>::failure(std::move(pe));
}
PS err_st(PE code, int err, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err));
  pe.sys_errno = err;
  return PS::failure(std::move(pe));
}
bool valid_ref_name(std::string_view name) noexcept {
  return !name.empty() && name.size() <= kMaxRefNameBytes &&
         name.find('/') == std::string_view::npos && name.find('\0') == std::string_view::npos;
}
void write_u8(Bytes& out, std::uint8_t v) { out.push_back(v); }
void write_u16(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
}
void write_u32(Bytes& out, std::uint32_t v) {
  for (unsigned s = 0; s < 32; s += 8) out.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU));
}
void write_u64(Bytes& out, std::uint64_t v) {
  for (unsigned s = 0; s < 64; s += 8) out.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU));
}
template <std::size_t N> void write_fixed(Bytes& out, const std::array<std::uint8_t, N>& arr) {
  out.insert(out.end(), arr.begin(), arr.end());
}
bool read_u8_b(std::span<const std::uint8_t> in, std::size_t& off, std::uint8_t& v) {
  if (in.size() - off < 1) return false;
  v = in[off++]; return true;
}
bool read_u16_b(std::span<const std::uint8_t> in, std::size_t& off, std::uint16_t& v) {
  if (in.size() - off < 2) return false;
  v = static_cast<std::uint16_t>(in[off]) | (static_cast<std::uint16_t>(in[off + 1]) << 8U);
  off += 2; return true;
}
bool read_u64_b(std::span<const std::uint8_t> in, std::size_t& off, std::uint64_t& v) {
  if (in.size() - off < 8) return false;
  v = 0; for (unsigned s = 0; s < 64; s += 8) v |= static_cast<std::uint64_t>(in[off++]) << s;
  return true;
}
bool read_u32_b(std::span<const std::uint8_t> in, std::size_t& off, std::uint32_t& v) {
  if (in.size() - off < 4) return false;
  v = 0; for (unsigned s = 0; s < 32; s += 8) v |= static_cast<std::uint32_t>(in[off++]) << s;
  return true;
}
template <std::size_t N> bool read_fixed_b(std::span<const std::uint8_t> in, std::size_t& off, std::array<std::uint8_t, N>& arr) {
  if (in.size() - off < N) return false;
  std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), N, arr.begin());
  off += N; return true;
}

KvBytes hot_record_key(InodeId ino, const Digest256& vid) { KvBytes k; append_u8(k, kTagHotRecord); append_be64(k, ino); append_raw(k, vid); return k; }
KvBytes hot_gen_key(InodeId ino, std::uint64_t gen) { KvBytes k; append_u8(k, kTagHotGenIdx); append_be64(k, ino); append_be64(k, gen); return k; }
KvBytes hot_coalesce_key(InodeId ino) { KvBytes k; append_u8(k, kTagHotCoalesce); append_be64(k, ino); return k; }
KvBytes ref_key(VersionRefKind kind, InodeId ino, std::string_view name) {
  KvBytes k; append_u8(k, kind == VersionRefKind::tag ? kTagRefTag : kTagRefBranch); append_be64(k, ino); append_str(k, name); return k;
}
KvBytes inode_policy_key(InodeId ino) { KvBytes k; append_u8(k, kTagRefInodePolicy); append_be64(k, ino); return k; }
KvBytes policy_by_id_key(const Digest256& id) { KvBytes k; append_u8(k, kTagRefPolicyById); append_raw(k, id); return k; }
KvBytes pin_count_key(InodeId ino, const Digest256& vid) { KvBytes k; append_u8(k, kTagRefPinCount); append_be64(k, ino); append_raw(k, vid); return k; }
KvBytes archive_dir_key(InodeId parent, std::uint64_t seq, std::string_view name) {
  KvBytes k; append_u8(k, kTagRefArchiveDir); append_be64(k, parent); append_be64(k, seq); append_str(k, name); return k;
}
KvBytes archived_inode_key(InodeId ino) { KvBytes k; append_u8(k, kTagRefArchivedIno); append_be64(k, ino); return k; }
KvBytes cold_block_gen_key(const Digest256& bid) { KvBytes k; append_u8(k, kTagRefColdBlockGen); append_raw(k, bid); return k; }
KvBytes ver_pin_session_key(const Uuid& sid, std::uint64_t pid) { KvBytes k; append_u8(k, kTagVerPinSession); append_raw(k, sid); append_be64(k, pid); return k; }
KvBytes ver_pin_inode_key(InodeId ino, const Digest256& vid, std::uint64_t pid) {
  KvBytes k; append_u8(k, kTagVerPinInode); append_be64(k, ino); append_raw(k, vid); append_be64(k, pid); return k;
}
KvBytes ver_pin_meta_key() { KvBytes k; append_u8(k, kTagVerPinMeta); append_str(k, "meta"); return k; }
KvBytes overlay_next_slot_key() { KvBytes k; append_u8(k, kTagOverlayNextSlot); append_str(k, "next_slot"); return k; }

KvBytes encode_policy(const VersionRetentionPolicy& p) {
  KvBytes out;
  append_raw(out, p.policy_id); append_u8(out, static_cast<std::uint8_t>(p.mode));
  append_le64(out, p.min_interval_ms); append_le64(out, p.max_versions);
  append_le64(out, p.max_age_seconds); append_le64(out, p.max_retained_bytes);
  append_u8(out, p.archive_on_unlink ? 1U : 0U); append_u8(out, p.inheritable ? 1U : 0U);
  return out;
}
PR<VersionRetentionPolicy> decode_policy(std::span<const std::byte> data) {
  if (data.size() != 67) return PR<VersionRetentionPolicy>::failure(PE::corrupt_data, "corrupt policy");
  VersionRetentionPolicy p; std::size_t off = 0;
  for (auto& b : p.policy_id) b = std::to_integer<std::uint8_t>(data[off++]);
  std::uint8_t m = 0, aou = 0, inh = 0;
  if (!read_u8(data, off, m) || !read_le64(data, off, p.min_interval_ms) || !read_le64(data, off, p.max_versions) ||
      !read_le64(data, off, p.max_age_seconds) || !read_le64(data, off, p.max_retained_bytes) ||
      !read_u8(data, off, aou) || !read_u8(data, off, inh) || off != data.size())
    return PR<VersionRetentionPolicy>::failure(PE::corrupt_data, "corrupt policy fields");
  p.mode = static_cast<RetentionMode>(m); p.archive_on_unlink = (aou != 0); p.inheritable = (inh != 0);
  return PR<VersionRetentionPolicy>::success(p);
}
KvBytes encode_archive_entry(const UnlinkArchiveEntry& e) {
  KvBytes out;
  append_le64(out, e.ino); append_le64(out, e.inode_gen); append_u8(out, static_cast<std::uint8_t>(e.kind));
  append_le32(out, e.mode); append_le32(out, e.uid); append_le32(out, e.gid); append_le64(out, e.size_bytes);
  append_raw(out, e.manifest_root); append_raw(out, e.head_version_id); append_raw(out, e.history_chain_root);
  append_le64(out, e.last_parent); append_le64(out, e.unlink_seq);
  append_le32(out, static_cast<std::uint32_t>(e.name.size())); append_str(out, e.name);
  return out;
}
PR<UnlinkArchiveEntry> decode_archive_entry(std::span<const std::byte> data) {
  if (data.size() < 153) return PR<UnlinkArchiveEntry>::failure(PE::corrupt_data, "corrupt unlink archive");
  UnlinkArchiveEntry e; std::size_t off = 0; std::uint8_t k = 0; std::uint32_t nlen = 0;
  if (!read_le64(data, off, e.ino) || !read_le64(data, off, e.inode_gen) || !read_u8(data, off, k) ||
      !read_le32(data, off, e.mode) || !read_le32(data, off, e.uid) || !read_le32(data, off, e.gid) ||
      !read_le64(data, off, e.size_bytes))
    return PR<UnlinkArchiveEntry>::failure(PE::corrupt_data, "corrupt archive header");
  e.kind = static_cast<InodeKindV2>(k);
  for (auto& b : e.manifest_root) b = std::to_integer<std::uint8_t>(data[off++]);
  for (auto& b : e.head_version_id) b = std::to_integer<std::uint8_t>(data[off++]);
  for (auto& b : e.history_chain_root) b = std::to_integer<std::uint8_t>(data[off++]);
  if (!read_le64(data, off, e.last_parent) || !read_le64(data, off, e.unlink_seq) ||
      !read_le32(data, off, nlen) || data.size() - off != nlen)
    return PR<UnlinkArchiveEntry>::failure(PE::corrupt_data, "corrupt archive tail");
  e.name.assign(reinterpret_cast<const char*>(data.data() + off), nlen);
  return PR<UnlinkArchiveEntry>::success(std::move(e));
}
bool prefix_has_any(const KvReader& reader, CfId cf, std::span<const std::byte> pfx) {
  bool found = false;
  (void)reader.scan_prefix(cf, pfx, [&](std::span<const std::byte>, std::span<const std::byte>) { found = true; return false; });
  return found;
}
std::vector<std::byte> to_kv_bytes(std::span<const std::uint8_t> in) {
  std::vector<std::byte> out(in.size());
  for (std::size_t i = 0; i != in.size(); ++i) out[i] = static_cast<std::byte>(in[i]);
  return out;
}
PR<format::VersionRecordV2> decode_hot_vr(std::span<const std::byte> val) {
  auto dec = format::decode_version_record_v2(platform::crypto::as_bytes(val));
  return dec ? PR<format::VersionRecordV2>::success(std::move(dec).value())
             : PR<format::VersionRecordV2>::failure(PE::corrupt_data, "corrupt HFVR v2");
}
Digest256 blake3_bytes(std::span<const std::uint8_t> data) noexcept { return platform::crypto::blake3_256(data); }
bool same_digest(const Digest256& a, const Digest256& b) noexcept { return std::memcmp(a.data(), b.data(), a.size()) == 0; }

PS write_cold_hfvh_block(platform::ports::StorageTargetPort& port, const VersionCatalogConfig& cfg,
                         const format::VersionHistoryBlockV2& blk, ScopedKvAccessor& kv, Digest256& out_block_id) {
  auto encoded = format::encode_version_history_v2(blk);
  if (!encoded) return err_st(PE::invalid_argument, EINVAL, "HFVH encode failed");
  const Digest256 block_id = blake3_bytes(encoded.value());
  const std::uint64_t blk_gen = blk.records.empty() ? 1ULL : std::max<std::uint64_t>(1ULL, blk.records.back().data_gen);
  const std::uint8_t m = cfg.storage_nodes <= 2 ? 1U : 2U;
  const std::uint8_t total_shards = static_cast<std::uint8_t>(1U + m);

  format::PersistentHeaderV2 hdr{};
  hdr.cluster_uuid = cfg.cluster_uuid;
  if (platform::cluster::is_all_zero(hdr.cluster_uuid)) hdr.cluster_uuid[0] = 1U;
  hdr.object_id = block_id; hdr.data_generation = blk_gen; hdr.extent_index = 0;
  hdr.layout_epoch = std::max<std::uint64_t>(1ULL, cfg.layout_epoch);
  hdr.k = 1U; hdr.m = m; hdr.codec = (m == 1U) ? format::Codec::rep2 : format::Codec::rep3;
  hdr.logical_length = static_cast<std::uint32_t>(encoded.value().size());
  hdr.payload_length = hdr.logical_length; hdr.payload_blake3 = block_id;
  hdr.required_format_features = format::kBaseV11Feature | format::kFileVersionControlFeature;

  std::vector<platform::ports::SealedShardInfo> sealed; sealed.reserve(total_shards);
  for (std::uint8_t s = 0; s != total_shards; ++s) {
    hdr.shard_index = s;
    platform::ports::StorageObjectKey key{block_id, blk_gen, 0ULL, s};
    platform::ports::StorageShardTarget target{};
    if (s < cfg.cold_targets.size()) target = cfg.cold_targets[s];
    else { target.node_uuid[0] = static_cast<std::uint8_t>(s + 1U); target.device_uuid[0] = static_cast<std::uint8_t>(s + 101U); }
    platform::ports::StageShardRequest req{hdr.cluster_uuid, key, target, hdr, encoded.value(), hdr.layout_epoch};
    if (auto st = port.stage_shard(req); !st) return st;
    auto sres = port.seal_shard(req);
    if (!sres) return PS::failure(sres.error());
    sealed.push_back(std::move(sres).value());
  }
  if (auto st = port.publish_locator({{block_id, blk_gen, 0ULL, 0U}, hdr.layout_epoch, std::move(sealed)}); !st) return st;
  KvBytes gen_val; append_le64(gen_val, blk_gen);
  if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, cold_block_gen_key(block_id), gen_val); !st) return st;
  out_block_id = block_id;
  return PS::success();
}

PR<format::VersionHistoryBlockV2> read_cold_hfvh_block(
    const platform::ports::StorageTargetPort& port, const KvReader& reader,
    const Digest256& block_id, const VersionCatalogConfig& cfg) {
  std::uint64_t blk_gen = 0;
  if (auto gr = reader.get(CfId::cf_version_refs, cold_block_gen_key(block_id));
      gr && gr.value().has_value() && gr.value()->size() == 8) {
    std::size_t off = 0; (void)read_le64(*gr.value(), off, blk_gen);
  }
  auto res = port.read_shard({{block_id, blk_gen, 0ULL, 0U}, std::max<std::uint64_t>(1ULL, cfg.layout_epoch), true});
  if (!res) return PR<format::VersionHistoryBlockV2>::failure(res.error());
  if (!same_digest(blake3_bytes(res.value().payload), block_id))
    return PR<format::VersionHistoryBlockV2>::failure(PE::corrupt_data, "HFVH digest mismatch");
  auto dec = format::decode_version_history_v2(res.value().payload);
  return dec ? PR<format::VersionHistoryBlockV2>::success(std::move(dec).value())
             : PR<format::VersionHistoryBlockV2>::failure(PE::corrupt_data, "corrupt HFVH block");
}

PR<Digest256> persist_hot_vr(const format::VersionRecordV2& rec, InodeId ino, ScopedKvAccessor& kv) {
  auto vid_res = format::compute_version_id_v2(rec);
  if (!vid_res) return err_res<Digest256>(PE::invalid_argument, EINVAL, "compute_version_id_v2 failed");
  const Digest256 vid = vid_res.value();
  auto enc = format::encode_version_record_v2(rec);
  if (!enc) return err_res<Digest256>(PE::invalid_argument, EINVAL, "encode_version_record_v2 failed");
  if (auto st = kv.put_versioning_cf(CfId::cf_versions_hot, hot_record_key(ino, vid), to_kv_bytes(enc.value())); !st)
    return PR<Digest256>::failure(st.error());
  std::array<std::byte, 32> vid_bytes{};
  for (std::size_t i = 0; i != 32; ++i) vid_bytes[i] = static_cast<std::byte>(vid[i]);
  if (auto st = kv.put_versioning_cf(CfId::cf_versions_hot, hot_gen_key(ino, rec.data_gen), vid_bytes); !st)
    return PR<Digest256>::failure(st.error());
  return PR<Digest256>::success(vid);
}

}  // namespace

Digest256 compute_retention_policy_id(const VersionRetentionPolicy& policy) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(std::string_view("HFS-VER-POLICY-v2\0", 18));
  h.update(std::array<std::uint8_t, 1>{static_cast<std::uint8_t>(policy.mode)});
  h.update_le64(policy.min_interval_ms); h.update_le64(policy.max_versions);
  h.update_le64(policy.max_age_seconds); h.update_le64(policy.max_retained_bytes);
  h.update(std::array<std::uint8_t, 2>{policy.archive_on_unlink ? std::uint8_t{1} : std::uint8_t{0},
                                        policy.inheritable ? std::uint8_t{1} : std::uint8_t{0}});
  return h.finalize();
}

PS InMemoryColdStorageTarget::stage_shard(const platform::ports::StageShardRequest& req) {
  std::lock_guard lock(mutex_);
  auto& shard = shards_[req.key.content_id][req.key.shard_index];
  shard.header = req.header; shard.payload.assign(req.payload.begin(), req.payload.end()); shard.sealed = false;
  return PS::success();
}
PR<platform::ports::SealedShardInfo> InMemoryColdStorageTarget::seal_shard(const platform::ports::StageShardRequest& req) {
  std::lock_guard lock(mutex_);
  auto it = shards_.find(req.key.content_id);
  if (it == shards_.end()) return err_res<platform::ports::SealedShardInfo>(PE::not_found, ENOENT, "shard not staged");
  auto sit = it->second.find(req.key.shard_index);
  if (sit == it->second.end()) return err_res<platform::ports::SealedShardInfo>(PE::not_found, ENOENT, "shard index missing");
  sit->second.sealed = true;
  if (sit->second.segment_id == 0) sit->second.segment_id = next_segment_id_++;
  format::DurableReceiptV2 receipt{};
  receipt.cluster_uuid = req.cluster_uuid; receipt.object_id = req.key.content_id;
  receipt.data_generation = req.key.generation; receipt.extent_index = req.key.extent_index;
  receipt.layout_epoch = req.layout_epoch; receipt.storage_node_uuid = req.target.node_uuid;
  receipt.device_uuid = req.target.device_uuid; receipt.shard_index = req.key.shard_index;
  receipt.k = req.header.k; receipt.m = req.header.m;
  receipt.payload_length = static_cast<std::uint32_t>(sit->second.payload.size());
  receipt.payload_blake3 = blake3_bytes(sit->second.payload);
  receipt.seal_sequence = sit->second.segment_id; receipt.signer_key_epoch = 1; receipt.ed25519_sig[0] = 1;
  return PR<platform::ports::SealedShardInfo>::success({req.target, sit->second.segment_id, receipt});
}
PR<platform::ports::ReadShardResult> InMemoryColdStorageTarget::read_shard(const platform::ports::ReadShardRequest& req) const {
  std::lock_guard lock(mutex_);
  auto it = shards_.find(req.key.content_id);
  if (it == shards_.end() || it->second.empty())
    return err_res<platform::ports::ReadShardResult>(PE::not_found, ENOENT, "cold block missing");
  auto sit = it->second.find(req.key.shard_index);
  if (sit == it->second.end()) sit = it->second.begin();
  return PR<platform::ports::ReadShardResult>::success({sit->second.header, sit->second.payload});
}
PS InMemoryColdStorageTarget::verify_receipt(const format::DurableReceiptV2& r) const {
  return r.signer_key_epoch == 0 ? PS::failure(PE::invalid_argument, "zero receipt epoch") : PS::success();
}
PS InMemoryColdStorageTarget::publish_locator(const platform::ports::LocatorRecord& rec) {
  std::lock_guard lock(mutex_); locators_[rec.key.content_id] = rec; return PS::success();
}
PR<platform::ports::LocatorRecord> InMemoryColdStorageTarget::lookup_locator(const platform::ports::StorageObjectKey& key) const {
  std::lock_guard lock(mutex_); auto it = locators_.find(key.content_id);
  return it == locators_.end() ? err_res<platform::ports::LocatorRecord>(PE::not_found, ENOENT, "locator missing")
                               : PR<platform::ports::LocatorRecord>::success(it->second);
}
PS InMemoryColdStorageTarget::erase(const platform::ports::EraseProofRequest& req) {
  std::lock_guard lock(mutex_); shards_.erase(req.key.content_id); locators_.erase(req.key.content_id); return PS::success();
}
PS InMemoryColdStorageTarget::forget_segment(std::uint64_t) { return PS::success(); }
std::size_t InMemoryColdStorageTarget::stored_block_count() const { std::lock_guard lock(mutex_); return shards_.size(); }

VersionCatalog::VersionCatalog(VersionCatalogConfig config) : config_(std::move(config)) {
  if (config_.hot_window_limit == 0) config_.hot_window_limit = kDefaultHotWindowLimit;
  if (config_.spill_batch_size == 0) config_.spill_batch_size = 1;
  else if (config_.spill_batch_size > format::kMaximumVersionHistoryRecords)
    config_.spill_batch_size = format::kMaximumVersionHistoryRecords;
  if (config_.cold_storage_port != nullptr) cold_storage_ = config_.cold_storage_port;
  else { owned_cold_storage_ = std::make_unique<InMemoryColdStorageTarget>(); cold_storage_ = owned_cold_storage_.get(); }
  if (config_.snapshot_catalog != nullptr) snapshot_catalog_ = config_.snapshot_catalog;
  else { owned_snapshot_catalog_ = std::make_unique<snapshot::SnapshotCatalogV2>(); snapshot_catalog_ = owned_snapshot_catalog_.get(); }
  snapshot_resolver_ = snapshot_catalog_;
  recall_hook_ = config_.recall_hook;
}

void VersionCatalog::register_handlers(UnifiedMetadataStateMachine& sm) {
  sm_ = &sm;
  if (recall_hook_ == nullptr) recall_hook_ = sm.file_write_recall_hook();
  if (snapshot_catalog_ != nullptr) { snapshot_catalog_->register_handlers(sm); snapshot_resolver_ = snapshot_catalog_; }
  sm.set_lifecycle_observer(this);

  auto wrap_vid = [](PR<Digest256> res) -> PR<Bytes> {
    if (!res) return PR<Bytes>::failure(res.error());
    return PR<Bytes>::success(Bytes(res.value().begin(), res.value().end()));
  };
  auto wrap_u64 = [](PR<std::uint64_t> res) -> PR<Bytes> {
    if (!res) return PR<Bytes>::failure(res.error());
    Bytes out; write_u64(out, res.value()); return PR<Bytes>::success(std::move(out));
  };
  auto wrap_st = [](PS st) -> PR<Bytes> {
    return st ? PR<Bytes>::success(Bytes{}) : PR<Bytes>::failure(st.error());
  };
  using Op = format::RaftCommandKindV2;
  sm.register_command_handler(static_cast<std::uint16_t>(Op::expire_session),
      [this, wrap_u64](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t) -> PR<Bytes> {
        if (req.command.body.size() < 16) return err_res<Bytes>(PE::invalid_argument, EINVAL, "missing session_id");
        Uuid sid{}; std::copy_n(req.command.body.begin(), 16, sid.begin());
        return wrap_u64(expire_session_version_pins(sid, kv));
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::commit_version),
      [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        auto cmd = decode_commit_body(req.command.body);
        return cmd ? wrap_vid(commit_version(cmd.value(), req.scope.cluster_uuid, kv, seq)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::restore_version),
      [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        auto cmd = decode_restore_body(req.command.body);
        return cmd ? wrap_vid(restore_version(cmd.value(), req.scope.cluster_uuid, kv, seq)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::pin_version),
      [this, wrap_st](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t) -> PR<Bytes> {
        auto cmd = decode_pin_body(req.command.body);
        return cmd ? wrap_st(pin_version(cmd.value(), kv)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::unpin_version),
      [this, wrap_st](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t) -> PR<Bytes> {
        auto cmd = decode_pin_body(req.command.body);
        return cmd ? wrap_st(unpin_version(cmd.value(), kv)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::set_version_ref),
      [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        auto cmd = decode_set_ref_body(req.command.body);
        return cmd ? wrap_vid(set_version_ref(cmd.value(), req.scope.cluster_uuid, kv, seq)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::delete_version_ref),
      [this, wrap_st](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t) -> PR<Bytes> {
        auto cmd = decode_delete_ref_body(req.command.body);
        return cmd ? wrap_st(delete_version_ref(cmd.value(), kv)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::set_version_policy),
      [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        auto cmd = decode_set_policy_body(req.command.body);
        return cmd ? wrap_vid(set_version_policy(cmd.value(), kv, seq)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::prune_versions),
      [this, wrap_u64](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        auto cmd = decode_prune_body(req.command.body);
        return cmd ? wrap_u64(prune_versions(cmd.value(), kv, seq)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::cow_fork_file),
      [this, wrap_vid](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        auto cmd = decode_cow_fork_file_body(req.command.body);
        return cmd ? wrap_vid(cow_fork_file(cmd.value(), req.scope.cluster_uuid, kv, seq)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::overlay_fork_tree),
      [this](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        if (req.command.body.size() > kMaxOverlayForkBodyBytes)
          return err_res<Bytes>(PE::invalid_argument, E2BIG, "overlay_fork_tree > 512 B");
        auto cmd = decode_overlay_fork_tree_body(req.command.body);
        if (!cmd) return PR<Bytes>::failure(cmd.error());
        auto res = overlay_fork_tree(cmd.value(), kv, seq);
        if (!res) return PR<Bytes>::failure(res.error());
        Bytes out; write_u32(out, res.value().slot_id); write_u64(out, res.value().overlay_root_ino);
        write_u64(out, res.value().base_snapshot_id); write_u64(out, res.value().base_snapshot_seq);
        return PR<Bytes>::success(std::move(out));
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::open_version_pin),
      [this, wrap_u64](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t seq) -> PR<Bytes> {
        auto cmd = decode_open_version_pin_body(req.command.body);
        return cmd ? wrap_u64(open_version_pin(cmd.value(), kv, seq)) : PR<Bytes>::failure(cmd.error());
      });
  sm.register_command_handler(static_cast<std::uint16_t>(Op::release_version_pin),
      [this, wrap_st](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t) -> PR<Bytes> {
        auto cmd = decode_release_version_pin_body(req.command.body);
        return cmd ? wrap_st(release_version_pin(cmd.value(), kv)) : PR<Bytes>::failure(cmd.error());
      });
}

PS VersionCatalog::on_before_write_or_truncate(
    InodeId ino, std::uint64_t expected_data_gen, ScopedKvAccessor& kv, std::uint64_t seq) {
  auto rec = kv.read_inode(ino);
  if (!rec) return PS::failure(rec.error());
  if (rec.value().kind != InodeKindV2::regular) return err_st(PE::invalid_argument, EISDIR, "cannot version dir");
  if (expected_data_gen != 0 && rec.value().data_generation != expected_data_gen)
    return err_st(PE::conflict, EAGAIN, "data_generation CAS mismatch");
  if (!platform::cluster::is_all_zero(rec.value().manifest_root) &&
      platform::cluster::is_all_zero(rec.value().head_version_id)) {
    CommitVersionCommandV2 cmd{ino, rec.value().data_generation, rec.value().manifest_root,
        rec.value().size_bytes, rec.value().manifest_root, static_cast<std::uint64_t>(rec.value().mtime_ns),
        rec.value().uid, rec.value().gid, rec.value().mode, 0, true};
    Uuid cuuid = config_.cluster_uuid; if (platform::cluster::is_all_zero(cuuid)) cuuid[0] = 1U;
    auto vid = commit_version(cmd, cuuid, kv, seq);
    if (!vid) return PS::failure(vid.error());
  }
  return PS::success();
}

PS VersionCatalog::on_unlink_nlink_zero(
    InodeId ino, InodeId last_parent, std::string_view name, std::uint64_t seq,
    const InodeRecordV2& inode, ScopedKvAccessor& kv) {
  if (inode.nlink != 0) return PS::success();
  auto p_res = get_effective_policy(kv.reader(), ino);
  if (!p_res) return PS::failure(p_res.error());
  auto eff = p_res.value();
  if (!eff && last_parent != 0) {
    auto par_res = get_effective_policy(kv.reader(), last_parent);
    if (!par_res) return PS::failure(par_res.error());
    if (par_res.value() && par_res.value()->inheritable) eff = par_res.value();
  }
  if (!eff || !eff->archive_on_unlink) return PS::success();
  UnlinkArchiveEntry entry{ino, inode.inode_gen, inode.kind, inode.mode, inode.uid, inode.gid,
      inode.size_bytes, inode.manifest_root, inode.head_version_id, inode.history_chain_root,
      last_parent, seq, std::string(name)};
  if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, archive_dir_key(last_parent, seq, name),
                                     encode_archive_entry(entry)); !st) return st;
  const std::array<std::byte, 1> marker{std::byte{1}};
  if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, archived_inode_key(ino), marker); !st) return st;
  { std::lock_guard lock(archived_mu_); recently_archived_inodes_.insert(ino); }
  return PS::success();
}

bool VersionCatalog::can_reclaim_inode(InodeId ino, const KvReader& reader) const {
  { std::lock_guard lock(archived_mu_); if (recently_archived_inodes_.contains(ino)) return false; }
  if (auto ar = reader.get(CfId::cf_version_refs, archived_inode_key(ino)); ar && ar.value().has_value()) return false;
  for (std::uint8_t tag : {kTagVerPinInode, std::uint8_t{0x02}}) {
    KvBytes pfx; append_u8(pfx, tag); append_be64(pfx, ino);
    if (prefix_has_any(reader, CfId::cf_open_pins, pfx)) return false;
  }
  for (std::uint8_t tag : {kTagRefTag, kTagRefBranch, kTagRefPinCount}) {
    KvBytes pfx; append_u8(pfx, tag); append_be64(pfx, ino);
    if (prefix_has_any(reader, CfId::cf_version_refs, pfx)) return false;
  }
  if (auto pol = get_effective_policy(reader, ino); pol && pol.value() && pol.value()->archive_on_unlink) return false;
  if (auto iraw = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(ino));
      iraw && iraw.value().has_value()) {
    if (auto irec = UnifiedMetadataStateMachine::decode_inode(*iraw.value());
        irec && (!platform::cluster::is_all_zero(irec.value().head_version_id) || irec.value().retained_version_count > 0) &&
        snapshot_catalog_ != nullptr) {
      if (auto seqs = snapshot_catalog_->pinned_sequences(reader); seqs && !seqs.value().empty()) return false;
    }
  }
  return true;
}

PR<Digest256> VersionCatalog::commit_version(
    const CommitVersionCommandV2& cmd, const Uuid& cluster_uuid, ScopedKvAccessor& kv, std::uint64_t seq) {
  if (cmd.ino == 0 || seq == 0 || platform::cluster::is_all_zero(cluster_uuid))
    return err_res<Digest256>(PE::invalid_argument, EINVAL, "invalid commit_version args");
  auto ino_res = kv.read_inode(cmd.ino);
  if (!ino_res) return PR<Digest256>::failure(ino_res.error());
  const auto& inode = ino_res.value();
  if (inode.kind != InodeKindV2::regular) return err_res<Digest256>(PE::invalid_argument, EISDIR, "not regular");
  if (cmd.expected_data_gen != 0 && inode.data_generation != cmd.expected_data_gen)
    return err_res<Digest256>(PE::conflict, EAGAIN, "data_generation CAS mismatch");
  auto eff_pol = get_effective_policy(kv.reader(), cmd.ino);
  if (!eff_pol) return PR<Digest256>::failure(eff_pol.error());

  bool coalesced_replace_head = false;
  Digest256 parent_vid = inode.head_version_id;
  const std::uint64_t next_data_gen = platform::cluster::is_all_zero(inode.head_version_id)
      ? std::max<std::uint64_t>(1ULL, inode.data_generation) : inode.data_generation + 1ULL;
  std::uint64_t last_auto_ns = 0, last_auto_seq = 0;
  if (auto crow = kv.reader().get(CfId::cf_versions_hot, hot_coalesce_key(cmd.ino));
      crow && crow.value().has_value() && crow.value()->size() >= 16) {
    std::size_t off = 0; (void)read_le64(*crow.value(), off, last_auto_ns); (void)read_le64(*crow.value(), off, last_auto_seq);
  }
  if (cmd.is_auto_version && eff_pol.value() && eff_pol.value()->mode != RetentionMode::manual &&
      eff_pol.value()->min_interval_ms > 0 && last_auto_ns != 0 && cmd.created_ns >= last_auto_ns &&
      (cmd.created_ns - last_auto_ns) < eff_pol.value()->min_interval_ms * 1'000'000ULL &&
      !platform::cluster::is_all_zero(inode.head_version_id)) {
    if (auto prot = is_version_protected(kv.reader(), cmd.ino, inode.head_version_id); prot && !prot.value()) {
      if (auto old_head = get_version(kv.reader(), cmd.ino, inode.head_version_id); old_head && old_head.value().has_value()) {
        parent_vid = old_head.value()->parent_vid; coalesced_replace_head = true;
      }
    }
  }

  format::VersionRecordV2 rec{format::kVersionRecordV2Version, cluster_uuid, inode.ino, inode.inode_gen, next_data_gen,
      parent_vid, {}, cmd.manifest_root, cmd.logical_bytes, cmd.content_digest, seq, cmd.created_ns,
      cmd.uid, cmd.gid, cmd.mode, cmd.immutable_flags, {}};
  auto hot_res = list_hot_versions(kv.reader(), cmd.ino);
  if (!hot_res) return PR<Digest256>::failure(hot_res.error());
  auto hot = std::move(hot_res).value();

  if (coalesced_replace_head) {
    if (auto st = kv.del_versioning_cf(CfId::cf_versions_hot, hot_record_key(cmd.ino, inode.head_version_id)); !st)
      return PR<Digest256>::failure(st.error());
    if (auto st = kv.del_versioning_cf(CfId::cf_versions_hot, hot_gen_key(cmd.ino, inode.data_generation)); !st)
      return PR<Digest256>::failure(st.error());
    hot.erase(std::remove_if(hot.begin(), hot.end(),
                             [&](const format::VersionRecordV2& r) { return r.data_gen == inode.data_generation; }),
              hot.end());
  }
  auto vid_res = persist_hot_vr(rec, cmd.ino, kv);
  if (!vid_res) return vid_res;
  const Digest256 vid = vid_res.value();
  hot.push_back(rec);

  if (!coalesced_replace_head && cmd.is_auto_version) {
    KvBytes cval; append_le64(cval, cmd.created_ns); append_le64(cval, seq);
    if (auto st = kv.put_versioning_cf(CfId::cf_versions_hot, hot_coalesce_key(cmd.ino), cval); !st)
      return PR<Digest256>::failure(st.error());
  }

  Digest256 new_chain_root = inode.history_chain_root;
  std::vector<format::VersionRecordV2> spill_candidates;
  if (hot.size() > config_.hot_window_limit + (config_.spill_batch_size - 1)) {
    std::set<Digest256> protected_vids{vid};
    if (auto refs = list_refs(kv.reader(), cmd.ino); refs)
      for (const auto& r : refs.value()) protected_vids.insert(r.version_id);
    if (auto opins = list_open_version_pins(kv.reader(), cmd.ino); opins)
      for (const auto& op : opins.value()) protected_vids.insert(op.version_id);
    KvBytes pin_pfx; append_u8(pin_pfx, kTagRefPinCount); append_be64(pin_pfx, cmd.ino);
    (void)kv.reader().scan_prefix(CfId::cf_version_refs, pin_pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
      std::size_t off = 0; std::uint64_t cnt = 0;
      if (key.size() == 41 && val.size() == 8 && read_le64(val, off, cnt) && cnt > 0) {
        Digest256 pvid{}; for (std::size_t i = 0; i != 32; ++i) pvid[i] = std::to_integer<std::uint8_t>(key[9 + i]);
        protected_vids.insert(pvid);
      }
      return true;
    });
    for (const auto& r : hot) {
      if (auto rvid = format::compute_version_id_v2(r); rvid && !protected_vids.contains(rvid.value()))
        spill_candidates.push_back(r);
    }
  }
  if (spill_candidates.size() + 1 > config_.hot_window_limit + (config_.spill_batch_size - 1)) {
    const std::size_t excess = (spill_candidates.size() + 1) - config_.hot_window_limit;
    for (std::size_t off = 0; off < excess;) {
      const std::size_t chunk = std::min(excess - off, format::kMaximumVersionHistoryRecords);
      format::VersionHistoryBlockV2 blk{format::kVersionHistoryV2Version, new_chain_root, {}};
      blk.records.assign(spill_candidates.begin() + static_cast<std::ptrdiff_t>(off),
                         spill_candidates.begin() + static_cast<std::ptrdiff_t>(off + chunk));
      Digest256 blk_id{};
      if (auto st = write_cold_hfvh_block(*cold_storage_, config_, blk, kv, blk_id); !st)
        return PR<Digest256>::failure(st.error());
      new_chain_root = blk_id;
      for (const auto& sr : blk.records) {
        if (auto svid = format::compute_version_id_v2(sr)) {
          if (auto st = kv.del_versioning_cf(CfId::cf_versions_hot, hot_record_key(cmd.ino, svid.value())); !st)
            return PR<Digest256>::failure(st.error());
        }
        if (auto st = kv.del_versioning_cf(CfId::cf_versions_hot, hot_gen_key(cmd.ino, sr.data_gen)); !st)
          return PR<Digest256>::failure(st.error());
      }
      off += chunk;
    }
  }

  InodeVersionFieldsUpdate upd{};
  upd.manifest_root = cmd.manifest_root; upd.head_version_id = vid;
  if (!same_digest(new_chain_root, inode.history_chain_root)) upd.history_chain_root = new_chain_root;
  upd.data_generation = rec.data_gen; upd.size_bytes = cmd.logical_bytes;
  upd.uid = cmd.uid; upd.gid = cmd.gid; upd.mode = cmd.mode;
  if (!coalesced_replace_head) upd.retained_version_count = inode.retained_version_count + 1ULL;
  if (auto st = kv.update_inode_version_fields(cmd.ino, upd, seq); !st) return PR<Digest256>::failure(st.error());
  return PR<Digest256>::success(vid);
}

PR<Digest256> VersionCatalog::restore_version(
    const RestoreVersionCommandV2& cmd, const Uuid& cluster_uuid, ScopedKvAccessor& kv, std::uint64_t seq) {
  if (cmd.target_ino == 0 || seq == 0 || platform::cluster::is_all_zero(cluster_uuid) ||
      platform::cluster::is_all_zero(cmd.target_vid))
    return err_res<Digest256>(PE::invalid_argument, EINVAL, "invalid restore_version args");
  auto ino_res = kv.read_inode(cmd.target_ino);
  if (!ino_res) return PR<Digest256>::failure(ino_res.error());
  const auto& inode = ino_res.value();
  if (inode.kind != InodeKindV2::regular) return err_res<Digest256>(PE::invalid_argument, EISDIR, "not regular");
  if (!same_digest(inode.head_version_id, cmd.expected_head_vid))
    return err_res<Digest256>(PE::conflict, EAGAIN, "restore CAS mismatch");
  auto target_res = get_version(kv.reader(), cmd.target_ino, cmd.target_vid);
  if (!target_res) return PR<Digest256>::failure(target_res.error());
  if (!target_res.value().has_value()) return err_res<Digest256>(PE::not_found, ENOENT, "target version missing");
  const auto& target = *target_res.value();

  format::VersionRecordV2 rec{format::kVersionRecordV2Version, cluster_uuid, inode.ino, inode.inode_gen,
      inode.data_generation + 1ULL, inode.head_version_id, cmd.target_vid, target.manifest_root,
      target.logical_bytes, target.content_digest, seq, cmd.created_ns,
      target.uid, target.gid, target.mode, target.immutable_flags, {}};
  auto vid_res = persist_hot_vr(rec, cmd.target_ino, kv);
  if (!vid_res) return vid_res;
  const Digest256 new_vid = vid_res.value();

  InodeVersionFieldsUpdate upd{};
  upd.manifest_root = target.manifest_root; upd.head_version_id = new_vid;
  upd.data_generation = rec.data_gen; upd.size_bytes = target.logical_bytes;
  upd.retained_version_count = inode.retained_version_count + 1ULL;
  if (auto st = kv.update_inode_version_fields(cmd.target_ino, upd, seq); !st) return PR<Digest256>::failure(st.error());
  if (config_.manifest_store != nullptr)
    (void)config_.manifest_store->commit_inode(cmd.target_ino, inode.data_generation, rec.data_gen,
                                              target.manifest_root, target.logical_bytes, new_vid);
  return PR<Digest256>::success(new_vid);
}

PS VersionCatalog::pin_version(const PinVersionCommandV2& cmd, ScopedKvAccessor& kv) {
  if (cmd.ino == 0 || platform::cluster::is_all_zero(cmd.version_id))
    return err_st(PE::invalid_argument, EINVAL, "invalid pin_version args");
  auto v = get_version(kv.reader(), cmd.ino, cmd.version_id);
  if (!v) return PS::failure(v.error());
  if (!v.value().has_value()) return err_st(PE::not_found, ENOENT, "version not found");
  std::uint64_t count = 0; const auto key = pin_count_key(cmd.ino, cmd.version_id);
  if (auto raw = kv.reader().get(CfId::cf_version_refs, key); raw && raw.value().has_value() && raw.value()->size() == 8) {
    std::size_t off = 0; (void)read_le64(*raw.value(), off, count);
  }
  if (count == std::numeric_limits<std::uint64_t>::max()) return err_st(PE::no_space, EOVERFLOW, "pin_count overflow");
  KvBytes val; append_le64(val, count + 1ULL);
  return kv.put_versioning_cf(CfId::cf_version_refs, key, val);
}

PS VersionCatalog::unpin_version(const PinVersionCommandV2& cmd, ScopedKvAccessor& kv) {
  if (cmd.ino == 0 || platform::cluster::is_all_zero(cmd.version_id))
    return err_st(PE::invalid_argument, EINVAL, "invalid unpin_version args");
  const auto key = pin_count_key(cmd.ino, cmd.version_id);
  auto raw = kv.reader().get(CfId::cf_version_refs, key);
  if (!raw) return PS::failure(raw.error());
  if (!raw.value().has_value() || raw.value()->size() != 8) return err_st(PE::not_found, ENOENT, "pin not found");
  std::size_t off = 0; std::uint64_t count = 0; (void)read_le64(*raw.value(), off, count);
  if (count <= 1) return kv.del_versioning_cf(CfId::cf_version_refs, key);
  KvBytes val; append_le64(val, count - 1ULL);
  return kv.put_versioning_cf(CfId::cf_version_refs, key, val);
}

PR<Digest256> VersionCatalog::set_version_ref(
    const SetVersionRefCommandV2& cmd, const Uuid& cluster_uuid, ScopedKvAccessor& kv, std::uint64_t seq) {
  if (cmd.ino == 0 || !valid_ref_name(cmd.name) || platform::cluster::is_all_zero(cmd.target_vid))
    return err_res<Digest256>(PE::invalid_argument, EINVAL, "invalid set_version_ref args");
  auto v = get_version(kv.reader(), cmd.ino, cmd.target_vid);
  if (!v) return PR<Digest256>::failure(v.error());
  if (!v.value().has_value()) return err_res<Digest256>(PE::not_found, ENOENT, "target version missing");
  const auto key = ref_key(cmd.kind, cmd.ino, cmd.name);
  auto existing = kv.reader().get(CfId::cf_version_refs, key);
  if (!existing) return PR<Digest256>::failure(existing.error());
  if (cmd.kind == VersionRefKind::tag) {
    if (existing.value().has_value()) return err_res<Digest256>(PE::already_exists, EEXIST, "tag exists");
  } else {
    Digest256 cur_vid{};
    if (existing.value().has_value()) {
      if (existing.value()->size() < 32) return PR<Digest256>::failure(PE::corrupt_data, "corrupt branch");
      for (std::size_t i = 0; i != 32; ++i) cur_vid[i] = std::to_integer<std::uint8_t>((*existing.value())[i]);
    }
    if (!same_digest(cur_vid, cmd.expected_old_vid)) return err_res<Digest256>(PE::conflict, EAGAIN, "branch CAS mismatch");
  }
  KvBytes val; append_raw(val, cmd.target_vid); append_le64(val, seq); append_le64(val, cmd.created_ns);
  if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, key, val); !st) return PR<Digest256>::failure(st.error());
  if (cmd.checkout) {
    if (recall_hook_ != nullptr) {
      auto rr = recall_hook_->recall_and_invalidate(cmd.ino, false, true);
      if (!rr.status) return PR<Digest256>::failure(rr.status.error());
    }
    auto ino_res = kv.read_inode(cmd.ino);
    if (!ino_res) return PR<Digest256>::failure(ino_res.error());
    return restore_version({cmd.ino, ino_res.value().head_version_id, cmd.target_vid, cmd.created_ns},
                           cluster_uuid, kv, seq);
  }
  return PR<Digest256>::success(cmd.target_vid);
}

PS VersionCatalog::delete_version_ref(const DeleteVersionRefCommandV2& cmd, ScopedKvAccessor& kv) {
  if (cmd.ino == 0 || !valid_ref_name(cmd.name)) return err_st(PE::invalid_argument, EINVAL, "invalid delete_version_ref");
  if (cmd.kind == VersionRefKind::tag && !cmd.force_tag_delete) return err_st(PE::permission_denied, EPERM, "tags immutable");
  const auto key = ref_key(cmd.kind, cmd.ino, cmd.name);
  auto existing = kv.reader().get(CfId::cf_version_refs, key);
  if (!existing) return PS::failure(existing.error());
  if (!existing.value().has_value()) return err_st(PE::not_found, ENOENT, "ref not found");
  if (!platform::cluster::is_all_zero(cmd.expected_old_vid)) {
    if (existing.value()->size() < 32) return PS::failure(PE::corrupt_data, "corrupt ref");
    Digest256 cur_vid{};
    for (std::size_t i = 0; i != 32; ++i) cur_vid[i] = std::to_integer<std::uint8_t>((*existing.value())[i]);
    if (!same_digest(cur_vid, cmd.expected_old_vid)) return err_st(PE::conflict, EAGAIN, "delete_ref CAS mismatch");
  }
  return kv.del_versioning_cf(CfId::cf_version_refs, key);
}

PR<Digest256> VersionCatalog::set_version_policy(
    const SetVersionPolicyCommandV2& cmd, ScopedKvAccessor& kv, std::uint64_t seq) {
  if (cmd.ino == 0) return err_res<Digest256>(PE::invalid_argument, EINVAL, "invalid ino");
  if (auto ino_res = kv.read_inode(cmd.ino); !ino_res) return PR<Digest256>::failure(ino_res.error());
  VersionRetentionPolicy pol = cmd.policy; pol.policy_id = compute_retention_policy_id(pol);
  const KvBytes enc = encode_policy(pol);
  if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, inode_policy_key(cmd.ino), enc); !st)
    return PR<Digest256>::failure(st.error());
  if (auto st = kv.put_versioning_cf(CfId::cf_version_refs, policy_by_id_key(pol.policy_id), enc); !st)
    return PR<Digest256>::failure(st.error());
  InodeVersionFieldsUpdate upd{}; upd.retention_policy_id = pol.policy_id;
  if (auto st = kv.update_inode_version_fields(cmd.ino, upd, seq); !st) return PR<Digest256>::failure(st.error());
  return PR<Digest256>::success(pol.policy_id);
}

PS VersionCatalog::inherit_parent_policy(InodeId child_ino, InodeId parent_ino, ScopedKvAccessor& kv, std::uint64_t seq) {
  auto par_pol = get_effective_policy(kv.reader(), parent_ino);
  if (!par_pol) return PS::failure(par_pol.error());
  if (!par_pol.value() || !par_pol.value()->inheritable) return PS::success();
  auto res = set_version_policy({child_ino, *par_pol.value()}, kv, seq);
  return res ? PS::success() : PS::failure(res.error());
}

PR<std::uint64_t> VersionCatalog::prune_versions(
    const PruneVersionsCommandV2& cmd, ScopedKvAccessor& kv, std::uint64_t seq) {
  if (cmd.ino == 0) return err_res<std::uint64_t>(PE::invalid_argument, EINVAL, "invalid ino");
  auto ino_res = kv.read_inode(cmd.ino);
  if (!ino_res) return PR<std::uint64_t>::failure(ino_res.error());
  const auto& inode = ino_res.value();
  auto eff_res = get_effective_policy(kv.reader(), cmd.ino);
  if (!eff_res) return PR<std::uint64_t>::failure(eff_res.error());
  if (!eff_res.value()) return PR<std::uint64_t>::success(0);
  const auto& pol = *eff_res.value();
  auto all_res = list_versions(kv.reader(), cmd.ino);
  if (!all_res) return PR<std::uint64_t>::failure(all_res.error());
  const auto& versions = all_res.value();
  if (versions.size() <= 1) return PR<std::uint64_t>::success(0);

  std::set<std::uint64_t> snapshot_protected_gens;
  if (snapshot_catalog_ != nullptr) {
    if (auto seqs = snapshot_catalog_->pinned_sequences(kv.reader()); seqs) {
      for (std::uint64_t snap_seq : seqs.value()) {
        std::optional<std::uint64_t> best;
        for (const auto& v : versions) if (v.created_seq <= snap_seq) best = v.data_gen;
        if (best) snapshot_protected_gens.insert(*best);
      }
    }
  }
  std::uint64_t total_retained_bytes = 0, remaining_versions = versions.size();
  for (const auto& v : versions) total_retained_bytes += v.logical_bytes;
  std::set<std::uint64_t> prune_gens;
  for (const auto& v : versions) {
    if (cmd.max_to_prune != 0 && prune_gens.size() >= cmd.max_to_prune) break;
    auto vid_res = format::compute_version_id_v2(v);
    if (!vid_res) continue;
    const Digest256 vid = vid_res.value();
    if (same_digest(vid, inode.head_version_id) || snapshot_protected_gens.contains(v.data_gen)) continue;
    if (auto prot = is_version_protected(kv.reader(), cmd.ino, vid); !prot || prot.value()) continue;
    extensions::retention::Request rreq{extensions::retention::Operation::prune_versions,
        extensions::retention::EntitlementState::none, config_.topology_epoch, 0, v.ino, v.inode_gen,
        v.data_gen, v.created_seq, v.created_ns, cmd.current_seq != 0 ? cmd.current_seq : seq,
        cmd.current_ns, 0, v.origin_cluster_uuid, vid, v.content_digest};
    if (extensions::retention::evaluate(rreq).outcome == extensions::retention::Outcome::hold) continue;
    const bool over_count = pol.max_versions != 0 && remaining_versions > pol.max_versions;
    const bool over_age = pol.max_age_seconds != 0 && cmd.current_ns > v.created_ns &&
                          (cmd.current_ns - v.created_ns) > pol.max_age_seconds * 1'000'000'000ULL;
    const bool over_bytes = pol.max_retained_bytes != 0 && total_retained_bytes > pol.max_retained_bytes;
    if (!over_count && !over_age && !over_bytes) continue;
    prune_gens.insert(v.data_gen); --remaining_versions;
    total_retained_bytes -= std::min(total_retained_bytes, v.logical_bytes);
  }
  if (prune_gens.empty()) return PR<std::uint64_t>::success(0);

  auto hot_res = list_hot_versions(kv.reader(), cmd.ino);
  if (!hot_res) return PR<std::uint64_t>::failure(hot_res.error());
  std::set<std::uint64_t> hot_gens;
  for (const auto& hr : hot_res.value()) {
    hot_gens.insert(hr.data_gen);
    if (prune_gens.contains(hr.data_gen)) {
      if (auto vid = format::compute_version_id_v2(hr))
        if (auto st = kv.del_versioning_cf(CfId::cf_versions_hot, hot_record_key(cmd.ino, vid.value())); !st)
          return PR<std::uint64_t>::failure(st.error());
      if (auto st = kv.del_versioning_cf(CfId::cf_versions_hot, hot_gen_key(cmd.ino, hr.data_gen)); !st)
        return PR<std::uint64_t>::failure(st.error());
    }
  }
  bool touched_cold = false; std::vector<format::VersionRecordV2> surviving_cold;
  for (const auto& v : versions) {
    if (hot_gens.contains(v.data_gen)) continue;
    if (prune_gens.contains(v.data_gen)) touched_cold = true;
    else surviving_cold.push_back(v);
  }
  Digest256 new_chain_root = inode.history_chain_root;
  if (touched_cold) {
    new_chain_root = {};
    for (std::size_t off = 0; off < surviving_cold.size();) {
      const std::size_t chunk = std::min(surviving_cold.size() - off, format::kMaximumVersionHistoryRecords);
      format::VersionHistoryBlockV2 blk{format::kVersionHistoryV2Version, new_chain_root, {}};
      blk.records.assign(surviving_cold.begin() + static_cast<std::ptrdiff_t>(off),
                         surviving_cold.begin() + static_cast<std::ptrdiff_t>(off + chunk));
      Digest256 blk_id{};
      if (auto st = write_cold_hfvh_block(*cold_storage_, config_, blk, kv, blk_id); !st)
        return PR<std::uint64_t>::failure(st.error());
      new_chain_root = blk_id; off += chunk;
    }
  }
  InodeVersionFieldsUpdate upd{};
  if (touched_cold) upd.history_chain_root = new_chain_root;
  upd.retained_version_count = inode.retained_version_count >= prune_gens.size()
                                   ? inode.retained_version_count - prune_gens.size() : 0ULL;
  if (auto st = kv.update_inode_version_fields(cmd.ino, upd, seq); !st) return PR<std::uint64_t>::failure(st.error());
  return PR<std::uint64_t>::success(static_cast<std::uint64_t>(prune_gens.size()));
}

PR<Digest256> VersionCatalog::cow_fork_file(
    const CowForkFileCommandV2& cmd, const Uuid& cluster_uuid, ScopedKvAccessor& kv, std::uint64_t seq) {
  if (cmd.src_ino == 0 || cmd.dst_ino == 0 || cmd.src_ino == cmd.dst_ino || seq == 0 ||
      platform::cluster::is_all_zero(cluster_uuid))
    return err_res<Digest256>(PE::invalid_argument, EINVAL, "invalid cow_fork_file args");
  if (cmd.flush_src && recall_hook_ != nullptr) {
    auto rr = recall_hook_->recall_and_invalidate(cmd.src_ino, false, true);
    if (!rr.status) return PR<Digest256>::failure(rr.status.error());
  }
  auto src_res = kv.read_inode(cmd.src_ino), dst_res = kv.read_inode(cmd.dst_ino);
  if (!src_res) return PR<Digest256>::failure(src_res.error());
  if (!dst_res) return PR<Digest256>::failure(dst_res.error());
  const auto& src = src_res.value(); const auto& dst = dst_res.value();
  if (src.kind != InodeKindV2::regular || dst.kind != InodeKindV2::regular)
    return err_res<Digest256>(PE::invalid_argument, EISDIR, "cow_fork_file requires regular files");

  Digest256 origin_vid = platform::cluster::is_all_zero(cmd.src_vid) ? src.head_version_id : cmd.src_vid;
  Digest256 shared_root = src.manifest_root, content_digest = src.manifest_root;
  std::uint64_t logical_bytes = src.size_bytes;
  if (!platform::cluster::is_all_zero(origin_vid)) {
    auto vres = get_version(kv.reader(), cmd.src_ino, origin_vid);
    if (!vres) return PR<Digest256>::failure(vres.error());
    if (!vres.value().has_value()) return err_res<Digest256>(PE::not_found, ENOENT, "source version missing");
    shared_root = vres.value()->manifest_root; logical_bytes = vres.value()->logical_bytes;
    content_digest = vres.value()->content_digest;
  }
  format::VersionRecordV2 rec{format::kVersionRecordV2Version, cluster_uuid, dst.ino, dst.inode_gen,
      platform::cluster::is_all_zero(dst.head_version_id) ? std::max<std::uint64_t>(1ULL, dst.data_generation)
                                                          : dst.data_generation + 1ULL,
      dst.head_version_id, origin_vid, shared_root, logical_bytes, content_digest, seq, cmd.created_ns,
      dst.uid, dst.gid, dst.mode, 0, {}};
  auto vid_res = persist_hot_vr(rec, dst.ino, kv);
  if (!vid_res) return vid_res;
  const Digest256 dst_vid = vid_res.value();

  InodeVersionFieldsUpdate upd{};
  upd.manifest_root = shared_root; upd.head_version_id = dst_vid;
  upd.data_generation = rec.data_gen; upd.size_bytes = logical_bytes;
  upd.retained_version_count = dst.retained_version_count + 1ULL;
  if (auto st = kv.update_inode_version_fields(dst.ino, upd, seq); !st) return PR<Digest256>::failure(st.error());
  if (config_.manifest_store != nullptr && config_.manifest_store->inode_head(cmd.src_ino).has_value())
    (void)config_.manifest_store->cow_fork_inode(
        cmd.src_ino, dst.ino, platform::cluster::is_all_zero(dst.head_version_id) ? 0ULL : dst.data_generation,
        rec.data_gen, dst_vid);
  return PR<Digest256>::success(dst_vid);
}

PR<OverlayForkTreeResult> VersionCatalog::overlay_fork_tree(
    const OverlayForkTreeCommandV2& cmd, ScopedKvAccessor& kv, std::uint64_t seq) {
  if (snapshot_resolver_ == nullptr) return err_res<OverlayForkTreeResult>(PE::invalid_argument, EINVAL, "no resolver");
  if (!platform::cluster::is_canonical_inode(cmd.lower_root_ino) ||
      cmd.lower_root_ino > platform::cluster::kMaxLowerIdentity)
    return err_res<OverlayForkTreeResult>(PE::invalid_argument, EOVERFLOW, "lower_root_ino out of range");
  auto lower_res = kv.read_inode(cmd.lower_root_ino);
  if (!lower_res) return PR<OverlayForkTreeResult>::failure(lower_res.error());
  if (lower_res.value().kind != InodeKindV2::directory)
    return err_res<OverlayForkTreeResult>(PE::invalid_argument, ENOTDIR, "lower_root_ino not directory");
  const std::uint64_t snap_seq = cmd.base_snapshot_seq != 0 ? cmd.base_snapshot_seq : seq;
  auto snap_res = snapshot_resolver_->pin_internal_snapshot(snap_seq, kv);
  if (!snap_res) return PR<OverlayForkTreeResult>::failure(snap_res.error());
  const std::uint64_t base_snap_id = snap_res.value();

  std::uint32_t slot_id = 1;
  if (auto sraw = kv.reader().get(CfId::cf_overlays, overlay_next_slot_key());
      sraw && sraw.value().has_value() && sraw.value()->size() >= 4) {
    std::size_t off = 0; (void)read_le32(*sraw.value(), off, slot_id);
  }
  slot_id = std::max<std::uint32_t>(1U, slot_id);
  while (slot_id <= platform::cluster::kMaxOverlaySlots) {
    auto existing = kv.reader().get(CfId::cf_overlays, OverlayDirManager::descriptor_key(slot_id));
    if (!existing) return PR<OverlayForkTreeResult>::failure(existing.error());
    if (!existing.value().has_value()) break;
    ++slot_id;
  }
  if (slot_id == 0 || slot_id > platform::cluster::kMaxOverlaySlots)
    return err_res<OverlayForkTreeResult>(PE::no_space, ENOSPC, "overlay slots exhausted");
  KvBytes next_val; append_le32(next_val, slot_id + 1U);
  if (auto st = kv.put_overlay_cf(overlay_next_slot_key(), next_val); !st)
    return PR<OverlayForkTreeResult>::failure(st.error());
  auto root_res = platform::cluster::encode_overlay_exposed_inode(slot_id, cmd.lower_root_ino);
  if (!root_res) return err_res<OverlayForkTreeResult>(PE::invalid_argument, EINVAL, root_res.error().message);
  OverlayDescriptorV21 desc{slot_id, 1, OverlayState::active, root_res.value(), base_snap_id, snap_seq,
      cmd.resolver_kind, 1, cmd.lower_identity_count, cmd.identity_index_root, 0, seq, 0};
  if (auto st = kv.put_overlay_cf(OverlayDirManager::descriptor_key(slot_id),
                                  OverlayDirManager::encode_descriptor(desc)); !st)
    return PR<OverlayForkTreeResult>::failure(st.error());
  return PR<OverlayForkTreeResult>::success({slot_id, desc.overlay_root_ino, base_snap_id, snap_seq});
}

PR<std::uint64_t> VersionCatalog::open_version_pin(
    const OpenVersionPinCommandV2& cmd, ScopedKvAccessor& kv, std::uint64_t seq) {
  if (cmd.ino == 0 || platform::cluster::is_all_zero(cmd.session_id) ||
      platform::cluster::is_all_zero(cmd.version_id))
    return err_res<std::uint64_t>(PE::invalid_argument, EINVAL, "invalid open_version_pin args");
  auto v = get_version(kv.reader(), cmd.ino, cmd.version_id);
  if (!v) return PR<std::uint64_t>::failure(v.error());
  if (!v.value().has_value()) return err_res<std::uint64_t>(PE::not_found, ENOENT, "version not found");
  std::uint64_t next_id = 1;
  if (auto mraw = kv.reader().get(CfId::cf_open_pins, ver_pin_meta_key());
      mraw && mraw.value().has_value() && mraw.value()->size() >= 8) {
    std::size_t off = 0; (void)read_le64(*mraw.value(), off, next_id);
  }
  if (next_id == std::numeric_limits<std::uint64_t>::max())
    return err_res<std::uint64_t>(PE::no_space, EOVERFLOW, "open_version_pin counter exhausted");
  KvBytes mval, sval; append_le64(mval, next_id + 1ULL);
  append_le64(sval, cmd.ino); append_raw(sval, cmd.version_id); append_le64(sval, seq);
  const std::array<std::byte, 1> marker{std::byte{1}};
  if (auto st = kv.put_versioning_cf(CfId::cf_open_pins, ver_pin_meta_key(), mval); !st)
    return PR<std::uint64_t>::failure(st.error());
  if (auto st = kv.put_versioning_cf(CfId::cf_open_pins, ver_pin_session_key(cmd.session_id, next_id), sval); !st)
    return PR<std::uint64_t>::failure(st.error());
  if (auto st = kv.put_versioning_cf(CfId::cf_open_pins, ver_pin_inode_key(cmd.ino, cmd.version_id, next_id), marker); !st)
    return PR<std::uint64_t>::failure(st.error());
  return PR<std::uint64_t>::success(next_id);
}

PS VersionCatalog::release_version_pin(const ReleaseVersionPinCommandV2& cmd, ScopedKvAccessor& kv) {
  if (platform::cluster::is_all_zero(cmd.session_id) || cmd.pin_id == 0)
    return err_st(PE::invalid_argument, EINVAL, "invalid release_version_pin");
  const auto skey = ver_pin_session_key(cmd.session_id, cmd.pin_id);
  auto sraw = kv.reader().get(CfId::cf_open_pins, skey);
  if (!sraw) return PS::failure(sraw.error());
  if (!sraw.value().has_value() || sraw.value()->size() != 48) return err_st(PE::not_found, EBADF, "pin not found");
  std::size_t off = 0; InodeId ino = 0; Digest256 vid{};
  (void)read_le64(*sraw.value(), off, ino);
  for (auto& b : vid) b = std::to_integer<std::uint8_t>((*sraw.value())[off++]);
  if (auto st = kv.del_versioning_cf(CfId::cf_open_pins, skey); !st) return st;
  return kv.del_versioning_cf(CfId::cf_open_pins, ver_pin_inode_key(ino, vid, cmd.pin_id));
}

PR<std::uint64_t> VersionCatalog::expire_session_version_pins(const Uuid& session_id, ScopedKvAccessor& kv) {
  if (platform::cluster::is_all_zero(session_id)) return err_res<std::uint64_t>(PE::invalid_argument, EINVAL, "zero sid");
  KvBytes pfx; append_u8(pfx, kTagVerPinSession); append_raw(pfx, session_id);
  std::vector<std::pair<KvBytes, KvBytes>> to_delete;
  auto st = kv.reader().scan_prefix(CfId::cf_open_pins, pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
    if (key.size() != 25 || val.size() != 48) return true;
    std::size_t koff = 17, voff = 0; std::uint64_t pid = 0; InodeId ino = 0; Digest256 vid{};
    (void)read_be64(key, koff, pid); (void)read_le64(val, voff, ino);
    for (auto& b : vid) b = std::to_integer<std::uint8_t>(val[voff++]);
    to_delete.emplace_back(KvBytes(key.begin(), key.end()), ver_pin_inode_key(ino, vid, pid));
    return true;
  });
  if (!st) return PR<std::uint64_t>::failure(st.error());
  for (const auto& [sk, ik] : to_delete) {
    if (auto d = kv.del_versioning_cf(CfId::cf_open_pins, sk); !d) return PR<std::uint64_t>::failure(d.error());
    if (auto d = kv.del_versioning_cf(CfId::cf_open_pins, ik); !d) return PR<std::uint64_t>::failure(d.error());
  }
  return PR<std::uint64_t>::success(static_cast<std::uint64_t>(to_delete.size()));
}

PR<std::optional<format::VersionRecordV2>> VersionCatalog::get_version(
    const KvReader& reader, InodeId ino, const Digest256& version_id) const {
  auto raw = reader.get(CfId::cf_versions_hot, hot_record_key(ino, version_id));
  if (!raw) return PR<std::optional<format::VersionRecordV2>>::failure(raw.error());
  if (raw.value().has_value()) {
    auto dec = decode_hot_vr(*raw.value());
    return dec ? PR<std::optional<format::VersionRecordV2>>::success(std::move(dec).value())
               : PR<std::optional<format::VersionRecordV2>>::failure(dec.error());
  }
  auto iraw = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(ino));
  if (!iraw) return PR<std::optional<format::VersionRecordV2>>::failure(iraw.error());
  if (!iraw.value().has_value()) return PR<std::optional<format::VersionRecordV2>>::success(std::nullopt);
  auto irec = UnifiedMetadataStateMachine::decode_inode(*iraw.value());
  if (!irec) return PR<std::optional<format::VersionRecordV2>>::failure(irec.error());
  Digest256 cur = irec.value().history_chain_root; std::set<Digest256> visited;
  while (!platform::cluster::is_all_zero(cur)) {
    if (!visited.insert(cur).second) return PR<std::optional<format::VersionRecordV2>>::failure(PE::corrupt_data, "HFVH cycle");
    auto blk = read_cold_hfvh_block(*cold_storage_, reader, cur, config_);
    if (!blk) return PR<std::optional<format::VersionRecordV2>>::failure(blk.error());
    for (const auto& rec : blk.value().records)
      if (auto vid = format::compute_version_id_v2(rec); vid && same_digest(vid.value(), version_id))
        return PR<std::optional<format::VersionRecordV2>>::success(rec);
    cur = blk.value().prev_block_id;
  }
  return PR<std::optional<format::VersionRecordV2>>::success(std::nullopt);
}

PR<std::vector<format::VersionRecordV2>> VersionCatalog::list_hot_versions(const KvReader& reader, InodeId ino) const {
  std::vector<format::VersionRecordV2> out; KvBytes pfx; append_u8(pfx, kTagHotGenIdx); append_be64(pfx, ino);
  PS serr = PS::success();
  auto st = reader.scan_prefix(CfId::cf_versions_hot, pfx, [&](std::span<const std::byte>, std::span<const std::byte> val) {
    if (val.size() != 32) { serr = PS::failure(PE::corrupt_data, "bad hot gen"); return false; }
    Digest256 vid{}; for (std::size_t i = 0; i != 32; ++i) vid[i] = std::to_integer<std::uint8_t>(val[i]);
    auto raw = reader.get(CfId::cf_versions_hot, hot_record_key(ino, vid));
    if (!raw || !raw.value().has_value()) { serr = PS::failure(PE::corrupt_data, "missing hot HFVR"); return false; }
    auto dec = decode_hot_vr(*raw.value());
    if (!dec) { serr = PS::failure(dec.error()); return false; }
    out.push_back(std::move(dec).value()); return true;
  });
  if (!st) return PR<std::vector<format::VersionRecordV2>>::failure(st.error());
  return serr ? PR<std::vector<format::VersionRecordV2>>::success(std::move(out))
              : PR<std::vector<format::VersionRecordV2>>::failure(serr.error());
}

PR<std::vector<format::VersionRecordV2>> VersionCatalog::list_versions(const KvReader& reader, InodeId ino) const {
  auto hot_res = list_hot_versions(reader, ino);
  if (!hot_res) return hot_res;
  std::vector<format::VersionRecordV2> all;
  auto iraw = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(ino));
  if (!iraw) return PR<std::vector<format::VersionRecordV2>>::failure(iraw.error());
  if (iraw.value().has_value()) {
    auto irec = UnifiedMetadataStateMachine::decode_inode(*iraw.value());
    if (!irec) return PR<std::vector<format::VersionRecordV2>>::failure(irec.error());
    std::vector<format::VersionHistoryBlockV2> blocks;
    Digest256 cur = irec.value().history_chain_root; std::set<Digest256> visited;
    while (!platform::cluster::is_all_zero(cur)) {
      if (!visited.insert(cur).second) return PR<std::vector<format::VersionRecordV2>>::failure(PE::corrupt_data, "HFVH cycle");
      auto blk = read_cold_hfvh_block(*cold_storage_, reader, cur, config_);
      if (!blk) return PR<std::vector<format::VersionRecordV2>>::failure(blk.error());
      cur = blk.value().prev_block_id; blocks.push_back(std::move(blk).value());
    }
    for (auto it = blocks.rbegin(); it != blocks.rend(); ++it)
      all.insert(all.end(), it->records.begin(), it->records.end());
  }
  all.insert(all.end(), std::make_move_iterator(hot_res.value().begin()), std::make_move_iterator(hot_res.value().end()));
  std::sort(all.begin(), all.end(), [](const auto& a, const auto& b) { return a.data_gen < b.data_gen; });
  return PR<std::vector<format::VersionRecordV2>>::success(std::move(all));
}

PR<std::vector<Digest256>> VersionCatalog::list_cold_history_blocks(const KvReader& reader, InodeId ino) const {
  auto iraw = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(ino));
  if (!iraw) return PR<std::vector<Digest256>>::failure(iraw.error());
  if (!iraw.value().has_value()) return PR<std::vector<Digest256>>::success({});
  auto irec = UnifiedMetadataStateMachine::decode_inode(*iraw.value());
  if (!irec) return PR<std::vector<Digest256>>::failure(irec.error());
  std::vector<Digest256> ids; Digest256 cur = irec.value().history_chain_root; std::set<Digest256> visited;
  while (!platform::cluster::is_all_zero(cur)) {
    if (!visited.insert(cur).second) return PR<std::vector<Digest256>>::failure(PE::corrupt_data, "HFVH cycle");
    ids.push_back(cur);
    auto blk = read_cold_hfvh_block(*cold_storage_, reader, cur, config_);
    if (!blk) return PR<std::vector<Digest256>>::failure(blk.error());
    cur = blk.value().prev_block_id;
  }
  return PR<std::vector<Digest256>>::success(std::move(ids));
}

PR<VersionRefInfo> VersionCatalog::resolve_ref(
    const KvReader& reader, InodeId ino, VersionRefKind kind, std::string_view name) const {
  auto raw = reader.get(CfId::cf_version_refs, ref_key(kind, ino, name));
  if (!raw) return PR<VersionRefInfo>::failure(raw.error());
  if (!raw.value().has_value() || raw.value()->size() != 48) return err_res<VersionRefInfo>(PE::not_found, ENOENT, "ref missing");
  VersionRefInfo info{ino, kind, std::string(name), {}, 0, 0}; std::size_t off = 0;
  for (auto& b : info.version_id) b = std::to_integer<std::uint8_t>((*raw.value())[off++]);
  (void)read_le64(*raw.value(), off, info.updated_seq); (void)read_le64(*raw.value(), off, info.updated_ns);
  return PR<VersionRefInfo>::success(std::move(info));
}

PR<std::vector<VersionRefInfo>> VersionCatalog::list_refs(const KvReader& reader, InodeId ino) const {
  std::vector<VersionRefInfo> out;
  for (VersionRefKind kind : {VersionRefKind::tag, VersionRefKind::branch}) {
    KvBytes pfx; append_u8(pfx, kind == VersionRefKind::tag ? kTagRefTag : kTagRefBranch); append_be64(pfx, ino);
    auto st = reader.scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
      if (key.size() <= 9 || val.size() != 48) return true;
      VersionRefInfo info{ino, kind, std::string(reinterpret_cast<const char*>(key.data() + 9), key.size() - 9), {}, 0, 0};
      std::size_t off = 0;
      for (auto& b : info.version_id) b = std::to_integer<std::uint8_t>(val[off++]);
      (void)read_le64(val, off, info.updated_seq); (void)read_le64(val, off, info.updated_ns);
      out.push_back(std::move(info)); return true;
    });
    if (!st) return PR<std::vector<VersionRefInfo>>::failure(st.error());
  }
  return PR<std::vector<VersionRefInfo>>::success(std::move(out));
}

PR<std::vector<OpenVersionPinInfo>> VersionCatalog::list_open_version_pins(
    const KvReader& reader, std::optional<InodeId> ino) const {
  std::vector<OpenVersionPinInfo> out; KvBytes pfx; append_u8(pfx, kTagVerPinSession);
  auto st = reader.scan_prefix(CfId::cf_open_pins, pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
    if (key.size() != 25 || val.size() != 48) return true;
    OpenVersionPinInfo info; std::size_t koff = 1, voff = 0;
    for (auto& b : info.session_id) b = std::to_integer<std::uint8_t>(key[koff++]);
    (void)read_be64(key, koff, info.pin_id); (void)read_le64(val, voff, info.ino);
    for (auto& b : info.version_id) b = std::to_integer<std::uint8_t>(val[voff++]);
    (void)read_le64(val, voff, info.acquired_seq);
    if (!ino || info.ino == *ino) out.push_back(info);
    return true;
  });
  return st ? PR<std::vector<OpenVersionPinInfo>>::success(std::move(out))
            : PR<std::vector<OpenVersionPinInfo>>::failure(st.error());
}

PR<std::vector<UnlinkArchiveEntry>> VersionCatalog::list_archived_unlinks(
    const KvReader& reader, InodeId parent_ino) const {
  std::vector<UnlinkArchiveEntry> out; KvBytes pfx; append_u8(pfx, kTagRefArchiveDir); append_be64(pfx, parent_ino);
  PS derr = PS::success();
  auto st = reader.scan_prefix(CfId::cf_version_refs, pfx, [&](std::span<const std::byte>, std::span<const std::byte> val) {
    auto dec = decode_archive_entry(val);
    if (!dec) { derr = PS::failure(dec.error()); return false; }
    out.push_back(std::move(dec).value()); return true;
  });
  if (!st) return PR<std::vector<UnlinkArchiveEntry>>::failure(st.error());
  return derr ? PR<std::vector<UnlinkArchiveEntry>>::success(std::move(out))
              : PR<std::vector<UnlinkArchiveEntry>>::failure(derr.error());
}

PR<std::optional<VersionRetentionPolicy>> VersionCatalog::get_effective_policy(
    const KvReader& reader, InodeId ino) const {
  auto raw = reader.get(CfId::cf_version_refs, inode_policy_key(ino));
  if (!raw) return PR<std::optional<VersionRetentionPolicy>>::failure(raw.error());
  if (raw.value().has_value()) {
    auto dec = decode_policy(*raw.value());
    return dec ? PR<std::optional<VersionRetentionPolicy>>::success(dec.value())
               : PR<std::optional<VersionRetentionPolicy>>::failure(dec.error());
  }
  auto iraw = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(ino));
  if (!iraw) return PR<std::optional<VersionRetentionPolicy>>::failure(iraw.error());
  if (iraw.value().has_value()) {
    if (auto irec = UnifiedMetadataStateMachine::decode_inode(*iraw.value());
        irec && !platform::cluster::is_all_zero(irec.value().retention_policy_id)) {
      if (auto praw = reader.get(CfId::cf_version_refs, policy_by_id_key(irec.value().retention_policy_id));
          praw && praw.value().has_value()) {
        if (auto dec = decode_policy(*praw.value()))
          return PR<std::optional<VersionRetentionPolicy>>::success(dec.value());
      }
    }
  }
  return PR<std::optional<VersionRetentionPolicy>>::success(std::nullopt);
}

PR<bool> VersionCatalog::is_version_protected(
    const KvReader& reader, InodeId ino, const Digest256& version_id) const {
  if (auto p = reader.get(CfId::cf_version_refs, pin_count_key(ino, version_id)); !p) {
    return PR<bool>::failure(p.error());
  } else if (p.value().has_value() && p.value()->size() == 8) {
    std::size_t off = 0; std::uint64_t cnt = 0;
    if (read_le64(*p.value(), off, cnt) && cnt > 0) return PR<bool>::success(true);
  }
  KvBytes open_pfx; append_u8(open_pfx, kTagVerPinInode); append_be64(open_pfx, ino); append_raw(open_pfx, version_id);
  if (prefix_has_any(reader, CfId::cf_open_pins, open_pfx)) return PR<bool>::success(true);
  auto refs = list_refs(reader, ino);
  if (!refs) return PR<bool>::failure(refs.error());
  for (const auto& r : refs.value()) if (same_digest(r.version_id, version_id)) return PR<bool>::success(true);
  return PR<bool>::success(false);
}

Bytes VersionCatalog::encode_commit_body(const CommitVersionCommandV2& cmd) {
  Bytes out; write_u64(out, cmd.ino); write_u64(out, cmd.expected_data_gen); write_fixed(out, cmd.manifest_root);
  write_u64(out, cmd.logical_bytes); write_fixed(out, cmd.content_digest); write_u64(out, cmd.created_ns);
  write_u32(out, cmd.uid); write_u32(out, cmd.gid); write_u32(out, cmd.mode); write_u32(out, cmd.immutable_flags);
  write_u8(out, cmd.is_auto_version ? 1U : 0U); return out;
}
PR<CommitVersionCommandV2> VersionCatalog::decode_commit_body(std::span<const std::uint8_t> body) {
  CommitVersionCommandV2 c{}; std::size_t off = 0; std::uint8_t a = 0;
  if (!read_u64_b(body, off, c.ino) || !read_u64_b(body, off, c.expected_data_gen) ||
      !read_fixed_b(body, off, c.manifest_root) || !read_u64_b(body, off, c.logical_bytes) ||
      !read_fixed_b(body, off, c.content_digest) || !read_u64_b(body, off, c.created_ns) ||
      !read_u32_b(body, off, c.uid) || !read_u32_b(body, off, c.gid) || !read_u32_b(body, off, c.mode) ||
      !read_u32_b(body, off, c.immutable_flags) || !read_u8_b(body, off, a) || off != body.size())
    return err_res<CommitVersionCommandV2>(PE::invalid_argument, EINVAL, "invalid commit_version body");
  c.is_auto_version = (a != 0); return PR<CommitVersionCommandV2>::success(c);
}
Bytes VersionCatalog::encode_restore_body(const RestoreVersionCommandV2& c) {
  Bytes out; write_u64(out, c.target_ino); write_fixed(out, c.expected_head_vid);
  write_fixed(out, c.target_vid); write_u64(out, c.created_ns); return out;
}
PR<RestoreVersionCommandV2> VersionCatalog::decode_restore_body(std::span<const std::uint8_t> body) {
  RestoreVersionCommandV2 c{}; std::size_t off = 0;
  if (!read_u64_b(body, off, c.target_ino) || !read_fixed_b(body, off, c.expected_head_vid) ||
      !read_fixed_b(body, off, c.target_vid) || !read_u64_b(body, off, c.created_ns) || off != body.size())
    return err_res<RestoreVersionCommandV2>(PE::invalid_argument, EINVAL, "invalid restore_version body");
  return PR<RestoreVersionCommandV2>::success(c);
}
Bytes VersionCatalog::encode_pin_body(const PinVersionCommandV2& c) {
  Bytes out; write_u64(out, c.ino); write_fixed(out, c.version_id); return out;
}
PR<PinVersionCommandV2> VersionCatalog::decode_pin_body(std::span<const std::uint8_t> body) {
  PinVersionCommandV2 c{}; std::size_t off = 0;
  if (!read_u64_b(body, off, c.ino) || !read_fixed_b(body, off, c.version_id) || off != body.size())
    return err_res<PinVersionCommandV2>(PE::invalid_argument, EINVAL, "invalid pin_version body");
  return PR<PinVersionCommandV2>::success(c);
}
Bytes VersionCatalog::encode_set_ref_body(const SetVersionRefCommandV2& c) {
  Bytes out; write_u8(out, static_cast<std::uint8_t>(c.kind)); write_u8(out, c.checkout ? 1U : 0U);
  write_u64(out, c.ino); write_fixed(out, c.target_vid); write_fixed(out, c.expected_old_vid);
  write_u64(out, c.created_ns); write_u16(out, static_cast<std::uint16_t>(c.name.size()));
  out.insert(out.end(), c.name.begin(), c.name.end()); return out;
}
PR<SetVersionRefCommandV2> VersionCatalog::decode_set_ref_body(std::span<const std::uint8_t> body) {
  SetVersionRefCommandV2 c{}; std::size_t off = 0; std::uint8_t k = 0, co = 0; std::uint16_t nlen = 0;
  if (!read_u8_b(body, off, k) || !read_u8_b(body, off, co) || !read_u64_b(body, off, c.ino) ||
      !read_fixed_b(body, off, c.target_vid) || !read_fixed_b(body, off, c.expected_old_vid) ||
      !read_u64_b(body, off, c.created_ns) || !read_u16_b(body, off, nlen) || body.size() - off != nlen)
    return err_res<SetVersionRefCommandV2>(PE::invalid_argument, EINVAL, "invalid set_version_ref body");
  c.kind = static_cast<VersionRefKind>(k); c.checkout = (co != 0);
  c.name.assign(reinterpret_cast<const char*>(body.data() + off), nlen);
  return PR<SetVersionRefCommandV2>::success(std::move(c));
}
Bytes VersionCatalog::encode_delete_ref_body(const DeleteVersionRefCommandV2& c) {
  Bytes out; write_u8(out, static_cast<std::uint8_t>(c.kind)); write_u8(out, c.force_tag_delete ? 1U : 0U);
  write_u64(out, c.ino); write_fixed(out, c.expected_old_vid); write_u16(out, static_cast<std::uint16_t>(c.name.size()));
  out.insert(out.end(), c.name.begin(), c.name.end()); return out;
}
PR<DeleteVersionRefCommandV2> VersionCatalog::decode_delete_ref_body(std::span<const std::uint8_t> body) {
  DeleteVersionRefCommandV2 c{}; std::size_t off = 0; std::uint8_t k = 0, f = 0; std::uint16_t nlen = 0;
  if (!read_u8_b(body, off, k) || !read_u8_b(body, off, f) || !read_u64_b(body, off, c.ino) ||
      !read_fixed_b(body, off, c.expected_old_vid) || !read_u16_b(body, off, nlen) || body.size() - off != nlen)
    return err_res<DeleteVersionRefCommandV2>(PE::invalid_argument, EINVAL, "invalid delete_version_ref");
  c.kind = static_cast<VersionRefKind>(k); c.force_tag_delete = (f != 0);
  c.name.assign(reinterpret_cast<const char*>(body.data() + off), nlen);
  return PR<DeleteVersionRefCommandV2>::success(std::move(c));
}
Bytes VersionCatalog::encode_set_policy_body(const SetVersionPolicyCommandV2& c) {
  Bytes out; write_u64(out, c.ino); write_u8(out, static_cast<std::uint8_t>(c.policy.mode));
  write_u64(out, c.policy.min_interval_ms); write_u64(out, c.policy.max_versions);
  write_u64(out, c.policy.max_age_seconds); write_u64(out, c.policy.max_retained_bytes);
  write_u8(out, c.policy.archive_on_unlink ? 1U : 0U); write_u8(out, c.policy.inheritable ? 1U : 0U); return out;
}
PR<SetVersionPolicyCommandV2> VersionCatalog::decode_set_policy_body(std::span<const std::uint8_t> body) {
  SetVersionPolicyCommandV2 c{}; std::size_t off = 0; std::uint8_t m = 0, aou = 0, inh = 0;
  if (!read_u64_b(body, off, c.ino) || !read_u8_b(body, off, m) || !read_u64_b(body, off, c.policy.min_interval_ms) ||
      !read_u64_b(body, off, c.policy.max_versions) || !read_u64_b(body, off, c.policy.max_age_seconds) ||
      !read_u64_b(body, off, c.policy.max_retained_bytes) || !read_u8_b(body, off, aou) ||
      !read_u8_b(body, off, inh) || off != body.size())
    return err_res<SetVersionPolicyCommandV2>(PE::invalid_argument, EINVAL, "invalid set_version_policy");
  c.policy.mode = static_cast<RetentionMode>(m); c.policy.archive_on_unlink = (aou != 0);
  c.policy.inheritable = (inh != 0); c.policy.policy_id = compute_retention_policy_id(c.policy);
  return PR<SetVersionPolicyCommandV2>::success(c);
}
Bytes VersionCatalog::encode_prune_body(const PruneVersionsCommandV2& c) {
  Bytes out; write_u64(out, c.ino); write_u64(out, c.current_ns); write_u64(out, c.current_seq);
  write_u64(out, c.max_to_prune); return out;
}
PR<PruneVersionsCommandV2> VersionCatalog::decode_prune_body(std::span<const std::uint8_t> body) {
  PruneVersionsCommandV2 c{}; std::size_t off = 0;
  if (!read_u64_b(body, off, c.ino) || !read_u64_b(body, off, c.current_ns) ||
      !read_u64_b(body, off, c.current_seq) || !read_u64_b(body, off, c.max_to_prune) || off != body.size())
    return err_res<PruneVersionsCommandV2>(PE::invalid_argument, EINVAL, "invalid prune_versions body");
  return PR<PruneVersionsCommandV2>::success(c);
}
Bytes VersionCatalog::encode_cow_fork_file_body(const CowForkFileCommandV2& c) {
  Bytes out; write_u64(out, c.src_ino); write_fixed(out, c.src_vid); write_u64(out, c.dst_ino);
  write_u64(out, c.created_ns); write_u8(out, c.flush_src ? 1U : 0U); return out;
}
PR<CowForkFileCommandV2> VersionCatalog::decode_cow_fork_file_body(std::span<const std::uint8_t> body) {
  CowForkFileCommandV2 c{}; std::size_t off = 0; std::uint8_t fl = 0;
  if (!read_u64_b(body, off, c.src_ino) || !read_fixed_b(body, off, c.src_vid) || !read_u64_b(body, off, c.dst_ino) ||
      !read_u64_b(body, off, c.created_ns) || !read_u8_b(body, off, fl) || off != body.size())
    return err_res<CowForkFileCommandV2>(PE::invalid_argument, EINVAL, "invalid cow_fork_file body");
  c.flush_src = (fl != 0); return PR<CowForkFileCommandV2>::success(c);
}
Bytes VersionCatalog::encode_overlay_fork_tree_body(const OverlayForkTreeCommandV2& c) {
  Bytes out; write_u64(out, c.lower_root_ino); write_u64(out, c.base_snapshot_seq);
  write_u8(out, static_cast<std::uint8_t>(c.resolver_kind)); write_u64(out, c.lower_identity_count);
  write_fixed(out, c.identity_index_root); write_u64(out, c.created_ns); return out;
}
PR<OverlayForkTreeCommandV2> VersionCatalog::decode_overlay_fork_tree_body(std::span<const std::uint8_t> body) {
  if (body.size() > kMaxOverlayForkBodyBytes)
    return err_res<OverlayForkTreeCommandV2>(PE::invalid_argument, E2BIG, "overlay_fork_tree > 512 B");
  OverlayForkTreeCommandV2 c{}; std::size_t off = 0; std::uint8_t rk = 0;
  if (!read_u64_b(body, off, c.lower_root_ino) || !read_u64_b(body, off, c.base_snapshot_seq) ||
      !read_u8_b(body, off, rk) || !read_u64_b(body, off, c.lower_identity_count) ||
      !read_fixed_b(body, off, c.identity_index_root) || !read_u64_b(body, off, c.created_ns) || off != body.size())
    return err_res<OverlayForkTreeCommandV2>(PE::invalid_argument, EINVAL, "invalid overlay_fork_tree body");
  c.resolver_kind = static_cast<OverlayResolverKind>(rk); return PR<OverlayForkTreeCommandV2>::success(c);
}
Bytes VersionCatalog::encode_open_version_pin_body(const OpenVersionPinCommandV2& c) {
  Bytes out; write_fixed(out, c.session_id); write_u64(out, c.ino); write_fixed(out, c.version_id); return out;
}
PR<OpenVersionPinCommandV2> VersionCatalog::decode_open_version_pin_body(std::span<const std::uint8_t> body) {
  OpenVersionPinCommandV2 c{}; std::size_t off = 0;
  if (!read_fixed_b(body, off, c.session_id) || !read_u64_b(body, off, c.ino) ||
      !read_fixed_b(body, off, c.version_id) || off != body.size())
    return err_res<OpenVersionPinCommandV2>(PE::invalid_argument, EINVAL, "invalid open_version_pin body");
  return PR<OpenVersionPinCommandV2>::success(c);
}
Bytes VersionCatalog::encode_release_version_pin_body(const ReleaseVersionPinCommandV2& c) {
  Bytes out; write_fixed(out, c.session_id); write_u64(out, c.pin_id); return out;
}
PR<ReleaseVersionPinCommandV2> VersionCatalog::decode_release_version_pin_body(std::span<const std::uint8_t> body) {
  ReleaseVersionPinCommandV2 c{}; std::size_t off = 0;
  if (!read_fixed_b(body, off, c.session_id) || !read_u64_b(body, off, c.pin_id) || off != body.size())
    return err_res<ReleaseVersionPinCommandV2>(PE::invalid_argument, EINVAL, "invalid release_version_pin body");
  return PR<ReleaseVersionPinCommandV2>::success(c);
}
OverlayForkTreeResult VersionCatalog::decode_overlay_fork_tree_result(std::span<const std::uint8_t> response) {
  OverlayForkTreeResult res{}; if (response.size() < 28) return res;
  std::size_t off = 0;
  (void)read_u32_b(response, off, res.slot_id); (void)read_u64_b(response, off, res.overlay_root_ino);
  (void)read_u64_b(response, off, res.base_snapshot_id); (void)read_u64_b(response, off, res.base_snapshot_seq);
  return res;
}

}  // namespace harnessfs::versioning
