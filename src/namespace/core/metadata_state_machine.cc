#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <set>

namespace harnessfs::namespace_core {
namespace {

using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;
using platform::ports::DirtyRootEntry;
using platform::ports::InodeId;
using platform::ports::InodeMetadataView;
using platform::ports::LiveObjectRef;
using platform::ports::ManifestBlockLookup;
using platform::ports::MetadataApplyRequest;
using platform::ports::MetadataApplyResult;
using namespace kv_codec;

constexpr std::uint8_t kTagInodeRec = 0x01, kTagParentBacklink = 0x02, kTagSuperMeta = 0x03;
constexpr std::uint8_t kTagLocatorEpoch = 0x05, kTagIdempotency = 0x07, kTagManifestBlock = 0x10, kTagObjectRef = 0x11;
constexpr std::uint8_t kTagDentryHead = 0x01, kTagDentryHist = 0x02, kTagInodeHist = 0x03;
constexpr std::uint8_t kTagOpenPinSession = 0x01, kTagOpenPinInode = 0x02, kTagOpenPinDirtyRoot = 0x03, kTagOpenPinSlot = 0x04;
constexpr std::uint8_t kTagSnapshotRec = 0x01, kTagSnapshotMeta = 0x03;
constexpr std::size_t kMaxNameBytes = 255;

template <class T> PR<T> err_res(PE code, int err, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err)); pe.sys_errno = err;
  return PR<T>::failure(std::move(pe));
}
PS err_st(PE code, int err, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err)); pe.sys_errno = err;
  return PS::failure(std::move(pe));
}
int validate_name(std::string_view name) {
  if (name.size() > kMaxNameBytes) return ENAMETOOLONG;
  if (name.empty() || name == "." || name == ".." || name.find('/') != std::string_view::npos || name.find('\0') != std::string_view::npos) return EINVAL;
  return 0;
}
KvBytes super_meta_key() { KvBytes k; append_u8(k, kTagSuperMeta); append_str(k, "meta"); return k; }
KvBytes encode_super(const NamespaceSuperState& s) {
  KvBytes out;
  append_raw(out, s.cluster_uuid); append_le64(out, s.next_canonical_ino); append_le64(out, s.next_inode_gen);
  append_le32(out, s.next_overlay_slot); append_le64(out, s.next_pin_id); append_le64(out, s.last_applied_index);
  append_le64(out, s.last_applied_term); append_raw(out, s.state_digest); append_le64(out, s.supported_feature_mask);
  append_le64(out, s.committed_feature_mask); append_u8(out, static_cast<std::uint8_t>(s.hfs_preflight_status));
  return out;
}
PR<NamespaceSuperState> decode_super(std::span<const std::byte> data) {
  NamespaceSuperState s; std::size_t off = 0; std::uint8_t pstat = 0;
  if (data.size() < 109) return PR<NamespaceSuperState>::failure(PE::corrupt_data, "short super");
  for (auto& b : s.cluster_uuid) b = std::to_integer<std::uint8_t>(data[off++]);
  if (!read_le64(data, off, s.next_canonical_ino) || !read_le64(data, off, s.next_inode_gen) ||
      !read_le32(data, off, s.next_overlay_slot) || !read_le64(data, off, s.next_pin_id) ||
      !read_le64(data, off, s.last_applied_index) || !read_le64(data, off, s.last_applied_term))
    return PR<NamespaceSuperState>::failure(PE::corrupt_data, "corrupt super");
  for (auto& b : s.state_digest) b = std::to_integer<std::uint8_t>(data[off++]);
  if (!read_le64(data, off, s.supported_feature_mask) || !read_le64(data, off, s.committed_feature_mask) ||
      !read_u8(data, off, pstat) || off != data.size()) return PR<NamespaceSuperState>::failure(PE::corrupt_data, "corrupt super tail");
  s.hfs_preflight_status = static_cast<HfsPreflightStatus>(pstat);
  return PR<NamespaceSuperState>::success(s);
}
struct DentryTargetV2 { InodeId child_ino{}; std::uint64_t child_gen{}; InodeKindV2 kind{InodeKindV2::regular}; };
KvBytes encode_dentry(const DentryTargetV2& d) { KvBytes out; append_le64(out, d.child_ino); append_le64(out, d.child_gen); append_u8(out, static_cast<std::uint8_t>(d.kind)); return out; }
PR<DentryTargetV2> decode_dentry(std::span<const std::byte> data) {
  DentryTargetV2 d; std::size_t off = 0; std::uint8_t k = 0;
  if (!read_le64(data, off, d.child_ino) || !read_le64(data, off, d.child_gen) || !read_u8(data, off, k) || off != data.size())
    return PR<DentryTargetV2>::failure(PE::corrupt_data, "corrupt dentry");
  d.kind = static_cast<InodeKindV2>(k); return PR<DentryTargetV2>::success(d);
}
KvBytes encode_dentry_hist(bool present, const DentryTargetV2& d) {
  KvBytes out; append_u8(out, present ? 1U : 0U); append_le64(out, d.child_ino); append_le64(out, d.child_gen);
  append_u8(out, static_cast<std::uint8_t>(d.kind)); return out;
}

KvBytes encode_backlink(InodeId p) { KvBytes o; append_le64(o, p); return o; }
InodeId decode_backlink(std::span<const std::byte> d) { std::size_t off = 0; InodeId p = 0; return (read_le64(d, off, p) && off == d.size()) ? p : 0; }
KvBytes inode_history_key(InodeId ino, std::uint64_t seq) { KvBytes k; append_u8(k, kTagInodeHist); append_be64(k, ino); append_be64(k, seq); return k; }
KvBytes idempotency_key(const platform::ports::Uuid& cid, std::uint64_t seq) { KvBytes k; append_u8(k, kTagIdempotency); append_raw(k, cid); append_be64(k, seq); return k; }
KvBytes manifest_block_key(const platform::ports::Digest256& id) { KvBytes k; append_u8(k, kTagManifestBlock); append_raw(k, id); return k; }
KvBytes object_ref_key(const platform::ports::Digest256& id, std::uint64_t gen) { KvBytes k; append_u8(k, kTagObjectRef); append_raw(k, id); append_be64(k, gen); return k; }

platform::ports::Digest256 hash_command(const format::RaftCommandV2& cmd) {
  auto h = platform::crypto::Blake3Hasher::derive_key(std::string_view("HFS-CMD-v2\0", 11));
  h.update_le16(cmd.opcode); h.update_le64(cmd.required_features);
  if (!cmd.body.empty()) h.update(std::span<const platform::crypto::Byte>(cmd.body));
  return h.finalize();
}

bool prefix_has_any(const KvReader& reader, CfId cf, std::span<const std::byte> pfx) {
  bool found = false;
  (void)reader.scan_prefix(cf, pfx, [&](std::span<const std::byte>, std::span<const std::byte>) { found = true; return false; });
  return found;
}

bool has_open_pins_for_inode(const KvReader& r, InodeId ino) {
  KvBytes p; append_u8(p, kTagOpenPinInode); append_be64(p, ino);
  return prefix_has_any(r, CfId::cf_open_pins, p);
}

bool dir_has_children(const KvReader& r, InodeId dir_ino) {
  KvBytes p; append_u8(p, kTagDentryHead); append_be64(p, dir_ino);
  return prefix_has_any(r, CfId::cf_dentries, p);
}

PR<HfsPreflightReport> scan_hfs_conflicts_internal(const KvReader& kv) {
  HfsPreflightReport rep;
  KvBytes pfx; append_u8(pfx, kTagDentryHead);
  auto st = kv.scan_prefix(CfId::cf_dentries, pfx, [&](std::span<const std::byte> key, std::span<const std::byte>) {
    std::size_t off = 1; InodeId parent = 0;
    if (key.size() <= 9 || !read_be64(key, off, parent)) return true;
    std::string_view name(reinterpret_cast<const char*>(key.data() + off), key.size() - off);
    if (name == ".hfs") rep.conflicts.push_back({parent, std::string(name)});
    return true;
  });
  if (!st) return PR<HfsPreflightReport>::failure(st.error());
  rep.status = rep.conflicts.empty() ? HfsPreflightStatus::clean : HfsPreflightStatus::conflict_blocked;
  return PR<HfsPreflightReport>::success(std::move(rep));
}

class ScopedKvAccessorImpl final : public ScopedKvAccessor {
 public:
  ScopedKvAccessorImpl(const KvReader& reader, KvWriteBatch& batch) : reader_(reader), batch_(batch) {}
  const KvReader& reader() const noexcept override { return reader_; }

  PS put_versioning_cf(CfId cf, std::span<const std::byte> key, std::span<const std::byte> value) override {
    if (cf != CfId::cf_versions_hot && cf != CfId::cf_version_refs &&
        cf != CfId::cf_open_pins && cf != CfId::cf_snapshots) {
      return PS::failure(PE::permission_denied, "VER-003 non-versioning CF write denied");
    }
    if (cf == CfId::cf_version_refs && !key.empty()) {
      const auto tag = std::to_integer<std::uint8_t>(key[0]);
      if (tag >= kWave6VersionRefsTagMin && tag <= kWave6VersionRefsTagMax) {
        return PS::failure(PE::permission_denied, "cf_version_refs 0x40..0x48 reserved for Wave-6");
      }
    }
    batch_.put(cf, key, value);
    return PS::success();
  }

  PS del_versioning_cf(CfId cf, std::span<const std::byte> key) override {
    if (cf != CfId::cf_versions_hot && cf != CfId::cf_version_refs && cf != CfId::cf_open_pins && cf != CfId::cf_snapshots)
      return PS::failure(PE::permission_denied, "VER-003 non-versioning CF del denied");
    if (cf == CfId::cf_version_refs && !key.empty()) {
      const auto tag = std::to_integer<std::uint8_t>(key[0]);
      if (tag >= kWave6VersionRefsTagMin && tag <= kWave6VersionRefsTagMax)
        return PS::failure(PE::permission_denied, "cf_version_refs 0x40..0x48 reserved for Wave-6");
    }
    batch_.del(cf, key);
    return PS::success();
  }
  PS put_overlay_cf(std::span<const std::byte> key, std::span<const std::byte> value) override { batch_.put(CfId::cf_overlays, key, value); return PS::success(); }
  PS del_overlay_cf(std::span<const std::byte> key) override { batch_.del(CfId::cf_overlays, key); return PS::success(); }

  PS update_inode_version_fields(InodeId ino, const InodeVersionFieldsUpdate& upd, std::uint64_t seq) override {
    auto rec_res = read_inode(ino);
    if (!rec_res) return PS::failure(rec_res.error());
    auto rec = std::move(rec_res).value();
    if (upd.manifest_root) rec.manifest_root = *upd.manifest_root;
    if (upd.head_version_id) rec.head_version_id = *upd.head_version_id;
    if (upd.history_chain_root) rec.history_chain_root = *upd.history_chain_root;
    if (upd.retention_policy_id) rec.retention_policy_id = *upd.retention_policy_id;
    if (upd.retained_version_count) rec.retained_version_count = *upd.retained_version_count;
    if (upd.data_generation) rec.data_generation = *upd.data_generation;
    if (upd.size_bytes) rec.size_bytes = *upd.size_bytes;
    if (upd.raw_bytes) rec.raw_bytes = *upd.raw_bytes;
    if (upd.mode) rec.mode = *upd.mode;
    if (upd.uid) rec.uid = *upd.uid;
    if (upd.gid) rec.gid = *upd.gid;
    ++rec.attribute_generation; rec.changed_seq = seq;
    const KvBytes enc = UnifiedMetadataStateMachine::encode_inode(rec);
    batch_.put(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(ino), enc);
    batch_.put(CfId::cf_dentries, inode_history_key(ino, seq), enc);
    return PS::success();
  }

  PR<InodeRecordV2> read_inode(InodeId ino) const override {
    auto raw = reader_.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(ino));
    if (!raw) return PR<InodeRecordV2>::failure(raw.error());
    if (!raw.value().has_value()) return err_res<InodeRecordV2>(PE::not_found, ENOENT, "inode not found");
    return UnifiedMetadataStateMachine::decode_inode(*raw.value());
  }

 private:
  const KvReader& reader_;
  KvWriteBatch& batch_;
};

class DefaultOverlaySnapshotResolver final : public OverlaySnapshotResolver {
 public:
  PR<std::uint64_t> pin_internal_snapshot(std::uint64_t namespace_seq, ScopedKvAccessor& kv) override {
    std::uint64_t next_id = 1;
    KvBytes mkey; append_u8(mkey, kTagSnapshotMeta); append_str(mkey, "meta");
    if (auto mraw = kv.reader().get(CfId::cf_snapshots, mkey); mraw && mraw.value().has_value() && mraw.value()->size() >= 8) {
      std::size_t off = 0; (void)read_le64(*mraw.value(), off, next_id);
    }
    if (next_id == std::numeric_limits<std::uint64_t>::max()) return err_res<std::uint64_t>(PE::no_space, ENOSPC, "snap exhausted");
    KvBytes mval, skey, sval;
    append_le64(mval, next_id + 1);
    if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, mkey, mval); !st) return PR<std::uint64_t>::failure(st.error());
    append_u8(skey, kTagSnapshotRec); append_be64(skey, next_id);
    append_le64(sval, next_id); append_le64(sval, namespace_seq); append_u8(sval, 1U); append_le64(sval, 1ULL);
    if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, skey, sval); !st) return PR<std::uint64_t>::failure(st.error());
    return PR<std::uint64_t>::success(next_id);
  }

  PS unpin_internal_snapshot(std::uint64_t snapshot_id, ScopedKvAccessor& kv) override {
    KvBytes skey; append_u8(skey, kTagSnapshotRec); append_be64(skey, snapshot_id);
    return kv.del_versioning_cf(CfId::cf_snapshots, skey);
  }

  PR<InodeId> lookup_at_snapshot(std::uint64_t, std::uint64_t snapshot_seq, InodeId parent,
                                 std::string_view name, const KvReader& reader) const override {
    KvBytes pfx; append_u8(pfx, kTagDentryHist); append_be64(pfx, parent);
    std::optional<InodeId> best_ino; bool best_present = false, found_hist = false, saw_later = false;
    std::uint64_t best_seq = 0;
    auto st = reader.scan_prefix(CfId::cf_dentries, pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
      std::size_t koff = 9, voff = 0; std::uint64_t seq = 0; std::uint8_t present = 0; InodeId cino = 0;
      if (key.size() < 17 || !read_be64(key, koff, seq)) return true;
      std::string_view ename(reinterpret_cast<const char*>(key.data() + koff), key.size() - koff);
      if (ename != name) return true;
      if (seq > snapshot_seq) { saw_later = true; return true; }
      if (val.size() >= 18 && read_u8(val, voff, present) && read_le64(val, voff, cino) && (!found_hist || seq >= best_seq)) {
        found_hist = true; best_seq = seq; best_present = (present != 0); best_ino = cino;
      }
      return true;
    });
    if (!st) return PR<InodeId>::failure(st.error());
    if (found_hist) return (best_present && best_ino) ? PR<InodeId>::success(*best_ino) : err_res<InodeId>(PE::not_found, ENOENT, "absent");
    if (saw_later) return err_res<InodeId>(PE::not_found, ENOENT, "post-snap");
    auto cur = reader.get(CfId::cf_dentries, UnifiedMetadataStateMachine::dentry_key(parent, name));
    if (!cur) return PR<InodeId>::failure(cur.error());
    if (!cur.value().has_value()) return err_res<InodeId>(PE::not_found, ENOENT, "dentry not found");
    auto d = decode_dentry(*cur.value());
    return d ? PR<InodeId>::success(d.value().child_ino) : PR<InodeId>::failure(d.error());
  }

  PR<InodeRecordV2> getattr_at_snapshot(std::uint64_t, std::uint64_t snapshot_seq, InodeId ino, const KvReader& reader) const override {
    KvBytes pfx; append_u8(pfx, kTagInodeHist); append_be64(pfx, ino);
    std::optional<InodeRecordV2> best; std::uint64_t best_seq = 0; bool saw_reclaim = false;
    auto st = reader.scan_prefix(CfId::cf_dentries, pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
      std::size_t off = 9; std::uint64_t seq = 0;
      if (key.size() != 17 || !read_be64(key, off, seq) || seq > snapshot_seq) return true;
      if (val.empty()) { if ((!best && !saw_reclaim) || seq >= best_seq) { best_seq = seq; best.reset(); saw_reclaim = true; } return true; }
      if (auto rec = UnifiedMetadataStateMachine::decode_inode(val); rec && ((!best && !saw_reclaim) || seq >= best_seq)) {
        best_seq = seq; best = std::move(rec).value(); saw_reclaim = false;
      }
      return true;
    });
    if (!st) return PR<InodeRecordV2>::failure(st.error());
    if (best) return PR<InodeRecordV2>::success(std::move(*best));
    if (saw_reclaim) return err_res<InodeRecordV2>(PE::stale_epoch, ESTALE, "reclaimed");
    auto cur = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(ino));
    if (!cur) return PR<InodeRecordV2>::failure(cur.error());
    if (!cur.value().has_value()) return err_res<InodeRecordV2>(PE::not_found, ENOENT, "inode not found");
    auto rec = UnifiedMetadataStateMachine::decode_inode(*cur.value());
    if (!rec) return rec;
    return rec.value().changed_seq > snapshot_seq ? err_res<InodeRecordV2>(PE::not_found, ENOENT, "post-snap") : rec;
  }

  bool is_snapshot_alive(std::uint64_t snapshot_id, const KvReader& reader) const override {
    KvBytes skey; append_u8(skey, kTagSnapshotRec); append_be64(skey, snapshot_id);
    auto raw = reader.get(CfId::cf_snapshots, skey);
    return raw && raw.value().has_value();
  }
};

}  // namespace

KvBytes UnifiedMetadataStateMachine::inode_key(InodeId ino) {
  KvBytes k; append_u8(k, kTagInodeRec); append_be64(k, ino); return k;
}
KvBytes UnifiedMetadataStateMachine::parent_backlink_key(InodeId ino) {
  KvBytes k; append_u8(k, kTagParentBacklink); append_be64(k, ino); return k;
}
KvBytes UnifiedMetadataStateMachine::dentry_key(InodeId parent, std::string_view name) {
  KvBytes k; append_u8(k, kTagDentryHead); append_be64(k, parent); append_str(k, name); return k;
}
KvBytes UnifiedMetadataStateMachine::dentry_history_key(InodeId parent, std::uint64_t seq, std::string_view name) {
  KvBytes k; append_u8(k, kTagDentryHist); append_be64(k, parent); append_be64(k, seq); append_str(k, name); return k;
}

KvBytes UnifiedMetadataStateMachine::encode_inode(const InodeRecordV2& r) {
  KvBytes out;
  append_le64(out, r.ino); append_le64(out, r.inode_gen); append_u8(out, static_cast<std::uint8_t>(r.kind));
  append_le32(out, r.mode); append_le32(out, r.uid); append_le32(out, r.gid);
  append_le64(out, r.nlink); append_le64(out, r.size_bytes); append_le64(out, r.raw_bytes);
  append_le64(out, r.data_generation); append_le64(out, r.attribute_generation);
  append_le64(out, r.directory_generation); append_le64(out, r.changed_seq);
  append_le64(out, static_cast<std::uint64_t>(r.atime_ns)); append_le64(out, static_cast<std::uint64_t>(r.mtime_ns));
  append_le64(out, static_cast<std::uint64_t>(r.ctime_ns)); append_le64(out, static_cast<std::uint64_t>(r.crtime_ns));
  append_raw(out, r.manifest_root); append_raw(out, r.head_version_id);
  append_raw(out, r.history_chain_root); append_raw(out, r.retention_policy_id);
  append_le64(out, r.retained_version_count);
  append_le32(out, static_cast<std::uint32_t>(r.symlink_target.size())); append_str(out, r.symlink_target);
  append_le32(out, static_cast<std::uint32_t>(r.xattrs.size()));
  for (const auto& [xk, xv] : r.xattrs) {
    append_le32(out, static_cast<std::uint32_t>(xk.size())); append_str(out, xk);
    append_le32(out, static_cast<std::uint32_t>(xv.size())); append_raw(out, xv);
  }
  append_le32(out, static_cast<std::uint32_t>(r.access_acl.size())); append_raw(out, r.access_acl);
  append_le32(out, static_cast<std::uint32_t>(r.default_acl.size())); append_raw(out, r.default_acl);
  return out;
}

PR<InodeRecordV2> UnifiedMetadataStateMachine::decode_inode(std::span<const std::byte> data) {
  InodeRecordV2 r; std::size_t off = 0; std::uint8_t k = 0;
  std::uint64_t at = 0, mt = 0, ct = 0, crt = 0;
  if (!read_le64(data, off, r.ino) || !read_le64(data, off, r.inode_gen) || !read_u8(data, off, k) ||
      !read_le32(data, off, r.mode) || !read_le32(data, off, r.uid) || !read_le32(data, off, r.gid) ||
      !read_le64(data, off, r.nlink) || !read_le64(data, off, r.size_bytes) || !read_le64(data, off, r.raw_bytes) ||
      !read_le64(data, off, r.data_generation) || !read_le64(data, off, r.attribute_generation) ||
      !read_le64(data, off, r.directory_generation) || !read_le64(data, off, r.changed_seq) ||
      !read_le64(data, off, at) || !read_le64(data, off, mt) || !read_le64(data, off, ct) ||
      !read_le64(data, off, crt) || data.size() - off < 128) {
    return PR<InodeRecordV2>::failure(PE::corrupt_data, "corrupt inode header");
  }
  r.kind = static_cast<InodeKindV2>(k);
  r.atime_ns = static_cast<std::int64_t>(at); r.mtime_ns = static_cast<std::int64_t>(mt);
  r.ctime_ns = static_cast<std::int64_t>(ct); r.crtime_ns = static_cast<std::int64_t>(crt);
  for (auto& b : r.manifest_root) b = std::to_integer<std::uint8_t>(data[off++]);
  for (auto& b : r.head_version_id) b = std::to_integer<std::uint8_t>(data[off++]);
  for (auto& b : r.history_chain_root) b = std::to_integer<std::uint8_t>(data[off++]);
  for (auto& b : r.retention_policy_id) b = std::to_integer<std::uint8_t>(data[off++]);
  std::uint32_t slen = 0, xcnt = 0, a1 = 0, a2 = 0;
  if (!read_le64(data, off, r.retained_version_count) || !read_le32(data, off, slen) || data.size() - off < slen) {
    return PR<InodeRecordV2>::failure(PE::corrupt_data, "corrupt inode symlink");
  }
  r.symlink_target.assign(reinterpret_cast<const char*>(data.data() + off), slen); off += slen;
  if (!read_le32(data, off, xcnt) || xcnt > 4096) return PR<InodeRecordV2>::failure(PE::corrupt_data, "bad xattrs");
  for (std::uint32_t i = 0; i < xcnt; ++i) {
    std::uint32_t kl = 0, vl = 0;
    if (!read_le32(data, off, kl) || data.size() - off < kl) return PR<InodeRecordV2>::failure(PE::corrupt_data, "bad xk");
    std::string xk(reinterpret_cast<const char*>(data.data() + off), kl); off += kl;
    if (!read_le32(data, off, vl) || data.size() - off < vl) return PR<InodeRecordV2>::failure(PE::corrupt_data, "bad xv");
    KvBytes xv(data.begin() + static_cast<std::ptrdiff_t>(off), data.begin() + static_cast<std::ptrdiff_t>(off + vl)); off += vl;
    r.xattrs.emplace_back(std::move(xk), std::move(xv));
  }
  if (!read_le32(data, off, a1) || data.size() - off < a1) return PR<InodeRecordV2>::failure(PE::corrupt_data, "bad acl1");
  r.access_acl.assign(data.begin() + static_cast<std::ptrdiff_t>(off), data.begin() + static_cast<std::ptrdiff_t>(off + a1)); off += a1;
  if (!read_le32(data, off, a2) || data.size() - off != a2) return PR<InodeRecordV2>::failure(PE::corrupt_data, "bad acl2");
  r.default_acl.assign(data.begin() + static_cast<std::ptrdiff_t>(off), data.end());
  return PR<InodeRecordV2>::success(std::move(r));
}

UnifiedMetadataStateMachine::UnifiedMetadataStateMachine(
    std::shared_ptr<KvEngine9Cf> kv, platform::ports::AuthorityScope scope, NamespaceSuperState super)
    : kv_(std::move(kv)), scope_(scope), super_(super),
      default_resolver_(std::make_unique<DefaultOverlaySnapshotResolver>()), resolver_(default_resolver_.get()) {}

PR<std::shared_ptr<UnifiedMetadataStateMachine>> UnifiedMetadataStateMachine::open(
    std::shared_ptr<KvEngine9Cf> kv, platform::ports::AuthorityScope scope, std::uint64_t initial_committed_features) {
  if (!kv) return PR<std::shared_ptr<UnifiedMetadataStateMachine>>::failure(PE::invalid_argument, "null kv");
  auto sraw = kv->get(CfId::cf_inodes, super_meta_key());
  if (!sraw) return PR<std::shared_ptr<UnifiedMetadataStateMachine>>::failure(sraw.error());
  NamespaceSuperState super;
  if (!sraw.value().has_value()) {
    super.cluster_uuid = scope.cluster_uuid;
    super.supported_feature_mask = format::kCommunityV2FullMask;
    super.committed_feature_mask = initial_committed_features;
    super.hfs_preflight_status = (initial_committed_features & format::kFileVersionControlFeature) != 0
        ? HfsPreflightStatus::clean : HfsPreflightStatus::pending;
    InodeRecordV2 root; root.ino = 1; root.inode_gen = 1; root.kind = InodeKindV2::directory;
    root.mode = 0755; root.nlink = 2; root.directory_generation = 1;
    KvWriteBatch batch;
    batch.put(CfId::cf_inodes, super_meta_key(), encode_super(super));
    const KvBytes rbytes = encode_inode(root);
    batch.put(CfId::cf_inodes, inode_key(1), rbytes);
    batch.put(CfId::cf_inodes, parent_backlink_key(1), encode_backlink(1));
    batch.put(CfId::cf_dentries, inode_history_key(1, 0), rbytes);
    if (auto st = kv->write_batch(batch, true); !st) return PR<std::shared_ptr<UnifiedMetadataStateMachine>>::failure(st.error());
  } else {
    auto dec = decode_super(*sraw.value());
    if (!dec) return PR<std::shared_ptr<UnifiedMetadataStateMachine>>::failure(dec.error());
    super = dec.value();
  }
  return PR<std::shared_ptr<UnifiedMetadataStateMachine>>::success(
      std::shared_ptr<UnifiedMetadataStateMachine>(new UnifiedMetadataStateMachine(std::move(kv), scope, super)));
}

PR<std::shared_ptr<UnifiedMetadataStateMachine>> UnifiedMetadataStateMachine::open_path(
    const std::filesystem::path& dir, platform::ports::AuthorityScope scope,
    KvEngineOptions options, std::uint64_t initial_committed_features) {
  auto kv = KvEngine9Cf::open_durable(dir, options);
  return kv ? open(std::move(kv).value(), scope, initial_committed_features)
            : PR<std::shared_ptr<UnifiedMetadataStateMachine>>::failure(kv.error());
}

PS UnifiedMetadataStateMachine::persist_super_locked(const NamespaceSuperState& next, KvWriteBatch& batch) const {
  batch.put(CfId::cf_inodes, super_meta_key(), encode_super(next));
  return PS::success();
}

PR<InodeRecordV2> UnifiedMetadataStateMachine::load_inode_locked(InodeId ino) const {
  auto raw = kv_->get(CfId::cf_inodes, inode_key(ino));
  if (!raw) return PR<InodeRecordV2>::failure(raw.error());
  if (!raw.value().has_value()) return err_res<InodeRecordV2>(PE::not_found, ENOENT, "inode not found");
  return decode_inode(*raw.value());
}

PR<bool> UnifiedMetadataStateMachine::is_descendant_or_self_locked(InodeId candidate, InodeId ancestor) const {
  InodeId cur = candidate; std::set<InodeId> seen;
  while (cur != 0) {
    if (cur == ancestor) return PR<bool>::success(true);
    if (cur == 1 || !seen.insert(cur).second) break;
    auto raw = kv_->get(CfId::cf_inodes, parent_backlink_key(cur));
    if (!raw) return PR<bool>::failure(raw.error());
    if (!raw.value().has_value()) break;
    cur = decode_backlink(*raw.value());
  }
  return PR<bool>::success(false);
}

PR<bool> UnifiedMetadataStateMachine::is_descendant_or_self(InodeId candidate, InodeId ancestor) const {
  std::shared_lock lock(mu_); return is_descendant_or_self_locked(candidate, ancestor);
}

void UnifiedMetadataStateMachine::register_command_handler(std::uint16_t opcode, CommandHandlerFn handler) {
  std::unique_lock lock(mu_); custom_handlers_[opcode] = std::move(handler);
}
void UnifiedMetadataStateMachine::set_lifecycle_observer(NamespaceLifecycleObserver* obs) {
  std::unique_lock lock(mu_); lifecycle_observer_ = obs;
}
void UnifiedMetadataStateMachine::set_snapshot_resolver(OverlaySnapshotResolver* res) {
  std::unique_lock lock(mu_); resolver_ = res ? res : default_resolver_.get();
}
void UnifiedMetadataStateMachine::set_file_write_recall_hook(FileWriteRecallHook* hook) { std::unique_lock lock(mu_); recall_hook_ = hook; }
FileWriteRecallHook* UnifiedMetadataStateMachine::file_write_recall_hook() const noexcept { std::shared_lock lock(mu_); return recall_hook_; }
void UnifiedMetadataStateMachine::set_manifest_reader_delegate(platform::ports::ManifestReader* del) { std::unique_lock lock(mu_); manifest_delegate_ = del; }
PS UnifiedMetadataStateMachine::set_term(std::uint64_t term) {
  std::unique_lock lock(mu_);
  if (term == 0 || term < super_.last_applied_term) return err_st(PE::invalid_argument, EINVAL, "term regression");
  if (term == super_.last_applied_term) return PS::success();
  NamespaceSuperState next = super_; next.last_applied_term = term;
  KvWriteBatch batch; (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, true); !st) return st;
  super_ = next; return PS::success();
}
PR<InodeId> UnifiedMetadataStateMachine::lookup_at_sequence(InodeId parent, std::string_view name, std::uint64_t seq) const {
  if (platform::cluster::is_virtual_inode(parent)) return err_res<InodeId>(PE::not_found, ENOENT, "virtual");
  std::shared_lock lock(mu_); return default_resolver_->lookup_at_snapshot(0, seq, parent, name, *kv_);
}
PR<InodeRecordV2> UnifiedMetadataStateMachine::getattr_at_sequence(InodeId ino, std::uint64_t seq) const {
  if (platform::cluster::is_virtual_inode(ino)) return err_res<InodeRecordV2>(PE::not_found, ENOENT, "virtual");
  std::shared_lock lock(mu_); return default_resolver_->getattr_at_snapshot(0, seq, ino, *kv_);
}

PR<HfsPreflightReport> UnifiedMetadataStateMachine::scan_hfs_upgrade_conflicts() const {
  std::shared_lock lock(mu_); return scan_hfs_conflicts_internal(*kv_);
}

PR<HfsPreflightReport> UnifiedMetadataStateMachine::activate_version_control_feature(std::uint64_t) {
  std::unique_lock lock(mu_);
  auto rep_res = scan_hfs_conflicts_internal(*kv_);
  if (!rep_res) return rep_res;
  NamespaceSuperState next = super_; KvWriteBatch batch;
  if (!rep_res.value().conflicts.empty()) {
    next.hfs_preflight_status = HfsPreflightStatus::conflict_blocked;
    (void)persist_super_locked(next, batch); (void)kv_->write_batch(batch, true); super_ = next;
    return err_res<HfsPreflightReport>(PE::conflict, EEXIST, "existing .hfs blocks FileVersionControl");
  }
  next.hfs_preflight_status = HfsPreflightStatus::clean;
  next.committed_feature_mask |= format::kFileVersionControlFeature;
  (void)persist_super_locked(next, batch);
  if (auto wst = kv_->write_batch(batch, true); !wst) return PR<HfsPreflightReport>::failure(wst.error());
  super_ = next;
  return rep_res;
}

PR<InodeRecordV2> UnifiedMetadataStateMachine::create_node(
    InodeId parent_ino, std::string_view name, InodeKindV2 kind, std::uint32_t mode,
    std::uint32_t uid, std::uint32_t gid, std::uint64_t seq, bool sync) {
  if (int ne = validate_name(name); ne != 0) return err_res<InodeRecordV2>(PE::invalid_argument, ne, "bad name");
  std::unique_lock lock(mu_);
  if ((super_.committed_feature_mask & format::kFileVersionControlFeature) != 0 && name == ".hfs") {
    return err_res<InodeRecordV2>(PE::already_exists, EEXIST, "literal .hfs forbidden");
  }
  auto p_res = load_inode_locked(parent_ino);
  if (!p_res) return p_res;
  auto parent = std::move(p_res).value();
  if (parent.kind != InodeKindV2::directory) return err_res<InodeRecordV2>(PE::invalid_argument, ENOTDIR, "not dir");
  auto ex = kv_->get(CfId::cf_dentries, dentry_key(parent_ino, name));
  if (!ex) return PR<InodeRecordV2>::failure(ex.error());
  if (ex.value().has_value()) return err_res<InodeRecordV2>(PE::already_exists, EEXIST, "exists");
  if (!platform::cluster::is_canonical_inode(super_.next_canonical_ino) ||
      super_.next_inode_gen == std::numeric_limits<std::uint64_t>::max()) {
    return err_res<InodeRecordV2>(PE::no_space, ENOSPC, "inode space exhausted");
  }
  NamespaceSuperState next = super_;
  InodeRecordV2 child;
  child.ino = next.next_canonical_ino++; child.inode_gen = next.next_inode_gen++;
  child.kind = kind; child.mode = mode; child.uid = uid; child.gid = gid;
  child.nlink = (kind == InodeKindV2::directory) ? 2ULL : 1ULL;
  child.directory_generation = (kind == InodeKindV2::directory) ? 1ULL : 0ULL;
  child.changed_seq = seq;
  ++parent.attribute_generation; ++parent.directory_generation;
  if (kind == InodeKindV2::directory) ++parent.nlink;
  parent.changed_seq = seq;
  if (seq > next.last_applied_index) next.last_applied_index = seq;

  KvWriteBatch batch;
  const KvBytes pbytes = encode_inode(parent), cbytes = encode_inode(child);
  batch.put(CfId::cf_inodes, inode_key(parent.ino), pbytes);
  batch.put(CfId::cf_inodes, inode_key(child.ino), cbytes);
  if (kind == InodeKindV2::directory) batch.put(CfId::cf_inodes, parent_backlink_key(child.ino), encode_backlink(parent.ino));
  const DentryTargetV2 target{child.ino, child.inode_gen, child.kind};
  batch.put(CfId::cf_dentries, dentry_key(parent.ino, name), encode_dentry(target));
  batch.put(CfId::cf_dentries, dentry_history_key(parent.ino, seq, name), encode_dentry_hist(true, target));
  batch.put(CfId::cf_dentries, inode_history_key(parent.ino, seq), pbytes);
  batch.put(CfId::cf_dentries, inode_history_key(child.ino, seq), cbytes);
  (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, sync); !st) return PR<InodeRecordV2>::failure(st.error());
  super_ = next;
  return PR<InodeRecordV2>::success(std::move(child));
}

PR<InodeRecordV2> UnifiedMetadataStateMachine::link_node(
    InodeId target_ino, InodeId parent_ino, std::string_view name, std::uint64_t seq, bool sync) {
  if (int ne = validate_name(name); ne != 0) return err_res<InodeRecordV2>(PE::invalid_argument, ne, "bad name");
  std::unique_lock lock(mu_);
  if ((super_.committed_feature_mask & format::kFileVersionControlFeature) != 0 && name == ".hfs") {
    return err_res<InodeRecordV2>(PE::already_exists, EEXIST, "literal .hfs forbidden");
  }
  auto t_res = load_inode_locked(target_ino), p_res = load_inode_locked(parent_ino);
  if (!t_res) return t_res;
  if (!p_res) return p_res;
  auto target = std::move(t_res).value(), parent = std::move(p_res).value();
  if (target.kind == InodeKindV2::directory) return err_res<InodeRecordV2>(PE::permission_denied, EPERM, "dir link");
  if (parent.kind != InodeKindV2::directory) return err_res<InodeRecordV2>(PE::invalid_argument, ENOTDIR, "not dir");
  auto ex = kv_->get(CfId::cf_dentries, dentry_key(parent_ino, name));
  if (!ex) return PR<InodeRecordV2>::failure(ex.error());
  if (ex.value().has_value()) return err_res<InodeRecordV2>(PE::already_exists, EEXIST, "exists");

  ++target.nlink; ++target.attribute_generation; target.changed_seq = seq;
  ++parent.attribute_generation; ++parent.directory_generation; parent.changed_seq = seq;
  NamespaceSuperState next = super_;
  if (seq > next.last_applied_index) next.last_applied_index = seq;
  KvWriteBatch batch;
  const KvBytes tbytes = encode_inode(target), pbytes = encode_inode(parent);
  batch.put(CfId::cf_inodes, inode_key(target.ino), tbytes);
  batch.put(CfId::cf_inodes, inode_key(parent.ino), pbytes);
  const DentryTargetV2 d{target.ino, target.inode_gen, target.kind};
  batch.put(CfId::cf_dentries, dentry_key(parent.ino, name), encode_dentry(d));
  batch.put(CfId::cf_dentries, dentry_history_key(parent.ino, seq, name), encode_dentry_hist(true, d));
  batch.put(CfId::cf_dentries, inode_history_key(target.ino, seq), tbytes);
  batch.put(CfId::cf_dentries, inode_history_key(parent.ino, seq), pbytes);
  (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, sync); !st) return PR<InodeRecordV2>::failure(st.error());
  super_ = next;
  return PR<InodeRecordV2>::success(std::move(target));
}

PR<TopologyUnlinkOutcome> UnifiedMetadataStateMachine::unlink_node(
    InodeId parent_ino, std::string_view name, std::optional<InodeHandle> expected, std::uint64_t seq, bool sync) {
  if (int ne = validate_name(name); ne != 0) return err_res<TopologyUnlinkOutcome>(PE::invalid_argument, ne, "bad name");
  std::unique_lock lock(mu_);
  auto p_res = load_inode_locked(parent_ino);
  if (!p_res) return PR<TopologyUnlinkOutcome>::failure(p_res.error());
  auto parent = std::move(p_res).value();
  if (parent.kind != InodeKindV2::directory) return err_res<TopologyUnlinkOutcome>(PE::invalid_argument, ENOTDIR, "not dir");
  const KvBytes dk = dentry_key(parent_ino, name);
  auto d_raw = kv_->get(CfId::cf_dentries, dk);
  if (!d_raw) return PR<TopologyUnlinkOutcome>::failure(d_raw.error());
  if (!d_raw.value().has_value()) return err_res<TopologyUnlinkOutcome>(PE::not_found, ENOENT, "no dentry");
  auto d = decode_dentry(*d_raw.value());
  if (!d) return PR<TopologyUnlinkOutcome>::failure(d.error());
  if (expected && (expected->inode != d.value().child_ino || expected->generation != d.value().child_gen)) {
    return err_res<TopologyUnlinkOutcome>(PE::conflict, EAGAIN, "CAS mismatch");
  }
  auto t_res = load_inode_locked(d.value().child_ino);
  if (!t_res) return PR<TopologyUnlinkOutcome>::failure(t_res.error());
  auto target = std::move(t_res).value();
  if (target.kind == InodeKindV2::directory && dir_has_children(*kv_, target.ino)) {
    return err_res<TopologyUnlinkOutcome>(PE::conflict, ENOTEMPTY, "dir not empty");
  }
  KvWriteBatch batch;
  ScopedKvAccessorImpl accessor(*kv_, batch);
  if (target.kind == InodeKindV2::directory) { target.nlink = 0; if (parent.nlink > 0) --parent.nlink; }
  else if (target.nlink > 0) { --target.nlink; }
  ++target.attribute_generation; target.changed_seq = seq;
  ++parent.attribute_generation; ++parent.directory_generation; parent.changed_seq = seq;
  if (target.nlink == 0 && lifecycle_observer_) {
    if (auto lst = lifecycle_observer_->on_unlink_nlink_zero(target.ino, parent_ino, name, seq, target, accessor); !lst) {
      return PR<TopologyUnlinkOutcome>::failure(lst.error());
    }
  }
  const bool reclaim = (target.nlink == 0 && !has_open_pins_for_inode(*kv_, target.ino) &&
                        (!lifecycle_observer_ || lifecycle_observer_->can_reclaim_inode(target.ino, *kv_)));
  batch.del(CfId::cf_dentries, dk);
  batch.put(CfId::cf_dentries, dentry_history_key(parent_ino, seq, name), encode_dentry_hist(false, {}));
  const KvBytes pbytes = encode_inode(parent);
  batch.put(CfId::cf_inodes, inode_key(parent.ino), pbytes);
  batch.put(CfId::cf_dentries, inode_history_key(parent.ino, seq), pbytes);
  if (reclaim) { batch.del(CfId::cf_inodes, inode_key(target.ino)); batch.del(CfId::cf_inodes, parent_backlink_key(target.ino)); batch.put(CfId::cf_dentries, inode_history_key(target.ino, seq), {}); }
  else {
    const KvBytes tbytes = encode_inode(target);
    batch.put(CfId::cf_inodes, inode_key(target.ino), tbytes);
    batch.put(CfId::cf_dentries, inode_history_key(target.ino, seq), tbytes);
  }
  NamespaceSuperState next = super_;
  if (seq > next.last_applied_index) next.last_applied_index = seq;
  (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, sync); !st) return PR<TopologyUnlinkOutcome>::failure(st.error());
  super_ = next; return PR<TopologyUnlinkOutcome>::success({{target.ino, target.inode_gen}, reclaim});
}

PR<TopologyRenameOutcome> UnifiedMetadataStateMachine::renameat2_nodes(
    InodeId old_parent, std::string_view old_name, InodeId new_parent, std::string_view new_name,
    std::uint32_t flags, std::optional<InodeHandle> expected_source, std::uint64_t seq, bool sync) {
  constexpr std::uint32_t kNoReplace = 1U, kExchange = 2U;
  if ((flags & ~(kNoReplace | kExchange)) != 0) return err_res<TopologyRenameOutcome>(PE::invalid_argument, EOPNOTSUPP, "flags");
  if (flags == (kNoReplace | kExchange)) return err_res<TopologyRenameOutcome>(PE::invalid_argument, EINVAL, "conflict flags");
  if (int e1 = validate_name(old_name); e1 != 0) return err_res<TopologyRenameOutcome>(PE::invalid_argument, e1, "old_name");
  if (int e2 = validate_name(new_name); e2 != 0) return err_res<TopologyRenameOutcome>(PE::invalid_argument, e2, "new_name");
  std::unique_lock lock(mu_);
  if ((super_.committed_feature_mask & format::kFileVersionControlFeature) != 0 && new_name == ".hfs") {
    return err_res<TopologyRenameOutcome>(PE::already_exists, EEXIST, "literal .hfs forbidden");
  }
  auto op_res = load_inode_locked(old_parent), np_res = load_inode_locked(new_parent);
  if (!op_res || !np_res) return err_res<TopologyRenameOutcome>(PE::not_found, ESTALE, "parent missing");
  auto old_p = std::move(op_res).value(), new_p = std::move(np_res).value();
  if (old_p.kind != InodeKindV2::directory || new_p.kind != InodeKindV2::directory) {
    return err_res<TopologyRenameOutcome>(PE::invalid_argument, ENOTDIR, "not dir");
  }
  const KvBytes old_dk = dentry_key(old_parent, old_name), new_dk = dentry_key(new_parent, new_name);
  auto src_raw = kv_->get(CfId::cf_dentries, old_dk), dst_raw = kv_->get(CfId::cf_dentries, new_dk);
  if (!src_raw || !dst_raw) return PR<TopologyRenameOutcome>::failure(PE::io_error, "dentry read failed");
  if (!src_raw.value().has_value()) return err_res<TopologyRenameOutcome>(PE::not_found, ENOENT, "no src");
  auto src_d = decode_dentry(*src_raw.value());
  if (!src_d) return PR<TopologyRenameOutcome>::failure(src_d.error());
  if (expected_source && (expected_source->inode != src_d.value().child_ino ||
                          expected_source->generation != src_d.value().child_gen)) {
    return err_res<TopologyRenameOutcome>(PE::conflict, EAGAIN, "CAS mismatch");
  }
  std::optional<DentryTargetV2> dst_d;
  if (dst_raw.value().has_value()) {
    auto dec = decode_dentry(*dst_raw.value());
    if (!dec) return PR<TopologyRenameOutcome>::failure(dec.error());
    dst_d = dec.value();
  }
  if (flags == kNoReplace && dst_d) return err_res<TopologyRenameOutcome>(PE::already_exists, EEXIST, "NOREPLACE");
  if (flags == kExchange && !dst_d) return err_res<TopologyRenameOutcome>(PE::not_found, ENOENT, "EXCHANGE no dst");
  auto src_ino_res = load_inode_locked(src_d.value().child_ino);
  if (!src_ino_res) return PR<TopologyRenameOutcome>::failure(src_ino_res.error());
  auto src_ino = std::move(src_ino_res).value();
  std::optional<InodeRecordV2> dst_ino;
  if (dst_d) { auto di = load_inode_locked(dst_d->child_ino); if (!di) return PR<TopologyRenameOutcome>::failure(di.error()); dst_ino = std::move(di).value(); }
  if ((old_parent == new_parent && old_name == new_name) || (dst_d && dst_d->child_ino == src_d.value().child_ino)) {
    return PR<TopologyRenameOutcome>::success({{src_ino.ino, src_ino.inode_gen}, std::nullopt, false});
  }
  if (src_ino.kind == InodeKindV2::directory) {
    auto cyc = is_descendant_or_self_locked(new_parent, src_ino.ino);
    if (!cyc) return PR<TopologyRenameOutcome>::failure(cyc.error());
    if (cyc.value()) return err_res<TopologyRenameOutcome>(PE::invalid_argument, EINVAL, "cycle");
  }
  if (dst_ino && flags == kExchange && dst_ino->kind == InodeKindV2::directory) {
    auto cyc = is_descendant_or_self_locked(old_parent, dst_ino->ino);
    if (!cyc) return PR<TopologyRenameOutcome>::failure(cyc.error());
    if (cyc.value()) return err_res<TopologyRenameOutcome>(PE::invalid_argument, EINVAL, "exchange cycle");
  }
  if (dst_ino && flags == 0) {
    if (src_ino.kind == InodeKindV2::directory && dst_ino->kind != InodeKindV2::directory) return err_res<TopologyRenameOutcome>(PE::invalid_argument, ENOTDIR, "ENOTDIR");
    if (src_ino.kind != InodeKindV2::directory && dst_ino->kind == InodeKindV2::directory) return err_res<TopologyRenameOutcome>(PE::invalid_argument, EISDIR, "EISDIR");
    if (dst_ino->kind == InodeKindV2::directory && dir_has_children(*kv_, dst_ino->ino)) return err_res<TopologyRenameOutcome>(PE::conflict, ENOTEMPTY, "ENOTEMPTY");
  }

  KvWriteBatch batch; ScopedKvAccessorImpl accessor(*kv_, batch);
  TopologyRenameOutcome outcome{{src_ino.ino, src_ino.inode_gen}, std::nullopt, false};
  ++src_ino.attribute_generation; src_ino.changed_seq = seq;
  batch.put(CfId::cf_inodes, inode_key(src_ino.ino), encode_inode(src_ino));
  if (src_ino.kind == InodeKindV2::directory && old_parent != new_parent) {
    batch.put(CfId::cf_inodes, parent_backlink_key(src_ino.ino), encode_backlink(new_parent));
    if (old_p.nlink > 0) --old_p.nlink;
    ++new_p.nlink;
  }
  batch.put(CfId::cf_dentries, new_dk, encode_dentry(src_d.value()));
  batch.put(CfId::cf_dentries, dentry_history_key(new_parent, seq, new_name), encode_dentry_hist(true, src_d.value()));
  if (flags == kExchange && dst_ino) {
    outcome.replaced = InodeHandle{dst_ino->ino, dst_ino->inode_gen};
    ++dst_ino->attribute_generation; dst_ino->changed_seq = seq;
    batch.put(CfId::cf_inodes, inode_key(dst_ino->ino), encode_inode(*dst_ino));
    if (dst_ino->kind == InodeKindV2::directory && old_parent != new_parent) {
      batch.put(CfId::cf_inodes, parent_backlink_key(dst_ino->ino), encode_backlink(old_parent));
      if (new_p.nlink > 0) --new_p.nlink;
      ++old_p.nlink;
    }
    batch.put(CfId::cf_dentries, old_dk, encode_dentry(*dst_d));
    batch.put(CfId::cf_dentries, dentry_history_key(old_parent, seq, old_name), encode_dentry_hist(true, *dst_d));
  } else {
    batch.del(CfId::cf_dentries, old_dk);
    batch.put(CfId::cf_dentries, dentry_history_key(old_parent, seq, old_name), encode_dentry_hist(false, {}));
    if (dst_ino) {
      outcome.replaced = InodeHandle{dst_ino->ino, dst_ino->inode_gen};
      if (dst_ino->kind == InodeKindV2::directory) { dst_ino->nlink = 0; if (new_p.nlink > 0) --new_p.nlink; }
      else if (dst_ino->nlink > 0) { --dst_ino->nlink; }
      ++dst_ino->attribute_generation; dst_ino->changed_seq = seq;
      if (dst_ino->nlink == 0 && lifecycle_observer_) {
        if (auto lst = lifecycle_observer_->on_unlink_nlink_zero(dst_ino->ino, new_parent, new_name, seq, *dst_ino, accessor); !lst) {
          return PR<TopologyRenameOutcome>::failure(lst.error());
        }
      }
      if (dst_ino->nlink == 0 && !has_open_pins_for_inode(*kv_, dst_ino->ino) &&
          (!lifecycle_observer_ || lifecycle_observer_->can_reclaim_inode(dst_ino->ino, *kv_))) {
        batch.del(CfId::cf_inodes, inode_key(dst_ino->ino)); batch.del(CfId::cf_inodes, parent_backlink_key(dst_ino->ino));
        batch.put(CfId::cf_dentries, inode_history_key(dst_ino->ino, seq), {});
        outcome.replaced_reclaimed = true;
      } else {
        const KvBytes dbytes = encode_inode(*dst_ino);
        batch.put(CfId::cf_inodes, inode_key(dst_ino->ino), dbytes);
        batch.put(CfId::cf_dentries, inode_history_key(dst_ino->ino, seq), dbytes);
      }
    }
  }
  ++old_p.attribute_generation; ++old_p.directory_generation; old_p.changed_seq = seq;
  batch.put(CfId::cf_inodes, inode_key(old_p.ino), encode_inode(old_p));
  if (new_parent != old_parent) {
    ++new_p.attribute_generation; ++new_p.directory_generation; new_p.changed_seq = seq;
    batch.put(CfId::cf_inodes, inode_key(new_p.ino), encode_inode(new_p));
  }
  NamespaceSuperState next = super_;
  if (seq > next.last_applied_index) next.last_applied_index = seq;
  (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, sync); !st) return PR<TopologyRenameOutcome>::failure(st.error());
  super_ = next; return PR<TopologyRenameOutcome>::success(outcome);
}

PR<TopologyOpenPinOutcome> UnifiedMetadataStateMachine::open_pin(
    const platform::ports::Uuid& session_id, InodeId ino, std::uint64_t seq, bool sync) {
  std::unique_lock lock(mu_);
  auto rec_res = load_inode_locked(ino);
  if (!rec_res) return PR<TopologyOpenPinOutcome>::failure(rec_res.error());
  if (super_.next_pin_id == std::numeric_limits<std::uint64_t>::max()) return err_res<TopologyOpenPinOutcome>(PE::no_space, EOVERFLOW, "pin_id overflow");
  NamespaceSuperState next = super_; const std::uint64_t pin_id = next.next_pin_id++;
  if (seq > next.last_applied_index) next.last_applied_index = seq;
  KvBytes pk, pv, ik;
  append_u8(pk, kTagOpenPinSession); append_raw(pk, session_id); append_be64(pk, pin_id);
  append_le64(pv, ino); append_le64(pv, rec_res.value().inode_gen); append_le32(pv, 0U); append_le64(pv, 0ULL); append_u8(pv, 1U); append_le64(pv, seq);
  append_u8(ik, kTagOpenPinInode); append_be64(ik, ino); append_be64(ik, pin_id);
  KvWriteBatch batch;
  batch.put(CfId::cf_open_pins, pk, pv);
  batch.put(CfId::cf_open_pins, ik, std::array<std::byte, 1>{std::byte{1}});
  (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, sync); !st) return PR<TopologyOpenPinOutcome>::failure(st.error());
  super_ = next;
  return PR<TopologyOpenPinOutcome>::success({pin_id, {ino, rec_res.value().inode_gen}});
}

PR<TopologyUnlinkOutcome> UnifiedMetadataStateMachine::close_pin(
    std::uint64_t pin_id, std::optional<InodeHandle> expected_ino, std::uint64_t seq, bool sync) {
  std::unique_lock lock(mu_);
  KvBytes found_key, found_val, pfx;
  append_u8(pfx, kTagOpenPinSession);
  (void)kv_->scan_prefix(CfId::cf_open_pins, pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
    std::size_t off = 17; std::uint64_t pid = 0;
    if (key.size() == 25 && read_be64(key, off, pid) && pid == pin_id) {
      found_key.assign(key.begin(), key.end()); found_val.assign(val.begin(), val.end()); return false;
    }
    return true;
  });
  if (found_key.empty() || found_val.size() < 16) return err_res<TopologyUnlinkOutcome>(PE::not_found, EBADF, "no pin");
  std::size_t voff = 0; InodeId ino = 0; std::uint64_t gen = 0, slot_gen = 0; std::uint32_t slot_id = 0;
  (void)read_le64(found_val, voff, ino); (void)read_le64(found_val, voff, gen);
  if (found_val.size() >= 28) { (void)read_le32(found_val, voff, slot_id); (void)read_le64(found_val, voff, slot_gen); }
  if (expected_ino && (expected_ino->inode != ino || expected_ino->generation != gen)) {
    return err_res<TopologyUnlinkOutcome>(PE::conflict, EAGAIN, "pin mismatch");
  }
  KvWriteBatch batch; batch.del(CfId::cf_open_pins, found_key);
  KvBytes ik, ipfx; append_u8(ik, kTagOpenPinInode); append_be64(ik, ino); append_be64(ik, pin_id);
  batch.del(CfId::cf_open_pins, ik);
  if (slot_id != 0) {
    KvBytes sk; append_u8(sk, kTagOpenPinSlot); append_be32(sk, slot_id); append_be64(sk, slot_gen); append_be64(sk, pin_id);
    batch.del(CfId::cf_open_pins, sk);
  }
  bool other_pins = false;
  append_u8(ipfx, kTagOpenPinInode); append_be64(ipfx, ino);
  (void)kv_->scan_prefix(CfId::cf_open_pins, ipfx, [&](std::span<const std::byte> key, std::span<const std::byte>) {
    std::size_t koff = 9; std::uint64_t oid = 0;
    if (key.size() == 17 && read_be64(key, koff, oid) && oid != pin_id) { other_pins = true; return false; }
    return true;
  });
  bool reclaimed = false;
  if (platform::cluster::is_canonical_inode(ino)) {
    if (auto rec = load_inode_locked(ino); rec && rec.value().nlink == 0 && !other_pins &&
        (!lifecycle_observer_ || lifecycle_observer_->can_reclaim_inode(ino, *kv_))) {
      batch.del(CfId::cf_inodes, inode_key(ino)); batch.del(CfId::cf_inodes, parent_backlink_key(ino));
      batch.put(CfId::cf_dentries, inode_history_key(ino, seq), {});
      reclaimed = true;
    }
  }
  NamespaceSuperState next = super_;
  if (seq > next.last_applied_index) next.last_applied_index = seq;
  (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, sync); !st) return PR<TopologyUnlinkOutcome>::failure(st.error());
  super_ = next; return PR<TopologyUnlinkOutcome>::success({{ino, gen}, reclaimed});
}

PR<InodeRecordV2> UnifiedMetadataStateMachine::read_inode(InodeId ino) const {
  std::shared_lock lock(mu_);
  return platform::cluster::is_overlay_exposed_inode(ino) ? overlay_.getattr(*kv_, *resolver_, ino) : load_inode_locked(ino);
}

PR<std::vector<OverlayDirEntry>> UnifiedMetadataStateMachine::readdir(InodeId dir_ino) const {
  std::shared_lock lock(mu_);
  if (platform::cluster::is_overlay_exposed_inode(dir_ino)) return overlay_.readdir(*kv_, *resolver_, dir_ino);
  auto d_res = load_inode_locked(dir_ino);
  if (!d_res) return PR<std::vector<OverlayDirEntry>>::failure(d_res.error());
  if (d_res.value().kind != InodeKindV2::directory) return err_res<std::vector<OverlayDirEntry>>(PE::invalid_argument, ENOTDIR, "not dir");
  std::vector<OverlayDirEntry> out;
  KvBytes pfx; append_u8(pfx, kTagDentryHead); append_be64(pfx, dir_ino);
  auto st = kv_->scan_prefix(CfId::cf_dentries, pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
    if (key.size() <= pfx.size()) return true;
    if (auto d = decode_dentry(val)) {
      out.push_back({std::string(reinterpret_cast<const char*>(key.data() + pfx.size()), key.size() - pfx.size()),
                     d.value().child_ino, d.value().kind});
    }
    return true;
  });
  return st ? PR<std::vector<OverlayDirEntry>>::success(std::move(out)) : PR<std::vector<OverlayDirEntry>>::failure(st.error());
}

PR<std::uint64_t> UnifiedMetadataStateMachine::open_pin_count(InodeId ino) const {
  std::shared_lock lock(mu_); std::uint64_t count = 0;
  KvBytes pfx; append_u8(pfx, kTagOpenPinInode); append_be64(pfx, ino);
  auto st = kv_->scan_prefix(CfId::cf_open_pins, pfx, [&](std::span<const std::byte>, std::span<const std::byte>) { ++count; return true; });
  return st ? PR<std::uint64_t>::success(count) : PR<std::uint64_t>::failure(st.error());
}

PS UnifiedMetadataStateMachine::validate_topology() const {
  std::shared_lock lock(mu_);
  auto root = load_inode_locked(1);
  if (!root || root.value().kind != InodeKindV2::directory) return err_st(PE::corrupt_data, EIO, "bad root");
  std::map<InodeId, InodeRecordV2> inodes; std::map<InodeId, std::uint64_t> refs, child_dirs; std::map<InodeId, InodeId> dentry_parent;
  PS scan_err = PS::success(); KvBytes ipfx, dpfx; append_u8(ipfx, kTagInodeRec); append_u8(dpfx, kTagDentryHead);
  auto st = kv_->scan_prefix(CfId::cf_inodes, ipfx, [&](std::span<const std::byte>, std::span<const std::byte> val) {
    auto rec = decode_inode(val); if (!rec) { scan_err = PS::failure(rec.error()); return false; }
    inodes.emplace(rec.value().ino, std::move(rec).value()); return true;
  });
  if (!st) return st;
  if (!scan_err) return scan_err;
  st = kv_->scan_prefix(CfId::cf_dentries, dpfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
    std::size_t off = 1; InodeId parent = 0;
    if (key.size() <= 9 || !read_be64(key, off, parent)) { scan_err = err_st(PE::corrupt_data, EIO, "bad dentry key"); return false; }
    auto d = decode_dentry(val); auto pit = inodes.find(parent);
    if (!d || pit == inodes.end() || pit->second.kind != InodeKindV2::directory) { scan_err = err_st(PE::corrupt_data, EIO, "orphan dentry"); return false; }
    ++refs[d.value().child_ino];
    if (d.value().kind == InodeKindV2::directory) {
      if (d.value().child_ino == 1 || !dentry_parent.emplace(d.value().child_ino, parent).second) { scan_err = err_st(PE::corrupt_data, EIO, "dir cycle/hardlink"); return false; }
      ++child_dirs[parent];
    }
    return true;
  });
  if (!st) return st;
  if (!scan_err) return scan_err;
  for (const auto& [ino, rec] : inodes) {
    const std::uint64_t r = refs[ino];
    if (rec.kind != InodeKindV2::directory) { if (rec.nlink != r) return err_st(PE::corrupt_data, EIO, "nlink mismatch"); }
    else if (ino == 1) { if (r != 0 || rec.nlink != 2 + child_dirs[1]) return err_st(PE::corrupt_data, EIO, "root nlink mismatch"); }
    else if (r == 1) {
      if (rec.nlink != 2 + child_dirs[ino]) return err_st(PE::corrupt_data, EIO, "dir nlink mismatch");
      auto bl = kv_->get(CfId::cf_inodes, parent_backlink_key(ino));
      if (!bl || !bl.value().has_value() || decode_backlink(*bl.value()) != dentry_parent[ino]) return err_st(PE::corrupt_data, EIO, "bad backlink");
      auto cyc = is_descendant_or_self_locked(dentry_parent[ino], ino);
      if (!cyc || cyc.value()) return err_st(PE::corrupt_data, EIO, "cycle in topology");
    } else if (r != 0 || rec.nlink != 0 || child_dirs[ino] != 0) return err_st(PE::corrupt_data, EIO, "nlink mismatch");
  }
  return PS::success();
}

PR<MetadataApplyResult> UnifiedMetadataStateMachine::apply_committed(const MetadataApplyRequest& request) {
  if (request.raft_index == 0 || platform::cluster::is_all_zero(request.scope.cluster_uuid)) {
    return PR<MetadataApplyResult>::failure(PE::invalid_argument, "invalid apply request");
  }
  std::unique_lock lock(mu_);
  if (request.raft_index <= super_.last_applied_index) {
    return PR<MetadataApplyResult>::success({super_.last_applied_index, super_.state_digest, {}});
  }
  if (format::detail::validate_hfsc_v2(request.command, super_.supported_feature_mask,
                                       super_.committed_feature_mask).code != format::FormatErrc::none) {
    return PR<MetadataApplyResult>::failure(PE::unsupported_feature, "HFSC validation failed");
  }
  const auto cmd_digest = hash_command(request.command);
  const auto ikey = idempotency_key(request.command.client_uuid, request.command.request_sequence);
  auto prior = kv_->get(CfId::cf_inodes, ikey);
  if (!prior) return PR<MetadataApplyResult>::failure(prior.error());
  if (prior.value().has_value()) {
    const auto& pv = *prior.value();
    if (pv.size() < 40) return PR<MetadataApplyResult>::failure(PE::corrupt_data, "bad idempotency");
    if (std::memcmp(pv.data(), cmd_digest.data(), 32) != 0) return err_res<MetadataApplyResult>(PE::conflict, EPROTO, "seq conflict");
    std::size_t off = 32; std::uint64_t cached_idx = 0; (void)read_le64(pv, off, cached_idx);
    platform::ports::Bytes resp;
    for (std::size_t i = off; i < pv.size(); ++i) resp.push_back(static_cast<std::uint8_t>(pv[i]));
    return PR<MetadataApplyResult>::success({cached_idx, super_.state_digest, std::move(resp)});
  }

  KvWriteBatch batch; ScopedKvAccessorImpl accessor(*kv_, batch);
  platform::ports::Bytes response_payload;
  NamespaceSuperState next = super_;
  if (auto it = custom_handlers_.find(request.command.opcode); it != custom_handlers_.end()) {
    if (recall_hook_ && (request.command.opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::restore_version) ||
                         request.command.opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::overlay_fork_tree))) {
      InodeId target_ino = 0;
      for (int i = 0; i < 8 && static_cast<std::size_t>(i) < request.command.body.size(); ++i)
        target_ino |= static_cast<InodeId>(request.command.body[i]) << (i * 8);
      auto rr = recall_hook_->recall_and_invalidate(target_ino, request.command.opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::overlay_fork_tree), true);
      if (!rr.status) return PR<MetadataApplyResult>::failure(rr.status.error());
    }
    auto hres = it->second(request, accessor, request.raft_index);
    if (!hres) return PR<MetadataApplyResult>::failure(hres.error());
    response_payload = std::move(hres).value();
  } else if (request.command.opcode == static_cast<std::uint16_t>(format::RaftCommandKindV2::commit_format_feature) && request.command.body.size() >= 8) {
    std::uint64_t new_mask = 0;
    for (int i = 0; i < 8; ++i) new_mask |= static_cast<std::uint64_t>(request.command.body[i]) << (i * 8);
    if ((new_mask & ~super_.supported_feature_mask) != 0) return PR<MetadataApplyResult>::failure(PE::unsupported_feature, "unsupported feature bit");
    if ((new_mask & format::kFileVersionControlFeature) != 0 && next.hfs_preflight_status != HfsPreflightStatus::clean) {
      auto rep = scan_hfs_conflicts_internal(*kv_);
      if (!rep) return PR<MetadataApplyResult>::failure(rep.error());
      if (!rep.value().conflicts.empty()) {
        NamespaceSuperState blk = super_; blk.hfs_preflight_status = HfsPreflightStatus::conflict_blocked;
        KvWriteBatch blk_batch; (void)persist_super_locked(blk, blk_batch);
        if (kv_->write_batch(blk_batch, true)) super_ = blk;
        return err_res<MetadataApplyResult>(PE::conflict, EEXIST, "existing .hfs blocks FileVersionControl");
      }
      next.hfs_preflight_status = HfsPreflightStatus::clean;
    }
    next.committed_feature_mask |= new_mask;
  }

  auto hasher = platform::crypto::Blake3Hasher::derive_key("HFS-META-SM-v2");
  hasher.update(std::span<const platform::crypto::Byte>(super_.state_digest));
  hasher.update_le64(request.raft_index); hasher.update_le64(request.term); hasher.update_le32(request.command.opcode);
  if (!request.command.body.empty()) hasher.update(std::span<const platform::crypto::Byte>(request.command.body));

  next.state_digest = hasher.finalize(); next.last_applied_index = request.raft_index;
  next.last_applied_term = std::max(super_.last_applied_term, request.term);
  KvBytes ival; append_raw(ival, cmd_digest); append_le64(ival, request.raft_index); append_raw(ival, response_payload);
  batch.put(CfId::cf_inodes, ikey, ival);
  (void)persist_super_locked(next, batch);
  if (auto wst = kv_->write_batch(batch, false); !wst) return PR<MetadataApplyResult>::failure(wst.error());
  super_ = next;
  return PR<MetadataApplyResult>::success({super_.last_applied_index, super_.state_digest, std::move(response_payload)});
}

PR<InodeId> UnifiedMetadataStateMachine::lookup(InodeId parent, std::string_view name) const {
  if (platform::cluster::is_virtual_inode(parent)) return err_res<InodeId>(PE::not_found, ENOENT, "virtual");
  std::shared_lock lock(mu_);
  if (platform::cluster::is_overlay_exposed_inode(parent)) return overlay_.lookup(*kv_, *resolver_, parent, name);
  if (!platform::cluster::is_canonical_inode(parent)) return err_res<InodeId>(PE::invalid_argument, EINVAL, "bad parent");
  auto d_raw = kv_->get(CfId::cf_dentries, dentry_key(parent, name));
  if (!d_raw) return PR<InodeId>::failure(d_raw.error());
  if (!d_raw.value().has_value()) return err_res<InodeId>(PE::not_found, ENOENT, "not found");
  auto d = decode_dentry(*d_raw.value());
  return d ? PR<InodeId>::success(d.value().child_ino) : PR<InodeId>::failure(d.error());
}

PR<InodeMetadataView> UnifiedMetadataStateMachine::getattr(InodeId ino) const {
  if (platform::cluster::is_virtual_inode(ino)) return err_res<InodeMetadataView>(PE::not_found, ENOENT, "virtual");
  std::shared_lock lock(mu_);
  auto rec_res = platform::cluster::is_overlay_exposed_inode(ino) ? overlay_.getattr(*kv_, *resolver_, ino) : load_inode_locked(ino);
  if (!rec_res) return PR<InodeMetadataView>::failure(rec_res.error());
  const auto& r = rec_res.value();
  return PR<InodeMetadataView>::success({r.ino, r.inode_gen, r.data_generation, r.size_bytes, r.mode, r.uid, r.gid, r.manifest_root});
}

PS UnifiedMetadataStateMachine::record_dirty_root(const DirtyRootEntry& entry) {
  if (entry.ino == 0) return PS::failure(PE::invalid_argument, "dirty root ino 0");
  std::unique_lock lock(mu_); KvBytes k, v;
  append_u8(k, kTagOpenPinDirtyRoot); append_be64(k, entry.dirty_since_seq); append_be64(k, entry.ino);
  append_le64(v, entry.ino); append_raw(v, entry.root_id); append_le64(v, entry.dirty_since_seq);
  KvWriteBatch batch; batch.put(CfId::cf_open_pins, k, v);
  return kv_->write_batch(batch, false);
}

PR<bool> UnifiedMetadataStateMachine::check_tombstone_safe(
    const platform::ports::Digest256& object_id, std::uint64_t data_generation, std::uint64_t frozen_seq) const {
  auto ref = is_object_referenced(object_id, data_generation);
  if (!ref) return ref;
  if (ref.value()) return PR<bool>::success(false);
  std::shared_lock lock(mu_); KvBytes pfx; append_u8(pfx, kTagOpenPinDirtyRoot); bool blocked = false;
  auto st = kv_->scan_prefix(CfId::cf_open_pins, pfx, [&](std::span<const std::byte> key, std::span<const std::byte>) {
    std::size_t off = 1; std::uint64_t dseq = 0;
    if (key.size() == 17 && read_be64(key, off, dseq) && dseq > frozen_seq) { blocked = true; return false; }
    return true;
  });
  return st ? PR<bool>::success(!blocked) : PR<bool>::failure(st.error());
}

PS UnifiedMetadataStateMachine::register_locator_epoch(std::uint64_t layout_epoch) {
  if (layout_epoch == 0) return PS::failure(PE::invalid_argument, "layout_epoch 0");
  std::unique_lock lock(mu_); KvBytes k, v;
  append_u8(k, kTagLocatorEpoch); append_be64(k, layout_epoch); append_le64(v, super_.last_applied_index);
  KvWriteBatch batch; batch.put(CfId::cf_inodes, k, v);
  return kv_->write_batch(batch, true);
}

PS UnifiedMetadataStateMachine::put_manifest_block(const ManifestBlockLookup& block) {
  std::unique_lock lock(mu_);
  auto enc = format::encode_manifest_block_v2(block.block);
  if (!enc) return PS::failure(PE::invalid_argument, "bad ManifestBlockV2");
  KvBytes v; append_le64(v, block.generation); append_raw(v, enc.value());
  KvWriteBatch batch; batch.put(CfId::cf_inodes, manifest_block_key(block.block_id), v);
  if (block.block.kind == format::ManifestBlockKindV2::leaf) {
    for (const auto& ext : block.block.extents) {
      KvBytes rv; append_le64(rv, 1ULL); append_le64(rv, ext.logical_length);
      batch.put(CfId::cf_inodes, object_ref_key(ext.content_id, ext.object_generation), rv);
    }
  }
  return kv_->write_batch(batch, false);
}

PR<platform::ports::Digest256> UnifiedMetadataStateMachine::get_inode_manifest(InodeId ino) const {
  std::shared_lock lock(mu_);
  if (manifest_delegate_) return manifest_delegate_->get_inode_manifest(ino);
  auto rec = load_inode_locked(ino);
  if (!rec) return PR<platform::ports::Digest256>::failure(rec.error());
  if (platform::cluster::is_all_zero(std::span<const platform::crypto::Byte>(rec.value().manifest_root))) {
    return PR<platform::ports::Digest256>::failure(PE::not_found, "no manifest");
  }
  return PR<platform::ports::Digest256>::success(rec.value().manifest_root);
}

PR<ManifestBlockLookup> UnifiedMetadataStateMachine::read_manifest_block(
    const platform::ports::Digest256& block_id, std::uint64_t expected_gen) const {
  std::shared_lock lock(mu_);
  if (manifest_delegate_) return manifest_delegate_->read_manifest_block(block_id, expected_gen);
  auto raw = kv_->get(CfId::cf_inodes, manifest_block_key(block_id));
  if (!raw) return PR<ManifestBlockLookup>::failure(raw.error());
  if (!raw.value().has_value() || raw.value()->size() < 8) return PR<ManifestBlockLookup>::failure(PE::not_found, "no blk");
  std::size_t off = 0; std::uint64_t gen = 0; (void)read_le64(*raw.value(), off, gen);
  if (expected_gen != 0 && gen != expected_gen) return PR<ManifestBlockLookup>::failure(PE::stale_epoch, "gen mismatch");
  std::vector<std::uint8_t> framed;
  for (std::size_t i = off; i < raw.value()->size(); ++i) framed.push_back(static_cast<std::uint8_t>((*raw.value())[i]));
  auto dec = format::decode_manifest_block_v2(framed);
  return dec ? PR<ManifestBlockLookup>::success({block_id, gen, std::move(dec).value()}) : PR<ManifestBlockLookup>::failure(PE::corrupt_data, "bad blk");
}

void UnifiedMetadataStateMachine::collect_extents_locked(
    const platform::ports::Digest256& root_id, std::vector<LiveObjectRef>& out,
    std::vector<platform::ports::Digest256>& visited) const {
  if (platform::cluster::is_all_zero(std::span<const platform::crypto::Byte>(root_id)) ||
      std::find(visited.begin(), visited.end(), root_id) != visited.end()) return;
  visited.push_back(root_id);
  auto raw = kv_->get(CfId::cf_inodes, manifest_block_key(root_id));
  if (!raw || !raw.value().has_value() || raw.value()->size() < 8) return;
  std::vector<std::uint8_t> framed;
  for (std::size_t i = 8; i < raw.value()->size(); ++i) framed.push_back(static_cast<std::uint8_t>((*raw.value())[i]));
  auto dec = format::decode_manifest_block_v2(framed);
  if (!dec) return;
  if (dec.value().kind == format::ManifestBlockKindV2::leaf) {
    for (const auto& ext : dec.value().extents) out.push_back({ext.content_id, ext.object_generation, ext.logical_length});
  } else {
    for (const auto& ch : dec.value().children) collect_extents_locked(ch.object_id, out, visited);
  }
}

PR<std::vector<LiveObjectRef>> UnifiedMetadataStateMachine::list_live_extents(InodeId ino) const {
  std::shared_lock lock(mu_);
  if (manifest_delegate_) return manifest_delegate_->list_live_extents(ino);
  auto rec = load_inode_locked(ino);
  if (!rec) return PR<std::vector<LiveObjectRef>>::failure(rec.error());
  std::vector<LiveObjectRef> out; std::vector<platform::ports::Digest256> visited;
  collect_extents_locked(rec.value().manifest_root, out, visited);
  return PR<std::vector<LiveObjectRef>>::success(std::move(out));
}

PR<bool> UnifiedMetadataStateMachine::is_object_referenced(
    const platform::ports::Digest256& object_id, std::uint64_t data_generation) const {
  std::shared_lock lock(mu_);
  if (manifest_delegate_) return manifest_delegate_->is_object_referenced(object_id, data_generation);
  auto raw = kv_->get(CfId::cf_inodes, object_ref_key(object_id, data_generation));
  return raw ? PR<bool>::success(raw.value().has_value()) : PR<bool>::failure(raw.error());
}

PR<std::vector<LiveObjectRef>> UnifiedMetadataStateMachine::diff_manifest_roots(
    const platform::ports::Digest256& base_root, const platform::ports::Digest256& target_root) const {
  std::shared_lock lock(mu_);
  if (manifest_delegate_) return manifest_delegate_->diff_manifest_roots(base_root, target_root);
  if (base_root == target_root) return PR<std::vector<LiveObjectRef>>::success({});
  std::vector<LiveObjectRef> base_refs, target_refs, diff; std::vector<platform::ports::Digest256> v1, v2;
  collect_extents_locked(base_root, base_refs, v1); collect_extents_locked(target_root, target_refs, v2);
  for (const auto& r : target_refs) {
    if (std::none_of(base_refs.begin(), base_refs.end(), [&](const LiveObjectRef& b) {
          return b.object_id == r.object_id && b.data_generation == r.data_generation;
        })) diff.push_back(r);
  }
  return PR<std::vector<LiveObjectRef>>::success(std::move(diff));
}

PR<OverlayDescriptorV21> UnifiedMetadataStateMachine::create_overlay(
    InodeId lower_root_ino, std::uint64_t base_snapshot_id, std::uint64_t base_snapshot_seq,
    OverlayResolverKind resolver_kind, std::uint64_t lower_identity_count,
    const platform::ports::Digest256& identity_index_root, std::uint64_t seq) {
  std::unique_lock lock(mu_);
  if (super_.next_overlay_slot == 0 || super_.next_overlay_slot > platform::cluster::kMaxOverlaySlots)
    return err_res<OverlayDescriptorV21>(PE::no_space, ENOSPC, "overlay slots exhausted");
  NamespaceSuperState next = super_; const std::uint32_t slot = next.next_overlay_slot++;
  KvWriteBatch batch; std::uint64_t snap_id = base_snapshot_id;
  if (snap_id == 0) {
    ScopedKvAccessorImpl acc(*kv_, batch);
    auto pr = resolver_->pin_internal_snapshot(base_snapshot_seq, acc);
    if (!pr) return PR<OverlayDescriptorV21>::failure(pr.error());
    snap_id = pr.value();
  }
  auto res = overlay_.create_overlay(*kv_, slot, lower_root_ino, snap_id, base_snapshot_seq, resolver_kind, lower_identity_count, identity_index_root, seq, batch);
  if (!res) return res;
  (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, false); !st) return PR<OverlayDescriptorV21>::failure(st.error());
  super_ = next; return res;
}
PS UnifiedMetadataStateMachine::retire_overlay(std::uint32_t slot_id, std::uint64_t grace_seq) {
  std::unique_lock lock(mu_); KvWriteBatch batch;
  if (auto st = overlay_.retire_overlay(*kv_, slot_id, grace_seq, batch); !st) return st;
  return kv_->write_batch(batch, false);
}
PR<OverlayDescriptorV21> UnifiedMetadataStateMachine::reuse_overlay_slot(
    std::uint32_t slot_id, InodeId new_lower_root_ino, std::uint64_t base_snapshot_id, std::uint64_t base_snapshot_seq,
    OverlayResolverKind resolver_kind, std::uint64_t lower_identity_count,
    const platform::ports::Digest256& identity_index_root, std::uint64_t current_seq) {
  std::unique_lock lock(mu_); KvWriteBatch batch; std::uint64_t snap_id = base_snapshot_id;
  if (snap_id == 0) {
    ScopedKvAccessorImpl acc(*kv_, batch);
    auto pr = resolver_->pin_internal_snapshot(base_snapshot_seq, acc);
    if (!pr) return PR<OverlayDescriptorV21>::failure(pr.error());
    snap_id = pr.value();
  }
  auto res = overlay_.reuse_slot(*kv_, slot_id, new_lower_root_ino, snap_id, base_snapshot_seq, resolver_kind, lower_identity_count, identity_index_root, current_seq, batch);
  if (!res) return res;
  if (auto st = kv_->write_batch(batch, false); !st) return PR<OverlayDescriptorV21>::failure(st.error());
  return res;
}
PR<OverlayOpenResult> UnifiedMetadataStateMachine::open_overlay_entry(
    const platform::ports::Uuid& session_id, InodeId exposed_ino, bool historical_or_unlink_sensitive, std::uint64_t seq) {
  std::unique_lock lock(mu_); NamespaceSuperState next = super_; std::uint64_t pin_alloc = 0;
  if (historical_or_unlink_sensitive) {
    if (next.next_pin_id == std::numeric_limits<std::uint64_t>::max()) return err_res<OverlayOpenResult>(PE::no_space, EOVERFLOW, "pin_id overflow");
    pin_alloc = next.next_pin_id++;
  }
  KvWriteBatch batch;
  auto res = overlay_.open_entry(*kv_, *resolver_, session_id, exposed_ino, historical_or_unlink_sensitive, pin_alloc, seq, batch);
  if (!res) return res;
  if (!batch.empty()) { (void)persist_super_locked(next, batch); if (auto st = kv_->write_batch(batch, false); !st) return PR<OverlayOpenResult>::failure(st.error()); super_ = next; }
  return res;
}

PR<OverlayCopyUpEntry> UnifiedMetadataStateMachine::copy_up_overlay_entry(InodeId exposed_ino, std::uint64_t seq) {
  std::unique_lock lock(mu_); NamespaceSuperState next = super_; KvWriteBatch batch;
  auto alloc_fn = [&next](KvWriteBatch&) -> PR<std::pair<InodeId, std::uint64_t>> {
    if (next.next_canonical_ino > platform::cluster::kCanonicalInodeMax || next.next_inode_gen == std::numeric_limits<std::uint64_t>::max())
      return err_res<std::pair<InodeId, std::uint64_t>>(PE::no_space, ENOSPC, "ino exhausted");
    return PR<std::pair<InodeId, std::uint64_t>>::success({next.next_canonical_ino++, next.next_inode_gen++});
  };
  auto res = overlay_.ensure_copy_up(*kv_, *resolver_, exposed_ino, seq, alloc_fn, batch);
  if (!res) return res;
  if (!batch.empty()) { (void)persist_super_locked(next, batch); if (auto st = kv_->write_batch(batch, false); !st) return PR<OverlayCopyUpEntry>::failure(st.error()); super_ = next; }
  return res;
}
PR<OverlayCopyUpEntry> UnifiedMetadataStateMachine::hardlink_overlay_entry(
    InodeId target_exposed_ino, InodeId new_parent_exposed_ino, std::string_view new_name, std::uint64_t seq) {
  std::unique_lock lock(mu_); NamespaceSuperState next = super_; KvWriteBatch batch;
  auto alloc_fn = [&next](KvWriteBatch&) -> PR<std::pair<InodeId, std::uint64_t>> {
    if (next.next_canonical_ino > platform::cluster::kCanonicalInodeMax || next.next_inode_gen == std::numeric_limits<std::uint64_t>::max())
      return err_res<std::pair<InodeId, std::uint64_t>>(PE::no_space, ENOSPC, "ino exhausted");
    return PR<std::pair<InodeId, std::uint64_t>>::success({next.next_canonical_ino++, next.next_inode_gen++});
  };
  auto res = overlay_.hardlink_entry(*kv_, *resolver_, target_exposed_ino, new_parent_exposed_ino, new_name, seq, alloc_fn, batch);
  if (!res) return res;
  (void)persist_super_locked(next, batch);
  if (auto st = kv_->write_batch(batch, false); !st) return PR<OverlayCopyUpEntry>::failure(st.error());
  super_ = next; return res;
}

PS UnifiedMetadataStateMachine::rename_overlay_lower_dir(
    InodeId old_parent_exposed_ino, std::string_view old_name,
    InodeId new_parent_exposed_ino, std::string_view new_name, std::uint64_t seq) {
  std::unique_lock lock(mu_); KvWriteBatch batch;
  if (auto st = overlay_.rename_lower_dir(*kv_, *resolver_, old_parent_exposed_ino, old_name, new_parent_exposed_ino, new_name, seq, batch); !st) return st;
  return kv_->write_batch(batch, false);
}

PS UnifiedMetadataStateMachine::verify_overlay_handle(InodeId exposed_ino, std::uint64_t handle_generation) const {
  std::shared_lock lock(mu_); return overlay_.verify_handle(*kv_, exposed_ino, handle_generation);
}

NamespaceSuperState UnifiedMetadataStateMachine::super_state() const {
  std::shared_lock lock(mu_); return super_;
}

}  // namespace harnessfs::namespace_core
