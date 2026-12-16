#include <harnessfs/snapshot/snapshot_v2.hpp>

#include <algorithm>
#include <cerrno>
#include <limits>

namespace harnessfs::snapshot {
namespace {

using namespace_core::CfId;
using namespace_core::InodeRecordV2;
using namespace_core::KvBytes;
using namespace_core::KvReader;
using namespace_core::ScopedKvAccessor;
using namespace_core::UnifiedMetadataStateMachine;
using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;
using platform::ports::Bytes;
using platform::ports::InodeId;
using namespace namespace_core::kv_codec;

constexpr std::uint8_t kTagSnapshotRec = 0x01, kTagSnapshotName = 0x02,
                       kTagSnapshotMeta = 0x03, kTagSnapshotSeqIdx = 0x04;
constexpr std::uint8_t kTagSuperMeta = 0x03, kTagDentryHist = 0x02, kTagInodeHist = 0x03;
constexpr std::size_t kMaxSnapshotNameBytes = 255;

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
bool valid_snapshot_name(std::string_view name) noexcept {
  return !name.empty() && name.size() <= kMaxSnapshotNameBytes && name != "." && name != ".." &&
         name.find('/') == std::string_view::npos && name.find('\0') == std::string_view::npos;
}
KvBytes encode_record_v2(const SnapshotRecordV2& rec) {
  KvBytes out;
  append_le64(out, rec.snapshot_id); append_le64(out, rec.namespace_seq);
  append_u8(out, rec.is_internal ? 1U : 0U); append_le64(out, rec.refcount);
  append_le64(out, rec.created_ns); append_le32(out, static_cast<std::uint32_t>(rec.name.size()));
  append_str(out, rec.name);
  return out;
}
PR<SnapshotRecordV2> decode_record_v2(std::span<const std::byte> data) {
  if (data.size() < 25) return PR<SnapshotRecordV2>::failure(PE::corrupt_data, "short snapshot");
  SnapshotRecordV2 rec; std::size_t off = 0; std::uint8_t kf = 0;
  if (!read_le64(data, off, rec.snapshot_id) || !read_le64(data, off, rec.namespace_seq) ||
      !read_u8(data, off, kf) || !read_le64(data, off, rec.refcount))
    return PR<SnapshotRecordV2>::failure(PE::corrupt_data, "corrupt snapshot header");
  rec.is_internal = (kf != 0);
  if (off == data.size()) return PR<SnapshotRecordV2>::success(std::move(rec));
  std::uint32_t nlen = 0;
  if (!read_le64(data, off, rec.created_ns) || !read_le32(data, off, nlen) || data.size() - off != nlen)
    return PR<SnapshotRecordV2>::failure(PE::corrupt_data, "corrupt snapshot tail");
  rec.name.assign(reinterpret_cast<const char*>(data.data() + off), nlen);
  return PR<SnapshotRecordV2>::success(std::move(rec));
}
std::uint64_t read_last_applied_index(const KvReader& reader) {
  KvBytes mkey; append_u8(mkey, kTagSuperMeta); append_str(mkey, "meta");
  auto raw = reader.get(CfId::cf_inodes, mkey);
  if (!raw || !raw.value().has_value() || raw.value()->size() < 52) return 0;
  std::size_t off = 44; std::uint64_t idx = 0;
  return read_le64(*raw.value(), off, idx) ? idx : 0;
}
std::uint64_t read_next_snapshot_id(const KvReader& reader) {
  auto raw = reader.get(CfId::cf_snapshots, SnapshotCatalogV2::meta_key());
  if (!raw || !raw.value().has_value() || raw.value()->size() < 8) return 1;
  std::size_t off = 0; std::uint64_t next_id = 1;
  return (read_le64(*raw.value(), off, next_id) && next_id != 0) ? next_id : 1;
}
void write_u16_le(Bytes& out, std::uint16_t v) {
  out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
}
void write_u64_le(Bytes& out, std::uint64_t v) {
  for (unsigned s = 0; s < 64; s += 8) out.push_back(static_cast<std::uint8_t>((v >> s) & 0xFFU));
}
bool read_u16_le_bytes(std::span<const std::uint8_t> in, std::size_t& off, std::uint16_t& v) {
  if (in.size() - off < 2) return false;
  v = static_cast<std::uint16_t>(in[off]) | (static_cast<std::uint16_t>(in[off + 1]) << 8U);
  off += 2; return true;
}
bool read_u64_le_bytes(std::span<const std::uint8_t> in, std::size_t& off, std::uint64_t& v) {
  if (in.size() - off < 8) return false;
  v = 0; for (unsigned s = 0; s < 64; s += 8) v |= static_cast<std::uint64_t>(in[off++]) << s;
  return true;
}

}  // namespace

KvBytes SnapshotCatalogV2::record_key(std::uint64_t snapshot_id) {
  KvBytes k; append_u8(k, kTagSnapshotRec); append_be64(k, snapshot_id); return k;
}
KvBytes SnapshotCatalogV2::name_key(std::string_view name) {
  KvBytes k; append_u8(k, kTagSnapshotName); append_str(k, name); return k;
}
KvBytes SnapshotCatalogV2::meta_key() {
  KvBytes k; append_u8(k, kTagSnapshotMeta); append_str(k, "meta"); return k;
}
KvBytes SnapshotCatalogV2::seq_index_key(std::uint64_t namespace_seq, std::uint64_t snapshot_id) {
  KvBytes k; append_u8(k, kTagSnapshotSeqIdx); append_be64(k, namespace_seq); append_be64(k, snapshot_id); return k;
}

PR<std::uint64_t> SnapshotCatalogV2::pin_internal_snapshot(std::uint64_t namespace_seq, ScopedKvAccessor& kv) {
  const std::uint64_t next_id = read_next_snapshot_id(kv.reader());
  if (next_id == std::numeric_limits<std::uint64_t>::max())
    return err_res<std::uint64_t>(PE::no_space, ENOSPC, "snapshot counter exhausted");
  KvBytes mval; append_le64(mval, next_id + 1ULL);
  if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, meta_key(), mval); !st) return PR<std::uint64_t>::failure(st.error());
  SnapshotRecordV2 rec{next_id, namespace_seq, true, 1ULL, 0ULL, {}};
  if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, record_key(next_id), encode_record_v2(rec)); !st)
    return PR<std::uint64_t>::failure(st.error());
  const std::array<std::byte, 1> marker{std::byte{1}};
  if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, seq_index_key(namespace_seq, next_id), marker); !st)
    return PR<std::uint64_t>::failure(st.error());
  return PR<std::uint64_t>::success(next_id);
}

PS SnapshotCatalogV2::unpin_internal_snapshot(std::uint64_t snapshot_id, ScopedKvAccessor& kv) {
  auto raw = kv.reader().get(CfId::cf_snapshots, record_key(snapshot_id));
  if (!raw) return PS::failure(raw.error());
  if (!raw.value().has_value()) return err_st(PE::not_found, ENOENT, "snapshot not found");
  auto rec = decode_record_v2(*raw.value());
  if (!rec) return PS::failure(rec.error());
  if (rec.value().refcount > 1) {
    rec.value().refcount -= 1;
    return kv.put_versioning_cf(CfId::cf_snapshots, record_key(snapshot_id), encode_record_v2(rec.value()));
  }
  if (auto st = kv.del_versioning_cf(CfId::cf_snapshots, record_key(snapshot_id)); !st) return st;
  if (auto st = kv.del_versioning_cf(CfId::cf_snapshots, seq_index_key(rec.value().namespace_seq, snapshot_id)); !st) return st;
  return rec.value().name.empty() ? PS::success() : kv.del_versioning_cf(CfId::cf_snapshots, name_key(rec.value().name));
}

PR<InodeId> SnapshotCatalogV2::lookup_at_snapshot(
    std::uint64_t snapshot_id, std::uint64_t snapshot_seq, InodeId parent,
    std::string_view name, const KvReader& reader) const {
  if (!is_snapshot_alive(snapshot_id, reader)) return err_res<InodeId>(PE::stale_epoch, ESTALE, "snapshot not alive");
  KvBytes pfx; append_u8(pfx, kTagDentryHist); append_be64(pfx, parent);
  std::optional<InodeId> best_ino; bool best_present = false, found_hist = false, saw_later = false;
  std::uint64_t best_seq = 0;
  auto st = reader.scan_prefix(CfId::cf_dentries, pfx, [&](std::span<const std::byte> key, std::span<const std::byte> val) {
    std::size_t koff = 9, voff = 0; std::uint64_t seq = 0; std::uint8_t present = 0; InodeId cino = 0;
    if (key.size() < 17 || !read_be64(key, koff, seq)) return true;
    if (std::string_view(reinterpret_cast<const char*>(key.data() + koff), key.size() - koff) != name) return true;
    if (seq > snapshot_seq) { saw_later = true; return true; }
    if (val.size() >= 18 && read_u8(val, voff, present) && read_le64(val, voff, cino) && (!found_hist || seq >= best_seq)) {
      found_hist = true; best_seq = seq; best_present = (present != 0); best_ino = cino;
    }
    return true;
  });
  if (!st) return PR<InodeId>::failure(st.error());
  if (found_hist) return (best_present && best_ino) ? PR<InodeId>::success(*best_ino) : err_res<InodeId>(PE::not_found, ENOENT, "absent");
  if (saw_later) return err_res<InodeId>(PE::not_found, ENOENT, "post-snapshot");
  auto cur = reader.get(CfId::cf_dentries, UnifiedMetadataStateMachine::dentry_key(parent, name));
  if (!cur) return PR<InodeId>::failure(cur.error());
  if (!cur.value().has_value()) return err_res<InodeId>(PE::not_found, ENOENT, "dentry not found");
  if (cur.value()->size() < 8) return PR<InodeId>::failure(PE::corrupt_data, "short dentry");
  std::size_t doff = 0; InodeId child_ino = 0; (void)read_le64(*cur.value(), doff, child_ino);
  return PR<InodeId>::success(child_ino);
}

PR<InodeRecordV2> SnapshotCatalogV2::getattr_at_snapshot(
    std::uint64_t snapshot_id, std::uint64_t snapshot_seq, InodeId ino, const KvReader& reader) const {
  if (!is_snapshot_alive(snapshot_id, reader)) return err_res<InodeRecordV2>(PE::stale_epoch, ESTALE, "snapshot not alive");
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
  return rec.value().changed_seq > snapshot_seq ? err_res<InodeRecordV2>(PE::not_found, ENOENT, "post-snapshot") : rec;
}

bool SnapshotCatalogV2::is_snapshot_alive(std::uint64_t snapshot_id, const KvReader& reader) const {
  auto raw = reader.get(CfId::cf_snapshots, record_key(snapshot_id));
  return raw && raw.value().has_value();
}

PR<SnapshotRecordV2> SnapshotCatalogV2::create_snapshot(
    ScopedKvAccessor& kv, std::string_view name, std::uint64_t expected_sequence,
    std::uint64_t current_ns_seq, std::uint64_t created_ns) {
  if (!valid_snapshot_name(name)) return err_res<SnapshotRecordV2>(PE::invalid_argument, EINVAL, "invalid snapshot name");
  if (expected_sequence != current_ns_seq) return err_res<SnapshotRecordV2>(PE::conflict, EAGAIN, "stale snapshot sequence");
  auto existing = kv.reader().get(CfId::cf_snapshots, name_key(name));
  if (!existing) return PR<SnapshotRecordV2>::failure(existing.error());
  if (existing.value().has_value()) return err_res<SnapshotRecordV2>(PE::already_exists, EEXIST, "snapshot already exists");
  const std::uint64_t next_id = read_next_snapshot_id(kv.reader());
  if (next_id == std::numeric_limits<std::uint64_t>::max())
    return err_res<SnapshotRecordV2>(PE::no_space, ENOSPC, "snapshot counter exhausted");
  KvBytes mval, nval; append_le64(mval, next_id + 1ULL); append_be64(nval, next_id);
  SnapshotRecordV2 rec{next_id, expected_sequence, false, 1ULL, created_ns, std::string(name)};
  const std::array<std::byte, 1> marker{std::byte{1}};
  if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, meta_key(), mval); !st) return PR<SnapshotRecordV2>::failure(st.error());
  if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, record_key(next_id), encode_record_v2(rec)); !st)
    return PR<SnapshotRecordV2>::failure(st.error());
  if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, name_key(name), nval); !st) return PR<SnapshotRecordV2>::failure(st.error());
  if (auto st = kv.put_versioning_cf(CfId::cf_snapshots, seq_index_key(expected_sequence, next_id), marker); !st)
    return PR<SnapshotRecordV2>::failure(st.error());
  return PR<SnapshotRecordV2>::success(std::move(rec));
}

PS SnapshotCatalogV2::delete_snapshot(ScopedKvAccessor& kv, std::string_view name) {
  if (!valid_snapshot_name(name)) return err_st(PE::invalid_argument, EINVAL, "invalid snapshot name");
  auto nraw = kv.reader().get(CfId::cf_snapshots, name_key(name));
  if (!nraw) return PS::failure(nraw.error());
  if (!nraw.value().has_value() || nraw.value()->size() != 8) return err_st(PE::not_found, ENOENT, "snapshot not found");
  std::size_t off = 0; std::uint64_t snap_id = 0; (void)read_be64(*nraw.value(), off, snap_id);
  auto rraw = kv.reader().get(CfId::cf_snapshots, record_key(snap_id));
  if (!rraw) return PS::failure(rraw.error());
  if (!rraw.value().has_value()) return err_st(PE::not_found, ENOENT, "snapshot record missing");
  auto rec = decode_record_v2(*rraw.value());
  if (!rec) return PS::failure(rec.error());
  if (auto st = kv.del_versioning_cf(CfId::cf_snapshots, name_key(name)); !st) return st;
  if (auto st = kv.del_versioning_cf(CfId::cf_snapshots, record_key(snap_id)); !st) return st;
  return kv.del_versioning_cf(CfId::cf_snapshots, seq_index_key(rec.value().namespace_seq, snap_id));
}

PR<SnapshotRecordV2> SnapshotCatalogV2::get_snapshot(const KvReader& reader, std::string_view name) const {
  auto nraw = reader.get(CfId::cf_snapshots, name_key(name));
  if (!nraw) return PR<SnapshotRecordV2>::failure(nraw.error());
  if (!nraw.value().has_value() || nraw.value()->size() != 8) return err_res<SnapshotRecordV2>(PE::not_found, ENOENT, "snapshot not found");
  std::size_t off = 0; std::uint64_t snap_id = 0; (void)read_be64(*nraw.value(), off, snap_id);
  return get_snapshot_by_id(reader, snap_id);
}

PR<SnapshotRecordV2> SnapshotCatalogV2::get_snapshot_by_id(const KvReader& reader, std::uint64_t snapshot_id) const {
  auto rraw = reader.get(CfId::cf_snapshots, record_key(snapshot_id));
  if (!rraw) return PR<SnapshotRecordV2>::failure(rraw.error());
  if (!rraw.value().has_value()) return err_res<SnapshotRecordV2>(PE::not_found, ENOENT, "snapshot not found");
  return decode_record_v2(*rraw.value());
}

PR<std::vector<SnapshotRecordV2>> SnapshotCatalogV2::list_snapshots(
    const KvReader& reader, bool include_internal) const {
  std::vector<SnapshotRecordV2> out; KvBytes pfx; append_u8(pfx, kTagSnapshotRec); PS derr = PS::success();
  auto st = reader.scan_prefix(CfId::cf_snapshots, pfx, [&](std::span<const std::byte>, std::span<const std::byte> val) {
    auto rec = decode_record_v2(val);
    if (!rec) { derr = PS::failure(rec.error()); return false; }
    if (include_internal || !rec.value().is_internal) out.push_back(std::move(rec).value());
    return true;
  });
  if (!st) return PR<std::vector<SnapshotRecordV2>>::failure(st.error());
  if (!derr) return PR<std::vector<SnapshotRecordV2>>::failure(derr.error());
  std::sort(out.begin(), out.end(), [](const SnapshotRecordV2& a, const SnapshotRecordV2& b) { return a.snapshot_id < b.snapshot_id; });
  return PR<std::vector<SnapshotRecordV2>>::success(std::move(out));
}

PR<std::vector<std::uint64_t>> SnapshotCatalogV2::pinned_sequences(const KvReader& reader) const {
  std::vector<std::uint64_t> seqs; KvBytes pfx; append_u8(pfx, kTagSnapshotSeqIdx);
  auto st = reader.scan_prefix(CfId::cf_snapshots, pfx, [&](std::span<const std::byte> key, std::span<const std::byte>) {
    if (key.size() != 17) return true;
    std::size_t off = 1; std::uint64_t seq = 0;
    if (read_be64(key, off, seq) && (seqs.empty() || seqs.back() != seq)) seqs.push_back(seq);
    return true;
  });
  return st ? PR<std::vector<std::uint64_t>>::success(std::move(seqs)) : PR<std::vector<std::uint64_t>>::failure(st.error());
}

bool SnapshotCatalogV2::is_sequence_pinned(std::uint64_t seq, const KvReader& reader) const {
  KvBytes pfx; append_u8(pfx, kTagSnapshotSeqIdx); append_be64(pfx, seq); bool found = false;
  (void)reader.scan_prefix(CfId::cf_snapshots, pfx, [&](std::span<const std::byte>, std::span<const std::byte>) { found = true; return false; });
  return found;
}

Bytes SnapshotCatalogV2::encode_create_body(const SnapshotCreateCommandV2& cmd) {
  Bytes out; write_u64_le(out, cmd.expected_sequence); write_u64_le(out, cmd.created_ns);
  write_u16_le(out, static_cast<std::uint16_t>(cmd.name.size()));
  out.insert(out.end(), cmd.name.begin(), cmd.name.end());
  return out;
}
PR<SnapshotCreateCommandV2> SnapshotCatalogV2::decode_create_body(std::span<const std::uint8_t> body) {
  SnapshotCreateCommandV2 cmd; std::size_t off = 0; std::uint16_t nlen = 0;
  if (!read_u64_le_bytes(body, off, cmd.expected_sequence) || !read_u64_le_bytes(body, off, cmd.created_ns) ||
      !read_u16_le_bytes(body, off, nlen) || body.size() - off != nlen)
    return err_res<SnapshotCreateCommandV2>(PE::invalid_argument, EINVAL, "invalid snapshot_create body");
  cmd.name.assign(reinterpret_cast<const char*>(body.data() + off), nlen);
  return PR<SnapshotCreateCommandV2>::success(std::move(cmd));
}
Bytes SnapshotCatalogV2::encode_delete_body(const SnapshotDeleteCommandV2& cmd) {
  Bytes out; write_u16_le(out, static_cast<std::uint16_t>(cmd.name.size()));
  out.insert(out.end(), cmd.name.begin(), cmd.name.end());
  return out;
}
PR<SnapshotDeleteCommandV2> SnapshotCatalogV2::decode_delete_body(std::span<const std::uint8_t> body) {
  SnapshotDeleteCommandV2 cmd; std::size_t off = 0; std::uint16_t nlen = 0;
  if (!read_u16_le_bytes(body, off, nlen) || body.size() - off != nlen)
    return err_res<SnapshotDeleteCommandV2>(PE::invalid_argument, EINVAL, "invalid snapshot_delete body");
  cmd.name.assign(reinterpret_cast<const char*>(body.data() + off), nlen);
  return PR<SnapshotDeleteCommandV2>::success(std::move(cmd));
}

void SnapshotCatalogV2::register_handlers(UnifiedMetadataStateMachine& sm) {
  sm.set_snapshot_resolver(this);
  sm.register_command_handler(
      static_cast<std::uint16_t>(format::RaftCommandKindV2::snapshot_create),
      [this](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t) -> PR<Bytes> {
        auto cmd = decode_create_body(req.command.body);
        if (!cmd) return PR<Bytes>::failure(cmd.error());
        auto created = create_snapshot(kv, cmd.value().name, cmd.value().expected_sequence,
                                       read_last_applied_index(kv.reader()), cmd.value().created_ns);
        if (!created) return PR<Bytes>::failure(created.error());
        Bytes resp; write_u64_le(resp, created.value().snapshot_id); write_u64_le(resp, created.value().namespace_seq);
        return PR<Bytes>::success(std::move(resp));
      });
  sm.register_command_handler(
      static_cast<std::uint16_t>(format::RaftCommandKindV2::snapshot_delete),
      [this](const platform::ports::MetadataApplyRequest& req, ScopedKvAccessor& kv, std::uint64_t) -> PR<Bytes> {
        auto cmd = decode_delete_body(req.command.body);
        if (!cmd) return PR<Bytes>::failure(cmd.error());
        auto st = delete_snapshot(kv, cmd.value().name);
        return st ? PR<Bytes>::success(Bytes{}) : PR<Bytes>::failure(st.error());
      });
}

}  // namespace harnessfs::snapshot
