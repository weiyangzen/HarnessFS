#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/core/overlay_dir.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/cluster/types.hpp>

#include <cerrno>
#include <limits>
#include <map>
#include <set>

namespace harnessfs::namespace_core {
namespace {

using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;
using platform::ports::InodeId;
using namespace kv_codec;

constexpr std::uint8_t kTagOverlayDesc = 0x01;
constexpr std::uint8_t kTagOverlayCopyUp = 0x02;
constexpr std::uint8_t kTagOverlayDelta = 0x03;
constexpr std::uint8_t kTagOverlayBackRef = 0x04;
constexpr std::uint8_t kTagInodeExposedGen = 0x04;
constexpr std::uint8_t kTagOpenPinSession = 0x01;
constexpr std::uint8_t kTagOpenPinInode = 0x02;
constexpr std::uint8_t kTagOpenPinSlot = 0x04;

PS err_st(PE code, int err, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err));
  pe.sys_errno = err;
  return PS::failure(std::move(pe));
}

template <class T> PR<T> err_res(PE code, int err, std::string msg) {
  auto pe = platform::ports::make_port_error(code, std::move(msg), static_cast<std::uint64_t>(err));
  pe.sys_errno = err;
  return PR<T>::failure(std::move(pe));
}

bool has_live_slot_pins(const KvReader& reader, std::uint32_t slot_id, std::uint64_t slot_gen) {
  KvBytes pfx;
  append_u8(pfx, kTagOpenPinSlot); append_be32(pfx, slot_id); append_be64(pfx, slot_gen);
  bool found = false;
  (void)reader.scan_prefix(CfId::cf_open_pins, pfx, [&](std::span<const std::byte>, std::span<const std::byte>) {
    found = true; return false;
  });
  return found;
}

bool has_external_escaped_refs(const KvReader& reader, std::uint32_t slot_id, std::uint64_t slot_gen) {
  KvBytes pfx;
  append_u8(pfx, kTagOverlayBackRef);
  bool found = false;
  (void)reader.scan_prefix(CfId::cf_overlays, pfx, [&](std::span<const std::byte>, std::span<const std::byte> val) {
    std::size_t off = 0; std::uint32_t sid = 0; std::uint64_t sgen = 0;
    if (val.size() >= 28 && read_le32(val, off, sid) && read_le64(val, off, sgen) &&
        sid == slot_id && sgen == slot_gen) { found = true; return false; }
    return true;
  });
  return found;
}

struct ActiveOverlayCtx {
  platform::cluster::OverlayInodeParts parts;
  OverlayDescriptorV21 desc;
};

PR<ActiveOverlayCtx> resolve_active_overlay(const OverlayDirManager& mgr, const KvReader& reader, InodeId exposed_ino) {
  auto parts = platform::cluster::decode_overlay_exposed_inode(exposed_ino);
  if (!parts) return err_res<ActiveOverlayCtx>(PE::invalid_argument, EINVAL, parts.error().message);
  auto desc_res = mgr.get_descriptor(reader, parts.value().slot);
  if (!desc_res) return PR<ActiveOverlayCtx>::failure(desc_res.error());
  if (desc_res.value().state != OverlayState::active) {
    return err_res<ActiveOverlayCtx>(PE::stale_epoch, ESTALE, "overlay slot inactive");
  }
  return PR<ActiveOverlayCtx>::success({parts.value(), desc_res.value()});
}

PR<std::uint64_t> next_exposed_gen(const OverlayDirManager& mgr, const KvReader& reader, InodeId exposed_ino, std::uint64_t slot_gen) {
  auto gen_res = mgr.read_exposed_generation(reader, exposed_ino);
  if (!gen_res) return gen_res;
  std::uint64_t next_p = 1;
  if (gen_res.value() != 0) {
    auto ng = platform::cluster::MonotonicExposureGen::next(gen_res.value());
    if (!ng) return err_res<std::uint64_t>(PE::no_space, EOVERFLOW, ng.error().message);
    next_p = ng.value();
  }
  return PR<std::uint64_t>::success(std::max(next_p, slot_gen));
}

std::uint64_t lower_parent_at_seq(const KvReader& reader, const OverlayDescriptorV21& desc, std::uint64_t child_id) {
  std::map<std::pair<std::uint64_t, std::string>, std::pair<bool, std::uint64_t>> latest;
  KvBytes pfx; append_u8(pfx, 0x02);
  (void)reader.scan_prefix(CfId::cf_dentries, pfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    std::size_t ko = 1, vo = 0; std::uint64_t par = 0, seq = 0, cid = 0; std::uint8_t pres = 0;
    if (k.size() <= 17 || !read_be64(k, ko, par) || !read_be64(k, ko, seq) || seq > desc.base_snapshot_seq) return true;
    if (v.size() >= 18 && read_u8(v, vo, pres) && read_le64(v, vo, cid)) {
      latest[{par, std::string(reinterpret_cast<const char*>(k.data() + ko), k.size() - ko)}] = {pres != 0, cid};
    }
    return true;
  });
  for (const auto& [pn, vc] : latest) if (vc.first && vc.second == child_id) return pn.first;
  auto bl = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::parent_backlink_key(child_id));
  if (bl && bl.value().has_value() && bl.value()->size() == 8) {
    std::size_t off = 0; std::uint64_t par = 0; if (read_le64(*bl.value(), off, par)) return par;
  }
  return 0;
}

}  // namespace

KvBytes OverlayDirManager::descriptor_key(std::uint32_t slot_id) {
  KvBytes k; append_u8(k, kTagOverlayDesc); append_be32(k, slot_id); return k;
}
KvBytes OverlayDirManager::copy_up_key(std::uint32_t slot_id, std::uint64_t slot_gen, std::uint64_t lower_id) {
  KvBytes k; append_u8(k, kTagOverlayCopyUp); append_be32(k, slot_id); append_be64(k, slot_gen); append_be64(k, lower_id); return k;
}
KvBytes OverlayDirManager::delta_key(std::uint32_t slot_id, std::uint64_t slot_gen, std::uint64_t parent_lower_id, std::string_view name) {
  KvBytes k; append_u8(k, kTagOverlayDelta); append_be32(k, slot_id); append_be64(k, slot_gen); append_be64(k, parent_lower_id); append_str(k, name); return k;
}
KvBytes OverlayDirManager::backref_key(InodeId backing_ino) { KvBytes k; append_u8(k, kTagOverlayBackRef); append_be64(k, backing_ino); return k; }
KvBytes OverlayDirManager::exposed_gen_key(InodeId exposed_ino) { KvBytes k; append_u8(k, kTagInodeExposedGen); append_be64(k, exposed_ino); return k; }

KvBytes OverlayDirManager::encode_descriptor(const OverlayDescriptorV21& d) {
  KvBytes out;
  append_le32(out, d.slot_id); append_le64(out, d.slot_generation); append_u8(out, static_cast<std::uint8_t>(d.state));
  append_le64(out, d.overlay_root_ino); append_le64(out, d.base_snapshot_id); append_le64(out, d.base_snapshot_seq);
  append_u8(out, static_cast<std::uint8_t>(d.resolver_kind)); append_le32(out, d.resolver_version);
  append_le64(out, d.lower_identity_count); append_raw(out, d.identity_index_root);
  append_le64(out, d.upper_backing_root_ino); append_le64(out, d.created_seq); append_le64(out, d.retire_grace_seq);
  return out;
}
PR<OverlayDescriptorV21> OverlayDirManager::decode_descriptor(std::span<const std::byte> data) {
  OverlayDescriptorV21 d; std::size_t off = 0; std::uint8_t st = 0, rk = 0;
  if (!read_le32(data, off, d.slot_id) || !read_le64(data, off, d.slot_generation) ||
      !read_u8(data, off, st) || !read_le64(data, off, d.overlay_root_ino) ||
      !read_le64(data, off, d.base_snapshot_id) || !read_le64(data, off, d.base_snapshot_seq) ||
      !read_u8(data, off, rk) || !read_le32(data, off, d.resolver_version) ||
      !read_le64(data, off, d.lower_identity_count) || data.size() - off < 32)
    return PR<OverlayDescriptorV21>::failure(PE::corrupt_data, "corrupt overlay descriptor");
  for (auto& b : d.identity_index_root) b = std::to_integer<std::uint8_t>(data[off++]);
  if (!read_le64(data, off, d.upper_backing_root_ino) || !read_le64(data, off, d.created_seq) ||
      !read_le64(data, off, d.retire_grace_seq) || off != data.size())
    return PR<OverlayDescriptorV21>::failure(PE::corrupt_data, "corrupt overlay trailer");
  d.state = static_cast<OverlayState>(st); d.resolver_kind = static_cast<OverlayResolverKind>(rk);
  return PR<OverlayDescriptorV21>::success(std::move(d));
}
KvBytes OverlayDirManager::encode_copy_up(const OverlayCopyUpEntry& e) {
  KvBytes out; append_le64(out, e.exposed_ino); append_le64(out, e.exposed_gen);
  append_le64(out, e.backing_ino); append_le64(out, e.backing_gen); append_u8(out, static_cast<std::uint8_t>(e.state));
  return out;
}
PR<OverlayCopyUpEntry> OverlayDirManager::decode_copy_up(std::span<const std::byte> data) {
  OverlayCopyUpEntry e; std::size_t off = 0; std::uint8_t st = 0;
  if (!read_le64(data, off, e.exposed_ino) || !read_le64(data, off, e.exposed_gen) ||
      !read_le64(data, off, e.backing_ino) || !read_le64(data, off, e.backing_gen) ||
      !read_u8(data, off, st) || off != data.size())
    return PR<OverlayCopyUpEntry>::failure(PE::corrupt_data, "corrupt overlay copy-up");
  e.state = static_cast<OverlayCopyState>(st); return PR<OverlayCopyUpEntry>::success(e);
}
KvBytes OverlayDirManager::encode_delta(const OverlayDirDelta& d) {
  KvBytes out;
  append_u8(out, static_cast<std::uint8_t>(d.op)); append_le64(out, d.child_exposed_ino);
  append_le64(out, d.target_backing_ino); append_le64(out, d.redirect_lower_id);
  append_u8(out, static_cast<std::uint8_t>(d.redirect_kind)); append_u8(out, d.depth);
  append_le32(out, static_cast<std::uint32_t>(d.collapsed_delta.size())); append_raw(out, d.collapsed_delta);
  return out;
}
PR<OverlayDirDelta> OverlayDirManager::decode_delta(std::span<const std::byte> data) {
  OverlayDirDelta d; std::size_t off = 0; std::uint8_t op = 0, rk = 0; std::uint32_t plen = 0;
  if (!read_u8(data, off, op) || !read_le64(data, off, d.child_exposed_ino) ||
      !read_le64(data, off, d.target_backing_ino) || !read_le64(data, off, d.redirect_lower_id) ||
      !read_u8(data, off, rk) || !read_u8(data, off, d.depth) || !read_le32(data, off, plen) || data.size() - off != plen)
    return PR<OverlayDirDelta>::failure(PE::corrupt_data, "corrupt overlay delta");
  d.op = static_cast<OverlayDeltaOp>(op); d.redirect_kind = static_cast<OverlayResolverKind>(rk);
  d.collapsed_delta.assign(data.begin() + static_cast<std::ptrdiff_t>(off), data.end());
  return PR<OverlayDirDelta>::success(std::move(d));
}
PR<OverlayDescriptorV21> OverlayDirManager::get_descriptor(const KvReader& reader, std::uint32_t slot_id) const {
  if (slot_id == 0 || slot_id > platform::cluster::kMaxOverlaySlots)
    return PR<OverlayDescriptorV21>::failure(PE::invalid_argument, "invalid overlay slot_id");
  auto raw = reader.get(CfId::cf_overlays, descriptor_key(slot_id));
  if (!raw) return PR<OverlayDescriptorV21>::failure(raw.error());
  if (!raw.value().has_value()) return PR<OverlayDescriptorV21>::failure(PE::not_found, "overlay slot not found");
  return decode_descriptor(*raw.value());
}
PR<std::uint64_t> OverlayDirManager::read_exposed_generation(const KvReader& reader, InodeId exposed_ino) const {
  auto raw = reader.get(CfId::cf_inodes, exposed_gen_key(exposed_ino));
  if (!raw) return PR<std::uint64_t>::failure(raw.error());
  if (!raw.value().has_value()) return PR<std::uint64_t>::success(0);
  std::size_t off = 0; std::uint64_t gen = 0;
  if (!read_le64(*raw.value(), off, gen) || off != raw.value()->size())
    return PR<std::uint64_t>::failure(PE::corrupt_data, "corrupt exposed_gen");
  return PR<std::uint64_t>::success(gen);
}
PR<OverlayDescriptorV21> OverlayDirManager::create_overlay(
    const KvReader& reader, std::uint32_t slot_id, InodeId lower_root_ino, std::uint64_t base_snapshot_id,
    std::uint64_t base_snapshot_seq, OverlayResolverKind resolver_kind, std::uint64_t lower_identity_count,
    const platform::ports::Digest256& identity_index_root, std::uint64_t seq, KvWriteBatch& batch) const {
  if (slot_id == 0 || slot_id > platform::cluster::kMaxOverlaySlots || !platform::cluster::is_canonical_inode(lower_root_ino) ||
      lower_root_ino > platform::cluster::kMaxLowerIdentity || base_snapshot_id == 0)
    return err_res<OverlayDescriptorV21>(PE::invalid_argument, EINVAL, "invalid overlay args");
  auto existing = reader.get(CfId::cf_overlays, descriptor_key(slot_id));
  if (!existing) return PR<OverlayDescriptorV21>::failure(existing.error());
  if (existing.value().has_value()) return err_res<OverlayDescriptorV21>(PE::already_exists, EEXIST, "slot allocated");
  auto root_res = platform::cluster::encode_overlay_exposed_inode(slot_id, lower_root_ino);
  if (!root_res) return err_res<OverlayDescriptorV21>(PE::invalid_argument, EINVAL, root_res.error().message);
  OverlayDescriptorV21 d{slot_id, 1, OverlayState::active, root_res.value(), base_snapshot_id, base_snapshot_seq,
                         resolver_kind, 1, lower_identity_count, identity_index_root, 0, seq, 0};
  batch.put(CfId::cf_overlays, descriptor_key(slot_id), encode_descriptor(d));
  return PR<OverlayDescriptorV21>::success(std::move(d));
}
PS OverlayDirManager::retire_overlay(const KvReader& reader, std::uint32_t slot_id, std::uint64_t grace_seq, KvWriteBatch& batch) const {
  auto d_res = get_descriptor(reader, slot_id);
  if (!d_res) return PS::failure(d_res.error());
  auto d = d_res.value(); d.state = OverlayState::retired; d.retire_grace_seq = grace_seq;
  batch.put(CfId::cf_overlays, descriptor_key(slot_id), encode_descriptor(d));
  return PS::success();
}
PR<OverlayDescriptorV21> OverlayDirManager::reuse_slot(
    const KvReader& reader, std::uint32_t slot_id, InodeId new_lower_root_ino, std::uint64_t base_snapshot_id,
    std::uint64_t base_snapshot_seq, OverlayResolverKind resolver_kind, std::uint64_t lower_identity_count,
    const platform::ports::Digest256& identity_index_root, std::uint64_t current_seq, KvWriteBatch& batch) const {
  auto prev_res = get_descriptor(reader, slot_id);
  if (!prev_res) return PR<OverlayDescriptorV21>::failure(prev_res.error());
  const auto& prev = prev_res.value();
  if (prev.state != OverlayState::retired) return err_res<OverlayDescriptorV21>(PE::conflict, EBUSY, "not RETIRED");
  if (current_seq < prev.retire_grace_seq) return err_res<OverlayDescriptorV21>(PE::conflict, EBUSY, "grace active");
  if (has_live_slot_pins(reader, slot_id, prev.slot_generation)) return err_res<OverlayDescriptorV21>(PE::conflict, EBUSY, "live open pins remain");
  if (has_external_escaped_refs(reader, slot_id, prev.slot_generation)) return err_res<OverlayDescriptorV21>(PE::conflict, EBUSY, "external refs remain");
  if (prev.slot_generation == std::numeric_limits<std::uint64_t>::max()) return err_res<OverlayDescriptorV21>(PE::no_space, ENOSPC, "slot_generation overflow");
  if (!platform::cluster::is_canonical_inode(new_lower_root_ino) || new_lower_root_ino > platform::cluster::kMaxLowerIdentity || base_snapshot_id == 0)
    return err_res<OverlayDescriptorV21>(PE::invalid_argument, EINVAL, "invalid reuse params");
  auto root_res = platform::cluster::encode_overlay_exposed_inode(slot_id, new_lower_root_ino);
  if (!root_res) return err_res<OverlayDescriptorV21>(PE::invalid_argument, EINVAL, root_res.error().message);
  OverlayDescriptorV21 next{slot_id, prev.slot_generation + 1ULL, OverlayState::active, root_res.value(),
                            base_snapshot_id, base_snapshot_seq, resolver_kind, 1, lower_identity_count,
                            identity_index_root, 0, current_seq, 0};
  batch.put(CfId::cf_overlays, descriptor_key(slot_id), encode_descriptor(next));
  return PR<OverlayDescriptorV21>::success(std::move(next));
}
PR<InodeId> OverlayDirManager::lookup(const KvReader& reader, const OverlaySnapshotResolver& resolver,
                                      InodeId parent_exposed_ino, std::string_view name) const {
  auto ctx = resolve_active_overlay(*this, reader, parent_exposed_ino);
  if (!ctx) return PR<InodeId>::failure(ctx.error());
  const auto& [parts, desc] = ctx.value();
  if (!resolver.is_snapshot_alive(desc.base_snapshot_id, reader)) return err_res<InodeId>(PE::stale_epoch, ESTALE, "snapshot gone");
  auto d_raw = reader.get(CfId::cf_overlays, delta_key(desc.slot_id, desc.slot_generation, parts.lower_identity, name));
  if (!d_raw) return PR<InodeId>::failure(d_raw.error());
  if (d_raw.value().has_value()) {
    auto delta = decode_delta(*d_raw.value());
    if (!delta) return PR<InodeId>::failure(delta.error());
    return delta.value().op == OverlayDeltaOp::whiteout ? err_res<InodeId>(PE::not_found, ENOENT, "whited out")
                                                        : PR<InodeId>::success(delta.value().child_exposed_ino);
  }
  auto lower_res = resolver.lookup_at_snapshot(desc.base_snapshot_id, desc.base_snapshot_seq, parts.lower_identity, name, reader);
  if (!lower_res) return PR<InodeId>::failure(lower_res.error());
  if (lower_res.value() > platform::cluster::kMaxLowerIdentity) return err_res<InodeId>(PE::conflict, EOVERFLOW, "lower identity > 42 bits");
  auto enc = platform::cluster::encode_overlay_exposed_inode(desc.slot_id, lower_res.value());
  return enc ? PR<InodeId>::success(enc.value()) : err_res<InodeId>(PE::invalid_argument, EINVAL, enc.error().message);
}

PR<InodeRecordV2> OverlayDirManager::getattr(const KvReader& reader, const OverlaySnapshotResolver& resolver,
                                             InodeId exposed_ino) const {
  auto ctx = resolve_active_overlay(*this, reader, exposed_ino);
  if (!ctx) return PR<InodeRecordV2>::failure(ctx.error());
  const auto& [parts, desc] = ctx.value();
  if (!resolver.is_snapshot_alive(desc.base_snapshot_id, reader)) return err_res<InodeRecordV2>(PE::stale_epoch, ESTALE, "snapshot gone");
  auto cu_raw = reader.get(CfId::cf_overlays, copy_up_key(desc.slot_id, desc.slot_generation, parts.lower_identity));
  if (!cu_raw) return PR<InodeRecordV2>::failure(cu_raw.error());
  if (cu_raw.value().has_value()) {
    auto cu = decode_copy_up(*cu_raw.value());
    if (!cu) return PR<InodeRecordV2>::failure(cu.error());
    auto br = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(cu.value().backing_ino));
    if (!br) return PR<InodeRecordV2>::failure(br.error());
    if (!br.value().has_value()) return err_res<InodeRecordV2>(PE::not_found, ENOENT, "backing missing");
    auto rec = UnifiedMetadataStateMachine::decode_inode(*br.value());
    if (!rec) return rec;
    auto out = std::move(rec).value();
    out.ino = exposed_ino; out.inode_gen = cu.value().exposed_gen;
    return PR<InodeRecordV2>::success(std::move(out));
  }
  auto lower_rec = resolver.getattr_at_snapshot(desc.base_snapshot_id, desc.base_snapshot_seq, parts.lower_identity, reader);
  if (!lower_rec) return lower_rec;
  auto eff_gen = next_exposed_gen(*this, reader, exposed_ino, desc.slot_generation);
  if (!eff_gen) return PR<InodeRecordV2>::failure(eff_gen.error());
  auto out = std::move(lower_rec).value();
  out.ino = exposed_ino; out.inode_gen = eff_gen.value();
  return PR<InodeRecordV2>::success(std::move(out));
}

PR<std::vector<OverlayDirEntry>> OverlayDirManager::readdir(
    const KvReader& reader, const OverlaySnapshotResolver& resolver, InodeId dir_exposed_ino) const {
  auto ctx = resolve_active_overlay(*this, reader, dir_exposed_ino);
  if (!ctx) return PR<std::vector<OverlayDirEntry>>::failure(ctx.error());
  const auto& [parts, desc] = ctx.value();
  if (!resolver.is_snapshot_alive(desc.base_snapshot_id, reader)) {
    return err_res<std::vector<OverlayDirEntry>>(PE::stale_epoch, ESTALE, "snapshot gone");
  }
  std::vector<OverlayDirEntry> entries; std::set<std::string> suppressed;
  KvBytes delta_pfx = delta_key(desc.slot_id, desc.slot_generation, parts.lower_identity, "");
  auto st = reader.scan_prefix(CfId::cf_overlays, delta_pfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    if (k.size() <= delta_pfx.size()) return true;
    std::string name(reinterpret_cast<const char*>(k.data() + delta_pfx.size()), k.size() - delta_pfx.size());
    if (auto delta = decode_delta(v)) {
      suppressed.insert(name);
      if (delta.value().op != OverlayDeltaOp::whiteout) {
        InodeKindV2 kd = (delta.value().op == OverlayDeltaOp::redirect) ? InodeKindV2::directory : InodeKindV2::regular;
        if (delta.value().target_backing_ino != 0) {
          if (auto br = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(delta.value().target_backing_ino)); br && br.value().has_value())
            if (auto rec = UnifiedMetadataStateMachine::decode_inode(*br.value())) kd = rec.value().kind;
        } else if (auto ga = getattr(reader, resolver, delta.value().child_exposed_ino)) kd = ga.value().kind;
        entries.push_back({std::move(name), delta.value().child_exposed_ino, kd});
      }
    }
    return true;
  });
  if (!st) return PR<std::vector<OverlayDirEntry>>::failure(st.error());
  struct HistEnt { bool present{}; InodeId child{}; InodeKindV2 kind{InodeKindV2::regular}; };
  std::map<std::string, HistEnt> hist;
  KvBytes hpfx; append_u8(hpfx, 0x02); append_be64(hpfx, parts.lower_identity);
  st = reader.scan_prefix(CfId::cf_dentries, hpfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    std::size_t ko = 9, vo = 0; std::uint64_t seq = 0, cg = 0; std::uint8_t pr = 0, kd = 1; InodeId ci = 0;
    if (k.size() <= 17 || !read_be64(k, ko, seq)) return true;
    if (seq > desc.base_snapshot_seq) return false;
    std::string name(reinterpret_cast<const char*>(k.data() + ko), k.size() - ko);
    if (!suppressed.contains(name) && v.size() >= 18 && read_u8(v, vo, pr) && read_le64(v, vo, ci) && read_le64(v, vo, cg) && read_u8(v, vo, kd))
      hist[std::move(name)] = {pr != 0, ci, static_cast<InodeKindV2>(kd)};
    return true;
  });
  if (!st) return PR<std::vector<OverlayDirEntry>>::failure(st.error());
  for (auto& [name, he] : hist) {
    suppressed.insert(name);
    if (he.present) if (auto enc = platform::cluster::encode_overlay_exposed_inode(desc.slot_id, he.child)) entries.push_back({name, enc.value(), he.kind});
  }
  KvBytes dprefix; append_u8(dprefix, 0x01); append_be64(dprefix, parts.lower_identity);
  st = reader.scan_prefix(CfId::cf_dentries, dprefix, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    if (k.size() <= dprefix.size()) return true;
    std::string name(reinterpret_cast<const char*>(k.data() + dprefix.size()), k.size() - dprefix.size());
    if (suppressed.contains(name)) return true;
    auto ch = resolver.lookup_at_snapshot(desc.base_snapshot_id, desc.base_snapshot_seq, parts.lower_identity, name, reader);
    if (ch) if (auto enc = platform::cluster::encode_overlay_exposed_inode(desc.slot_id, ch.value())) {
      InodeKindV2 kd = v.size() >= 17 ? static_cast<InodeKindV2>(std::to_integer<std::uint8_t>(v[16])) : InodeKindV2::regular;
      if (auto ga = resolver.getattr_at_snapshot(desc.base_snapshot_id, desc.base_snapshot_seq, ch.value(), reader)) kd = ga.value().kind;
      entries.push_back({std::move(name), enc.value(), kd});
    }
    return true;
  });
  return st ? PR<std::vector<OverlayDirEntry>>::success(std::move(entries))
            : PR<std::vector<OverlayDirEntry>>::failure(st.error());
}

PR<OverlayOpenResult> OverlayDirManager::open_entry(
    const KvReader& reader, const OverlaySnapshotResolver& resolver, const platform::ports::Uuid& session_id,
    InodeId exposed_ino, bool historical_or_unlink_sensitive, std::uint64_t pin_id_alloc,
    std::uint64_t seq, KvWriteBatch& batch) const {
  auto attr_res = getattr(reader, resolver, exposed_ino);
  if (!attr_res) return PR<OverlayOpenResult>::failure(attr_res.error());
  const auto parts = platform::cluster::decode_overlay_exposed_inode(exposed_ino).value();
  auto desc = get_descriptor(reader, parts.slot).value();
  if (!historical_or_unlink_sensitive) return PR<OverlayOpenResult>::success({exposed_ino, attr_res.value().inode_gen, 0, false});
  if (pin_id_alloc == 0) return err_res<OverlayOpenResult>(PE::invalid_argument, EINVAL, "zero pin_id");
  KvBytes pin_k, pin_v, ino_k, slot_k;
  append_u8(pin_k, kTagOpenPinSession); append_raw(pin_k, session_id); append_be64(pin_k, pin_id_alloc);
  append_le64(pin_v, exposed_ino); append_le64(pin_v, attr_res.value().inode_gen);
  append_le32(pin_v, desc.slot_id); append_le64(pin_v, desc.slot_generation); append_u8(pin_v, 3U); append_le64(pin_v, seq);
  batch.put(CfId::cf_open_pins, pin_k, pin_v);
  append_u8(ino_k, kTagOpenPinInode); append_be64(ino_k, exposed_ino); append_be64(ino_k, pin_id_alloc);
  batch.put(CfId::cf_open_pins, ino_k, std::array<std::byte, 1>{std::byte{1}});
  append_u8(slot_k, kTagOpenPinSlot); append_be32(slot_k, desc.slot_id); append_be64(slot_k, desc.slot_generation); append_be64(slot_k, pin_id_alloc);
  batch.put(CfId::cf_open_pins, slot_k, std::array<std::byte, 1>{std::byte{1}});
  return PR<OverlayOpenResult>::success({exposed_ino, attr_res.value().inode_gen, pin_id_alloc, true});
}

PS OverlayDirManager::verify_handle(const KvReader& reader, InodeId exposed_ino, std::uint64_t handle_generation) const {
  auto ctx = resolve_active_overlay(*this, reader, exposed_ino);
  if (!ctx) return PS::failure(ctx.error());
  const auto& [parts, desc] = ctx.value();
  auto cu_raw = reader.get(CfId::cf_overlays, copy_up_key(desc.slot_id, desc.slot_generation, parts.lower_identity));
  if (!cu_raw) return PS::failure(cu_raw.error());
  if (cu_raw.value().has_value()) {
    auto cu = decode_copy_up(*cu_raw.value());
    if (!cu) return PS::failure(cu.error());
    return cu.value().exposed_gen == handle_generation ? PS::success() : err_st(PE::stale_epoch, ESTALE, "stale exposed_gen");
  }
  auto exp_res = next_exposed_gen(*this, reader, exposed_ino, desc.slot_generation);
  if (!exp_res) return PS::failure(exp_res.error());
  return exp_res.value() == handle_generation ? PS::success() : err_st(PE::stale_epoch, ESTALE, "stale handle across reuse");
}

PR<OverlayCopyUpEntry> OverlayDirManager::ensure_copy_up(
    const KvReader& reader, const OverlaySnapshotResolver& resolver, InodeId exposed_ino,
    std::uint64_t seq, const AllocCanonicalFn& alloc_canonical, KvWriteBatch& batch) const {
  auto ctx = resolve_active_overlay(*this, reader, exposed_ino);
  if (!ctx) return PR<OverlayCopyUpEntry>::failure(ctx.error());
  const auto& [parts, desc] = ctx.value();
  const KvBytes ck = copy_up_key(desc.slot_id, desc.slot_generation, parts.lower_identity);
  auto existing = reader.get(CfId::cf_overlays, ck);
  if (!existing) return PR<OverlayCopyUpEntry>::failure(existing.error());
  if (existing.value().has_value()) return decode_copy_up(*existing.value());

  auto lower_rec = resolver.getattr_at_snapshot(desc.base_snapshot_id, desc.base_snapshot_seq, parts.lower_identity, reader);
  if (!lower_rec) return PR<OverlayCopyUpEntry>::failure(lower_rec.error());
  auto next_gen_res = next_exposed_gen(*this, reader, exposed_ino, desc.slot_generation);
  if (!next_gen_res) return PR<OverlayCopyUpEntry>::failure(next_gen_res.error());
  const std::uint64_t next_gen = next_gen_res.value();
  auto backing_alloc = alloc_canonical(batch);
  if (!backing_alloc) return PR<OverlayCopyUpEntry>::failure(backing_alloc.error());
  const auto [backing_ino, backing_gen] = backing_alloc.value();
  InodeRecordV2 copied = lower_rec.value();
  copied.ino = backing_ino; copied.inode_gen = backing_gen; copied.changed_seq = seq;
  batch.put(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(backing_ino),
            UnifiedMetadataStateMachine::encode_inode(copied));
  KvBytes eg_val, br_val;
  append_le64(eg_val, next_gen);
  batch.put(CfId::cf_inodes, exposed_gen_key(exposed_ino), eg_val);
  OverlayCopyUpEntry cu{exposed_ino, next_gen, backing_ino, backing_gen, OverlayCopyState::copied_up};
  batch.put(CfId::cf_overlays, ck, encode_copy_up(cu));
  append_le32(br_val, desc.slot_id); append_le64(br_val, desc.slot_generation);
  append_le64(br_val, parts.lower_identity); append_le64(br_val, exposed_ino);
  batch.put(CfId::cf_overlays, backref_key(backing_ino), br_val);
  return PR<OverlayCopyUpEntry>::success(cu);
}

PR<OverlayCopyUpEntry> OverlayDirManager::hardlink_entry(
    const KvReader& reader, const OverlaySnapshotResolver& resolver, InodeId target_exposed_ino,
    InodeId new_parent_exposed_ino, std::string_view new_name, std::uint64_t seq,
    const AllocCanonicalFn& alloc_canonical, KvWriteBatch& batch) const {
  auto t_parts = platform::cluster::decode_overlay_exposed_inode(target_exposed_ino);
  auto p_parts = platform::cluster::decode_overlay_exposed_inode(new_parent_exposed_ino);
  if (!t_parts || !p_parts || t_parts.value().slot != p_parts.value().slot) {
    return err_res<OverlayCopyUpEntry>(PE::invalid_argument, EXDEV, "cross-overlay hardlink forbidden");
  }
  auto t_attr = getattr(reader, resolver, target_exposed_ino);
  if (!t_attr) return PR<OverlayCopyUpEntry>::failure(t_attr.error());
  if (t_attr.value().kind == InodeKindV2::directory) return err_res<OverlayCopyUpEntry>(PE::permission_denied, EPERM, "dir hardlink");
  auto cu_res = ensure_copy_up(reader, resolver, target_exposed_ino, seq, alloc_canonical, batch);
  if (!cu_res) return cu_res;
  const auto cu = cu_res.value();
  auto desc = get_descriptor(reader, t_parts.value().slot).value();
  if (auto b_raw = reader.get(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(cu.backing_ino));
      b_raw && b_raw.value().has_value()) {
    if (auto rec = UnifiedMetadataStateMachine::decode_inode(*b_raw.value())) {
      auto r = std::move(rec).value();
      if (r.nlink == std::numeric_limits<std::uint64_t>::max()) return err_res<OverlayCopyUpEntry>(PE::conflict, EMLINK, "nlink overflow");
      ++r.nlink; ++r.attribute_generation; r.changed_seq = seq;
      batch.put(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(cu.backing_ino),
                UnifiedMetadataStateMachine::encode_inode(r));
    }
  } else if (auto lr = resolver.getattr_at_snapshot(
                 desc.base_snapshot_id, desc.base_snapshot_seq, t_parts.value().lower_identity, reader)) {
    auto r = std::move(lr).value();
    if (r.nlink == std::numeric_limits<std::uint64_t>::max()) return err_res<OverlayCopyUpEntry>(PE::conflict, EMLINK, "nlink overflow");
    r.ino = cu.backing_ino; r.inode_gen = cu.backing_gen; ++r.nlink; ++r.attribute_generation; r.changed_seq = seq;
    batch.put(CfId::cf_inodes, UnifiedMetadataStateMachine::inode_key(cu.backing_ino),
              UnifiedMetadataStateMachine::encode_inode(r));
  }
  OverlayDirDelta delta{OverlayDeltaOp::create, cu.exposed_ino, cu.backing_ino, 0, desc.resolver_kind, 0, {}};
  batch.put(CfId::cf_overlays,
            delta_key(desc.slot_id, desc.slot_generation, p_parts.value().lower_identity, new_name), encode_delta(delta));
  return PR<OverlayCopyUpEntry>::success(cu);
}

PS OverlayDirManager::rename_lower_dir(
    const KvReader& reader, const OverlaySnapshotResolver& resolver,
    InodeId old_parent_exposed_ino, std::string_view old_name,
    InodeId new_parent_exposed_ino, std::string_view new_name, std::uint64_t, KvWriteBatch& batch) const {
  auto ctx = resolve_active_overlay(*this, reader, old_parent_exposed_ino);
  auto np_parts = platform::cluster::decode_overlay_exposed_inode(new_parent_exposed_ino);
  if (!ctx) return PS::failure(ctx.error());
  const auto& [op_parts, desc] = ctx.value();
  if (!np_parts || op_parts.slot != np_parts.value().slot) {
    return err_st(PE::invalid_argument, EXDEV, "cross-overlay rename forbidden");
  }
  if (!resolver.is_snapshot_alive(desc.base_snapshot_id, reader)) return err_st(PE::stale_epoch, ESTALE, "snapshot gone");
  const KvBytes old_dk = delta_key(desc.slot_id, desc.slot_generation, op_parts.lower_identity, old_name);
  auto old_d_raw = reader.get(CfId::cf_overlays, old_dk);
  if (!old_d_raw) return PS::failure(old_d_raw.error());
  std::uint64_t target_lower_id = 0; std::uint8_t prev_depth = 0; InodeId child_exposed_ino = 0;
  if (old_d_raw.value().has_value()) {
    auto od = decode_delta(*old_d_raw.value());
    if (!od) return PS::failure(od.error());
    if (od.value().op == OverlayDeltaOp::whiteout) return err_st(PE::not_found, ENOENT, "whited out");
    child_exposed_ino = od.value().child_exposed_ino; target_lower_id = od.value().redirect_lower_id; prev_depth = od.value().depth;
  } else {
    auto lr = resolver.lookup_at_snapshot(desc.base_snapshot_id, desc.base_snapshot_seq, op_parts.lower_identity, old_name, reader);
    if (!lr) return PS::failure(lr.error());
    target_lower_id = lr.value();
    auto enc = platform::cluster::encode_overlay_exposed_inode(desc.slot_id, target_lower_id);
    if (!enc) return err_st(PE::invalid_argument, EINVAL, enc.error().message);
    child_exposed_ino = enc.value();
  }
  auto t_attr = getattr(reader, resolver, child_exposed_ino);
  if (!t_attr) return PS::failure(t_attr.error());
  if (t_attr.value().kind != InodeKindV2::directory) return err_st(PE::invalid_argument, ENOTDIR, "not dir");
  if (auto dst = lookup(reader, resolver, new_parent_exposed_ino, new_name)) {
    if (dst.value() == child_exposed_ino) return PS::success();
    auto da = getattr(reader, resolver, dst.value());
    if (!da || da.value().kind != InodeKindV2::directory) return err_st(PE::invalid_argument, ENOTDIR, "not dir");
    if (auto dr = readdir(reader, resolver, dst.value()); dr && !dr.value().empty()) return err_st(PE::conflict, ENOTEMPTY, "dir not empty");
  }
  std::map<std::uint64_t, std::uint64_t> redirect_parent;
  KvBytes dpfx; append_u8(dpfx, kTagOverlayDelta); append_be32(dpfx, desc.slot_id); append_be64(dpfx, desc.slot_generation);
  (void)reader.scan_prefix(CfId::cf_overlays, dpfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
    std::size_t ko = 13; std::uint64_t p_id = 0;
    if (k.size() > 21 && read_be64(k, ko, p_id))
      if (auto d = decode_delta(v); d && d.value().op == OverlayDeltaOp::redirect && d.value().redirect_lower_id != 0)
        redirect_parent[d.value().redirect_lower_id] = p_id;
    return true;
  });
  const auto root_parts = platform::cluster::decode_overlay_exposed_inode(desc.overlay_root_ino);
  const std::uint64_t root_lower_id = root_parts ? root_parts.value().lower_identity : 0;
  std::set<std::uint64_t> seen;
  for (std::uint64_t cur = np_parts.value().lower_identity; cur != 0;) {
    if (cur == target_lower_id) return err_st(PE::invalid_argument, EINVAL, "cycle");
    if (cur == root_lower_id || !seen.insert(cur).second) break;
    auto it = redirect_parent.find(cur);
    cur = (it != redirect_parent.end()) ? it->second : lower_parent_at_seq(reader, desc, cur);
  }
  const std::uint8_t next_depth = static_cast<std::uint8_t>(prev_depth + 1U);
  OverlayDirDelta rd{OverlayDeltaOp::redirect, child_exposed_ino, 0, target_lower_id, desc.resolver_kind, next_depth, {}};
  if (next_depth >= kOverlayMaxRedirectDepth) {
    KvBytes collapsed, spfx;
    append_u8(spfx, kTagOverlayDelta); append_be32(spfx, desc.slot_id); append_be64(spfx, desc.slot_generation);
    auto st = reader.scan_prefix(CfId::cf_overlays, spfx, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
      append_le32(collapsed, static_cast<std::uint32_t>(k.size())); append_raw(collapsed, k);
      append_le32(collapsed, static_cast<std::uint32_t>(v.size())); append_raw(collapsed, v);
      return collapsed.size() <= kOverlayCollapseMaxBytes;
    });
    if (!st) return st;
    if (collapsed.size() > kOverlayCollapseMaxBytes) return err_st(PE::conflict, ELOOP, "overlay collapse > 512 KiB");
    rd.depth = 1; rd.collapsed_delta = std::move(collapsed);
  }
  OverlayDirDelta whiteout{OverlayDeltaOp::whiteout, 0, 0, 0, desc.resolver_kind, 0, {}};
  batch.put(CfId::cf_overlays, old_dk, encode_delta(whiteout));
  batch.put(CfId::cf_overlays, delta_key(desc.slot_id, desc.slot_generation, np_parts.value().lower_identity, new_name), encode_delta(rd));
  return PS::success();
}

}  // namespace harnessfs::namespace_core
