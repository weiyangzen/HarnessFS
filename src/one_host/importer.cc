#include <harnessfs/one_host/importer.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <sys/stat.h>

namespace harnessfs::one_host {
namespace {
bool all_zero_uuid(const platform::ports::Uuid& id) noexcept { return std::all_of(id.begin(), id.end(), [](format::Byte b) { return b == 0; }); }
format::Digest256 derive_id(std::string_view dom, std::uint64_t a, std::uint64_t b, std::span<const format::Byte> c = {}) { platform::crypto::Blake3Hasher h; h.update(dom); h.update_le64(a); h.update_le64(b); h.update(c); return h.finalize(); }
void put_le32(format::Bytes& out, std::uint32_t v) { for (unsigned i = 0; i != 4; ++i) out.push_back(static_cast<format::Byte>(v >> (i * 8U))); }
void put_le64(format::Bytes& out, std::uint64_t v) { for (unsigned i = 0; i != 8; ++i) out.push_back(static_cast<format::Byte>(v >> (i * 8U))); }
void put_str(format::Bytes& out, std::string_view s) { put_le32(out, static_cast<std::uint32_t>(s.size())); out.insert(out.end(), reinterpret_cast<const format::Byte*>(s.data()), reinterpret_cast<const format::Byte*>(s.data() + s.size())); }
format::Bytes encode_create_body(const V01FileEntry& e) {
  format::Bytes b; put_le64(b, e.inode_number); put_le64(b, e.parent_inode); put_le32(b, e.mode); put_le32(b, e.uid); put_le32(b, e.gid);
  put_le64(b, static_cast<std::uint64_t>(e.atime_ns)); put_le64(b, static_cast<std::uint64_t>(e.mtime_ns)); put_le64(b, static_cast<std::uint64_t>(e.ctime_ns));
  put_str(b, e.name); put_le32(b, static_cast<std::uint32_t>(e.xattrs.size()));
  for (const auto& [k, v] : e.xattrs) { put_str(b, k); put_le32(b, static_cast<std::uint32_t>(v.size())); b.insert(b.end(), v.begin(), v.end()); } return b;
}
format::Bytes encode_link_body(std::uint64_t ino, std::uint64_t p, std::string_view n) { format::Bytes b; put_le64(b, ino); put_le64(b, p); put_str(b, n); return b; }
format::Digest256 compute_plan_hash(const V01Snapshot& snap, const MigrationPlan& p) {
  platform::crypto::Blake3Hasher h; h.update(std::string_view("HFS-MIGRATE-V01-V2\0", 19));
  h.update_le32(static_cast<std::uint32_t>(snap.cluster_id.size())); h.update(snap.cluster_id); h.update_le32(static_cast<std::uint32_t>(snap.phase));
  h.update_le64(snap.sequence); h.update_le64(snap.next_inode); h.update_le64(p.inode_count); h.update_le64(p.directory_count);
  h.update_le64(p.regular_file_count); h.update_le64(p.symlink_count); h.update_le64(p.hardlink_count); h.update_le64(p.xattr_count); h.update_le64(p.total_payload_bytes);
  for (const auto& e : snap.entries) {
    h.update_le64(e.inode_number); h.update_le64(e.parent_inode); h.update_le32(static_cast<std::uint32_t>(e.name.size())); h.update(e.name);
    h.update_le64(e.generation); h.update_le64(e.data_generation); h.update_le64(e.size); h.update_le32(e.mode); h.update_le32(e.uid); h.update_le32(e.gid); h.update_le32(e.links);
    h.update_le64(static_cast<std::uint64_t>(e.atime_ns)); h.update_le64(static_cast<std::uint64_t>(e.mtime_ns)); h.update_le64(static_cast<std::uint64_t>(e.ctime_ns));
    h.update(platform::crypto::blake3_256(e.data)); h.update_le64(e.xattrs.size());
    for (const auto& [xn, xv] : e.xattrs) { h.update_le32(static_cast<std::uint32_t>(xn.size())); h.update(xn); h.update(platform::crypto::blake3_256(xv)); }
    h.update_le64(e.aliases.size()); for (const auto& [ap, an] : e.aliases) { h.update_le64(ap); h.update_le32(static_cast<std::uint32_t>(an.size())); h.update(an); }
  }
  return h.finalize();
}
}  // namespace

MigrateResult<bool> probe_legacy_v01_device(const std::filesystem::path& device) {
  auto probe = probe_legacy_v01_format(device);
  if (!probe) {
    MigrateErrc code = MigrateErrc::io_error;
    if (probe.error().code == Errc::not_found) code = MigrateErrc::not_found; else if (probe.error().code == Errc::invalid_argument) code = MigrateErrc::invalid_argument;
    return MigrateResult<bool>::failure(code, probe.error().detail, 0, probe.error().system_error);
  }
  if (probe.value().detected) return MigrateResult<bool>::failure(MigrateErrc::legacy_v01_one_host_format_detected, "legacy_v01_one_host_format_detected at offset " + std::to_string(probe.value().offset), probe.value().offset);
  return MigrateResult<bool>::success(true);
}

MigrateResult<MigrationPlan> plan_migrate_v01_to_v2(const std::filesystem::path& device, std::string_view expected_cluster_id) {
  auto snap_res = read_v01_snapshot(device, expected_cluster_id);
  if (!snap_res) return MigrateResult<MigrationPlan>::failure(snap_res.error().code, snap_res.error().detail, snap_res.error().offset, snap_res.error().system_error);
  const auto& snap = snap_res.value();
  MigrationPlan plan{device, snap.cluster_id, snap.sequence, snap.phase, snap.next_inode, snap.entries.size(), 0, 0, 0, 0, 0, 0, {}};
  for (const auto& e : snap.entries) {
    if (S_ISDIR(e.mode)) ++plan.directory_count; else if (S_ISREG(e.mode)) ++plan.regular_file_count; else if (S_ISLNK(e.mode)) ++plan.symlink_count;
    plan.hardlink_count += e.aliases.size(); plan.xattr_count += e.xattrs.size(); plan.total_payload_bytes += e.data.size();
  }
  plan.plan_hash = compute_plan_hash(snap, plan); return MigrateResult<MigrationPlan>::success(std::move(plan));
}

MigrateResult<MigrationReport> apply_migrate_v01_to_v2(const MigrationPlan& plan, const MigrationTargetPorts& ports) {
  if (all_zero_uuid(ports.cluster_uuid) || ports.layout_epoch == 0 || ports.storage_targets.empty() || !ports.metadata || !ports.raft)
    return MigrateResult<MigrationReport>::failure(MigrateErrc::invalid_argument, "incomplete MigrationTargetPorts");
  for (const auto* st : ports.storage_targets) if (!st) return MigrateResult<MigrationReport>::failure(MigrateErrc::invalid_argument, "null StorageTargetPort");
  auto replan = plan_migrate_v01_to_v2(plan.device, plan.cluster_id);
  if (!replan) return MigrateResult<MigrationReport>::failure(replan.error().code, replan.error().detail, replan.error().offset, replan.error().system_error);
  if (replan.value() != plan) return MigrateResult<MigrationReport>::failure(MigrateErrc::plan_mismatch, "migration plan mismatch");
  auto snap_res = read_v01_snapshot(plan.device, plan.cluster_id);
  if (!snap_res) return MigrateResult<MigrationReport>::failure(snap_res.error().code, snap_res.error().detail, snap_res.error().offset, snap_res.error().system_error);
  const auto& snap = snap_res.value();
  std::map<std::uint64_t, std::size_t> by_ino;
  for (std::size_t i = 0; i != snap.entries.size(); ++i) if (!by_ino.emplace(snap.entries[i].inode_number, i).second) return MigrateResult<MigrationReport>::failure(MigrateErrc::corrupt, "duplicate inode");
  std::vector<std::vector<std::size_t>> children(snap.entries.size()); std::vector<std::size_t> indeg(snap.entries.size(), 0), order; std::set<std::pair<std::uint64_t, std::size_t>> ready;
  for (std::size_t i = 0; i != snap.entries.size(); ++i) {
    const auto p = snap.entries[i].parent_inode;
    if (p != 1 && p != 0) {
      auto pit = by_ino.find(p); if (pit == by_ino.end()) return MigrateResult<MigrationReport>::failure(MigrateErrc::corrupt, "missing parent directory");
      children[pit->second].push_back(i); indeg[i] = 1;
    } else ready.emplace(snap.entries[i].inode_number, i);
  }
  order.reserve(snap.entries.size());
  while (!ready.empty()) {
    const auto it = ready.begin(); const std::size_t idx = it->second; ready.erase(it); order.push_back(idx);
    for (const std::size_t ch : children[idx]) if (--indeg[ch] == 0) ready.emplace(snap.entries[ch].inode_number, ch);
  }
  if (order.size() != snap.entries.size()) return MigrateResult<MigrationReport>::failure(MigrateErrc::corrupt, "directory cycle in snapshot");
  std::vector<format::Bytes> create_bodies; create_bodies.reserve(order.size());
  for (const std::size_t idx : order) {
    auto body = encode_create_body(snap.entries[idx]);
    if (body.size() > format::kMaximumRaftCommandBody) return MigrateResult<MigrationReport>::failure(MigrateErrc::resource_limit, "create Raft command body exceeds kMaximumRaftCommandBody");
    create_bodies.push_back(std::move(body));
  }
  MigrationReport report; report.plan = plan; std::uint64_t req_seq = 1;
  auto propose_apply = [&](format::RaftCommandKindV2 kind, format::Bytes body) -> MigrateResult<bool> {
    format::RaftCommandV2 cmd{{2, 0}, ports.cluster_uuid, ports.cluster_uuid, 1, req_seq++, static_cast<std::uint16_t>(kind), ports.committed_features, std::move(body)};
    auto pr = ports.raft->propose({ports.scope, ports.cluster_uuid, 1, cmd.request_sequence, cmd.opcode, ports.committed_features, cmd.body});
    if (!pr) return MigrateResult<bool>::failure(MigrateErrc::target_error, pr.error().message);
    auto ar = ports.metadata->apply_committed({ports.scope, pr.value().committed_index, pr.value().term, cmd});
    if (!ar) return MigrateResult<bool>::failure(MigrateErrc::target_error, ar.error().message);
    report.final_state_digest = ar.value().state_digest; ++report.committed_raft_entries;
    return MigrateResult<bool>::success(true);
  };
  for (std::size_t oi = 0; oi != order.size(); ++oi) {
    const auto& entry = snap.entries[order[oi]];
    if (auto cr = propose_apply(format::RaftCommandKindV2::create, std::move(create_bodies[oi])); !cr) return MigrateResult<MigrationReport>::failure(cr.error().code, cr.error().detail);
    format::ManifestBlockV2 mb{{2, 0}, format::ManifestBlockKindV2::leaf, 0, derive_id({"HFS-MIG-INODE\0", 14}, entry.inode_number, entry.data_generation), 0, entry.size, {}, {}};
    format::Digest256 manifest_root{};
    if ((S_ISREG(entry.mode) || S_ISLNK(entry.mode)) && !entry.data.empty()) {
      for (std::size_t offset = 0, extent_idx = 0; offset < entry.data.size(); ++extent_idx) {
        const std::size_t len = std::min<std::size_t>(format::kMaximumLogicalRecord, entry.data.size() - offset);
        const std::span<const format::Byte> chunk(entry.data.data() + offset, len);
        const auto cid = derive_id({"HFS-MIG-CONTENT\0", 16}, entry.inode_number, extent_idx, chunk);
        const auto cdig = platform::crypto::blake3_256(chunk);
        std::vector<platform::ports::SealedShardInfo> sealed_shards;
        for (std::size_t r = 0; r != 2; ++r) {
          auto* target = ports.storage_targets[r % ports.storage_targets.size()];
          platform::ports::Uuid nu = ports.cluster_uuid, du = ports.cluster_uuid; nu[0] ^= static_cast<format::Byte>(r + 1); du[1] ^= static_cast<format::Byte>(r + 1);
          format::PersistentHeaderV2 hdr{format::kPersistentV2Version, ports.cluster_uuid, cid, entry.data_generation, extent_idx,
              ports.layout_epoch, 1, 1, static_cast<std::uint8_t>(r), format::Codec::rep2, static_cast<std::uint32_t>(len), static_cast<std::uint32_t>(len), cdig, ports.committed_features};
          platform::ports::StageShardRequest sreq{ports.cluster_uuid, {cid, entry.data_generation, extent_idx, static_cast<std::uint8_t>(r)}, {nu, du}, hdr, chunk, ports.layout_epoch};
          if (auto st = target->stage_shard(sreq); !st.ok()) return MigrateResult<MigrationReport>::failure(MigrateErrc::target_error, st.error().message);
          auto sealed = target->seal_shard(sreq); if (!sealed) return MigrateResult<MigrationReport>::failure(MigrateErrc::target_error, sealed.error().message);
          const auto auth_st = ports.auth ? ports.auth->verify_receipt_v2(sealed.value().receipt_v2) : target->verify_receipt(sealed.value().receipt_v2);
          if (!auth_st.ok()) return MigrateResult<MigrationReport>::failure(MigrateErrc::unauthenticated, auth_st.error().message);
          sealed_shards.push_back(std::move(sealed).value()); ++report.sealed_shards;
        }
        platform::ports::LocatorRecord loc{{cid, entry.data_generation, extent_idx, 0}, ports.layout_epoch, std::move(sealed_shards)};
        std::set<platform::ports::StorageTargetPort*> pub_done;
        for (auto* st : ports.storage_targets) if (pub_done.insert(st).second) { if (auto pst = st->publish_locator(loc); !pst.ok()) return MigrateResult<MigrationReport>::failure(MigrateErrc::target_error, pst.error().message); }
        mb.extents.push_back({cid, entry.data_generation, offset, len, cdig}); offset += len; ++report.imported_extents;
      }
      auto enc_mb = format::encode_manifest_block_v2(mb); if (!enc_mb) return MigrateResult<MigrationReport>::failure(MigrateErrc::corrupt, "failed to encode ManifestBlockV2");
      manifest_root = platform::crypto::blake3_256(enc_mb.value());
      if (auto pm = propose_apply(format::RaftCommandKindV2::publish_manifest, std::move(enc_mb).value()); !pm) return MigrateResult<MigrationReport>::failure(pm.error().code, pm.error().detail);
      report.manifest_blocks.push_back(std::move(mb));
    }
    format::VersionRecordV2 vr{{2, 0}, ports.cluster_uuid, entry.inode_number, entry.generation, entry.data_generation, {}, {},
        manifest_root, entry.size, platform::crypto::blake3_256(entry.data), std::max<std::uint64_t>(1, snap.sequence),
        entry.ctime_ns > 0 ? static_cast<std::uint64_t>(entry.ctime_ns) : 1ULL, entry.uid, entry.gid, entry.mode, 0, {}};
    auto vr_bytes = format::encode_version_record_v2(vr); if (!vr_bytes) return MigrateResult<MigrationReport>::failure(MigrateErrc::corrupt, "failed to encode VersionRecordV2");
    report.version_records.push_back(std::move(vr));
    if (auto cv = propose_apply(format::RaftCommandKindV2::commit_version, std::move(vr_bytes).value()); !cv) return MigrateResult<MigrationReport>::failure(cv.error().code, cv.error().detail);
    ++report.imported_inodes;
  }
  for (const std::size_t idx : order) {
    const auto& entry = snap.entries[idx];
    for (const auto& [ap, an] : entry.aliases) { if (auto lk = propose_apply(format::RaftCommandKindV2::link, encode_link_body(entry.inode_number, ap, an)); !lk) return MigrateResult<MigrationReport>::failure(lk.error().code, lk.error().detail); }
  }
  if (auto rle = ports.metadata->register_locator_epoch(ports.layout_epoch); !rle.ok()) return MigrateResult<MigrationReport>::failure(MigrateErrc::target_error, rle.error().message);
  return MigrateResult<MigrationReport>::success(std::move(report));
}
}  // namespace harnessfs::one_host
