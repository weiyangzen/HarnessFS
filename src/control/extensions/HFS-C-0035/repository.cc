#include <harnessfs/backup/control_extension.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <map>
#include <set>

namespace harnessfs::backup::control_ext {
namespace {

template <std::size_t Size>
bool zero_arr(const std::array<std::uint8_t, Size>& v) noexcept {
  return std::all_of(v.begin(), v.end(), [](std::uint8_t b) { return b == 0; });
}

inventory::Uuid meta_uuid(std::uint8_t tag, std::uint8_t idx) {
  inventory::Uuid out{};
  out[0] = 0x48; out[1] = 0x46; out[2] = tag; out[3] = idx;
  for (std::size_t i = 4; i != out.size(); ++i) {
    out[i] = static_cast<std::uint8_t>((tag * 31U) ^ (idx * 17U) ^ i);
  }
  return out;
}

exporter::ReachableObject inline_meta_obj(
    const inventory::Uuid& cluster, inventory::LogicalObjectId id,
    std::uint64_t epoch, const inventory::Bytes& payload,
    std::vector<inventory::LogicalObjectId> refs) {
  const auto cdig = inventory::digest(payload);
  exporter::RecordExpectation exp{
      cluster, {id.object_id, id.generation, id.extent_index}, epoch,
      {platform::ports::CodecFamily::rep2, 1, 1, {}, {}},
      static_cast<std::uint32_t>(payload.size()), cdig, {}};
  std::vector<std::optional<exporter::Candidate>> cands;
  for (std::uint8_t s = 0; s != 2; ++s) {
    const auto nu = meta_uuid(0x10, s), du = meta_uuid(0x20, s);
    exp.shards.push_back({s, nu, du, exp.logical_length, cdig});
    format::DurableReceipt r{};
    r.cluster_uuid = cluster; r.object_id = id.object_id;
    r.data_generation = id.generation; r.extent_index = id.extent_index;
    r.layout_epoch = epoch; r.storage_node_uuid = nu; r.device_uuid = du;
    r.shard_index = s; r.k = 1; r.m = 1;
    r.payload_length = exp.logical_length; r.payload_blake3 = cdig;
    r.seal_sequence = id.generation;
    cands.push_back(exporter::Candidate{r, payload, std::nullopt, std::nullopt});
  }
  return {id, std::move(exp), std::move(cands), std::move(refs)};
}

}  // namespace

PortBackupSource::PortBackupSource(
    const platform::ports::RaftLogPort& raft_port,
    const platform::ports::MetadataStateMachinePort& metadata_port,
    const platform::ports::StorageTargetPort& storage_port,
    const platform::ports::ErasureCodecPort& codec_port,
    PortBackupSnapshotDescriptor descriptor,
    const platform::ports::CapabilityAuthPort* auth_port,
    platform::ports::MetricsAndBudgetPort* budget_port)
    : raft_port_(raft_port), metadata_port_(metadata_port),
      storage_port_(storage_port), codec_port_(codec_port),
      descriptor_(std::move(descriptor)), auth_port_(auth_port),
      budget_port_(budget_port) {
  (void)codec_port_;
  (void)auth_port_;
}

exporter::Result<exporter::PinnedBackup> PortBackupSource::pin(
    std::uint64_t expected_seq) {
  if (expected_seq == 0) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_argument);
  if (!raft_port_.verify_read_barrier(descriptor_.scope, descriptor_.now_boottime_ns).ok()) {
    return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::source_unavailable, 0, "read barrier failed");
  }
  auto prog = raft_port_.current_progress(descriptor_.scope);
  if (!prog || prog.value().last_applied < expected_seq ||
      descriptor_.state.boundary.namespace_sequence != expected_seq) {
    return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::boundary_mismatch);
  }

  std::optional<platform::ports::BudgetGrant> lease;
  if (budget_port_ != nullptr) {
    const auto fg = budget_port_->metrics().foreground_latency();
    auto g = budget_port_->scheduler_budget().try_acquire_budget(
        {platform::ports::BackgroundTier::cleaner_gc, 65536, 1, fg.p99_nanoseconds});
    if (!g) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::source_unavailable);
    lease = g.value();
  }
  struct Guard {
    platform::ports::MetricsAndBudgetPort* p;
    std::optional<platform::ports::BudgetGrant> l;
    ~Guard() { if (p && l) (void)p->scheduler_budget().release_budget(l->lease_id); }
  } guard{budget_port_, lease};

  std::vector<Digest256> pending;
  for (const auto& ino : descriptor_.inodes) if (ino.manifest_root) pending.push_back(*ino.manifest_root);
  if (descriptor_.version_history) {
    for (const auto& rec : descriptor_.version_history->records) {
      if (!zero_arr(rec.manifest_root)) pending.push_back(rec.manifest_root);
    }
  }
  std::map<Digest256, platform::ports::ManifestBlockLookup> blocks;
  while (!pending.empty()) {
    const auto bid = pending.back(); pending.pop_back();
    if (blocks.contains(bid)) continue;
    auto ld = metadata_port_.read_manifest_block(bid, 0);
    if (!ld) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::source_unavailable, 0, ld.error().message);
    for (const auto& ch : ld.value().block.children) pending.push_back(ch.object_id);
    blocks.emplace(bid, std::move(ld).value());
  }

  exporter::PinnedBackup out;
  out.state = descriptor_.state;
  const std::uint64_t epoch = descriptor_.state.boundary.membership_epoch;
  std::map<std::pair<Digest256, std::uint64_t>, inventory::LogicalObjectId> cids;

  for (const auto& [bid, lk] : blocks) {
    (void)bid;
    if (lk.block.kind != format::ManifestBlockKindV2::leaf) continue;
    for (const auto& ext : lk.block.extents) {
      const auto kp = std::make_pair(ext.content_id, ext.object_generation);
      if (cids.contains(kp)) continue;
      const inventory::LogicalObjectId cid{inventory::ObjectKind::content, ext.content_id, ext.object_generation, 0};
      auto loc = storage_port_.lookup_locator({ext.content_id, ext.object_generation, 0, 0});
      if (!loc) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::source_unavailable);
      const auto nshards = static_cast<std::size_t>(descriptor_.extent_geometry.k) + descriptor_.extent_geometry.m;
      if (loc.value().sealed_shards.size() != nshards) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_record);

      exporter::RecordExpectation exp{
          descriptor_.state.cluster_uuid, {ext.content_id, ext.object_generation, 0},
          loc.value().layout_epoch, descriptor_.extent_geometry,
          static_cast<std::uint32_t>(ext.logical_length), ext.content_root, {}};
      std::vector<std::optional<exporter::Candidate>> cands(nshards);
      for (const auto& sl : loc.value().sealed_shards) {
        const auto sidx = sl.receipt_v2.shard_index;
        if (sidx >= nshards) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_record);
        exp.shards.push_back({sidx, sl.location.node_uuid, sl.location.device_uuid,
                              sl.receipt_v2.payload_length, sl.receipt_v2.payload_blake3});
        auto rd = storage_port_.read_shard({{ext.content_id, ext.object_generation, 0, sidx}, loc.value().layout_epoch, true});
        if (rd) {
          format::DurableReceipt r1{sl.receipt_v2.version, sl.receipt_v2.cluster_uuid, sl.receipt_v2.object_id,
              sl.receipt_v2.data_generation, sl.receipt_v2.extent_index, sl.receipt_v2.layout_epoch,
              sl.receipt_v2.storage_node_uuid, sl.receipt_v2.device_uuid, sidx, sl.receipt_v2.k,
              sl.receipt_v2.m, sl.receipt_v2.payload_length, sl.receipt_v2.payload_blake3, sl.receipt_v2.seal_sequence};
          cands[sidx] = exporter::Candidate{r1, std::move(rd.value().payload), sl.receipt_v2, std::nullopt};
        }
      }
      std::sort(exp.shards.begin(), exp.shards.end(), [](const auto& a, const auto& b) { return a.shard_index < b.shard_index; });
      out.reachable_objects.push_back({cid, std::move(exp), std::move(cands), {}});
      cids.emplace(kp, cid);
    }
  }

  std::map<Digest256, inventory::LogicalObjectId> mids;
  for (const auto& [bid, lk] : blocks) {
    mids.emplace(bid, inventory::LogicalObjectId{inventory::ObjectKind::manifest_block, bid, lk.generation ? lk.generation : 1, 0});
  }
  for (const auto& [bid, lk] : blocks) {
    auto enc = format::encode_manifest_block_v2(lk.block);
    if (!enc) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_record);
    std::vector<inventory::LogicalObjectId> refs;
    if (lk.block.kind == format::ManifestBlockKindV2::branch) {
      for (const auto& ch : lk.block.children) refs.push_back(mids.at(ch.object_id));
    } else {
      for (const auto& ext : lk.block.extents) refs.push_back(cids.at({ext.content_id, ext.object_generation}));
    }
    out.reachable_objects.push_back(inline_meta_obj(descriptor_.state.cluster_uuid, mids.at(bid), epoch, enc.value(), std::move(refs)));
  }

  inventory::NamespaceMetadataV2 ns{descriptor_.state.cluster_uuid, expected_seq, descriptor_.inodes};
  std::sort(ns.inodes.begin(), ns.inodes.end(), [](const auto& a, const auto& b) { return a.ino < b.ino; });
  auto ns_b = inventory::encode_namespace_metadata_v2(ns);
  if (!ns_b) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_record);
  const inventory::LogicalObjectId ns_id{inventory::ObjectKind::namespace_metadata, descriptor_.namespace_object_id, expected_seq, 0};
  std::set<inventory::LogicalObjectId> ns_rset;
  for (const auto& ino : ns.inodes) if (ino.manifest_root) ns_rset.insert(mids.at(*ino.manifest_root));
  out.reachable_objects.push_back(inline_meta_obj(
      descriptor_.state.cluster_uuid, ns_id, epoch, ns_b.value(), {ns_rset.begin(), ns_rset.end()}));

  std::optional<inventory::LogicalObjectId> vc_id;
  if (descriptor_.version_history && descriptor_.version_catalog_object_id) {
    auto vc_b = format::encode_version_history_v2(*descriptor_.version_history);
    if (!vc_b) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_record);
    vc_id = inventory::LogicalObjectId{inventory::ObjectKind::version_catalog, *descriptor_.version_catalog_object_id, expected_seq, 0};
    std::set<inventory::LogicalObjectId> vc_rset;
    for (const auto& rec : descriptor_.version_history->records) if (!zero_arr(rec.manifest_root)) vc_rset.insert(mids.at(rec.manifest_root));
    out.reachable_objects.push_back(inline_meta_obj(
        descriptor_.state.cluster_uuid, *vc_id, epoch, vc_b.value(), {vc_rset.begin(), vc_rset.end()}));
  }

  std::vector<inventory::LogicalObjectId> ckpt_refs;
  if (descriptor_.state.boundary.raft_tail_first != 0) {
    if (!descriptor_.raft_tail || !descriptor_.raft_tail_object_id) {
      return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_boundary);
    }
    auto tb = inventory::encode_raft_tail_v2(*descriptor_.raft_tail);
    if (!tb) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_record);
    const inventory::LogicalObjectId tid{inventory::ObjectKind::raft_tail, *descriptor_.raft_tail_object_id,
        descriptor_.state.boundary.raft_tail_first, descriptor_.state.boundary.raft_tail_last};
    std::vector<inventory::LogicalObjectId> trefs{ns_id};
    if (vc_id) trefs.push_back(*vc_id);
    out.reachable_objects.push_back(inline_meta_obj(descriptor_.state.cluster_uuid, tid, epoch, tb.value(), std::move(trefs)));
    ckpt_refs.push_back(tid);
  } else {
    ckpt_refs.push_back(ns_id);
    if (vc_id) ckpt_refs.push_back(*vc_id);
  }

  inventory::MetadataCheckpointV2 ckpt{
      descriptor_.state.cluster_uuid, descriptor_.state.boundary.checkpoint_index,
      descriptor_.state.boundary.checkpoint_term, expected_seq, epoch, descriptor_.namespace_object_id,
      vc_id ? descriptor_.version_catalog_object_id : std::nullopt, inventory::digest(ns_b.value())};
  auto cb = inventory::encode_metadata_checkpoint_v2(ckpt);
  if (!cb) return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::invalid_record);
  const inventory::LogicalObjectId cid{inventory::ObjectKind::metadata_checkpoint, descriptor_.checkpoint_object_id,
      descriptor_.state.boundary.checkpoint_index, descriptor_.state.boundary.checkpoint_term};
  out.reachable_objects.push_back(inline_meta_obj(descriptor_.state.cluster_uuid, cid, epoch, cb.value(), std::move(ckpt_refs)));
  out.roots = {cid};
  return exporter::Result<exporter::PinnedBackup>::success(std::move(out));
}

exporter::Result<ControlBackupRunReport> BackupControlCoordinator::execute_backup(
    const ControlBackupRunRequest& req, exporter::Source& source,
    const exporter::Ed25519RootSigner& signer, const exporter::Ed25519RootVerifier& verifier) const {
  if (req.repository_dir.empty() || req.expected_namespace_sequence == 0) {
    return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::invalid_argument);
  }
  auto obj_sink = exporter::DirectoryObjectSink::open(req.repository_dir, true);
  if (!obj_sink) return exporter::Result<ControlBackupRunReport>::failure(obj_sink.error().code);
  auto proto_sink = sink::DirectorySink::open(req.repository_dir, verifier, true);
  if (!proto_sink) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::sink_io);
  auto progress = exporter::FileProgressStore::open(req.repository_dir / ".state" / "export.progress");
  if (!progress) return exporter::Result<ControlBackupRunReport>::failure(progress.error().code);

  const auto st = proto_sink.value()->status();
  if (!st) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::sink_io);
  std::optional<Digest256> parent_root;
  std::optional<chain::Manifest> parent_man;
  std::optional<chain::Snapshot> parent_snap;
  if (req.incremental) {
    if (!st.value().head) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::parent_mismatch);
    auto pmb = proto_sink.value()->get_manifest(*st.value().head);
    if (!pmb || !pmb.value()) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::missing_object);
    auto pmd = chain::decode(*pmb.value());
    if (!pmd) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::malformed_inventory);
    auto ps = chain::load_snapshot(*obj_sink.value(), pmd.value().selected_root, verifier);
    if (!ps) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::corrupt_object);
    parent_root = pmd.value().selected_root;
    parent_man = std::move(pmd).value();
    parent_snap = std::move(ps).value();
  } else if (st.value().head) {
    return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::parent_mismatch);
  }

  exporter::Exporter engine(codec_, auth_);
  auto exp_rep = engine.run({req.expected_namespace_sequence, parent_root, req.history, req.completed_unix_seconds},
                            source, *obj_sink.value(), *progress.value(), signer);
  if (!exp_rep) return exporter::Result<ControlBackupRunReport>::failure(exp_rep.error().code, exp_rep.error().object_index, exp_rep.error().detail);

  auto next_snap = chain::load_snapshot(*obj_sink.value(), exp_rep.value().root_digest, verifier);
  if (!next_snap) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::corrupt_object);
  auto man = req.incremental ? chain::make_incremental(*parent_man, *parent_snap, next_snap.value(), signer)
                             : chain::make_full(next_snap.value(), signer);
  if (!man) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::invalid_record);
  auto mb = chain::encode(man.value());
  if (!mb) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::invalid_record);
  const auto mdig = chain::digest(mb.value());
  if (!sink::Uploader{}.upload(mb.value(), *obj_sink.value(), *proto_sink.value())) {
    return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::sink_io);
  }

  inventory::SignedBackupReceiptV2 rcpt{
      next_snap.value().root.state.cluster_uuid, exp_rep.value().root_digest,
      exp_rep.value().inventory_digest, mdig, req.expected_namespace_sequence,
      req.history, exp_rep.value().logical_objects, exp_rep.value().bytes_verified,
      req.completed_unix_seconds, signer.key_epoch(), std::string(signer.signer_id()), {}};
  auto srcpt = signer.sign_receipt(std::move(rcpt));
  if (!srcpt || !verifier.verify_receipt(srcpt.value())) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::invalid_signature);
  auto rb = inventory::encode_backup_receipt_v2(srcpt.value());
  if (!rb) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::invalid_record);

  auto dfd = platform::wal::open_directory_nofollow(req.repository_dir, false);
  if (!dfd) return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::sink_io);
  if (!platform::wal::write_atomic_file(
           dfd.value().get(), "latest-receipt.hfbk",
           {reinterpret_cast<const std::byte*>(rb.value().data()), rb.value().size()}, "rcpt").ok()) {
    return exporter::Result<ControlBackupRunReport>::failure(exporter::Errc::sink_io);
  }
  (void)budget_;
  exp_rep.value().signed_receipt = srcpt.value();
  return exporter::Result<ControlBackupRunReport>::success(
      {std::move(exp_rep).value(), std::move(man).value(), mdig, std::move(srcpt).value()});
}

exporter::Result<inventory::SignedBackupReceiptV2>
BackupControlCoordinator::load_and_verify_latest_receipt(
    const std::filesystem::path& repo_dir, const exporter::Ed25519RootVerifier& verifier) const {
  auto dfd = platform::wal::open_directory_nofollow(repo_dir, false);
  if (!dfd) return exporter::Result<inventory::SignedBackupReceiptV2>::failure(exporter::Errc::sink_io);
  auto fd = platform::wal::openat_readonly_nofollow(dfd.value().get(), "latest-receipt.hfbk");
  if (!fd) return exporter::Result<inventory::SignedBackupReceiptV2>::failure(exporter::Errc::missing_object);
  auto sz = platform::wal::regular_file_size(fd.value().get());
  if (!sz || sz.value() > 16384) return exporter::Result<inventory::SignedBackupReceiptV2>::failure(exporter::Errc::corrupt_object);
  inventory::Bytes buf(static_cast<std::size_t>(sz.value()));
  if (!platform::wal::pread_all(fd.value().get(), {reinterpret_cast<std::byte*>(buf.data()), buf.size()}, 0).ok()) {
    return exporter::Result<inventory::SignedBackupReceiptV2>::failure(exporter::Errc::sink_io);
  }
  auto dec = inventory::decode_backup_receipt_v2(buf);
  if (!dec) return exporter::Result<inventory::SignedBackupReceiptV2>::failure(exporter::Errc::corrupt_object);
  if (!verifier.verify_receipt(dec.value())) return exporter::Result<inventory::SignedBackupReceiptV2>::failure(exporter::Errc::invalid_signature);
  return exporter::Result<inventory::SignedBackupReceiptV2>::success(std::move(dec).value());
}

}  // namespace harnessfs::backup::control_ext
