#include <harnessfs/restore/w6/cell_scoped_dr.hpp>

#include "../../backup/w6/cell_dag_backup.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <cstring>
#include <mutex>
#include <unordered_map>

namespace harnessfs::restore::w6 {
namespace {

namespace fw6 = format::w6;
namespace ports = platform::ports;
namespace ports_w6 = platform::ports::w6;

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using Uuid = format::Uuid;
using PortErrc = ports::PortErrc;
using Status = ports::Status;
template <class T>
using Result = ports::Result<T>;
using InvStatus = ports_w6::DrPathInventoryStatus;

constexpr std::string_view kHfwrLeafV22Domain = fw6::domain_tag("HFWR-LEAF-v2.2");

template <std::size_t N>
bool is_zero(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

struct DigestHash {
  std::size_t operator()(const Digest256& d) const noexcept {
    std::size_t h = 0U;
    std::memcpy(&h, d.data(), sizeof(h));
    return h;
  }
};

Digest256 binary_merkle_root(std::span<const Digest256> leaves) {
  if (leaves.size() == 1U) return leaves[0];
  std::vector<Digest256> cur(leaves.begin(), leaves.end());
  std::uint16_t level = 1U;
  while (cur.size() > 1U) {
    const std::size_t pairs = (cur.size() + 1U) / 2U;
    std::vector<Digest256> next(pairs);
    for (std::size_t j = 0U; j != pairs; ++j) {
      const auto& left = cur[j * 2U];
      const auto& right = (j * 2U + 1U < cur.size()) ? cur[j * 2U + 1U] : left;
      next[j] = fw6::compute_hfpx_merkle_parent(level, static_cast<std::uint32_t>(j), left, right);
    }
    cur = std::move(next);
    ++level;
  }
  return cur[0];
}

Result<Digest256> receipt_set_merkle_root(
    const Digest256& layout_digest, std::uint32_t nc,
    std::span<const fw6::ProductWriteReceiptV22> ordered_receipts) {
  if (ordered_receipts.size() != nc || nc == 0U) {
    return Result<Digest256>::failure(PortErrc::invalid_argument, "bad receipt count");
  }
  std::vector<Digest256> leaves(nc);
  for (std::uint32_t i = 0U; i != nc; ++i) {
    auto enc = fw6::encode_hfwr_v22(ordered_receipts[i]);
    if (!enc) return Result<Digest256>::failure(PortErrc::invalid_argument, "bad HFWR v2.2");
    platform::crypto::Blake3Hasher h;
    h.update(kHfwrLeafV22Domain);
    h.update_le32(i);
    h.update(enc.value());
    leaves[i] = h.finalize();
  }
  return Result<Digest256>::success(
      fw6::compute_hfwr_receipt_merkle_root(layout_digest, nc, binary_merkle_root(leaves)));
}

struct RestoredStripeRecord {
  ports_w6::ProductLocatorCommitRootV22 commit_root{};
  std::vector<Digest256> expected_shard_leaves{};
};

struct RestoredBlobCatalogEntry {
  Digest256 blob_cid{};
  std::uint64_t logical_bytes{};
  std::uint64_t object_generation{1};
  bool backing_present{false};
  std::vector<RestoredStripeRecord> stripes{};
  InvStatus status{InvStatus::unverified};
  std::uint32_t healthy_shards{};
  std::uint32_t total_expected_shards{};
};

struct RepoRefKey {
  Uuid repo_id{};
  std::string ref_name{};
  friend auto operator<=>(const RepoRefKey&, const RepoRefKey&) = default;
};

}  // namespace

Status validate_cross_cell_dr_placement(const Uuid& source_cluster_uuid,
                                        const Uuid& source_cell_uuid,
                                        std::string_view source_fault_domain_id,
                                        const BackupSinkPlacementV22& sink,
                                        DrProtectionClass requested_protection) {
  return backup::w6::validate_cross_cell_sink_isolation(
      source_cluster_uuid, source_cell_uuid, source_fault_domain_id, sink.sink_cluster_uuid,
      sink.sink_cell_uuid, sink.fault_domain_id,
      requested_protection == DrProtectionClass::cross_cell_disaster_recovery);
}

struct RestoredCellHandleV22::Impl {
  Uuid origin_cluster_uuid{};
  Uuid target_cluster_uuid{};
  Uuid target_cell_uuid{};
  Digest256 source_geometry_id{};
  Digest256 target_geometry_id{};
  fw6::ProductRaidGeometryV22 target_geometry{};
  ports_w6::ProductLayoutStorePort* target_store{nullptr};

  mutable std::mutex mu;
  std::unordered_map<Digest256, RestoredBlobCatalogEntry, DigestHash> blobs;
  std::map<std::string, ExportedPathBindingV22, std::less<>> paths;
  std::map<std::string, Digest256, std::less<>> path_version_ids;
  std::unordered_map<Digest256, fw6::HfdtNodeV21, DigestHash> trees;
  std::unordered_map<Digest256, fw6::CommitRecordV21, DigestHash> commits;
  std::unordered_map<Digest256, fw6::CollabEventV21, DigestHash> events;
  std::map<RepoRefKey, Digest256> refs;

  DrReadOutcomeV22 reconstruct_blob_locked(
      RestoredBlobCatalogEntry& b, const ports_w6::ProductErasureCodecPort& codec,
      bool allow_unverified) const {
    if (!allow_unverified && b.status == InvStatus::unverified) {
      return DrReadOutcomeV22{DrDiagnosticCode::unverified_object_blocked, EIO,
                              InvStatus::unverified, {},
                              "UNVERIFIED_OBJECT_BLOCKED: run scrub_and_verify before read"};
    }
    if (!b.backing_present) {
      b.status = InvStatus::unavailable;
      return DrReadOutcomeV22{
          DrDiagnosticCode::data_unavailable, EIO, InvStatus::unavailable, {},
          "DATA_UNAVAILABLE: backing product stripe absent in cell backup"};
    }
    if (b.logical_bytes == 0U) {
      b.status = InvStatus::complete;
      return DrReadOutcomeV22{DrDiagnosticCode::none, 0, InvStatus::complete, {}, "OK"};
    }

    const std::uint32_t nc = target_geometry.total_positions;
    std::uint32_t healthy_total = 0U;
    const std::uint32_t expected_total =
        static_cast<std::uint32_t>(b.stripes.size()) * nc;
    Bytes assembled;
    assembled.reserve(static_cast<std::size_t>(b.logical_bytes));

    for (const auto& st : b.stripes) {
      std::vector<std::optional<Bytes>> surviving(nc);
      std::uint32_t stripe_healthy = 0U;
      for (std::uint32_t fi = 0U; fi != nc; ++fi) {
        const ports_w6::ProductShardAddressV22 addr{
            target_cell_uuid, st.commit_root.layout_digest, fi,
            st.commit_root.layout.placement_epoch, st.commit_root.layout.allocation_gen};
        auto rd = target_store->read_product_shard(addr);
        if (!rd || rd.value().size() != target_geometry.shard_bytes) continue;
        if (fw6::compute_hfpx_shard_leaf(fi, rd.value()) != st.expected_shard_leaves[fi]) continue;
        surviving[fi] = std::move(rd).value();
        ++stripe_healthy;
      }
      healthy_total += stripe_healthy;

      auto dec = codec.decode_product_stripe(
          target_geometry, st.commit_root.layout.logical_bytes,
          st.commit_root.layout.logical_content_digest, st.expected_shard_leaves, surviving, true);
      if (!dec || dec.value().outcome != ports_w6::ResidualDecodeOutcome::recovered) {
        b.healthy_shards = healthy_total;
        b.total_expected_shards = expected_total;
        b.status = InvStatus::unavailable;
        return DrReadOutcomeV22{
            DrDiagnosticCode::data_unavailable, EIO, InvStatus::unavailable, {},
            "DATA_UNAVAILABLE: product stripe rank-deficient or corrupt beyond recovery"};
      }
      assembled.insert(assembled.end(), dec.value().logical_payload.begin(),
                       dec.value().logical_payload.end());
    }

    if (assembled.size() != b.logical_bytes ||
        fw6::compute_blob_cid_v2(assembled) != b.blob_cid) {
      b.status = InvStatus::unavailable;
      return DrReadOutcomeV22{DrDiagnosticCode::data_unavailable, EIO, InvStatus::unavailable, {},
                              "DATA_UNAVAILABLE: reconstructed BlobCID verification failed"};
    }
    b.healthy_shards = healthy_total;
    b.total_expected_shards = expected_total;
    b.status = (healthy_total == expected_total) ? InvStatus::complete : InvStatus::degraded;
    return DrReadOutcomeV22{DrDiagnosticCode::none, 0, b.status, std::move(assembled), "OK"};
  }

  Result<Digest256> resolve_hfdt_blob_locked(const Digest256& root_tree_id,
                                             std::string_view rel_path) const {
    if (rel_path.empty() || rel_path.front() == '/' || rel_path.back() == '/') {
      return Result<Digest256>::failure(PortErrc::not_found, "bad relative path");
    }
    Digest256 cur_dir = root_tree_id;
    std::size_t pos = 0U;
    while (pos < rel_path.size()) {
      const std::size_t slash = rel_path.find('/', pos);
      const bool last_seg = (slash == std::string_view::npos);
      const std::string_view seg =
          last_seg ? rel_path.substr(pos) : rel_path.substr(pos, slash - pos);
      const std::span<const Byte> seg_b(reinterpret_cast<const Byte*>(seg.data()), seg.size());
      auto key = fw6::encode_hfdt_msb9_key(seg_b);
      if (!key) return Result<Digest256>::failure(PortErrc::not_found, "unsafe segment");

      Digest256 node_id = cur_dir;
      for (std::size_t step = 0U; step <= fw6::kMaxHfdtMsb9Bits; ++step) {
        auto it = trees.find(node_id);
        if (it == trees.end() || it->second.kind == fw6::HfdtNodeKind::empty) {
          return Result<Digest256>::failure(PortErrc::not_found, "entry not in HFDT");
        }
        if (it->second.kind == fw6::HfdtNodeKind::branch) {
          node_id = (key.value().bit_at(it->second.split_bit) == 0U) ? it->second.left_id
                                                                     : it->second.right_id;
          continue;
        }
        const std::string_view nm(reinterpret_cast<const char*>(it->second.name.data()),
                                  it->second.name.size());
        if (nm != seg) return Result<Digest256>::failure(PortErrc::not_found, "HFDT key miss");
        if (last_seg) {
          if (it->second.entry_kind == fw6::HfdtEntryKind::dir ||
              it->second.entry_kind == fw6::HfdtEntryKind::gitlink) {
            return Result<Digest256>::failure(PortErrc::invalid_argument, "non-blob HFDT target");
          }
          return Result<Digest256>::success(it->second.target_digest);
        }
        if (it->second.entry_kind != fw6::HfdtEntryKind::dir) {
          return Result<Digest256>::failure(PortErrc::not_found, "not a directory");
        }
        cur_dir = it->second.target_digest;
        break;
      }
      pos = last_seg ? rel_path.size() : (slash + 1U);
    }
    return Result<Digest256>::failure(PortErrc::not_found, "unresolved HFDT path");
  }
};

RestoredCellHandleV22::RestoredCellHandleV22(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
RestoredCellHandleV22::~RestoredCellHandleV22() = default;

Uuid RestoredCellHandleV22::origin_cluster_uuid() const noexcept {
  return impl_->origin_cluster_uuid;
}
Uuid RestoredCellHandleV22::target_cluster_uuid() const noexcept {
  return impl_->target_cluster_uuid;
}
Uuid RestoredCellHandleV22::target_cell_uuid() const noexcept { return impl_->target_cell_uuid; }
Digest256 RestoredCellHandleV22::source_geometry_id() const noexcept {
  return impl_->source_geometry_id;
}
Digest256 RestoredCellHandleV22::target_geometry_id() const noexcept {
  return impl_->target_geometry_id;
}

Result<DrPathInventoryEntryV22> RestoredCellHandleV22::stat_restored_path(
    std::string_view canonical_path) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto pit = impl_->paths.find(canonical_path);
  if (pit == impl_->paths.end()) {
    return Result<DrPathInventoryEntryV22>::failure(PortErrc::not_found, "PATH_NOT_IN_NAMESPACE");
  }
  const auto& pb = pit->second;
  const auto& b = impl_->blobs.at(pb.blob_cid);
  const auto& vid = impl_->path_version_ids.at(pb.canonical_path);
  return Result<DrPathInventoryEntryV22>::success(DrPathInventoryEntryV22{
      pb.canonical_path, b.status, pb.version_record.origin_cluster_uuid, vid, pb.blob_cid,
      pb.version_record.logical_bytes, static_cast<std::uint32_t>(b.stripes.size()),
      b.healthy_shards, b.total_expected_shards});
}

DrReadOutcomeV22 RestoredCellHandleV22::read_restored_path(
    std::string_view canonical_path, const ports_w6::ProductErasureCodecPort& codec) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto pit = impl_->paths.find(canonical_path);
  if (pit == impl_->paths.end()) {
    return DrReadOutcomeV22{DrDiagnosticCode::path_not_in_namespace, ENOENT,
                            InvStatus::unverified, {}, "PATH_NOT_IN_NAMESPACE"};
  }
  auto& b = impl_->blobs.at(pit->second.blob_cid);
  return impl_->reconstruct_blob_locked(b, codec, false);
}

DrReadOutcomeV22 RestoredCellHandleV22::read_restored_tree_path(
    const Digest256& commit_id, std::string_view repo_relative_path,
    const ports_w6::ProductErasureCodecPort& codec) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto cit = impl_->commits.find(commit_id);
  if (cit == impl_->commits.end()) {
    return DrReadOutcomeV22{DrDiagnosticCode::path_not_in_namespace, ENOENT,
                            InvStatus::unverified, {}, "PATH_NOT_IN_NAMESPACE: commit not found"};
  }
  auto blob_res = impl_->resolve_hfdt_blob_locked(cit->second.tree_root, repo_relative_path);
  if (!blob_res) {
    return DrReadOutcomeV22{DrDiagnosticCode::path_not_in_namespace, ENOENT,
                            InvStatus::unverified, {}, "PATH_NOT_IN_NAMESPACE"};
  }
  auto bit = impl_->blobs.find(blob_res.value());
  if (bit == impl_->blobs.end()) {
    return DrReadOutcomeV22{DrDiagnosticCode::data_unavailable, EIO, InvStatus::unavailable, {},
                            "DATA_UNAVAILABLE: blob missing from cell catalog"};
  }
  return impl_->reconstruct_blob_locked(bit->second, codec, false);
}

Status RestoredCellHandleV22::scrub_and_verify(const ports_w6::ProductErasureCodecPort& codec) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  for (auto& [cid, b] : impl_->blobs) {
    static_cast<void>(cid);
    (void)impl_->reconstruct_blob_locked(b, codec, true);
  }
  return Status::success();
}

DrInventorySummaryV22 RestoredCellHandleV22::snapshot_inventory() const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  DrInventorySummaryV22 sum;
  sum.entries.reserve(impl_->paths.size());
  for (const auto& [path_str, pb] : impl_->paths) {
    const auto& b = impl_->blobs.at(pb.blob_cid);
    const auto& vid = impl_->path_version_ids.at(path_str);
    switch (b.status) {
      case InvStatus::complete:
        ++sum.complete_count;
        break;
      case InvStatus::degraded:
        ++sum.degraded_count;
        break;
      case InvStatus::unavailable:
        ++sum.unavailable_count;
        break;
      case InvStatus::unverified:
        ++sum.unverified_count;
        break;
    }
    sum.entries.push_back(DrPathInventoryEntryV22{
        pb.canonical_path, b.status, pb.version_record.origin_cluster_uuid, vid, pb.blob_cid,
        pb.version_record.logical_bytes, static_cast<std::uint32_t>(b.stripes.size()),
        b.healthy_shards, b.total_expected_shards});
  }
  return sum;
}

Result<format::VersionRecordV2> RestoredCellHandleV22::lookup_version_record(
    std::string_view canonical_path) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->paths.find(canonical_path);
  if (it == impl_->paths.end()) {
    return Result<format::VersionRecordV2>::failure(PortErrc::not_found, "path not found");
  }
  return Result<format::VersionRecordV2>::success(it->second.version_record);
}

Result<fw6::CommitRecordV21> RestoredCellHandleV22::lookup_commit(
    const Digest256& commit_id) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->commits.find(commit_id);
  return it == impl_->commits.end()
             ? Result<fw6::CommitRecordV21>::failure(PortErrc::not_found, "commit not found")
             : Result<fw6::CommitRecordV21>::success(it->second);
}

Result<fw6::HfdtNodeV21> RestoredCellHandleV22::lookup_tree_node(const Digest256& tree_id) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->trees.find(tree_id);
  return it == impl_->trees.end()
             ? Result<fw6::HfdtNodeV21>::failure(PortErrc::not_found, "HFDT node not found")
             : Result<fw6::HfdtNodeV21>::success(it->second);
}

Result<fw6::CollabEventV21> RestoredCellHandleV22::lookup_collab_event(
    const Digest256& event_id) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->events.find(event_id);
  return it == impl_->events.end()
             ? Result<fw6::CollabEventV21>::failure(PortErrc::not_found, "HFEV event not found")
             : Result<fw6::CollabEventV21>::success(it->second);
}

Result<Digest256> RestoredCellHandleV22::lookup_ref_head(const Uuid& repository_id,
                                                         std::string_view ref_name) const {
  std::lock_guard<std::mutex> lk(impl_->mu);
  auto it = impl_->refs.find(RepoRefKey{repository_id, std::string(ref_name)});
  return it == impl_->refs.end()
             ? Result<Digest256>::failure(PortErrc::not_found, "ref not found")
             : Result<Digest256>::success(it->second);
}

Result<CellBackupExportReceiptV22> CellScopedDrAdapter::export_cell_backup(
    const CellScopedBackupSourceV22& source, const BackupSinkPlacementV22& sink,
    const backup_restore::Ed25519BackupSigner& signer, DrProtectionClass requested_protection) {
  if (auto pst = validate_cross_cell_dr_placement(
          source.source_cluster_uuid, source.source_cell_uuid, source.source_fault_domain_id, sink,
          requested_protection);
      !pst) {
    return Result<CellBackupExportReceiptV22>::failure(pst.error());
  }
  auto sgid = fw6::compute_hfpr_geometry_id(source.source_geometry);
  if (!sgid) {
    return Result<CellBackupExportReceiptV22>::failure(PortErrc::invalid_argument,
                                                       "invalid source HFPR v2.2");
  }

  backup::w6::CellDagBackupBundleV22 bundle;
  bundle.origin_cluster_uuid = source.origin_cluster_uuid;
  bundle.source_cluster_uuid = source.source_cluster_uuid;
  bundle.source_cell_uuid = source.source_cell_uuid;
  bundle.source_authority_scope_id = source.source_authority_scope_id;
  bundle.source_authority_epoch = source.source_authority_epoch;
  bundle.source_fault_domain_id = source.source_fault_domain_id;
  bundle.exported_at_unix_s = source.exported_at_unix_s;
  bundle.source_geometry = source.source_geometry;
  bundle.source_geometry_id = sgid.value();
  bundle.source_layouts = source.source_layouts;
  bundle.packed_containers = source.packed_containers;
  bundle.active_transition_plans = source.active_transition_plans;
  bundle.hfdt_nodes = source.hfdt_nodes;
  bundle.hfcm_commits = source.hfcm_commits;
  bundle.hfev_events = source.hfev_events;
  bundle.hfev_actor_public_keys = source.hfev_actor_public_keys;
  for (const auto& r : source.repository_refs) {
    bundle.repository_refs.push_back(
        {r.repository_id, r.ref_name, r.ref_generation, r.head_commit_id});
  }
  for (const auto& pb : source.path_bindings) {
    bundle.path_bindings.push_back(
        {pb.canonical_path, pb.version_record, pb.blob_cid, pb.object_generation});
  }
  std::uint32_t unavail_cnt = 0U;
  for (const auto& b : source.blobs) {
    if (!b.payload_present) ++unavail_cnt;
    bundle.blobs.push_back({b.blob_cid, b.logical_bytes, b.payload_present, b.logical_payload});
  }
  bundle.signer_id = std::string(signer.signer_id());
  bundle.signer_key_epoch = signer.key_epoch();

  auto ubody = backup::w6::encode_cell_dag_unsigned_body(bundle);
  if (!ubody) return Result<CellBackupExportReceiptV22>::failure(ubody.error());
  auto sdig = backup::w6::compute_cell_dag_signing_digest(ubody.value());
  if (!sdig) return Result<CellBackupExportReceiptV22>::failure(sdig.error());
  auto sig = signer.sign_ed25519(sdig.value());
  if (!sig) {
    return Result<CellBackupExportReceiptV22>::failure(PortErrc::unauthenticated,
                                                       "Ed25519 signing failed");
  }
  bundle.ed25519_signature = sig.value();

  auto mdig = backup::w6::write_signed_cell_dag_bundle(sink.repository_directory, bundle);
  if (!mdig) return Result<CellBackupExportReceiptV22>::failure(mdig.error());

  return Result<CellBackupExportReceiptV22>::success(CellBackupExportReceiptV22{
      mdig.value(),
      source.origin_cluster_uuid,
      source.source_cell_uuid,
      sgid.value(),
      requested_protection,
      static_cast<std::uint32_t>(source.hfcm_commits.size()),
      static_cast<std::uint32_t>(source.hfdt_nodes.size()),
      static_cast<std::uint32_t>(source.hfev_events.size()),
      static_cast<std::uint32_t>(source.path_bindings.size()),
      unavail_cnt});
}

Result<std::unique_ptr<RestoredCellHandleV22>> CellScopedDrAdapter::restore_wiped_cell(
    const BackupSinkPlacementV22& sink, const backup_restore::TrustVerifier& trust,
    const CellWipeRestoreConfigV22& cfg, ports_w6::ProductLayoutStorePort& target_store,
    const ports_w6::ProductErasureCodecPort& codec) {
  if (is_zero(cfg.manifest_digest) || is_zero(cfg.expected_origin_cluster_uuid) ||
      is_zero(cfg.target_cluster_uuid) || is_zero(cfg.target_cell_uuid) ||
      is_zero(cfg.target_authority_scope_id) || cfg.target_authority_epoch == 0U ||
      cfg.target_layout_epoch == 0U || cfg.target_placement_epoch == 0U ||
      cfg.target_allocation_gen == 0U) {
    return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(
        PortErrc::invalid_argument, "missing required CellWipeRestoreConfigV22 fields");
  }
  auto tgid = fw6::compute_hfpr_geometry_id(cfg.target_geometry);
  if (!tgid) {
    return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(
        PortErrc::invalid_argument, "invalid target ProductRaidGeometryV22");
  }

  auto loaded = backup::w6::read_signed_cell_dag_bundle(sink.repository_directory,
                                                        cfg.manifest_digest);
  if (!loaded) return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(loaded.error());
  const auto& bundle = loaded.value().first;
  const auto& ubody = loaded.value().second;

  auto sdig = backup::w6::compute_cell_dag_signing_digest(ubody);
  if (!sdig || !trust.verify(bundle.signer_id, sdig.value(), bundle.ed25519_signature)) {
    return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(
        PortErrc::unauthenticated, "untrusted or tampered cell backup signature");
  }
  if (bundle.origin_cluster_uuid != cfg.expected_origin_cluster_uuid) {
    return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(
        PortErrc::invalid_argument, "origin_cluster_uuid mismatch with expected source origin");
  }
  if (cfg.target_cell_uuid == bundle.source_cell_uuid ||
      cfg.target_authority_epoch <= bundle.source_authority_epoch) {
    return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(
        PortErrc::stale_epoch,
        "target cell wipe restore requires fresh target_cell_uuid and advancing authority_epoch");
  }

  auto impl = std::make_unique<RestoredCellHandleV22::Impl>();
  impl->origin_cluster_uuid = bundle.origin_cluster_uuid;
  impl->target_cluster_uuid = cfg.target_cluster_uuid;
  impl->target_cell_uuid = cfg.target_cell_uuid;
  impl->source_geometry_id = bundle.source_geometry_id;
  impl->target_geometry_id = tgid.value();
  impl->target_geometry = cfg.target_geometry;
  impl->target_store = &target_store;

  for (const auto& [tid, node] : bundle.hfdt_nodes) impl->trees.emplace(tid, node);
  for (const auto& [cid, c] : bundle.hfcm_commits) impl->commits.emplace(cid, c);
  for (const auto& [eid, ev] : bundle.hfev_events) impl->events.emplace(eid, ev);
  for (const auto& ref : bundle.repository_refs) {
    impl->refs[RepoRefKey{ref.repository_id, ref.ref_name}] = ref.head_commit_id;
  }

  std::unordered_map<Digest256, std::uint64_t, DigestHash> blob_gen;
  for (const auto& pb : bundle.path_bindings) {
    blob_gen[pb.blob_cid] = std::max<std::uint64_t>(1U, pb.object_generation);
    auto vid = format::compute_version_id_v2(pb.version_record);
    if (!vid) {
      return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(PortErrc::corrupt_data,
                                                                     "bad HFVR");
    }
    impl->paths[pb.canonical_path] = ExportedPathBindingV22{
        pb.canonical_path, pb.version_record, pb.blob_cid, pb.object_generation};
    impl->path_version_ids[pb.canonical_path] = vid.value();
  }

  // Re-encode every recoverable BlobCID onto target ProductRaidGeometryV22 (e.g. 8x8 -> 16x4)!
  const Digest256 target_place_root =
      fw6::compute_hfs_roster_page_digest(std::span<const Byte>(cfg.target_cell_uuid));
  const Digest256 target_memb_root = fw6::compute_hfs_membership_root(
      cfg.target_cell_uuid, cfg.target_authority_epoch, target_place_root);
  const std::uint64_t stripe_cap =
      static_cast<std::uint64_t>(cfg.target_geometry.data_positions) *
      cfg.target_geometry.shard_bytes;

  for (const auto& b : bundle.blobs) {
    RestoredBlobCatalogEntry cat;
    cat.blob_cid = b.blob_cid;
    cat.logical_bytes = b.logical_bytes;
    cat.object_generation = blob_gen.count(b.blob_cid) != 0U ? blob_gen[b.blob_cid] : 1U;
    cat.backing_present = b.payload_present;

    if (!b.payload_present) {
      cat.status = InvStatus::unavailable;
      impl->blobs.emplace(b.blob_cid, std::move(cat));
      continue;
    }

    auto sc_res = ports_w6::compute_target_stripe_count_ceil(
        b.logical_bytes, cfg.target_geometry.data_positions, cfg.target_geometry.shard_bytes);
    if (!sc_res) return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(sc_res.error());
    const std::uint64_t stripe_cnt = sc_res.value();

    for (std::uint64_t s = 0U; s != stripe_cnt; ++s) {
      const std::uint64_t off = s * stripe_cap;
      const std::uint64_t len = std::min<std::uint64_t>(stripe_cap, b.logical_bytes - off);
      const auto slice = std::span<const Byte>(b.logical_payload)
                             .subspan(static_cast<std::size_t>(off), static_cast<std::size_t>(len));
      auto enc_shards = codec.encode_product_stripe(cfg.target_geometry, slice);
      if (!enc_shards) {
        return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(enc_shards.error());
      }
      const std::uint32_t nc = cfg.target_geometry.total_positions;
      std::vector<Digest256> leaves(nc);
      for (std::uint32_t fi = 0U; fi != nc; ++fi) {
        leaves[fi] = fw6::compute_hfpx_shard_leaf(fi, enc_shards.value()[fi]);
      }

      fw6::ProductStripeLayoutV22 lx;
      lx.cluster_uuid = cfg.target_cluster_uuid;
      lx.authority_scope_id = cfg.target_authority_scope_id;
      lx.cell_uuid = cfg.target_cell_uuid;
      lx.container_kind = fw6::HfpxContainerKind::single_object;
      lx.object_or_container_id = b.blob_cid;
      lx.object_generation = cat.object_generation;
      lx.stripe_index = s;
      lx.logical_offset = off;
      lx.logical_bytes = len;
      lx.authority_epoch = cfg.target_authority_epoch;
      lx.allocation_gen = cfg.target_allocation_gen;
      lx.layout_epoch = cfg.target_layout_epoch;
      lx.placement_epoch = cfg.target_placement_epoch;
      lx.geometry_id = tgid.value();
      lx.logical_content_digest = fw6::compute_hfpx_logical_content_digest(slice);
      lx.shard_merkle_root = binary_merkle_root(leaves);
      lx.placement_root = target_place_root;
      lx.membership_root = target_memb_root;

      auto ldig = fw6::compute_hfpx_layout_digest(lx);
      if (!ldig) {
        return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(
            PortErrc::invalid_argument, "target HFPX layout_digest failed");
      }

      std::vector<fw6::ProductWriteReceiptV22> receipts;
      receipts.reserve(nc);
      for (std::uint32_t fi = 0U; fi != nc; ++fi) {
        const ports_w6::ProductShardAddressV22 addr{
            cfg.target_cell_uuid, ldig.value(), fi, cfg.target_placement_epoch,
            cfg.target_allocation_gen};
        if (auto st = target_store.stage_product_shard(addr, cfg.target_geometry,
                                                       enc_shards.value()[fi]);
            !st) {
          return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(st.error());
        }
        auto sr = target_store.seal_product_shard(addr, cfg.target_geometry,
                                                  enc_shards.value()[fi]);
        if (!sr) return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(sr.error());
        receipts.push_back(sr.value());
      }
      auto rmroot = receipt_set_merkle_root(ldig.value(), nc, receipts);
      if (!rmroot) return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(rmroot.error());

      ports_w6::ProductLocatorCommitRootV22 root{lx, ldig.value(), rmroot.value(), nc};
      if (auto pst = target_store.publish_product_locator_root(root, receipts); !pst) {
        return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(pst.error());
      }
      cat.stripes.push_back(RestoredStripeRecord{std::move(root), std::move(leaves)});
    }
    cat.total_expected_shards =
        static_cast<std::uint32_t>(cat.stripes.size()) * cfg.target_geometry.total_positions;
    cat.healthy_shards = cat.total_expected_shards;
    cat.status = InvStatus::unverified;
    impl->blobs.emplace(b.blob_cid, std::move(cat));
  }

  auto handle = std::unique_ptr<RestoredCellHandleV22>(new RestoredCellHandleV22(std::move(impl)));
  if (cfg.verify_stripes_on_restore) {
    if (auto vst = handle->scrub_and_verify(codec); !vst) {
      return Result<std::unique_ptr<RestoredCellHandleV22>>::failure(vst.error());
    }
  }
  return Result<std::unique_ptr<RestoredCellHandleV22>>::success(std::move(handle));
}

}  // namespace harnessfs::restore::w6
