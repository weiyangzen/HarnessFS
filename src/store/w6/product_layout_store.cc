#include <harnessfs/store/w6/product_layout_store.hpp>

#include "../../locator/w6/product_locator_journal.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/wal_log.hpp>
#include <harnessfs/store/segment/segment.hpp>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <deque>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>

namespace harnessfs::store::w6 {
namespace {

namespace fw6 = format::w6;
namespace ports = platform::ports;
namespace ports_w6 = platform::ports::w6;
namespace wal = platform::wal;

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using PortErrc = ports::PortErrc;
using Status = ports::Status;
template <class T>
using Result = ports::Result<T>;

constexpr std::string_view kW6ShardRecDomain = fw6::domain_tag("HFS-W6-SHARD-REC-v2.2");
constexpr std::string_view kW6HfpcRecDomain = fw6::domain_tag("HFS-W6-HFPC-REC-v2.2");
constexpr std::string_view kW6ClosureRecDomain = fw6::domain_tag("HFS-W6-CLOSURE-REC-v2.2");
constexpr std::string_view kStagedClosureRootDomain =
    fw6::domain_tag("HFS-STAGED-CLOSURE-v2.2");

constexpr std::uint32_t kMetaWalContainerRefsInit = 1U;
constexpr std::uint32_t kMetaWalContainerRefRelease = 2U;
constexpr std::uint32_t kMetaWalLayoutSegmentBind = 3U;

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

segment::RecordId derive_w6_shard_record_id(const ports_w6::ProductShardAddressV22& addr) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kW6ShardRecDomain);
  h.update(addr.cell_uuid);
  h.update(addr.layout_digest);
  h.update_le32(addr.flat_index);
  h.update_le64(addr.placement_epoch);
  h.update_le64(addr.allocation_gen);
  return h.finalize();
}

segment::RecordId derive_hfpc_record_id(const Digest256& container_id) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kW6HfpcRecDomain);
  h.update(container_id);
  return h.finalize();
}

segment::RecordId derive_closure_record_id(const Digest256& content_id) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kW6ClosureRecDomain);
  h.update(content_id);
  return h.finalize();
}

void put_u64(Bytes& out, std::uint64_t v) {
  for (unsigned s = 0U; s < 64U; s += 8U) out.push_back(static_cast<Byte>((v >> s) & 0xFFU));
}

bool get_u64(std::span<const Byte>& in, std::uint64_t& out) noexcept {
  if (in.size() < 8U) return false;
  out = 0U;
  for (unsigned i = 0U; i < 8U; ++i) out |= static_cast<std::uint64_t>(in[i]) << (i * 8U);
  in = in.subspan(8U);
  return true;
}

Status verify_closure_object_digest(const StagedClosureObjectV22& obj, std::uint64_t sup,
                                    std::uint64_t com) {
  if (is_zero(obj.content_id)) {
    return Status::failure(PortErrc::invalid_argument, "zero closure content_id");
  }
  if (obj.kind == StagedClosureObjectKind::blob_v2) {
    if (fw6::compute_blob_cid_v2(obj.payload) != obj.content_id) {
      return Status::failure(PortErrc::checksum_mismatch, "BlobCID mismatch");
    }
    return Status::success();
  }
  if (obj.kind == StagedClosureObjectKind::hfdt_tree_v21) {
    auto n = fw6::decode_hfdt_v21(obj.payload);
    if (!n) return Status::failure(PortErrc::invalid_argument, "invalid HFDT v2.1 node");
    auto tid = fw6::compute_hfdt_tree_id_v21(n.value());
    if (!tid || tid.value() != obj.content_id) {
      return Status::failure(PortErrc::checksum_mismatch, "HFDT TreeID mismatch");
    }
    return Status::success();
  }
  if (obj.kind == StagedClosureObjectKind::hfcm_commit_v21) {
    auto c = fw6::decode_hfcm_v21(obj.payload, sup, com);
    if (!c) return Status::failure(PortErrc::invalid_argument, "invalid HFCM v2.1 commit");
    auto cid = fw6::compute_hfcm_commit_id_v21(c.value());
    if (!cid || cid.value() != obj.content_id) {
      return Status::failure(PortErrc::checksum_mismatch, "HFCM CommitID mismatch");
    }
    return Status::success();
  }
  if (obj.kind == StagedClosureObjectKind::hfev_event_v21) {
    auto ev = fw6::decode_hfev_v21(obj.payload, sup, com);
    if (!ev) return Status::failure(PortErrc::invalid_argument, "invalid HFEV v2.1 event");
    auto eid = fw6::compute_hfev_event_id_v21(ev.value());
    if (!eid || eid.value() != obj.content_id) {
      return Status::failure(PortErrc::checksum_mismatch, "HFEV EventID mismatch");
    }
    return Status::success();
  }
  return Status::failure(PortErrc::invalid_argument, "unknown StagedClosureObjectKind");
}

struct PackedExtentRefKey {
  Digest256 object_id{};
  std::uint64_t object_generation{};
  std::uint64_t logical_offset{};
  friend constexpr auto operator<=>(const PackedExtentRefKey&,
                                    const PackedExtentRefKey&) = default;
};

struct StagedProductKey {
  ports::CellUuid cell_uuid{};
  Digest256 layout_digest{};
  std::uint32_t flat_index{};
  std::uint64_t placement_epoch{};
  std::uint64_t allocation_gen{};
  friend constexpr auto operator<=>(const StagedProductKey&, const StagedProductKey&) = default;
};

struct StagedProductEntry {
  fw6::ProductRaidGeometryV22 geometry{};
  Bytes payload{};
};

}  // namespace

Result<std::array<std::uint16_t, fw6::kMaxProductDimensions>> inverse_product_flat_coordinates(
    std::uint32_t flat_index, const fw6::ProductRaidGeometryV22& geometry) noexcept {
  const auto m = fw6::compute_product_geometry_metrics(geometry);
  if (!m || flat_index >= m.value().total_positions) {
    return Result<std::array<std::uint16_t, fw6::kMaxProductDimensions>>::failure(
        PortErrc::invalid_argument, "flat_index out of bounds for HFPR geometry");
  }
  std::array<std::uint16_t, fw6::kMaxProductDimensions> coords{};
  std::uint32_t rem = flat_index;
  for (std::size_t i = 0U; i != geometry.dimensions; ++i) {
    const std::uint32_t s_i = 1U << geometry.axis_bits[i];
    coords[i] = static_cast<std::uint16_t>(rem % s_i);
    rem /= s_i;
  }
  const auto roundtrip = fw6::product_flat_index(coords, geometry);
  if (!roundtrip || roundtrip.value() != flat_index) {
    return Result<std::array<std::uint16_t, fw6::kMaxProductDimensions>>::failure(
        PortErrc::internal_error, "coordinate inversion mismatch");
  }
  return Result<std::array<std::uint16_t, fw6::kMaxProductDimensions>>::success(coords);
}

Result<Digest256> compute_hfpx_shard_merkle_root(std::span<const Digest256> shard_leaves) {
  return locator::w6::compute_binary_merkle_root_v22(shard_leaves);
}

Result<HfpxShardMerkleProofV22> build_hfpx_shard_merkle_proof(
    std::span<const Digest256> shard_leaves, std::uint32_t flat_index) {
  if (shard_leaves.empty() || shard_leaves.size() > 65536U || flat_index >= shard_leaves.size()) {
    return Result<HfpxShardMerkleProofV22>::failure(PortErrc::invalid_argument,
                                                    "invalid Merkle proof arguments");
  }
  HfpxShardMerkleProofV22 proof;
  proof.flat_index = flat_index;
  proof.shard_leaf = shard_leaves[flat_index];
  std::vector<Digest256> cur(shard_leaves.begin(), shard_leaves.end());
  std::size_t idx = flat_index;
  std::uint16_t level = 1U;
  while (cur.size() > 1U) {
    const bool is_right = (idx % 2U) == 1U;
    const std::size_t sib_idx = is_right ? (idx - 1U) : ((idx + 1U < cur.size()) ? idx + 1U : idx);
    const std::uint32_t parent_idx = static_cast<std::uint32_t>(idx / 2U);
    proof.steps.push_back(HfpxMerkleProofStepV22{level, parent_idx, is_right, cur[sib_idx]});

    const std::size_t pairs = (cur.size() + 1U) / 2U;
    std::vector<Digest256> next(pairs);
    for (std::size_t j = 0U; j != pairs; ++j) {
      const auto& left = cur[j * 2U];
      const auto& right = (j * 2U + 1U < cur.size()) ? cur[j * 2U + 1U] : left;
      next[j] = fw6::compute_hfpx_merkle_parent(level, static_cast<std::uint32_t>(j), left, right);
    }
    cur = std::move(next);
    idx = parent_idx;
    ++level;
  }
  return Result<HfpxShardMerkleProofV22>::success(std::move(proof));
}

bool verify_hfpx_shard_merkle_proof(const HfpxShardMerkleProofV22& proof,
                                    const Digest256& expected_merkle_root) noexcept {
  if (is_zero(proof.shard_leaf) || is_zero(expected_merkle_root)) return false;
  Digest256 acc = proof.shard_leaf;
  std::uint16_t expected_level = 1U;
  std::uint32_t cur_index = proof.flat_index;
  for (const auto& st : proof.steps) {
    if (st.level != expected_level || st.parent_index != (cur_index / 2U) ||
        st.current_is_right != ((cur_index % 2U) == 1U)) {
      return false;
    }
    acc = st.current_is_right
              ? fw6::compute_hfpx_merkle_parent(st.level, st.parent_index, st.sibling, acc)
              : fw6::compute_hfpx_merkle_parent(st.level, st.parent_index, acc, st.sibling);
    cur_index = st.parent_index;
    ++expected_level;
  }
  return cur_index == 0U && acc == expected_merkle_root;
}

Result<Digest256> compute_hfwr_receipt_set_merkle_root(
    const Digest256& layout_digest, std::uint32_t expected_total_positions,
    std::span<const fw6::ProductWriteReceiptV22> receipts) {
  return locator::w6::compute_receipt_merkle_root_v22(
      layout_digest, expected_total_positions, receipts, fw6::kFullV22Mask, fw6::kFullV22Mask);
}

Result<Digest256> compute_staged_closure_root_v22(std::span<const Digest256> object_ids) {
  if (object_ids.empty()) {
    return Result<Digest256>::failure(PortErrc::invalid_argument, "empty staged closure");
  }
  std::vector<Digest256> sorted(object_ids.begin(), object_ids.end());
  for (const auto& id : sorted) {
    if (is_zero(id)) {
      return Result<Digest256>::failure(PortErrc::invalid_argument, "zero id in staged closure");
    }
  }
  std::sort(sorted.begin(), sorted.end());
  sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
  platform::crypto::Blake3Hasher h;
  h.update(kStagedClosureRootDomain);
  h.update_le32(static_cast<std::uint32_t>(sorted.size()));
  for (const auto& id : sorted) h.update(id);
  return Result<Digest256>::success(h.finalize());
}

struct Wave6ProductLayoutStore::Impl {
  Wave6ProductStoreConfig config;
  std::unique_ptr<target::LocalStorageTarget> v20_target;
  mutable std::mutex w6_store_mu;
  recovery::RestartStore w6_store;
  std::unique_ptr<wal::WalLog> meta_wal;
  std::unique_ptr<locator::w6::ProductLocatorJournal> locator_journal;
  std::atomic<std::uint64_t> next_w6_segment_id{1U};

  mutable std::mutex stage_mu;
  std::map<StagedProductKey, StagedProductEntry> staged_shards;
  std::size_t staged_shard_bytes{0U};
  std::unordered_map<Digest256, StagedClosureObjectV22, DigestHash> staged_closure_objs;

  mutable std::mutex meta_mu;
  std::unordered_map<Digest256, std::set<PackedExtentRefKey>, DigestHash> hfpc_live_refs;
  std::unordered_map<Digest256, std::vector<std::uint64_t>, DigestHash> layout_segments;

  Result<std::pair<std::uint64_t, std::filesystem::path>> write_single_w6_segment(
      std::span<const std::pair<segment::RecordId, Bytes>> records) {
    auto writer_res =
        segment::Result<segment::SegmentWriter>::failure(segment::SegmentErrc::already_exists);
    std::uint64_t seg_id = 0U;
    for (int attempts = 0; attempts < 64; ++attempts) {
      seg_id = next_w6_segment_id.fetch_add(1U, std::memory_order_relaxed);
      writer_res = segment::SegmentWriter::create(config.w6_segment_directory, seg_id);
      if (writer_res || writer_res.error().code != segment::SegmentErrc::already_exists) break;
    }
    if (!writer_res) {
      return Result<std::pair<std::uint64_t, std::filesystem::path>>::failure(
          PortErrc::io_error, "SegmentWriter::create failed");
    }
    auto writer = std::move(writer_res).value();
    for (const auto& [rid, bytes] : records) {
      if (auto app = writer.append(rid, bytes); !app) {
        return Result<std::pair<std::uint64_t, std::filesystem::path>>::failure(
            PortErrc::io_error, "SegmentWriter::append failed");
      }
    }
    auto sealed = writer.seal();
    if (!sealed) {
      return Result<std::pair<std::uint64_t, std::filesystem::path>>::failure(
          PortErrc::io_error, "SegmentWriter::seal failed");
    }
    std::lock_guard<std::mutex> lk(w6_store_mu);
    if (auto adm = w6_store.admit(sealed.value().path); !adm) {
      return Result<std::pair<std::uint64_t, std::filesystem::path>>::failure(
          PortErrc::io_error, "RestartStore::admit failed");
    }
    return Result<std::pair<std::uint64_t, std::filesystem::path>>::success(
        {seg_id, sealed.value().path});
  }

  Status apply_meta_replay(const wal::WalRecordView& rec) {
    std::span<const Byte> sp(reinterpret_cast<const Byte*>(rec.payload.data()), rec.payload.size());
    if (rec.record_type == kMetaWalContainerRefsInit) {
      if (sp.size() < 40U) return Status::failure(PortErrc::corrupt_data, "short hfpc init");
      Digest256 cid{};
      std::copy_n(sp.begin(), 32U, cid.begin());
      sp = sp.subspan(32U);
      std::uint64_t cnt = 0U;
      if (!get_u64(sp, cnt) || sp.size() != cnt * 48U) {
        return Status::failure(PortErrc::corrupt_data, "bad hfpc init size");
      }
      auto& refs = hfpc_live_refs[cid];
      refs.clear();
      for (std::uint64_t i = 0U; i != cnt; ++i) {
        PackedExtentRefKey k{};
        std::copy_n(sp.begin(), 32U, k.object_id.begin());
        sp = sp.subspan(32U);
        if (!get_u64(sp, k.object_generation) || !get_u64(sp, k.logical_offset)) {
          return Status::failure(PortErrc::corrupt_data, "truncated hfpc ref");
        }
        refs.insert(k);
      }
      return Status::success();
    }
    if (rec.record_type == kMetaWalContainerRefRelease) {
      if (sp.size() != 80U) return Status::failure(PortErrc::corrupt_data, "bad hfpc release");
      Digest256 cid{};
      PackedExtentRefKey k{};
      std::copy_n(sp.begin(), 32U, cid.begin());
      sp = sp.subspan(32U);
      std::copy_n(sp.begin(), 32U, k.object_id.begin());
      sp = sp.subspan(32U);
      if (!get_u64(sp, k.object_generation) || !get_u64(sp, k.logical_offset)) {
        return Status::failure(PortErrc::corrupt_data, "bad hfpc release fields");
      }
      if (auto it = hfpc_live_refs.find(cid); it != hfpc_live_refs.end()) it->second.erase(k);
      return Status::success();
    }
    if (rec.record_type == kMetaWalLayoutSegmentBind) {
      if (sp.size() != 40U) return Status::failure(PortErrc::corrupt_data, "bad seg bind");
      Digest256 ld{};
      std::copy_n(sp.begin(), 32U, ld.begin());
      sp = sp.subspan(32U);
      std::uint64_t seg_id = 0U;
      if (!get_u64(sp, seg_id)) return Status::failure(PortErrc::corrupt_data, "bad seg id");
      layout_segments[ld].push_back(seg_id);
      return Status::success();
    }
    return Status::failure(PortErrc::corrupt_data, "unknown store_w6 WAL record");
  }

  Result<StagedClosureObjectV22> lookup_closure_any(const Digest256& id) const {
    {
      std::lock_guard<std::mutex> lk(stage_mu);
      if (auto it = staged_closure_objs.find(id); it != staged_closure_objs.end()) {
        return Result<StagedClosureObjectV22>::success(it->second);
      }
    }
    std::lock_guard<std::mutex> lk(w6_store_mu);
    auto rd = w6_store.read(derive_closure_record_id(id));
    if (!rd || rd.value().empty()) {
      return Result<StagedClosureObjectV22>::failure(PortErrc::not_found,
                                                     "closure object not found");
    }
    const auto& raw = rd.value();
    if (raw[0] < 1U || raw[0] > 4U) {
      return Result<StagedClosureObjectV22>::failure(PortErrc::corrupt_data,
                                                     "corrupt closure tag");
    }
    return Result<StagedClosureObjectV22>::success(StagedClosureObjectV22{
        static_cast<StagedClosureObjectKind>(raw[0]), id, Bytes(raw.begin() + 1, raw.end())});
  }
};

Wave6ProductLayoutStore::Wave6ProductLayoutStore(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
Wave6ProductLayoutStore::~Wave6ProductLayoutStore() = default;

Result<std::unique_ptr<Wave6ProductLayoutStore>> Wave6ProductLayoutStore::open(
    Wave6ProductStoreConfig config) {
  if (config.w6_segment_directory.empty() || config.w6_index_directory.empty() ||
      config.w6_locator_directory.empty() || config.signer_node_id == 0U ||
      config.signer_key_epoch == 0U || is_zero(config.device_incarnation)) {
    return Result<std::unique_ptr<Wave6ProductLayoutStore>>::failure(
        PortErrc::invalid_argument, "invalid Wave6ProductStoreConfig");
  }
  if ((config.supported_features & fw6::kRetiredFeatureMask) != 0U ||
      (config.committed_features & fw6::kRetiredFeatureMask) != 0U ||
      format::validate_feature_lattice(config.committed_features, config.supported_features,
                                       config.committed_features)
              .code != format::FormatErrc::none) {
    return Result<std::unique_ptr<Wave6ProductLayoutStore>>::failure(
        PortErrc::unsupported_feature, "invalid Wave-6 feature lattice");
  }
  if (config.base_target.segment_directory.empty()) {
    config.base_target.segment_directory = config.w6_segment_directory / "v20_seg";
  }
  if (config.base_target.index_state_directory.empty()) {
    config.base_target.index_state_directory = config.w6_index_directory / "v20_idx";
  }
  if (config.base_target.locator_state_directory.empty()) {
    config.base_target.locator_state_directory = config.w6_locator_directory / "v20_loc";
  }

  std::error_code ec;
  for (const auto& d :
       {config.w6_segment_directory, config.w6_index_directory, config.w6_locator_directory}) {
    std::filesystem::create_directories(d, ec);
    if (ec) {
      return Result<std::unique_ptr<Wave6ProductLayoutStore>>::failure(PortErrc::io_error,
                                                                       ec.message());
    }
  }

  auto v20 = target::LocalStorageTarget::open(config.base_target);
  if (!v20) return Result<std::unique_ptr<Wave6ProductLayoutStore>>::failure(v20.error());

  auto w6_rs = recovery::RestartStore::open(config.w6_segment_directory, config.w6_index_directory,
                                            config.base_target.recovery_limits);
  if (!w6_rs) {
    return Result<std::unique_ptr<Wave6ProductLayoutStore>>::failure(
        PortErrc::io_error, "RestartStore::open failed for store_w6");
  }

  if (config.local_receipt_public_key.has_value()) {
    config.trusted_node_receipt_keys[{config.signer_node_id, config.signer_key_epoch}] =
        *config.local_receipt_public_key;
  }

  locator::w6::ProductLocatorJournalConfig lj_cfg;
  lj_cfg.state_directory = config.w6_locator_directory;
  lj_cfg.authority_scope = config.authority_scope;
  lj_cfg.supported_features = config.supported_features;
  lj_cfg.committed_features = config.committed_features;
  lj_cfg.max_receipt_page_bytes = config.max_receipt_page_bytes;
  lj_cfg.trusted_node_receipt_keys = config.trusted_node_receipt_keys;
  lj_cfg.w6_auth = config.w6_auth;
  lj_cfg.raft_log = config.base_target.raft_log;
  lj_cfg.old_voter_config = config.base_target.old_voter_config;
  lj_cfg.new_voter_config = config.base_target.new_voter_config;
  auto lj = locator::w6::ProductLocatorJournal::open(std::move(lj_cfg));
  if (!lj) return Result<std::unique_ptr<Wave6ProductLayoutStore>>::failure(lj.error());

  auto impl = std::make_unique<Impl>();
  impl->config = std::move(config);
  impl->v20_target = std::move(v20).value();
  impl->w6_store = std::move(w6_rs).value();
  impl->locator_journal = std::move(lj).value();

  std::uint64_t max_seg = 0U;
  for (const auto& loc : impl->w6_store.entries()) max_seg = std::max(max_seg, loc.segment_id);
  impl->next_w6_segment_id.store(max_seg + 1U, std::memory_order_relaxed);

  wal::WalOptions mopts;
  mopts.wal_filename = "store_w6_meta.wal";
  mopts.lock_filename = "store_w6_meta.lock";
  Impl* raw_impl = impl.get();
  auto mw = wal::WalLog::open(
      impl->config.w6_index_directory / "w6_meta", mopts,
      [raw_impl](const wal::WalRecordView& rec) {
        auto st = raw_impl->apply_meta_replay(rec);
        return st ? wal::Status::success()
                  : wal::Status::failure(wal::WalErrc::corrupt_wal, 0, st.error().message);
      });
  if (!mw) {
    return Result<std::unique_ptr<Wave6ProductLayoutStore>>::failure(PortErrc::io_error,
                                                                     mw.error().message);
  }
  impl->meta_wal = std::move(mw).value();
  return Result<std::unique_ptr<Wave6ProductLayoutStore>>::success(
      std::unique_ptr<Wave6ProductLayoutStore>(new Wave6ProductLayoutStore(std::move(impl))));
}

Status Wave6ProductLayoutStore::stage_shard(const ports::StageShardRequest& req) {
  return impl_->v20_target->stage_shard(req);
}
Result<ports::SealedShardInfo> Wave6ProductLayoutStore::seal_shard(
    const ports::StageShardRequest& req) {
  return impl_->v20_target->seal_shard(req);
}
Result<ports::ReadShardResult> Wave6ProductLayoutStore::read_shard(
    const ports::ReadShardRequest& req) const {
  return impl_->v20_target->read_shard(req);
}
Status Wave6ProductLayoutStore::verify_receipt(const format::DurableReceiptV2& r) const {
  return impl_->v20_target->verify_receipt(r);
}
Status Wave6ProductLayoutStore::publish_locator(const ports::LocatorRecord& rec) {
  return impl_->v20_target->publish_locator(rec);
}
Result<ports::LocatorRecord> Wave6ProductLayoutStore::lookup_locator(
    const ports::StorageObjectKey& k) const {
  return impl_->v20_target->lookup_locator(k);
}
Status Wave6ProductLayoutStore::erase(const ports::EraseProofRequest& req) {
  return impl_->v20_target->erase(req);
}
Status Wave6ProductLayoutStore::forget_segment(std::uint64_t seg_id) {
  return impl_->v20_target->forget_segment(seg_id);
}

Status Wave6ProductLayoutStore::stage_product_shard(
    const ports_w6::ProductShardAddressV22& address,
    const fw6::ProductRaidGeometryV22& geometry, std::span<const Byte> shard_payload) {
  if (address.cell_uuid != impl_->config.authority_scope.cell_uuid ||
      is_zero(address.layout_digest) || address.placement_epoch == 0U ||
      address.allocation_gen == 0U) {
    return Status::failure(PortErrc::invalid_argument, "invalid ProductShardAddressV22");
  }
  if (impl_->locator_journal->is_layout_retired(address.layout_digest)) {
    return Status::failure(PortErrc::stale_epoch, "HFPX layout already retired");
  }
  if (const auto err = fw6::validate_hfpr_v22(geometry, impl_->config.supported_features,
                                              impl_->config.committed_features);
      err.code != format::FormatErrc::none) {
    return Status::failure(PortErrc::invalid_argument, "invalid HFPR v2.2 geometry");
  }
  if (address.flat_index >= geometry.total_positions ||
      shard_payload.size() != geometry.shard_bytes) {
    return Status::failure(PortErrc::invalid_argument,
                           "flat_index or shard_payload size violates geometry");
  }
  std::lock_guard<std::mutex> lk(impl_->stage_mu);
  const StagedProductKey sk{address.cell_uuid, address.layout_digest, address.flat_index,
                            address.placement_epoch, address.allocation_gen};
  const auto it = impl_->staged_shards.find(sk);
  const std::size_t old_sz = it != impl_->staged_shards.end() ? it->second.payload.size() : 0U;
  if (it == impl_->staged_shards.end() &&
      impl_->staged_shards.size() >= impl_->config.base_target.max_staged_shards) {
    return Status::failure(PortErrc::overloaded, "max_staged_shards reached");
  }
  if (shard_payload.size() > old_sz &&
      shard_payload.size() - old_sz >
          impl_->config.base_target.max_staged_bytes - impl_->staged_shard_bytes) {
    return Status::failure(PortErrc::overloaded, "max_staged_bytes reached");
  }
  impl_->staged_shard_bytes = impl_->staged_shard_bytes - old_sz + shard_payload.size();
  impl_->staged_shards[sk] =
      StagedProductEntry{geometry, Bytes(shard_payload.begin(), shard_payload.end())};
  return Status::success();
}

Result<fw6::ProductWriteReceiptV22> Wave6ProductLayoutStore::seal_product_shard(
    const ports_w6::ProductShardAddressV22& address,
    const fw6::ProductRaidGeometryV22& geometry, std::span<const Byte> shard_payload) {
  if (impl_->config.w6_auth == nullptr && !impl_->config.local_receipt_seed.has_value()) {
    return Result<fw6::ProductWriteReceiptV22>::failure(PortErrc::unauthenticated,
                                                        "missing HFWR v2.2 receipt signer");
  }
  if (impl_->locator_journal->is_layout_retired(address.layout_digest)) {
    return Result<fw6::ProductWriteReceiptV22>::failure(PortErrc::stale_epoch,
                                                        "HFPX layout retired");
  }
  const auto coords = inverse_product_flat_coordinates(address.flat_index, geometry);
  if (!coords) return Result<fw6::ProductWriteReceiptV22>::failure(coords.error());

  StagedProductEntry staged;
  {
    std::lock_guard<std::mutex> lk(impl_->stage_mu);
    const StagedProductKey sk{address.cell_uuid, address.layout_digest, address.flat_index,
                              address.placement_epoch, address.allocation_gen};
    auto it = impl_->staged_shards.find(sk);
    if (it == impl_->staged_shards.end()) {
      return Result<fw6::ProductWriteReceiptV22>::failure(PortErrc::not_found,
                                                          "product shard not staged");
    }
    if (it->second.geometry != geometry || it->second.payload.size() != shard_payload.size() ||
        !std::equal(it->second.payload.begin(), it->second.payload.end(), shard_payload.begin())) {
      return Result<fw6::ProductWriteReceiptV22>::failure(PortErrc::conflict,
                                                          "staged product shard mismatch");
    }
    staged = std::move(it->second);
    impl_->staged_shard_bytes -= staged.payload.size();
    impl_->staged_shards.erase(it);
  }

  std::array< std::pair<segment::RecordId, Bytes>, 1> rec{
      std::make_pair(derive_w6_shard_record_id(address), staged.payload)};
  auto written = impl_->write_single_w6_segment(rec);
  if (!written) return Result<fw6::ProductWriteReceiptV22>::failure(written.error());

  {
    Bytes bind_buf;
    bind_buf.reserve(40U);
    bind_buf.insert(bind_buf.end(), address.layout_digest.begin(), address.layout_digest.end());
    put_u64(bind_buf, written.value().first);
    std::lock_guard<std::mutex> lk(impl_->meta_mu);
    auto app = impl_->meta_wal->append(kMetaWalLayoutSegmentBind,
                                       std::as_bytes(std::span<const Byte>(bind_buf)));
    if (!app) {
      return Result<fw6::ProductWriteReceiptV22>::failure(PortErrc::io_error, app.error().message);
    }
    impl_->layout_segments[address.layout_digest].push_back(written.value().first);
  }

  fw6::ProductWriteReceiptV22 unsigned_r;
  unsigned_r.version = fw6::kProductRaidV22Version;
  unsigned_r.required_features = geometry.required_features;
  unsigned_r.cluster_uuid = impl_->config.authority_scope.cluster_uuid;
  unsigned_r.authority_scope_id = impl_->config.authority_scope.authority_scope_id;
  unsigned_r.cell_uuid = address.cell_uuid;
  unsigned_r.layout_digest = address.layout_digest;
  unsigned_r.placement_epoch = address.placement_epoch;
  unsigned_r.flat_index = address.flat_index;
  unsigned_r.axis_coordinates = coords.value();
  unsigned_r.shard_bytes = geometry.shard_bytes;
  unsigned_r.shard_leaf_digest = fw6::compute_hfpx_shard_leaf(address.flat_index, staged.payload);
  unsigned_r.device_incarnation = impl_->config.device_incarnation;
  unsigned_r.signer_node_id = impl_->config.signer_node_id;
  unsigned_r.signer_key_epoch = impl_->config.signer_key_epoch;

  if (impl_->config.w6_auth != nullptr) {
    return impl_->config.w6_auth->sign_product_write_receipt_v22(unsigned_r);
  }
  auto signed_r = fw6::sign_hfwr_v22(unsigned_r, *impl_->config.local_receipt_seed);
  if (!signed_r) {
    return Result<fw6::ProductWriteReceiptV22>::failure(PortErrc::internal_error,
                                                        "sign_hfwr_v22 failed");
  }
  return Result<fw6::ProductWriteReceiptV22>::success(signed_r.value());
}

Result<Bytes> Wave6ProductLayoutStore::read_product_shard(
    const ports_w6::ProductShardAddressV22& address) const {
  if (impl_->locator_journal->is_layout_retired(address.layout_digest)) {
    return Result<Bytes>::failure(PortErrc::not_found, "HFPX layout retired");
  }
  std::lock_guard<std::mutex> lk(impl_->w6_store_mu);
  auto rd = impl_->w6_store.read(derive_w6_shard_record_id(address));
  if (!rd) return Result<Bytes>::failure(PortErrc::not_found, "product shard not found");
  return Result<Bytes>::success(std::move(rd).value());
}

Status Wave6ProductLayoutStore::persist_packed_container(
    const fw6::PackedContainerV22& container) {
  auto enc = fw6::encode_hfpc_v22(container);
  if (!enc) return Status::failure(PortErrc::invalid_argument, "invalid HFPC v2.2 container");

  std::array<std::pair<segment::RecordId, Bytes>, 1> rec{
      std::make_pair(derive_hfpc_record_id(container.container_id), std::move(enc).value())};
  auto written = impl_->write_single_w6_segment(rec);
  if (!written) return Status::failure(written.error());

  Bytes wal_buf;
  wal_buf.reserve(40U + container.entries.size() * 48U);
  wal_buf.insert(wal_buf.end(), container.container_id.begin(), container.container_id.end());
  put_u64(wal_buf, container.entries.size());
  std::set<PackedExtentRefKey> refs;
  for (const auto& e : container.entries) {
    wal_buf.insert(wal_buf.end(), e.object_id.begin(), e.object_id.end());
    put_u64(wal_buf, e.object_generation);
    put_u64(wal_buf, e.logical_offset);
    refs.insert(PackedExtentRefKey{e.object_id, e.object_generation, e.logical_offset});
  }
  std::lock_guard<std::mutex> lk(impl_->meta_mu);
  auto app = impl_->meta_wal->append(kMetaWalContainerRefsInit,
                                     std::as_bytes(std::span<const Byte>(wal_buf)));
  if (!app) return Status::failure(PortErrc::io_error, app.error().message);
  impl_->hfpc_live_refs[container.container_id] = std::move(refs);
  return Status::success();
}

Result<fw6::PackedContainerV22> Wave6ProductLayoutStore::read_packed_container(
    const Digest256& container_id) const {
  Bytes raw;
  {
    std::lock_guard<std::mutex> lk(impl_->w6_store_mu);
    auto rd = impl_->w6_store.read(derive_hfpc_record_id(container_id));
    if (!rd) {
      return Result<fw6::PackedContainerV22>::failure(PortErrc::not_found,
                                                      "HFPC container not found");
    }
    raw = std::move(rd).value();
  }
  auto dec = fw6::decode_hfpc_v22(raw);
  if (!dec || dec.value().container_id != container_id) {
    return Result<fw6::PackedContainerV22>::failure(PortErrc::corrupt_data, "corrupt HFPC");
  }
  return Result<fw6::PackedContainerV22>::success(std::move(dec).value());
}

Status Wave6ProductLayoutStore::publish_product_locator_root(
    const ports_w6::ProductLocatorCommitRootV22& commit_root,
    std::span<const fw6::ProductWriteReceiptV22> full_receipts) {
  if (commit_root.layout.container_kind == fw6::HfpxContainerKind::packed_container_hfpc) {
    auto hfpc = read_packed_container(commit_root.layout.object_or_container_id);
    if (!hfpc) return Status::failure(PortErrc::not_found, "HFPC container missing before publish");
    auto proot = fw6::compute_hfpx_packed_index_root(hfpc.value().entries,
                                                     hfpc.value().stripe_capacity_bytes);
    if (!proot || proot.value() != commit_root.layout.packed_index_root) {
      return Status::failure(PortErrc::checksum_mismatch,
                             "HFPX.packed_index_root does not match persisted HFPC");
    }
  }
  return impl_->locator_journal->publish_root(commit_root, full_receipts);
}

Result<ports_w6::ProductLocatorCommitRootV22> Wave6ProductLayoutStore::lookup_product_locator_root(
    const Digest256& object_or_container_id, std::uint64_t object_generation,
    std::uint64_t stripe_index) const {
  return impl_->locator_journal->lookup_root(
      {object_or_container_id, object_generation, stripe_index});
}

Status Wave6ProductLayoutStore::erase_physical_layout(
    const ports_w6::PhysicalLayoutEraseRequestV22& request) {
  bool has_live_hfpc_refs = false;
  if (auto layout_res = impl_->locator_journal->lookup_layout(request.address.layout_digest)) {
    if (layout_res.value().layout.container_kind == fw6::HfpxContainerKind::packed_container_hfpc) {
      has_live_hfpc_refs =
          live_packed_extent_references(layout_res.value().layout.object_or_container_id) > 0U;
    }
  }
  if (auto st = impl_->locator_journal->retire_physical_layout(request, has_live_hfpc_refs); !st) {
    return st;
  }
  std::vector<std::uint64_t> segs;
  {
    std::lock_guard<std::mutex> lk(impl_->meta_mu);
    if (auto it = impl_->layout_segments.find(request.address.layout_digest);
        it != impl_->layout_segments.end()) {
      segs = std::move(it->second);
      impl_->layout_segments.erase(it);
    }
  }
  std::lock_guard<std::mutex> lk(impl_->w6_store_mu);
  for (const std::uint64_t seg_id : segs) (void)impl_->w6_store.forget_segment(seg_id);
  return Status::success();
}

Result<Digest256> Wave6ProductLayoutStore::register_product_geometry(
    const fw6::ProductRaidGeometryV22& geometry) {
  return impl_->locator_journal->register_geometry(geometry);
}

Result<fw6::ProductRaidGeometryV22> Wave6ProductLayoutStore::lookup_product_geometry(
    const Digest256& geometry_id) const {
  return impl_->locator_journal->lookup_geometry(geometry_id);
}

Status Wave6ProductLayoutStore::stage_immutable_closure_object(
    const StagedClosureObjectV22& object) {
  if (auto st = verify_closure_object_digest(object, impl_->config.supported_features,
                                             impl_->config.committed_features);
      !st) {
    return st;
  }
  std::lock_guard<std::mutex> lk(impl_->stage_mu);
  impl_->staged_closure_objs[object.content_id] = object;
  return Status::success();
}

Result<SealedClosureReceiptV22> Wave6ProductLayoutStore::seal_immutable_closure(
    std::span<const Digest256> root_object_ids) {
  if (root_object_ids.empty()) {
    return Result<SealedClosureReceiptV22>::failure(PortErrc::invalid_argument, "empty roots");
  }
  std::set<Digest256> visited;
  std::deque<Digest256> q(root_object_ids.begin(), root_object_ids.end());
  std::vector<Digest256> closure_ids;
  std::uint64_t total_bytes = 0U;

  while (!q.empty()) {
    const Digest256 cur = q.front();
    q.pop_front();
    if (!visited.insert(cur).second) continue;
    auto obj = impl_->lookup_closure_any(cur);
    if (!obj) {
      return Result<SealedClosureReceiptV22>::failure(
          PortErrc::not_found, "missing transitive object in staged closure");
    }
    closure_ids.push_back(cur);
    total_bytes += obj.value().payload.size();

    if (obj.value().kind == StagedClosureObjectKind::hfdt_tree_v21) {
      auto n = fw6::decode_hfdt_v21(obj.value().payload);
      if (!n) return Result<SealedClosureReceiptV22>::failure(PortErrc::corrupt_data, "bad HFDT");
      if (n.value().kind == fw6::HfdtNodeKind::branch) {
        q.push_back(n.value().left_id);
        q.push_back(n.value().right_id);
      } else if (n.value().kind == fw6::HfdtNodeKind::entry &&
                 n.value().entry_kind != fw6::HfdtEntryKind::gitlink) {
        q.push_back(n.value().target_digest);
      }
    } else if (obj.value().kind == StagedClosureObjectKind::hfcm_commit_v21) {
      auto c = fw6::decode_hfcm_v21(obj.value().payload, impl_->config.supported_features,
                                    impl_->config.committed_features);
      if (!c) return Result<SealedClosureReceiptV22>::failure(PortErrc::corrupt_data, "bad HFCM");
      q.push_back(c.value().tree_root);
      q.push_back(c.value().message_object);
      if (c.value().metadata_sidecar.has_value()) q.push_back(*c.value().metadata_sidecar);
      if (c.value().imported_git_envelope.has_value()) q.push_back(*c.value().imported_git_envelope);
    } else if (obj.value().kind == StagedClosureObjectKind::hfev_event_v21) {
      auto ev = fw6::decode_hfev_v21(obj.value().payload, impl_->config.supported_features,
                                     impl_->config.committed_features);
      if (!ev) return Result<SealedClosureReceiptV22>::failure(PortErrc::corrupt_data, "bad HFEV");
      if (ev.value().body.previous_event.has_value()) q.push_back(*ev.value().body.previous_event);
    }
  }

  auto root_dig = compute_staged_closure_root_v22(closure_ids);
  if (!root_dig) return Result<SealedClosureReceiptV22>::failure(root_dig.error());

  std::vector<std::pair<segment::RecordId, Bytes>> to_seal;
  {
    std::lock_guard<std::mutex> lk(impl_->stage_mu);
    for (const auto& id : closure_ids) {
      if (auto it = impl_->staged_closure_objs.find(id); it != impl_->staged_closure_objs.end()) {
        Bytes tagged;
        tagged.reserve(1U + it->second.payload.size());
        tagged.push_back(static_cast<Byte>(it->second.kind));
        tagged.insert(tagged.end(), it->second.payload.begin(), it->second.payload.end());
        to_seal.emplace_back(derive_closure_record_id(id), std::move(tagged));
      }
    }
  }
  if (!to_seal.empty()) {
    auto wr = impl_->write_single_w6_segment(to_seal);
    if (!wr) return Result<SealedClosureReceiptV22>::failure(wr.error());
    std::lock_guard<std::mutex> lk(impl_->stage_mu);
    for (const auto& id : closure_ids) impl_->staged_closure_objs.erase(id);
  }
  return Result<SealedClosureReceiptV22>::success(SealedClosureReceiptV22{
      root_dig.value(), static_cast<std::uint32_t>(closure_ids.size()), total_bytes});
}

Result<StagedClosureObjectV22> Wave6ProductLayoutStore::read_sealed_closure_object(
    const Digest256& content_id) const {
  std::lock_guard<std::mutex> lk(impl_->w6_store_mu);
  auto rd = impl_->w6_store.read(derive_closure_record_id(content_id));
  if (!rd || rd.value().empty()) {
    return Result<StagedClosureObjectV22>::failure(PortErrc::not_found,
                                                   "sealed closure object not found");
  }
  const auto& raw = rd.value();
  if (raw[0] < 1U || raw[0] > 4U) {
    return Result<StagedClosureObjectV22>::failure(PortErrc::corrupt_data, "corrupt closure kind");
  }
  StagedClosureObjectV22 out{static_cast<StagedClosureObjectKind>(raw[0]), content_id,
                             Bytes(raw.begin() + 1, raw.end())};
  if (auto st = verify_closure_object_digest(out, impl_->config.supported_features,
                                             impl_->config.committed_features);
      !st) {
    return Result<StagedClosureObjectV22>::failure(st.error());
  }
  return Result<StagedClosureObjectV22>::success(std::move(out));
}

Result<std::vector<fw6::ProductWriteReceiptV22>> Wave6ProductLayoutStore::load_paged_receipts(
    const Digest256& layout_digest) const {
  return impl_->locator_journal->load_paged_receipts(layout_digest);
}

std::size_t Wave6ProductLayoutStore::receipt_page_count(const Digest256& layout_digest) const {
  return impl_->locator_journal->receipt_page_count(layout_digest);
}

Status Wave6ProductLayoutStore::release_packed_extent_reference(
    const Digest256& container_id, const Digest256& object_id, std::uint64_t object_generation,
    std::uint64_t logical_offset) {
  Bytes buf;
  buf.reserve(80U);
  buf.insert(buf.end(), container_id.begin(), container_id.end());
  buf.insert(buf.end(), object_id.begin(), object_id.end());
  put_u64(buf, object_generation);
  put_u64(buf, logical_offset);
  std::lock_guard<std::mutex> lk(impl_->meta_mu);
  auto app = impl_->meta_wal->append(kMetaWalContainerRefRelease,
                                     std::as_bytes(std::span<const Byte>(buf)));
  if (!app) return Status::failure(PortErrc::io_error, app.error().message);
  if (auto it = impl_->hfpc_live_refs.find(container_id); it != impl_->hfpc_live_refs.end()) {
    it->second.erase(PackedExtentRefKey{object_id, object_generation, logical_offset});
  }
  return Status::success();
}

std::size_t Wave6ProductLayoutStore::live_packed_extent_references(
    const Digest256& container_id) const {
  std::lock_guard<std::mutex> lk(impl_->meta_mu);
  auto it = impl_->hfpc_live_refs.find(container_id);
  return it == impl_->hfpc_live_refs.end() ? 0U : it->second.size();
}

Result<HedgedProductReadReportV22> Wave6ProductLayoutStore::read_product_stripe_hedged(
    const HedgedProductReadPlanV22& plan, const ports_w6::ProductErasureCodecPort& codec,
    const std::function<Result<Bytes>(const ports_w6::ProductShardAddressV22&)>& shard_fetcher)
    const {
  auto root_res = lookup_product_locator_root(plan.object_or_container_id, plan.object_generation,
                                              plan.stripe_index);
  if (!root_res) return Result<HedgedProductReadReportV22>::failure(root_res.error());
  const auto& root = root_res.value();
  auto geom_res = lookup_product_geometry(root.layout.geometry_id);
  if (!geom_res) return Result<HedgedProductReadReportV22>::failure(geom_res.error());
  const auto& geom = geom_res.value();

  auto receipts_res = load_paged_receipts(root.layout_digest);
  if (!receipts_res) return Result<HedgedProductReadReportV22>::failure(receipts_res.error());

  const std::uint32_t nc = geom.total_positions;
  std::vector<Digest256> expected_leaves(nc);
  for (const auto& r : receipts_res.value()) {
    if (r.flat_index < nc) expected_leaves[r.flat_index] = r.shard_leaf_digest;
  }

  std::vector<std::uint32_t> schedule = plan.arrival_order;
  if (schedule.empty()) {
    schedule.resize(nc);
    for (std::uint32_t i = 0U; i != nc; ++i) schedule[i] = i;
  }

  std::vector<std::uint8_t> surviving_bitmap(nc, 0U);
  std::vector<std::optional<Bytes>> surviving_shards(nc);
  HedgedProductReadReportV22 report;
  report.geometry_id = root.layout.geometry_id;
  report.layout_digest = root.layout_digest;

  for (std::size_t pos = 0U; pos != schedule.size(); ++pos) {
    const std::uint32_t flat_idx = schedule[pos];
    if (flat_idx >= nc || surviving_bitmap[flat_idx] != 0U) continue;
    ++report.shards_probed;

    const ports_w6::ProductShardAddressV22 addr{
        root.layout.cell_uuid, root.layout_digest, flat_idx, root.layout.placement_epoch,
        root.layout.allocation_gen};
    auto fetched = shard_fetcher ? shard_fetcher(addr) : read_product_shard(addr);
    if (!fetched || fetched.value().size() != geom.shard_bytes) continue;

    const Digest256 leaf = fw6::compute_hfpx_shard_leaf(flat_idx, fetched.value());
    if (leaf != expected_leaves[flat_idx]) continue;
    auto proof = build_hfpx_shard_merkle_proof(expected_leaves, flat_idx);
    if (!proof || !verify_hfpx_shard_merkle_proof(proof.value(), root.layout.shard_merkle_root)) {
      continue;
    }

    surviving_bitmap[flat_idx] = 1U;
    surviving_shards[flat_idx] = std::move(fetched).value();
    ++report.valid_shards_used;
    if (report.valid_shards_used >= geom.data_positions) {
      report.count_reached_d_before_cancel = true;
    }

    // V22-GRILL-R2-06: NEVER cancel by shard_count >= D! Ask coordinate-aware codec oracle.
    const auto cancel_cert = codec.evaluate_read_cancellation(
        geom, surviving_bitmap, plan.requested_systematic_only);
    if (cancel_cert.has_value()) {
      report.cancel_reason = cancel_cert;
      report.cancelled_inflight_reads =
          static_cast<std::uint32_t>(schedule.size() - (pos + 1U));
      break;
    }
    if (report.valid_shards_used >= geom.data_positions) {
      ++report.rank_deficient_ge_d_continuations;
    }
  }

  auto dec = codec.decode_product_stripe(
      geom, root.layout.logical_bytes, root.layout.logical_content_digest, expected_leaves,
      surviving_shards, plan.enable_residual_rank_solver);
  if (!dec) return Result<HedgedProductReadReportV22>::failure(dec.error());
  if (dec.value().outcome != ports_w6::ResidualDecodeOutcome::recovered) {
    return Result<HedgedProductReadReportV22>::failure(
        dec.value().outcome == ports_w6::ResidualDecodeOutcome::digest_mismatch
            ? PortErrc::checksum_mismatch
            : PortErrc::io_error,
        "DATA_UNAVAILABLE: unrecoverable product stripe");
  }
  if (fw6::compute_hfpx_logical_content_digest(dec.value().logical_payload) !=
      root.layout.logical_content_digest) {
    return Result<HedgedProductReadReportV22>::failure(
        PortErrc::checksum_mismatch, "decoded logical_content_digest mismatch");
  }
  report.logical_payload = std::move(dec.value().logical_payload);
  return Result<HedgedProductReadReportV22>::success(std::move(report));
}

Result<ResolvedPackedExtentV22> Wave6ProductLayoutStore::resolve_packed_extent(
    const Digest256& container_id, std::uint64_t container_generation, std::uint64_t stripe_index,
    const Digest256& object_id, std::uint64_t object_generation, std::uint64_t logical_offset,
    const ports_w6::ProductErasureCodecPort& codec) const {
  auto hfpc = read_packed_container(container_id);
  if (!hfpc) return Result<ResolvedPackedExtentV22>::failure(hfpc.error());
  auto stripe = read_product_stripe_hedged(
      HedgedProductReadPlanV22{container_id, container_generation, stripe_index, {}, false, true},
      codec);
  if (!stripe) return Result<ResolvedPackedExtentV22>::failure(stripe.error());

  for (const auto& e : hfpc.value().entries) {
    if (e.object_id == object_id && e.object_generation == object_generation &&
        e.logical_offset == logical_offset) {
      if (e.stripe_offset + e.logical_bytes > stripe.value().logical_payload.size()) {
        return Result<ResolvedPackedExtentV22>::failure(PortErrc::corrupt_data,
                                                        "HFPC slice out of stripe bounds");
      }
      const auto span = std::span<const Byte>(stripe.value().logical_payload)
                            .subspan(static_cast<std::size_t>(e.stripe_offset),
                                     static_cast<std::size_t>(e.logical_bytes));
      if (fw6::compute_blob_cid_v2(span) != e.extent_digest &&
          fw6::compute_hfpx_logical_content_digest(span) != e.extent_digest) {
        return Result<ResolvedPackedExtentV22>::failure(PortErrc::checksum_mismatch,
                                                        "HFPC extent_digest mismatch");
      }
      return Result<ResolvedPackedExtentV22>::success(
          ResolvedPackedExtentV22{e, Bytes(span.begin(), span.end()), stripe.value().layout_digest});
    }
  }
  return Result<ResolvedPackedExtentV22>::failure(PortErrc::not_found,
                                                  "extent not found in HFPC container");
}

Result<Bytes> Wave6ProductLayoutStore::read_mixed_geometry_object(
    const Digest256& object_id, std::uint64_t object_generation, std::uint64_t stripe_count,
    const ports_w6::ProductErasureCodecPort& codec) const {
  if (stripe_count == 0U) {
    return Result<Bytes>::failure(PortErrc::invalid_argument, "zero stripe_count");
  }
  Bytes assembled;
  for (std::uint64_t s = 0U; s != stripe_count; ++s) {
    auto r = read_product_stripe_hedged(
        HedgedProductReadPlanV22{object_id, object_generation, s, {}, false, true}, codec);
    if (!r) return Result<Bytes>::failure(r.error());
    assembled.insert(assembled.end(), r.value().logical_payload.begin(),
                     r.value().logical_payload.end());
  }
  return Result<Bytes>::success(std::move(assembled));
}

void Wave6ProductLayoutStore::set_voter_configs(
    format::ResolvedVoterConfig old_cfg, std::optional<format::ResolvedVoterConfig> new_cfg) {
  impl_->v20_target->set_voter_configs(old_cfg, new_cfg);
  impl_->locator_journal->set_voter_configs(std::move(old_cfg), std::move(new_cfg));
}

void Wave6ProductLayoutStore::set_authority_epoch(std::uint64_t authority_epoch) {
  impl_->locator_journal->set_authority_epoch(authority_epoch);
}

}  // namespace harnessfs::store::w6
