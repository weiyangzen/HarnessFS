#include <harnessfs/store/target/storage_target.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/store/segment/segment.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace harnessfs::store::target {
namespace {

namespace ports = platform::ports;
namespace crypto = platform::crypto;

template <std::size_t Size>
bool all_zero(const std::array<ports::Byte, Size>& arr) noexcept {
  return std::all_of(arr.begin(), arr.end(), [](ports::Byte b) { return b == 0; });
}

segment::RecordId derive_record_id(std::string_view domain, const ports::StorageObjectKey& key) noexcept {
  crypto::Blake3Hasher hasher;
  hasher.update(domain);
  hasher.update(key.content_id);
  hasher.update_le64(key.generation);
  hasher.update_le64(key.extent_index);
  const std::array<ports::Byte, 1> shard_b{key.shard_index};
  hasher.update(shard_b);
  return hasher.finalize();
}

segment::RecordId derive_shard_record_id(const ports::StorageObjectKey& key) noexcept {
  return derive_record_id({"HFS-SHARD-RECORD-v2\0", 20}, key);
}

segment::RecordId derive_header_record_id(const ports::StorageObjectKey& key) noexcept {
  return derive_record_id({"HFS-SHARD-HDR-v2\0", 17}, key);
}

ports::PortError map_segment_error(const segment::SegmentError& err) {
  using S = segment::SegmentErrc;
  auto c = ports::PortErrc::io_error;
  if (err.code == S::invalid_argument || err.code == S::record_too_large) c = ports::PortErrc::invalid_argument;
  else if (err.code == S::not_found) c = ports::PortErrc::not_found;
  else if (err.code == S::already_exists) c = ports::PortErrc::already_exists;
  else if (err.code == S::header_checksum_mismatch || err.code == S::footer_checksum_mismatch ||
           err.code == S::index_checksum_mismatch || err.code == S::payload_checksum_mismatch) c = ports::PortErrc::checksum_mismatch;
  else if (err.code == S::bad_magic || err.code == S::malformed_segment || err.code == S::incomplete_segment ||
           err.code == S::not_immutable || err.code == S::unsupported_version) c = ports::PortErrc::corrupt_data;
  else if (err.code == S::segment_full) c = ports::PortErrc::no_space;
  return ports::make_port_error(c, std::string(segment::to_string(err.code)), err.offset);
}

ports::PortError map_recovery_error(const recovery::RecoveryError& err) {
  using R = recovery::RecoveryErrc;
  auto c = ports::PortErrc::io_error;
  if (err.code == R::invalid_argument) c = ports::PortErrc::invalid_argument;
  else if (err.code == R::not_found || err.code == R::missing_segment) c = ports::PortErrc::not_found;
  else if (err.code == R::already_indexed) c = ports::PortErrc::already_exists;
  else if (err.code == R::corrupt_checkpoint || err.code == R::corrupt_wal ||
           err.code == R::corrupt_segment || err.code == R::unsupported_version) c = ports::PortErrc::corrupt_data;
  else if (err.code == R::resource_limit) c = ports::PortErrc::overloaded;
  return ports::make_port_error(c, std::string(recovery::to_string(err.code)), err.detail);
}

ports::PortError map_locator_error(const locator::LocatorError& err) {
  using L = locator::LocatorErrc;
  auto c = ports::PortErrc::io_error;
  if (err.code == L::invalid_config || err.code == L::invalid_argument || err.code == L::wrong_pg ||
      err.code == L::unsealed_encoding || err.code == L::invalid_receipt || err.code == L::receipt_mismatch) c = ports::PortErrc::invalid_argument;
  else if (err.code == L::not_found || err.code == L::erased) c = ports::PortErrc::not_found;
  else if (err.code == L::stale_epoch || err.code == L::encoding_generation_conflict || err.code == L::placement_epoch_conflict) c = ports::PortErrc::stale_epoch;
  else if (err.code == L::proof_rejected) c = ports::PortErrc::permission_denied;
  else if (err.code == L::busy || err.code == L::resource_limit) c = ports::PortErrc::overloaded;
  else if (err.code == L::corrupt_checkpoint || err.code == L::corrupt_journal || err.code == L::unsupported_version) c = ports::PortErrc::corrupt_data;
  return ports::make_port_error(c, std::string(locator::to_string(err.code)), err.offset);
}

struct StagedKey {
  ports::StorageObjectKey key{};
  ports::StorageShardTarget target{};
  friend bool operator==(const StagedKey&, const StagedKey&) = default;
};

struct StagedKeyHash {
  std::size_t operator()(const StagedKey& sk) const noexcept {
    crypto::Blake3Hasher h;
    h.update(sk.key.content_id);
    h.update_le64(sk.key.generation);
    h.update_le64(sk.key.extent_index);
    const std::array<ports::Byte, 1> idx{sk.key.shard_index};
    h.update(idx);
    h.update(sk.target.node_uuid);
    h.update(sk.target.device_uuid);
    const auto d = h.finalize();
    std::size_t out = 0;
    for (std::size_t i = 0; i < sizeof(out); ++i) out |= static_cast<std::size_t>(d[i]) << (i * 8U);
    return out;
  }
};

struct StagedEntry {
  format::PersistentHeaderV2 header{};
  ports::Bytes payload{};
  ports::Uuid cluster_uuid{};
  std::uint64_t layout_epoch{};
};

locator::DurableReceipt to_v1_receipt(const format::DurableReceiptV2& r2) noexcept {
  locator::DurableReceipt r{};
  r.cluster_uuid = r2.cluster_uuid; r.object_id = r2.object_id;
  r.data_generation = r2.data_generation; r.extent_index = r2.extent_index;
  r.layout_epoch = r2.layout_epoch; r.storage_node_uuid = r2.storage_node_uuid;
  r.device_uuid = r2.device_uuid; r.shard_index = r2.shard_index;
  r.k = r2.k; r.m = r2.m; r.payload_length = r2.payload_length;
  r.payload_blake3 = r2.payload_blake3; r.seal_sequence = r2.seal_sequence;
  return r;
}

ports::Status validate_stage_request(const ports::StageShardRequest& req) {
  if (all_zero(req.cluster_uuid) || all_zero(req.key.content_id) || req.key.generation == 0 ||
      all_zero(req.target.node_uuid) || all_zero(req.target.device_uuid) || req.layout_epoch == 0 ||
      req.payload.empty() || req.payload.size() > segment::kMaximumRecordSize) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid stage shard fields");
  }
  if (req.header.cluster_uuid != req.cluster_uuid || req.header.object_id != req.key.content_id ||
      req.header.data_generation != req.key.generation || req.header.extent_index != req.key.extent_index ||
      req.header.shard_index != req.key.shard_index || req.header.layout_epoch != req.layout_epoch ||
      req.header.payload_length != req.payload.size() || !format::encode_persistent_v2(req.header)) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "PersistentHeaderV2 mismatches request");
  }
  if (crypto::blake3_256(req.payload) != req.header.payload_blake3) {
    return ports::Status::failure(ports::PortErrc::checksum_mismatch, "payload BLAKE3 mismatch");
  }
  return ports::Status::success();
}

}  // namespace

struct LocalStorageTarget::Impl {
  LocalStorageTargetConfig config;
  recovery::RestartStore store;
  mutable std::mutex stage_mu;
  std::unordered_map<StagedKey, StagedEntry, StagedKeyHash> staged;
  std::size_t staged_bytes{0};
  std::atomic<std::uint64_t> next_segment_id{1};
  std::atomic<std::uint64_t> next_seal_seq{1};
  mutable std::mutex journal_mu;
  mutable std::unordered_map<std::uint32_t, locator::PgLocatorJournal> journals;
  mutable std::mutex voter_mu;
  std::atomic<std::uint64_t> now_boottime_ns{1};

  ports::Result<locator::PgLocatorJournal*> get_journal(std::uint32_t pg_id) const {
    std::lock_guard lock(journal_mu);
    if (auto it = journals.find(pg_id); it != journals.end()) {
      return ports::Result<locator::PgLocatorJournal*>::success(&it->second);
    }
    const auto dir = config.pg_count == 1 ? config.locator_state_directory
                                          : config.locator_state_directory / ("pg-" + std::to_string(pg_id));
    auto opened = locator::PgLocatorJournal::open(dir, pg_id, config.pg_count, config.locator_limits, config.auth);
    if (!opened) return ports::Result<locator::PgLocatorJournal*>::failure(map_locator_error(opened.error()));
    auto [ins, ok] = journals.emplace(pg_id, std::move(opened).value());
    static_cast<void>(ok);
    return ports::Result<locator::PgLocatorJournal*>::success(&ins->second);
  }
};

LocalStorageTarget::LocalStorageTarget(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
LocalStorageTarget::~LocalStorageTarget() = default;

ports::Result<std::unique_ptr<LocalStorageTarget>> LocalStorageTarget::open(LocalStorageTargetConfig config) {
  if (config.segment_directory.empty() || config.index_state_directory.empty() ||
      config.locator_state_directory.empty() || config.pg_count == 0 ||
      config.next_segment_id == 0 || config.signer_key_epoch == 0) {
    return ports::Result<std::unique_ptr<LocalStorageTarget>>::failure(ports::PortErrc::invalid_argument, "invalid config");
  }
  std::error_code ec;
  for (const auto& d : {config.segment_directory, config.index_state_directory, config.locator_state_directory}) {
    std::filesystem::create_directories(d, ec);
    if (ec) return ports::Result<std::unique_ptr<LocalStorageTarget>>::failure(ports::PortErrc::io_error, ec.message());
  }
  auto store_res = recovery::RestartStore::open(config.segment_directory, config.index_state_directory, config.recovery_limits);
  if (!store_res) return ports::Result<std::unique_ptr<LocalStorageTarget>>::failure(map_recovery_error(store_res.error()));

  auto impl = std::make_unique<Impl>();
  impl->config = std::move(config); impl->store = std::move(store_res).value();
  impl->now_boottime_ns.store(impl->config.now_boottime_ns, std::memory_order_relaxed);
  std::uint64_t max_seg = 0;
  for (const auto& loc : impl->store.entries()) max_seg = std::max(max_seg, loc.segment_id);
  impl->next_segment_id.store(std::max(impl->config.next_segment_id, max_seg + 1), std::memory_order_relaxed);
  if (impl->config.pg_count == 1) {
    if (auto j = impl->get_journal(0); !j) return ports::Result<std::unique_ptr<LocalStorageTarget>>::failure(j.error());
  }
  return ports::Result<std::unique_ptr<LocalStorageTarget>>::success(std::unique_ptr<LocalStorageTarget>(new LocalStorageTarget(std::move(impl))));
}

ports::Status LocalStorageTarget::stage_shard(const ports::StageShardRequest& request) {
  if (!impl_) return ports::Status::failure(ports::PortErrc::invalid_argument, "closed");
  if (auto st = validate_stage_request(request); !st) return st;
  std::lock_guard lock(impl_->stage_mu);
  const StagedKey sk{request.key, request.target};
  const auto existing = impl_->staged.find(sk);
  const std::size_t existing_sz = existing != impl_->staged.end() ? existing->second.payload.size() : 0;
  if (existing == impl_->staged.end() && impl_->staged.size() >= impl_->config.max_staged_shards) return ports::Status::failure(ports::PortErrc::overloaded, "max_staged_shards reached");
  if (request.payload.size() > existing_sz && request.payload.size() - existing_sz > impl_->config.max_staged_bytes - impl_->staged_bytes) return ports::Status::failure(ports::PortErrc::overloaded, "max_staged_bytes reached");
  impl_->staged_bytes = impl_->staged_bytes - existing_sz + request.payload.size();
  impl_->staged[sk] = StagedEntry{request.header, ports::Bytes(request.payload.begin(), request.payload.end()), request.cluster_uuid, request.layout_epoch};
  return ports::Status::success();
}

ports::Result<ports::SealedShardInfo> LocalStorageTarget::seal_shard(const ports::StageShardRequest& request) {
  if (!impl_) return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::invalid_argument, "closed");
  if (auto st = validate_stage_request(request); !st) return ports::Result<ports::SealedShardInfo>::failure(st.error());
  if (impl_->config.auth == nullptr && !impl_->config.local_signing_seed.has_value()) {
    return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::unauthenticated, "no receipt signer");
  }

  StagedEntry staged_entry;
  {
    std::lock_guard lock(impl_->stage_mu);
    auto it = impl_->staged.find(StagedKey{request.key, request.target});
    if (it == impl_->staged.end()) return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::not_found, "unstaged");
    if (it->second.header != request.header || it->second.payload.size() != request.payload.size() ||
        !std::equal(it->second.payload.begin(), it->second.payload.end(), request.payload.begin())) {
      return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::conflict, "staged payload mismatch");
    }
    staged_entry = std::move(it->second);
    impl_->staged_bytes -= staged_entry.payload.size();
    impl_->staged.erase(it);
  }

  auto hdr_res = format::encode_persistent_v2(staged_entry.header);
  if (!hdr_res) return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::invalid_argument, "bad header");
  const auto& hdr_bytes = hdr_res.value();

  auto writer_res = segment::Result<segment::SegmentWriter>::failure(segment::SegmentErrc::already_exists);
  for (int attempts = 0; attempts < 64; ++attempts) {
    const auto seg_id = impl_->next_segment_id.fetch_add(1, std::memory_order_relaxed);
    writer_res = segment::SegmentWriter::create(impl_->config.segment_directory, seg_id);
    if (writer_res || writer_res.error().code != segment::SegmentErrc::already_exists) break;
  }
  if (!writer_res) return ports::Result<ports::SealedShardInfo>::failure(map_segment_error(writer_res.error()));
  auto writer = std::move(writer_res).value();

  const auto data_id = derive_shard_record_id(request.key);
  std::size_t record_count = 1;
  if (hdr_bytes.size() + staged_entry.payload.size() <= segment::kMaximumRecordSize) {
    ports::Bytes combined;
    combined.reserve(hdr_bytes.size() + staged_entry.payload.size());
    combined.insert(combined.end(), hdr_bytes.begin(), hdr_bytes.end());
    combined.insert(combined.end(), staged_entry.payload.begin(), staged_entry.payload.end());
    if (auto app = writer.append(data_id, combined); !app) return ports::Result<ports::SealedShardInfo>::failure(map_segment_error(app.error()));
  } else {
    if (auto app_hdr = writer.append(derive_header_record_id(request.key), hdr_bytes); !app_hdr) return ports::Result<ports::SealedShardInfo>::failure(map_segment_error(app_hdr.error()));
    if (auto app_data = writer.append(data_id, staged_entry.payload); !app_data) return ports::Result<ports::SealedShardInfo>::failure(map_segment_error(app_data.error()));
    record_count = 2;
  }
  auto sealed = writer.seal();
  if (!sealed) return ports::Result<ports::SealedShardInfo>::failure(map_segment_error(sealed.error()));

  format::DurableReceiptV2 unsigned_receipt{
      format::kReceiptV2Version, request.cluster_uuid, request.key.content_id, request.key.generation,
      request.key.extent_index, request.layout_epoch, request.target.node_uuid, request.target.device_uuid,
      request.key.shard_index, staged_entry.header.k, staged_entry.header.m,
      static_cast<std::uint32_t>(staged_entry.payload.size()), staged_entry.header.payload_blake3,
      impl_->next_seal_seq.fetch_add(1, std::memory_order_relaxed), impl_->config.signer_key_epoch, {}};

  format::DurableReceiptV2 signed_receipt{};
  if (impl_->config.auth != nullptr) {
    auto sr = impl_->config.auth->sign_receipt_v2(unsigned_receipt);
    if (!sr) return ports::Result<ports::SealedShardInfo>::failure(sr.error());
    signed_receipt = std::move(sr).value();
  } else {
    auto sr = format::sign_receipt_v2(unsigned_receipt, *impl_->config.local_signing_seed);
    if (!sr) return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::internal_error, "sign failed");
    signed_receipt = std::move(sr).value();
  }

  std::vector<format::DurableReceiptV2> receipts(record_count, signed_receipt);
  if (auto st = impl_->store.admit_with_receipts(sealed.value().path, receipts); !st) return ports::Result<ports::SealedShardInfo>::failure(map_recovery_error(st.error));
  return ports::Result<ports::SealedShardInfo>::success(ports::SealedShardInfo{request.target, sealed.value().segment_id, signed_receipt});
}

ports::Result<ports::ReadShardResult> LocalStorageTarget::read_shard(const ports::ReadShardRequest& request) const {
  if (!impl_ || all_zero(request.key.content_id) || request.key.generation == 0) {
    return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::invalid_argument, "invalid key");
  }
  const auto data_id = derive_shard_record_id(request.key), hdr_id = derive_header_record_id(request.key);
  format::PersistentHeaderV2 header{};
  ports::Bytes payload;
  const auto hdr_loc = impl_->store.lookup(hdr_id), data_loc = impl_->store.lookup(data_id);
  if (hdr_loc && data_loc && hdr_loc.value().segment_id == data_loc.value().segment_id) {
    auto hb = impl_->store.read(hdr_id);
    if (!hb) return ports::Result<ports::ReadShardResult>::failure(map_recovery_error(hb.error()));
    auto dec = format::decode_persistent_v2(hb.value(), impl_->config.committed_features, impl_->config.committed_features);
    if (!dec) return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::corrupt_data, "bad companion header");
    header = dec.value();
    auto db = impl_->store.read(data_id);
    if (!db) return ports::Result<ports::ReadShardResult>::failure(map_recovery_error(db.error()));
    payload = std::move(db).value();
  } else {
    auto combined = impl_->store.read(data_id);
    if (!combined) return ports::Result<ports::ReadShardResult>::failure(map_recovery_error(combined.error()));
    if (combined.value().size() <= format::kPersistentV2FrameSize) return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::corrupt_data, "truncated inline shard");
    auto dec = format::decode_persistent_v2(std::span<const ports::Byte>(combined.value()).first(format::kPersistentV2FrameSize), impl_->config.committed_features, impl_->config.committed_features);
    if (!dec) return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::corrupt_data, "bad inline header");
    header = dec.value();
    payload.assign(combined.value().begin() + static_cast<std::ptrdiff_t>(format::kPersistentV2FrameSize), combined.value().end());
  }
  if (payload.size() != header.payload_length || header.object_id != request.key.content_id ||
      header.data_generation != request.key.generation || header.extent_index != request.key.extent_index ||
      header.shard_index != request.key.shard_index) {
    return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::corrupt_data, "header identity mismatch");
  }
  if (request.expected_layout_epoch != 0 && header.layout_epoch != request.expected_layout_epoch) return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::stale_epoch, "layout_epoch mismatch");
  if (request.verify_checksum && crypto::blake3_256(payload) != header.payload_blake3) return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::checksum_mismatch, "payload BLAKE3 mismatch");
  return ports::Result<ports::ReadShardResult>::success(ports::ReadShardResult{header, std::move(payload)});
}

ports::Status LocalStorageTarget::verify_receipt(const format::DurableReceiptV2& receipt) const {
  if (!impl_) return ports::Status::failure(ports::PortErrc::invalid_argument, "closed");
  if (!format::encode_receipt_v2(receipt)) return ports::Status::failure(ports::PortErrc::invalid_argument, "malformed receipt");
  if (impl_->config.auth != nullptr) return impl_->config.auth->verify_receipt_v2(receipt);
  if (impl_->config.local_public_key.has_value()) {
    return format::verify_receipt_v2_signature(receipt, *impl_->config.local_public_key)
               ? ports::Status::success()
               : ports::Status::failure(ports::PortErrc::unauthenticated, "Ed25519 sig mismatch");
  }
  return ports::Status::failure(ports::PortErrc::unauthenticated, "no receipt verifier configured");
}

ports::Status LocalStorageTarget::publish_locator(const ports::LocatorRecord& record) {
  if (!impl_ || all_zero(record.key.content_id) || record.key.generation == 0 ||
      record.layout_epoch == 0 || record.sealed_shards.empty()) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid LocatorRecord");
  }
  const locator::ObjectKey obj_key{record.key.content_id, record.key.generation, record.key.extent_index};
  auto j_res = impl_->get_journal(locator::PgLocatorJournal::pg_for(obj_key, impl_->config.pg_count));
  if (!j_res) return ports::Status::failure(j_res.error());
  auto* journal = j_res.value();

  locator::EncodingCandidate candidate{};
  candidate.object = obj_key;
  candidate.cluster_uuid = record.sealed_shards.front().receipt_v2.cluster_uuid;
  candidate.layout_epoch = record.layout_epoch;
  candidate.extent_index = record.key.extent_index;
  candidate.data_shards = record.sealed_shards.front().receipt_v2.k;
  candidate.parity_shards = record.sealed_shards.front().receipt_v2.m;
  candidate.shards.reserve(record.sealed_shards.size());
  for (const auto& sealed : record.sealed_shards) {
    if (auto vst = verify_receipt(sealed.receipt_v2); !vst) return vst;
    const auto& r2 = sealed.receipt_v2;
    if (r2.object_id != record.key.content_id || r2.data_generation != record.key.generation ||
        r2.extent_index != record.key.extent_index || r2.layout_epoch != record.layout_epoch ||
        r2.storage_node_uuid != sealed.location.node_uuid || r2.device_uuid != sealed.location.device_uuid ||
        sealed.segment_id == 0) {
      return ports::Status::failure(ports::PortErrc::invalid_argument, "SealedShardInfo mismatches receipt_v2");
    }
    locator::PhysicalShard ps{sealed.location.node_uuid, sealed.location.device_uuid, sealed.segment_id,
                              0, r2.payload_length, r2.shard_index, r2.payload_blake3, r2.seal_sequence};
    candidate.shards.push_back({ps, to_v1_receipt(r2), r2});
  }

  locator::LocatorEpoch expected_epoch = 0;
  std::uint64_t next_gen = 1;
  if (auto pinned = journal->pin(obj_key); pinned) {
    expected_epoch = pinned.value().epoch();
    next_gen = pinned.value().encoding().generation() + 1;
  } else if (pinned.error().code != locator::LocatorErrc::not_found) {
    return ports::Status::failure(map_locator_error(pinned.error()));
  }
  candidate.encoding_generation = next_gen;

  if (impl_->config.raft_log != nullptr && impl_->config.authority_scope.has_value()) {
    ports::RaftProposeRequest prop{*impl_->config.authority_scope, {}, 0, 0, 1, impl_->config.committed_features, {}};
    if (auto pr = impl_->config.raft_log->propose(prop); !pr) return ports::Status::failure(pr.error());
  }
  auto rel = journal->relocate(obj_key, expected_epoch, candidate);
  return rel ? ports::Status::success() : ports::Status::failure(map_locator_error(rel.error()));
}

ports::Result<ports::LocatorRecord> LocalStorageTarget::lookup_locator(const ports::StorageObjectKey& key) const {
  if (!impl_ || all_zero(key.content_id) || key.generation == 0) {
    return ports::Result<ports::LocatorRecord>::failure(ports::PortErrc::invalid_argument, "invalid key");
  }
  if (impl_->config.raft_log != nullptr && impl_->config.authority_scope.has_value()) {
    if (auto b = impl_->config.raft_log->verify_read_barrier(*impl_->config.authority_scope,
                                                             impl_->now_boottime_ns.load(std::memory_order_relaxed));
        !b) {
      return ports::Result<ports::LocatorRecord>::failure(b.error());
    }
  }
  const locator::ObjectKey obj_key{key.content_id, key.generation, key.extent_index};
  auto j_res = impl_->get_journal(locator::PgLocatorJournal::pg_for(obj_key, impl_->config.pg_count));
  if (!j_res) return ports::Result<ports::LocatorRecord>::failure(j_res.error());
  auto pinned = j_res.value()->pin(obj_key);
  if (!pinned) return ports::Result<ports::LocatorRecord>::failure(map_locator_error(pinned.error()));
  const auto& enc = pinned.value().encoding();
  if (enc.extent_index() != key.extent_index) {
    return ports::Result<ports::LocatorRecord>::failure(ports::PortErrc::corrupt_data, "extent_index mismatch");
  }
  ports::LocatorRecord out{key, enc.layout_epoch(), {}};
  const auto shards = enc.shards();
  const auto receipts = enc.receipts();
  if (shards.size() != receipts.size()) return ports::Result<ports::LocatorRecord>::failure(ports::PortErrc::corrupt_data, "receipt count mismatch");
  out.sealed_shards.reserve(shards.size());
  for (std::size_t i = 0; i != shards.size(); ++i) {
    out.sealed_shards.push_back({{shards[i].storage_node, shards[i].device}, shards[i].segment_id, receipts[i]});
  }
  return ports::Result<ports::LocatorRecord>::success(std::move(out));
}

ports::Status LocalStorageTarget::erase(const ports::EraseProofRequest& request) {
  if (!impl_ || all_zero(request.key.content_id) || request.key.generation == 0) return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid erase key");
  if (request.gc_proof.quorum_cert != request.quorum_cert) return ports::Status::failure(ports::PortErrc::permission_denied, "quorum_cert mismatches gc_proof");
  locator::EraseAuthorization authz{};
  {
    std::lock_guard lock(impl_->voter_mu);
    if (!impl_->config.old_voter_config.has_value()) return ports::Status::failure(ports::PortErrc::permission_denied, "no old_voter_config");
    authz.old_config = *impl_->config.old_voter_config;
    authz.new_config = impl_->config.new_voter_config;
  }
  authz.gc_proof = request.gc_proof; authz.committed_features = impl_->config.committed_features;
  authz.auth = impl_->config.auth; authz.prover = impl_->config.raft_log;
  authz.scope = impl_->config.authority_scope;
  authz.now_boottime_ns = impl_->now_boottime_ns.load(std::memory_order_relaxed);
  const locator::ObjectKey obj_key{request.key.content_id, request.key.generation, request.key.extent_index};
  auto j_res = impl_->get_journal(locator::PgLocatorJournal::pg_for(obj_key, impl_->config.pg_count));
  if (!j_res) return ports::Status::failure(j_res.error());
  auto er_res = j_res.value()->erase(obj_key, request.gc_proof.blake3_proof, authz);
  return er_res ? ports::Status::success() : ports::Status::failure(map_locator_error(er_res.error()));
}

ports::Status LocalStorageTarget::forget_segment(std::uint64_t segment_id) {
  if (!impl_ || segment_id == 0) return ports::Status::failure(ports::PortErrc::invalid_argument, "invalid segment_id");
  const auto st = impl_->store.forget_segment(segment_id);
  return st ? ports::Status::success() : ports::Status::failure(map_recovery_error(st.error));
}

const recovery::RestartStore& LocalStorageTarget::store() const noexcept { static const recovery::RestartStore empty; return impl_ ? impl_->store : empty; }
std::size_t LocalStorageTarget::staged_count() const noexcept {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->stage_mu);
  return impl_->staged.size();
}
ports::Status LocalStorageTarget::checkpoint_all() {
  if (!impl_) return ports::Status::failure(ports::PortErrc::invalid_argument, "closed");
  if (const auto st = impl_->store.checkpoint(); !st) return ports::Status::failure(map_recovery_error(st.error));
  std::lock_guard lock(impl_->journal_mu);
  for (auto& [pg_id, j] : impl_->journals) {
    static_cast<void>(pg_id);
    if (const auto st = j.checkpoint(); !st) return ports::Status::failure(map_locator_error(st.error));
  }
  return ports::Status::success();
}
void LocalStorageTarget::set_voter_configs(format::ResolvedVoterConfig old_cfg, std::optional<format::ResolvedVoterConfig> new_cfg) {
  if (!impl_) return;
  std::lock_guard lock(impl_->voter_mu);
  impl_->config.old_voter_config = std::move(old_cfg); impl_->config.new_voter_config = std::move(new_cfg);
}
void LocalStorageTarget::set_now_boottime_ns(std::uint64_t now_ns) noexcept {
  if (impl_) impl_->now_boottime_ns.store(now_ns, std::memory_order_relaxed);
}

}  // namespace harnessfs::store::target
