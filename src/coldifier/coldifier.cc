#include <harnessfs/coldifier/coldifier.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::coldifier {
namespace {

constexpr std::string_view kProgressMagic = "HFSCLD02";
constexpr std::uint32_t kProgressVersion = 2;
constexpr std::uint32_t kWalRecordTypeProgress = 0x434C4432U;
constexpr std::size_t kMaximumProgressBytes = 64U * 1024U;
constexpr std::size_t kMaximumColdShards = 6;

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift != 32; shift += 8) {
      bytes_.push_back(static_cast<Byte>(value >> shift));
    }
  }
  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      bytes_.push_back(static_cast<Byte>(value >> shift));
    }
  }
  void text(std::string_view value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  template <std::size_t Size>
  void fixed(const std::array<Byte, Size>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void span(std::span<const Byte> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] const Bytes& bytes() const noexcept { return bytes_; }
  [[nodiscard]] Bytes take() && { return std::move(bytes_); }

 private:
  Bytes bytes_;
};

class Reader {
 public:
  explicit Reader(std::span<const Byte> bytes) : bytes_(bytes) {}
  bool u8(std::uint8_t& value) {
    if (remaining() < 1) return false;
    value = bytes_[offset_++];
    return true;
  }
  bool u32(std::uint32_t& value) {
    if (remaining() < 4) return false;
    value = 0;
    for (unsigned shift = 0; shift != 32; shift += 8) {
      value |= static_cast<std::uint32_t>(bytes_[offset_++]) << shift;
    }
    return true;
  }
  bool u64(std::uint64_t& value) {
    if (remaining() < 8) return false;
    value = 0;
    for (unsigned shift = 0; shift != 64; shift += 8) {
      value |= static_cast<std::uint64_t>(bytes_[offset_++]) << shift;
    }
    return true;
  }
  bool text(std::string_view value) {
    if (remaining() < value.size() ||
        !std::equal(value.begin(), value.end(), bytes_.begin() + offset_)) {
      return false;
    }
    offset_ += value.size();
    return true;
  }
  template <std::size_t Size>
  bool fixed(std::array<Byte, Size>& value) {
    if (remaining() < Size) return false;
    std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_), Size,
                value.begin());
    offset_ += Size;
    return true;
  }
  bool take(std::size_t size, Bytes& value) {
    if (remaining() < size) return false;
    value.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
                 bytes_.begin() + static_cast<std::ptrdiff_t>(offset_ + size));
    offset_ += size;
    return true;
  }
  [[nodiscard]] std::size_t remaining() const noexcept {
    return bytes_.size() - offset_;
  }

 private:
  std::span<const Byte> bytes_;
  std::size_t offset_{};
};

Digest256 fingerprint(const ConversionTask& task) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update("HFSCLDT2");
  h.update_le64(task.operation_id);
  h.update(task.object.content_id);
  h.update_le64(task.object.object_generation);
  h.update_le64(task.inode);
  h.update_le64(task.extent_index);
  h.update_le32(task.pg_index);
  h.update_le32(task.logical_length);
  h.update(task.content_root);
  h.update(task.cluster_uuid);
  h.update_le64(task.expected_locator_epoch);
  h.update_le64(task.source_encoding_generation);
  h.update_le64(task.source_layout_epoch);
  const std::array<Byte, 2> prot{static_cast<Byte>(task.source_protection),
                                 static_cast<Byte>(task.target_layout.geometry.family)};
  h.update(prot);
  h.update_le32(task.target_layout.pg_index);
  h.update_le64(task.target_layout.layout_epoch);
  h.update_le16(task.target_layout.geometry.k);
  h.update_le16(task.target_layout.geometry.m);
  h.update_le32(static_cast<std::uint32_t>(task.target_layout.targets.size()));
  for (const auto& t : task.target_layout.targets) {
    h.update(t.node_uuid);
    h.update(t.device_uuid);
  }
  h.update_le64(task.target_encoding_generation);
  return h.finalize();
}

bool accepted_cold_geometry(const platform::ports::CodecGeometry& g) noexcept {
  return (g.family == platform::ports::CodecFamily::xor_p && (g.k == 2 || g.k == 3) && g.m == 1) ||
         (g.family == platform::ports::CodecFamily::reed_solomon_pq && g.k == 2 && g.m == 2);
}

Errc validate_task(const ConversionTask& t) {
  if (t.operation_id == 0 || all_zero(t.object.content_id) ||
      t.object.object_generation == 0 || all_zero(t.content_root) ||
      all_zero(t.cluster_uuid) || t.expected_locator_epoch == 0 ||
      t.source_encoding_generation == 0 || t.source_layout_epoch == 0 ||
      t.logical_length != format::kMaximumLogicalRecord ||
      t.target_layout.pg_index != t.pg_index ||
      t.target_layout.layout_epoch < t.source_layout_epoch ||
      t.target_encoding_generation <= t.source_encoding_generation ||
      (t.source_protection != SourceProtection::rep2 &&
       t.source_protection != SourceProtection::rep3)) {
    return Errc::invalid_task;
  }
  const auto& g = t.target_layout.geometry;
  if (!platform::ports::validate_codec_geometry(g).ok()) return Errc::invalid_task;
  if (!accepted_cold_geometry(g)) return Errc::not_coldifiable;
  if (t.target_layout.targets.size() != static_cast<std::size_t>(g.k) + g.m) {
    return Errc::invalid_task;
  }
  std::set<Uuid> nodes, devices;
  for (const auto& tgt : t.target_layout.targets) {
    if (all_zero(tgt.node_uuid) || all_zero(tgt.device_uuid) ||
        !nodes.insert(tgt.node_uuid).second || !devices.insert(tgt.device_uuid).second) {
      return Errc::invalid_task;
    }
  }
  return Errc::none;
}

std::size_t seal_count(const Progress& progress) noexcept {
  return static_cast<std::size_t>(std::count_if(
      progress.seals.begin(), progress.seals.end(),
      [](const auto& seal) { return seal.has_value(); }));
}

bool valid_phase(Phase phase) noexcept {
  return phase == Phase::prepared || phase == Phase::sealing ||
         phase == Phase::sealed || phase == Phase::committed;
}

bool valid_progress(const Progress& progress) {
  if (progress.operation_id == 0 || all_zero(progress.task_fingerprint) ||
      !valid_phase(progress.phase) || progress.seals.empty() ||
      progress.seals.size() > kMaximumColdShards) {
    return false;
  }
  const auto count = seal_count(progress);
  if (progress.phase == Phase::prepared) {
    return count == 0 && progress.committed_locator_epoch == 0;
  }
  if (progress.phase == Phase::sealing) {
    return count != 0 && count < progress.seals.size() &&
           progress.committed_locator_epoch == 0;
  }
  if (progress.phase == Phase::sealed) {
    return count == progress.seals.size() &&
           progress.committed_locator_epoch == 0;
  }
  return count == progress.seals.size() &&
         progress.committed_locator_epoch != 0;
}

Errc monotonic_update(const Progress& prior, const Progress& next) {
  if (!valid_progress(prior) || !valid_progress(next)) {
    return Errc::corrupt_progress;
  }
  if (prior.operation_id != next.operation_id ||
      prior.task_fingerprint != next.task_fingerprint ||
      prior.seals.size() != next.seals.size()) {
    return Errc::operation_conflict;
  }
  if (static_cast<std::uint8_t>(next.phase) <
      static_cast<std::uint8_t>(prior.phase)) {
    return Errc::operation_conflict;
  }
  for (std::size_t index = 0; index != prior.seals.size(); ++index) {
    if (prior.seals[index] && prior.seals[index] != next.seals[index]) {
      return Errc::operation_conflict;
    }
  }
  if (prior.committed_locator_epoch != 0 &&
      prior.committed_locator_epoch != next.committed_locator_epoch) {
    return Errc::operation_conflict;
  }
  return Errc::none;
}

Bytes encode_progress(const Progress& progress) {
  if (!valid_progress(progress)) return {};
  Writer writer;
  writer.text(kProgressMagic);
  writer.u32(kProgressVersion);
  writer.u64(progress.operation_id);
  writer.fixed(progress.task_fingerprint);
  writer.u8(static_cast<std::uint8_t>(progress.phase));
  writer.u8(static_cast<std::uint8_t>(progress.seals.size()));
  writer.u64(progress.committed_locator_epoch);
  for (const auto& optional_seal : progress.seals) {
    writer.u8(optional_seal ? 1 : 0);
    if (!optional_seal) continue;
    writer.fixed(optional_seal->location.node_uuid);
    writer.fixed(optional_seal->location.device_uuid);
    writer.u64(optional_seal->segment_id);
    auto receipt = format::encode_receipt_v2(optional_seal->receipt_v2);
    if (!receipt || receipt.value().size() > 4096) return {};
    writer.u32(static_cast<std::uint32_t>(receipt.value().size()));
    writer.span(receipt.value());
  }
  return std::move(writer).take();
}

Result<Progress> decode_progress(std::span<const Byte> bytes) {
  if (bytes.size() < 62 || bytes.size() > kMaximumProgressBytes) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  Reader reader(bytes);
  std::uint32_t version{};
  std::uint8_t phase{};
  std::uint8_t count{};
  Progress progress;
  if (!reader.text(kProgressMagic) || !reader.u32(version) ||
      version != kProgressVersion || !reader.u64(progress.operation_id) ||
      !reader.fixed(progress.task_fingerprint) || !reader.u8(phase) ||
      !reader.u8(count) || count == 0 || count > kMaximumColdShards ||
      !reader.u64(progress.committed_locator_epoch)) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  progress.phase = static_cast<Phase>(phase);
  progress.seals.resize(count);
  for (std::size_t index = 0; index != count; ++index) {
    std::uint8_t present{};
    if (!reader.u8(present) || present > 1) return Result<Progress>::failure(Errc::corrupt_progress);
    if (present == 0) continue;
    platform::ports::SealedShardInfo seal;
    std::uint32_t receipt_size{};
    Bytes receipt_bytes;
    if (!reader.fixed(seal.location.node_uuid) ||
        !reader.fixed(seal.location.device_uuid) ||
        !reader.u64(seal.segment_id) || !reader.u32(receipt_size) ||
        receipt_size > 4096 || !reader.take(receipt_size, receipt_bytes)) {
      return Result<Progress>::failure(Errc::corrupt_progress);
    }
    auto receipt = format::decode_receipt_v2(receipt_bytes);
    if (!receipt) return Result<Progress>::failure(Errc::corrupt_progress);
    seal.receipt_v2 = std::move(receipt).value();
    progress.seals[index] = std::move(seal);
  }
  if (reader.remaining() != 0 || !valid_progress(progress)) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  return Result<Progress>::success(std::move(progress));
}

Errc map_wal_errc(platform::wal::WalErrc code) noexcept {
  switch (code) {
    case platform::wal::WalErrc::lock_busy: return Errc::journal_busy;
    case platform::wal::WalErrc::corrupt_wal:
    case platform::wal::WalErrc::corrupt_superblock: return Errc::corrupt_progress;
    case platform::wal::WalErrc::invalid_argument: return Errc::invalid_task;
    default: return Errc::journal_failure;
  }
}

bool seal_matches(const platform::ports::SealedShardInfo& seal, const ConversionTask& t,
                  std::size_t expected_bytes, const Digest256& digest, std::size_t idx) noexcept {
  if (idx >= t.target_layout.targets.size()) return false;
  const auto& tgt = t.target_layout.targets[idx];
  const auto& r = seal.receipt_v2;
  return seal.location.node_uuid == tgt.node_uuid && seal.location.device_uuid == tgt.device_uuid &&
         seal.segment_id != 0 && r.cluster_uuid == t.cluster_uuid &&
         r.object_id == t.object.content_id && r.data_generation == t.object.object_generation &&
         r.extent_index == t.extent_index && r.layout_epoch == t.target_layout.layout_epoch &&
         r.storage_node_uuid == tgt.node_uuid && r.device_uuid == tgt.device_uuid &&
         r.shard_index == idx && r.k == t.target_layout.geometry.k &&
         r.m == t.target_layout.geometry.m && r.payload_length == expected_bytes &&
         r.payload_blake3 == digest && r.seal_sequence != 0 && r.signer_key_epoch != 0 &&
         static_cast<bool>(format::encode_receipt_v2(r));
}

struct BudgetLeaseGuard {
  platform::ports::SchedulerBudgetPort* port{};
  std::uint64_t lease_id{};
  ~BudgetLeaseGuard() {
    if (port != nullptr && lease_id != 0) (void)port->release_budget(lease_id);
  }
};

}  // namespace

LayoutDecision community_layout(platform::ports::PlacementPolicy policy,
                                std::size_t storage_nodes) noexcept {
  using platform::ports::CodecFamily;
  using platform::ports::CodecGeometry;
  using platform::ports::PlacementPolicy;
  if (storage_nodes < 2 || storage_nodes > 4) {
    return {LayoutDisposition::unsupported_topology, std::nullopt};
  }
  if (policy == PlacementPolicy::raid5) {
    if (storage_nodes == 2) return {LayoutDisposition::rep2_only, std::nullopt};
    return {LayoutDisposition::cold,
            CodecGeometry{CodecFamily::xor_p, static_cast<std::uint16_t>(storage_nodes == 3 ? 2 : 3), 1, {}, {}}};
  }
  if (policy == PlacementPolicy::raid6) {
    if (storage_nodes == 2) return {LayoutDisposition::unavailable, std::nullopt};
    if (storage_nodes == 3) return {LayoutDisposition::rep3_only, std::nullopt};
    return {LayoutDisposition::cold, CodecGeometry{CodecFamily::reed_solomon_pq, 2, 2, {}, {}}};
  }
  return {LayoutDisposition::unavailable, std::nullopt};
}

struct MemoryJournal::Impl {
  std::mutex mutex;
  std::map<OperationId, Progress> records;
};

MemoryJournal::MemoryJournal() : impl_(std::make_unique<Impl>()) {}
MemoryJournal::~MemoryJournal() = default;
MemoryJournal::MemoryJournal(MemoryJournal&&) noexcept = default;
MemoryJournal& MemoryJournal::operator=(MemoryJournal&&) noexcept = default;

Result<std::optional<Progress>> MemoryJournal::load(OperationId operation_id) {
  if (!impl_ || operation_id == 0) {
    return Result<std::optional<Progress>>::failure(Errc::invalid_task);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->records.find(operation_id);
  if (found == impl_->records.end()) {
    return Result<std::optional<Progress>>::success(std::nullopt);
  }
  return Result<std::optional<Progress>>::success(found->second);
}

Status MemoryJournal::store(const Progress& progress) {
  if (!impl_ || !valid_progress(progress)) {
    return Status::failure(Errc::corrupt_progress);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->records.find(progress.operation_id);
  if (found != impl_->records.end()) {
    const auto error = monotonic_update(found->second, progress);
    if (error != Errc::none) return Status::failure(error);
  }
  impl_->records.insert_or_assign(progress.operation_id, progress);
  return Status::success();
}

struct WalJournal::Impl {
  std::mutex mutex;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::map<OperationId, Progress> records;
};

WalJournal::WalJournal(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}
WalJournal::~WalJournal() = default;
WalJournal::WalJournal(WalJournal&&) noexcept = default;
WalJournal& WalJournal::operator=(WalJournal&&) noexcept = default;

Result<std::unique_ptr<WalJournal>> WalJournal::open(std::filesystem::path directory) {
  platform::wal::WalOptions opts;
  opts.lock_filename = "coldifier.lock";
  opts.wal_filename = "coldifier.wal";
  return open(std::move(directory), std::move(opts));
}

Result<std::unique_ptr<WalJournal>> WalJournal::open(
    std::filesystem::path directory, platform::wal::WalOptions options) {
  if (directory.empty()) return Result<std::unique_ptr<WalJournal>>::failure(Errc::invalid_task);
  if (options.lock_filename == "wal.lock") options.lock_filename = "coldifier.lock";
  if (options.wal_filename == "wal.log") options.wal_filename = "coldifier.wal";
  options.recovery_policy = platform::wal::RecoveryPolicy::salvage_corrupt_tail;
  options.group_commit.mode = platform::wal::CoalesceMode::immediate;

  auto impl = std::make_unique<Impl>();
  auto replay_cb = [&records = impl->records](const platform::wal::WalRecordView& rec) {
    if (rec.record_type != kWalRecordTypeProgress) {
      return platform::wal::Status::failure(platform::wal::WalErrc::corrupt_wal, 0, "bad type");
    }
    auto dec = decode_progress({reinterpret_cast<const Byte*>(rec.payload.data()), rec.payload.size()});
    if (!dec) {
      return platform::wal::Status::failure(platform::wal::WalErrc::corrupt_wal, 0, "bad payload");
    }
    if (const auto it = records.find(dec.value().operation_id); it != records.end()) {
      if (monotonic_update(it->second, dec.value()) != Errc::none) {
        return platform::wal::Status::failure(platform::wal::WalErrc::corrupt_wal, 0, "non-mono");
      }
    }
    records.insert_or_assign(dec.value().operation_id, std::move(dec).value());
    return platform::wal::Status::success();
  };
  auto wal_res = platform::wal::WalLog::open(directory, std::move(options), replay_cb);
  if (!wal_res) return Result<std::unique_ptr<WalJournal>>::failure(map_wal_errc(wal_res.error().code));
  impl->wal = std::move(wal_res).value();
  return Result<std::unique_ptr<WalJournal>>::success(
      std::unique_ptr<WalJournal>(new WalJournal(std::move(impl))));
}

Result<std::optional<Progress>> WalJournal::load(OperationId operation_id) {
  if (!impl_ || operation_id == 0) {
    return Result<std::optional<Progress>>::failure(operation_id == 0 ? Errc::invalid_task : Errc::journal_failure);
  }
  std::lock_guard lock(impl_->mutex);
  const auto it = impl_->records.find(operation_id);
  return Result<std::optional<Progress>>::success(
      it == impl_->records.end() ? std::nullopt : std::optional<Progress>(it->second));
}

Status WalJournal::store(const Progress& progress) {
  if (!impl_ || !impl_->wal) return Status::failure(Errc::journal_failure);
  if (!valid_progress(progress)) return Status::failure(Errc::corrupt_progress);
  std::lock_guard lock(impl_->mutex);
  if (const auto it = impl_->records.find(progress.operation_id); it != impl_->records.end()) {
    if (const auto err = monotonic_update(it->second, progress); err != Errc::none) {
      return Status::failure(err);
    }
  }
  const auto encoded = encode_progress(progress);
  if (encoded.empty()) return Status::failure(Errc::corrupt_progress);
  auto appended = impl_->wal->append(
      kWalRecordTypeProgress,
      {reinterpret_cast<const std::byte*>(encoded.data()), encoded.size()});
  if (!appended) return Status::failure(map_wal_errc(appended.error().code));
  impl_->records.insert_or_assign(progress.operation_id, progress);
  return Status::success();
}

platform::wal::GroupCommitStats WalJournal::wal_stats() const noexcept {
  return (impl_ && impl_->wal) ? impl_->wal->stats() : platform::wal::GroupCommitStats{};
}
platform::wal::WalRecoveryInfo WalJournal::recovery_info() const noexcept {
  return (impl_ && impl_->wal) ? impl_->wal->recovery_info() : platform::wal::WalRecoveryInfo{};
}
std::uint64_t WalJournal::total_syncs() const noexcept { return wal_stats().total_syncs; }

Executor::Executor(Journal& journal, platform::ports::StorageTargetPort& storage,
                   platform::ports::ManifestReader& manifest,
                   platform::ports::ErasureCodecPort& codec,
                   platform::ports::MetricsAndBudgetPort& metrics_budget) noexcept
    : journal_(&journal), storage_(&storage), manifest_(&manifest),
      codec_(&codec), metrics_budget_(&metrics_budget) {}

Result<AdvanceResult> Executor::advance(const ConversionTask& task) {
  if (const auto err = validate_task(task); err != Errc::none) {
    return Result<AdvanceResult>::failure(err);
  }
  const auto identity = fingerprint(task);
  const std::size_t width = task.target_layout.width();
  auto loaded = journal_->load(task.operation_id);
  if (!loaded) return Result<AdvanceResult>::failure(loaded.error());

  Progress progress;
  if (loaded.value()) {
    progress = std::move(*loaded.value());
    if (progress.task_fingerprint != identity || progress.seals.size() != width) {
      return Result<AdvanceResult>::failure(Errc::operation_conflict);
    }
    if (progress.phase == Phase::committed) {
      return Result<AdvanceResult>::success(
          {Outcome::already_complete, Phase::committed, width,
           progress.committed_locator_epoch, 0});
    }
  } else {
    progress = {task.operation_id, identity, Phase::prepared,
                std::vector<std::optional<platform::ports::SealedShardInfo>>(width), 0};
  }

  const auto fg = metrics_budget_->metrics().foreground_latency();
  auto lease = metrics_budget_->scheduler_budget().try_acquire_budget(
      {platform::ports::BackgroundTier::coldifier, task.logical_length, 1, fg.p99_nanoseconds});
  if (!lease) {
    return Result<AdvanceResult>::failure(
        lease.error().code == platform::ports::PortErrc::overloaded ? Errc::throttled : Errc::storage_unavailable);
  }
  BudgetLeaseGuard lease_guard{&metrics_budget_->scheduler_budget(), lease.value().lease_id};

  std::size_t blake3_extent_hashes = 0;
  if (progress.phase != Phase::sealed) {
    auto ref = manifest_->is_object_referenced(task.object.content_id, task.object.object_generation);
    if (!ref) return Result<AdvanceResult>::failure(Errc::source_unavailable);
    if (!ref.value()) return Result<AdvanceResult>::failure(Errc::unreferenced);
    if (task.inode != 0) {
      auto live = manifest_->list_live_extents(task.inode);
      if (!live) return Result<AdvanceResult>::failure(Errc::source_unavailable);
      const bool live_match = std::any_of(live.value().begin(), live.value().end(), [&](const auto& e) {
        return e.object_id == task.object.content_id && e.data_generation == task.object.object_generation;
      });
      if (!live_match) return Result<AdvanceResult>::failure(Errc::unreferenced);
    }

    auto read_res = storage_->read_shard(
        {{task.object.content_id, task.object.object_generation, task.extent_index, 0},
         task.source_layout_epoch, true});
    if (!read_res) {
      const auto ec = read_res.error().code;
      return Result<AdvanceResult>::failure(
          (ec == platform::ports::PortErrc::corrupt_data || ec == platform::ports::PortErrc::checksum_mismatch)
              ? Errc::source_mismatch : Errc::source_unavailable);
    }
    ++blake3_extent_hashes;
    if (read_res.value().payload.size() != task.logical_length ||
        platform::crypto::blake3_256(read_res.value().payload) != task.content_root) {
      return Result<AdvanceResult>::failure(Errc::source_mismatch);
    }

    auto encoded = codec_->encode(task.target_layout.geometry, read_res.value().payload);
    if (!encoded || encoded.value().shards.size() != width) {
      return Result<AdvanceResult>::failure(Errc::codec_failure);
    }

    std::array<Digest256, kMaximumColdShards> shard_digests{};
    std::array<format::PersistentHeaderV2, kMaximumColdShards> headers{};
    const auto fmt_codec = task.target_layout.geometry.family == platform::ports::CodecFamily::xor_p
                               ? format::Codec::xor_p : format::Codec::reed_solomon_pq;
    for (std::size_t idx = 0; idx != width; ++idx) {
      if (progress.seals[idx]) continue;
      shard_digests[idx] = platform::crypto::blake3_256(encoded.value().shards[idx]);
      headers[idx] = {format::kPersistentV2Version, task.cluster_uuid, task.object.content_id,
                      task.object.object_generation, task.extent_index, task.target_layout.layout_epoch,
                      static_cast<std::uint8_t>(task.target_layout.geometry.k),
                      static_cast<std::uint8_t>(task.target_layout.geometry.m),
                      static_cast<std::uint8_t>(idx), fmt_codec, task.logical_length,
                      static_cast<std::uint32_t>(encoded.value().shards[idx].size()), shard_digests[idx]};
    }

    using SealRes = platform::ports::Result<platform::ports::SealedShardInfo>;
    auto seal_one = [&](std::size_t idx) -> SealRes {
      return storage_->seal_shard({task.cluster_uuid,
                                   {task.object.content_id, task.object.object_generation,
                                    task.extent_index, static_cast<std::uint8_t>(idx)},
                                   task.target_layout.targets[idx], headers[idx],
                                   encoded.value().shards[idx], task.target_layout.layout_epoch});
    };

    std::vector<std::pair<std::size_t, std::future<SealRes>>> futures;
    std::optional<std::size_t> inline_idx;
    for (std::size_t idx = 0; idx != width; ++idx) {
      if (progress.seals[idx]) continue;
      if (!inline_idx) inline_idx = idx;
      else futures.emplace_back(idx, std::async(std::launch::async, seal_one, idx));
    }
    std::array<std::optional<SealRes>, kMaximumColdShards> seal_results{};
    if (inline_idx) seal_results[*inline_idx].emplace(seal_one(*inline_idx));
    for (auto& [idx, fut] : futures) seal_results[idx].emplace(fut.get());

    Errc first_error = Errc::none;
    for (std::size_t idx = 0; idx != width; ++idx) {
      if (progress.seals[idx] || !seal_results[idx]) continue;
      auto& res = *seal_results[idx];
      if (!res) {
        if (first_error == Errc::none) first_error = Errc::storage_unavailable;
        continue;
      }
      if (!seal_matches(res.value(), task, encoded.value().shards[idx].size(), shard_digests[idx], idx) ||
          !storage_->verify_receipt(res.value().receipt_v2).ok()) {
        if (first_error == Errc::none) first_error = Errc::invalid_seal;
        continue;
      }
      progress.seals[idx] = std::move(res.value());
    }
    if (seal_count(progress) < width) {
      if (seal_count(progress) > 0 && first_error != Errc::invalid_seal) {
        progress.phase = Phase::sealing;
        if (const auto st = journal_->store(progress); !st) return Result<AdvanceResult>::failure(st.code);
      }
      return Result<AdvanceResult>::failure(first_error == Errc::none ? Errc::storage_unavailable : first_error);
    }
    progress.phase = Phase::sealed;
    if (const auto st = journal_->store(progress); !st) return Result<AdvanceResult>::failure(st.code);
  }

  platform::ports::LocatorRecord loc_rec{
      {task.object.content_id, task.object.object_generation, task.extent_index, 0},
      task.target_layout.layout_epoch, {}};
  for (const auto& s : progress.seals) {
    if (!s) return Result<AdvanceResult>::failure(Errc::corrupt_progress);
    loc_rec.sealed_shards.push_back(*s);
  }
  if (const auto pub = storage_->publish_locator(loc_rec); !pub) {
    const auto c = pub.error().code;
    if (c == platform::ports::PortErrc::stale_epoch || c == platform::ports::PortErrc::conflict) {
      auto cur = storage_->lookup_locator(loc_rec.key);
      if (!cur || cur.value().layout_epoch != loc_rec.layout_epoch ||
          cur.value().sealed_shards != loc_rec.sealed_shards) {
        return Result<AdvanceResult>::failure(Errc::locator_conflict);
      }
    } else {
      return Result<AdvanceResult>::failure(Errc::locator_unavailable);
    }
  }
  progress.phase = Phase::committed;
  progress.committed_locator_epoch = task.target_layout.layout_epoch;
  if (const auto st = journal_->store(progress); !st) return Result<AdvanceResult>::failure(st.code);
  return Result<AdvanceResult>::success(
      {Outcome::completed, Phase::committed, width, progress.committed_locator_epoch, blake3_extent_hashes});
}

Result<std::optional<Progress>> Executor::progress(
    OperationId operation_id) {
  return journal_->load(operation_id);
}

}  // namespace harnessfs::coldifier
