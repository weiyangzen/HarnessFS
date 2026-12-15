#include <harnessfs/repair/reconstruction/reconstruction.hpp>

#include <harnessfs/format/formats.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <limits>
#include <map>
#include <mutex>
#include <string>
#include <system_error>

namespace harnessfs::repair::reconstruction {
namespace {

using Bytes = verify::Bytes;

template <std::size_t Size>
bool all_zero(const std::array<verify::Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](verify::Byte byte) { return byte == 0; });
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u16(std::uint16_t value) {
    u8(static_cast<std::uint8_t>(value));
    u8(static_cast<std::uint8_t>(value >> 8));
  }
  void u32(std::uint32_t value) {
    for (unsigned shift = 0; shift != 32; shift += 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }
  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }
  template <std::size_t Size>
  void fixed(const std::array<verify::Byte, Size>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void span(std::span<const verify::Byte> value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void text(std::string_view value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] const Bytes& bytes() const noexcept { return bytes_; }
  [[nodiscard]] Bytes take() && { return std::move(bytes_); }

 private:
  Bytes bytes_;
};

class Reader {
 public:
  explicit Reader(std::span<const verify::Byte> bytes) : bytes_(bytes) {}
  bool u8(std::uint8_t& value) {
    if (remaining() < 1) return false;
    value = bytes_[offset_++];
    return true;
  }
  bool u16(std::uint16_t& value) {
    if (remaining() < 2) return false;
    value = static_cast<std::uint16_t>(bytes_[offset_]) |
            (static_cast<std::uint16_t>(bytes_[offset_ + 1]) << 8);
    offset_ += 2;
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
  template <std::size_t Size>
  bool fixed(std::array<verify::Byte, Size>& value) {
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
  bool text(std::string_view expected) {
    if (remaining() < expected.size()) return false;
    const auto begin = bytes_.begin() + static_cast<std::ptrdiff_t>(offset_);
    if (!std::equal(expected.begin(), expected.end(), begin)) return false;
    offset_ += expected.size();
    return true;
  }
  [[nodiscard]] std::size_t remaining() const noexcept {
    return bytes_.size() - offset_;
  }

 private:
  std::span<const verify::Byte> bytes_;
  std::size_t offset_{};
};

void append_geometry(Writer& output,
                     const platform::ports::CodecGeometry& geometry) {
  output.u8(static_cast<std::uint8_t>(geometry.family));
  output.u16(geometry.k);
  output.u16(geometry.m);
  output.u32(static_cast<std::uint32_t>(geometry.axis_widths.size()));
  for (const auto width : geometry.axis_widths) output.u16(width);
  output.u32(static_cast<std::uint32_t>(geometry.axis_parities.size()));
  for (const auto parity : geometry.axis_parities) output.u16(parity);
}

void append_expectation_identity(Writer& output,
                                 const verify::RecordExpectation& expected) {
  output.fixed(expected.cluster_uuid);
  output.fixed(expected.record.object_id);
  output.u64(expected.record.data_generation);
  output.u64(expected.record.extent_index);
  output.u64(expected.layout_epoch);
  append_geometry(output, expected.geometry);
  output.u32(expected.logical_length);
  output.fixed(expected.content_root);
  output.u32(static_cast<std::uint32_t>(expected.shards.size()));
  for (const auto& shard : expected.shards) {
    output.u8(shard.shard_index);
    output.fixed(shard.storage_node_uuid);
    output.fixed(shard.device_uuid);
    output.u32(shard.payload_length);
    output.fixed(shard.payload_blake3);
  }
}

StopCause map_verification_error(verify::VerificationErrc error) noexcept {
  switch (error) {
    case verify::VerificationErrc::none: return StopCause::none;
    case verify::VerificationErrc::invalid_expectation:
      return StopCause::invalid_record_contract;
    case verify::VerificationErrc::candidate_count_mismatch:
      return StopCause::candidate_count_mismatch;
    case verify::VerificationErrc::invalid_repair_shard:
      return StopCause::invalid_repair_shard;
    case verify::VerificationErrc::insufficient_verified_sources:
      return StopCause::insufficient_verified_sources;
    case verify::VerificationErrc::reconstruction_failed:
      return StopCause::reconstruction_failed;
    case verify::VerificationErrc::content_root_mismatch:
      return StopCause::content_root_mismatch;
    case verify::VerificationErrc::repaired_shard_checksum_mismatch:
      return StopCause::reconstructed_shard_checksum_mismatch;
  }
  return StopCause::invalid_record_contract;
}

bool grant_covers(const ResourceGrant& grant,
                  const ResourceCost& cost) noexcept {
  return grant.bytes >= cost.bytes && grant.read_ios >= cost.read_ios &&
         grant.write_ios >= cost.write_ios &&
         grant.concurrency >= cost.concurrency &&
         grant.inflight_bytes >= cost.inflight_bytes &&
         grant.urgent_reserve_bytes >= cost.write_bytes;
}

Result<ResourceCost> pending_cost(const RepairTask& task) {
  ResourceCost cost;
  cost.concurrency = 1;
  for (const auto& candidate : task.candidates) {
    if (!candidate) continue;
    const auto size = static_cast<std::uint64_t>(candidate->payload.size());
    if (cost.bytes > std::numeric_limits<std::uint64_t>::max() - size ||
        cost.read_ios == std::numeric_limits<std::uint32_t>::max()) {
      return Result<ResourceCost>::failure(Errc::invalid_task);
    }
    cost.bytes += size;
    cost.read_bytes += size;
    ++cost.read_ios;
    cost.inflight_bytes = std::max(cost.inflight_bytes, size);
  }
  return Result<ResourceCost>::success(cost);
}

Result<Progress> load_or_begin(Journal& journal, const RepairTask& task) {
  if (task.operation_id == 0) {
    return Result<Progress>::failure(Errc::invalid_task);
  }
  auto loaded = journal.load_progress(task.operation_id);
  if (!loaded) return Result<Progress>::failure(loaded.error());
  const auto identity = fingerprint(task);
  if (loaded.value()) {
    if (loaded.value()->task_fingerprint != identity) {
      return Result<Progress>::failure(Errc::operation_conflict);
    }
    return Result<Progress>::success(std::move(*loaded.value()));
  }
  Progress progress;
  progress.operation_id = task.operation_id;
  progress.task_fingerprint = identity;
  return Result<Progress>::success(std::move(progress));
}

Result<AdvanceResult> stop(Journal& journal, Progress progress, StopCause cause,
                           ResourceCost charged) {
  progress.phase = Phase::stopped;
  progress.stop_cause = cause;
  if (const auto status = journal.store_progress(progress); !status) {
    return Result<AdvanceResult>::failure(Errc::journal_failure);
  }
  return Result<AdvanceResult>::success(
      {Outcome::stopped, Phase::stopped, cause, charged});
}

bool receipt_matches(const RepairTask& task, std::span<const verify::Byte> data,
                     const DurableReceipt& receipt) {
  if (!platform::ports::validate_codec_geometry(task.expected.geometry).ok()) {
    return false;
  }
  return receipt.cluster_uuid == task.expected.cluster_uuid &&
         receipt.object_id == task.expected.record.object_id &&
         receipt.data_generation == task.expected.record.data_generation &&
         receipt.extent_index == task.expected.record.extent_index &&
         receipt.layout_epoch == task.target.layout_epoch &&
         receipt.storage_node_uuid == task.target.storage_node_uuid &&
         receipt.device_uuid == task.target.device_uuid &&
         receipt.shard_index == task.repair_shard &&
         receipt.k == task.expected.geometry.k &&
         receipt.m == task.expected.geometry.m &&
         receipt.payload_length == data.size() &&
         receipt.payload_blake3 == platform::crypto::blake3_256(data) &&
         receipt.seal_sequence != 0;
}

bool valid_phase(Phase phase) noexcept {
  return phase == Phase::pending || phase == Phase::reconstructed ||
         phase == Phase::sealed || phase == Phase::committed ||
         phase == Phase::stopped;
}

bool valid_stop(StopCause cause) noexcept {
  return cause <= StopCause::sealed_receipt_mismatch;
}

Bytes encode_progress(const Progress& progress) {
  const bool has_receipt = progress.phase == Phase::sealed ||
                           progress.phase == Phase::committed;
  if (progress.operation_id == 0 || all_zero(progress.task_fingerprint) ||
      !valid_phase(progress.phase) || !valid_stop(progress.stop_cause) ||
      progress.sources.size() > verify::kMaximumShards ||
      progress.repaired_payload.size() > format::kMaximumLogicalRecord ||
      (progress.phase == Phase::reconstructed &&
       (progress.sources.empty() || progress.repaired_payload.empty())) ||
      (progress.phase == Phase::stopped) !=
          (progress.stop_cause != StopCause::none)) {
    return {};
  }
  Writer output;
  output.text("HFSRPR01");
  output.u32(1);
  output.u64(progress.operation_id);
  output.fixed(progress.task_fingerprint);
  output.u8(static_cast<std::uint8_t>(progress.phase));
  output.u8(static_cast<std::uint8_t>(progress.stop_cause));
  output.u8(static_cast<std::uint8_t>(progress.sources.size()));
  output.u8(0);
  for (const auto& source : progress.sources) {
    output.u8(source.shard_index);
    output.fixed(source.storage_node_uuid);
    output.fixed(source.device_uuid);
    output.fixed(source.payload_blake3);
  }
  output.u32(static_cast<std::uint32_t>(progress.repaired_payload.size()));
  output.span(progress.repaired_payload);
  output.u8(has_receipt ? 1 : 0);
  if (has_receipt) {
    auto encoded = format::encode_receipt(progress.sealed_receipt);
    if (!encoded) return {};
    output.u32(static_cast<std::uint32_t>(encoded.value().size()));
    output.span(encoded.value());
  }
  const auto checksum = platform::crypto::blake3_256(output.bytes());
  output.fixed(checksum);
  return std::move(output).take();
}

Result<Progress> decode_progress(std::span<const verify::Byte> bytes,
                                 std::optional<OperationId> expected_operation) {
  if (bytes.size() < 8 + 4 + 8 + 32 + 4 + 4 + 1 + 32 ||
      bytes.size() > 32U * 1024U * 1024U) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  const auto body = bytes.first(bytes.size() - 32);
  Digest256 stored_checksum{};
  std::copy(bytes.end() - 32, bytes.end(), stored_checksum.begin());
  if (platform::crypto::blake3_256(body) != stored_checksum) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  Reader input(body);
  std::uint32_t version{};
  Progress progress;
  std::uint8_t phase{};
  std::uint8_t cause{};
  std::uint8_t source_count{};
  std::uint8_t reserved{};
  if (!input.text("HFSRPR01") || !input.u32(version) || version != 1 ||
      !input.u64(progress.operation_id) || progress.operation_id == 0 ||
      (expected_operation && progress.operation_id != *expected_operation) ||
      !input.fixed(progress.task_fingerprint) ||
      all_zero(progress.task_fingerprint) || !input.u8(phase) ||
      !input.u8(cause) || !input.u8(source_count) || !input.u8(reserved) ||
      reserved != 0 || source_count > verify::kMaximumShards) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  progress.phase = static_cast<Phase>(phase);
  progress.stop_cause = static_cast<StopCause>(cause);
  if (!valid_phase(progress.phase) || !valid_stop(progress.stop_cause)) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  for (std::uint8_t index = 0; index != source_count; ++index) {
    verify::VerifiedSource source;
    if (!input.u8(source.shard_index) ||
        !input.fixed(source.storage_node_uuid) ||
        !input.fixed(source.device_uuid) ||
        !input.fixed(source.payload_blake3)) {
      return Result<Progress>::failure(Errc::corrupt_progress);
    }
    progress.sources.push_back(source);
  }
  std::uint32_t payload_size{};
  if (!input.u32(payload_size) ||
      payload_size > format::kMaximumLogicalRecord ||
      !input.take(payload_size, progress.repaired_payload)) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  std::uint8_t has_receipt{};
  if (!input.u8(has_receipt) || has_receipt > 1) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  if (has_receipt != 0) {
    std::uint32_t receipt_size{};
    Bytes encoded;
    if (!input.u32(receipt_size) || receipt_size > 4096 ||
        !input.take(receipt_size, encoded)) {
      return Result<Progress>::failure(Errc::corrupt_progress);
    }
    auto receipt = format::decode_receipt(encoded);
    if (!receipt) return Result<Progress>::failure(Errc::corrupt_progress);
    progress.sealed_receipt = std::move(receipt).value();
  }
  if (input.remaining() != 0 ||
      ((progress.phase == Phase::sealed || progress.phase == Phase::committed) !=
       (has_receipt != 0)) ||
      (progress.phase == Phase::reconstructed &&
       (progress.repaired_payload.empty() || progress.sources.empty())) ||
      (progress.phase == Phase::stopped) !=
          (progress.stop_cause != StopCause::none)) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  return Result<Progress>::success(std::move(progress));
}

Bytes encode_budget(const BudgetCheckpoint& checkpoint) {
  if (all_zero(checkpoint.limits_fingerprint) || checkpoint.sequence == 0) {
    return {};
  }
  Writer output;
  output.text("HFSBUD01");
  output.u32(1);
  output.fixed(checkpoint.limits_fingerprint);
  output.u64(checkpoint.window_id);
  output.u64(checkpoint.bytes_used);
  output.u64(checkpoint.read_ios_used);
  output.u64(checkpoint.write_ios_used);
  output.u64(checkpoint.reserve_bytes_used);
  output.u64(checkpoint.last_operation_id);
  output.u64(checkpoint.sequence);
  output.fixed(platform::crypto::blake3_256(output.bytes()));
  return std::move(output).take();
}

Result<BudgetCheckpoint> decode_budget(std::span<const verify::Byte> bytes) {
  constexpr std::size_t kSize = 8 + 4 + 32 + (7 * 8) + 32;
  if (bytes.size() != kSize) {
    return Result<BudgetCheckpoint>::failure(Errc::corrupt_progress);
  }
  const auto body = bytes.first(bytes.size() - 32);
  Digest256 checksum{};
  std::copy(bytes.end() - 32, bytes.end(), checksum.begin());
  if (platform::crypto::blake3_256(body) != checksum) {
    return Result<BudgetCheckpoint>::failure(Errc::corrupt_progress);
  }
  Reader input(body);
  std::uint32_t version{};
  BudgetCheckpoint value;
  if (!input.text("HFSBUD01") || !input.u32(version) || version != 1 ||
      !input.fixed(value.limits_fingerprint) ||
      all_zero(value.limits_fingerprint) || !input.u64(value.window_id) ||
      !input.u64(value.bytes_used) || !input.u64(value.read_ios_used) ||
      !input.u64(value.write_ios_used) ||
      !input.u64(value.reserve_bytes_used) ||
      !input.u64(value.last_operation_id) || !input.u64(value.sequence) ||
      input.remaining() != 0) {
    return Result<BudgetCheckpoint>::failure(Errc::corrupt_progress);
  }
  return Result<BudgetCheckpoint>::success(value);
}

inline constexpr std::uint32_t kWalRecordProgress = 1;
inline constexpr std::uint32_t kWalRecordBudget = 2;
inline constexpr std::uint64_t kWalCompactionBytes = 64ULL * 1024ULL;

std::string legacy_progress_name(OperationId operation_id) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "repair-%016llx.state",
                static_cast<unsigned long long>(operation_id));
  return std::string(buf);
}

Bytes encode_checkpoint_snapshot(
    const std::optional<BudgetCheckpoint>& budget,
    const std::map<OperationId, Progress>& progress_map) {
  Writer output;
  output.text("HFSRCK01");
  output.u32(1);
  output.u8(budget ? 1 : 0);
  if (budget) {
    const auto enc = encode_budget(*budget);
    if (enc.empty()) return {};
    output.u32(static_cast<std::uint32_t>(enc.size()));
    output.span(enc);
  }
  output.u32(static_cast<std::uint32_t>(progress_map.size()));
  for (const auto& [op_id, progress] : progress_map) {
    (void)op_id;
    const auto enc = encode_progress(progress);
    if (enc.empty()) return {};
    output.u32(static_cast<std::uint32_t>(enc.size()));
    output.span(enc);
  }
  output.fixed(platform::crypto::blake3_256(output.bytes()));
  return std::move(output).take();
}

Status decode_checkpoint_snapshot(
    std::span<const std::byte> raw,
    std::optional<BudgetCheckpoint>& budget_out,
    std::map<OperationId, Progress>& progress_out) {
  const auto bytes = std::span<const verify::Byte>(
      reinterpret_cast<const verify::Byte*>(raw.data()), raw.size());
  if (bytes.size() < 8 + 4 + 1 + 4 + 32) {
    return Status::failure(Errc::corrupt_progress);
  }
  const auto body = bytes.first(bytes.size() - 32);
  Digest256 checksum{};
  std::copy(bytes.end() - 32, bytes.end(), checksum.begin());
  if (platform::crypto::blake3_256(body) != checksum) {
    return Status::failure(Errc::corrupt_progress);
  }
  Reader input(body);
  std::uint32_t version = 0;
  std::uint8_t has_budget = 0;
  if (!input.text("HFSRCK01") || !input.u32(version) || version != 1 ||
      !input.u8(has_budget) || has_budget > 1) {
    return Status::failure(Errc::corrupt_progress);
  }
  budget_out.reset();
  if (has_budget != 0) {
    std::uint32_t len = 0;
    Bytes buf;
    if (!input.u32(len) || !input.take(len, buf)) {
      return Status::failure(Errc::corrupt_progress);
    }
    auto dec = decode_budget(buf);
    if (!dec) return Status::failure(dec.error());
    budget_out = dec.value();
  }
  std::uint32_t count = 0;
  if (!input.u32(count)) return Status::failure(Errc::corrupt_progress);
  progress_out.clear();
  for (std::uint32_t i = 0; i != count; ++i) {
    std::uint32_t len = 0;
    Bytes buf;
    if (!input.u32(len) || !input.take(len, buf)) {
      return Status::failure(Errc::corrupt_progress);
    }
    auto dec = decode_progress(buf, std::nullopt);
    if (!dec) return Status::failure(dec.error());
    progress_out.insert_or_assign(dec.value().operation_id,
                                  std::move(dec).value());
  }
  if (input.remaining() != 0) {
    return Status::failure(Errc::corrupt_progress);
  }
  return Status::success();
}

}  // namespace

Digest256 fingerprint(const RepairTask& task) {
  Writer output;
  output.text("hfs-repair-task-v1");
  output.u64(task.operation_id);
  append_expectation_identity(output, task.expected);
  output.u8(task.repair_shard);
  output.fixed(task.target.storage_node_uuid);
  output.fixed(task.target.device_uuid);
  output.u64(task.target.layout_epoch);
  output.u8(task.target.eligible ? 1 : 0);
  return platform::crypto::blake3_256(output.bytes());
}

struct MemoryJournal::Impl {
  std::mutex mutex;
  std::map<OperationId, Progress> progress;
  std::optional<BudgetCheckpoint> budget;
};

MemoryJournal::MemoryJournal() : impl_(std::make_unique<Impl>()) {}
MemoryJournal::~MemoryJournal() = default;
MemoryJournal::MemoryJournal(MemoryJournal&&) noexcept = default;
MemoryJournal& MemoryJournal::operator=(MemoryJournal&&) noexcept = default;

Result<std::optional<Progress>> MemoryJournal::load_progress(
    OperationId operation_id) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->progress.find(operation_id);
  if (found == impl_->progress.end()) {
    return Result<std::optional<Progress>>::success(std::nullopt);
  }
  return Result<std::optional<Progress>>::success(found->second);
}

Status MemoryJournal::store_progress(const Progress& progress) {
  std::lock_guard lock(impl_->mutex);
  impl_->progress[progress.operation_id] = progress;
  return Status::success();
}

Result<std::optional<BudgetCheckpoint>> MemoryJournal::load_budget() {
  std::lock_guard lock(impl_->mutex);
  return Result<std::optional<BudgetCheckpoint>>::success(impl_->budget);
}

Status MemoryJournal::store_budget(const BudgetCheckpoint& checkpoint) {
  std::lock_guard lock(impl_->mutex);
  impl_->budget = checkpoint;
  return Status::success();
}

struct FileJournal::Impl {
  explicit Impl(std::filesystem::path value) : directory(std::move(value)) {}
  std::filesystem::path directory;
  std::mutex mutex;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::unique_ptr<platform::wal::CheckpointStore> checkpoint;
  std::map<OperationId, Progress> progress;
  std::optional<BudgetCheckpoint> budget;
  std::uint64_t checkpoint_epoch{1};

  Status compact_locked() {
    if (!wal || !checkpoint || wal->file_size() <= kWalCompactionBytes) {
      return Status::success();
    }
    const auto snap = encode_checkpoint_snapshot(budget, progress);
    if (snap.empty()) return Status::failure(Errc::corrupt_progress);
    const auto span = std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(snap.data()), snap.size());
    if (!checkpoint->store(wal->last_lsn(), checkpoint_epoch, span)) {
      return Status::failure(Errc::journal_failure);
    }
    ++checkpoint_epoch;
    if (!wal->reset_for_checkpoint(wal->last_lsn())) {
      return Status::failure(Errc::journal_failure);
    }
    return Status::success();
  }
};

FileJournal::FileJournal(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}
FileJournal::~FileJournal() = default;
FileJournal::FileJournal(FileJournal&&) noexcept = default;
FileJournal& FileJournal::operator=(FileJournal&&) noexcept = default;

Result<std::unique_ptr<FileJournal>> FileJournal::open(
    std::filesystem::path directory) {
  if (directory.empty()) {
    return Result<std::unique_ptr<FileJournal>>::failure(Errc::journal_failure);
  }
  platform::wal::WalOptions wal_opts;
  wal_opts.lock_filename = "repair.lock";
  wal_opts.wal_filename = "repair.wal";
  wal_opts.recovery_policy =
      platform::wal::RecoveryPolicy::salvage_corrupt_tail;
  wal_opts.max_record_bytes = 32U * 1024U * 1024U;
  wal_opts.sweep_orphans_on_open = true;
  wal_opts.group_commit.mode = platform::wal::CoalesceMode::immediate;
  auto wal_res = platform::wal::WalLog::open(directory, wal_opts);
  if (!wal_res) {
    const auto err =
        wal_res.error().code == platform::wal::WalErrc::corrupt_wal
            ? Errc::corrupt_progress
            : Errc::journal_failure;
    return Result<std::unique_ptr<FileJournal>>::failure(err);
  }

  platform::wal::CheckpointOptions ckpt_opts;
  ckpt_opts.checkpoint_filename = "repair.ckpt";
  ckpt_opts.acquire_lock = false;
  ckpt_opts.sweep_orphans_on_open = false;
  ckpt_opts.max_checkpoint_bytes = 64ULL * 1024ULL * 1024ULL;
  auto ckpt_res = platform::wal::CheckpointStore::open(directory, ckpt_opts);
  if (!ckpt_res) {
    return Result<std::unique_ptr<FileJournal>>::failure(Errc::journal_failure);
  }

  auto impl = std::make_unique<Impl>(std::move(directory));
  impl->wal = std::move(wal_res).value();
  impl->checkpoint = std::move(ckpt_res).value();

  auto loaded_ckpt = impl->checkpoint->load();
  if (!loaded_ckpt) {
    const auto err =
        loaded_ckpt.error().code == platform::wal::WalErrc::corrupt_checkpoint
            ? Errc::corrupt_progress
            : Errc::journal_failure;
    return Result<std::unique_ptr<FileJournal>>::failure(err);
  }
  const bool has_ckpt = loaded_ckpt.value().has_value();
  const std::uint64_t checkpoint_lsn =
      has_ckpt ? loaded_ckpt.value()->lsn : 0;
  if (has_ckpt) {
    const auto st = decode_checkpoint_snapshot(
        loaded_ckpt.value()->payload, impl->budget, impl->progress);
    if (!st) return Result<std::unique_ptr<FileJournal>>::failure(st.code);
    impl->checkpoint_epoch = loaded_ckpt.value()->epoch + 1;
  }

  bool corrupt_record = false;
  const auto replay_st = impl->wal->replay(
      [&](const platform::wal::WalRecordView& rec) -> platform::wal::Status {
        if (has_ckpt && rec.lsn <= checkpoint_lsn) {
          return platform::wal::Status::success();
        }
        const auto bytes = std::span<const verify::Byte>(
            reinterpret_cast<const verify::Byte*>(rec.payload.data()),
            rec.payload.size());
        if (rec.record_type == kWalRecordProgress) {
          auto dec = decode_progress(bytes, std::nullopt);
          if (!dec) {
            corrupt_record = true;
            return platform::wal::Status::failure(
                platform::wal::WalErrc::corrupt_wal);
          }
          impl->progress.insert_or_assign(dec.value().operation_id,
                                          std::move(dec).value());
          return platform::wal::Status::success();
        }
        if (rec.record_type == kWalRecordBudget) {
          auto dec = decode_budget(bytes);
          if (!dec) {
            corrupt_record = true;
            return platform::wal::Status::failure(
                platform::wal::WalErrc::corrupt_wal);
          }
          impl->budget = dec.value();
          return platform::wal::Status::success();
        }
        corrupt_record = true;
        return platform::wal::Status::failure(
            platform::wal::WalErrc::corrupt_wal);
      });
  if (!replay_st) {
    return Result<std::unique_ptr<FileJournal>>::failure(
        corrupt_record ? Errc::corrupt_progress : Errc::journal_failure);
  }
  if (has_ckpt && impl->wal->last_lsn() < checkpoint_lsn) {
    if (!impl->wal->reset_for_checkpoint(checkpoint_lsn)) {
      return Result<std::unique_ptr<FileJournal>>::failure(
          Errc::journal_failure);
    }
  }

  return Result<std::unique_ptr<FileJournal>>::success(
      std::unique_ptr<FileJournal>(new FileJournal(std::move(impl))));
}

Result<std::optional<Progress>> FileJournal::load_progress(
    OperationId operation_id) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->progress.find(operation_id);
  if (found == impl_->progress.end()) {
    return Result<std::optional<Progress>>::success(std::nullopt);
  }
  return Result<std::optional<Progress>>::success(found->second);
}

Status FileJournal::store_progress(const Progress& progress) {
  std::lock_guard lock(impl_->mutex);
  Progress sanitized = progress;
  if (sanitized.phase == Phase::sealed || sanitized.phase == Phase::committed ||
      sanitized.phase == Phase::stopped) {
    sanitized.repaired_payload.clear();
  }
  auto bytes = encode_progress(sanitized);
  if (bytes.empty()) return Status::failure(Errc::corrupt_progress);
  const auto payload = std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(bytes.data()), bytes.size());
  if (!impl_->wal->append(kWalRecordProgress, payload)) {
    return Status::failure(Errc::journal_failure);
  }
  impl_->progress.insert_or_assign(sanitized.operation_id,
                                   std::move(sanitized));
  if (progress.phase == Phase::committed || progress.phase == Phase::stopped) {
    std::error_code ignored;
    std::filesystem::remove(
        impl_->directory / legacy_progress_name(progress.operation_id),
        ignored);
    if (const auto compact = impl_->compact_locked(); !compact) {
      return compact;
    }
  }
  return Status::success();
}

Result<std::optional<BudgetCheckpoint>> FileJournal::load_budget() {
  std::lock_guard lock(impl_->mutex);
  return Result<std::optional<BudgetCheckpoint>>::success(impl_->budget);
}

Status FileJournal::store_budget(const BudgetCheckpoint& checkpoint) {
  std::lock_guard lock(impl_->mutex);
  const auto bytes = encode_budget(checkpoint);
  if (bytes.empty()) return Status::failure(Errc::corrupt_progress);
  const auto payload = std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(bytes.data()), bytes.size());
  if (!impl_->wal->append(kWalRecordBudget, payload)) {
    return Status::failure(Errc::journal_failure);
  }
  impl_->budget = checkpoint;
  return Status::success();
}

Executor::Executor(Journal& journal, ShardStore& shard_store,
                   LocatorCommitter& locator,
                   const platform::ports::ErasureCodecPort& codec,
                   const platform::ports::ManifestReader* manifest) noexcept
    : journal_(&journal),
      shard_store_(&shard_store),
      locator_(&locator),
      codec_(&codec),
      manifest_(manifest) {}

Result<Phase> Executor::phase_of(const RepairTask& task) {
  auto loaded = load_or_begin(*journal_, task);
  if (!loaded) return Result<Phase>::failure(loaded.error());
  return Result<Phase>::success(loaded.value().phase);
}

Result<ResourceCost> Executor::next_cost(const RepairTask& task) {
  auto loaded = load_or_begin(*journal_, task);
  if (!loaded) return Result<ResourceCost>::failure(loaded.error());
  const auto& progress = loaded.value();
  switch (progress.phase) {
    case Phase::pending: return pending_cost(task);
    case Phase::reconstructed: {
      const auto size =
          static_cast<std::uint64_t>(progress.repaired_payload.size());
      return Result<ResourceCost>::success(
          {size, 0, size, 0, 1, 1, size});
    }
    case Phase::sealed:
      return Result<ResourceCost>::success({0, 0, 0, 0, 1, 1, 0});
    case Phase::committed:
    case Phase::stopped: return Result<ResourceCost>::success({});
  }
  return Result<ResourceCost>::failure(Errc::corrupt_progress);
}

Result<AdvanceResult> Executor::advance(const RepairTask& task,
                                        const ResourceGrant& grant) {
  auto loaded = load_or_begin(*journal_, task);
  if (!loaded) return Result<AdvanceResult>::failure(loaded.error());
  auto progress = std::move(loaded).value();
  if (progress.phase == Phase::committed) {
    return Result<AdvanceResult>::success(
        {Outcome::already_complete, Phase::committed, StopCause::none, {}});
  }
  if (progress.phase == Phase::stopped) {
    return Result<AdvanceResult>::success(
        {Outcome::already_stopped, Phase::stopped, progress.stop_cause, {}});
  }

  auto cost_result = next_cost(task);
  if (!cost_result) return Result<AdvanceResult>::failure(cost_result.error());
  const auto cost = cost_result.value();

  if (progress.phase == Phase::pending) {
    if (all_zero(task.target.storage_node_uuid) ||
        all_zero(task.target.device_uuid) ||
        task.target.layout_epoch <= task.expected.layout_epoch) {
      return stop(*journal_, std::move(progress),
                  StopCause::invalid_task_contract, {});
    }
    if (!task.target.eligible) {
      return stop(*journal_, std::move(progress),
                  StopCause::ineligible_failure_domain, {});
    }
    if (verify::validate_expectation(task.expected) !=
        verify::VerificationErrc::none) {
      return stop(*journal_, std::move(progress),
                  StopCause::invalid_record_contract, {});
    }
    if (!grant_covers(grant, cost)) {
      return Result<AdvanceResult>::failure(Errc::insufficient_grant);
    }
    if (manifest_ != nullptr) {
      auto referenced = manifest_->is_object_referenced(
          task.expected.record.object_id, task.expected.record.data_generation);
      if (!referenced) {
        if (referenced.error().code == platform::ports::PortErrc::not_found) {
          return stop(*journal_, std::move(progress),
                      StopCause::invalid_record_contract, {});
        }
        return Result<AdvanceResult>::failure(Errc::locator_unavailable);
      }
      if (!referenced.value()) {
        return stop(*journal_, std::move(progress),
                    StopCause::invalid_record_contract, {});
      }
    }
    auto selected = verify::select_repair_sources(
        task.expected, task.candidates, task.repair_shard, *codec_);
    if (!selected) {
      return stop(*journal_, std::move(progress),
                  map_verification_error(selected.error), cost);
    }
    const bool domain_conflict = std::any_of(
        task.expected.shards.begin(), task.expected.shards.end(),
        [&](const verify::ShardExpectation& shard) {
          return shard.shard_index != task.repair_shard &&
                 (shard.storage_node_uuid == task.target.storage_node_uuid ||
                  shard.device_uuid == task.target.device_uuid);
        });
    if (domain_conflict) {
      return stop(*journal_, std::move(progress),
                  StopCause::ineligible_failure_domain, cost);
    }
    progress.sources = std::move(selected.sources);
    progress.repaired_payload = std::move(selected.repaired_payload);
    progress.phase = Phase::reconstructed;
    if (const auto status = journal_->store_progress(progress); !status) {
      return Result<AdvanceResult>::failure(Errc::journal_failure);
    }
    return Result<AdvanceResult>::success(
        {Outcome::progressed, Phase::reconstructed, StopCause::none, cost});
  }

  if (!grant_covers(grant, cost)) {
    return Result<AdvanceResult>::failure(Errc::insufficient_grant);
  }
  if (progress.phase == Phase::reconstructed) {
    auto receipt = shard_store_->seal_repair(
        task.operation_id, task.expected, task.repair_shard, task.target,
        progress.repaired_payload);
    if (!receipt) {
      return Result<AdvanceResult>::failure(Errc::storage_unavailable);
    }
    if (!receipt_matches(task, progress.repaired_payload, receipt.value())) {
      return stop(*journal_, std::move(progress),
                  StopCause::sealed_receipt_mismatch, cost);
    }
    progress.sealed_receipt = std::move(receipt).value();
    progress.repaired_payload.clear();
    progress.repaired_payload.shrink_to_fit();
    progress.phase = Phase::sealed;
    if (const auto status = journal_->store_progress(progress); !status) {
      return Result<AdvanceResult>::failure(Errc::journal_failure);
    }
    return Result<AdvanceResult>::success(
        {Outcome::progressed, Phase::sealed, StopCause::none, cost});
  }
  if (progress.phase == Phase::sealed) {
    if (const auto status = locator_->commit_repair(
            task.operation_id, task.expected.record,
            task.expected.layout_epoch, progress.sealed_receipt);
        !status) {
      return Result<AdvanceResult>::failure(Errc::locator_unavailable);
    }
    progress.repaired_payload.clear();
    progress.repaired_payload.shrink_to_fit();
    progress.phase = Phase::committed;
    if (const auto status = journal_->store_progress(progress); !status) {
      return Result<AdvanceResult>::failure(Errc::journal_failure);
    }
    return Result<AdvanceResult>::success(
        {Outcome::completed, Phase::committed, StopCause::none, cost});
  }
  return Result<AdvanceResult>::failure(Errc::corrupt_progress);
}

}  // namespace harnessfs::repair::reconstruction
