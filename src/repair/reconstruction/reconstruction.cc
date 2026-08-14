#include <harnessfs/repair/reconstruction/reconstruction.hpp>

#include <harnessfs/codec/codec.hpp>
#include <harnessfs/format/formats.hpp>
#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <iomanip>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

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

void append_expectation_identity(Writer& output,
                                 const verify::RecordExpectation& expected) {
  output.fixed(expected.cluster_uuid);
  output.fixed(expected.record.object_id);
  output.u64(expected.record.data_generation);
  output.u64(expected.record.extent_index);
  output.u64(expected.layout_epoch);
  output.u32(static_cast<std::uint32_t>(expected.matrix_id));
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
  const auto geometry = codec::geometry(task.expected.matrix_id);
  if (!geometry) return false;
  return receipt.cluster_uuid == task.expected.cluster_uuid &&
         receipt.object_id == task.expected.record.object_id &&
         receipt.data_generation == task.expected.record.data_generation &&
         receipt.extent_index == task.expected.record.extent_index &&
         receipt.layout_epoch == task.target.layout_epoch &&
         receipt.storage_node_uuid == task.target.storage_node_uuid &&
         receipt.device_uuid == task.target.device_uuid &&
         receipt.shard_index == task.repair_shard &&
         receipt.k == geometry->data_shards &&
         receipt.m == geometry->parity_shards &&
         receipt.payload_length == data.size() &&
         receipt.payload_blake3 == manifest::blake3_256(data) &&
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
      progress.sources.size() > codec::kMaximumShards ||
      progress.repaired_payload.size() > codec::kMaximumLogicalExtent ||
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
  const auto checksum = manifest::blake3_256(output.bytes());
  output.fixed(checksum);
  return std::move(output).take();
}

Result<Progress> decode_progress(std::span<const verify::Byte> bytes,
                                 OperationId expected_operation) {
  if (bytes.size() < 8 + 4 + 8 + 32 + 4 + 4 + 1 + 32 ||
      bytes.size() > 32U * 1024U * 1024U) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  const auto body = bytes.first(bytes.size() - 32);
  Digest256 stored_checksum{};
  std::copy(bytes.end() - 32, bytes.end(), stored_checksum.begin());
  if (manifest::blake3_256(body) != stored_checksum) {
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
      progress.operation_id != expected_operation ||
      !input.fixed(progress.task_fingerprint) ||
      all_zero(progress.task_fingerprint) || !input.u8(phase) ||
      !input.u8(cause) || !input.u8(source_count) || !input.u8(reserved) ||
      reserved != 0 || source_count > codec::kMaximumShards) {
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
  if (!input.u32(payload_size) || payload_size > codec::kMaximumLogicalExtent ||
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
  output.fixed(manifest::blake3_256(output.bytes()));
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
  if (manifest::blake3_256(body) != checksum) {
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

std::string progress_name(OperationId operation_id) {
  std::ostringstream output;
  output << "repair-" << std::hex << std::setw(16) << std::setfill('0')
         << operation_id << ".state";
  return output.str();
}

Status read_file(const std::filesystem::path& path, Bytes& output) {
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) {
    return errno == ENOENT ? Status::success()
                           : Status::failure(Errc::journal_failure);
  }
  struct stat metadata {};
  if (::fstat(descriptor, &metadata) != 0 || metadata.st_size <= 0 ||
      metadata.st_size > 32 * 1024 * 1024) {
    ::close(descriptor);
    return Status::failure(Errc::corrupt_progress);
  }
  output.resize(static_cast<std::size_t>(metadata.st_size));
  std::size_t offset = 0;
  while (offset != output.size()) {
    const auto count = ::read(descriptor, output.data() + offset,
                              output.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      ::close(descriptor);
      return Status::failure(Errc::journal_failure);
    }
    offset += static_cast<std::size_t>(count);
  }
  if (::close(descriptor) != 0) {
    return Status::failure(Errc::journal_failure);
  }
  return Status::success();
}

Status write_atomic(const std::filesystem::path& directory,
                    std::string_view name,
                    std::span<const verify::Byte> bytes) {
  static std::atomic<std::uint64_t> nonce{};
  const auto suffix = std::to_string(static_cast<unsigned long>(::getpid())) +
                      "-" + std::to_string(++nonce);
  const auto temporary = directory / (std::string(name) + ".tmp-" + suffix);
  const auto destination = directory / name;
  const int descriptor = ::open(temporary.c_str(),
                                O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (descriptor < 0) return Status::failure(Errc::journal_failure);
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const auto count = ::write(descriptor, bytes.data() + offset,
                               bytes.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      ::close(descriptor);
      ::unlink(temporary.c_str());
      return Status::failure(Errc::journal_failure);
    }
    offset += static_cast<std::size_t>(count);
  }
  const bool data_synced = ::fdatasync(descriptor) == 0;
  const bool file_closed = ::close(descriptor) == 0;
  if (!data_synced || !file_closed ||
      ::rename(temporary.c_str(), destination.c_str()) != 0) {
    ::unlink(temporary.c_str());
    return Status::failure(Errc::journal_failure);
  }
  const int directory_fd =
      ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directory_fd < 0) {
    return Status::failure(Errc::journal_failure);
  }
  const bool directory_synced = ::fsync(directory_fd) == 0;
  const bool directory_closed = ::close(directory_fd) == 0;
  if (!directory_synced || !directory_closed) {
    return Status::failure(Errc::journal_failure);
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
  return manifest::blake3_256(output.bytes());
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
  std::error_code error;
  const bool existed = std::filesystem::exists(directory, error);
  if (error) {
    return Result<std::unique_ptr<FileJournal>>::failure(Errc::journal_failure);
  }
  std::filesystem::create_directories(directory, error);
  if (error || !std::filesystem::is_directory(directory, error) || error) {
    return Result<std::unique_ptr<FileJournal>>::failure(Errc::journal_failure);
  }
  if (!existed) {
    auto parent = directory.parent_path();
    if (parent.empty()) parent = ".";
    const int parent_fd =
        ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (parent_fd < 0) {
      return Result<std::unique_ptr<FileJournal>>::failure(
          Errc::journal_failure);
    }
    const bool parent_synced = ::fsync(parent_fd) == 0;
    const bool parent_closed = ::close(parent_fd) == 0;
    if (!parent_synced || !parent_closed) {
      return Result<std::unique_ptr<FileJournal>>::failure(
          Errc::journal_failure);
    }
  }
  return Result<std::unique_ptr<FileJournal>>::success(
      std::unique_ptr<FileJournal>(
          new FileJournal(std::make_unique<Impl>(std::move(directory)))));
}

Result<std::optional<Progress>> FileJournal::load_progress(
    OperationId operation_id) {
  std::lock_guard lock(impl_->mutex);
  Bytes bytes;
  const auto status =
      read_file(impl_->directory / progress_name(operation_id), bytes);
  if (!status) return Result<std::optional<Progress>>::failure(status.code);
  if (bytes.empty()) {
    return Result<std::optional<Progress>>::success(std::nullopt);
  }
  auto decoded = decode_progress(bytes, operation_id);
  if (!decoded) {
    return Result<std::optional<Progress>>::failure(decoded.error());
  }
  return Result<std::optional<Progress>>::success(
      std::move(decoded).value());
}

Status FileJournal::store_progress(const Progress& progress) {
  std::lock_guard lock(impl_->mutex);
  auto bytes = encode_progress(progress);
  if (bytes.empty()) return Status::failure(Errc::corrupt_progress);
  return write_atomic(impl_->directory, progress_name(progress.operation_id),
                      bytes);
}

Result<std::optional<BudgetCheckpoint>> FileJournal::load_budget() {
  std::lock_guard lock(impl_->mutex);
  Bytes bytes;
  const auto status = read_file(impl_->directory / "repair-budget.state", bytes);
  if (!status) {
    return Result<std::optional<BudgetCheckpoint>>::failure(status.code);
  }
  if (bytes.empty()) {
    return Result<std::optional<BudgetCheckpoint>>::success(std::nullopt);
  }
  auto decoded = decode_budget(bytes);
  if (!decoded) {
    return Result<std::optional<BudgetCheckpoint>>::failure(decoded.error());
  }
  return Result<std::optional<BudgetCheckpoint>>::success(
      std::move(decoded).value());
}

Status FileJournal::store_budget(const BudgetCheckpoint& checkpoint) {
  std::lock_guard lock(impl_->mutex);
  const auto bytes = encode_budget(checkpoint);
  if (bytes.empty()) return Status::failure(Errc::corrupt_progress);
  return write_atomic(impl_->directory, "repair-budget.state", bytes);
}

Executor::Executor(Journal& journal, ShardStore& shard_store,
                   LocatorCommitter& locator) noexcept
    : journal_(&journal), shard_store_(&shard_store), locator_(&locator) {}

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
    auto selected = verify::select_repair_sources(
        task.expected, task.candidates, task.repair_shard);
    if (!selected) {
      return stop(*journal_, std::move(progress),
                  map_verification_error(selected.error), cost);
    }
    const bool domain_conflict = std::any_of(
        selected.sources.begin(), selected.sources.end(),
        [&](const verify::VerifiedSource& source) {
          return source.storage_node_uuid == task.target.storage_node_uuid;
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
