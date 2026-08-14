#include <harnessfs/rebalance/rebalance.hpp>

#include <harnessfs/format/formats.hpp>
#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <system_error>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>

namespace harnessfs::rebalance {
namespace {

using Bytes = std::vector<format::Byte>;

constexpr std::array<format::Byte, 8> kProgressMagic{
    'H', 'F', 'S', 'R', 'B', 'L', 1, 0};
constexpr std::size_t kProgressSize = 92;

template <class Value>
bool all_zero(const Value& value) {
  return std::all_of(value.begin(), value.end(),
                     [](const auto byte) { return byte == 0; });
}

bool checked_add(std::uint64_t& value, std::uint64_t addition) {
  if (addition > std::numeric_limits<std::uint64_t>::max() - value) {
    return false;
  }
  value += addition;
  return true;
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
  void fixed(const std::array<std::uint8_t, Size>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  void text(std::string_view value) {
    u64(value.size());
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] const Bytes& bytes() const noexcept { return bytes_; }

 private:
  Bytes bytes_;
};

class Reader {
 public:
  explicit Reader(std::span<const format::Byte> bytes) : bytes_(bytes) {}

  bool u8(std::uint8_t& value) {
    if (offset_ == bytes_.size()) return false;
    value = bytes_[offset_++];
    return true;
  }
  bool u32(std::uint32_t& value) {
    value = 0;
    for (unsigned shift = 0; shift != 32; shift += 8) {
      std::uint8_t byte{};
      if (!u8(byte)) return false;
      value |= static_cast<std::uint32_t>(byte) << shift;
    }
    return true;
  }
  bool u64(std::uint64_t& value) {
    value = 0;
    for (unsigned shift = 0; shift != 64; shift += 8) {
      std::uint8_t byte{};
      if (!u8(byte)) return false;
      value |= static_cast<std::uint64_t>(byte) << shift;
    }
    return true;
  }
  template <std::size_t Size>
  bool fixed(std::array<std::uint8_t, Size>& value) {
    if (bytes_.size() - offset_ < value.size()) return false;
    std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
                value.size(), value.begin());
    offset_ += value.size();
    return true;
  }
  [[nodiscard]] bool done() const noexcept { return offset_ == bytes_.size(); }

 private:
  std::span<const format::Byte> bytes_;
  std::size_t offset_{};
};

void append_shard(Writer& output, const PhysicalShard& shard) {
  output.fixed(shard.storage_node);
  output.fixed(shard.device);
  output.u64(shard.segment_id);
  output.u64(shard.byte_offset);
  output.u32(shard.byte_length);
  output.u32(shard.shard_index);
  output.fixed(shard.payload_digest);
  output.u64(shard.seal_sequence);
}

Errc validate_plan_shape(const Plan& plan, const PlacementLimits& limits,
                         Validation& validation) {
  if (all_zero(plan.plan_id) || all_zero(plan.object.content_id) ||
      plan.object.object_generation == 0 || all_zero(plan.cluster_uuid) ||
      plan.minimum_membership_epoch == 0 ||
      plan.expected_locator_epoch == 0 ||
      plan.source_encoding_generation == 0 ||
      plan.replacement_encoding_generation <=
          plan.source_encoding_generation ||
      plan.replacement_layout_epoch == 0 || plan.data_shards == 0 ||
      plan.moves.empty() ||
      plan.moves.size() != static_cast<std::size_t>(plan.data_shards) +
                               plan.parity_shards ||
      limits.maximum_shards_per_plan == 0 ||
      plan.moves.size() > limits.maximum_shards_per_plan ||
      limits.maximum_bytes_per_plan == 0 ||
      limits.target_utilization_basis_points == 0 ||
      limits.target_utilization_basis_points > 10'000) {
    return Errc::invalid_plan;
  }

  std::vector<Uuid> target_nodes;
  target_nodes.reserve(plan.moves.size());
  std::vector<Uuid> source_nodes;
  source_nodes.reserve(plan.moves.size());
  for (std::size_t index = 0; index != plan.moves.size(); ++index) {
    const auto& move = plan.moves[index];
    const DeviceIdentity source{move.source.storage_node,
                                move.source.device};
    if (move.source.shard_index != index ||
        all_zero(move.source.storage_node) || all_zero(move.source.device) ||
        move.source.segment_id == 0 || move.source.byte_length == 0 ||
        all_zero(move.source.payload_digest) ||
        move.source.seal_sequence == 0 ||
        all_zero(move.target.storage_node) || all_zero(move.target.device) ||
        source == move.target) {
      return Errc::invalid_plan;
    }
    if (std::find(source_nodes.begin(), source_nodes.end(),
                  source.storage_node) != source_nodes.end()) {
      return Errc::failure_domain_conflict;
    }
    source_nodes.push_back(source.storage_node);
    if (std::find(target_nodes.begin(), target_nodes.end(),
                  move.target.storage_node) != target_nodes.end()) {
      return Errc::failure_domain_conflict;
    }
    target_nodes.push_back(move.target.storage_node);
    if (!checked_add(validation.movement_bytes,
                     move.source.byte_length)) {
      return Errc::movement_limit_exceeded;
    }
  }
  validation.shard_count = plan.moves.size();
  if (validation.movement_bytes > limits.maximum_bytes_per_plan) {
    return Errc::movement_limit_exceeded;
  }
  return Errc::none;
}

std::uint64_t utilization_limit(std::uint64_t capacity,
                                std::uint32_t basis_points) {
  return (capacity / 10'000U) * basis_points +
         ((capacity % 10'000U) * basis_points) / 10'000U;
}

const DeviceState* find_device(const TopologySnapshot& topology,
                               const DeviceIdentity& identity) {
  const auto found = std::find_if(
      topology.devices.begin(), topology.devices.end(),
      [&](const auto& device) { return device.identity == identity; });
  return found == topology.devices.end() ? nullptr : &*found;
}

bool matches_source(const Plan& plan,
                    const locator::SealedEncoding& encoding) {
  if (encoding.cluster_uuid() != plan.cluster_uuid ||
      encoding.extent_index() != plan.extent_index ||
      encoding.generation() != plan.source_encoding_generation ||
      encoding.data_shards() != plan.data_shards ||
      encoding.parity_shards() != plan.parity_shards ||
      encoding.shards().size() != plan.moves.size()) {
    return false;
  }
  for (const auto& move : plan.moves) {
    const auto found = std::find_if(
        encoding.shards().begin(), encoding.shards().end(),
        [&](const auto& shard) {
          return shard.shard_index == move.source.shard_index;
        });
    if (found == encoding.shards().end() || *found != move.source) {
      return false;
    }
  }
  return true;
}

bool matches_replacement(const Plan& plan,
                         const locator::SealedEncoding& encoding) {
  if (encoding.cluster_uuid() != plan.cluster_uuid ||
      encoding.layout_epoch() != plan.replacement_layout_epoch ||
      encoding.extent_index() != plan.extent_index ||
      encoding.generation() != plan.replacement_encoding_generation ||
      encoding.data_shards() != plan.data_shards ||
      encoding.parity_shards() != plan.parity_shards ||
      encoding.shards().size() != plan.moves.size()) {
    return false;
  }
  for (const auto& move : plan.moves) {
    const auto found = std::find_if(
        encoding.shards().begin(), encoding.shards().end(),
        [&](const auto& shard) {
          return shard.shard_index == move.source.shard_index;
        });
    if (found == encoding.shards().end() ||
        found->storage_node != move.target.storage_node ||
        found->device != move.target.device ||
        found->byte_length != move.source.byte_length ||
        found->payload_digest != move.source.payload_digest) {
      return false;
    }
  }
  return true;
}

ExecutionReport failure(Errc error,
                        locator::LocatorEpoch locator_epoch = 0) {
  ExecutionReport report;
  report.error = error;
  report.locator_epoch = locator_epoch;
  return report;
}

std::string hex(const Digest256& value) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(value.size() * 2);
  for (const auto byte : value) {
    result.push_back(digits[byte >> 4U]);
    result.push_back(digits[byte & 0x0fU]);
  }
  return result;
}

std::string progress_name(const Digest256& plan_id) {
  return "rebalance-plan-" + hex(plan_id) + ".state";
}

Bytes encode_progress(const Progress& progress) {
  Writer output;
  for (const auto byte : kProgressMagic) output.u8(byte);
  output.fixed(progress.plan_id);
  output.fixed(progress.plan_fingerprint);
  output.u8(static_cast<std::uint8_t>(progress.phase));
  for (unsigned index = 0; index != 7; ++index) output.u8(0);
  output.u64(progress.locator_epoch);
  const auto checksum = format::checksum_crc32c(output.bytes());
  output.u32(checksum);
  return output.bytes();
}

Result<Progress> decode_progress(std::span<const format::Byte> bytes,
                                 const Digest256& expected_plan_id) {
  if (bytes.size() != kProgressSize ||
      !std::equal(kProgressMagic.begin(), kProgressMagic.end(),
                  bytes.begin())) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  std::uint32_t expected_checksum{};
  Reader checksum_reader(bytes.last(4));
  if (!checksum_reader.u32(expected_checksum) ||
      format::checksum_crc32c(bytes.first(bytes.size() - 4)) !=
          expected_checksum) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  Reader input(bytes.subspan(kProgressMagic.size(),
                             bytes.size() - kProgressMagic.size() - 4));
  Progress progress;
  std::uint8_t phase{};
  std::array<std::uint8_t, 7> reserved{};
  if (!input.fixed(progress.plan_id) ||
      !input.fixed(progress.plan_fingerprint) || !input.u8(phase) ||
      !input.fixed(reserved) || !input.u64(progress.locator_epoch) ||
      !input.done() || progress.plan_id != expected_plan_id ||
      all_zero(progress.plan_id) || all_zero(progress.plan_fingerprint) ||
      !all_zero(reserved) || phase < 1 || phase > 3) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  progress.phase = static_cast<ProgressPhase>(phase);
  if ((progress.phase == ProgressPhase::started &&
       progress.locator_epoch != 0) ||
      (progress.phase != ProgressPhase::started &&
       progress.locator_epoch == 0)) {
    return Result<Progress>::failure(Errc::corrupt_progress);
  }
  return Result<Progress>::success(progress);
}

Result<std::optional<Progress>> read_progress(
    const std::filesystem::path& path, const Digest256& plan_id) {
  const int descriptor =
      ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (descriptor < 0) {
    if (errno == ENOENT) {
      return Result<std::optional<Progress>>::success(std::nullopt);
    }
    return Result<std::optional<Progress>>::failure(Errc::ledger_failure);
  }
  struct stat metadata {};
  if (::fstat(descriptor, &metadata) != 0 ||
      !S_ISREG(metadata.st_mode) || metadata.st_size < 0 ||
      static_cast<std::size_t>(metadata.st_size) != kProgressSize) {
    ::close(descriptor);
    return Result<std::optional<Progress>>::failure(Errc::corrupt_progress);
  }
  Bytes bytes(kProgressSize);
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const auto count =
        ::read(descriptor, bytes.data() + offset, bytes.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      ::close(descriptor);
      return Result<std::optional<Progress>>::failure(Errc::ledger_failure);
    }
    offset += static_cast<std::size_t>(count);
  }
  if (::close(descriptor) != 0) {
    return Result<std::optional<Progress>>::failure(Errc::ledger_failure);
  }
  auto decoded = decode_progress(bytes, plan_id);
  if (!decoded) {
    return Result<std::optional<Progress>>::failure(decoded.error());
  }
  return Result<std::optional<Progress>>::success(
      std::optional<Progress>{std::move(decoded).value()});
}

Status write_atomic(const std::filesystem::path& directory,
                    const std::string& name,
                    std::span<const format::Byte> bytes) {
  static std::atomic<std::uint64_t> serial{1};
  const auto temporary =
      directory /
      (".rebalance-plan.tmp-" + std::to_string(::getpid()) + "-" +
       std::to_string(serial.fetch_add(1, std::memory_order_relaxed)));
  const int descriptor =
      ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
                                    O_NOFOLLOW,
             0600);
  if (descriptor < 0) return Status::failure(Errc::ledger_failure);
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const auto count =
        ::write(descriptor, bytes.data() + offset, bytes.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) {
      ::close(descriptor);
      ::unlink(temporary.c_str());
      return Status::failure(Errc::ledger_failure);
    }
    offset += static_cast<std::size_t>(count);
  }
  if (::fdatasync(descriptor) != 0 || ::close(descriptor) != 0) {
    ::unlink(temporary.c_str());
    return Status::failure(Errc::ledger_failure);
  }
  const auto destination = directory / name;
  if (::rename(temporary.c_str(), destination.c_str()) != 0) {
    ::unlink(temporary.c_str());
    return Status::failure(Errc::ledger_failure);
  }
  const int directory_descriptor =
      ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC |
                                      O_NOFOLLOW);
  if (directory_descriptor < 0) {
    return Status::failure(Errc::ledger_failure);
  }
  const bool synced = ::fsync(directory_descriptor) == 0;
  const bool closed = ::close(directory_descriptor) == 0;
  return synced && closed ? Status::success()
                          : Status::failure(Errc::ledger_failure);
}

class FileLock {
 public:
  explicit FileLock(const std::filesystem::path& path) {
    descriptor_ =
        ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (descriptor_ >= 0 && ::flock(descriptor_, LOCK_EX) != 0) {
      ::close(descriptor_);
      descriptor_ = -1;
    }
  }
  ~FileLock() {
    if (descriptor_ >= 0) {
      ::flock(descriptor_, LOCK_UN);
      ::close(descriptor_);
    }
  }
  FileLock(const FileLock&) = delete;
  FileLock& operator=(const FileLock&) = delete;
  [[nodiscard]] explicit operator bool() const noexcept {
    return descriptor_ >= 0;
  }

 private:
  int descriptor_{-1};
};

Status monotonic_store(std::optional<Progress> current,
                       const Progress& replacement,
                       const std::filesystem::path& directory) {
  const auto replacement_phase = static_cast<unsigned>(replacement.phase);
  if (all_zero(replacement.plan_id) ||
      all_zero(replacement.plan_fingerprint) ||
      replacement_phase < 1 || replacement_phase > 3 ||
      (replacement.phase == ProgressPhase::started &&
       replacement.locator_epoch != 0) ||
      (replacement.phase != ProgressPhase::started &&
       replacement.locator_epoch == 0)) {
    return Status::failure(Errc::corrupt_progress);
  }
  if (!current && replacement.phase != ProgressPhase::started) {
    return Status::failure(Errc::corrupt_progress);
  }
  if (current) {
    if (current->plan_fingerprint != replacement.plan_fingerprint) {
      return Status::failure(Errc::plan_conflict);
    }
    if (static_cast<unsigned>(current->phase) >=
        static_cast<unsigned>(replacement.phase)) {
      if (current->phase != ProgressPhase::started &&
          replacement.locator_epoch != 0 &&
          current->locator_epoch != replacement.locator_epoch) {
        return Status::failure(Errc::plan_conflict);
      }
      return Status::success();
    }
    if (current->locator_epoch != 0 &&
        current->locator_epoch != replacement.locator_epoch) {
      return Status::failure(Errc::plan_conflict);
    }
  }
  const auto bytes = encode_progress(replacement);
  return write_atomic(directory, progress_name(replacement.plan_id), bytes);
}

}  // namespace

Digest256 fingerprint(const Plan& plan) {
  Writer output;
  output.text("harnessfs-rebalance-plan-v1");
  output.fixed(plan.plan_id);
  output.fixed(plan.object.content_id);
  output.u64(plan.object.object_generation);
  output.fixed(plan.cluster_uuid);
  output.u64(plan.minimum_membership_epoch);
  output.u64(plan.expected_locator_epoch);
  output.u64(plan.source_encoding_generation);
  output.u64(plan.replacement_encoding_generation);
  output.u64(plan.replacement_layout_epoch);
  output.u64(plan.extent_index);
  output.u32(plan.data_shards);
  output.u32(plan.parity_shards);
  output.u64(plan.moves.size());
  for (const auto& move : plan.moves) {
    append_shard(output, move.source);
    output.fixed(move.target.storage_node);
    output.fixed(move.target.device);
  }
  return manifest::blake3_256(output.bytes());
}

Validation validate(const Plan& plan, const TopologySnapshot& topology,
                    const PlacementLimits& limits) {
  Validation result;
  result.error = validate_plan_shape(plan, limits, result);
  if (result.error != Errc::none) return result;
  if (all_zero(topology.cluster_uuid) || topology.membership_epoch == 0 ||
      topology.devices.empty()) {
    result.error = Errc::invalid_topology;
    return result;
  }
  if (topology.cluster_uuid != plan.cluster_uuid) {
    result.error = Errc::cluster_mismatch;
    return result;
  }
  if (topology.membership_epoch < plan.minimum_membership_epoch) {
    result.error = Errc::membership_regressed;
    return result;
  }
  if (topology.urgent_repair_pending) {
    result.error = Errc::urgent_repair_pending;
    return result;
  }

  std::vector<DeviceIdentity> identities;
  identities.reserve(topology.devices.size());
  for (const auto& device : topology.devices) {
    if (all_zero(device.identity.storage_node) ||
        all_zero(device.identity.device) || device.capacity_bytes == 0 ||
        device.used_bytes > device.capacity_bytes ||
        device.urgent_repair_reserve_bytes > device.capacity_bytes ||
        std::find(identities.begin(), identities.end(), device.identity) !=
            identities.end()) {
      result.error = Errc::invalid_topology;
      return result;
    }
    identities.push_back(device.identity);
  }

  std::map<DeviceIdentity, std::uint64_t> assigned;
  for (const auto& move : plan.moves) {
    auto& bytes = assigned[move.target];
    if (!checked_add(bytes, move.source.byte_length)) {
      result.error = Errc::movement_limit_exceeded;
      return result;
    }
  }
  for (const auto& [identity, bytes] : assigned) {
    const auto* device = find_device(topology, identity);
    if (device == nullptr) {
      result.error = Errc::target_missing;
      return result;
    }
    if (!device->present || !device->healthy || !device->writable ||
        !device->eligible) {
      result.error = Errc::target_ineligible;
      return result;
    }
    const auto free_bytes = device->capacity_bytes - device->used_bytes;
    if (free_bytes < bytes) {
      result.error = Errc::insufficient_capacity;
      return result;
    }
    const auto after_copy = free_bytes - bytes;
    if (after_copy < device->urgent_repair_reserve_bytes) {
      result.error = Errc::insufficient_repair_reserve;
      return result;
    }
    if (after_copy - device->urgent_repair_reserve_bytes <
        limits.minimum_device_free_bytes) {
      result.error = Errc::insufficient_capacity;
      return result;
    }
    const auto projected_used = device->used_bytes + bytes;
    if (projected_used > utilization_limit(
                             device->capacity_bytes,
                             limits.target_utilization_basis_points)) {
      result.error = Errc::target_above_watermark;
      return result;
    }
  }
  return result;
}

struct MemoryProgressJournal::Impl {
  std::mutex mutex;
  std::map<Digest256, Progress> entries;
};

MemoryProgressJournal::MemoryProgressJournal() : impl_(std::make_unique<Impl>()) {}
MemoryProgressJournal::~MemoryProgressJournal() = default;
MemoryProgressJournal::MemoryProgressJournal(MemoryProgressJournal&&) noexcept =
    default;
MemoryProgressJournal& MemoryProgressJournal::operator=(
    MemoryProgressJournal&&) noexcept = default;

Result<std::optional<Progress>> MemoryProgressJournal::load(
    const Digest256& plan_id) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->entries.find(plan_id);
  if (found == impl_->entries.end()) {
    return Result<std::optional<Progress>>::success(std::nullopt);
  }
  return Result<std::optional<Progress>>::success(found->second);
}

Status MemoryProgressJournal::store(const Progress& progress) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->entries.find(progress.plan_id);
  std::optional<Progress> current;
  if (found != impl_->entries.end()) current = found->second;
  const auto progress_phase = static_cast<unsigned>(progress.phase);
  if (all_zero(progress.plan_id) || all_zero(progress.plan_fingerprint) ||
      progress_phase < 1 || progress_phase > 3 ||
      (progress.phase == ProgressPhase::started &&
       progress.locator_epoch != 0) ||
      (progress.phase != ProgressPhase::started &&
       progress.locator_epoch == 0)) {
    return Status::failure(Errc::corrupt_progress);
  }
  if (!current && progress.phase != ProgressPhase::started) {
    return Status::failure(Errc::corrupt_progress);
  }
  if (current && current->plan_fingerprint != progress.plan_fingerprint) {
    return Status::failure(Errc::plan_conflict);
  }
  if (current && static_cast<unsigned>(current->phase) >=
                     static_cast<unsigned>(progress.phase)) {
    if (current->phase != ProgressPhase::started &&
        progress.locator_epoch != 0 &&
        current->locator_epoch != progress.locator_epoch) {
      return Status::failure(Errc::plan_conflict);
    }
    return Status::success();
  }
  if (current && current->locator_epoch != 0 &&
      current->locator_epoch != progress.locator_epoch) {
    return Status::failure(Errc::plan_conflict);
  }
  impl_->entries[progress.plan_id] = progress;
  return Status::success();
}

struct FileProgressJournal::Impl {
  std::filesystem::path directory;
  std::mutex mutex;
};

FileProgressJournal::FileProgressJournal(
    std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}
FileProgressJournal::~FileProgressJournal() = default;
FileProgressJournal::FileProgressJournal(FileProgressJournal&&) noexcept =
    default;
FileProgressJournal& FileProgressJournal::operator=(
    FileProgressJournal&&) noexcept = default;

Result<std::unique_ptr<FileProgressJournal>> FileProgressJournal::open(
    std::filesystem::path directory) {
  std::error_code error;
  std::filesystem::create_directories(directory, error);
  if (error || !std::filesystem::is_directory(directory, error) || error) {
    return Result<std::unique_ptr<FileProgressJournal>>::failure(
        Errc::ledger_failure);
  }
  auto implementation = std::make_unique<Impl>();
  implementation->directory = std::move(directory);
  return Result<std::unique_ptr<FileProgressJournal>>::success(
      std::unique_ptr<FileProgressJournal>(
          new FileProgressJournal(std::move(implementation))));
}

Result<std::optional<Progress>> FileProgressJournal::load(
    const Digest256& plan_id) {
  std::lock_guard process_lock(impl_->mutex);
  FileLock lock(impl_->directory / ".rebalance-progress.lock");
  if (!lock) {
    return Result<std::optional<Progress>>::failure(Errc::ledger_failure);
  }
  return read_progress(impl_->directory / progress_name(plan_id), plan_id);
}

Status FileProgressJournal::store(const Progress& progress) {
  std::lock_guard process_lock(impl_->mutex);
  FileLock lock(impl_->directory / ".rebalance-progress.lock");
  if (!lock) return Status::failure(Errc::ledger_failure);
  auto loaded = read_progress(
      impl_->directory / progress_name(progress.plan_id), progress.plan_id);
  if (!loaded) return Status::failure(loaded.error());
  return monotonic_store(std::move(loaded).value(), progress,
                         impl_->directory);
}

Executor::Executor(ProgressJournal& progress, ImmutableShardMover& mover,
                   locator::PgLocatorJournal& locators,
                   PlacementLimits limits) noexcept
    : progress_(&progress),
      mover_(&mover),
      locators_(&locators),
      limits_(limits) {}

ExecutionReport Executor::execute(const Plan& plan,
                                  const TopologySnapshot& topology) {
  Validation shape;
  shape.error = validate_plan_shape(plan, limits_, shape);
  if (!shape) return failure(shape.error);
  const auto plan_fingerprint = fingerprint(plan);
  auto loaded = progress_->load(plan.plan_id);
  if (!loaded) return failure(loaded.error());
  auto progress = std::move(loaded).value();
  if (progress && progress->plan_fingerprint != plan_fingerprint) {
    return failure(Errc::plan_conflict);
  }
  if (progress && progress->phase == ProgressPhase::complete) {
    auto pinned = locators_->pin(plan.object);
    if (!pinned) return failure(Errc::locator_failure);
    if (pinned.value().epoch() < progress->locator_epoch ||
        (pinned.value().epoch() == progress->locator_epoch &&
         !matches_replacement(plan, pinned.value().encoding()))) {
      return failure(Errc::corrupt_progress);
    }
    ExecutionReport report;
    report.outcome = Outcome::already_complete;
    report.locator_epoch = progress->locator_epoch;
    return report;
  }

  Validation checked;
  bool topology_checked = false;
  if (!progress) {
    checked = validate(plan, topology, limits_);
    if (!checked) return failure(checked.error);
    topology_checked = true;
    Progress started{plan.plan_id, plan_fingerprint,
                     ProgressPhase::started, 0};
    const auto stored = progress_->store(started);
    if (!stored) return failure(stored.error);
    progress = started;
  }

  auto pinned = locators_->pin(plan.object);
  if (!pinned) return failure(Errc::stale_locator);
  auto current = std::move(pinned).value();
  if (matches_replacement(plan, current.encoding())) {
    Progress advanced{plan.plan_id, plan_fingerprint,
                      ProgressPhase::locator_advanced, current.epoch()};
    auto stored = progress_->store(advanced);
    if (!stored) return failure(stored.error, current.epoch());
    advanced.phase = ProgressPhase::complete;
    stored = progress_->store(advanced);
    if (!stored) return failure(stored.error, current.epoch());
    ExecutionReport report;
    report.outcome = Outcome::completed;
    report.locator_epoch = current.epoch();
    return report;
  }
  if (progress->phase == ProgressPhase::locator_advanced) {
    if (current.epoch() <= progress->locator_epoch) {
      return failure(Errc::corrupt_progress);
    }
    Progress completed = *progress;
    completed.phase = ProgressPhase::complete;
    const auto stored = progress_->store(completed);
    if (!stored) return failure(stored.error, progress->locator_epoch);
    ExecutionReport report;
    report.outcome = Outcome::completed;
    report.locator_epoch = progress->locator_epoch;
    return report;
  }
  if (current.epoch() != plan.expected_locator_epoch) {
    return failure(Errc::stale_locator);
  }
  if (current.encoding().generation() !=
      plan.source_encoding_generation) {
    return failure(Errc::generation_conflict);
  }
  if (!matches_source(plan, current.encoding())) {
    return failure(Errc::stale_locator);
  }
  if (plan.replacement_layout_epoch < current.encoding().layout_epoch()) {
    return failure(Errc::stale_locator);
  }
  if (!topology_checked) {
    checked = validate(plan, topology, limits_);
    if (!checked) return failure(checked.error);
  }

  locator::EncodingCandidate candidate;
  candidate.object = plan.object;
  candidate.cluster_uuid = plan.cluster_uuid;
  candidate.layout_epoch = plan.replacement_layout_epoch;
  candidate.extent_index = plan.extent_index;
  candidate.encoding_generation = plan.replacement_encoding_generation;
  candidate.data_shards = plan.data_shards;
  candidate.parity_shards = plan.parity_shards;
  candidate.shards.reserve(plan.moves.size());
  for (const auto& move : plan.moves) {
    CopyRequest request;
    request.plan_id = plan.plan_id;
    request.object = plan.object;
    request.cluster_uuid = plan.cluster_uuid;
    request.layout_epoch = plan.replacement_layout_epoch;
    request.extent_index = plan.extent_index;
    request.encoding_generation = plan.replacement_encoding_generation;
    request.data_shards = plan.data_shards;
    request.parity_shards = plan.parity_shards;
    request.source = move.source;
    request.target = move.target;
    auto copied = mover_->copy_and_verify(request);
    if (!copied) return failure(copied.error());
    auto verified = std::move(copied).value();
    if (verified.source_digest != move.source.payload_digest ||
        verified.destination_digest != move.source.payload_digest ||
        verified.source_length != move.source.byte_length ||
        verified.destination_length != move.source.byte_length) {
      return failure(Errc::copy_verification_failed);
    }
    const auto& location = verified.seal.location;
    if (location.storage_node != move.target.storage_node ||
        location.device != move.target.device ||
        location.shard_index != move.source.shard_index ||
        location.byte_length != move.source.byte_length ||
        location.payload_digest != move.source.payload_digest) {
      return failure(Errc::receipt_mismatch);
    }
    candidate.shards.push_back(std::move(verified.seal));
  }
  const auto sealed = locator::SealedEncoding::seal(candidate);
  if (!sealed) return failure(Errc::receipt_mismatch);

  auto relocated = locators_->relocate(
      plan.object, plan.expected_locator_epoch, candidate);
  locator::LocatorEpoch new_epoch{};
  if (!relocated) {
    if (relocated.error().code != locator::LocatorErrc::stale_epoch) {
      return failure(Errc::locator_failure);
    }
    auto latest = locators_->pin(plan.object);
    if (!latest || !matches_replacement(plan, latest.value().encoding())) {
      return failure(Errc::stale_locator);
    }
    new_epoch = latest.value().epoch();
  } else {
    new_epoch = relocated.value();
  }

  Progress advanced{plan.plan_id, plan_fingerprint,
                    ProgressPhase::locator_advanced, new_epoch};
  auto stored = progress_->store(advanced);
  if (!stored) return failure(stored.error, new_epoch);
  advanced.phase = ProgressPhase::complete;
  stored = progress_->store(advanced);
  if (!stored) return failure(stored.error, new_epoch);

  ExecutionReport report;
  report.outcome = Outcome::completed;
  report.moved_bytes = checked.movement_bytes;
  report.verified_shards = checked.shard_count;
  report.locator_epoch = new_epoch;
  return report;
}

}  // namespace harnessfs::rebalance
