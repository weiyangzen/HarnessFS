#include <harnessfs/rebalance/rebalance.hpp>

#include <harnessfs/format/formats.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <system_error>
#include <unistd.h>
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
      plan.parity_shards == 0 || plan.moves.empty() ||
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
  if (plan.extent_index != plan.object.extent_index) {
    return Errc::stale_locator;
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

constexpr std::uint32_t kWalRecordTypeProgress = 1;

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

bool is_rebalance_state_name(std::string_view name) noexcept {
  return name.starts_with("rebalance-plan-") && name.ends_with(".state");
}

bool is_rebalance_tmp_name(std::string_view name) noexcept {
  return name.starts_with(".rebalance-plan.tmp-") || name.starts_with(".tmp-");
}

Result<Progress> decode_progress_any(std::span<const format::Byte> bytes) {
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
      !input.done() || all_zero(progress.plan_id) ||
      all_zero(progress.plan_fingerprint) || !all_zero(reserved) || phase < 1 ||
      phase > 3) {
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

Status validate_monotonic(const std::optional<Progress>& current,
                          const Progress& replacement,
                          bool& already_satisfied) {
  already_satisfied = false;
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
      already_satisfied = true;
      return Status::success();
    }
    if (current->locator_epoch != 0 &&
        current->locator_epoch != replacement.locator_epoch) {
      return Status::failure(Errc::plan_conflict);
    }
  }
  return Status::success();
}

void scan_rebalance_files(const std::filesystem::path& directory,
                          std::vector<Progress>* imported,
                          std::vector<std::string>& stale_names) {
  auto dir_fd = platform::wal::open_directory_nofollow(
      directory, false, platform::wal::SyncMode::full_barrier);
  if (!dir_fd) return;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(directory, ec)) {
    const auto name = entry.path().filename().string();
    if (is_rebalance_state_name(name)) {
      if (imported != nullptr) {
        auto fd = platform::wal::openat_readonly_nofollow(
            dir_fd.value().get(), name);
        if (fd) {
          struct stat st {};
          if (::fstat(fd.value().get(), &st) == 0 && S_ISREG(st.st_mode) &&
              st.st_size == static_cast<off_t>(kProgressSize)) {
            Bytes raw(kProgressSize);
            if (platform::wal::pread_all(
                    fd.value().get(),
                    std::as_writable_bytes(std::span<format::Byte>(raw)), 0)) {
              if (auto dec = decode_progress_any(raw); dec) {
                imported->push_back(std::move(dec).value());
              }
            }
          }
        }
      }
      stale_names.push_back(name);
    } else if (is_rebalance_tmp_name(name)) {
      stale_names.push_back(name);
    }
  }
}

void unlink_rebalance_files(const std::filesystem::path& directory,
                            std::span<const std::string> names) {
  if (names.empty()) return;
  auto dir_fd = platform::wal::open_directory_nofollow(
      directory, false, platform::wal::SyncMode::full_barrier);
  if (!dir_fd) return;
  bool unlinked = false;
  for (const auto& name : names) {
    if (::unlinkat(dir_fd.value().get(), name.c_str(), 0) == 0) {
      unlinked = true;
    }
  }
  if (unlinked) {
    static_cast<void>(platform::wal::sync_dir(
        dir_fd.value().get(), platform::wal::SyncMode::full_barrier));
  }
}

void sweep_rebalance_files(const std::filesystem::path& directory) {
  std::vector<std::string> stale_names;
  scan_rebalance_files(directory, nullptr, stale_names);
  unlink_rebalance_files(directory, stale_names);
}

struct QuotaHoldGuard {
  platform::ports::QuotaReservePort* quota{nullptr};
  std::vector<std::uint64_t> holds;
  ~QuotaHoldGuard() { release_all(); }
  void release_all() noexcept {
    if (quota != nullptr) {
      for (const auto id : holds) {
        static_cast<void>(quota->release_hold(id));
      }
    }
    holds.clear();
  }
  void disarm() noexcept { holds.clear(); }
};

struct BudgetLeaseGuard {
  platform::ports::SchedulerBudgetPort* scheduler{nullptr};
  std::uint64_t lease_id{0};
  bool active{false};
  ~BudgetLeaseGuard() {
    if (active && scheduler != nullptr) {
      static_cast<void>(scheduler->release_budget(lease_id));
    }
  }
};

Errc map_quota_error(platform::ports::PortErrc code) noexcept {
  switch (code) {
    case platform::ports::PortErrc::repair_reserve_protected:
      return Errc::insufficient_repair_reserve;
    case platform::ports::PortErrc::no_space:
      return Errc::insufficient_capacity;
    case platform::ports::PortErrc::not_found:
      return Errc::target_missing;
    default:
      return Errc::storage_unavailable;
  }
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
  return platform::crypto::blake3_256(output.bytes());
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
  bool already_satisfied = false;
  const auto status = validate_monotonic(current, progress, already_satisfied);
  if (!status || already_satisfied) return status;
  impl_->entries[progress.plan_id] = progress;
  return Status::success();
}

struct FileProgressJournal::Impl {
  std::filesystem::path directory;
  std::mutex mutex;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::map<Digest256, Progress> entries;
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
  if (directory.empty()) {
    return Result<std::unique_ptr<FileProgressJournal>>::failure(
        Errc::ledger_failure);
  }
  std::error_code error;
  std::filesystem::create_directories(directory, error);
  if (error || !std::filesystem::is_directory(directory, error) || error) {
    return Result<std::unique_ptr<FileProgressJournal>>::failure(
        Errc::ledger_failure);
  }

  auto implementation = std::make_unique<Impl>();
  implementation->directory = directory;

  platform::wal::WalOptions opts;
  opts.lock_filename = "rebalance.lock";
  opts.wal_filename = "rebalance.wal";
  opts.sync_mode = platform::wal::SyncMode::full_barrier;
  opts.recovery_policy = platform::wal::RecoveryPolicy::salvage_corrupt_tail;
  opts.sweep_orphans_on_open = true;
  opts.group_commit.mode = platform::wal::CoalesceMode::immediate;

  auto replay_cb = [&entries = implementation->entries](
                       const platform::wal::WalRecordView& rec) {
    if (rec.record_type != kWalRecordTypeProgress) {
      return platform::wal::Status::failure(
          platform::wal::WalErrc::corrupt_wal, 0, "bad rebalance WAL type");
    }
    auto dec = decode_progress_any(
        {reinterpret_cast<const format::Byte*>(rec.payload.data()),
         rec.payload.size()});
    if (!dec) {
      return platform::wal::Status::failure(
          platform::wal::WalErrc::corrupt_wal, 0, "bad rebalance WAL payload");
    }
    const auto it = entries.find(dec.value().plan_id);
    std::optional<Progress> current;
    if (it != entries.end()) current = it->second;
    bool already_satisfied = false;
    if (!validate_monotonic(current, dec.value(), already_satisfied)) {
      return platform::wal::Status::failure(
          platform::wal::WalErrc::corrupt_wal, 0, "non-monotonic progress");
    }
    if (!already_satisfied) {
      entries.insert_or_assign(dec.value().plan_id, dec.value());
    }
    return platform::wal::Status::success();
  };

  auto wal_res = platform::wal::WalLog::open(
      directory, std::move(opts), replay_cb);
  if (!wal_res) {
    return Result<std::unique_ptr<FileProgressJournal>>::failure(
        Errc::ledger_failure);
  }
  implementation->wal = std::move(wal_res).value();

  std::vector<Progress> imported;
  std::vector<std::string> stale_names;
  scan_rebalance_files(directory, &imported, stale_names);

  for (const auto& legacy : imported) {
    const auto it = implementation->entries.find(legacy.plan_id);
    std::optional<Progress> current;
    if (it != implementation->entries.end()) current = it->second;
    if (!current && legacy.phase != ProgressPhase::started) {
      const Progress initial{legacy.plan_id, legacy.plan_fingerprint,
                             ProgressPhase::started, 0};
      const auto init_encoded = encode_progress(initial);
      if (!implementation->wal->append(
              kWalRecordTypeProgress,
              std::as_bytes(std::span<const format::Byte>(init_encoded)))) {
        return Result<std::unique_ptr<FileProgressJournal>>::failure(
            Errc::ledger_failure);
      }
      implementation->entries.insert_or_assign(initial.plan_id, initial);
      current = initial;
    }
    bool already_satisfied = false;
    if (validate_monotonic(current, legacy, already_satisfied) &&
        !already_satisfied) {
      const auto encoded = encode_progress(legacy);
      if (!implementation->wal->append(
              kWalRecordTypeProgress,
              std::as_bytes(std::span<const format::Byte>(encoded)))) {
        return Result<std::unique_ptr<FileProgressJournal>>::failure(
            Errc::ledger_failure);
      }
      implementation->entries.insert_or_assign(legacy.plan_id, legacy);
    }
  }
  unlink_rebalance_files(directory, stale_names);
  return Result<std::unique_ptr<FileProgressJournal>>::success(
      std::unique_ptr<FileProgressJournal>(
          new FileProgressJournal(std::move(implementation))));
}

Result<std::optional<Progress>> FileProgressJournal::load(
    const Digest256& plan_id) {
  std::lock_guard process_lock(impl_->mutex);
  const auto found = impl_->entries.find(plan_id);
  if (found == impl_->entries.end()) {
    return Result<std::optional<Progress>>::success(std::nullopt);
  }
  return Result<std::optional<Progress>>::success(found->second);
}

Status FileProgressJournal::store(const Progress& progress) {
  std::lock_guard process_lock(impl_->mutex);
  if (!impl_->wal) return Status::failure(Errc::ledger_failure);
  const auto found = impl_->entries.find(progress.plan_id);
  std::optional<Progress> current;
  if (found != impl_->entries.end()) current = found->second;
  bool already_satisfied = false;
  const auto valid = validate_monotonic(current, progress, already_satisfied);
  if (!valid) return valid;
  if (already_satisfied) {
    if (progress.phase == ProgressPhase::complete) {
      sweep_rebalance_files(impl_->directory);
    }
    return Status::success();
  }
  const auto encoded = encode_progress(progress);
  const auto appended = impl_->wal->append(
      kWalRecordTypeProgress,
      std::as_bytes(std::span<const format::Byte>(encoded)));
  if (!appended) return Status::failure(Errc::ledger_failure);
  impl_->entries.insert_or_assign(progress.plan_id, progress);
  if (progress.phase == ProgressPhase::complete) {
    sweep_rebalance_files(impl_->directory);
  }
  return Status::success();
}

Executor::Executor(ProgressJournal& progress, ImmutableShardMover& mover,
                   locator::PgLocatorJournal& locators, PlacementLimits limits,
                   platform::ports::MetricsAndBudgetPort* metrics_budget,
                   platform::ports::ManifestReader* manifest) noexcept
    : progress_(&progress),
      mover_(&mover),
      locators_(&locators),
      limits_(limits),
      metrics_budget_(metrics_budget),
      manifest_(manifest) {}

Status Executor::sweep_orphans(const Plan& plan) {
  auto loaded = progress_->load(plan.plan_id);
  if (!loaded) return Status::failure(loaded.error());
  if (loaded.value() &&
      loaded.value()->phase != ProgressPhase::started) {
    return Status::success();
  }
  return mover_->sweep_orphan_shards(plan.plan_id, plan.moves);
}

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

  auto check_manifest = [&]() -> Errc {
    if (manifest_ == nullptr) return Errc::none;
    auto ref = manifest_->is_object_referenced(
        plan.object.content_id, plan.object.object_generation);
    if (!ref) return Errc::storage_unavailable;
    return ref.value() ? Errc::none : Errc::unreferenced;
  };

  Validation checked;
  bool topology_checked = false;
  if (!progress) {
    checked = validate(plan, topology, limits_);
    if (!checked) return failure(checked.error);
    if (const auto merr = check_manifest(); merr != Errc::none) {
      return failure(merr);
    }
    topology_checked = true;
    Progress started{plan.plan_id, plan_fingerprint,
                     ProgressPhase::started, 0};
    const auto stored = progress_->store(started);
    if (!stored) return failure(stored.error);
    progress = started;
  }

  auto fail_and_sweep = [&](Errc err) -> ExecutionReport {
    static_cast<void>(mover_->sweep_orphan_shards(plan.plan_id, plan.moves));
    return failure(err);
  };

  auto pinned = locators_->pin(plan.object);
  if (!pinned) return fail_and_sweep(Errc::stale_locator);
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
    return fail_and_sweep(Errc::stale_locator);
  }
  if (current.encoding().generation() !=
      plan.source_encoding_generation) {
    return fail_and_sweep(Errc::generation_conflict);
  }
  if (!matches_source(plan, current.encoding())) {
    return fail_and_sweep(Errc::stale_locator);
  }
  if (plan.replacement_layout_epoch < current.encoding().layout_epoch()) {
    return fail_and_sweep(Errc::stale_locator);
  }
  if (!topology_checked) {
    checked = validate(plan, topology, limits_);
    if (!checked) return fail_and_sweep(checked.error);
    if (const auto merr = check_manifest(); merr != Errc::none) {
      return fail_and_sweep(merr);
    }
  }

  QuotaHoldGuard hold_guard;
  if (metrics_budget_ != nullptr) {
    hold_guard.quota = &metrics_budget_->quota();
    std::map<Uuid, std::uint64_t> device_bytes;
    for (const auto& move : plan.moves) {
      if (!checked_add(device_bytes[move.target.device],
                       move.source.byte_length)) {
        return fail_and_sweep(Errc::movement_limit_exceeded);
      }
    }
    for (const auto& [device_uuid, bytes] : device_bytes) {
      auto hold = metrics_budget_->quota().hold_reserve(
          {device_uuid, bytes, platform::ports::QuotaChargeClass::foreground,
           0});
      if (!hold) {
        return fail_and_sweep(map_quota_error(hold.error().code));
      }
      hold_guard.holds.push_back(hold.value());
    }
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
    BudgetLeaseGuard lease_guard;
    if (metrics_budget_ != nullptr) {
      const auto fg = metrics_budget_->metrics().foreground_latency();
      const std::uint64_t req_bytes = std::clamp<std::uint64_t>(
          move.source.byte_length, 1, 4ULL * 1024ULL * 1024ULL);
      auto grant = metrics_budget_->scheduler_budget().try_acquire_budget(
          {platform::ports::BackgroundTier::rebalance, req_bytes, 1,
           fg.p99_nanoseconds});
      if (!grant) {
        return fail_and_sweep(
            grant.error().code == platform::ports::PortErrc::overloaded
                ? Errc::throttled
                : Errc::storage_unavailable);
      }
      lease_guard.scheduler = &metrics_budget_->scheduler_budget();
      lease_guard.lease_id = grant.value().lease_id;
      lease_guard.active = true;
    }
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
    if (!copied) return fail_and_sweep(copied.error());
    auto verified = std::move(copied).value();
    if (verified.source_digest != move.source.payload_digest ||
        verified.destination_digest != move.source.payload_digest ||
        verified.source_length != move.source.byte_length ||
        verified.destination_length != move.source.byte_length) {
      return fail_and_sweep(Errc::copy_verification_failed);
    }
    const auto& location = verified.seal.location;
    if (location.storage_node != move.target.storage_node ||
        location.device != move.target.device ||
        location.shard_index != move.source.shard_index ||
        location.byte_length != move.source.byte_length ||
        location.payload_digest != move.source.payload_digest) {
      return fail_and_sweep(Errc::receipt_mismatch);
    }
    candidate.shards.push_back(std::move(verified.seal));
  }
  const auto sealed = locator::SealedEncoding::seal(candidate);
  if (!sealed) return fail_and_sweep(Errc::receipt_mismatch);

  auto relocated = locators_->relocate(
      plan.object, plan.expected_locator_epoch, candidate);
  locator::LocatorEpoch new_epoch{};
  bool won_cas = false;
  if (!relocated) {
    if (relocated.error().code != locator::LocatorErrc::stale_epoch) {
      return fail_and_sweep(Errc::locator_failure);
    }
    auto latest = locators_->pin(plan.object);
    if (!latest || !matches_replacement(plan, latest.value().encoding())) {
      return fail_and_sweep(Errc::stale_locator);
    }
    new_epoch = latest.value().epoch();
  } else {
    won_cas = true;
    new_epoch = relocated.value();
  }

  if (metrics_budget_ != nullptr) {
    if (won_cas) {
      bool all_committed = true;
      for (const auto id : hold_guard.holds) {
        if (!metrics_budget_->quota().commit_hold(id)) {
          all_committed = false;
          static_cast<void>(metrics_budget_->quota().release_hold(id));
        }
      }
      hold_guard.disarm();
      if (!all_committed) {
        Progress advanced{plan.plan_id, plan_fingerprint,
                          ProgressPhase::locator_advanced, new_epoch};
        static_cast<void>(progress_->store(advanced));
        return failure(Errc::storage_unavailable, new_epoch);
      }
    } else {
      hold_guard.release_all();
    }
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
