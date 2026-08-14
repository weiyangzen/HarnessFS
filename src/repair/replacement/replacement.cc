#include <harnessfs/repair/replacement/replacement.hpp>

#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>

namespace harnessfs::repair::replacement {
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
  template <std::size_t Size>
  bool fixed(std::array<verify::Byte, Size>& value) {
    if (remaining() < Size) return false;
    std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_), Size,
                value.begin());
    offset_ += Size;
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

void append_identity(Writer& output, const DeviceIdentity& identity) {
  output.fixed(identity.storage_node_uuid);
  output.fixed(identity.device_uuid);
  output.u64(identity.incarnation);
}

void append_record(Writer& output, const verify::RecordId& record) {
  output.fixed(record.object_id);
  output.u64(record.data_generation);
  output.u64(record.extent_index);
}

void append_affected(Writer& output, const AffectedShard& affected) {
  append_record(output, affected.record);
  output.u64(affected.layout_epoch);
  output.u32(static_cast<std::uint32_t>(affected.matrix_id));
  output.u8(affected.shard_index);
  output.u32(affected.payload_length);
}

void append_expectation(Writer& output,
                        const verify::RecordExpectation& expected) {
  output.fixed(expected.cluster_uuid);
  append_record(output, expected.record);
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

using IdentityKey = std::tuple<Uuid, Uuid, std::uint64_t>;
using AffectedKey =
    std::tuple<Digest256, std::uint64_t, std::uint64_t, std::uint64_t,
               std::uint32_t, std::uint8_t, std::uint32_t>;

IdentityKey key(const DeviceIdentity& identity) {
  return {identity.storage_node_uuid, identity.device_uuid,
          identity.incarnation};
}

AffectedKey key(const AffectedShard& affected) {
  return {affected.record.object_id,
          affected.record.data_generation,
          affected.record.extent_index,
          affected.layout_epoch,
          static_cast<std::uint32_t>(affected.matrix_id),
          affected.shard_index,
          affected.payload_length};
}

AffectedKey key(const reconstruction::RepairTask& task) {
  std::uint32_t payload_length = 0;
  if (task.repair_shard < task.expected.shards.size()) {
    payload_length = task.expected.shards[task.repair_shard].payload_length;
  }
  return {task.expected.record.object_id,
          task.expected.record.data_generation,
          task.expected.record.extent_index,
          task.expected.layout_epoch,
          static_cast<std::uint32_t>(task.expected.matrix_id),
          task.repair_shard,
          payload_length};
}

bool add_overflows(std::uint64_t left, std::uint64_t right) noexcept {
  return right > std::numeric_limits<std::uint64_t>::max() - left;
}

bool has_cost(const reconstruction::ResourceCost& cost) noexcept {
  return cost.bytes != 0 || cost.read_ios != 0 || cost.write_ios != 0 ||
         cost.concurrency != 0 || cost.inflight_bytes != 0;
}

bool grant_covers(const reconstruction::ResourceGrant& grant,
                  const reconstruction::ResourceCost& cost) noexcept {
  return grant.bytes >= cost.bytes && grant.read_ios >= cost.read_ios &&
         grant.write_ios >= cost.write_ios &&
         grant.concurrency >= cost.concurrency &&
         grant.inflight_bytes >= cost.inflight_bytes &&
         grant.urgent_reserve_bytes >= cost.write_bytes;
}

Errc map_executor_error(reconstruction::Errc error) noexcept {
  switch (error) {
    case reconstruction::Errc::none: return Errc::none;
    case reconstruction::Errc::insufficient_grant:
      return Errc::insufficient_execution_resources;
    case reconstruction::Errc::operation_conflict: return Errc::plan_conflict;
    case reconstruction::Errc::invalid_task:
      return Errc::task_mismatch;
    case reconstruction::Errc::journal_failure:
    case reconstruction::Errc::storage_unavailable:
    case reconstruction::Errc::locator_unavailable:
    case reconstruction::Errc::corrupt_progress:
      return Errc::reconstruction_failure;
  }
  return Errc::reconstruction_failure;
}

struct LedgerEntry {
  Digest256 plan_id{};
  Digest256 plan_fingerprint{};
  Digest256 action_fingerprint{};
  bool complete{};
};

Result<BeginState> begin_entry(std::map<Digest256, LedgerEntry>& entries,
                               std::map<Digest256, Digest256>& actions,
                               const Digest256& plan_id,
                               const Digest256& plan_fingerprint_value,
                               const Digest256& action_fingerprint_value,
                               bool& inserted) {
  inserted = false;
  const auto found = entries.find(plan_id);
  if (found != entries.end()) {
    if (found->second.plan_fingerprint != plan_fingerprint_value ||
        found->second.action_fingerprint != action_fingerprint_value) {
      return Result<BeginState>::success(BeginState::conflict);
    }
    return Result<BeginState>::success(found->second.complete
                                           ? BeginState::already_complete
                                           : BeginState::resumed);
  }
  const auto action = actions.find(action_fingerprint_value);
  if (action != actions.end() && action->second != plan_id) {
    return Result<BeginState>::success(BeginState::replayed);
  }
  entries.emplace(plan_id,
                  LedgerEntry{plan_id, plan_fingerprint_value,
                              action_fingerprint_value, false});
  actions.emplace(action_fingerprint_value, plan_id);
  inserted = true;
  return Result<BeginState>::success(BeginState::started);
}

Bytes encode_entry(const LedgerEntry& entry) {
  Writer output;
  output.text("HFSRPLN1");
  output.u32(1);
  output.fixed(entry.plan_id);
  output.fixed(entry.plan_fingerprint);
  output.fixed(entry.action_fingerprint);
  output.u8(entry.complete ? 1 : 0);
  const auto checksum = manifest::blake3_256(output.bytes());
  output.fixed(checksum);
  return std::move(output).take();
}

std::optional<LedgerEntry> decode_entry(std::span<const verify::Byte> bytes) {
  Reader input(bytes);
  LedgerEntry entry;
  std::uint32_t version = 0;
  std::uint8_t complete = 0;
  Digest256 checksum{};
  constexpr std::size_t kChecksumSize = 32;
  if (bytes.size() < kChecksumSize || !input.text("HFSRPLN1") ||
      !input.u32(version) || version != 1 || !input.fixed(entry.plan_id) ||
      !input.fixed(entry.plan_fingerprint) ||
      !input.fixed(entry.action_fingerprint) || !input.u8(complete) ||
      complete > 1 || !input.fixed(checksum) || input.remaining() != 0 ||
      checksum != manifest::blake3_256(bytes.first(bytes.size() -
                                                   kChecksumSize)) ||
      all_zero(entry.plan_id) || all_zero(entry.plan_fingerprint) ||
      all_zero(entry.action_fingerprint)) {
    return std::nullopt;
  }
  entry.complete = complete != 0;
  return entry;
}

std::string hex(const Digest256& value) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(value.size() * 2);
  for (const auto byte : value) {
    result.push_back(digits[byte >> 4]);
    result.push_back(digits[byte & 0x0f]);
  }
  return result;
}

std::string entry_name(const Digest256& plan_id) {
  return "replacement-plan-" + hex(plan_id) + ".state";
}

LedgerErrc read_file(const std::filesystem::path& path, Bytes& bytes) {
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC |
                                                  O_NOFOLLOW);
  if (descriptor < 0) return LedgerErrc::io_error;
  struct stat metadata {};
  if (::fstat(descriptor, &metadata) != 0 ||
      !S_ISREG(metadata.st_mode) || metadata.st_size < 0 ||
      metadata.st_size > 4096) {
    ::close(descriptor);
    return LedgerErrc::corrupt_state;
  }
  bytes.resize(static_cast<std::size_t>(metadata.st_size));
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const auto count = ::read(descriptor, bytes.data() + offset,
                              bytes.size() - offset);
    if (count <= 0) {
      ::close(descriptor);
      return LedgerErrc::io_error;
    }
    offset += static_cast<std::size_t>(count);
  }
  if (::close(descriptor) != 0) return LedgerErrc::io_error;
  return LedgerErrc::none;
}

LedgerErrc write_atomic(const std::filesystem::path& directory,
                        const std::string& name,
                        std::span<const verify::Byte> bytes) {
  static std::atomic<std::uint64_t> serial{1};
  const auto temporary =
      directory /
      (".replacement-plan.tmp-" + std::to_string(::getpid()) + "-" +
       std::to_string(serial.fetch_add(1, std::memory_order_relaxed)));
  const int descriptor = ::open(temporary.c_str(), O_WRONLY | O_CREAT |
                                                        O_EXCL | O_CLOEXEC |
                                                        O_NOFOLLOW,
                                0600);
  if (descriptor < 0) return LedgerErrc::io_error;
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const auto count = ::write(descriptor, bytes.data() + offset,
                               bytes.size() - offset);
    if (count <= 0) {
      ::close(descriptor);
      ::unlink(temporary.c_str());
      return LedgerErrc::io_error;
    }
    offset += static_cast<std::size_t>(count);
  }
  if (::fdatasync(descriptor) != 0 || ::close(descriptor) != 0) {
    ::unlink(temporary.c_str());
    return LedgerErrc::io_error;
  }
  if (::rename(temporary.c_str(), (directory / name).c_str()) != 0) {
    ::unlink(temporary.c_str());
    return LedgerErrc::io_error;
  }
  const int directory_fd =
      ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC |
                                      O_NOFOLLOW);
  if (directory_fd < 0) return LedgerErrc::io_error;
  const bool synced = ::fsync(directory_fd) == 0;
  const bool closed = ::close(directory_fd) == 0;
  return synced && closed ? LedgerErrc::none : LedgerErrc::io_error;
}

}  // namespace

Digest256 fingerprint(const TopologySnapshot& snapshot) {
  Writer output;
  output.text("hfs-replacement-topology-v1");
  output.fixed(snapshot.cluster_uuid);
  output.u64(snapshot.topology_epoch);
  std::vector<const DeviceState*> devices;
  devices.reserve(snapshot.devices.size());
  for (const auto& device : snapshot.devices) devices.push_back(&device);
  std::sort(devices.begin(), devices.end(), [](const auto* left,
                                                const auto* right) {
    return key(left->identity) < key(right->identity);
  });
  output.u32(static_cast<std::uint32_t>(devices.size()));
  for (const auto* device : devices) {
    append_identity(output, device->identity);
    output.u8(device->present ? 1 : 0);
    output.u8(device->frozen ? 1 : 0);
    output.u8(device->eligible ? 1 : 0);
    output.u64(device->free_bytes);
    output.u64(device->urgent_repair_bytes);
  }
  std::vector<const AffectedShard*> affected;
  affected.reserve(snapshot.affected_shards.size());
  for (const auto& shard : snapshot.affected_shards) {
    affected.push_back(&shard);
  }
  std::sort(affected.begin(), affected.end(), [](const auto* left,
                                                  const auto* right) {
    return key(*left) < key(*right);
  });
  output.u32(static_cast<std::uint32_t>(affected.size()));
  for (const auto* shard : affected) {
    append_affected(output, *shard);
  }
  return manifest::blake3_256(output.bytes());
}

Digest256 action_fingerprint(const Plan& plan) {
  Writer output;
  output.text("hfs-replacement-action-v1");
  output.fixed(plan.topology_fingerprint);
  output.fixed(plan.cluster_uuid);
  output.u64(plan.topology_epoch);
  append_identity(output, plan.old_identity);
  append_identity(output, plan.new_identity);
  std::vector<const reconstruction::RepairTask*> tasks;
  tasks.reserve(plan.tasks.size());
  for (const auto& task : plan.tasks) tasks.push_back(&task);
  std::sort(tasks.begin(), tasks.end(), [](const auto* left,
                                           const auto* right) {
    return key(*left) < key(*right);
  });
  output.u32(static_cast<std::uint32_t>(tasks.size()));
  for (const auto* task : tasks) {
    append_expectation(output, task->expected);
    output.u8(task->repair_shard);
    output.fixed(task->target.storage_node_uuid);
    output.fixed(task->target.device_uuid);
    output.u64(task->target.layout_epoch);
  }
  return manifest::blake3_256(output.bytes());
}

Digest256 fingerprint(const Plan& plan) {
  Writer output;
  output.text("hfs-replacement-plan-v1");
  output.fixed(plan.plan_id);
  output.fixed(action_fingerprint(plan));
  output.u32(static_cast<std::uint32_t>(plan.tasks.size()));
  for (const auto& task : plan.tasks) {
    output.u64(task.operation_id);
    output.fixed(reconstruction::fingerprint(task));
  }
  return manifest::blake3_256(output.bytes());
}

Validation validate(const Plan& plan, const TopologySnapshot& snapshot) {
  Validation result;
  if (all_zero(snapshot.cluster_uuid) || snapshot.topology_epoch == 0 ||
      snapshot.devices.empty() || snapshot.affected_shards.empty()) {
    result.error = Errc::invalid_snapshot;
    return result;
  }
  std::set<IdentityKey> identities;
  for (const auto& device : snapshot.devices) {
    if (all_zero(device.identity.storage_node_uuid) ||
        all_zero(device.identity.device_uuid) ||
        device.identity.incarnation == 0 ||
        !identities.insert(key(device.identity)).second) {
      result.error = Errc::invalid_snapshot;
      return result;
    }
  }
  std::set<AffectedKey> affected;
  for (const auto& shard : snapshot.affected_shards) {
    if (all_zero(shard.record.object_id) || shard.layout_epoch == 0 ||
        shard.payload_length == 0 || !affected.insert(key(shard)).second) {
      result.error = Errc::invalid_snapshot;
      return result;
    }
  }
  if (all_zero(plan.plan_id) || plan.topology_epoch == 0 ||
      plan.tasks.empty()) {
    result.error = Errc::invalid_plan;
    return result;
  }
  if (plan.topology_fingerprint != fingerprint(snapshot) ||
      plan.topology_epoch != snapshot.topology_epoch) {
    result.error = Errc::stale_topology;
    return result;
  }
  if (plan.cluster_uuid != snapshot.cluster_uuid) {
    result.error = Errc::cluster_mismatch;
    return result;
  }
  if (plan.old_identity == plan.new_identity ||
      plan.old_identity.device_uuid == plan.new_identity.device_uuid) {
    result.error = Errc::identity_reuse;
    return result;
  }
  const DeviceState* old_state = nullptr;
  const DeviceState* new_state = nullptr;
  for (const auto& device : snapshot.devices) {
    if (device.identity == plan.old_identity) old_state = &device;
    if (device.identity == plan.new_identity) new_state = &device;
  }
  if (old_state == nullptr || !old_state->present) {
    result.error = Errc::old_identity_mismatch;
    return result;
  }
  if (!old_state->frozen) {
    result.error = Errc::old_identity_not_frozen;
    return result;
  }
  if (new_state == nullptr || !new_state->present) {
    result.error = Errc::new_identity_mismatch;
    return result;
  }
  if (!new_state->eligible || new_state->frozen) {
    result.error = Errc::target_ineligible;
    return result;
  }
  if (plan.tasks.size() != affected.size()) {
    result.error = Errc::affected_set_mismatch;
    return result;
  }

  std::set<OperationId> operations;
  std::set<AffectedKey> planned;
  for (const auto& task : plan.tasks) {
    if (task.operation_id == 0 ||
        !operations.insert(task.operation_id).second) {
      result.error = Errc::duplicate_operation;
      return result;
    }
    if (verify::validate_expectation(task.expected) !=
            verify::VerificationErrc::none ||
        task.expected.cluster_uuid != plan.cluster_uuid ||
        task.candidates.size() != task.expected.shards.size() ||
        task.repair_shard >= task.expected.shards.size()) {
      result.error = Errc::task_mismatch;
      return result;
    }
    const auto& lost = task.expected.shards[task.repair_shard];
    if (lost.storage_node_uuid != plan.old_identity.storage_node_uuid ||
        lost.device_uuid != plan.old_identity.device_uuid ||
        task.candidates[task.repair_shard].has_value() ||
        task.target.storage_node_uuid !=
            plan.new_identity.storage_node_uuid ||
        task.target.device_uuid != plan.new_identity.device_uuid ||
        !task.target.eligible ||
        task.expected.layout_epoch ==
            std::numeric_limits<std::uint64_t>::max() ||
        task.target.layout_epoch != task.expected.layout_epoch + 1) {
      result.error = Errc::task_mismatch;
      return result;
    }
    const auto geometry = codec::geometry(task.expected.matrix_id);
    if (!geometry ||
        task.expected.shards.size() != geometry->total_shards()) {
      result.error = Errc::policy_mismatch;
      return result;
    }
    for (std::size_t index = 0; index != task.expected.shards.size(); ++index) {
      if (index == task.repair_shard) continue;
      const auto& survivor = task.expected.shards[index];
      if (survivor.storage_node_uuid ==
              plan.new_identity.storage_node_uuid ||
          survivor.device_uuid == plan.new_identity.device_uuid) {
        result.error = Errc::failure_domain_conflict;
        return result;
      }
    }
    const auto sources = verify::select_repair_sources(
        task.expected, task.candidates, task.repair_shard);
    if (!sources) {
      result.error = Errc::source_verification_failed;
      return result;
    }
    const AffectedShard item{task.expected.record,
                             task.expected.layout_epoch,
                             task.expected.matrix_id,
                             task.repair_shard,
                             lost.payload_length};
    if (!affected.contains(key(item)) || !planned.insert(key(item)).second) {
      result.error = Errc::affected_set_mismatch;
      return result;
    }
    if (add_overflows(result.required_bytes, lost.payload_length)) {
      result.error = Errc::invalid_plan;
      return result;
    }
    result.required_bytes += lost.payload_length;
  }
  if (planned != affected) {
    result.error = Errc::affected_set_mismatch;
    return result;
  }
  result.affected_records = planned.size();
  if (new_state->free_bytes < result.required_bytes) {
    result.error = Errc::insufficient_capacity;
    return result;
  }
  if (new_state->urgent_repair_bytes < result.required_bytes) {
    result.error = Errc::insufficient_repair_reserve;
    return result;
  }
  return result;
}

struct MemoryPlanLedger::Impl {
  std::mutex mutex;
  std::map<Digest256, LedgerEntry> entries;
  std::map<Digest256, Digest256> actions;
};

MemoryPlanLedger::MemoryPlanLedger() : impl_(std::make_unique<Impl>()) {}
MemoryPlanLedger::~MemoryPlanLedger() = default;
MemoryPlanLedger::MemoryPlanLedger(MemoryPlanLedger&&) noexcept = default;
MemoryPlanLedger& MemoryPlanLedger::operator=(MemoryPlanLedger&&) noexcept =
    default;

Result<BeginState> MemoryPlanLedger::begin(
    const Digest256& plan_id, const Digest256& plan_fingerprint_value,
    const Digest256& action_fingerprint_value) {
  std::lock_guard lock(impl_->mutex);
  bool inserted = false;
  return begin_entry(impl_->entries, impl_->actions, plan_id,
                     plan_fingerprint_value, action_fingerprint_value,
                     inserted);
}

LedgerErrc MemoryPlanLedger::complete(
    const Digest256& plan_id, const Digest256& plan_fingerprint_value) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->entries.find(plan_id);
  if (found == impl_->entries.end() ||
      found->second.plan_fingerprint != plan_fingerprint_value) {
    return LedgerErrc::corrupt_state;
  }
  found->second.complete = true;
  return LedgerErrc::none;
}

struct FilePlanLedger::Impl {
  explicit Impl(std::filesystem::path value) : directory(std::move(value)) {}
  std::filesystem::path directory;
  std::mutex mutex;
  std::map<Digest256, LedgerEntry> entries;
  std::map<Digest256, Digest256> actions;
};

FilePlanLedger::FilePlanLedger(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}
FilePlanLedger::~FilePlanLedger() = default;
FilePlanLedger::FilePlanLedger(FilePlanLedger&&) noexcept = default;
FilePlanLedger& FilePlanLedger::operator=(FilePlanLedger&&) noexcept = default;

Result<std::unique_ptr<FilePlanLedger>> FilePlanLedger::open(
    std::filesystem::path directory) {
  if (directory.empty()) {
    return Result<std::unique_ptr<FilePlanLedger>>::failure(
        LedgerErrc::io_error);
  }
  std::error_code error;
  std::filesystem::create_directories(directory, error);
  if (error || !std::filesystem::is_directory(directory, error) || error) {
    return Result<std::unique_ptr<FilePlanLedger>>::failure(
        LedgerErrc::io_error);
  }
  auto implementation = std::make_unique<Impl>(std::move(directory));
  for (std::filesystem::directory_iterator iterator(implementation->directory,
                                                     error),
       end;
       !error && iterator != end; iterator.increment(error)) {
    const auto name = iterator->path().filename().string();
    if (!name.starts_with("replacement-plan-") ||
        !name.ends_with(".state")) {
      continue;
    }
    Bytes bytes;
    if (read_file(iterator->path(), bytes) != LedgerErrc::none) {
      return Result<std::unique_ptr<FilePlanLedger>>::failure(
          LedgerErrc::io_error);
    }
    const auto entry = decode_entry(bytes);
    if (!entry || implementation->entries.contains(entry->plan_id) ||
        (implementation->actions.contains(entry->action_fingerprint) &&
         implementation->actions.at(entry->action_fingerprint) !=
             entry->plan_id)) {
      return Result<std::unique_ptr<FilePlanLedger>>::failure(
          LedgerErrc::corrupt_state);
    }
    implementation->entries.emplace(entry->plan_id, *entry);
    implementation->actions.emplace(entry->action_fingerprint,
                                    entry->plan_id);
  }
  if (error) {
    return Result<std::unique_ptr<FilePlanLedger>>::failure(
        LedgerErrc::io_error);
  }
  return Result<std::unique_ptr<FilePlanLedger>>::success(
      std::unique_ptr<FilePlanLedger>(
          new FilePlanLedger(std::move(implementation))));
}

Result<BeginState> FilePlanLedger::begin(
    const Digest256& plan_id, const Digest256& plan_fingerprint_value,
    const Digest256& action_fingerprint_value) {
  std::lock_guard lock(impl_->mutex);
  bool inserted = false;
  auto result = begin_entry(impl_->entries, impl_->actions, plan_id,
                            plan_fingerprint_value, action_fingerprint_value,
                            inserted);
  if (!result || !inserted) return result;
  const auto& entry = impl_->entries.at(plan_id);
  const auto status = write_atomic(impl_->directory, entry_name(plan_id),
                                   encode_entry(entry));
  if (status != LedgerErrc::none) {
    impl_->entries.erase(plan_id);
    impl_->actions.erase(action_fingerprint_value);
    return Result<BeginState>::failure(status);
  }
  return result;
}

LedgerErrc FilePlanLedger::complete(
    const Digest256& plan_id, const Digest256& plan_fingerprint_value) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->entries.find(plan_id);
  if (found == impl_->entries.end() ||
      found->second.plan_fingerprint != plan_fingerprint_value) {
    return LedgerErrc::corrupt_state;
  }
  if (found->second.complete) return LedgerErrc::none;
  auto replacement = found->second;
  replacement.complete = true;
  const auto status = write_atomic(impl_->directory, entry_name(plan_id),
                                   encode_entry(replacement));
  if (status == LedgerErrc::none) found->second = replacement;
  return status;
}

Coordinator::Coordinator(PlanLedger& plan_ledger,
                         reconstruction::Executor& executor) noexcept
    : plan_ledger_(&plan_ledger), executor_(&executor) {}

AdvanceReport Coordinator::advance(
    const Plan& plan, const TopologySnapshot& snapshot,
    const reconstruction::ResourceGrant& grant) {
  AdvanceReport report;
  report.total_tasks = plan.tasks.size();
  const auto validation = validate(plan, snapshot);
  if (!validation) {
    report.error = validation.error;
    return report;
  }
  const auto plan_identity = fingerprint(plan);
  const auto action_identity = action_fingerprint(plan);
  auto begun = plan_ledger_->begin(plan.plan_id, plan_identity,
                                   action_identity);
  if (!begun) {
    report.error = Errc::ledger_failure;
    return report;
  }
  if (begun.value() == BeginState::replayed) {
    report.error = Errc::replayed_plan;
    return report;
  }
  if (begun.value() == BeginState::conflict) {
    report.error = Errc::plan_conflict;
    return report;
  }
  if (begun.value() == BeginState::already_complete) {
    report.outcome = Outcome::already_complete;
    report.completed_tasks = plan.tasks.size();
    report.exact_policy_restored = true;
    return report;
  }

  for (const auto& task : plan.tasks) {
    auto cost = executor_->next_cost(task);
    if (!cost) {
      report.error = map_executor_error(cost.error());
      return report;
    }
    if (!has_cost(cost.value())) {
      auto current = executor_->advance(task, {});
      if (!current) {
        report.error = map_executor_error(current.error());
        return report;
      }
      if (current.value().outcome ==
          reconstruction::Outcome::already_stopped) {
        report.error = Errc::reconstruction_stopped;
        report.operation_id = task.operation_id;
        report.phase = current.value().phase;
        report.stop_cause = current.value().stop_cause;
        return report;
      }
      ++report.completed_tasks;
      continue;
    }
    if (!grant_covers(grant, cost.value())) {
      report.error = Errc::insufficient_execution_resources;
      report.operation_id = task.operation_id;
      return report;
    }
    auto advanced = executor_->advance(task, grant);
    if (!advanced) {
      report.error = map_executor_error(advanced.error());
      report.operation_id = task.operation_id;
      return report;
    }
    report.operation_id = task.operation_id;
    report.phase = advanced.value().phase;
    report.stop_cause = advanced.value().stop_cause;
    if (advanced.value().outcome == reconstruction::Outcome::stopped ||
        advanced.value().outcome ==
            reconstruction::Outcome::already_stopped) {
      report.error = Errc::reconstruction_stopped;
      return report;
    }
    report.outcome = Outcome::progressed;
    report.locator_advanced =
        advanced.value().phase == reconstruction::Phase::committed;
    if (report.locator_advanced) ++report.completed_tasks;
    return report;
  }

  if (plan_ledger_->complete(plan.plan_id, plan_identity) !=
      LedgerErrc::none) {
    report.error = Errc::ledger_failure;
    return report;
  }
  report.outcome = Outcome::completed;
  report.completed_tasks = plan.tasks.size();
  report.exact_policy_restored = true;
  return report;
}

}  // namespace harnessfs::repair::replacement
