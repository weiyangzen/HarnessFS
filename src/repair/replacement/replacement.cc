#include <harnessfs/repair/replacement/replacement.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <tuple>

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

void append_affected(Writer& output, const AffectedShard& affected) {
  append_record(output, affected.record);
  output.u64(affected.layout_epoch);
  append_geometry(output, affected.geometry);
  output.u8(affected.shard_index);
  output.u32(affected.payload_length);
}

void append_expectation(Writer& output,
                        const verify::RecordExpectation& expected) {
  output.fixed(expected.cluster_uuid);
  append_record(output, expected.record);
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

using IdentityKey = std::tuple<Uuid, Uuid, std::uint64_t>;
using GeometryKey =
    std::tuple<std::uint8_t, std::uint16_t, std::uint16_t,
               std::vector<std::uint16_t>, std::vector<std::uint16_t>>;
using AffectedKey =
    std::tuple<Digest256, std::uint64_t, std::uint64_t, std::uint64_t,
               GeometryKey, std::uint8_t, std::uint32_t>;

IdentityKey key(const DeviceIdentity& identity) {
  return {identity.storage_node_uuid, identity.device_uuid,
          identity.incarnation};
}

GeometryKey geometry_key(const platform::ports::CodecGeometry& geometry) {
  return {static_cast<std::uint8_t>(geometry.family), geometry.k, geometry.m,
          geometry.axis_widths, geometry.axis_parities};
}

AffectedKey key(const AffectedShard& affected) {
  return {affected.record.object_id,
          affected.record.data_generation,
          affected.record.extent_index,
          affected.layout_epoch,
          geometry_key(affected.geometry),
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
          geometry_key(task.expected.geometry),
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

Result<BeginState> peek_entry(const std::map<Digest256, LedgerEntry>& entries,
                              const std::map<Digest256, Digest256>& actions,
                              const Digest256& plan_id,
                              const Digest256& plan_fingerprint_value,
                              const Digest256& action_fingerprint_value) {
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
  return Result<BeginState>::success(BeginState::started);
}

Result<BeginState> begin_entry(std::map<Digest256, LedgerEntry>& entries,
                               std::map<Digest256, Digest256>& actions,
                               const Digest256& plan_id,
                               const Digest256& plan_fingerprint_value,
                               const Digest256& action_fingerprint_value,
                               bool& inserted) {
  inserted = false;
  auto current = peek_entry(entries, actions, plan_id, plan_fingerprint_value,
                            action_fingerprint_value);
  if (current.value() != BeginState::started) return current;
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
  const auto checksum = platform::crypto::blake3_256(output.bytes());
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
      checksum != platform::crypto::blake3_256(bytes.first(bytes.size() -
                                                           kChecksumSize)) ||
      all_zero(entry.plan_id) || all_zero(entry.plan_fingerprint) ||
      all_zero(entry.action_fingerprint)) {
    return std::nullopt;
  }
  entry.complete = complete != 0;
  return entry;
}

inline constexpr std::uint32_t kWalRecordPlanEntry = 1;
inline constexpr std::uint64_t kPlanWalCompactionBytes = 64ULL * 1024ULL;

Bytes encode_ledger_checkpoint(const std::map<Digest256, LedgerEntry>& entries) {
  Writer output;
  output.text("HFSPLNC1");
  output.u32(1);
  output.u32(static_cast<std::uint32_t>(entries.size()));
  for (const auto& [plan_id, entry] : entries) {
    (void)plan_id;
    const auto enc = encode_entry(entry);
    output.u32(static_cast<std::uint32_t>(enc.size()));
    output.fixed(entry.plan_id);
    output.fixed(entry.plan_fingerprint);
    output.fixed(entry.action_fingerprint);
    output.u8(entry.complete ? 1 : 0);
  }
  output.fixed(platform::crypto::blake3_256(output.bytes()));
  return std::move(output).take();
}

bool decode_ledger_checkpoint(std::span<const std::byte> raw,
                              std::map<Digest256, LedgerEntry>& entries,
                              std::map<Digest256, Digest256>& actions) {
  const auto bytes = std::span<const verify::Byte>(
      reinterpret_cast<const verify::Byte*>(raw.data()), raw.size());
  if (bytes.size() < 8 + 4 + 4 + 32) return false;
  const auto body = bytes.first(bytes.size() - 32);
  Digest256 checksum{};
  std::copy(bytes.end() - 32, bytes.end(), checksum.begin());
  if (platform::crypto::blake3_256(body) != checksum) return false;
  Reader input(body);
  std::uint32_t version = 0;
  std::uint32_t count = 0;
  if (!input.text("HFSPLNC1") || !input.u32(version) || version != 1 ||
      !input.u32(count)) {
    return false;
  }
  entries.clear();
  actions.clear();
  for (std::uint32_t i = 0; i != count; ++i) {
    std::uint32_t dummy_len = 0;
    LedgerEntry entry;
    std::uint8_t complete = 0;
    if (!input.u32(dummy_len) || !input.fixed(entry.plan_id) ||
        !input.fixed(entry.plan_fingerprint) ||
        !input.fixed(entry.action_fingerprint) || !input.u8(complete) ||
        complete > 1 || all_zero(entry.plan_id) ||
        all_zero(entry.plan_fingerprint) ||
        all_zero(entry.action_fingerprint)) {
      return false;
    }
    entry.complete = complete != 0;
    if (entries.contains(entry.plan_id) ||
        (actions.contains(entry.action_fingerprint) &&
         actions.at(entry.action_fingerprint) != entry.plan_id)) {
      return false;
    }
    entries.emplace(entry.plan_id, entry);
    actions.emplace(entry.action_fingerprint, entry.plan_id);
  }
  return input.remaining() == 0;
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
  return platform::crypto::blake3_256(output.bytes());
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
  return platform::crypto::blake3_256(output.bytes());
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
  return platform::crypto::blake3_256(output.bytes());
}

Validation validate(const Plan& plan, const TopologySnapshot& snapshot,
                    const platform::ports::ErasureCodecPort& codec) {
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
    const auto total_shards =
        static_cast<std::size_t>(task.expected.geometry.k) +
        task.expected.geometry.m;
    if (!platform::ports::validate_codec_geometry(task.expected.geometry)
             .ok() ||
        task.expected.shards.size() != total_shards) {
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
        task.expected, task.candidates, task.repair_shard, codec);
    if (!sources) {
      result.error = Errc::source_verification_failed;
      return result;
    }
    const AffectedShard item{task.expected.record,
                             task.expected.layout_epoch,
                             task.expected.geometry,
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

Validation validate_resume(const Plan& plan, const TopologySnapshot& snapshot,
                           reconstruction::Executor& executor,
                           const platform::ports::ErasureCodecPort& codec) {
  Validation result;
  if (all_zero(snapshot.cluster_uuid) || snapshot.topology_epoch == 0 ||
      snapshot.devices.empty()) {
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
  if (snapshot.topology_epoch < plan.topology_epoch) {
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
  if (old_state != nullptr && old_state->present && !old_state->frozen) {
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
    const auto total_shards =
        static_cast<std::size_t>(task.expected.geometry.k) +
        task.expected.geometry.m;
    if (!platform::ports::validate_codec_geometry(task.expected.geometry)
             .ok() ||
        task.expected.shards.size() != total_shards) {
      result.error = Errc::policy_mismatch;
      return result;
    }
    const auto phase_res = executor.phase_of(task);
    if (!phase_res) {
      result.error = map_executor_error(phase_res.error());
      return result;
    }
    const auto phase = phase_res.value();
    const AffectedShard item{task.expected.record,
                             task.expected.layout_epoch,
                             task.expected.geometry,
                             task.repair_shard,
                             lost.payload_length};
    if (!planned.insert(key(item)).second) {
      result.error = Errc::affected_set_mismatch;
      return result;
    }
    if (phase == reconstruction::Phase::committed ||
        phase == reconstruction::Phase::stopped) {
      continue;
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
    if (phase == reconstruction::Phase::pending) {
      const auto sources = verify::select_repair_sources(
          task.expected, task.candidates, task.repair_shard, codec);
      if (!sources) {
        result.error = Errc::source_verification_failed;
        return result;
      }
    }
    if (phase == reconstruction::Phase::pending ||
        phase == reconstruction::Phase::reconstructed) {
      if (add_overflows(result.required_bytes, lost.payload_length)) {
        result.error = Errc::invalid_plan;
        return result;
      }
      result.required_bytes += lost.payload_length;
    }
  }
  for (const auto& remaining_affected : affected) {
    if (!planned.contains(remaining_affected)) {
      result.error = Errc::affected_set_mismatch;
      return result;
    }
  }
  result.affected_records = affected.size();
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

Result<BeginState> MemoryPlanLedger::peek(
    const Digest256& plan_id, const Digest256& plan_fingerprint_value,
    const Digest256& action_fingerprint_value) const {
  std::lock_guard lock(impl_->mutex);
  return peek_entry(impl_->entries, impl_->actions, plan_id,
                    plan_fingerprint_value, action_fingerprint_value);
}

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
  mutable std::mutex mutex;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::unique_ptr<platform::wal::CheckpointStore> checkpoint;
  std::map<Digest256, LedgerEntry> entries;
  std::map<Digest256, Digest256> actions;
  std::uint64_t checkpoint_epoch{1};

  LedgerErrc maybe_compact_locked() {
    if (!wal || !checkpoint || wal->file_size() <= kPlanWalCompactionBytes) {
      return LedgerErrc::none;
    }
    const auto snap = encode_ledger_checkpoint(entries);
    const auto span = std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(snap.data()), snap.size());
    if (!checkpoint->store(wal->last_lsn(), checkpoint_epoch, span)) {
      return LedgerErrc::io_error;
    }
    ++checkpoint_epoch;
    if (!wal->reset_for_checkpoint(wal->last_lsn())) {
      return LedgerErrc::io_error;
    }
    return LedgerErrc::none;
  }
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
  platform::wal::WalOptions wal_opts;
  wal_opts.lock_filename = "replacement.lock";
  wal_opts.wal_filename = "replacement.wal";
  wal_opts.recovery_policy =
      platform::wal::RecoveryPolicy::salvage_corrupt_tail;
  wal_opts.sweep_orphans_on_open = true;
  wal_opts.group_commit.mode = platform::wal::CoalesceMode::immediate;
  auto wal_res = platform::wal::WalLog::open(directory, wal_opts);
  if (!wal_res) {
    const auto err =
        wal_res.error().code == platform::wal::WalErrc::corrupt_wal
            ? LedgerErrc::corrupt_state
            : LedgerErrc::io_error;
    return Result<std::unique_ptr<FilePlanLedger>>::failure(err);
  }
  platform::wal::CheckpointOptions ckpt_opts;
  ckpt_opts.checkpoint_filename = "replacement.ckpt";
  ckpt_opts.acquire_lock = false;
  ckpt_opts.sweep_orphans_on_open = false;
  auto ckpt_res = platform::wal::CheckpointStore::open(directory, ckpt_opts);
  if (!ckpt_res) {
    return Result<std::unique_ptr<FilePlanLedger>>::failure(
        LedgerErrc::io_error);
  }

  auto implementation = std::make_unique<Impl>(std::move(directory));
  implementation->wal = std::move(wal_res).value();
  implementation->checkpoint = std::move(ckpt_res).value();

  auto loaded_ckpt = implementation->checkpoint->load();
  if (!loaded_ckpt) {
    const auto err =
        loaded_ckpt.error().code == platform::wal::WalErrc::corrupt_checkpoint
            ? LedgerErrc::corrupt_state
            : LedgerErrc::io_error;
    return Result<std::unique_ptr<FilePlanLedger>>::failure(err);
  }
  const bool has_ckpt = loaded_ckpt.value().has_value();
  const std::uint64_t checkpoint_lsn =
      has_ckpt ? loaded_ckpt.value()->lsn : 0;
  if (has_ckpt) {
    if (!decode_ledger_checkpoint(loaded_ckpt.value()->payload,
                                  implementation->entries,
                                  implementation->actions)) {
      return Result<std::unique_ptr<FilePlanLedger>>::failure(
          LedgerErrc::corrupt_state);
    }
    implementation->checkpoint_epoch = loaded_ckpt.value()->epoch + 1;
  }

  bool corrupt_record = false;
  const auto replay_st = implementation->wal->replay(
      [&](const platform::wal::WalRecordView& rec) -> platform::wal::Status {
        if (has_ckpt && rec.lsn <= checkpoint_lsn) {
          return platform::wal::Status::success();
        }
        const auto bytes = std::span<const verify::Byte>(
            reinterpret_cast<const verify::Byte*>(rec.payload.data()),
            rec.payload.size());
        if (rec.record_type != kWalRecordPlanEntry) {
          corrupt_record = true;
          return platform::wal::Status::failure(
              platform::wal::WalErrc::corrupt_wal);
        }
        const auto entry = decode_entry(bytes);
        if (!entry) {
          corrupt_record = true;
          return platform::wal::Status::failure(
              platform::wal::WalErrc::corrupt_wal);
        }
        const auto existing = implementation->entries.find(entry->plan_id);
        if (existing != implementation->entries.end()) {
          if (existing->second.plan_fingerprint != entry->plan_fingerprint ||
              existing->second.action_fingerprint !=
                  entry->action_fingerprint ||
              (existing->second.complete && !entry->complete)) {
            corrupt_record = true;
            return platform::wal::Status::failure(
                platform::wal::WalErrc::corrupt_wal);
          }
          existing->second.complete = entry->complete;
          return platform::wal::Status::success();
        }
        if (implementation->actions.contains(entry->action_fingerprint) &&
            implementation->actions.at(entry->action_fingerprint) !=
                entry->plan_id) {
          corrupt_record = true;
          return platform::wal::Status::failure(
              platform::wal::WalErrc::corrupt_wal);
        }
        implementation->entries.emplace(entry->plan_id, *entry);
        implementation->actions.emplace(entry->action_fingerprint,
                                        entry->plan_id);
        return platform::wal::Status::success();
      });
  if (!replay_st) {
    return Result<std::unique_ptr<FilePlanLedger>>::failure(
        corrupt_record ? LedgerErrc::corrupt_state : LedgerErrc::io_error);
  }
  if (has_ckpt && implementation->wal->last_lsn() < checkpoint_lsn) {
    if (!implementation->wal->reset_for_checkpoint(checkpoint_lsn)) {
      return Result<std::unique_ptr<FilePlanLedger>>::failure(
          LedgerErrc::io_error);
    }
  }
  return Result<std::unique_ptr<FilePlanLedger>>::success(
      std::unique_ptr<FilePlanLedger>(
          new FilePlanLedger(std::move(implementation))));
}

Result<BeginState> FilePlanLedger::peek(
    const Digest256& plan_id, const Digest256& plan_fingerprint_value,
    const Digest256& action_fingerprint_value) const {
  std::lock_guard lock(impl_->mutex);
  return peek_entry(impl_->entries, impl_->actions, plan_id,
                    plan_fingerprint_value, action_fingerprint_value);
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
  const auto encoded = encode_entry(impl_->entries.at(plan_id));
  const auto payload = std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(encoded.data()), encoded.size());
  if (!impl_->wal->append(kWalRecordPlanEntry, payload)) {
    impl_->entries.erase(plan_id);
    impl_->actions.erase(action_fingerprint_value);
    return Result<BeginState>::failure(LedgerErrc::io_error);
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
  const auto encoded = encode_entry(replacement);
  const auto payload = std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(encoded.data()), encoded.size());
  if (!impl_->wal->append(kWalRecordPlanEntry, payload)) {
    return LedgerErrc::io_error;
  }
  found->second = replacement;
  return impl_->maybe_compact_locked();
}

Coordinator::Coordinator(PlanLedger& plan_ledger,
                         reconstruction::Executor& executor,
                         const platform::ports::ErasureCodecPort& codec) noexcept
    : plan_ledger_(&plan_ledger), executor_(&executor), codec_(&codec) {}

AdvanceReport Coordinator::advance(
    const Plan& plan, const TopologySnapshot& snapshot,
    const reconstruction::ResourceGrant& grant) {
  AdvanceReport report;
  report.total_tasks = plan.tasks.size();
  const auto plan_identity = fingerprint(plan);
  const auto action_identity = action_fingerprint(plan);
  auto peeked = plan_ledger_->peek(plan.plan_id, plan_identity,
                                   action_identity);
  if (!peeked) {
    report.error = Errc::ledger_failure;
    return report;
  }
  if (peeked.value() == BeginState::already_complete) {
    report.outcome = Outcome::already_complete;
    report.completed_tasks = plan.tasks.size();
    report.exact_policy_restored = true;
    return report;
  }
  if (peeked.value() == BeginState::replayed) {
    report.error = Errc::replayed_plan;
    return report;
  }
  if (peeked.value() == BeginState::conflict) {
    report.error = Errc::plan_conflict;
    return report;
  }
  const auto validation =
      peeked.value() == BeginState::resumed
          ? validate_resume(plan, snapshot, *executor_, *codec_)
          : validate(plan, snapshot, *codec_);
  if (!validation) {
    report.error = validation.error;
    return report;
  }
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
