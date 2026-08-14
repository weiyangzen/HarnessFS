#include <harnessfs/distributed/hot/hot.hpp>

#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>

namespace harnessfs::distributed::hot {
namespace {

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

struct MapValidation {
  HotErrc error{HotErrc::none};
  std::size_t node_count{};
};

MapValidation validate_map(const PlacementMap& map,
                           placement::Policy policy) {
  if (policy != placement::Policy::raid5 &&
      policy != placement::Policy::raid6) {
    return {HotErrc::invalid_config, 0};
  }
  if (!format::encode_placement_map(map)) {
    return {HotErrc::invalid_placement_map, 0};
  }
  std::set<Uuid> nodes;
  std::map<Uuid, Uuid> node_domains;
  for (const auto& entry : map.entries) {
    nodes.insert(entry.node_uuid);
    const auto [position, inserted] =
        node_domains.emplace(entry.node_uuid, entry.failure_domain_uuid);
    if (!inserted && position->second != entry.failure_domain_uuid) {
      return {HotErrc::invalid_placement_map, nodes.size()};
    }
  }
  if (nodes.size() < 2 || nodes.size() > 4) {
    return {HotErrc::unsupported_topology, nodes.size()};
  }
  if (policy == placement::Policy::raid6 && nodes.size() == 2) {
    return {HotErrc::policy_unavailable, nodes.size()};
  }
  return {HotErrc::none, nodes.size()};
}

Protection protection_for(placement::Policy policy) noexcept {
  return policy == placement::Policy::raid5 ? Protection::rep2
                                             : Protection::rep3;
}

std::size_t width_of(Protection protection) noexcept {
  return static_cast<std::size_t>(protection);
}

Status status_failure(HotErrc code, std::uint64_t expected = 0,
                      std::uint64_t actual = 0) {
  return {{code, {}, expected, actual, {}}};
}

}  // namespace

bool PreparedRecord::fully_protected() const noexcept {
  return !receipts.empty() && receipts.size() == layout.targets.size() &&
         std::all_of(receipts.begin(), receipts.end(),
                     [](const auto& receipt) { return receipt.has_value(); });
}

std::vector<std::uint8_t> PreparedRecord::missing_replicas() const {
  std::vector<std::uint8_t> missing;
  for (std::size_t index = 0; index != receipts.size(); ++index) {
    if (!receipts[index]) {
      missing.push_back(static_cast<std::uint8_t>(index));
    }
  }
  return missing;
}

struct HotRecordStore::Impl {
  struct Staged {
    PreparedRecord prepared;
    Bytes payload;
  };

  struct Stored {
    PublishedRecord record;
    Bytes payload;
  };

  explicit Impl(HotConfig initial_config)
      : policy(initial_config.policy),
        protection(protection_for(initial_config.policy)),
        placement(std::move(initial_config.placement)),
        maximum_staged_records(initial_config.maximum_staged_records),
        maximum_published_records(initial_config.maximum_published_records) {}

  placement::Policy policy;
  Protection protection;
  PlacementMap placement;
  std::size_t maximum_staged_records;
  std::size_t maximum_published_records;
  mutable std::shared_mutex mutex;
  std::uint64_t next_stage{1};
  std::uint64_t publication_sequence{};
  std::map<std::uint64_t, Staged> staging;
  std::map<RecordKey, std::uint64_t> staged_keys;
  std::map<RecordKey, Stored> published;

  [[nodiscard]] std::size_t width() const noexcept {
    return width_of(protection);
  }

  [[nodiscard]] Result<HotLayout> select_layout(
      std::uint32_t pg_index, std::uint32_t payload_bytes) const {
    if (payload_bytes == 0 || payload_bytes > format::kMaximumLogicalRecord) {
      return Result<HotLayout>::failure(HotErrc::invalid_argument, {},
                                        format::kMaximumLogicalRecord,
                                        payload_bytes);
    }
    struct EligibleNode {
      Uuid failure_domain{};
      std::vector<const format::PlacementEntry*> devices;
    };
    std::map<Uuid, EligibleNode> eligible;
    for (const auto& entry : placement.entries) {
      if (entry.state == format::PlacementState::eligible &&
          entry.available_bytes >= payload_bytes) {
        auto& node = eligible[entry.node_uuid];
        node.failure_domain = entry.failure_domain_uuid;
        node.devices.push_back(&entry);
      }
    }
    if (eligible.size() < width()) {
      return Result<HotLayout>::failure(HotErrc::under_policy, {}, width(),
                                        eligible.size());
    }

    std::vector<const EligibleNode*> nodes;
    nodes.reserve(eligible.size());
    for (const auto& [node, eligible_node] : eligible) {
      static_cast<void>(node);
      nodes.push_back(&eligible_node);
    }
    std::set<Uuid> distinct_domains;
    for (const auto* node : nodes) {
      distinct_domains.insert(node->failure_domain);
    }
    if (distinct_domains.size() < width()) {
      return Result<HotLayout>::failure(HotErrc::under_policy, {}, width(),
                                        distinct_domains.size());
    }
    HotLayout result;
    result.pg_index = pg_index;
    result.layout_epoch = placement.placement_epoch;
    result.protection = protection;
    result.targets.reserve(width());
    const std::size_t first = pg_index % nodes.size();
    const std::size_t device_rotation = pg_index / nodes.size();
    std::set<Uuid> selected_domains;
    for (std::size_t offset = 0;
         offset != nodes.size() && result.targets.size() != width(); ++offset) {
      const auto& node = *nodes[(first + offset) % nodes.size()];
      if (!selected_domains.insert(node.failure_domain).second) continue;
      const auto replica = result.targets.size();
      const auto& devices = node.devices;
      const auto* selected =
          devices[(device_rotation + replica) % devices.size()];
      result.targets.push_back({selected->node_uuid, selected->device_uuid});
    }
    return Result<HotLayout>::success(std::move(result));
  }

  [[nodiscard]] Result<HotLayout> validate_targets(
      std::uint32_t pg_index, std::uint32_t payload_bytes,
      std::span<const ReplicaTarget> targets) const {
    if (targets.size() != width()) {
      return Result<HotLayout>::failure(HotErrc::under_policy, {}, width(),
                                        targets.size());
    }
    std::set<Uuid> nodes;
    std::set<Uuid> devices;
    std::set<Uuid> failure_domains;
    for (const auto& target : targets) {
      if (all_zero(target.storage_node_uuid) || all_zero(target.device_uuid)) {
        return Result<HotLayout>::failure(HotErrc::invalid_argument);
      }
      nodes.insert(target.storage_node_uuid);
      devices.insert(target.device_uuid);
      const auto found = std::find_if(
          placement.entries.begin(), placement.entries.end(),
          [&](const auto& entry) {
            return entry.node_uuid == target.storage_node_uuid &&
                   entry.device_uuid == target.device_uuid;
          });
      if (found == placement.entries.end() ||
          found->state != format::PlacementState::eligible ||
          found->available_bytes < payload_bytes) {
        return Result<HotLayout>::failure(HotErrc::target_unavailable, {},
                                          payload_bytes,
                                          found == placement.entries.end()
                                              ? 0
                                              : found->available_bytes);
      }
      failure_domains.insert(found->failure_domain_uuid);
    }
    if (nodes.size() != width() || devices.size() != width() ||
        failure_domains.size() != width()) {
      return Result<HotLayout>::failure(
          HotErrc::under_policy, {}, width(),
          std::min({nodes.size(), devices.size(), failure_domains.size()}));
    }
    HotLayout layout{pg_index, placement.placement_epoch, protection,
                     {targets.begin(), targets.end()}};
    return Result<HotLayout>::success(std::move(layout));
  }

  [[nodiscard]] Result<PreparedRecord> insert_stage(
      StageRequest request, HotLayout layout) {
    if (published.contains(request.key)) {
      return Result<PreparedRecord>::failure(HotErrc::immutable_conflict,
                                             request.key);
    }
    if (const auto existing = staged_keys.find(request.key);
        existing != staged_keys.end()) {
      const auto& staged = staging.at(existing->second);
      if (staged.payload == request.payload &&
          staged.prepared.layout == layout) {
        return Result<PreparedRecord>::success(staged.prepared);
      }
      return Result<PreparedRecord>::failure(HotErrc::immutable_conflict,
                                             request.key);
    }
    if (staging.size() >= maximum_staged_records) {
      return Result<PreparedRecord>::failure(
          HotErrc::resource_limit, request.key, maximum_staged_records,
          staging.size());
    }
    if (next_stage == std::numeric_limits<std::uint64_t>::max()) {
      return Result<PreparedRecord>::failure(HotErrc::counter_exhausted,
                                             request.key);
    }

    const auto id = next_stage++;
    PreparedRecord prepared{id,
                            request.key,
                            std::move(layout),
                            static_cast<std::uint32_t>(request.payload.size()),
                            manifest::blake3_256(request.payload),
                            std::vector<std::optional<DurableReceipt>>(width())};
    staged_keys.emplace(request.key, id);
    staging.emplace(id, Staged{prepared, std::move(request.payload)});
    return Result<PreparedRecord>::success(std::move(prepared));
  }
};

HotRecordStore::HotRecordStore() noexcept = default;
HotRecordStore::~HotRecordStore() = default;
HotRecordStore::HotRecordStore(HotRecordStore&&) noexcept = default;
HotRecordStore& HotRecordStore::operator=(HotRecordStore&&) noexcept = default;

HotRecordStore::HotRecordStore(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<HotRecordStore> HotRecordStore::create(HotConfig config) {
  if (config.maximum_staged_records == 0 ||
      config.maximum_published_records == 0) {
    return Result<HotRecordStore>::failure(HotErrc::invalid_config);
  }
  const auto validation = validate_map(config.placement, config.policy);
  if (validation.error != HotErrc::none) {
    return Result<HotRecordStore>::failure(validation.error, {}, 0,
                                           validation.node_count);
  }
  return Result<HotRecordStore>::success(HotRecordStore(
      std::make_unique<Impl>(std::move(config))));
}

Protection HotRecordStore::protection() const noexcept {
  return impl_ ? impl_->protection : Protection::rep2;
}

std::size_t HotRecordStore::required_replicas() const noexcept {
  return impl_ ? impl_->width() : 0;
}

std::uint64_t HotRecordStore::layout_epoch() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  return impl_->placement.placement_epoch;
}

Result<HotLayout> HotRecordStore::layout_for(
    std::uint32_t pg_index, std::uint32_t payload_bytes) const {
  if (!impl_) {
    return Result<HotLayout>::failure(HotErrc::invalid_config);
  }
  std::shared_lock lock(impl_->mutex);
  return impl_->select_layout(pg_index, payload_bytes);
}

Result<PreparedRecord> HotRecordStore::stage(StageRequest request) {
  if (!impl_) {
    return Result<PreparedRecord>::failure(HotErrc::invalid_config,
                                           request.key);
  }
  if (all_zero(request.key.object_id) || request.key.data_generation == 0 ||
      request.payload.empty() ||
      request.payload.size() > format::kMaximumLogicalRecord) {
    return Result<PreparedRecord>::failure(
        HotErrc::invalid_argument, request.key, format::kMaximumLogicalRecord,
        request.payload.size());
  }
  std::unique_lock lock(impl_->mutex);
  auto layout = impl_->select_layout(
      request.pg_index, static_cast<std::uint32_t>(request.payload.size()));
  if (!layout) {
    return Result<PreparedRecord>::failure(
        layout.error().code, request.key, layout.error().expected,
        layout.error().actual, layout.error().missing_replicas);
  }
  return impl_->insert_stage(std::move(request), std::move(layout).value());
}

Result<PreparedRecord> HotRecordStore::stage_on(
    StageRequest request, std::span<const ReplicaTarget> targets) {
  if (!impl_) {
    return Result<PreparedRecord>::failure(HotErrc::invalid_config,
                                           request.key);
  }
  if (all_zero(request.key.object_id) || request.key.data_generation == 0 ||
      request.payload.empty() ||
      request.payload.size() > format::kMaximumLogicalRecord) {
    return Result<PreparedRecord>::failure(
        HotErrc::invalid_argument, request.key, format::kMaximumLogicalRecord,
        request.payload.size());
  }
  std::unique_lock lock(impl_->mutex);
  auto layout = impl_->validate_targets(
      request.pg_index, static_cast<std::uint32_t>(request.payload.size()),
      targets);
  if (!layout) {
    return Result<PreparedRecord>::failure(
        layout.error().code, request.key, layout.error().expected,
        layout.error().actual, layout.error().missing_replicas);
  }
  return impl_->insert_stage(std::move(request), std::move(layout).value());
}

Result<bool> HotRecordStore::record_receipt(
    std::uint64_t stage, const DurableReceipt& receipt) {
  const auto encoded = format::encode_receipt(receipt);
  if (!encoded) {
    return Result<bool>::failure(
        HotErrc::invalid_receipt, {}, 0,
        static_cast<std::uint64_t>(encoded.error().code));
  }
  return record_receipt(stage, encoded.value());
}

Result<bool> HotRecordStore::record_receipt(
    std::uint64_t stage, std::span<const Byte> encoded_receipt) {
  if (!impl_) {
    return Result<bool>::failure(HotErrc::invalid_config);
  }
  const auto decoded = format::decode_receipt(encoded_receipt);
  if (!decoded) {
    return Result<bool>::failure(
        HotErrc::invalid_receipt, {}, 0,
        static_cast<std::uint64_t>(decoded.error().code));
  }
  const auto& receipt = decoded.value();
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) {
    return Result<bool>::failure(HotErrc::unknown_stage);
  }
  auto& prepared = found->second.prepared;
  const auto current_epoch = impl_->placement.placement_epoch;
  if (prepared.layout.layout_epoch != current_epoch ||
      receipt.layout_epoch < current_epoch) {
    return Result<bool>::failure(HotErrc::stale_layout_epoch, prepared.key,
                                 current_epoch, receipt.layout_epoch);
  }
  const std::size_t replica = receipt.shard_index;
  if (receipt.cluster_uuid != impl_->placement.cluster_uuid ||
      receipt.object_id != prepared.key.object_id ||
      receipt.data_generation != prepared.key.data_generation ||
      receipt.extent_index != prepared.key.extent_index ||
      receipt.layout_epoch != prepared.layout.layout_epoch || receipt.k != 1 ||
      receipt.m != prepared.layout.m() ||
      replica >= prepared.layout.targets.size() ||
      receipt.payload_length != prepared.payload_length ||
      receipt.payload_blake3 != prepared.payload_blake3 ||
      (replica < prepared.layout.targets.size() &&
       (receipt.storage_node_uuid !=
            prepared.layout.targets[replica].storage_node_uuid ||
        receipt.device_uuid != prepared.layout.targets[replica].device_uuid))) {
    return Result<bool>::failure(HotErrc::receipt_mismatch, prepared.key,
                                 impl_->width(), replica);
  }
  auto& slot = prepared.receipts[replica];
  if (!slot) {
    slot = receipt;
    return Result<bool>::success(true);
  }
  if (*slot == receipt) {
    return Result<bool>::success(false);
  }
  return Result<bool>::failure(HotErrc::receipt_conflict, prepared.key,
                               slot->seal_sequence, receipt.seal_sequence);
}

Result<PublishedRecord> HotRecordStore::publish(
    std::uint64_t stage, std::uint64_t expected_layout_epoch) {
  if (!impl_) {
    return Result<PublishedRecord>::failure(HotErrc::invalid_config);
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) {
    return Result<PublishedRecord>::failure(HotErrc::unknown_stage);
  }
  const auto& prepared = found->second.prepared;
  const auto current_epoch = impl_->placement.placement_epoch;
  if (expected_layout_epoch != current_epoch ||
      prepared.layout.layout_epoch != current_epoch) {
    return Result<PublishedRecord>::failure(
        HotErrc::stale_layout_epoch, prepared.key, current_epoch,
        expected_layout_epoch != current_epoch
            ? expected_layout_epoch
            : prepared.layout.layout_epoch);
  }
  if (!prepared.fully_protected()) {
    const auto missing = prepared.missing_replicas();
    return Result<PublishedRecord>::failure(
        HotErrc::incomplete_receipts, prepared.key, impl_->width(),
        impl_->width() - missing.size(), missing);
  }
  if (impl_->published.size() >= impl_->maximum_published_records) {
    return Result<PublishedRecord>::failure(
        HotErrc::resource_limit, prepared.key,
        impl_->maximum_published_records, impl_->published.size());
  }
  if (impl_->publication_sequence ==
      std::numeric_limits<std::uint64_t>::max()) {
    return Result<PublishedRecord>::failure(HotErrc::counter_exhausted,
                                            prepared.key);
  }
  if (impl_->published.contains(prepared.key)) {
    return Result<PublishedRecord>::failure(HotErrc::immutable_conflict,
                                            prepared.key);
  }

  PublishedRecord published{prepared.key,
                            prepared.layout,
                            prepared.payload_length,
                            prepared.payload_blake3,
                            impl_->publication_sequence + 1};
  auto payload = std::move(found->second.payload);
  impl_->published.emplace(prepared.key, Impl::Stored{published,
                                                      std::move(payload)});
  impl_->staged_keys.erase(prepared.key);
  impl_->staging.erase(found);
  ++impl_->publication_sequence;
  return Result<PublishedRecord>::success(std::move(published));
}

Result<PreparedRecord> HotRecordStore::discard(std::uint64_t stage) {
  if (!impl_) {
    return Result<PreparedRecord>::failure(HotErrc::invalid_config);
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) {
    return Result<PreparedRecord>::failure(HotErrc::unknown_stage);
  }
  auto prepared = std::move(found->second.prepared);
  impl_->staged_keys.erase(prepared.key);
  impl_->staging.erase(found);
  return Result<PreparedRecord>::success(std::move(prepared));
}

std::optional<PreparedRecord> HotRecordStore::stage_state(
    std::uint64_t stage) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  return found == impl_->staging.end()
             ? std::nullopt
             : std::optional<PreparedRecord>(found->second.prepared);
}

std::optional<PublishedRecord> HotRecordStore::published(
    const RecordKey& key) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  return found == impl_->published.end()
             ? std::nullopt
             : std::optional<PublishedRecord>(found->second.record);
}

Result<Bytes> HotRecordStore::read(const RecordKey& key) const {
  if (!impl_) {
    return Result<Bytes>::failure(HotErrc::invalid_config, key);
  }
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  if (found == impl_->published.end()) {
    return Result<Bytes>::failure(HotErrc::no_published_record, key);
  }
  if (found->second.payload.size() != found->second.record.payload_length ||
      manifest::blake3_256(found->second.payload) !=
          found->second.record.payload_blake3) {
    return Result<Bytes>::failure(HotErrc::checksum_mismatch, key);
  }
  return Result<Bytes>::success(found->second.payload);
}

Status HotRecordStore::install_placement(PlacementMap placement) {
  if (!impl_) return status_failure(HotErrc::invalid_config);
  const auto validation = validate_map(placement, impl_->policy);
  if (validation.error != HotErrc::none) {
    return status_failure(validation.error, 0, validation.node_count);
  }
  std::unique_lock lock(impl_->mutex);
  if (placement.cluster_uuid != impl_->placement.cluster_uuid) {
    return status_failure(HotErrc::invalid_placement_map);
  }
  if (placement.placement_epoch <= impl_->placement.placement_epoch) {
    return status_failure(HotErrc::placement_epoch_not_increasing,
                          impl_->placement.placement_epoch + 1,
                          placement.placement_epoch);
  }
  impl_->placement = std::move(placement);
  return {};
}

std::uint64_t HotRecordStore::publication_sequence() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  return impl_->publication_sequence;
}

}  // namespace harnessfs::distributed::hot
