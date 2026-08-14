#include <harnessfs/distributed/cold/cold.hpp>

#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>

namespace harnessfs::distributed::cold {
namespace {

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

struct MapValidation {
  ColdErrc error{ColdErrc::none};
  std::size_t node_count{};
  Geometry geometry{};
};

MapValidation validate_map(const PlacementMap& map,
                           placement::Policy policy) {
  if (policy != placement::Policy::raid5 &&
      policy != placement::Policy::raid6) {
    return {ColdErrc::invalid_config, 0, {}};
  }
  if (!format::encode_placement_map(map)) {
    return {ColdErrc::invalid_placement_map, 0, {}};
  }
  std::set<Uuid> nodes;
  std::map<Uuid, Uuid> node_domains;
  for (const auto& entry : map.entries) {
    nodes.insert(entry.node_uuid);
    const auto [position, inserted] =
        node_domains.emplace(entry.node_uuid, entry.failure_domain_uuid);
    if (!inserted && position->second != entry.failure_domain_uuid) {
      return {ColdErrc::invalid_placement_map, nodes.size(), {}};
    }
  }
  auto selected = community_geometry(policy, nodes.size());
  if (!selected) {
    return {selected.error().code, nodes.size(), {}};
  }
  return {ColdErrc::none, nodes.size(), selected.value()};
}

Status status_failure(ColdErrc code, std::uint64_t expected = 0,
                      std::uint64_t actual = 0) {
  return {{code, {}, expected, actual, {}}};
}

}  // namespace

Result<Geometry> community_geometry(placement::Policy policy,
                                    std::size_t storage_nodes) {
  if (policy != placement::Policy::raid5 &&
      policy != placement::Policy::raid6) {
    return Result<Geometry>::failure(ColdErrc::invalid_config);
  }
  if (storage_nodes < 2 || storage_nodes > 4) {
    return Result<Geometry>::failure(ColdErrc::unsupported_topology, {}, 4,
                                     storage_nodes);
  }
  if (policy == placement::Policy::raid5 && storage_nodes == 3) {
    return Result<Geometry>::success(kCold2Plus1);
  }
  if (policy == placement::Policy::raid5 && storage_nodes == 4) {
    return Result<Geometry>::success(kCold3Plus1);
  }
  if (policy == placement::Policy::raid6 && storage_nodes == 4) {
    return Result<Geometry>::success(kCold2Plus2);
  }
  return Result<Geometry>::failure(ColdErrc::cold_geometry_unavailable, {}, 0,
                                   storage_nodes);
}

bool PreparedRecord::fully_protected() const noexcept {
  return !shards.empty() && shards.size() == layout.geometry.width() &&
         std::all_of(shards.begin(), shards.end(),
                     [](const auto& shard) { return shard.receipt.has_value(); });
}

std::vector<std::uint8_t> PreparedRecord::missing_shards() const {
  std::vector<std::uint8_t> missing;
  for (std::size_t index = 0; index != shards.size(); ++index) {
    if (!shards[index].receipt) {
      missing.push_back(static_cast<std::uint8_t>(index));
    }
  }
  return missing;
}

struct ColdRecordStore::Impl {
  struct Stored {
    PublishedRecord record;
    std::vector<Bytes> shards;
    std::vector<DurableReceipt> receipts;
  };

  explicit Impl(ColdConfig initial_config, Geometry selected_geometry)
      : policy(initial_config.policy),
        geometry(selected_geometry),
        placement(std::move(initial_config.placement)),
        maximum_staged_records(initial_config.maximum_staged_records),
        maximum_published_records(initial_config.maximum_published_records) {}

  placement::Policy policy;
  Geometry geometry;
  PlacementMap placement;
  std::size_t maximum_staged_records;
  std::size_t maximum_published_records;
  mutable std::shared_mutex mutex;
  std::uint64_t next_stage{1};
  std::uint64_t publication_sequence{};
  std::map<std::uint64_t, PreparedRecord> staging;
  std::map<RecordKey, std::uint64_t> staged_keys;
  std::map<RecordKey, Stored> published;

  [[nodiscard]] Result<ColdLayout> select_layout(
      std::uint32_t pg_index, std::uint32_t shard_bytes) const {
    if (shard_bytes == 0 || shard_bytes > format::kMaximumLogicalRecord) {
      return Result<ColdLayout>::failure(
          ColdErrc::invalid_argument, {}, format::kMaximumLogicalRecord,
          shard_bytes);
    }
    struct EligibleNode {
      Uuid failure_domain{};
      std::vector<const format::PlacementEntry*> devices;
    };
    std::map<Uuid, EligibleNode> eligible;
    for (const auto& entry : placement.entries) {
      if (entry.state == format::PlacementState::eligible &&
          entry.available_bytes >= shard_bytes) {
        auto& node = eligible[entry.node_uuid];
        node.failure_domain = entry.failure_domain_uuid;
        node.devices.push_back(&entry);
      }
    }
    if (!geometry.writable_with(eligible.size())) {
      return Result<ColdLayout>::failure(ColdErrc::under_policy, {},
                                         geometry.width(), eligible.size());
    }

    std::vector<const EligibleNode*> nodes;
    std::set<Uuid> domains;
    for (const auto& [node_id, node] : eligible) {
      static_cast<void>(node_id);
      nodes.push_back(&node);
      domains.insert(node.failure_domain);
    }
    if (!geometry.writable_with(domains.size())) {
      return Result<ColdLayout>::failure(ColdErrc::under_policy, {},
                                         geometry.width(), domains.size());
    }

    ColdLayout result{pg_index, placement.placement_epoch, geometry, {}};
    result.targets.reserve(geometry.width());
    const std::size_t first = pg_index % nodes.size();
    const std::size_t device_rotation = pg_index / nodes.size();
    std::set<Uuid> selected_domains;
    for (std::size_t offset = 0;
         offset != nodes.size() && result.targets.size() != geometry.width();
         ++offset) {
      const auto& node = *nodes[(first + offset) % nodes.size()];
      if (!selected_domains.insert(node.failure_domain).second) continue;
      const auto shard = result.targets.size();
      const auto* selected =
          node.devices[(device_rotation + shard) % node.devices.size()];
      result.targets.push_back(
          {selected->node_uuid, selected->device_uuid});
    }
    return Result<ColdLayout>::success(std::move(result));
  }

  [[nodiscard]] Result<ColdLayout> validate_targets(
      std::uint32_t pg_index, std::uint32_t shard_bytes,
      std::span<const ShardTarget> targets) const {
    if (targets.size() != geometry.width()) {
      return Result<ColdLayout>::failure(ColdErrc::under_policy, {},
                                         geometry.width(), targets.size());
    }
    std::set<Uuid> nodes;
    std::set<Uuid> devices;
    std::set<Uuid> domains;
    for (const auto& target : targets) {
      if (all_zero(target.storage_node_uuid) || all_zero(target.device_uuid)) {
        return Result<ColdLayout>::failure(ColdErrc::invalid_argument);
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
          found->available_bytes < shard_bytes) {
        return Result<ColdLayout>::failure(
            ColdErrc::target_unavailable, {}, shard_bytes,
            found == placement.entries.end() ? 0 : found->available_bytes);
      }
      domains.insert(found->failure_domain_uuid);
    }
    if (nodes.size() != geometry.width() ||
        devices.size() != geometry.width() ||
        domains.size() != geometry.width()) {
      return Result<ColdLayout>::failure(
          ColdErrc::under_policy, {}, geometry.width(),
          std::min({nodes.size(), devices.size(), domains.size()}));
    }
    return Result<ColdLayout>::success(
        {pg_index, placement.placement_epoch, geometry,
         {targets.begin(), targets.end()}});
  }

  [[nodiscard]] Result<PreparedRecord> insert_stage(
      StageRequest request, ColdLayout layout, codec::EncodedStripe stripe) {
    if (published.contains(request.key)) {
      return Result<PreparedRecord>::failure(ColdErrc::immutable_conflict,
                                             request.key);
    }
    if (const auto existing = staged_keys.find(request.key);
        existing != staged_keys.end()) {
      const auto& prepared = staging.at(existing->second);
      bool same_payload = prepared.layout == layout &&
                          prepared.logical_length == request.payload.size() &&
                          prepared.logical_blake3 ==
                              manifest::blake3_256(request.payload);
      if (same_payload) {
        return Result<PreparedRecord>::success(prepared);
      }
      return Result<PreparedRecord>::failure(ColdErrc::immutable_conflict,
                                             request.key);
    }
    if (staging.size() >= maximum_staged_records) {
      return Result<PreparedRecord>::failure(
          ColdErrc::resource_limit, request.key, maximum_staged_records,
          staging.size());
    }
    if (next_stage == std::numeric_limits<std::uint64_t>::max()) {
      return Result<PreparedRecord>::failure(ColdErrc::counter_exhausted,
                                             request.key);
    }

    PreparedRecord prepared;
    prepared.stage = next_stage++;
    prepared.key = request.key;
    prepared.layout = std::move(layout);
    prepared.logical_length = static_cast<std::uint32_t>(request.payload.size());
    prepared.logical_blake3 = manifest::blake3_256(request.payload);
    prepared.shards.reserve(stripe.shards.size());
    for (std::size_t index = 0; index != stripe.shards.size(); ++index) {
      auto payload = std::move(stripe.shards[index]);
      prepared.shards.push_back({prepared.layout.targets[index],
                                 std::move(payload), {}, std::nullopt});
      prepared.shards.back().payload_blake3 =
          manifest::blake3_256(prepared.shards.back().payload);
    }
    staged_keys.emplace(prepared.key, prepared.stage);
    staging.emplace(prepared.stage, prepared);
    return Result<PreparedRecord>::success(std::move(prepared));
  }

  [[nodiscard]] Result<Bytes> verified_read(
      const Stored& stored,
      std::span<const std::optional<ReadShard>> candidates) const {
    const auto& record = stored.record;
    if (candidates.size() != record.shards.size()) {
      return Result<Bytes>::failure(ColdErrc::shard_count_mismatch, record.key,
                                    record.shards.size(), candidates.size());
    }
    std::vector<std::optional<codec::Shard>> verified(record.shards.size());
    std::vector<std::uint8_t> missing;
    std::size_t verified_count = 0;
    for (std::size_t index = 0; index != candidates.size(); ++index) {
      const auto& candidate = candidates[index];
      const auto& expected = record.shards[index];
      if (candidate &&
          candidate->receipt == stored.receipts[index] &&
          candidate->payload.size() == expected.payload_length &&
          manifest::blake3_256(candidate->payload) ==
              candidate->receipt.payload_blake3) {
        verified[index] = candidate->payload;
        ++verified_count;
      } else {
        missing.push_back(static_cast<std::uint8_t>(index));
      }
    }
    if (!record.readable_with(verified_count)) {
      return Result<Bytes>::failure(
          ColdErrc::insufficient_verified_shards, record.key,
          record.layout.geometry.k, verified_count, std::move(missing));
    }
    auto decoded = codec::decode(record.layout.geometry.matrix_id,
                                 record.logical_length, verified);
    if (!decoded) {
      return Result<Bytes>::failure(
          ColdErrc::reconstruction_failed, record.key, 0,
          static_cast<std::uint64_t>(decoded.error().code));
    }
    if (manifest::blake3_256(decoded.value()) != record.logical_blake3) {
      return Result<Bytes>::failure(ColdErrc::checksum_mismatch, record.key);
    }
    return Result<Bytes>::success(
        Bytes(decoded.value().begin(), decoded.value().end()));
  }
};

ColdRecordStore::ColdRecordStore() noexcept = default;
ColdRecordStore::~ColdRecordStore() = default;
ColdRecordStore::ColdRecordStore(ColdRecordStore&&) noexcept = default;
ColdRecordStore& ColdRecordStore::operator=(ColdRecordStore&&) noexcept =
    default;

ColdRecordStore::ColdRecordStore(
    std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<ColdRecordStore> ColdRecordStore::create(ColdConfig config) {
  if (config.maximum_staged_records == 0 ||
      config.maximum_published_records == 0) {
    return Result<ColdRecordStore>::failure(ColdErrc::invalid_config);
  }
  const auto validation = validate_map(config.placement, config.policy);
  if (validation.error != ColdErrc::none) {
    return Result<ColdRecordStore>::failure(validation.error, {}, 0,
                                            validation.node_count);
  }
  return Result<ColdRecordStore>::success(ColdRecordStore(
      std::make_unique<Impl>(std::move(config), validation.geometry)));
}

Geometry ColdRecordStore::geometry() const noexcept {
  return impl_ ? impl_->geometry : Geometry{};
}

std::uint64_t ColdRecordStore::layout_epoch() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  return impl_->placement.placement_epoch;
}

Result<ColdLayout> ColdRecordStore::layout_for(
    std::uint32_t pg_index, std::uint32_t shard_bytes) const {
  if (!impl_) return Result<ColdLayout>::failure(ColdErrc::invalid_config);
  std::shared_lock lock(impl_->mutex);
  return impl_->select_layout(pg_index, shard_bytes);
}

Result<PreparedRecord> ColdRecordStore::stage(StageRequest request) {
  if (!impl_) {
    return Result<PreparedRecord>::failure(ColdErrc::invalid_config,
                                           request.key);
  }
  if (all_zero(request.key.object_id) || request.key.data_generation == 0 ||
      request.payload.empty() ||
      request.payload.size() > format::kMaximumLogicalRecord) {
    return Result<PreparedRecord>::failure(
        ColdErrc::invalid_argument, request.key,
        format::kMaximumLogicalRecord, request.payload.size());
  }
  auto encoded = codec::encode(impl_->geometry.matrix_id, request.payload);
  if (!encoded) {
    return Result<PreparedRecord>::failure(
        ColdErrc::reconstruction_failed, request.key, 0,
        static_cast<std::uint64_t>(encoded.error().code));
  }
  std::unique_lock lock(impl_->mutex);
  auto layout = impl_->select_layout(
      request.pg_index, static_cast<std::uint32_t>(encoded.value().shard_size));
  if (!layout) {
    return Result<PreparedRecord>::failure(
        layout.error().code, request.key, layout.error().expected,
        layout.error().actual, layout.error().missing_shards);
  }
  return impl_->insert_stage(std::move(request), std::move(layout).value(),
                             std::move(encoded).value());
}

Result<PreparedRecord> ColdRecordStore::stage_on(
    StageRequest request, std::span<const ShardTarget> targets) {
  if (!impl_) {
    return Result<PreparedRecord>::failure(ColdErrc::invalid_config,
                                           request.key);
  }
  if (all_zero(request.key.object_id) || request.key.data_generation == 0 ||
      request.payload.empty() ||
      request.payload.size() > format::kMaximumLogicalRecord) {
    return Result<PreparedRecord>::failure(
        ColdErrc::invalid_argument, request.key,
        format::kMaximumLogicalRecord, request.payload.size());
  }
  auto encoded = codec::encode(impl_->geometry.matrix_id, request.payload);
  if (!encoded) {
    return Result<PreparedRecord>::failure(
        ColdErrc::reconstruction_failed, request.key, 0,
        static_cast<std::uint64_t>(encoded.error().code));
  }
  std::unique_lock lock(impl_->mutex);
  auto layout = impl_->validate_targets(
      request.pg_index, static_cast<std::uint32_t>(encoded.value().shard_size),
      targets);
  if (!layout) {
    return Result<PreparedRecord>::failure(
        layout.error().code, request.key, layout.error().expected,
        layout.error().actual, layout.error().missing_shards);
  }
  return impl_->insert_stage(std::move(request), std::move(layout).value(),
                             std::move(encoded).value());
}

Result<bool> ColdRecordStore::record_receipt(
    std::uint64_t stage, const DurableReceipt& receipt) {
  const auto encoded = format::encode_receipt(receipt);
  if (!encoded) {
    return Result<bool>::failure(
        ColdErrc::invalid_receipt, {}, 0,
        static_cast<std::uint64_t>(encoded.error().code));
  }
  return record_receipt(stage, encoded.value());
}

Result<bool> ColdRecordStore::record_receipt(
    std::uint64_t stage, std::span<const Byte> encoded_receipt) {
  if (!impl_) return Result<bool>::failure(ColdErrc::invalid_config);
  const auto decoded = format::decode_receipt(encoded_receipt);
  if (!decoded) {
    return Result<bool>::failure(
        ColdErrc::invalid_receipt, {}, 0,
        static_cast<std::uint64_t>(decoded.error().code));
  }
  const auto& receipt = decoded.value();
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) {
    return Result<bool>::failure(ColdErrc::unknown_stage);
  }
  auto& prepared = found->second;
  const auto current_epoch = impl_->placement.placement_epoch;
  if (prepared.layout.layout_epoch != current_epoch ||
      receipt.layout_epoch != current_epoch) {
    return Result<bool>::failure(ColdErrc::stale_layout_epoch, prepared.key,
                                 current_epoch, receipt.layout_epoch);
  }
  const std::size_t shard = receipt.shard_index;
  if (receipt.cluster_uuid != impl_->placement.cluster_uuid ||
      receipt.object_id != prepared.key.object_id ||
      receipt.data_generation != prepared.key.data_generation ||
      receipt.extent_index != prepared.key.extent_index ||
      receipt.k != prepared.layout.geometry.k ||
      receipt.m != prepared.layout.geometry.m || shard >= prepared.shards.size() ||
      receipt.payload_length !=
          (shard < prepared.shards.size()
               ? prepared.shards[shard].payload.size()
               : 0) ||
      (shard < prepared.shards.size() &&
       (receipt.storage_node_uuid !=
            prepared.shards[shard].target.storage_node_uuid ||
        receipt.device_uuid != prepared.shards[shard].target.device_uuid ||
        receipt.payload_blake3 != prepared.shards[shard].payload_blake3))) {
    return Result<bool>::failure(ColdErrc::receipt_mismatch, prepared.key,
                                 prepared.layout.geometry.width(), shard);
  }
  auto& slot = prepared.shards[shard].receipt;
  if (!slot) {
    slot = receipt;
    return Result<bool>::success(true);
  }
  if (*slot == receipt) return Result<bool>::success(false);
  return Result<bool>::failure(ColdErrc::receipt_conflict, prepared.key,
                               slot->seal_sequence, receipt.seal_sequence);
}

Result<PublishedRecord> ColdRecordStore::publish(
    std::uint64_t stage, std::uint64_t expected_layout_epoch) {
  if (!impl_) {
    return Result<PublishedRecord>::failure(ColdErrc::invalid_config);
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) {
    return Result<PublishedRecord>::failure(ColdErrc::unknown_stage);
  }
  const auto& prepared = found->second;
  const auto current_epoch = impl_->placement.placement_epoch;
  if (expected_layout_epoch != current_epoch ||
      prepared.layout.layout_epoch != current_epoch) {
    return Result<PublishedRecord>::failure(
        ColdErrc::stale_layout_epoch, prepared.key, current_epoch,
        expected_layout_epoch != current_epoch
            ? expected_layout_epoch
            : prepared.layout.layout_epoch);
  }
  if (!prepared.fully_protected()) {
    const auto missing = prepared.missing_shards();
    return Result<PublishedRecord>::failure(
        ColdErrc::incomplete_receipts, prepared.key,
        prepared.layout.geometry.width(),
        prepared.layout.geometry.width() - missing.size(), missing);
  }
  if (impl_->published.size() >= impl_->maximum_published_records) {
    return Result<PublishedRecord>::failure(
        ColdErrc::resource_limit, prepared.key,
        impl_->maximum_published_records, impl_->published.size());
  }
  if (impl_->publication_sequence ==
      std::numeric_limits<std::uint64_t>::max()) {
    return Result<PublishedRecord>::failure(ColdErrc::counter_exhausted,
                                            prepared.key);
  }
  if (impl_->published.contains(prepared.key)) {
    return Result<PublishedRecord>::failure(ColdErrc::immutable_conflict,
                                            prepared.key);
  }

  PublishedRecord published;
  published.key = prepared.key;
  published.layout = prepared.layout;
  published.logical_length = prepared.logical_length;
  published.logical_blake3 = prepared.logical_blake3;
  published.published_at_sequence = impl_->publication_sequence + 1;
  std::vector<Bytes> shard_payloads;
  std::vector<DurableReceipt> receipts;
  published.shards.reserve(prepared.shards.size());
  shard_payloads.reserve(prepared.shards.size());
  receipts.reserve(prepared.shards.size());
  for (const auto& shard : prepared.shards) {
    published.shards.push_back(
        {shard.target, static_cast<std::uint32_t>(shard.payload.size()),
         shard.payload_blake3});
    shard_payloads.push_back(shard.payload);
    receipts.push_back(*shard.receipt);
  }
  impl_->published.emplace(
      prepared.key,
      Impl::Stored{published, std::move(shard_payloads), std::move(receipts)});
  impl_->staged_keys.erase(prepared.key);
  impl_->staging.erase(found);
  ++impl_->publication_sequence;
  return Result<PublishedRecord>::success(std::move(published));
}

Result<PreparedRecord> ColdRecordStore::discard(std::uint64_t stage) {
  if (!impl_) {
    return Result<PreparedRecord>::failure(ColdErrc::invalid_config);
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) {
    return Result<PreparedRecord>::failure(ColdErrc::unknown_stage);
  }
  auto prepared = std::move(found->second);
  impl_->staged_keys.erase(prepared.key);
  impl_->staging.erase(found);
  return Result<PreparedRecord>::success(std::move(prepared));
}

std::optional<PreparedRecord> ColdRecordStore::stage_state(
    std::uint64_t stage) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  return found == impl_->staging.end()
             ? std::nullopt
             : std::optional<PreparedRecord>(found->second);
}

std::optional<PublishedRecord> ColdRecordStore::published(
    const RecordKey& key) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  return found == impl_->published.end()
             ? std::nullopt
             : std::optional<PublishedRecord>(found->second.record);
}

Result<Bytes> ColdRecordStore::read(
    const RecordKey& key,
    std::span<const std::uint8_t> unavailable_shards) const {
  if (!impl_) return Result<Bytes>::failure(ColdErrc::invalid_config, key);
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  if (found == impl_->published.end()) {
    return Result<Bytes>::failure(ColdErrc::no_published_record, key);
  }
  std::vector<std::optional<ReadShard>> candidates;
  candidates.reserve(found->second.shards.size());
  for (std::size_t index = 0; index != found->second.shards.size(); ++index) {
    candidates.emplace_back(ReadShard{found->second.receipts[index],
                                      found->second.shards[index]});
  }
  std::set<std::uint8_t> unique;
  for (const auto index : unavailable_shards) {
    if (index >= candidates.size() || !unique.insert(index).second) {
      return Result<Bytes>::failure(ColdErrc::invalid_argument, key,
                                    candidates.size(), index);
    }
    candidates[index].reset();
  }
  return impl_->verified_read(found->second, candidates);
}

Result<Bytes> ColdRecordStore::read_from(
    const RecordKey& key,
    std::span<const std::optional<ReadShard>> candidate_shards) const {
  if (!impl_) return Result<Bytes>::failure(ColdErrc::invalid_config, key);
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  if (found == impl_->published.end()) {
    return Result<Bytes>::failure(ColdErrc::no_published_record, key);
  }
  return impl_->verified_read(found->second, candidate_shards);
}

Status ColdRecordStore::install_placement(PlacementMap placement) {
  if (!impl_) return status_failure(ColdErrc::invalid_config);
  const auto validation = validate_map(placement, impl_->policy);
  if (validation.error != ColdErrc::none) {
    return status_failure(validation.error, 0, validation.node_count);
  }
  if (validation.geometry != impl_->geometry) {
    return status_failure(ColdErrc::under_policy, impl_->geometry.width(),
                          validation.geometry.width());
  }
  std::unique_lock lock(impl_->mutex);
  if (placement.cluster_uuid != impl_->placement.cluster_uuid) {
    return status_failure(ColdErrc::invalid_placement_map);
  }
  if (placement.placement_epoch <= impl_->placement.placement_epoch) {
    return status_failure(ColdErrc::placement_epoch_not_increasing,
                          impl_->placement.placement_epoch + 1,
                          placement.placement_epoch);
  }
  impl_->placement = std::move(placement);
  return {};
}

std::uint64_t ColdRecordStore::publication_sequence() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  return impl_->publication_sequence;
}

}  // namespace harnessfs::distributed::cold
