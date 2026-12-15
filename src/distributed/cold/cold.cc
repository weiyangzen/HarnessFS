#include <harnessfs/distributed/cold/cold.hpp>
#include <harnessfs/distributed/common/target_sync.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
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

Policy normalize_policy(Policy policy) noexcept { return policy == Policy::unspecified ? Policy::raid5 : policy; }
format::Codec codec_for(const Geometry& g) noexcept {
  return g.family == CodecFamily::xor_p ? format::Codec::xor_p : format::Codec::reed_solomon_pq;
}
ColdErrc map_quota_error(platform::ports::PortErrc code) noexcept {
  if (code == platform::ports::PortErrc::repair_reserve_protected) return ColdErrc::repair_reserve_protected;
  if (code == platform::ports::PortErrc::no_space || code == platform::ports::PortErrc::overloaded) return ColdErrc::resource_limit;
  return ColdErrc::target_unavailable;
}
struct MapValidation { ColdErrc error{ColdErrc::none}; std::size_t node_count{}; Geometry geometry{}; };

MapValidation validate_map(const PlacementMap& map, Policy raw_policy, std::uint64_t supported_features,
                           std::uint64_t committed_features,
                           const std::optional<platform::ports::Ed25519PublicKey>& signer_pk, bool require_signed) {
  const auto policy = normalize_policy(raw_policy);
  if (policy != Policy::raid5 && policy != Policy::raid6) return {ColdErrc::invalid_config, 0, {}};
  if (format::validate_feature_lattice(map.required_format_features, supported_features, committed_features).code !=
      format::FormatErrc::none) return {ColdErrc::unsupported_feature, 0, {}};
  if (!format::encode_placement_map(map)) return {ColdErrc::invalid_placement_map, 0, {}};
  if (signer_pk.has_value()) {
    if (!format::verify_placement_map_signature(map, *signer_pk)) return {ColdErrc::unauthenticated_placement, 0, {}};
  } else if (require_signed) return {ColdErrc::unauthenticated_placement, 0, {}};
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

Result<Geometry> community_geometry(Policy raw_policy,
                                    std::size_t storage_nodes) {
  const auto policy = normalize_policy(raw_policy);
  if (policy != Policy::raid5 && policy != Policy::raid6) {
    return Result<Geometry>::failure(ColdErrc::invalid_config);
  }
  if (storage_nodes < 2 || storage_nodes > 4) {
    return Result<Geometry>::failure(ColdErrc::unsupported_topology, {}, 4,
                                     storage_nodes);
  }
  if (policy == Policy::raid5 && storage_nodes == 3) {
    return Result<Geometry>::success(kCold2Plus1);
  }
  if (policy == Policy::raid5 && storage_nodes == 4) {
    return Result<Geometry>::success(kCold3Plus1);
  }
  if (policy == Policy::raid6 && storage_nodes == 4) {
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
  struct StagedMeta {
    PreparedRecord prepared;
    std::vector<std::uint64_t> quota_holds;
    platform::ports::QuotaChargeClass charge_class{platform::ports::QuotaChargeClass::foreground};
    bool quota_holds_needed{false};
    std::size_t reserved_memory_bytes{0};
    std::vector<std::optional<platform::ports::SealedShardInfo>> sealed;
    std::set<platform::ports::StorageTargetPort*> locators_published;
  };

  struct Stored {
    PublishedRecord record;
    std::vector<Bytes> shards;
    std::vector<DurableReceiptV2> receipts;
    std::vector<std::optional<platform::ports::SealedShardInfo>> sealed;
  };

  explicit Impl(ColdConfig cfg, Geometry g)
      : policy(normalize_policy(cfg.policy)), geometry(g), placement(std::move(cfg.placement)),
        maximum_staged_records(cfg.maximum_staged_records), maximum_published_records(cfg.maximum_published_records),
        ports(std::move(cfg.ports)), placement_signer_public_key(cfg.placement_signer_public_key),
        require_signed_placement(cfg.require_signed_placement), require_authenticated_receipts(cfg.require_authenticated_receipts),
        require_manifest_reference(cfg.require_manifest_reference), supported_format_features(cfg.supported_format_features),
        committed_format_features(cfg.committed_format_features), local_node_uuid(cfg.local_node_uuid) {}
  ~Impl() {
    if (ports.rpc) for (const auto& id : pending_rpcs) static_cast<void>(ports.rpc->cancel(id));
    if (ports.metrics_budget) for (const auto& [sid, m] : staging) {
      static_cast<void>(sid);
      for (const auto h : m.quota_holds) static_cast<void>(ports.metrics_budget->quota().release_hold(h));
      if (m.reserved_memory_bytes) ports.metrics_budget->memory_budget().release_bytes(m.reserved_memory_bytes);
    }
  }
  Policy policy; Geometry geometry; PlacementMap placement;
  std::size_t maximum_staged_records, maximum_published_records; ColdPorts ports;
  std::optional<platform::ports::Ed25519PublicKey> placement_signer_public_key;
  bool require_signed_placement, require_authenticated_receipts, require_manifest_reference;
  std::uint64_t supported_format_features, committed_format_features; Uuid local_node_uuid;
  mutable std::shared_mutex mutex;
  std::uint64_t next_stage{1}, rpc_sequence{1}, publication_sequence{};
  common::RpcSink rpc_sink; std::vector<platform::ports::RpcRequestIdentity> pending_rpcs;
  std::map<std::uint64_t, StagedMeta> staging; std::map<RecordKey, std::uint64_t> staged_keys; std::map<RecordKey, Stored> published;

  [[nodiscard]] platform::ports::StorageTargetPort* resolve_target(const ShardTarget& t) const {
    if (ports.target_resolver) return ports.target_resolver(t);
    return (ports.storage && (all_zero(local_node_uuid) || local_node_uuid == t.storage_node_uuid)) ? ports.storage : nullptr;
  }
  [[nodiscard]] std::optional<Uuid> domain_of(const ShardTarget& t) const {
    for (const auto& e : placement.entries) if (e.node_uuid == t.storage_node_uuid && e.device_uuid == t.device_uuid) return e.failure_domain_uuid;
    return std::nullopt;
  }
  [[nodiscard]] ColdErrc verify_domain_isolation_port(std::span<const ShardTarget> targets, std::uint8_t fault_tol) const {
    if (!ports.placement) return ColdErrc::none;
    platform::ports::FailureDomainCheckRequest req{{}, static_cast<std::uint8_t>(fault_tol == 0 ? 1 : fault_tol)};
    req.targets.reserve(targets.size());
    for (std::size_t i = 0; i != targets.size(); ++i) {
      const auto dom = domain_of(targets[i]); if (!dom) return ColdErrc::target_unavailable;
      req.targets.push_back({static_cast<std::uint8_t>(i), common::uuid_hex(targets[i].storage_node_uuid),
                             common::uuid_hex(targets[i].device_uuid), platform::crypto::blake3_256(*dom)});
    }
    return ports.placement->verify_domain_isolation(req).ok() ? ColdErrc::none : ColdErrc::under_policy;
  }
  [[nodiscard]] platform::ports::StageShardRequest make_shard_req(
      const RecordKey& key, const ColdLayout& lay, std::uint8_t idx, const ShardTarget& tgt,
      std::uint32_t logical_len, const Digest256& digest, std::span<const Byte> payload) const {
    return {placement.cluster_uuid, {key.object_id, key.data_generation, key.extent_index, idx}, {tgt.storage_node_uuid, tgt.device_uuid},
            {format::kPersistentV2Version, placement.cluster_uuid, key.object_id, key.data_generation, key.extent_index, lay.layout_epoch,
             lay.geometry.k, lay.geometry.m, idx, codec_for(lay.geometry), logical_len, static_cast<std::uint32_t>(payload.size()), digest, committed_format_features},
            payload, lay.layout_epoch};
  }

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
    if (const auto derr = verify_domain_isolation_port(
            result.targets, geometry.m);
        derr != ColdErrc::none) {
      return Result<ColdLayout>::failure(derr, {}, geometry.width(),
                                         result.targets.size());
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
    if (const auto derr = verify_domain_isolation_port(targets, geometry.m);
        derr != ColdErrc::none) {
      return Result<ColdLayout>::failure(derr, {}, geometry.width(),
                                         targets.size());
    }
    return Result<ColdLayout>::success(
        {pg_index, placement.placement_epoch, geometry,
         {targets.begin(), targets.end()}});
  }

  [[nodiscard]] Result<PreparedRecord> insert_stage(
      StageRequest request, ColdLayout layout,
      platform::ports::EncodedShardSet stripe) {
    if (published.contains(request.key)) {
      return Result<PreparedRecord>::failure(ColdErrc::immutable_conflict,
                                             request.key);
    }
    const auto logical_digest = platform::crypto::blake3_256(request.payload);
    if (const auto existing = staged_keys.find(request.key);
        existing != staged_keys.end()) {
      const auto& prepared = staging.at(existing->second).prepared;
      bool same_payload = prepared.layout == layout &&
                          prepared.logical_length == request.payload.size() &&
                          prepared.logical_blake3 == logical_digest;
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

    std::size_t total_shard_bytes = 0;
    for (const auto& shard : stripe.shards) {
      total_shard_bytes += shard.size();
    }
    common::MemoryGuard mem_guard; common::QuotaHoldGuard quota_guard;
    if (ports.metrics_budget != nullptr) {
      if (!ports.metrics_budget->memory_budget().try_reserve_bytes(total_shard_bytes).ok())
        return Result<PreparedRecord>::failure(ColdErrc::resource_limit, request.key);
      mem_guard.budget = &ports.metrics_budget->memory_budget(); mem_guard.bytes = total_shard_bytes;
      quota_guard.quota = &ports.metrics_budget->quota();
      for (std::size_t i = 0; i != stripe.shards.size(); ++i) {
        auto hr = ports.metrics_budget->quota().hold_reserve({layout.targets[i].device_uuid, stripe.shards[i].size(), request.charge_class, 0});
        if (!hr) return Result<PreparedRecord>::failure(map_quota_error(hr.error().code), request.key);
        quota_guard.holds.push_back(hr.value());
      }
    }
    PreparedRecord prepared{next_stage, request.key, std::move(layout), static_cast<std::uint32_t>(request.payload.size()), logical_digest, {}};
    prepared.shards.reserve(stripe.shards.size());
    std::vector<std::pair<platform::ports::StorageTargetPort*, platform::ports::StageShardRequest>> staged_targets;
    auto rollback_targets = [&]() {
      for (const auto& [st, req] : staged_targets)
        common::with_target(st, [&] { if (auto s = st->seal_shard(req); s && s.value().segment_id != 0) static_cast<void>(st->forget_segment(s.value().segment_id)); });
    };
    const Uuid client_id = !all_zero(local_node_uuid) ? local_node_uuid : placement.cluster_uuid;
    for (std::size_t index = 0; index != stripe.shards.size(); ++index) {
      auto payload = std::move(stripe.shards[index]); const auto shard_digest = platform::crypto::blake3_256(payload);
      const auto& tgt_id = prepared.layout.targets[index];
      const auto sreq = make_shard_req(prepared.key, prepared.layout, static_cast<std::uint8_t>(index), tgt_id, prepared.logical_length, shard_digest, payload);
      if (auto* st = resolve_target(tgt_id); st != nullptr) {
        if (auto sst = common::with_target(st, [&] { return st->stage_shard(sreq); }); !sst.ok()) {
          rollback_targets();
          return Result<PreparedRecord>::failure(sst.error().code == platform::ports::PortErrc::overloaded ? ColdErrc::resource_limit : ColdErrc::target_unavailable, request.key);
        }
        staged_targets.push_back({st, sreq});
      } else if (ports.rpc != nullptr) {
        if (auto rerr = common::send_remote_chunks(ports.rpc, rpc_sink, pending_rpcs, tgt_id.storage_node_uuid, client_id, rpc_sequence, committed_format_features, payload);
            rerr != platform::ports::PortErrc::none) {
          rollback_targets();
          return Result<PreparedRecord>::failure(rerr == platform::ports::PortErrc::overloaded ? ColdErrc::resource_limit : ColdErrc::target_unavailable, request.key);
        }
      }
      prepared.shards.push_back({tgt_id, std::move(payload), shard_digest, std::nullopt});
    }
    ++next_stage; const auto shard_count = prepared.shards.size();
    staged_keys.emplace(prepared.key, prepared.stage);
    staging.emplace(prepared.stage, StagedMeta{prepared, quota_guard.release_ownership(), request.charge_class, ports.metrics_budget != nullptr,
        mem_guard.release_ownership(), std::vector<std::optional<platform::ports::SealedShardInfo>>(shard_count), {}});
    return Result<PreparedRecord>::success(std::move(prepared));
  }

  [[nodiscard]] Result<bool> record_receipt_locked(StagedMeta& meta, const DurableReceiptV2& receipt) {
    auto& prepared = meta.prepared; const auto current_epoch = placement.placement_epoch;
    if (prepared.layout.layout_epoch != current_epoch || receipt.layout_epoch != current_epoch)
      return Result<bool>::failure(ColdErrc::stale_layout_epoch, prepared.key, current_epoch, receipt.layout_epoch);
    const std::size_t shard = receipt.shard_index;
    if (receipt.cluster_uuid != placement.cluster_uuid || receipt.object_id != prepared.key.object_id ||
        receipt.data_generation != prepared.key.data_generation || receipt.extent_index != prepared.key.extent_index ||
        receipt.k != prepared.layout.geometry.k || receipt.m != prepared.layout.geometry.m || shard >= prepared.shards.size() ||
        receipt.payload_length != prepared.shards[shard].payload.size() || receipt.storage_node_uuid != prepared.shards[shard].target.storage_node_uuid ||
        receipt.device_uuid != prepared.shards[shard].target.device_uuid || receipt.payload_blake3 != prepared.shards[shard].payload_blake3)
      return Result<bool>::failure(ColdErrc::receipt_mismatch, prepared.key, prepared.layout.geometry.width(), shard);
    if (const auto auth_err = verify_receipt_auth(receipt, prepared.shards[shard].target); auth_err != ColdErrc::none)
      return Result<bool>::failure(auth_err, prepared.key, prepared.layout.geometry.width(), shard);
    auto& slot = prepared.shards[shard].receipt;
    if (!slot) { slot = receipt; return Result<bool>::success(true); }
    if (*slot == receipt) return Result<bool>::success(false);
    return Result<bool>::failure(ColdErrc::receipt_conflict, prepared.key, slot->seal_sequence, receipt.seal_sequence);
  }
  [[nodiscard]] ColdErrc verify_receipt_auth(const DurableReceiptV2& receipt, const ShardTarget& target) const {
    if (ports.auth != nullptr) return ports.auth->verify_receipt_v2(receipt).ok() ? ColdErrc::none : ColdErrc::invalid_receipt;
    if (auto* st = resolve_target(target); st != nullptr)
      return common::with_target(st, [&] { return st->verify_receipt(receipt).ok(); }) ? ColdErrc::none : ColdErrc::invalid_receipt;
    return require_authenticated_receipts ? ColdErrc::invalid_receipt : ColdErrc::none;
  }

  [[nodiscard]] Result<Bytes> verified_read(
      const Stored& stored,
      std::span<const std::optional<ReadShard>> candidates) const {
    const auto& record = stored.record;
    if (candidates.size() != record.shards.size()) {
      return Result<Bytes>::failure(ColdErrc::shard_count_mismatch, record.key,
                                    record.shards.size(), candidates.size());
    }
    std::vector<std::optional<Bytes>> verified(record.shards.size());
    std::vector<std::uint8_t> missing;
    std::size_t verified_count = 0;
    for (std::size_t index = 0; index != candidates.size(); ++index) {
      const auto& candidate = candidates[index];
      const auto& expected = record.shards[index];
      if (candidate &&
          candidate->receipt == stored.receipts[index] &&
          verify_receipt_auth(candidate->receipt, expected.target) ==
              ColdErrc::none &&
          candidate->payload.size() == expected.payload_length &&
          platform::crypto::blake3_256(candidate->payload) ==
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
    auto decoded = ports.codec->decode(
        record.layout.geometry.to_codec_geometry(), record.logical_length,
        verified);
    if (!decoded) {
      return Result<Bytes>::failure(
          ColdErrc::reconstruction_failed, record.key, 0,
          static_cast<std::uint64_t>(decoded.error().code));
    }
    if (platform::crypto::blake3_256(decoded.value()) != record.logical_blake3) {
      return Result<Bytes>::failure(ColdErrc::checksum_mismatch, record.key);
    }
    return Result<Bytes>::success(std::move(decoded).value());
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
      config.maximum_published_records == 0 ||
      config.ports.codec == nullptr) {
    return Result<ColdRecordStore>::failure(ColdErrc::invalid_config);
  }
  const auto validation = validate_map(
      config.placement, config.policy, config.supported_format_features,
      config.committed_format_features, config.placement_signer_public_key,
      config.require_signed_placement);
  if (validation.error != ColdErrc::none) {
    return Result<ColdRecordStore>::failure(validation.error, {}, 0,
                                            validation.node_count);
  }
  return Result<ColdRecordStore>::success(ColdRecordStore(
      std::make_unique<Impl>(std::move(config), validation.geometry)));
}

Geometry ColdRecordStore::geometry() const noexcept {
  if (!impl_) return {};
  std::shared_lock lock(impl_->mutex);
  return impl_->geometry;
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
  std::unique_lock lock(impl_->mutex);
  auto encoded = impl_->ports.codec->encode(
      impl_->geometry.to_codec_geometry(), request.payload);
  if (!encoded) {
    return Result<PreparedRecord>::failure(
        ColdErrc::reconstruction_failed, request.key, 0,
        static_cast<std::uint64_t>(encoded.error().code));
  }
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
  std::unique_lock lock(impl_->mutex);
  auto encoded = impl_->ports.codec->encode(
      impl_->geometry.to_codec_geometry(), request.payload);
  if (!encoded) {
    return Result<PreparedRecord>::failure(
        ColdErrc::reconstruction_failed, request.key, 0,
        static_cast<std::uint64_t>(encoded.error().code));
  }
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
    std::uint64_t stage, const DurableReceiptV2& receipt) {
  const auto encoded = format::encode_receipt_v2(receipt);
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
  const auto decoded = format::decode_receipt_v2(encoded_receipt);
  if (!decoded) return Result<bool>::failure(ColdErrc::invalid_receipt, {}, 0, static_cast<std::uint64_t>(decoded.error().code));
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) return Result<bool>::failure(ColdErrc::unknown_stage);
  return impl_->record_receipt_locked(found->second, decoded.value());
}
Result<bool> ColdRecordStore::record_sealed(std::uint64_t stage, const platform::ports::SealedShardInfo& sealed) {
  if (!impl_) return Result<bool>::failure(ColdErrc::invalid_config);
  if (!format::encode_receipt_v2(sealed.receipt_v2)) return Result<bool>::failure(ColdErrc::invalid_receipt);
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) return Result<bool>::failure(ColdErrc::unknown_stage);
  auto rec = impl_->record_receipt_locked(found->second, sealed.receipt_v2);
  if (rec && sealed.receipt_v2.shard_index < found->second.sealed.size()) found->second.sealed[sealed.receipt_v2.shard_index] = sealed;
  return rec;
}
Result<bool> ColdRecordStore::seal_with_targets(std::uint64_t stage) {
  if (!impl_) return Result<bool>::failure(ColdErrc::invalid_config);
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) return Result<bool>::failure(ColdErrc::unknown_stage);
  auto& meta = found->second;
  if (meta.prepared.layout.layout_epoch != impl_->placement.placement_epoch)
    return Result<bool>::failure(ColdErrc::stale_layout_epoch, meta.prepared.key, impl_->placement.placement_epoch, meta.prepared.layout.layout_epoch);
  bool any_new = false;
  for (std::size_t idx = 0; idx != meta.prepared.shards.size(); ++idx) {
    if (meta.sealed[idx].has_value() && meta.prepared.shards[idx].receipt.has_value()) continue;
    const auto& sh = meta.prepared.shards[idx]; auto* st = impl_->resolve_target(sh.target);
    if (!st) return Result<bool>::failure(ColdErrc::target_unavailable, meta.prepared.key, meta.prepared.shards.size(), idx);
    auto sealed = common::with_target(st, [&] {
      return st->seal_shard(impl_->make_shard_req(meta.prepared.key, meta.prepared.layout, static_cast<std::uint8_t>(idx), sh.target, meta.prepared.logical_length, sh.payload_blake3, sh.payload));
    });
    if (!sealed) return Result<bool>::failure(ColdErrc::target_unavailable, meta.prepared.key, idx, static_cast<std::uint64_t>(sealed.error().code));
    auto rec = impl_->record_receipt_locked(meta, sealed.value().receipt_v2); if (!rec) return rec;
    meta.sealed[idx] = std::move(sealed).value(); any_new = any_new || rec.value();
  }
  return Result<bool>::success(any_new);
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
  auto& meta = found->second;
  const auto& prepared = meta.prepared;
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
  if (impl_->ports.manifest != nullptr && impl_->require_manifest_reference) {
    auto ref = impl_->ports.manifest->is_object_referenced(
        prepared.key.object_id, prepared.key.data_generation);
    if (!ref || !ref.value()) {
      return Result<PublishedRecord>::failure(ColdErrc::unreferenced_object,
                                              prepared.key);
    }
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

  std::vector<platform::ports::SealedShardInfo> loc_shards;
  for (const auto& s : meta.sealed) if (s.has_value() && s->segment_id != 0) loc_shards.push_back(*s);
  const bool pub_loc = loc_shards.size() == prepared.shards.size();
  platform::ports::LocatorRecord loc{{prepared.key.object_id, prepared.key.data_generation, prepared.key.extent_index, 0}, prepared.layout.layout_epoch, std::move(loc_shards)};
  std::vector<platform::ports::StorageTargetPort*> loc_targets;
  if (pub_loc) {
    auto add_tgt = [&](platform::ports::StorageTargetPort* st) {
      if (st && std::find(loc_targets.begin(), loc_targets.end(), st) == loc_targets.end()) loc_targets.push_back(st);
    };
    add_tgt(impl_->ports.storage); for (const auto& sh : prepared.shards) add_tgt(impl_->resolve_target(sh.target));
    std::uint64_t bad_epoch = 0;
    if (const int pf = common::preflight_locators(loc_targets, meta.locators_published, loc, bad_epoch); pf == 1)
      return Result<PublishedRecord>::failure(ColdErrc::target_unavailable, prepared.key);
    else if (pf == 2) return Result<PublishedRecord>::failure(ColdErrc::stale_layout_epoch, prepared.key, bad_epoch, loc.layout_epoch);
  }
  std::vector<platform::ports::QuotaDeviceCharge> charges; bool quota_committed = false;
  if (impl_->ports.metrics_budget && meta.quota_holds_needed) {
    for (std::size_t i = 0; i != prepared.shards.size(); ++i) charges.push_back({prepared.layout.targets[i].device_uuid, prepared.shards[i].payload.size(), meta.charge_class, 0});
    if (const auto qe = common::commit_or_reacquire_quota(impl_->ports.metrics_budget->quota(), meta.quota_holds, charges); qe != platform::ports::PortErrc::none)
      return Result<PublishedRecord>::failure(map_quota_error(qe), prepared.key);
    quota_committed = true;
  }
  if (pub_loc && !common::publish_locators(loc_targets, meta.locators_published, loc)) {
    if (quota_committed) for (const auto& c : charges) static_cast<void>(impl_->ports.metrics_budget->quota().reclaim_committed(c));
    return Result<PublishedRecord>::failure(ColdErrc::target_unavailable, prepared.key);
  }
  meta.quota_holds_needed = false;
  if (impl_->ports.metrics_budget) {
    if (meta.reserved_memory_bytes) { impl_->ports.metrics_budget->memory_budget().release_bytes(meta.reserved_memory_bytes); meta.reserved_memory_bytes = 0; }
    std::uint64_t phys_bytes = 0; for (const auto& sh : prepared.shards) phys_bytes += sh.payload.size();
    static_cast<void>(impl_->ports.metrics_budget->metrics().observe_workload(platform::ports::WorkloadKind::write, 1, prepared.logical_length, phys_bytes));
  }

  PublishedRecord published;
  published.key = prepared.key;
  published.layout = prepared.layout;
  published.logical_length = prepared.logical_length;
  published.logical_blake3 = prepared.logical_blake3;
  published.published_at_sequence = impl_->publication_sequence + 1;
  std::vector<Bytes> shard_payloads;
  std::vector<DurableReceiptV2> receipts;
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
      Impl::Stored{published, std::move(shard_payloads), std::move(receipts),
                   std::move(meta.sealed)});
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
  auto meta = std::move(found->second);
  for (std::size_t idx = 0; idx != meta.prepared.shards.size(); ++idx) {
    const auto& sh = meta.prepared.shards[idx];
    common::discard_shard_on_target(impl_->resolve_target(sh.target), meta.sealed[idx],
        impl_->make_shard_req(meta.prepared.key, meta.prepared.layout, static_cast<std::uint8_t>(idx),
                              sh.target, meta.prepared.logical_length, sh.payload_blake3, sh.payload));
  }
  if (impl_->ports.metrics_budget != nullptr) {
    for (const auto hold_id : meta.quota_holds) static_cast<void>(impl_->ports.metrics_budget->quota().release_hold(hold_id));
    if (meta.reserved_memory_bytes != 0) impl_->ports.metrics_budget->memory_budget().release_bytes(meta.reserved_memory_bytes);
  }
  impl_->staged_keys.erase(meta.prepared.key);
  impl_->staging.erase(found);
  return Result<PreparedRecord>::success(std::move(meta.prepared));
}

std::optional<PreparedRecord> ColdRecordStore::stage_state(
    std::uint64_t stage) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  return found == impl_->staging.end()
             ? std::nullopt
             : std::optional<PreparedRecord>(found->second.prepared);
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

Result<Bytes> ColdRecordStore::read(const RecordKey& key, std::span<const std::uint8_t> unavailable_shards) const {
  if (!impl_) return Result<Bytes>::failure(ColdErrc::invalid_config, key);
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  if (found == impl_->published.end()) return Result<Bytes>::failure(ColdErrc::no_published_record, key);
  const auto& stored = found->second;
  std::vector<std::optional<ReadShard>> candidates(stored.shards.size());
  std::set<std::uint8_t> unique_unavail;
  for (const auto index : unavailable_shards) {
    if (index >= candidates.size() || !unique_unavail.insert(index).second)
      return Result<Bytes>::failure(ColdErrc::invalid_argument, key, candidates.size(), index);
  }
  bool saw_read_corrupt = false;
  for (std::size_t index = 0; index != stored.shards.size(); ++index) {
    if (unique_unavail.contains(static_cast<std::uint8_t>(index))) continue;
    const auto& sh = stored.record.shards[index];
    if (auto* st = impl_->resolve_target(sh.target); st != nullptr) {
      auto rr = common::with_target(st, [&] {
        return st->read_shard({{key.object_id, key.data_generation, key.extent_index, static_cast<std::uint8_t>(index)}, stored.record.layout.layout_epoch, true});
      });
      if (rr) candidates[index] = ReadShard{stored.receipts[index], std::move(rr).value().payload};
      else if (rr.error().code == platform::ports::PortErrc::checksum_mismatch || rr.error().code == platform::ports::PortErrc::corrupt_data) saw_read_corrupt = true;
    } else if (impl_->ports.rpc != nullptr && !impl_->ports.rpc->is_peer_connected(sh.target.storage_node_uuid)) continue;
    else candidates[index] = ReadShard{stored.receipts[index], stored.shards[index]};
  }
  auto res = impl_->verified_read(stored, candidates);
  if (!res && res.error().code == ColdErrc::insufficient_verified_shards && res.error().actual == 0 && saw_read_corrupt)
    return Result<Bytes>::failure(ColdErrc::checksum_mismatch, key, res.error().expected, res.error().actual, res.error().missing_shards);
  return res;
}

Result<Bytes> ColdRecordStore::read_from(const RecordKey& key,
                                         std::span<const std::optional<ReadShard>> candidate_shards) const {
  if (!impl_) return Result<Bytes>::failure(ColdErrc::invalid_config, key);
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  if (found == impl_->published.end()) return Result<Bytes>::failure(ColdErrc::no_published_record, key);
  return impl_->verified_read(found->second, candidate_shards);
}

Status ColdRecordStore::install_placement(PlacementMap placement) {
  if (!impl_) return status_failure(ColdErrc::invalid_config);
  std::unique_lock lock(impl_->mutex);
  const auto v = validate_map(placement, impl_->policy, impl_->supported_format_features, impl_->committed_format_features, impl_->placement_signer_public_key, impl_->require_signed_placement);
  if (v.error != ColdErrc::none) return status_failure(v.error, 0, v.node_count);
  if (placement.cluster_uuid != impl_->placement.cluster_uuid) return status_failure(ColdErrc::invalid_placement_map);
  if (placement.placement_epoch <= impl_->placement.placement_epoch || placement.committed_raft_index <= impl_->placement.committed_raft_index)
    return status_failure(ColdErrc::placement_epoch_not_increasing, impl_->placement.placement_epoch + 1, placement.placement_epoch);
  impl_->geometry = v.geometry; impl_->placement = std::move(placement); return {};
}

std::uint64_t ColdRecordStore::publication_sequence() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  return impl_->publication_sequence;
}

}  // namespace harnessfs::distributed::cold
