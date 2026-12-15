#include <harnessfs/distributed/hot/hot.hpp>
#include <harnessfs/distributed/common/target_sync.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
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

Policy normalize_policy(Policy policy) noexcept { return policy == Policy::unspecified ? Policy::raid5 : policy; }
HotErrc map_quota_error(platform::ports::PortErrc code) noexcept {
  if (code == platform::ports::PortErrc::repair_reserve_protected) return HotErrc::repair_reserve_protected;
  if (code == platform::ports::PortErrc::no_space || code == platform::ports::PortErrc::overloaded) return HotErrc::resource_limit;
  return HotErrc::target_unavailable;
}
struct MapValidation { HotErrc error{HotErrc::none}; std::size_t node_count{}; };

MapValidation validate_map(const PlacementMap& map, Policy raw_policy, std::uint64_t supported_features,
                           std::uint64_t committed_features,
                           const std::optional<platform::ports::Ed25519PublicKey>& signer_pk, bool require_signed) {
  const auto policy = normalize_policy(raw_policy);
  if (policy != Policy::raid5 && policy != Policy::raid6) return {HotErrc::invalid_config, 0};
  if (format::validate_feature_lattice(map.required_format_features, supported_features, committed_features).code !=
      format::FormatErrc::none) return {HotErrc::unsupported_feature, 0};
  if (!format::encode_placement_map(map)) return {HotErrc::invalid_placement_map, 0};
  if (signer_pk.has_value()) {
    if (!format::verify_placement_map_signature(map, *signer_pk)) return {HotErrc::unauthenticated_placement, 0};
  } else if (require_signed) return {HotErrc::unauthenticated_placement, 0};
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
  if (policy == Policy::raid6 && nodes.size() == 2) {
    return {HotErrc::policy_unavailable, nodes.size()};
  }
  return {HotErrc::none, nodes.size()};
}

Protection protection_for(Policy raw_policy) noexcept {
  return normalize_policy(raw_policy) == Policy::raid5 ? Protection::rep2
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
    std::vector<std::uint64_t> quota_holds;
    platform::ports::QuotaChargeClass charge_class{platform::ports::QuotaChargeClass::foreground};
    bool quota_holds_needed{false};
    std::size_t reserved_memory_bytes{0};
    std::vector<std::optional<platform::ports::SealedShardInfo>> sealed;
    std::set<platform::ports::StorageTargetPort*> locators_published;
  };

  struct Stored {
    PublishedRecord record;
    Bytes payload;
    std::vector<DurableReceiptV2> receipts;
    std::vector<std::optional<platform::ports::SealedShardInfo>> sealed;
  };

  explicit Impl(HotConfig cfg)
      : policy(normalize_policy(cfg.policy)), protection(protection_for(cfg.policy)), placement(std::move(cfg.placement)),
        maximum_staged_records(cfg.maximum_staged_records), maximum_published_records(cfg.maximum_published_records),
        ports(std::move(cfg.ports)), placement_signer_public_key(cfg.placement_signer_public_key),
        require_signed_placement(cfg.require_signed_placement), require_authenticated_receipts(cfg.require_authenticated_receipts),
        require_manifest_reference(cfg.require_manifest_reference), supported_format_features(cfg.supported_format_features),
        committed_format_features(cfg.committed_format_features), local_node_uuid(cfg.local_node_uuid) {}
  ~Impl() {
    if (ports.rpc) for (const auto& id : pending_rpcs) static_cast<void>(ports.rpc->cancel(id));
    if (ports.metrics_budget) for (const auto& [sid, s] : staging) {
      static_cast<void>(sid);
      for (const auto h : s.quota_holds) static_cast<void>(ports.metrics_budget->quota().release_hold(h));
      if (s.reserved_memory_bytes) ports.metrics_budget->memory_budget().release_bytes(s.reserved_memory_bytes);
    }
  }
  Policy policy; Protection protection; PlacementMap placement;
  std::size_t maximum_staged_records, maximum_published_records; HotPorts ports;
  std::optional<platform::ports::Ed25519PublicKey> placement_signer_public_key;
  bool require_signed_placement, require_authenticated_receipts, require_manifest_reference;
  std::uint64_t supported_format_features, committed_format_features; Uuid local_node_uuid;
  mutable std::shared_mutex mutex;
  std::uint64_t next_stage{1}, rpc_sequence{1}, publication_sequence{};
  common::RpcSink rpc_sink; std::vector<platform::ports::RpcRequestIdentity> pending_rpcs;
  std::map<std::uint64_t, Staged> staging; std::map<RecordKey, std::uint64_t> staged_keys; std::map<RecordKey, Stored> published;

  [[nodiscard]] std::size_t width() const noexcept { return width_of(protection); }
  [[nodiscard]] platform::ports::StorageTargetPort* resolve_target(const ReplicaTarget& t) const {
    if (ports.target_resolver) return ports.target_resolver(t);
    return (ports.storage && (all_zero(local_node_uuid) || local_node_uuid == t.storage_node_uuid)) ? ports.storage : nullptr;
  }
  [[nodiscard]] std::optional<Uuid> domain_of(const ReplicaTarget& t) const {
    for (const auto& e : placement.entries) if (e.node_uuid == t.storage_node_uuid && e.device_uuid == t.device_uuid) return e.failure_domain_uuid;
    return std::nullopt;
  }
  [[nodiscard]] HotErrc verify_domain_isolation_port(std::span<const ReplicaTarget> targets, std::uint8_t fault_tol) const {
    if (!ports.placement) return HotErrc::none;
    platform::ports::FailureDomainCheckRequest req{{}, static_cast<std::uint8_t>(fault_tol == 0 ? 1 : fault_tol)};
    req.targets.reserve(targets.size());
    for (std::size_t i = 0; i != targets.size(); ++i) {
      const auto dom = domain_of(targets[i]); if (!dom) return HotErrc::target_unavailable;
      req.targets.push_back({static_cast<std::uint8_t>(i), common::uuid_hex(targets[i].storage_node_uuid),
                             common::uuid_hex(targets[i].device_uuid), platform::crypto::blake3_256(*dom)});
    }
    return ports.placement->verify_domain_isolation(req).ok() ? HotErrc::none : HotErrc::under_policy;
  }
  [[nodiscard]] platform::ports::StageShardRequest make_shard_req(
      const RecordKey& key, const HotLayout& lay, std::uint8_t idx, const ReplicaTarget& tgt,
      std::uint32_t len, const Digest256& digest, std::span<const Byte> payload) const {
    const auto codec = lay.protection == Protection::rep2 ? format::Codec::rep2 : format::Codec::rep3;
    return {placement.cluster_uuid, {key.object_id, key.data_generation, key.extent_index, idx}, {tgt.storage_node_uuid, tgt.device_uuid},
            {format::kPersistentV2Version, placement.cluster_uuid, key.object_id, key.data_generation, key.extent_index, lay.layout_epoch,
             lay.k(), lay.m(), idx, codec, len, len, digest, committed_format_features},
            payload, lay.layout_epoch};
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
    if (const auto derr =
            verify_domain_isolation_port(result.targets, result.m());
        derr != HotErrc::none) {
      return Result<HotLayout>::failure(derr, {}, width(),
                                        result.targets.size());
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
    if (const auto derr =
            verify_domain_isolation_port(targets, layout.m());
        derr != HotErrc::none) {
      return Result<HotLayout>::failure(derr, {}, width(), targets.size());
    }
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

    const std::size_t total_replica_bytes =
        request.payload.size() * layout.targets.size();
    common::MemoryGuard mem_guard; common::QuotaHoldGuard quota_guard;
    if (ports.metrics_budget != nullptr) {
      if (!ports.metrics_budget->memory_budget().try_reserve_bytes(total_replica_bytes).ok())
        return Result<PreparedRecord>::failure(HotErrc::resource_limit, request.key);
      mem_guard.budget = &ports.metrics_budget->memory_budget(); mem_guard.bytes = total_replica_bytes;
      quota_guard.quota = &ports.metrics_budget->quota();
      for (const auto& tgt : layout.targets) {
        auto hr = ports.metrics_budget->quota().hold_reserve({tgt.device_uuid, request.payload.size(), request.charge_class, 0});
        if (!hr) return Result<PreparedRecord>::failure(map_quota_error(hr.error().code), request.key);
        quota_guard.holds.push_back(hr.value());
      }
    }
    const auto digest = platform::crypto::blake3_256(request.payload);
    std::vector<std::pair<platform::ports::StorageTargetPort*, platform::ports::StageShardRequest>> staged_targets;
    auto rollback_targets = [&]() {
      for (const auto& [st, req] : staged_targets)
        common::with_target(st, [&] { if (auto s = st->seal_shard(req); s && s.value().segment_id != 0) static_cast<void>(st->forget_segment(s.value().segment_id)); });
    };
    const Uuid client_id = !all_zero(local_node_uuid) ? local_node_uuid : placement.cluster_uuid;
    for (std::size_t index = 0; index != layout.targets.size(); ++index) {
      const auto& tgt_id = layout.targets[index];
      const auto sreq = make_shard_req(request.key, layout, static_cast<std::uint8_t>(index), tgt_id, static_cast<std::uint32_t>(request.payload.size()), digest, request.payload);
      if (auto* st = resolve_target(tgt_id); st != nullptr) {
        if (auto sst = common::with_target(st, [&] { return st->stage_shard(sreq); }); !sst.ok()) {
          rollback_targets();
          return Result<PreparedRecord>::failure(sst.error().code == platform::ports::PortErrc::overloaded ? HotErrc::resource_limit : HotErrc::target_unavailable, request.key);
        }
        staged_targets.push_back({st, sreq});
      } else if (ports.rpc != nullptr) {
        if (auto rerr = common::send_remote_chunks(ports.rpc, rpc_sink, pending_rpcs, tgt_id.storage_node_uuid, client_id, rpc_sequence, committed_format_features, request.payload);
            rerr != platform::ports::PortErrc::none) {
          rollback_targets();
          return Result<PreparedRecord>::failure(rerr == platform::ports::PortErrc::overloaded ? HotErrc::resource_limit : HotErrc::target_unavailable, request.key);
        }
      }
    }
    const auto id = next_stage++; const auto replica_count = layout.targets.size();
    PreparedRecord prepared{id, request.key, std::move(layout), static_cast<std::uint32_t>(request.payload.size()), digest, std::vector<std::optional<DurableReceiptV2>>(width())};
    staged_keys.emplace(request.key, id);
    staging.emplace(id, Staged{prepared, std::move(request.payload), quota_guard.release_ownership(), request.charge_class, ports.metrics_budget != nullptr,
        mem_guard.release_ownership(), std::vector<std::optional<platform::ports::SealedShardInfo>>(replica_count), {}});
    return Result<PreparedRecord>::success(std::move(prepared));
  }

  [[nodiscard]] Result<bool> record_receipt_locked(Staged& staged, const DurableReceiptV2& receipt) {
    auto& prepared = staged.prepared; const auto current_epoch = placement.placement_epoch;
    if (prepared.layout.layout_epoch != current_epoch || receipt.layout_epoch < current_epoch)
      return Result<bool>::failure(HotErrc::stale_layout_epoch, prepared.key, current_epoch, receipt.layout_epoch);
    const std::size_t replica = receipt.shard_index;
    if (receipt.cluster_uuid != placement.cluster_uuid || receipt.object_id != prepared.key.object_id ||
        receipt.data_generation != prepared.key.data_generation || receipt.extent_index != prepared.key.extent_index ||
        receipt.layout_epoch != prepared.layout.layout_epoch || receipt.k != 1 || receipt.m != prepared.layout.m() ||
        replica >= prepared.layout.targets.size() || receipt.payload_length != prepared.payload_length || receipt.payload_blake3 != prepared.payload_blake3 ||
        receipt.storage_node_uuid != prepared.layout.targets[replica].storage_node_uuid || receipt.device_uuid != prepared.layout.targets[replica].device_uuid)
      return Result<bool>::failure(HotErrc::receipt_mismatch, prepared.key, width(), replica);
    if (const auto auth_err = verify_receipt_auth(receipt, prepared.layout.targets[replica]); auth_err != HotErrc::none)
      return Result<bool>::failure(auth_err, prepared.key, width(), replica);
    auto& slot = prepared.receipts[replica];
    if (!slot) { slot = receipt; return Result<bool>::success(true); }
    if (*slot == receipt) return Result<bool>::success(false);
    return Result<bool>::failure(HotErrc::receipt_conflict, prepared.key, slot->seal_sequence, receipt.seal_sequence);
  }
  [[nodiscard]] HotErrc verify_receipt_auth(const DurableReceiptV2& receipt, const ReplicaTarget& target) const {
    if (ports.auth != nullptr) return ports.auth->verify_receipt_v2(receipt).ok() ? HotErrc::none : HotErrc::invalid_receipt;
    if (auto* st = resolve_target(target); st != nullptr)
      return common::with_target(st, [&] { return st->verify_receipt(receipt).ok(); }) ? HotErrc::none : HotErrc::invalid_receipt;
    return require_authenticated_receipts ? HotErrc::invalid_receipt : HotErrc::none;
  }

  [[nodiscard]] Result<Bytes> verified_read_failover(
      const Stored& stored,
      std::span<const std::optional<ReadReplica>> candidates) const {
    const auto& record = stored.record;
    if (candidates.size() != record.layout.targets.size()) {
      return Result<Bytes>::failure(HotErrc::invalid_argument, record.key,
                                    record.layout.targets.size(),
                                    candidates.size());
    }
    bool saw_corrupt = false;
    for (std::size_t idx = 0; idx != candidates.size(); ++idx) {
      if (!candidates[idx]) continue;
      const auto& cand = *candidates[idx];
      if (cand.receipt != stored.receipts[idx] ||
          verify_receipt_auth(cand.receipt, record.layout.targets[idx]) !=
              HotErrc::none ||
          cand.payload.size() != record.payload_length ||
          platform::crypto::blake3_256(cand.payload) !=
              cand.receipt.payload_blake3 ||
          cand.receipt.payload_blake3 != record.payload_blake3) {
        saw_corrupt = true;
        continue;
      }
      return Result<Bytes>::success(cand.payload);
    }
    return Result<Bytes>::failure(
        saw_corrupt ? HotErrc::checksum_mismatch : HotErrc::target_unavailable,
        record.key);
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
  const auto validation = validate_map(
      config.placement, config.policy, config.supported_format_features,
      config.committed_format_features, config.placement_signer_public_key,
      config.require_signed_placement);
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
    std::uint64_t stage, const DurableReceiptV2& receipt) {
  const auto encoded = format::encode_receipt_v2(receipt);
  if (!encoded) {
    return Result<bool>::failure(
        HotErrc::invalid_receipt, {}, 0,
        static_cast<std::uint64_t>(encoded.error().code));
  }
  return record_receipt(stage, encoded.value());
}

Result<bool> HotRecordStore::record_receipt(
    std::uint64_t stage, std::span<const Byte> encoded_receipt) {
  if (!impl_) return Result<bool>::failure(HotErrc::invalid_config);
  const auto decoded = format::decode_receipt_v2(encoded_receipt);
  if (!decoded) return Result<bool>::failure(HotErrc::invalid_receipt, {}, 0, static_cast<std::uint64_t>(decoded.error().code));
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) return Result<bool>::failure(HotErrc::unknown_stage);
  return impl_->record_receipt_locked(found->second, decoded.value());
}
Result<bool> HotRecordStore::record_sealed(std::uint64_t stage, const platform::ports::SealedShardInfo& sealed) {
  if (!impl_) return Result<bool>::failure(HotErrc::invalid_config);
  if (!format::encode_receipt_v2(sealed.receipt_v2)) return Result<bool>::failure(HotErrc::invalid_receipt);
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) return Result<bool>::failure(HotErrc::unknown_stage);
  auto rec = impl_->record_receipt_locked(found->second, sealed.receipt_v2);
  if (rec && sealed.receipt_v2.shard_index < found->second.sealed.size()) found->second.sealed[sealed.receipt_v2.shard_index] = sealed;
  return rec;
}
Result<bool> HotRecordStore::seal_with_targets(std::uint64_t stage) {
  if (!impl_) return Result<bool>::failure(HotErrc::invalid_config);
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->staging.find(stage);
  if (found == impl_->staging.end()) return Result<bool>::failure(HotErrc::unknown_stage);
  auto& staged = found->second;
  if (staged.prepared.layout.layout_epoch != impl_->placement.placement_epoch)
    return Result<bool>::failure(HotErrc::stale_layout_epoch, staged.prepared.key, impl_->placement.placement_epoch, staged.prepared.layout.layout_epoch);
  bool any_new = false;
  for (std::size_t idx = 0; idx != staged.prepared.layout.targets.size(); ++idx) {
    if (staged.sealed[idx].has_value() && staged.prepared.receipts[idx].has_value()) continue;
    const auto& tgt = staged.prepared.layout.targets[idx]; auto* st = impl_->resolve_target(tgt);
    if (!st) return Result<bool>::failure(HotErrc::target_unavailable, staged.prepared.key, staged.prepared.layout.targets.size(), idx);
    auto sealed = common::with_target(st, [&] {
      return st->seal_shard(impl_->make_shard_req(staged.prepared.key, staged.prepared.layout, static_cast<std::uint8_t>(idx), tgt, staged.prepared.payload_length, staged.prepared.payload_blake3, staged.payload));
    });
    if (!sealed) return Result<bool>::failure(HotErrc::target_unavailable, staged.prepared.key, idx, static_cast<std::uint64_t>(sealed.error().code));
    auto rec = impl_->record_receipt_locked(staged, sealed.value().receipt_v2); if (!rec) return rec;
    staged.sealed[idx] = std::move(sealed).value(); any_new = any_new || rec.value();
  }
  return Result<bool>::success(any_new);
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
  auto& staged = found->second;
  const auto& prepared = staged.prepared;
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
  if (impl_->ports.manifest != nullptr && impl_->require_manifest_reference) {
    auto ref = impl_->ports.manifest->is_object_referenced(
        prepared.key.object_id, prepared.key.data_generation);
    if (!ref || !ref.value()) {
      return Result<PublishedRecord>::failure(HotErrc::unreferenced_object,
                                              prepared.key);
    }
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

  std::vector<platform::ports::SealedShardInfo> loc_shards;
  for (const auto& s : staged.sealed) if (s.has_value() && s->segment_id != 0) loc_shards.push_back(*s);
  const std::size_t n_tgt = prepared.layout.targets.size(); const bool pub_loc = loc_shards.size() == n_tgt;
  platform::ports::LocatorRecord loc{{prepared.key.object_id, prepared.key.data_generation, prepared.key.extent_index, 0}, prepared.layout.layout_epoch, std::move(loc_shards)};
  std::vector<platform::ports::StorageTargetPort*> loc_targets;
  if (pub_loc) {
    auto add_tgt = [&](platform::ports::StorageTargetPort* st) {
      if (st && std::find(loc_targets.begin(), loc_targets.end(), st) == loc_targets.end()) loc_targets.push_back(st);
    };
    add_tgt(impl_->ports.storage); for (const auto& tgt : prepared.layout.targets) add_tgt(impl_->resolve_target(tgt));
    std::uint64_t bad_epoch = 0;
    if (const int pf = common::preflight_locators(loc_targets, staged.locators_published, loc, bad_epoch); pf == 1)
      return Result<PublishedRecord>::failure(HotErrc::target_unavailable, prepared.key);
    else if (pf == 2) return Result<PublishedRecord>::failure(HotErrc::stale_layout_epoch, prepared.key, bad_epoch, loc.layout_epoch);
  }
  std::vector<platform::ports::QuotaDeviceCharge> charges; bool quota_committed = false;
  if (impl_->ports.metrics_budget && staged.quota_holds_needed) {
    for (std::size_t i = 0; i != n_tgt; ++i) charges.push_back({prepared.layout.targets[i].device_uuid, prepared.payload_length, staged.charge_class, 0});
    if (const auto qe = common::commit_or_reacquire_quota(impl_->ports.metrics_budget->quota(), staged.quota_holds, charges); qe != platform::ports::PortErrc::none)
      return Result<PublishedRecord>::failure(map_quota_error(qe), prepared.key);
    quota_committed = true;
  }
  if (pub_loc && !common::publish_locators(loc_targets, staged.locators_published, loc)) {
    if (quota_committed) for (const auto& c : charges) static_cast<void>(impl_->ports.metrics_budget->quota().reclaim_committed(c));
    return Result<PublishedRecord>::failure(HotErrc::target_unavailable, prepared.key);
  }
  staged.quota_holds_needed = false;
  if (impl_->ports.metrics_budget) {
    if (staged.reserved_memory_bytes) { impl_->ports.metrics_budget->memory_budget().release_bytes(staged.reserved_memory_bytes); staged.reserved_memory_bytes = 0; }
    static_cast<void>(impl_->ports.metrics_budget->metrics().observe_workload(platform::ports::WorkloadKind::write, 1, prepared.payload_length, static_cast<std::uint64_t>(prepared.payload_length) * n_tgt));
  }

  PublishedRecord published{prepared.key,
                            prepared.layout,
                            prepared.payload_length,
                            prepared.payload_blake3,
                            impl_->publication_sequence + 1};
  std::vector<DurableReceiptV2> receipts;
  receipts.reserve(prepared.receipts.size());
  for (const auto& r : prepared.receipts) receipts.push_back(*r);
  auto payload = std::move(staged.payload);
  impl_->published.emplace(
      prepared.key,
      Impl::Stored{published, std::move(payload), std::move(receipts),
                   std::move(staged.sealed)});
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
  auto staged = std::move(found->second);
  for (std::size_t idx = 0; idx != staged.prepared.layout.targets.size(); ++idx) {
    const auto& tgt = staged.prepared.layout.targets[idx];
    common::discard_shard_on_target(impl_->resolve_target(tgt), staged.sealed[idx],
        impl_->make_shard_req(staged.prepared.key, staged.prepared.layout, static_cast<std::uint8_t>(idx),
                              tgt, staged.prepared.payload_length, staged.prepared.payload_blake3, staged.payload));
  }
  if (impl_->ports.metrics_budget != nullptr) {
    for (const auto hold_id : staged.quota_holds) static_cast<void>(impl_->ports.metrics_budget->quota().release_hold(hold_id));
    if (staged.reserved_memory_bytes != 0) impl_->ports.metrics_budget->memory_budget().release_bytes(staged.reserved_memory_bytes);
  }
  impl_->staged_keys.erase(staged.prepared.key);
  impl_->staging.erase(found);
  return Result<PreparedRecord>::success(std::move(staged.prepared));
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
  return read(key, {});
}

Result<Bytes> HotRecordStore::read(const RecordKey& key, std::span<const std::uint8_t> unavailable_replicas) const {
  if (!impl_) return Result<Bytes>::failure(HotErrc::invalid_config, key);
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  if (found == impl_->published.end()) return Result<Bytes>::failure(HotErrc::no_published_record, key);
  const auto& stored = found->second;
  const std::size_t width = stored.record.layout.targets.size();
  std::set<std::uint8_t> unique_unavail;
  for (const auto index : unavailable_replicas) {
    if (index >= width || !unique_unavail.insert(index).second)
      return Result<Bytes>::failure(HotErrc::invalid_argument, key, width, index);
  }
  std::vector<std::optional<ReadReplica>> candidates(width);
  bool saw_read_corrupt = false;
  for (std::size_t idx = 0; idx != width; ++idx) {
    if (unique_unavail.contains(static_cast<std::uint8_t>(idx))) continue;
    const auto& tgt = stored.record.layout.targets[idx];
    if (auto* st = impl_->resolve_target(tgt); st != nullptr) {
      auto rr = common::with_target(st, [&] {
        return st->read_shard({{key.object_id, key.data_generation, key.extent_index, static_cast<std::uint8_t>(idx)}, stored.record.layout.layout_epoch, true});
      });
      if (rr) candidates[idx] = ReadReplica{stored.receipts[idx], std::move(rr).value().payload};
      else if (rr.error().code == platform::ports::PortErrc::checksum_mismatch || rr.error().code == platform::ports::PortErrc::corrupt_data) saw_read_corrupt = true;
    } else if (impl_->ports.rpc != nullptr && !impl_->ports.rpc->is_peer_connected(tgt.storage_node_uuid)) continue;
    else candidates[idx] = ReadReplica{stored.receipts[idx], stored.payload};
  }
  auto res = impl_->verified_read_failover(stored, candidates);
  if (!res && res.error().code == HotErrc::target_unavailable && saw_read_corrupt) return Result<Bytes>::failure(HotErrc::checksum_mismatch, key);
  return res;
}

Result<Bytes> HotRecordStore::read_from(const RecordKey& key,
                                        std::span<const std::optional<ReadReplica>> candidate_replicas) const {
  if (!impl_) return Result<Bytes>::failure(HotErrc::invalid_config, key);
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->published.find(key);
  if (found == impl_->published.end()) return Result<Bytes>::failure(HotErrc::no_published_record, key);
  return impl_->verified_read_failover(found->second, candidate_replicas);
}

Status HotRecordStore::install_placement(PlacementMap placement) {
  if (!impl_) return status_failure(HotErrc::invalid_config);
  std::unique_lock lock(impl_->mutex);
  const auto v = validate_map(placement, impl_->policy, impl_->supported_format_features, impl_->committed_format_features, impl_->placement_signer_public_key, impl_->require_signed_placement);
  if (v.error != HotErrc::none) return status_failure(v.error, 0, v.node_count);
  if (placement.cluster_uuid != impl_->placement.cluster_uuid) return status_failure(HotErrc::invalid_placement_map);
  if (placement.placement_epoch <= impl_->placement.placement_epoch || placement.committed_raft_index <= impl_->placement.committed_raft_index)
    return status_failure(HotErrc::placement_epoch_not_increasing, impl_->placement.placement_epoch + 1, placement.placement_epoch);
  impl_->placement = std::move(placement); return {};
}

std::uint64_t HotRecordStore::publication_sequence() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  return impl_->publication_sequence;
}

}  // namespace harnessfs::distributed::hot
