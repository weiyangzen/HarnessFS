#include <harnessfs/upgrade/record_store.hpp>
#include <harnessfs/upgrade/rolling_upgrade.hpp>

#include <cstddef>
#include <span>
#include <utility>

namespace harnessfs::upgrade {
namespace {

constexpr std::size_t kMaxUpgradeStorePayloadBytes = 256U * 1024U;

void write_str(format::Writer& w, std::string_view text) {
  w.var16({reinterpret_cast<const format::Byte*>(text.data()), text.size()});
}

bool read_str(format::detail::Reader& r, std::string& out, std::size_t max_bytes) {
  format::Bytes raw;
  if (!r.var16(raw, max_bytes)) return false;
  out.assign(reinterpret_cast<const char*>(raw.data()), raw.size());
  return true;
}

void write_upgrade_record(format::Writer& w, const UpgradeRecord& rec) {
  w.u32(rec.schema_version);
  w.u32(rec.plan.schema_version);
  write_str(w, rec.plan.id);
  w.u64(rec.plan.topology_epoch);
  w.u16(rec.plan.source.major);
  w.u16(rec.plan.source.minor);
  w.u16(rec.plan.target.major);
  w.u16(rec.plan.target.minor);
  write_str(w, rec.plan.package_identity);
  write_str(w, rec.plan.canary);
  w.u16(static_cast<std::uint16_t>(rec.plan.node_order.size()));
  for (const auto& node : rec.plan.node_order) write_str(w, node);
  w.u64(rec.plan.initial_format_features);
  w.u8(static_cast<std::uint8_t>(rec.phase));
  w.u32(static_cast<std::uint32_t>(rec.node_index));
  w.u8(rec.rollback_window_open ? 1U : 0U);
}

bool read_upgrade_record(format::detail::Reader& r, UpgradeRecord& rec) {
  std::uint16_t node_count = 0;
  std::uint8_t phase_raw = 0;
  std::uint32_t node_idx = 0;
  std::uint8_t rb_open = 0;
  if (!r.u32(rec.schema_version) || !r.u32(rec.plan.schema_version) ||
      !read_str(r, rec.plan.id, 4096) || !r.u64(rec.plan.topology_epoch) ||
      !r.u16(rec.plan.source.major) || !r.u16(rec.plan.source.minor) ||
      !r.u16(rec.plan.target.major) || !r.u16(rec.plan.target.minor) ||
      !read_str(r, rec.plan.package_identity, kMaximumIdentityBytes) ||
      !read_str(r, rec.plan.canary, kMaximumIdentityBytes) || !r.u16(node_count) ||
      node_count == 0 || node_count > kMaximumParticipants) {
    return false;
  }
  rec.plan.node_order.clear();
  rec.plan.node_order.reserve(node_count);
  for (std::uint16_t i = 0; i != node_count; ++i) {
    std::string node;
    if (!read_str(r, node, kMaximumIdentityBytes)) return false;
    rec.plan.node_order.push_back(std::move(node));
  }
  if (!r.u64(rec.plan.initial_format_features) || !r.u8(phase_raw) || !r.u32(node_idx) ||
      !r.u8(rb_open)) {
    return false;
  }
  if (phase_raw < static_cast<std::uint8_t>(Phase::preflight) ||
      phase_raw > static_cast<std::uint8_t>(Phase::rolled_back) || rb_open > 1U ||
      node_idx >= rec.plan.node_order.size() || rec.plan.id != compute_upgrade_plan_id(rec.plan)) {
    return false;
  }
  rec.phase = static_cast<Phase>(phase_raw);
  rec.node_index = static_cast<std::size_t>(node_idx);
  rec.rollback_window_open = (rb_open == 1U);
  return true;
}

}  // namespace

Result<format::Bytes> encode_upgrade_snapshot(const PersistedUpgradeSnapshot& snapshot) {
  if (snapshot.archived_records.size() > kMaximumArchivedUpgradeRecords ||
      snapshot.feature_state.fenced_offline_targets.size() > kMaximumParticipants ||
      (snapshot.feature_state.committed_mask & kRetiredV21FeatureBits) != 0 ||
      (snapshot.feature_state.target_mask & kRetiredV21FeatureBits) != 0) {
    return Result<format::Bytes>::failure(Errc::persistence_failure, "invalid snapshot bounds");
  }
  format::Writer w;
  w.u64(snapshot.revision);
  w.u8(snapshot.active_record.has_value() ? 1U : 0U);
  if (snapshot.active_record.has_value()) write_upgrade_record(w, *snapshot.active_record);
  w.u16(static_cast<std::uint16_t>(snapshot.archived_records.size()));
  for (const auto& archived : snapshot.archived_records) write_upgrade_record(w, archived);
  w.u8(static_cast<std::uint8_t>(snapshot.feature_state.phase));
  w.u64(snapshot.feature_state.committed_mask);
  w.u64(snapshot.feature_state.target_mask);
  w.u64(snapshot.feature_state.activation_epoch == 0 ? 1ULL : snapshot.feature_state.activation_epoch);
  w.u32(snapshot.feature_state.pending_v20_erases);
  w.u16(static_cast<std::uint16_t>(snapshot.feature_state.fenced_offline_targets.size()));
  for (const auto& t : snapshot.feature_state.fenced_offline_targets) write_str(w, t);
  return Result<format::Bytes>::success(
      format::detail::encode_frame(kUpgradeRecordStoreMagic, kUpgradeRecordStoreSchemaVersion, w.bytes()));
}

Result<PersistedUpgradeSnapshot> decode_upgrade_snapshot(std::span<const format::Byte> bytes) {
  const auto frame = format::detail::decode_frame(
      bytes, kUpgradeRecordStoreMagic, {2, 0, 0}, kMaxUpgradeStorePayloadBytes);
  if (!frame) {
    return Result<PersistedUpgradeSnapshot>::failure(Errc::persistence_failure, "corrupt store frame");
  }
  PersistedUpgradeSnapshot out;
  format::detail::Reader r(frame.value().payload);
  std::uint8_t has_active = 0;
  if (!r.u64(out.revision) || !r.u8(has_active) || has_active > 1U) {
    return Result<PersistedUpgradeSnapshot>::failure(Errc::persistence_failure, "truncated header");
  }
  if (has_active == 1U) {
    UpgradeRecord active;
    if (!read_upgrade_record(r, active)) {
      return Result<PersistedUpgradeSnapshot>::failure(Errc::persistence_failure, "corrupt active record");
    }
    out.active_record = std::move(active);
  }
  std::uint16_t arch_count = 0;
  if (!r.u16(arch_count) || arch_count > kMaximumArchivedUpgradeRecords) {
    return Result<PersistedUpgradeSnapshot>::failure(Errc::persistence_failure, "bad archive count");
  }
  out.archived_records.reserve(arch_count);
  for (std::uint16_t i = 0; i != arch_count; ++i) {
    UpgradeRecord rec;
    if (!read_upgrade_record(r, rec)) {
      return Result<PersistedUpgradeSnapshot>::failure(Errc::persistence_failure, "corrupt archived record");
    }
    out.archived_records.push_back(std::move(rec));
  }
  std::uint8_t fphase = 0;
  std::uint16_t fenced_count = 0;
  if (!r.u8(fphase) || fphase > 3U || !r.u64(out.feature_state.committed_mask) ||
      !r.u64(out.feature_state.target_mask) || !r.u64(out.feature_state.activation_epoch) ||
      !r.u32(out.feature_state.pending_v20_erases) || !r.u16(fenced_count) ||
      fenced_count > kMaximumParticipants || out.feature_state.activation_epoch == 0 ||
      (out.feature_state.committed_mask & kRetiredV21FeatureBits) != 0 ||
      (out.feature_state.target_mask & kRetiredV21FeatureBits) != 0) {
    return Result<PersistedUpgradeSnapshot>::failure(Errc::persistence_failure, "corrupt feature state");
  }
  out.feature_state.phase = static_cast<FeatureActivationPhase>(fphase);
  out.feature_state.fenced_offline_targets.reserve(fenced_count);
  for (std::uint16_t i = 0; i != fenced_count; ++i) {
    std::string target;
    if (!read_str(r, target, kMaximumIdentityBytes) || !is_safe_package_identity(target)) {
      return Result<PersistedUpgradeSnapshot>::failure(Errc::persistence_failure, "corrupt fenced target");
    }
    out.feature_state.fenced_offline_targets.push_back(std::move(target));
  }
  if (r.remaining() != 0) {
    return Result<PersistedUpgradeSnapshot>::failure(Errc::persistence_failure, "trailing snapshot bytes");
  }
  return Result<PersistedUpgradeSnapshot>::success(std::move(out));
}

Result<std::unique_ptr<RaftUpgradeRecordStore>> RaftUpgradeRecordStore::open(
    const std::filesystem::path& state_dir, platform::ports::RaftLogPort* raft_port,
    RaftRecordStoreConfig config) {
  platform::wal::CheckpointOptions opts;
  opts.lock_filename = "upgrade_store.lock";
  opts.checkpoint_filename = "upgrade_store.ckpt";
  opts.sync_mode = config.sync_mode;
  opts.max_checkpoint_bytes = kMaxUpgradeStorePayloadBytes;

  auto ckpt = platform::wal::CheckpointStore::open(state_dir, std::move(opts));
  if (!ckpt) {
    return Result<std::unique_ptr<RaftUpgradeRecordStore>>::failure(
        Errc::persistence_failure, "failed to open durable upgrade store");
  }
  PersistedUpgradeSnapshot initial;
  const auto loaded = ckpt.value()->load();
  if (!loaded) {
    return Result<std::unique_ptr<RaftUpgradeRecordStore>>::failure(
        Errc::persistence_failure, "failed to read upgrade store checkpoint");
  }
  if (loaded.value().has_value()) {
    const auto& raw = loaded.value()->payload;
    auto decoded = decode_upgrade_snapshot(
        {reinterpret_cast<const format::Byte*>(raw.data()), raw.size()});
    if (!decoded) {
      return Result<std::unique_ptr<RaftUpgradeRecordStore>>::failure(
          decoded.error().code, decoded.error().detail);
    }
    initial = std::move(decoded.value());
  }
  return Result<std::unique_ptr<RaftUpgradeRecordStore>>::success(
      std::unique_ptr<RaftUpgradeRecordStore>(new RaftUpgradeRecordStore(
          std::move(ckpt.value()), raft_port, std::move(config), std::move(initial))));
}

RaftUpgradeRecordStore::RaftUpgradeRecordStore(
    platform::ports::RaftLogPort* raft_port, RaftRecordStoreConfig config)
    : raft_port_(raft_port), config_(std::move(config)) {}

RaftUpgradeRecordStore::RaftUpgradeRecordStore(
    std::unique_ptr<platform::wal::CheckpointStore> checkpoint,
    platform::ports::RaftLogPort* raft_port, RaftRecordStoreConfig config,
    PersistedUpgradeSnapshot initial)
    : checkpoint_(std::move(checkpoint)),
      raft_port_(raft_port),
      config_(std::move(config)),
      snapshot_(std::move(initial)),
      next_request_seq_(snapshot_.revision + 1U) {}

bool RaftUpgradeRecordStore::commit_snapshot_locked(const PersistedUpgradeSnapshot& next_snapshot) {
  const auto encoded = encode_upgrade_snapshot(next_snapshot);
  if (!encoded) return false;
  if (raft_port_ != nullptr) {
    const auto committed = raft_port_->propose({
        .scope = config_.authority_scope,
        .client_uuid = config_.client_uuid,
        .session_epoch = config_.session_epoch == 0 ? 1ULL : config_.session_epoch,
        .request_sequence = next_request_seq_++,
        .opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::update_cluster),
        .required_features = 0ULL,
        .body = encoded.value(),
    });
    if (!committed) return false;
    ++raft_commits_;
  }
  if (checkpoint_ != nullptr) {
    const std::span<const std::byte> byte_span(
        reinterpret_cast<const std::byte*>(encoded.value().data()), encoded.value().size());
    if (!checkpoint_->store(next_snapshot.revision, config_.authority_scope.authority_epoch, byte_span)) {
      return false;
    }
  }
  snapshot_ = next_snapshot;
  return true;
}

Result<std::optional<UpgradeRecord>> RaftUpgradeRecordStore::load() {
  std::lock_guard<std::mutex> lock(mutex_);
  return Result<std::optional<UpgradeRecord>>::success(snapshot_.active_record);
}

bool RaftUpgradeRecordStore::store(const UpgradeRecord& record) {
  std::lock_guard<std::mutex> lock(mutex_);
  PersistedUpgradeSnapshot next = snapshot_;
  next.revision = snapshot_.revision + 1U;
  if (next.active_record.has_value() && next.active_record->phase == Phase::complete &&
      next.active_record->plan.id != record.plan.id) {
    if (next.archived_records.size() >= kMaximumArchivedUpgradeRecords) {
      next.archived_records.erase(next.archived_records.begin());
    }
    next.archived_records.push_back(std::move(*next.active_record));
  }
  next.active_record = record;
  return commit_snapshot_locked(next);
}

Result<std::size_t> RaftUpgradeRecordStore::archive_completed() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!snapshot_.active_record.has_value()) {
    return Result<std::size_t>::failure(Errc::no_operation, "no active upgrade record to archive");
  }
  if (snapshot_.active_record->phase != Phase::complete) {
    return Result<std::size_t>::failure(Errc::operation_in_progress,
                                        "only Phase::complete upgrade records may be archived");
  }
  PersistedUpgradeSnapshot next = snapshot_;
  next.revision = snapshot_.revision + 1U;
  if (next.archived_records.size() >= kMaximumArchivedUpgradeRecords) {
    next.archived_records.erase(next.archived_records.begin());
  }
  next.archived_records.push_back(std::move(*next.active_record));
  next.active_record.reset();
  if (!commit_snapshot_locked(next)) {
    return Result<std::size_t>::failure(Errc::persistence_failure, "failed to persist archive");
  }
  return Result<std::size_t>::success(snapshot_.archived_records.size());
}

std::vector<UpgradeRecord> RaftUpgradeRecordStore::archived_records() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return snapshot_.archived_records;
}

FeatureActivationState RaftUpgradeRecordStore::feature_state() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return snapshot_.feature_state;
}

Result<FeatureActivationState> RaftUpgradeRecordStore::store_feature_state(
    const FeatureActivationState& state) {
  std::lock_guard<std::mutex> lock(mutex_);
  if ((snapshot_.feature_state.committed_mask & state.committed_mask) !=
      snapshot_.feature_state.committed_mask) {
    return Result<FeatureActivationState>::failure(
        Errc::rollback_blocked, "persisted feature mask cannot clear committed bits");
  }
  PersistedUpgradeSnapshot next = snapshot_;
  next.revision = snapshot_.revision + 1U;
  next.feature_state = state;
  if (!commit_snapshot_locked(next)) {
    return Result<FeatureActivationState>::failure(Errc::persistence_failure,
                                                   "failed to persist feature state");
  }
  return Result<FeatureActivationState>::success(snapshot_.feature_state);
}

std::uint64_t RaftUpgradeRecordStore::revision() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return snapshot_.revision;
}

std::uint64_t RaftUpgradeRecordStore::raft_commits() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return raft_commits_;
}

}  // namespace harnessfs::upgrade
