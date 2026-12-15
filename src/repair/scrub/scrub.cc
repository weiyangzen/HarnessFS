#include <harnessfs/repair/scrub/scrub.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <mutex>
#include <utility>

namespace harnessfs::repair::scrub {
namespace {

DamageKind damage_kind(verify::CandidateRejectReason reason) noexcept {
  switch (reason) {
    case verify::CandidateRejectReason::missing:
      return DamageKind::missing;
    case verify::CandidateRejectReason::checksum_mismatch:
      return DamageKind::corrupt_checksum;
    case verify::CandidateRejectReason::none:
      break;
    case verify::CandidateRejectReason::invalid_receipt:
    case verify::CandidateRejectReason::identity_mismatch:
    case verify::CandidateRejectReason::layout_mismatch:
    case verify::CandidateRejectReason::geometry_mismatch:
    case verify::CandidateRejectReason::shard_index_mismatch:
    case verify::CandidateRejectReason::target_mismatch:
    case verify::CandidateRejectReason::length_mismatch:
      return DamageKind::unverified_source;
  }
  return DamageKind::unverified_source;
}

NonRepairableReason non_repairable_reason(
    verify::VerificationErrc error) noexcept {
  switch (error) {
    case verify::VerificationErrc::none:
      return NonRepairableReason::none;
    case verify::VerificationErrc::insufficient_verified_sources:
      return NonRepairableReason::insufficient_verified_shards;
    case verify::VerificationErrc::reconstruction_failed:
      return NonRepairableReason::reconstruction_failed;
    case verify::VerificationErrc::content_root_mismatch:
      return NonRepairableReason::content_root_mismatch;
    case verify::VerificationErrc::repaired_shard_checksum_mismatch:
      return NonRepairableReason::reconstructed_shard_checksum_mismatch;
    case verify::VerificationErrc::invalid_expectation:
    case verify::VerificationErrc::candidate_count_mismatch:
    case verify::VerificationErrc::invalid_repair_shard:
      return NonRepairableReason::invalid_record_contract;
  }
  return NonRepairableReason::invalid_record_contract;
}

RepairDecision decision_for(const FrozenRecord& record,
                            std::uint8_t damaged_shard,
                            const platform::ports::ErasureCodecPort& codec) {
  auto selected = verify::select_repair_sources(
      record.expected, record.candidates, damaged_shard, codec);
  RepairDecision decision;
  decision.record = record.expected.record;
  decision.shard_index = damaged_shard;
  decision.non_repairable = non_repairable_reason(selected.error);
  if (selected) {
    decision.sources = std::move(selected.sources);
    decision.repaired_payload = std::move(selected.repaired_payload);
    decision.source_checksums_verified = selected.source_checksums_verified;
    decision.content_root_verified = selected.content_root_verified;
  }
  return decision;
}

inline constexpr std::uint32_t kWalRecordScrubCheckpoint = 1;
inline constexpr std::uint64_t kScrubWalCompactionBytes = 64ULL * 1024ULL;
inline constexpr std::size_t kScrubRecordBytes = 8 + 4 + (5 * 8) + 32;
inline constexpr std::array<std::byte, 8> kScrubMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'S'}, std::byte{'S'},
    std::byte{'C'}, std::byte{'R'}, std::byte{'0'}, std::byte{'1'}};

std::array<std::byte, kScrubRecordBytes> encode_checkpoint(
    const ScrubCheckpoint& checkpoint) noexcept {
  std::array<std::byte, kScrubRecordBytes> out{};
  auto span = std::span<std::byte>(out);
  std::copy(kScrubMagic.begin(), kScrubMagic.end(), span.begin());
  platform::wal::encode_le32(span, 8, 1);
  platform::wal::encode_le64(span, 12, checkpoint.catalog_epoch);
  platform::wal::encode_le64(span, 20, checkpoint.catalog_size);
  platform::wal::encode_le64(span, 28, checkpoint.cursor);
  platform::wal::encode_le64(span, 36, checkpoint.next_due);
  platform::wal::encode_le64(span, 44, checkpoint.sequence);
  const auto digest = platform::crypto::blake3_256(span.first(52));
  for (std::size_t i = 0; i != digest.size(); ++i) {
    out[52 + i] = static_cast<std::byte>(digest[i]);
  }
  return out;
}

bool valid_checkpoint(const ScrubCheckpoint& ckpt) noexcept {
  return ckpt.catalog_epoch != 0 && ckpt.sequence != 0 &&
         (ckpt.catalog_size == 0 ? ckpt.cursor == 0
                                 : ckpt.cursor < ckpt.catalog_size);
}

std::optional<ScrubCheckpoint> decode_checkpoint(
    std::span<const std::byte> in) noexcept {
  if (in.size() != kScrubRecordBytes ||
      !std::equal(kScrubMagic.begin(), kScrubMagic.end(), in.begin()) ||
      platform::wal::decode_le32(in, 8) != 1) {
    return std::nullopt;
  }
  const auto expected = platform::crypto::blake3_256(in.first(52));
  for (std::size_t i = 0; i != expected.size(); ++i) {
    if (std::to_integer<platform::crypto::Byte>(in[52 + i]) != expected[i]) {
      return std::nullopt;
    }
  }
  ScrubCheckpoint ckpt;
  ckpt.catalog_epoch = platform::wal::decode_le64(in, 12);
  ckpt.catalog_size = platform::wal::decode_le64(in, 20);
  ckpt.cursor = platform::wal::decode_le64(in, 28);
  ckpt.next_due = platform::wal::decode_le64(in, 36);
  ckpt.sequence = platform::wal::decode_le64(in, 44);
  if (!valid_checkpoint(ckpt)) {
    return std::nullopt;
  }
  return ckpt;
}

}  // namespace

struct MemoryScrubCursorStore::Impl {
  std::mutex mutex;
  std::optional<ScrubCheckpoint> latest;
};

MemoryScrubCursorStore::MemoryScrubCursorStore()
    : impl_(std::make_unique<Impl>()) {}
MemoryScrubCursorStore::~MemoryScrubCursorStore() = default;
MemoryScrubCursorStore::MemoryScrubCursorStore(
    MemoryScrubCursorStore&&) noexcept = default;
MemoryScrubCursorStore& MemoryScrubCursorStore::operator=(
    MemoryScrubCursorStore&&) noexcept = default;

Result<std::optional<ScrubCheckpoint>> MemoryScrubCursorStore::load() {
  std::lock_guard lock(impl_->mutex);
  return Result<std::optional<ScrubCheckpoint>>::success(impl_->latest);
}

Result<bool> MemoryScrubCursorStore::store(const ScrubCheckpoint& checkpoint) {
  std::lock_guard lock(impl_->mutex);
  impl_->latest = checkpoint;
  return Result<bool>::success(true);
}

struct WalScrubCursorStore::Impl {
  std::mutex mutex;
  std::unique_ptr<platform::wal::WalLog> wal;
  std::unique_ptr<platform::wal::CheckpointStore> checkpoint;
  std::optional<ScrubCheckpoint> latest;
  std::uint64_t checkpoint_epoch{1};
};

WalScrubCursorStore::WalScrubCursorStore(
    std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}
WalScrubCursorStore::~WalScrubCursorStore() = default;
WalScrubCursorStore::WalScrubCursorStore(WalScrubCursorStore&&) noexcept =
    default;
WalScrubCursorStore& WalScrubCursorStore::operator=(
    WalScrubCursorStore&&) noexcept = default;

Result<std::unique_ptr<WalScrubCursorStore>> WalScrubCursorStore::open(
    std::filesystem::path directory) {
  if (directory.empty()) {
    return Result<std::unique_ptr<WalScrubCursorStore>>::failure(
        ScrubErrc::journal_failure);
  }
  platform::wal::WalOptions wal_opts;
  wal_opts.lock_filename = "scrub.lock";
  wal_opts.wal_filename = "scrub.wal";
  wal_opts.recovery_policy =
      platform::wal::RecoveryPolicy::salvage_corrupt_tail;
  wal_opts.sweep_orphans_on_open = true;
  wal_opts.group_commit.mode = platform::wal::CoalesceMode::immediate;
  auto wal_res = platform::wal::WalLog::open(directory, wal_opts);
  if (!wal_res) {
    return Result<std::unique_ptr<WalScrubCursorStore>>::failure(
        ScrubErrc::journal_failure);
  }
  platform::wal::CheckpointOptions ckpt_opts;
  ckpt_opts.checkpoint_filename = "scrub.ckpt";
  ckpt_opts.acquire_lock = false;
  ckpt_opts.sweep_orphans_on_open = false;
  auto ckpt_res = platform::wal::CheckpointStore::open(directory, ckpt_opts);
  if (!ckpt_res) {
    return Result<std::unique_ptr<WalScrubCursorStore>>::failure(
        ScrubErrc::journal_failure);
  }

  auto impl = std::make_unique<Impl>();
  impl->wal = std::move(wal_res).value();
  impl->checkpoint = std::move(ckpt_res).value();

  auto loaded_ckpt = impl->checkpoint->load();
  if (!loaded_ckpt) {
    return Result<std::unique_ptr<WalScrubCursorStore>>::failure(
        ScrubErrc::journal_failure);
  }
  const bool has_ckpt = loaded_ckpt.value().has_value();
  const std::uint64_t checkpoint_lsn =
      has_ckpt ? loaded_ckpt.value()->lsn : 0;
  if (has_ckpt) {
    auto dec = decode_checkpoint(loaded_ckpt.value()->payload);
    if (!dec) {
      return Result<std::unique_ptr<WalScrubCursorStore>>::failure(
          ScrubErrc::journal_failure);
    }
    impl->latest = *dec;
    impl->checkpoint_epoch = loaded_ckpt.value()->epoch + 1;
  }

  const auto replay_st = impl->wal->replay(
      [&](const platform::wal::WalRecordView& rec) -> platform::wal::Status {
        if (has_ckpt && rec.lsn <= checkpoint_lsn) {
          return platform::wal::Status::success();
        }
        if (rec.record_type != kWalRecordScrubCheckpoint) {
          return platform::wal::Status::failure(
              platform::wal::WalErrc::corrupt_wal);
        }
        auto dec = decode_checkpoint(rec.payload);
        if (!dec || (impl->latest &&
                     (dec->sequence <= impl->latest->sequence ||
                      dec->catalog_epoch < impl->latest->catalog_epoch))) {
          return platform::wal::Status::failure(
              platform::wal::WalErrc::corrupt_wal);
        }
        impl->latest = *dec;
        return platform::wal::Status::success();
      });
  if (!replay_st) {
    return Result<std::unique_ptr<WalScrubCursorStore>>::failure(
        ScrubErrc::journal_failure);
  }
  if (has_ckpt && impl->wal->last_lsn() < checkpoint_lsn) {
    if (!impl->wal->reset_for_checkpoint(checkpoint_lsn)) {
      return Result<std::unique_ptr<WalScrubCursorStore>>::failure(
          ScrubErrc::journal_failure);
    }
  }
  return Result<std::unique_ptr<WalScrubCursorStore>>::success(
      std::unique_ptr<WalScrubCursorStore>(
          new WalScrubCursorStore(std::move(impl))));
}

Result<std::optional<ScrubCheckpoint>> WalScrubCursorStore::load() {
  std::lock_guard lock(impl_->mutex);
  return Result<std::optional<ScrubCheckpoint>>::success(impl_->latest);
}

Result<bool> WalScrubCursorStore::store(const ScrubCheckpoint& checkpoint) {
  std::lock_guard lock(impl_->mutex);
  if (!valid_checkpoint(checkpoint) ||
      (impl_->latest &&
       (checkpoint.sequence <= impl_->latest->sequence ||
        checkpoint.catalog_epoch < impl_->latest->catalog_epoch))) {
    return Result<bool>::failure(ScrubErrc::journal_failure);
  }
  const auto encoded = encode_checkpoint(checkpoint);
  if (!impl_->wal->append(kWalRecordScrubCheckpoint, encoded)) {
    return Result<bool>::failure(ScrubErrc::journal_failure);
  }
  impl_->latest = checkpoint;
  if (impl_->wal->file_size() > kScrubWalCompactionBytes) {
    if (!impl_->checkpoint->store(impl_->wal->last_lsn(),
                                  impl_->checkpoint_epoch, encoded)) {
      return Result<bool>::failure(ScrubErrc::journal_failure);
    }
    ++impl_->checkpoint_epoch;
    if (!impl_->wal->reset_for_checkpoint(impl_->wal->last_lsn())) {
      return Result<bool>::failure(ScrubErrc::journal_failure);
    }
  }
  return Result<bool>::success(true);
}

struct ScrubEngine::Impl {
  Impl(ScrubLimits configured_limits,
       const platform::ports::ErasureCodecPort& configured_codec,
       ScrubCursorStore* configured_store)
      : limits(configured_limits),
        codec(&configured_codec),
        store(configured_store),
        next_due(configured_limits.first_scheduled_tick) {}

  ScrubLimits limits;
  const platform::ports::ErasureCodecPort* codec;
  ScrubCursorStore* store;
  mutable std::mutex mutex;
  std::uint64_t catalog_epoch{};
  std::size_t catalog_size{};
  std::size_t cursor{};
  std::uint64_t next_due{};
  std::uint64_t sequence{};

  Result<ScrubReport> run(const FrozenCatalog& catalog, Invocation invocation,
                          std::uint64_t now_tick) {
    std::lock_guard lock(mutex);
    if (invocation == Invocation::scheduled && now_tick < next_due) {
      return Result<ScrubReport>::failure(ScrubErrc::not_due);
    }
    if (catalog.catalog_epoch == 0 ||
        catalog.records.size() > limits.maximum_catalog_records ||
        (catalog_epoch != 0 && catalog.catalog_epoch < catalog_epoch) ||
        (catalog_epoch == catalog.catalog_epoch &&
         catalog.records.size() != catalog_size)) {
      return Result<ScrubReport>::failure(ScrubErrc::invalid_snapshot);
    }
    if (sequence == std::numeric_limits<std::uint64_t>::max()) {
      return Result<ScrubReport>::failure(ScrubErrc::counter_exhausted);
    }
    std::uint64_t resulting_due = next_due;
    if (invocation == Invocation::scheduled) {
      if (now_tick > std::numeric_limits<std::uint64_t>::max() -
                         limits.schedule_interval_ticks) {
        return Result<ScrubReport>::failure(ScrubErrc::counter_exhausted);
      }
      resulting_due = now_tick + limits.schedule_interval_ticks;
    }

    const bool new_catalog = catalog.catalog_epoch != catalog_epoch;
    const std::size_t start = new_catalog ? 0 : cursor;
    ScrubReport report;
    report.invocation = invocation;
    report.catalog_epoch = catalog.catalog_epoch;
    report.start_cursor = start;
    report.next_cursor = start;
    report.next_scheduled_tick = resulting_due;
    if (catalog.records.empty()) {
      report.start_cursor = 0;
      report.next_cursor = 0;
      report.cycle_complete = true;
      const auto next_seq = sequence + 1;
      if (store != nullptr) {
        const auto st = store->store(
            {catalog.catalog_epoch, 0, 0, resulting_due, next_seq});
        if (!st) return Result<ScrubReport>::failure(st.error().code);
      }
      catalog_epoch = catalog.catalog_epoch;
      catalog_size = 0;
      cursor = 0;
      next_due = resulting_due;
      sequence = next_seq;
      return Result<ScrubReport>::success(std::move(report));
    }
    if (start >= catalog.records.size()) {
      return Result<ScrubReport>::failure(ScrubErrc::invalid_snapshot);
    }

    const std::size_t remaining = catalog.records.size() - start;
    const std::size_t record_budget =
        std::min(limits.maximum_records_per_run, remaining);
    for (std::size_t offset = 0; offset != record_budget; ++offset) {
      const std::size_t record_index = start + offset;
      const auto& record = catalog.records[record_index];
      if (verify::validate_expectation(record.expected) !=
              verify::VerificationErrc::none ||
          record.candidates.size() != record.expected.shards.size()) {
        return Result<ScrubReport>::failure(ScrubErrc::invalid_snapshot,
                                            record_index);
      }
      const auto width = record.expected.shards.size();
      if (report.records_examined != 0 &&
          width > limits.maximum_shards_per_run - report.shards_examined) {
        break;
      }
      // create() requires enough budget for the maximum codec width, so the
      // first selected record can never be stranded here.
      if (width > limits.maximum_shards_per_run) {
        return Result<ScrubReport>::failure(ScrubErrc::invalid_config,
                                            record_index);
      }

      auto verified = verify::verify_record(record.expected,
                                            record.candidates, *codec);
      bool physical_damage = false;
      for (const auto& assessment : verified.candidates) {
        if (assessment.verified()) continue;
        physical_damage = true;
        report.damage.push_back(
            {record.expected.record, assessment.shard_index,
             damage_kind(assessment.reason), assessment.reason});
        report.repairs.push_back(
            decision_for(record, assessment.shard_index, *codec));
      }
      if (!physical_damage && !verified) {
        report.damage.push_back(
            {record.expected.record, kRecordLevelDamage,
             DamageKind::content_root_mismatch,
             verify::CandidateRejectReason::none});
        report.repairs.push_back(
            {record.expected.record, kRecordLevelDamage, {}, {},
             non_repairable_reason(verified.error), false, false});
      }
      if (!physical_damage && verified) ++report.clean_records;
      ++report.records_examined;
      report.shards_examined += width;
    }

    if (report.records_examined == 0) {
      return Result<ScrubReport>::failure(ScrubErrc::invalid_config, start);
    }
    const auto end = start + report.records_examined;
    report.cycle_complete = end == catalog.records.size();
    report.next_cursor = report.cycle_complete ? 0 : end;
    const auto next_seq = sequence + 1;
    if (store != nullptr) {
      const auto st = store->store(
          {catalog.catalog_epoch, catalog.records.size(), report.next_cursor,
           resulting_due, next_seq});
      if (!st) return Result<ScrubReport>::failure(st.error().code);
    }
    catalog_epoch = catalog.catalog_epoch;
    catalog_size = catalog.records.size();
    cursor = report.next_cursor;
    next_due = resulting_due;
    sequence = next_seq;
    return Result<ScrubReport>::success(std::move(report));
  }
};

ScrubEngine::ScrubEngine() noexcept = default;
ScrubEngine::~ScrubEngine() = default;
ScrubEngine::ScrubEngine(ScrubEngine&&) noexcept = default;
ScrubEngine& ScrubEngine::operator=(ScrubEngine&&) noexcept = default;

ScrubEngine::ScrubEngine(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<ScrubEngine> ScrubEngine::create(
    ScrubLimits limits, const platform::ports::ErasureCodecPort& codec,
    ScrubCursorStore* store) {
  if (limits.maximum_records_per_run == 0 ||
      limits.maximum_shards_per_run < verify::kMaximumShards ||
      limits.maximum_catalog_records == 0 ||
      limits.schedule_interval_ticks == 0) {
    return Result<ScrubEngine>::failure(ScrubErrc::invalid_config);
  }
  auto impl = std::make_unique<Impl>(limits, codec, store);
  if (store != nullptr) {
    auto loaded = store->load();
    if (!loaded) {
      return Result<ScrubEngine>::failure(loaded.error().code);
    }
    if (loaded.value()) {
      const auto& ckpt = *loaded.value();
      if (ckpt.catalog_size > limits.maximum_catalog_records) {
        return Result<ScrubEngine>::failure(ScrubErrc::journal_failure);
      }
      impl->catalog_epoch = ckpt.catalog_epoch;
      impl->catalog_size = static_cast<std::size_t>(ckpt.catalog_size);
      impl->cursor = static_cast<std::size_t>(ckpt.cursor);
      impl->next_due = ckpt.next_due;
      impl->sequence = ckpt.sequence;
    }
  }
  return Result<ScrubEngine>::success(ScrubEngine(std::move(impl)));
}

Result<ScrubReport> ScrubEngine::run_scheduled(
    const FrozenCatalog& catalog, std::uint64_t now_tick) {
  if (!impl_) return Result<ScrubReport>::failure(ScrubErrc::invalid_config);
  return impl_->run(catalog, Invocation::scheduled, now_tick);
}

Result<ScrubReport> ScrubEngine::run_operator(
    const FrozenCatalog& catalog) {
  if (!impl_) return Result<ScrubReport>::failure(ScrubErrc::invalid_config);
  return impl_->run(catalog, Invocation::operator_requested, 0);
}

std::size_t ScrubEngine::cursor() const noexcept {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->cursor;
}

std::uint64_t ScrubEngine::catalog_epoch() const noexcept {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->catalog_epoch;
}

std::uint64_t ScrubEngine::next_scheduled_tick() const noexcept {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->next_due;
}

}  // namespace harnessfs::repair::scrub
