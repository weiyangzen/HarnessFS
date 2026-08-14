#include <harnessfs/repair/scrub/scrub.hpp>

#include <harnessfs/codec/codec.hpp>

#include <algorithm>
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
                            std::uint8_t damaged_shard) {
  auto selected = verify::select_repair_sources(
      record.expected, record.candidates, damaged_shard);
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

}  // namespace

struct ScrubEngine::Impl {
  explicit Impl(ScrubLimits configured_limits)
      : limits(configured_limits),
        next_due(configured_limits.first_scheduled_tick) {}

  ScrubLimits limits;
  mutable std::mutex mutex;
  std::uint64_t catalog_epoch{};
  std::size_t catalog_size{};
  std::size_t cursor{};
  std::uint64_t next_due{};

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
      catalog_epoch = catalog.catalog_epoch;
      catalog_size = 0;
      cursor = 0;
      next_due = resulting_due;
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
                                            record.candidates);
      bool physical_damage = false;
      for (const auto& assessment : verified.candidates) {
        if (assessment.verified()) continue;
        physical_damage = true;
        report.damage.push_back(
            {record.expected.record, assessment.shard_index,
             damage_kind(assessment.reason), assessment.reason});
        report.repairs.push_back(
            decision_for(record, assessment.shard_index));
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
    catalog_epoch = catalog.catalog_epoch;
    catalog_size = catalog.records.size();
    cursor = report.next_cursor;
    next_due = resulting_due;
    return Result<ScrubReport>::success(std::move(report));
  }
};

ScrubEngine::ScrubEngine() noexcept = default;
ScrubEngine::~ScrubEngine() = default;
ScrubEngine::ScrubEngine(ScrubEngine&&) noexcept = default;
ScrubEngine& ScrubEngine::operator=(ScrubEngine&&) noexcept = default;

ScrubEngine::ScrubEngine(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<ScrubEngine> ScrubEngine::create(ScrubLimits limits) {
  if (limits.maximum_records_per_run == 0 ||
      limits.maximum_shards_per_run < codec::kMaximumShards ||
      limits.maximum_catalog_records == 0 ||
      limits.schedule_interval_ticks == 0) {
    return Result<ScrubEngine>::failure(ScrubErrc::invalid_config);
  }
  return Result<ScrubEngine>::success(
      ScrubEngine(std::make_unique<Impl>(limits)));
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

std::uint64_t ScrubEngine::next_scheduled_tick() const noexcept {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->next_due;
}

}  // namespace harnessfs::repair::scrub
