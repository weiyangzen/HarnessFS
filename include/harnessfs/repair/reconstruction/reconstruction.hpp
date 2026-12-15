#pragma once

#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/repair/verify/verify.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::repair::reconstruction {

using OperationId = std::uint64_t;
using Digest256 = verify::Digest256;
using DurableReceipt = verify::DurableReceipt;
using Uuid = verify::Uuid;

struct RepairTarget {
  Uuid storage_node_uuid{};
  Uuid device_uuid{};
  std::uint64_t layout_epoch{};
  bool eligible{};

  friend constexpr bool operator==(const RepairTarget&, const RepairTarget&) =
      default;
};

// The operation identifier is stable across daemon and leader lifetimes. The
// frozen expectation and target form its immutable identity; candidates may be
// refreshed after a retry but are never trusted without checksum verification.
struct RepairTask {
  OperationId operation_id{};
  verify::RecordExpectation expected;
  std::vector<std::optional<verify::Candidate>> candidates;
  std::uint8_t repair_shard{};
  RepairTarget target;
};

enum class StopCause : std::uint8_t {
  none = 0,
  invalid_task_contract,
  invalid_record_contract,
  candidate_count_mismatch,
  invalid_repair_shard,
  insufficient_verified_sources,
  reconstruction_failed,
  content_root_mismatch,
  reconstructed_shard_checksum_mismatch,
  ineligible_failure_domain,
  sealed_receipt_mismatch,
};

[[nodiscard]] constexpr std::string_view to_string(StopCause cause) noexcept {
  switch (cause) {
    case StopCause::none: return "none";
    case StopCause::invalid_task_contract: return "invalid_task_contract";
    case StopCause::invalid_record_contract: return "invalid_record_contract";
    case StopCause::candidate_count_mismatch:
      return "candidate_count_mismatch";
    case StopCause::invalid_repair_shard: return "invalid_repair_shard";
    case StopCause::insufficient_verified_sources:
      return "insufficient_verified_sources";
    case StopCause::reconstruction_failed: return "reconstruction_failed";
    case StopCause::content_root_mismatch: return "content_root_mismatch";
    case StopCause::reconstructed_shard_checksum_mismatch:
      return "reconstructed_shard_checksum_mismatch";
    case StopCause::ineligible_failure_domain:
      return "ineligible_failure_domain";
    case StopCause::sealed_receipt_mismatch:
      return "sealed_receipt_mismatch";
  }
  return "unknown";
}

enum class Phase : std::uint8_t {
  pending = 1,
  reconstructed,
  sealed,
  committed,
  stopped,
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_task,
  insufficient_grant,
  journal_failure,
  storage_unavailable,
  locator_unavailable,
  operation_conflict,
  corrupt_progress,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_task: return "invalid_task";
    case Errc::insufficient_grant: return "insufficient_grant";
    case Errc::journal_failure: return "journal_failure";
    case Errc::storage_unavailable: return "storage_unavailable";
    case Errc::locator_unavailable: return "locator_unavailable";
    case Errc::operation_conflict: return "operation_conflict";
    case Errc::corrupt_progress: return "corrupt_progress";
  }
  return "unknown";
}

struct Status {
  Errc code{Errc::none};

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return code == Errc::none;
  }
  [[nodiscard]] static constexpr Status success() noexcept { return {}; }
  [[nodiscard]] static constexpr Status failure(Errc code) noexcept {
    return {code};
  }
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc code) {
    Result result;
    result.error_ = code;
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] Errc error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Errc error_{Errc::none};
};

struct ResourceCost {
  std::uint64_t bytes{};
  std::uint64_t read_bytes{};
  std::uint64_t write_bytes{};
  std::uint32_t read_ios{};
  std::uint32_t write_ios{};
  std::uint32_t concurrency{};
  std::uint64_t inflight_bytes{};

  friend constexpr bool operator==(const ResourceCost&,
                                   const ResourceCost&) = default;
};

struct ResourceGrant {
  std::uint64_t bytes{};
  std::uint32_t read_ios{};
  std::uint32_t write_ios{};
  std::uint32_t concurrency{};
  std::uint64_t inflight_bytes{};
  std::uint64_t urgent_reserve_bytes{};
};

struct Progress {
  OperationId operation_id{};
  Digest256 task_fingerprint{};
  Phase phase{Phase::pending};
  StopCause stop_cause{StopCause::none};
  std::vector<verify::VerifiedSource> sources;
  verify::Bytes repaired_payload;
  DurableReceipt sealed_receipt{};

  friend bool operator==(const Progress&, const Progress&) = default;
};

// This checkpoint is charged before a mutating executor step. A crash can
// therefore under-use a window but can never reset rate or reserve accounting.
struct BudgetCheckpoint {
  Digest256 limits_fingerprint{};
  std::uint64_t window_id{};
  std::uint64_t bytes_used{};
  std::uint64_t read_ios_used{};
  std::uint64_t write_ios_used{};
  std::uint64_t reserve_bytes_used{};
  OperationId last_operation_id{};
  std::uint64_t sequence{};

  friend constexpr bool operator==(const BudgetCheckpoint&,
                                   const BudgetCheckpoint&) = default;
};

// Implementations must make each store durable before returning success.
// FileJournal uses hfs_wal (WalLog + CheckpointStore) durable transactions.
class Journal {
 public:
  virtual ~Journal() = default;
  [[nodiscard]] virtual Result<std::optional<Progress>> load_progress(
      OperationId operation_id) = 0;
  [[nodiscard]] virtual Status store_progress(const Progress& progress) = 0;
  [[nodiscard]] virtual Result<std::optional<BudgetCheckpoint>> load_budget() =
      0;
  [[nodiscard]] virtual Status store_budget(
      const BudgetCheckpoint& checkpoint) = 0;
};

class MemoryJournal final : public Journal {
 public:
  MemoryJournal();
  ~MemoryJournal() override;
  MemoryJournal(MemoryJournal&&) noexcept;
  MemoryJournal& operator=(MemoryJournal&&) noexcept;
  MemoryJournal(const MemoryJournal&) = delete;
  MemoryJournal& operator=(const MemoryJournal&) = delete;

  [[nodiscard]] Result<std::optional<Progress>> load_progress(
      OperationId operation_id) override;
  [[nodiscard]] Status store_progress(const Progress& progress) override;
  [[nodiscard]] Result<std::optional<BudgetCheckpoint>> load_budget() override;
  [[nodiscard]] Status store_budget(
      const BudgetCheckpoint& checkpoint) override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class FileJournal final : public Journal {
 public:
  ~FileJournal() override;
  FileJournal(FileJournal&&) noexcept;
  FileJournal& operator=(FileJournal&&) noexcept;
  FileJournal(const FileJournal&) = delete;
  FileJournal& operator=(const FileJournal&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<FileJournal>> open(
      std::filesystem::path directory);
  [[nodiscard]] Result<std::optional<Progress>> load_progress(
      OperationId operation_id) override;
  [[nodiscard]] Status store_progress(const Progress& progress) override;
  [[nodiscard]] Result<std::optional<BudgetCheckpoint>> load_budget() override;
  [[nodiscard]] Status store_budget(
      const BudgetCheckpoint& checkpoint) override;

 private:
  struct Impl;
  explicit FileJournal(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

// seal_repair is idempotent for operation_id: retrying after an unknown result
// returns the same receipt and must not append a second physical record.
class ShardStore {
 public:
  virtual ~ShardStore() = default;
  [[nodiscard]] virtual Result<DurableReceipt> seal_repair(
      OperationId operation_id, const verify::RecordExpectation& expected,
      std::uint8_t repair_shard, const RepairTarget& target,
      std::span<const verify::Byte> payload) = 0;
};

// commit_repair is likewise idempotent and rejects an operation identifier
// previously bound to different receipt bytes.
class LocatorCommitter {
 public:
  virtual ~LocatorCommitter() = default;
  [[nodiscard]] virtual Status commit_repair(
      OperationId operation_id, const verify::RecordId& record,
      std::uint64_t replaced_layout_epoch,
      const DurableReceipt& receipt) = 0;
};

enum class Outcome : std::uint8_t {
  progressed = 1,
  completed,
  already_complete,
  stopped,
  already_stopped,
};

struct AdvanceResult {
  Outcome outcome{Outcome::progressed};
  Phase phase{Phase::pending};
  StopCause stop_cause{StopCause::none};
  ResourceCost charged{};
};

class Executor {
 public:
  Executor(Journal& journal, ShardStore& shard_store,
           LocatorCommitter& locator,
           const platform::ports::ErasureCodecPort& codec,
           const platform::ports::ManifestReader* manifest = nullptr) noexcept;

  [[nodiscard]] const platform::ports::ErasureCodecPort& codec() const noexcept {
    return *codec_;
  }
  [[nodiscard]] Result<Phase> phase_of(const RepairTask& task);
  [[nodiscard]] Result<ResourceCost> next_cost(const RepairTask& task);
  // Performs at most one durable phase transition. Semantic impossibility is
  // checkpointed as stopped; transient service errors remain retryable.
  [[nodiscard]] Result<AdvanceResult> advance(const RepairTask& task,
                                              const ResourceGrant& grant);

 private:
  Journal* journal_;
  ShardStore* shard_store_;
  LocatorCommitter* locator_;
  const platform::ports::ErasureCodecPort* codec_;
  const platform::ports::ManifestReader* manifest_;
};

[[nodiscard]] Digest256 fingerprint(const RepairTask& task);

}  // namespace harnessfs::repair::reconstruction
