#pragma once

#include <harnessfs/distributed/cold/cold.hpp>
#include <harnessfs/distributed/hot/hot.hpp>
#include <harnessfs/locator/journal.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::coldifier {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
using DurableReceipt = format::DurableReceipt;
using Uuid = format::Uuid;
using OperationId = std::uint64_t;

enum class LayoutDisposition : std::uint8_t {
  cold = 1,
  rep2_only,
  rep3_only,
  unavailable,
  unsupported_topology,
};

struct LayoutDecision {
  LayoutDisposition disposition{LayoutDisposition::unavailable};
  std::optional<distributed::cold::Geometry> geometry;

  [[nodiscard]] constexpr bool coldifiable() const noexcept {
    return disposition == LayoutDisposition::cold && geometry.has_value();
  }

  friend constexpr bool operator==(const LayoutDecision&,
                                   const LayoutDecision&) = default;
};

// This is the complete Community runtime table, not a mathematical claim for
// wider clusters. The k=1 rows remain explicit replica records.
[[nodiscard]] LayoutDecision community_layout(
    placement::Policy policy, std::size_t storage_nodes) noexcept;

enum class SourceProtection : std::uint8_t {
  rep2 = 2,
  rep3 = 3,
};

struct ConversionTask {
  OperationId operation_id{};
  locator::ObjectKey object;
  std::uint64_t extent_index{};
  std::uint32_t pg_index{};
  std::uint32_t logical_length{};
  Digest256 content_root{};
  Uuid cluster_uuid{};
  locator::LocatorEpoch expected_locator_epoch{};
  std::uint64_t source_encoding_generation{};
  std::uint64_t source_layout_epoch{};
  SourceProtection source_protection{SourceProtection::rep2};
  distributed::cold::ColdLayout target_layout;
  std::uint64_t target_encoding_generation{};

  friend bool operator==(const ConversionTask&, const ConversionTask&) =
      default;
};

enum class Phase : std::uint8_t {
  prepared = 1,
  sealing,
  sealed,
  committed,
};

enum class Outcome : std::uint8_t {
  advanced = 1,
  completed,
  already_complete,
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_task,
  not_coldifiable,
  operation_conflict,
  journal_failure,
  journal_busy,
  corrupt_progress,
  source_unavailable,
  source_mismatch,
  codec_failure,
  storage_unavailable,
  invalid_seal,
  locator_unavailable,
  locator_conflict,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_task: return "invalid_task";
    case Errc::not_coldifiable: return "not_coldifiable";
    case Errc::operation_conflict: return "operation_conflict";
    case Errc::journal_failure: return "journal_failure";
    case Errc::journal_busy: return "journal_busy";
    case Errc::corrupt_progress: return "corrupt_progress";
    case Errc::source_unavailable: return "source_unavailable";
    case Errc::source_mismatch: return "source_mismatch";
    case Errc::codec_failure: return "codec_failure";
    case Errc::storage_unavailable: return "storage_unavailable";
    case Errc::invalid_seal: return "invalid_seal";
    case Errc::locator_unavailable: return "locator_unavailable";
    case Errc::locator_conflict: return "locator_conflict";
  }
  return "unknown";
}

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc error) {
    Result result;
    result.error_ = error;
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] bool has_value() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] Errc error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Errc error_{Errc::none};
};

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

struct Progress {
  OperationId operation_id{};
  Digest256 task_fingerprint{};
  Phase phase{Phase::prepared};
  std::vector<std::optional<locator::ShardSeal>> seals;
  locator::LocatorEpoch committed_locator_epoch{};

  friend bool operator==(const Progress&, const Progress&) = default;
};

class Journal {
 public:
  virtual ~Journal() = default;
  [[nodiscard]] virtual Result<std::optional<Progress>> load(
      OperationId operation_id) = 0;
  [[nodiscard]] virtual Status store(const Progress& progress) = 0;
};

class MemoryJournal final : public Journal {
 public:
  MemoryJournal();
  ~MemoryJournal() override;
  MemoryJournal(MemoryJournal&&) noexcept;
  MemoryJournal& operator=(MemoryJournal&&) noexcept;
  MemoryJournal(const MemoryJournal&) = delete;
  MemoryJournal& operator=(const MemoryJournal&) = delete;

  [[nodiscard]] Result<std::optional<Progress>> load(
      OperationId operation_id) override;
  [[nodiscard]] Status store(const Progress& progress) override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// FileJournal owns an exclusive daemon lock. Every record is checksummed and
// replaced by write-fdatasync-rename-directory-fsync before store() succeeds.
class FileJournal final : public Journal {
 public:
  ~FileJournal() override;
  FileJournal(FileJournal&&) noexcept;
  FileJournal& operator=(FileJournal&&) noexcept;
  FileJournal(const FileJournal&) = delete;
  FileJournal& operator=(const FileJournal&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<FileJournal>> open(
      std::filesystem::path directory);
  [[nodiscard]] Result<std::optional<Progress>> load(
      OperationId operation_id) override;
  [[nodiscard]] Status store(const Progress& progress) override;

 private:
  struct Impl;
  explicit FileJournal(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

class HotReader {
 public:
  virtual ~HotReader() = default;
  [[nodiscard]] virtual Result<Bytes> read_hot(
      const ConversionTask& task) = 0;
};

// Adapter for the accepted Community HOT store. Executor independently binds
// the returned bytes to logical_length and the immutable manifest content root.
class HotStoreReader final : public HotReader {
 public:
  explicit HotStoreReader(
      const distributed::hot::HotRecordStore& store) noexcept;
  [[nodiscard]] Result<Bytes> read_hot(
      const ConversionTask& task) override;

 private:
  const distributed::hot::HotRecordStore* store_{};
};

struct SealRequest {
  OperationId operation_id{};
  locator::ObjectKey object;
  Uuid cluster_uuid{};
  std::uint64_t extent_index{};
  std::uint64_t layout_epoch{};
  std::uint64_t encoding_generation{};
  std::uint8_t data_shards{};
  std::uint8_t parity_shards{};
  std::uint8_t shard_index{};
  distributed::cold::ShardTarget target;
  std::span<const Byte> payload;
  Digest256 payload_digest{};
};

// seal() is idempotent for (operation_id, shard_index). A retry after an
// unknown result returns the exact same immutable location and receipt.
class ShardStore {
 public:
  virtual ~ShardStore() = default;
  [[nodiscard]] virtual Result<locator::ShardSeal> seal(
      const SealRequest& request) = 0;
};

class LocatorPublisher {
 public:
  virtual ~LocatorPublisher() = default;
  [[nodiscard]] virtual Result<locator::LocatorEpoch> publish(
      OperationId operation_id, const ConversionTask& task,
      const locator::SealedEncoding& replacement) = 0;
};

// Production adapter for the durable PG locator journal. A stale CAS is
// treated as a successful lost reply only when the current immutable encoding
// is byte-for-byte the requested replacement.
class PgLocatorPublisher final : public LocatorPublisher {
 public:
  explicit PgLocatorPublisher(locator::PgLocatorJournal& journal) noexcept;
  [[nodiscard]] Result<locator::LocatorEpoch> publish(
      OperationId operation_id, const ConversionTask& task,
      const locator::SealedEncoding& replacement) override;

 private:
  locator::PgLocatorJournal* journal_{};
};

struct AdvanceResult {
  Outcome outcome{Outcome::advanced};
  Phase phase{Phase::prepared};
  std::size_t sealed_shards{};
  locator::LocatorEpoch locator_epoch{};

  friend constexpr bool operator==(const AdvanceResult&,
                                   const AdvanceResult&) = default;
};

// Each call performs at most one durable mutation: begin, one shard seal, or
// locator publication. This bounds foreground interference and makes every
// persisted phase independently restartable.
class Executor {
 public:
  Executor(Journal& journal, HotReader& reader, ShardStore& shard_store,
           LocatorPublisher& locator) noexcept;

  [[nodiscard]] Result<AdvanceResult> advance(const ConversionTask& task);
  [[nodiscard]] Result<std::optional<Progress>> progress(
      OperationId operation_id);

 private:
  Journal* journal_{};
  HotReader* reader_{};
  ShardStore* shard_store_{};
  LocatorPublisher* locator_{};
};

}  // namespace harnessfs::coldifier
