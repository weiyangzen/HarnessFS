#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/ports/erasure_codec_port.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/placement_resolver_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/platform/wal/wal_log.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

namespace harnessfs::coldifier {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = format::Digest256;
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
  std::optional<platform::ports::CodecGeometry> geometry;

  [[nodiscard]] constexpr bool coldifiable() const noexcept {
    return disposition == LayoutDisposition::cold && geometry.has_value();
  }

  friend bool operator==(const LayoutDecision&, const LayoutDecision&) =
      default;
};

// Complete Community runtime layout table; k=1 rows remain explicit replicas.
[[nodiscard]] LayoutDecision community_layout(
    platform::ports::PlacementPolicy policy,
    std::size_t storage_nodes) noexcept;

enum class SourceProtection : std::uint8_t {
  rep2 = 2,
  rep3 = 3,
};

struct ObjectKey {
  Digest256 content_id{};
  std::uint64_t object_generation{};

  friend bool operator==(const ObjectKey&, const ObjectKey&) = default;
};

struct ColdLayout {
  std::uint32_t pg_index{};
  std::uint64_t layout_epoch{};
  platform::ports::CodecGeometry geometry{};
  std::vector<platform::ports::StorageShardTarget> targets;

  [[nodiscard]] std::size_t width() const noexcept { return targets.size(); }

  friend bool operator==(const ColdLayout&, const ColdLayout&) = default;
};

struct ConversionTask {
  OperationId operation_id{};
  ObjectKey object{};
  platform::ports::InodeId inode{0};
  std::uint64_t extent_index{};
  std::uint32_t pg_index{};
  std::uint32_t logical_length{};
  Digest256 content_root{};
  Uuid cluster_uuid{};
  std::uint64_t expected_locator_epoch{};
  std::uint64_t source_encoding_generation{};
  std::uint64_t source_layout_epoch{};
  SourceProtection source_protection{SourceProtection::rep2};
  ColdLayout target_layout{};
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
  unreferenced,
  codec_failure,
  storage_unavailable,
  invalid_seal,
  locator_unavailable,
  locator_conflict,
  throttled,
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
    case Errc::unreferenced: return "unreferenced";
    case Errc::codec_failure: return "codec_failure";
    case Errc::storage_unavailable: return "storage_unavailable";
    case Errc::invalid_seal: return "invalid_seal";
    case Errc::locator_unavailable: return "locator_unavailable";
    case Errc::locator_conflict: return "locator_conflict";
    case Errc::throttled: return "throttled";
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
  std::vector<std::optional<platform::ports::SealedShardInfo>> seals;
  std::uint64_t committed_locator_epoch{};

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

class WalJournal final : public Journal {
 public:
  ~WalJournal() override;
  WalJournal(WalJournal&&) noexcept;
  WalJournal& operator=(WalJournal&&) noexcept;
  WalJournal(const WalJournal&) = delete;
  WalJournal& operator=(const WalJournal&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<WalJournal>> open(
      std::filesystem::path directory);
  [[nodiscard]] static Result<std::unique_ptr<WalJournal>> open(
      std::filesystem::path directory, platform::wal::WalOptions options);

  [[nodiscard]] Result<std::optional<Progress>> load(
      OperationId operation_id) override;
  [[nodiscard]] Status store(const Progress& progress) override;

  [[nodiscard]] platform::wal::GroupCommitStats wal_stats() const noexcept;
  [[nodiscard]] platform::wal::WalRecoveryInfo recovery_info() const noexcept;
  [[nodiscard]] std::uint64_t total_syncs() const noexcept;

 private:
  struct Impl;
  explicit WalJournal(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

struct AdvanceResult {
  Outcome outcome{Outcome::advanced};
  Phase phase{Phase::prepared};
  std::size_t sealed_shards{};
  std::uint64_t locator_epoch{};
  std::size_t blake3_extent_hashes{};

  friend constexpr bool operator==(const AdvanceResult&,
                                   const AdvanceResult&) = default;
};

// Single-pass coldifier over PLT-011 ports:
// 1x HOT read -> 1x SIMD BLAKE3 -> 1x EC encode -> parallel shard seals ->
// hfs_wal Sync #1 (sealed) -> locator publish -> hfs_wal Sync #2 (committed).
class Executor {
 public:
  Executor(Journal& journal, platform::ports::StorageTargetPort& storage,
           platform::ports::ManifestReader& manifest,
           platform::ports::ErasureCodecPort& codec,
           platform::ports::MetricsAndBudgetPort& metrics_budget) noexcept;

  [[nodiscard]] Result<AdvanceResult> advance(const ConversionTask& task);
  [[nodiscard]] Result<std::optional<Progress>> progress(
      OperationId operation_id);

 private:
  Journal* journal_{};
  platform::ports::StorageTargetPort* storage_{};
  platform::ports::ManifestReader* manifest_{};
  platform::ports::ErasureCodecPort* codec_{};
  platform::ports::MetricsAndBudgetPort* metrics_budget_{};
};

}  // namespace harnessfs::coldifier
