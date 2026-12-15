#pragma once

#include <harnessfs/repair/verify/verify.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::repair::scrub {

enum class Invocation : std::uint8_t {
  scheduled = 1,
  operator_requested = 2,
};

enum class DamageKind : std::uint8_t {
  missing = 1,
  corrupt_checksum,
  unverified_source,
  content_root_mismatch,
};

enum class NonRepairableReason : std::uint8_t {
  none = 0,
  invalid_record_contract,
  insufficient_verified_shards,
  reconstruction_failed,
  content_root_mismatch,
  reconstructed_shard_checksum_mismatch,
};

[[nodiscard]] constexpr std::string_view to_string(
    NonRepairableReason reason) noexcept {
  switch (reason) {
    case NonRepairableReason::none: return "none";
    case NonRepairableReason::invalid_record_contract:
      return "invalid_record_contract";
    case NonRepairableReason::insufficient_verified_shards:
      return "insufficient_verified_shards";
    case NonRepairableReason::reconstruction_failed:
      return "reconstruction_failed";
    case NonRepairableReason::content_root_mismatch:
      return "content_root_mismatch";
    case NonRepairableReason::reconstructed_shard_checksum_mismatch:
      return "reconstructed_shard_checksum_mismatch";
  }
  return "unknown";
}

inline constexpr std::uint8_t kRecordLevelDamage = 0xffU;

struct FrozenRecord {
  verify::RecordExpectation expected;
  std::vector<std::optional<verify::Candidate>> candidates;

  friend bool operator==(const FrozenRecord&, const FrozenRecord&) = default;
};

struct FrozenCatalog {
  std::uint64_t catalog_epoch{};
  std::vector<FrozenRecord> records;

  friend bool operator==(const FrozenCatalog&, const FrozenCatalog&) = default;
};

struct Damage {
  verify::RecordId record;
  std::uint8_t shard_index{};
  DamageKind kind{DamageKind::missing};
  verify::CandidateRejectReason verification_reason{
      verify::CandidateRejectReason::none};

  friend bool operator==(const Damage&, const Damage&) = default;
};

struct RepairDecision {
  verify::RecordId record;
  std::uint8_t shard_index{};
  std::vector<verify::VerifiedSource> sources;
  verify::Bytes repaired_payload;
  NonRepairableReason non_repairable{NonRepairableReason::none};
  bool source_checksums_verified{};
  bool content_root_verified{};

  [[nodiscard]] bool repairable() const noexcept {
    return non_repairable == NonRepairableReason::none && !sources.empty() &&
           source_checksums_verified && content_root_verified;
  }
  friend bool operator==(const RepairDecision&, const RepairDecision&) =
      default;
};

struct ScrubLimits {
  std::size_t maximum_records_per_run{1024};
  // Must admit one maximum-width Community record, which guarantees positive
  // progress whenever the frozen catalog is nonempty.
  std::size_t maximum_shards_per_run{4096};
  std::size_t maximum_catalog_records{4'000'000};
  std::uint64_t schedule_interval_ticks{3600};
  std::uint64_t first_scheduled_tick{};
};

enum class ScrubErrc : std::uint8_t {
  none = 0,
  invalid_config,
  invalid_snapshot,
  not_due,
  counter_exhausted,
  journal_failure,
};

[[nodiscard]] constexpr std::string_view to_string(ScrubErrc error) noexcept {
  switch (error) {
    case ScrubErrc::none: return "none";
    case ScrubErrc::invalid_config: return "invalid_config";
    case ScrubErrc::invalid_snapshot: return "invalid_snapshot";
    case ScrubErrc::not_due: return "not_due";
    case ScrubErrc::counter_exhausted: return "counter_exhausted";
    case ScrubErrc::journal_failure: return "journal_failure";
  }
  return "unknown";
}

struct ScrubError {
  ScrubErrc code{ScrubErrc::none};
  std::size_t record_index{};
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(ScrubErrc code, std::size_t record_index = 0) {
    Result result;
    result.error_ = {code, record_index};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const ScrubError& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  ScrubError error_{};
};

struct ScrubReport {
  Invocation invocation{Invocation::scheduled};
  std::uint64_t catalog_epoch{};
  std::size_t start_cursor{};
  std::size_t next_cursor{};
  std::size_t records_examined{};
  std::size_t shards_examined{};
  std::size_t clean_records{};
  std::uint64_t next_scheduled_tick{};
  bool cycle_complete{};
  std::vector<Damage> damage;
  std::vector<RepairDecision> repairs;
  // Scrub reports repair input; it never seals, places, or commits a shard.
  std::size_t storage_mutations{};

  friend bool operator==(const ScrubReport&, const ScrubReport&) = default;
};

struct ScrubCheckpoint {
  std::uint64_t catalog_epoch{};
  std::uint64_t catalog_size{};
  std::uint64_t cursor{};
  std::uint64_t next_due{};
  std::uint64_t sequence{};

  friend constexpr bool operator==(const ScrubCheckpoint&,
                                   const ScrubCheckpoint&) = default;
};

class ScrubCursorStore {
 public:
  virtual ~ScrubCursorStore() = default;
  [[nodiscard]] virtual Result<std::optional<ScrubCheckpoint>> load() = 0;
  [[nodiscard]] virtual Result<bool> store(
      const ScrubCheckpoint& checkpoint) = 0;
};

class MemoryScrubCursorStore final : public ScrubCursorStore {
 public:
  MemoryScrubCursorStore();
  ~MemoryScrubCursorStore() override;
  MemoryScrubCursorStore(MemoryScrubCursorStore&&) noexcept;
  MemoryScrubCursorStore& operator=(MemoryScrubCursorStore&&) noexcept;
  MemoryScrubCursorStore(const MemoryScrubCursorStore&) = delete;
  MemoryScrubCursorStore& operator=(const MemoryScrubCursorStore&) = delete;

  [[nodiscard]] Result<std::optional<ScrubCheckpoint>> load() override;
  [[nodiscard]] Result<bool> store(
      const ScrubCheckpoint& checkpoint) override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class WalScrubCursorStore final : public ScrubCursorStore {
 public:
  ~WalScrubCursorStore() override;
  WalScrubCursorStore(WalScrubCursorStore&&) noexcept;
  WalScrubCursorStore& operator=(WalScrubCursorStore&&) noexcept;
  WalScrubCursorStore(const WalScrubCursorStore&) = delete;
  WalScrubCursorStore& operator=(const WalScrubCursorStore&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<WalScrubCursorStore>> open(
      std::filesystem::path directory);
  [[nodiscard]] Result<std::optional<ScrubCheckpoint>> load() override;
  [[nodiscard]] Result<bool> store(
      const ScrubCheckpoint& checkpoint) override;

 private:
  struct Impl;
  explicit WalScrubCursorStore(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

// One cursor is shared by scheduled and operator requests so either invocation
// advances the bounded walk. A new frozen catalog epoch restarts at record 0.
// Calls are serialized and the supplied catalog is read through a const view.
class ScrubEngine {
 public:
  ScrubEngine() noexcept;
  ~ScrubEngine();
  ScrubEngine(ScrubEngine&&) noexcept;
  ScrubEngine& operator=(ScrubEngine&&) noexcept;
  ScrubEngine(const ScrubEngine&) = delete;
  ScrubEngine& operator=(const ScrubEngine&) = delete;

  [[nodiscard]] static Result<ScrubEngine> create(
      ScrubLimits limits, const platform::ports::ErasureCodecPort& codec,
      ScrubCursorStore* store = nullptr);

  [[nodiscard]] Result<ScrubReport> run_scheduled(
      const FrozenCatalog& catalog, std::uint64_t now_tick);
  [[nodiscard]] Result<ScrubReport> run_operator(
      const FrozenCatalog& catalog);

  [[nodiscard]] std::size_t cursor() const noexcept;
  [[nodiscard]] std::uint64_t catalog_epoch() const noexcept;
  [[nodiscard]] std::uint64_t next_scheduled_tick() const noexcept;

 private:
  struct Impl;
  explicit ScrubEngine(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::repair::scrub
