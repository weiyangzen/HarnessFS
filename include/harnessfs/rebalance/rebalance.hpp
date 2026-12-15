#pragma once

#include <harnessfs/locator/journal.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::rebalance {

using Digest256 = locator::Digest256;
using ObjectKey = locator::ObjectKey;
using PhysicalShard = locator::PhysicalShard;
using ShardSeal = locator::ShardSeal;
using Uuid = locator::Uuid;

enum class Errc : std::uint8_t {
  none = 0,
  invalid_plan,
  invalid_topology,
  cluster_mismatch,
  membership_regressed,
  urgent_repair_pending,
  target_missing,
  target_ineligible,
  target_above_watermark,
  insufficient_capacity,
  insufficient_repair_reserve,
  failure_domain_conflict,
  movement_limit_exceeded,
  plan_conflict,
  corrupt_progress,
  ledger_failure,
  stale_locator,
  generation_conflict,
  storage_unavailable,
  copy_verification_failed,
  receipt_mismatch,
  locator_failure,
  throttled,
  unreferenced,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_plan: return "invalid_plan";
    case Errc::invalid_topology: return "invalid_topology";
    case Errc::cluster_mismatch: return "cluster_mismatch";
    case Errc::membership_regressed: return "membership_regressed";
    case Errc::urgent_repair_pending: return "urgent_repair_pending";
    case Errc::target_missing: return "target_missing";
    case Errc::target_ineligible: return "target_ineligible";
    case Errc::target_above_watermark: return "target_above_watermark";
    case Errc::insufficient_capacity: return "insufficient_capacity";
    case Errc::insufficient_repair_reserve:
      return "insufficient_repair_reserve";
    case Errc::failure_domain_conflict: return "failure_domain_conflict";
    case Errc::movement_limit_exceeded: return "movement_limit_exceeded";
    case Errc::plan_conflict: return "plan_conflict";
    case Errc::corrupt_progress: return "corrupt_progress";
    case Errc::ledger_failure: return "ledger_failure";
    case Errc::stale_locator: return "stale_locator";
    case Errc::generation_conflict: return "generation_conflict";
    case Errc::storage_unavailable: return "storage_unavailable";
    case Errc::copy_verification_failed:
      return "copy_verification_failed";
    case Errc::receipt_mismatch: return "receipt_mismatch";
    case Errc::locator_failure: return "locator_failure";
    case Errc::throttled: return "throttled";
    case Errc::unreferenced: return "unreferenced";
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
  Errc error{Errc::none};
  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return error == Errc::none;
  }
  [[nodiscard]] static constexpr Status success() noexcept { return {}; }
  [[nodiscard]] static constexpr Status failure(Errc error) noexcept {
    return {error};
  }
};

struct DeviceIdentity {
  Uuid storage_node{};
  Uuid device{};

  friend constexpr bool operator==(const DeviceIdentity&,
                                   const DeviceIdentity&) = default;
  friend constexpr auto operator<=>(const DeviceIdentity&,
                                    const DeviceIdentity&) = default;
};

struct DeviceState {
  DeviceIdentity identity;
  std::uint64_t capacity_bytes{};
  std::uint64_t used_bytes{};
  // This space belongs to repair even when no repair is currently running.
  std::uint64_t urgent_repair_reserve_bytes{};
  bool present{};
  bool healthy{};
  bool writable{};
  bool eligible{};
};

struct TopologySnapshot {
  Uuid cluster_uuid{};
  std::uint64_t membership_epoch{};
  bool urgent_repair_pending{};
  std::vector<DeviceState> devices;
};

struct PlacementLimits {
  std::size_t maximum_shards_per_plan{6};
  std::uint64_t maximum_bytes_per_plan{256U * 1024U * 1024U};
  std::uint64_t minimum_device_free_bytes{};
  // 7000 is the design's 70% rebalance target.
  std::uint32_t target_utilization_basis_points{7000};
};

struct ShardMove {
  // The complete source address freezes the exact physical generation that
  // was inspected by the positive plan.
  PhysicalShard source;
  DeviceIdentity target;

  friend constexpr bool operator==(const ShardMove&,
                                   const ShardMove&) = default;
};

// A plan is immutable caller data. Membership may advance while it is running;
// each retry rechecks the named targets against a fresh snapshot instead of
// silently substituting targets or regenerating this plan.
struct Plan {
  Digest256 plan_id{};
  ObjectKey object;
  Uuid cluster_uuid{};
  std::uint64_t minimum_membership_epoch{};
  locator::LocatorEpoch expected_locator_epoch{};
  std::uint64_t source_encoding_generation{};
  std::uint64_t replacement_encoding_generation{};
  std::uint64_t replacement_layout_epoch{};
  std::uint64_t extent_index{};
  std::uint32_t data_shards{};
  std::uint32_t parity_shards{};
  std::vector<ShardMove> moves;
};

struct Validation {
  Errc error{Errc::none};
  std::uint64_t movement_bytes{};
  std::size_t shard_count{};

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return error == Errc::none;
  }
};

[[nodiscard]] Digest256 fingerprint(const Plan& plan);
[[nodiscard]] Validation validate(const Plan& plan,
                                  const TopologySnapshot& topology,
                                  const PlacementLimits& limits = {});

struct CopyRequest {
  Digest256 plan_id{};
  ObjectKey object;
  Uuid cluster_uuid{};
  std::uint64_t layout_epoch{};
  std::uint64_t extent_index{};
  std::uint64_t encoding_generation{};
  std::uint32_t data_shards{};
  std::uint32_t parity_shards{};
  PhysicalShard source;
  DeviceIdentity target;
};

struct VerifiedCopy {
  ShardSeal seal;
  Digest256 source_digest{};
  Digest256 destination_digest{};
  std::uint32_t source_length{};
  std::uint32_t destination_length{};
};

// Implementations bind (plan_id, shard_index) idempotently to one immutable
// target record. Success is returned only after rereading and hashing both the
// selected source and the sealed destination at their durability boundary.
class ImmutableShardMover {
 public:
  virtual ~ImmutableShardMover() = default;
  [[nodiscard]] virtual Result<VerifiedCopy> copy_and_verify(
      const CopyRequest& request) = 0;
  [[nodiscard]] virtual Status sweep_orphan_shards(
      const Digest256& /*plan_id*/,
      std::span<const ShardMove> /*moves*/) {
    return Status::success();
  }
};

enum class ProgressPhase : std::uint8_t {
  started = 1,
  locator_advanced = 2,
  complete = 3,
};

struct Progress {
  Digest256 plan_id{};
  Digest256 plan_fingerprint{};
  ProgressPhase phase{ProgressPhase::started};
  locator::LocatorEpoch locator_epoch{};

  friend constexpr bool operator==(const Progress&, const Progress&) =
      default;
};

// Stores are monotonic: a plan ID cannot be rebound, and a phase cannot move
// backwards. Every successful store is durable before it returns.
class ProgressJournal {
 public:
  virtual ~ProgressJournal() = default;
  [[nodiscard]] virtual Result<std::optional<Progress>> load(
      const Digest256& plan_id) = 0;
  [[nodiscard]] virtual Status store(const Progress& progress) = 0;
};

class MemoryProgressJournal final : public ProgressJournal {
 public:
  MemoryProgressJournal();
  ~MemoryProgressJournal() override;
  MemoryProgressJournal(MemoryProgressJournal&&) noexcept;
  MemoryProgressJournal& operator=(MemoryProgressJournal&&) noexcept;
  MemoryProgressJournal(const MemoryProgressJournal&) = delete;
  MemoryProgressJournal& operator=(const MemoryProgressJournal&) = delete;

  [[nodiscard]] Result<std::optional<Progress>> load(
      const Digest256& plan_id) override;
  [[nodiscard]] Status store(const Progress& progress) override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class FileProgressJournal final : public ProgressJournal {
 public:
  ~FileProgressJournal() override;
  FileProgressJournal(FileProgressJournal&&) noexcept;
  FileProgressJournal& operator=(FileProgressJournal&&) noexcept;
  FileProgressJournal(const FileProgressJournal&) = delete;
  FileProgressJournal& operator=(const FileProgressJournal&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<FileProgressJournal>> open(
      std::filesystem::path directory);
  [[nodiscard]] Result<std::optional<Progress>> load(
      const Digest256& plan_id) override;
  [[nodiscard]] Status store(const Progress& progress) override;

 private:
  struct Impl;
  explicit FileProgressJournal(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

enum class Outcome : std::uint8_t {
  rejected = 0,
  completed,
  already_complete,
};

struct ExecutionReport {
  Outcome outcome{Outcome::rejected};
  Errc error{Errc::none};
  std::uint64_t moved_bytes{};
  std::size_t verified_shards{};
  locator::LocatorEpoch locator_epoch{};

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return error == Errc::none;
  }
};

// The executor deliberately has no manifest writer. Its only logical mutation
// authority is the exact locator CAS after all immutable copies verify.
class Executor {
 public:
  Executor(ProgressJournal& progress, ImmutableShardMover& mover,
           locator::PgLocatorJournal& locators,
           PlacementLimits limits = {},
           platform::ports::MetricsAndBudgetPort* metrics_budget = nullptr,
           platform::ports::ManifestReader* manifest = nullptr) noexcept;

  [[nodiscard]] ExecutionReport execute(
      const Plan& plan, const TopologySnapshot& topology);

  [[nodiscard]] Status sweep_orphans(const Plan& plan);

 private:
  ProgressJournal* progress_;
  ImmutableShardMover* mover_;
  locator::PgLocatorJournal* locators_;
  PlacementLimits limits_;
  platform::ports::MetricsAndBudgetPort* metrics_budget_{nullptr};
  platform::ports::ManifestReader* manifest_{nullptr};
};

}  // namespace harnessfs::rebalance
