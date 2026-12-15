#pragma once

#include <harnessfs/repair/reconstruction/reconstruction.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::repair::replacement {

using Digest256 = reconstruction::Digest256;
using OperationId = reconstruction::OperationId;
using Uuid = reconstruction::Uuid;

struct DeviceIdentity {
  Uuid storage_node_uuid{};
  Uuid device_uuid{};
  std::uint64_t incarnation{};

  friend constexpr bool operator==(const DeviceIdentity&,
                                   const DeviceIdentity&) = default;
};

struct DeviceState {
  DeviceIdentity identity;
  bool present{};
  bool frozen{};
  bool eligible{};
  std::uint64_t free_bytes{};
  std::uint64_t urgent_repair_bytes{};

  friend constexpr bool operator==(const DeviceState&, const DeviceState&) =
      default;
};

// The inventory is authoritative: a positive plan must account for every
// shard that still names the frozen identity. This prevents a partial device
// evacuation from being mistaken for policy restoration.
struct AffectedShard {
  verify::RecordId record;
  std::uint64_t layout_epoch{};
  platform::ports::CodecGeometry geometry{
      platform::ports::CodecFamily::rep2, 1, 1, {}, {}};
  std::uint8_t shard_index{};
  std::uint32_t payload_length{};

  friend bool operator==(const AffectedShard&, const AffectedShard&) = default;
};

struct TopologySnapshot {
  Uuid cluster_uuid{};
  std::uint64_t topology_epoch{};
  std::vector<DeviceState> devices;
  std::vector<AffectedShard> affected_shards;

  friend bool operator==(const TopologySnapshot&,
                         const TopologySnapshot&) = default;
};

struct Plan {
  Digest256 plan_id{};
  Digest256 topology_fingerprint{};
  Uuid cluster_uuid{};
  std::uint64_t topology_epoch{};
  DeviceIdentity old_identity;
  DeviceIdentity new_identity;
  std::vector<reconstruction::RepairTask> tasks;
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_snapshot,
  invalid_plan,
  stale_topology,
  cluster_mismatch,
  old_identity_mismatch,
  old_identity_not_frozen,
  new_identity_mismatch,
  identity_reuse,
  target_ineligible,
  affected_set_mismatch,
  duplicate_operation,
  task_mismatch,
  policy_mismatch,
  failure_domain_conflict,
  source_verification_failed,
  insufficient_capacity,
  insufficient_repair_reserve,
  insufficient_execution_resources,
  replayed_plan,
  plan_conflict,
  ledger_failure,
  reconstruction_failure,
  reconstruction_stopped,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_snapshot: return "invalid_snapshot";
    case Errc::invalid_plan: return "invalid_plan";
    case Errc::stale_topology: return "stale_topology";
    case Errc::cluster_mismatch: return "cluster_mismatch";
    case Errc::old_identity_mismatch: return "old_identity_mismatch";
    case Errc::old_identity_not_frozen: return "old_identity_not_frozen";
    case Errc::new_identity_mismatch: return "new_identity_mismatch";
    case Errc::identity_reuse: return "identity_reuse";
    case Errc::target_ineligible: return "target_ineligible";
    case Errc::affected_set_mismatch: return "affected_set_mismatch";
    case Errc::duplicate_operation: return "duplicate_operation";
    case Errc::task_mismatch: return "task_mismatch";
    case Errc::policy_mismatch: return "policy_mismatch";
    case Errc::failure_domain_conflict:
      return "failure_domain_conflict";
    case Errc::source_verification_failed:
      return "source_verification_failed";
    case Errc::insufficient_capacity: return "insufficient_capacity";
    case Errc::insufficient_repair_reserve:
      return "insufficient_repair_reserve";
    case Errc::insufficient_execution_resources:
      return "insufficient_execution_resources";
    case Errc::replayed_plan: return "replayed_plan";
    case Errc::plan_conflict: return "plan_conflict";
    case Errc::ledger_failure: return "ledger_failure";
    case Errc::reconstruction_failure: return "reconstruction_failure";
    case Errc::reconstruction_stopped: return "reconstruction_stopped";
  }
  return "unknown";
}

struct Validation {
  Errc error{Errc::none};
  std::uint64_t required_bytes{};
  std::size_t affected_records{};

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return error == Errc::none;
  }
};

[[nodiscard]] Digest256 fingerprint(const TopologySnapshot& snapshot);
[[nodiscard]] Digest256 action_fingerprint(const Plan& plan);
[[nodiscard]] Digest256 fingerprint(const Plan& plan);
[[nodiscard]] Validation validate(
    const Plan& plan, const TopologySnapshot& snapshot,
    const platform::ports::ErasureCodecPort& codec);
[[nodiscard]] Validation validate_resume(
    const Plan& plan, const TopologySnapshot& snapshot,
    reconstruction::Executor& executor,
    const platform::ports::ErasureCodecPort& codec);

enum class BeginState : std::uint8_t {
  started = 1,
  resumed,
  already_complete,
  replayed,
  conflict,
};

enum class LedgerErrc : std::uint8_t {
  none = 0,
  io_error,
  corrupt_state,
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(LedgerErrc error) {
    Result result;
    result.error_ = error;
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] LedgerErrc error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  LedgerErrc error_{LedgerErrc::none};
};

class PlanLedger {
 public:
  virtual ~PlanLedger() = default;
  [[nodiscard]] virtual Result<BeginState> peek(
      const Digest256& plan_id, const Digest256& plan_fingerprint,
      const Digest256& action_fingerprint) const = 0;
  // begin atomically binds both identifiers. The same plan is a resume, while
  // a different plan for an already-bound action is a rejected replay.
  [[nodiscard]] virtual Result<BeginState> begin(
      const Digest256& plan_id, const Digest256& plan_fingerprint,
      const Digest256& action_fingerprint) = 0;
  [[nodiscard]] virtual LedgerErrc complete(
      const Digest256& plan_id, const Digest256& plan_fingerprint) = 0;
};

class MemoryPlanLedger final : public PlanLedger {
 public:
  MemoryPlanLedger();
  ~MemoryPlanLedger() override;
  MemoryPlanLedger(MemoryPlanLedger&&) noexcept;
  MemoryPlanLedger& operator=(MemoryPlanLedger&&) noexcept;
  MemoryPlanLedger(const MemoryPlanLedger&) = delete;
  MemoryPlanLedger& operator=(const MemoryPlanLedger&) = delete;

  [[nodiscard]] Result<BeginState> peek(
      const Digest256& plan_id, const Digest256& plan_fingerprint,
      const Digest256& action_fingerprint) const override;
  [[nodiscard]] Result<BeginState> begin(
      const Digest256& plan_id, const Digest256& plan_fingerprint,
      const Digest256& action_fingerprint) override;
  [[nodiscard]] LedgerErrc complete(
      const Digest256& plan_id,
      const Digest256& plan_fingerprint) override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class FilePlanLedger final : public PlanLedger {
 public:
  ~FilePlanLedger() override;
  FilePlanLedger(FilePlanLedger&&) noexcept;
  FilePlanLedger& operator=(FilePlanLedger&&) noexcept;
  FilePlanLedger(const FilePlanLedger&) = delete;
  FilePlanLedger& operator=(const FilePlanLedger&) = delete;

  [[nodiscard]] static Result<std::unique_ptr<FilePlanLedger>> open(
      std::filesystem::path directory);
  [[nodiscard]] Result<BeginState> peek(
      const Digest256& plan_id, const Digest256& plan_fingerprint,
      const Digest256& action_fingerprint) const override;
  [[nodiscard]] Result<BeginState> begin(
      const Digest256& plan_id, const Digest256& plan_fingerprint,
      const Digest256& action_fingerprint) override;
  [[nodiscard]] LedgerErrc complete(
      const Digest256& plan_id,
      const Digest256& plan_fingerprint) override;

 private:
  struct Impl;
  explicit FilePlanLedger(std::unique_ptr<Impl> implementation) noexcept;
  std::unique_ptr<Impl> impl_;
};

enum class Outcome : std::uint8_t {
  rejected = 1,
  progressed,
  completed,
  already_complete,
};

struct AdvanceReport {
  Outcome outcome{Outcome::rejected};
  Errc error{Errc::none};
  OperationId operation_id{};
  reconstruction::Phase phase{reconstruction::Phase::pending};
  reconstruction::StopCause stop_cause{reconstruction::StopCause::none};
  std::size_t completed_tasks{};
  std::size_t total_tasks{};
  bool exact_policy_restored{};
  bool locator_advanced{};

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return error == Errc::none && outcome != Outcome::rejected;
  }
};

// One call performs at most one reconstruction side effect. Recreating this
// object with the same durable ledgers is a supported daemon/leader restart.
class Coordinator {
 public:
  Coordinator(PlanLedger& plan_ledger,
              reconstruction::Executor& executor,
              const platform::ports::ErasureCodecPort& codec) noexcept;

  [[nodiscard]] AdvanceReport advance(
      const Plan& plan, const TopologySnapshot& snapshot,
      const reconstruction::ResourceGrant& grant);

 private:
  PlanLedger* plan_ledger_;
  reconstruction::Executor* executor_;
  const platform::ports::ErasureCodecPort* codec_;
};

}  // namespace harnessfs::repair::replacement
