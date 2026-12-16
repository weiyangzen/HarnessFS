#pragma once

#include <harnessfs/gc/proof/proof.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/namespace/core/w6/w6_metadata_state_machine.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/port_types.hpp>

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <vector>

namespace harnessfs::quota::w6 {

using Digest256 = platform::ports::Digest256;
using Uuid = platform::ports::Uuid;
using ObjectGeneration = gc::proof::ObjectGeneration;

enum class W6QuotaObjectClass : std::uint8_t {
  repo_object = 1,
  ci_artifact = 2,
};

struct W6QuotaObjectCharge {
  W6QuotaObjectClass object_class{W6QuotaObjectClass::repo_object};
  ObjectGeneration object{};
  std::uint64_t raw_bytes{};
  std::uint64_t logical_bytes{};
  Uuid target_device_uuid{};
  friend bool operator==(const W6QuotaObjectCharge&, const W6QuotaObjectCharge&) = default;
};

struct W6QuotaHoldToken {
  std::uint64_t hold_id{};
  Uuid repository_id{};
  std::uint64_t held_unique_raw_bytes{};
  std::uint64_t held_logical_bytes{};
  friend bool operator==(const W6QuotaHoldToken&, const W6QuotaHoldToken&) = default;
};

struct W6QuotaReclaimResult {
  std::uint64_t reclaimed_raw_bytes{};
  std::uint64_t reclaimed_logical_bytes{};
  std::uint64_t remaining_refs{};
  friend bool operator==(const W6QuotaReclaimResult&, const W6QuotaReclaimResult&) = default;
};

struct W6RepoQuotaLedgerConfig {
  std::shared_ptr<namespace_core::KvEngine9Cf> kv{};
  platform::ports::QuotaReservePort* reserve_port{nullptr};
};

// Wave-6 deduplicated repo/artifact quota ledger persisted in `cf_quota_ledger`,
// byte-compatible with VER-009 `W6RepoQuotaUsageV22` and enforcing VER-005
// `QuotaReservePort` 90% foreground ceiling & urgent repair reserve protection.
class W6RepoQuotaLedgerV22 {
 public:
  [[nodiscard]] static platform::ports::Result<std::shared_ptr<W6RepoQuotaLedgerV22>> open(
      W6RepoQuotaLedgerConfig config);

  [[nodiscard]] platform::ports::Status configure_repository_quota(
      const Uuid& repo_id, std::uint64_t quota_limit_bytes);

  // Mid-flight quota limit update honoring active in-flight foreground holds.
  [[nodiscard]] platform::ports::Status replace_repository_quota_limit(
      const Uuid& repo_id, std::uint64_t new_quota_limit_bytes);

  [[nodiscard]] platform::ports::Result<namespace_core::w6::W6RepoQuotaUsageV22> get_usage(
      const Uuid& repo_id) const;

  // Stage & hold reserve for a batch of repo/artifact objects. Already-present
  // `(repo_id, class, content_id, gen)` objects charge 0 unique raw bytes!
  [[nodiscard]] platform::ports::Result<W6QuotaHoldToken> begin_dedup_charge(
      const Uuid& repo_id, std::span<const W6QuotaObjectCharge> objects);

  // Atomically commit a held dedup charge into `cf_quota_ledger` and reserve port.
  [[nodiscard]] platform::ports::Result<namespace_core::w6::W6RepoQuotaUsageV22> commit_dedup_charge(
      std::uint64_t hold_id);

  // Abort & release a held dedup charge without mutating persisted repo usage.
  [[nodiscard]] platform::ports::Status abort_dedup_charge(std::uint64_t hold_id);

  // Convenience atomic one-step charge (begin + commit).
  [[nodiscard]] platform::ports::Result<namespace_core::w6::W6RepoQuotaUsageV22> charge_dedup_objects(
      const Uuid& repo_id, std::span<const W6QuotaObjectCharge> objects);

  // Release one reference; raw bytes and device reserve are reclaimed ONLY when
  // `ref_count` drops to 0 AND `gc_erase_confirmed == true`.
  [[nodiscard]] platform::ports::Result<W6QuotaReclaimResult> release_dedup_object(
      const Uuid& repo_id, W6QuotaObjectClass object_class, const ObjectGeneration& object,
      bool gc_erase_confirmed);

  [[nodiscard]] std::uint64_t held_raw_bytes_for_repo(const Uuid& repo_id) const noexcept;

 private:
  explicit W6RepoQuotaLedgerV22(W6RepoQuotaLedgerConfig config);

  struct DedupRefRecord {
    std::uint64_t raw_bytes{};
    std::uint64_t logical_bytes{};
    std::uint64_t ref_count{};
    Uuid device_uuid{};
    bool pending_gc_reclaim{false};
  };

  struct ActiveHold {
    std::uint64_t hold_id{};
    Uuid repo_id{};
    std::vector<W6QuotaObjectCharge> items{};
    std::vector<std::uint64_t> reserve_hold_ids{};
    std::uint64_t unique_repo_raw_bytes{};
    std::uint64_t unique_artifact_raw_bytes{};
    std::uint64_t total_logical_bytes{};
  };

  [[nodiscard]] platform::ports::Result<namespace_core::w6::W6RepoQuotaUsageV22> load_usage_locked(
      const Uuid& repo_id) const;
  [[nodiscard]] platform::ports::Result<std::optional<DedupRefRecord>> load_ref_locked(
      const Uuid& repo_id, W6QuotaObjectClass cls, const ObjectGeneration& obj) const;
  [[nodiscard]] std::uint64_t in_flight_held_raw_locked(const Uuid& repo_id) const noexcept;
  void release_reserve_holds_locked(const std::vector<std::uint64_t>& hold_ids);

  W6RepoQuotaLedgerConfig cfg_;
  mutable std::mutex mu_;
  std::uint64_t next_hold_id_{1};
  std::map<std::uint64_t, ActiveHold> active_holds_{};
};

}  // namespace harnessfs::quota::w6
