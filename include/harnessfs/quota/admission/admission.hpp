#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/namespace/quota/quota.hpp>
#include <harnessfs/platform/cluster/capacity_snapshot.hpp>
#include <harnessfs/platform/wal/wal_log.hpp>
#include <harnessfs/quota/reserve/reserve.hpp>

namespace harnessfs::quota::admission {

using DirectoryId = namespace_handles::FileHandle;
using OperationId = std::array<std::uint8_t, 16>;

inline constexpr std::size_t kDefaultMaxCompletedOperations = 4096;

using AutoVersionShedFn = std::function<std::uint64_t(
    std::string_view device_id, std::uint64_t bytes_needed)>;

struct Amounts {
  std::uint64_t logical_bytes{};
  std::uint64_t raw_bytes{};

  friend constexpr bool operator==(const Amounts&, const Amounts&) = default;
};

struct Limits {
  std::optional<std::uint64_t> logical_bytes;
  std::optional<std::uint64_t> raw_bytes;

  friend bool operator==(const Limits&, const Limits&) = default;
};

struct QuotaAccount {
  DirectoryId directory{};
  std::uint64_t generation{};
  Amounts committed;
  Limits limits;

  friend bool operator==(const QuotaAccount&, const QuotaAccount&) = default;
};

struct QuotaSnapshot {
  QuotaAccount account;
  Amounts held;

  friend bool operator==(const QuotaSnapshot&, const QuotaSnapshot&) = default;
};

struct WriteRequest {
  OperationId operation{};
  DirectoryId directory{};
  std::uint64_t expected_quota_generation{};
  Amounts charge;
  std::vector<reserve::DeviceCharge> physical_charges;

  friend bool operator==(const WriteRequest&, const WriteRequest&) = default;
};

struct ReclaimRequest {
  OperationId operation{};
  DirectoryId directory{};
  std::uint64_t expected_quota_generation{};
  Amounts release;
  std::vector<reserve::DeviceCharge> physical_charges;

  friend bool operator==(const ReclaimRequest&, const ReclaimRequest&) =
      default;
};

enum class Lifecycle : std::uint8_t {
  held = 0,
  staging,
  committed,
  released,
};

enum class Outcome : std::uint8_t {
  committed = 0,
  definitive_failure,
  unknown,
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_configuration,
  invalid_request,
  unknown_directory,
  stale_quota,
  logical_quota,
  raw_quota,
  no_space,
  critical_watermark,
  repair_reserve,
  cluster_reserve_frozen,
  capacity_overflow,
  operation_conflict,
  unknown_operation,
  terminal_operation,
  accounting_underflow,
  wal_io_error,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_configuration: return "invalid-configuration";
    case Errc::invalid_request: return "invalid-request";
    case Errc::unknown_directory: return "unknown-directory";
    case Errc::stale_quota: return "stale-quota";
    case Errc::logical_quota: return "logical-quota";
    case Errc::raw_quota: return "raw-quota";
    case Errc::no_space: return "no-space";
    case Errc::critical_watermark: return "critical-watermark";
    case Errc::repair_reserve: return "repair-reserve";
    case Errc::cluster_reserve_frozen: return "cluster-reserve-frozen";
    case Errc::capacity_overflow: return "capacity-overflow";
    case Errc::operation_conflict: return "operation-conflict";
    case Errc::unknown_operation: return "unknown-operation";
    case Errc::terminal_operation: return "terminal-operation";
    case Errc::accounting_underflow: return "accounting-underflow";
    case Errc::wal_io_error: return "wal-io-error";
  }
  return "unknown";
}

[[nodiscard]] int to_errno(Errc error) noexcept;

struct Decision {
  Errc error{Errc::none};
  Lifecycle lifecycle{Lifecycle::held};
  bool replayed{};
  bool may_stage{};
  bool charge_retained{};
  Amounts charge;
  reserve::Status capacity;

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == Errc::none;
  }
};

struct ReclaimDecision {
  Errc error{Errc::none};
  bool replayed{};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == Errc::none;
  }
};

struct CoordinatorOptions {
  std::filesystem::path wal_dir{};
  platform::wal::WalOptions wal_options{};
  std::size_t max_completed_operations{kDefaultMaxCompletedOperations};
  AutoVersionShedFn auto_shed_versions_fn{};
};

struct OpenResult {
  std::shared_ptr<class Coordinator> coordinator;
  Errc error{Errc::none};

  [[nodiscard]] explicit operator bool() const noexcept {
    return error == Errc::none;
  }
};

class Coordinator final {
 public:
  [[nodiscard]] static OpenResult open(
      std::vector<QuotaAccount> quotas,
      std::vector<reserve::DeviceConfig> devices,
      CoordinatorOptions options = {});
  [[nodiscard]] static OpenResult open(
      DirectoryId directory,
      const platform::cluster::CapacitySnapshot& capacity,
      CoordinatorOptions options = {});
  [[nodiscard]] static OpenResult open_durable(
      const std::filesystem::path& wal_dir, std::vector<QuotaAccount> quotas,
      std::vector<reserve::DeviceConfig> devices,
      CoordinatorOptions options = {});
  ~Coordinator();

  Coordinator(const Coordinator&) = delete;
  Coordinator& operator=(const Coordinator&) = delete;

  [[nodiscard]] Decision admit(const WriteRequest& request);
  [[nodiscard]] Decision begin_staging(OperationId operation);
  [[nodiscard]] Decision resolve(OperationId operation, Outcome outcome);
  [[nodiscard]] ReclaimDecision reclaim(const ReclaimRequest& request);

  [[nodiscard]] Errc replace_quota(QuotaAccount authoritative);
  [[nodiscard]] std::optional<QuotaSnapshot> quota(
      DirectoryId directory) const;
  [[nodiscard]] std::optional<Lifecycle> operation(
      OperationId operation) const;
  [[nodiscard]] std::vector<reserve::DeviceSnapshot> devices() const;

  // Device version_retained_raw_bytes tracking included inside physical device
  // used_bytes so versioning never encroaches on 90% critical watermark or
  // urgent_repair_reserve_bytes.
  [[nodiscard]] reserve::Status retain_device_version_bytes(
      std::string_view device_id, std::uint64_t bytes,
      bool allow_auto_shed = true);
  [[nodiscard]] reserve::Status reclaim_device_version_bytes(
      std::string_view device_id, std::uint64_t bytes);
  [[nodiscard]] std::uint64_t device_version_retained_bytes(
      std::string_view device_id) const;
  void set_auto_shed_versions_fn(AutoVersionShedFn fn);

  // Bounded map pruning & durable hfs_wal checkpointing.
  std::size_t prune_completed(std::size_t keep_at_most = 0);
  [[nodiscard]] Errc checkpoint_wal();
  [[nodiscard]] std::size_t active_write_count() const;
  [[nodiscard]] std::size_t tracked_write_count() const;
  [[nodiscard]] std::size_t tracked_reclaim_count() const;

  [[nodiscard]] reserve::Status hold_urgent_repair(
      const std::vector<reserve::DeviceCharge>& charges);
  [[nodiscard]] reserve::Status commit_urgent_repair(
      const std::vector<reserve::DeviceCharge>& charges);
  [[nodiscard]] reserve::Status release_urgent_repair(
      const std::vector<reserve::DeviceCharge>& charges);

 private:
  struct Impl;
  explicit Coordinator(std::unique_ptr<Impl> implementation);
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] QuotaAccount from_namespace_quota(
    const namespace_quota::QuotaStatus& status,
    std::uint64_t quota_generation);

}  // namespace harnessfs::quota::admission
