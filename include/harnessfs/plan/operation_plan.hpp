#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::plan {

inline constexpr std::size_t kMaxReplayLedgerBytes = 16ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t kMaxPlanCatalogBytes = 64ULL * 1024ULL * 1024ULL;

enum class Errc : std::uint8_t {
  none = 0,
  invalid_plan,
  unplanned,
  stale,
  cluster_mismatch,
  device_mismatch,
  baseline_mismatch,
  movement_mismatch,
  replayed,
  ledger_error,
  mutation_failed,
};

[[nodiscard]] std::string_view to_string(Errc error) noexcept;

struct Error {
  Errc code{Errc::none};
  int system_error{};
  std::string detail;
  friend bool operator==(const Error&, const Error&) = default;
};

struct ClusterIdentity {
  std::string cluster_id;
  std::uint64_t config_epoch{};
  friend bool operator==(const ClusterIdentity&, const ClusterIdentity&) =
      default;
};

// Paths are deliberately absent. A device is bound by its stable hardware
// identity, owning node, immutable capacity observation, and identity epoch.
struct DeviceIdentity {
  std::string node_id;
  std::string stable_id;
  std::uint64_t capacity_bytes{};
  std::uint64_t identity_epoch{};
  friend bool operator==(const DeviceIdentity&, const DeviceIdentity&) =
      default;
};

struct Baseline {
  std::uint64_t topology_epoch{};
  std::string state_digest;
  friend bool operator==(const Baseline&, const Baseline&) = default;
};

struct Movement {
  std::string content_digest;
  std::string source_device_id;
  std::string destination_device_id;
  std::uint64_t bytes{};
  friend bool operator==(const Movement&, const Movement&) = default;
};

struct PlanSpec {
  std::uint32_t schema_version{1};
  std::string operation;
  ClusterIdentity cluster;
  std::vector<DeviceIdentity> devices;
  Baseline baseline;
  std::vector<Movement> expected_movement;
  std::uint64_t issued_at_unix_seconds{};
  std::uint64_t expires_at_unix_seconds{};
};

class OperationPlan;
struct PlanResult;

// OperationPlan is an immutable, copyable value. Creation validates and
// canonicalizes the specification before calculating its content address.
class OperationPlan {
 public:
  [[nodiscard]] static PlanResult create(PlanSpec specification);

  OperationPlan(const OperationPlan&) noexcept = default;
  OperationPlan(OperationPlan&&) noexcept = default;
  OperationPlan& operator=(const OperationPlan&) noexcept = default;
  OperationPlan& operator=(OperationPlan&&) noexcept = default;
  ~OperationPlan() = default;

  [[nodiscard]] std::uint32_t schema_version() const noexcept;
  [[nodiscard]] std::string_view operation() const noexcept;
  [[nodiscard]] const ClusterIdentity& cluster() const noexcept;
  [[nodiscard]] const std::vector<DeviceIdentity>& devices() const noexcept;
  [[nodiscard]] const Baseline& baseline() const noexcept;
  [[nodiscard]] const std::vector<Movement>& expected_movement() const noexcept;
  [[nodiscard]] std::uint64_t issued_at_unix_seconds() const noexcept;
  [[nodiscard]] std::uint64_t expires_at_unix_seconds() const noexcept;
  [[nodiscard]] std::string_view id() const noexcept;
  [[nodiscard]] std::string_view canonical_json() const noexcept;

  friend bool operator==(const OperationPlan& left,
                         const OperationPlan& right) noexcept {
    return left.id() == right.id() &&
           left.canonical_json() == right.canonical_json();
  }

 private:
  struct Data;
  explicit OperationPlan(std::shared_ptr<const Data> data) noexcept;
  std::shared_ptr<const Data> data_;
};

struct PlanResult {
  std::optional<OperationPlan> plan;
  Error error;
  [[nodiscard]] explicit operator bool() const noexcept;
};

inline PlanResult::operator bool() const noexcept {
  return plan.has_value();
}

// A confirmation is a fresh observation, not a second mutable plan. The
// executor requires every field to equal the staged immutable plan.
struct Confirmation {
  std::string plan_id;
  ClusterIdentity cluster;
  std::vector<DeviceIdentity> devices;
  Baseline baseline;
  std::vector<Movement> expected_movement;
};

class PlanCatalog {
 public:
  [[nodiscard]] Error stage(const OperationPlan& plan);
  [[nodiscard]] std::optional<OperationPlan> find(
      std::string_view plan_id) const;
  [[nodiscard]] std::size_t size() const;

 private:
  mutable std::mutex mutex_;
  std::map<std::string, OperationPlan, std::less<>> plans_;
};

enum class ClaimDisposition : std::uint8_t {
  claimed = 1,
  replayed = 2,
  failed = 3,
};

struct ClaimResult {
  ClaimDisposition disposition{ClaimDisposition::failed};
  int system_error{};
  std::string detail;
};

class ReplayLedger {
 public:
  virtual ~ReplayLedger() = default;

  // claim() must atomically and durably change an unseen plan ID to seen.
  // It is called only after every identity/freshness comparison succeeds and
  // always before the mutation callback.
  [[nodiscard]] virtual ClaimResult claim(std::string_view plan_id) = 0;
};

class MemoryReplayLedger final : public ReplayLedger {
 public:
  [[nodiscard]] ClaimResult claim(std::string_view plan_id) override;
  [[nodiscard]] std::size_t size() const;

 private:
  mutable std::mutex mutex_;
  std::map<std::string, bool, std::less<>> claimed_;
};

// The file ledger uses hfs_wal (O_NOFOLLOW | O_CLOEXEC, sidecar FileLock,
// bounded pre-allocated reads, and 0600 CSPRNG atomic rewrite with full
// barrier sync). Sharing the same file between processes preserves replay
// rejection across restarts.
class FileReplayLedger final : public ReplayLedger {
 public:
  explicit FileReplayLedger(
      std::filesystem::path path,
      std::size_t max_bytes = kMaxReplayLedgerBytes);
  [[nodiscard]] ClaimResult claim(std::string_view plan_id) override;

 private:
  std::filesystem::path path_;
  std::size_t max_bytes_{kMaxReplayLedgerBytes};
  std::mutex process_mutex_;
};

// DurablePlanCatalog records the exact canonical bytes emitted to an operator
// using hfs_wal durable atomic rewrites, O_NOFOLLOW | O_CLOEXEC, FileLock, and
// bounded reads. check_staged() therefore distinguishes possession of a
// guessed/recomputed digest from an operation that was actually planned.
class DurablePlanCatalog {
 public:
  explicit DurablePlanCatalog(
      std::filesystem::path path,
      std::size_t max_bytes = kMaxPlanCatalogBytes);
  [[nodiscard]] Error stage(const OperationPlan& plan);
  [[nodiscard]] Error check_staged(const OperationPlan& plan);

 private:
  std::filesystem::path path_;
  std::size_t max_bytes_{kMaxPlanCatalogBytes};
  std::mutex process_mutex_;
};

struct MutationResult {
  bool committed{};
  std::string detail;
};

struct Receipt {
  std::string plan_id;
  std::string operation;
  std::string detail;
};

struct ApplyResult {
  std::optional<Receipt> receipt;
  Error error;
  [[nodiscard]] explicit operator bool() const noexcept {
    return receipt.has_value();
  }
};

using Mutation = std::function<MutationResult(const OperationPlan&)>;

class ExecutionGate {
 public:
  ExecutionGate(const PlanCatalog& catalog, ReplayLedger& ledger)
      : catalog_(catalog), ledger_(ledger) {}

  // now is supplied by the caller so tests and replicated control paths can
  // use one authoritative clock observation. The callback is unreachable for
  // invalid, unplanned, stale, mismatched, or replayed confirmations.
  [[nodiscard]] ApplyResult apply(const Confirmation& confirmation,
                                  std::uint64_t now_unix_seconds,
                                  Mutation mutation) const;

 private:
  const PlanCatalog& catalog_;
  ReplayLedger& ledger_;
};

[[nodiscard]] bool valid_sha256(std::string_view value) noexcept;
[[nodiscard]] Confirmation confirmation_for(const OperationPlan& plan);

}  // namespace harnessfs::plan
