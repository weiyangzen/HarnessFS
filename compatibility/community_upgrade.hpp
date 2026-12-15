#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::upgrade {

struct Version {
  std::uint16_t major{};
  std::uint16_t minor{};

  friend constexpr bool operator==(const Version&, const Version&) = default;
};

inline constexpr Version kPreviousMinor{1, 0};
inline constexpr Version kCurrentMinor{1, 1};
inline constexpr Version kCommunityV2Version{2, 0};
inline constexpr std::uint64_t kCurrentFormatFeature = 1ULL << 0U;
inline constexpr std::uint64_t kCommunityV2FeatureMask = 0x000000000000000FULL;
inline constexpr std::uint64_t kRetiredV21FeatureBits = 0x00000000000001C0ULL;
inline constexpr std::uint64_t kWave6ActiveFeatureBits = 0x0000000000000E30ULL;
inline constexpr std::uint64_t kWave6V22FullMask = 0x0000000000000E3FULL;
inline constexpr std::size_t kMaximumParticipants = 5;
inline constexpr std::size_t kMaximumIdentityBytes = 128;

[[nodiscard]] std::string to_string(Version version);
[[nodiscard]] bool supported_source(Version version) noexcept;
[[nodiscard]] bool supported_target(Version version) noexcept;
[[nodiscard]] std::uint64_t understood_format_features(
    Version version) noexcept;

[[nodiscard]] inline constexpr bool supported_v2_target(
    Version version) noexcept {
  return version == kCommunityV2Version;
}

[[nodiscard]] inline constexpr bool community_v2_feature_mask_valid(
    std::uint64_t mask) noexcept {
  if ((mask & kRetiredV21FeatureBits) != 0 ||
      (mask & ~kCommunityV2FeatureMask) != 0) {
    return false;
  }
  if ((mask & ~1ULL) != 0 && (mask & 1ULL) == 0) {
    return false;
  }
  return true;
}

[[nodiscard]] inline constexpr std::uint64_t understood_v2_format_features(
    Version version) noexcept {
  if (version == kCommunityV2Version) {
    return kCommunityV2FeatureMask;
  }
  if (version == kCurrentMinor) {
    return kCurrentFormatFeature;
  }
  return 0;
}

struct NodeState {
  std::string identity;
  Version version{kPreviousMinor};
  bool storage{true};
  bool voter{true};
  bool online{true};
  bool queues_drained{};
  bool self_test_passed{true};
  bool data_clean{true};
  std::uint64_t understood_features{};

  friend bool operator==(const NodeState&, const NodeState&) = default;
};

// Each entry names the failure domains holding one immutable shard. Upgrade
// preflight removes each participant in turn and proves at least data_shards
// remain readable. Full width is required before status may advertise writes
// for this layout.
struct LayoutState {
  std::string name;
  std::uint8_t data_shards{};
  std::uint8_t parity_shards{};
  std::vector<std::string> shard_nodes;

  friend bool operator==(const LayoutState&, const LayoutState&) = default;
};

struct SafetyEvidence {
  bool signed_package{};
  bool stable_topology_epoch{};
  bool snapshot_read_probe{};
  bool retained_generation_read_probe{};
  bool gc_proof_gate_enabled{};
  bool gc_delete_in_progress{};
  bool gc_reachability_proven{};
  bool gc_quorum_authorized{};
  bool gc_reader_grace_drained{};

  [[nodiscard]] bool gc_safe() const noexcept;
  [[nodiscard]] bool complete() const noexcept;

  friend bool operator==(const SafetyEvidence&,
                         const SafetyEvidence&) = default;
};

struct ClusterView {
  std::uint64_t topology_epoch{};
  std::vector<NodeState> nodes;
  std::vector<LayoutState> layouts;
  std::uint64_t active_format_features{};
  SafetyEvidence evidence;
};

struct Availability {
  std::uint8_t reachable_voters{};
  std::uint8_t quorum_size{};
  std::uint8_t reachable_storage{};
  bool metadata_quorum{};
  bool every_layout_readable{};
  bool every_layout_writable{};
  bool reads_available{};
  bool writes_available{};
};

[[nodiscard]] Availability assess_availability(
    const ClusterView& view,
    std::optional<std::string_view> additionally_offline = std::nullopt);

enum class Phase : std::uint8_t {
  preflight = 1,
  draining,
  installing,
  remounting,
  self_testing,
  waiting_clean,
  complete,
  rolling_back,
  rolled_back,
};

[[nodiscard]] std::string_view to_string(Phase phase) noexcept;

enum class CutPoint : std::uint8_t {
  preflight_validated = 1,
  queues_drained,
  package_installed,
  node_remounted,
  self_test_passed,
  node_clean,
  rollback_applied,
  format_gate_committed,
};

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  invalid_topology,
  unsupported_source,
  unsupported_target,
  preflight_rejected,
  stale_plan,
  no_operation,
  operation_in_progress,
  unsafe_state,
  port_failure,
  persistence_failure,
  injected_fault,
  rollback_blocked,
  feature_gate_rejected,
};

[[nodiscard]] std::string_view to_string(Errc error) noexcept;

struct Error {
  Errc code{Errc::none};
  std::string detail;

  friend bool operator==(const Error&, const Error&) = default;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }

  static Result failure(Errc code, std::string detail = {}) {
    Result result;
    result.error_ = {code, std::move(detail)};
    return result;
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return value_.has_value();
  }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const Error& error() const noexcept { return error_; }

 private:
  std::optional<T> value_;
  Error error_{};
};

struct UpgradePlan {
  std::uint32_t schema_version{1};
  std::string id;
  std::uint64_t topology_epoch{};
  Version source{};
  Version target{};
  std::string package_identity;
  std::string canary;
  std::vector<std::string> node_order;
  std::uint64_t initial_format_features{};

  friend bool operator==(const UpgradePlan&, const UpgradePlan&) = default;
};

struct UpgradeRecord {
  std::uint32_t schema_version{1};
  UpgradePlan plan;
  Phase phase{Phase::preflight};
  std::size_t node_index{};
  bool rollback_window_open{true};

  friend bool operator==(const UpgradeRecord&, const UpgradeRecord&) = default;
};

class RecordStore {
 public:
  virtual ~RecordStore() = default;
  [[nodiscard]] virtual Result<std::optional<UpgradeRecord>> load() = 0;
  [[nodiscard]] virtual bool store(const UpgradeRecord& record) = 0;
};

// Every operation must be idempotent. The coordinator writes the intent phase
// before invoking it and may invoke it again after a crash before record commit.
class ClusterPort {
 public:
  virtual ~ClusterPort() = default;
  [[nodiscard]] virtual Result<ClusterView> inspect() = 0;
  [[nodiscard]] virtual bool drain(std::string_view identity) = 0;
  [[nodiscard]] virtual bool install(std::string_view identity,
                                     Version target,
                                     std::string_view package_identity) = 0;
  [[nodiscard]] virtual bool remount(std::string_view identity) = 0;
  [[nodiscard]] virtual bool self_test(std::string_view identity) = 0;
  [[nodiscard]] virtual bool wait_clean(std::string_view identity) = 0;
  [[nodiscard]] virtual bool rollback(std::string_view identity,
                                      Version source) = 0;
  // Success means the format-feature bitset is committed through Raft, not
  // merely enabled in one process. Repetition of an applied bitset is safe.
  [[nodiscard]] virtual bool commit_format_features(
      std::uint64_t features) = 0;
};

using FaultHook = std::function<bool(CutPoint, const UpgradeRecord&)>;

class Coordinator {
 public:
  Coordinator(RecordStore& store, ClusterPort& cluster) noexcept;

  [[nodiscard]] static Result<UpgradePlan> plan(
      const ClusterView& view, Version target, std::string package_identity,
      std::string canary);
  [[nodiscard]] Result<UpgradeRecord> start(
      const UpgradePlan& plan, std::string_view confirmation);
  [[nodiscard]] Result<UpgradeRecord> advance(FaultHook fault_hook = {});
  [[nodiscard]] Result<UpgradeRecord> begin_rollback();
  [[nodiscard]] Result<UpgradeRecord> commit_format_features(
      std::uint64_t features, std::string_view confirmation,
      FaultHook fault_hook = {});
  [[nodiscard]] Result<std::optional<UpgradeRecord>> current();

 private:
  [[nodiscard]] Result<UpgradeRecord> persist(UpgradeRecord record);
  [[nodiscard]] Result<ClusterView> safe_view(
      const UpgradeRecord& record, bool require_current_available);

  RecordStore* store_;
  ClusterPort* cluster_;
};

}  // namespace harnessfs::upgrade
