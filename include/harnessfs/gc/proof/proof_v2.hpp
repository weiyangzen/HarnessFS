#pragma once
#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/gc/proof/proof.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/platform/wal/wal_log.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <vector>
namespace harnessfs::gc::proof {
// Six canonical ReferenceFence slots in 'HFGP' v2.0 (6 x 16 B = 96 B).
enum class GcFenceSlotV2 : std::size_t {
  snapshots = 0, open_pins = 1, open_version_pins = 2, directory_versions = 3, file_versions = 4,
  manifests_and_locators = 5, };
inline constexpr std::size_t kGcFenceSlotCountV2 = format::kGcReferenceFenceCount;
enum class ErrcV2 : std::uint8_t {
  none = 0, invalid_argument, busy, no_intent, intent_conflict, incomplete_proof, stale_proof, quorum_rejected,
  stale_authorization, receipt_mismatch, corrupt_state, unsupported_version, feature_mask_mismatch,
  activation_draining, resurrection_denied, throttled, io_error, injected_crash, };
[[nodiscard]] constexpr std::string_view to_string(ErrcV2 code) noexcept {
  switch (code) {
    case ErrcV2::none: return "none";
    case ErrcV2::invalid_argument: return "invalid_argument";
    case ErrcV2::busy: return "busy";
    case ErrcV2::no_intent: return "no_intent";
    case ErrcV2::intent_conflict: return "intent_conflict";
    case ErrcV2::incomplete_proof: return "incomplete_proof";
    case ErrcV2::stale_proof: return "stale_proof";
    case ErrcV2::quorum_rejected: return "quorum_rejected";
    case ErrcV2::stale_authorization: return "stale_authorization";
    case ErrcV2::receipt_mismatch: return "receipt_mismatch";
    case ErrcV2::corrupt_state: return "corrupt_state";
    case ErrcV2::unsupported_version: return "unsupported_version";
    case ErrcV2::feature_mask_mismatch: return "feature_mask_mismatch";
    case ErrcV2::activation_draining: return "activation_draining";
    case ErrcV2::resurrection_denied: return "resurrection_denied";
    case ErrcV2::throttled: return "throttled";
    case ErrcV2::io_error: return "io_error";
    case ErrcV2::injected_crash: return "injected_crash"; }
  return "unknown"; }
struct ErrorV2 {
  ErrcV2 code{ErrcV2::none};
  int system_error{};
  std::uint64_t detail{};
  friend constexpr bool operator==(const ErrorV2&, const ErrorV2&) = default; };
struct StatusV2 {
  ErrorV2 error{};
  [[nodiscard]] constexpr explicit operator bool() const noexcept { return error.code == ErrcV2::none; }
  [[nodiscard]] static constexpr StatusV2 success() noexcept { return {}; }
  [[nodiscard]] static constexpr StatusV2 failure(
      ErrcV2 code, int sys_err = 0, std::uint64_t detail = 0) noexcept { return {{code, sys_err, detail}}; } };
template <class T>
class ResultV2 {
 public: [[nodiscard]] static ResultV2 success(T value) {
    ResultV2 r;
    r.value_.emplace(std::move(value));
    return r; }
  [[nodiscard]] static ResultV2 failure(ErrcV2 code, int sys_err = 0, std::uint64_t detail = 0) {
    ResultV2 r;
    r.error_ = {code, sys_err, detail};
    return r; }
  [[nodiscard]] explicit operator bool() const noexcept { return value_.has_value(); }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }
  [[nodiscard]] const ErrorV2& error() const noexcept { return error_; }
 private: std::optional<T> value_{};
  ErrorV2 error_{}; };
enum class FeatureActivationPhaseV2 : std::uint8_t {
  idle = 0, activation_preparing = 1, draining_pending_v20_erases = 2, activation_committed = 3, };
struct TombstoneV2 {
  ObjectGeneration target{};
  std::uint64_t tombstone_seq{};
  std::uint64_t not_before_seq{};
  std::uint64_t cluster_epoch{};
  std::uint64_t required_grace_epoch{1};
  std::uint64_t estimated_bytes{4096};
  std::uint64_t extent_index{0};
  friend constexpr bool operator==(const TombstoneV2&, const TombstoneV2&) = default; };
struct FrozenReachabilityScanV2 {
  ObjectGeneration target{};
  std::uint64_t tombstone_seq{};
  std::uint64_t cluster_epoch{};
  std::uint64_t frozen_seq{};
  std::uint64_t reader_epoch{};
  std::uint64_t grace_drained_epoch{};
  std::array<format::ReferenceFenceV2, kGcFenceSlotCountV2> fences{};
  Digest256 state_digest{};
  [[nodiscard]] constexpr format::ReferenceFenceV2& fence(GcFenceSlotV2 slot) noexcept {
    return fences[static_cast<std::size_t>(slot)]; }
  [[nodiscard]] constexpr const format::ReferenceFenceV2& fence(GcFenceSlotV2 slot) const noexcept {
    return fences[static_cast<std::size_t>(slot)]; }
  friend constexpr bool operator==(const FrozenReachabilityScanV2&, const FrozenReachabilityScanV2&) = default; };
enum class IntentPhaseV2 : std::uint8_t {
  prepared = 1, authorized = 2, complete = 3, cancelled_for_activation = 4, };
struct DeletionReceiptV2 {
  IntentId intent_id{};
  ObjectGeneration target{};
  Digest256 blake3_proof{};
  Digest256 target_digest{};
  Uuid storage_node{};
  std::uint64_t receipt_sequence{};
  std::uint32_t shards_erased{};
  ReceiptOutcome outcome{ReceiptOutcome::deleted};
  friend constexpr bool operator==(const DeletionReceiptV2&, const DeletionReceiptV2&) = default; };
struct IntentRecordV2 {
  IntentPhaseV2 phase{IntentPhaseV2::prepared};
  IntentId intent_id{};
  std::uint64_t authorized_feature_mask{format::kCommunityV2FullMask};
  TombstoneV2 tombstone{};
  FrozenReachabilityScanV2 scan{};
  format::GcProofV2 hfgp_proof{};
  DeletionReceiptV2 receipt{};
  friend bool operator==(const IntentRecordV2&, const IntentRecordV2&) = default; };
struct GcReportV2 {
  IntentId intent_id{};
  IntentPhaseV2 phase{IntentPhaseV2::prepared};
  bool resumed{false};
  bool reclaimed{false};
  bool reused_persisted_authorization{false};
  DeletionReceiptV2 receipt{}; };
struct ActivationDrainReportV2 {
  std::size_t completed_authorized{};
  std::size_t cancelled_prepared{};
  std::size_t remaining_pending{}; };
[[nodiscard]] ErrcV2 validate_scan_v2(const TombstoneV2& tombstone, const FrozenReachabilityScanV2& scan) noexcept;
[[nodiscard]] ResultV2<format::GcProofV2> assemble_unsigned_hfgp_v20(
    const TombstoneV2& tombstone, const FrozenReachabilityScanV2& scan,
    std::uint64_t committed_mask = format::kCommunityV2FullMask);
[[nodiscard]] ErrcV2 verify_authorized_hfgp_v20(const TombstoneV2& tombstone, const format::GcProofV2& proof,
    const format::ResolvedVoterConfig& old_cfg,
    const std::optional<format::ResolvedVoterConfig>& new_cfg = std::nullopt,
    std::uint64_t committed_mask = format::kCommunityV2FullMask,
    const platform::ports::CapabilityAuthPort* auth_port = nullptr);
// Durable WAL-backed intent journal ('hfs_wal') + read-only legacy 'HFSGCP' v1 inspect.
class WalIntentJournalV2 final {
 public: ~WalIntentJournalV2() = default;
  WalIntentJournalV2(WalIntentJournalV2&&) = delete;
  WalIntentJournalV2& operator=(WalIntentJournalV2&&) = delete;
  WalIntentJournalV2(const WalIntentJournalV2&) = delete;
  WalIntentJournalV2& operator=(const WalIntentJournalV2&) = delete;
  [[nodiscard]] static ResultV2<std::unique_ptr<WalIntentJournalV2>> open(const std::filesystem::path& dir,
      platform::wal::WalOptions options = {});
  [[nodiscard]] ResultV2<std::optional<IntentRecordV2>> load(const IntentId& intent_id) const;
  [[nodiscard]] StatusV2 store(const IntentRecordV2& record);
  [[nodiscard]] std::vector<IntentRecordV2> list_pending_v20_intents() const;
  [[nodiscard]] static ResultV2<format::LegacyGcProofV1>
  decode_legacy_v1_bytes(std::span<const std::uint8_t> bytes);
 private: WalIntentJournalV2(std::unique_ptr<platform::wal::WalLog> wal,
                     std::map<IntentId, IntentRecordV2> records);
  mutable std::mutex mu_;
  std::unique_ptr<platform::wal::WalLog> wal_;
  std::map<IntentId, IntentRecordV2> records_; };
// Abstract reachability & anti-resurrection metadata source port.
class GcReachabilitySourcePortV2 {
 public: virtual ~GcReachabilitySourcePortV2() = default;
  [[nodiscard]] virtual std::uint64_t committed_feature_mask() const noexcept = 0;
  [[nodiscard]] virtual FeatureActivationPhaseV2 activation_phase() const noexcept = 0;
  [[nodiscard]] virtual std::uint64_t current_cluster_epoch() const noexcept = 0;
  [[nodiscard]] virtual ResultV2<FrozenReachabilityScanV2> freeze_six_fences(const TombstoneV2& tombstone) = 0;
  // Commits tombstone & delete authorization atomically inside metadata Raft,
  // enforcing both non-reachability at commit time and anti-resurrection thereafter.
  [[nodiscard]] virtual ResultV2<format::GcProofV2> commit_and_certify_hfgp_v20(
      const IntentId& intent_id, const TombstoneV2& tombstone, const FrozenReachabilityScanV2& scan) = 0;
  [[nodiscard]] virtual ResultV2<bool> confirm_authorization_current(
      const TombstoneV2& tombstone, const format::GcProofV2& proof, std::uint64_t authorized_feature_mask) = 0;
  [[nodiscard]] virtual StatusV2 mark_object_erased(const ObjectGeneration& target, std::uint64_t receipt_seq) = 0;
};
struct VoterConfigurationSnapshotV2 {
  Uuid cluster_uuid{};
  Uuid cell_uuid{};
  Digest256 authority_scope_id{};
  std::uint64_t authority_epoch{1};
  std::uint64_t config_epoch{1};
  format::ResolvedVoterConfig old_config{};
  std::optional<format::ResolvedVoterConfig> new_config{}; };
using VoterConfigProviderFn = std::function<VoterConfigurationSnapshotV2()>;
struct StorageTargetShardEndpointV2 {
  Uuid storage_node_uuid{};
  std::uint8_t shard_index{};
  platform::ports::StorageTargetPort* port{nullptr}; };
// DeletionTarget wired through StorageTargetPort::erase() +
// MetricsAndBudgetPort::SchedulerBudgetPort (BackgroundTier::cleaner_gc).
class StoragePortDeletionTargetV2 final {
 public: StoragePortDeletionTargetV2(std::vector<StorageTargetShardEndpointV2> targets,
      VoterConfigProviderFn voter_provider, platform::ports::MetricsAndBudgetPort* budget_port = nullptr,
      const platform::ports::CapabilityAuthPort* auth_port = nullptr);
  [[nodiscard]] ResultV2<DeletionReceiptV2> erase_once(const IntentId& intent_id, const TombstoneV2& tombstone,
      const format::GcProofV2& proof, std::uint64_t committed_mask);
  [[nodiscard]] std::uint64_t physical_erase_calls() const noexcept;
  [[nodiscard]] std::uint64_t budget_grants_acquired() const noexcept;
  [[nodiscard]] std::uint64_t budget_grants_released() const noexcept;
 private: mutable std::mutex mu_;
  std::vector<StorageTargetShardEndpointV2> targets_;
  VoterConfigProviderFn voter_provider_;
  platform::ports::MetricsAndBudgetPort* budget_port_{nullptr};
  const platform::ports::CapabilityAuthPort* auth_port_{nullptr};
  std::map<IntentId, DeletionReceiptV2> completed_receipts_;
  std::uint64_t next_receipt_seq_{1};
  std::uint64_t physical_erase_calls_{0};
  std::uint64_t budget_acquired_{0};
  std::uint64_t budget_released_{0}; };
class CoordinatorV2 final {
 public: CoordinatorV2(WalIntentJournalV2& journal, GcReachabilitySourcePortV2& metadata,
                StoragePortDeletionTargetV2& target) noexcept;
  [[nodiscard]] ResultV2<GcReportV2> start(const IntentId& intent_id, const TombstoneV2& tombstone,
      FaultHook fault_hook = {});
  [[nodiscard]] ResultV2<GcReportV2> resume(const IntentId& intent_id, FaultHook fault_hook = {});
  [[nodiscard]] ResultV2<ActivationDrainReportV2> drain_for_feature_activation(FaultHook fault_hook = {});
 private: [[nodiscard]] ResultV2<GcReportV2> drive(IntentRecordV2 record, bool resumed, FaultHook& fault_hook);
  WalIntentJournalV2* journal_;
  GcReachabilitySourcePortV2* metadata_;
  StoragePortDeletionTargetV2* target_; };
}  // namespace harnessfs::gc::proof
