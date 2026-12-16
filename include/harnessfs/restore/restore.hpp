#pragma once

#include <harnessfs/backup/sink/sink.hpp>
#include <harnessfs/restore/backup_restore.hpp>
#include <harnessfs/restore/quorum_salvage.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::restore {

using backup::inventory::BoundState;
using backup::inventory::Bytes;
using backup::inventory::Digest256;
using backup::inventory::Entry;
using backup::inventory::LogicalObjectId;
using backup::inventory::Uuid;

inline constexpr std::uint32_t kMinimumCommunityTopology = 2;
inline constexpr std::uint32_t kMaximumCommunityTopology = 4;
inline constexpr std::uint64_t kMetadataRpoTargetSeconds = 24U * 60U * 60U;

enum class Errc : std::uint8_t {
  none = 0,
  invalid_argument,
  unsupported_topology,
  repository_io,
  corrupt_repository,
  no_valid_chain,
  ambiguous_chain,
  target_not_empty,
  source_mismatch,
  stale_credential,
  not_serving,
  conflict,
  key_reuse,
  epoch_exhausted,
  incomplete,
  interrupted,
  rpo_exceeded,
};

[[nodiscard]] constexpr std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_argument: return "invalid_argument";
    case Errc::unsupported_topology: return "unsupported_topology";
    case Errc::repository_io: return "repository_io";
    case Errc::corrupt_repository: return "corrupt_repository";
    case Errc::no_valid_chain: return "no_valid_chain";
    case Errc::ambiguous_chain: return "ambiguous_chain";
    case Errc::target_not_empty: return "target_not_empty";
    case Errc::source_mismatch: return "source_mismatch";
    case Errc::stale_credential: return "stale_credential";
    case Errc::not_serving: return "not_serving";
    case Errc::conflict: return "conflict";
    case Errc::key_reuse: return "key_reuse";
    case Errc::epoch_exhausted: return "epoch_exhausted";
    case Errc::incomplete: return "incomplete";
    case Errc::interrupted: return "interrupted";
    case Errc::rpo_exceeded: return "rpo_exceeded";
  }
  return "unknown";
}

struct Error {
  Errc code{Errc::none};
  std::size_t index{};
  std::string detail;
};

template <class T>
class Result {
 public:
  static Result success(T value) {
    Result result;
    result.value_.emplace(std::move(value));
    return result;
  }
  static Result failure(Errc code, std::size_t index = 0,
                        std::string detail = {}) {
    Result result;
    result.error_ = {code, index, std::move(detail)};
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

struct RecoveryTiming {
  std::uint64_t selected_backup_completed_unix_seconds{};
  std::uint64_t disaster_declared_unix_seconds{};
  std::uint64_t restore_started_unix_seconds{};
  std::uint64_t serving_unix_seconds{};
  std::uint64_t maximum_measured_schedule_gap_seconds{};

  friend constexpr bool operator==(const RecoveryTiming&,
                                   const RecoveryTiming&) = default;
};

struct RecoveryObjectives {
  std::uint64_t metadata_rpo_seconds{};
  std::uint64_t restore_rto_seconds{};
  std::uint64_t maximum_schedule_gap_seconds{};
  std::uint64_t metadata_rpo_target_seconds{kMetadataRpoTargetSeconds};
  bool rpo_target_met{};
};

[[nodiscard]] Result<RecoveryObjectives> evaluate_objectives(
    const RecoveryTiming&);

struct Selection {
  Digest256 manifest_digest{};
  Digest256 selected_root{};
  BoundState state;
  std::vector<Entry> entries;
  std::size_t chain_length{};
  std::size_t invalid_candidates{};
  std::uint64_t bytes_verified{};
};

// Every listed manifest is treated as a possible retained-chain head. Each
// candidate is independently signature-, ancestry-, inventory-, and content-
// verified. Selection fails on a tie at the newest namespace sequence.
[[nodiscard]] Result<Selection> select_newest_valid(
    const backup::sink::Protocol&, const backup::exporter::RootVerifier&,
    const Uuid& expected_source_cluster);

enum class Phase : std::uint8_t {
  empty = 0,
  restoring,
  read_only,
  serving,
  fenced,
};

enum class MutationKind : std::uint8_t {
  namespace_update = 1,
  content_write,
  repair,
  deletion,
  publication,
};

struct Credential {
  Uuid cluster_uuid{};
  std::uint64_t configuration_epoch{};
  Digest256 credential_key_id{};

  friend constexpr bool operator==(const Credential&,
                                   const Credential&) = default;
};

struct MutationRequest {
  Credential credential;
  Digest256 operation_id{};
  MutationKind kind{MutationKind::namespace_update};
};

struct MutationReceipt {
  bool changed{};
  std::uint64_t committed_mutations{};
};

struct ClusterStatus {
  Phase phase{Phase::empty};
  std::uint32_t topology_nodes{};
  Uuid cluster_uuid{};
  Uuid restored_source_cluster{};
  std::uint64_t configuration_epoch{};
  Digest256 credential_key_id{};
  Digest256 fencing_key_id{};
  Digest256 selected_manifest{};
  Digest256 selected_root{};
  Digest256 restoration_id{};
  std::uint64_t namespace_sequence{};
  std::size_t imported_objects{};
  std::size_t expected_objects{};
  std::uint64_t committed_mutations{};
};

// Cluster is the deterministic restore/fencing state machine used by the
// daemon control adapter. Empty targets have no UUID, epoch, keys, or content.
class Cluster final {
 public:
  [[nodiscard]] static Result<Cluster> make_active(
      Uuid cluster_uuid, std::uint64_t configuration_epoch,
      Digest256 credential_key_id, Digest256 fencing_key_id,
      std::uint32_t topology_nodes);
  [[nodiscard]] static Result<Cluster> make_empty(
      std::uint32_t topology_nodes);

  [[nodiscard]] ClusterStatus status() const;
  [[nodiscard]] Result<Credential> current_credential() const;
  [[nodiscard]] Result<MutationReceipt> authorize_and_apply(
      const MutationRequest&);
  [[nodiscard]] const std::optional<BoundState>& restored_state() const
      noexcept;
  [[nodiscard]] const std::vector<Entry>& restored_entries() const noexcept;

 private:
  friend class Engine;

  [[nodiscard]] Result<bool> fence(const Digest256& restoration_id);
  [[nodiscard]] Result<bool> begin_restore(
      const Selection&, const Digest256& restoration_id,
      const Uuid& new_cluster_uuid, std::uint64_t new_epoch,
      const Digest256& new_credential_key,
      const Digest256& new_fencing_key);
  [[nodiscard]] Result<bool> import_object(
      const Entry&, std::span<const std::uint8_t>);
  [[nodiscard]] Result<bool> reconcile(const Selection&);
  [[nodiscard]] Result<bool> activate(const Selection&);

  Phase phase_{Phase::empty};
  std::uint32_t topology_nodes_{};
  Uuid cluster_uuid_{};
  Uuid restored_source_cluster_{};
  std::uint64_t configuration_epoch_{};
  Digest256 credential_key_id_{};
  Digest256 fencing_key_id_{};
  Digest256 selected_manifest_{};
  Digest256 selected_root_{};
  Digest256 restoration_id_{};
  std::optional<BoundState> restored_state_;
  std::vector<Entry> restored_entries_;
  std::map<LogicalObjectId, Entry> imported_;
  std::set<Digest256> applied_operations_;
  std::uint64_t committed_mutations_{};
};

struct BootstrapRequest {
  Digest256 operation_id{};
  Digest256 rotation_entropy{};
  RecoveryTiming timing;
  bool interrupt_after_source_fence{};
  std::optional<std::size_t> interrupt_after_imported_objects;
};

struct BootstrapReport {
  bool changed{};
  Selection selection;
  RecoveryObjectives objectives;
  Credential replacement_credential;
  Digest256 replacement_fencing_key_id{};
  Digest256 restoration_id{};
  std::size_t objects_imported{};
  std::uint32_t topology_nodes{};
};

class Engine final {
 public:
  // Verification and all preflight gates precede mutation. Once admitted, the
  // old cluster is durably fenced before the replacement receives an identity.
  // A retry with the same operation ID and entropy resumes each transition;
  // different retry material conflicts and cannot revive either side.
  [[nodiscard]] Result<BootstrapReport> bootstrap(
      const backup::sink::Protocol& repository,
      const backup::exporter::RootVerifier& trust,
      const BootstrapRequest&, Cluster& source, Cluster& replacement) const;
};

using OffClusterRestoreEngine = backup_restore::OffClusterRestoreEngine;
using ReplacementCluster = backup_restore::ReplacementCluster;
using DirectoryBackupRepository = backup_restore::DirectoryBackupRepository;
using QuorumSalvageEngine = quorum_salvage::QuorumSalvageEngine;
using SalvagedCluster = quorum_salvage::SalvagedCluster;
using SalvageMode = quorum_salvage::SalvageMode;
using MountRecoveryMode = quorum_salvage::MountRecoveryMode;
using SalvageInventoryReport = quorum_salvage::SalvageInventoryReport;
using OperatorFenceAttestation = quorum_salvage::OperatorFenceAttestation;
using OperatorRecoveryCommit = quorum_salvage::OperatorRecoveryCommit;

[[nodiscard]] bool community_restore_control_contract() noexcept;
[[nodiscard]] bool unified_restore_engines_contract() noexcept;

}  // namespace harnessfs::restore
