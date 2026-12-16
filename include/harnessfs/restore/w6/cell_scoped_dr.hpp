#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/platform/ports/w6/ports_w6.hpp>
#include <harnessfs/restore/backup_restore.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::restore::w6 {

enum class DrProtectionClass : std::uint8_t {
  intra_cell_product_raid_only = 1,
  cross_cell_disaster_recovery = 2,
};

enum class DrDiagnosticCode : std::uint8_t {
  none = 0,
  data_unavailable = 1,
  path_not_in_namespace = 2,
  same_cell_not_whole_cell_dr = 3,
  corrupt_dag_or_signature = 4,
  unverified_object_blocked = 5,
};

[[nodiscard]] constexpr std::string_view to_diagnostic_tag(DrDiagnosticCode code) noexcept {
  switch (code) {
    case DrDiagnosticCode::none:
      return "OK";
    case DrDiagnosticCode::data_unavailable:
      return "DATA_UNAVAILABLE";
    case DrDiagnosticCode::path_not_in_namespace:
      return "PATH_NOT_IN_NAMESPACE";
    case DrDiagnosticCode::same_cell_not_whole_cell_dr:
      return "SAME_CELL_NOT_WHOLE_CELL_DR";
    case DrDiagnosticCode::corrupt_dag_or_signature:
      return "CORRUPT_DAG_OR_SIGNATURE";
    case DrDiagnosticCode::unverified_object_blocked:
      return "UNVERIFIED_OBJECT_BLOCKED";
  }
  return "UNKNOWN_DR_DIAGNOSTIC";
}

struct BackupSinkPlacementV22 {
  format::Uuid sink_cluster_uuid{};
  format::Uuid sink_cell_uuid{};
  std::string fault_domain_id{};
  std::filesystem::path repository_directory{};
  friend bool operator==(const BackupSinkPlacementV22&, const BackupSinkPlacementV22&) = default;
};

struct ExportedBlobPayloadV22 {
  format::Digest256 blob_cid{};
  std::uint64_t logical_bytes{};
  bool payload_present{true};
  format::Bytes logical_payload{};
  friend bool operator==(const ExportedBlobPayloadV22&, const ExportedBlobPayloadV22&) = default;
};

struct ExportedPathBindingV22 {
  std::string canonical_path{};
  format::VersionRecordV2 version_record{};
  format::Digest256 blob_cid{};
  std::uint64_t object_generation{1};
  friend bool operator==(const ExportedPathBindingV22&, const ExportedPathBindingV22&) = default;
};

struct ExportedRefBindingV22 {
  format::Uuid repository_id{};
  std::string ref_name{};
  std::uint64_t ref_generation{1};
  format::Digest256 head_commit_id{};
  friend bool operator==(const ExportedRefBindingV22&, const ExportedRefBindingV22&) = default;
};

struct CellScopedBackupSourceV22 {
  format::Uuid origin_cluster_uuid{};
  format::Uuid source_cluster_uuid{};
  format::Uuid source_cell_uuid{};
  format::Digest256 source_authority_scope_id{};
  std::uint64_t source_authority_epoch{1};
  std::string source_fault_domain_id{};
  std::uint64_t exported_at_unix_s{1};

  format::w6::ProductRaidGeometryV22 source_geometry{};
  std::vector<format::w6::ProductStripeLayoutV22> source_layouts{};
  std::vector<format::w6::PackedContainerV22> packed_containers{};
  std::vector<format::w6::ProductTransitionPlanV22> active_transition_plans{};

  std::vector<std::pair<format::Digest256, format::w6::HfdtNodeV21>> hfdt_nodes{};
  std::vector<std::pair<format::Digest256, format::w6::CommitRecordV21>> hfcm_commits{};
  std::vector<std::pair<format::Digest256, format::w6::CollabEventV21>> hfev_events{};
  std::map<format::Digest256, platform::ports::Ed25519PublicKey> hfev_actor_public_keys{};
  std::vector<ExportedRefBindingV22> repository_refs{};
  std::vector<ExportedPathBindingV22> path_bindings{};
  std::vector<ExportedBlobPayloadV22> blobs{};
};

struct CellBackupExportReceiptV22 {
  format::Digest256 manifest_digest{};
  format::Uuid origin_cluster_uuid{};
  format::Uuid source_cell_uuid{};
  format::Digest256 source_geometry_id{};
  DrProtectionClass protection_class{DrProtectionClass::cross_cell_disaster_recovery};
  std::uint32_t exported_commits{};
  std::uint32_t exported_trees{};
  std::uint32_t exported_events{};
  std::uint32_t exported_paths{};
  std::uint32_t unavailable_blobs{};
  friend bool operator==(const CellBackupExportReceiptV22&,
                         const CellBackupExportReceiptV22&) = default;
};

struct CellWipeRestoreConfigV22 {
  format::Digest256 manifest_digest{};
  format::Uuid expected_origin_cluster_uuid{};
  format::Uuid target_cluster_uuid{};
  format::Uuid target_cell_uuid{};
  format::Digest256 target_authority_scope_id{};
  std::uint64_t target_authority_epoch{};
  std::uint64_t target_layout_epoch{1};
  std::uint64_t target_placement_epoch{1};
  std::uint64_t target_allocation_gen{1};
  format::w6::ProductRaidGeometryV22 target_geometry{};
  bool verify_stripes_on_restore{true};
};

struct DrPathInventoryEntryV22 {
  std::string canonical_path{};
  platform::ports::w6::DrPathInventoryStatus status{
      platform::ports::w6::DrPathInventoryStatus::unverified};
  format::Uuid origin_cluster_uuid{};
  format::Digest256 version_id{};
  format::Digest256 blob_cid{};
  std::uint64_t logical_bytes{};
  std::uint32_t stripe_count{};
  std::uint32_t healthy_shards{};
  std::uint32_t total_expected_shards{};
  friend bool operator==(const DrPathInventoryEntryV22&, const DrPathInventoryEntryV22&) = default;
};

struct DrInventorySummaryV22 {
  std::uint32_t complete_count{};
  std::uint32_t degraded_count{};
  std::uint32_t unavailable_count{};
  std::uint32_t unverified_count{};
  std::vector<DrPathInventoryEntryV22> entries{};
  friend bool operator==(const DrInventorySummaryV22&, const DrInventorySummaryV22&) = default;
};

struct DrReadOutcomeV22 {
  DrDiagnosticCode diagnostic{DrDiagnosticCode::none};
  int posix_errno{0};
  platform::ports::w6::DrPathInventoryStatus inventory_status{
      platform::ports::w6::DrPathInventoryStatus::unverified};
  format::Bytes payload{};
  std::string message{};

  [[nodiscard]] bool ok() const noexcept {
    return diagnostic == DrDiagnosticCode::none && posix_errno == 0;
  }
};

[[nodiscard]] platform::ports::Status validate_cross_cell_dr_placement(
    const format::Uuid& source_cluster_uuid, const format::Uuid& source_cell_uuid,
    std::string_view source_fault_domain_id, const BackupSinkPlacementV22& sink,
    DrProtectionClass requested_protection);

class RestoredCellHandleV22 {
 public:
  ~RestoredCellHandleV22();
  RestoredCellHandleV22(const RestoredCellHandleV22&) = delete;
  RestoredCellHandleV22& operator=(const RestoredCellHandleV22&) = delete;

  [[nodiscard]] format::Uuid origin_cluster_uuid() const noexcept;
  [[nodiscard]] format::Uuid target_cluster_uuid() const noexcept;
  [[nodiscard]] format::Uuid target_cell_uuid() const noexcept;
  [[nodiscard]] format::Digest256 source_geometry_id() const noexcept;
  [[nodiscard]] format::Digest256 target_geometry_id() const noexcept;

  [[nodiscard]] platform::ports::Result<DrPathInventoryEntryV22> stat_restored_path(
      std::string_view canonical_path) const;

  [[nodiscard]] DrReadOutcomeV22 read_restored_path(
      std::string_view canonical_path,
      const platform::ports::w6::ProductErasureCodecPort& codec) const;

  [[nodiscard]] DrReadOutcomeV22 read_restored_tree_path(
      const format::Digest256& commit_id, std::string_view repo_relative_path,
      const platform::ports::w6::ProductErasureCodecPort& codec) const;

  [[nodiscard]] platform::ports::Status scrub_and_verify(
      const platform::ports::w6::ProductErasureCodecPort& codec);

  [[nodiscard]] DrInventorySummaryV22 snapshot_inventory() const;

  [[nodiscard]] platform::ports::Result<format::VersionRecordV2> lookup_version_record(
      std::string_view canonical_path) const;
  [[nodiscard]] platform::ports::Result<format::w6::CommitRecordV21> lookup_commit(
      const format::Digest256& commit_id) const;
  [[nodiscard]] platform::ports::Result<format::w6::HfdtNodeV21> lookup_tree_node(
      const format::Digest256& tree_id) const;
  [[nodiscard]] platform::ports::Result<format::w6::CollabEventV21> lookup_collab_event(
      const format::Digest256& event_id) const;
  [[nodiscard]] platform::ports::Result<format::Digest256> lookup_ref_head(
      const format::Uuid& repository_id, std::string_view ref_name) const;

 private:
  friend class CellScopedDrAdapter;
  struct Impl;
  explicit RestoredCellHandleV22(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

class CellScopedDrAdapter {
 public:
  [[nodiscard]] static platform::ports::Result<CellBackupExportReceiptV22> export_cell_backup(
      const CellScopedBackupSourceV22& source, const BackupSinkPlacementV22& sink,
      const backup_restore::Ed25519BackupSigner& signer,
      DrProtectionClass requested_protection = DrProtectionClass::cross_cell_disaster_recovery);

  [[nodiscard]] static platform::ports::Result<std::unique_ptr<RestoredCellHandleV22>>
  restore_wiped_cell(const BackupSinkPlacementV22& sink,
                     const backup_restore::TrustVerifier& trust,
                     const CellWipeRestoreConfigV22& restore_cfg,
                     platform::ports::w6::ProductLayoutStorePort& target_store,
                     const platform::ports::w6::ProductErasureCodecPort& codec);
};

}  // namespace harnessfs::restore::w6
