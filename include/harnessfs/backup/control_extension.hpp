#pragma once

#include <harnessfs/backup/sink/sink.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>
#include <harnessfs/platform/ports/erasure_codec_port.hpp>
#include <harnessfs/platform/ports/metadata_state_machine_port.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <vector>

namespace harnessfs::backup::control_ext {

using Digest256 = inventory::Digest256;

struct PortBackupSnapshotDescriptor {
  platform::ports::AuthorityScope scope{};
  std::uint64_t now_boottime_ns{};
  inventory::BoundState state{};
  Digest256 checkpoint_object_id{};
  Digest256 namespace_object_id{};
  std::optional<Digest256> raft_tail_object_id{};
  std::optional<Digest256> version_catalog_object_id{};
  std::vector<inventory::NamespaceInodeV2> inodes{};
  std::optional<format::VersionHistoryBlockV2> version_history{};
  std::optional<inventory::RaftTailV2> raft_tail{};
  platform::ports::CodecGeometry extent_geometry{
      platform::ports::CodecFamily::rep2, 1, 1, {}, {}};
};

// PLT-011 port-decoupled live snapshot pinner for HFS-C-0035 backup control.
// Verifies Raft read barrier, walks HFMB v2 manifest DAG via ManifestReader,
// and fetches authenticated shard candidates via StorageTargetPort.
class PortBackupSource final : public exporter::Source {
 public:
  PortBackupSource(
      const platform::ports::RaftLogPort& raft_port,
      const platform::ports::MetadataStateMachinePort& metadata_port,
      const platform::ports::StorageTargetPort& storage_port,
      const platform::ports::ErasureCodecPort& codec_port,
      PortBackupSnapshotDescriptor descriptor,
      const platform::ports::CapabilityAuthPort* auth_port = nullptr,
      platform::ports::MetricsAndBudgetPort* budget_port = nullptr);

  [[nodiscard]] exporter::Result<exporter::PinnedBackup> pin(
      std::uint64_t expected_namespace_sequence) override;

 private:
  const platform::ports::RaftLogPort& raft_port_;
  const platform::ports::MetadataStateMachinePort& metadata_port_;
  const platform::ports::StorageTargetPort& storage_port_;
  const platform::ports::ErasureCodecPort& codec_port_;
  PortBackupSnapshotDescriptor descriptor_;
  const platform::ports::CapabilityAuthPort* auth_port_{nullptr};
  platform::ports::MetricsAndBudgetPort* budget_port_{nullptr};
};

struct ControlBackupRunRequest {
  std::filesystem::path repository_dir;
  std::uint64_t expected_namespace_sequence{};
  inventory::HistoryMode history{inventory::HistoryMode::all};
  bool incremental{false};
  std::uint64_t completed_unix_seconds{};
};

struct ControlBackupRunReport {
  exporter::ExportReport export_report{};
  chain::Manifest manifest{};
  Digest256 manifest_digest{};
  inventory::SignedBackupReceiptV2 receipt{};
};

// HFS-C-0035 backup control-plane coordinator wired strictly over PLT-011 DI
// ports with zero sibling-leaf or src/control dependencies.
class BackupControlCoordinator final {
 public:
  explicit BackupControlCoordinator(
      const platform::ports::ErasureCodecPort* codec = nullptr,
      const platform::ports::CapabilityAuthPort* auth = nullptr,
      platform::ports::MetricsAndBudgetPort* budget = nullptr) noexcept
      : codec_(codec), auth_(auth), budget_(budget) {}

  [[nodiscard]] exporter::Result<ControlBackupRunReport> execute_backup(
      const ControlBackupRunRequest& request, exporter::Source& source,
      const exporter::Ed25519RootSigner& signer,
      const exporter::Ed25519RootVerifier& verifier) const;

  [[nodiscard]] exporter::Result<inventory::SignedBackupReceiptV2>
  load_and_verify_latest_receipt(
      const std::filesystem::path& repository_dir,
      const exporter::Ed25519RootVerifier& verifier) const;

 private:
  const platform::ports::ErasureCodecPort* codec_{nullptr};
  const platform::ports::CapabilityAuthPort* auth_{nullptr};
  platform::ports::MetricsAndBudgetPort* budget_{nullptr};
};

}  // namespace harnessfs::backup::control_ext
