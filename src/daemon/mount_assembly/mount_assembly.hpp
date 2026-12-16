#pragma once

#include "src/daemon/core/server_assembly.hpp"

#include <harnessfs/backup/control_extension.hpp>
#include <harnessfs/client/core/core.hpp>
#include <harnessfs/client/core/mount.hpp>
#include <harnessfs/client/locking/locking.hpp>
#include <harnessfs/client/security/security.hpp>
#include <harnessfs/client/statfs/statfs.hpp>
#include <harnessfs/client/supervisor/supervisor.hpp>
#include <harnessfs/extensions/retention/dispatcher.hpp>
#include <harnessfs/gc/proof/ver_gc_bridge.hpp>
#include <harnessfs/manifest/manifest_v2.hpp>
#include <harnessfs/namespace/core/metadata_state_machine.hpp>
#include <harnessfs/namespace/quota/quota_v2.hpp>
#include <harnessfs/platform/cluster/control_client.hpp>
#include <harnessfs/platform/cluster/encoded_handle.hpp>
#include <harnessfs/platform/cluster/posix_auth.hpp>
#include <harnessfs/quota/reserve/quota_reserve_port_adapter.hpp>
#include <harnessfs/restore/backup_restore.hpp>
#include <harnessfs/restore/quorum_salvage.hpp>
#include <harnessfs/snapshot/snapshot_v2.hpp>
#include <harnessfs/upgrade/rolling_upgrade.hpp>
#include <harnessfs/versioning/shadow_hook.hpp>
#include <harnessfs/versioning/version_catalog.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::daemon::mount_assembly {

inline constexpr rpc::frame::Identifier kControlRpcOperation{
    'h', 'f', 's', '-', 'c', 't', 'r', 'l', '-', 'v', '2', 0, 0, 0, 0, 1};

using KvFields = std::map<std::string, std::string>;

[[nodiscard]] std::vector<std::uint8_t> encode_kv_frame(const KvFields& fields);
[[nodiscard]] bool decode_kv_frame(std::span<const std::uint8_t> payload,
                                   KvFields& out, std::string& error_out);

[[nodiscard]] bool validate_complete_state_dir(
    const std::filesystem::path& state_dir, std::string& error_out);

struct PersistedPkiFiles {
  std::filesystem::path ca_cert_path;
  std::filesystem::path node_cert_path;
  std::filesystem::path node_key_path;
  std::filesystem::path ca_fingerprint_path;
};

[[nodiscard]] bool load_persisted_pki(
    const std::filesystem::path& state_dir,
    rpc::tls::MtlsCredentials& creds_out,
    std::array<std::uint8_t, 32>& ca_fingerprint_out);

struct FullServerConfig {
  core::ServerConfig base{};
  std::string metrics_listen_address{};
  bool enable_single_port_router{true};
};

struct FullServerStatus {
  bool started{false};
  std::uint16_t listen_port{0};
  std::uint16_t mtls_port{0};
  std::uint16_t bootstrap_port{0};
  std::uint16_t metrics_port{0};
  std::size_t memory_limit_bytes{0};
  std::uint32_t reactor_cores{1};
  std::uint64_t raft_last_index{0};
  std::uint64_t committed_features{0};
  std::uint64_t topology_epoch{1};
  std::uint64_t handle_key_epoch{1};
};

// Wave-4 complete hfsd server composition replacing Wave-2 bootstrap adapters
// with RocksDB 9-CF MVCC (VER-001), ManifestStoreV2 (VER-002), VersionCatalog
// & SnapshotCatalogV2 (VER-003), HFGP v2.0 6-fence GC (VER-004), delta quota
// (VER-005), retention hooks (VER-008), DR/upgrade engines (HA-005/006/007/010),
// single-port PSK/mTLS router, mTLS control RPC handler, and Prometheus /metrics.
class FullServerAssembly final {
 public:
  [[nodiscard]] static std::pair<std::unique_ptr<FullServerAssembly>, std::string>
  create(FullServerConfig config);

  ~FullServerAssembly();
  FullServerAssembly(const FullServerAssembly&) = delete;
  FullServerAssembly& operator=(const FullServerAssembly&) = delete;

  [[nodiscard]] bool start(std::string& error_out);
  void stop() noexcept;
  [[nodiscard]] FullServerStatus status() const noexcept;

  [[nodiscard]] namespace_core::UnifiedMetadataStateMachine& metadata_sm() noexcept;
  [[nodiscard]] manifest::ManifestStoreV2& manifest_store() noexcept;
  [[nodiscard]] snapshot::SnapshotCatalogV2& snapshot_catalog() noexcept;
  [[nodiscard]] versioning::VersionCatalog& version_catalog() noexcept;
  [[nodiscard]] gc::proof::UnifiedVersionGcBridgeV2& gc_bridge() noexcept;
  [[nodiscard]] quota::reserve::QuotaReserveAdapter& quota_reserve() noexcept;
  [[nodiscard]] namespace_quota::RocksDbQuotaLedgerV2& quota_ledger() noexcept;
  [[nodiscard]] metrics::MetricsAndBudgetAdapter& metrics_budget() noexcept;
  [[nodiscard]] raft::core::RaftGroup& raft_group() noexcept;
  [[nodiscard]] store::target::LocalStorageTarget& storage_target() noexcept;
  [[nodiscard]] rpc::tls::MtlsServer& mtls_server() noexcept;
  [[nodiscard]] rpc::transport::MtlsRpcTransport& rpc_transport() noexcept;
  [[nodiscard]] const rpc::tls::MtlsCredentials& mtls_credentials() const noexcept;
  [[nodiscard]] const rpc::tls::AuthenticationPolicy& tls_policy() const noexcept;
  [[nodiscard]] const platform::ports::Uuid& cluster_uuid() const noexcept;

  [[nodiscard]] KvFields handle_control_query(const KvFields& req);

 private:
  struct Impl;
  explicit FullServerAssembly(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

struct MountAssemblyConfig {
  std::string mountpoint{};
  std::string device_path{};
  std::string cluster_id{};
  std::filesystem::path state_dir{};
  bool allow_other{false};
  bool has_allowed_uid_range{false};
  std::uint32_t allowed_uid_min{0};
  std::uint32_t allowed_uid_max{0xFFFFFFFFU};
  platform::cluster::RootSquashPolicy root_squash{};
  bool request_passthrough{true};
  bool request_io_uring{true};
  std::uint64_t capacity_bytes{64ULL * 1024ULL * 1024ULL};
};

struct MountTransportStatus {
  std::string tier_name{};
  std::string tier_reason{};
  std::string passthrough_status{};
  bool passthrough_enabled{false};
  bool io_uring_enabled{false};
};

// Wave-4 complete distributed FUSE3 + Versioning mount composition wiring
// LowLevelMount (PERF-001), 3-tier passthrough/io_uring (PERF-002), async
// hedged reads + locking + statfs + supervisor (PERF-003), ClientPosixAuthEnforcer
// (SEC-005), 9-CF MVCC + ManifestStoreV2 + VersionCatalog + SnapshotCatalogV2 +
// HFGP v2.0 GC + RocksDbQuotaLedgerV2 + .hfs/ MountVersionShadowHook (VER-001..008).
class MountAssembly final {
 public:
  [[nodiscard]] static std::pair<std::unique_ptr<MountAssembly>, std::string>
  create(MountAssemblyConfig config);

  ~MountAssembly();
  MountAssembly(const MountAssembly&) = delete;
  MountAssembly& operator=(const MountAssembly&) = delete;

  [[nodiscard]] client::core::Error start_fuse_mount();
  [[nodiscard]] client::core::Error stop_fuse_mount() noexcept;
  [[nodiscard]] client::core::MountState mount_state() const noexcept;

  [[nodiscard]] client::core::Dispatcher& dispatcher() noexcept;
  [[nodiscard]] client::core::FileModel& file_model() noexcept;
  [[nodiscard]] namespace_core::UnifiedMetadataStateMachine& metadata_sm() noexcept;
  [[nodiscard]] manifest::ManifestStoreV2& manifest_store() noexcept;
  [[nodiscard]] snapshot::SnapshotCatalogV2& snapshot_catalog() noexcept;
  [[nodiscard]] versioning::VersionCatalog& version_catalog() noexcept;
  [[nodiscard]] gc::proof::UnifiedVersionGcBridgeV2& gc_bridge() noexcept;
  [[nodiscard]] namespace_quota::RocksDbQuotaLedgerV2& quota_ledger() noexcept;
  [[nodiscard]] versioning::MountVersionShadowHook& shadow_hook() noexcept;
  [[nodiscard]] client::security::ClientPosixAuthEnforcer& auth_enforcer() noexcept;
  [[nodiscard]] client::locking::SessionLockManager& lock_manager() noexcept;
  [[nodiscard]] client::statfs::CapacityTracker& capacity_tracker() noexcept;
  [[nodiscard]] MountTransportStatus transport_status() const;

 private:
  struct Impl;
  explicit MountAssembly(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] bool check_cpp_module_reachability(
    const std::filesystem::path& repo_root, std::size_t& linked_out,
    std::size_t& total_out);

[[nodiscard]] int run_full_self_test(std::ostream& out, std::ostream& err);

}  // namespace harnessfs::daemon::mount_assembly
