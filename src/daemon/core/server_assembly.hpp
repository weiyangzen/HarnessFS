#pragma once

#include "bootstrap_adapters.hpp"

#include <harnessfs/capability/authorization/authorization.hpp>
#include <harnessfs/capability/fencing/fencing.hpp>
#include <harnessfs/codec/erasure_codec_port.hpp>
#include <harnessfs/coldifier/coldifier.hpp>
#include <harnessfs/distributed/cold/cold.hpp>
#include <harnessfs/distributed/hot/hot.hpp>
#include <harnessfs/gc/cleaner/cleaner.hpp>
#include <harnessfs/locator/journal.hpp>
#include <harnessfs/metrics/observability.hpp>
#include <harnessfs/placement/resolver.hpp>
#include <harnessfs/plan/operation_plan.hpp>
#include <harnessfs/raft/core/raft_group.hpp>
#include <harnessfs/rebalance/rebalance.hpp>
#include <harnessfs/repair/reconstruction/reconstruction.hpp>
#include <harnessfs/repair/replacement/replacement.hpp>
#include <harnessfs/repair/scheduler/scheduler.hpp>
#include <harnessfs/repair/scrub/scrub.hpp>
#include <harnessfs/repair/throttle/throttle.hpp>
#include <harnessfs/rpc/service/service.hpp>
#include <harnessfs/rpc/tls/mtls.hpp>
#include <harnessfs/rpc/transport/mtls_transport.hpp>
#include <harnessfs/security/ca/ca.hpp>
#include <harnessfs/security/identity/identity.hpp>
#include <harnessfs/session/session.hpp>
#include <harnessfs/store/index/index.hpp>
#include <harnessfs/store/target/storage_target.hpp>

#include <atomic>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <memory>
#include <string>
#include <utility>

namespace harnessfs::daemon::core {

struct ServerConfig {
  std::filesystem::path state_dir;
  std::string disk_path;
  std::string cluster_id;
  std::string node_id;
  std::string listen_address{"127.0.0.1:0"};
  std::string bootstrap_listen_address;
  std::size_t memory_limit_bytes{0};
  std::uint32_t reactor_cores{1};
  bool git_gateway{false};
  bool start_bootstrap_endpoint{false};
};

struct ParsedControlState {
  std::string cluster_id;
  std::string node_id;
  std::string advertise;
  std::string device_path;
  std::uint64_t device_capacity{0};
  std::uint64_t topology_epoch{0};
};

struct ServerStatus {
  bool started{false};
  std::uint16_t mtls_port{0};
  std::uint16_t bootstrap_port{0};
  std::size_t memory_limit_bytes{0};
  std::uint32_t reactor_cores{1};
  std::uint64_t raft_last_index{0};
};

[[nodiscard]] std::size_t default_memory_limit_bytes() noexcept;

[[nodiscard]] bool parse_control_state_file(
    const std::filesystem::path& path, ParsedControlState& out,
    std::string& error_out);

[[nodiscard]] bool validate_and_recover_state_dir(
    const std::filesystem::path& state_dir, std::string& error_out);

[[nodiscard]] bool notify_systemd_ready() noexcept;

// Portable signal wait for mount_client(): uses sigtimedwait on Linux and a
// non-blocking sigpending + short-sleep loop on macOS/POSIX.
[[nodiscard]] int wait_for_mount_signal(
    const sigset_t& signals, const std::atomic_bool& running) noexcept;

// Live Wave-2 composition root wiring all 8 PLT-011 DI ports and concrete L2
// ha, perf, and sec engines for hfsd.
class ServerAssembly final {
 public:
  [[nodiscard]] static std::pair<std::unique_ptr<ServerAssembly>, std::string>
  create(ServerConfig config);

  ~ServerAssembly();
  ServerAssembly(const ServerAssembly&) = delete;
  ServerAssembly& operator=(const ServerAssembly&) = delete;

  [[nodiscard]] bool start(std::string& error_out);
  void stop() noexcept;
  [[nodiscard]] ServerStatus status() const noexcept;

  [[nodiscard]] BootstrapMetadataStateMachine& metadata_sm() noexcept;
  [[nodiscard]] BootstrapQuotaReserve& quota_reserve() noexcept;
  [[nodiscard]] metrics::MetricsAndBudgetAdapter& metrics_budget() noexcept;
  [[nodiscard]] codec::IsaLErasureCodec& codec() noexcept;
  [[nodiscard]] placement::PlacementResolver& placement() noexcept;
  [[nodiscard]] capability::authorization::CapabilityAuthService&
  capability_auth() noexcept;
  [[nodiscard]] raft::core::RaftGroup& raft_group() noexcept;
  [[nodiscard]] store::target::LocalStorageTarget& storage_target() noexcept;
  [[nodiscard]] distributed::hot::HotRecordStore& hot_store() noexcept;
  [[nodiscard]] distributed::cold::ColdRecordStore& cold_store() noexcept;
  [[nodiscard]] rpc::transport::MtlsRpcTransport& rpc_transport() noexcept;
  [[nodiscard]] rpc::tls::MtlsServer& mtls_server() noexcept;
  [[nodiscard]] security::ca::StateMachine& ca_sm() noexcept;
  [[nodiscard]] security::ca::CaRotationCoordinator& ca_coordinator() noexcept;
  [[nodiscard]] repair::throttle::Controller& repair_throttle() noexcept;
  [[nodiscard]] coldifier::Executor& coldifier_executor() noexcept;
  [[nodiscard]] gc::cleaner::SegmentCleaner& cleaner() noexcept;
  [[nodiscard]] rebalance::Executor& rebalance_executor() noexcept;

 private:
  struct Impl;
  explicit ServerAssembly(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] int run_self_test(std::ostream& out, std::ostream& err);

}  // namespace harnessfs::daemon::core
