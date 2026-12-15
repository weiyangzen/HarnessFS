#pragma once

#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"

#include <harnessfs/platform/cluster/control_client.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace harnessfs::community::bootstrap {

class DeviceFormatterPort {
 public:
  virtual ~DeviceFormatterPort() = default;
  [[nodiscard]] virtual Error format_and_promote(
      std::string_view disk, std::string_view cluster_id) = 0;
};

struct BootstrapHostPorts {
  platform::ports::RaftLogPort* raft_log{nullptr};
  platform::ports::AuthorityScope authority_scope{};
  platform::cluster::ClusterControlClient* control_client{nullptr};
  platform::ports::MetricsAndBudgetPort* budget_port{nullptr};
  DeviceFormatterPort* device_formatter{nullptr};
  ClockFn clock_unix_seconds{};
  std::function<std::uint64_t()> clock_boottime_ns{};
};

struct EndpointRequest {
  std::string address;
  RpcMode mode{RpcMode::plan_only};
  JoinRequest join;
  std::string confirmation;
  std::string disk;
  std::uint32_t connect_timeout_ms{3000};
  std::uint32_t handshake_timeout_ms{3000};
};

struct EndpointReply {
  Error error;
  std::string cluster_id;
  bool has_plan{};
  std::string plan_id;
  std::string decision;
  std::uint32_t current_storage_nodes{};
  std::uint32_t proposed_storage_nodes{};
  std::uint64_t topology_epoch{};
  std::uint32_t total_nodes{};
  bool changed{};
  bool token_consumed{};
  bool membership_committed{};
  bool devices_formatted{};
  bool shard_placement_enabled{};
};

struct ServerConfig {
  std::string address;
  std::filesystem::path state_directory;
  std::size_t max_workers{8};
  std::size_t max_pending{32};
  std::uint32_t handshake_timeout_ms{3000};
  std::uint32_t io_timeout_ms{5000};
  BootstrapHostPorts ports{};
};

class BootstrapServer final {
 public:
  explicit BootstrapServer(ServerConfig config);
  ~BootstrapServer();

  BootstrapServer(const BootstrapServer&) = delete;
  BootstrapServer& operator=(const BootstrapServer&) = delete;

  [[nodiscard]] bool start();
  void stop() noexcept;
  [[nodiscard]] bool running() const noexcept;
  [[nodiscard]] std::uint16_t bound_port() const noexcept;
  [[nodiscard]] std::uint64_t overload_rejections() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] Result<EndpointReply> call_endpoint(
    const EndpointRequest& request,
    DeviceFormatterPort* formatter = nullptr);

void set_default_device_formatter(DeviceFormatterPort* formatter) noexcept;
[[nodiscard]] DeviceFormatterPort* default_device_formatter() noexcept;

// Runs the hfsd-owned authenticated bootstrap listener until stop is set.
// Never invoked before explicit call from hfsd --server.
void serve_endpoint(std::string address, std::filesystem::path state_directory,
                    const std::atomic_bool& stop,
                    BootstrapHostPorts ports = {}) noexcept;

}  // namespace harnessfs::community::bootstrap
