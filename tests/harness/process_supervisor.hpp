#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <sys/types.h>
#include <vector>

namespace harnessfs::harness {

struct ClusterNodeConfig {
  std::uint32_t node_id{0};
  std::string binary_path{};
  std::vector<std::string> args{};
  std::string work_dir{};
  std::uint16_t port{0};
};

struct ClusterTopologyConfig {
  std::vector<ClusterNodeConfig> nodes{};
  bool allow_degraded{false};
};

struct NodeStatus {
  std::uint32_t node_id{0};
  pid_t pid{-1};
  bool running{false};
  bool signaled{false};
  int exit_code{-1};
  int term_signal{0};
};

[[nodiscard]] bool validate_topology(const ClusterTopologyConfig& config,
                                     std::string* error_out = nullptr);

class ClusterSupervisor {
 public:
  ClusterSupervisor() = default;
  ~ClusterSupervisor();

  ClusterSupervisor(const ClusterSupervisor&) = delete;
  ClusterSupervisor& operator=(const ClusterSupervisor&) = delete;
  ClusterSupervisor(ClusterSupervisor&&) = delete;
  ClusterSupervisor& operator=(ClusterSupervisor&&) = delete;

  [[nodiscard]] bool start_cluster(const ClusterTopologyConfig& config,
                                   std::string* error_out = nullptr);
  [[nodiscard]] bool start_node(const ClusterNodeConfig& node,
                                std::string* error_out = nullptr);

  [[nodiscard]] bool sigkill_node(std::uint32_t node_id,
                                  std::string* error_out = nullptr);
  [[nodiscard]] bool sigterm_node(std::uint32_t node_id,
                                  std::string* error_out = nullptr);
  [[nodiscard]] bool wait_exit(std::uint32_t node_id, int timeout_ms = 5000,
                               std::string* error_out = nullptr);

  void stop_all() noexcept;
  void poll_children() noexcept;

  [[nodiscard]] std::size_t live_pid_count() noexcept;
  [[nodiscard]] std::optional<NodeStatus> status(std::uint32_t node_id) noexcept;

 private:
  [[nodiscard]] bool send_signal(std::uint32_t node_id, int sig,
                                 std::string* error_out);
  void record_wait_status(NodeStatus& st, int raw_status) noexcept;

  std::map<std::uint32_t, NodeStatus> nodes_{};
};

}  // namespace harnessfs::harness
