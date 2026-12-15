#pragma once

#include "harnessfs/platform/cluster/types.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace harnessfs::platform::cluster {

enum class ClusterPhase : std::uint8_t {
  uninitialized = 0,
  pending = 1,
  serving = 2,
};

[[nodiscard]] constexpr std::string_view to_string(ClusterPhase phase) noexcept {
  switch (phase) {
    case ClusterPhase::uninitialized:
      return "uninitialized";
    case ClusterPhase::pending:
      return "pending";
    case ClusterPhase::serving:
      return "serving";
  }
  return "unknown";
}

struct PolicySpec {
  std::string policy{};
  std::string cold_layout{};
  std::string hot_layout{};

  friend bool operator==(const PolicySpec&, const PolicySpec&) = default;
};

struct ClusterStatus {
  ClusterId cluster_uuid{};
  std::string cluster_id{};
  std::string node_id{};
  std::string cluster_name{};
  ClusterPhase phase{ClusterPhase::uninitialized};
  std::uint64_t topology_epoch{};
  std::uint64_t committed_format_features{};
  std::uint32_t healthy_nodes{};
  std::uint32_t total_nodes{};
  std::uint32_t healthy_voters{};
  std::uint32_t total_voters{};
  std::string policy{};
  std::string cold_layout{};
  std::string hot_layout{};
  bool writable{false};
  bool self_healing{false};
  std::string self_healing_reason{};

  friend bool operator==(const ClusterStatus&, const ClusterStatus&) = default;
};

struct ControlReceipt {
  std::string action{};
  std::string identity{};
  bool changed{false};
  std::uint64_t raft_index{};
  std::string detail{};

  friend bool operator==(const ControlReceipt&,
                         const ControlReceipt&) = default;
};

struct SecurityRotationResult {
  KeyEpoch new_key_epoch{};
  std::uint64_t raft_index{};

  friend constexpr bool operator==(const SecurityRotationResult&,
                                   const SecurityRotationResult&) = default;
};

[[nodiscard]] Status validate_policy_spec(const PolicySpec& spec) noexcept;
[[nodiscard]] Status validate_cluster_status(
    const ClusterStatus& status) noexcept;

class ClusterControlClient {
 public:
  virtual ~ClusterControlClient() = default;

  [[nodiscard]] virtual Result<ClusterStatus> status() = 0;
  [[nodiscard]] virtual Result<std::string> explain(
      std::string_view subject) = 0;
  [[nodiscard]] virtual Result<PolicySpec> get_policy() = 0;
  [[nodiscard]] virtual Result<ControlReceipt> set_policy(
      const PolicySpec& policy) = 0;
  [[nodiscard]] virtual Result<ControlReceipt> add_disk(
      std::string_view node_id, std::string_view device_path) = 0;
  [[nodiscard]] virtual Result<ControlReceipt> replace_disk(
      std::string_view node_id, std::string_view old_device,
      std::string_view new_device) = 0;
  [[nodiscard]] virtual Result<ControlReceipt> trigger_scrub(
      bool plan_only) = 0;
  [[nodiscard]] virtual Result<ControlReceipt> trigger_fsck(
      bool repair, bool plan_only) = 0;
  [[nodiscard]] virtual Result<SecurityRotationResult> rotate_handle_key() = 0;
  [[nodiscard]] virtual Result<SecurityRotationResult> rotate_ca(
      bool emergency) = 0;
  [[nodiscard]] virtual Result<ControlReceipt> revoke_issuer(
      const Digest256& issuer_id) = 0;
};

}  // namespace harnessfs::platform::cluster
