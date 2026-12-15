#include "harnessfs/platform/cluster/control_client.hpp"

namespace harnessfs::platform::cluster {

Status validate_policy_spec(const PolicySpec& spec) noexcept {
  if (spec.policy.empty()) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "policy must be explicitly specified");
  }
  if (spec.cold_layout.empty() && spec.hot_layout.empty()) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "at least one layout must be explicitly specified");
  }
  return Status::success();
}

Status validate_cluster_status(const ClusterStatus& status) noexcept {
  if (status.phase == ClusterPhase::uninitialized) {
    return Status::success();
  }
  if (status.cluster_id.empty() || status.node_id.empty()) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "active cluster status requires cluster_id and node_id");
  }
  if (status.healthy_nodes > status.total_nodes ||
      status.healthy_voters > status.total_voters) {
    return Status::failure(ClusterErrc::invalid_argument,
                           "healthy counts cannot exceed total counts");
  }
  if (status.phase == ClusterPhase::serving) {
    if (status.policy.empty() || status.cold_layout.empty() ||
        status.hot_layout.empty()) {
      return Status::failure(
          ClusterErrc::invalid_argument,
          "serving cluster status requires explicit policy and layouts");
    }
  }
  return Status::success();
}

}  // namespace harnessfs::platform::cluster
