#pragma once

#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>

namespace harnessfs::community::bootstrap {

struct EndpointRequest {
  std::string address;
  RpcMode mode{RpcMode::plan_only};
  JoinRequest join;
  std::string confirmation;
  std::string disk;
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

[[nodiscard]] Result<EndpointReply> call_endpoint(
    const EndpointRequest& request);

// Runs the hfsd-owned authenticated bootstrap listener until stop is set.
// The listener is activated only when HFS_BOOTSTRAP_LISTEN is configured.
void serve_endpoint(std::string address, std::filesystem::path state_directory,
                    const std::atomic_bool& stop) noexcept;

}  // namespace harnessfs::community::bootstrap
