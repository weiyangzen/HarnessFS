#pragma once

#include "tests/harness/env_guard.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace harnessfs::harness {

struct CommandSpec {
  std::vector<std::string> argv{};
};

struct DmFlakeySpec {
  std::string device_name{"hfs-flakey0"};
  std::string backing_device{"/dev/sdb"};
  std::uint64_t num_sectors{2097152};
  std::uint64_t up_interval_s{5};
  std::uint64_t down_interval_s{2};
  bool drop_writes{true};
};

struct NetnsPartitionSpec {
  std::string left_ns{"hfs-ns0"};
  std::string right_ns{"hfs-ns1"};
  std::string left_veth{"veth-hfs0"};
  std::string right_veth{"veth-hfs1"};
  std::string left_cidr{"10.77.0.1/24"};
  std::string right_cidr{"10.77.0.2/24"};
  std::uint16_t blocked_port{7400};
  std::uint32_t delay_ms{25};
  std::uint32_t loss_pct{10};
};

[[nodiscard]] bool validate_dm_flakey_spec(const DmFlakeySpec& spec,
                                           std::string* error_out = nullptr);

[[nodiscard]] std::string build_dm_flakey_table(const DmFlakeySpec& spec);

[[nodiscard]] std::vector<CommandSpec> build_dm_flakey_lifecycle_plan(
    const DmFlakeySpec& spec);

[[nodiscard]] bool validate_netns_spec(const NetnsPartitionSpec& spec,
                                       std::string* error_out = nullptr);

[[nodiscard]] std::vector<CommandSpec> build_netns_setup_plan(
    const NetnsPartitionSpec& spec);

[[nodiscard]] std::vector<CommandSpec> build_netns_partition_plan(
    const NetnsPartitionSpec& spec);

[[nodiscard]] std::vector<CommandSpec> build_netns_teardown_plan(
    const NetnsPartitionSpec& spec);

[[nodiscard]] int execute_command_plan(const std::vector<CommandSpec>& plan,
                                       const LiveEnvRequirements& reqs,
                                       std::string* error_out = nullptr);

}  // namespace harnessfs::harness
