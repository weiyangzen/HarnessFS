#pragma once

#include "tests/harness/env_guard.hpp"
#include "tests/harness/fault_plan.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::harness::w6 {

struct CellEndpointSpec {
  std::uint32_t cell_id{0};
  std::string netns_name{};
  std::string veth_host{};
  std::string veth_peer{};
  std::string cidr{};
  std::uint16_t raft_port{7400};
  std::uint16_t fed_port{7500};
  std::uint32_t voters_count{3};
};

struct MultiCellNetnsPlanSpec {
  std::string bridge_name{"hfs-w6-br0"};
  std::string fed_dir_ns{"hfs-w6-fed"};
  std::string fed_dir_veth_host{"veth-w6-fh"};
  std::string fed_dir_veth_peer{"veth-w6-fp"};
  std::string fed_dir_cidr{"10.88.0.10/24"};
  std::vector<CellEndpointSpec> cells{
      {0, "hfs-w6-c0", "veth-w6-c0h", "veth-w6-c0p", "10.88.0.11/24", 7400, 7500, 3},
      {1, "hfs-w6-c1", "veth-w6-c1h", "veth-w6-c1p", "10.88.0.12/24", 7410, 7510, 3},
  };
  std::uint32_t asymmetric_drop_cell_id{0};
  std::uint32_t delay_ms{20};
  std::uint32_t loss_pct{15};
};

struct MultiCellDmFlakeySpec {
  std::uint32_t cell_id{0};
  DmFlakeySpec device{"hfs-w6-c0-flakey", "/dev/nvme1n1", 4194304, 4, 2, true};
  std::uint32_t corrupt_bio_byte_offset{0};
};

struct HfptCrashCampaignSpec {
  std::string plan_id{"hfpt-w6-plan-01"};
  std::uint8_t operation{4};  // 1=RESTRIPE, 2=APPEND_Q, 3=DROP_Q, 4=CELL_MOVE
  std::vector<std::uint8_t> crash_phases{0, 1, 2, 3, 4, 5, 6, 7, 8};
  bool require_all_nine_phases{true};
};

[[nodiscard]] bool validate_multicell_netns_spec(const MultiCellNetnsPlanSpec& spec,
                                                 std::string* error_out = nullptr);

[[nodiscard]] std::vector<CommandSpec> build_multicell_netns_setup_plan(
    const MultiCellNetnsPlanSpec& spec);

[[nodiscard]] std::vector<CommandSpec> build_multicell_asymmetric_partition_plan(
    const MultiCellNetnsPlanSpec& spec);

[[nodiscard]] std::vector<CommandSpec> build_multicell_netns_teardown_plan(
    const MultiCellNetnsPlanSpec& spec);

[[nodiscard]] bool validate_multicell_dm_flakey_spec(const MultiCellDmFlakeySpec& spec,
                                                     std::string* error_out = nullptr);

[[nodiscard]] std::vector<CommandSpec> build_multicell_dm_flakey_plan(
    const MultiCellDmFlakeySpec& spec);

[[nodiscard]] bool is_legal_hfpt_phase_transition(std::uint8_t from_phase,
                                                  std::uint8_t to_phase) noexcept;

[[nodiscard]] bool validate_hfpt_crash_campaign(const HfptCrashCampaignSpec& spec,
                                                std::string* error_out = nullptr);

[[nodiscard]] EnvProbeResult probe_multicell_live_environment(
    HardwareTier tier, bool require_netns, bool require_dm_flakey,
    bool require_hfsd, const std::string& hfsd_path = "hfsd");

[[nodiscard]] AntiGamingReport verify_multicell_anti_gaming_evidence(
    const LiveClusterEvidence& evidence, std::size_t min_cells = 2,
    std::size_t min_pids_per_cell = 3, std::string_view process_name = "hfsd");

}  // namespace harnessfs::harness::w6
