#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::harness {

inline constexpr int kExitUnqualifiedEnv = 77;

enum class HardwareTier : std::uint8_t {
  t0 = 0,
  t1 = 1,
  t2 = 2,
  t2_plus = 3,
};

struct LiveEnvRequirements {
  HardwareTier tier{HardwareTier::t1};
  bool require_kvm{false};
  bool require_fuse{true};
  bool require_dm_flakey{false};
  bool require_netns{false};
  bool require_hfsd{false};
  std::string hfsd_path{};
};

struct EnvProbeResult {
  bool qualified{false};
  int exit_code{kExitUnqualifiedEnv};
  std::vector<std::string> missing_requirements{};
  std::string diagnostic{};
};

struct AntiGamingReport {
  bool ok{false};
  std::vector<std::string> violations{};
  std::size_t pid_count{0};
  std::size_t estab_socket_count{0};
};

struct LiveClusterEvidence {
  std::string proc_mounts{};
  std::string ss_tnp{};
  std::uint64_t fdatasync_count{0};
  std::uint64_t tls13_handshakes{0};
  bool check_durability_env{true};
};

[[nodiscard]] std::string durability_bypass_env_name();
[[nodiscard]] bool check_durability_env_clean(std::string* offending_var = nullptr);

[[nodiscard]] EnvProbeResult probe_live_environment(const LiveEnvRequirements& reqs);

[[nodiscard]] AntiGamingReport parse_proc_mounts_anti_gaming(
    std::string_view proc_mounts, std::string_view target_prefix = {});

[[nodiscard]] AntiGamingReport parse_ss_established_pids(
    std::string_view ss_output, std::string_view process_name = "hfsd");

[[nodiscard]] AntiGamingReport verify_live_cluster_evidence(
    const LiveClusterEvidence& evidence, std::string_view process_name = "hfsd");

}  // namespace harnessfs::harness
