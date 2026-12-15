#include "tests/harness/cluster_harness.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace {

using namespace harnessfs::harness;

void print_usage(const char* argv0) {
  std::cerr << "usage: " << argv0
            << " --mode <probe|live-cluster|dm-flakey|netns>"
            << " [--tier <t1|t2|t2plus>] [--hfsd PATH]\n";
}

}  // namespace

int main(int argc, char** argv) {
  std::string mode = "probe";
  HardwareTier tier = HardwareTier::t1;
  std::string hfsd_path = "hfsd";

  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--mode" && i + 1 < argc) {
      const std::string_view m(argv[++i]);
      if (m != "probe" && m != "live-cluster" && m != "dm-flakey" &&
          m != "netns") {
        std::cerr << "unknown mode: " << m << '\n';
        return 2;
      }
      mode = std::string(m);
    } else if (arg == "--tier" && i + 1 < argc) {
      const std::string_view t(argv[++i]);
      if (t == "t1") {
        tier = HardwareTier::t1;
      } else if (t == "t2") {
        tier = HardwareTier::t2;
      } else if (t == "t2plus") {
        tier = HardwareTier::t2_plus;
      } else {
        std::cerr << "unknown tier: " << t << '\n';
        return 2;
      }
    } else if (arg == "--hfsd" && i + 1 < argc) {
      hfsd_path = argv[++i];
    } else if (arg == "--help" || arg == "-h") {
      print_usage(argv[0]);
      return 0;
    } else {
      print_usage(argv[0]);
      return 2;
    }
  }

  LiveEnvRequirements reqs;
  reqs.tier = tier;
  reqs.require_fuse = true;
  reqs.require_hfsd = (mode == "live-cluster");
  reqs.hfsd_path = hfsd_path;
  reqs.require_dm_flakey = (mode == "dm-flakey");
  reqs.require_netns = (mode == "netns");
  if (tier == HardwareTier::t1 && mode != "probe") {
    reqs.require_kvm = true;
  }

  const auto probe = probe_live_environment(reqs);
  if (!probe.qualified) {
    std::cerr << "UNQUALIFIED_ENV (" << probe.exit_code
              << "): " << probe.diagnostic << '\n';
    return probe.exit_code;
  }

  if (mode == "probe") {
    std::cout << "qualified live environment\n";
    return 0;
  }
  if (mode == "dm-flakey") {
    const DmFlakeySpec spec{};
    std::string err;
    if (!validate_dm_flakey_spec(spec, &err)) {
      std::cerr << "invalid dm-flakey spec: " << err << '\n';
      return 1;
    }
    const auto plan = build_dm_flakey_lifecycle_plan(spec);
    const int rc = execute_command_plan(plan, reqs, &err);
    if (rc != 0) std::cerr << "dm-flakey plan failed: " << err << '\n';
    return rc;
  }
  if (mode == "netns") {
    const NetnsPartitionSpec spec{};
    std::string err;
    if (!validate_netns_spec(spec, &err)) {
      std::cerr << "invalid netns spec: " << err << '\n';
      return 1;
    }
    std::vector<CommandSpec> full = build_netns_setup_plan(spec);
    auto part = build_netns_partition_plan(spec);
    auto tear = build_netns_teardown_plan(spec);
    full.insert(full.end(), part.begin(), part.end());
    full.insert(full.end(), tear.begin(), tear.end());
    const int rc = execute_command_plan(full, reqs, &err);
    if (rc != 0) std::cerr << "netns plan failed: " << err << '\n';
    return rc;
  }
  if (mode == "live-cluster") {
    std::cout << "live-cluster qualified; ready for hfsd orchestration\n";
    return 0;
  }

  std::cerr << "unknown mode: " << mode << '\n';
  return 2;
}
