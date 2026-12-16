#include "tests/harness/w6/multicell_fault_harness.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace {

using namespace harnessfs::harness;
using namespace harnessfs::harness::w6;

void print_usage(const char* argv0) {
  std::cerr << "usage: " << argv0
            << " --mode <probe|netns|dm-flakey|hfpt-crash|live-multicell>"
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
      if (m != "probe" && m != "netns" && m != "dm-flakey" &&
          m != "hfpt-crash" && m != "live-multicell") {
        std::cerr << "unknown mode: " << m << '\n';
        return 2;
      }
      mode = std::string(m);
    } else if (arg == "--tier" && i + 1 < argc) {
      const std::string_view t(argv[++i]);
      if (t == "t1") tier = HardwareTier::t1;
      else if (t == "t2") tier = HardwareTier::t2;
      else if (t == "t2plus") tier = HardwareTier::t2_plus;
      else {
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

  const bool req_netns = (mode == "netns" || mode == "hfpt-crash" || mode == "live-multicell");
  const bool req_flakey = (mode == "dm-flakey" || mode == "hfpt-crash" || mode == "live-multicell");
  const bool req_hfsd = (mode == "live-multicell" || mode == "hfpt-crash");

  const auto probe =
      probe_multicell_live_environment(tier, req_netns, req_flakey, req_hfsd, hfsd_path);
  if (!probe.qualified) {
    std::cerr << "UNQUALIFIED_ENV (" << probe.exit_code << "): " << probe.diagnostic << '\n';
    return probe.exit_code;
  }

  LiveEnvRequirements reqs;
  reqs.tier = tier;
  reqs.require_fuse = true;
  reqs.require_kvm = (tier == HardwareTier::t1);
  reqs.require_netns = req_netns;
  reqs.require_dm_flakey = req_flakey;
  reqs.require_hfsd = req_hfsd;
  reqs.hfsd_path = hfsd_path;

  std::string err;
  if (mode == "probe") {
    std::cout << "qualified Wave-6 multi-cell live environment\n";
    return 0;
  }
  if (mode == "netns") {
    const MultiCellNetnsPlanSpec spec{};
    if (!validate_multicell_netns_spec(spec, &err)) {
      std::cerr << "invalid multi-cell netns spec: " << err << '\n';
      return 1;
    }
    auto plan = build_multicell_netns_setup_plan(spec);
    auto part = build_multicell_asymmetric_partition_plan(spec);
    auto tear = build_multicell_netns_teardown_plan(spec);
    plan.insert(plan.end(), part.begin(), part.end());
    plan.insert(plan.end(), tear.begin(), tear.end());
    const int rc = execute_command_plan(plan, reqs, &err);
    if (rc != 0) std::cerr << "multi-cell netns failed: " << err << '\n';
    return rc;
  }
  if (mode == "dm-flakey") {
    const MultiCellDmFlakeySpec spec{};
    if (!validate_multicell_dm_flakey_spec(spec, &err)) {
      std::cerr << "invalid multi-cell dm-flakey spec: " << err << '\n';
      return 1;
    }
    const int rc = execute_command_plan(build_multicell_dm_flakey_plan(spec), reqs, &err);
    if (rc != 0) std::cerr << "multi-cell dm-flakey failed: " << err << '\n';
    return rc;
  }
  if (mode == "hfpt-crash" || mode == "live-multicell") {
    const HfptCrashCampaignSpec camp{};
    if (!validate_hfpt_crash_campaign(camp, &err)) {
      std::cerr << "invalid HFPT campaign: " << err << '\n';
      return 1;
    }
    std::cout << "Wave-6 multi-cell orchestrator qualified for mode=" << mode << '\n';
    return 0;
  }
  return 2;
}
