#include "oracle_common.hpp"

#include <cstdio>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::filesystem::path find_repo_root(int argc, char** argv) {
  for (int i = 1; i + 1 < argc; ++i) {
    if (std::string_view(argv[i]) == "--repo-root") {
      return std::filesystem::path(argv[i + 1]);
    }
  }
  auto has_markers = [](const std::filesystem::path& p) {
    return std::filesystem::exists(
               p / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json") &&
           std::filesystem::exists(p / "model/w6/model_w6_certificate.json");
  };
  std::filesystem::path cur = std::filesystem::current_path();
  for (int depth = 0; depth != 8; ++depth) {
    if (has_markers(cur)) {
      return cur;
    }
    if (!cur.has_parent_path() || cur.parent_path() == cur) {
      break;
    }
    cur = cur.parent_path();
  }
  std::filesystem::path src_dir =
      std::filesystem::path(__FILE__).parent_path();
  for (int depth = 0; depth != 8; ++depth) {
    if (has_markers(src_dir)) {
      return src_dir;
    }
    if (!src_dir.has_parent_path() || src_dir.parent_path() == src_dir) {
      break;
    }
    src_dir = src_dir.parent_path();
  }
  return std::filesystem::current_path();
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--query" || arg == "--plan-switch" || arg == "--verify-truth" ||
        arg == "--generate-truth") {
      return harnessfs::raid::advisor::run_advisor_cli(argc, argv, std::cin,
                                                       std::cout, std::cerr);
    }
  }

  const std::filesystem::path repo_root = find_repo_root(argc, argv);
  HFS_GATE_CHECK(std::filesystem::exists(
      repo_root / "Docs/refactor/Blueprint_Topology_Advisor_Truth.json"));
  HFS_GATE_CHECK(
      std::filesystem::exists(repo_root / "model/w6/model_w6_certificate.json"));

  auto reports = harnessfs::raid::w6_gate::run_oracles_r01_to_r07();
  auto part2 = harnessfs::raid::w6_gate::run_oracles_r08_to_r15(repo_root);
  reports.insert(reports.end(), part2.begin(), part2.end());

  HFS_GATE_CHECK(reports.size() == 12U);
  for (const auto& r : reports) {
    std::printf("[%s] %s\n", r.id.c_str(), r.summary.c_str());
  }
  std::printf("HRAID-011 C++20 PRE-HARVEST ORACLES (R-01..R-15): ALL PASS\n");
  return 0;
}
