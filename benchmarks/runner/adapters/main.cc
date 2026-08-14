#include "../../adapters/system_adapter.hpp"

#include <iostream>
#include <string_view>

namespace {

void usage() {
  std::cerr << "usage: hfs_benchmark_adapter_runner list | plan SYSTEM\n";
}

}  // namespace

int main(int argc, char** argv) {
  using harnessfs::benchmark::adapter_registry;
  using harnessfs::benchmark::find_adapter;
  if (argc == 2 && std::string_view(argv[1]) == "list") {
    for (const auto& adapter : adapter_registry()) {
      std::cout << adapter.id << '\t' << adapter.role << '\t' << adapter.version
                << '\t' << adapter.configuration_path << '\n';
    }
    return 0;
  }
  if (argc == 3 && std::string_view(argv[1]) == "plan") {
    const auto* adapter = find_adapter(argv[2]);
    if (adapter == nullptr) {
      std::cerr << "unknown adapter: " << argv[2] << '\n';
      return 2;
    }
    std::cout << "system=" << adapter->id << '\n'
              << "version=" << adapter->version << '\n'
              << "configuration_sha256=" << adapter->configuration_sha256 << '\n'
              << "command_plan_sha256=" << adapter->command_plan_sha256 << '\n'
              << "protection=" << adapter->protection << '\n'
              << "required_stable_members=" << adapter->required_stable_members
              << '\n';
    for (const auto& command : adapter->commands) {
      std::cout << command.phase;
      for (const auto& argument : command.argv) {
        std::cout << '\t' << argument;
      }
      std::cout << '\n';
    }
    return 0;
  }
  usage();
  return 2;
}
