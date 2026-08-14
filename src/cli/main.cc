#include <harnessfs/control/control.hpp>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

int main(int argc, char** argv) {
  const char* configured = std::getenv("HFS_STATE_DIRECTORY");
  const std::filesystem::path state_directory =
      configured == nullptr ? std::filesystem::path("/var/lib/harnessfs")
                            : std::filesystem::path(configured);
  auto control = harnessfs::control::make_local_control_plane(state_directory);
  harnessfs::control::CommandRegistry commands;
  std::string registration_error;
  if (!harnessfs::control::install_registered_extensions(
          commands, *control, &registration_error)) {
    std::cerr << "hfs: command registration failed: " << registration_error
              << '\n';
    return 2;
  }
  std::vector<std::string_view> arguments;
  arguments.reserve(argc > 1 ? static_cast<std::size_t>(argc - 1) : 0);
  for (int index = 1; index < argc; ++index) arguments.emplace_back(argv[index]);
  return commands.dispatch(arguments, std::cout, std::cerr);
}
