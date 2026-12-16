#include "json_v2.hpp"
#include "src/daemon/w6/w6_cli_dispatch.hpp"

#include <harnessfs/control/control.hpp>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

int main(int argc, char** argv) {
  const auto state_directory = harnessfs::cli::cli_state_dir();
  int w6_rc = 0;
  if (harnessfs::daemon::w6::try_dispatch_w6_cli(
          argc, argv, state_directory, std::cin, std::cout, std::cerr, w6_rc)) {
    return w6_rc;
  }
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
  for (int index = 1; index < argc; ++index) {
    arguments.emplace_back(argv[index]);
  }
  const bool json_mode = harnessfs::cli::args_have_json(arguments);
  if (arguments.empty()) {
    if (json_mode) {
      harnessfs::cli::emit_v2(std::cout, "help", false, 2, "invalid_argument",
                              "", 0, 0, "{}");
    }
    std::cerr << commands.help();
    return 2;
  }
  const auto first = arguments.front();
  if (first == "--version" || first == "-V") {
    if (json_mode) {
      harnessfs::cli::emit_v2(
          std::cout, "version", true, 0, "", "", 0, 0,
          "{\"version\":\"2.0.0\",\"edition\":\"Community\",\"features\":\"0x0f\"}");
    } else {
      std::cout << "hfs 2.0.0 (Community, schema=hfs.cli.v2)\n";
    }
    return 0;
  }
  if ((first == "help" || first == "--help" || first == "-h") && json_mode) {
    harnessfs::cli::emit_v2(
        std::cout, "help", true, 0, "", "", 0, 0,
        "{\"help\":\"" + harnessfs::cli::json_esc(commands.help()) + "\"}");
    return 0;
  }
  std::ostringstream out_buf, err_buf;
  const int rc = harnessfs::cli::dispatch_cli(
      commands, arguments, json_mode ? out_buf : std::cout,
      json_mode ? err_buf : std::cerr);
  if (!json_mode) return rc;
  const std::string captured_out = out_buf.str();
  const std::string captured_err = err_buf.str();
  if (!captured_err.empty()) std::cerr << captured_err;
  if (!captured_out.empty() && captured_out.front() == '{') {
    std::cout << captured_out;
  } else {
    harnessfs::cli::emit_v2(std::cout, first.starts_with("--") ? "cli" : first,
                            rc == 0, rc == 0 ? 0 : rc,
                            rc == 3 ? "stale_plan" : "invalid_argument", "", 0,
                            0, "{}");
  }
  return rc;
}
