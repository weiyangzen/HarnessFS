#include <harnessfs/control/control.hpp>

#include <algorithm>
#include <array>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace harnessfs::control {
namespace {

using namespace std::string_view_literals;

int print_error(const Error& error, std::ostream& output) {
  output << "hfs: " << to_string(error.code);
  if (!error.detail.empty()) output << ": " << error.detail;
  if (error.system_error != 0) output << " (errno=" << error.system_error << ')';
  output << '\n';
  return error.code == Errc::stale_plan ||
                 error.code == Errc::identity_changed
             ? 3
             : 2;
}

struct Options {
  std::map<std::string, std::string> values;
  std::vector<std::string> flags;
  std::vector<std::string> positional;
};

Result<Options> parse_options(Arguments arguments,
                              std::span<const std::string_view> valued,
                              std::span<const std::string_view> flags) {
  Options parsed;
  for (std::size_t index = 0; index != arguments.size(); ++index) {
    const auto argument = arguments[index];
    if (!argument.starts_with("--")) {
      parsed.positional.emplace_back(argument);
      continue;
    }
    if (std::find(valued.begin(), valued.end(), argument) != valued.end()) {
      if (index + 1 == arguments.size() ||
          arguments[index + 1].starts_with("--") ||
          parsed.values.contains(std::string(argument))) {
        return Result<Options>::failure(Errc::invalid_argument,
                                        "missing or duplicate value for " +
                                            std::string(argument));
      }
      parsed.values.emplace(std::string(argument),
                            std::string(arguments[++index]));
    } else if (std::find(flags.begin(), flags.end(), argument) != flags.end()) {
      if (std::find(parsed.flags.begin(), parsed.flags.end(), argument) !=
          parsed.flags.end()) {
        return Result<Options>::failure(Errc::invalid_argument,
                                        "duplicate flag " +
                                            std::string(argument));
      }
      parsed.flags.emplace_back(argument);
    } else {
      return Result<Options>::failure(Errc::invalid_argument,
                                      "unknown option " +
                                          std::string(argument));
    }
  }
  return Result<Options>::success(std::move(parsed));
}

bool has_flag(const Options& options, std::string_view flag) {
  return std::find(options.flags.begin(), options.flags.end(), flag) !=
         options.flags.end();
}

int emit_or_apply(ControlPlane& control, const Plan& plan,
                  const std::optional<std::string>& apply_hash,
                  std::ostream& output, std::ostream& error) {
  if (!apply_hash) {
    output << format_plan(plan);
    return 0;
  }
  if (*apply_hash != plan.hash) {
    return print_error(
        {Errc::stale_plan, 0,
         "provided=" + *apply_hash + " current=" + plan.hash},
        error);
  }
  auto receipt = control.apply(plan);
  if (!receipt) return print_error(receipt.error(), error);
  output << "APPLIED action=" << receipt.value().action
         << " identity=" << receipt.value().identity
         << " changed=" << (receipt.value().changed ? "yes" : "no") << '\n'
         << receipt.value().detail << '\n';
  return 0;
}

int init_command(ControlPlane& control, Arguments arguments,
                 std::ostream& output, std::ostream& error) {
  static constexpr std::array valued{"--name"sv, "--advertise"sv,
                                      "--disk"sv, "--apply"sv};
  static constexpr std::array flags{"--plan"sv,
                                     "--allow-existing-signature"sv};
  auto options = parse_options(arguments, valued, flags);
  if (!options) return print_error(options.error(), error);
  if (!options.value().positional.empty() ||
      !options.value().values.contains("--name") ||
      !options.value().values.contains("--advertise") ||
      !options.value().values.contains("--disk") ||
      (has_flag(options.value(), "--plan") &&
       options.value().values.contains("--apply"))) {
    error << "usage: hfs init --name NAME --advertise ADDRESS --disk DEVICE "
             "[--allow-existing-signature] [--plan | --apply HASH]\n";
    return 2;
  }
  InitRequest request{options.value().values.at("--name"),
                      options.value().values.at("--advertise"),
                      options.value().values.at("--disk"),
                      has_flag(options.value(),
                               "--allow-existing-signature")};
  auto plan = control.plan_initialize(request);
  if (!plan) return print_error(plan.error(), error);
  std::optional<std::string> hash;
  if (const auto found = options.value().values.find("--apply");
      found != options.value().values.end()) {
    hash = found->second;
  }
  return emit_or_apply(control, plan.value(), hash, output, error);
}

int mount_command(ControlPlane& control, Arguments arguments,
                  std::ostream& output, std::ostream& error) {
  if (arguments.size() != 1 || arguments.front().starts_with("--")) {
    error << "usage: hfs mount MOUNTPOINT\n";
    return 2;
  }
  auto receipt = control.mount(arguments.front());
  if (!receipt) return print_error(receipt.error(), error);
  output << "MOUNT identity=" << receipt.value().identity
         << " changed=" << (receipt.value().changed ? "yes" : "no") << ' '
         << receipt.value().detail << '\n';
  return 0;
}

int unmount_command(ControlPlane& control, Arguments arguments,
                    std::ostream& output, std::ostream& error) {
  if (!arguments.empty()) {
    error << "usage: hfs unmount\n";
    return 2;
  }
  auto receipt = control.unmount();
  if (!receipt) return print_error(receipt.error(), error);
  output << "UNMOUNT identity=" << receipt.value().identity
         << " changed=" << (receipt.value().changed ? "yes" : "no") << ' '
         << receipt.value().detail << '\n';
  return 0;
}

int status_command(ControlPlane& control, Arguments arguments,
                   std::ostream& output, std::ostream& error) {
  if (!arguments.empty()) {
    error << "usage: hfs status\n";
    return 2;
  }
  auto status = control.status();
  if (!status) {
    if (status.error().code == Errc::not_initialized) {
      output << "HEALTH UNINITIALIZED  NODES 0/0  EDITION Community  "
                "VALIDATED 2-4  META 0/0\n"
                "POLICY none  COLD none  HOT none  WRITE no  SELF-HEAL "
                "no:not initialized  NEXT hfs help\n";
      return 0;
    }
    return print_error(status.error(), error);
  }
  output << format_status(status.value());
  return 0;
}

int scrub_command(ControlPlane& control, Arguments arguments,
                  std::ostream& output, std::ostream& error) {
  static constexpr std::array valued{"--apply"sv};
  static constexpr std::array flags{"--plan"sv};
  auto options = parse_options(arguments, valued, flags);
  if (!options || !options.value().positional.empty() ||
      (has_flag(options.value(), "--plan") &&
       options.value().values.contains("--apply"))) {
    if (!options) print_error(options.error(), error);
    error << "usage: hfs scrub [--plan | --apply HASH]\n";
    return 2;
  }
  auto plan = control.plan_scrub();
  if (!plan) return print_error(plan.error(), error);
  std::optional<std::string> hash;
  if (const auto found = options.value().values.find("--apply");
      found != options.value().values.end()) {
    hash = found->second;
  }
  return emit_or_apply(control, plan.value(), hash, output, error);
}

int fsck_command(ControlPlane& control, Arguments arguments,
                 std::ostream& output, std::ostream& error) {
  static constexpr std::array valued{"--apply"sv};
  static constexpr std::array flags{"--repair"sv, "--plan"sv};
  auto options = parse_options(arguments, valued, flags);
  if (!options || !options.value().positional.empty() ||
      (options && !has_flag(options.value(), "--repair") &&
       (has_flag(options.value(), "--plan") ||
        options.value().values.contains("--apply"))) ||
      (options && has_flag(options.value(), "--plan") &&
       options.value().values.contains("--apply"))) {
    if (!options) print_error(options.error(), error);
    error << "usage: hfs fsck [--repair [--plan | --apply HASH]]\n";
    return 2;
  }
  if (!has_flag(options.value(), "--repair")) {
    auto receipt = control.fsck_check();
    if (!receipt) return print_error(receipt.error(), error);
    output << "FSCK CLEAN cluster=" << receipt.value().identity
           << " changed=no\n";
    return 0;
  }
  auto plan = control.plan_fsck_repair();
  if (!plan) return print_error(plan.error(), error);
  std::optional<std::string> hash;
  if (const auto found = options.value().values.find("--apply");
      found != options.value().values.end()) {
    hash = found->second;
  }
  return emit_or_apply(control, plan.value(), hash, output, error);
}

}  // namespace

void install_operator_commands(CommandRegistry& registry, ControlPlane& control) {
  (void)registry.add("init", "plan/apply a sealed PENDING bootstrap identity",
                     [&control](Arguments arguments, std::ostream& output,
                                std::ostream& error) {
                       return init_command(control, arguments, output, error);
                     });
  (void)registry.add("mount", "mount a SERVING cluster idempotently",
                     [&control](Arguments arguments, std::ostream& output,
                                std::ostream& error) {
                       return mount_command(control, arguments, output, error);
                     });
  (void)registry.add("unmount", "cleanly unmount the local FUSE client",
                     [&control](Arguments arguments, std::ostream& output,
                                std::ostream& error) {
                       return unmount_command(control, arguments, output,
                                              error);
                     });
  (void)registry.add("status", "show one-screen health and support ceiling",
                     [&control](Arguments arguments, std::ostream& output,
                                std::ostream& error) {
                       return status_command(control, arguments, output, error);
                     });
  (void)registry.add("scrub", "plan/apply an idempotent verified scrub",
                     [&control](Arguments arguments, std::ostream& output,
                                std::ostream& error) {
                       return scrub_command(control, arguments, output, error);
                     });
  (void)registry.add("fsck", "check, or plan/apply identity-bound repair",
                     [&control](Arguments arguments, std::ostream& output,
                                std::ostream& error) {
                       return fsck_command(control, arguments, output, error);
                     });
}

namespace {
const ExtensionRegistration operator_commands{"community.operator-cli.v1",
                                               install_operator_commands};
}  // namespace

}  // namespace harnessfs::control
