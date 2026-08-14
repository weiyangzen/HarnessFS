#include "compatibility/community_upgrade.hpp"

#include <harnessfs/control/control.hpp>

#include <algorithm>
#include <ostream>
#include <string>
#include <string_view>

namespace harnessfs::upgrade {
namespace {

using control::Arguments;

int usage(std::ostream& error, std::string_view detail = {}) {
  if (!detail.empty()) error << "hfs: invalid_argument: " << detail << '\n';
  error << "usage: hfs upgrade PACKAGE --canary NODE\n";
  return 2;
}

int upgrade_command(Arguments arguments, std::ostream& output,
                    std::ostream& error) {
  const auto bounded = [](std::string_view value) {
    return !value.empty() && value.size() <= kMaximumIdentityBytes &&
           std::all_of(value.begin(), value.end(), [](unsigned char byte) {
             return byte >= 0x21U && byte != 0x7fU;
           });
  };
  if (arguments.size() != 3 || arguments[1] != "--canary" ||
      !bounded(arguments[0]) || arguments[0].starts_with("--") ||
      !bounded(arguments[2]) || arguments[2].starts_with("--")) {
    return usage(error, "PACKAGE and exactly one --canary NODE are required");
  }
  output << "UPGRADE_PLAN Community\n"
         << "PACKAGE " << arguments[0] << '\n'
         << "CANARY " << arguments[2] << '\n'
         << "SOURCE " << to_string(kPreviousMinor) << '\n'
         << "TARGET " << to_string(kCurrentMinor) << '\n'
         << "WIRE_DURING_SKEW 1.0\n"
         << "PERSISTENT_FORMAT 1.0\n"
         << "ORDER preflight,drain,upgrade,remount,self-test,wait-clean\n"
         << "FORMAT_GATE automatic=no all-nodes-required=yes\n"
         << "ROLLBACK_WINDOW open\n"
         << "PLAN_ONLY yes\nNO_CHANGES_APPLIED\n";
  return 0;
}

void install(control::CommandRegistry& registry, control::ControlPlane&) {
  (void)registry.add(
      "upgrade", "plan a version-skew-safe Community rolling upgrade",
      [](Arguments arguments, std::ostream& output, std::ostream& error) {
        return upgrade_command(arguments, output, error);
      });
}

const control::ExtensionRegistration registration{
    "community.rolling-upgrade-cli.v1", install};

}  // namespace
}  // namespace harnessfs::upgrade
