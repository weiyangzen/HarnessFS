#include <harnessfs/backup/inventory/inventory.hpp>
#include <harnessfs/control/control.hpp>

#include <charconv>
#include <ostream>
#include <string>
#include <string_view>

namespace harnessfs::backup {
namespace {

int usage(std::ostream& error, std::string_view detail = {}) {
  if (!detail.empty()) error << "hfs: invalid_argument: " << detail << '\n';
  error << "usage: hfs backup create DESTINATION --sequence N "
           "[--incremental [--parent ROOT_DIGEST]] --plan\n";
  return 2;
}

bool parse_sequence(std::string_view text, std::uint64_t& value) {
  const auto [end, error] =
      std::from_chars(text.data(), text.data() + text.size(), value);
  return error == std::errc{} && end == text.data() + text.size() &&
         value != 0;
}

int command(control::Arguments arguments, std::ostream& output,
            std::ostream& error) {
  if (arguments.size() < 4 || arguments[0] != "create" ||
      arguments[1].starts_with("--")) {
    return usage(error);
  }
  const std::string destination(arguments[1]);
  if (destination.empty() ||
      destination.find_first_of("\n\r\"") != std::string::npos) {
    return usage(error, "invalid destination");
  }
  std::uint64_t sequence = 0;
  bool plan = false;
  bool incremental = false;
  std::string parent;
  for (std::size_t index = 2; index != arguments.size(); ++index) {
    if (arguments[index] == "--plan") {
      if (plan) return usage(error, "duplicate --plan");
      plan = true;
    } else if (arguments[index] == "--incremental") {
      if (incremental) return usage(error, "duplicate --incremental");
      incremental = true;
    } else if (arguments[index] == "--sequence" ||
               arguments[index] == "--parent") {
      if (index + 1 == arguments.size() ||
          arguments[index + 1].starts_with("--")) {
        return usage(error, "missing option value");
      }
      const auto option = arguments[index++];
      const auto value = arguments[index];
      if (option == "--sequence") {
        if (sequence != 0 || !parse_sequence(value, sequence)) {
          return usage(error, "invalid or duplicate --sequence");
        }
      } else {
        if (!parent.empty() || !inventory::parse_digest(value)) {
          return usage(error, "invalid or duplicate --parent");
        }
        parent = value;
      }
    } else {
      return usage(error, "unknown option " + std::string(arguments[index]));
    }
  }
  if (!plan || sequence == 0 || (!parent.empty() && !incremental)) {
    return usage(error, "create requires --sequence and --plan; parent requires incremental");
  }
  output << "BACKUP_CREATE_PLAN\n"
         << "DESTINATION \"" << destination << "\"\n"
         << "NAMESPACE_SEQUENCE " << sequence << '\n'
         << "RECOVERY_BOUNDARY checkpoint-or-checkpoint-plus-exact-raft-tail\n"
         << "INVENTORY complete-reachable-logical-graph-once\n"
         << "SOURCE checksum-verified-replica-or-reconstructed-shards\n"
         << "INCREMENTAL " << (incremental ? "yes" : "no") << '\n'
         << "PARENT "
         << (!parent.empty() ? parent : (incremental ? "published-root" : "none"))
         << "\nLIVE_CLUSTER_MUTATIONS none\nNO_CHANGES_APPLIED\n";
  return 0;
}

void install(control::CommandRegistry& registry, control::ControlPlane&) {
  (void)registry.add(
      "backup", "plan an immutable content-addressed full export",
      [](control::Arguments arguments, std::ostream& output,
         std::ostream& error) { return command(arguments, output, error); });
}

const control::ExtensionRegistration registration{
    "community.backup-export-cli.v1", install};

}  // namespace
}  // namespace harnessfs::backup
