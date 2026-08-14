#include <harnessfs/control/control.hpp>

#include <charconv>
#include <ostream>
#include <string>
#include <string_view>

namespace harnessfs::restore {
namespace {

int usage(std::ostream& error, std::string_view detail = {}) {
  if (!detail.empty()) error << "hfs: invalid_argument: " << detail << '\n';
  error << "usage: hfs restore verify SOURCE --plan\n"
           "       hfs restore bootstrap SOURCE --topology 2|3|4 "
           "--force-new-cluster --plan\n"
           "       hfs force-new-cluster SOURCE --topology 2|3|4 --plan\n";
  return 2;
}

bool source_ok(std::string_view source) {
  if (source.empty() || source.starts_with("--") || source.size() > 4096) {
    return false;
  }
  for (const unsigned char byte : source) {
    if (byte < 0x21U || byte == 0x7fU || byte == '"') return false;
  }
  return true;
}

bool parse_topology(std::string_view input, std::uint32_t& result) {
  const auto [end, error] =
      std::from_chars(input.data(), input.data() + input.size(), result);
  return error == std::errc{} && end == input.data() + input.size() &&
         result >= 2 && result <= 4;
}

int verify(control::Arguments arguments, std::ostream& output,
           std::ostream& error) {
  if (arguments.size() != 2 || !source_ok(arguments[0]) ||
      arguments[1] != "--plan") {
    return usage(error, "verify requires SOURCE and --plan");
  }
  output << "RESTORE_VERIFY_PLAN\n"
         << "SOURCE \"" << arguments[0] << "\"\n"
         << "CHAIN newest-unique-valid-signed-full-plus-incrementals\n"
         << "ROOTS checkpoint,exact-raft-tail,namespace,manifest,content\n"
         << "BOUND_STATE identities,format-features,policy-catalog\n"
         << "FAILURE_MODE fail-closed\n"
         << "LIVE_CLUSTER_MUTATIONS none\nNO_CHANGES_APPLIED\n";
  return 0;
}

int bootstrap(control::Arguments arguments, std::ostream& output,
              std::ostream& error) {
  if (arguments.size() != 5 || !source_ok(arguments[0]) ||
      arguments[1] != "--topology" ||
      arguments[3] != "--force-new-cluster" || arguments[4] != "--plan") {
    return usage(error, "bootstrap requires SOURCE, topology, force-new-cluster, and --plan");
  }
  std::uint32_t topology = 0;
  if (!parse_topology(arguments[2], topology)) {
    return usage(error, "Community topology must be 2, 3, or 4");
  }
  output << "RESTORE_BOOTSTRAP_PLAN\n"
         << "SOURCE \"" << arguments[0] << "\"\n"
         << "TOPOLOGY " << topology << " Community\n"
         << "TARGET empty-cluster-required\n"
         << "ORDER verify-chain,fence-source,rotate-uuid-epoch-keys,"
            "import-read-only,reconcile-all-roots,activate\n"
         << "RETRY operation-idempotent\n"
         << "STALE_AUTHORITY reject-old-epoch-credentials-and-delayed-requests\n"
         << "RPO_GATE maximum-measured-schedule-gap<=86400s\n"
         << "RPO_RTO publish-measured-seconds\n"
         << "NO_CHANGES_APPLIED\n";
  return 0;
}

int restore_command(control::Arguments arguments, std::ostream& output,
                    std::ostream& error) {
  if (arguments.empty()) return usage(error);
  if (arguments[0] == "verify") return verify(arguments.subspan(1), output, error);
  if (arguments[0] == "bootstrap") {
    return bootstrap(arguments.subspan(1), output, error);
  }
  return usage(error, "unknown restore operation");
}

int force_new_cluster(control::Arguments arguments, std::ostream& output,
                      std::ostream& error) {
  if (arguments.size() != 4 || !source_ok(arguments[0]) ||
      arguments[1] != "--topology" || arguments[3] != "--plan") {
    return usage(error, "force-new-cluster requires SOURCE, topology, and --plan");
  }
  std::uint32_t topology = 0;
  if (!parse_topology(arguments[2], topology)) {
    return usage(error, "Community topology must be 2, 3, or 4");
  }
  output << "FORCE_NEW_CLUSTER_PLAN\n"
         << "SOURCE \"" << arguments[0] << "\"\n"
         << "TOPOLOGY " << topology << " Community\n"
         << "SOURCE_FENCE before-replacement-identity\n"
         << "ROTATE cluster-uuid,configuration-epoch,credential-key,fencing-key\n"
         << "INITIAL_MODE read-only\n"
         << "ACTIVATION explicit-after-complete-reconciliation\n"
         << "NO_CHANGES_APPLIED\n";
  return 0;
}

void install(control::CommandRegistry& registry, control::ControlPlane&) {
  (void)registry.add(
      "restore", "verify or bootstrap an empty replacement cluster",
      [](control::Arguments arguments, std::ostream& output,
         std::ostream& error) {
        return restore_command(arguments, output, error);
      });
  (void)registry.add(
      "force-new-cluster", "plan epoch/key rotation and old-cluster fencing",
      [](control::Arguments arguments, std::ostream& output,
         std::ostream& error) {
        return force_new_cluster(arguments, output, error);
      });
}

const control::ExtensionRegistration registration{
    "community.disaster-restore-cli.v1", install};

}  // namespace
}  // namespace harnessfs::restore
