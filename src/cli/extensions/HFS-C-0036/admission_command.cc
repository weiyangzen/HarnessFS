#include <harnessfs/control/control.hpp>
#include <harnessfs/edition/admission.hpp>

#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::edition {
namespace {

using control::Arguments;

int usage(std::ostream& error, std::string_view detail = {}) {
  if (!detail.empty()) error << "hfs: invalid_argument: " << detail << '\n';
  error << "usage: hfs admit-node --operation join|rejoin|replace|convert|remove "
           "--identity ID --role client|witness|storage --current-storage N "
           "[--replace ID] [--fenced] [--topology-epoch E]\n";
  return 2;
}

bool parse_u32(std::string_view value, std::uint32_t& output) {
  const auto [end, error] =
      std::from_chars(value.data(), value.data() + value.size(), output);
  return error == std::errc{} && end == value.data() + value.size();
}

bool parse_u64(std::string_view value, std::uint64_t& output) {
  const auto [end, error] =
      std::from_chars(value.data(), value.data() + value.size(), output);
  return error == std::errc{} && end == value.data() + value.size();
}

std::optional<NodeRole> role(std::string_view value) {
  if (value == "client") return NodeRole::client;
  if (value == "witness") return NodeRole::metadata_witness;
  if (value == "storage") return NodeRole::storage;
  return std::nullopt;
}

std::optional<Operation> operation(std::string_view value) {
  if (value == "join") return Operation::join;
  if (value == "rejoin") return Operation::rejoin;
  if (value == "replace") return Operation::replace;
  if (value == "convert") return Operation::role_conversion;
  if (value == "remove") return Operation::remove;
  return std::nullopt;
}

int admission_command(Arguments arguments, std::ostream& output,
                      std::ostream& error) {
  std::map<std::string, std::string> values;
  bool fenced = false;
  for (std::size_t index = 0; index != arguments.size(); ++index) {
    const std::string key(arguments[index]);
    if (key == "--fenced") {
      if (fenced) return usage(error, "duplicate --fenced");
      fenced = true;
      continue;
    }
    if (key != "--operation" && key != "--identity" && key != "--role" &&
        key != "--current-storage" && key != "--replace" &&
        key != "--topology-epoch") {
      return usage(error, "unknown option " + key);
    }
    if (index + 1 == arguments.size() ||
        arguments[index + 1].starts_with("--") || values.contains(key)) {
      return usage(error, "missing or duplicate value for " + key);
    }
    values.emplace(key, arguments[++index]);
  }
  for (const auto required : {"--operation", "--identity", "--role",
                              "--current-storage"}) {
    if (!values.contains(required)) {
      return usage(error, std::string("missing ") + required);
    }
  }
  const auto parsed_operation = operation(values.at("--operation"));
  const auto parsed_role = role(values.at("--role"));
  std::uint32_t current_storage = 0;
  std::uint64_t epoch = 1;
  if (!parsed_operation || !parsed_role ||
      !parse_u32(values.at("--current-storage"), current_storage) ||
      current_storage > kMaximumNodes ||
      (values.contains("--topology-epoch") &&
       !parse_u64(values.at("--topology-epoch"), epoch))) {
    return usage(error, "invalid operation, role, count, or epoch");
  }

  Proposal proposal;
  proposal.operation = *parsed_operation;
  proposal.target_identity = values.at("--identity");
  proposal.target_role = *parsed_role;
  proposal.replaced_identity_fenced = fenced;
  proposal.topology_epoch = epoch;
  if (const auto found = values.find("--replace"); found != values.end()) {
    proposal.replaced_identity = found->second;
  }
  for (std::uint32_t index = 1; index <= current_storage; ++index) {
    proposal.current_nodes.push_back(
        {"storage-" + std::to_string(index), NodeRole::storage});
  }
  if (proposal.operation == Operation::role_conversion &&
      proposal.target_role == NodeRole::storage) {
    proposal.current_nodes.push_back(
        {proposal.target_identity, NodeRole::client});
  }

  const DecisionEngine engine;
  const AdmissionCoordinator coordinator(engine);
  const auto plan = coordinator.plan(proposal);
  output << "EDITION_DECISION " << plan.decision.stable_code() << '\n'
         << "STORAGE current=" << plan.decision.current_storage_nodes
         << " proposed=" << plan.decision.proposed_storage_nodes << '\n'
         << "EXTENSION " << to_string(plan.decision.extension) << '\n'
         << "PLAN_ID " << plan.id << '\n'
         << "PLAN_ONLY yes\nNO_CHANGES_APPLIED\n";
  return plan.decision.outcome == Outcome::invalid_request ? 2 : 0;
}

void install(control::CommandRegistry& registry, control::ControlPlane&) {
  (void)registry.add(
      "admit-node", "plan an edition-safe node admission",
      [](Arguments arguments, std::ostream& output, std::ostream& error) {
        return admission_command(arguments, output, error);
      });
}

const control::ExtensionRegistration registration{
    "community.edition-admission-cli.v1", install};

}  // namespace
}  // namespace harnessfs::edition
