#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"

#include <harnessfs/control/control.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <optional>
#include <ostream>
#include <sstream>
#include <string>
#include <string_view>

namespace harnessfs::community::bootstrap {
namespace {

using control::Arguments;

int usage(std::ostream& error, std::string_view detail = {}) {
  if (!detail.empty()) error << "hfs: invalid_argument: " << detail << '\n';
  error << "usage: hfs join ADDRESS --token TOKEN --disk DEVICE --identity ID "
           "--role storage|client|witness --current-storage N "
           "[--topology-epoch E] [--plan | --apply PLAN_ID]\n";
  return 2;
}

template <class T>
bool number(std::string_view text, T& result) {
  const auto parsed =
      std::from_chars(text.data(), text.data() + text.size(), result);
  return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
}

bool bounded_text(std::string_view text, std::size_t maximum) {
  return !text.empty() && text.size() <= maximum &&
         std::all_of(text.begin(), text.end(), [](unsigned char byte) {
           return byte >= 0x21U && byte <= 0x7eU;
         });
}

std::optional<edition::NodeRole> role(std::string_view text) {
  if (text == "storage") return edition::NodeRole::storage;
  if (text == "client") return edition::NodeRole::client;
  if (text == "witness") return edition::NodeRole::metadata_witness;
  return std::nullopt;
}

class TokenMutationPort final : public edition::MutationPort {
 public:
  bool raft_quorum_available(std::uint64_t) const noexcept override {
    return false;
  }
  bool commit_raft_membership(const edition::Proposal&) override {
    return false;
  }
  bool format_storage_devices(const edition::Proposal&) override {
    return false;
  }
  bool enable_shard_placement(const edition::Proposal&) override {
    return false;
  }
};

std::filesystem::path state_directory() {
  const char* configured = std::getenv("HFS_STATE_DIRECTORY");
  return configured == nullptr ? std::filesystem::path("/var/lib/harnessfs")
                               : std::filesystem::path(configured);
}

std::optional<std::pair<std::string, std::string>> token_material() {
  std::array<unsigned char, 56> random{};
  std::ifstream source("/dev/urandom", std::ios::binary);
  if (!source.read(reinterpret_cast<char*>(random.data()), random.size())) {
    return std::nullopt;
  }
  static constexpr std::string_view alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string secret;
  secret.reserve(48);
  for (std::size_t index = 8; index != random.size(); ++index) {
    secret.push_back(alphabet[random[index] & 63U]);
  }
  std::ostringstream identifier;
  identifier << "join-" << std::hex << std::setfill('0');
  for (std::size_t index = 0; index != 8; ++index) {
    identifier << std::setw(2) << static_cast<unsigned>(random[index]);
  }
  return std::pair{identifier.str(), std::move(secret)};
}

int join_token_command(control::ControlPlane& control, Arguments arguments,
                       std::ostream& output, std::ostream& error) {
  std::uint64_t lifetime = 600;
  if (!arguments.empty()) {
    if (arguments.size() != 2 || arguments.front() != "--ttl" ||
        !number(arguments.back(), lifetime) || lifetime == 0 ||
        lifetime > kMaximumTokenLifetimeSeconds) {
      error << "usage: hfs join-token [--ttl SECONDS]\n";
      return 2;
    }
  }
  auto status = control.status();
  if (!status || status.value().phase != control::ClusterPhase::serving) {
    error << "hfs: not_serving: initialize and reopen the cluster first\n";
    return 2;
  }
  FileStateStore store(state_directory() / "bootstrap");
  TokenMutationPort mutations;
  const edition::DecisionEngine decisions;
  const edition::AdmissionCoordinator admissions(decisions);
  Service service(store, admissions, mutations);
  if (!store.load()) {
    const auto initialized = service.initialize_pending(
        status.value().cluster_id, status.value().node_id);
    if (initialized.code != Errc::none) {
      error << "hfs: " << to_string(initialized.code) << ": "
            << initialized.detail << '\n';
      return 2;
    }
  }
  const auto material = token_material();
  if (!material) {
    error << "hfs: state_unavailable: secure random source unavailable\n";
    return 2;
  }
  const auto now = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
  const auto issued = service.issue_token(
      {material->first, material->second, now, now + lifetime});
  if (!issued) {
    error << "hfs: " << to_string(issued.error.code) << ": "
          << issued.error.detail << '\n';
    return 2;
  }
  output << "JOIN_TOKEN " << issued.value->encoded << '\n'
         << "EXPIRES " << issued.value->expires_at_unix_seconds << '\n'
         << "SINGLE_USE yes\n";
  return 0;
}

int join_command(Arguments arguments, std::ostream& output,
                 std::ostream& error) {
  if (arguments.empty() || arguments.front().starts_with("--")) {
    return usage(error, "ADDRESS is required");
  }
  const std::string address(arguments.front());
  std::map<std::string, std::string> values;
  bool plan_only = false;
  for (std::size_t index = 1; index != arguments.size(); ++index) {
    const std::string key(arguments[index]);
    if (key == "--plan") {
      if (plan_only) return usage(error, "duplicate --plan");
      plan_only = true;
      continue;
    }
    if (key != "--token" && key != "--disk" && key != "--identity" &&
        key != "--role" && key != "--current-storage" &&
        key != "--topology-epoch" && key != "--apply") {
      return usage(error, "unknown option " + key);
    }
    if (index + 1 == arguments.size() ||
        arguments[index + 1].starts_with("--") || values.contains(key)) {
      return usage(error, "missing or duplicate value for " + key);
    }
    values.emplace(key, arguments[++index]);
  }
  for (const auto required : {"--token", "--disk", "--identity", "--role",
                              "--current-storage"}) {
    if (!values.contains(required)) {
      return usage(error, std::string("missing ") + required);
    }
  }
  if (plan_only && values.contains("--apply")) {
    return usage(error, "--plan and --apply are mutually exclusive");
  }
  std::uint32_t current_storage = 0;
  std::uint64_t topology_epoch = 1;
  const auto parsed_role = role(values.at("--role"));
  if (!parsed_role ||
      !number(values.at("--current-storage"), current_storage) ||
      current_storage > edition::kMaximumNodes ||
      (values.contains("--topology-epoch") &&
       !number(values.at("--topology-epoch"), topology_epoch)) ||
      topology_epoch == 0 || !bounded_text(address, 512) ||
      !bounded_text(values.at("--disk"), 512)) {
    return usage(error, "invalid role, node count, epoch, or address");
  }

  edition::Proposal proposal;
  proposal.operation = edition::Operation::join;
  proposal.target_identity = values.at("--identity");
  proposal.target_role = *parsed_role;
  proposal.topology_epoch = topology_epoch;
  for (std::uint32_t index = 1; index <= current_storage; ++index) {
    proposal.current_nodes.push_back(
        {"storage-" + std::to_string(index), edition::NodeRole::storage});
  }
  const edition::DecisionEngine decisions;
  const edition::AdmissionCoordinator admissions(decisions);
  const auto admission = admissions.plan(proposal);

  if (values.contains("--apply") && admission.decision.admitted() &&
      *parsed_role == edition::NodeRole::storage) {
    auto local = control::make_local_control_plane(state_directory());
    const auto status = local->status();
    if (status || status.error().code != control::Errc::not_initialized) {
      error << "hfs: local_join_conflict: joining storage node requires an "
               "empty, readable local control state; no join requested\n";
      return 2;
    }
  }

  EndpointReply remote;
  bool remote_plan = false;
  {
    EndpointRequest request;
    request.address = address;
    request.mode = values.contains("--apply") ? RpcMode::apply
                                              : RpcMode::plan_only;
    request.join.target_identity = values.at("--identity");
    request.join.target_role = *parsed_role;
    request.join.token = values.at("--token");
    request.join.now_unix_seconds = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    request.confirmation = values.contains("--apply")
                               ? values.at("--apply")
                               : std::string{};
    request.disk = values.at("--disk");
    const auto called = call_endpoint(request);
    if (called) {
      remote = *called.value;
      if (remote.error.code != Errc::none &&
          admission.decision.admitted()) {
        error << "hfs: " << to_string(remote.error.code) << ": "
              << remote.error.detail << '\n';
        return remote.error.code == Errc::stale_plan ? 3 : 2;
      }
      remote_plan = remote.has_plan;
    } else if (values.contains("--apply") &&
               admission.decision.admitted()) {
      error << "hfs: " << to_string(called.error.code) << ": "
            << called.error.detail << "; no local mutation attempted\n";
      return 2;
    }
  }

  const std::string plan_id = remote_plan ? remote.plan_id : admission.id;
  const std::string decision =
      remote_plan ? remote.decision
                  : std::string(admission.decision.stable_code());
  const std::uint32_t observed_current =
      remote_plan ? remote.current_storage_nodes
                  : admission.decision.current_storage_nodes;
  const std::uint32_t observed_proposed =
      remote_plan ? remote.proposed_storage_nodes
                  : admission.decision.proposed_storage_nodes;

  output << "JOIN_PLAN " << plan_id << '\n'
         << "EDITION_DECISION " << decision << '\n'
         << "STORAGE current=" << observed_current
         << " proposed=" << observed_proposed << '\n'
         << "ROLE " << edition::to_string(proposal.target_role) << '\n'
         << "TOKEN single-use-redacted\n"
         << "ENDPOINT " << address << '\n'
         << "DEVICE " << values.at("--disk") << '\n';

  if (decision != "admitted") {
    output << "PLAN_ONLY yes\nNO_CHANGES_APPLIED\n";
    return 0;
  }
  if (values.contains("--apply")) {
    if (!remote.changed || !remote.token_consumed ||
        !remote.membership_committed || !remote.devices_formatted ||
        !remote.shard_placement_enabled) {
      error << "hfs: mutation_failed: authenticated join did not complete all "
               "durable stages\n";
      return 2;
    }
    if (*parsed_role == edition::NodeRole::storage) {
      const auto persisted = control::persist_joined_member_status(
          state_directory(), remote.cluster_id, values.at("--identity"),
          values.at("--identity"), "joined-via:" + address,
          values.at("--disk"), remote.topology_epoch, remote.total_nodes,
          remote.total_nodes);
      if (persisted.code != control::Errc::none) {
        error << "hfs: mutation_failed: joined device committed but local "
                 "control state was not persisted: " << persisted.detail << '\n';
        return 2;
      }
    }
    output << "JOIN_APPLIED plan=" << remote.plan_id
           << " changed=yes token_consumed=yes membership=committed "
               "device=formatted placement=enabled topology_epoch="
           << remote.topology_epoch << " nodes=" << remote.total_nodes << '\n';
    return 0;
  }
  output << "PLAN_ONLY yes\nNO_CHANGES_APPLIED\n";
  return 0;
}

void install(control::CommandRegistry& registry, control::ControlPlane& control) {
  (void)registry.add(
      "join-token", "issue a short-lived single-use Community join token",
      [&control](Arguments arguments, std::ostream& output,
                 std::ostream& error) {
        return join_token_command(control, arguments, output, error);
      });
  (void)registry.add(
      "join", "plan an expiring-token, edition-safe cluster join",
      [](Arguments arguments, std::ostream& output, std::ostream& error) {
        return join_command(arguments, output, error);
      });
}

const control::ExtensionRegistration registration{
    "community.bootstrap-join-cli.v1", install};

}  // namespace
}  // namespace harnessfs::community::bootstrap
