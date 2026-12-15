#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"

#include <harnessfs/control/control.hpp>
#include <harnessfs/platform/crypto/random.hpp>
#include <harnessfs/platform/crypto/secret_buffer.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <iomanip>
#include <map>
#include <optional>
#include <ostream>
#include <sstream>
#include <string>
#include <string_view>
#include <unistd.h>

namespace harnessfs::community::bootstrap {
namespace {

using control::Arguments;
constexpr std::size_t kMaxTokenFileBytes = 512;

int usage(std::ostream& error, std::string_view detail = {}) {
  if (!detail.empty()) error << "hfs: invalid_argument: " << detail << '\n';
  error << "usage: hfs join ADDRESS (--token-file PATH | --token-fd FD) --disk DEVICE --identity ID "
           "--role storage|client|witness --current-storage N "
           "[--topology-epoch E] [--migration-id ID] [--roster-generation G] "
           "[--node-incarnation I] [--plan | --apply PLAN_ID] [--json]\n";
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

std::string json_escape(std::string_view v) {
  std::string out;
  out.reserve(v.size() + 4);
  for (const unsigned char c : v) {
    if (c == '"') out += "\\\"";
    else if (c == '\\') out += "\\\\";
    else if (c == '\n') out += "\\n";
    else if (c == '\r') out += "\\r";
    else if (c == '\t') out += "\\t";
    else if (c < 0x20U) {
      char b[8]; std::snprintf(b, sizeof(b), "\\u%04x", static_cast<unsigned>(c)); out += b;
    } else out.push_back(static_cast<char>(c));
  }
  return out;
}

void emit_json(std::ostream& out, std::string_view cmd, bool ok, int code,
               std::string_view err_code, std::string_view cid,
               std::uint64_t epoch, std::string_view data_json) {
  out << "{\"schema_version\":\"hfs.cli.v2\",\"command\":\"" << json_escape(cmd)
      << "\",\"ok\":" << (ok ? "true" : "false") << ",\"exit_code\":" << code
      << ",\"error_code\":\"" << json_escape(err_code) << "\",\"cluster_uuid\":\""
      << json_escape(cid) << "\",\"cluster_epoch\":" << epoch
      << ",\"raft_index\":0,\"data\":" << data_json << "}\n";
}

struct GeneratedMaterial { std::string id, verify_secret, psk_secret; };

std::optional<GeneratedMaterial> token_material() {
  std::array<platform::crypto::Byte, 104> raw{};
  if (!platform::crypto::random_bytes(raw).ok()) {
    platform::crypto::cleanse_memory(raw.data(), raw.size());
    return std::nullopt;
  }
  static constexpr std::string_view alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  GeneratedMaterial out;
  out.verify_secret.reserve(48);
  out.psk_secret.reserve(48);
  for (std::size_t i = 8; i != 56; ++i) out.verify_secret.push_back(alphabet[raw[i] & 63U]);
  for (std::size_t i = 56; i != 104; ++i) out.psk_secret.push_back(alphabet[raw[i] & 63U]);
  std::ostringstream identifier;
  identifier << "join-" << std::hex << std::setfill('0');
  for (std::size_t index = 0; index != 8; ++index) {
    identifier << std::setw(2) << static_cast<unsigned>(raw[index]);
  }
  out.id = identifier.str();
  platform::crypto::cleanse_memory(raw.data(), raw.size());
  return out;
}

std::optional<platform::crypto::SecretBuffer> read_secret_from_fd(int fd, std::string& err) {
  auto buf_res = platform::crypto::SecretBuffer::allocate(kMaxTokenFileBytes + 1);
  if (!buf_res) { err = "secret buffer allocation failed"; return std::nullopt; }
  auto& buf = buf_res.value();
  std::size_t total = 0;
  while (total < kMaxTokenFileBytes + 1) {
    const ssize_t n = ::read(fd, buf.mutable_data() + total, kMaxTokenFileBytes + 1 - total);
    if (n < 0) { if (errno == EINTR) continue; err = std::strerror(errno); return std::nullopt; }
    if (n == 0) break;
    total += static_cast<std::size_t>(n);
  }
  if (total == 0) { err = "token input is empty"; return std::nullopt; }
  if (total > kMaxTokenFileBytes) { err = "token input exceeds 512 bytes"; return std::nullopt; }
  while (total > 0 && (buf.data()[total - 1] == '\n' || buf.data()[total - 1] == '\r'))
    buf.mutable_data()[--total] = 0;
  if (total == 0 || !buf.resize(total).ok()) { err = "token input is empty"; return std::nullopt; }
  return std::move(buf);
}

std::optional<platform::crypto::SecretBuffer> read_secret_from_file(std::string_view path, std::string& err) {
  if (path == "-") return read_secret_from_fd(STDIN_FILENO, err);
  std::string path_str(path);
  const int fd = ::open(path_str.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    err = errno == ELOOP ? "refusing symlink --token-file (O_NOFOLLOW)" : std::strerror(errno);
    return std::nullopt;
  }
  auto secret = read_secret_from_fd(fd, err);
  ::close(fd);
  return secret;
}

int join_token_command(control::ControlPlane& control, Arguments arguments,
                       std::ostream& output, std::ostream& error) {
  std::uint64_t lifetime = 600, roster_gen = 0, node_inc = 0;
  const bool json_mode = std::any_of(arguments.begin(), arguments.end(),
                                     [](std::string_view arg) { return arg == "--json"; });
  auto fail_arg = [&](std::string_view msg) {
    if (json_mode) emit_json(output, "join-token", false, 2, "invalid_argument", "", 0, "{}");
    if (!msg.empty()) error << "hfs: invalid_argument: " << msg << '\n';
    error << "usage: hfs join-token [--ttl SECONDS] [--migration-id ID] [--roster-generation N] [--node-incarnation N] [--json]\n";
    return 2;
  };
  std::string mig_id;
  for (std::size_t i = 0; i != arguments.size(); ++i) {
    const auto arg = arguments[i];
    if (arg == "--json") continue;
    if (arg == "--ttl" || arg == "--migration-id" ||
        arg == "--roster-generation" || arg == "--node-incarnation") {
      if (i + 1 == arguments.size() || arguments[i + 1].starts_with("--"))
        return fail_arg(std::string("missing value for ") + std::string(arg));
      const auto val = arguments[++i];
      if (arg == "--ttl") {
        if (!number(val, lifetime) || lifetime == 0 || lifetime > kMaximumTokenLifetimeSeconds)
          return fail_arg("invalid --ttl");
      } else if (arg == "--migration-id") mig_id = std::string(val);
      else if (arg == "--roster-generation") {
        if (!number(val, roster_gen) || roster_gen == 0) return fail_arg("invalid --roster-generation");
      } else if (!number(val, node_inc) || node_inc == 0) return fail_arg("invalid --node-incarnation");
    } else {
      return fail_arg(std::string("unknown option ") + std::string(arg));
    }
  }
  std::optional<MigrationGrantScope> migration;
  if (!mig_id.empty()) migration = MigrationGrantScope{mig_id, roster_gen, node_inc == 0 ? 1 : node_inc, true};
  auto status = control.status();
  if (!status || status.value().phase != control::ClusterPhase::serving) {
    if (json_mode) emit_json(output, "join-token", false, 2, "not_serving", "", 0, "{}");
    error << "hfs: not_serving: initialize and reopen the cluster first\n";
    return 2;
  }
  FileStateStore store(state_directory() / "bootstrap");
  TokenMutationPort mutations;
  const edition::DecisionEngine decisions;
  Service service(store, decisions, mutations);
  if (!store.load()) {
    const auto initialized = service.initialize_pending(
        status.value().cluster_id, status.value().node_id);
    if (initialized.code != Errc::none) {
      if (json_mode) emit_json(output, "join-token", false, 2, to_string(initialized.code),
                               status.value().cluster_id, status.value().topology_epoch, "{}");
      error << "hfs: " << to_string(initialized.code) << ": "
            << initialized.detail << '\n';
      return 2;
    }
  }
  const auto material = token_material();
  if (!material) {
    if (json_mode) emit_json(output, "join-token", false, 2, "state_unavailable",
                             status.value().cluster_id, status.value().topology_epoch, "{}");
    error << "hfs: state_unavailable: secure random source unavailable\n";
    return 2;
  }
  const auto now = system_unix_seconds();
  const auto issued = service.issue_token(
      {material->id, material->verify_secret, now, now + lifetime, material->psk_secret, migration});
  if (!issued) {
    if (json_mode) emit_json(output, "join-token", false, 2, to_string(issued.error.code),
                             status.value().cluster_id, status.value().topology_epoch, "{}");
    error << "hfs: " << to_string(issued.error.code) << ": "
          << issued.error.detail << '\n';
    return 2;
  }
  if (json_mode) {
    std::ostringstream data;
    data << "{\"token\":\"" << json_escape(issued.value->encoded)
         << "\",\"expires_at_unix_seconds\":" << issued.value->expires_at_unix_seconds
         << ",\"single_use\":true}";
    emit_json(output, "join-token", true, 0, "", status.value().cluster_id,
              status.value().topology_epoch, data.str());
  } else {
    output << "JOIN_TOKEN " << issued.value->encoded << '\n'
           << "EXPIRES " << issued.value->expires_at_unix_seconds << '\n'
           << "SINGLE_USE yes\n";
  }
  return 0;
}

int join_command(Arguments arguments, std::ostream& output,
                 std::ostream& error) {
  const bool json_mode = std::any_of(arguments.begin(), arguments.end(),
                                     [](std::string_view arg) { return arg == "--json"; });
  auto fail_arg = [&](std::string_view msg) {
    if (json_mode) emit_json(output, "join", false, 2, "invalid_argument", "", 0, "{}");
    return usage(error, msg);
  };
  for (const auto arg : arguments) {
    if (arg == "--token" || arg.starts_with("--token=")) {
      return fail_arg("--token on CLI argv is forbidden; use --token-file or --token-fd");
    }
  }
  if (arguments.empty() || arguments.front().starts_with("--")) {
    return fail_arg("ADDRESS is required");
  }
  const std::string address(arguments.front());
  std::map<std::string, std::string> values;
  bool plan_only = false;
  for (std::size_t index = 1; index != arguments.size(); ++index) {
    const std::string key(arguments[index]);
    if (key == "--plan") {
      if (plan_only) return fail_arg("duplicate --plan");
      plan_only = true;
      continue;
    }
    if (key == "--json") continue;
    if (key != "--token-file" && key != "--token-fd" && key != "--disk" && key != "--identity" &&
        key != "--role" && key != "--current-storage" &&
        key != "--topology-epoch" && key != "--apply" &&
        key != "--migration-id" && key != "--roster-generation" && key != "--node-incarnation") {
      return fail_arg("unknown option " + key);
    }
    if (index + 1 == arguments.size() ||
        arguments[index + 1].starts_with("--") || values.contains(key)) {
      return fail_arg("missing or duplicate value for " + key);
    }
    values.emplace(key, arguments[++index]);
  }
  if (values.contains("--token-file") == values.contains("--token-fd"))
    return fail_arg("specify exactly one of --token-file or --token-fd");
  for (const auto required : {"--disk", "--identity", "--role", "--current-storage"}) {
    if (!values.contains(required)) return fail_arg(std::string("missing ") + required);
  }
  if (plan_only && values.contains("--apply")) {
    return fail_arg("--plan and --apply are mutually exclusive");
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
    return fail_arg("invalid role, node count, epoch, or address");
  }

  std::optional<MigrationGrantScope> migration;
  if (values.contains("--migration-id")) {
    std::uint64_t gen = 1, inc = 1;
    if ((values.contains("--roster-generation") && !number(values.at("--roster-generation"), gen)) ||
        (values.contains("--node-incarnation") && !number(values.at("--node-incarnation"), inc)) ||
        gen == 0 || inc == 0) {
      return fail_arg("invalid migration grant scope");
    }
    migration = MigrationGrantScope{values.at("--migration-id"), gen, inc, true};
  }
  std::string secret_err;
  std::optional<platform::crypto::SecretBuffer> secret_buf;
  if (values.contains("--token-file")) {
    secret_buf = read_secret_from_file(values.at("--token-file"), secret_err);
  } else {
    int fd = -1;
    if (!number(values.at("--token-fd"), fd) || fd < 0) secret_err = "invalid --token-fd";
    else secret_buf = read_secret_from_fd(fd, secret_err);
  }
  if (!secret_buf) {
    if (json_mode) emit_json(output, "join", false, 2, "invalid_argument", "", 0, "{}");
    error << "hfs: invalid_argument: " << secret_err << '\n';
    return 2;
  }

  if (values.contains("--apply") && *parsed_role == edition::NodeRole::storage) {
    auto local = control::make_local_control_plane(state_directory());
    const auto status = local->status();
    if (status || status.error().code != control::Errc::not_initialized) {
      if (json_mode) emit_json(output, "join", false, 2, "local_join_conflict", "", 0, "{}");
      error << "hfs: local_join_conflict: joining storage node requires an "
               "empty, readable local control state; no join requested\n";
      return 2;
    }
  }

  EndpointRequest request;
  request.address = address;
  request.mode = values.contains("--apply") ? RpcMode::apply : RpcMode::plan_only;
  request.join.target_identity = values.at("--identity");
  request.join.target_role = *parsed_role;
  request.join.token.assign(reinterpret_cast<const char*>(secret_buf->data()), secret_buf->size());
  secret_buf->clear();
  request.join.now_unix_seconds = system_unix_seconds();
  request.join.migration = migration;
  request.confirmation = values.contains("--apply") ? values.at("--apply") : std::string{};
  request.disk = values.at("--disk");
  const auto called = call_endpoint(request);
  platform::crypto::cleanse_memory(request.join.token.data(), request.join.token.size());
  request.join.token.clear();

  if (!called) {
    if (json_mode) emit_json(output, "join", false, 2, to_string(called.error.code), "", 0, "{}");
    error << "hfs: " << to_string(called.error.code) << ": " << called.error.detail << '\n';
    return 2;
  }
  const auto& remote = *called.value;
  if (remote.error.code != Errc::none) {
    const int rc = remote.error.code == Errc::stale_plan ? 3 : 2;
    if (json_mode) emit_json(output, "join", false, rc, to_string(remote.error.code),
                             remote.cluster_id, remote.topology_epoch, "{}");
    error << "hfs: " << to_string(remote.error.code) << ": " << remote.error.detail << '\n';
    return rc;
  }
  if (values.contains("--apply") && remote.decision == "admitted") {
    if (!remote.changed || !remote.token_consumed ||
        !remote.membership_committed || !remote.devices_formatted ||
        !remote.shard_placement_enabled) {
      if (json_mode) emit_json(output, "join", false, 2, "mutation_failed",
                               remote.cluster_id, remote.topology_epoch, "{}");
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
        if (json_mode) emit_json(output, "join", false, 2, "mutation_failed",
                                 remote.cluster_id, remote.topology_epoch, "{}");
        error << "hfs: mutation_failed: joined device committed but local "
                 "control state was not persisted: " << persisted.detail << '\n';
        return 2;
      }
    }
  }
  if (json_mode) {
    std::ostringstream d;
    d << "{\"plan_hash\":\"" << json_escape(remote.plan_id) << "\",\"plan_id\":\""
      << json_escape(remote.plan_id) << "\",\"decision\":\"" << json_escape(remote.decision)
      << "\",\"current_storage\":" << remote.current_storage_nodes << ",\"proposed_storage\":"
      << remote.proposed_storage_nodes << ",\"role\":\"" << json_escape(edition::to_string(*parsed_role))
      << "\",\"endpoint\":\"" << json_escape(address) << "\",\"device\":\""
      << json_escape(values.at("--disk")) << "\",\"changed\":" << (remote.changed ? "true" : "false")
      << ",\"token_consumed\":" << (remote.token_consumed ? "true" : "false")
      << ",\"membership_committed\":" << (remote.membership_committed ? "true" : "false")
      << ",\"devices_formatted\":" << (remote.devices_formatted ? "true" : "false")
      << ",\"shard_placement_enabled\":" << (remote.shard_placement_enabled ? "true" : "false") << "}";
    emit_json(output, "join", true, 0, "", remote.cluster_id, remote.topology_epoch, d.str());
    return 0;
  }

  output << "JOIN_PLAN " << remote.plan_id << '\n'
         << "EDITION_DECISION " << remote.decision << '\n'
         << "STORAGE current=" << remote.current_storage_nodes
         << " proposed=" << remote.proposed_storage_nodes << '\n'
         << "ROLE " << edition::to_string(*parsed_role) << '\n'
         << "TOKEN single-use-redacted\n"
         << "ENDPOINT " << address << '\n'
         << "DEVICE " << values.at("--disk") << '\n';

  if (remote.decision != "admitted" || !values.contains("--apply")) {
    output << "PLAN_ONLY yes\nNO_CHANGES_APPLIED\n";
    return 0;
  }
  output << "JOIN_APPLIED plan=" << remote.plan_id
         << " changed=yes token_consumed=yes membership=committed "
             "device=formatted placement=enabled topology_epoch="
         << remote.topology_epoch << " nodes=" << remote.total_nodes << '\n';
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
