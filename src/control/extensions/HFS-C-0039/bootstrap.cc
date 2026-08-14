#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"

#include <harnessfs/control/control.hpp>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <sys/file.h>
#include <unistd.h>

namespace harnessfs::community::bootstrap {
namespace {

template <class T>
Result<T> fail(Errc code, std::string detail) {
  return {std::nullopt, {code, std::move(detail)}};
}

bool token_text(std::string_view value, std::size_t minimum,
                std::size_t maximum) {
  return value.size() >= minimum && value.size() <= maximum &&
         std::all_of(value.begin(), value.end(), [](unsigned char byte) {
           return (byte >= 'a' && byte <= 'z') ||
                  (byte >= 'A' && byte <= 'Z') ||
                  (byte >= '0' && byte <= '9') || byte == '-' || byte == '_';
         });
}

bool constant_time_equal(std::string_view left, std::string_view right) {
  const auto length = std::max(left.size(), right.size());
  std::size_t difference = left.size() ^ right.size();
  for (std::size_t index = 0; index != length; ++index) {
    const auto left_byte = index < left.size()
                               ? static_cast<unsigned char>(left[index])
                               : 0U;
    const auto right_byte = index < right.size()
                                ? static_cast<unsigned char>(right[index])
                                : 0U;
    difference |= left_byte ^ right_byte;
  }
  return difference == 0;
}

std::string digest(std::string_view secret) {
  control::Plan material;
  material.intent = "HarnessFS bootstrap join token digest v1";
  material.parameters.emplace("secret", secret);
  return control::hash_plan(material);
}

std::optional<std::pair<std::string, std::string>> split_token(
    std::string_view encoded) {
  constexpr std::string_view prefix = "hfsj_v1_";
  if (!encoded.starts_with(prefix) || encoded.size() > 256) return std::nullopt;
  encoded.remove_prefix(prefix.size());
  const auto separator = encoded.find('.');
  if (separator == std::string_view::npos) return std::nullopt;
  const auto id = encoded.substr(0, separator);
  const auto secret = encoded.substr(separator + 1);
  if (!token_text(id, 1, 64) || !token_text(secret, 32, 128)) {
    return std::nullopt;
  }
  return std::pair{std::string(id), std::string(secret)};
}

std::optional<std::vector<std::uint8_t>> digest_key(std::string_view value) {
  if (!control::valid_plan_hash(value)) return std::nullopt;
  value.remove_prefix(7);
  std::vector<std::uint8_t> key;
  key.reserve(value.size() / 2);
  for (std::size_t index = 0; index != value.size(); index += 2) {
    unsigned byte = 0;
    const auto parsed = std::from_chars(value.data() + index,
                                        value.data() + index + 2, byte, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + index + 2) {
      return std::nullopt;
    }
    key.push_back(static_cast<std::uint8_t>(byte));
  }
  return key;
}

std::string plan_id(std::string_view kind, std::uint64_t revision,
                    std::string_view admission, std::string_view token) {
  control::Plan material;
  material.intent = "HarnessFS Community " + std::string(kind) + " plan v1";
  material.topology_epoch = revision;
  material.parameters = {{"admission", std::string(admission)},
                         {"token", std::string(token)}};
  return control::hash_plan(material);
}

bool valid_state(const State& state) {
  if (state.schema_version != 1 || state.revision == 0 ||
      state.topology_epoch == 0 || state.cluster_id.empty() ||
      state.cluster_id.size() > 128 || state.nodes.empty() ||
      state.nodes.size() > edition::kMaximumNodes ||
      state.tokens.size() > 4096) {
    return false;
  }
  std::vector<std::string_view> identities;
  for (const auto& node : state.nodes) {
    const bool valid_role = node.role == edition::NodeRole::client ||
                            node.role == edition::NodeRole::metadata_witness ||
                            node.role == edition::NodeRole::storage;
    if (node.identity.empty() || node.identity.size() > 128 ||
        !valid_role ||
        std::find(identities.begin(), identities.end(), node.identity) !=
            identities.end()) {
      return false;
    }
    identities.emplace_back(node.identity);
  }
  std::vector<std::string_view> token_ids;
  for (const auto& token : state.tokens) {
    if (!token_text(token.id, 1, 64) ||
        !control::valid_plan_hash(token.digest) ||
        token.expires_at_unix_seconds == 0 ||
        std::find(token_ids.begin(), token_ids.end(), token.id) !=
            token_ids.end()) {
      return false;
    }
    token_ids.emplace_back(token.id);
  }
  return true;
}

std::string serialize(const State& state) {
  std::ostringstream output;
  output << "HFS_BOOTSTRAP_STATE_V1\n" << state.revision << ' '
         << state.topology_epoch << ' ' << static_cast<unsigned>(state.phase)
         << ' ' << std::quoted(state.cluster_id) << '\n'
         << state.nodes.size() << '\n';
  for (const auto& node : state.nodes) {
    output << static_cast<unsigned>(node.role) << ' '
           << std::quoted(node.identity) << '\n';
  }
  output << state.tokens.size() << '\n';
  for (const auto& token : state.tokens) {
    output << std::quoted(token.id) << ' ' << std::quoted(token.digest) << ' '
           << token.expires_at_unix_seconds << ' ' << token.consumed << '\n';
  }
  return output.str();
}

std::optional<State> deserialize(std::string_view bytes) {
  std::istringstream input{std::string(bytes)};
  std::string magic;
  State state;
  unsigned phase = 0;
  std::size_t node_count = 0;
  std::size_t token_count = 0;
  if (!(input >> magic) || magic != "HFS_BOOTSTRAP_STATE_V1" ||
      !(input >> state.revision >> state.topology_epoch >> phase >>
        std::quoted(state.cluster_id)) ||
      (phase != 1 && phase != 2) || !(input >> node_count) ||
      node_count > edition::kMaximumNodes) {
    return std::nullopt;
  }
  state.phase = static_cast<Phase>(phase);
  for (std::size_t index = 0; index != node_count; ++index) {
    unsigned role = 0;
    edition::Node node;
    if (!(input >> role >> std::quoted(node.identity)) || role < 1 || role > 3) {
      return std::nullopt;
    }
    node.role = static_cast<edition::NodeRole>(role);
    state.nodes.push_back(std::move(node));
  }
  if (!(input >> token_count) || token_count > 4096) return std::nullopt;
  for (std::size_t index = 0; index != token_count; ++index) {
    TokenRecord token;
    if (!(input >> std::quoted(token.id) >> std::quoted(token.digest) >>
          token.expires_at_unix_seconds >> token.consumed)) {
      return std::nullopt;
    }
    state.tokens.push_back(std::move(token));
  }
  input >> std::ws;
  return input.eof() && valid_state(state) ? std::optional{std::move(state)}
                                          : std::nullopt;
}

class Lock final {
 public:
  explicit Lock(const std::filesystem::path& path) {
    descriptor_ = ::open(path.c_str(), O_CREAT | O_CLOEXEC | O_RDWR, 0600);
    if (descriptor_ >= 0 && ::flock(descriptor_, LOCK_EX) != 0) {
      ::close(descriptor_);
      descriptor_ = -1;
    }
  }
  ~Lock() {
    if (descriptor_ >= 0) ::close(descriptor_);
  }
  [[nodiscard]] explicit operator bool() const noexcept {
    return descriptor_ >= 0;
  }

 private:
  int descriptor_{-1};
};

std::optional<State> load_path(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return std::nullopt;
  std::ostringstream bytes;
  bytes << input.rdbuf();
  if (!input.good() && !input.eof()) return std::nullopt;
  return deserialize(bytes.str());
}

bool durable_write(const std::filesystem::path& directory,
                   const std::filesystem::path& path, const State& state) {
  const auto temporary =
      directory / ("bootstrap.state.tmp." + std::to_string(::getpid()));
  const auto bytes = serialize(state);
  const int descriptor =
      ::open(temporary.c_str(), O_CREAT | O_EXCL | O_CLOEXEC | O_WRONLY, 0600);
  if (descriptor < 0) return false;
  std::size_t written = 0;
  while (written != bytes.size()) {
    const auto count = ::write(descriptor, bytes.data() + written,
                               bytes.size() - written);
    if (count <= 0) {
      ::close(descriptor);
      ::unlink(temporary.c_str());
      return false;
    }
    written += static_cast<std::size_t>(count);
  }
  const bool synced = ::fsync(descriptor) == 0;
  const bool closed = ::close(descriptor) == 0;
  if (!synced || !closed || ::rename(temporary.c_str(), path.c_str()) != 0) {
    ::unlink(temporary.c_str());
    return false;
  }
  const int parent = ::open(directory.c_str(), O_RDONLY | O_CLOEXEC);
  const bool parent_synced = parent >= 0 && ::fsync(parent) == 0;
  if (parent >= 0) ::close(parent);
  return parent_synced;
}

std::uint32_t storage_count(const std::vector<edition::Node>& nodes) {
  return static_cast<std::uint32_t>(std::count_if(
      nodes.begin(), nodes.end(), [](const auto& node) {
        return node.role == edition::NodeRole::storage;
      }));
}

void apply_roster(std::vector<edition::Node>& nodes,
                  const edition::Proposal& proposal) {
  const auto found = std::find_if(nodes.begin(), nodes.end(), [&](const auto& n) {
    return n.identity == proposal.target_identity;
  });
  switch (proposal.operation) {
    case edition::Operation::join:
      nodes.push_back({proposal.target_identity, proposal.target_role});
      break;
    case edition::Operation::rejoin: break;
    case edition::Operation::replace: {
      const auto old =
          std::find_if(nodes.begin(), nodes.end(), [&](const auto& node) {
            return node.identity == proposal.replaced_identity;
          });
      if (old != nodes.end()) *old = {proposal.target_identity, proposal.target_role};
      break;
    }
    case edition::Operation::role_conversion:
      if (found != nodes.end()) found->role = proposal.target_role;
      break;
    case edition::Operation::remove:
      if (found != nodes.end()) nodes.erase(found);
      break;
  }
}

}  // namespace

Result<TokenCredential> token_credential(std::string_view encoded) {
  const auto material = split_token(encoded);
  if (!material) {
    return fail<TokenCredential>(Errc::token_unknown,
                                 "malformed bootstrap token");
  }
  auto key = digest_key(digest(material->second));
  if (!key) {
    return fail<TokenCredential>(Errc::state_unavailable,
                                 "token key derivation failed");
  }
  return {TokenCredential{material->first, std::move(*key)}, {}};
}

FileStateStore::FileStateStore(std::filesystem::path directory)
    : directory_(std::move(directory)) {}

std::optional<State> FileStateStore::load() const {
  std::error_code error;
  std::filesystem::create_directories(directory_, error);
  if (error) return std::nullopt;
  Lock lock(directory_ / "bootstrap.lock");
  return lock ? load_path(directory_ / "bootstrap.state") : std::nullopt;
}

bool FileStateStore::create(const State& initial) {
  if (!valid_state(initial)) return false;
  std::error_code error;
  std::filesystem::create_directories(directory_, error);
  if (error) return false;
  Lock lock(directory_ / "bootstrap.lock");
  const auto path = directory_ / "bootstrap.state";
  return lock && !std::filesystem::exists(path) &&
         durable_write(directory_, path, initial);
}

bool FileStateStore::compare_exchange(std::uint64_t expected_revision,
                                      const State& replacement) {
  if (!valid_state(replacement) ||
      replacement.revision != expected_revision + 1) {
    return false;
  }
  Lock lock(directory_ / "bootstrap.lock");
  const auto path = directory_ / "bootstrap.state";
  const auto current = lock ? load_path(path) : std::nullopt;
  return current && current->revision == expected_revision &&
         current->cluster_id == replacement.cluster_id &&
         durable_write(directory_, path, replacement);
}

bool FileStateStore::erase_pending(std::uint64_t expected_revision,
                                   std::string_view cluster_id) {
  Lock lock(directory_ / "bootstrap.lock");
  const auto path = directory_ / "bootstrap.state";
  const auto current = lock ? load_path(path) : std::nullopt;
  if (!current || current->revision != expected_revision ||
      current->cluster_id != cluster_id || current->phase != Phase::pending ||
      ::unlink(path.c_str()) != 0) {
    return false;
  }
  const int parent = ::open(directory_.c_str(), O_RDONLY | O_CLOEXEC);
  const bool synced = parent >= 0 && ::fsync(parent) == 0;
  if (parent >= 0) ::close(parent);
  return synced;
}

Service::Service(StateStore& store,
                 const edition::AdmissionCoordinator& admissions,
                 edition::MutationPort& mutations) noexcept
    : store_(store), admissions_(admissions), mutations_(mutations) {}

Error Service::initialize_pending(std::string cluster_id,
                                  std::string first_storage_identity) {
  if (!token_text(cluster_id, 1, 128) ||
      !token_text(first_storage_identity, 1, 128)) {
    return {Errc::invalid_request, "bounded cluster and node identities required"};
  }
  State state;
  state.cluster_id = std::move(cluster_id);
  state.nodes.push_back(
      {std::move(first_storage_identity), edition::NodeRole::storage});
  return store_.create(state)
             ? Error{}
             : Error{Errc::already_initialized,
                     "bootstrap state already exists or cannot be persisted"};
}

Result<IssuedToken> Service::issue_token(const TokenIssueRequest& request) {
  if (!token_text(request.id, 1, 64) || !token_text(request.secret, 32, 128) ||
      request.now_unix_seconds == 0 ||
      request.expires_at_unix_seconds <= request.now_unix_seconds ||
      request.expires_at_unix_seconds - request.now_unix_seconds >
          kMaximumTokenLifetimeSeconds) {
    return fail<IssuedToken>(Errc::invalid_request,
                             "token entropy or bounded lifetime is invalid");
  }
  const auto current = store_.load();
  if (!current) {
    return fail<IssuedToken>(Errc::state_unavailable,
                             "bootstrap state is unavailable");
  }
  if (std::any_of(current->tokens.begin(), current->tokens.end(),
                  [&](const auto& token) { return token.id == request.id; })) {
    return fail<IssuedToken>(Errc::invalid_request, "token id already exists");
  }
  State replacement = *current;
  ++replacement.revision;
  replacement.tokens.push_back(
      {request.id, digest(request.secret), request.expires_at_unix_seconds,
       false});
  if (!store_.compare_exchange(current->revision, replacement)) {
    return fail<IssuedToken>(Errc::stale_plan,
                             "bootstrap state changed while issuing token");
  }
  return {IssuedToken{"hfsj_v1_" + request.id + "." + request.secret,
                      request.expires_at_unix_seconds},
          {}};
}

Result<JoinPlan> Service::plan_join(const JoinRequest& request) const {
  if (request.operation == edition::Operation::remove) {
    return fail<JoinPlan>(Errc::invalid_request,
                          "the join service cannot remove members");
  }
  const auto current = store_.load();
  if (!current) {
    return fail<JoinPlan>(Errc::state_unavailable,
                          "bootstrap state is unavailable");
  }
  edition::Proposal proposal;
  proposal.operation = request.operation;
  proposal.current_nodes = current->nodes;
  proposal.target_identity = request.target_identity;
  proposal.target_role = request.target_role;
  proposal.replaced_identity = request.replaced_identity;
  proposal.replaced_identity_fenced = request.replaced_identity_fenced;
  proposal.topology_epoch = current->topology_epoch;
  JoinPlan plan;
  plan.expected_revision = current->revision;
  plan.request = request;
  plan.admission = admissions_.plan(proposal);
  plan.phase_before = current->phase;
  plan.phase_after = current->phase;

  // The public edition boundary is evaluated before any token lookup. This
  // guarantees one stable fifth-node result and zero token or mutation side
  // effects through every transport.
  if (!plan.admission.decision.admitted()) {
    plan.id = plan_id("join", current->revision, plan.admission.id, "edition-deny");
    return {std::move(plan), {}};
  }
  const auto decoded = split_token(request.token);
  if (!decoded) {
    return fail<JoinPlan>(Errc::token_unknown, "malformed bootstrap token");
  }
  const auto token = std::find_if(
      current->tokens.begin(), current->tokens.end(), [&](const auto& record) {
        return record.id == decoded->first;
      });
  if (token == current->tokens.end() ||
      !constant_time_equal(token->digest, digest(decoded->second))) {
    return fail<JoinPlan>(Errc::token_unknown, "unknown bootstrap token");
  }
  if (token->consumed) {
    return fail<JoinPlan>(Errc::token_consumed, "bootstrap token was consumed");
  }
  if (request.now_unix_seconds == 0 ||
      request.now_unix_seconds >= token->expires_at_unix_seconds) {
    return fail<JoinPlan>(Errc::token_expired, "bootstrap token expired");
  }
  plan.token_id = token->id;
  auto projected = current->nodes;
  apply_roster(projected, proposal);
  if (storage_count(projected) >= edition::kCommunityMinimumStorageNodes) {
    plan.phase_after = Phase::serving;
  }
  plan.id = plan_id("join", current->revision, plan.admission.id, token->digest);
  return {std::move(plan), {}};
}

JoinResponse Service::apply_join(const JoinPlan& requested,
                                 std::string_view confirmation,
                                 const edition::SafetyProof& safety) {
  JoinResponse response;
  auto current_plan = plan_join(requested.request);
  if (!current_plan) {
    response.error = current_plan.error;
    return response;
  }
  response.plan = current_plan.value;
  if (requested.schema_version != 1 || requested.id != current_plan.value->id ||
      confirmation != current_plan.value->id ||
      requested.expected_revision != current_plan.value->expected_revision) {
    response.error = {Errc::stale_plan, "confirmation does not bind current state"};
    return response;
  }
  if (!current_plan.value->admission.decision.admitted()) {
    response.apply.decision = current_plan.value->admission.decision;
    return response;
  }
  if (!safety.complete()) {
    response.error = {Errc::mutation_failed,
                      "host safety proof is incomplete"};
    return response;
  }
  auto state = store_.load();
  if (!state || state->revision != requested.expected_revision) {
    response.error = {Errc::stale_plan, "bootstrap state changed before apply"};
    return response;
  }
  const auto token = std::find_if(state->tokens.begin(), state->tokens.end(),
                                  [&](const auto& record) {
                                    return record.id == requested.token_id;
                                  });
  if (token == state->tokens.end() || token->consumed) {
    response.error = {Errc::token_consumed, "bootstrap token was consumed"};
    return response;
  }
  token->consumed = true;
  const auto reserved_revision = ++state->revision;
  if (!store_.compare_exchange(requested.expected_revision, *state)) {
    response.error = {Errc::stale_plan, "token reservation lost a race"};
    return response;
  }
  response.token_consumed = true;
  response.apply = admissions_.apply(
      requested.admission, requested.admission.id, safety, mutations_);
  if (response.apply.decision.plan_only) {
    response.error = {Errc::mutation_failed,
                      std::string(response.apply.decision.stable_code())};
    return response;
  }
  const auto reserved = store_.load();
  if (!reserved || reserved->revision < reserved_revision) {
    response.error = {Errc::stale_plan,
                      "admission committed but state finalization requires recovery"};
    return response;
  }
  State completed = *reserved;
  const auto consumed = std::find_if(
      completed.tokens.begin(), completed.tokens.end(), [&](const auto& record) {
        return record.id == requested.token_id && record.consumed;
      });
  if (consumed == completed.tokens.end()) {
    response.error = {Errc::stale_plan,
                      "reserved token disappeared before finalization"};
    return response;
  }
  apply_roster(completed.nodes, requested.admission.proposal);
  completed.phase = requested.phase_after;
  ++completed.topology_epoch;
  ++completed.revision;
  if (!store_.compare_exchange(reserved->revision, completed)) {
    response.error = {Errc::stale_plan,
                      "admission committed but state finalization requires recovery"};
    return response;
  }
  response.changed = true;
  return response;
}

Result<WipePlan> Service::plan_abandon() const {
  const auto state = store_.load();
  if (!state) {
    return fail<WipePlan>(Errc::state_unavailable,
                          "bootstrap state is unavailable");
  }
  if (state->phase != Phase::pending) {
    return fail<WipePlan>(Errc::not_pending,
                          "a SERVING cluster cannot use bootstrap cleanup");
  }
  WipePlan plan;
  plan.expected_revision = state->revision;
  plan.cluster_id = state->cluster_id;
  plan.id = plan_id("abandoned-bootstrap-wipe", state->revision,
                    state->cluster_id, "all-pending-state");
  return {std::move(plan), {}};
}

Error Service::apply_abandon(const WipePlan& requested,
                             std::string_view confirmation) {
  const auto current = plan_abandon();
  if (!current || requested.schema_version != 1 ||
      requested.id != current.value->id || confirmation != current.value->id ||
      requested.expected_revision != current.value->expected_revision ||
      requested.cluster_id != current.value->cluster_id) {
    return {Errc::stale_plan, "wipe confirmation does not bind pending state"};
  }
  return store_.erase_pending(requested.expected_revision,
                              requested.cluster_id)
             ? Error{}
             : Error{Errc::stale_plan,
                     "pending bootstrap changed before cleanup"};
}

DirectRpc::DirectRpc(Service& service) noexcept : service_(service) {}

JoinResponse DirectRpc::handle(const RpcRequest& request,
                               const edition::SafetyProof& host_safety) {
  const auto plan = service_.plan_join(request.join);
  if (!plan) {
    JoinResponse response;
    response.error = plan.error;
    return response;
  }
  if (request.mode == RpcMode::plan_only ||
      !plan.value->admission.decision.admitted()) {
    JoinResponse response;
    response.plan = plan.value;
    response.apply.decision = plan.value->admission.decision;
    return response;
  }
  return service_.apply_join(*plan.value, request.confirmation, host_safety);
}

std::string_view to_string(Phase phase) noexcept {
  return phase == Phase::serving ? "SERVING" : "PENDING";
}

std::string_view to_string(Errc error) noexcept {
  switch (error) {
    case Errc::none: return "none";
    case Errc::invalid_request: return "invalid_request";
    case Errc::state_unavailable: return "state_unavailable";
    case Errc::already_initialized: return "already_initialized";
    case Errc::token_unknown: return "token_unknown";
    case Errc::token_expired: return "token_expired";
    case Errc::token_consumed: return "token_consumed";
    case Errc::stale_plan: return "stale_plan";
    case Errc::not_pending: return "not_pending";
    case Errc::mutation_failed: return "mutation_failed";
  }
  return "invalid_request";
}

}  // namespace harnessfs::community::bootstrap
