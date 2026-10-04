#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"

#include <harnessfs/control/control.hpp>
#include <harnessfs/one_host/assembly.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <memory>
#include <netdb.h>
#include <optional>
#include <poll.h>
#include <sstream>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

// HarnessFS' public TLS model deliberately does not expose a concrete TLS
// library.  This product transport binds the small stable OpenSSL 3 API surface
// it needs without importing implementation headers into the public ABI.
extern "C" {
struct ssl_ctx_st;
struct ssl_st;
struct ssl_method_st;
using SSL_CTX = ssl_ctx_st;
using SSL = ssl_st;
using SSL_METHOD = ssl_method_st;
using PskClientCallback = unsigned (*)(SSL*, const char*, char*, unsigned,
                                      unsigned char*, unsigned);
using PskServerCallback = unsigned (*)(SSL*, const char*, unsigned char*,
                                      unsigned);
const SSL_METHOD* TLS_client_method();
const SSL_METHOD* TLS_server_method();
SSL_CTX* SSL_CTX_new(const SSL_METHOD*);
void SSL_CTX_free(SSL_CTX*);
long SSL_CTX_ctrl(SSL_CTX*, int, long, void*);
int SSL_CTX_set_ciphersuites(SSL_CTX*, const char*);
void SSL_CTX_set_psk_client_callback(SSL_CTX*, PskClientCallback);
void SSL_CTX_set_psk_server_callback(SSL_CTX*, PskServerCallback);
SSL* SSL_new(SSL_CTX*);
void SSL_free(SSL*);
int SSL_set_fd(SSL*, int);
int SSL_connect(SSL*);
int SSL_accept(SSL*);
int SSL_read(SSL*, void*, int);
int SSL_write(SSL*, const void*, int);
int SSL_shutdown(SSL*);
const char* SSL_get_version(const SSL*);
}

namespace harnessfs::community::bootstrap {
namespace {

constexpr std::size_t kMaximumFrame = 16 * 1024;
constexpr int kSetMinimumProtocol = 123;
constexpr int kSetMaximumProtocol = 124;
constexpr long kTls13 = 0x0304;

thread_local const TokenCredential* client_credential;
thread_local const State* server_state;
thread_local std::string authenticated_identity;

std::optional<std::vector<std::uint8_t>> key_from_digest(
    std::string_view digest) {
  if (!control::valid_plan_hash(digest)) return std::nullopt;
  digest.remove_prefix(7);
  std::vector<std::uint8_t> result;
  result.reserve(digest.size() / 2);
  for (std::size_t index = 0; index != digest.size(); index += 2) {
    unsigned byte = 0;
    const auto parsed = std::from_chars(digest.data() + index,
                                        digest.data() + index + 2, byte, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != digest.data() + index + 2) {
      return std::nullopt;
    }
    result.push_back(static_cast<std::uint8_t>(byte));
  }
  return result;
}

unsigned client_psk(SSL*, const char*, char* identity, unsigned identity_size,
                    unsigned char* key, unsigned key_size) {
  if (client_credential == nullptr ||
      client_credential->id.size() + 1 > identity_size ||
      client_credential->key.size() > key_size) {
    return 0;
  }
  std::memcpy(identity, client_credential->id.c_str(),
              client_credential->id.size() + 1);
  std::copy(client_credential->key.begin(), client_credential->key.end(), key);
  return static_cast<unsigned>(client_credential->key.size());
}

unsigned server_psk(SSL*, const char* identity, unsigned char* key,
                    unsigned key_size) {
  if (server_state == nullptr || identity == nullptr) return 0;
  const std::string_view requested(identity);
  if (requested.empty() || requested.size() > 64) return 0;
  const auto token = std::find_if(
      server_state->tokens.begin(), server_state->tokens.end(),
      [&](const auto& record) { return record.id == requested; });
  if (token == server_state->tokens.end()) return 0;
  const auto derived = key_from_digest(token->digest);
  if (!derived || derived->size() > key_size) return 0;
  std::copy(derived->begin(), derived->end(), key);
  authenticated_identity = requested;
  return static_cast<unsigned>(derived->size());
}

struct ContextDeleter {
  void operator()(SSL_CTX* value) const { SSL_CTX_free(value); }
};
struct SessionDeleter {
  void operator()(SSL* value) const { SSL_free(value); }
};
struct DescriptorDeleter {
  void operator()(int* value) const {
    if (value != nullptr) {
      if (*value >= 0) ::close(*value);
      delete value;
    }
  }
};
using Context = std::unique_ptr<SSL_CTX, ContextDeleter>;
using Session = std::unique_ptr<SSL, SessionDeleter>;
using Descriptor = std::unique_ptr<int, DescriptorDeleter>;

Context context(bool server) {
  Context result(SSL_CTX_new(server ? TLS_server_method()
                                    : TLS_client_method()));
  if (!result ||
      SSL_CTX_ctrl(result.get(), kSetMinimumProtocol, kTls13, nullptr) != 1 ||
      SSL_CTX_ctrl(result.get(), kSetMaximumProtocol, kTls13, nullptr) != 1 ||
      SSL_CTX_set_ciphersuites(result.get(), "TLS_AES_128_GCM_SHA256") != 1) {
    return {};
  }
  if (server) {
    SSL_CTX_set_psk_server_callback(result.get(), server_psk);
  } else {
    SSL_CTX_set_psk_client_callback(result.get(), client_psk);
  }
  return result;
}

class SecureChannel final {
 public:
  SecureChannel(Descriptor descriptor, Session session)
      : descriptor_(std::move(descriptor)), session_(std::move(session)) {}

  [[nodiscard]] bool send(std::string_view frame) {
    if (frame.empty() || frame.size() > kMaximumFrame) return false;
    std::array<unsigned char, 4> header{
        static_cast<unsigned char>(frame.size() >> 24U),
        static_cast<unsigned char>(frame.size() >> 16U),
        static_cast<unsigned char>(frame.size() >> 8U),
        static_cast<unsigned char>(frame.size())};
    return write_all(header.data(), header.size()) &&
           write_all(frame.data(), frame.size());
  }

  [[nodiscard]] std::optional<std::string> receive() {
    std::array<unsigned char, 4> header{};
    if (!read_all(header.data(), header.size())) return std::nullopt;
    const auto size = (static_cast<std::size_t>(header[0]) << 24U) |
                      (static_cast<std::size_t>(header[1]) << 16U) |
                      (static_cast<std::size_t>(header[2]) << 8U) | header[3];
    if (size == 0 || size > kMaximumFrame) return std::nullopt;
    std::string result(size, '\0');
    return read_all(result.data(), result.size())
               ? std::optional{std::move(result)}
               : std::nullopt;
  }

  [[nodiscard]] bool tls13() const {
    return std::string_view(SSL_get_version(session_.get())) == "TLSv1.3";
  }

  ~SecureChannel() { (void)SSL_shutdown(session_.get()); }

 private:
  bool read_all(void* output, std::size_t size) {
    auto* bytes = static_cast<unsigned char*>(output);
    std::size_t done = 0;
    while (done != size) {
      const int count = SSL_read(session_.get(), bytes + done,
                                 static_cast<int>(size - done));
      if (count <= 0) return false;
      done += static_cast<std::size_t>(count);
    }
    return true;
  }

  bool write_all(const void* input, std::size_t size) {
    const auto* bytes = static_cast<const unsigned char*>(input);
    std::size_t done = 0;
    while (done != size) {
      const int count = SSL_write(session_.get(), bytes + done,
                                  static_cast<int>(size - done));
      if (count <= 0) return false;
      done += static_cast<std::size_t>(count);
    }
    return true;
  }

  Descriptor descriptor_;
  Session session_;
};

std::optional<std::pair<std::string, std::string>> address_parts(
    std::string_view address) {
  if (address.empty() || address.size() > 512) return std::nullopt;
  const auto separator = address.rfind(':');
  std::string host;
  std::string port = "7420";
  if (separator == std::string_view::npos) {
    host = address;
  } else {
    host = address.substr(0, separator);
    port = address.substr(separator + 1);
  }
  if (host.empty() || port.empty() || port.size() > 5 ||
      !std::all_of(port.begin(), port.end(), [](char byte) {
        return byte >= '0' && byte <= '9';
      })) {
    return std::nullopt;
  }
  return std::pair{std::move(host), std::move(port)};
}

Descriptor connect_socket(std::string_view address) {
  const auto parts = address_parts(address);
  if (!parts) return {};
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* resolved = nullptr;
  if (::getaddrinfo(parts->first.c_str(), parts->second.c_str(), &hints,
                    &resolved) != 0) {
    return {};
  }
  Descriptor descriptor;
  for (auto* candidate = resolved; candidate != nullptr;
       candidate = candidate->ai_next) {
    const int value = ::socket(candidate->ai_family, candidate->ai_socktype |
                                                         SOCK_CLOEXEC,
                               candidate->ai_protocol);
    if (value < 0) continue;
    timeval timeout{5, 0};
    (void)::setsockopt(value, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                       sizeof(timeout));
    (void)::setsockopt(value, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                       sizeof(timeout));
    if (::connect(value, candidate->ai_addr, candidate->ai_addrlen) == 0) {
      descriptor.reset(new int(value));
      break;
    }
    ::close(value);
  }
  ::freeaddrinfo(resolved);
  return descriptor;
}

Descriptor listen_socket(std::string_view address) {
  const auto parts = address_parts(address);
  if (!parts) return {};
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  addrinfo* resolved = nullptr;
  const char* host = parts->first == "*" ? nullptr : parts->first.c_str();
  if (::getaddrinfo(host, parts->second.c_str(), &hints, &resolved) != 0) {
    return {};
  }
  Descriptor descriptor;
  for (auto* candidate = resolved; candidate != nullptr;
       candidate = candidate->ai_next) {
    const int value = ::socket(candidate->ai_family, candidate->ai_socktype |
                                                         SOCK_CLOEXEC,
                               candidate->ai_protocol);
    if (value < 0) continue;
    int enabled = 1;
    (void)::setsockopt(value, SOL_SOCKET, SO_REUSEADDR, &enabled,
                       sizeof(enabled));
    if (::bind(value, candidate->ai_addr, candidate->ai_addrlen) == 0 &&
        ::listen(value, 16) == 0) {
      descriptor.reset(new int(value));
      break;
    }
    ::close(value);
  }
  ::freeaddrinfo(resolved);
  return descriptor;
}

std::string request_frame(const EndpointRequest& request) {
  std::ostringstream output;
  output << "HFS_JOIN_REQUEST_V2\n"
         << static_cast<unsigned>(request.mode) << ' '
         << static_cast<unsigned>(request.join.target_role) << ' '
         << request.join.now_unix_seconds << ' '
         << std::quoted(request.join.target_identity) << ' '
         << std::quoted(request.join.token) << ' ' << std::quoted(request.disk)
         << ' ' << std::quoted(request.confirmation) << '\n';
  return output.str();
}

std::optional<EndpointRequest> parse_request(std::string_view frame) {
  std::istringstream input{std::string(frame)};
  std::string magic;
  unsigned mode = 0;
  unsigned role = 0;
  EndpointRequest result;
  if (!(input >> magic) || magic != "HFS_JOIN_REQUEST_V2" ||
      !(input >> mode >> role >> result.join.now_unix_seconds >>
        std::quoted(result.join.target_identity) >>
        std::quoted(result.join.token) >> std::quoted(result.disk) >>
        std::quoted(result.confirmation)) ||
      mode < 1 || mode > 2 || role < 1 || role > 3 ||
      result.join.target_identity.empty() ||
      result.join.target_identity.size() > 128 || result.join.token.empty() ||
      result.join.token.size() > 256 || result.disk.empty() ||
      result.disk.size() > 512 || result.confirmation.size() > 512) {
    return std::nullopt;
  }
  input >> std::ws;
  if (!input.eof()) return std::nullopt;
  result.mode = static_cast<RpcMode>(mode);
  result.join.target_role = static_cast<edition::NodeRole>(role);
  return result;
}

std::string reply_frame(const EndpointReply& reply) {
  std::ostringstream output;
  output << "HFS_JOIN_REPLY_V2\n"
         << static_cast<unsigned>(reply.error.code) << ' '
         << std::quoted(reply.cluster_id) << ' '
         << std::quoted(reply.error.detail) << ' ' << reply.has_plan << ' '
         << std::quoted(reply.plan_id) << ' ' << std::quoted(reply.decision)
         << ' ' << reply.current_storage_nodes << ' '
         << reply.proposed_storage_nodes << ' ' << reply.topology_epoch << ' '
         << reply.total_nodes << ' ' << reply.changed << ' '
         << reply.token_consumed << ' ' << reply.membership_committed << ' '
         << reply.devices_formatted << ' '
         << reply.shard_placement_enabled << '\n';
  return output.str();
}

std::optional<EndpointReply> parse_reply(std::string_view frame) {
  std::istringstream input{std::string(frame)};
  std::string magic;
  unsigned error = 0;
  EndpointReply result;
  if (!(input >> magic) || magic != "HFS_JOIN_REPLY_V2" ||
      !(input >> error >> std::quoted(result.cluster_id) >>
        std::quoted(result.error.detail) >> result.has_plan >>
        std::quoted(result.plan_id) >> std::quoted(result.decision) >>
        result.current_storage_nodes >> result.proposed_storage_nodes >>
        result.topology_epoch >> result.total_nodes >> result.changed >>
        result.token_consumed >> result.membership_committed >>
        result.devices_formatted >> result.shard_placement_enabled) ||
      error > static_cast<unsigned>(Errc::mutation_failed)) {
    return std::nullopt;
  }
  input >> std::ws;
  if (!input.eof()) return std::nullopt;
  result.error.code = static_cast<Errc>(error);
  return result;
}

bool append_receipt(const std::filesystem::path& directory,
                    std::string_view stage, const edition::Proposal& proposal) {
  std::error_code error;
  std::filesystem::create_directories(directory, error);
  if (error) return false;
  const auto path = directory / "mutation.receipts";
  const int descriptor =
      ::open(path.c_str(), O_CREAT | O_CLOEXEC | O_APPEND | O_WRONLY, 0600);
  if (descriptor < 0) return false;
  std::ostringstream line;
  line << stage << ' ' << proposal.topology_epoch << ' '
       << std::quoted(proposal.target_identity) << '\n';
  const auto bytes = line.str();
  std::size_t done = 0;
  while (done != bytes.size()) {
    const auto count = ::write(descriptor, bytes.data() + done,
                               bytes.size() - done);
    if (count <= 0) {
      ::close(descriptor);
      return false;
    }
    done += static_cast<std::size_t>(count);
  }
  const bool synced = ::fsync(descriptor) == 0;
  const bool closed = ::close(descriptor) == 0;
  return synced && closed;
}

class EndpointMutations final : public edition::MutationPort {
 public:
  EndpointMutations(FileStateStore& store, SecureChannel& channel,
                    std::filesystem::path directory, std::string disk,
                    std::string cluster)
      : store_(store), channel_(channel), directory_(std::move(directory)),
        disk_(std::move(disk)), cluster_(std::move(cluster)) {}

  bool raft_quorum_available(std::uint64_t epoch) const noexcept override {
    const auto state = store_.load();
    return state && state->topology_epoch == epoch && !state->nodes.empty();
  }

  bool commit_raft_membership(const edition::Proposal& proposal) override {
    return append_receipt(directory_, "MEMBERSHIP", proposal);
  }

  bool format_storage_devices(const edition::Proposal& proposal) override {
    std::ostringstream request;
    request << "HFS_FORMAT_REQUEST_V1\n" << std::quoted(disk_) << ' '
            << std::quoted(cluster_) << '\n';
    if (!channel_.send(request.str())) return false;
    const auto frame = channel_.receive();
    if (!frame) return false;
    std::istringstream response(*frame);
    std::string magic;
    bool formatted = false;
    std::string detail;
    if (!(response >> magic >> formatted >> std::quoted(detail)) ||
        magic != "HFS_FORMAT_REPLY_V1") {
      return false;
    }
    response >> std::ws;
    return response.eof() && formatted &&
           append_receipt(directory_, "DEVICE", proposal);
  }

  bool enable_shard_placement(const edition::Proposal& proposal) override {
    return append_receipt(directory_, "PLACEMENT", proposal);
  }

 private:
  FileStateStore& store_;
  SecureChannel& channel_;
  std::filesystem::path directory_;
  std::string disk_;
  std::string cluster_;
};

std::string format_reply(bool success, std::string detail) {
  std::ostringstream output;
  output << "HFS_FORMAT_REPLY_V1\n" << success << ' '
         << std::quoted(detail) << '\n';
  return output.str();
}

bool perform_format(std::string_view frame, const EndpointRequest& request,
                    SecureChannel& channel) {
  std::istringstream input{std::string(frame)};
  std::string magic;
  std::string disk;
  std::string cluster;
  if (!(input >> magic >> std::quoted(disk) >> std::quoted(cluster)) ||
      magic != "HFS_FORMAT_REQUEST_V1") {
    return false;
  }
  input >> std::ws;
  if (!input.eof() || disk != request.disk || cluster.empty() ||
      cluster.size() > 128) {
    return channel.send(format_reply(false, "server device request mismatch"));
  }
  auto initialized = one_host::initialize(disk, cluster);
  if (!initialized) {
    const auto existing = one_host::inspect(disk, cluster);
    if (!existing) {
      return channel.send(format_reply(
          false, std::string(one_host::to_string(initialized.error().code)) +
                     ": " + initialized.error().detail));
    }
  }
  auto current = one_host::inspect(disk, cluster);
  if (!current) {
    return channel.send(format_reply(false, current.error().detail));
  }
  if (current.value().phase == one_host::Phase::pending) {
    auto promoted = one_host::promote_serving(disk, cluster);
    if (!promoted) {
      return channel.send(format_reply(false, promoted.error().detail));
    }
  }
  const auto reopened = one_host::inspect(disk, cluster);
  return channel.send(
      format_reply(reopened && reopened.value().phase == one_host::Phase::serving,
                   reopened ? "checksummed device reopened SERVING"
                            : reopened.error().detail));
}

EndpointReply handle_request(const EndpointRequest& request,
                             SecureChannel& channel,
                             const std::filesystem::path& state_directory) {
  EndpointReply reply;
  const auto credential = token_credential(request.join.token);
  if (!credential || credential.value->id != authenticated_identity) {
    reply.error = {Errc::token_unknown,
                   "request token does not bind authenticated TLS peer"};
    return reply;
  }
  FileStateStore store(state_directory / "bootstrap");
  const auto initial = store.load();
  if (!initial) {
    reply.error = {Errc::state_unavailable, "bootstrap state is unavailable"};
    return reply;
  }
  EndpointMutations mutations(store, channel, state_directory / "bootstrap",
                              request.disk, initial->cluster_id);
  reply.cluster_id = initial->cluster_id;
  const edition::DecisionEngine decisions;
  const edition::AdmissionCoordinator admissions(decisions);
  Service service(store, admissions, mutations);
  DirectRpc rpc(service);
  const edition::SafetyProof host_safety{
      channel.tls13(), true, true, true, true,
      request.mode == RpcMode::apply && !request.confirmation.empty()};
  const auto response = rpc.handle(
      {request.mode, request.join, request.confirmation}, host_safety);
  reply.error = response.error;
  reply.has_plan = response.plan.has_value();
  if (response.plan) {
    reply.plan_id = response.plan->id;
    reply.decision = response.plan->admission.decision.stable_code();
    reply.current_storage_nodes =
        response.plan->admission.decision.current_storage_nodes;
    reply.proposed_storage_nodes =
        response.plan->admission.decision.proposed_storage_nodes;
  }
  reply.changed = response.changed;
  reply.token_consumed = response.token_consumed;
  reply.membership_committed = response.apply.membership_committed;
  reply.devices_formatted = response.apply.devices_formatted;
  reply.shard_placement_enabled = response.apply.shard_placement_enabled;
  const auto completed = store.load();
  if (completed) {
    reply.cluster_id = completed->cluster_id;
    reply.topology_epoch = completed->topology_epoch;
    reply.total_nodes = static_cast<std::uint32_t>(completed->nodes.size());
    if (reply.changed) {
      const auto synchronized = control::synchronize_membership_status(
          state_directory, completed->cluster_id, completed->topology_epoch,
          reply.total_nodes, reply.total_nodes);
      if (synchronized.code != control::Errc::none) {
        reply.error = {Errc::mutation_failed,
                       "membership committed but status projection failed: " +
                           synchronized.detail};
      }
    }
  }
  return reply;
}

void serve_connection(int accepted, const State& authentication_state,
                      const std::filesystem::path& state_directory,
                      SSL_CTX* tls_context) {
  Descriptor descriptor(new int(accepted));
  timeval timeout{10, 0};
  (void)::setsockopt(accepted, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                     sizeof(timeout));
  (void)::setsockopt(accepted, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                     sizeof(timeout));
  Session session(SSL_new(tls_context));
  if (!session || SSL_set_fd(session.get(), accepted) != 1) return;
  server_state = &authentication_state;
  authenticated_identity.clear();
  const bool accepted_tls = SSL_accept(session.get()) == 1;
  server_state = nullptr;
  if (!accepted_tls || authenticated_identity.empty()) return;
  SecureChannel channel(std::move(descriptor), std::move(session));
  const auto request = channel.receive();
  if (!request) return;
  const auto parsed = parse_request(*request);
  EndpointReply reply;
  if (!parsed) {
    reply.error = {Errc::invalid_request, "malformed bounded join RPC"};
  } else {
    reply = handle_request(*parsed, channel, state_directory);
  }
  (void)channel.send(reply_frame(reply));
}

}  // namespace

Result<EndpointReply> call_endpoint(const EndpointRequest& request) {
  const auto credential = token_credential(request.join.token);
  if (!credential) return {std::nullopt, credential.error};
  auto descriptor = connect_socket(request.address);
  auto tls_context = context(false);
  if (!descriptor || !tls_context) {
    return {std::nullopt,
            {Errc::state_unavailable, "authenticated endpoint unavailable"}};
  }
  Session session(SSL_new(tls_context.get()));
  if (!session || SSL_set_fd(session.get(), *descriptor) != 1) {
    return {std::nullopt,
            {Errc::state_unavailable, "TLS client initialization failed"}};
  }
  client_credential = &*credential.value;
  const bool connected = SSL_connect(session.get()) == 1;
  client_credential = nullptr;
  if (!connected || std::string_view(SSL_get_version(session.get())) !=
                        "TLSv1.3") {
    return {std::nullopt,
            {Errc::token_unknown, "mutual TLS token authentication failed"}};
  }
  SecureChannel channel(std::move(descriptor), std::move(session));
  if (!channel.send(request_frame(request))) {
    return {std::nullopt,
            {Errc::state_unavailable, "join RPC request failed"}};
  }
  while (true) {
    auto frame = channel.receive();
    if (!frame) {
      return {std::nullopt,
              {Errc::state_unavailable, "join RPC response failed"}};
    }
    if (frame->starts_with("HFS_FORMAT_REQUEST_V1\n")) {
      if (!perform_format(*frame, request, channel)) {
        return {std::nullopt,
                {Errc::mutation_failed, "remote device stage failed"}};
      }
      continue;
    }
    auto reply = parse_reply(*frame);
    if (!reply) {
      return {std::nullopt,
              {Errc::invalid_request, "malformed bounded join RPC reply"}};
    }
    return {std::move(*reply), {}};
  }
}

void serve_endpoint(std::string address,
                    std::filesystem::path state_directory,
                    const std::atomic_bool& stop) noexcept {
  try {
    auto listener = listen_socket(address);
    auto tls_context = context(true);
    if (!listener || !tls_context) return;
    while (!stop.load()) {
      pollfd readiness{*listener, POLLIN, 0};
      const int polled = ::poll(&readiness, 1, 100);
      if (polled <= 0 || (readiness.revents & POLLIN) == 0) continue;
      const int accepted = ::accept4(*listener, nullptr, nullptr, SOCK_CLOEXEC);
      if (accepted < 0) continue;
      FileStateStore store(state_directory / "bootstrap");
      const auto authentication_state = store.load();
      if (!authentication_state) {
        ::close(accepted);
        continue;
      }
      serve_connection(accepted, *authentication_state, state_directory,
                       tls_context.get());
    }
  } catch (...) {
  }
}

}  // namespace harnessfs::community::bootstrap
