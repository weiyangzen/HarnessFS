#pragma once

#include <harnessfs/git/gateway/sshd_and_stdio_adapter.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace harnessfs::git::gateway {

enum class GatewayErrc : std::uint8_t {
  none = 0,
  gateway_disabled = 1,
  invalid_argument = 2,
  unauthenticated = 3,
  forbidden_internal_key_role = 4,
  permission_denied = 5,
  repository_not_found = 6,
  read_only_endpoint = 7,
  unsupported_http_method_or_route = 8,
  malformed_http_request = 9,
  payload_too_large = 10,
  ssh_command_rejected = 11,
  sshd_config_unverified = 12,
  protocol_execution_failed = 13,
  tls_setup_failed = 14,
  socket_bind_failed = 15,
};

// Coordinates one logical repository across GIT-004/002/010/007 (receive/write)
// and GIT-005/006 (pack/fetch/read) in both SHA-1 read/write and read-only
// SHA-256 projection views over a single native BlobCID/HFDT/HFCM store.
class GatewayRepositoryRouter {
 public:
  explicit GatewayRepositoryRouter(ExternalDeveloperAuthRegistry& auth_registry);
  ~GatewayRepositoryRouter();

  GatewayRepositoryRouter(const GatewayRepositoryRouter&) = delete;
  GatewayRepositoryRouter& operator=(const GatewayRepositoryRouter&) = delete;

  // Registers canonical repo path (e.g. "/monorepo/core.git") for SHA-1
  // read/write AND automatically exposes "/sha256<canonical_repo_path>" as a
  // read-only SHA-256 projection endpoint when expose_readonly_sha256 = true.
  [[nodiscard]] bool register_repository(
      std::string_view canonical_repo_path,
      const Uuid& repository_id,
      const AuthorityScope& authority_scope,
      const Digest256& initial_policy_root,
      const Digest256& initial_security_root,
      bool expose_readonly_sha256 = true);

  void grant_developer_access(std::string_view canonical_repo_path,
                              const Digest256& principal_id,
                              bool can_read,
                              bool can_push);

  [[nodiscard]] receive::ReceivePolicyRegistry* policy_registry(
      std::string_view canonical_repo_path);

  void sync_repository_to_fetch_plane(std::string_view canonical_repo_path);

  struct ResolvedEndpoint {
    std::string base_repo_path{};
    Uuid repository_id{};
    AuthorityScope authority_scope{};
    format::w6::GitOidAlg oid_alg{format::w6::GitOidAlg::sha1};
    bool read_only{false};
  };

  [[nodiscard]] std::optional<ResolvedEndpoint> resolve_endpoint(
      std::string_view request_repo_path) const;

  [[nodiscard]] GatewayErrc execute_info_refs(
      const ResolvedEndpoint& endpoint,
      const Digest256& principal_id,
      GitIngressServiceKind service,
      bool git_protocol_v2,
      std::uint64_t now_unix_s,
      Bytes& out_body,
      std::string& out_content_type,
      bool include_http_service_preamble = true);

  [[nodiscard]] GatewayErrc execute_service_rpc(
      const ResolvedEndpoint& endpoint,
      const Digest256& principal_id,
      GitIngressServiceKind service,
      bool git_protocol_v2,
      std::span<const Byte> request_body,
      std::uint64_t now_unix_s,
      Bytes& out_body,
      std::string& out_content_type);

 private:
  struct RepoInstance;
  static void sync_instance_locked(RepoInstance& inst);
  ExternalDeveloperAuthRegistry& auth_;
  mutable std::mutex mu_;
  std::map<std::string, std::shared_ptr<RepoInstance>> repos_;
};

struct StdioServeRequest {
  std::string verified_ssh_key_fingerprint{};
  std::string ssh_original_command{};
  std::string git_protocol_env{};
  std::span<const Byte> client_stdin{};
  std::uint64_t now_unix_s{1700000000ULL};
};

struct StdioServeOutcome {
  GatewayErrc code{GatewayErrc::none};
  CliStdoutFramingMode framing_mode{
      CliStdoutFramingMode::raw_git_pkt_line_binary};
  SshOriginalCommandErrc command_parse_code{SshOriginalCommandErrc::none};
  Bytes raw_advertisement_stdout{};
  Bytes raw_rpc_response_stdout{};
};

// Implements `hfs git serve --stdio` under restricted OpenSSH ForceCommand.
class GitStdioServeAdapter {
 public:
  GitStdioServeAdapter(ExternalDeveloperAuthRegistry& auth,
                       GatewayRepositoryRouter& router,
                       std::string verified_sshd_config_text);

  [[nodiscard]] bool sshd_config_verified() const noexcept {
    return sshd_report_.ok();
  }
  [[nodiscard]] const RestrictedSshdValidationReport& sshd_report()
      const noexcept {
    return sshd_report_;
  }

  [[nodiscard]] StdioServeOutcome serve_stdio_exchange(
      const StdioServeRequest& req);

 private:
  ExternalDeveloperAuthRegistry& auth_;
  GatewayRepositoryRouter& router_;
  RestrictedSshdValidationReport sshd_report_{};
};

struct SmartHttpRequest {
  std::string method{"GET"};
  std::string target_path_and_query{};
  std::map<std::string, std::string> headers{};
  std::optional<Digest256> verified_mtls_client_spki{};
  Bytes body{};
  std::uint64_t now_unix_s{1700000000ULL};
};

struct SmartHttpResponse {
  int status_code{503};
  std::string reason_phrase{"Service Unavailable"};
  std::map<std::string, std::string> headers{};
  Bytes body{};
};

struct SmartHttpGatewayConfig {
  // MUST default to false (`hfsd --git-gateway` opt-in, disabled by default!).
  bool enable_git_gateway{false};
  bool enable_tls13{false};
  bool require_client_mtls{false};
  std::string bind_address{"127.0.0.1"};
  std::uint16_t bind_port{0};
  std::uint64_t capability_ttl_s{120ULL};
  std::size_t max_request_body_bytes{64ULL * 1024ULL * 1024ULL};
};

struct TlsClientProbeOutcome {
  bool tcp_connected{false};
  bool tls_handshake_ok{false};
  std::string negotiated_alpn{};
  std::string negotiated_tls_version{};
  int http_status_code{0};
  Bytes http_response_body{};
};

// Opt-in Smart HTTP Git Gateway (`hfsd --git-gateway`) supporting OpenSSL 3
// TLS 1.3 (`http/1.1` ALPN, rejecting internal `harnessfs-rpc/*` ALPN!) plus
// loopback HTTP listener for stock `/usr/bin/git` CLI interoperability.
class SmartHttpGitGateway {
 public:
  SmartHttpGitGateway(SmartHttpGatewayConfig config,
                      ExternalDeveloperAuthRegistry& auth,
                      GatewayRepositoryRouter& router);
  ~SmartHttpGitGateway();

  SmartHttpGitGateway(const SmartHttpGitGateway&) = delete;
  SmartHttpGitGateway& operator=(const SmartHttpGitGateway&) = delete;

  [[nodiscard]] bool is_enabled() const noexcept {
    return config_.enable_git_gateway;
  }

  [[nodiscard]] SmartHttpResponse handle_http_exchange(
      const SmartHttpRequest& req);

  [[nodiscard]] GatewayErrc start_listener();
  void stop_listener() noexcept;
  [[nodiscard]] std::uint16_t bound_port() const noexcept {
    return bound_port_.load();
  }

  // Generates an ephemeral client X.509 certificate signed by this gateway's
  // external ingress CA (zero PEM private keys in source!) and returns its
  // 32-byte SPKI SHA-256 digest for mTLS developer registration & probing.
  [[nodiscard]] std::optional<Digest256>
  provision_ephemeral_mtls_client_identity(std::string_view common_name);

  // Executes a live OpenSSL 3 TLS 1.3 client probe against this listener with
  // a caller-specified ALPN list (e.g. {"http/1.1"} vs {"harnessfs-rpc/2.1"}),
  // optional provisioned client mTLS identity, and optional HTTP GET request.
  [[nodiscard]] TlsClientProbeOutcome probe_tls13_endpoint(
      std::span<const std::string> offered_alpns,
      bool present_provisioned_client_cert,
      std::string_view http_path_and_query,
      std::string_view authorization_header = {}) const;

 private:
  struct TlsRuntimeState;
  void accept_loop();
  void handle_Accepted_connection(int client_fd);

  SmartHttpGatewayConfig config_{};
  ExternalDeveloperAuthRegistry& auth_;
  GatewayRepositoryRouter& router_;
  std::unique_ptr<TlsRuntimeState> tls_state_;
  int listen_fd_{-1};
  std::atomic<std::uint16_t> bound_port_{0};
  std::atomic<bool> running_{false};
  std::thread accept_thread_;
};

}  // namespace harnessfs::git::gateway
