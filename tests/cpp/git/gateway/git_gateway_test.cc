#include <harnessfs/git/gateway/gateway.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

extern char** environ;

namespace {

using namespace harnessfs;
using namespace harnessfs::git::gateway;
using harnessfs::format::Byte;
using harnessfs::format::Bytes;
using harnessfs::format::Uuid;
using harnessfs::format::w6::GitOidAlg;
using harnessfs::platform::crypto::Digest256;
using harnessfs::platform::ports::AuthorityScope;
using harnessfs::platform::ports::CapabilityOperation;
using harnessfs::platform::ports::KeyRole;
using harnessfs::platform::ports::PortErrc;

#define HFS_CHECK(cond)                                                     \
  do {                                                                      \
    if (!(cond)) {                                                          \
      std::cerr << "GIT-008 CHECK FAILED at " << __FILE__ << ":" << __LINE__ \
                << ": " #cond "\n";                                         \
      std::exit(1);                                                         \
    }                                                                       \
  } while (false)

Uuid make_uuid(Byte seed) {
  Uuid u{};
  for (std::size_t i = 0U; i < u.size(); ++i) {
    u[i] = static_cast<Byte>(seed + static_cast<Byte>(i));
  }
  return u;
}

Digest256 make_digest(std::string_view tag) {
  return platform::crypto::blake3_256(tag);
}

AuthorityScope make_scope(std::uint64_t epoch = 7ULL) {
  AuthorityScope s;
  s.cluster_uuid = make_uuid(0x11U);
  s.cell_uuid = make_uuid(0x22U);
  s.authority_scope_id = make_digest("git008.scope.monorepo.v21");
  s.authority_epoch = epoch;
  return s;
}

Bytes to_bytes(std::string_view s) {
  return Bytes(reinterpret_cast<const Byte*>(s.data()),
               reinterpret_cast<const Byte*>(s.data()) + s.size());
}

std::string from_bytes(std::span<const Byte> b) {
  return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

Bytes make_pkt_line(std::string_view payload) {
  char hdr[5];
  const std::size_t total = payload.size() + 4U;
  std::snprintf(hdr, sizeof(hdr), "%04x", static_cast<unsigned>(total));
  Bytes out = to_bytes(std::string_view(hdr, 4U));
  const Bytes body = to_bytes(payload);
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

void append_bytes(Bytes& dst, std::span<const Byte> src) {
  dst.insert(dst.end(), src.begin(), src.end());
}

struct SpawnResult {
  int exit_code{-1};
  std::string stdout_text{};
  std::string stderr_text{};
};

std::string read_file_text(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

SpawnResult run_git(const std::vector<std::string>& args,
                    const std::filesystem::path& cwd,
                    const std::filesystem::path& scratch,
                    const std::string& tag,
                    const std::vector<std::string>& extra_env = {}) {
  SpawnResult res;
  const auto out_p = scratch / (tag + ".out");
  const auto err_p = scratch / (tag + ".err");

  std::vector<std::string> argv_storage;
  argv_storage.push_back("/usr/bin/git");
  if (!cwd.empty()) {
    argv_storage.push_back("-C");
    argv_storage.push_back(cwd.string());
  }
  for (const auto& a : args) argv_storage.push_back(a);

  std::vector<char*> argv;
  argv.reserve(argv_storage.size() + 1U);
  for (auto& a : argv_storage) argv.push_back(a.data());
  argv.push_back(nullptr);

  std::vector<std::string> env_storage;
  for (char** ep = environ; ep != nullptr && *ep != nullptr; ++ep) {
    const std::string_view e(*ep);
    if (e.starts_with("GIT_")) continue;
    env_storage.emplace_back(e);
  }
  env_storage.push_back("GIT_TERMINAL_PROMPT=0");
  env_storage.push_back("GIT_CONFIG_NOSYSTEM=1");
  env_storage.push_back("GIT_AUTHOR_NAME=Alice Dev");
  env_storage.push_back("GIT_AUTHOR_EMAIL=alice@harnessfs.local");
  env_storage.push_back("GIT_COMMITTER_NAME=Alice Dev");
  env_storage.push_back("GIT_COMMITTER_EMAIL=alice@harnessfs.local");
  env_storage.push_back("GIT_AUTHOR_DATE=1700000100 +0000");
  env_storage.push_back("GIT_COMMITTER_DATE=1700000100 +0000");
  for (const auto& kv : extra_env) env_storage.push_back(kv);

  std::vector<char*> envp;
  envp.reserve(env_storage.size() + 1U);
  for (auto& e : env_storage) envp.push_back(e.data());
  envp.push_back(nullptr);

  posix_spawn_file_actions_t fa;
  HFS_CHECK(::posix_spawn_file_actions_init(&fa) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null",
                                               O_RDONLY, 0) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addopen(
                &fa, STDOUT_FILENO, out_p.c_str(),
                O_WRONLY | O_CREAT | O_TRUNC, 0600) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addopen(
                &fa, STDERR_FILENO, err_p.c_str(),
                O_WRONLY | O_CREAT | O_TRUNC, 0600) == 0);

  pid_t pid = -1;
  const int sp_rc = ::posix_spawn(&pid, "/usr/bin/git", &fa, nullptr,
                                  argv.data(), envp.data());
  (void)::posix_spawn_file_actions_destroy(&fa);
  HFS_CHECK(sp_rc == 0);

  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  if (WIFEXITED(status)) {
    res.exit_code = WEXITSTATUS(status);
  }
  res.stdout_text = read_file_text(out_p);
  res.stderr_text = read_file_text(err_p);
  return res;
}

void test_disabled_by_default_gateway() {
  ExternalDeveloperAuthRegistry auth;
  GatewayRepositoryRouter router(auth);
  SmartHttpGatewayConfig def_cfg{};
  HFS_CHECK(!def_cfg.enable_git_gateway);

  SmartHttpGitGateway gw(def_cfg, auth, router);
  HFS_CHECK(!gw.is_enabled());
  HFS_CHECK(gw.start_listener() == GatewayErrc::gateway_disabled);

  SmartHttpRequest req;
  req.method = "GET";
  req.target_path_and_query = "/monorepo/core.git/info/refs?service=git-upload-pack";
  const SmartHttpResponse resp = gw.handle_http_exchange(req);
  HFS_CHECK(resp.status_code == 503);
}

void test_restricted_openssh_config_and_negative_forwarding() {
  const std::string valid_cfg = generate_restricted_openssh_config(
      "127.0.0.1", 2222U, "/usr/bin/hfs", "/usr/libexec/hfs-auth-keys", "hfs-git");
  const auto ok_rep = validate_restricted_openssh_config(valid_cfg);
  HFS_CHECK(ok_rep.ok());

  auto replace_once = [](std::string src, std::string_view from,
                         std::string_view to) -> std::string {
    const std::size_t pos = src.find(from);
    HFS_CHECK(pos != std::string::npos);
    src.replace(pos, from.size(), to);
    return src;
  };

  HFS_CHECK(validate_restricted_openssh_config("").code ==
            RestrictedSshdErrc::empty_config);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "DisableForwarding yes",
                             "DisableForwarding no"))
                .code == RestrictedSshdErrc::disable_forwarding_not_yes);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "AllowTcpForwarding no",
                             "AllowTcpForwarding yes"))
                .code == RestrictedSshdErrc::tcp_forwarding_not_no);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "AllowTcpForwarding no",
                             "AllowTcpForwarding local"))
                .code == RestrictedSshdErrc::tcp_forwarding_not_no);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "AllowAgentForwarding no",
                             "AllowAgentForwarding yes"))
                .code == RestrictedSshdErrc::agent_forwarding_not_no);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "PermitTTY no", "PermitTTY yes"))
                .code == RestrictedSshdErrc::permit_tty_not_no);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "PermitUserRC no", "PermitUserRC yes"))
                .code == RestrictedSshdErrc::permit_user_rc_not_no);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "AllowStreamLocalForwarding no",
                             "AllowStreamLocalForwarding yes"))
                .code == RestrictedSshdErrc::stream_local_forwarding_enabled);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "GatewayPorts no", "GatewayPorts yes"))
                .code == RestrictedSshdErrc::gateway_ports_enabled);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "X11Forwarding no", "X11Forwarding yes"))
                .code == RestrictedSshdErrc::x11_forwarding_enabled);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "PermitTunnel no", "PermitTunnel yes"))
                .code == RestrictedSshdErrc::permit_tunnel_enabled);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "PermitUserEnvironment no",
                             "PermitUserEnvironment yes"))
                .code == RestrictedSshdErrc::permit_user_environment_enabled);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "PasswordAuthentication no",
                             "PasswordAuthentication yes"))
                .code == RestrictedSshdErrc::missing_authenticated_key_binding);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "AuthorizedKeysFile none",
                             "AuthorizedKeysFile .ssh/authorized_keys"))
                .code == RestrictedSshdErrc::missing_authenticated_key_binding);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "AuthorizedKeysCommandUser hfs-git",
                             "AuthorizedKeysCommandUser root"))
                .code == RestrictedSshdErrc::missing_authenticated_key_binding);
  HFS_CHECK(validate_restricted_openssh_config(
                replace_once(valid_cfg, "ForceCommand /usr/bin/hfs git serve --stdio",
                             "ForceCommand /bin/sh -c 'hfs git serve --stdio'"))
                .code == RestrictedSshdErrc::missing_or_unsafe_force_command);

  // Match-block privilege escalation / forwarding relaxation MUST fail closed!
  HFS_CHECK(validate_restricted_openssh_config(
                valid_cfg + "Match User hfs-git\n  AllowTcpForwarding yes\n")
                .code == RestrictedSshdErrc::match_block_relaxes_restriction);
  HFS_CHECK(validate_restricted_openssh_config(
                valid_cfg + "Match Group devs\n  PermitTTY yes\n")
                .code == RestrictedSshdErrc::match_block_relaxes_restriction);
  HFS_CHECK(validate_restricted_openssh_config(
                valid_cfg + "Match Address 127.0.0.1\n  ForceCommand none\n")
                .code == RestrictedSshdErrc::match_block_relaxes_restriction);

  // Embedded NUL byte MUST fail closed!
  std::string with_nul = valid_cfg;
  with_nul.push_back('\0');
  with_nul.append("AllowTcpForwarding yes\n");
  HFS_CHECK(validate_restricted_openssh_config(with_nul).code ==
            RestrictedSshdErrc::malformed_directive);
}

void test_ssh_command_parser_and_cli_framing_exemption() {
  const auto p1 = parse_ssh_original_command_strict("git-upload-pack '/monorepo/core.git'");
  HFS_CHECK(p1.ok());
  HFS_CHECK(p1.service == GitIngressServiceKind::upload_pack);
  HFS_CHECK(p1.canonical_repo_path == "/monorepo/core.git");
  HFS_CHECK(p1.endpoint_oid_alg == GitOidAlg::sha1);
  HFS_CHECK(!p1.endpoint_read_only);

  const auto p2 = parse_ssh_original_command_strict("git receive-pack /monorepo/core.git");
  HFS_CHECK(p2.ok());
  HFS_CHECK(p2.service == GitIngressServiceKind::receive_pack);
  HFS_CHECK(p2.canonical_repo_path == "/monorepo/core.git");

  const auto p3 = parse_ssh_original_command_strict(
      "git-upload-pack '/sha256/monorepo/core.git'");
  HFS_CHECK(p3.ok());
  HFS_CHECK(p3.endpoint_oid_alg == GitOidAlg::sha256);
  HFS_CHECK(p3.endpoint_read_only);

  // Shell injection, control bytes, option injection, and traversal attacks
  const std::array<std::pair<std::string_view, SshOriginalCommandErrc>, 14> bad_cmds = {{
      {"", SshOriginalCommandErrc::empty_command},
      {"git-upload-pack '/repo.git'; id",
       SshOriginalCommandErrc::forbidden_shell_metacharacter},
      {"git-upload-pack '/repo.git' | cat /etc/passwd",
       SshOriginalCommandErrc::forbidden_shell_metacharacter},
      {"git-upload-pack '$(whoami).git'",
       SshOriginalCommandErrc::forbidden_shell_metacharacter},
      {"git-upload-pack '`id`.git'",
       SshOriginalCommandErrc::forbidden_shell_metacharacter},
      {"git-upload-pack '/repo.git' && ls",
       SshOriginalCommandErrc::forbidden_shell_metacharacter},
      {"git-upload-pack '/repo.git\n'",
       SshOriginalCommandErrc::embedded_control_or_nul},
      {"git-upload-pack '--upload-pack=sh'",
       SshOriginalCommandErrc::option_injection_rejected},
      {"git-upload-pack '/repo.git' --strict",
       SshOriginalCommandErrc::option_injection_rejected},
      {"git-upload-pack '/repo.git' extra",
       SshOriginalCommandErrc::extra_trailing_arguments},
      {"git-upload-pack '/repo.git",
       SshOriginalCommandErrc::unterminated_quote},
      {"git-shell -c id", SshOriginalCommandErrc::unknown_git_service},
      {"git-upload-pack '/monorepo/../secret.git'",
       SshOriginalCommandErrc::unsafe_repository_path},
      {"git-upload-pack '/monorepo/.git'",
       SshOriginalCommandErrc::unsafe_repository_path},
  }};
  for (const auto& [cmd, expected] : bad_cmds) {
    const auto parsed = parse_ssh_original_command_strict(cmd);
    HFS_CHECK(!parsed.ok());
    HFS_CHECK(parsed.code == expected);
  }

  // CLI stdout JSON framing exemption for `hfs git serve --stdio`
  const std::array<std::string_view, 4> stdio_argv = {
      "/usr/bin/hfs", "git", "serve", "--stdio"};
  HFS_CHECK(classify_hfs_cli_stdout_framing(stdio_argv) ==
            CliStdoutFramingMode::raw_git_pkt_line_binary);

  const std::array<std::string_view, 3> serve_no_stdio = {"hfs", "git", "serve"};
  HFS_CHECK(classify_hfs_cli_stdout_framing(serve_no_stdio) ==
            CliStdoutFramingMode::cli_json_v21);

  const std::array<std::string_view, 3> repo_status = {"hfs", "repo", "status"};
  HFS_CHECK(classify_hfs_cli_stdout_framing(repo_status) ==
            CliStdoutFramingMode::cli_json_v21);
}

void test_external_auth_isolation_and_capability_tokens() {
  ExternalDeveloperAuthRegistry auth({}, 180ULL);
  const Digest256 alice = make_digest("principal.alice");
  const Digest256 spki = make_digest("spki.alice");
  const Uuid repo_id = make_uuid(0x41U);
  const AuthorityScope scope = make_scope(11ULL);

  // Reject ALL internal cluster key roles at external Git ingress!
  const std::array<KeyRole, 4> internal_roles = {
      KeyRole::consensus_voter,
      KeyRole::capability_issuer,
      KeyRole::node_receipt,
      KeyRole::mtls_transport,
  };
  for (const KeyRole role : internal_roles) {
    HFS_CHECK(auth.bind_bearer_token("secret-x", alice, role).error().code ==
              PortErrc::permission_denied);
    HFS_CHECK(auth.bind_ssh_key_fingerprint("SHA256:internal", alice, role).error().code ==
              PortErrc::permission_denied);
    HFS_CHECK(auth.bind_mtls_client_spki(spki, alice, role).error().code ==
              PortErrc::permission_denied);
  }

  HFS_CHECK(auth.bind_bearer_token("dev-bearer-alice", alice).ok());
  HFS_CHECK(auth.bind_ssh_key_fingerprint("SHA256:alice-ed25519", alice).ok());
  HFS_CHECK(auth.bind_mtls_client_spki(spki, alice).ok());
  HFS_CHECK(auth.authenticate_bearer("dev-bearer-alice") == alice);
  HFS_CHECK(!auth.authenticate_bearer("dev-bearer-wrong").has_value());
  HFS_CHECK(auth.authenticate_ssh_fingerprint("SHA256:alice-ed25519") == alice);
  HFS_CHECK(auth.authenticate_mtls_spki(spki) == alice);

  // Short-lived repo-scoped capability tokens
  HFS_CHECK(!auth.mint_short_lived_repo_capability(
                     alice, repo_id, scope, CapabilityOperation::read_metadata,
                     1700000000ULL, 301ULL)
                 .has_value());
  auto tok_res = auth.mint_short_lived_repo_capability(
      alice, repo_id, scope, CapabilityOperation::write_metadata,
      1700000000ULL, 120ULL);
  HFS_CHECK(tok_res.has_value());

  auto ver = auth.verify_capability(tok_res.value(), 1700000050ULL, scope);
  HFS_CHECK(ver.has_value());
  HFS_CHECK(ver.value().grant.target_object_id ==
            ExternalDeveloperAuthRegistry::compute_repo_capability_target(
                repo_id, alice));
  HFS_CHECK(auth.authorize_fenced_action(
                    ver.value(), CapabilityOperation::write_metadata, 11ULL)
                .ok());
  HFS_CHECK(auth.authorize_fenced_action(
                    ver.value(), CapabilityOperation::read_metadata, 11ULL)
                .error().code == PortErrc::permission_denied);
  HFS_CHECK(auth.authorize_fenced_action(
                    ver.value(), CapabilityOperation::write_metadata, 12ULL)
                .error().code == PortErrc::stale_epoch);

  // Expired, tampered, wrong scope, stale epoch, replay, and issuer revocation
  HFS_CHECK(auth.verify_capability(tok_res.value(), 1700000120ULL, scope)
                .error()
                .code == PortErrc::unauthenticated);
  Bytes tampered = tok_res.value();
  tampered.back() ^= 0xFFU;
  HFS_CHECK(auth.verify_capability(tampered, 1700000050ULL, scope)
                .error()
                .code == PortErrc::unauthenticated);
  AuthorityScope wrong_scope = scope;
  wrong_scope.authority_scope_id[0] ^= 0x01U;
  HFS_CHECK(auth.verify_capability(tok_res.value(), 1700000050ULL, wrong_scope)
                .error()
                .code == PortErrc::permission_denied);
  AuthorityScope next_epoch = scope;
  next_epoch.authority_epoch = 12ULL;
  HFS_CHECK(auth.verify_capability(tok_res.value(), 1700000050ULL, next_epoch)
                .error()
                .code == PortErrc::stale_epoch);

  HFS_CHECK(auth.check_and_mark_replay(ver.value().grant.token_id,
                                       ver.value().grant.expires_at_s,
                                       1700000050ULL)
                .ok());
  HFS_CHECK(auth.check_and_mark_replay(ver.value().grant.token_id,
                                       ver.value().grant.expires_at_s,
                                       1700000051ULL)
                .error().code == PortErrc::conflict);
  HFS_CHECK(auth.replay_stats().rejected_replays == 1ULL);

  HFS_CHECK(auth.revoke_issuer(ver.value().grant.issuer_id, 12ULL).ok());
  HFS_CHECK(auth.verify_capability(tok_res.value(), 1700000050ULL, scope)
                .error()
                .code == PortErrc::unauthenticated);
}

void test_tls13_alpn_separation_and_client_mtls() {
  ExternalDeveloperAuthRegistry auth;
  GatewayRepositoryRouter router(auth);

  const Digest256 alice = make_digest("tls.principal.alice");
  const Uuid repo_id = make_uuid(0x52U);
  const AuthorityScope scope = make_scope(3ULL);
  HFS_CHECK(router.register_repository("/monorepo/tls.git", repo_id, scope,
                                       make_digest("pol.tls"),
                                       make_digest("sec.tls"), true));
  router.grant_developer_access("/monorepo/tls.git", alice, true, true);
  HFS_CHECK(auth.bind_bearer_token("tls-bearer-alice", alice).ok());

  SmartHttpGatewayConfig cfg;
  cfg.enable_git_gateway = true;
  cfg.enable_tls13 = true;
  cfg.require_client_mtls = true;
  cfg.bind_address = "127.0.0.1";
  cfg.bind_port = 0U;

  SmartHttpGitGateway gw(cfg, auth, router);
  HFS_CHECK(gw.start_listener() == GatewayErrc::none);
  HFS_CHECK(gw.bound_port() > 0U);

  const auto client_spki =
      gw.provision_ephemeral_mtls_client_identity("alice.dev.harnessfs");
  HFS_CHECK(client_spki.has_value());
  HFS_CHECK(auth.bind_mtls_client_spki(*client_spki, alice).ok());

  // 1) Internal cluster RPC ALPN MUST be rejected at TLS handshake!
  const std::vector<std::string> internal_alpn = {"harnessfs-rpc/2.1"};
  const auto bad_alpn = gw.probe_tls13_endpoint(
      internal_alpn, true,
      "/monorepo/tls.git/info/refs?service=git-upload-pack");
  HFS_CHECK(bad_alpn.tcp_connected);
  HFS_CHECK(!bad_alpn.tls_handshake_ok);

  // 2) Missing client mTLS cert MUST fail handshake when require_client_mtls=true
  const std::vector<std::string> http_alpn = {"http/1.1"};
  const auto no_cert = gw.probe_tls13_endpoint(
      http_alpn, false, "/monorepo/tls.git/info/refs?service=git-upload-pack",
      "Bearer tls-bearer-alice");
  HFS_CHECK(no_cert.tcp_connected);
  HFS_CHECK(!no_cert.tls_handshake_ok);

  // 3) Valid external HTTPS TLS 1.3 + http/1.1 ALPN + provisioned mTLS cert
  const auto good = gw.probe_tls13_endpoint(
      http_alpn, true, "/monorepo/tls.git/info/refs?service=git-upload-pack");
  HFS_CHECK(good.tcp_connected);
  HFS_CHECK(good.tls_handshake_ok);
  HFS_CHECK(good.negotiated_tls_version == "TLSv1.3");
  HFS_CHECK(good.negotiated_alpn == "http/1.1");
  HFS_CHECK(good.http_status_code == 200);
  const std::string body_s = from_bytes(good.http_response_body);
  HFS_CHECK(body_s.starts_with("001e# service=git-upload-pack\n0000"));
  HFS_CHECK(body_s.find("version 2\n") != std::string::npos);
  HFS_CHECK(body_s.find("object-format=sha1\n") != std::string::npos);

  // 4) Read-only SHA-256 endpoint over TLS 1.3: upload-pack OK, receive-pack 403
  const auto sha256_up = gw.probe_tls13_endpoint(
      http_alpn, true,
      "/sha256/monorepo/tls.git/info/refs?service=git-upload-pack");
  HFS_CHECK(sha256_up.tls_handshake_ok && sha256_up.http_status_code == 200);
  HFS_CHECK(from_bytes(sha256_up.http_response_body)
                .find("object-format=sha256\n") != std::string::npos);

  const auto sha256_rp = gw.probe_tls13_endpoint(
      http_alpn, true,
      "/sha256/monorepo/tls.git/info/refs?service=git-receive-pack");
  HFS_CHECK(sha256_rp.tls_handshake_ok && sha256_rp.http_status_code == 403);

  // 5) Dumb HTTP (no ?service=...) & path traversal rejected
  const auto dumb = gw.probe_tls13_endpoint(
      http_alpn, true, "/monorepo/tls.git/info/refs");
  HFS_CHECK(dumb.tls_handshake_ok && dumb.http_status_code == 403);

  const auto trav = gw.probe_tls13_endpoint(
      http_alpn, true,
      "/monorepo/../tls.git/info/refs?service=git-upload-pack");
  HFS_CHECK(trav.tls_handshake_ok && trav.http_status_code == 400);

  gw.stop_listener();
  HFS_CHECK(gw.bound_port() == 0U);
}

void test_live_stock_git_http_and_stdio_roundtrip(
    const std::filesystem::path& scratch) {
  ExternalDeveloperAuthRegistry auth;
  GatewayRepositoryRouter router(auth);

  const Digest256 alice = make_digest("e2e.principal.alice");
  const Digest256 bob = make_digest("e2e.principal.bob");
  const Uuid repo_id = make_uuid(0x63U);
  const AuthorityScope scope = make_scope(9ULL);

  HFS_CHECK(router.register_repository("/monorepo/core.git", repo_id, scope,
                                       make_digest("pol.core"),
                                       make_digest("sec.core"), true));
  router.grant_developer_access("/monorepo/core.git", alice, true, true);
  router.grant_developer_access("/monorepo/core.git", bob, true, false);
  HFS_CHECK(auth.bind_bearer_token("tok-alice", alice).ok());
  HFS_CHECK(auth.bind_bearer_token("tok-bob", bob).ok());
  HFS_CHECK(auth.bind_ssh_key_fingerprint("SHA256:alice-ssh", alice).ok());
  HFS_CHECK(auth.bind_ssh_key_fingerprint("SHA256:bob-ssh", bob).ok());

  SmartHttpGatewayConfig cfg;
  cfg.enable_git_gateway = true;
  cfg.enable_tls13 = false;
  cfg.bind_address = "127.0.0.1";
  cfg.bind_port = 0U;

  SmartHttpGitGateway gw(cfg, auth, router);
  HFS_CHECK(gw.start_listener() == GatewayErrc::none);
  const std::uint16_t port = gw.bound_port();
  HFS_CHECK(port > 0U);

  // Build a real stock Git repository and push it over loopback Smart HTTP!
  const auto src_repo = scratch / "src_repo";
  std::filesystem::create_directories(src_repo / "pkg");
  HFS_CHECK(run_git({"init", "-b", "main"}, src_repo, scratch, "init").exit_code == 0);
  {
    std::ofstream f1(src_repo / "README.md", std::ios::binary);
    f1 << "HarnessFS v2.1 Smart HTTP Gateway\n";
    std::ofstream f2(src_repo / "pkg" / "run.sh", std::ios::binary);
    f2 << "#!/bin/sh\necho ok\n";
  }
  std::filesystem::permissions(
      src_repo / "pkg" / "run.sh",
      std::filesystem::perms::owner_all | std::filesystem::perms::group_read |
          std::filesystem::perms::group_exec |
          std::filesystem::perms::others_read |
          std::filesystem::perms::others_exec);

  HFS_CHECK(run_git({"add", "README.md", "pkg/run.sh"}, src_repo, scratch, "add")
                .exit_code == 0);
  HFS_CHECK(run_git({"commit", "-m", "initial monorepo commit"}, src_repo,
                    scratch, "commit")
                .exit_code == 0);
  const auto head_sha = run_git({"rev-parse", "HEAD"}, src_repo, scratch, "head");
  HFS_CHECK(head_sha.exit_code == 0);
  std::string expected_head = head_sha.stdout_text;
  while (!expected_head.empty() &&
         (expected_head.back() == '\n' || expected_head.back() == '\r')) {
    expected_head.pop_back();
  }
  HFS_CHECK(expected_head.size() == 40U);

  const std::string alice_url =
      "http://alice:tok-alice@127.0.0.1:" + std::to_string(port) +
      "/monorepo/core.git";
  const std::string bob_url =
      "http://bob:tok-bob@127.0.0.1:" + std::to_string(port) +
      "/monorepo/core.git";
  const std::string sha256_url =
      "http://bob:tok-bob@127.0.0.1:" + std::to_string(port) +
      "/sha256/monorepo/core.git";
  const std::string sha256_alice_url =
      "http://alice:tok-alice@127.0.0.1:" + std::to_string(port) +
      "/sha256/monorepo/core.git";

  // Read-only user `bob` MUST be rejected on push (403), as MUST `/sha256/...` push!
  HFS_CHECK(run_git({"push", bob_url, "refs/heads/main:refs/heads/main"},
                    src_repo, scratch, "push_bob_deny")
                .exit_code != 0);
  HFS_CHECK(run_git({"push", sha256_alice_url, "refs/heads/main:refs/heads/main"},
                    src_repo, scratch, "push_sha256_deny")
                .exit_code != 0);

  // Authorized developer `alice` pushes cleanly over Smart HTTP!
  const auto push_ok = run_git(
      {"push", alice_url, "refs/heads/main:refs/heads/main"}, src_repo, scratch,
      "push_alice");
  if (push_ok.exit_code != 0) {
    std::cerr << "push_alice stderr: " << push_ok.stderr_text << "\n";
  }
  HFS_CHECK(push_ok.exit_code == 0);

  // Stock Git protocol v2 clone by read-only `bob` + strict fsck
  const auto clone_v2 = scratch / "clone_v2";
  const auto c2 = run_git(
      {"-c", "protocol.version=2", "clone", bob_url, clone_v2.string()}, {},
      scratch, "clone_v2");
  HFS_CHECK(c2.exit_code == 0);
  HFS_CHECK(read_file_text(clone_v2 / "README.md") ==
            "HarnessFS v2.1 Smart HTTP Gateway\n");
  HFS_CHECK(read_file_text(clone_v2 / "pkg" / "run.sh") ==
            "#!/bin/sh\necho ok\n");
  HFS_CHECK(run_git({"fsck", "--strict"}, clone_v2, scratch, "fsck_v2").exit_code == 0);

  // Stock Git protocol v0 clone by `bob` + strict fsck
  const auto clone_v0 = scratch / "clone_v0";
  const auto c0 = run_git(
      {"-c", "protocol.version=0", "clone", bob_url, clone_v0.string()}, {},
      scratch, "clone_v0");
  HFS_CHECK(c0.exit_code == 0);
  HFS_CHECK(read_file_text(clone_v0 / "README.md") ==
            "HarnessFS v2.1 Smart HTTP Gateway\n");
  HFS_CHECK(run_git({"fsck", "--strict"}, clone_v0, scratch, "fsck_v0").exit_code == 0);

  // Stock Git protocol v2 ls-remote on read-only SHA-256 projection endpoint!
  const auto ls256 = run_git(
      {"-c", "protocol.version=2", "ls-remote", sha256_url}, {}, scratch,
      "ls_remote_sha256");
  HFS_CHECK(ls256.exit_code == 0);
  HFS_CHECK(ls256.stdout_text.find("refs/heads/main") != std::string::npos);
  const std::size_t tab = ls256.stdout_text.find('\t');
  HFS_CHECK(tab == 64U);  // 64-hex SHA-256 Git OID!

  gw.stop_listener();

  // Now exercise `hfs git serve --stdio` adapter over the SAME repository router!
  const std::string valid_sshd = generate_restricted_openssh_config(
      "127.0.0.1", 2222U, "/usr/bin/hfs", "/usr/libexec/hfs-auth-keys", "hfs-git");
  std::string unsafe_sshd = valid_sshd;
  const std::size_t fpos = unsafe_sshd.find("AllowTcpForwarding no");
  unsafe_sshd.replace(fpos, 21U, "AllowTcpForwarding yes");

  GitStdioServeAdapter bad_stdio(auth, router, unsafe_sshd);
  HFS_CHECK(!bad_stdio.sshd_config_verified());
  {
    StdioServeRequest req;
    req.verified_ssh_key_fingerprint = "SHA256:alice-ssh";
    req.ssh_original_command = "git-upload-pack '/monorepo/core.git'";
    HFS_CHECK(bad_stdio.serve_stdio_exchange(req).code ==
              GatewayErrc::sshd_config_unverified);
  }

  GitStdioServeAdapter stdio(auth, router, valid_sshd);
  HFS_CHECK(stdio.sshd_config_verified());

  // Unauthenticated key, shell injection, and read-only SHA-256 receive-pack rejected
  {
    StdioServeRequest req;
    req.verified_ssh_key_fingerprint = "SHA256:unknown";
    req.ssh_original_command = "git-upload-pack '/monorepo/core.git'";
    HFS_CHECK(stdio.serve_stdio_exchange(req).code == GatewayErrc::unauthenticated);
  }
  {
    StdioServeRequest req;
    req.verified_ssh_key_fingerprint = "SHA256:alice-ssh";
    req.ssh_original_command = "git-upload-pack '/monorepo/core.git'; sh";
    const auto out = stdio.serve_stdio_exchange(req);
    HFS_CHECK(out.code == GatewayErrc::ssh_command_rejected);
    HFS_CHECK(out.command_parse_code ==
              SshOriginalCommandErrc::forbidden_shell_metacharacter);
  }
  {
    StdioServeRequest req;
    req.verified_ssh_key_fingerprint = "SHA256:alice-ssh";
    req.ssh_original_command = "git-receive-pack '/sha256/monorepo/core.git'";
    HFS_CHECK(stdio.serve_stdio_exchange(req).code ==
              GatewayErrc::read_only_endpoint);
  }

  // Raw binary pkt-line stdout on `git serve --stdio` (v2 ls-refs + v0 refs):
  // ZERO JSON framing (`{`) and ZERO Smart HTTP `# service=` preamble!
  Bytes ls_refs_req;
  append_bytes(ls_refs_req, make_pkt_line("command=ls-refs\n"));
  append_bytes(ls_refs_req, make_pkt_line("object-format=sha1\n"));
  append_bytes(ls_refs_req, to_bytes("0001"));
  append_bytes(ls_refs_req, make_pkt_line("peel\n"));
  append_bytes(ls_refs_req, make_pkt_line("symrefs\n"));
  append_bytes(ls_refs_req, to_bytes("0000"));
  {
    StdioServeRequest req;
    req.verified_ssh_key_fingerprint = "SHA256:bob-ssh";
    req.ssh_original_command = "git-upload-pack '/monorepo/core.git'";
    req.git_protocol_env = "version=2";
    req.client_stdin = ls_refs_req;
    const auto out = stdio.serve_stdio_exchange(req);
    HFS_CHECK(out.code == GatewayErrc::none);
    HFS_CHECK(out.framing_mode == CliStdoutFramingMode::raw_git_pkt_line_binary);
    const std::string adv = from_bytes(out.raw_advertisement_stdout);
    const std::string rpc = from_bytes(out.raw_rpc_response_stdout);
    HFS_CHECK(adv.starts_with("000eversion 2\n"));
    HFS_CHECK(adv.find("# service=") == std::string::npos);
    HFS_CHECK(adv.front() != '{' && rpc.front() != '{');
    HFS_CHECK(rpc.find(expected_head + " refs/heads/main") != std::string::npos);
  }

  // v0 upload-pack + receive-pack advertisement over SSH stdio: raw pkt-line, zero HTTP preamble
  {
    StdioServeRequest req;
    req.verified_ssh_key_fingerprint = "SHA256:alice-ssh";
    req.ssh_original_command = "git-upload-pack '/monorepo/core.git'";
    const auto out = stdio.serve_stdio_exchange(req);
    HFS_CHECK(out.code == GatewayErrc::none);
    const std::string adv = from_bytes(out.raw_advertisement_stdout);
    HFS_CHECK(adv.find("# service=") == std::string::npos);
    HFS_CHECK(adv.front() != '{');
    HFS_CHECK(adv.find(expected_head) != std::string::npos);
  }
  {
    StdioServeRequest req;
    req.verified_ssh_key_fingerprint = "SHA256:alice-ssh";
    req.ssh_original_command = "git-receive-pack '/monorepo/core.git'";
    const auto out = stdio.serve_stdio_exchange(req);
    HFS_CHECK(out.code == GatewayErrc::none);
    const std::string adv = from_bytes(out.raw_advertisement_stdout);
    HFS_CHECK(adv.find("# service=") == std::string::npos);
    HFS_CHECK(adv.front() != '{');
    HFS_CHECK(adv.find(expected_head + " refs/heads/main") != std::string::npos);
  }

  // SHA-256 read-only ls-refs over SSH stdio
  Bytes ls_refs_256;
  append_bytes(ls_refs_256, make_pkt_line("command=ls-refs\n"));
  append_bytes(ls_refs_256, make_pkt_line("object-format=sha256\n"));
  append_bytes(ls_refs_256, to_bytes("0001"));
  append_bytes(ls_refs_256, make_pkt_line("peel\n"));
  append_bytes(ls_refs_256, to_bytes("0000"));
  {
    StdioServeRequest req;
    req.verified_ssh_key_fingerprint = "SHA256:bob-ssh";
    req.ssh_original_command = "git-upload-pack '/sha256/monorepo/core.git'";
    req.git_protocol_env = "version=2";
    req.client_stdin = ls_refs_256;
    const auto out = stdio.serve_stdio_exchange(req);
    HFS_CHECK(out.code == GatewayErrc::none);
    HFS_CHECK(from_bytes(out.raw_advertisement_stdout)
                  .find("object-format=sha256\n") != std::string::npos);
    HFS_CHECK(from_bytes(out.raw_rpc_response_stdout)
                  .find(" refs/heads/main") != std::string::npos);
  }
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      verbose = true;
    } else {
      std::cerr << "git_gateway_test: unknown argument '" << arg << "'\n";
      return 2;
    }
  }

  const auto scratch =
      std::filesystem::temp_directory_path() /
      ("hfs_git008_test_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::remove_all(scratch);
  std::filesystem::create_directories(scratch);
  struct Cleanup {
    std::filesystem::path p;
    ~Cleanup() {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } guard{scratch};

  test_disabled_by_default_gateway();
  test_restricted_openssh_config_and_negative_forwarding();
  test_ssh_command_parser_and_cli_framing_exemption();
  test_external_auth_isolation_and_capability_tokens();
  test_tls13_alpn_separation_and_client_mtls();
  test_live_stock_git_http_and_stdio_roundtrip(scratch);

  if (verbose) {
    std::cout
        << "GIT-008 Smart HTTP TLS 1.3 gateway, restricted OpenSSH & stdio "
           "adapter suite: ALL G-08 CHECKS PASSED\n";
  }
  return 0;
}
