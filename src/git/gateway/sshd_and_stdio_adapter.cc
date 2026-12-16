#include <harnessfs/git/gateway/smart_http_gateway.hpp>
#include <harnessfs/git/gateway/sshd_and_stdio_adapter.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/types.hpp>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>

namespace harnessfs::git::gateway {
namespace {

inline constexpr Byte kGatewayCapMagic = 0xA8U;
inline constexpr std::size_t kEncodedCapGrantBytes =
    1U + 16U + 32U + 8U + 16U + 16U + 32U + 8U + 2U + 8U + 32U + 8U + 8U + 32U;

template <std::size_t N>
[[nodiscard]] bool is_zero_bytes(const std::array<Byte, N>& arr) noexcept {
  return std::all_of(arr.begin(), arr.end(), [](Byte b) { return b == 0U; });
}

[[nodiscard]] std::string ascii_lower(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (const unsigned char ch : sv) {
    out.push_back(static_cast<char>(std::tolower(ch)));
  }
  return out;
}

[[nodiscard]] std::string_view trim_ascii_ws(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
    sv.remove_prefix(1U);
  }
  while (!sv.empty() &&
         (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r')) {
    sv.remove_suffix(1U);
  }
  return sv;
}

[[nodiscard]] bool contains_shell_meta(std::string_view sv) noexcept {
  for (const unsigned char ch : sv) {
    switch (ch) {
      case ';':
      case '|':
      case '&':
      case '`':
      case '$':
      case '(':
      case ')':
      case '<':
      case '>':
      case '\\':
      case '*':
      case '?':
      case '[':
      case ']':
      case '{':
      case '}':
      case '!':
      case '~':
      case '#':
      case '"':
        return true;
      default:
        break;
    }
  }
  return false;
}

[[nodiscard]] bool is_valid_force_command_value(std::string_view val) noexcept {
  val = trim_ascii_ws(val);
  if (val.empty() || contains_shell_meta(val)) return false;
  std::vector<std::string_view> toks;
  std::size_t pos = 0U;
  while (pos < val.size()) {
    while (pos < val.size() && (val[pos] == ' ' || val[pos] == '\t')) ++pos;
    if (pos >= val.size()) break;
    const std::size_t start = pos;
    while (pos < val.size() && val[pos] != ' ' && val[pos] != '\t') ++pos;
    toks.push_back(val.substr(start, pos - start));
  }
  if (toks.size() < 4U) return false;
  const std::string_view bin = toks[0];
  const std::size_t slash = bin.rfind('/');
  const std::string_view base =
      (slash == std::string_view::npos) ? bin : bin.substr(slash + 1U);
  if (base != "hfs") return false;
  return toks[1] == "git" && toks[2] == "serve" && toks[3] == "--stdio";
}

[[nodiscard]] std::optional<std::string> normalize_strict_repo_path(
    std::string_view raw) {
  if (raw.empty() || raw.size() > 512U) return std::nullopt;
  if (raw.front() == '-') return std::nullopt;
  std::string_view body = raw;
  if (body.front() == '/') body.remove_prefix(1U);
  if (body.empty() || body.back() == '/') return std::nullopt;

  std::string out;
  out.reserve(body.size() + 1U);
  std::size_t pos = 0U;
  while (pos < body.size()) {
    const std::size_t slash = body.find('/', pos);
    const std::string_view seg = (slash == std::string_view::npos)
                                     ? body.substr(pos)
                                     : body.substr(pos, slash - pos);
    if (seg.empty() || seg == "." || seg == ".." || seg == ".git" ||
        seg.front() == '-') {
      return std::nullopt;
    }
    if (seg.find("..") != std::string_view::npos) {
      return std::nullopt;
    }
    for (const unsigned char ch : seg) {
      const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' ||
                      ch == '-';
      if (!ok) return std::nullopt;
    }
    out.push_back('/');
    out.append(seg);
    if (slash == std::string_view::npos) break;
    pos = slash + 1U;
    if (pos >= body.size()) return std::nullopt;
  }
  return out;
}

void put_u16_le(Bytes& dst, std::uint16_t v) {
  dst.push_back(static_cast<Byte>(v & 0xFFU));
  dst.push_back(static_cast<Byte>((v >> 8U) & 0xFFU));
}

void put_u64_le(Bytes& dst, std::uint64_t v) {
  for (std::size_t i = 0U; i < 8U; ++i) {
    dst.push_back(static_cast<Byte>((v >> (i * 8U)) & 0xFFU));
  }
}

[[nodiscard]] std::uint16_t get_u16_le(const Byte* p) noexcept {
  return static_cast<std::uint16_t>(p[0]) |
         static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[1]) << 8U);
}

[[nodiscard]] std::uint64_t get_u64_le(const Byte* p) noexcept {
  std::uint64_t v = 0ULL;
  for (std::size_t i = 0U; i < 8U; ++i) {
    v |= static_cast<std::uint64_t>(p[i]) << (i * 8U);
  }
  return v;
}

}  // namespace

std::string generate_restricted_openssh_config(
    std::string_view listen_address,
    std::uint16_t listen_port,
    std::string_view hfs_binary_path,
    std::string_view authorized_keys_command_path,
    std::string_view dedicated_git_user) {
  std::ostringstream os;
  os << "# HarnessFS Restricted External Git OpenSSH Configuration (V21-GRILL-R3-C22)\n"
     << "ListenAddress " << listen_address << "\n"
     << "Port " << listen_port << "\n"
     << "PubkeyAuthentication yes\n"
     << "PasswordAuthentication no\n"
     << "KbdInteractiveAuthentication no\n"
     << "DisableForwarding yes\n"
     << "AllowTcpForwarding no\n"
     << "AllowAgentForwarding no\n"
     << "AllowStreamLocalForwarding no\n"
     << "GatewayPorts no\n"
     << "X11Forwarding no\n"
     << "PermitTunnel no\n"
     << "PermitTTY no\n"
     << "PermitUserRC no\n"
     << "PermitUserEnvironment no\n"
     << "AuthorizedKeysFile none\n"
     << "AuthorizedKeysCommand " << authorized_keys_command_path << " %t %k %f\n"
     << "AuthorizedKeysCommandUser " << dedicated_git_user << "\n"
     << "AllowUsers " << dedicated_git_user << "\n"
     << "ForceCommand " << hfs_binary_path << " git serve --stdio\n";
  return os.str();
}

RestrictedSshdValidationReport validate_restricted_openssh_config(
    std::string_view sshd_config_text) {
  bool saw_any_directive = false;
  bool in_match_block = false;

  std::optional<std::pair<std::string, std::size_t>> disable_forwarding;
  std::optional<std::pair<std::string, std::size_t>> allow_tcp_forwarding;
  std::optional<std::pair<std::string, std::size_t>> allow_agent_forwarding;
  std::optional<std::pair<std::string, std::size_t>> permit_tty;
  std::optional<std::pair<std::string, std::size_t>> permit_user_rc;
  std::optional<std::pair<std::string, std::size_t>> force_command;
  std::optional<std::pair<std::string, std::size_t>> auth_keys_cmd;
  std::optional<std::pair<std::string, std::size_t>> auth_keys_user;

  std::size_t line_no = 0U;
  std::size_t cursor = 0U;
  while (cursor <= sshd_config_text.size()) {
    const std::size_t nl = sshd_config_text.find('\n', cursor);
    std::string_view raw_line =
        (nl == std::string_view::npos)
            ? sshd_config_text.substr(cursor)
            : sshd_config_text.substr(cursor, nl - cursor);
    cursor = (nl == std::string_view::npos) ? (sshd_config_text.size() + 1U)
                                            : (nl + 1U);
    ++line_no;

    if (raw_line.find('\0') != std::string_view::npos) {
      return {RestrictedSshdErrc::malformed_directive, line_no,
              "embedded NUL byte in sshd_config"};
    }
    const std::size_t hash = raw_line.find('#');
    if (hash != std::string_view::npos) {
      raw_line = raw_line.substr(0U, hash);
    }
    const std::string_view trimmed = trim_ascii_ws(raw_line);
    if (trimmed.empty()) continue;
    saw_any_directive = true;

    std::size_t sep = 0U;
    while (sep < trimmed.size() && trimmed[sep] != ' ' &&
           trimmed[sep] != '\t' && trimmed[sep] != '=') {
      ++sep;
    }
    if (sep == 0U || sep == trimmed.size()) {
      return {RestrictedSshdErrc::malformed_directive, line_no,
              "directive missing value"};
    }
    const std::string key = ascii_lower(trimmed.substr(0U, sep));
    std::string_view rest = trimmed.substr(sep);
    rest = trim_ascii_ws(rest);
    if (!rest.empty() && rest.front() == '=') {
      rest.remove_prefix(1U);
      rest = trim_ascii_ws(rest);
    }
    if (rest.empty()) {
      return {RestrictedSshdErrc::malformed_directive, line_no,
              "directive has empty argument"};
    }
    const std::string val_lower = ascii_lower(rest);

    if (key == "match") {
      in_match_block = true;
      continue;
    }

    auto check_must_be_no =
        [&](RestrictedSshdErrc global_err, const char* label)
        -> std::optional<RestrictedSshdValidationReport> {
      if (val_lower != "no") {
        return RestrictedSshdValidationReport{
            in_match_block ? RestrictedSshdErrc::match_block_relaxes_restriction
                           : global_err,
            line_no, std::string(label) + " must be 'no'"};
      }
      return std::nullopt;
    };

    if (key == "disableforwarding") {
      if (val_lower != "yes") {
        return {in_match_block
                    ? RestrictedSshdErrc::match_block_relaxes_restriction
                    : RestrictedSshdErrc::disable_forwarding_not_yes,
                line_no, "DisableForwarding must be 'yes'"};
      }
      if (!in_match_block) disable_forwarding = {val_lower, line_no};
    } else if (key == "allowtcpforwarding") {
      if (auto r = check_must_be_no(RestrictedSshdErrc::tcp_forwarding_not_no,
                                    "AllowTcpForwarding")) {
        return *r;
      }
      if (!in_match_block) allow_tcp_forwarding = {val_lower, line_no};
    } else if (key == "allowagentforwarding") {
      if (auto r = check_must_be_no(RestrictedSshdErrc::agent_forwarding_not_no,
                                    "AllowAgentForwarding")) {
        return *r;
      }
      if (!in_match_block) allow_agent_forwarding = {val_lower, line_no};
    } else if (key == "permittty") {
      if (auto r = check_must_be_no(RestrictedSshdErrc::permit_tty_not_no,
                                    "PermitTTY")) {
        return *r;
      }
      if (!in_match_block) permit_tty = {val_lower, line_no};
    } else if (key == "permituserrc") {
      if (auto r = check_must_be_no(RestrictedSshdErrc::permit_user_rc_not_no,
                                    "PermitUserRC")) {
        return *r;
      }
      if (!in_match_block) permit_user_rc = {val_lower, line_no};
    } else if (key == "allowstreamlocalforwarding") {
      if (auto r = check_must_be_no(
              RestrictedSshdErrc::stream_local_forwarding_enabled,
              "AllowStreamLocalForwarding")) {
        return *r;
      }
    } else if (key == "gatewayports") {
      if (auto r = check_must_be_no(RestrictedSshdErrc::gateway_ports_enabled,
                                    "GatewayPorts")) {
        return *r;
      }
    } else if (key == "x11forwarding") {
      if (auto r = check_must_be_no(RestrictedSshdErrc::x11_forwarding_enabled,
                                    "X11Forwarding")) {
        return *r;
      }
    } else if (key == "permittunnel") {
      if (auto r = check_must_be_no(RestrictedSshdErrc::permit_tunnel_enabled,
                                    "PermitTunnel")) {
        return *r;
      }
    } else if (key == "permituserenvironment") {
      if (auto r = check_must_be_no(
              RestrictedSshdErrc::permit_user_environment_enabled,
              "PermitUserEnvironment")) {
        return *r;
      }
    } else if (key == "passwordauthentication") {
      if (val_lower != "no") {
        return {in_match_block
                    ? RestrictedSshdErrc::match_block_relaxes_restriction
                    : RestrictedSshdErrc::missing_authenticated_key_binding,
                line_no, "PasswordAuthentication must be 'no'"};
      }
    } else if (key == "forcecommand") {
      if (!is_valid_force_command_value(rest)) {
        return {in_match_block
                    ? RestrictedSshdErrc::match_block_relaxes_restriction
                    : RestrictedSshdErrc::missing_or_unsafe_force_command,
                line_no,
                "ForceCommand must invoke 'hfs git serve --stdio' without shell"};
      }
      if (!in_match_block) force_command = {std::string(rest), line_no};
    } else if (key == "authorizedkeysfile") {
      if (val_lower != "none") {
        return {in_match_block
                    ? RestrictedSshdErrc::match_block_relaxes_restriction
                    : RestrictedSshdErrc::missing_authenticated_key_binding,
                line_no, "AuthorizedKeysFile must be 'none'"};
      }
    } else if (key == "pubkeyauthentication") {
      if (val_lower != "yes") {
        return {in_match_block
                    ? RestrictedSshdErrc::match_block_relaxes_restriction
                    : RestrictedSshdErrc::missing_authenticated_key_binding,
                line_no, "PubkeyAuthentication must be 'yes'"};
      }
    } else if (key == "authorizedkeyscommand") {
      if (val_lower == "none" || contains_shell_meta(rest)) {
        return {in_match_block
                    ? RestrictedSshdErrc::match_block_relaxes_restriction
                    : RestrictedSshdErrc::missing_authenticated_key_binding,
                line_no,
                "AuthorizedKeysCommand must be non-empty without shell metacharacters"};
      }
      if (!in_match_block) auth_keys_cmd = {std::string(rest), line_no};
    } else if (key == "authorizedkeyscommanduser") {
      if (contains_shell_meta(rest) || val_lower == "root") {
        return {RestrictedSshdErrc::missing_authenticated_key_binding, line_no,
                "AuthorizedKeysCommandUser must be a non-root dedicated user"};
      }
      if (!in_match_block) auth_keys_user = {std::string(rest), line_no};
    }
  }

  if (!saw_any_directive) {
    return {RestrictedSshdErrc::empty_config, 0U, "sshd_config is empty"};
  }
  if (!disable_forwarding.has_value()) {
    return {RestrictedSshdErrc::disable_forwarding_not_yes, 0U,
            "missing global DisableForwarding yes"};
  }
  if (!allow_tcp_forwarding.has_value()) {
    return {RestrictedSshdErrc::tcp_forwarding_not_no, 0U,
            "missing global AllowTcpForwarding no"};
  }
  if (!allow_agent_forwarding.has_value()) {
    return {RestrictedSshdErrc::agent_forwarding_not_no, 0U,
            "missing global AllowAgentForwarding no"};
  }
  if (!permit_tty.has_value()) {
    return {RestrictedSshdErrc::permit_tty_not_no, 0U,
            "missing global PermitTTY no"};
  }
  if (!permit_user_rc.has_value()) {
    return {RestrictedSshdErrc::permit_user_rc_not_no, 0U,
            "missing global PermitUserRC no"};
  }
  if (!force_command.has_value()) {
    return {RestrictedSshdErrc::missing_or_unsafe_force_command, 0U,
            "missing global ForceCommand hfs git serve --stdio"};
  }
  if (!auth_keys_cmd.has_value() || !auth_keys_user.has_value()) {
    return {RestrictedSshdErrc::missing_authenticated_key_binding, 0U,
            "missing AuthorizedKeysCommand / AuthorizedKeysCommandUser"};
  }
  return {RestrictedSshdErrc::none, 0U, "ok"};
}

ParsedSshGitCommand parse_ssh_original_command_strict(
    std::string_view ssh_original_command) {
  ParsedSshGitCommand out;
  for (const unsigned char ch : ssh_original_command) {
    if (ch < 0x20U || ch == 0x7FU) {
      out.code = SshOriginalCommandErrc::embedded_control_or_nul;
      return out;
    }
  }
  if (contains_shell_meta(ssh_original_command)) {
    out.code = SshOriginalCommandErrc::forbidden_shell_metacharacter;
    return out;
  }

  std::string_view sv = ssh_original_command;
  while (!sv.empty() && sv.front() == ' ') sv.remove_prefix(1U);
  while (!sv.empty() && sv.back() == ' ') sv.remove_suffix(1U);
  if (sv.empty()) {
    out.code = SshOriginalCommandErrc::empty_command;
    return out;
  }

  const std::size_t sp1 = sv.find(' ');
  const std::string_view verb1 =
      (sp1 == std::string_view::npos) ? sv : sv.substr(0U, sp1);
  std::string_view rest =
      (sp1 == std::string_view::npos) ? std::string_view{} : sv.substr(sp1 + 1U);
  while (!rest.empty() && rest.front() == ' ') rest.remove_prefix(1U);

  if (verb1 == "git") {
    const std::size_t sp2 = rest.find(' ');
    const std::string_view verb2 =
        (sp2 == std::string_view::npos) ? rest : rest.substr(0U, sp2);
    if (verb2 == "upload-pack") {
      out.service = GitIngressServiceKind::upload_pack;
    } else if (verb2 == "receive-pack") {
      out.service = GitIngressServiceKind::receive_pack;
    } else {
      out.code = SshOriginalCommandErrc::unknown_git_service;
      return out;
    }
    rest = (sp2 == std::string_view::npos) ? std::string_view{}
                                           : rest.substr(sp2 + 1U);
    while (!rest.empty() && rest.front() == ' ') rest.remove_prefix(1U);
  } else if (verb1 == "git-upload-pack") {
    out.service = GitIngressServiceKind::upload_pack;
  } else if (verb1 == "git-receive-pack") {
    out.service = GitIngressServiceKind::receive_pack;
  } else {
    out.code = SshOriginalCommandErrc::unknown_git_service;
    return out;
  }

  if (rest.empty()) {
    out.code = SshOriginalCommandErrc::missing_repository_argument;
    return out;
  }

  std::string_view raw_repo;
  if (rest.front() == '\'') {
    rest.remove_prefix(1U);
    const std::size_t close_q = rest.find('\'');
    if (close_q == std::string_view::npos) {
      out.code = SshOriginalCommandErrc::unterminated_quote;
      return out;
    }
    raw_repo = rest.substr(0U, close_q);
    std::string_view after_q = rest.substr(close_q + 1U);
    while (!after_q.empty() && after_q.front() == ' ') after_q.remove_prefix(1U);
    if (!after_q.empty()) {
      out.code = after_q.front() == '-'
                     ? SshOriginalCommandErrc::option_injection_rejected
                     : SshOriginalCommandErrc::extra_trailing_arguments;
      return out;
    }
  } else {
    if (rest.front() == '-') {
      out.code = SshOriginalCommandErrc::option_injection_rejected;
      return out;
    }
    if (rest.find('\'') != std::string_view::npos) {
      out.code = SshOriginalCommandErrc::unterminated_quote;
      return out;
    }
    const std::size_t trailing_sp = rest.find(' ');
    if (trailing_sp != std::string_view::npos) {
      std::string_view extra = rest.substr(trailing_sp + 1U);
      while (!extra.empty() && extra.front() == ' ') extra.remove_prefix(1U);
      out.code = (!extra.empty() && extra.front() == '-')
                     ? SshOriginalCommandErrc::option_injection_rejected
                     : SshOriginalCommandErrc::extra_trailing_arguments;
      return out;
    }
    raw_repo = rest;
  }

  if (!raw_repo.empty() && raw_repo.front() == '-') {
    out.code = SshOriginalCommandErrc::option_injection_rejected;
    return out;
  }

  const auto norm = normalize_strict_repo_path(raw_repo);
  if (!norm.has_value()) {
    out.code = SshOriginalCommandErrc::unsafe_repository_path;
    return out;
  }

  out.canonical_repo_path = *norm;
  if (out.canonical_repo_path.starts_with("/sha256/")) {
    out.endpoint_oid_alg = format::w6::GitOidAlg::sha256;
    out.endpoint_read_only = true;
  }
  out.code = SshOriginalCommandErrc::none;
  return out;
}

CliStdoutFramingMode classify_hfs_cli_stdout_framing(
    std::span<const std::string_view> cli_args) noexcept {
  std::vector<std::string_view> positional;
  bool saw_stdio_flag = false;
  std::size_t idx = 0U;
  if (!cli_args.empty()) {
    const std::string_view a0 = cli_args[0];
    const std::size_t sl = a0.rfind('/');
    const std::string_view base =
        (sl == std::string_view::npos) ? a0 : a0.substr(sl + 1U);
    if (base == "hfs") idx = 1U;
  }
  for (; idx < cli_args.size(); ++idx) {
    const std::string_view a = cli_args[idx];
    if (a == "--stdio") {
      saw_stdio_flag = true;
    } else if (!a.empty() && a.front() == '-') {
      continue;
    } else {
      positional.push_back(a);
    }
  }
  if (saw_stdio_flag && positional.size() >= 2U && positional[0] == "git" &&
      positional[1] == "serve") {
    return CliStdoutFramingMode::raw_git_pkt_line_binary;
  }
  return CliStdoutFramingMode::cli_json_v21;
}

ExternalDeveloperAuthRegistry::ExternalDeveloperAuthRegistry(
    std::array<Byte, 32> token_hmac_secret, std::uint64_t max_token_ttl_s)
    : hmac_secret_(token_hmac_secret),
      max_ttl_s_(max_token_ttl_s == 0ULL ? 300ULL : max_token_ttl_s) {
  if (is_zero_bytes(hmac_secret_)) {
    const Digest256 d =
        platform::crypto::blake3_256("hfs.git.gateway.default.cap.hmac.v21");
    std::copy(d.begin(), d.end(), hmac_secret_.begin());
  }
  gateway_issuer_id_ =
      platform::crypto::blake3_256("hfs.git.gateway.external.issuer.v21");
}

Digest256 ExternalDeveloperAuthRegistry::compute_repo_capability_target(
    const Uuid& repository_id, const Digest256& principal_id) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update("hfs.git.gateway.repo.cap.target.v21");
  h.update(repository_id);
  h.update(principal_id);
  return h.finalize();
}

platform::ports::Status ExternalDeveloperAuthRegistry::bind_bearer_token(
    std::string_view bearer_secret,
    const Digest256& principal_id,
    platform::ports::KeyRole role) {
  if (bearer_secret.empty() || is_zero_bytes(principal_id)) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::invalid_argument, "empty bearer or principal");
  }
  if (role != platform::ports::KeyRole::developer_ci) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::permission_denied,
        "external Git ingress rejects internal cluster key roles");
  }
  std::lock_guard<std::mutex> lock(mu_);
  bearer_map_[std::string(bearer_secret)] = {principal_id, role};
  return platform::ports::Status::success();
}

platform::ports::Status ExternalDeveloperAuthRegistry::bind_ssh_key_fingerprint(
    std::string_view ssh_key_fingerprint,
    const Digest256& principal_id,
    platform::ports::KeyRole role) {
  if (ssh_key_fingerprint.empty() || is_zero_bytes(principal_id)) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::invalid_argument,
        "empty SSH key fingerprint or principal");
  }
  if (role != platform::ports::KeyRole::developer_ci) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::permission_denied,
        "external SSH Git ingress rejects internal cluster key roles");
  }
  std::lock_guard<std::mutex> lock(mu_);
  ssh_fp_map_[std::string(ssh_key_fingerprint)] = {principal_id, role};
  return platform::ports::Status::success();
}

platform::ports::Status ExternalDeveloperAuthRegistry::bind_mtls_client_spki(
    const Digest256& spki_sha256,
    const Digest256& principal_id,
    platform::ports::KeyRole role) {
  if (is_zero_bytes(spki_sha256) || is_zero_bytes(principal_id)) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::invalid_argument,
        "empty mTLS SPKI or principal");
  }
  if (role != platform::ports::KeyRole::developer_ci) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::permission_denied,
        "external HTTPS Git ingress rejects internal cluster mTLS key roles");
  }
  std::lock_guard<std::mutex> lock(mu_);
  mtls_spki_map_[spki_sha256] = {principal_id, role};
  return platform::ports::Status::success();
}

std::optional<Digest256> ExternalDeveloperAuthRegistry::authenticate_bearer(
    std::string_view bearer_secret) const {
  if (bearer_secret.empty()) return std::nullopt;
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& [k, v] : bearer_map_) {
    if (k.size() == bearer_secret.size() &&
        platform::crypto::constant_time_equal(
            std::span<const Byte>(reinterpret_cast<const Byte*>(k.data()),
                                  k.size()),
            std::span<const Byte>(
                reinterpret_cast<const Byte*>(bearer_secret.data()),
                bearer_secret.size()))) {
      return v.principal_id;
    }
  }
  return std::nullopt;
}

std::optional<Digest256>
ExternalDeveloperAuthRegistry::authenticate_ssh_fingerprint(
    std::string_view ssh_key_fingerprint) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = ssh_fp_map_.find(std::string(ssh_key_fingerprint));
  if (it == ssh_fp_map_.end()) return std::nullopt;
  return it->second.principal_id;
}

std::optional<Digest256> ExternalDeveloperAuthRegistry::authenticate_mtls_spki(
    const Digest256& spki_sha256) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = mtls_spki_map_.find(spki_sha256);
  if (it == mtls_spki_map_.end()) return std::nullopt;
  return it->second.principal_id;
}

platform::ports::Result<Bytes>
ExternalDeveloperAuthRegistry::mint_short_lived_repo_capability(
    const Digest256& principal_id,
    const Uuid& repository_id,
    const AuthorityScope& scope,
    platform::ports::CapabilityOperation operation,
    std::uint64_t now_s,
    std::uint64_t ttl_s) {
  if (is_zero_bytes(principal_id) || is_zero_bytes(repository_id) ||
      scope.authority_epoch == 0ULL || ttl_s == 0ULL || ttl_s > max_ttl_s_) {
    return platform::ports::Result<Bytes>::failure(
        platform::ports::PortErrc::invalid_argument,
        "invalid repository capability grant parameters or TTL > max_ttl_s");
  }

  std::array<Byte, 16> tok_id{};
  {
    std::lock_guard<std::mutex> lock(mu_);
    const std::uint64_t seq = ++token_seq_;
    platform::crypto::Blake3Hasher th;
    th.update("hfs.git.gateway.tok_id.v21");
    th.update(principal_id);
    th.update(repository_id);
    th.update_le64(seq);
    th.update_le64(now_s);
    const Digest256 td = th.finalize();
    std::copy_n(td.begin(), 16U, tok_id.begin());
  }

  const Digest256 target_obj =
      compute_repo_capability_target(repository_id, principal_id);

  Bytes wire;
  wire.reserve(kEncodedCapGrantBytes);
  wire.push_back(kGatewayCapMagic);
  wire.insert(wire.end(), tok_id.begin(), tok_id.end());
  wire.insert(wire.end(), gateway_issuer_id_.begin(), gateway_issuer_id_.end());
  put_u64_le(wire, 1ULL);
  wire.insert(wire.end(), scope.cluster_uuid.begin(), scope.cluster_uuid.end());
  wire.insert(wire.end(), scope.cell_uuid.begin(), scope.cell_uuid.end());
  wire.insert(wire.end(), scope.authority_scope_id.begin(),
              scope.authority_scope_id.end());
  put_u64_le(wire, scope.authority_epoch);
  put_u16_le(wire, static_cast<std::uint16_t>(operation));
  put_u64_le(wire, 0ULL);
  wire.insert(wire.end(), target_obj.begin(), target_obj.end());
  put_u64_le(wire, now_s);
  put_u64_le(wire, now_s + ttl_s);

  const auto mac = platform::crypto::hmac_sha256(hmac_secret_, wire);
  if (!mac) {
    return platform::ports::Result<Bytes>::failure(
        platform::ports::PortErrc::corrupt_data, "HMAC-SHA256 failed");
  }
  wire.insert(wire.end(), mac.value().begin(), mac.value().end());
  return platform::ports::Result<Bytes>::success(std::move(wire));
}

platform::ports::Status ExternalDeveloperAuthRegistry::register_key_role(
    const platform::ports::ScopedKeyDescriptor& descriptor) {
  std::lock_guard<std::mutex> lock(mu_);
  return role_registry_.register_key(descriptor);
}

platform::ports::Status ExternalDeveloperAuthRegistry::revoke_issuer(
    const Digest256& issuer_id, std::uint64_t) {
  std::lock_guard<std::mutex> lock(mu_);
  revoked_issuers_.insert(issuer_id);
  (void)role_registry_.revoke_key(issuer_id);
  return platform::ports::Status::success();
}

platform::ports::Result<platform::ports::VerifiedCapabilityView>
ExternalDeveloperAuthRegistry::verify_capability(
    std::span<const Byte> token,
    std::uint64_t now_s,
    const AuthorityScope& expected_scope) {
  if (token.size() != kEncodedCapGrantBytes || token[0] != kGatewayCapMagic) {
    return platform::ports::Result<platform::ports::VerifiedCapabilityView>::
        failure(platform::ports::PortErrc::unauthenticated,
                "malformed capability token");
  }
  const std::span<const Byte> body = token.subspan(0U, kEncodedCapGrantBytes - 32U);
  const std::span<const Byte> sig = token.subspan(kEncodedCapGrantBytes - 32U, 32U);
  const auto mac = platform::crypto::hmac_sha256(hmac_secret_, body);
  if (!mac || !platform::crypto::constant_time_equal(mac.value(), sig)) {
    return platform::ports::Result<platform::ports::VerifiedCapabilityView>::
        failure(platform::ports::PortErrc::unauthenticated,
                "invalid capability HMAC");
  }

  std::size_t off = 1U;
  platform::ports::CapabilityGrant g;
  std::copy_n(body.data() + off, 16U, g.token_id.begin());
  off += 16U;
  std::copy_n(body.data() + off, 32U, g.issuer_id.begin());
  off += 32U;
  g.key_epoch = get_u64_le(body.data() + off);
  off += 8U;
  std::copy_n(body.data() + off, 16U, g.scope.cluster_uuid.begin());
  off += 16U;
  std::copy_n(body.data() + off, 16U, g.scope.cell_uuid.begin());
  off += 16U;
  std::copy_n(body.data() + off, 32U, g.scope.authority_scope_id.begin());
  off += 32U;
  g.scope.authority_epoch = get_u64_le(body.data() + off);
  off += 8U;
  g.operation =
      static_cast<platform::ports::CapabilityOperation>(get_u16_le(body.data() + off));
  off += 2U;
  g.target_ino = get_u64_le(body.data() + off);
  off += 8U;
  std::copy_n(body.data() + off, 32U, g.target_object_id.begin());
  off += 32U;
  g.issued_at_s = get_u64_le(body.data() + off);
  off += 8U;
  g.expires_at_s = get_u64_le(body.data() + off);

  if (now_s < g.issued_at_s || now_s >= g.expires_at_s) {
    return platform::ports::Result<platform::ports::VerifiedCapabilityView>::
        failure(platform::ports::PortErrc::unauthenticated,
                "expired capability token");
  }
  if (g.scope.cluster_uuid != expected_scope.cluster_uuid ||
      g.scope.cell_uuid != expected_scope.cell_uuid ||
      g.scope.authority_scope_id != expected_scope.authority_scope_id) {
    return platform::ports::Result<platform::ports::VerifiedCapabilityView>::
        failure(platform::ports::PortErrc::permission_denied,
                "capability scope mismatch");
  }
  if (g.scope.authority_epoch != expected_scope.authority_epoch) {
    return platform::ports::Result<platform::ports::VerifiedCapabilityView>::
        failure(platform::ports::PortErrc::stale_epoch,
                "capability authority_epoch mismatch");
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (revoked_issuers_.find(g.issuer_id) != revoked_issuers_.end()) {
      return platform::ports::Result<platform::ports::VerifiedCapabilityView>::
          failure(platform::ports::PortErrc::unauthenticated,
                  "capability issuer revoked");
    }
  }

  platform::ports::VerifiedCapabilityView view;
  view.grant = g;
  view.verified = true;
  return platform::ports::Result<platform::ports::VerifiedCapabilityView>::
      success(view);
}

platform::ports::Status ExternalDeveloperAuthRegistry::check_and_mark_replay(
    std::span<const Byte, 16> token_id,
    std::uint64_t expires_at_s,
    std::uint64_t now_s) {
  std::lock_guard<std::mutex> lock(mu_);
  for (auto it = replay_ledger_.begin(); it != replay_ledger_.end();) {
    if (it->second <= now_s) {
      it = replay_ledger_.erase(it);
    } else {
      ++it;
    }
  }
  std::array<Byte, 16> key{};
  std::copy(token_id.begin(), token_id.end(), key.begin());
  if (replay_ledger_.find(key) != replay_ledger_.end()) {
    ++rejected_replays_;
    return platform::ports::Status::failure(
        platform::ports::PortErrc::conflict, "replayed capability token_id");
  }
  replay_ledger_[key] = expires_at_s;
  return platform::ports::Status::success();
}

platform::ports::Result<format::DurableReceiptV2>
ExternalDeveloperAuthRegistry::sign_receipt_v2(
    const format::DurableReceiptV2& unsigned_receipt) {
  return platform::ports::Result<format::DurableReceiptV2>::success(
      unsigned_receipt);
}

platform::ports::Status ExternalDeveloperAuthRegistry::verify_receipt_v2(
    const format::DurableReceiptV2&) const {
  return platform::ports::Status::success();
}

platform::ports::Status ExternalDeveloperAuthRegistry::verify_quorum_cert_v21(
    const platform::ports::QuorumCertVerifyInput&) const {
  return platform::ports::Status::success();
}

platform::ports::Status ExternalDeveloperAuthRegistry::authorize_fenced_action(
    const platform::ports::VerifiedCapabilityView& capability,
    platform::ports::CapabilityOperation required_op,
    std::uint64_t current_epoch) const {
  if (!capability.verified || capability.grant.operation != required_op) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::permission_denied,
        "capability operation mismatch");
  }
  if (capability.grant.scope.authority_epoch != current_epoch) {
    return platform::ports::Status::failure(
        platform::ports::PortErrc::stale_epoch,
        "fenced authority_epoch mismatch");
  }
  return platform::ports::Status::success();
}

platform::ports::ReplayLedgerStats ExternalDeveloperAuthRegistry::replay_stats()
    const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return {replay_ledger_.size(), 65536U, rejected_replays_, 0ULL};
}

GitStdioServeAdapter::GitStdioServeAdapter(
    ExternalDeveloperAuthRegistry& auth,
    GatewayRepositoryRouter& router,
    std::string verified_sshd_config_text)
    : auth_(auth),
      router_(router),
      sshd_report_(validate_restricted_openssh_config(verified_sshd_config_text)) {}

StdioServeOutcome GitStdioServeAdapter::serve_stdio_exchange(
    const StdioServeRequest& req) {
  StdioServeOutcome out;
  out.framing_mode = CliStdoutFramingMode::raw_git_pkt_line_binary;

  if (!sshd_report_.ok()) {
    out.code = GatewayErrc::sshd_config_unverified;
    return out;
  }

  const auto principal =
      auth_.authenticate_ssh_fingerprint(req.verified_ssh_key_fingerprint);
  if (!principal.has_value()) {
    out.code = GatewayErrc::unauthenticated;
    return out;
  }

  const ParsedSshGitCommand parsed =
      parse_ssh_original_command_strict(req.ssh_original_command);
  out.command_parse_code = parsed.code;
  if (!parsed.ok()) {
    out.code = GatewayErrc::ssh_command_rejected;
    return out;
  }

  const auto endpoint = router_.resolve_endpoint(parsed.canonical_repo_path);
  if (!endpoint.has_value()) {
    out.code = GatewayErrc::repository_not_found;
    return out;
  }
  if (endpoint->read_only &&
      parsed.service == GitIngressServiceKind::receive_pack) {
    out.code = GatewayErrc::read_only_endpoint;
    return out;
  }

  const bool v2 =
      req.git_protocol_env.find("version=2") != std::string::npos;

  // On SSH stdio, Git expects raw ref/capability advertisement without the
  // Smart HTTP `# service=git-...` pkt-line preamble!
  std::string unused_ct;
  const auto rc = router_.execute_info_refs(
      *endpoint, *principal, parsed.service, v2, req.now_unix_s,
      out.raw_advertisement_stdout, unused_ct,
      /*include_http_service_preamble=*/false);
  if (rc != GatewayErrc::none) {
    out.code = rc;
    return out;
  }

  if (!req.client_stdin.empty()) {
    const auto rpc_rc = router_.execute_service_rpc(
        *endpoint, *principal, parsed.service, v2, req.client_stdin,
        req.now_unix_s, out.raw_rpc_response_stdout, unused_ct);
    if (rpc_rc != GatewayErrc::none) {
      out.code = rpc_rc;
      return out;
    }
  }

  out.code = GatewayErrc::none;
  return out;
}

}  // namespace harnessfs::git::gateway
