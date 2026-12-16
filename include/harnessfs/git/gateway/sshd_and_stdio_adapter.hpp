#pragma once

#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/git/fetch/upload_pack_session.hpp>
#include <harnessfs/git/receive/receive_pack_service.hpp>
#include <harnessfs/platform/crypto/hmac.hpp>
#include <harnessfs/platform/ports/capability_auth_port.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::git::gateway {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = platform::crypto::Digest256;
using AuthorityScope = platform::ports::AuthorityScope;

enum class RestrictedSshdErrc : std::uint8_t {
  none = 0,
  empty_config = 1,
  malformed_directive = 2,
  disable_forwarding_not_yes = 3,
  tcp_forwarding_not_no = 4,
  agent_forwarding_not_no = 5,
  permit_tty_not_no = 6,
  permit_user_rc_not_no = 7,
  stream_local_forwarding_enabled = 8,
  gateway_ports_enabled = 9,
  x11_forwarding_enabled = 10,
  permit_tunnel_enabled = 11,
  permit_user_environment_enabled = 12,
  missing_or_unsafe_force_command = 13,
  missing_authenticated_key_binding = 14,
  match_block_relaxes_restriction = 15,
};

struct RestrictedSshdValidationReport {
  RestrictedSshdErrc code{RestrictedSshdErrc::none};
  std::size_t offending_line{0};
  std::string detail{};

  [[nodiscard]] bool ok() const noexcept {
    return code == RestrictedSshdErrc::none;
  }
};

// Generates the V21-GRILL-R3-C22 canonical restricted OpenSSH sshd_config
// enforcing DisableForwarding yes, AllowTcpForwarding no, AllowAgentForwarding no,
// PermitTTY no, PermitUserRC no, authenticated key-to-principal AuthorizedKeysCommand,
// and ForceCommand locked to `<hfs_binary_path> git serve --stdio`.
[[nodiscard]] std::string generate_restricted_openssh_config(
    std::string_view listen_address,
    std::uint16_t listen_port,
    std::string_view hfs_binary_path,
    std::string_view authorized_keys_command_path,
    std::string_view dedicated_git_user = "hfs-git");

// Fail-closed validator verifying global AND Match-scoped directives in an
// OpenSSH sshd_config file so port/agent/stream forwarding, TTY, user RC,
// user environment overrides, or unauthenticated ForceCommand bypasses are
// deterministically rejected.
[[nodiscard]] RestrictedSshdValidationReport validate_restricted_openssh_config(
    std::string_view sshd_config_text);

enum class GitIngressServiceKind : std::uint8_t {
  upload_pack = 1,
  receive_pack = 2,
};

enum class SshOriginalCommandErrc : std::uint8_t {
  none = 0,
  empty_command = 1,
  embedded_control_or_nul = 2,
  forbidden_shell_metacharacter = 3,
  unterminated_quote = 4,
  unknown_git_service = 5,
  missing_repository_argument = 6,
  option_injection_rejected = 7,
  extra_trailing_arguments = 8,
  unsafe_repository_path = 9,
};

struct ParsedSshGitCommand {
  SshOriginalCommandErrc code{SshOriginalCommandErrc::none};
  GitIngressServiceKind service{GitIngressServiceKind::upload_pack};
  std::string canonical_repo_path{};
  format::w6::GitOidAlg endpoint_oid_alg{format::w6::GitOidAlg::sha1};
  bool endpoint_read_only{false};

  [[nodiscard]] bool ok() const noexcept {
    return code == SshOriginalCommandErrc::none;
  }
};

// Strict non-shell SSH_ORIGINAL_COMMAND parser (V21-GRILL-R3-C22): parses ONLY
// `git-upload-pack '<repo>'`, `git-receive-pack '<repo>'`, `git upload-pack '<repo>'`,
// or `git receive-pack '<repo>'` without invoking any shell, rejecting `;`, `|`,
// `&`, backtick, `$`, `()`, `<>`, `\`, wildcards, NUL/LF/CR, `--option` injection,
// and `..` / unsafe repository paths.
[[nodiscard]] ParsedSshGitCommand parse_ssh_original_command_strict(
    std::string_view ssh_original_command);

enum class CliStdoutFramingMode : std::uint8_t {
  cli_json_v21 = 1,
  raw_git_pkt_line_binary = 2,
};

// Explicitly exempts `hfs git serve --stdio` from hfs.cli.v2.1 JSON stdout
// framing so binary Git pkt-line wire streams suffer zero JSON corruption.
[[nodiscard]] CliStdoutFramingMode classify_hfs_cli_stdout_framing(
    std::span<const std::string_view> cli_args) noexcept;

// Strictly separated external developer authentication & short-lived
// repository-scoped CapabilityAuthPort issuer. Rejects internal cluster
// consensus_voter / node_receipt / mtls_transport key roles at external ingress!
class ExternalDeveloperAuthRegistry final
    : public platform::ports::CapabilityAuthPort {
 public:
  explicit ExternalDeveloperAuthRegistry(
      std::array<Byte, 32> token_hmac_secret = {},
      std::uint64_t max_token_ttl_s = 300ULL);

  [[nodiscard]] platform::ports::Status bind_bearer_token(
      std::string_view bearer_secret,
      const Digest256& principal_id,
      platform::ports::KeyRole role = platform::ports::KeyRole::developer_ci);

  [[nodiscard]] platform::ports::Status bind_ssh_key_fingerprint(
      std::string_view ssh_key_fingerprint,
      const Digest256& principal_id,
      platform::ports::KeyRole role = platform::ports::KeyRole::developer_ci);

  [[nodiscard]] platform::ports::Status bind_mtls_client_spki(
      const Digest256& spki_sha256,
      const Digest256& principal_id,
      platform::ports::KeyRole role = platform::ports::KeyRole::developer_ci);

  [[nodiscard]] std::optional<Digest256> authenticate_bearer(
      std::string_view bearer_secret) const;
  [[nodiscard]] std::optional<Digest256> authenticate_ssh_fingerprint(
      std::string_view ssh_key_fingerprint) const;
  [[nodiscard]] std::optional<Digest256> authenticate_mtls_spki(
      const Digest256& spki_sha256) const;

  [[nodiscard]] platform::ports::Result<Bytes>
  mint_short_lived_repo_capability(
      const Digest256& principal_id,
      const Uuid& repository_id,
      const AuthorityScope& scope,
      platform::ports::CapabilityOperation operation,
      std::uint64_t now_s,
      std::uint64_t ttl_s = 120ULL);

  [[nodiscard]] static Digest256 compute_repo_capability_target(
      const Uuid& repository_id, const Digest256& principal_id) noexcept;

  // CapabilityAuthPort implementation
  [[nodiscard]] platform::ports::Status register_key_role(
      const platform::ports::ScopedKeyDescriptor& descriptor) override;
  [[nodiscard]] platform::ports::Status revoke_issuer(
      const Digest256& issuer_id, std::uint64_t revoke_epoch) override;
  [[nodiscard]] platform::ports::Result<platform::ports::VerifiedCapabilityView>
  verify_capability(std::span<const Byte> token,
                    std::uint64_t now_s,
                    const AuthorityScope& expected_scope) override;
  [[nodiscard]] platform::ports::Status check_and_mark_replay(
      std::span<const Byte, 16> token_id,
      std::uint64_t expires_at_s,
      std::uint64_t now_s) override;
  [[nodiscard]] platform::ports::Result<format::DurableReceiptV2>
  sign_receipt_v2(const format::DurableReceiptV2& unsigned_receipt) override;
  [[nodiscard]] platform::ports::Status verify_receipt_v2(
      const format::DurableReceiptV2& receipt) const override;
  [[nodiscard]] platform::ports::Status verify_quorum_cert_v21(
      const platform::ports::QuorumCertVerifyInput& input) const override;
  [[nodiscard]] platform::ports::Status authorize_fenced_action(
      const platform::ports::VerifiedCapabilityView& capability,
      platform::ports::CapabilityOperation required_op,
      std::uint64_t current_epoch) const override;
  [[nodiscard]] platform::ports::ReplayLedgerStats replay_stats()
      const noexcept override;

 private:
  struct PrincipalBinding {
    Digest256 principal_id{};
    platform::ports::KeyRole role{platform::ports::KeyRole::developer_ci};
  };

  std::array<Byte, 32> hmac_secret_{};
  std::uint64_t max_ttl_s_{300ULL};
  Digest256 gateway_issuer_id_{};
  mutable std::mutex mu_;
  platform::ports::KeyRoleRegistry role_registry_{};
  std::map<std::string, PrincipalBinding> bearer_map_;
  std::map<std::string, PrincipalBinding> ssh_fp_map_;
  std::map<Digest256, PrincipalBinding> mtls_spki_map_;
  std::set<Digest256> revoked_issuers_;
  std::map<std::array<Byte, 16>, std::uint64_t> replay_ledger_;
  std::uint64_t token_seq_{0ULL};
  std::uint64_t rejected_replays_{0ULL};
};

}  // namespace harnessfs::git::gateway
