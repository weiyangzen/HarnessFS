#include "src/daemon/w6/w6_cli_dispatch.hpp"

#include <harnessfs/format/w6/feature_and_opcodes.hpp>
#include <harnessfs/git/gateway/smart_http_gateway.hpp>
#include <harnessfs/git/gateway/sshd_and_stdio_adapter.hpp>
#include <harnessfs/git/views/cli_v21_and_containment.hpp>
#include <harnessfs/git/views/repository_workspace_v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raid/advisor/topology_advisor_engine.hpp>
#include <harnessfs/raid/transition/hfpt_phase_table_and_headroom.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::daemon::w6 {
namespace {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Uuid = format::Uuid;
using Digest256 = platform::crypto::Digest256;
using AuthorityScope = platform::ports::AuthorityScope;
using git::views::CliV21Envelope;
using git::views::CliV21ExitCode;
using git::views::encode_base64;
using git::views::encode_cli_v21_envelope_json;
using git::views::format_hex_lower;
using git::views::format_uuid_canonical;
using git::views::json_quote_string;
using git::views::json_u64_decimal_string;
namespace pp = platform::ports;
namespace ppw6 = platform::ports::w6;

[[nodiscard]] Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

[[nodiscard]] Digest256 hash_tag(std::string_view tag, std::string_view body) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(tag);
  h.update(body);
  return h.finalize();
}

[[nodiscard]] Uuid uuid_from_tag(std::string_view tag, std::string_view body) noexcept {
  const Digest256 d = hash_tag(tag, body);
  Uuid u{};
  std::memcpy(u.data(), d.data(), u.size());
  u[6] = static_cast<Byte>((u[6] & 0x0FU) | 0x40U);
  u[8] = static_cast<Byte>((u[8] & 0x3FU) | 0x80U);
  return u;
}

[[nodiscard]] std::optional<std::uint64_t> parse_u64_mask(std::string_view sv) noexcept {
  if (sv.empty()) return std::nullopt;
  int base = 10;
  if (sv.size() > 2U && sv[0] == '0' && (sv[1] == 'x' || sv[1] == 'X')) {
    sv.remove_prefix(2U);
    base = 16;
  }
  if (sv.empty()) return std::nullopt;
  std::uint64_t val = 0ULL;
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val, base);
  return (ec == std::errc{} && ptr == sv.data() + sv.size()) ? std::optional<std::uint64_t>(val)
                                                             : std::nullopt;
}

[[nodiscard]] std::optional<int> hex_nibble(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return std::nullopt;
}

[[nodiscard]] std::optional<Uuid> parse_uuid_canonical(std::string_view sv) noexcept {
  if (sv.size() != 36U || sv[8] != '-' || sv[13] != '-' || sv[18] != '-' || sv[23] != '-') {
    return std::nullopt;
  }
  Uuid out{};
  std::size_t out_i = 0U;
  for (std::size_t i = 0U; i < sv.size();) {
    if (sv[i] == '-') { ++i; continue; }
    if (i + 1U >= sv.size() || out_i >= out.size()) return std::nullopt;
    const auto hi = hex_nibble(sv[i]), lo = hex_nibble(sv[i + 1U]);
    if (!hi || !lo) return std::nullopt;
    out[out_i++] = static_cast<Byte>((*hi << 4) | *lo);
    i += 2U;
  }
  return out_i == out.size() ? std::optional<Uuid>(out) : std::nullopt;
}

[[nodiscard]] std::optional<Digest256> parse_digest_hex(std::string_view sv) noexcept {
  if (sv.size() != 64U) return std::nullopt;
  Digest256 out{};
  for (std::size_t i = 0U; i != 32U; ++i) {
    const auto hi = hex_nibble(sv[2U * i]), lo = hex_nibble(sv[2U * i + 1U]);
    if (!hi || !lo) return std::nullopt;
    out[i] = static_cast<Byte>((*hi << 4) | *lo);
  }
  return out;
}

[[nodiscard]] bool read_file_text(const std::filesystem::path& path, std::string& out) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs.is_open()) return false;
  std::ostringstream ss;
  ss << ifs.rdbuf();
  out = ss.str();
  return true;
}

[[nodiscard]] std::uint64_t read_persisted_w6_feature_mask(const std::filesystem::path& state_dir) {
  std::string text;
  if (!read_file_text(state_dir / "w6" / "runtime_status.json", text)) {
    return format::w6::kCommunityMask;
  }
  const std::string_view key = "\"committed_feature_mask\":\"";
  const auto pos = text.find(key);
  if (pos == std::string::npos) return format::w6::kCommunityMask;
  const auto start = pos + key.size();
  const auto end = text.find('"', start);
  if (end == std::string::npos) return format::w6::kCommunityMask;
  return parse_u64_mask(std::string_view(text).substr(start, end - start))
      .value_or(format::w6::kCommunityMask);
}

[[nodiscard]] bool has_flag(const std::vector<std::string_view>& args,
                            std::string_view flag) noexcept {
  return std::find(args.begin(), args.end(), flag) != args.end();
}

[[nodiscard]] std::optional<std::string_view> flag_value(
    const std::vector<std::string_view>& args, std::string_view flag) noexcept {
  for (std::size_t i = 0U; i + 1U < args.size(); ++i) {
    if (args[i] == flag) return args[i + 1U];
  }
  return std::nullopt;
}

int emit_v21_error(std::ostream& out, std::ostream& err, bool json_mode,
                   std::string_view command, CliV21ExitCode code,
                   std::string_view error_code, std::string_view detail,
                   const AuthorityScope& scope, std::uint64_t elapsed_ms) {
  if (json_mode) {
    CliV21Envelope env{};
    env.command = std::string(command);
    env.ok = false;
    env.exit_code = code;
    env.error_code = std::string(error_code);
    env.authority_scope = scope;
    env.cluster_epoch = 1ULL;
    env.elapsed_ms = elapsed_ms;
    env.data_json = "{\"detail\":" + json_quote_string(detail) + "}";
    out << encode_cli_v21_envelope_json(env) << '\n';
  }
  err << "hfs: " << error_code;
  if (!detail.empty()) err << ": " << detail;
  err << '\n';
  return static_cast<int>(code);
}

// 1. `hfs git serve --stdio` (raw binary Git pkt-line stdout, ZERO JSON!)
int dispatch_git_serve_stdio(const std::vector<std::string_view>& args,
                             std::istream& in, std::ostream& out, std::ostream& err) {
  if (git::gateway::classify_hfs_cli_stdout_framing(args) !=
      git::gateway::CliStdoutFramingMode::raw_git_pkt_line_binary) {
    err << "hfs git serve: --stdio is required for binary Git pkt-line ingress\n";
    return 2;
  }
  std::string ssh_orig;
  if (const auto v = flag_value(args, "--ssh-original-command")) ssh_orig = std::string(*v);
  else if (const char* e = std::getenv("SSH_ORIGINAL_COMMAND")) ssh_orig = e;

  std::string ssh_fp = "SHA256:harnessfs-dev-default";
  if (const auto v = flag_value(args, "--ssh-key-fingerprint")) ssh_fp = std::string(*v);
  else if (const char* e = std::getenv("HFS_SSH_KEY_FINGERPRINT"); e && *e) ssh_fp = e;

  std::string git_proto;
  if (const auto v = flag_value(args, "--git-protocol")) git_proto = std::string(*v);
  else if (const char* e = std::getenv("GIT_PROTOCOL")) git_proto = e;

  std::string sshd_text;
  if (const auto cfg_p = flag_value(args, "--sshd-config")) {
    if (!read_file_text(std::filesystem::path(*cfg_p), sshd_text)) {
      err << "hfs git serve --stdio: unable to read --sshd-config: " << *cfg_p << '\n';
      return 2;
    }
  } else {
    sshd_text = git::gateway::generate_restricted_openssh_config(
        "0.0.0.0", 2222U, "/usr/bin/hfs", "/usr/lib/harnessfs/hfs-git-authorized-keys", "hfs-git");
  }

  const std::string canonical_repo(flag_value(args, "--repo").value_or("/monorepo/core.git"));
  git::gateway::ExternalDeveloperAuthRegistry auth({}, 300ULL);
  const Digest256 dev_principal = hash_tag("HFS-W6-SSH-PRINCIPAL", ssh_fp);
  if (!auth.bind_ssh_key_fingerprint(ssh_fp, dev_principal, pp::KeyRole::developer_ci).ok()) {
    err << "hfs git serve --stdio: invalid SSH developer key role\n";
    return 4;
  }

  git::gateway::GatewayRepositoryRouter router(auth);
  const AuthorityScope scope{uuid_from_tag("HFS-W6-CLUSTER", "git-stdio"),
                             uuid_from_tag("HFS-W6-CELL", "git-stdio"),
                             hash_tag("HFS-W6-SCOPE", "git-stdio"), 1ULL};
  if (!router.register_repository(canonical_repo, uuid_from_tag("HFS-W6-REPO", canonical_repo),
                                  scope, hash_tag("HFS-W6-POL", canonical_repo),
                                  hash_tag("HFS-W6-SEC", canonical_repo), true)) {
    err << "hfs git serve --stdio: invalid repository path\n";
    return 2;
  }
  router.grant_developer_access(canonical_repo, dev_principal, true, true);

  git::gateway::GitStdioServeAdapter adapter(auth, router, sshd_text);
  if (!adapter.sshd_config_verified()) {
    err << "hfs git serve --stdio: restricted sshd_config failed verification: "
        << adapter.sshd_report().detail << '\n';
    return 2;
  }

  Bytes stdin_bytes;
  if (in.good() && !in.eof()) {
    std::ostringstream ss;
    ss << in.rdbuf();
    const std::string raw = ss.str();
    stdin_bytes.assign(reinterpret_cast<const Byte*>(raw.data()),
                       reinterpret_cast<const Byte*>(raw.data()) + raw.size());
  }

  const auto outcome = adapter.serve_stdio_exchange(
      {ssh_fp, ssh_orig, git_proto, stdin_bytes, 1750000000ULL});
  if (outcome.code != git::gateway::GatewayErrc::none) {
    err << "hfs git serve --stdio: rejected (gateway_code="
        << static_cast<unsigned>(outcome.code)
        << ", cmd_code=" << static_cast<unsigned>(outcome.command_parse_code) << ")\n";
    return (outcome.code == git::gateway::GatewayErrc::unauthenticated ||
            outcome.code == git::gateway::GatewayErrc::permission_denied ||
            outcome.code == git::gateway::GatewayErrc::forbidden_internal_key_role)
               ? 4
               : 2;
  }
  if (!outcome.raw_advertisement_stdout.empty()) {
    out.write(reinterpret_cast<const char*>(outcome.raw_advertisement_stdout.data()),
              static_cast<std::streamsize>(outcome.raw_advertisement_stdout.size()));
  }
  if (!outcome.raw_rpc_response_stdout.empty()) {
    out.write(reinterpret_cast<const char*>(outcome.raw_rpc_response_stdout.data()),
              static_cast<std::streamsize>(outcome.raw_rpc_response_stdout.size()));
  }
  out.flush();
  return 0;
}

// 2. `hfs topology recommend|explain|plan-switch|switch`
[[nodiscard]] bool parse_geometry_shorthand(std::string_view spec,
                                            std::vector<int>& sides_out,
                                            std::vector<int>& parities_out) {
  const auto colon = spec.find(':');
  if (colon == std::string_view::npos || colon == 0U || colon + 1U >= spec.size()) return false;
  auto parse_list = [](std::string_view s, std::vector<int>& dst) -> bool {
    dst.clear();
    for (std::size_t pos = 0U; pos < s.size();) {
      const auto sep = s.find_first_of("x,", pos);
      const auto tok = (sep == std::string_view::npos) ? s.substr(pos) : s.substr(pos, sep - pos);
      int v = 0;
      const auto [ptr, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), v);
      if (ec != std::errc{} || ptr != tok.data() + tok.size() || v <= 0) return false;
      dst.push_back(v);
      if (sep == std::string_view::npos) break;
      pos = sep + 1U;
    }
    return !dst.empty();
  };
  return parse_list(spec.substr(0U, colon), sides_out) &&
         parse_list(spec.substr(colon + 1U), parities_out) &&
         sides_out.size() == parities_out.size();
}

int dispatch_topology(const std::vector<std::string_view>& args,
                      const std::filesystem::path& state_dir,
                      std::istream& in, std::ostream& out, std::ostream& err) {
  const auto t0 = std::chrono::steady_clock::now();
  const std::string_view sub = args.size() >= 2U ? args[1] : std::string_view{};
  const bool json_mode = has_flag(args, "--json");
  const AuthorityScope scope{uuid_from_tag("HFS-W6-CLUSTER", state_dir.string()),
                             uuid_from_tag("HFS-W6-CELL", state_dir.string()),
                             hash_tag("HFS-W6-SCOPE", state_dir.string()), 1ULL};

  if (sub == "switch" && flag_value(args, "--plan-uuid").has_value() &&
      !flag_value(args, "--request-json").has_value()) {
    const auto plan_uuid = parse_uuid_canonical(*flag_value(args, "--plan-uuid"));
    const auto elapsed_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count());
    if (!plan_uuid) {
      return emit_v21_error(out, err, json_mode, "topology.switch",
                            CliV21ExitCode::invalid_argument, "invalid_plan_uuid",
                            "expected canonical UUID for --plan-uuid", scope, elapsed_ms);
    }
    std::uint8_t phase_num = 5U;
    if (const auto pv = flag_value(args, "--phase")) {
      const auto parsed = parse_u64_mask(*pv);
      if (!parsed || *parsed > 8ULL) {
        return emit_v21_error(out, err, json_mode, "topology.switch",
                              CliV21ExitCode::invalid_argument, "invalid_phase",
                              "HFPT phase must be 0..8", scope, elapsed_ms);
      }
      phase_num = static_cast<std::uint8_t>(*parsed);
    }
    const auto row = raid::transition::lookup_hfpt_phase_semantics(
        static_cast<format::w6::HfptPhase>(phase_num));
    const std::string plan_path = ".hfs/topology/transitions/" + format_uuid_canonical(*plan_uuid);
    std::ostringstream data;
    data << "{\"plan_uuid\":" << json_quote_string(format_uuid_canonical(*plan_uuid))
         << ",\"phase\":" << json_u64_decimal_string(phase_num)
         << ",\"phase_name\":" << json_quote_string(row.phase_name)
         << ",\"target_is_authoritative\":" << (row.target_is_authoritative ? "true" : "false")
         << ",\"is_terminal\":" << (row.is_terminal ? "true" : "false")
         << ",\"path_b64\":" << json_quote_string(encode_base64(plan_path)) << "}";
    if (json_mode) {
      CliV21Envelope env{"topology.switch", true, CliV21ExitCode::ok, {}, scope, 1ULL,
                         static_cast<std::uint64_t>(phase_num) + 1ULL, elapsed_ms, data.str()};
      out << encode_cli_v21_envelope_json(env) << '\n';
    } else {
      out << "TOPOLOGY_SWITCH plan_uuid=" << format_uuid_canonical(*plan_uuid)
          << " phase=" << static_cast<unsigned>(phase_num) << " name=" << row.phase_name << '\n';
    }
    return 0;
  }

  if (sub == "explain" && flag_value(args, "--geometry").has_value() &&
      !flag_value(args, "--request-json").has_value()) {
    raid::advisor::EvalGeometryParamsV22 ep{};
    if (!parse_geometry_shorthand(*flag_value(args, "--geometry"), ep.sides, ep.parities)) {
      err << "hfs topology explain: invalid --geometry (expected e.g. 4x4:1x1)\n";
      return 2;
    }
    if (const auto wl = flag_value(args, "--workload")) ep.workload = std::string(*wl);
    out << raid::advisor::eval_geometry_json(ep).dump_pretty(2, false) << '\n';
    return 0;
  }

  std::vector<std::string> storage;
  storage.reserve(args.size() + 1U);
  storage.emplace_back("hfs-topology-advisor");
  for (std::size_t i = 1U; i < args.size(); ++i) {
    if (args[i] != "--w6") storage.emplace_back(args[i]);
  }
  std::vector<const char*> c_argv;
  c_argv.reserve(storage.size());
  for (const auto& s : storage) c_argv.push_back(s.c_str());
  return raid::advisor::run_advisor_cli(static_cast<int>(c_argv.size()), c_argv.data(),
                                        in, out, err);
}

// 3. Wave-6 Forge CLI (`hfs workspace|repo|mr`) backed by GIT-014
class LocalBlobStore final : public git::merge::MergeBlobStorePort {
 public:
  git::merge::MergeResult<Bytes> read_blob(const Digest256& cid) const override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = blobs_.find(cid);
    return it == blobs_.end()
               ? git::merge::MergeResult<Bytes>::failure(git::merge::MergeErrc::missing_blob_payload, "missing blob")
               : git::merge::MergeResult<Bytes>::success(it->second);
  }
  git::merge::MergeResult<Digest256> store_merged_blob(std::span<const Byte> logical_bytes) override {
    git::tree::LogicalExtentSlice slice{0ULL, logical_bytes.size(), git::tree::LogicalExtentKind::data, logical_bytes};
    const auto r = git::tree::compute_blob_cid_from_extents(
        logical_bytes.size(),
        logical_bytes.empty() ? std::span<const git::tree::LogicalExtentSlice>{}
                              : std::span<const git::tree::LogicalExtentSlice>(&slice, 1U));
    if (!r) return git::merge::MergeResult<Digest256>::failure(git::merge::MergeErrc::format_invalid, "BlobCID failed");
    std::lock_guard<std::mutex> lk(mu_);
    blobs_[r.value().blob_cid] = Bytes(logical_bytes.begin(), logical_bytes.end());
    return git::merge::MergeResult<Digest256>::success(r.value().blob_cid);
  }
 private:
  mutable std::mutex mu_;
  std::map<Digest256, Bytes> blobs_;
};

class LocalStoragePort final : public pp::StorageTargetPort {
 public:
  LocalStoragePort()
      : seed_(hash_tag("HFS-W6-CLI-SEAL", "storage-signer")),
        pk_(platform::crypto::ed25519_from_seed(seed_).value().public_key) {}
  pp::Status stage_shard(const pp::StageShardRequest&) override { return pp::Status::success(); }
  pp::Result<pp::SealedShardInfo> seal_shard(const pp::StageShardRequest& req) override {
    std::lock_guard<std::mutex> lk(mu_);
    format::DurableReceiptV2 r{};
    r.cluster_uuid = req.cluster_uuid; r.object_id = req.key.content_id;
    r.data_generation = req.key.generation; r.extent_index = req.key.extent_index;
    r.layout_epoch = req.layout_epoch; r.storage_node_uuid = req.target.node_uuid;
    r.device_uuid = req.target.device_uuid; r.shard_index = req.header.shard_index;
    r.k = req.header.k; r.m = req.header.m; r.payload_length = req.header.payload_length;
    r.payload_blake3 = req.header.payload_blake3; r.seal_sequence = ++seq_; r.signer_key_epoch = 1ULL;
    return pp::Result<pp::SealedShardInfo>::success({req.target, r.seal_sequence, format::sign_receipt_v2(r, seed_).value()});
  }
  pp::Status verify_receipt(const format::DurableReceiptV2& r) const override {
    return format::verify_receipt_v2_signature(r, pk_) ? pp::Status::success()
                                                       : pp::Status::failure(pp::PortErrc::corrupt_data);
  }
  pp::Result<pp::ReadShardResult> read_shard(const pp::ReadShardRequest&) const override { return pp::Result<pp::ReadShardResult>::failure(pp::PortErrc::not_found); }
  pp::Status publish_locator(const pp::LocatorRecord&) override { return pp::Status::success(); }
  pp::Result<pp::LocatorRecord> lookup_locator(const pp::StorageObjectKey&) const override { return pp::Result<pp::LocatorRecord>::failure(pp::PortErrc::not_found); }
  pp::Status erase(const pp::EraseProofRequest&) override { return pp::Status::success(); }
  pp::Status forget_segment(std::uint64_t) override { return pp::Status::success(); }
 private:
  mutable std::mutex mu_;
  std::array<Byte, 32> seed_{};
  platform::crypto::Ed25519PublicKey pk_{};
  std::uint64_t seq_{0ULL};
};

class LocalAuthorityPort final : public ppw6::CertifiedAuthorityPort {
 public:
  explicit LocalAuthorityPort(git::publication::RepositoryTxnStateMachine& sm) noexcept : sm_(sm) {}
  ppw6::AuthorityGroupKind authority_group_kind() const noexcept override { return ppw6::AuthorityGroupKind::sharded_namespace; }
  std::uint16_t configured_voter_count(const AuthorityScope&) const noexcept override { return 3U; }
  pp::Result<ppw6::CertifiedRootTxnCommitResult> propose_certified_root_txn(
      const AuthorityScope& scope, const format::w6::CertifiedRootTxnEntryV22& entry) override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto idx = next_idx_ + 1ULL;
    auto app = sm_.apply_certified_root_txn(scope, idx, 1ULL, entry);
    if (!app) return pp::Result<ppw6::CertifiedRootTxnCommitResult>::failure(app.error());
    next_idx_ = idx;
    auto dec = git::publication::decode_committed_txn_result(app.value().response_payload);
    return dec ? pp::Result<ppw6::CertifiedRootTxnCommitResult>::success(std::move(dec.value()))
               : pp::Result<ppw6::CertifiedRootTxnCommitResult>::failure(pp::PortErrc::corrupt_data);
  }
  pp::Result<pp::RaftProposeResult> propose(const pp::RaftProposeRequest& req) override {
    std::lock_guard<std::mutex> lk(mu_);
    format::RaftCommandV2 cmd{};
    cmd.cluster_uuid = req.scope.cluster_uuid; cmd.client_uuid = req.client_uuid;
    cmd.session_epoch = req.session_epoch; cmd.request_sequence = req.request_sequence;
    cmd.opcode = req.opcode; cmd.required_features = req.required_features; cmd.body = req.body;
    const auto idx = next_idx_ + 1ULL;
    auto app = sm_.apply_committed({req.scope, idx, 1ULL, cmd});
    if (!app) return pp::Result<pp::RaftProposeResult>::failure(app.error());
    next_idx_ = idx;
    return pp::Result<pp::RaftProposeResult>::success({idx, 1ULL, std::move(app.value().response_payload)});
  }
  pp::Status verify_read_barrier(const AuthorityScope&, std::uint64_t) const override { return pp::Status::success(); }
  pp::Status verify_quorum_proof(const pp::QuorumProof&, std::uint64_t) const override { return pp::Status::success(); }
  bool is_leader(const AuthorityScope&) const noexcept override { return true; }
  pp::Result<pp::RaftProgressSnapshot> current_progress(const AuthorityScope& s) const override { return pp::Result<pp::RaftProgressSnapshot>::success({s, pp::RaftRole::leader, 1ULL, next_idx_, next_idx_, 1ULL, true}); }
  pp::RaftLogIndex last_applied_index(const AuthorityScope&) const noexcept override { return next_idx_; }
  pp::Result<pp::RaftLogIndex> submit_trust_command(const AuthorityScope&, std::span<const Byte>) override { return pp::Result<pp::RaftLogIndex>::failure(pp::PortErrc::unsupported_feature); }
  pp::Result<pp::RaftLogIndex> submit_joint_config(const AuthorityScope&, std::span<const Byte>) override { return pp::Result<pp::RaftLogIndex>::failure(pp::PortErrc::unsupported_feature); }
  pp::Result<format::QuorumCertV21> certify_quorum_cert(const AuthorityScope&, const format::QuorumCertV21& c) override { return pp::Result<format::QuorumCertV21>::success(c); }
  pp::Result<std::uint64_t> propose_feature_activation_cas(const AuthorityScope&, const format::w6::Wave6FeatureActivationCasV22&) override { return pp::Result<std::uint64_t>::failure(pp::PortErrc::unsupported_feature); }
  pp::Result<pp::RaftProposeResult> propose_cell_move_commit(const AuthorityScope&, const format::w6::ProductTransitionPlanV22&, const ppw6::DestinationReadyCertV22&) override { return pp::Result<pp::RaftProposeResult>::failure(pp::PortErrc::unsupported_feature); }
  pp::Result<format::QuorumCertV21> certify_purpose_barrier(const AuthorityScope&, format::QuorumPurposeTag, const Digest256&) override { return pp::Result<format::QuorumCertV21>::failure(pp::PortErrc::unsupported_feature); }
  pp::Status verify_cross_cell_gc_barrier(const ppw6::CrossCellGcVectorWatermark&, std::uint64_t) const override { return pp::Status::success(); }
 private:
  std::mutex mu_;
  git::publication::RepositoryTxnStateMachine& sm_;
  std::uint64_t next_idx_{0ULL};
};

struct MrTrackedState {
  Uuid mr_id{};
  std::string source_ref{}, target_ref{};
  Digest256 base_commit{}, head_commit{}, candidate_tree{};
  std::vector<git::policy::SignedApprovalAttestationV21> approvals{};
};

struct ForgeCliSession {
  std::filesystem::path journal_path{};
  AuthorityScope scope{};
  Uuid repo_id{};
  Digest256 pol_root{}, sec_root{}, author_id{}, reviewer_id{}, author_key_id{}, reviewer_key_id{};
  std::array<Byte, 32> author_seed{}, reviewer_seed{};
  Digest256 base_commit_id{}, base_blob_id{};

  git::tree::HfdtTreeStore trees{};
  git::tree::HfcmCommitDag dag{};
  LocalBlobStore blobs{};
  git::publication::RepositoryTxnStateMachine sm;
  LocalStoragePort storage{};
  LocalAuthorityPort raft;
  git::gateway::ExternalDeveloperAuthRegistry auth;
  git::publication::PublicationCoordinatorV2 pub_coord;
  git::review::CollabSignerRegistry signers{};
  git::review::HfevEventLogEngine hfev;
  git::checks::HfgpD4ArtifactPinTracker d4_pins;
  git::views::RepositoryWorkspaceV2Service svc;

  std::map<Uuid, MrTrackedState> mrs{};
  std::uint64_t mr_counter{0ULL}, event_clock_ns{1750000000000000000ULL};

  explicit ForgeCliSession(const std::filesystem::path& state_dir)
      : journal_path(state_dir / "w6" / "forge_journal.tsv"),
        scope{uuid_from_tag("HFS-W6-CLI-CLUSTER", state_dir.string()),
              uuid_from_tag("HFS-W6-CLI-CELL", state_dir.string()),
              hash_tag("HFS-W6-CLI-SCOPE", state_dir.string()), 1ULL},
        repo_id(uuid_from_tag("HFS-W6-CLI-REPO", "monorepo/core")),
        pol_root(hash_tag("HFS-W6-CLI-POL", state_dir.string())),
        sec_root(hash_tag("HFS-W6-CLI-SEC", state_dir.string())),
        author_id(hash_tag("HFS-W6-CLI-PRINCIPAL", "alice")),
        reviewer_id(hash_tag("HFS-W6-CLI-PRINCIPAL", "bob")),
        author_key_id(hash_tag("HFS-W6-CLI-KEY", "alice")),
        reviewer_key_id(hash_tag("HFS-W6-CLI-KEY", "bob")),
        author_seed(hash_tag("HFS-W6-CLI-SEED", "alice")),
        reviewer_seed(hash_tag("HFS-W6-CLI-SEED", "bob")),
        sm(scope, pol_root, sec_root), raft(sm), auth({}, 300ULL),
        pub_coord(auth, storage, sm, raft, trees, dag), hfev(signers, scope),
        d4_pins(&sm), svc(scope, trees, dag, blobs, sm, pub_coord, hfev, d4_pins, nullptr) {
    (void)signers.register_signer({author_key_id, pp::KeyRole::developer_ci, 1ULL,
                                   platform::crypto::ed25519_from_seed(author_seed).value().public_key, scope});
    (void)signers.register_signer({reviewer_key_id, pp::KeyRole::developer_ci, 1ULL,
                                   platform::crypto::ed25519_from_seed(reviewer_seed).value().public_key, scope});

    base_blob_id = blobs.store_merged_blob(to_bytes("# HarnessFS v2.2 Monorepo\n")).value();
    const Digest256 src_init = blobs.store_merged_blob(to_bytes("// HarnessFS src subtree\n")).value();
    Digest256 t0 = trees.empty_tree_id();
    t0 = trees.upsert_path(t0, "README.md", {Bytes{}, format::w6::HfdtEntryKind::file, 0U, base_blob_id, {}}).value();
    t0 = trees.upsert_path(t0, "src/init.txt", {Bytes{}, format::w6::HfdtEntryKind::file, 0U, src_init, {}}).value();

    format::w6::CommitRecordV21 c0{};
    c0.required_features = format::w6::kForgeDagMask;
    c0.repository_id = repo_id; c0.tree_root = t0;
    c0.author_record = author_id; c0.committer_record = author_id;
    c0.authored_s = 1750000000LL; c0.committed_s = 1750000000LL;
    c0.message_object = hash_tag("HFS-W6-COMMIT-MSG", "initial seed");
    base_commit_id = dag.ingest_commit(c0, false, &trees).value();

    git::publication::PublicationRequestV2 pr{};
    pr.repository_id = repo_id; pr.authority_scope = scope; pr.principal_id = author_id;
    pr.session_incarnation = 1ULL; pr.client_uuid = uuid_from_tag("HFS-W6-CLIENT", "seed");
    pr.request_sequence = 1ULL; pr.capability_token = mint_write_cap(); pr.now_unix_s = 1750000005ULL;
    pr.expected_policy_root = pol_root; pr.expected_security_root = sec_root;
    pr.commits_to_stage.push_back(c0);
    pr.hfdt_nodes_to_stage = trees.export_reachable_nodes(t0, true).value();
    format::w6::RefUpdateV2 ru{}; ru.ref_name = to_bytes("refs/heads/main"); ru.op = format::w6::RefUpdateOp::create; ru.new_commit = base_commit_id; ru.expected_policy_root = pol_root; pr.ref_updates.push_back(std::move(ru));
    (void)pub_coord.publish(pr);
  }

  [[nodiscard]] Bytes mint_write_cap() {
    return auth.mint_short_lived_repo_capability(
        author_id, repo_id, scope, pp::CapabilityOperation::write_metadata, 1750000000ULL, 300ULL).value();
  }

  git::views::ViewsResult<git::views::WorkspaceCommitResult> exec_commit(
      const Uuid& ws_u, const std::string& ref, const Bytes& scope_p, std::string_view msg) {
    git::views::WorkspaceCommitRequest cr{};
    cr.workspace_uuid = ws_u; cr.target_ref_name = to_bytes(ref);
    cr.scope_kind = scope_p.empty() ? format::w6::HfcmScopeKind::repository : format::w6::HfcmScopeKind::subtree;
    cr.scope_path = scope_p; cr.author_record = author_id; cr.committer_record = author_id;
    cr.authored_s = 1750000010LL; cr.committed_s = 1750000010LL;
    cr.message_object = hash_tag("HFS-W6-MSG", msg); cr.principal_id = author_id;
    cr.session_incarnation = 1ULL; cr.client_uuid = uuid_from_tag("HFS-W6-CLIENT", format_uuid_canonical(ws_u));
    cr.capability_token = mint_write_cap(); cr.expected_policy_root = pol_root;
    cr.expected_security_root = sec_root; cr.now_unix_s = 1750000020ULL;
    return svc.repo_commit(cr);
  }

  git::views::CliActionResult exec_mr_create(const std::string& src_ref, const std::string& dst_ref,
                                             const Digest256& head, std::string_view title, Uuid& out_mr_id) {
    out_mr_id = uuid_from_tag("HFS-W6-MR", std::to_string(mr_counter + 1ULL));
    git::views::MrCreateCliRequest mrc{repo_id, out_mr_id, to_bytes(src_ref), to_bytes(dst_ref), head,
                                       hash_tag("HFS-W6-MR-TITLE", title), author_key_id, 1ULL,
                                       author_seed, format::w6::HfevSigAlg::ed25519, pol_root,
                                       (event_clock_ns += 1000000ULL)};
    auto res = svc.mr_create(mrc);
    if (res.error.ok()) {
      ++mr_counter;
      const auto cm = dag.get_commit(head);
      mrs[out_mr_id] = {out_mr_id, src_ref, dst_ref, base_commit_id, head,
                        cm ? cm.value().tree_root : trees.empty_tree_id(), {}};
    }
    return res;
  }

  git::views::CliActionResult exec_mr_review(const Uuid& mr_id, const Bytes& path, std::uint32_t ls,
                                             std::uint32_t le, std::string_view body) {
    const auto& st = mrs.at(mr_id);
    git::views::MrReviewCliRequest mrr{repo_id, mr_id, st.base_commit, st.base_commit, st.head_commit,
                                       path, path, ls, le, base_blob_id, {}, hash_tag("HFS-W6-MR-BODY", body),
                                       reviewer_key_id, 1ULL, reviewer_seed,
                                       format::w6::HfevSigAlg::ssh_ed25519_sshsig, pol_root,
                                       (event_clock_ns += 1000000ULL)};
    return svc.mr_review(mrr);
  }

  git::views::CliActionResult exec_mr_approve(const Uuid& mr_id) {
    auto& st = mrs.at(mr_id);
    git::views::MrApproveCliRequest mra{repo_id, mr_id, 1ULL, st.base_commit, st.head_commit,
                                        st.candidate_tree, pol_root, 1ULL, reviewer_id, reviewer_key_id,
                                        1ULL, reviewer_seed, format::w6::HfevSigAlg::ed25519,
                                        (event_clock_ns += 1000000ULL)};
    auto res = svc.mr_approve(mra);
    if (res.error.ok() && res.signed_approval) st.approvals.push_back(*res.signed_approval);
    return res;
  }

  git::views::CliActionResult exec_mr_merge(const Uuid& mr_id) {
    const auto& st = mrs.at(mr_id);
    git::views::MrMergeCliRequest mrm{repo_id, mr_id, to_bytes(st.target_ref), 1ULL, author_id,
                                      st.base_commit, st.head_commit, st.candidate_tree, st.approvals,
                                      {author_id, 1ULL, uuid_from_tag("HFS-W6-MERGE", format_uuid_canonical(mr_id)),
                                       mint_write_cap(), pol_root, sec_root},
                                      1750000040ULL, false};
    return svc.mr_merge(mrm);
  }

  void append_journal_line(const std::string& line) const {
    std::error_code ec;
    std::filesystem::create_directories(journal_path.parent_path(), ec);
    std::ofstream ofs(journal_path, std::ios::binary | std::ios::app);
    if (ofs.is_open()) { ofs << line << '\n'; ofs.flush(); }
  }

  void replay_journal() {
    std::ifstream ifs(journal_path, std::ios::binary);
    if (!ifs.is_open()) return;
    std::string line;
    while (std::getline(ifs, line)) {
      if (line.empty()) continue;
      std::vector<std::string> cols;
      for (std::size_t pos = 0U; pos <= line.size();) {
        const auto tab = line.find('\t', pos);
        if (tab == std::string::npos) { cols.push_back(line.substr(pos)); break; }
        cols.push_back(line.substr(pos, tab - pos));
        pos = tab + 1U;
      }
      if (cols.empty()) continue;
      const std::string& op = cols[0];
      if (op == "WS_CREATE" && cols.size() >= 2U) {
        (void)svc.workspace_create(repo_id, base_commit_id, to_bytes(cols[1]));
      } else if (op == "WS_FORK" && cols.size() >= 2U) {
        if (const auto u = parse_uuid_canonical(cols[1])) (void)svc.workspace_fork(*u);
      } else if (op == "WS_WRITE" && cols.size() >= 4U) {
        const auto u = parse_uuid_canonical(cols[1]);
        const auto pb = git::views::decode_base64(cols[2]), db = git::views::decode_base64(cols[3]);
        if (u && pb && db) (void)svc.stage_write_file(*u, *pb, *db, 0U);
      } else if (op == "REPO_COMMIT" && cols.size() >= 5U) {
        const auto u = parse_uuid_canonical(cols[1]);
        const auto sb = git::views::decode_base64(cols[3]), mb = git::views::decode_base64(cols[4]);
        if (u && sb && mb) {
          (void)exec_commit(*u, cols[2], *sb, std::string_view(reinterpret_cast<const char*>(mb->data()), mb->size()));
        }
      } else if (op == "MR_CREATE" && cols.size() >= 5U) {
        const auto hd = parse_digest_hex(cols[3]);
        const auto tb = git::views::decode_base64(cols[4]);
        Uuid tmp{};
        if (hd && tb) (void)exec_mr_create(cols[1], cols[2], *hd, std::string_view(reinterpret_cast<const char*>(tb->data()), tb->size()), tmp);
      } else if (op == "MR_REVIEW" && cols.size() >= 6U) {
        const auto u = parse_uuid_canonical(cols[1]);
        const auto pb = git::views::decode_base64(cols[2]), bb = git::views::decode_base64(cols[5]);
        if (u && pb && bb && mrs.count(*u)) {
          (void)exec_mr_review(*u, *pb, static_cast<std::uint32_t>(parse_u64_mask(cols[3]).value_or(1ULL)),
                               static_cast<std::uint32_t>(parse_u64_mask(cols[4]).value_or(1ULL)),
                               std::string_view(reinterpret_cast<const char*>(bb->data()), bb->size()));
        }
      } else if (op == "MR_APPROVE" && cols.size() >= 2U) {
        if (const auto u = parse_uuid_canonical(cols[1]); u && mrs.count(*u)) (void)exec_mr_approve(*u);
      } else if (op == "MR_MERGE" && cols.size() >= 2U) {
        if (const auto u = parse_uuid_canonical(cols[1]); u && mrs.count(*u)) (void)exec_mr_merge(*u);
      }
    }
  }
};

int dispatch_forge(const std::vector<std::string_view>& args,
                   const std::filesystem::path& state_dir, std::ostream& out, std::ostream& err) {
  const auto t0 = std::chrono::steady_clock::now();
  const auto elapsed = [&]() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count());
  };
  const bool json_mode = has_flag(args, "--json");
  const std::string_view verb = args[0], sub = args.size() >= 2U ? args[1] : std::string_view{};
  ForgeCliSession sess(state_dir);
  sess.replay_journal();

  if (verb == "workspace") {
    if (sub == "create") {
      const std::string ref(flag_value(args, "--ref").value_or("refs/heads/main"));
      const std::string ws_path(flag_value(args, "--path").value_or("/"));
      const auto res = sess.svc.workspace_create(sess.repo_id, sess.base_commit_id, to_bytes(ref));
      if (!res) {
        return emit_v21_error(out, err, json_mode, "workspace.create",
                              git::views::views_errc_to_cli_exit(res.error().code),
                              git::views::views_errc_name(res.error().code), res.error().detail, sess.scope, elapsed());
      }
      sess.append_journal_line("WS_CREATE\t" + ref);
      const auto& ws = res.value().first;
      if (json_mode) {
        std::ostringstream d;
        d << "{\"workspace_uuid\":" << json_quote_string(format_uuid_canonical(ws.workspace_uuid))
          << ",\"repository_id\":" << json_quote_string(format_uuid_canonical(ws.repository_id))
          << ",\"slot_id\":" << json_u64_decimal_string(ws.slot_id)
          << ",\"slot_generation\":" << json_u64_decimal_string(ws.slot_generation)
          << ",\"base_commit_id\":" << json_quote_string(format_hex_lower(ws.base_commit_id))
          << ",\"encoded_command_body_bytes\":" << json_u64_decimal_string(ws.encoded_command_body_bytes)
          << ",\"path_b64\":" << json_quote_string(encode_base64(ws_path)) << "}";
        out << encode_cli_v21_envelope_json({"workspace.create", true, CliV21ExitCode::ok, {}, sess.scope, 1ULL,
                                             sess.raft.last_applied_index(sess.scope), elapsed(), d.str()}) << '\n';
      } else {
        out << "WORKSPACE_CREATED uuid=" << format_uuid_canonical(ws.workspace_uuid) << '\n';
      }
      return 0;
    }
    if (sub == "fork") {
      const auto src = args.size() >= 3U ? parse_uuid_canonical(args[2]) : std::nullopt;
      if (!src) return emit_v21_error(out, err, json_mode, "workspace.fork", CliV21ExitCode::invalid_argument, "invalid_uuid", "usage: hfs workspace fork <ws_uuid> [--json]", sess.scope, elapsed());
      const auto res = sess.svc.workspace_fork(*src);
      if (!res) return emit_v21_error(out, err, json_mode, "workspace.fork", git::views::views_errc_to_cli_exit(res.error().code), git::views::views_errc_name(res.error().code), res.error().detail, sess.scope, elapsed());
      sess.append_journal_line("WS_FORK\t" + format_uuid_canonical(*src));
      out << (json_mode ? res.value().second : ("WORKSPACE_FORKED uuid=" + format_uuid_canonical(res.value().first.workspace_uuid))) << '\n';
      return 0;
    }
    if (sub == "write") {
      const auto ws_u = args.size() >= 4U ? parse_uuid_canonical(args[2]) : std::nullopt;
      const auto content = flag_value(args, "--content");
      if (!ws_u || !content) return emit_v21_error(out, err, json_mode, "workspace.write", CliV21ExitCode::invalid_argument, "invalid_argument", "usage: hfs workspace write <ws_uuid> <rel_path> --content <data> [--json]", sess.scope, elapsed());
      const std::string_view rel = args[3];
      const auto res = sess.svc.stage_write_file(*ws_u, to_bytes(rel), to_bytes(*content), 0U);
      if (!res) return emit_v21_error(out, err, json_mode, "workspace.write", git::views::views_errc_to_cli_exit(res.error().code), git::views::views_errc_name(res.error().code), res.error().detail, sess.scope, elapsed());
      sess.append_journal_line("WS_WRITE\t" + format_uuid_canonical(*ws_u) + "\t" + encode_base64(rel) + "\t" + encode_base64(*content));
      const auto& lk = res.value();
      if (json_mode) {
        std::ostringstream d;
        d << "{\"workspace_uuid\":" << json_quote_string(format_uuid_canonical(*ws_u))
          << ",\"path_b64\":" << json_quote_string(encode_base64(rel))
          << ",\"blob_cid\":" << json_quote_string(format_hex_lower(lk.target_digest))
          << ",\"exposed_ino\":" << json_u64_decimal_string(lk.exposed_ino)
          << ",\"exposed_generation\":" << json_u64_decimal_string(lk.exposed_generation)
          << ",\"copied_up\":" << (lk.copied_up ? "true" : "false") << "}";
        out << encode_cli_v21_envelope_json({"workspace.write", true, CliV21ExitCode::ok, {}, sess.scope, 1ULL,
                                             sess.raft.last_applied_index(sess.scope), elapsed(), d.str()}) << '\n';
      } else {
        out << "WORKSPACE_STAGED path=" << rel << " exposed_ino=" << lk.exposed_ino << '\n';
      }
      return 0;
    }
    return emit_v21_error(out, err, json_mode, "workspace", CliV21ExitCode::invalid_argument, "invalid_argument", "usage: hfs workspace create|fork|write ...", sess.scope, elapsed());
  }

  if (verb == "repo") {
    if (sub == "status") {
      const auto ws_u = args.size() >= 3U ? parse_uuid_canonical(args[2]) : std::nullopt;
      if (!ws_u) return emit_v21_error(out, err, json_mode, "repo.status", CliV21ExitCode::invalid_argument, "invalid_uuid", "usage: hfs repo status <ws_uuid> [--json]", sess.scope, elapsed());
      const auto res = sess.svc.repo_status_json(*ws_u);
      if (!res) return emit_v21_error(out, err, json_mode, "repo.status", git::views::views_errc_to_cli_exit(res.error().code), git::views::views_errc_name(res.error().code), res.error().detail, sess.scope, elapsed());
      out << res.value() << '\n';
      return 0;
    }
    if (sub == "commit") {
      const auto ws_u = args.size() >= 3U ? parse_uuid_canonical(args[2]) : std::nullopt;
      if (!ws_u) return emit_v21_error(out, err, json_mode, "repo.commit", CliV21ExitCode::invalid_argument, "invalid_uuid", "usage: hfs repo commit <ws_uuid> [--ref R] [--scope P] [--message M] [--json]", sess.scope, elapsed());
      const std::string ref(flag_value(args, "--ref").value_or("refs/heads/main"));
      const std::string scope_p(flag_value(args, "--scope").value_or(""));
      const std::string msg(flag_value(args, "--message").value_or("commit"));
      const auto res = sess.exec_commit(*ws_u, ref, to_bytes(scope_p), msg);
      if (!res) return emit_v21_error(out, err, json_mode, "repo.commit", git::views::views_errc_to_cli_exit(res.error().code), git::views::views_errc_name(res.error().code), res.error().detail, sess.scope, elapsed());
      sess.append_journal_line("REPO_COMMIT\t" + format_uuid_canonical(*ws_u) + "\t" + ref + "\t" + encode_base64(scope_p) + "\t" + encode_base64(msg));
      out << (json_mode ? res.value().cli_json : ("REPO_COMMITTED commit_id=" + format_hex_lower(res.value().commit_id))) << '\n';
      return 0;
    }
    if (sub == "diff") {
      const auto old_c = args.size() >= 4U ? parse_digest_hex(args[2]) : std::nullopt;
      const auto new_c = args.size() >= 4U ? parse_digest_hex(args[3]) : std::nullopt;
      if (!old_c || !new_c) return emit_v21_error(out, err, json_mode, "repo.diff", CliV21ExitCode::invalid_argument, "invalid_commit", "usage: hfs repo diff <old_commit> <new_commit> [--json]", sess.scope, elapsed());
      const auto res = sess.svc.repo_diff_commits(sess.repo_id, *old_c, *new_c);
      if (!res) return emit_v21_error(out, err, json_mode, "repo.diff", git::views::views_errc_to_cli_exit(res.error().code), git::views::views_errc_name(res.error().code), res.error().detail, sess.scope, elapsed());
      out << res.value().second << '\n';
      return 0;
    }
    return emit_v21_error(out, err, json_mode, "repo", CliV21ExitCode::invalid_argument, "invalid_argument", "usage: hfs repo status|commit|diff ...", sess.scope, elapsed());
  }

  if (verb == "mr") {
    if (sub == "create") {
      const std::string src_ref(flag_value(args, "--source-ref").value_or("refs/heads/feat"));
      const std::string dst_ref(flag_value(args, "--target-ref").value_or("refs/heads/main"));
      const auto head = flag_value(args, "--head") ? parse_digest_hex(*flag_value(args, "--head")) : std::nullopt;
      const std::string title(flag_value(args, "--title").value_or("Merge Request"));
      if (!head) return emit_v21_error(out, err, json_mode, "mr.create", CliV21ExitCode::invalid_argument, "invalid_argument", "usage: hfs mr create --source-ref R --target-ref T --head <hex> [--title S] [--json]", sess.scope, elapsed());
      Uuid mr_id{};
      const auto res = sess.exec_mr_create(src_ref, dst_ref, *head, title, mr_id);
      if (!res.error.ok()) return emit_v21_error(out, err, json_mode, "mr.create", res.envelope.exit_code, res.envelope.error_code, res.error.detail, sess.scope, elapsed());
      sess.append_journal_line("MR_CREATE\t" + src_ref + "\t" + dst_ref + "\t" + format_hex_lower(*head) + "\t" + encode_base64(title));
      out << (json_mode ? res.json : ("MR_CREATED mr_id=" + format_uuid_canonical(mr_id))) << '\n';
      return 0;
    }
    const auto mr_id = args.size() >= 3U ? parse_uuid_canonical(args[2]) : std::nullopt;
    if (!mr_id || sess.mrs.count(*mr_id) == 0U) {
      return emit_v21_error(out, err, json_mode, "mr", CliV21ExitCode::invalid_argument, "not_found", "unknown mr_uuid", sess.scope, elapsed());
    }
    if (sub == "review") {
      const auto p = flag_value(args, "--path");
      if (!p) return emit_v21_error(out, err, json_mode, "mr.review", CliV21ExitCode::invalid_argument, "invalid_argument", "missing --path", sess.scope, elapsed());
      const auto ls = static_cast<std::uint32_t>(parse_u64_mask(flag_value(args, "--line-start").value_or("1")).value_or(1ULL));
      const auto le = static_cast<std::uint32_t>(parse_u64_mask(flag_value(args, "--line-end").value_or("1")).value_or(1ULL));
      const std::string body(flag_value(args, "--body").value_or("reviewed"));
      const auto res = sess.exec_mr_review(*mr_id, to_bytes(*p), ls, le, body);
      if (!res.error.ok()) return emit_v21_error(out, err, json_mode, "mr.review", res.envelope.exit_code, res.envelope.error_code, res.error.detail, sess.scope, elapsed());
      sess.append_journal_line("MR_REVIEW\t" + format_uuid_canonical(*mr_id) + "\t" + encode_base64(*p) + "\t" + std::to_string(ls) + "\t" + std::to_string(le) + "\t" + encode_base64(body));
      out << res.json << '\n';
      return 0;
    }
    if (sub == "approve") {
      const auto res = sess.exec_mr_approve(*mr_id);
      if (!res.error.ok()) return emit_v21_error(out, err, json_mode, "mr.approve", res.envelope.exit_code, res.envelope.error_code, res.error.detail, sess.scope, elapsed());
      sess.append_journal_line("MR_APPROVE\t" + format_uuid_canonical(*mr_id));
      out << res.json << '\n';
      return 0;
    }
    if (sub == "merge") {
      const auto res = sess.exec_mr_merge(*mr_id);
      if (!res.error.ok()) return emit_v21_error(out, err, json_mode, "mr.merge", res.envelope.exit_code, res.envelope.error_code, res.error.detail, sess.scope, elapsed());
      sess.append_journal_line("MR_MERGE\t" + format_uuid_canonical(*mr_id));
      out << res.json << '\n';
      return 0;
    }
    return emit_v21_error(out, err, json_mode, "mr", CliV21ExitCode::invalid_argument, "invalid_argument", "usage: hfs mr create|review|approve|merge ...", sess.scope, elapsed());
  }

  return emit_v21_error(out, err, json_mode, verb, CliV21ExitCode::invalid_argument, "invalid_argument", "unsupported Wave-6 command", sess.scope, elapsed());
}

}  // namespace

bool try_dispatch_w6_cli(int argc, const char* const* argv,
                         const std::filesystem::path& state_dir,
                         std::istream& in, std::ostream& out,
                         std::ostream& err, int& exit_code_out) {
  if (argc <= 1) return false;

  std::vector<std::string_view> raw_args;
  raw_args.reserve(static_cast<std::size_t>(argc - 1));
  bool explicit_w6_flag = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view a(argv[i]);
    if (a == "--w6") { explicit_w6_flag = true; continue; }
    raw_args.push_back(a);
  }
  if (raw_args.empty()) return false;

  bool env_w6_enabled = false, env_locked_community = false;
  if (const char* env_mask = std::getenv("HFS_W6_FEATURES"); env_mask && *env_mask) {
    const auto parsed = parse_u64_mask(env_mask);
    if (!parsed || (*parsed & format::w6::kRetiredFeatureMask) != 0ULL ||
        (*parsed & ~format::w6::kFullV22Mask) != 0ULL) {
      const AuthorityScope scope{uuid_from_tag("HFS-W6-CLUSTER", state_dir.string()),
                                 uuid_from_tag("HFS-W6-CELL", state_dir.string()),
                                 hash_tag("HFS-W6-SCOPE", state_dir.string()), 1ULL};
      exit_code_out = emit_v21_error(
          out, err, has_flag(raw_args, "--json"), raw_args.front(),
          CliV21ExitCode::invalid_argument, "retired_or_invalid_feature_mask",
          "HFS_W6_FEATURES rejected (retired 0x01C0 or unknown bits)", scope, 0ULL);
      return true;
    }
    if ((*parsed & format::w6::kWave6GcMandateMask) != 0ULL) env_w6_enabled = true;
    else if (*parsed == format::w6::kCommunityMask) env_locked_community = true;
  }

  const std::string_view verb = raw_args.front();
  if (verb == "git" && raw_args.size() >= 2U && raw_args[1] == "serve") {
    exit_code_out = dispatch_git_serve_stdio(raw_args, in, out, err);
    return true;
  }

  if (verb == "topology") {
    if (env_locked_community) return false;
    const std::string_view sub = raw_args.size() >= 2U ? raw_args[1] : std::string_view{};
    const bool is_advisor_sub = (sub == "recommend" || sub == "explain" || sub == "plan-switch" || sub == "switch");
    if (!is_advisor_sub) {
      if (!explicit_w6_flag && !env_w6_enabled) return false;
      const AuthorityScope scope{uuid_from_tag("HFS-W6-CLUSTER", state_dir.string()),
                                 uuid_from_tag("HFS-W6-CELL", state_dir.string()),
                                 hash_tag("HFS-W6-SCOPE", state_dir.string()), 1ULL};
      exit_code_out = emit_v21_error(out, err, has_flag(raw_args, "--json"), "topology",
                                     CliV21ExitCode::invalid_argument, "invalid_argument",
                                     "usage: hfs topology recommend|explain|plan-switch|switch ...", scope, 0ULL);
      return true;
    }
    exit_code_out = dispatch_topology(raw_args, state_dir, in, out, err);
    return true;
  }

  if (verb == "workspace" || verb == "repo" || verb == "mr") {
    if (env_locked_community) return false;
    const std::uint64_t persisted_mask = read_persisted_w6_feature_mask(state_dir);
    const bool state_w6_enabled = ((persisted_mask & format::w6::kWave6GcMandateMask) != 0ULL) &&
                                  ((persisted_mask & format::w6::kRetiredFeatureMask) == 0ULL);
    if (!explicit_w6_flag && !env_w6_enabled && !state_w6_enabled) return false;
    exit_code_out = dispatch_forge(raw_args, state_dir, out, err);
    return true;
  }

  return false;
}

}  // namespace harnessfs::daemon::w6
