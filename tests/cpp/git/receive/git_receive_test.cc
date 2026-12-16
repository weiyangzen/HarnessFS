#include <harnessfs/git/receive/receive.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

extern char** environ;

namespace {

using namespace harnessfs;
using namespace harnessfs::git;
using harnessfs::format::Byte;
using harnessfs::format::Bytes;
using harnessfs::format::Uuid;
using harnessfs::format::w6::GitOidAlg;
using harnessfs::format::w6::GitOidV21;
using harnessfs::git::ingest::QuarantineAdmissionTracker;
using harnessfs::git::ingest::QuarantinedRepositoryCasStore;
using harnessfs::git::oid::format_git_oid_hex;
using harnessfs::git::oid::parse_git_oid_hex;
using harnessfs::git::policy::FrozenGroupMembershipSnapshot;
using harnessfs::git::policy::ProtectedBranchRuleV21;
using harnessfs::git::publication::PublicationCoordinatorV2;
using harnessfs::git::publication::RepositoryTxnStateMachine;
using harnessfs::git::receive::decode_receive_pack_status_response;
using harnessfs::git::receive::ProposedRefMutation;
using harnessfs::git::receive::ReceivePackContext;
using harnessfs::git::receive::ReceivePackErrc;
using harnessfs::git::receive::ReceivePackService;
using harnessfs::git::receive::ReceivePolicyRegistry;
using harnessfs::git::receive::RefValidationErrc;
using harnessfs::git::receive::validate_post_txn_ref_hierarchy;
using harnessfs::git::receive::validate_receive_ref_name;
using harnessfs::platform::crypto::Digest256;
using harnessfs::platform::ports::AuthorityScope;
using harnessfs::platform::ports::CapabilityAuthPort;
using harnessfs::platform::ports::CapabilityOperation;
using harnessfs::platform::ports::PortErrc;
using harnessfs::platform::ports::Result;
using harnessfs::platform::ports::Status;
using harnessfs::platform::ports::StorageTargetPort;

void check_impl(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "GIT-007 TEST FAILURE at line " << line << ": " << expr << "\n";
    std::abort();
  }
}

#define HFS_CHECK(cond) check_impl(static_cast<bool>(cond), #cond, __LINE__)

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

Uuid make_uuid(Byte tag, std::uint64_t lo = 1ULL) {
  Uuid u{};
  u[0] = tag;
  for (std::size_t i = 0; i < 8; ++i) u[8 + i] = static_cast<Byte>((lo >> (i * 8U)) & 0xFFU);
  return u;
}

Digest256 make_digest(std::string_view label) {
  return platform::crypto::blake3_256(label);
}

AuthorityScope make_scope(Byte tag, std::uint64_t epoch = 1ULL) {
  return {make_uuid(tag, 10), make_uuid(tag, 20), make_digest("scope-" + std::to_string(tag)), epoch};
}

class LoopbackAuthPort final : public CapabilityAuthPort {
 public:
  Status register_key_role(const platform::ports::ScopedKeyDescriptor&) override { return Status::success(); }
  Status revoke_issuer(const Digest256&, std::uint64_t) override { return Status::success(); }
  Result<platform::ports::VerifiedCapabilityView> verify_capability(
      std::span<const Byte> token, std::uint64_t now_s, const AuthorityScope& expected_scope) override {
    if (token.empty() || token[0] != 0xA5U) {
      return Result<platform::ports::VerifiedCapabilityView>::failure(PortErrc::unauthenticated, "bad cap");
    }
    platform::ports::VerifiedCapabilityView v;
    v.verified = true;
    v.grant.scope = expected_scope;
    v.grant.operation = CapabilityOperation::write_metadata;
    v.grant.issued_at_s = now_s;
    v.grant.expires_at_s = now_s + 3600ULL;
    return Result<platform::ports::VerifiedCapabilityView>::success(v);
  }
  Status check_and_mark_replay(std::span<const Byte, 16>, std::uint64_t, std::uint64_t) override {
    return Status::success();
  }
  Result<format::DurableReceiptV2> sign_receipt_v2(const format::DurableReceiptV2& u) override {
    return Result<format::DurableReceiptV2>::success(u);
  }
  Status verify_receipt_v2(const format::DurableReceiptV2&) const override { return Status::success(); }
  Status verify_quorum_cert_v21(const platform::ports::QuorumCertVerifyInput&) const override {
    return Status::success();
  }
  Status authorize_fenced_action(const platform::ports::VerifiedCapabilityView& cap,
                                 CapabilityOperation required_op, std::uint64_t current_epoch) const override {
    if (!cap.verified || cap.grant.operation != required_op) {
      return Status::failure(PortErrc::permission_denied, "denied");
    }
    if (cap.grant.scope.authority_epoch != current_epoch) {
      return Status::failure(PortErrc::stale_epoch, "stale epoch");
    }
    return Status::success();
  }
  platform::ports::ReplayLedgerStats replay_stats() const noexcept override { return {}; }
};

class LoopbackStoragePort final : public StorageTargetPort {
 public:
  LoopbackStoragePort() {
    seed_.fill(0x5CU);
    pubkey_ = platform::crypto::ed25519_from_seed(seed_).value().public_key;
  }
  Status stage_shard(const platform::ports::StageShardRequest&) override { return Status::success(); }
  Result<platform::ports::SealedShardInfo> seal_shard(const platform::ports::StageShardRequest& req) override {
    std::lock_guard<std::mutex> lock(mu_);
    format::DurableReceiptV2 rcpt;
    rcpt.cluster_uuid = req.cluster_uuid;
    rcpt.object_id = req.key.content_id;
    rcpt.data_generation = req.key.generation;
    rcpt.extent_index = req.key.extent_index;
    rcpt.layout_epoch = req.layout_epoch;
    rcpt.storage_node_uuid = req.target.node_uuid;
    rcpt.device_uuid = req.target.device_uuid;
    rcpt.shard_index = req.header.shard_index;
    rcpt.k = req.header.k;
    rcpt.m = req.header.m;
    rcpt.payload_length = req.header.payload_length;
    rcpt.payload_blake3 = req.header.payload_blake3;
    rcpt.seal_sequence = ++seq_;
    rcpt.signer_key_epoch = 1ULL;
    auto sr = format::sign_receipt_v2(rcpt, seed_).value();
    return Result<platform::ports::SealedShardInfo>::success({req.target, rcpt.seal_sequence, sr});
  }
  Status verify_receipt(const format::DurableReceiptV2& r) const override {
    return format::verify_receipt_v2_signature(r, pubkey_)
               ? Status::success()
               : Status::failure(PortErrc::corrupt_data, "bad sig");
  }
  Result<platform::ports::ReadShardResult> read_shard(const platform::ports::ReadShardRequest&) const override {
    return Result<platform::ports::ReadShardResult>::failure(PortErrc::not_found);
  }
  Status publish_locator(const platform::ports::LocatorRecord&) override { return Status::success(); }
  Result<platform::ports::LocatorRecord> lookup_locator(const platform::ports::StorageObjectKey&) const override {
    return Result<platform::ports::LocatorRecord>::failure(PortErrc::not_found);
  }
  Status erase(const platform::ports::EraseProofRequest&) override { return Status::success(); }
  Status forget_segment(std::uint64_t) override { return Status::success(); }

 private:
  mutable std::mutex mu_;
  std::array<Byte, 32> seed_{};
  platform::crypto::Ed25519PublicKey pubkey_{};
  std::uint64_t seq_{0};
};

class LoopbackCertifiedRaft final : public platform::ports::w6::CertifiedAuthorityPort {
 public:
  LoopbackCertifiedRaft(RepositoryTxnStateMachine& leader, RepositoryTxnStateMachine* follower = nullptr)
      : leader_(leader), follower_(follower) {}

  platform::ports::w6::AuthorityGroupKind authority_group_kind() const noexcept override {
    return platform::ports::w6::AuthorityGroupKind::sharded_namespace;
  }
  std::uint16_t configured_voter_count(const AuthorityScope&) const noexcept override { return 3U; }

  Result<platform::ports::w6::CertifiedRootTxnCommitResult> propose_certified_root_txn(
      const AuthorityScope& scope, const format::w6::CertifiedRootTxnEntryV22& entry) override {
    std::lock_guard<std::mutex> lock(mu_);
    auto cmd = PublicationCoordinatorV2::build_raft_0x0100_command(
                   scope.cluster_uuid, entry.header.client_uuid,
                   entry.bundle.session_incarnation, entry.header.request_sequence, entry);
    if (!cmd) {
      return Result<platform::ports::w6::CertifiedRootTxnCommitResult>::failure(
          PortErrc::invalid_argument, cmd.error().detail);
    }
    const auto idx = next_idx_ + 1ULL;
    auto applied = leader_.apply_certified_root_txn(scope, idx, 1ULL, entry);
    if (!applied) {
      return Result<platform::ports::w6::CertifiedRootTxnCommitResult>::failure(applied.error());
    }
    next_idx_ = idx;
    if (follower_ != nullptr) {
      platform::ports::MetadataApplyRequest areq{scope, idx, 1ULL, cmd.value()};
      auto fres = follower_->apply_committed(areq);
      HFS_CHECK(fres.has_value());
    }
    auto dec = git::publication::decode_committed_txn_result(applied.value().response_payload);
    HFS_CHECK(dec.has_value());
    return Result<platform::ports::w6::CertifiedRootTxnCommitResult>::success(std::move(dec.value()));
  }

  Result<platform::ports::RaftProposeResult> propose(const platform::ports::RaftProposeRequest& req) override {
    std::lock_guard<std::mutex> lock(mu_);
    format::RaftCommandV2 cmd;
    cmd.cluster_uuid = req.scope.cluster_uuid;
    cmd.client_uuid = req.client_uuid;
    cmd.session_epoch = req.session_epoch;
    cmd.request_sequence = req.request_sequence;
    cmd.opcode = req.opcode;
    cmd.required_features = req.required_features;
    cmd.body = req.body;
    const auto idx = next_idx_ + 1ULL;
    platform::ports::MetadataApplyRequest areq{req.scope, idx, 1ULL, cmd};
    auto applied = leader_.apply_committed(areq);
    if (!applied) return Result<platform::ports::RaftProposeResult>::failure(applied.error());
    next_idx_ = idx;
    if (follower_ != nullptr) {
      auto fres = follower_->apply_committed(areq);
      HFS_CHECK(fres.has_value());
    }
    return Result<platform::ports::RaftProposeResult>::success(
        {idx, 1ULL, std::move(applied.value().response_payload)});
  }

  Status verify_read_barrier(const AuthorityScope&, std::uint64_t) const override { return Status::success(); }
  Status verify_quorum_proof(const platform::ports::QuorumProof&, std::uint64_t) const override {
    return Status::success();
  }
  bool is_leader(const AuthorityScope&) const noexcept override { return true; }
  Result<platform::ports::RaftProgressSnapshot> current_progress(const AuthorityScope& s) const override {
    return Result<platform::ports::RaftProgressSnapshot>::success(
        {s, platform::ports::RaftRole::leader, 1ULL, next_idx_, next_idx_, 1ULL, true});
  }
  platform::ports::RaftLogIndex last_applied_index(const AuthorityScope&) const noexcept override {
    return next_idx_;
  }
  Result<platform::ports::RaftLogIndex> submit_trust_command(
      const AuthorityScope&, std::span<const Byte>) override {
    return Result<platform::ports::RaftLogIndex>::failure(PortErrc::unsupported_feature);
  }
  Result<platform::ports::RaftLogIndex> submit_joint_config(
      const AuthorityScope&, std::span<const Byte>) override {
    return Result<platform::ports::RaftLogIndex>::failure(PortErrc::unsupported_feature);
  }
  Result<format::QuorumCertV21> certify_quorum_cert(
      const AuthorityScope&, const format::QuorumCertV21& c) override {
    return Result<format::QuorumCertV21>::success(c);
  }
  Result<std::uint64_t> propose_feature_activation_cas(
      const AuthorityScope&, const format::w6::Wave6FeatureActivationCasV22&) override {
    return Result<std::uint64_t>::failure(PortErrc::unsupported_feature);
  }
  Result<platform::ports::RaftProposeResult> propose_cell_move_commit(
      const AuthorityScope&, const format::w6::ProductTransitionPlanV22&,
      const platform::ports::w6::DestinationReadyCertV22&) override {
    return Result<platform::ports::RaftProposeResult>::failure(PortErrc::unsupported_feature);
  }
  Result<format::QuorumCertV21> certify_purpose_barrier(
      const AuthorityScope&, format::QuorumPurposeTag, const Digest256&) override {
    return Result<format::QuorumCertV21>::failure(PortErrc::unsupported_feature);
  }
  Status verify_cross_cell_gc_barrier(
      const platform::ports::w6::CrossCellGcVectorWatermark&, std::uint64_t) const override {
    return Status::success();
  }

 private:
  std::mutex mu_;
  RepositoryTxnStateMachine& leader_;
  RepositoryTxnStateMachine* follower_{nullptr};
  std::uint64_t next_idx_{0};
};

struct SpawnOut {
  int exit_code{-1};
  Bytes stdout_bytes{};
};

SpawnOut run_git_bin(const std::vector<std::string>& args, std::span<const Byte> stdin_bytes = {}) {
  int in_p[2]{-1, -1};
  int out_p[2]{-1, -1};
  HFS_CHECK(::pipe(in_p) == 0 && ::pipe(out_p) == 0);
  posix_spawn_file_actions_t act;
  HFS_CHECK(::posix_spawn_file_actions_init(&act) == 0);
  HFS_CHECK(::posix_spawn_file_actions_adddup2(&act, in_p[0], STDIN_FILENO) == 0);
  HFS_CHECK(::posix_spawn_file_actions_adddup2(&act, out_p[1], STDOUT_FILENO) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addopen(&act, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&act, in_p[0]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&act, in_p[1]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&act, out_p[0]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&act, out_p[1]) == 0);

  std::vector<char*> argv_p;
  for (const auto& s : args) argv_p.push_back(const_cast<char*>(s.c_str()));
  argv_p.push_back(nullptr);
  pid_t pid = 0;
  HFS_CHECK(::posix_spawnp(&pid, "/usr/bin/git", &act, nullptr, argv_p.data(), environ) == 0);
  ::posix_spawn_file_actions_destroy(&act);
  ::close(in_p[0]);
  ::close(out_p[1]);

  std::size_t w = 0;
  while (w < stdin_bytes.size()) {
    const ssize_t n = ::write(in_p[1], stdin_bytes.data() + w, stdin_bytes.size() - w);
    HFS_CHECK(n > 0);
    w += static_cast<std::size_t>(n);
  }
  ::close(in_p[1]);

  Bytes out;
  std::array<Byte, 4096> buf{};
  for (;;) {
    const ssize_t r = ::read(out_p[0], buf.data(), buf.size());
    if (r <= 0) break;
    out.insert(out.end(), buf.data(), buf.data() + static_cast<std::size_t>(r));
  }
  ::close(out_p[0]);
  int st = 0;
  pid_t wr = -1;
  do {
    wr = ::waitpid(pid, &st, 0);
  } while (wr < 0 && errno == EINTR);
  HFS_CHECK(wr == pid);
  return {WIFEXITED(st) ? WEXITSTATUS(st) : -1, std::move(out)};
}

std::string trim_str(const Bytes& b) {
  std::string s(reinterpret_cast<const char*>(b.data()), b.size());
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
  return s;
}

void append_pkt(Bytes& dst, std::string_view line) {
  static constexpr char kHex[] = "0123456789abcdef";
  const std::size_t n = 4U + line.size();
  dst.push_back(static_cast<Byte>(kHex[(n >> 12U) & 0x0FU]));
  dst.push_back(static_cast<Byte>(kHex[(n >> 8U) & 0x0FU]));
  dst.push_back(static_cast<Byte>(kHex[(n >> 4U) & 0x0FU]));
  dst.push_back(static_cast<Byte>(kHex[n & 0x0FU]));
  dst.insert(dst.end(), reinterpret_cast<const Byte*>(line.data()),
             reinterpret_cast<const Byte*>(line.data()) + line.size());
}

void append_flush(Bytes& dst) { dst.insert(dst.end(), {'0', '0', '0', '0'}); }

Bytes build_push_request(const std::vector<std::tuple<std::string, std::string, std::string>>& cmds,
                         std::string_view caps,
                         const std::vector<std::string>& push_opts,
                         std::span<const Byte> pack_bytes) {
  Bytes wire;
  for (std::size_t i = 0; i != cmds.size(); ++i) {
    const auto& [old_h, new_h, rname] = cmds[i];
    std::string ln = old_h + " " + new_h + " " + rname;
    if (i == 0U && !caps.empty()) {
      ln.push_back('\0');
      ln.append(caps);
    }
    ln.push_back('\n');
    append_pkt(wire, ln);
  }
  append_flush(wire);
  if (caps.find("push-options") != std::string_view::npos) {
    for (const auto& opt : push_opts) append_pkt(wire, opt + "\n");
    append_flush(wire);
  }
  wire.insert(wire.end(), pack_bytes.begin(), pack_bytes.end());
  return wire;
}

void write_file(const std::filesystem::path& p, std::string_view text) {
  std::filesystem::create_directories(p.parent_path());
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  HFS_CHECK(ofs.good());
  ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
}

void test_ref_format_and_hierarchy_conflicts() {
  HFS_CHECK(validate_receive_ref_name("refs/heads/main").code == RefValidationErrc::none);
  HFS_CHECK(validate_receive_ref_name("refs/tags/v2.1.0").code == RefValidationErrc::none);
  HFS_CHECK(validate_receive_ref_name("HEAD").code == RefValidationErrc::empty_or_too_long);
  HFS_CHECK(validate_receive_ref_name("refs/onelevel").code == RefValidationErrc::missing_refs_prefix);
  HFS_CHECK(validate_receive_ref_name("refs/hfs-internal/state").code ==
            RefValidationErrc::reserved_internal_namespace);
  HFS_CHECK(validate_receive_ref_name("refs/heads/bad.lock").code == RefValidationErrc::dot_lock_component);
  HFS_CHECK(validate_receive_ref_name("refs/heads/bad.lock/sub").code == RefValidationErrc::dot_lock_component);
  HFS_CHECK(validate_receive_ref_name("refs/heads/.dot").code == RefValidationErrc::leading_dot_in_component);
  HFS_CHECK(validate_receive_ref_name("refs/heads/a..b").code == RefValidationErrc::double_dot_or_at_brace);
  HFS_CHECK(validate_receive_ref_name("refs/heads/a@{0}").code == RefValidationErrc::double_dot_or_at_brace);
  HFS_CHECK(validate_receive_ref_name("refs/heads/a//b").code ==
            RefValidationErrc::trailing_or_empty_slash_component);
  HFS_CHECK(validate_receive_ref_name("refs/heads/a~1").code ==
            RefValidationErrc::forbidden_control_or_glob_char);

  publication::LiveRefRecordV21 live_a{to_bytes("refs/heads/a"), make_digest("c1"), 1ULL, make_digest("p")};
  const std::array<publication::LiveRefRecordV21, 1> live{live_a};

  const std::array<ProposedRefMutation, 1> conflict_create{{{"refs/heads/a/b", false}}};
  HFS_CHECK(validate_post_txn_ref_hierarchy(live, conflict_create).code ==
            RefValidationErrc::file_directory_prefix_conflict);

  // Atomic delete refs/heads/a + create refs/heads/a/b succeeds!
  const std::array<ProposedRefMutation, 2> atomic_replace{
      {{"refs/heads/a", true}, {"refs/heads/a/b", false}}};
  HFS_CHECK(validate_post_txn_ref_hierarchy(live, atomic_replace).code == RefValidationErrc::none);
}

void test_g05_g06_atomic_push_protected_policy_aba_and_racing_cas(
    const std::filesystem::path& scratch) {
  const std::string kZero40(40U, '0');
  const auto git_dir = scratch / "push_src";
  std::filesystem::create_directories(git_dir);
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "init", "-q"}).exit_code == 0);
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "config", "user.name", "Alice"}).exit_code == 0);
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "config", "user.email", "alice@example.org"})
                .exit_code == 0);

  // Commit C1 with trusted .gitlab/CODEOWNERS owning src/* -> @alice
  write_file(git_dir / ".gitlab/CODEOWNERS", "/src/* @alice\n/.gitlab/CODEOWNERS @alice\n");
  write_file(git_dir / "src/core.cc", "int v = 1;\n");
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "add", "."}).exit_code == 0);
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "commit", "-q", "-m", "C1"}).exit_code == 0);
  const std::string c1_hex =
      trim_str(run_git_bin({"git", "-C", git_dir.string(), "rev-parse", "HEAD"}).stdout_bytes);
  const Bytes pack_c1 = run_git_bin(
      {"git", "-C", git_dir.string(), "pack-objects", "--stdout"},
      run_git_bin({"git", "-C", git_dir.string(), "rev-list", "--objects", "HEAD"}).stdout_bytes)
                            .stdout_bytes;

  // Commit C2 (fast-forward child of C1 editing src/core.cc) + annotated tag v1.0
  write_file(git_dir / "src/core.cc", "int v = 2;\n");
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "add", "."}).exit_code == 0);
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "commit", "-q", "-m", "C2"}).exit_code == 0);
  const std::string c2_hex =
      trim_str(run_git_bin({"git", "-C", git_dir.string(), "rev-parse", "HEAD"}).stdout_bytes);
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "tag", "-a", "v1.0", "-m", "Tag v1.0"}).exit_code == 0);
  const std::string tag_hex =
      trim_str(run_git_bin({"git", "-C", git_dir.string(), "rev-parse", "v1.0"}).stdout_bytes);
  const Bytes pack_c2_tag = run_git_bin(
      {"git", "-C", git_dir.string(), "pack-objects", "--stdout"},
      run_git_bin({"git", "-C", git_dir.string(), "rev-list", "--objects", "v1.0", "^" + c1_hex}).stdout_bytes)
                                .stdout_bytes;

  // Divergent non-fast-forward commit C_div (root orphan commit)
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "checkout", "--orphan", "div_branch", "-q"})
                .exit_code == 0);
  write_file(git_dir / "src/core.cc", "int divergent = 99;\n");
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "add", "."}).exit_code == 0);
  HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "commit", "-q", "-m", "Divergent"}).exit_code == 0);
  const std::string cdiv_hex =
      trim_str(run_git_bin({"git", "-C", git_dir.string(), "rev-parse", "HEAD"}).stdout_bytes);
  const Bytes pack_cdiv = run_git_bin(
      {"git", "-C", git_dir.string(), "pack-objects", "--stdout"},
      run_git_bin({"git", "-C", git_dir.string(), "rev-list", "--objects", cdiv_hex}).stdout_bytes)
                              .stdout_bytes;

  // Setup full GIT-004 + GIT-010 + GIT-002 + GIT-007 coordinator stack (leader + live follower!)
  const AuthorityScope scope = make_scope(0x10U);
  const Digest256 pol_root = make_digest("policy-root-v1");
  const Digest256 sec_root = make_digest("security-root-v1");
  const Uuid repo_id = make_uuid(0x20U, 1ULL);
  const Digest256 alice = make_digest("principal-alice");
  const Digest256 bob = make_digest("principal-bob");

  QuarantineAdmissionTracker qtracker;
  QuarantinedRepositoryCasStore cas_store;
  cas_store.grant_repository_access(alice, scope, repo_id, true, true);
  cas_store.grant_repository_access(bob, scope, repo_id, true, true);

  RepositoryTxnStateMachine leader_sm(scope, pol_root, sec_root);
  RepositoryTxnStateMachine follower_sm(scope, pol_root, sec_root);
  LoopbackAuthPort auth_port;
  LoopbackStoragePort storage_port;
  LoopbackCertifiedRaft raft_port(leader_sm, &follower_sm);
  PublicationCoordinatorV2 pub_coord(auth_port, storage_port, leader_sm, raft_port,
                                     cas_store.trees(), cas_store.commits());

  ReceivePolicyRegistry policy_reg;
  FrozenGroupMembershipSnapshot groups(1ULL);
  HFS_CHECK(groups.bind_user_handle("@alice", alice).code == policy::PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@bob", bob).code == policy::PolicyErrc::none);
  policy_reg.set_group_membership_snapshot(repo_id, groups);

  ProtectedBranchRuleV21 main_rule;
  main_rule.branch_pattern = to_bytes("refs/heads/main");
  main_rule.allow_direct_push = true;
  main_rule.allow_force_push = false;       // Force-push disallowed by default!
  main_rule.allow_branch_deletion = false;  // Deletion disallowed on protected main!
  main_rule.require_codeowners_approval = true;
  main_rule.prevent_author_self_approval = false;
  policy_reg.set_protected_branch_rule(repo_id, main_rule);

  const std::array<Digest256, 1> only_alice{alice};
  policy_reg.restrict_ref_push_to_principals(repo_id, "refs/heads/ops-only", only_alice);

  ReceivePackService svc(qtracker, cas_store, leader_sm, pub_coord, policy_reg);

  auto make_ctx = [&](const Digest256& principal, std::uint64_t seq) {
    ReceivePackContext ctx;
    ctx.repository_id = repo_id;
    ctx.authority_scope = scope;
    ctx.principal_id = principal;
    ctx.session_incarnation = 1ULL;
    ctx.client_uuid = make_uuid(0x77U, seq);
    ctx.next_request_sequence = seq;
    ctx.capability_token = Bytes{0xA5U, 0x01U};
    ctx.expected_policy_root = pol_root;
    ctx.expected_security_root = sec_root;
    return ctx;
  };

  // 1. Initial push creating refs/heads/main = C1 and refs/heads/aba = C1
  {
    const Bytes wire = build_push_request(
        {{kZero40, c1_hex, "refs/heads/main"}, {kZero40, c1_hex, "refs/heads/aba"}},
        "report-status side-band-64k atomic", {}, pack_c1);
    const auto out = svc.handle_receive_pack(make_ctx(alice, 1ULL), wire);
    HFS_CHECK(out.code == ReceivePackErrc::none && out.unpack_ok);
    const auto dec = decode_receive_pack_status_response(out.wire_response, true, false);
    HFS_CHECK(dec.has_value() && dec->unpack_line == "ok" && dec->ref_results.size() == 2U);
    HFS_CHECK(dec->ref_results[0].accepted && dec->ref_results[1].accepted);
    HFS_CHECK(leader_sm.compute_state_digest() == follower_sm.compute_state_digest());
  }

  // 2. G-06: Atomic multi-ref push with one unauthorized ref mutates 0 refs!
  {
    const auto refs_before = leader_sm.list_refs(repo_id);
    const Bytes wire = build_push_request(
        {{c1_hex, c2_hex, "refs/heads/main"},
         {kZero40, tag_hex, "refs/tags/v1.0"},
         {kZero40, c2_hex, "refs/heads/ops-only"}},
        "report-status-v2 side-band-64k atomic", {}, pack_c2_tag);
    // Bob is unauthorized for refs/heads/ops-only (and also lacks CODEOWNERS on main)
    const auto out = svc.handle_receive_pack(make_ctx(bob, 2ULL), wire);
    HFS_CHECK(out.code == ReceivePackErrc::atomic_batch_aborted);
    HFS_CHECK(leader_sm.list_refs(repo_id) == refs_before);

    // Even Alice pushing valid main + valid tag + forbidden refs/hfs-internal/x atomically mutates 0 refs!
    const Bytes wire2 = build_push_request(
        {{c1_hex, c2_hex, "refs/heads/main"},
         {kZero40, tag_hex, "refs/tags/v1.0"},
         {kZero40, c2_hex, "refs/hfs-internal/secret"}},
        "report-status-v2 side-band-64k atomic", {}, pack_c2_tag);
    const auto out2 = svc.handle_receive_pack(make_ctx(alice, 3ULL), wire2);
    HFS_CHECK(out2.code == ReceivePackErrc::atomic_batch_aborted);
    const auto dec2 = decode_receive_pack_status_response(out2.wire_response, true, true);
    HFS_CHECK(dec2.has_value() && dec2->ref_results.size() == 3U);
    HFS_CHECK(!dec2->ref_results[0].accepted && !dec2->ref_results[1].accepted &&
              !dec2->ref_results[2].accepted);
    HFS_CHECK(leader_sm.list_refs(repo_id) == refs_before);
  }

  // 3. Trusted-target CODEOWNERS refuses Bob's direct push to protected main,
  // while Alice (owner of /src/*) succeeds with atomic main + annotated tag v1.0!
  {
    const Bytes bob_main = build_push_request(
        {{c1_hex, c2_hex, "refs/heads/main"}}, "report-status side-band-64k", {}, {});
    const auto bob_out = svc.handle_receive_pack(make_ctx(bob, 4ULL), bob_main);
    HFS_CHECK(bob_out.code == ReceivePackErrc::all_refs_rejected);
    HFS_CHECK(!bob_out.ref_statuses[0].accepted);

    const Bytes alice_ok = build_push_request(
        {{c1_hex, c2_hex, "refs/heads/main"}, {kZero40, tag_hex, "refs/tags/v1.0"}},
        "report-status-v2 side-band-64k atomic", {}, {});
    const auto ok_out = svc.handle_receive_pack(make_ctx(alice, 5ULL), alice_ok);
    HFS_CHECK(ok_out.code == ReceivePackErrc::none);
    const auto dec = decode_receive_pack_status_response(ok_out.wire_response, true, true);
    HFS_CHECK(dec.has_value() && dec->ref_results[0].accepted && dec->ref_results[1].accepted);
  }

  // 4. Protected branch force-push AND branch deletion disallowed by default!
  {
    const Bytes force_wire = build_push_request(
        {{c2_hex, cdiv_hex, "refs/heads/main"}}, "report-status side-band-64k", {}, pack_cdiv);
    const auto fout = svc.handle_receive_pack(make_ctx(alice, 6ULL), force_wire);
    HFS_CHECK(fout.code == ReceivePackErrc::all_refs_rejected);
    HFS_CHECK(fout.ref_statuses[0].rejection_reason.find("non-fast-forward") != std::string::npos);

    const Bytes del_wire = build_push_request(
        {{c2_hex, kZero40, "refs/heads/main"}}, "report-status side-band-64k", {}, {});
    const auto dout = svc.handle_receive_pack(make_ctx(alice, 7ULL), del_wire);
    HFS_CHECK(dout.code == ReceivePackErrc::all_refs_rejected);
    HFS_CHECK(dout.ref_statuses[0].rejection_reason.find("deletion prohibited") != std::string::npos);
  }

  // 5. G-05: Strict ABA Detection via -o hfs-expected-gen=<u64> AND -o hfs-adv-nonce=<tok>
  {
    // Advertise refs/heads/aba at (C1, gen=1)
    const auto adv = svc.advertise_refs(make_ctx(alice, 8ULL));
    HFS_CHECK(adv.advertised_ref_generations.at("refs/heads/aba") == 1ULL);

    // Move refs/heads/aba: C1 (gen=1) -> C2 (gen=2) -> C1 (gen=3) (unprotected branch allows force-revert!)
    HFS_CHECK(svc.handle_receive_pack(
                     make_ctx(alice, 9ULL),
                     build_push_request({{c1_hex, c2_hex, "refs/heads/aba"}}, "report-status", {}, {}))
                  .code == ReceivePackErrc::none);
    HFS_CHECK(svc.handle_receive_pack(
                     make_ctx(alice, 10ULL),
                     build_push_request({{c2_hex, c1_hex, "refs/heads/aba"}}, "report-status", {}, {}))
                  .code == ReceivePackErrc::none);
    HFS_CHECK(leader_sm.get_ref(repo_id, to_bytes("refs/heads/aba"))->ref_generation == 3ULL);

    // Push C1 -> C2 with stale -o hfs-expected-gen=1 -> REJECTED despite old_oid == C1!
    const Bytes stale_gen_wire = build_push_request(
        {{c1_hex, c2_hex, "refs/heads/aba"}}, "report-status push-options atomic",
        {"hfs-expected-gen=1"}, {});
    const auto aba_res1 = svc.handle_receive_pack(make_ctx(alice, 11ULL), stale_gen_wire);
    HFS_CHECK(aba_res1.code == ReceivePackErrc::aba_generation_mismatch);
    HFS_CHECK(leader_sm.get_ref(repo_id, to_bytes("refs/heads/aba"))->ref_generation == 3ULL);

    // Push C1 -> C2 with stale -o hfs-adv-nonce from gen=1 -> REJECTED!
    const Bytes stale_nonce_wire = build_push_request(
        {{c1_hex, c2_hex, "refs/heads/aba"}}, "report-status push-options atomic",
        {"hfs-adv-nonce=" + adv.signed_adv_nonce}, {});
    const auto aba_res2 = svc.handle_receive_pack(make_ctx(alice, 12ULL), stale_nonce_wire);
    HFS_CHECK(aba_res2.code == ReceivePackErrc::aba_generation_mismatch);

    // Push C1 -> C2 with exact -o hfs-expected-gen=3 -> SUCCEEDS (gen=4)!
    const Bytes ok_gen_wire = build_push_request(
        {{c1_hex, c2_hex, "refs/heads/aba"}}, "report-status push-options atomic",
        {"hfs-expected-gen=3"}, {});
    const auto aba_ok = svc.handle_receive_pack(make_ctx(alice, 13ULL), ok_gen_wire);
    HFS_CHECK(aba_ok.code == ReceivePackErrc::none && aba_ok.ref_statuses[0].new_ref_generation == 4ULL);
  }

  // 6. G-05: Concurrent racing pushes on refs/heads/race -> single linearizable winner!
  {
    HFS_CHECK(svc.handle_receive_pack(
                     make_ctx(alice, 20ULL),
                     build_push_request({{kZero40, c1_hex, "refs/heads/race"}}, "report-status", {}, {}))
                  .code == ReceivePackErrc::none);

    // Pre-create 6 distinct child commits of C1 and ingest their objects so 6 racing
    // threads hit ReceivePackService Ref CAS concurrently under TSan!
    std::vector<std::string> candidate_hexes;
    for (int k = 0; k < 6; ++k) {
      HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "checkout", "-q", c1_hex}).exit_code == 0);
      write_file(git_dir / ("race_" + std::to_string(k) + ".txt"), " contender " + std::to_string(k) + "\n");
      HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "add", "."}).exit_code == 0);
      HFS_CHECK(run_git_bin({"git", "-C", git_dir.string(), "commit", "-q", "-m",
                             "race-" + std::to_string(k)})
                    .exit_code == 0);
      const std::string rk_hex =
          trim_str(run_git_bin({"git", "-C", git_dir.string(), "rev-parse", "HEAD"}).stdout_bytes);
      candidate_hexes.push_back(rk_hex);
      const Bytes pk = run_git_bin(
          {"git", "-C", git_dir.string(), "pack-objects", "--stdout", "--revs"},
          to_bytes(rk_hex + "\n^" + c1_hex + "\n"))
                           .stdout_bytes;
      HFS_CHECK(svc.handle_receive_pack(
                       make_ctx(alice, 30ULL + static_cast<std::uint64_t>(k)),
                       build_push_request(
                           {{kZero40, rk_hex, "refs/heads/staging-" + std::to_string(k)}},
                           "report-status", {}, pk))
                    .code == ReceivePackErrc::none);
    }

    std::atomic<int> winners{0};
    std::vector<std::thread> racers;
    for (int k = 0; k < 6; ++k) {
      racers.emplace_back([&, k]() {
        const Bytes race_wire = build_push_request(
            {{c1_hex, candidate_hexes[static_cast<std::size_t>(k)], "refs/heads/race"}},
            "report-status atomic", {}, {});
        const auto res = svc.handle_receive_pack(
            make_ctx(alice, 100ULL + static_cast<std::uint64_t>(k)), race_wire);
        if (res.code == ReceivePackErrc::none && res.ref_statuses[0].accepted) {
          winners.fetch_add(1, std::memory_order_relaxed);
        }
      });
    }
    for (auto& th : racers) th.join();
    HFS_CHECK(winners.load() == 1);
    HFS_CHECK(leader_sm.get_ref(repo_id, to_bytes("refs/heads/race"))->ref_generation == 2ULL);
    HFS_CHECK(leader_sm.compute_state_digest() == follower_sm.compute_state_digest());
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
      std::cerr << "git_receive_test: unknown argument '" << arg << "'\n";
      return 2;
    }
  }

  const auto scratch = std::filesystem::temp_directory_path() /
                       ("hfs_git007_test_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::remove_all(scratch);
  std::filesystem::create_directories(scratch);
  struct Cleanup {
    std::filesystem::path p;
    ~Cleanup() {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } guard{scratch};

  test_ref_format_and_hierarchy_conflicts();
  test_g05_g06_atomic_push_protected_policy_aba_and_racing_cas(scratch);

  if (verbose) {
    std::cout << "GIT-007 receive-pack atomic multi-ref push, ABA generation CAS & policy suite: ALL G-05/G-06 CHECKS PASSED\n";
  }
  return 0;
}
