#include <harnessfs/git/gateway/gateway.hpp>
#include <harnessfs/git/views/views.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::git;
using namespace harnessfs::git::views;
using harnessfs::format::Byte;
using harnessfs::format::Bytes;
using harnessfs::format::Uuid;
using harnessfs::platform::crypto::Digest256;
using harnessfs::platform::ports::AuthorityScope;
using harnessfs::platform::ports::CapabilityOperation;

#define HFS_CHECK(cond)                                                     \
  do {                                                                      \
    if (!(cond)) {                                                          \
      std::cerr << "GIT-014 CHECK FAILED at " << __FILE__ << ":" << __LINE__ \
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

Bytes to_bytes(std::string_view s) {
  return Bytes(reinterpret_cast<const Byte*>(s.data()),
               reinterpret_cast<const Byte*>(s.data()) + s.size());
}

std::string from_bytes(std::span<const Byte> b) {
  return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

AuthorityScope make_scope(std::uint64_t epoch = 17ULL) {
  AuthorityScope s;
  s.cluster_uuid = make_uuid(0x10U);
  s.cell_uuid = make_uuid(0x20U);
  s.authority_scope_id = make_digest("git014.views.scope.v21");
  s.authority_epoch = epoch;
  return s;
}

class InMemoryBlobStore final : public merge::MergeBlobStorePort {
 public:
  merge::MergeResult<Bytes> read_blob(const Digest256& cid) const override {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = blobs_.find(cid);
    if (it == blobs_.end()) {
      return merge::MergeResult<Bytes>::failure(
          merge::MergeErrc::missing_blob_payload, "missing blob");
    }
    return merge::MergeResult<Bytes>::success(it->second);
  }
  merge::MergeResult<Digest256> store_merged_blob(
      std::span<const Byte> logical_bytes) override {
    tree::LogicalExtentSlice slice{0ULL, logical_bytes.size(),
                                   tree::LogicalExtentKind::data,
                                   logical_bytes};
    const auto r = tree::compute_blob_cid_from_extents(
        logical_bytes.size(),
        logical_bytes.empty()
            ? std::span<const tree::LogicalExtentSlice>{}
            : std::span<const tree::LogicalExtentSlice>(&slice, 1U));
    if (!r) {
      return merge::MergeResult<Digest256>::failure(
          merge::MergeErrc::format_invalid, "BlobCID failed");
    }
    std::lock_guard<std::mutex> lock(mu_);
    blobs_[r.value().blob_cid] =
        Bytes(logical_bytes.begin(), logical_bytes.end());
    return merge::MergeResult<Digest256>::success(r.value().blob_cid);
  }
  std::optional<Bytes> find(const Digest256& cid) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = blobs_.find(cid);
    return it == blobs_.end() ? std::nullopt : std::optional<Bytes>(it->second);
  }

 private:
  mutable std::mutex mu_;
  std::map<Digest256, Bytes> blobs_;
};

class LoopbackStorage final : public platform::ports::StorageTargetPort {
 public:
  LoopbackStorage() {
    seed_.fill(0x73U);
    pk_ = platform::crypto::ed25519_from_seed(seed_).value().public_key;
  }
  platform::ports::Status stage_shard(
      const platform::ports::StageShardRequest&) override {
    return platform::ports::Status::success();
  }
  platform::ports::Result<platform::ports::SealedShardInfo> seal_shard(
      const platform::ports::StageShardRequest& req) override {
    std::lock_guard<std::mutex> lock(mu_);
    format::DurableReceiptV2 r;
    r.cluster_uuid = req.cluster_uuid;
    r.object_id = req.key.content_id;
    r.data_generation = req.key.generation;
    r.extent_index = req.key.extent_index;
    r.layout_epoch = req.layout_epoch;
    r.storage_node_uuid = req.target.node_uuid;
    r.device_uuid = req.target.device_uuid;
    r.shard_index = req.header.shard_index;
    r.k = req.header.k;
    r.m = req.header.m;
    r.payload_length = req.header.payload_length;
    r.payload_blake3 = req.header.payload_blake3;
    r.seal_sequence = ++seq_;
    r.signer_key_epoch = 1ULL;
    const auto sr = format::sign_receipt_v2(r, seed_).value();
    return platform::ports::Result<platform::ports::SealedShardInfo>::success(
        {req.target, r.seal_sequence, sr});
  }
  platform::ports::Status verify_receipt(
      const format::DurableReceiptV2& r) const override {
    return format::verify_receipt_v2_signature(r, pk_)
               ? platform::ports::Status::success()
               : platform::ports::Status::failure(
                     platform::ports::PortErrc::corrupt_data);
  }
  platform::ports::Result<platform::ports::ReadShardResult> read_shard(
      const platform::ports::ReadShardRequest&) const override {
    return platform::ports::Result<platform::ports::ReadShardResult>::failure(
        platform::ports::PortErrc::not_found);
  }
  platform::ports::Status publish_locator(
      const platform::ports::LocatorRecord&) override {
    return platform::ports::Status::success();
  }
  platform::ports::Result<platform::ports::LocatorRecord> lookup_locator(
      const platform::ports::StorageObjectKey&) const override {
    return platform::ports::Result<platform::ports::LocatorRecord>::failure(
        platform::ports::PortErrc::not_found);
  }
  platform::ports::Status erase(
      const platform::ports::EraseProofRequest&) override {
    return platform::ports::Status::success();
  }
  platform::ports::Status forget_segment(std::uint64_t) override {
    return platform::ports::Status::success();
  }

 private:
  mutable std::mutex mu_;
  std::array<Byte, 32> seed_{};
  platform::crypto::Ed25519PublicKey pk_{};
  std::uint64_t seq_{0ULL};
};

class LoopbackAuthority final
    : public platform::ports::w6::CertifiedAuthorityPort {
 public:
  explicit LoopbackAuthority(publication::RepositoryTxnStateMachine& sm) noexcept
      : sm_(sm) {}
  platform::ports::w6::AuthorityGroupKind authority_group_kind()
      const noexcept override {
    return platform::ports::w6::AuthorityGroupKind::sharded_namespace;
  }
  std::uint16_t configured_voter_count(const AuthorityScope&) const noexcept override {
    return 3U;
  }
  platform::ports::Result<platform::ports::w6::CertifiedRootTxnCommitResult>
  propose_certified_root_txn(
      const AuthorityScope& scope,
      const format::w6::CertifiedRootTxnEntryV22& entry) override {
    std::lock_guard<std::mutex> lock(mu_);
    const auto idx = next_idx_ + 1ULL;
    auto app = sm_.apply_certified_root_txn(scope, idx, 1ULL, entry);
    if (!app) {
      return platform::ports::Result<
          platform::ports::w6::CertifiedRootTxnCommitResult>::failure(app.error());
    }
    next_idx_ = idx;
    auto dec = publication::decode_committed_txn_result(app.value().response_payload);
    if (!dec) {
      return platform::ports::Result<
          platform::ports::w6::CertifiedRootTxnCommitResult>::failure(
          platform::ports::PortErrc::corrupt_data);
    }
    return platform::ports::Result<
        platform::ports::w6::CertifiedRootTxnCommitResult>::success(
        std::move(dec.value()));
  }
  platform::ports::Result<platform::ports::RaftProposeResult> propose(
      const platform::ports::RaftProposeRequest& req) override {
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
    auto app = sm_.apply_committed({req.scope, idx, 1ULL, cmd});
    if (!app) {
      return platform::ports::Result<platform::ports::RaftProposeResult>::failure(
          app.error());
    }
    next_idx_ = idx;
    return platform::ports::Result<platform::ports::RaftProposeResult>::success(
        {idx, 1ULL, std::move(app.value().response_payload)});
  }
  platform::ports::Status verify_read_barrier(const AuthorityScope&, std::uint64_t) const override { return platform::ports::Status::success(); }
  platform::ports::Status verify_quorum_proof(const platform::ports::QuorumProof&, std::uint64_t) const override { return platform::ports::Status::success(); }
  bool is_leader(const AuthorityScope&) const noexcept override { return true; }
  platform::ports::Result<platform::ports::RaftProgressSnapshot> current_progress(const AuthorityScope& s) const override { return platform::ports::Result<platform::ports::RaftProgressSnapshot>::success({s, platform::ports::RaftRole::leader, 1ULL, next_idx_, next_idx_, 1ULL, true}); }
  platform::ports::RaftLogIndex last_applied_index(const AuthorityScope&) const noexcept override { return next_idx_; }
  platform::ports::Result<platform::ports::RaftLogIndex> submit_trust_command(const AuthorityScope&, std::span<const Byte>) override { return platform::ports::Result<platform::ports::RaftLogIndex>::failure(platform::ports::PortErrc::unsupported_feature); }
  platform::ports::Result<platform::ports::RaftLogIndex> submit_joint_config(const AuthorityScope&, std::span<const Byte>) override { return platform::ports::Result<platform::ports::RaftLogIndex>::failure(platform::ports::PortErrc::unsupported_feature); }
  platform::ports::Result<format::QuorumCertV21> certify_quorum_cert(const AuthorityScope&, const format::QuorumCertV21& c) override { return platform::ports::Result<format::QuorumCertV21>::success(c); }
  platform::ports::Result<std::uint64_t> propose_feature_activation_cas(const AuthorityScope&, const format::w6::Wave6FeatureActivationCasV22&) override { return platform::ports::Result<std::uint64_t>::failure(platform::ports::PortErrc::unsupported_feature); }
  platform::ports::Result<platform::ports::RaftProposeResult> propose_cell_move_commit(const AuthorityScope&, const format::w6::ProductTransitionPlanV22&, const platform::ports::w6::DestinationReadyCertV22&) override { return platform::ports::Result<platform::ports::RaftProposeResult>::failure(platform::ports::PortErrc::unsupported_feature); }
  platform::ports::Result<format::QuorumCertV21> certify_purpose_barrier(const AuthorityScope&, format::QuorumPurposeTag, const Digest256&) override { return platform::ports::Result<format::QuorumCertV21>::failure(platform::ports::PortErrc::unsupported_feature); }
  platform::ports::Status verify_cross_cell_gc_barrier(const platform::ports::w6::CrossCellGcVectorWatermark&, std::uint64_t) const override { return platform::ports::Status::success(); }

 private:
  std::mutex mu_;
  publication::RepositoryTxnStateMachine& sm_;
  std::uint64_t next_idx_{0ULL};
};

void test_cli_v21_json_path_b64_and_u64_strings() {
  // Lossless base64 round-trip over non-UTF8 raw POSIX bytes
  const Bytes raw_non_utf8 = {Byte{'s'}, Byte{'r'}, Byte{'c'}, Byte{'/'},
                              Byte{0xFFU}, Byte{0xFEU}, Byte{0x80U}, Byte{'a'}};
  const std::string b64 = encode_base64(raw_non_utf8);
  const auto dec = decode_base64(b64);
  HFS_CHECK(dec.has_value() && *dec == raw_non_utf8);
  HFS_CHECK(!decode_base64("abc").has_value());

  // hfs.cli.v2.1 envelope encodes all u64 fields > 2^53 as decimal strings!
  CliV21Envelope env;
  env.command = "repo.commit";
  env.ok = true;
  env.exit_code = CliV21ExitCode::ok;
  env.authority_scope = make_scope(9007199254740993ULL);
  env.cluster_epoch = 18446744073709551615ULL;
  env.raft_index = 9007199254740999ULL;
  env.elapsed_ms = 42ULL;
  env.data_json = "{\"path_b64\":" + json_quote_string(b64) + "}";
  const std::string js = encode_cli_v21_envelope_json(env);

  HFS_CHECK(js.find("\"schema_version\":\"hfs.cli.v2.1\"") != std::string::npos);
  HFS_CHECK(js.find("\"authority_epoch\":\"9007199254740993\"") != std::string::npos);
  HFS_CHECK(js.find("\"cluster_epoch\":\"18446744073709551615\"") != std::string::npos);
  HFS_CHECK(js.find("\"raft_index\":\"9007199254740999\"") != std::string::npos);
  HFS_CHECK(js.find("\"elapsed_ms\":\"42\"") != std::string::npos);
  HFS_CHECK(js.find("\"path_b64\":\"" + b64 + "\"") != std::string::npos);

  // Verify GIT-008 framing exemption stays intact alongside GIT-014 CLI commands
  const std::array<std::string_view, 4> stdio_cmd = {"hfs", "git", "serve", "--stdio"};
  const std::array<std::string_view, 3> ws_cmd = {"hfs", "workspace", "create"};
  HFS_CHECK(gateway::classify_hfs_cli_stdout_framing(stdio_cmd) ==
            gateway::CliStdoutFramingMode::raw_git_pkt_line_binary);
  HFS_CHECK(gateway::classify_hfs_cli_stdout_framing(ws_cmd) ==
            gateway::CliStdoutFramingMode::cli_json_v21);
}

void test_openat2_nofollow_symlink_containment_and_git_rejection(
    const std::filesystem::path& scratch) {
  // Reject `.git`, `.hfs`, case/dot/space/8.3/ignorable-Unicode `.git` aliases, and traversal
  const std::vector<Bytes> forbidden_paths = {
      to_bytes(".git/config"),
      to_bytes("pkg/.GIT/HEAD"),
      to_bytes("pkg/.Git./index"),
      to_bytes("pkg/.git /hooks"),
      to_bytes("pkg/git~1/config"),
      to_bytes("pkg/gi~2/HEAD"),
      to_bytes("pkg/.hfs/repository"),
      to_bytes("../escape.txt"),
      to_bytes("a/../b.txt"),
      to_bytes("/abs/path.txt"),
      Bytes{Byte{'.'}, Byte{'g'}, Byte{0xE2U}, Byte{0x80U}, Byte{0x8CU},
            Byte{'i'}, Byte{'t'}, Byte{'/'}, Byte{'x'}},  // .g<U+200C>it/x
      Bytes{Byte{'.'}, Byte{0xEFU}, Byte{0xBBU}, Byte{0xBFU}, Byte{'g'},
            Byte{'i'}, Byte{'t'}},  // .<U+FEFF>git
  };
  for (const auto& bp : forbidden_paths) {
    HFS_CHECK(!split_and_validate_contained_path(bp).has_value());
  }
  HFS_CHECK(split_and_validate_contained_path(to_bytes("src/app/main.cc")).has_value());

  // Build an HFDT tree with regular file, exec script, and inert symlink -> /etc/passwd
  tree::HfdtTreeStore trees;
  InMemoryBlobStore blobs;
  const Digest256 b_main = blobs.store_merged_blob(to_bytes("int main(){return 0;}\n")).value();
  const Digest256 b_sh = blobs.store_merged_blob(to_bytes("#!/bin/sh\necho hi\n")).value();
  const Digest256 b_link = blobs.store_merged_blob(to_bytes("/etc/passwd")).value();

  Digest256 root = trees.empty_tree_id();
  root = trees.upsert_path(root, "src/main.cc", {Bytes{}, format::w6::HfdtEntryKind::file, 0U, b_main, {}}).value();
  root = trees.upsert_path(root, "bin/run.sh", {Bytes{}, format::w6::HfdtEntryKind::file, 1U, b_sh, {}}).value();
  root = trees.upsert_path(root, "links/etc_ptr", {Bytes{}, format::w6::HfdtEntryKind::symlink, 0U, b_link, {}}).value();

  const auto lookup = [&](const Digest256& cid) { return blobs.find(cid); };

  // 1) Clean contained export
  const auto clean_dest = scratch / "clean_export";
  std::filesystem::create_directories(clean_dest);
  const auto exp_ok = export_hfdt_tree_contained(trees, root, lookup, clean_dest);
  HFS_CHECK(exp_ok.has_value());
  HFS_CHECK(exp_ok.value().files_exported == 2U);
  HFS_CHECK(exp_ok.value().symlinks_exported == 1U);
  HFS_CHECK(std::filesystem::is_symlink(clean_dest / "links" / "etc_ptr"));
  HFS_CHECK(std::filesystem::read_symlink(clean_dest / "links" / "etc_ptr") == "/etc/passwd");

  // 2) Pre-existing directory symlink trap MUST fail closed with zero outside writes!
  const auto outside_dir = scratch / "outside_secret_dir";
  const auto trap_dest = scratch / "trap_export";
  std::filesystem::create_directories(outside_dir);
  std::filesystem::create_directories(trap_dest);
  std::filesystem::create_directory_symlink(outside_dir, trap_dest / "src");
  const auto trap_res = export_hfdt_tree_contained(trees, root, lookup, trap_dest);
  HFS_CHECK(!trap_res.has_value());
  HFS_CHECK(trap_res.error().code == ViewsErrc::symlink_traversal_escape);
  HFS_CHECK(!std::filesystem::exists(outside_dir / "main.cc"));

  // 3) Pre-existing file symlink trap MUST fail closed!
  const auto outside_file = outside_dir / "untouched.txt";
  {
    std::ofstream f(outside_file, std::ios::binary);
    f << "ORIGINAL_SECRET";
  }
  const auto ftrap_dest = scratch / "ftrap_export";
  std::filesystem::create_directories(ftrap_dest / "src");
  std::filesystem::create_symlink(outside_file, ftrap_dest / "src" / "main.cc");
  const auto ftrap_res = export_hfdt_tree_contained(trees, root, lookup, ftrap_dest);
  HFS_CHECK(!ftrap_res.has_value());
  HFS_CHECK(ftrap_res.error().code == ViewsErrc::symlink_traversal_escape);
  {
    std::ifstream in(outside_file, std::ios::binary);
    std::string content;
    in >> content;
    HFS_CHECK(content == "ORIGINAL_SECRET");
  }

  // 4) Symlinked root_dir MUST fail closed!
  const auto sym_root = scratch / "sym_root";
  std::filesystem::create_directory_symlink(outside_dir, sym_root);
  HFS_CHECK(export_hfdt_tree_contained(trees, root, lookup, sym_root).error().code ==
            ViewsErrc::symlink_traversal_escape);

  // 5) CI artifact collection treats leaf symlinks strictly as inert target bytes
  //    (NEVER reading /etc/passwd!) and rejects .git / alias injection fail-closed!
  const Uuid repo_id = make_uuid(0x31U);
  const Uuid job_id = make_uuid(0x32U);
  const auto col_ok = collect_ci_artifacts_contained(
      clean_dest, repo_id, job_id, 1U, 1700000100ULL, 1024U * 1024U, true);
  HFS_CHECK(col_ok.has_value());
  HFS_CHECK(col_ok.value().items.size() == 3U);
  bool saw_inert_symlink = false;
  for (const auto& item : col_ok.value().items) {
    if (from_bytes(item.relative_path) == "links/etc_ptr") {
      HFS_CHECK(item.entry_kind == format::w6::HfdtEntryKind::symlink);
      HFS_CHECK(item.executable == 0U);
      HFS_CHECK(from_bytes(item.raw_bytes) == "/etc/passwd");
      HFS_CHECK(item.blob_cid == b_link);
      saw_inert_symlink = true;
    }
  }
  HFS_CHECK(saw_inert_symlink);

  // Strict no-symlink collection rejects the symlink fail-closed
  const auto col_nosym = collect_ci_artifacts_contained(
      clean_dest, repo_id, job_id, 1U, 1700000100ULL, 1024U * 1024U, false);
  HFS_CHECK(!col_nosym.has_value() &&
            col_nosym.error().code == ViewsErrc::symlink_traversal_escape);

  // Inject `.git` and `git~1` inside artifact tree -> fail closed!
  const auto git_inj = scratch / "artifact_git_inj";
  std::filesystem::create_directories(git_inj / ".git");
  { std::ofstream f(git_inj / ".git" / "config"); f << "[core]\n"; }
  HFS_CHECK(collect_ci_artifacts_contained(git_inj, repo_id, job_id, 1U, 1700000100ULL)
                .error().code == ViewsErrc::git_dir_injection_rejected);

  const auto alias_inj = scratch / "artifact_alias_inj";
  std::filesystem::create_directories(alias_inj / "sub" / "git~1");
  { std::ofstream f(alias_inj / "sub" / "git~1" / "HEAD"); f << "ref: x\n"; }
  HFS_CHECK(collect_ci_artifacts_contained(alias_inj, repo_id, job_id, 1U, 1700000100ULL)
                .error().code == ViewsErrc::git_dir_injection_rejected);
}

void test_workspace_v2_orchestration_cli_and_virtual_views() {
  const AuthorityScope scope = make_scope(5ULL);
  const Uuid repo_id = make_uuid(0x41U);
  const Digest256 pol_root = make_digest("git014.policy.root");
  const Digest256 sec_root = make_digest("git014.security.root");
  const Digest256 alice = make_digest("git014.principal.alice");
  const Digest256 bob = make_digest("git014.principal.bob");

  std::array<Byte, 32> alice_seed{};
  alice_seed.fill(0xA1U);
  const auto alice_pk = platform::crypto::ed25519_from_seed(alice_seed).value().public_key;
  const Digest256 alice_key_id = make_digest("git014.key.alice");

  std::array<Byte, 32> bob_seed{};
  bob_seed.fill(0xB2U);
  const auto bob_pk = platform::crypto::ed25519_from_seed(bob_seed).value().public_key;
  const Digest256 bob_key_id = make_digest("git014.key.bob");

  tree::HfdtTreeStore trees;
  tree::HfcmCommitDag dag;
  InMemoryBlobStore blobs;
  publication::RepositoryTxnStateMachine sm(scope, pol_root, sec_root);
  LoopbackStorage storage;
  LoopbackAuthority raft(sm);
  gateway::ExternalDeveloperAuthRegistry auth;
  publication::PublicationCoordinatorV2 pub_coord(
      auth, storage, sm, raft, trees, dag);

  review::CollabSignerRegistry signers;
  HFS_CHECK(signers.register_signer({alice_key_id, platform::ports::KeyRole::developer_ci, 1ULL, alice_pk, scope}).code == review::ReviewErrc::none);
  HFS_CHECK(signers.register_signer({bob_key_id, platform::ports::KeyRole::developer_ci, 1ULL, bob_pk, scope}).code == review::ReviewErrc::none);
  review::HfevEventLogEngine hfev(signers, scope);
  checks::HfgpD4ArtifactPinTracker d4_pins(&sm);

  // Seed initial commit c0 on refs/heads/main with two subtrees (svc_a, svc_b)
  const Digest256 b_a = blobs.store_merged_blob(to_bytes("line1\nline2\nline3\n")).value();
  const Digest256 b_b = blobs.store_merged_blob(to_bytes("service B v1\n")).value();
  Digest256 t0 = trees.empty_tree_id();
  t0 = trees.upsert_path(t0, "svc_a/app.cc", {Bytes{}, format::w6::HfdtEntryKind::file, 0U, b_a, {}}).value();
  t0 = trees.upsert_path(t0, "svc_b/cfg.txt", {Bytes{}, format::w6::HfdtEntryKind::file, 0U, b_b, {}}).value();

  format::w6::CommitRecordV21 c0;
  c0.required_features = format::w6::kForgeDagMask;
  c0.repository_id = repo_id;
  c0.tree_root = t0;
  c0.author_record = alice;
  c0.committer_record = alice;
  c0.authored_s = 1700000000LL;
  c0.committed_s = 1700000000LL;
  c0.message_object = make_digest("commit0");
  const Digest256 c0_id = dag.ingest_commit(c0, false, &trees).value();

  const Bytes cap_write = auth.mint_short_lived_repo_capability(
      alice, repo_id, scope, CapabilityOperation::write_metadata,
      1700000000ULL, 180ULL).value();
  {
    publication::PublicationRequestV2 pr;
    pr.repository_id = repo_id;
    pr.authority_scope = scope;
    pr.principal_id = alice;
    pr.session_incarnation = 1ULL;
    pr.client_uuid = make_uuid(0x45U);
    pr.request_sequence = 1ULL;
    pr.capability_token = cap_write;
    pr.now_unix_s = 1700000010ULL;
    pr.expected_policy_root = pol_root;
    pr.expected_security_root = sec_root;
    pr.commits_to_stage.push_back(c0);
    pr.hfdt_nodes_to_stage = trees.export_reachable_nodes(t0, true).value();
    format::w6::RefUpdateV2 ru;
    ru.ref_name = to_bytes("refs/heads/main");
    ru.op = format::w6::RefUpdateOp::create;
    ru.new_commit = c0_id;
    ru.expected_policy_root = pol_root;
    pr.ref_updates.push_back(ru);
    HFS_CHECK(pub_coord.publish(pr).has_value());
  }

  RepositoryWorkspaceV2Service svc(scope, trees, dag, blobs, sm, pub_coord,
                                   hfev, d4_pins, nullptr);

  // 1) hfs workspace create & fork (01:20:42 inodes, <= 512 B cmd, 0 cold Raft writes)
  const auto ws1_res = svc.workspace_create(repo_id, c0_id, to_bytes("refs/heads/main"));
  HFS_CHECK(ws1_res.has_value());
  const auto& ws1 = ws1_res.value().first;
  HFS_CHECK(ws1.encoded_command_body_bytes <= kMaxWorkspaceCommandBodyBytes);
  HFS_CHECK(ws1_res.value().second.find("\"schema_version\":\"hfs.cli.v2.1\"") != std::string::npos);
  HFS_CHECK(svc.cold_lookup_raft_writes() == 0ULL);
  HFS_CHECK(svc.workspace_create_payload_bytes_copied() == 0ULL);

  const auto lk_cold = svc.lookup_workspace_path(ws1.workspace_uuid, to_bytes("svc_a/app.cc"));
  HFS_CHECK(lk_cold.has_value() && !lk_cold.value().copied_up);
  HFS_CHECK(is_overlay_exposed_ino(lk_cold.value().exposed_ino));
  HFS_CHECK(overlay_slot_from_ino(lk_cold.value().exposed_ino) == ws1.slot_id);

  // Ordinary readdir() omits `.hfs`!
  const auto root_ls = svc.readdir_workspace_dir(ws1.workspace_uuid, {});
  HFS_CHECK(root_ls.has_value() && root_ls.value().size() == 2U);
  for (const auto& name : root_ls.value()) {
    HFS_CHECK(from_bytes(name) != ".hfs");
  }

  // Mutation-only copy-up preserves exact exposed_ino & allocates canonical backing_ino!
  const auto lk_mut = svc.stage_write_file(
      ws1.workspace_uuid, to_bytes("svc_a/app.cc"),
      to_bytes("line1\nline2_edited\nline3\n"));
  HFS_CHECK(lk_mut.has_value() && lk_mut.value().copied_up);
  HFS_CHECK(lk_mut.value().exposed_ino == lk_cold.value().exposed_ino);
  HFS_CHECK(lk_mut.value().backing_ino.has_value() &&
            is_canonical_ino(*lk_mut.value().backing_ino));
  HFS_CHECK(lk_mut.value().exposed_generation >= lk_cold.value().exposed_generation);

  // Reject `.git` staging fail-closed
  HFS_CHECK(svc.stage_write_file(ws1.workspace_uuid, to_bytes(".git/HEAD"),
                                 to_bytes("ref: x\n"))
                .error().code == ViewsErrc::git_dir_injection_rejected);

  // Fork workspace -> isolated slot, zero collisions, inherits staged mutations!
  const auto ws2_res = svc.workspace_fork(ws1.workspace_uuid);
  HFS_CHECK(ws2_res.has_value());
  const auto& ws2 = ws2_res.value().first;
  HFS_CHECK(ws2.slot_id != ws1.slot_id);
  const auto lk_ws2 = svc.lookup_workspace_path(ws2.workspace_uuid, to_bytes("svc_a/app.cc"));
  HFS_CHECK(lk_ws2.has_value() && lk_ws2.value().exposed_ino != lk_mut.value().exposed_ino);
  HFS_CHECK(lk_ws2.value().target_digest == lk_mut.value().target_digest);

  // Drop ws2 & recycle slot -> verify monotonic cross-incarnation exposed_generation!
  const std::uint64_t prev_ws2_ino = lk_ws2.value().exposed_ino;
  const std::uint64_t prev_ws2_gen = lk_ws2.value().exposed_generation;
  const std::uint64_t prev_slot_gen = ws2.slot_generation;
  HFS_CHECK(svc.workspace_drop(ws2.workspace_uuid).ok());
  const auto ws3_res = svc.workspace_create(repo_id, c0_id, to_bytes("refs/heads/feat"));
  HFS_CHECK(ws3_res.has_value());
  HFS_CHECK(ws3_res.value().first.slot_id == ws2.slot_id);
  HFS_CHECK(ws3_res.value().first.slot_generation == prev_slot_gen + 1ULL);
  const auto lk_ws3 = svc.stage_write_file(
      ws3_res.value().first.workspace_uuid, to_bytes("svc_a/app.cc"),
      to_bytes("line1\nline2_ws3\nline3\n"));
  HFS_CHECK(lk_ws3.has_value() && lk_ws3.value().exposed_ino == prev_ws2_ino);
  HFS_CHECK(lk_ws3.value().exposed_generation > prev_ws2_gen);

  // 2) hfs repo status, commit (whole-repo on feature branch + subtree auto-rebase!), diff
  const auto st_json = svc.repo_status_json(ws1.workspace_uuid);
  HFS_CHECK(st_json.has_value());
  HFS_CHECK(st_json.value().find("\"command\":\"repo.status\"") != std::string::npos);
  HFS_CHECK(st_json.value().find(encode_base64("svc_a/app.cc")) != std::string::npos);

  WorkspaceCommitRequest cm1;
  cm1.workspace_uuid = ws1.workspace_uuid;
  cm1.target_ref_name = to_bytes("refs/heads/feat-a");
  cm1.author_record = alice;
  cm1.committer_record = alice;
  cm1.message_object = make_digest("feat-a commit");
  cm1.principal_id = alice;
  cm1.client_uuid = make_uuid(0x46U);
  cm1.capability_token = cap_write;
  cm1.expected_policy_root = pol_root;
  cm1.expected_security_root = sec_root;
  cm1.now_unix_s = 1700000020ULL;
  const auto c1_res = svc.repo_commit(cm1);
  HFS_CHECK(c1_res.has_value());
  HFS_CHECK(c1_res.value().cli_json.find("\"command\":\"repo.commit\"") != std::string::npos);

  // Merkle O(changed * log N) diff skips untouched `svc_b` subtree!
  const auto diff_res = svc.repo_diff_commits(repo_id, c0_id, c1_res.value().commit_id);
  HFS_CHECK(diff_res.has_value());
  HFS_CHECK(diff_res.value().first.changes.size() == 1U);
  HFS_CHECK(diff_res.value().first.skipped_identical_subtrees >= 1U);
  HFS_CHECK(diff_res.value().second.find(encode_base64("svc_a/app.cc")) != std::string::npos);

  // 3) hfs mr create / review / approve / merge (direct Merkle 3-way merge)
  const Uuid mr_id = make_uuid(0x55U);
  MrCreateCliRequest mrc;
  mrc.repository_id = repo_id;
  mrc.mr_id = mr_id;
  mrc.source_ref = to_bytes("refs/heads/feat-a");
  mrc.target_ref = to_bytes("refs/heads/main");
  mrc.head_commit_id = c1_res.value().commit_id;
  mrc.title_digest = make_digest("MR title");
  mrc.actor_key_id = alice_key_id;
  mrc.actor_ed25519_seed = alice_seed;
  mrc.policy_root = pol_root;
  const auto mrc_out = svc.mr_create(mrc);
  HFS_CHECK(mrc_out.error.ok() && mrc_out.envelope.exit_code == CliV21ExitCode::ok);

  MrReviewCliRequest mrr;
  mrr.repository_id = repo_id;
  mrr.mr_id = mr_id;
  mrr.base_commit_id = c0_id;
  mrr.start_commit_id = c0_id;
  mrr.head_commit_id = c1_res.value().commit_id;
  mrr.old_path = to_bytes("svc_a/app.cc");
  mrr.new_path = to_bytes("svc_a/app.cc");
  mrr.line_start = 2U;
  mrr.line_end = 2U;
  mrr.blob_id = lk_mut.value().target_digest;
  mrr.body_digest = make_digest("looks good");
  mrr.actor_key_id = bob_key_id;
  mrr.actor_ed25519_seed = bob_seed;
  mrr.sig_alg = format::w6::HfevSigAlg::ssh_ed25519_sshsig;
  mrr.policy_root = pol_root;
  mrr.issued_ns = 1700000030000000000ULL;
  const auto mrr_out = svc.mr_review(mrr);
  HFS_CHECK(mrr_out.error.ok() && mrr_out.review_anchor.has_value());
  HFS_CHECK(mrr_out.json.find(encode_base64("svc_a/app.cc")) != std::string::npos);

  MrApproveCliRequest mra;
  mra.repository_id = repo_id;
  mra.mr_id = mr_id;
  mra.mr_revision = 1ULL;
  mra.base_commit_id = c0_id;
  mra.head_commit_id = c1_res.value().commit_id;
  mra.candidate_tree_id = c1_res.value().tree_id;
  mra.policy_root = pol_root;
  mra.codeowners_epoch = 1ULL;
  mra.approver_principal_id = bob;
  mra.actor_key_id = bob_key_id;
  mra.actor_ed25519_seed = bob_seed;
  mra.policy_root = pol_root;
  mra.issued_ns = 1700000040000000000ULL;
  const auto mra_out = svc.mr_approve(mra);
  HFS_CHECK(mra_out.error.ok() && mra_out.signed_approval.has_value());

  MrMergeCliRequest mrm;
  mrm.repository_id = repo_id;
  mrm.mr_id = mr_id;
  mrm.target_ref = to_bytes("refs/heads/main");
  mrm.mr_author_principal_id = alice;
  mrm.mr_base_commit_id = c0_id;
  mrm.mr_head_commit_id = c1_res.value().commit_id;
  mrm.mr_candidate_tree_id = c1_res.value().tree_id;
  mrm.approvals = {*mra_out.signed_approval};
  mrm.creds = {alice, 1ULL, make_uuid(0x47U), cap_write, pol_root, sec_root};
  mrm.now_unix_s = 1700000050ULL;
  mrm.use_merge_train = false;
  const auto mrm_out = svc.mr_merge(mrm);
  HFS_CHECK(mrm_out.error.ok() && mrm_out.primary_digest.has_value());
  HFS_CHECK(mrm_out.json.find("\"mode\":\"direct_merkle_3way\"") != std::string::npos);

  // 4) Read-only `.hfs/repository/*` virtual views (bit 63 set, 0 writes, EROFS on write)
  const auto v_root = svc.read_virtual_repository_view(repo_id, ".hfs/repository");
  HFS_CHECK(v_root.has_value() && is_virtual_ino(v_root.value().virtual_ino));
  HFS_CHECK(v_root.value().children.size() == 5U);

  const auto v_ref = svc.read_virtual_repository_view(
      repo_id, ".hfs/repository/refs/refs/heads/main");
  HFS_CHECK(v_ref.has_value() && is_virtual_ino(v_ref.value().virtual_ino));
  HFS_CHECK(from_bytes(v_ref.value().payload)
                .find(format_hex_lower(*mrm_out.primary_digest)) != std::string::npos);

  const auto v_cm = svc.read_virtual_repository_view(
      repo_id, ".hfs/repository/commits/" + format_hex_lower(*mrm_out.primary_digest));
  HFS_CHECK(v_cm.has_value() && is_virtual_ino(v_cm.value().virtual_ino));

  const auto v_mr = svc.read_virtual_repository_view(
      repo_id, ".hfs/repository/merge-requests/" + format_uuid_canonical(mr_id));
  HFS_CHECK(v_mr.has_value() &&
            from_bytes(v_mr.value().payload).find("\"approval_count\":\"1\"") != std::string::npos);

  const auto v_art = svc.read_virtual_repository_view(
      repo_id, ".hfs/repository/artifacts/inventory.json");
  HFS_CHECK(v_art.has_value() && is_virtual_ino(v_art.value().virtual_ino));

  const auto ro_err = svc.write_virtual_repository_view(".hfs/repository/refs/refs/heads/main");
  HFS_CHECK(ro_err.code == ViewsErrc::read_only_virtual_view && ro_err.sys_errno == EROFS);
}

void test_hfpt_physical_transition_logical_identity_invariance() {
  const AuthorityScope scope = make_scope(12ULL);
  const Uuid repo_id = make_uuid(0x81U);
  const Uuid cell_a = scope.cell_uuid;
  const Uuid cell_b = make_uuid(0x82U);

  // Logical object with a data extent + punched sparse zero hole + tail data extent!
  const Bytes ext0 = to_bytes("HARNESSFS_PRODUCT_RAID_INVARIANT_HEAD_");
  const Bytes ext2 = to_bytes("_TAIL_PAYLOAD_V22");
  const std::uint64_t hole_len = 4096ULL;
  const std::uint64_t logical_len = ext0.size() + hole_len + ext2.size();

  auto make_extents = [&](const Bytes& e0, const Bytes& e2) {
    return std::vector<tree::LogicalExtentSlice>{
        {0ULL, e0.size(), tree::LogicalExtentKind::data, e0},
        {e0.size(), hole_len, tree::LogicalExtentKind::explicit_zero, {}},
        {e0.size() + hole_len, e2.size(), tree::LogicalExtentKind::data, e2},
    };
  };
  const auto base_slices = make_extents(ext0, ext2);
  const Digest256 expected_blob_cid =
      tree::compute_blob_cid_from_extents(logical_len, base_slices).value().blob_cid;

  Bytes full_logical(static_cast<std::size_t>(logical_len), Byte{0});
  std::copy(ext0.begin(), ext0.end(), full_logical.begin());
  std::copy(ext2.begin(), ext2.end(),
            full_logical.begin() + static_cast<std::ptrdiff_t>(ext0.size() + hole_len));
  const Digest256 hfpx_data_dig =
      format::w6::compute_hfpx_logical_content_digest(full_logical);

  format::VersionRecordV2 vr;
  vr.origin_cluster_uuid = scope.cluster_uuid;
  vr.ino = 4242ULL;
  vr.inode_gen = 3ULL;
  vr.data_gen = 1ULL;
  vr.manifest_root = make_digest("hfmb.logical.root.v2");
  vr.logical_bytes = logical_len;
  vr.content_digest = expected_blob_cid;
  vr.created_seq = 77ULL;
  vr.created_ns = 1700000000000000000ULL;
  vr.mode = 0100644U;

  format::w6::CommitRecordV21 ctmpl;
  ctmpl.required_features = format::w6::kForgeDagMask;
  ctmpl.repository_id = repo_id;
  ctmpl.author_record = make_digest("author");
  ctmpl.committer_record = make_digest("committer");
  ctmpl.authored_s = 1700000000LL;
  ctmpl.committed_s = 1700000000LL;
  ctmpl.message_object = make_digest("invariance-commit");

  auto make_geom = [](std::uint8_t d, std::array<std::uint8_t, format::w6::kMaxProductDimensions> bits,
                      std::array<std::uint8_t, format::w6::kMaxProductDimensions> par, std::uint32_t sb) {
    format::w6::ProductRaidGeometryV22 g;
    g.dimensions = d;
    g.axis_bits = bits;
    g.axis_parity = par;
    g.shard_bytes = sb;
    const auto m = format::w6::compute_product_geometry_metrics(g).value();
    g.data_positions = m.data_positions;
    g.total_positions = m.total_positions;
    return g;
  };

  auto build_encoding = [&](const format::w6::ProductRaidGeometryV22& g,
                            const Uuid& cell, std::uint64_t layout_epoch,
                            bool packed_hfpc, const Bytes& e0,
                            const Bytes& e2) -> PhysicalObjectEncodingV22 {
    PhysicalObjectEncodingV22 enc;
    enc.geometry = g;
    enc.logical_extents = {e0, e2};
    enc.extent_layout = {
        {0ULL, enc.logical_extents[0].size(), tree::LogicalExtentKind::data,
         enc.logical_extents[0]},
        {enc.logical_extents[0].size(), hole_len,
         tree::LogicalExtentKind::explicit_zero, {}},
        {enc.logical_extents[0].size() + hole_len, enc.logical_extents[1].size(),
         tree::LogicalExtentKind::data, enc.logical_extents[1]},
    };
    enc.hfpx_layout.required_features = format::w6::kProductOnlyMask;
    enc.hfpx_layout.cluster_uuid = scope.cluster_uuid;
    enc.hfpx_layout.authority_scope_id = scope.authority_scope_id;
    enc.hfpx_layout.cell_uuid = cell;
    enc.hfpx_layout.object_or_container_id = expected_blob_cid;
    enc.hfpx_layout.object_generation = 1ULL;
    enc.hfpx_layout.logical_bytes = logical_len;
    enc.hfpx_layout.authority_epoch = scope.authority_epoch;
    enc.hfpx_layout.allocation_gen = layout_epoch;
    enc.hfpx_layout.layout_epoch = layout_epoch;
    enc.hfpx_layout.placement_epoch = layout_epoch;
    enc.hfpx_layout.geometry_id = format::w6::compute_hfpr_geometry_id(g).value();
    enc.hfpx_layout.logical_content_digest = hfpx_data_dig;
    enc.hfpx_layout.shard_merkle_root =
        make_digest("shard.merkle.ep." + std::to_string(layout_epoch));
    enc.hfpx_layout.placement_root =
        make_digest("place.root.ep." + std::to_string(layout_epoch));
    enc.hfpx_layout.membership_root =
        make_digest("member.root.ep." + std::to_string(layout_epoch));
    if (packed_hfpc) {
      enc.hfpx_layout.container_kind =
          format::w6::HfpxContainerKind::packed_container_hfpc;
      format::w6::PackedContainerV22 pc;
      pc.container_id = make_digest("hfpc.container." + std::to_string(layout_epoch));
      pc.stripe_capacity_bytes =
          static_cast<std::uint64_t>(g.data_positions) * g.shard_bytes;
      pc.entries.push_back(
          {expected_blob_cid, 1ULL, 0ULL, logical_len, 0ULL, hfpx_data_dig});
      enc.hfpx_layout.packed_index_root =
          format::w6::compute_hfpx_packed_index_root(pc.entries,
                                                     pc.stripe_capacity_bytes)
              .value();
      enc.packed_container = std::move(pc);
    }
    enc.hfpx_layout_digest =
        format::w6::compute_hfpx_layout_digest(enc.hfpx_layout).value();
    return enc;
  };

  const auto g_1d_r5 = make_geom(1U, {2, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 0}, 65536U);
  const auto g_2d_r5 = make_geom(2U, {2, 2, 0, 0, 0, 0}, {1, 1, 0, 0, 0, 0}, 65536U);
  const auto g_2d_r6 = make_geom(2U, {2, 2, 0, 0, 0, 0}, {2, 2, 0, 0, 0, 0}, 65536U);

  const auto enc1 = build_encoding(g_1d_r5, cell_a, 1ULL, false, ext0, ext2);
  const auto enc2 = build_encoding(g_2d_r5, cell_a, 2ULL, false, ext0, ext2);
  const auto enc3 = build_encoding(g_2d_r6, cell_a, 3ULL, false, ext0, ext2);
  const auto enc4 = build_encoding(g_2d_r5, cell_a, 4ULL, true, ext0, ext2);
  const auto enc5 = build_encoding(g_2d_r5, cell_b, 5ULL, true, ext0, ext2);

  const std::array<format::w6::HfptPhase, 8> full_phases = {
      format::w6::HfptPhase::planned,
      format::w6::HfptPhase::pinned_and_fenced,
      format::w6::HfptPhase::copying,
      format::w6::HfptPhase::drain_and_replay,
      format::w6::HfptPhase::verified_final,
      format::w6::HfptPhase::committed,
      format::w6::HfptPhase::retiring,
      format::w6::HfptPhase::done,
  };

  auto make_plan = [&](format::w6::HfptOperation op,
                       const PhysicalObjectEncodingV22& src,
                       const PhysicalObjectEncodingV22& dst,
                       std::uint64_t dir_epoch) {
    format::w6::ProductTransitionPlanV22 p;
    p.required_features = (op == format::w6::HfptOperation::cell_move)
                              ? format::w6::kProductSwitchFederationMask
                              : format::w6::kProductSwitchMask;
    p.cluster_uuid = scope.cluster_uuid;
    p.authority_scope_id = scope.authority_scope_id;
    p.source_cell_uuid = src.hfpx_layout.cell_uuid;
    p.target_cell_uuid = dst.hfpx_layout.cell_uuid;
    p.plan_uuid = make_uuid(static_cast<Byte>(0x90U + dst.hfpx_layout.layout_epoch));
    p.operation = op;
    p.phase = format::w6::HfptPhase::planned;
    p.reservation_token = dst.hfpx_layout.layout_epoch;
    p.directory_epoch = dir_epoch;
    p.source_layout_epoch = src.hfpx_layout.layout_epoch;
    p.target_layout_epoch = dst.hfpx_layout.layout_epoch;
    p.base_seq_S0 = 100ULL;
    p.fenced_seq_S1 = 105ULL;
    p.revision = 1ULL;
    p.reserved_bytes = 65536ULL;
    p.source_geometry_id = src.hfpx_layout.geometry_id;
    p.target_geometry_id = dst.hfpx_layout.geometry_id;
    p.source_manifest_root = vr.manifest_root;
    p.target_manifest_root = vr.manifest_root;
    p.coverage_and_delta_root = make_digest("cov." + std::to_string(p.target_layout_epoch));
    p.target_placement_root = dst.hfpx_layout.placement_root;
    return p;
  };

  // 1) RESTRIPE 1D RAID-5 -> 2D Product RAID-5
  const auto r1 = verify_hfpt_logical_identity_invariance(
      repo_id, vr, ctmpl, to_bytes("data/weights.bin"), enc1, enc2,
      make_plan(format::w6::HfptOperation::restripe, enc1, enc2, 0ULL), full_phases);
  HFS_CHECK(r1.has_value() && r1.value().physical_layout_changed &&
            r1.value().all_four_logical_ids_invariant);

  // 2) APPEND_Q 2D Product RAID-5 -> 2D Product RAID-6
  const auto r2 = verify_hfpt_logical_identity_invariance(
      repo_id, vr, ctmpl, to_bytes("data/weights.bin"), enc2, enc3,
      make_plan(format::w6::HfptOperation::append_q, enc2, enc3, 0ULL), full_phases);
  HFS_CHECK(r2.has_value() && r2.value().after.commit_id == r1.value().before.commit_id);

  // 3) DROP_Q + HFPC packed container transition
  const auto r3 = verify_hfpt_logical_identity_invariance(
      repo_id, vr, ctmpl, to_bytes("data/weights.bin"), enc3, enc4,
      make_plan(format::w6::HfptOperation::drop_q, enc3, enc4, 0ULL), full_phases);
  HFS_CHECK(r3.has_value() && r3.value().after.tree_id == r1.value().before.tree_id);

  // 4) Cross-cell CELL_MOVE preserving immutable origin_cluster_uuid & all 4 logical IDs!
  const auto r4 = verify_hfpt_logical_identity_invariance(
      repo_id, vr, ctmpl, to_bytes("data/weights.bin"), enc4, enc5,
      make_plan(format::w6::HfptOperation::cell_move, enc4, enc5, 9ULL), full_phases);
  HFS_CHECK(r4.has_value() && r4.value().after.active_cell_uuid == cell_b);
  HFS_CHECK(r4.value().after.blob_cid == r1.value().before.blob_cid);
  HFS_CHECK(r4.value().after.version_id == r1.value().before.version_id);
  HFS_CHECK(r4.value().after.tree_id == r1.value().before.tree_id);
  HFS_CHECK(r4.value().after.commit_id == r1.value().before.commit_id);

  // Negative 1: Bitflip during restripe -> fail-closed logical_identity_mismatch!
  Bytes bad_ext2 = ext2;
  bad_ext2[0] ^= 0x01U;
  const auto enc_corrupt = build_encoding(g_2d_r5, cell_a, 2ULL, false, ext0, bad_ext2);
  HFS_CHECK(verify_hfpt_logical_identity_invariance(
                repo_id, vr, ctmpl, to_bytes("data/weights.bin"), enc1, enc_corrupt,
                make_plan(format::w6::HfptOperation::restripe, enc1, enc_corrupt, 0ULL),
                full_phases)
                .error().code == ViewsErrc::logical_identity_mismatch);

  // Negative 2: Illegal HFPT phase jump (planned -> committed) -> fail-closed!
  const std::array<format::w6::HfptPhase, 2> bad_phases = {
      format::w6::HfptPhase::planned, format::w6::HfptPhase::committed};
  HFS_CHECK(verify_hfpt_logical_identity_invariance(
                repo_id, vr, ctmpl, to_bytes("data/weights.bin"), enc1, enc2,
                make_plan(format::w6::HfptOperation::restripe, enc1, enc2, 0ULL),
                bad_phases)
                .error().code == ViewsErrc::physical_transition_invalid);
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      verbose = true;
    } else {
      std::cerr << "git_views_test: unknown argument '" << arg << "'\n";
      return 2;
    }
  }

  const auto scratch =
      std::filesystem::temp_directory_path() /
      ("hfs_git014_test_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::remove_all(scratch);
  std::filesystem::create_directories(scratch);
  struct Cleanup {
    std::filesystem::path p;
    ~Cleanup() {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } guard{scratch};

  test_cli_v21_json_path_b64_and_u64_strings();
  test_openat2_nofollow_symlink_containment_and_git_rejection(scratch);
  test_workspace_v2_orchestration_cli_and_virtual_views();
  test_hfpt_physical_transition_logical_identity_invariance();

  if (verbose) {
    std::cout
        << "GIT-014 RepositoryWorkspaceV2, symlink-contained views, hfs.cli.v2.1 "
           "DTOs & HFPT logical identity invariance suite: ALL CHECKS PASSED\n";
  }
  return 0;
}
