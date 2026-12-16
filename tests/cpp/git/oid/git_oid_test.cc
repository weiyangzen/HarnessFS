#include <harnessfs/git/oid/oid.hpp>
#include <harnessfs/git/tree/tree.hpp>

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

extern char** environ;

namespace {

using harnessfs::format::Byte;
using harnessfs::format::Bytes;
using harnessfs::format::w6::GitOidAlg;
using harnessfs::format::w6::GitOidV21;
using harnessfs::format::w6::HfdtEntryKind;
using harnessfs::git::oid::ExternalGitlinkOidMap;
using harnessfs::git::oid::GitCommitSpec;
using harnessfs::git::oid::GitEmptyDirExportPolicy;
using harnessfs::git::oid::GitIdentityLine;
using harnessfs::git::oid::GitObjectBindingTable;
using harnessfs::git::oid::GitObjectBindingV2;
using harnessfs::git::oid::GitObjectKind;
using harnessfs::git::oid::GitOidErrc;
using harnessfs::git::oid::GitSignatureFlavor;
using harnessfs::git::oid::GitTagSpec;
using harnessfs::git::oid::GitTreeProjectionOptions;
using harnessfs::git::oid::LazyOidWarmer;
using harnessfs::git::oid::OidWarmingStatus;
using harnessfs::git::oid::Sha1Digest;
using harnessfs::git::oid::SignedGitEnvelopeStore;
using harnessfs::git::tree::HfdtEntrySpec;
using harnessfs::git::tree::HfdtTreeStore;
using harnessfs::git::tree::LogicalExtentKind;
using harnessfs::git::tree::LogicalExtentSlice;
using harnessfs::platform::crypto::Digest256;

void require_true(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "GIT-003 TEST FAILURE at line " << line << ": " << expr
              << "\n";
    std::abort();
  }
}

#define HFS_CHECK(cond) require_true(static_cast<bool>(cond), #cond, __LINE__)

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()), reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

Bytes from_hex(std::string_view hex) {
  HFS_CHECK((hex.size() % 2U) == 0U);
  const auto nib = [](char c) -> Byte {
    if (c >= '0' && c <= '9') return static_cast<Byte>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<Byte>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<Byte>(10 + (c - 'A'));
    std::abort();
  };
  Bytes out(hex.size() / 2U);
  for (std::size_t i = 0; i != out.size(); ++i) {
    out[i] = static_cast<Byte>((nib(hex[i * 2U]) << 4U) | nib(hex[i * 2U + 1U]));
  }
  return out;
}

// Real 320-byte Google / CWI Amsterdam 2017 SHAttered PDF colliding prefixes
// (both 320-byte streams produce standard SHA-1 f92d74e3874587aaf443d1db961d4e26dde13e9c)
constexpr std::string_view kShattered1PrefixHex = "255044462d312e330a25e2e3cfd30a0a0a312030206f626a0a3c3c2f57696474"
    "682032203020522f4865696768742033203020522f547970652034203020522f"
    "537562747970652035203020522f46696c7465722036203020522f436f6c6f72"
    "53706163652037203020522f4c656e6774682038203020522f42697473506572"
    "436f6d706f6e656e7420383e3e0a73747265616d0affd8fffe00245348412d31"
    "20697320646561642121212121852fec092339759c39b1a1c63c4c97e1fffe01"
    "7346dc9166b67e118f029ab621b2560ff9ca67cca8c7f85ba84c79030c2b3de2"
    "18f86db3a90901d5df45c14f26fedfb3dc38e96ac22fe7bd728f0e45bce046d2"
    "3c570feb141398bb552ef5a0a82be331fea48037b8b5d71f0e332edf93ac3500"
    "eb4ddc0decc1a864790c782c76215660dd309791d06bd0af3f98cda4bc4629b1";

constexpr std::string_view kShattered2PrefixHex = "255044462d312e330a25e2e3cfd30a0a0a312030206f626a0a3c3c2f57696474"
    "682032203020522f4865696768742033203020522f547970652034203020522f"
    "537562747970652035203020522f46696c7465722036203020522f436f6c6f72"
    "53706163652037203020522f4c656e6774682038203020522f42697473506572"
    "436f6d706f6e656e7420383e3e0a73747265616d0affd8fffe00245348412d31"
    "20697320646561642121212121852fec092339759c39b1a1c63c4c97e1fffe01"
    "7f46dc93a6b67e013b029aaa1db2560b45ca67d688c7f84b8c4c791fe02b3df6"
    "14f86db1690901c56b45c1530afedfb76038e972722fe7ad728f0e4904e046c2"
    "30570fe9d41398abe12ef5bc942be33542a4802d98b5d70f2a332ec37fac3514"
    "e74ddc0f2cc1a874cd0c78305a21566461309789606bd0bf3f98cda8044629a1";

struct SpawnOutput {
  int exit_code{-1};
  std::string stdout_text{};
};

// Direct POSIX posix_spawnp helper (zero shell invocation)
SpawnOutput run_git_cli(const std::vector<std::string>& args, std::span<const Byte> stdin_bytes = {}) {
  int in_pipe[2]{-1, -1};
  int out_pipe[2]{-1, -1};
  HFS_CHECK(::pipe(in_pipe) == 0);
  HFS_CHECK(::pipe(out_pipe) == 0);

  posix_spawn_file_actions_t actions;
  HFS_CHECK(::posix_spawn_file_actions_init(&actions) == 0);
  HFS_CHECK(::posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO) == 0);
  HFS_CHECK(::posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&actions, in_pipe[0]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&actions, in_pipe[1]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&actions, out_pipe[0]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&actions, out_pipe[1]) == 0);

  std::vector<char*> argv_ptrs;
  argv_ptrs.reserve(args.size() + 1U);
  for (const auto& a : args) {
    argv_ptrs.push_back(const_cast<char*>(a.c_str()));
  }
  argv_ptrs.push_back(nullptr);

  pid_t pid = 0;
  HFS_CHECK(::posix_spawnp(&pid, "/usr/bin/git", &actions, nullptr, argv_ptrs.data(), environ) == 0);
  ::posix_spawn_file_actions_destroy(&actions);

  ::close(in_pipe[0]);
  ::close(out_pipe[1]);

  std::size_t written = 0;
  while (written < stdin_bytes.size()) {
    const ssize_t n = ::write(in_pipe[1], stdin_bytes.data() + written, stdin_bytes.size() - written);
    HFS_CHECK(n > 0);
    written += static_cast<std::size_t>(n);
  }
  ::close(in_pipe[1]);

  std::string captured;
  std::array<char, 4096> buf{};
  for (;;) {
    const ssize_t r = ::read(out_pipe[0], buf.data(), buf.size());
    if (r <= 0) break;
    captured.append(buf.data(), static_cast<std::size_t>(r));
  }
  ::close(out_pipe[0]);

  int status = 0;
  HFS_CHECK(::waitpid(pid, &status, 0) == pid);
  while (!captured.empty() && (captured.back() == '\n' || captured.back() == '\r')) {
    captured.pop_back();
  }
  return {WIFEXITED(status) ? WEXITSTATUS(status) : -1, std::move(captured)};
}

struct ScopedTempGitRepos {
  std::filesystem::path root;
  std::filesystem::path sha1_dir;
  std::filesystem::path sha256_dir;

  ScopedTempGitRepos() {
    std::string tmpl = "/tmp/hfs_git003_oracle_XXXXXX";
    char* created = ::mkdtemp(tmpl.data());
    HFS_CHECK(created != nullptr);
    root = created;
    sha1_dir = root / "repo_sha1";
    sha256_dir = root / "repo_sha256";
    HFS_CHECK(run_git_cli({"git", "init", "-q", "--object-format=sha1", sha1_dir.string()})
                  .exit_code == 0);
    HFS_CHECK(run_git_cli({"git", "init", "-q", "--object-format=sha256", sha256_dir.string()})
                  .exit_code == 0);
  }

  ~ScopedTempGitRepos() {
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
  }

  std::string hash_write_sha1(std::string_view type_name, std::span<const Byte> raw) const {
    auto res = run_git_cli({"git", "-C", sha1_dir.string(), "hash-object", "-w",
                            "-t", std::string(type_name), "--stdin"},
                           raw);
    HFS_CHECK(res.exit_code == 0);
    return res.stdout_text;
  }

  std::string hash_write_sha256(std::string_view type_name, std::span<const Byte> raw) const {
    auto res = run_git_cli({"git", "-C", sha256_dir.string(), "hash-object", "-w",
                     "-t", std::string(type_name), "--stdin"}, raw);
    HFS_CHECK(res.exit_code == 0);
    return res.stdout_text;
  }

  void run_strict_fsck() const {
    HFS_CHECK(run_git_cli({"git", "-C", sha1_dir.string(), "fsck", "--full", "--strict", "--no-progress"})
                  .exit_code == 0);
    HFS_CHECK(run_git_cli({"git", "-C", sha256_dir.string(), "fsck", "--full", "--strict", "--no-progress"})
                  .exit_code == 0);
  }
};

void test_g07_shattered_collision_and_cas_payload_mismatch_rejection() {
  const Bytes sh1 = from_hex(kShattered1PrefixHex);
  const Bytes sh2 = from_hex(kShattered2PrefixHex);
  HFS_CHECK(sh1.size() == 320U && sh2.size() == 320U);
  HFS_CHECK(sh1 != sh2);

  // 1. Raw SHA-1DC evaluation on both 320-byte SHAttered PDF prefixes
  const auto out1 = harnessfs::git::oid::sha1dc_evaluate(sh1);
  const auto out2 = harnessfs::git::oid::sha1dc_evaluate(sh2);
  HFS_CHECK(out1.standard_sha1 == out2.standard_sha1);
  HFS_CHECK(harnessfs::git::oid::sha1_to_hex(out1.standard_sha1) == "f92d74e3874587aaf443d1db961d4e26dde13e9c");
  HFS_CHECK(out1.detection.collision_detected);
  HFS_CHECK(out2.detection.collision_detected);
  HFS_CHECK(out1.detection.dv_type == 2U && out1.detection.dv_k == 52U && out1.detection.dv_b == 0U);
  HFS_CHECK(out2.detection.dv_type == 2U && out2.detection.dv_k == 52U && out2.detection.dv_b == 0U);
  HFS_CHECK(out1.safe_sha1 != out1.standard_sha1);
  HFS_CHECK(out2.safe_sha1 != out2.standard_sha1);
  HFS_CHECK(out1.safe_sha1 != out2.safe_sha1);

  // Also test chunked streaming (7-byte arbitrary chunks across 64-byte boundaries)
  harnessfs::git::oid::Sha1DcHasher chunked;
  for (std::size_t off = 0; off < sh1.size(); off += 7U) {
    const std::size_t step = std::min<std::size_t>(7U, sh1.size() - off);
    chunked.update(std::span<const Byte>(sh1.data() + off, step));
  }
  const auto chunked_out = chunked.finalize();
  HFS_CHECK(chunked_out == out1);

  // 2. DualHashBlobStreamer & GitObjectBindingTable MUST reject both SHAttered blobs!
  GitObjectBindingTable table;
  const std::array<LogicalExtentSlice, 1> ext1{
      {{0ULL, sh1.size(), LogicalExtentKind::data, sh1}}};
  const std::array<LogicalExtentSlice, 1> ext2{
      {{0ULL, sh2.size(), LogicalExtentKind::data, sh2}}};

  auto rej1 = table.stream_and_bind_blob(sh1.size(), ext1);
  auto rej2 = table.stream_and_bind_blob(sh2.size(), ext2);
  HFS_CHECK(!rej1.has_value());
  HFS_CHECK(rej1.error().code == GitOidErrc::sha1_collision_detected);
  HFS_CHECK(rej1.error().collision_info.collision_detected);
  HFS_CHECK(!rej2.has_value());
  HFS_CHECK(rej2.error().code == GitOidErrc::sha1_collision_detected);
  HFS_CHECK(table.size() == 0U);

  // 3. CAS binding-table collision rejection: existing git_oid mapped to a
  //    different exact_payload_digest / sha256_oid MUST fail closed!
  const Bytes clean_a = to_bytes("legitimate blob payload alpha\n");
  const Bytes clean_b = to_bytes("different blob payload beta\n");
  const std::array<LogicalExtentSlice, 1> clean_ext_a{
      {{0ULL, clean_a.size(), LogicalExtentKind::data, clean_a}}};
  const std::array<LogicalExtentSlice, 1> clean_ext_b{
      {{0ULL, clean_b.size(), LogicalExtentKind::data, clean_b}}};

  auto bound_a = table.stream_and_bind_blob(clean_a.size(), clean_ext_a);
  HFS_CHECK(bound_a.has_value());
  HFS_CHECK(table.size() == 1U);

  // Re-registering identical binding is idempotent
  HFS_CHECK(table.register_binding(bound_a.value()).has_value());

  // Forge a synthetic colliding SHA-1 record with clean_b's BLAKE3 & SHA-256
  auto computed_b = harnessfs::git::oid::stream_dual_hash_blob_extents(clean_b.size(), clean_ext_b);
  HFS_CHECK(computed_b.has_value());
  GitObjectBindingV2 forged_sha1_coll = computed_b.value();
  forged_sha1_coll.sha1_oid = bound_a.value().sha1_oid;

  auto cas_rej = table.register_binding(forged_sha1_coll);
  HFS_CHECK(!cas_rej.has_value());
  HFS_CHECK(cas_rej.error().code == GitOidErrc::cas_oid_payload_collision);
  HFS_CHECK(table.find_by_sha1(bound_a.value().sha1_oid)->exact_payload_digest ==
            bound_a.value().exact_payload_digest);
}

void test_g07_g08_stock_git_oid_parity_trees_commits_and_signed_envelopes() {
  ScopedTempGitRepos oracle;
  GitObjectBindingTable bindings;
  HfdtTreeStore trees;

  // 1. Empty blob, sparse-hole blob, executable script, symlink, and aligned-BLAKE3 blob
  auto empty_bnd = bindings.stream_and_bind_blob(0ULL, {});
  HFS_CHECK(empty_bnd.has_value());
  HFS_CHECK(harnessfs::git::oid::sha1_to_hex(empty_bnd.value().sha1_oid) == oracle.hash_write_sha1("blob", {}));
  HFS_CHECK(harnessfs::git::oid::sha256_to_hex(empty_bnd.value().sha256_oid) == oracle.hash_write_sha256("blob", {}));

  const Bytes hdr_chunk = to_bytes("sparse-header\n");
  const Bytes tail_chunk = to_bytes("sparse-footer\n");
  constexpr std::uint64_t kSparseLen = 16384ULL;
  Bytes dense_sparse(static_cast<std::size_t>(kSparseLen), 0U);
  std::memcpy(dense_sparse.data(), hdr_chunk.data(), hdr_chunk.size());
  std::memcpy(dense_sparse.data() + 12288U, tail_chunk.data(), tail_chunk.size());

  const std::array<LogicalExtentSlice, 2> sparse_slices{{
      {0ULL, hdr_chunk.size(), LogicalExtentKind::data, hdr_chunk},
      {12288ULL, tail_chunk.size(), LogicalExtentKind::data, tail_chunk},
  }};
  auto aligned_state = harnessfs::git::tree::build_aligned_blake3_subtree_state(
      kSparseLen, sparse_slices, 4096ULL, 8192ULL);
  HFS_CHECK(aligned_state.has_value());

  auto sparse_bnd = bindings.stream_and_bind_blob(kSparseLen, sparse_slices, &aligned_state.value());
  HFS_CHECK(sparse_bnd.has_value());
  HFS_CHECK(sparse_bnd.value().reused_aligned_blake3_subtree);
  HFS_CHECK(sparse_bnd.value().disclosed_git_warming_bytes == kSparseLen);
  HFS_CHECK(harnessfs::git::oid::sha1_to_hex(sparse_bnd.value().sha1_oid) ==
            oracle.hash_write_sha1("blob", dense_sparse));
  HFS_CHECK(harnessfs::git::oid::sha256_to_hex(sparse_bnd.value().sha256_oid) ==
            oracle.hash_write_sha256("blob", dense_sparse));

  const Bytes script_bytes = to_bytes("#!/usr/bin/env sh\necho ok\n");
  const std::array<LogicalExtentSlice, 1> script_ext{
      {{0ULL, script_bytes.size(), LogicalExtentKind::data, script_bytes}}};
  const auto script_bnd = bindings.stream_and_bind_blob(script_bytes.size(), script_ext).value();
  HFS_CHECK(harnessfs::git::oid::sha1_to_hex(script_bnd.sha1_oid) == oracle.hash_write_sha1("blob", script_bytes));
  HFS_CHECK(harnessfs::git::oid::sha256_to_hex(script_bnd.sha256_oid) ==
            oracle.hash_write_sha256("blob", script_bytes));

  const Bytes sym_bytes = to_bytes("foo/child.txt");
  const std::array<LogicalExtentSlice, 1> sym_ext{
      {{0ULL, sym_bytes.size(), LogicalExtentKind::data, sym_bytes}}};
  const auto sym_bnd = bindings.stream_and_bind_blob(sym_bytes.size(), sym_ext).value();
  HFS_CHECK(harnessfs::git::oid::sha1_to_hex(sym_bnd.sha1_oid) == oracle.hash_write_sha1("blob", sym_bytes));
  HFS_CHECK(harnessfs::git::oid::sha256_to_hex(sym_bnd.sha256_oid) == oracle.hash_write_sha256("blob", sym_bytes));

  const Bytes gitmodules_bytes =
      to_bytes("[submodule \"gitmod\"]\n\tpath = gitmod\n\turl = https://example.org/sub.git\n");
  const std::array<LogicalExtentSlice, 1> gm_ext{{{0ULL, gitmodules_bytes.size(), LogicalExtentKind::data,
                                                   gitmodules_bytes}}};
  const auto gm_bnd = bindings.stream_and_bind_blob(gitmodules_bytes.size(), gm_ext).value();
  HFS_CHECK(harnessfs::git::oid::sha1_to_hex(gm_bnd.sha1_oid) == oracle.hash_write_sha1("blob", gitmodules_bytes));
  HFS_CHECK(harnessfs::git::oid::sha256_to_hex(gm_bnd.sha256_oid) ==
            oracle.hash_write_sha256("blob", gitmodules_bytes));

  // 2. Build HFDT tree with tricky Git trailing-'/' names + 100644/100755/120000/040000/160000
  Digest256 root_id = trees.empty_tree_id();
  root_id = trees
                .upsert_path(root_id, ".gitmodules", {{}, HfdtEntryKind::file, 0U, gm_bnd.native_id, {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "foo/child.txt", {{}, HfdtEntryKind::file, 0U,
                              sparse_bnd.value().native_id, {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "foo-bar", {{}, HfdtEntryKind::file, 0U, empty_bnd.value().native_id, {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "foo.c", {{}, HfdtEntryKind::file, 0U, sparse_bnd.value().native_id, {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "foo0", {{}, HfdtEntryKind::file, 0U, empty_bnd.value().native_id, {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "run.sh", {{}, HfdtEntryKind::file, 1U, script_bnd.native_id, {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "sym", {{}, HfdtEntryKind::symlink, 0U, sym_bnd.native_id, {}})
                .value();

  Sha1Digest ext_sub_sha1{};
  ext_sub_sha1.fill(0x2AU);
  Digest256 ext_sub_sha256{};
  ext_sub_sha256.fill(0x5CU);
  root_id = trees
                .upsert_path(root_id, "gitmod", {{}, HfdtEntryKind::gitlink,
                     0U, {}, harnessfs::git::oid::make_sha1_git_oid(ext_sub_sha1)})
                .value();
  root_id = trees
                .upsert_path(root_id, "gitmod-a", {{}, HfdtEntryKind::file, 0U, empty_bnd.value().native_id, {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "gitmod0", {{}, HfdtEntryKind::file, 0U, empty_bnd.value().native_id, {}})
                .value();

  // Unmapped gitlink MUST fail closed on dual/alternate projection!
  HFS_CHECK(!harnessfs::git::oid::project_hfdt_tree_to_git(trees, root_id, bindings)
                 .has_value());
  HFS_CHECK(harnessfs::git::oid::project_hfdt_tree_to_git(trees, root_id, bindings)
                .error()
                .code == GitOidErrc::unmapped_gitlink_projection);

  ExternalGitlinkOidMap gitlink_map;
  gitlink_map.register_pair(ext_sub_sha1, ext_sub_sha256);

  // Missing .gitmodules payload when validate_gitmodules_for_gitlinks == true must fail closed
  GitTreeProjectionOptions bad_gm_opts;
  bad_gm_opts.gitlink_map = &gitlink_map;
  bad_gm_opts.validate_gitmodules_for_gitlinks = true;
  HFS_CHECK(harnessfs::git::oid::project_hfdt_tree_to_git(trees, root_id, bindings, bad_gm_opts)
                .error()
                .code == GitOidErrc::invalid_gitmodules);

  GitTreeProjectionOptions ok_opts;
  ok_opts.gitlink_map = &gitlink_map;
  ok_opts.validate_gitmodules_for_gitlinks = true;
  ok_opts.root_gitmodules_payload = gitmodules_bytes;

  // First write the child subtree ("foo") to stock Git repos so git fsck sees full tree closure
  const Digest256 foo_sub_id = trees.extract_subtree(root_id, "foo").value();
  auto foo_proj = harnessfs::git::oid::project_hfdt_tree_to_git(trees, foo_sub_id, bindings, ok_opts);
  HFS_CHECK(foo_proj.has_value());
  HFS_CHECK(harnessfs::git::oid::sha1_to_hex(foo_proj.value().root_sha1_oid) ==
            oracle.hash_write_sha1("tree", foo_proj.value().root_sha1_tree_body));
  HFS_CHECK(harnessfs::git::oid::sha256_to_hex(foo_proj.value().root_sha256_oid) ==
      oracle.hash_write_sha256("tree", foo_proj.value().root_sha256_tree_body));

  auto root_proj = harnessfs::git::oid::project_hfdt_tree_to_git(trees, root_id, bindings, ok_opts);
  HFS_CHECK(root_proj.has_value());
  const std::string expected_root_sha1 = oracle.hash_write_sha1("tree", root_proj.value().root_sha1_tree_body);
  const std::string expected_root_sha256 = oracle.hash_write_sha256("tree", root_proj.value().root_sha256_tree_body);
  HFS_CHECK(harnessfs::git::oid::sha1_to_hex(root_proj.value().root_sha1_oid) == expected_root_sha1);
  HFS_CHECK(harnessfs::git::oid::sha256_to_hex(root_proj.value().root_sha256_oid) == expected_root_sha256);

  // 3. Signed Git Commits (PGP, SSHSIG, X.509) & Signed Annotated Tags against stock Git
  SignedGitEnvelopeStore env_store;
  GitCommitSpec c_sha1_spec;
  c_sha1_spec.tree_oid = harnessfs::git::oid::make_sha1_git_oid(root_proj.value().root_sha1_oid);
  c_sha1_spec.author = {"Alice Maintainer", "alice@example.org", 1700001234LL, -420};
  c_sha1_spec.committer = {"Bob Committer", "bob@example.org", 1700001299LL, 480};
  c_sha1_spec.extra_headers.emplace_back("encoding", "UTF-8");
  c_sha1_spec.extra_headers.emplace_back("gpgsig", "-----BEGIN SSH SIGNATURE-----\n"
      "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg8f7e6d5c4b3a2918\n"
      "-----END SSH SIGNATURE-----");
  c_sha1_spec.message = to_bytes("feat: initial dual-hash commit\n\nPreserves exact raw envelope!\n");

  const Bytes raw_c_sha1 = harnessfs::git::oid::serialize_git_commit_body(c_sha1_spec).value();
  auto preserved_c = env_store.ingest_raw_commit(GitOidAlg::sha1, raw_c_sha1);
  HFS_CHECK(preserved_c.has_value());
  HFS_CHECK(preserved_c.value().is_signed);
  HFS_CHECK(preserved_c.value().signature_flavor == GitSignatureFlavor::ssh);
  HFS_CHECK(harnessfs::git::oid::format_git_oid_hex(preserved_c.value().original_oid) ==
      oracle.hash_write_sha1("commit", raw_c_sha1));

  // Same-algorithm SHA-1 export MUST preserve exact raw signed bytes byte-for-byte!
  auto same_alg_c = env_store.project_commit(preserved_c.value().envelope_digest, GitOidAlg::sha1, bindings);
  HFS_CHECK(same_alg_c.has_value());
  HFS_CHECK(same_alg_c.value().exact_raw_envelope_preserved);
  HFS_CHECK(same_alg_c.value().original_signature_claimed);
  HFS_CHECK(same_alg_c.value().serialized_body == raw_c_sha1);

  // Cross-algorithm SHA-1 -> SHA-256 projection translates tree OID, NEVER claims
  // original SHA-1 signature, and matches stock git --object-format=sha256!
  auto cross_alg_c = env_store.project_commit(preserved_c.value().envelope_digest, GitOidAlg::sha256, bindings);
  HFS_CHECK(cross_alg_c.has_value());
  HFS_CHECK(!cross_alg_c.value().exact_raw_envelope_preserved);
  HFS_CHECK(!cross_alg_c.value().original_signature_claimed);
  const std::string cross_body_str(reinterpret_cast<const char*>(cross_alg_c.value().serialized_body.data()),
      cross_alg_c.value().serialized_body.size());
  HFS_CHECK(cross_body_str.find("gpgsig") == std::string::npos);
  HFS_CHECK(cross_body_str.find("encoding UTF-8\n") != std::string::npos);
  HFS_CHECK(harnessfs::git::oid::format_git_oid_hex(cross_alg_c.value().projected_oid) ==
      oracle.hash_write_sha256("commit", cross_alg_c.value().serialized_body));

  // Bind the commit pair in GitObjectBindingTable so a signed tag can reference it!
  Sha1Digest commit_s1{};
  Digest256 commit_s256{};
  std::copy_n(preserved_c.value().original_oid.raw.begin(), 20U, commit_s1.begin());
  std::copy_n(cross_alg_c.value().projected_oid.raw.begin(), 32U, commit_s256.begin());
  GitObjectBindingV2 commit_bnd;
  commit_bnd.object_kind = GitObjectKind::commit;
  commit_bnd.native_id = preserved_c.value().envelope_digest;
  commit_bnd.exact_payload_digest = harnessfs::git::oid::compute_exact_git_wire_digest(
      GitObjectKind::commit, raw_c_sha1, cross_alg_c.value().serialized_body);
  commit_bnd.logical_bytes = raw_c_sha1.size();
  commit_bnd.sha1_oid = commit_s1;
  commit_bnd.sha256_oid = commit_s256;
  HFS_CHECK(bindings.register_binding(commit_bnd).has_value());

  // Also verify PGP & X.509 commit signature detection
  {
    GitCommitSpec pgp_c = c_sha1_spec;
    pgp_c.extra_headers = {{"gpgsig", "-----BEGIN PGP SIGNATURE-----\n\n"
                            "iQIzBAABCAAdFiEE1234\n"
                            "-----END PGP SIGNATURE-----"}};
    const Bytes pgp_raw = harnessfs::git::oid::serialize_git_commit_body(pgp_c).value();
    auto pgp_env = env_store.ingest_raw_commit(GitOidAlg::sha1, pgp_raw).value();
    HFS_CHECK(pgp_env.signature_flavor == GitSignatureFlavor::pgp);

    GitCommitSpec x509_c = c_sha1_spec;
    x509_c.extra_headers = {{"gpgsig", "-----BEGIN SIGNED MESSAGE-----\n"
                             "MIAGCSqGSIb3DQEHAqCAMIACAQExDzANBglghkgBZQMEAgEFADCABgkqhkiG9w0B\n"
                             "-----END SIGNED MESSAGE-----"}};
    const Bytes x509_raw = harnessfs::git::oid::serialize_git_commit_body(x509_c).value();
    auto x509_env = env_store.ingest_raw_commit(GitOidAlg::sha1, x509_raw).value();
    HFS_CHECK(x509_env.signature_flavor == GitSignatureFlavor::x509);
  }

  // Signed Annotated Tag (PGP trailing signature)
  GitTagSpec tag_spec;
  tag_spec.target_oid = preserved_c.value().original_oid;
  tag_spec.target_kind = GitObjectKind::commit;
  tag_spec.tag_name = "v2.1.0-rc1";
  tag_spec.tagger = GitIdentityLine{"Alice Maintainer", "alice@example.org", 1700002000LL, 0};
  tag_spec.message_and_signature = to_bytes("Release v2.1.0-rc1\n"
      "-----BEGIN PGP SIGNATURE-----\n"
      "\n"
      "iQIzBAABCAAdFiEE9876543210ABCDEF\n"
      "-----END PGP SIGNATURE-----\n");

  const Bytes raw_tag_sha1 = harnessfs::git::oid::serialize_git_tag_body(tag_spec).value();
  auto preserved_tag = env_store.ingest_raw_tag(GitOidAlg::sha1, raw_tag_sha1);
  HFS_CHECK(preserved_tag.has_value());
  HFS_CHECK(preserved_tag.value().is_signed);
  HFS_CHECK(preserved_tag.value().signature_flavor == GitSignatureFlavor::pgp);
  HFS_CHECK(harnessfs::git::oid::format_git_oid_hex(preserved_tag.value().original_oid) ==
            oracle.hash_write_sha1("tag", raw_tag_sha1));

  auto same_tag = env_store.project_tag(preserved_tag.value().envelope_digest, GitOidAlg::sha1, bindings);
  HFS_CHECK(same_tag.has_value());
  HFS_CHECK(same_tag.value().exact_raw_envelope_preserved);
  HFS_CHECK(same_tag.value().original_signature_claimed);
  HFS_CHECK(same_tag.value().serialized_body == raw_tag_sha1);

  auto cross_tag = env_store.project_tag(preserved_tag.value().envelope_digest, GitOidAlg::sha256, bindings);
  HFS_CHECK(cross_tag.has_value());
  HFS_CHECK(!cross_tag.value().exact_raw_envelope_preserved);
  HFS_CHECK(!cross_tag.value().original_signature_claimed);
  HFS_CHECK(harnessfs::git::oid::format_git_oid_hex(cross_tag.value().projected_oid) ==
      oracle.hash_write_sha256("tag", cross_tag.value().serialized_body));

  // Both SHA-1 and SHA-256 stock Git repositories pass git fsck --full --strict!
  oracle.run_strict_fsck();
}

void test_empty_dir_export_policies_and_lazy_warmer_concurrency() {
  GitObjectBindingTable bindings;
  HfdtTreeStore trees;

  const Bytes main_cc = to_bytes("int main() { return 0; }\n");
  const std::array<LogicalExtentSlice, 1> main_ext{
      {{0ULL, main_cc.size(), LogicalExtentKind::data, main_cc}}};
  const auto main_bnd = bindings.stream_and_bind_blob(main_cc.size(), main_ext).value();

  Digest256 root_id = trees.empty_tree_id();
  root_id = trees
                .upsert_path(root_id, "src/main.cc", {{}, HfdtEntryKind::file, 0U, main_bnd.native_id, {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "empty_top", {{}, HfdtEntryKind::dir, 0U, trees.empty_tree_id(), {}})
                .value();
  root_id = trees
                .upsert_path(root_id, "nested_empty/inner_empty", {{}, HfdtEntryKind::dir, 0U, trees.empty_tree_id(),
                              {}})
                .value();

  // Policy 1: REJECT_EMPTY_DIR fails closed
  {
    GitTreeProjectionOptions opts;
    opts.empty_dir_policy = GitEmptyDirExportPolicy::reject_empty_dir;
    auto res = harnessfs::git::oid::project_hfdt_tree_to_git(trees, root_id, bindings, opts);
    HFS_CHECK(!res.has_value());
    HFS_CHECK(res.error().code == GitOidErrc::empty_directory_rejected);
  }

  // Policy 2: DROP_ON_GIT_EXPORT drops empty dirs without sidecar
  Digest256 stripped_hfdt_root = trees.empty_tree_id();
  stripped_hfdt_root = trees
          .upsert_path(stripped_hfdt_root, "src/main.cc", {{}, HfdtEntryKind::file, 0U, main_bnd.native_id, {}})
          .value();
  {
    GitTreeProjectionOptions opts;
    opts.empty_dir_policy = GitEmptyDirExportPolicy::drop_on_git_export;
    auto res = harnessfs::git::oid::project_hfdt_tree_to_git(trees, root_id, bindings, opts);
    HFS_CHECK(res.has_value());
    HFS_CHECK(!res.value().sidecar.has_value());
    HFS_CHECK(res.value().dropped_empty_dir_count == 3U);

    auto stripped_proj = harnessfs::git::oid::project_hfdt_tree_to_git(trees, stripped_hfdt_root, bindings, opts);
    HFS_CHECK(stripped_proj.has_value());
    HFS_CHECK(res.value().root_sha1_oid == stripped_proj.value().root_sha1_oid);
    HFS_CHECK(res.value().root_sha256_oid == stripped_proj.value().root_sha256_oid);
  }

  // Policy 3: PRESERVE_SIDECAR (default) reports round-trip Git loss & restores 100%!
  {
    GitTreeProjectionOptions opts;
    opts.empty_dir_policy = GitEmptyDirExportPolicy::preserve_sidecar;
    auto res = harnessfs::git::oid::project_hfdt_tree_to_git(trees, root_id, bindings, opts);
    HFS_CHECK(res.has_value());
    HFS_CHECK(res.value().round_trip_git_loss_reported);
    HFS_CHECK(res.value().sidecar.has_value());
    HFS_CHECK(res.value().omitted_empty_dirs.size() == 3U);

    const Bytes encoded_sc = harnessfs::git::oid::encode_empty_dir_sidecar(*res.value().sidecar)
            .value();
    const auto decoded_sc = harnessfs::git::oid::decode_empty_dir_sidecar(encoded_sc).value();
    HFS_CHECK(decoded_sc == *res.value().sidecar);

    auto restored_root = harnessfs::git::oid::restore_empty_dirs_from_sidecar(trees, stripped_hfdt_root, decoded_sc);
    HFS_CHECK(restored_root.has_value());
    HFS_CHECK(restored_root.value() == root_id);
  }

  // Lazy / background OID warmer + multi-threaded TSan stress
  GitObjectBindingTable lazy_table;
  LazyOidWarmer warmer(lazy_table);

  std::vector<std::pair<Digest256, Bytes>> blobs;
  for (unsigned i = 0; i != 12U; ++i) {
    Bytes payload = to_bytes("lazy-warm-blob-content-" + std::to_string(i));
    Digest256 cid = harnessfs::format::w6::compute_blob_cid_v2(payload);
    HFS_CHECK(warmer.status(cid) == OidWarmingStatus::cold);
    warmer.enqueue_cold_blob(cid, payload.size(), std::nullopt, 1ULL, [payload]() {
          return harnessfs::git::oid::OidResult<Bytes>::success(payload);
        });
    HFS_CHECK(warmer.status(cid) == OidWarmingStatus::queued);
    blobs.emplace_back(cid, std::move(payload));
  }

  // Also enqueue a colliding SHAttered blob into the background warmer
  const Bytes sh1 = from_hex(kShattered1PrefixHex);
  const Digest256 sh1_cid = harnessfs::format::w6::compute_blob_cid_v2(sh1);
  warmer.enqueue_cold_blob(sh1_cid, sh1.size(), std::nullopt, 1ULL,
      [sh1]() { return harnessfs::git::oid::OidResult<Bytes>::success(sh1); });

  // Demand-warm blob #5 immediately
  auto demand_5 = warmer.ensure_warmed(blobs[5].first);
  HFS_CHECK(demand_5.has_value());
  HFS_CHECK(warmer.status(blobs[5].first) == OidWarmingStatus::warmed);

  // Concurrent background warming + concurrent lookups across 4 threads (TSan)
  std::vector<std::thread> threads;
  for (unsigned t = 0; t != 4U; ++t) {
    threads.emplace_back([&, t]() {
      for (unsigned round = 0; round != 6U; ++round) {
        (void)warmer.warm_next_batch(2U, 4096ULL);
        const auto& target = blobs[(t * 3U + round) % blobs.size()];
        (void)lazy_table.find_by_native(GitObjectKind::blob, target.first);
      }
    });
  }
  for (auto& th : threads) th.join();

  for (const auto& [cid, payload] : blobs) {
    (void)payload;
    HFS_CHECK(warmer.status(cid) == OidWarmingStatus::warmed);
    HFS_CHECK(lazy_table.find_by_native(GitObjectKind::blob, cid).has_value());
  }
  HFS_CHECK(warmer.status(sh1_cid) == OidWarmingStatus::failed_collision);
  HFS_CHECK(!warmer.ensure_warmed(sh1_cid).has_value());
  HFS_CHECK(warmer.total_disclosed_warming_bytes() > 0ULL);
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--verbose") {
      verbose = true;
    } else {
      std::cerr << "Unknown flag: " << argv[i] << "\n";
      return 2;
    }
  }

  test_g07_shattered_collision_and_cas_payload_mismatch_rejection();
  test_g07_g08_stock_git_oid_parity_trees_commits_and_signed_envelopes();
  test_empty_dir_export_policies_and_lazy_warmer_concurrency();

  if (verbose) {
    std::cout << "GIT-003 (Hardened SHA-1DC/SHA-256 GitObjectBindingV2 + "
                 "Signed Envelopes): ALL TESTS PASSED\n";
  }
  return 0;
}
