#include <harnessfs/git/oid/oid.hpp>
#include <harnessfs/git/pack/pack.hpp>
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
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

extern char** environ;

namespace {

using harnessfs::format::Byte;
using harnessfs::format::Bytes;
using harnessfs::format::Uuid;
using harnessfs::format::w6::CommitRecordV21;
using harnessfs::format::w6::GitOidAlg;
using harnessfs::format::w6::GitOidV21;
using harnessfs::format::w6::HfcmScopeKind;
using harnessfs::format::w6::HfdtEntryKind;
using harnessfs::git::oid::format_git_oid_hex;
using harnessfs::git::oid::GitObjectKind;
using harnessfs::git::oid::GitTagSpec;
using harnessfs::git::oid::GitIdentityLine;
using harnessfs::git::oid::serialize_git_tag_body;
using harnessfs::git::pack::AuthorizedRefTip;
using harnessfs::git::pack::BitmapSelectionRequest;
using harnessfs::git::pack::BoundedPackBudgetController;
using harnessfs::git::pack::CommitGenerationBitmapSnapshot;
using harnessfs::git::pack::GitPackErrc;
using harnessfs::git::pack::make_security_partition_key;
using harnessfs::git::pack::NativeRepositoryPackSource;
using harnessfs::git::pack::PartialCloneFilterKind;
using harnessfs::git::pack::PartialCloneFilterSpec;
using harnessfs::git::pack::SecurityPartitionContext;
using harnessfs::git::pack::SecurityPartitionedBitmapRegistry;
using harnessfs::git::pack::SecurityPartitionedPackCache;
using harnessfs::git::pack::StreamingPackConfig;
using harnessfs::git::pack::StreamingPackGenerator;
using harnessfs::git::tree::HfdtEntrySpec;
using harnessfs::git::tree::LogicalExtentKind;
using harnessfs::git::tree::LogicalExtentSlice;
using harnessfs::platform::crypto::Digest256;
using harnessfs::platform::ports::AuthorityScope;

void require_true(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "GIT-005 TEST FAILURE at line " << line << ": " << expr << "\n";
    std::abort();
  }
}

#define HFS_CHECK(cond) require_true(static_cast<bool>(cond), #cond, __LINE__)

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()), reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

Uuid make_uuid(Byte tag) { Uuid u{};
  for (std::size_t i = 0; i != u.size(); ++i) u[i] = static_cast<Byte>(tag + static_cast<Byte>(i));
  return u;
}

Digest256 make_digest(Byte tag) { Digest256 d{};
  for (std::size_t i = 0; i != d.size(); ++i) d[i] = static_cast<Byte>(tag ^ static_cast<Byte>(i + 1U));
  return d;
}

AuthorityScope make_scope(Byte tag, std::uint64_t epoch = 1ULL) {
  return {make_uuid(tag), make_uuid(static_cast<Byte>(tag + 0x10U)), make_digest(tag), epoch};
}

struct SpawnOut { int exit_code{-1};
  std::string stdout_text{};
};

SpawnOut run_git_cli(const std::vector<std::string>& args, std::span<const Byte> stdin_bytes = {}) {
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
  for (const auto& a : args) argv_ptrs.push_back(const_cast<char*>(a.c_str()));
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

  std::string out;
  std::array<char, 4096> buf{};
  for (;;) {
    const ssize_t r = ::read(out_pipe[0], buf.data(), buf.size());
    if (r <= 0) break;
    out.append(buf.data(), static_cast<std::size_t>(r));
  }
  ::close(out_pipe[0]);

  int status = 0;
  HFS_CHECK(::waitpid(pid, &status, 0) == pid);
  while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
  return {WIFEXITED(status) ? WEXITSTATUS(status) : -1, std::move(out)};
}

Digest256 add_native_blob(NativeRepositoryPackSource& src, std::span<const Byte> data) {
  std::vector<LogicalExtentSlice> slices;
  if (!data.empty()) slices.push_back({0ULL, data.size(), LogicalExtentKind::data, data});
  auto bnd = src.bindings().stream_and_bind_blob(data.size(), slices);
  HFS_CHECK(bnd.has_value());
  src.put_blob(bnd.value().native_id, Bytes(data.begin(), data.end()));
  return bnd.value().native_id;
}

Digest256 add_native_commit(NativeRepositoryPackSource& src, const Uuid& repo_id,
                            const Digest256& tree_root, const std::vector<Digest256>& parents,
                            std::int64_t ts_s, std::string_view msg_sv) {
  const Bytes msg = to_bytes(msg_sv);
  const Digest256 msg_cid = add_native_blob(src, msg);
  CommitRecordV21 rec;
  rec.repository_id = repo_id;
  rec.tree_root = tree_root;
  rec.parents = parents;
  rec.scope_kind = HfcmScopeKind::repository;
  rec.author_record = make_digest(0x31U);
  rec.committer_record = make_digest(0x32U);
  rec.authored_s = ts_s;
  rec.authored_off_m = 0;
  rec.committed_s = ts_s;
  rec.committed_off_m = 0;
  rec.message_object = msg_cid;
  auto cid = src.commits().ingest_commit(rec, true, &src.trees());
  HFS_CHECK(cid.has_value());
  return cid.value();
}

void verify_pack_with_stock_git(const std::filesystem::path& dir, GitOidAlg alg, std::span<const Byte> pack_bytes,
                                const std::optional<GitOidV21>& head_commit_oid = std::nullopt,
                                std::uint32_t expected_rev_count = 0U) {
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  const std::string fmt_flag = (alg == GitOidAlg::sha1) ? "--object-format=sha1" : "--object-format=sha256";
  HFS_CHECK(run_git_cli({"git", "-C", dir.string(), "init", "--bare", "-q", fmt_flag}).exit_code == 0);

  const auto pack_path = dir / "objects/pack/test-stream.pack";
  {
    std::ofstream ofs(pack_path, std::ios::binary | std::ios::trunc);
    HFS_CHECK(ofs.good());
    ofs.write(reinterpret_cast<const char*>(pack_bytes.data()), static_cast<std::streamsize>(pack_bytes.size()));
  }

  HFS_CHECK(run_git_cli({"git", "-C", dir.string(), "index-pack", "--strict", pack_path.string()}).exit_code == 0);
  HFS_CHECK(run_git_cli({"git", "-C", dir.string(), "fsck", "--full", "--strict"}).exit_code == 0);

  if (head_commit_oid.has_value() && expected_rev_count > 0U) {
    const auto cnt = run_git_cli(
        {"git", "-C", dir.string(), "rev-list", "--count", format_git_oid_hex(*head_commit_oid)});
    HFS_CHECK(cnt.exit_code == 0);
    HFS_CHECK(cnt.stdout_text == std::to_string(expected_rev_count));
  }
}

void test_security_partition_isolation_and_filters() {
  HFS_CHECK(PartialCloneFilterSpec::parse("blob:none").value().kind == PartialCloneFilterKind::blob_none);
  HFS_CHECK(PartialCloneFilterSpec::parse("blob:limit=4k").value().blob_limit_bytes == 4096ULL);
  HFS_CHECK(PartialCloneFilterSpec::parse("tree:0").value().max_tree_depth == 0U);
  HFS_CHECK(!PartialCloneFilterSpec::parse("blob:bogus").has_value());

  NativeRepositoryPackSource src;
  const Uuid repo_a = make_uuid(0x10U);
  const Uuid repo_b = make_uuid(0x20U);
  const AuthorityScope scope = make_scope(0x30U);

  // Public main branch + confidential branch in repo_a
  const Digest256 pub_blob = add_native_blob(src, to_bytes("public readme content\n"));
  Digest256 pub_tree = src.trees().empty_tree_id();
  pub_tree = src.trees().upsert_path(pub_tree, "README.md", {to_bytes("README.md"), HfdtEntryKind::file, 0U, pub_blob, {}}).value();
  HFS_CHECK(harnessfs::git::oid::project_hfdt_tree_to_git(src.trees(), pub_tree, src.bindings()).has_value());
  const Digest256 pub_cid = add_native_commit(src, repo_a, pub_tree, {}, 1700000100LL, "public main\n");

  const Digest256 sec_blob = add_native_blob(src, to_bytes("TOP SECRET KEY MATERIAL REF\n"));
  Digest256 sec_tree = pub_tree;
  sec_tree = src.trees().upsert_path(sec_tree, "sec/secret.txt", {to_bytes("secret.txt"), HfdtEntryKind::file, 0U, sec_blob, {}}).value();
  HFS_CHECK(harnessfs::git::oid::project_hfdt_tree_to_git(src.trees(), sec_tree, src.bindings()).has_value());
  const Digest256 sec_cid = add_native_commit(src, repo_a, sec_tree, {pub_cid}, 1700000200LL, "secret branch\n");

  // Materialize commit bindings once via admin snapshot
  SecurityPartitionContext admin_ctx{repo_a, scope, make_digest(0xA1U), 1ULL,
                                     {"refs/heads/main", "refs/heads/secret"}};
  const auto admin_key = make_security_partition_key(admin_ctx, GitOidAlg::sha1);

  // Pre-bind native commits so we have their GitOidV21 tips
  {
    auto b0 = CommitGenerationBitmapSnapshot::build(admin_key, src, {});
    HFS_CHECK(b0.has_value());
    for (const auto& cid : {pub_cid, sec_cid}) {
      harnessfs::git::oid::GitObjectBindingV2 dummy{GitObjectKind::commit, cid};
      const auto s1_body = src.materialize_git_object_body(dummy, GitOidAlg::sha1).value();
      const auto s256_body = src.materialize_git_object_body(dummy, GitOidAlg::sha256).value();
      harnessfs::git::oid::GitObjectBindingV2 cb;
      cb.object_kind = GitObjectKind::commit;
      cb.native_id = cid;
      cb.exact_payload_digest = harnessfs::git::oid::compute_exact_git_wire_digest(
          GitObjectKind::commit, s1_body, s256_body);
      cb.logical_bytes = s1_body.size();
      cb.sha1_oid = harnessfs::git::oid::compute_git_sha1_object_oid(GitObjectKind::commit, s1_body).value();
      cb.sha256_oid = harnessfs::git::oid::compute_git_sha256_object_oid(GitObjectKind::commit, s256_body).value();
      HFS_CHECK(src.bindings().register_binding(cb).has_value());
    }
  }

  const auto pub_git_oid = src.bindings().find_by_native(GitObjectKind::commit, pub_cid)->oid_for(GitOidAlg::sha1);
  const auto sec_git_oid = src.bindings().find_by_native(GitObjectKind::commit, sec_cid)->oid_for(GitOidAlg::sha1);
  const auto sec_blob_oid = src.bindings().find_by_native(GitObjectKind::blob, sec_blob)->oid_for(GitOidAlg::sha1);
  const auto pub_blob_oid = src.bindings().find_by_native(GitObjectKind::blob, pub_blob)->oid_for(GitOidAlg::sha1);

  auto snap_admin = CommitGenerationBitmapSnapshot::build(admin_key, src,
      std::array<AuthorizedRefTip, 2>{{{"refs/heads/main", pub_git_oid}, {"refs/heads/secret", sec_git_oid}}})
                        .value();

  SecurityPartitionContext bob_ctx{repo_a, scope, make_digest(0xB2U), 1ULL, {"refs/heads/main"}};
  const auto bob_key = make_security_partition_key(bob_ctx, GitOidAlg::sha1);
  HFS_CHECK(!(admin_key == bob_key));

  SecurityPartitionContext other_repo_ctx{repo_b, scope, make_digest(0xA1U), 1ULL,
                                          {"refs/heads/main", "refs/heads/secret"}};
  const auto other_repo_key = make_security_partition_key(other_repo_ctx, GitOidAlg::sha1);
  HFS_CHECK(!(admin_key == other_repo_key));

  auto snap_bob = CommitGenerationBitmapSnapshot::build(
      bob_key, src, std::array<AuthorizedRefTip, 1>{{{"refs/heads/main", pub_git_oid}}})
                      .value();

  SecurityPartitionedBitmapRegistry reg;
  reg.put_snapshot(snap_admin);
  HFS_CHECK(reg.find_snapshot(bob_key) == nullptr);
  HFS_CHECK(reg.find_snapshot(other_repo_key) == nullptr);
  HFS_CHECK(reg.find_snapshot(admin_key) == snap_admin);

  // Cross-context snapshot misuse rejected fail-closed!
  BitmapSelectionRequest req_pub;
  req_pub.wants = {pub_git_oid};
  HFS_CHECK(snap_admin->select_objects(bob_key, req_pub).error() == GitPackErrc::security_context_mismatch);

  // Bob CANNOT see or select confidential commit or confidential promisor blob!
  HFS_CHECK(!snap_bob->contains_authorized_closure_oid(sec_git_oid));
  HFS_CHECK(!snap_bob->contains_authorized_closure_oid(sec_blob_oid));
  HFS_CHECK(snap_bob->contains_authorized_closure_oid(pub_blob_oid));
  BitmapSelectionRequest req_sec;
  req_sec.wants = {sec_blob_oid};
  HFS_CHECK(snap_bob->select_objects(bob_key, req_sec).error() == GitPackErrc::unauthorized_object);

  // Pack cache strictly isolated across principals even for identical public want!
  BoundedPackBudgetController budget(32ULL * 1024ULL * 1024ULL, 100000ULL);
  SecurityPartitionedPackCache cache(8ULL * 1024ULL * 1024ULL, 2ULL * 1024ULL * 1024ULL, &budget);
  StreamingPackGenerator gen(&budget, &cache);
  StreamingPackConfig cfg;

  Bytes admin_pack;
  auto st_admin1 = gen.stream_pack_for_selection(admin_key, *snap_admin, src, req_pub, cfg,
                                                 [&](std::span<const Byte> c) {
                                                   admin_pack.insert(admin_pack.end(), c.begin(), c.end());
                                                   return true;
                                                 });
  HFS_CHECK(st_admin1.has_value() && !st_admin1.value().served_from_pack_cache);
  HFS_CHECK(cache.cache_hits() == 0U && cache.entry_count() == 1U);

  // Same principal hits cache
  Bytes admin_pack2;
  auto st_admin2 = gen.stream_pack_for_selection(admin_key, *snap_admin, src, req_pub, cfg,
                                                 [&](std::span<const Byte> c) {
                                                   admin_pack2.insert(admin_pack2.end(), c.begin(), c.end());
                                                   return true;
                                                 });
  HFS_CHECK(st_admin2.has_value() && st_admin2.value().served_from_pack_cache);
  HFS_CHECK(admin_pack2 == admin_pack && cache.cache_hits() == 1U);

  // Bob (different security context!) MUST MISS admin's cached pack!
  Bytes bob_pack;
  auto st_bob = gen.stream_pack_for_selection(bob_key, *snap_bob, src, req_pub, cfg, [&](std::span<const Byte> c) {
                                                bob_pack.insert(bob_pack.end(), c.begin(), c.end());
                                                return true;
                                              });
  HFS_CHECK(st_bob.has_value() && !st_bob.value().served_from_pack_cache);
  HFS_CHECK(cache.cache_hits() == 1U && cache.entry_count() == 2U);

  // Partial clone filter verification: blob:none and tree:0 + promisor hydration
  BitmapSelectionRequest req_blob_none;
  req_blob_none.wants = {pub_git_oid};
  req_blob_none.filter = PartialCloneFilterSpec::parse("blob:none").value();
  const auto sel_bn = snap_bob->select_objects(bob_key, req_blob_none).value();
  for (const auto& o : sel_bn.objects) HFS_CHECK(o.kind != GitObjectKind::blob);

  BitmapSelectionRequest req_tree0;
  req_tree0.wants = {pub_git_oid};
  req_tree0.filter = PartialCloneFilterSpec::parse("tree:0").value();
  const auto sel_t0 = snap_bob->select_objects(bob_key, req_tree0).value();
  HFS_CHECK(sel_t0.objects.size() == 1U && sel_t0.objects[0].kind == GitObjectKind::commit);

  // Explicit promisor hydration want on pub_blob_oid succeeds even under blob:none!
  BitmapSelectionRequest req_hydrate;
  req_hydrate.wants = {pub_blob_oid};
  req_hydrate.filter = PartialCloneFilterSpec::parse("blob:none").value();
  const auto sel_hyd = snap_bob->select_objects(bob_key, req_hydrate).value();
  HFS_CHECK(sel_hyd.objects.size() == 1U && sel_hyd.objects[0].git_oid == pub_blob_oid);
}

void test_ofs_delta_nondelta_binary_sha256_and_budgets(const std::filesystem::path& scratch) {
  NativeRepositoryPackSource src;
  const Uuid repo = make_uuid(0x44U);
  const AuthorityScope scope = make_scope(0x45U);

  // High-entropy incompressible 96 KiB binary blob + compressible multi-revision source file
  Bytes random_bin(96U * 1024U);
  std::uint32_t lcg = 0x13579BDFU;
  for (std::size_t i = 0; i != random_bin.size(); ++i) {
    lcg = lcg * 1664525U + 1013904223U;
    random_bin[i] = static_cast<Byte>((lcg >> 24U) & 0xFFU);
  }
  const Digest256 bin_cid = add_native_blob(src, random_bin);
  const Digest256 sym_cid = add_native_blob(src, to_bytes("../src/code.cc"));
  const Digest256 sh_cid = add_native_blob(src, to_bytes("#!/bin/sh\nexit 0\n"));

  std::string code_base;
  for (int i = 0; i < 160; ++i) {
    code_base += "int compute_item_" + std::to_string(i) + "(int x) { return x + " + std::to_string(i) + "; }\n";
  }

  Digest256 prev_commit{};
  bool has_prev = false;
  for (int rev = 0; rev < 6; ++rev) {
    const Digest256 code_cid =
        add_native_blob(src, to_bytes(code_base + "// revision " + std::to_string(rev) + "\n"));
    Digest256 root = src.trees().empty_tree_id();
    root = src.trees().upsert_path(root, "assets/model.bin", {to_bytes("model.bin"), HfdtEntryKind::file, 0U, bin_cid, {}}).value();
    root = src.trees().upsert_path(root, "bin/check.sh", {to_bytes("check.sh"), HfdtEntryKind::file, 1U, sh_cid, {}}).value();
    root = src.trees().upsert_path(root, "bin/code_ref", {to_bytes("code_ref"), HfdtEntryKind::symlink, 0U, sym_cid, {}}).value();
    root = src.trees().upsert_path(root, "src/code.cc", {to_bytes("code.cc"), HfdtEntryKind::file, 0U, code_cid, {}}).value();
    HFS_CHECK(harnessfs::git::oid::project_hfdt_tree_to_git(src.trees(), root, src.bindings()).has_value());

    std::vector<Digest256> parents;
    if (has_prev) parents.push_back(prev_commit);
    prev_commit = add_native_commit(src, repo, root, parents, 1700010000LL + rev,
                                    "commit rev " + std::to_string(rev) + "\n");
    has_prev = true;
  }

  // Bind all 6 commits in dual-hash mode
  SecurityPartitionContext ctx{repo, scope, make_digest(0x77U), 1ULL, {"refs/heads/main", "refs/tags/v1"}};
  const auto key_s1 = make_security_partition_key(ctx, GitOidAlg::sha1);
  const auto key_s256 = make_security_partition_key(ctx, GitOidAlg::sha256);

  auto anc_res = src.commits().topological_ancestors(prev_commit);
  HFS_CHECK(anc_res.has_value());
  for (const auto& cid : anc_res.value()) {
    harnessfs::git::oid::GitObjectBindingV2 dummy{GitObjectKind::commit, cid};
    const auto b1 = src.materialize_git_object_body(dummy, GitOidAlg::sha1).value();
    const auto b2 = src.materialize_git_object_body(dummy, GitOidAlg::sha256).value();
    harnessfs::git::oid::GitObjectBindingV2 cb;
    cb.object_kind = GitObjectKind::commit;
    cb.native_id = cid;
    cb.exact_payload_digest = harnessfs::git::oid::compute_exact_git_wire_digest(GitObjectKind::commit, b1, b2);
    cb.logical_bytes = b1.size();
    cb.sha1_oid = harnessfs::git::oid::compute_git_sha1_object_oid(GitObjectKind::commit, b1).value();
    cb.sha256_oid = harnessfs::git::oid::compute_git_sha256_object_oid(GitObjectKind::commit, b2).value();
    HFS_CHECK(src.bindings().register_binding(cb).has_value());
  }

  const auto head_bnd = src.bindings().find_by_native(GitObjectKind::commit, prev_commit).value();
  GitTagSpec tspec{head_bnd.oid_for(GitOidAlg::sha1), GitObjectKind::commit, "v1",
                   GitIdentityLine{"Tagger", "t@example.org", 1700010099LL, 0}, to_bytes("Annotated v1\n")};
  const Bytes tag_s1_raw = serialize_git_tag_body(tspec).value();
  const auto tag_env = src.envelopes().ingest_raw_tag(GitOidAlg::sha1, tag_s1_raw).value();
  const auto tag_s256_proj = src.envelopes().project_tag(tag_env.envelope_digest, GitOidAlg::sha256, src.bindings()).value();
  harnessfs::git::oid::GitObjectBindingV2 tb;
  tb.object_kind = GitObjectKind::tag;
  tb.native_id = tag_env.envelope_digest;
  tb.exact_payload_digest = harnessfs::git::oid::compute_exact_git_wire_digest(
      GitObjectKind::tag, tag_s1_raw, tag_s256_proj.serialized_body);
  tb.logical_bytes = tag_s1_raw.size();
  tb.sha1_oid = harnessfs::git::oid::compute_git_sha1_object_oid(GitObjectKind::tag, tag_s1_raw).value();
  tb.sha256_oid = harnessfs::git::oid::compute_git_sha256_object_oid(GitObjectKind::tag, tag_s256_proj.serialized_body).value();
  HFS_CHECK(src.bindings().register_binding(tb).has_value());

  // 1. Stream SHA-1 pack with max_delta_depth = 3 & verify via stock git index-pack + fsck!
  auto snap_s1 = CommitGenerationBitmapSnapshot::build(key_s1, src, std::array<AuthorizedRefTip, 2>{
          {{"refs/heads/main", head_bnd.oid_for(GitOidAlg::sha1)},
           {"refs/tags/v1", tb.oid_for(GitOidAlg::sha1)}}})
                     .value();

  BoundedPackBudgetController budget(4ULL * 1024ULL * 1024ULL, 100000ULL);
  StreamingPackGenerator gen(&budget, nullptr);
  StreamingPackConfig cfg_s1;
  cfg_s1.oid_alg = GitOidAlg::sha1;
  cfg_s1.max_delta_depth = 3U;
  cfg_s1.delta_window_size = 8U;

  BitmapSelectionRequest sel_s1;
  sel_s1.wants = {tb.oid_for(GitOidAlg::sha1)};
  Bytes pack_s1;
  auto st_s1 = gen.stream_pack_for_selection(key_s1, *snap_s1, src, sel_s1, cfg_s1, [&](std::span<const Byte> c) {
                                               pack_s1.insert(pack_s1.end(), c.begin(), c.end());
                                               return true;
                                             });
  HFS_CHECK(st_s1.has_value());
  HFS_CHECK(st_s1.value().ofs_delta_objects >= 4U);
  HFS_CHECK(st_s1.value().max_emitted_delta_depth <= 3U);
  HFS_CHECK(st_s1.value().nondelta_bypass_objects >= 1U);
  HFS_CHECK(budget.memory_budget().reserved_bytes() == 0U);
  HFS_CHECK(budget.active_scheduler_leases() == 0U);
  HFS_CHECK(budget.observed_read_workloads() >= 1U);

  verify_pack_with_stock_git(scratch / "verify_sha1", GitOidAlg::sha1, pack_s1,
                             head_bnd.oid_for(GitOidAlg::sha1), 6U);

  // 2. Stream SHA-256 pack & verify via stock git index-pack --strict + git fsck --full --strict!
  auto snap_s256 = CommitGenerationBitmapSnapshot::build(key_s256, src, std::array<AuthorizedRefTip, 2>{
          {{"refs/heads/main", head_bnd.oid_for(GitOidAlg::sha256)},
           {"refs/tags/v1", tb.oid_for(GitOidAlg::sha256)}}})
                       .value();
  StreamingPackConfig cfg_s256 = cfg_s1;
  cfg_s256.oid_alg = GitOidAlg::sha256;
  BitmapSelectionRequest sel_s256;
  sel_s256.wants = {tb.oid_for(GitOidAlg::sha256)};
  Bytes pack_s256;
  auto st_s256 = gen.stream_pack_for_selection(key_s256, *snap_s256, src, sel_s256, cfg_s256,
                                               [&](std::span<const Byte> c) {
                                                 pack_s256.insert(pack_s256.end(), c.begin(), c.end());
                                                 return true;
                                               });
  HFS_CHECK(st_s256.has_value());
  verify_pack_with_stock_git(scratch / "verify_sha256", GitOidAlg::sha256, pack_s256,
                             head_bnd.oid_for(GitOidAlg::sha256), 6U);

  // 3. Memory budget & scheduler op budget exhaustion fail-closed with 0 leaked reservations
  BoundedPackBudgetController tiny_mem(1024U, 100000ULL);
  StreamingPackGenerator gen_mem(&tiny_mem, nullptr);
  auto err_mem = gen_mem.stream_pack_for_selection(key_s1, *snap_s1, src, sel_s1, cfg_s1,
                                                   [](std::span<const Byte>) { return true; });
  HFS_CHECK(!err_mem.has_value() && err_mem.error() == GitPackErrc::memory_budget_exhausted);
  HFS_CHECK(tiny_mem.memory_budget().reserved_bytes() == 0U);

  BoundedPackBudgetController tiny_ops(4ULL * 1024ULL * 1024ULL, 1ULL);
  StreamingPackGenerator gen_ops(&tiny_ops, nullptr);
  auto err_ops = gen_ops.stream_pack_for_selection(key_s1, *snap_s1, src, sel_s1, cfg_s1,
                                                   [](std::span<const Byte>) { return true; });
  HFS_CHECK(!err_ops.has_value() && err_ops.error() == GitPackErrc::scheduler_budget_exhausted);
  HFS_CHECK(tiny_ops.active_scheduler_leases() == 0U);
}

void test_10k_commit_synthetic_history_and_tsan_concurrency(const std::filesystem::path& scratch) {
  static constexpr std::uint32_t kTotalCommits = 10000U;
  static constexpr std::size_t kTrackedFiles = 8U;

  NativeRepositoryPackSource src;
  const Uuid repo = make_uuid(0x81U);
  const AuthorityScope scope = make_scope(0x82U);
  const Bytes shared_commit_msg = to_bytes("10k synthetic benchmark commit\n");
  const Digest256 msg_cid = add_native_blob(src, shared_commit_msg);
  const Digest256 author_rec = make_digest(0x91U);

  Digest256 cur_tree = src.trees().empty_tree_id();
  std::array<std::string, kTrackedFiles> fnames;
  for (std::size_t f = 0; f != kTrackedFiles; ++f) {
    fnames[f] = "mod_" + std::to_string(f) + ".txt";
    const Digest256 bcid = add_native_blob(
        src, to_bytes("module " + std::to_string(f) + " initial shared header content\n"));
    cur_tree = src.trees()
                   .upsert_entry(cur_tree, {to_bytes(fnames[f]), HfdtEntryKind::file, 0U, bcid, {}})
                   .value();
  }

  Digest256 prev_cid{};
  Digest256 mid_cid_9950{};
  std::vector<Digest256> oldest_first;
  oldest_first.reserve(kTotalCommits);
  for (std::uint32_t i = 0; i != kTotalCommits; ++i) {
    const std::size_t slot = i % kTrackedFiles;
    const std::string payload =
        "module " + std::to_string(slot) + " shared delta prefix line, rev=" + std::to_string(i) + "\n";
    const Digest256 bcid = add_native_blob(src, to_bytes(payload));
    cur_tree = src.trees()
                   .upsert_entry(cur_tree, {to_bytes(fnames[slot]), HfdtEntryKind::file, 0U, bcid, {}})
                   .value();

    CommitRecordV21 rec;
    rec.repository_id = repo;
    rec.tree_root = cur_tree;
    if (i > 0U) rec.parents.push_back(prev_cid);
    rec.scope_kind = HfcmScopeKind::repository;
    rec.author_record = author_rec;
    rec.committer_record = author_rec;
    rec.authored_s = 1710000000LL + static_cast<std::int64_t>(i);
    rec.committed_s = rec.authored_s;
    rec.message_object = msg_cid;
    prev_cid = src.commits().ingest_commit(rec, false, nullptr).value();
    oldest_first.push_back(prev_cid);
    if (i == 9949U) mid_cid_9950 = prev_cid;
  }

  SecurityPartitionContext ctx{repo, scope, make_digest(0x95U), 1ULL, {"refs/heads/main"}};
  const auto key = make_security_partition_key(ctx, GitOidAlg::sha1);

  {
    for (const auto& cid : oldest_first) {
      const auto crec = src.commits().get_commit(cid).value();
      if (!src.bindings().find_by_native(GitObjectKind::tree, crec.tree_root).has_value()) {
        const auto entries = src.trees().list_entries(crec.tree_root).value();
        Bytes s1_tree;
        Bytes s256_tree;
        s1_tree.reserve(entries.size() * 36U);
        s256_tree.reserve(entries.size() * 48U);
        // entries from list_entries on flat ASCII names "mod_0.txt".."mod_7.txt" are already sorted!
        for (const auto& e : entries) {
          const auto bb = src.bindings().find_by_native(GitObjectKind::blob, e.target_digest).value();
          s1_tree.insert(s1_tree.end(), {'1', '0', '0', '6', '4', '4', ' '});
          s1_tree.insert(s1_tree.end(), e.name.begin(), e.name.end());
          s1_tree.push_back(0U);
          s1_tree.insert(s1_tree.end(), bb.sha1_oid.begin(), bb.sha1_oid.end());

          s256_tree.insert(s256_tree.end(), {'1', '0', '0', '6', '4', '4', ' '});
          s256_tree.insert(s256_tree.end(), e.name.begin(), e.name.end());
          s256_tree.push_back(0U);
          s256_tree.insert(s256_tree.end(), bb.sha256_oid.begin(), bb.sha256_oid.end());
        }
        harnessfs::git::oid::GitObjectBindingV2 tb;
        tb.object_kind = GitObjectKind::tree;
        tb.native_id = crec.tree_root;
        tb.exact_payload_digest =
            harnessfs::git::oid::compute_exact_git_wire_digest(GitObjectKind::tree, s1_tree, s256_tree);
        tb.logical_bytes = s1_tree.size();
        tb.sha1_oid = harnessfs::git::oid::compute_git_sha1_object_oid(GitObjectKind::tree, s1_tree).value();
        tb.sha256_oid = harnessfs::git::oid::compute_git_sha256_object_oid(GitObjectKind::tree, s256_tree).value();
        (void)src.bindings().register_binding(tb);
        src.put_cached_tree_wire(tb.oid_for(GitOidAlg::sha1), std::move(s1_tree));
      }
      harnessfs::git::oid::GitObjectBindingV2 dummy{GitObjectKind::commit, cid};
      const Bytes cb1 = src.materialize_git_object_body(dummy, GitOidAlg::sha1).value();
      const Bytes cb2 = src.materialize_git_object_body(dummy, GitOidAlg::sha256).value();
      harnessfs::git::oid::GitObjectBindingV2 cb;
      cb.object_kind = GitObjectKind::commit;
      cb.native_id = cid;
      cb.exact_payload_digest = harnessfs::git::oid::compute_exact_git_wire_digest(GitObjectKind::commit, cb1, cb2);
      cb.logical_bytes = cb1.size();
      cb.sha1_oid = harnessfs::git::oid::compute_git_sha1_object_oid(GitObjectKind::commit, cb1).value();
      cb.sha256_oid = harnessfs::git::oid::compute_git_sha256_object_oid(GitObjectKind::commit, cb2).value();
      HFS_CHECK(src.bindings().register_binding(cb).has_value());
    }
  }

  const auto head_oid = src.bindings().find_by_native(GitObjectKind::commit, prev_cid)->oid_for(GitOidAlg::sha1);
  const auto mid_oid = src.bindings().find_by_native(GitObjectKind::commit, mid_cid_9950)->oid_for(GitOidAlg::sha1);

  auto snap = CommitGenerationBitmapSnapshot::build(
                  key, src, std::array<AuthorizedRefTip, 1>{{{"refs/heads/main", head_oid}}}, 64U)
                  .value();
  HFS_CHECK(snap->total_commits() == kTotalCommits);
  HFS_CHECK(snap->checkpoint_bitmap_count() >= 156U);

  // Incremental bitmap selection (last 50 commits) uses checkpoint bitmaps in < 64 commit steps!
  BitmapSelectionRequest inc_req;
  inc_req.wants = {head_oid};
  inc_req.haves = {mid_oid};
  const auto inc_sel = snap->select_objects(key, inc_req).value();
  HFS_CHECK(inc_sel.bitmap_checkpoints_used >= 1U);
  HFS_CHECK(inc_sel.visited_commits <= 128U);

  // Stream FULL 10,000-commit packfile within strict 64 KiB sliding-window RAM budget
  // and verify with stock /usr/bin/git index-pack --strict and /usr/bin/git fsck --full --strict!
  BoundedPackBudgetController budget_10k(64U * 1024U, 1'000'000ULL);
  StreamingPackGenerator gen_10k(&budget_10k, nullptr);
  StreamingPackConfig cfg_10k;
  cfg_10k.delta_window_size = 4U;
  cfg_10k.max_delta_depth = 16U;
  cfg_10k.zlib_compression_level = 1;

  const auto dir_10k = scratch / "verify_10k";
  std::filesystem::remove_all(dir_10k);
  std::filesystem::create_directories(dir_10k);
  HFS_CHECK(run_git_cli({"git", "-C", dir_10k.string(), "init", "--bare", "-q", "--object-format=sha1"})
                .exit_code == 0);
  const auto pack_file_10k = dir_10k / "objects/pack/stream-10k.pack";
  std::ofstream pack_ofs(pack_file_10k, std::ios::binary | std::ios::trunc);
  HFS_CHECK(pack_ofs.good());

  BitmapSelectionRequest full_req;
  full_req.wants = {head_oid};
  auto st_10k = gen_10k.stream_pack_for_selection(
      key, *snap, src, full_req, cfg_10k, [&](std::span<const Byte> chunk) {
        pack_ofs.write(reinterpret_cast<const char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        return pack_ofs.good();
      });
  pack_ofs.close();
  HFS_CHECK(st_10k.has_value());
  HFS_CHECK(st_10k.value().commit_objects == kTotalCommits);
  HFS_CHECK(st_10k.value().ofs_delta_objects > 5000U);
  HFS_CHECK(st_10k.value().peak_window_ram_bytes <= 64U * 1024U);
  HFS_CHECK(budget_10k.memory_budget().reserved_bytes() == 0U);

  HFS_CHECK(
      run_git_cli({"git", "-C", dir_10k.string(), "index-pack", "--strict", pack_file_10k.string()}).exit_code ==
      0);
  HFS_CHECK(run_git_cli({"git", "-C", dir_10k.string(), "fsck", "--full", "--strict"}).exit_code == 0);
  const auto rev_cnt =
      run_git_cli({"git", "-C", dir_10k.string(), "rev-list", "--count", format_git_oid_hex(head_oid)});
  HFS_CHECK(rev_cnt.exit_code == 0 && rev_cnt.stdout_text == "10000");

  // Multi-threaded TSan concurrent pack generation + partitioned cache access
  BoundedPackBudgetController mt_budget(32ULL * 1024ULL * 1024ULL, 1'000'000ULL);
  SecurityPartitionedPackCache mt_cache(4ULL * 1024ULL * 1024ULL, 1ULL * 1024ULL * 1024ULL, &mt_budget);
  StreamingPackGenerator mt_gen(&mt_budget, &mt_cache);

  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&]() { for (int iter = 0; iter < 4; ++iter) { std::size_t bytes = 0U;
        auto res = mt_gen.stream_pack_for_selection(key, *snap, src, inc_req, cfg_10k,
                                                    [&](std::span<const Byte> c) {
                                                      bytes += c.size();
                                                      return true;
                                                    });
        HFS_CHECK(res.has_value() && bytes > 32U);
      }
    });
  }
  for (auto& th : threads) th.join();
  mt_cache.clear();
  HFS_CHECK(mt_budget.memory_budget().reserved_bytes() == 0U);
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      verbose = true;
    } else {
      std::cerr << "git_pack_test: unknown argument '" << arg << "'\n";
      return 2;
    }
  }

  const auto scratch = std::filesystem::temp_directory_path() /
                       ("hfs_git005_test_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::remove_all(scratch);
  std::filesystem::create_directories(scratch);
  struct Cleanup {
    std::filesystem::path p;
    ~Cleanup() {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } guard{scratch};

  test_security_partition_isolation_and_filters();
  test_ofs_delta_nondelta_binary_sha256_and_budgets(scratch);
  test_10k_commit_synthetic_history_and_tsan_concurrency(scratch);

  if (verbose) {
    std::cout << "GIT-005 security-partitioned bitmaps & streaming packfile suite: ALL CHECKS PASSED\n";
  }
  return 0;
}
