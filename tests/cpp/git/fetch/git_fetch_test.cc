#include <harnessfs/git/fetch/fetch.hpp>
#include <harnessfs/git/oid/oid.hpp>
#include <harnessfs/git/pack/pack.hpp>
#include <harnessfs/git/tree/tree.hpp>

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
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
using harnessfs::git::fetch::demux_upload_pack_response;
using harnessfs::git::fetch::FetchErrc;
using harnessfs::git::fetch::FetchRepositoryCatalog;
using harnessfs::git::fetch::GitLimitsV21;
using harnessfs::git::fetch::InMemoryOpenPinGcCoordinator;
using harnessfs::git::fetch::is_valid_downward_fetch_limits;
using harnessfs::git::fetch::PktKind;
using harnessfs::git::fetch::PktLineErrc;
using harnessfs::git::fetch::PktLineReader;
using harnessfs::git::fetch::PktLineWriter;
using harnessfs::git::fetch::RepositoryRefRecord;
using harnessfs::git::fetch::UploadPackNegotiationSession;
using harnessfs::git::oid::format_git_oid_hex;
using harnessfs::git::oid::GitIdentityLine;
using harnessfs::git::oid::GitObjectKind;
using harnessfs::git::oid::GitTagSpec;
using harnessfs::git::oid::serialize_git_tag_body;
using harnessfs::git::pack::BoundedPackBudgetController;
using harnessfs::git::pack::NativeRepositoryPackSource;
using harnessfs::git::pack::SecurityPartitionedBitmapRegistry;
using harnessfs::git::pack::SecurityPartitionedPackCache;
using harnessfs::git::tree::LogicalExtentKind;
using harnessfs::git::tree::LogicalExtentSlice;
using harnessfs::platform::crypto::Digest256;
using harnessfs::platform::ports::AuthorityScope;

void require_true(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "GIT-006 TEST FAILURE at line " << line << ": " << expr << "\n";
    std::abort();
  }
}

#define HFS_CHECK(cond) require_true(static_cast<bool>(cond), #cond, __LINE__)

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

Uuid make_uuid(Byte tag) {
  Uuid u{};
  for (std::size_t i = 0; i != u.size(); ++i) u[i] = static_cast<Byte>(tag + static_cast<Byte>(i));
  return u;
}

Digest256 make_digest(Byte tag) {
  Digest256 d{};
  for (std::size_t i = 0; i != d.size(); ++i) d[i] = static_cast<Byte>(tag ^ static_cast<Byte>(i + 1U));
  return d;
}

AuthorityScope make_scope(Byte tag, std::uint64_t epoch = 1ULL) {
  return {make_uuid(tag), make_uuid(static_cast<Byte>(tag + 0x10U)), make_digest(tag), epoch};
}

struct SpawnOut {
  int exit_code{-1};
  std::string stdout_text{};
};

SpawnOut run_git_cli(const std::vector<std::string>& args,
                     std::span<const Byte> stdin_bytes = {}) {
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

  std::size_t written = 0U;
  while (written < stdin_bytes.size()) {
    const ssize_t n = ::write(in_pipe[1], stdin_bytes.data() + written,
                              stdin_bytes.size() - written);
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

void index_pack_in_bare_repo(const std::filesystem::path& bare_dir,
                             std::string_view pack_name,
                             std::span<const Byte> pack_bytes,
                             bool init_repo = true,
                             bool run_fsck = false,
                             std::string_view shallow_boundary_hex = {},
                             bool is_promisor_partial = false) {
  if (init_repo) {
    std::filesystem::remove_all(bare_dir);
    std::filesystem::create_directories(bare_dir);
    HFS_CHECK(run_git_cli({"git", "-C", bare_dir.string(), "init", "--bare", "-q",
                           "--object-format=sha1"})
                  .exit_code == 0);
  }
  if (!shallow_boundary_hex.empty()) {
    std::ofstream sofs(bare_dir / "shallow", std::ios::binary | std::ios::trunc);
    HFS_CHECK(sofs.good());
    sofs << shallow_boundary_hex << "\n";
  }
  if (is_promisor_partial) {
    HFS_CHECK(run_git_cli({"git", "-C", bare_dir.string(), "index-pack", "--stdin",
                           "--fsck-objects", "--promisor=harnessfs"},
                          pack_bytes)
                  .exit_code == 0);
    return;
  }
  const auto p = bare_dir / "objects/pack" / std::string(pack_name);
  {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    HFS_CHECK(ofs.good());
    ofs.write(reinterpret_cast<const char*>(pack_bytes.data()),
              static_cast<std::streamsize>(pack_bytes.size()));
  }
  HFS_CHECK(run_git_cli({"git", "-C", bare_dir.string(), "index-pack", "--strict", p.string()})
                .exit_code == 0);
  if (run_fsck) {
    HFS_CHECK(run_git_cli({"git", "-C", bare_dir.string(), "fsck", "--full", "--strict"})
                  .exit_code == 0);
  }
}

struct DemoRepoObjects {
  Uuid repo_id{};
  AuthorityScope scope{};
  Digest256 alice{};
  Digest256 bob{};

  GitOidV21 c1_oid{}, c2_oid{}, c3_oid{};
  GitOidV21 c3_root_tree_oid{}, c3_sub_tree_oid{};
  GitOidV21 c3_blob_oid{};
  Digest256 c3_blob_cid{};

  GitOidV21 hidden_commit_oid{}, hidden_tree_oid{}, hidden_blob_oid{};
  GitOidV21 tag_v1_oid{};
};

DemoRepoObjects populate_demo_repo(NativeRepositoryPackSource& src,
                                   FetchRepositoryCatalog& catalog) {
  DemoRepoObjects d;
  d.repo_id = make_uuid(0x11U);
  d.scope = make_scope(0x22U);
  d.alice = make_digest(0xA1U);
  d.bob = make_digest(0xB2U);

  catalog.grant_repository_read(d.repo_id, d.scope, d.alice);
  catalog.grant_repository_read(d.repo_id, d.scope, d.bob);

  const auto put_blob = [&](std::string_view text) -> Digest256 {
    const Bytes raw = to_bytes(text);
    std::vector<LogicalExtentSlice> slices;
    if (!raw.empty()) slices.push_back({0ULL, raw.size(), LogicalExtentKind::data, raw});
    auto bnd = src.bindings().stream_and_bind_blob(raw.size(), slices).value();
    src.put_blob(bnd.native_id, raw);
    return bnd.native_id;
  };

  const auto bind_commit = [&](const Digest256& tree_root,
                               const std::vector<Digest256>& parents,
                               std::int64_t ts, std::string_view msg) -> Digest256 {
    HFS_CHECK(harnessfs::git::oid::project_hfdt_tree_to_git(src.trees(), tree_root, src.bindings())
                  .has_value());
    CommitRecordV21 rec;
    rec.repository_id = d.repo_id;
    rec.tree_root = tree_root;
    rec.parents = parents;
    rec.scope_kind = HfcmScopeKind::repository;
    rec.author_record = make_digest(0x51U);
    rec.committer_record = make_digest(0x52U);
    rec.authored_s = ts;
    rec.committed_s = ts;
    rec.message_object = put_blob(msg);
    const Digest256 cid = src.commits().ingest_commit(rec, true, &src.trees()).value();

    harnessfs::git::oid::GitObjectBindingV2 dummy{GitObjectKind::commit, cid};
    const Bytes b1 = src.materialize_git_object_body(dummy, GitOidAlg::sha1).value();
    const Bytes b2 = src.materialize_git_object_body(dummy, GitOidAlg::sha256).value();
    harnessfs::git::oid::GitObjectBindingV2 cb;
    cb.object_kind = GitObjectKind::commit;
    cb.native_id = cid;
    cb.exact_payload_digest =
        harnessfs::git::oid::compute_exact_git_wire_digest(GitObjectKind::commit, b1, b2);
    cb.logical_bytes = b1.size();
    cb.sha1_oid = harnessfs::git::oid::compute_git_sha1_object_oid(GitObjectKind::commit, b1).value();
    cb.sha256_oid =
        harnessfs::git::oid::compute_git_sha256_object_oid(GitObjectKind::commit, b2).value();
    HFS_CHECK(src.bindings().register_binding(cb).has_value());
    return cid;
  };

  // Public history: C1 -> C2 -> C3
  const Digest256 b1 = put_blob("v1 public content\n");
  Digest256 t1 = src.trees().empty_tree_id();
  t1 = src.trees().upsert_path(t1, "pkg/app.cc", {to_bytes("app.cc"), HfdtEntryKind::file, 0U, b1, {}}).value();
  const Digest256 c1 = bind_commit(t1, {}, 1700001000LL, "commit 1\n");

  const Digest256 b2 = put_blob("v2 public content\n");
  Digest256 t2 = t1;
  t2 = src.trees().upsert_path(t2, "pkg/app.cc", {to_bytes("app.cc"), HfdtEntryKind::file, 0U, b2, {}}).value();
  const Digest256 c2 = bind_commit(t2, {c1}, 1700002000LL, "commit 2\n");

  d.c3_blob_cid = put_blob("v3 public promisor hydrator target payload\n");
  Digest256 t3 = t2;
  t3 = src.trees().upsert_path(t3, "pkg/app.cc", {to_bytes("app.cc"), HfdtEntryKind::file, 0U, d.c3_blob_cid, {}}).value();
  const Digest256 c3 = bind_commit(t3, {c2}, 1700003000LL, "commit 3\n");

  d.c1_oid = src.bindings().find_by_native(GitObjectKind::commit, c1)->oid_for(GitOidAlg::sha1);
  d.c2_oid = src.bindings().find_by_native(GitObjectKind::commit, c2)->oid_for(GitOidAlg::sha1);
  d.c3_oid = src.bindings().find_by_native(GitObjectKind::commit, c3)->oid_for(GitOidAlg::sha1);
  d.c3_root_tree_oid = src.bindings().find_by_native(GitObjectKind::tree, t3)->oid_for(GitOidAlg::sha1);
  const Digest256 sub_t3 = src.trees().extract_subtree(t3, "pkg").value();
  d.c3_sub_tree_oid = src.bindings().find_by_native(GitObjectKind::tree, sub_t3)->oid_for(GitOidAlg::sha1);
  d.c3_blob_oid = src.bindings().find_by_native(GitObjectKind::blob, d.c3_blob_cid)->oid_for(GitOidAlg::sha1);

  // Annotated tag v1.0 -> C3
  GitTagSpec tspec{d.c3_oid, GitObjectKind::commit, "v1.0",
                   GitIdentityLine{"Rel", "rel@example.org", 1700003500LL, 0}, to_bytes("Release 1.0\n")};
  const Bytes tag_raw = serialize_git_tag_body(tspec).value();
  const auto tag_env = src.envelopes().ingest_raw_tag(GitOidAlg::sha1, tag_raw).value();
  const auto tag_s256 = src.envelopes().project_tag(tag_env.envelope_digest, GitOidAlg::sha256, src.bindings()).value();
  harnessfs::git::oid::GitObjectBindingV2 tb;
  tb.object_kind = GitObjectKind::tag;
  tb.native_id = tag_env.envelope_digest;
  tb.exact_payload_digest = harnessfs::git::oid::compute_exact_git_wire_digest(
      GitObjectKind::tag, tag_raw, tag_s256.serialized_body);
  tb.logical_bytes = tag_raw.size();
  tb.sha1_oid = harnessfs::git::oid::compute_git_sha1_object_oid(GitObjectKind::tag, tag_raw).value();
  tb.sha256_oid =
      harnessfs::git::oid::compute_git_sha256_object_oid(GitObjectKind::tag, tag_s256.serialized_body).value();
  HFS_CHECK(src.bindings().register_binding(tb).has_value());
  d.tag_v1_oid = tb.oid_for(GitOidAlg::sha1);

  // Restricted hidden branch: visible ONLY to Alice (NOT Bob!)
  const Digest256 hb = put_blob("RESTRICTED SECURITY INCIDENT PAYLOAD\n");
  Digest256 ht = t2;
  ht = src.trees().upsert_path(ht, "sec/embargo.txt", {to_bytes("embargo.txt"), HfdtEntryKind::file, 0U, hb, {}}).value();
  const Digest256 hc = bind_commit(ht, {c2}, 1700004000LL, "embargo fix\n");
  d.hidden_commit_oid = src.bindings().find_by_native(GitObjectKind::commit, hc)->oid_for(GitOidAlg::sha1);
  d.hidden_tree_oid = src.bindings().find_by_native(GitObjectKind::tree, ht)->oid_for(GitOidAlg::sha1);
  d.hidden_blob_oid = src.bindings().find_by_native(GitObjectKind::blob, hb)->oid_for(GitOidAlg::sha1);

  catalog.upsert_ref(d.repo_id, {"HEAD", d.c3_oid, GitObjectKind::commit, std::nullopt, "refs/heads/main", false, {}});
  catalog.upsert_ref(d.repo_id, {"refs/heads/main", d.c3_oid, GitObjectKind::commit, std::nullopt, std::nullopt, false, {}});
  catalog.upsert_ref(d.repo_id, {"refs/tags/v1.0", d.tag_v1_oid, GitObjectKind::tag, d.c3_oid, std::nullopt, false, {}});

  RepositoryRefRecord hidden_ref;
  hidden_ref.ref_name = "refs/heads/sec-incident";
  hidden_ref.target_oid = d.hidden_commit_oid;
  hidden_ref.target_kind = GitObjectKind::commit;
  hidden_ref.restricted = true;
  hidden_ref.allowed_principals.insert(d.alice);
  catalog.upsert_ref(d.repo_id, std::move(hidden_ref));
  return d;
}

void test_pkt_line_framing_and_sideband64k() {
  Bytes buf;
  PktLineWriter w([&](std::span<const Byte> c) {
    buf.insert(buf.end(), c.begin(), c.end());
    return true;
  });
  HFS_CHECK(w.write_text("version 2\n"));
  HFS_CHECK(w.write_delim());
  Bytes large(140000U, static_cast<Byte>('P'));
  HFS_CHECK(w.write_sideband_64k(1U, large));
  HFS_CHECK(w.write_flush());
  HFS_CHECK(w.write_response_end());

  PktLineReader r(buf, 16U);
  const auto p0 = r.next();
  HFS_CHECK(p0.has_value() && p0.value().kind == PktKind::data &&
            p0.value().text_trimmed_lf() == "version 2");
  HFS_CHECK(r.next().value().kind == PktKind::delim);

  Bytes reassembled;
  for (int k = 0; k < 3; ++k) {
    const auto pk = r.next().value();
    HFS_CHECK(pk.kind == PktKind::data && pk.payload[0] == 1U);
    reassembled.insert(reassembled.end(), pk.payload.begin() + 1, pk.payload.end());
  }
  HFS_CHECK(reassembled == large);
  HFS_CHECK(r.next().value().kind == PktKind::flush);
  HFS_CHECK(r.next().value().kind == PktKind::response_end);
  HFS_CHECK(r.eof());

  // Reject reserved 0003 and oversized >65520
  const Bytes bad0003 = to_bytes("0003");
  HFS_CHECK(PktLineReader(bad0003, 8U).next().error() == PktLineErrc::invalid_reserved_length);
  const Bytes bad_over = to_bytes("fff1");
  HFS_CHECK(PktLineReader(bad_over, 8U).next().error() == PktLineErrc::oversized_packet);
}

void test_v0_v1_multi_round_shallow_and_v2_promisor_hydration(
    const std::filesystem::path& scratch) {
  NativeRepositoryPackSource src;
  FetchRepositoryCatalog catalog;
  InMemoryOpenPinGcCoordinator gc;
  SecurityPartitionedBitmapRegistry bm_reg;
  BoundedPackBudgetController budget;
  SecurityPartitionedPackCache cache(16ULL * 1024ULL * 1024ULL, 4ULL * 1024ULL * 1024ULL, &budget);
  const auto demo = populate_demo_repo(src, catalog);

  // 1. Protocol v0/v1 ref advertisement hides sec-incident from Bob, shows to Alice
  {
    UploadPackNegotiationSession bob_sess(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                          src, catalog, gc, &bm_reg, &cache, &budget);
    const auto bob_adv = bob_sess.advertise_refs_v0_v1(true).value();
    const std::string bob_adv_txt(reinterpret_cast<const char*>(bob_adv.data()), bob_adv.size());
    HFS_CHECK(bob_adv_txt.find("version 1") != std::string::npos);
    HFS_CHECK(bob_adv_txt.find("refs/heads/main") != std::string::npos);
    HFS_CHECK(bob_adv_txt.find("refs/tags/v1.0^{}") != std::string::npos);
    HFS_CHECK(bob_adv_txt.find("sec-incident") == std::string::npos);
    HFS_CHECK(bob_sess.has_active_open_pin_lease());

    // Multi-round v1 negotiation: Round 1 sends want C3 + unknown have -> NAK (pin held!)
    Bytes req_r1;
    PktLineWriter wr1([&](std::span<const Byte> c) {
      req_r1.insert(req_r1.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(wr1.write_text("want " + format_git_oid_hex(demo.c3_oid) +
                             " multi_ack_detailed side-band-64k ofs-delta shallow filter\n"));
    HFS_CHECK(wr1.write_text("deepen 2\n"));
    HFS_CHECK(wr1.write_flush());
    HFS_CHECK(wr1.write_text("have 1111111111111111111111111111111111111111\n"));
    HFS_CHECK(wr1.write_flush());

    Bytes resp_r1;
    auto out_r1 = bob_sess.handle_v0_v1_round(req_r1, [&](std::span<const Byte> c) {
      resp_r1.insert(resp_r1.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(out_r1.has_value() && !out_r1.value().packfile_emitted);
    HFS_CHECK(bob_sess.has_active_open_pin_lease());
    const std::string r1_txt(reinterpret_cast<const char*>(resp_r1.data()), resp_r1.size());
    HFS_CHECK(r1_txt.find("shallow " + format_git_oid_hex(demo.c2_oid)) != std::string::npos);
    HFS_CHECK(r1_txt.find("NAK") != std::string::npos);

    // Round 2 sends done -> streams shallow depth-2 packfile & releases open_pins!
    Bytes req_r2;
    PktLineWriter wr2([&](std::span<const Byte> c) {
      req_r2.insert(req_r2.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(wr2.write_text("done\n"));

    Bytes resp_r2;
    auto out_r2 = bob_sess.handle_v0_v1_round(req_r2, [&](std::span<const Byte> c) {
      resp_r2.insert(resp_r2.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(out_r2.has_value() && out_r2.value().packfile_emitted);
    HFS_CHECK(out_r2.value().pack_stats.commit_objects == 2U);  // C3 and C2 only (C1 excluded by deepen 2!)
    HFS_CHECK(!bob_sess.has_active_open_pin_lease());

    const auto demux = demux_upload_pack_response(resp_r2, false).value();
    index_pack_in_bare_repo(scratch / "v1_shallow", "v1.pack", demux.pack_bytes,
                            true, false, format_git_oid_hex(demo.c2_oid), false);
  }

  // 2. Protocol v2 ls-refs + partial clone (blob:none, tree:0) + promisor demand hydration (G-10)!
  {
    const auto v2_adv = UploadPackNegotiationSession::advertise_capabilities_v2(GitOidAlg::sha1);
    const std::string adv_s(reinterpret_cast<const char*>(v2_adv.data()), v2_adv.size());
    HFS_CHECK(adv_s.find("version 2") != std::string::npos &&
              adv_s.find("filter") != std::string::npos);

    UploadPackNegotiationSession bob_v2(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                        src, catalog, gc, &bm_reg, &cache, &budget);
    // v2 ls-refs
    Bytes ls_req;
    PktLineWriter wls([&](std::span<const Byte> c) {
      ls_req.insert(ls_req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(wls.write_text("command=ls-refs\n"));
    HFS_CHECK(wls.write_delim());
    HFS_CHECK(wls.write_text("peel\n"));
    HFS_CHECK(wls.write_text("symrefs\n"));
    HFS_CHECK(wls.write_flush());

    Bytes ls_resp;
    HFS_CHECK(bob_v2.handle_v2_command(ls_req, [&](std::span<const Byte> c) {
                ls_resp.insert(ls_resp.end(), c.begin(), c.end());
                return true;
              }).has_value());
    const std::string ls_txt(reinterpret_cast<const char*>(ls_resp.data()), ls_resp.size());
    HFS_CHECK(ls_txt.find("symref-target:refs/heads/main") != std::string::npos);
    HFS_CHECK(ls_txt.find("peeled:" + format_git_oid_hex(demo.c3_oid)) != std::string::npos);
    HFS_CHECK(ls_txt.find("sec-incident") == std::string::npos);

    // v2 fetch with filter blob:none
    Bytes fn_req;
    PktLineWriter wfn([&](std::span<const Byte> c) {
      fn_req.insert(fn_req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(wfn.write_text("command=fetch\n"));
    HFS_CHECK(wfn.write_delim());
    HFS_CHECK(wfn.write_text("ofs-delta\n"));
    HFS_CHECK(wfn.write_text("filter blob:none\n"));
    HFS_CHECK(wfn.write_text("want " + format_git_oid_hex(demo.c3_oid) + "\n"));
    HFS_CHECK(wfn.write_text("done\n"));
    HFS_CHECK(wfn.write_flush());

    Bytes fn_resp;
    const auto fn_out = bob_v2.handle_v2_command(fn_req, [&](std::span<const Byte> c) {
      fn_resp.insert(fn_resp.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(fn_out.has_value() && fn_out.value().packfile_emitted);
    HFS_CHECK(fn_out.value().pack_stats.blob_objects == 0U);
    HFS_CHECK(fn_out.value().pack_stats.tree_objects >= 3U);
    const auto fn_demux = demux_upload_pack_response(fn_resp, true).value();
    index_pack_in_bare_repo(scratch / "v2_partial", "base-blob-none.pack", fn_demux.pack_bytes,
                            true, false, {}, true);

    // v2 promisor demand hydration: Bob requests want <c3_blob_oid> directly!
    UploadPackNegotiationSession bob_hydrate(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                             src, catalog, gc, &bm_reg, &cache, &budget);
    Bytes hyd_req;
    PktLineWriter wh([&](std::span<const Byte> c) {
      hyd_req.insert(hyd_req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(wh.write_text("command=fetch\n"));
    HFS_CHECK(wh.write_delim());
    HFS_CHECK(wh.write_text("want " + format_git_oid_hex(demo.c3_blob_oid) + "\n"));
    HFS_CHECK(wh.write_text("done\n"));
    HFS_CHECK(wh.write_flush());

    Bytes hyd_resp;
    const auto hyd_out = bob_hydrate.handle_v2_command(hyd_req, [&](std::span<const Byte> c) {
      hyd_resp.insert(hyd_resp.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(hyd_out.has_value() && hyd_out.value().pack_stats.blob_objects == 1U);
    const auto hyd_demux = demux_upload_pack_response(hyd_resp, true).value();
    index_pack_in_bare_repo(scratch / "v2_partial", "hydrated-blob.pack", hyd_demux.pack_bytes,
                            false, false);
    const auto cat_blob = run_git_cli(
        {"git", "-C", (scratch / "v2_partial").string(), "cat-file", "-p",
         format_git_oid_hex(demo.c3_blob_oid)});
    HFS_CHECK(cat_blob.exit_code == 0 &&
              cat_blob.stdout_text == "v3 public promisor hydrator target payload");

    // v2 filter tree:0 + demand hydration of c3_root_tree_oid
    UploadPackNegotiationSession bob_t0(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                        src, catalog, gc, &bm_reg, &cache, &budget);
    Bytes t0_req;
    PktLineWriter wt0([&](std::span<const Byte> c) {
      t0_req.insert(t0_req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(wt0.write_text("command=fetch\n"));
    HFS_CHECK(wt0.write_delim());
    HFS_CHECK(wt0.write_text("filter tree:0\n"));
    HFS_CHECK(wt0.write_text("want " + format_git_oid_hex(demo.c3_oid) + "\n"));
    HFS_CHECK(wt0.write_text("done\n"));
    HFS_CHECK(wt0.write_flush());

    Bytes t0_resp;
    const auto t0_out = bob_t0.handle_v2_command(t0_req, [&](std::span<const Byte> c) {
      t0_resp.insert(t0_resp.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(t0_out.has_value() && t0_out.value().pack_stats.commit_objects == 3U &&
              t0_out.value().pack_stats.tree_objects == 0U &&
              t0_out.value().pack_stats.blob_objects == 0U);

    UploadPackNegotiationSession bob_t0_hyd(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                            src, catalog, gc, &bm_reg, &cache, &budget);
    Bytes th_req;
    PktLineWriter wth([&](std::span<const Byte> c) {
      th_req.insert(th_req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(wth.write_text("command=fetch\n"));
    HFS_CHECK(wth.write_delim());
    HFS_CHECK(wth.write_text("filter tree:0\n"));
    HFS_CHECK(wth.write_text("want " + format_git_oid_hex(demo.c3_root_tree_oid) + "\n"));
    HFS_CHECK(wth.write_text("done\n"));
    HFS_CHECK(wth.write_flush());

    Bytes th_resp;
    const auto th_out = bob_t0_hyd.handle_v2_command(th_req, [&](std::span<const Byte> c) {
      th_resp.insert(th_resp.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(th_out.has_value() && th_out.value().pack_stats.tree_objects == 1U &&
              th_out.value().pack_stats.blob_objects == 0U);
  }

  // 3. Hidden / unauthorized OID refusal (G-10: Bob probing hidden commit, tree, or blob fails closed!)
  for (const auto& hidden_oid :
       {demo.hidden_commit_oid, demo.hidden_tree_oid, demo.hidden_blob_oid}) {
    UploadPackNegotiationSession bob_probe(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                           src, catalog, gc, &bm_reg, &cache, &budget);
    Bytes p_req;
    PktLineWriter wp([&](std::span<const Byte> c) {
      p_req.insert(p_req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(wp.write_text("command=fetch\n"));
    HFS_CHECK(wp.write_delim());
    HFS_CHECK(wp.write_text("want " + format_git_oid_hex(hidden_oid) + "\n"));
    HFS_CHECK(wp.write_text("done\n"));
    HFS_CHECK(wp.write_flush());

    Bytes p_resp;
    const auto p_out = bob_probe.handle_v2_command(p_req, [&](std::span<const Byte> c) {
      p_resp.insert(p_resp.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(!p_out.has_value() && p_out.error() == FetchErrc::unauthorized_want);
    HFS_CHECK(demux_upload_pack_response(p_resp, true).error() ==
              PktLineErrc::remote_error_packet);
  }
}

void test_hostile_flood_and_cpu_deadline_caps() {
  GitLimitsV21 invalid_up{};
  invalid_up.max_haves = 100000U;
  HFS_CHECK(!is_valid_downward_fetch_limits(invalid_up));

  NativeRepositoryPackSource src;
  FetchRepositoryCatalog catalog;
  InMemoryOpenPinGcCoordinator gc;
  const auto demo = populate_demo_repo(src, catalog);

  // 1. Hostile 'have' flood terminates at max_haves
  {
    GitLimitsV21 lim{};
    lim.max_haves = 4U;
    UploadPackNegotiationSession sess(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                      src, catalog, gc, nullptr, nullptr, nullptr, lim);
    Bytes req;
    PktLineWriter w([&](std::span<const Byte> c) {
      req.insert(req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(w.write_text("command=fetch\n"));
    HFS_CHECK(w.write_delim());
    HFS_CHECK(w.write_text("want " + format_git_oid_hex(demo.c3_oid) + "\n"));
    for (int i = 0; i < 6; ++i) {
      HFS_CHECK(w.write_text("have 222222222222222222222222222222222222222" +
                             std::to_string(i) + "\n"));
    }
    HFS_CHECK(w.write_flush());

    auto r = sess.handle_v2_command(req, [](std::span<const Byte>) { return true; });
    HFS_CHECK(!r.has_value() && r.error() == FetchErrc::have_cap_exceeded);
  }

  // 2. Hostile 'deepen' flood (> max_deepen = 1024) & negotiation rounds cap & pkt-line cap
  {
    UploadPackNegotiationSession sess(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                      src, catalog, gc);
    Bytes req;
    PktLineWriter w([&](std::span<const Byte> c) {
      req.insert(req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(w.write_text("command=fetch\n"));
    HFS_CHECK(w.write_delim());
    HFS_CHECK(w.write_text("want " + format_git_oid_hex(demo.c3_oid) + "\n"));
    HFS_CHECK(w.write_text("deepen 1025\n"));
    HFS_CHECK(w.write_flush());

    auto r = sess.handle_v2_command(req, [](std::span<const Byte>) { return true; });
    HFS_CHECK(!r.has_value() && r.error() == FetchErrc::deepen_cap_exceeded);
  }

  {
    GitLimitsV21 lim{};
    lim.max_neg_rounds = 2U;
    UploadPackNegotiationSession sess(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                      src, catalog, gc, nullptr, nullptr, nullptr, lim);
    Bytes round_req;
    PktLineWriter w([&](std::span<const Byte> c) {
      round_req.insert(round_req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(w.write_text("command=fetch\n"));
    HFS_CHECK(w.write_delim());
    HFS_CHECK(w.write_text("wait-for-done\n"));
    HFS_CHECK(w.write_text("want " + format_git_oid_hex(demo.c3_oid) + "\n"));
    HFS_CHECK(w.write_text("have 3333333333333333333333333333333333333333\n"));
    HFS_CHECK(w.write_flush());

    HFS_CHECK(sess.handle_v2_command(round_req, [](std::span<const Byte>) { return true; }).has_value());
    HFS_CHECK(sess.handle_v2_command(round_req, [](std::span<const Byte>) { return true; }).has_value());
    const auto r3 = sess.handle_v2_command(round_req, [](std::span<const Byte>) { return true; });
    HFS_CHECK(!r3.has_value() && r3.error() == FetchErrc::negotiation_rounds_exceeded);
  }

  {
    GitLimitsV21 lim{};
    lim.max_pkt_lines = 5U;
    UploadPackNegotiationSession sess(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                      src, catalog, gc, nullptr, nullptr, nullptr, lim);
    Bytes flood_req;
    PktLineWriter w([&](std::span<const Byte> c) {
      flood_req.insert(flood_req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(w.write_text("command=fetch\n"));
    HFS_CHECK(w.write_delim());
    for (int i = 0; i < 8; ++i) HFS_CHECK(w.write_text("no-progress\n"));
    HFS_CHECK(w.write_flush());

    const auto r = sess.handle_v2_command(flood_req, [](std::span<const Byte>) { return true; });
    HFS_CHECK(!r.has_value() && r.error() == FetchErrc::pkt_line_cap_exceeded);
  }

  // 3. Per-principal negotiation CPU/wall-clock deadline enforcement
  {
    std::uint64_t fake_now_ns = 1'000'000'000ULL;
    GitLimitsV21 lim{};
    lim.per_principal_neg_deadline_ns = 500'000'000ULL;  // 500 ms
    UploadPackNegotiationSession sess(
        demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1, src, catalog, gc,
        nullptr, nullptr, nullptr, lim, [&]() -> std::uint64_t {
          const std::uint64_t cur = fake_now_ns;
          fake_now_ns += 200'000'000ULL;  // +200 ms per clock check
          return cur;
        });

    Bytes req;
    PktLineWriter w([&](std::span<const Byte> c) {
      req.insert(req.end(), c.begin(), c.end());
      return true;
    });
    HFS_CHECK(w.write_text("command=fetch\n"));
    HFS_CHECK(w.write_delim());
    HFS_CHECK(w.write_text("want " + format_git_oid_hex(demo.c3_oid) + "\n"));
    HFS_CHECK(w.write_text("done\n"));
    HFS_CHECK(w.write_flush());

    const auto r = sess.handle_v2_command(req, [](std::span<const Byte>) { return true; });
    HFS_CHECK(!r.has_value() && r.error() == FetchErrc::principal_deadline_exceeded);
  }
}

void test_g11_concurrent_gc_pin_lease_safety(const std::filesystem::path& scratch) {
  NativeRepositoryPackSource src;
  FetchRepositoryCatalog catalog;
  InMemoryOpenPinGcCoordinator gc;
  const auto demo = populate_demo_repo(src, catalog);

  UploadPackNegotiationSession sess(demo.repo_id, demo.scope, demo.bob, GitOidAlg::sha1,
                                    src, catalog, gc);
  // Freeze snapshot & acquire open_pins BEFORE ref deletion and concurrent GC!
  HFS_CHECK(sess.advertise_refs_v0_v1(false).has_value());
  HFS_CHECK(sess.has_active_open_pin_lease());
  HFS_CHECK(gc.is_native_object_pinned(demo.c3_blob_cid));

  // Concurrently delete refs/heads/main and run GC sweeps in a background thread
  // WHILE the packfile is streaming!
  catalog.delete_ref(demo.repo_id, "refs/heads/main");
  catalog.delete_ref(demo.repo_id, "HEAD");
  catalog.delete_ref(demo.repo_id, "refs/tags/v1.0");

  std::atomic<bool> stream_active{true};
  std::atomic<std::size_t> gc_sweeps_executed{0U};
  std::atomic<std::size_t> reclaimed_by_bg{0U};
  const std::array<Digest256, 1> gc_candidates{demo.c3_blob_cid};

  std::thread gc_worker([&]() {
    while (stream_active.load(std::memory_order_acquire)) {
      reclaimed_by_bg.fetch_add(
          gc.run_concurrent_gc_prune(src, gc_candidates), std::memory_order_release);
      gc_sweeps_executed.fetch_add(1U, std::memory_order_release);
      std::this_thread::yield();
    }
  });

  while (gc_sweeps_executed.load(std::memory_order_acquire) < 4U) {
    std::this_thread::yield();
  }

  Bytes fetch_req;
  PktLineWriter wf([&](std::span<const Byte> c) {
    fetch_req.insert(fetch_req.end(), c.begin(), c.end());
    return true;
  });
  HFS_CHECK(wf.write_text("command=fetch\n"));
  HFS_CHECK(wf.write_delim());
  HFS_CHECK(wf.write_text("want " + format_git_oid_hex(demo.c3_oid) + "\n"));
  HFS_CHECK(wf.write_text("done\n"));
  HFS_CHECK(wf.write_flush());

  Bytes wire_resp;
  auto res = sess.handle_v2_command(fetch_req, [&](std::span<const Byte> chunk) {
    // While actively streaming chunks, open_pins MUST remain held and 0 bytes reclaimed!
    HFS_CHECK(sess.has_active_open_pin_lease());
    HFS_CHECK(reclaimed_by_bg.load(std::memory_order_acquire) == 0U);
    std::this_thread::yield();
    wire_resp.insert(wire_resp.end(), chunk.begin(), chunk.end());
    return true;
  });

  stream_active.store(false, std::memory_order_release);
  gc_worker.join();

  HFS_CHECK(res.has_value() && res.value().packfile_emitted);
  HFS_CHECK(!sess.has_active_open_pin_lease());
  HFS_CHECK(gc.active_lease_count() == 0U);

  // Delivered pack bytes are 100% intact and pass stock git index-pack --strict + git fsck --full --strict!
  const auto demux = demux_upload_pack_response(wire_resp, true).value();
  index_pack_in_bare_repo(scratch / "g11_gc_safe", "g11.pack", demux.pack_bytes, true, true);

  // Now that open_pins lease is released, GC reclaims the unreferenced blob!
  const std::size_t reclaimed_after =
      reclaimed_by_bg.load(std::memory_order_acquire) +
      gc.run_concurrent_gc_prune(src, gc_candidates);
  HFS_CHECK(reclaimed_after == 1U);
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      verbose = true;
    } else {
      std::cerr << "git_fetch_test: unknown argument '" << arg << "'\n";
      return 2;
    }
  }

  const auto scratch = std::filesystem::temp_directory_path() /
                       ("hfs_git006_test_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::remove_all(scratch);
  std::filesystem::create_directories(scratch);
  struct Cleanup {
    std::filesystem::path p;
    ~Cleanup() {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } guard{scratch};

  test_pkt_line_framing_and_sideband64k();
  test_v0_v1_multi_round_shallow_and_v2_promisor_hydration(scratch);
  test_hostile_flood_and_cpu_deadline_caps();
  test_g11_concurrent_gc_pin_lease_safety(scratch);

  if (verbose) {
    std::cout << "GIT-006 protocol v0/v1/v2 fetch negotiation, promisor hydration & open_pins GC suite: ALL G-10/G-11 CHECKS PASSED\n";
  }
  return 0;
}
