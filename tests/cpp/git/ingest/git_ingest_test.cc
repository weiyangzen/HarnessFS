#include <harnessfs/git/ingest/ingest.hpp>
#include <harnessfs/git/oid/oid.hpp>
#include <harnessfs/git/tree/tree.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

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
using harnessfs::format::w6::GitOidAlg;
using harnessfs::format::w6::GitOidV21;
using harnessfs::format::w6::HfdtEntryKind;
using harnessfs::git::ingest::ExpectedRefTarget;
using harnessfs::git::ingest::frozen_git_limits_v21;
using harnessfs::git::ingest::GitLimitsV21;
using harnessfs::git::ingest::LimitViolationKind;
using harnessfs::git::ingest::PackIngestErrc;
using harnessfs::git::ingest::PackIngestRequest;
using harnessfs::git::ingest::QuarantineAdmissionTracker;
using harnessfs::git::ingest::QuarantinedRepositoryCasStore;
using harnessfs::git::ingest::QuarantinePackIngestor;
using harnessfs::git::ingest::validate_downward_git_limits;
using harnessfs::git::oid::format_git_oid_hex;
using harnessfs::git::oid::GitObjectKind;
using harnessfs::git::oid::make_sha1_git_oid;
using harnessfs::git::oid::parse_git_oid_hex;
using harnessfs::git::oid::Sha1DcHasher;
using harnessfs::platform::crypto::Digest256;
using harnessfs::platform::ports::AuthorityScope;

void require_true(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "GIT-004 TEST FAILURE at line " << line << ": " << expr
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

Uuid make_uuid(Byte tag) {
  Uuid u{};
  for (std::size_t i = 0; i != u.size(); ++i) {
    u[i] = static_cast<Byte>(tag + static_cast<Byte>(i));
  }
  return u;
}

Digest256 make_digest(Byte tag) {
  Digest256 d{};
  for (std::size_t i = 0; i != d.size(); ++i) {
    d[i] = static_cast<Byte>(tag ^ static_cast<Byte>(i + 1U));
  }
  return d;
}

AuthorityScope make_scope(Byte tag, std::uint64_t epoch = 1ULL) {
  AuthorityScope s;
  s.cluster_uuid = make_uuid(tag);
  s.cell_uuid = make_uuid(static_cast<Byte>(tag + 0x10U));
  s.authority_scope_id = make_digest(tag);
  s.authority_epoch = epoch;
  return s;
}

// Google / CWI 2017 SHAttered 320-byte colliding PDF prefix 1
constexpr std::string_view kShatteredPrefixHex =
    "255044462d312e330a25e2e3cfd30a0a0a312030206f626a0a3c3c2f57696474"
    "682032203020522f4865696768742033203020522f547970652034203020522f"
    "537562747970652035203020522f46696c7465722036203020522f436f6c6f72"
    "53706163652037203020522f4c656e6774682038203020522f42697473506572"
    "436f6d706f6e656e7420383e3e0a73747265616d0affd8fffe00245348412d31"
    "20697320646561642121212121852fec092339759c39b1a1c63c4c97e1fffe01"
    "7346dc9166b67e118f029ab621b2560ff9ca67cca8c7f85ba84c79030c2b3de2"
    "18f86db3a90901d5df45c14f26fedfb3dc38e96ac22fe7bd728f0e45bce046d2"
    "3c570feb141398bb552ef5a0a82be331fea48037b8b5d71f0e332edf93ac3500"
    "eb4ddc0decc1a864790c782c76215660dd309791d06bd0af3f98cda4bc4629b1";

struct SpawnResult {
  int exit_code{-1};
  Bytes stdout_bytes{};
};

SpawnResult run_git_binary(const std::vector<std::string>& args, std::span<const Byte> stdin_bytes = {}) {
  int in_pipe[2]{-1, -1};
  int out_pipe[2]{-1, -1};
  HFS_CHECK(::pipe(in_pipe) == 0);
  HFS_CHECK(::pipe(out_pipe) == 0);

  posix_spawn_file_actions_t actions;
  HFS_CHECK(::posix_spawn_file_actions_init(&actions) == 0);
  HFS_CHECK(::posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO) == 0);
  HFS_CHECK(::posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO,
                                               "/dev/null", O_WRONLY, 0) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&actions, in_pipe[0]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&actions, in_pipe[1]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&actions, out_pipe[0]) == 0);
  HFS_CHECK(::posix_spawn_file_actions_addclose(&actions, out_pipe[1]) == 0);

  std::vector<char*> argv_ptrs;
  argv_ptrs.reserve(args.size() + 1U);
  for (const auto& a : args) argv_ptrs.push_back(const_cast<char*>(a.c_str()));
  argv_ptrs.push_back(nullptr);

  pid_t pid = 0;
  HFS_CHECK(::posix_spawnp(&pid, "/usr/bin/git", &actions, nullptr,
                           argv_ptrs.data(), environ) == 0);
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

  Bytes captured;
  std::array<Byte, 8192> buf{};
  for (;;) {
    const ssize_t r = ::read(out_pipe[0], buf.data(), buf.size());
    if (r <= 0) break;
    captured.insert(captured.end(), buf.data(), buf.data() + static_cast<std::size_t>(r));
  }
  ::close(out_pipe[0]);

  int status = 0;
  HFS_CHECK(::waitpid(pid, &status, 0) == pid);
  SpawnResult res;
  res.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  res.stdout_bytes = std::move(captured);
  return res;
}

std::string trim_ascii(const Bytes& b) {
  std::string s(reinterpret_cast<const char*>(b.data()), b.size());
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' '))
    s.pop_back();
  return s;
}

void write_disk_file(const std::filesystem::path& p, std::string_view content, bool executable = false) {
  std::filesystem::create_directories(p.parent_path());
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  HFS_CHECK(ofs.good());
  ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
  ofs.close();
  if (executable) {
    HFS_CHECK(::chmod(p.c_str(), 0755) == 0);
  }
}

// Minimal synthetic packfile builder for adversarial negative tests.
Bytes zlib_compress_bytes(std::span<const Byte> raw) {
  z_stream zs{};
  HFS_CHECK(::deflateInit(&zs, Z_DEFAULT_COMPRESSION) == Z_OK);
  Bytes out;
  std::array<Byte, 16384> buf{};
  zs.next_in = const_cast<Bytef*>(raw.data());
  zs.avail_in = static_cast<uInt>(raw.size());
  int rc = Z_OK;
  while (rc != Z_STREAM_END) {
    zs.next_out = buf.data();
    zs.avail_out = static_cast<uInt>(buf.size());
    rc = ::deflate(&zs, Z_FINISH);
    HFS_CHECK(rc == Z_OK || rc == Z_STREAM_END);
    const std::size_t have = buf.size() - zs.avail_out;
    out.insert(out.end(), buf.data(), buf.data() + have);
  }
  ::deflateEnd(&zs);
  return out;
}

void append_pack_type_size(Bytes& out, std::uint8_t wire_type, std::uint64_t size) {
  Byte first = static_cast<Byte>(((wire_type & 0x07U) << 4U) | (size & 0x0FU));
  size >>= 4U;
  if (size != 0ULL) first |= 0x80U;
  out.push_back(first);
  while (size != 0ULL) {
    Byte next = static_cast<Byte>(size & 0x7FU);
    size >>= 7U;
    if (size != 0ULL) next |= 0x80U;
    out.push_back(next);
  }
}

void append_ofs_delta_neg_offset(Bytes& out, std::uint64_t neg_off) {
  std::array<Byte, 16> tmp{};
  std::size_t n = 0;
  tmp[n++] = static_cast<Byte>(neg_off & 0x7FU);
  while (neg_off >>= 7U) {
    --neg_off;
    tmp[n++] = static_cast<Byte>(0x80U | (neg_off & 0x7FU));
  }
  while (n > 0U) {
    out.push_back(tmp[--n]);
  }
}

void append_delta_varint(Bytes& out, std::uint64_t v) {
  do {
    Byte b = static_cast<Byte>(v & 0x7FU);
    v >>= 7U;
    if (v != 0ULL) b |= 0x80U;
    out.push_back(b);
  } while (v != 0ULL);
}

struct RawSynthEntry {
  std::uint8_t wire_type{3};
  std::uint64_t declared_size{0};
  std::size_t ofs_base_idx{0};
  Bytes ref_base_raw{};
  Bytes inflated_payload{};
};

Bytes build_synthetic_pack(GitOidAlg alg, const std::vector<RawSynthEntry>& entries) {
  Bytes pack{'P', 'A', 'C', 'K', 0, 0, 0, 2};
  const auto n = static_cast<std::uint32_t>(entries.size());
  pack.push_back(static_cast<Byte>((n >> 24U) & 0xFFU));
  pack.push_back(static_cast<Byte>((n >> 16U) & 0xFFU));
  pack.push_back(static_cast<Byte>((n >> 8U) & 0xFFU));
  pack.push_back(static_cast<Byte>(n & 0xFFU));

  std::vector<std::size_t> offsets(entries.size(), 0U);
  for (std::size_t i = 0; i != entries.size(); ++i) {
    offsets[i] = pack.size();
    const auto& e = entries[i];
    append_pack_type_size(pack, e.wire_type, e.declared_size);
    if (e.wire_type == 6U) {
      HFS_CHECK(e.ofs_base_idx < i);
      append_ofs_delta_neg_offset(pack, offsets[i] - offsets[e.ofs_base_idx]);
    } else if (e.wire_type == 7U) {
      pack.insert(pack.end(), e.ref_base_raw.begin(), e.ref_base_raw.end());
    }
    const Bytes z = zlib_compress_bytes(e.inflated_payload);
    pack.insert(pack.end(), z.begin(), z.end());
  }

  if (alg == GitOidAlg::sha1) {
    Sha1DcHasher h;
    h.update(pack);
    const auto fin = h.finalize();
    pack.insert(pack.end(), fin.standard_sha1.begin(), fin.standard_sha1.end());
  } else {
    auto h = harnessfs::platform::crypto::Sha256Hasher::create();
    HFS_CHECK(h.has_value());
    HFS_CHECK(h.value().update(pack));
    auto fin = h.value().finalize();
    HFS_CHECK(fin.has_value());
    pack.insert(pack.end(), fin.value().begin(), fin.value().end());
  }
  return pack;
}

void test_frozen_limits_v21_table() {
  const GitLimitsV21 f = frozen_git_limits_v21();
  HFS_CHECK(f.max_wants == 4096U);
  HFS_CHECK(f.max_haves == 65536U);
  HFS_CHECK(f.max_pkt_lines == 131072U);
  HFS_CHECK(f.max_neg_rounds == 32U);
  HFS_CHECK(f.max_visited_commits == 262144U);
  HFS_CHECK(f.max_deepen == 1024U);
  HFS_CHECK(f.max_pack_compressed == 2ULL * 1024ULL * 1024ULL * 1024ULL);
  HFS_CHECK(f.max_pack_inflated == 8ULL * 1024ULL * 1024ULL * 1024ULL);
  HFS_CHECK(f.max_pack_reconstructed == 8ULL * 1024ULL * 1024ULL * 1024ULL);
  HFS_CHECK(f.max_delta_depth == 50U);
  HFS_CHECK(f.max_delta_work_units == 10'000'000ULL);
  HFS_CHECK(f.max_objects_per_push == 250'000U);
  HFS_CHECK(f.max_concurrent_ingest == 16U);
  HFS_CHECK(f.global_quarantine_disk_cap == 16ULL * 1024ULL * 1024ULL * 1024ULL);
  HFS_CHECK(f.per_principal_neg_deadline_ns == 30'000'000'000ULL);
  HFS_CHECK(validate_downward_git_limits(f) == LimitViolationKind::none);

  GitLimitsV21 up = f;
  up.max_delta_depth = 51U;
  HFS_CHECK(validate_downward_git_limits(up) == LimitViolationKind::exceeds_frozen_v21_ceiling);

  GitLimitsV21 zero = f;
  zero.max_objects_per_push = 0U;
  HFS_CHECK(validate_downward_git_limits(zero) == LimitViolationKind::zero_or_invalid_ceiling);
}

void test_real_stock_git_packs_and_external_gitlinks(const std::filesystem::path& scratch_root) {
  // 1. Stock Git SHA-1 repo with multi-commit delta history, executable file,
  // symlink, annotated tag, AND external 160000 submodule gitlink!
  const auto repo1 = scratch_root / "sha1_src";
  std::filesystem::create_directories(repo1);
  HFS_CHECK(run_git_binary({"git", "-C", repo1.string(), "init", "-q",
                            "--object-format=sha1"})
                .exit_code == 0);
  HFS_CHECK(
      run_git_binary({"git", "-C", repo1.string(), "config", "user.name", "Alice"})
          .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", repo1.string(), "config", "user.email",
                            "alice@example.org"})
                .exit_code == 0);

  std::string base_text;
  for (int i = 0; i < 200; ++i) {
    base_text += "HarnessFS Wave-6 quarantine packfile delta line " +
                 std::to_string(i) + "\n";
  }
  write_disk_file(repo1 / "src/engine.cc", base_text, false);
  write_disk_file(repo1 / "bin/run.sh", "#!/bin/sh\necho ok\n", true);
  HFS_CHECK(::symlink("../src/engine.cc",
                      (repo1 / "bin/engine_link").c_str()) == 0);

  HFS_CHECK(run_git_binary({"git", "-C", repo1.string(), "add", "."}).exit_code ==
            0);
  // External 160000 gitlink pointing to an external commit OID not in local DB
  const std::string ext_gitlink_hex =
      "deadbeefcafebabefeedface0123456789abcdef";
  HFS_CHECK(run_git_binary({"git", "-C", repo1.string(), "update-index", "--add",
                            "--cacheinfo",
                            "160000," + ext_gitlink_hex + ",third_party/submod"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", repo1.string(), "commit", "-q", "-m",
                            "Initial commit with gitlink"})
                .exit_code == 0);

  // Commit 2 modifies engine.cc slightly so git pack-objects emits real deltas!
  write_disk_file(repo1 / "src/engine.cc",
                  base_text + "// incremental delta edit\n", false);
  HFS_CHECK(run_git_binary({"git", "-C", repo1.string(), "add", "src/engine.cc"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", repo1.string(), "commit", "-q", "-m",
                            "Delta commit 2"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", repo1.string(), "tag", "-a", "v1.0.0",
                            "-m", "Release v1.0.0"})
                .exit_code == 0);

  const auto head_hex = trim_ascii(
      run_git_binary({"git", "-C", repo1.string(), "rev-parse", "HEAD"})
          .stdout_bytes);
  const auto tag_hex = trim_ascii(
      run_git_binary({"git", "-C", repo1.string(), "rev-parse", "v1.0.0"})
          .stdout_bytes);
  const auto rev_list =
      run_git_binary({"git", "-C", repo1.string(), "rev-list", "--objects",
                      "--all"})
          .stdout_bytes;
  std::string obj_names;
  {
    const std::string rl(reinterpret_cast<const char*>(rev_list.data()), rev_list.size());
    std::size_t p = 0;
    while (p < rl.size()) {
      const std::size_t nl = rl.find('\n', p);
      const std::string ln = nl == std::string::npos ? rl.substr(p) : rl.substr(p, nl - p);
      p = nl == std::string::npos ? rl.size() : nl + 1U;
      if (ln.empty()) continue;
      const std::size_t sp = ln.find(' ');
      const std::string oid_only = sp == std::string::npos ? ln : ln.substr(0, sp);
      if (oid_only == ext_gitlink_hex) continue;
      obj_names.append(ln).push_back('\n');
    }
  }
  const auto packed = run_git_binary(
      {"git", "-C", repo1.string(), "pack-objects", "--stdout",
       "--delta-base-offset"},
      to_bytes(obj_names));
  HFS_CHECK(packed.exit_code == 0);
  HFS_CHECK(packed.stdout_bytes.size() > 32U);

  QuarantineAdmissionTracker tracker;
  QuarantinePackIngestor ingestor(tracker);
  QuarantinedRepositoryCasStore store;

  const Uuid repo_uuid = make_uuid(0x11U);
  const Digest256 alice = make_digest(0xA1U);
  const AuthorityScope scope = make_scope(0x21U);
  store.grant_repository_access(alice, scope, repo_uuid, true, true);

  PackIngestRequest req;
  req.repository_id = repo_uuid;
  req.authority_scope = scope;
  req.principal_id = alice;
  req.oid_alg = GitOidAlg::sha1;
  req.pack_bytes = packed.stdout_bytes;
  req.expected_targets = {
      {"refs/heads/main", parse_git_oid_hex(head_hex).value(),
       GitObjectKind::commit},
      {"refs/tags/v1.0.0", parse_git_oid_hex(tag_hex).value(),
       GitObjectKind::tag}, };

  auto rep = ingestor.ingest_pack(req, store);
  HFS_CHECK(rep.has_value());
  HFS_CHECK(rep.value().commits_ingested == 2U);
  HFS_CHECK(rep.value().tags_ingested == 1U);
  HFS_CHECK(rep.value().external_gitlinks_recorded >= 1U);
  HFS_CHECK(rep.value().delta_objects_resolved >= 1U);

  const auto head_bnd = store.bindings().find_by_git_oid(parse_git_oid_hex(head_hex).value());
  HFS_CHECK(head_bnd.has_value());
  HFS_CHECK(store.commits() .verify_dag_closure(head_bnd->native_id, &store.trees())
                .code == harnessfs::git::tree::HfcmDagErrc::none);

  const auto head_commit = store.commits().get_commit(head_bnd->native_id);
  HFS_CHECK(head_commit.has_value());

  // Verify executable mode == 1 on bin/run.sh, symlink == 0, gitlink == 0 &
  // external terminal OID preserved without dereference!
  const auto run_entry =
      store.trees().lookup_path(head_commit.value().tree_root, "bin/run.sh");
  HFS_CHECK(run_entry.has_value() && run_entry.value().has_value());
  HFS_CHECK(run_entry.value()->entry_kind == HfdtEntryKind::file);
  HFS_CHECK(run_entry.value()->executable == 1U);

  const auto sym_entry = store.trees().lookup_path(head_commit.value().tree_root,
                                                   "bin/engine_link");
  HFS_CHECK(sym_entry.has_value() && sym_entry.value().has_value());
  HFS_CHECK(sym_entry.value()->entry_kind == HfdtEntryKind::symlink);
  HFS_CHECK(sym_entry.value()->executable == 0U);

  const auto sub_entry = store.trees().lookup_path(head_commit.value().tree_root,
                                                   "third_party/submod");
  HFS_CHECK(sub_entry.has_value() && sub_entry.value().has_value());
  HFS_CHECK(sub_entry.value()->entry_kind == HfdtEntryKind::gitlink);
  HFS_CHECK(sub_entry.value()->executable == 0U);
  HFS_CHECK(format_git_oid_hex(sub_entry.value()->target_gitlink) == ext_gitlink_hex);

  // 2. Stock Git SHA-256 packfile ingestion
  const auto repo256 = scratch_root / "sha256_src";
  std::filesystem::create_directories(repo256);
  HFS_CHECK(run_git_binary({"git", "-C", repo256.string(), "init", "-q",
                            "--object-format=sha256"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", repo256.string(), "config",
                            "user.name", "Alice256"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", repo256.string(), "config",
                            "user.email", "alice256@example.org"})
                .exit_code == 0);
  write_disk_file(repo256 / "README.md", "# SHA-256 Pack Ingestion\n", false);
  HFS_CHECK(run_git_binary({"git", "-C", repo256.string(), "add", "."})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", repo256.string(), "commit", "-q", "-m",
                            "SHA-256 commit"})
                .exit_code == 0);

  const auto head256_hex = trim_ascii(
      run_git_binary({"git", "-C", repo256.string(), "rev-parse", "HEAD"})
          .stdout_bytes);
  HFS_CHECK(head256_hex.size() == 64U);
  const auto rl256 =
      run_git_binary({"git", "-C", repo256.string(), "rev-list", "--objects",
                      "--all"})
          .stdout_bytes;
  const auto pack256 = run_git_binary(
      {"git", "-C", repo256.string(), "pack-objects", "--stdout"}, rl256);
  HFS_CHECK(pack256.exit_code == 0);

  const Uuid repo256_uuid = make_uuid(0x33U);
  store.grant_repository_access(alice, scope, repo256_uuid, true, true);
  PackIngestRequest req256;
  req256.repository_id = repo256_uuid;
  req256.authority_scope = scope;
  req256.principal_id = alice;
  req256.oid_alg = GitOidAlg::sha256;
  req256.pack_bytes = pack256.stdout_bytes;
  req256.expected_targets = {
      {"refs/heads/main", parse_git_oid_hex(head256_hex).value(),
       GitObjectKind::commit}};

  auto rep256 = ingestor.ingest_pack(req256, store);
  HFS_CHECK(rep256.has_value());
  HFS_CHECK(rep256.value().commits_ingested == 1U);
  HFS_CHECK(store.bindings() .find_by_git_oid(parse_git_oid_hex(head256_hex).value()) .has_value());
}

void test_thin_pack_authorization_and_anti_oracle(const std::filesystem::path& scratch_root) {
  const auto thin_repo = scratch_root / "thin_src";
  std::filesystem::create_directories(thin_repo);
  HFS_CHECK(run_git_binary({"git", "-C", thin_repo.string(), "init", "-q"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", thin_repo.string(), "config",
                            "user.name", "ThinAuthor"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", thin_repo.string(), "config",
                            "user.email", "thin@example.org"})
                .exit_code == 0);

  std::string big_doc;
  for (int i = 0; i < 250; ++i) {
    big_doc += "Shared base paragraph " + std::to_string(i) +
               " for REF_DELTA thin-pack authorization verification.\n";
  }
  write_disk_file(thin_repo / "doc.txt", big_doc, false);
  HFS_CHECK(run_git_binary({"git", "-C", thin_repo.string(), "add", "doc.txt"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", thin_repo.string(), "commit", "-q",
                            "-m", "Base commit C1"})
                .exit_code == 0);
  const auto c1_hex = trim_ascii(
      run_git_binary({"git", "-C", thin_repo.string(), "rev-parse", "HEAD"})
          .stdout_bytes);
  const auto base_blob_hex = trim_ascii(
      run_git_binary({"git", "-C", thin_repo.string(), "rev-parse",
                      "HEAD:doc.txt"})
          .stdout_bytes);
  const auto c1_objs =
      run_git_binary({"git", "-C", thin_repo.string(), "rev-list", "--objects",
                      "HEAD"})
          .stdout_bytes;
  const auto pack_c1 = run_git_binary(
      {"git", "-C", thin_repo.string(), "pack-objects", "--stdout"}, c1_objs);
  HFS_CHECK(pack_c1.exit_code == 0);

  write_disk_file(thin_repo / "doc.txt", big_doc + "Appended thin delta tail\n",
                  false);
  HFS_CHECK(run_git_binary({"git", "-C", thin_repo.string(), "add", "doc.txt"})
                .exit_code == 0);
  HFS_CHECK(run_git_binary({"git", "-C", thin_repo.string(), "commit", "-q",
                            "-m", "Thin delta commit C2"})
                .exit_code == 0);
  const auto c2_hex = trim_ascii(
      run_git_binary({"git", "-C", thin_repo.string(), "rev-parse", "HEAD"})
          .stdout_bytes);
  const std::string thin_stdin = c2_hex + "\n^" + c1_hex + "\n";
  const auto thin_pack = run_git_binary(
      {"git", "-C", thin_repo.string(), "pack-objects", "--stdout", "--thin",
       "--revs"},
      to_bytes(thin_stdin));
  HFS_CHECK(thin_pack.exit_code == 0);

  QuarantineAdmissionTracker tracker;
  QuarantinePackIngestor ingestor(tracker);
  QuarantinedRepositoryCasStore store;

  const Uuid repo_a = make_uuid(0x41U);
  const Uuid repo_b = make_uuid(0x42U);
  const Digest256 alice = make_digest(0xA1U);
  const Digest256 mallory = make_digest(0xB2U);
  const AuthorityScope scope = make_scope(0x51U);

  store.grant_repository_access(alice, scope, repo_a, true, true);
  store.grant_repository_access(mallory, scope, repo_b, true, true);

  // Ingest C1 into repo_a
  PackIngestRequest r1;
  r1.repository_id = repo_a;
  r1.authority_scope = scope;
  r1.principal_id = alice;
  r1.pack_bytes = pack_c1.stdout_bytes;
  r1.expected_targets = {
      {"refs/heads/main", parse_git_oid_hex(c1_hex).value(),
       GitObjectKind::commit}};
  HFS_CHECK(ingestor.ingest_pack(r1, store).has_value());

  const std::size_t bindings_before = store.bindings().size();
  const std::size_t commits_before = store.commits().commit_count();
  const std::size_t blobs_before = store.blob_count();

  // 1. Mallory attempts to push the thin pack (referencing repo_a's C1 / doc.txt
  // in shared CAS) into repo_b -> MUST FAIL CLOSED with 0 published objects!
  PackIngestRequest attack_req;
  attack_req.repository_id = repo_b;
  attack_req.authority_scope = scope;
  attack_req.principal_id = mallory;
  attack_req.pack_bytes = thin_pack.stdout_bytes;
  auto attack_res = ingestor.ingest_pack(attack_req, store);
  HFS_CHECK(!attack_res.has_value());
  HFS_CHECK(attack_res.error().code == PackIngestErrc::unauthorized_thin_pack_base);
  HFS_CHECK(store.bindings().size() == bindings_before);
  HFS_CHECK(store.commits().commit_count() == commits_before);
  HFS_CHECK(store.blob_count() == blobs_before);

  // 2. Restrict base_blob_hex in repo_a to alice only; grant bob repo_a access
  // and verify bob's thin-pack referencing restricted base fails closed!
  const Digest256 bob = make_digest(0xC3U);
  store.grant_repository_access(bob, scope, repo_a, true, true);
  store.grant_hidden_oid_restriction(repo_a, parse_git_oid_hex(base_blob_hex).value(), alice);

  PackIngestRequest bob_req;
  bob_req.repository_id = repo_a;
  bob_req.authority_scope = scope;
  bob_req.principal_id = bob;
  bob_req.pack_bytes = thin_pack.stdout_bytes;
  auto bob_res = ingestor.ingest_pack(bob_req, store);
  HFS_CHECK(!bob_res.has_value());
  HFS_CHECK(bob_res.error().code == PackIngestErrc::unauthorized_thin_pack_base);
  HFS_CHECK(store.bindings().size() == bindings_before);

  // 3. Alice (authorized for repo_a + restricted base) ingests thin pack cleanly!
  PackIngestRequest alice_thin;
  alice_thin.repository_id = repo_a;
  alice_thin.authority_scope = scope;
  alice_thin.principal_id = alice;
  alice_thin.pack_bytes = thin_pack.stdout_bytes;
  alice_thin.expected_targets = {
      {"refs/heads/main", parse_git_oid_hex(c2_hex).value(),
       GitObjectKind::commit}};
  auto ok_thin = ingestor.ingest_pack(alice_thin, store);
  HFS_CHECK(ok_thin.has_value());
  HFS_CHECK(ok_thin.value().external_thin_bases_resolved >= 1U);
}

void test_g09_integrity_closure_and_bomb_refusals() {
  QuarantineAdmissionTracker tracker;
  QuarantinePackIngestor ingestor(tracker);
  QuarantinedRepositoryCasStore store;

  const Uuid repo = make_uuid(0x61U);
  const Digest256 alice = make_digest(0xA1U);
  const AuthorityScope scope = make_scope(0x71U);
  store.grant_repository_access(alice, scope, repo, true, true);

  const auto assert_zero_published = [&]() {
    HFS_CHECK(store.bindings().size() == 0U);
    HFS_CHECK(store.commits().commit_count() == 0U);
    HFS_CHECK(store.blob_count() == 0U);
    HFS_CHECK(store.trees().node_count() == 1U);  // only empty_tree_id
  };

  const Bytes valid_blob = to_bytes("hello quarantine integrity\n");
  const auto valid_blob_sha1 = harnessfs::git::oid::compute_git_sha1_object_oid(GitObjectKind::blob, valid_blob)
          .value();

  // 1. Bad pack checksum -> 0 published
  {
    Bytes bad_csum = build_synthetic_pack(GitOidAlg::sha1, {{3U, valid_blob.size(), 0U, {}, valid_blob}});
    bad_csum.back() ^= 0x01U;
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, bad_csum};
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::bad_pack_checksum);
    assert_zero_published();
  }

  // 2. Tampered object payload (valid pack checksum, but reconstructed OID !=
  // advertised expected target OID) -> 0 published
  {
    const Bytes tampered = to_bytes("TAMPERED quarantine integrity\n");
    const Bytes tampered_pack = build_synthetic_pack(
        GitOidAlg::sha1, {{3U, tampered.size(), 0U, {}, tampered}});
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, tampered_pack};
    req.expected_targets = {{"refs/heads/blob-target",
                             make_sha1_git_oid(valid_blob_sha1), GitObjectKind::blob}};
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::expected_target_missing);
    assert_zero_published();
  }

  // 3. SHAttered SHA-1 collision payload inside pack -> rejected fail-closed!
  {
    const Bytes shattered = from_hex(kShatteredPrefixHex);
    const Bytes col_pack = build_synthetic_pack(GitOidAlg::sha1, {{3U, shattered.size(), 0U, {}, shattered}});
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, col_pack};
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::sha1_collision_detected);
    assert_zero_published();
  }

  // 4. Dangling tree reference -> 0 published
  {
    Bytes dangling_tree;
    const std::string pfx = "100644 missing.txt";
    dangling_tree.insert(dangling_tree.end(), pfx.begin(), pfx.end());
    dangling_tree.push_back(0U);
    for (int i = 0; i < 20; ++i) dangling_tree.push_back(0x5AU);
    const Bytes p = build_synthetic_pack(GitOidAlg::sha1, {{2U, dangling_tree.size(), 0U, {}, dangling_tree}});
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, p};
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::missing_closure_object);
    assert_zero_published();
  }

  // 5. Type-incompatible closure (commit 'tree' header pointing to a BLOB OID!)
  {
    const std::string bad_commit_txt =
        "tree " + harnessfs::git::oid::sha1_to_hex(valid_blob_sha1) +
        "\nauthor Alice <a@example.org> 1700000000 +0000\n"
        "committer Alice <a@example.org> 1700000000 +0000\n\nbad tree type\n";
    const Bytes bc = to_bytes(bad_commit_txt);
    const Bytes p = build_synthetic_pack(GitOidAlg::sha1, {{3U, valid_blob.size(), 0U, {}, valid_blob},
                          {1U, bc.size(), 0U, {}, bc}});
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, p};
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::closure_type_mismatch);
    assert_zero_published();
  }

  // 6. Unsafe '.git' tree entry rejected fail-closed!
  {
    Bytes bad_tree;
    const std::string pfx = "100644 .git";
    bad_tree.insert(bad_tree.end(), pfx.begin(), pfx.end());
    bad_tree.push_back(0U);
    bad_tree.insert(bad_tree.end(), valid_blob_sha1.begin(), valid_blob_sha1.end());
    const Bytes p = build_synthetic_pack(GitOidAlg::sha1, {{3U, valid_blob.size(), 0U, {}, valid_blob},
                          {2U, bad_tree.size(), 0U, {}, bad_tree}});
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, p};
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::unsafe_tree_entry_name);
    assert_zero_published();
  }

  // 7. Zlib bomb hitting max_pack_inflated -> 0 published
  {
    const Bytes huge_zeros(256U * 1024U, 0U);
    const Bytes bomb_pack = build_synthetic_pack(
        GitOidAlg::sha1, {{3U, huge_zeros.size(), 0U, {}, huge_zeros}});
    GitLimitsV21 lim = frozen_git_limits_v21();
    lim.max_pack_inflated = 64U * 1024U;
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, bomb_pack};
    req.override_limits = lim;
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::pack_limit_exceeded &&
              r.error().limit_violation == LimitViolationKind::pack_inflated_bytes);
    assert_zero_published();
  }

  // 8. Delta depth > 50 rejected against default git_limits_v21 (max_delta_depth=50)
  {
    std::vector<RawSynthEntry> chain;
    const Bytes base_b = to_bytes("base0123456789abcdef");
    chain.push_back({3U, base_b.size(), 0U, {}, base_b});

    Bytes id_delta;
    append_delta_varint(id_delta, base_b.size());
    append_delta_varint(id_delta, base_b.size());
    id_delta.push_back(0x90U);  // copy offset=0, len_byte0 follows
    id_delta.push_back(static_cast<Byte>(base_b.size()));

    for (std::size_t d = 1; d <= 51U; ++d) {
      chain.push_back({6U, id_delta.size(), d - 1U, {}, id_delta});
    }
    const Bytes deep_pack = build_synthetic_pack(GitOidAlg::sha1, chain);
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, deep_pack};
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::pack_limit_exceeded &&
              r.error().limit_violation == LimitViolationKind::delta_depth);
    assert_zero_published();
  }

  // 9. Delta work amplification bomb hitting max_delta_work_units -> 0 published
  {
    const Bytes seed(4096U, static_cast<Byte>('Z'));
    Bytes amp_delta;
    append_delta_varint(amp_delta, seed.size());
    append_delta_varint(amp_delta, seed.size() * 32U);
    for (int k = 0; k < 32; ++k) {
      amp_delta.push_back(0xB0U);  // copy off=0, 2-byte len
      amp_delta.push_back(0x00U);
      amp_delta.push_back(0x10U);  // 0x1000 = 4096
    }
    const Bytes work_pack = build_synthetic_pack(GitOidAlg::sha1, {{3U, seed.size(), 0U, {}, seed},
         {6U, amp_delta.size(), 0U, {}, amp_delta}});
    GitLimitsV21 lim = frozen_git_limits_v21();
    lim.max_delta_work_units = 65536ULL;
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, work_pack};
    req.override_limits = lim;
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::pack_limit_exceeded &&
              r.error().limit_violation == LimitViolationKind::delta_work_units);
    assert_zero_published();
  }

  // 10. Multi-object push count bomb hitting max_objects_per_push -> 0 published
  {
    std::vector<RawSynthEntry> many;
    for (int i = 0; i < 6; ++i) {
      const Bytes b = to_bytes("obj-" + std::to_string(i));
      many.push_back({3U, b.size(), 0U, {}, b});
    }
    const Bytes many_pack = build_synthetic_pack(GitOidAlg::sha1, many);
    GitLimitsV21 lim = frozen_git_limits_v21();
    lim.max_objects_per_push = 5U;
    PackIngestRequest req{repo, scope, alice, GitOidAlg::sha1, many_pack};
    req.override_limits = lim;
    auto r = ingestor.ingest_pack(req, store);
    HFS_CHECK(!r.has_value() && r.error().code == PackIngestErrc::pack_limit_exceeded &&
              r.error().limit_violation == LimitViolationKind::objects_per_push);
    assert_zero_published();
  }
}

void test_concurrent_admission_and_tsan_safety() {
  GitLimitsV21 lim = frozen_git_limits_v21();
  lim.max_concurrent_ingest = 2U;
  lim.global_quarantine_disk_cap = 1024ULL;
  QuarantineAdmissionTracker small_tracker(lim);

  LimitViolationKind v = LimitViolationKind::none;
  auto l1 = small_tracker.try_acquire(400ULL, &v);
  HFS_CHECK(l1.has_value() && v == LimitViolationKind::none);
  auto l2 = small_tracker.try_acquire(400ULL, &v);
  HFS_CHECK(l2.has_value() && v == LimitViolationKind::none);
  auto l3 = small_tracker.try_acquire(100ULL, &v);
  HFS_CHECK(!l3.has_value() && v == LimitViolationKind::concurrent_ingest_slots);
  l2->release();
  auto l_disk = small_tracker.try_acquire(700ULL, &v);
  HFS_CHECK(!l_disk.has_value() && v == LimitViolationKind::global_quarantine_disk_cap);
  l1->release();
  HFS_CHECK(small_tracker.active_ingest_count() == 0U);
  HFS_CHECK(small_tracker.reserved_quarantine_bytes() == 0ULL);

  // TSan multi-threaded concurrent ingestion stress
  QuarantineAdmissionTracker mt_tracker;
  QuarantinePackIngestor ingestor(mt_tracker);
  QuarantinedRepositoryCasStore store;
  const AuthorityScope scope = make_scope(0x88U);
  const Digest256 alice = make_digest(0x99U);

  std::vector<Uuid> repos;
  for (int t = 0; t < 6; ++t) {
    repos.push_back(make_uuid(static_cast<Byte>(0x90 + t)));
    store.grant_repository_access(alice, scope, repos.back(), true, true);
  }

  std::vector<std::thread> workers;
  for (int t = 0; t < 6; ++t) {
    workers.emplace_back([&, t]() { for (int iter = 0; iter < 8; ++iter) { const Bytes b =
            to_bytes("mt-blob-" + std::to_string(t) + "-" + std::to_string(iter));
        Bytes p = build_synthetic_pack(GitOidAlg::sha1, {{3U, b.size(), 0U, {}, b}});
        if ((iter % 3) == 2) p.back() ^= 0xFFU;
        PackIngestRequest req{repos[static_cast<std::size_t>(t)], scope, alice, GitOidAlg::sha1, p};
        auto res = ingestor.ingest_pack(req, store);
        if ((iter % 3) == 2) {
          HFS_CHECK(!res.has_value());
        } else {
          HFS_CHECK(res.has_value());
        }
      }
    });
  }
  for (auto& th : workers) th.join();
  HFS_CHECK(mt_tracker.active_ingest_count() == 0U);
  HFS_CHECK(mt_tracker.reserved_quarantine_bytes() == 0ULL);
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--verbose") {
      verbose = true;
    } else {
      std::cerr << "git_ingest_test: unknown argument '" << arg << "'\n";
      return 2;
    }
  }

  const auto scratch = std::filesystem::temp_directory_path() /
      ("hfs_git004_test_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::remove_all(scratch);
  std::filesystem::create_directories(scratch);

  struct ScratchCleanup {
    std::filesystem::path dir;
    ~ScratchCleanup() {
      std::error_code ec;
      std::filesystem::remove_all(dir, ec);
    }
  } cleanup{scratch};

  test_frozen_limits_v21_table();
  test_real_stock_git_packs_and_external_gitlinks(scratch);
  test_thin_pack_authorization_and_anti_oracle(scratch);
  test_g09_integrity_closure_and_bomb_refusals();
  test_concurrent_admission_and_tsan_safety();

  if (verbose) {
    std::cout << "GIT-004 quarantine packfile ingestion suite: ALL G-09 CHECKS "
                 "PASSED\n";
  }
  return 0;
}
