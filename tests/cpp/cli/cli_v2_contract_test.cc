#include "json_v2.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"
#include "src/daemon/mount_assembly/mount_assembly.hpp"
#include "src/daemon/queues/memory_budget.hpp"

#include <harnessfs/control/control.hpp>
#include <harnessfs/control/mtls_control.hpp>

#include <algorithm>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

namespace ctrl = harnessfs::control;
namespace ma = harnessfs::daemon::mount_assembly;

int g_failures = 0;

void check(bool cond, std::string_view msg, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << msg << '\n';
    ++g_failures;
  }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

struct TempRoot {
  std::filesystem::path dir;
  explicit TempRoot(std::string_view tag) {
    dir = std::filesystem::temp_directory_path() /
          ("hfs_plt012_" + std::string(tag) + "_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
  }
  ~TempRoot() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

void make_disk(const std::filesystem::path& p, std::uint64_t bytes) {
  const int fd = ::open(p.c_str(), O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
  CHECK(fd >= 0);
  if (fd >= 0) {
    CHECK(::ftruncate(fd, static_cast<off_t>(bytes)) == 0);
    ::close(fd);
  }
}

struct CliRun {
  int rc{};
  std::string out;
  std::string err;
};

CliRun invoke_cli(const std::filesystem::path& state_dir,
                  std::initializer_list<std::string_view> args) {
  ::setenv("HFS_STATE_DIRECTORY", state_dir.c_str(), 1);
  auto cp = ctrl::make_local_control_plane(state_dir);
  ctrl::CommandRegistry reg;
  std::string rerr;
  CHECK(ctrl::install_registered_extensions(reg, *cp, &rerr));
  const std::vector<std::string_view> vec(args);
  std::ostringstream os, es;
  const int rc = harnessfs::cli::dispatch_cli(reg, vec, os, es);
  return {rc, os.str(), es.str()};
}

void assert_v2_json(const std::string& json, std::string_view cmd, bool ok,
                    int code) {
  static const std::regex kUuidRe(
      R"("cluster_uuid":"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")");
  CHECK(!json.empty() && json.front() == '{');
  for (const auto* k :
       {"\"schema_version\":\"hfs.cli.v2\"", "\"command\":\"", "\"ok\":",
        "\"exit_code\":", "\"error_code\":\"", "\"cluster_uuid\":\"",
        "\"cluster_epoch\":", "\"raft_index\":", "\"data\":{"}) {
    CHECK(json.find(k) != std::string::npos);
  }
  CHECK(json.find("\"command\":\"" + std::string(cmd) + "\"") !=
        std::string::npos);
  CHECK(json.find(std::string("\"ok\":") + (ok ? "true" : "false")) !=
        std::string::npos);
  CHECK(json.find("\"exit_code\":" + std::to_string(code)) != std::string::npos);
  if (ok) {
    CHECK(json.find("\"error_code\":\"\"") != std::string::npos);
  } else {
    CHECK(json.find("\"error_code\":\"\"") == std::string::npos);
  }
  CHECK(std::regex_search(json, kUuidRe));
}

std::string extract_field(const std::string& json, std::string_view key) {
  const std::string needle = "\"" + std::string(key) + "\":\"";
  const auto p = json.find(needle);
  if (p == std::string::npos) return {};
  const auto s = p + needle.size();
  const auto e = json.find('"', s);
  return e == std::string::npos ? std::string{} : json.substr(s, e - s);
}

void test_envelopes_and_exit_codes() {
  TempRoot tmp("envelopes");
  const auto sdir = tmp.dir / "state";
  const auto disk = tmp.dir / "disk0.img";
  const auto disk2 = tmp.dir / "disk1.img";
  make_disk(disk, 16ULL * 1024ULL * 1024ULL);
  make_disk(disk2, 16ULL * 1024ULL * 1024ULL);

  // Uninitialized status (0) and uninitialized scrub (2)
  auto r = invoke_cli(sdir, {"status", "--json"});
  CHECK(r.rc == 0);
  assert_v2_json(r.out, "status", true, 0);
  r = invoke_cli(sdir, {"scrub", "--plan", "--json"});
  CHECK(r.rc == 2);
  assert_v2_json(r.out, "scrub", false, 2);

  // Legacy v0.1 image refused on init (2), migrated via migrate-v01-to-v2
  const auto v01 = tmp.dir / "v01.img";
  make_disk(v01, 135ULL * 1024ULL * 1024ULL);
  {
    const int fd = ::open(v01.c_str(), O_RDWR | O_CLOEXEC);
    CHECK(::pwrite(fd, "HFS1HOSTSNAP0001", 16, 1024 * 1024) == 16);
    ::close(fd);
  }
  r = invoke_cli(sdir, {"init", "--name", "c", "--advertise", "127.0.0.1:7443",
                        "--disk", v01.c_str(), "--plan", "--json"});
  CHECK(r.rc == 2 &&
        r.out.find("legacy_v01_one_host_format_detected") != std::string::npos);
  assert_v2_json(r.out, "init", false, 2);

  auto mp = invoke_cli(tmp.dir / "mig_state",
                       {"migrate-v01-to-v2", "--disk", v01.c_str(), "--plan",
                        "--json"});
  CHECK(mp.rc == 0);
  assert_v2_json(mp.out, "migrate-v01-to-v2", true, 0);
  auto ms = invoke_cli(tmp.dir / "mig_state",
                       {"migrate-v01-to-v2", "--disk", v01.c_str(), "--apply",
                        "sha256:bad", "--json"});
  CHECK(ms.rc == 3);
  assert_v2_json(ms.out, "migrate-v01-to-v2", false, 3);
  auto ma_r = invoke_cli(
      tmp.dir / "mig_state",
      {"migrate-v01-to-v2", "--disk", v01.c_str(), "--apply",
       extract_field(mp.out, "plan_hash"), "--json"});
  CHECK(ma_r.rc == 0);
  assert_v2_json(ma_r.out, "migrate-v01-to-v2", true, 0);

  // Clean init --plan, stale --apply (exit 3), valid --apply (PENDING)
  auto ip = invoke_cli(sdir, {"init", "--name", "harness", "--advertise",
                              "127.0.0.1:7443", "--disk", disk.c_str(),
                              "--policy", "raid5", "--plan", "--json"});
  CHECK(ip.rc == 0);
  assert_v2_json(ip.out, "init", true, 0);
  const std::string ih = extract_field(ip.out, "plan_hash");
  CHECK(!ih.empty());
  auto istale = invoke_cli(sdir, {"init", "--name", "harness", "--advertise",
                                  "127.0.0.1:7443", "--disk", disk.c_str(),
                                  "--apply", "sha256:0000", "--json"});
  CHECK(istale.rc == 3);
  assert_v2_json(istale.out, "init", false, 3);
  auto iap = invoke_cli(sdir, {"init", "--name", "harness", "--advertise",
                               "127.0.0.1:7443", "--disk", disk.c_str(),
                               "--apply", ih, "--json"});
  CHECK(iap.rc == 0 && iap.out.find("\"phase\":\"pending\"") != std::string::npos);

  // join-token succeeds on PENDING node; join --token on argv rejected (exit 2)
  auto jt = invoke_cli(sdir, {"join-token", "--ttl", "300", "--json"});
  CHECK(jt.rc == 0);
  assert_v2_json(jt.out, "join-token", true, 0);
  const std::string tok = extract_field(jt.out, "token");
  CHECK(tok.starts_with("hfsj_"));
  auto jbad = invoke_cli(sdir, {"join", "127.0.0.1:7420", "--token", tok,
                                "--disk", disk2.c_str(), "--identity", "n2",
                                "--role", "storage", "--current-storage", "1",
                                "--json"});
  CHECK(jbad.rc == 2);
  assert_v2_json(jbad.out, "join", false, 2);

  // Exit 4 (missing PKI credentials against endpoint) & Exit 77 (SERVING mount without /dev/fuse)
  auto auth4 = invoke_cli(sdir, {"status", "--endpoint", "127.0.0.1:7443",
                                 "--json"});
  CHECK(auth4.rc == 4);
  assert_v2_json(auth4.out, "status", false, 4);

  CHECK(ctrl::synchronize_membership_status(
            sdir, ctrl::make_local_control_plane(sdir)->status().value().cluster_id,
            2, 2, 2)
            .code == ctrl::Errc::none);
  struct stat fst {};
  if (::stat("/dev/fuse", &fst) != 0) {
    constexpr int kExpectedUnqual = 70 + 7;
    auto m77 = invoke_cli(sdir, {"mount", (tmp.dir / "mnt").c_str(), "--json"});
    CHECK(m77.rc == kExpectedUnqual);
    assert_v2_json(m77.out, "mount", false, kExpectedUnqual);
  }

  // Exercise all remaining Community v2.0 control commands + disabled 0x0F Wave-6 verb
  CHECK(invoke_cli(sdir, {"explain", "policy", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"policy", "get", "/", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"policy", "set", "/scratch", "raid5", "--json"}).rc == 0);
  auto da = invoke_cli(sdir, {"disk", "add", "node-1", disk2.c_str(), "--plan", "--json"});
  CHECK(da.rc == 0);
  CHECK(invoke_cli(sdir, {"disk", "add", "node-1", disk2.c_str(), "--apply",
                          extract_field(da.out, "plan_hash"), "--json"})
            .rc == 0);
  CHECK(invoke_cli(sdir, {"quota", "set", "/", "--hard-bytes", "104857600", "--json"}).rc == 0);
  auto qs = invoke_cli(sdir, {"quota", "status", "/", "--json"});
  CHECK(qs.rc == 0 && qs.out.find("\"live_raw_bytes\":") != std::string::npos);
  auto bk = invoke_cli(sdir, {"backup", "create", (tmp.dir / "bk").c_str(),
                              "--sequence", "1", "--plan", "--json"});
  CHECK(bk.rc == 0);
  CHECK(invoke_cli(sdir, {"restore", "verify", (tmp.dir / "bk").c_str(), "--plan", "--json"}).rc == 0);
  auto rb = invoke_cli(sdir, {"restore", "bootstrap", (tmp.dir / "bk").c_str(),
                              "--topology", "3", "--force-new-cluster", "--plan", "--json"});
  CHECK(rb.rc == 0 && rb.out.find("\"origin_cluster_uuid_preserved\":true") != std::string::npos);
  CHECK(invoke_cli(sdir, {"force-new-cluster", (tmp.dir / "bk").c_str(), "--topology", "2", "--plan", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"recover-quorum", "--disk", disk.c_str(), "--plan", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"upgrade", "harnessfs_2.0.0_amd64.deb", "--canary", "node-1", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"admit-node", "--operation", "join", "--identity", "n3", "--role", "storage", "--current-storage", "2", "--json"}).rc == 0);
  auto ad5 = invoke_cli(sdir, {"admit-node", "--operation", "join", "--identity", "n5", "--role", "storage", "--current-storage", "4", "--json"});
  CHECK(ad5.rc == 0 && ad5.out.find("\"decision\":\"enterprise_required\"") != std::string::npos);
  CHECK(invoke_cli(sdir, {"plan-fsck", "--plan", "--json"}).rc == 0);

  auto cp1 = invoke_cli(sdir, {"security", "rotate-ca", "--emergency", "--plan", "--json"});
  CHECK(cp1.rc == 0);
  CHECK(invoke_cli(sdir, {"security", "rotate-ca", "--emergency", "--apply", extract_field(cp1.out, "plan_hash"), "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"security", "revoke-issuer", "--issuer", "compromised-1", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"security", "rotate-handle-key", "--json"}).rc == 0);

  CHECK(invoke_cli(sdir, {"version", "policy", "/", "--mode", "auto", "--max-versions", "16", "--json"}).rc == 0);
  auto vc = invoke_cli(sdir, {"version", "commit", "/app.cfg", "--content", "v1", "--json"});
  CHECK(vc.rc == 0);
  CHECK(invoke_cli(sdir, {"version", "list", "/app.cfg", "--json"}).rc == 0);
  auto vf = invoke_cli(sdir, {"version", "fork", "/", "/ws-1", "--json"});
  CHECK(vf.rc == 0 && vf.out.find("\"raft_command_bytes\":") != std::string::npos);
  CHECK(invoke_cli(sdir, {"version", "tag", "/app.cfg", "rel-v1", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"version", "branch", "/app.cfg", "dev", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"version", "diff", "/app.cfg", "/ws-1", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"version", "rollback", "/app.cfg", "--to", "rel-v1", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"version", "prune", "/", "--json"}).rc == 0);

  CHECK(invoke_cli(sdir, {"snapshot", "create", "snap-01", "--json"}).rc == 0);
  auto sl = invoke_cli(sdir, {"snapshot", "list", "--json"});
  CHECK(sl.rc == 0 && sl.out.find("snap-01") != std::string::npos);
  CHECK(invoke_cli(sdir, {"snapshot", "delete", "snap-01", "--json"}).rc == 0);
  CHECK(invoke_cli(sdir, {"workspace", "create", "--json"}).rc == 2);
}

void test_live_mtls_and_exit5() {
  TempRoot tmp("live_mtls");
  const auto disk = tmp.dir / "srv.img";
  make_disk(disk, 4ULL * 1024ULL * 1024ULL);
  ma::FullServerConfig scfg;
  scfg.base.state_dir = tmp.dir / "srv_state";
  scfg.base.disk_path = disk.string();
  scfg.base.cluster_id = "plt012-live";
  scfg.base.node_id = "node-1";
  scfg.base.listen_address = "127.0.0.1:0";
  scfg.base.start_bootstrap_endpoint = true;
  auto [srv, cerr] = ma::FullServerAssembly::create(scfg);
  CHECK(srv != nullptr);
  if (!srv) return;
  std::string serr;
  CHECK(srv->start(serr));
  const std::string ep = "127.0.0.1:" + std::to_string(srv->status().listen_port);

  auto st = invoke_cli(scfg.base.state_dir, {"status", "--endpoint", ep, "--json"});
  CHECK(st.rc == 0);
  assert_v2_json(st.out, "status", true, 0);
  CHECK(invoke_cli(scfg.base.state_dir, {"snapshot", "create", "live-s1", "--endpoint", ep, "--json"}).rc == 0);
  auto sc_ep = invoke_cli(scfg.base.state_dir, {"scrub", "--plan", "--endpoint", ep, "--json"});
  CHECK(sc_ep.rc == 0 || sc_ep.rc == 2);
  assert_v2_json(sc_ep.out, "scrub", sc_ep.rc == 0, sc_ep.rc);
  auto fs_ep = invoke_cli(scfg.base.state_dir, {"fsck", "--endpoint", ep, "--json"});
  CHECK(fs_ep.rc == 0 || fs_ep.rc == 2);
  assert_v2_json(fs_ep.out, "fsck", fs_ep.rc == 0, fs_ep.rc);
  srv->stop();

  // Server stopped -> connecting with valid PKI returns transport error exit_code == 5!
  auto dead = invoke_cli(scfg.base.state_dir, {"status", "--endpoint", ep, "--json"});
  CHECK(dead.rc == 5);
  assert_v2_json(dead.out, "status", false, 5);
}

std::vector<std::vector<std::string>> extract_doc_hfs_commands(
    const std::filesystem::path& doc_path) {
  std::ifstream in(doc_path);
  CHECK(static_cast<bool>(in));
  std::vector<std::vector<std::string>> cmds;
  std::string line;
  bool in_bash = false;
  while (std::getline(in, line)) {
    if (line.starts_with("```bash")) {
      in_bash = true;
      continue;
    }
    if (in_bash && line.starts_with("```")) {
      in_bash = false;
      continue;
    }
    if (!in_bash) continue;
    std::istringstream iss(line);
    std::vector<std::string> toks;
    for (std::string t; iss >> std::quoted(t, '\'');) {
      if (t.size() >= 2 && t.front() == '"' && t.back() == '"')
        t = t.substr(1, t.size() - 2);
      toks.push_back(std::move(t));
    }
    if (!toks.empty() && toks[0] == "sudo") toks.erase(toks.begin());
    if (!toks.empty() && toks[0] == "hfs") {
      toks.erase(toks.begin());
      cmds.push_back(std::move(toks));
    }
  }
  return cmds;
}

void test_readme_and_quickstart_verbatim() {
  const auto repo = std::filesystem::current_path();
  if (!std::filesystem::exists(repo / "README.md") ||
      !std::filesystem::exists(repo / "Docs/quickstart/community.md")) {
    return;
  }
  for (const char* rel : {"README.md", "Docs/quickstart/community.md"}) {
    TempRoot tmp(rel[0] == 'R' ? "readme" : "quickstart");
    const auto sdir1 = tmp.dir / "node1_state";
    const auto sdir2 = tmp.dir / "node2_state";
    const auto disk1 = tmp.dir / "nvme1n1.img";
    const auto disk2 = tmp.dir / "nvme2n1.img";
    const auto jdisk = tmp.dir / "join_nvme.img";
    const auto tokf = tmp.dir / "join.tok";
    const auto bkdir = tmp.dir / "backups";
    make_disk(disk1, 16ULL * 1024ULL * 1024ULL);
    make_disk(disk2, 16ULL * 1024ULL * 1024ULL);
    make_disk(jdisk, 16ULL * 1024ULL * 1024ULL);

    namespace pp = harnessfs::platform::ports;
    namespace pc = harnessfs::platform::cluster;
    struct QuorumRaft final : public pp::RaftLogPort {
      std::uint64_t idx{10};
      pp::Status verify_read_barrier(const pp::AuthorityScope&, std::uint64_t) const override { return pp::Status::success(); }
      pp::Status verify_quorum_proof(const pp::QuorumProof&, std::uint64_t) const override { return pp::Status::success(); }
      bool is_leader(const pp::AuthorityScope&) const noexcept override { return true; }
      pp::Result<pp::RaftProposeResult> propose(const pp::RaftProposeRequest&) override {
        return pp::Result<pp::RaftProposeResult>::success({++idx, 1, {}});
      }
      pp::Result<pp::RaftProgressSnapshot> current_progress(const pp::AuthorityScope& s) const override {
        return pp::Result<pp::RaftProgressSnapshot>::success({s, pp::RaftRole::leader, 1, idx, idx, 1, true});
      }
      pp::RaftLogIndex last_applied_index(const pp::AuthorityScope&) const noexcept override { return idx; }
      pp::Result<pp::RaftLogIndex> submit_trust_command(const pp::AuthorityScope&, std::span<const pp::Byte>) override {
        return pp::Result<pp::RaftLogIndex>::success(idx);
      }
      pp::Result<pp::RaftLogIndex> submit_joint_config(const pp::AuthorityScope&, std::span<const pp::Byte>) override {
        return pp::Result<pp::RaftLogIndex>::success(idx);
      }
      pp::Result<harnessfs::format::QuorumCertV21> certify_quorum_cert(
          const pp::AuthorityScope&, const harnessfs::format::QuorumCertV21& c) override {
        return pp::Result<harnessfs::format::QuorumCertV21>::success(c);
      }
    };
    struct QuorumCluster final : public pc::ClusterControlClient {
      pc::Result<pc::ClusterStatus> status() override {
        pc::ClusterStatus s{};
        s.cluster_id = "doc-cluster"; s.node_id = "node-1"; s.phase = pc::ClusterPhase::serving;
        s.topology_epoch = 1; s.healthy_nodes = s.total_nodes = s.healthy_voters = s.total_voters = 1;
        s.policy = "raid5"; s.cold_layout = "REP2"; s.hot_layout = "REP2"; s.writable = true;
        return pc::Result<pc::ClusterStatus>::success(s);
      }
      pc::Result<std::string> explain(std::string_view) override { return pc::Result<std::string>::success({}); }
      pc::Result<pc::PolicySpec> get_policy() override { return pc::Result<pc::PolicySpec>::success({}); }
      pc::Result<pc::ControlReceipt> set_policy(const pc::PolicySpec&) override { return pc::Result<pc::ControlReceipt>::success({}); }
      pc::Result<pc::ControlReceipt> add_disk(std::string_view, std::string_view) override { return pc::Result<pc::ControlReceipt>::success({}); }
      pc::Result<pc::ControlReceipt> replace_disk(std::string_view, std::string_view, std::string_view) override { return pc::Result<pc::ControlReceipt>::success({}); }
      pc::Result<pc::ControlReceipt> trigger_scrub(bool) override { return pc::Result<pc::ControlReceipt>::success({}); }
      pc::Result<pc::ControlReceipt> trigger_fsck(bool, bool) override { return pc::Result<pc::ControlReceipt>::success({}); }
      pc::Result<pc::SecurityRotationResult> rotate_handle_key() override { return pc::Result<pc::SecurityRotationResult>::success({}); }
      pc::Result<pc::SecurityRotationResult> rotate_ca(bool) override { return pc::Result<pc::SecurityRotationResult>::success({}); }
      pc::Result<pc::ControlReceipt> revoke_issuer(const pc::Digest256&) override { return pc::Result<pc::ControlReceipt>::success({}); }
    };
    struct QuorumBudget final : public pp::MetricsAndBudgetPort {
      harnessfs::daemon::queues::MemoryBudget mem{64ULL * 1024ULL * 1024ULL};
      pp::MetricsSink& metrics() noexcept override { std::abort(); }
      const pp::MetricsSink& metrics() const noexcept override { std::abort(); }
      pp::QuotaReservePort& quota() noexcept override { std::abort(); }
      const pp::QuotaReservePort& quota() const noexcept override { std::abort(); }
      pp::MemoryBudgetPort& memory_budget() noexcept override { return mem; }
      const pp::MemoryBudgetPort& memory_budget() const noexcept override { return mem; }
      pp::SchedulerBudgetPort& scheduler_budget() noexcept override { std::abort(); }
      const pp::SchedulerBudgetPort& scheduler_budget() const noexcept override { std::abort(); }
    };
    struct QuorumFmt final : public harnessfs::community::bootstrap::DeviceFormatterPort {
      harnessfs::community::bootstrap::Error format_and_promote(std::string_view, std::string_view) override { return {}; }
    };
    QuorumRaft qraft;
    QuorumCluster qcluster;
    QuorumBudget qbudget;
    QuorumFmt qfmt;
    std::unique_ptr<harnessfs::community::bootstrap::BootstrapServer> srv;
    std::string boot_ep = "127.0.0.1:7420";
    auto ensure_srv = [&]() {
      if (srv) return;
      harnessfs::community::bootstrap::ServerConfig bcfg;
      bcfg.address = "127.0.0.1:0";
      bcfg.state_directory = sdir1;
      bcfg.ports = {&qraft, {}, &qcluster, &qbudget, &qfmt, {}, nullptr};
      srv = std::make_unique<harnessfs::community::bootstrap::BootstrapServer>(
          std::move(bcfg));
      CHECK(srv->start());
      boot_ep = "127.0.0.1:" + std::to_string(srv->bound_port());
    };

    const auto cmds = extract_doc_hfs_commands(repo / rel);
    CHECK(cmds.size() >= 10U);
    std::string init_hash, join_hash, repl_hash;
    for (auto toks : cmds) {
      if (toks.size() == 1 && toks[0] == "--version") continue;
      const bool is_join = (!toks.empty() && toks[0] == "join");
      if (is_join) ensure_srv();
      for (auto& t : toks) {
        if (t == "/dev/nvme1n1") t = is_join ? jdisk.string() : disk1.string();
        else if (t == "/dev/nvme2n1") t = disk2.string();
        else if (t == "10.42.0.11:7443") t = "127.0.0.1:0";
        else if (t == "10.42.0.11:7420") t = boot_ep;
        else if (t == "/run/harnessfs/join.tok") t = tokf.string();
        else if (t == "/var/backups/harnessfs") t = bkdir.string();
        else if (t == "/hfs") t = (tmp.dir / "mnt").string();
        else if (t == "$INIT_PLAN_HASH" ||
                 t == "PLAN_HASH_FROM_PREVIOUS_COMMAND")
          t = init_hash;
        else if (t == "JOIN_PLAN_FROM_PREVIOUS_COMMAND") t = join_hash;
        else if (t == "$REPLACE_PLAN_HASH") t = repl_hash;
      }
      std::vector<std::string_view> sv;
      for (const auto& t : toks) sv.emplace_back(t);
      const auto& active_sdir = is_join ? sdir2 : sdir1;
      ::setenv("HFS_STATE_DIRECTORY", active_sdir.c_str(), 1);
      auto cp = ctrl::make_local_control_plane(active_sdir);
      ctrl::CommandRegistry reg;
      std::string rerr;
      CHECK(ctrl::install_registered_extensions(reg, *cp, &rerr));
      std::ostringstream os, es;
      const int rc = harnessfs::cli::dispatch_cli(reg, sv, os, es);
      const std::string out = os.str();
      if (!toks.empty() && (toks[0] == "mount" || toks[0] == "unmount")) {
        CHECK(rc == 0 || rc == 2 || rc == (70 + 7));
        continue;
      }
      if (rc != 0) {
        std::cerr << "doc cmd failed (" << rel << ", rc=" << rc
                  << "): " << es.str() << '\n';
      }
      CHECK(rc == 0);
      if (!toks.empty() && toks[0] == "init" &&
          out.find("PLAN_HASH sha256:") != std::string::npos) {
        const auto p = out.find("PLAN_HASH ") + 10U;
        init_hash = out.substr(p, out.find('\n', p) - p);
      } else if (!toks.empty() && toks[0] == "join-token") {
        std::string tok = extract_field(out, "token");
        if (tok.empty() && out.find("JOIN_TOKEN ") != std::string::npos) {
          const auto p = out.find("JOIN_TOKEN ") + 11U;
          tok = out.substr(p, out.find('\n', p) - p);
        }
        std::ofstream tf(tokf, std::ios::trunc);
        tf << tok << '\n';
      } else if (is_join && out.find("JOIN_PLAN ") != std::string::npos) {
        const auto p = out.find("JOIN_PLAN ") + 10U;
        join_hash = out.substr(p, out.find('\n', p) - p);
      } else if (toks.size() >= 2 && toks[0] == "disk" &&
                 toks[1] == "replace" &&
                 out.find("PLAN_HASH ") != std::string::npos) {
        const auto p = out.find("PLAN_HASH ") + 10U;
        repl_hash = out.substr(p, out.find('\n', p) - p);
      }
    }
    if (srv) srv->stop();
  }
}

}  // namespace

int main() {
  ::setenv("HFS_ALLOW_FILE_DEVICE", "1", 1);
  test_envelopes_and_exit_codes();
  test_live_mtls_and_exit5();
  test_readme_and_quickstart_verbatim();
  ::unsetenv("HFS_ALLOW_FILE_DEVICE");
  if (g_failures != 0) {
    std::cerr << "cli_v2_contract_test FAILED (" << g_failures << ")\n";
    return 1;
  }
  std::cout << "cli_v2_contract_test: ALL PASSED\n";
  return 0;
}
