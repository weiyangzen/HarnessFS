#include "src/daemon/w6/w6_cli_dispatch.hpp"
#include "src/daemon/w6/w6_daemon_runtime.hpp"

#include <harnessfs/git/gateway/sshd_and_stdio_adapter.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/random.hpp>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, const char* expr, int line) {
  if (!cond) {
    ++g_failures;
    std::cerr << "FAIL line " << line << ": " << expr << '\n';
  }
}

#define HFS_CHECK(x) check_impl(static_cast<bool>(x), #x, __LINE__)

struct TempDir {
  std::filesystem::path dir{};
  explicit TempDir(std::string_view prefix) {
    std::array<harnessfs::format::Byte, 8> rnd{};
    (void)harnessfs::platform::crypto::random_bytes(rnd);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.*s_%02x%02x%02x%02x",
                  static_cast<int>(prefix.size()), prefix.data(), rnd[0],
                  rnd[1], rnd[2], rnd[3]);
    dir = std::filesystem::temp_directory_path() / buf;
    std::filesystem::create_directories(dir);
  }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

std::string read_text(const std::filesystem::path& p) {
  std::ifstream ifs(p, std::ios::binary);
  std::ostringstream ss;
  ss << ifs.rdbuf();
  return ss.str();
}

void test_git_gateway_disabled_by_default_and_tls13_separation() {
  TempDir td("w6_gw_def");
  harnessfs::daemon::w6::W6DaemonConfig cfg{};
  cfg.state_dir = td.dir;
  cfg.cluster_id = "plt016-gw-default";
  // Default must be false!
  HFS_CHECK(!cfg.enable_git_gateway);

  auto rt_res = harnessfs::daemon::w6::W6DaemonRuntime::create(cfg);
  HFS_CHECK(rt_res.has_value());
  if (!rt_res) return;

  std::string err;
  HFS_CHECK(!rt_res.value()->start_git_gateway(err));
  HFS_CHECK(!rt_res.value()->git_gateway_running());
  HFS_CHECK(rt_res.value()->git_gateway_port() == 0U);
  HFS_CHECK(!std::filesystem::exists(td.dir / "w6" / "git_gateway.json"));

  // Now opt in with TLS 1.3 + client mTLS separation!
  TempDir td2("w6_gw_tls");
  harnessfs::daemon::w6::W6DaemonConfig tls_cfg{};
  tls_cfg.state_dir = td2.dir;
  tls_cfg.cluster_id = "plt016-gw-tls13";
  tls_cfg.enable_git_gateway = true;
  tls_cfg.git_gateway_tls13 = true;
  tls_cfg.git_gateway_require_mtls = true;
  tls_cfg.git_gateway_bind = "127.0.0.1";
  tls_cfg.git_gateway_port = 0U;
  tls_cfg.git_gateway_bearer_token = "plt016-dev-token";

  auto rt2_res = harnessfs::daemon::w6::W6DaemonRuntime::create(tls_cfg);
  HFS_CHECK(rt2_res.has_value());
  if (!rt2_res) return;
  auto& rt2 = *rt2_res.value();

  // Internal cluster consensus_voter / node_receipt / mtls_transport keys MUST
  // be rejected at external developer Git ingress!
  harnessfs::platform::crypto::Blake3Hasher bh;
  bh.update("internal-cluster-key");
  const auto internal_principal = bh.finalize();
  HFS_CHECK(!rt2.git_auth()
                 .bind_bearer_token(
                     "bad-voter-token", internal_principal,
                     harnessfs::platform::ports::KeyRole::consensus_voter)
                 .ok());
  HFS_CHECK(!rt2.git_auth()
                 .bind_bearer_token(
                     "bad-receipt-token", internal_principal,
                     harnessfs::platform::ports::KeyRole::node_receipt)
                 .ok());
  HFS_CHECK(!rt2.git_auth()
                 .bind_bearer_token(
                     "bad-mtls-token", internal_principal,
                     harnessfs::platform::ports::KeyRole::mtls_transport)
                 .ok());

  HFS_CHECK(rt2.start_git_gateway(err));
  HFS_CHECK(rt2.git_gateway_running());
  HFS_CHECK(rt2.git_gateway_port() > 0U);
  HFS_CHECK(std::filesystem::exists(td2.dir / "w6" / "git_gateway.json"));

  const auto spki =
      rt2.git_gateway()->provision_ephemeral_mtls_client_identity("alice-dev");
  HFS_CHECK(spki.has_value());
  if (spki.has_value()) {
    harnessfs::platform::crypto::Blake3Hasher ph;
    ph.update("alice-mtls-principal");
    const auto alice_p = ph.finalize();
    HFS_CHECK(rt2.git_auth()
                  .bind_mtls_client_spki(
                      *spki, alice_p,
                      harnessfs::platform::ports::KeyRole::developer_ci)
                  .ok());
    rt2.git_router().grant_developer_access("/monorepo/core.git", alice_p, true,
                                            true);

    const std::array<std::string, 1> http_alpn{"http/1.1"};
    const std::array<std::string, 1> rpc_alpn{"harnessfs-rpc/2.1"};
    const auto ok_probe = rt2.git_gateway()->probe_tls13_endpoint(
        http_alpn, true,
        "/monorepo/core.git/info/refs?service=git-upload-pack");
    HFS_CHECK(ok_probe.tcp_connected && ok_probe.tls_handshake_ok);
    HFS_CHECK(ok_probe.negotiated_alpn == "http/1.1");
    HFS_CHECK(ok_probe.negotiated_tls_version == "TLSv1.3");
    HFS_CHECK(ok_probe.http_status_code == 200);

    // Internal cluster RPC ALPN MUST be rejected on external Git TLS ingress!
    const auto bad_alpn = rt2.git_gateway()->probe_tls13_endpoint(
        rpc_alpn, true, "/monorepo/core.git/info/refs?service=git-upload-pack");
    HFS_CHECK(!bad_alpn.tls_handshake_ok);

    // Missing client cert when mTLS is required MUST fail!
    const auto no_cert = rt2.git_gateway()->probe_tls13_endpoint(
        http_alpn, false,
        "/monorepo/core.git/info/refs?service=git-upload-pack");
    HFS_CHECK(!no_cert.tls_handshake_ok || no_cert.http_status_code == 401);
  }
  rt2.stop_git_gateway();
  HFS_CHECK(!rt2.git_gateway_running());
}

void test_packaging_sshd_config_and_stdio_exemption() {
  const std::filesystem::path sshd_path = "packaging/w6/harnessfs-git-sshd.conf";
  if (std::filesystem::exists(sshd_path)) {
    const std::string cfg_text = read_text(sshd_path);
    const auto report =
        harnessfs::git::gateway::validate_restricted_openssh_config(cfg_text);
    HFS_CHECK(report.ok());
  }

  // Binary framing exemption on `hfs git serve --stdio`
  const std::array<std::string_view, 3> stdio_args{"git", "serve", "--stdio"};
  const std::array<std::string_view, 3> repo_args{"repo", "status", "--json"};
  HFS_CHECK(harnessfs::git::gateway::classify_hfs_cli_stdout_framing(
                stdio_args) ==
            harnessfs::git::gateway::CliStdoutFramingMode::
                raw_git_pkt_line_binary);
  HFS_CHECK(
      harnessfs::git::gateway::classify_hfs_cli_stdout_framing(repo_args) ==
      harnessfs::git::gateway::CliStdoutFramingMode::cli_json_v21);

  // Dispatch `hfs git serve --stdio` and confirm raw binary pkt-line output
  // with ZERO JSON framing on stdout!
  TempDir td("w6_stdio");
  std::istringstream empty_in("");
  std::ostringstream out_ok, err_ok;
  int rc = -1;
  const char* argv_ok[] = {
      "hfs",
      "git",
      "serve",
      "--stdio",
      "--ssh-original-command",
      "git-upload-pack '/monorepo/core.git'",
      "--ssh-key-fingerprint",
      "SHA256:plt016-test-key",
  };
  HFS_CHECK(harnessfs::daemon::w6::try_dispatch_w6_cli(
      static_cast<int>(sizeof(argv_ok) / sizeof(argv_ok[0])), argv_ok, td.dir,
      empty_in, out_ok, err_ok, rc));
  HFS_CHECK(rc == 0);
  const std::string adv = out_ok.str();
  HFS_CHECK(!adv.empty() && adv.front() != '{');
  HFS_CHECK(adv.find("0000") != std::string::npos);

  // Shell injection MUST fail closed with exit 2 and ZERO stdout!
  std::istringstream empty_in2("");
  std::ostringstream out_bad, err_bad;
  int rc_bad = -1;
  const char* argv_bad[] = {
      "hfs",
      "git",
      "serve",
      "--stdio",
      "--ssh-original-command",
      "git-upload-pack '/monorepo/core.git; uname -a'",
  };
  HFS_CHECK(harnessfs::daemon::w6::try_dispatch_w6_cli(
      static_cast<int>(sizeof(argv_bad) / sizeof(argv_bad[0])), argv_bad,
      td.dir, empty_in2, out_bad, err_bad, rc_bad));
  HFS_CHECK(rc_bad == 2);
  HFS_CHECK(out_bad.str().empty());
}

void test_upgrade_drain_continuity_hfpt_and_leaf_composition() {
  TempDir td("w6_runtime");
  harnessfs::daemon::w6::W6DaemonConfig cfg{};
  cfg.state_dir = td.dir;
  cfg.cluster_id = "plt016-full-acceptance";
  cfg.enable_git_gateway = false;

  // Retired feature bits 0x01C0 MUST fail closed at create()!
  auto bad_cfg = cfg;
  bad_cfg.initial_committed_feature_mask =
      harnessfs::format::w6::kRetiredFeatureMask;
  HFS_CHECK(!harnessfs::daemon::w6::W6DaemonRuntime::create(bad_cfg).has_value());

  auto rt_res = harnessfs::daemon::w6::W6DaemonRuntime::create(cfg);
  HFS_CHECK(rt_res.has_value());
  if (!rt_res) return;
  auto& rt = *rt_res.value();

  // 1. v2.0 -> v2.2 monotonic rolling upgrade & 0x0083 drain
  const auto upg = rt.run_v20_to_v22_upgrade_drain_and_activate();
  HFS_CHECK(upg.refused_while_v20_erases_pending);
  HFS_CHECK(upg.rejected_retired_bits_0x01c0);
  HFS_CHECK(upg.rejected_uncommitted_w6_gc_before_activation);
  HFS_CHECK(upg.activation_committed);
  HFS_CHECK(upg.hfgp_v21_freeze_after_activation_ok);
  HFS_CHECK(upg.persisted_across_reopen);
  HFS_CHECK(upg.committed_mask == harnessfs::format::w6::kFullV22Mask);
  HFS_CHECK(upg.all_passed());

  // 2. PLT-018 Entitlement Continuity Law & u64 boundary counters
  const auto cont = rt.verify_entitlement_continuity_law();
  HFS_CHECK(cont.expired_existing_write_allowed);
  HFS_CHECK(cont.expired_replace_1_for_1_allowed);
  HFS_CHECK(cont.expired_repair_scrub_allowed);
  HFS_CHECK(cont.expired_backup_restore_allowed);
  HFS_CHECK(cont.expired_shrink_allowed);
  HFS_CHECK(cont.expired_net_expansion_denied);
  HFS_CHECK(cont.expired_activate_raid_bits_denied);
  HFS_CHECK(cont.expired_add_federated_cell_denied);
  HFS_CHECK(cont.active_signed_expansion_allowed);
  HFS_CHECK(cont.u64_counters_at_u32_max_and_above_ok);
  HFS_CHECK(cont.all_passed());

  // 3. HFPT 9-phase crash cutpoints (0..8), mixed-geometry reads, APPEND_Q/DROP_Q
  const auto hfpt = rt.verify_hfpt_9phase_crash_cutpoints_and_mixed_reads();
  HFS_CHECK(hfpt.all_9_phases_verified);
  HFS_CHECK(hfpt.pre_commit_aborts_0_to_4_verified);
  HFS_CHECK(hfpt.crash_recovery_cutpoints_0_to_7_verified);
  HFS_CHECK(hfpt.uncertain_cas_reconciled);
  HFS_CHECK(hfpt.mixed_geometry_reads_verified);
  HFS_CHECK(hfpt.reader_pin_blocked_premature_source_erase);
  HFS_CHECK(hfpt.wrong_tag2_rejected_and_tag6_succeeded);
  HFS_CHECK(hfpt.logical_identities_invariant);
  HFS_CHECK(hfpt.append_q_and_drop_q_verified);
  HFS_CHECK(hfpt.cutpoints_verified == 8U);
  HFS_CHECK(hfpt.all_passed());

  // 4. Unified leaf composition & shadow views (VER-011, SEC-010, HA-011..013)
  const auto comp = rt.verify_leaf_composition();
  HFS_CHECK(comp.shadow_views_zero_kv_writes);
  HFS_CHECK(comp.sec_domain_tags_disjoint);
  HFS_CHECK(comp.ha_small_group_voters_validated);
  HFS_CHECK(comp.ha_dr_diagnostic_active);

  // Verify `.hfs/repository` & `.hfs/topology` virtual views return bit-63 ino
  // and reject writes with EROFS + 0 KV writes!
  harnessfs::platform::cluster::CallerIdentity caller{};
  caller.uid = 1000U;
  caller.gid = 1000U;
  const auto hfs_root = rt.shadow_hook()->lookup(caller, 1ULL, ".hfs");
  HFS_CHECK(hfs_root.has_value());
  if (hfs_root.has_value()) {
    const auto repo_dir =
        rt.shadow_hook()->lookup(caller, hfs_root.value().ino, "repository");
    const auto topo_dir =
        rt.shadow_hook()->lookup(caller, hfs_root.value().ino, "topology");
    HFS_CHECK(repo_dir.has_value() && ((repo_dir.value().ino >> 63U) == 1ULL));
    HFS_CHECK(topo_dir.has_value() && ((topo_dir.value().ino >> 63U) == 1ULL));
    if (repo_dir.has_value()) {
      const auto wr =
          rt.shadow_hook()->open(caller, repo_dir.value().ino, true);
      HFS_CHECK(!wr.has_value());
    }
  }
  HFS_CHECK(rt.shadow_hook()->stats().kv_writes_performed == 0ULL);
}

void test_cli_community_0x0f_fallback_and_w6_forge_flow() {
  TempDir td("w6_cli_flow");
  ::unsetenv("HFS_W6_FEATURES");

  // Without Wave-6 enabled, bare Community 0x0F verbs MUST return false so
  // frozen Community `cmd_disabled_community` handles them verbatim!
  for (const char* v : {"workspace", "repo", "mr", "topology", "license"}) {
    const char* argv_c[] = {"hfs", v, "--json"};
    std::istringstream in;
    std::ostringstream out, err;
    int rc = 0;
    HFS_CHECK(!harnessfs::daemon::w6::try_dispatch_w6_cli(
        3, argv_c, td.dir, in, out, err, rc));
  }
  {
    const char* argv_c[] = {"hfs", "workspace", "create", "--json"};
    std::istringstream in;
    std::ostringstream out, err;
    int rc = 0;
    HFS_CHECK(!harnessfs::daemon::w6::try_dispatch_w6_cli(
        4, argv_c, td.dir, in, out, err, rc));
  }

  // With `--w6`, Forge CLI executes full create -> fork -> write -> status ->
  // commit -> diff -> mr create/review/approve/merge cycle emitting hfs.cli.v2.1!
  auto run_w6 = [&](std::vector<const char*> av, std::string& out_s) -> int {
    std::istringstream in;
    std::ostringstream out, err;
    int rc = -1;
    const bool handled = harnessfs::daemon::w6::try_dispatch_w6_cli(
        static_cast<int>(av.size()), av.data(), td.dir, in, out, err, rc);
    HFS_CHECK(handled);
    out_s = out.str();
    return rc;
  };

  auto extract_json_str = [](std::string_view json,
                             std::string_view key) -> std::string {
    const std::string pat = "\"" + std::string(key) + "\":\"";
    const auto p = json.find(pat);
    if (p == std::string_view::npos) return {};
    const auto s = p + pat.size();
    const auto e = json.find('"', s);
    return e == std::string_view::npos ? std::string{}
                                       : std::string(json.substr(s, e - s));
  };

  std::string j;
  HFS_CHECK(run_w6({"hfs", "--w6", "workspace", "create", "--path", "/ws/a",
                    "--json"},
                   j) == 0);
  HFS_CHECK(j.find("\"schema_version\":\"hfs.cli.v2.1\"") != std::string::npos);
  HFS_CHECK(j.find("\"path_b64\":") != std::string::npos);
  const std::string ws1 = extract_json_str(j, "workspace_uuid");
  const std::string base_c = extract_json_str(j, "base_commit_id");
  HFS_CHECK(ws1.size() == 36U && base_c.size() == 64U);

  HFS_CHECK(run_w6({"hfs", "--w6", "workspace", "fork", ws1.c_str(), "--json"},
                   j) == 0);
  const std::string ws2 = extract_json_str(j, "workspace_uuid");
  HFS_CHECK(ws2.size() == 36U && ws2 != ws1);

  HFS_CHECK(run_w6({"hfs", "--w6", "workspace", "write", ws2.c_str(),
                    "src/app.cc", "--content", "int main(){return 0;}\n",
                    "--json"},
                   j) == 0);
  HFS_CHECK(j.find("\"path_b64\":") != std::string::npos);
  HFS_CHECK(j.find("\"exposed_ino\":\"") != std::string::npos);

  HFS_CHECK(run_w6({"hfs", "--w6", "repo", "status", ws2.c_str(), "--json"},
                   j) == 0);
  HFS_CHECK(j.find("\"schema_version\":\"hfs.cli.v2.1\"") != std::string::npos);

  HFS_CHECK(run_w6({"hfs", "--w6", "repo", "commit", ws2.c_str(), "--ref",
                    "refs/heads/feat-1", "--scope", "src", "--message",
                    "feat: app", "--json"},
                   j) == 0);
  const std::string new_c = extract_json_str(j, "commit_id");
  HFS_CHECK(new_c.size() == 64U && new_c != base_c);

  HFS_CHECK(run_w6({"hfs", "--w6", "repo", "diff", base_c.c_str(),
                    new_c.c_str(), "--json"},
                   j) == 0);
  HFS_CHECK(j.find("\"path_b64\":") != std::string::npos);

  HFS_CHECK(run_w6({"hfs", "--w6", "mr", "create", "--source-ref",
                    "refs/heads/feat-1", "--target-ref", "refs/heads/main",
                    "--head", new_c.c_str(), "--title", "Add app", "--json"},
                   j) == 0);
  const std::string mr_id = extract_json_str(j, "mr_id");
  HFS_CHECK(mr_id.size() == 36U);

  HFS_CHECK(run_w6({"hfs", "--w6", "mr", "review", mr_id.c_str(), "--path",
                    "src/app.cc", "--line-start", "1", "--line-end", "1",
                    "--body", "LGTM", "--json"},
                   j) == 0);
  HFS_CHECK(j.find("\"path_b64\":") != std::string::npos);

  HFS_CHECK(run_w6({"hfs", "--w6", "mr", "approve", mr_id.c_str(), "--json"},
                   j) == 0);
  HFS_CHECK(run_w6({"hfs", "--w6", "mr", "merge", mr_id.c_str(), "--json"},
                   j) == 0);
  HFS_CHECK(j.find("\"ok\":true") != std::string::npos);
}

}  // namespace

int main() {
  test_git_gateway_disabled_by_default_and_tls13_separation();
  test_packaging_sshd_config_and_stdio_exemption();
  test_upgrade_drain_continuity_hfpt_and_leaf_composition();
  test_cli_community_0x0f_fallback_and_w6_forge_flow();

  // Also execute W6DaemonRuntime::run_w6_self_test directly!
  std::ostringstream st_out, st_err;
  HFS_CHECK(harnessfs::daemon::w6::W6DaemonRuntime::run_w6_self_test(
                st_out, st_err) == 0);
  HFS_CHECK(st_out.str().find("W6_SELF_TEST_OK") != std::string::npos);

  if (g_failures != 0) {
    std::cerr << "w6_harvest_acceptance_test FAILED with " << g_failures
              << " failure(s)\n";
    return 1;
  }
  std::cout << "w6_harvest_acceptance_test: ALL CHECKS PASSED\n";
  return 0;
}
