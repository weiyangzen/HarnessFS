#include "tests/harness/cluster_harness.hpp"

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <unistd.h>

namespace {

struct ScopedTempDir {
  std::filesystem::path path;
  explicit ScopedTempDir(const char* prefix) {
    std::string tmpl =
        (std::filesystem::temp_directory_path() / (std::string(prefix) + ".XXXXXX")).string();
    if (char* p = ::mkdtemp(tmpl.data())) {
      path = p;
    } else {
      path = std::filesystem::temp_directory_path() /
             (std::string(prefix) + "_" + std::to_string(::getpid()));
      std::error_code ec;
      std::filesystem::create_directories(path, ec);
    }
  }
  ~ScopedTempDir() {
    std::error_code ec;
    if (!path.empty()) std::filesystem::remove_all(path, ec);
  }
  ScopedTempDir(const ScopedTempDir&) = delete;
  ScopedTempDir& operator=(const ScopedTempDir&) = delete;
};

using namespace harnessfs::harness;
namespace crypto = harnessfs::platform::crypto;
namespace format = harnessfs::format;
namespace wal = harnessfs::platform::wal;

int g_failures = 0;

void check(bool cond, const char* msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << '\n';
    ++g_failures;
  }
}

void test_env_guard() {
  LiveEnvRequirements reqs;
  reqs.tier = HardwareTier::t1;
  reqs.require_kvm = true;
  reqs.require_dm_flakey = true;
  reqs.require_netns = true;
  const auto probe = probe_live_environment(reqs);
#ifndef __linux__
  check(!probe.qualified, "non-Linux must be unqualified");
  check(probe.exit_code == kExitUnqualifiedEnv, "non-Linux exit code == 77");
#else
  check(probe.exit_code == 0 || probe.exit_code == kExitUnqualifiedEnv,
        "Linux probe returns 0 or 77");
#endif

  check(check_durability_env_clean(), "durability env clean in T0");

  const std::string clean_mounts =
      "/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"
      "/dev/nvme1n1 /var/lib/harnessfs xfs rw,noatime 0 0\n";
  check(parse_proc_mounts_anti_gaming(clean_mounts, "/var/lib/harnessfs").ok,
        "clean nvme/xfs mounts accepted");

  const std::string nfs_mounts =
      "10.0.0.1:/export /var/lib/harnessfs nfs4 rw 0 0\n";
  check(!parse_proc_mounts_anti_gaming(nfs_mounts, "/var/lib/harnessfs").ok,
        "nfs4 mount rejected");

  const std::string loop_mounts =
      "/dev/loop3 /var/lib/harnessfs ext4 rw 0 0\n";
  check(!parse_proc_mounts_anti_gaming(loop_mounts, "/var/lib/harnessfs").ok,
        "loop/losetup mount rejected");

  const std::string md_mounts =
      "/dev/md0 /var/lib/harnessfs mdadm rw 0 0\n";
  check(!parse_proc_mounts_anti_gaming(md_mounts, "/var/lib/harnessfs").ok,
        "mdadm mount rejected");

  const std::string snap_mounts =
      "/dev/loop0 /snap/core/123 squashfs ro 0 0\n"
      "/dev/nvme0n1 /var/lib/harnessfs xfs rw 0 0\n";
  check(parse_proc_mounts_anti_gaming(snap_mounts, "/var/lib/harnessfs").ok,
        "unrelated snap loop mount accepted when target_prefix is clean xfs");

  const std::string tmpfs_mounts =
      "tmpfs /var/lib/harnessfs tmpfs rw 0 0\n";
  check(!parse_proc_mounts_anti_gaming(tmpfs_mounts, "/var/lib/harnessfs").ok,
        "tmpfs on target_prefix rejected");

  const std::string valid_ss =
      "ESTAB 0 0 127.0.0.1:7401 127.0.0.1:41002 users:((\"hfsd\",pid=101,fd=7))\n"
      "ESTAB 0 0 127.0.0.1:7402 127.0.0.1:41003 users:((\"hfsd\",pid=102,fd=8))\n"
      "ESTAB 0 0 127.0.0.1:7403 127.0.0.1:41004 users:((\"hfsd\",pid=103,fd=9))\n";
  const auto ss_ok = parse_ss_established_pids(valid_ss, "hfsd");
  check(ss_ok.ok && ss_ok.pid_count == 3 && ss_ok.estab_socket_count == 3,
        "3 distinct hfsd ESTAB PIDs accepted");

  const std::string spoof_ss =
      "ESTAB 0 0 127.0.0.1:7401 127.0.0.1:41002 users:((\"not_hfsd\",pid=101,fd=7))\n"
      "ESTAB 0 0 127.0.0.1:7402 127.0.0.1:41003 users:((\"hfsd_fake\",pid=102,fd=8))\n"
      "ESTAB 0 0 127.0.0.1:7403 127.0.0.1:41004 users:((\"python3\",pid=103,fd=9)) # hfsd\n";
  check(!parse_ss_established_pids(spoof_ss, "hfsd").ok,
        "spoofed process names in ss output rejected");

  const std::string two_pids_ss =
      "ESTAB 0 0 127.0.0.1:7401 127.0.0.1:41002 users:((\"hfsd\",pid=101,fd=7))\n"
      "ESTAB 0 0 127.0.0.1:7402 127.0.0.1:41003 users:((\"hfsd\",pid=101,fd=8))\n"
      "ESTAB 0 0 127.0.0.1:7403 127.0.0.1:41004 users:((\"hfsd\",pid=102,fd=9))\n";
  check(!parse_ss_established_pids(two_pids_ss, "hfsd").ok,
        "< 3 distinct PIDs rejected");

  LiveClusterEvidence ev{clean_mounts, valid_ss, 2, 3, true};
  check(verify_live_cluster_evidence(ev, "hfsd").ok,
        "valid live cluster evidence accepted");
  ev.fdatasync_count = 0;
  check(!verify_live_cluster_evidence(ev, "hfsd").ok,
        "zero fdatasync evidence rejected");
  ev.fdatasync_count = 2;
  ev.tls13_handshakes = 0;
  check(!verify_live_cluster_evidence(ev, "hfsd").ok,
        "zero TLS 1.3 handshake evidence rejected");
}

LiveEnvRequirements reqs_with_dm() {
  LiveEnvRequirements reqs;
  reqs.tier = HardwareTier::t1;
  reqs.require_dm_flakey = true;
  return reqs;
}

void test_fault_plans() {
  DmFlakeySpec flakey;
  check(validate_dm_flakey_spec(flakey), "default dm-flakey spec valid");
  const auto tbl = build_dm_flakey_table(flakey);
  check(tbl == "0 2097152 flakey /dev/sdb 0 5 2 1 drop_writes",
        "dm-flakey table formatted exactly");
  const auto dm_plan = build_dm_flakey_lifecycle_plan(flakey);
  check(dm_plan.size() == 8 && dm_plan[0].argv[1] == "create" &&
            dm_plan[2].argv[1] == "load" && dm_plan[7].argv[1] == "remove",
        "dm-flakey lifecycle plan has create/suspend/load/resume/remove");

  DmFlakeySpec bad_flakey;
  bad_flakey.num_sectors = 0;
  check(!validate_dm_flakey_spec(bad_flakey), "0-sector dm-flakey rejected");
  for (const char* bad_dev : {"/dev/sdb\r0", "-rf", "hfs\"'\\dev"}) {
    DmFlakeySpec s;
    s.backing_device = bad_dev;
    check(!validate_dm_flakey_spec(s), "unsafe dm-flakey backing rejected");
  }
  {
    DmFlakeySpec s;
    s.device_name = "--table=foo";
    check(!validate_dm_flakey_spec(s), "leading-dash dm-flakey name rejected");
  }

  NetnsPartitionSpec netns;
  check(validate_netns_spec(netns), "default netns spec valid");
  for (const char* bad_cidr : {"/24", "not-an-ip", "10.0.0.256/24", "10.0.0.1/33"}) {
    NetnsPartitionSpec s;
    s.right_cidr = bad_cidr;
    check(!validate_netns_spec(s), "malformed netns CIDR rejected");
  }
  {
    NetnsPartitionSpec s;
    s.left_ns = "-rf";
    check(!validate_netns_spec(s), "leading-dash netns name rejected");
  }
  check(build_netns_setup_plan(netns).size() == 11,
        "netns setup plan has 11 commands");
  const auto part_plan = build_netns_partition_plan(netns);
  check(part_plan.size() == 6 && part_plan[0].argv[4] == "tc" &&
            part_plan[1].argv[4] == "iptables",
        "netns partition plan builds tc netem and iptables rules");
  check(build_netns_teardown_plan(netns).size() == 2,
        "netns teardown deletes both namespaces");

  std::string err;
  const int rc = execute_command_plan(dm_plan, reqs_with_dm(), &err);
#ifndef __linux__
  check(rc == kExitUnqualifiedEnv,
        "execute_command_plan returns 77 on non-Linux");
#else
  check(rc == 0 || rc == kExitUnqualifiedEnv,
        "execute_command_plan gated on Linux");
#endif
}

void test_process_supervisor(const char* self_exe,
                             const std::filesystem::path& temp_root) {
  ClusterTopologyConfig bad_topo;
  bad_topo.nodes.push_back({1, self_exe, {"--self-child-sleep", "50"},
                            temp_root.string(), 7501});
  bad_topo.nodes.push_back({2, self_exe, {"--self-child-sleep", "50"},
                            temp_root.string(), 7502});
  check(!validate_topology(bad_topo), "2-node non-degraded topology rejected");

  ClusterTopologyConfig good_topo;
  for (std::uint32_t i = 1; i <= 3; ++i) {
    const auto dir = temp_root / ("node_" + std::to_string(i));
    std::filesystem::create_directories(dir);
    good_topo.nodes.push_back({i, self_exe, {"--self-child-sleep", "5000"},
                               dir.string(), static_cast<std::uint16_t>(7500 + i)});
  }
  check(validate_topology(good_topo), "3-node disjoint topology valid");

  ClusterSupervisor sup;
  std::string err;
  check(sup.start_cluster(good_topo, &err),
        "start_cluster spawns 3 real child processes");
  check(sup.live_pid_count() == 3, "3 live child PIDs tracked");
  check(sup.sigkill_node(2, &err), "SIGKILL node 2");
  check(sup.wait_exit(2, 3000, &err), "wait_exit node 2 succeeds");
  const auto st2 = sup.status(2);
  check(st2.has_value() && !st2->running && st2->signaled &&
            st2->term_signal == SIGKILL,
        "node 2 reported terminated by SIGKILL");
  check(sup.live_pid_count() == 2, "2 live child PIDs remain after SIGKILL");
  check(sup.sigterm_node(1, &err), "SIGTERM node 1");
  check(sup.wait_exit(1, 3000, &err), "wait_exit node 1 succeeds");
  sup.stop_all();
  check(sup.live_pid_count() == 0, "0 live PIDs after stop_all()");
}

void test_history_recorders(const std::filesystem::path& temp_root) {
  const auto wal_dir = temp_root / "wal";
  auto wres = wal::WalLog::open(wal_dir);
  check(wres.has_value(), "open WalLog for history test");
  if (!wres) return;
  auto& wal_log = *wres.value();
  const auto c1 = wal_log.append(5, "put-k1-v1");
  check(c1.has_value(), "wal append for history test");

  format::DurableReceiptV2 rcpt;
  rcpt.cluster_uuid.fill(0x11);
  rcpt.object_id.fill(0x22);
  rcpt.data_generation = 1;
  rcpt.layout_epoch = 1;
  rcpt.storage_node_uuid.fill(0x33);
  rcpt.device_uuid.fill(0x44);
  rcpt.shard_index = 0;
  rcpt.k = 2;
  rcpt.m = 1;
  rcpt.payload_length = 4096;
  rcpt.payload_blake3 = crypto::blake3_256(std::string_view("blk"));
  rcpt.seal_sequence = 1;
  rcpt.signer_key_epoch = 1;
  const std::string digest_hex = compute_receipt_digest_hex(rcpt);
  check(digest_hex.size() == 64, "receipt digest hex is 64 chars");

  ClientHistoryRecorder rec;
  rec.record_invoke(1, 100, 1, "put", "alpha", "v1", "", 1, 1, 1, 10);
  rec.record_return(1, 100, 1, "ok", "v1", 1, 1,
                    c1 ? c1.value().lsn : 1, digest_hex, 1, 12);
  rec.record_epoch_fence(2, 2, 2, 6, 13);
  rec.record_fault("partition", "node-3", 6, 2, 2, 13);
  rec.record_crash(3, 2, 2, c1 ? c1.value().lsn : 1, false, 14);
  rec.record_recover(3, 2, 2, c1 ? c1.value().lsn : 1, true, 15);

  const auto ndjson_path = temp_root / "client_history.ndjson";
  check(rec.flush_to_file(ndjson_path).ok(), "atomic flush client history");
  const std::string nd = rec.snapshot_ndjson();
  check(nd.find("\"schema\":\"harnessfs.client_history.v1\"") !=
            std::string::npos &&
            nd.find(digest_hex) != std::string::npos,
        "client history NDJSON contains schema and receipt digest");

  FailoverHistoryRecorder fhr;
  fhr.set_meta("case", "three-voter-fail-voter-1");
  fhr.set_meta("topology", "three-voter");
  fhr.set_meta("deadline-ticks", 8);
  fhr.add_event("kind=partition at=5 reachable-mask=6");
  fhr.add_attempt("case-1-base", 1010, 1, 111, 1, 2, "committed", "majority", 1,
                  "healthy", 0, 1);
  fhr.add_cache(1010, 7, "write", "minority", 1, "lost", "denied-callback", 2);
  const auto fh_path = temp_root / "failover.history";
  check(fhr.flush_to_file(fh_path).ok(), "atomic flush failover history");
  check(fhr.render().starts_with("HFS_FAILOVER_HISTORY_V1\n"),
        "failover history starts with HFS_FAILOVER_HISTORY_V1");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 3 && std::string_view(argv[1]) == "--self-child-sleep") {
    const int ms = std::atoi(argv[2]);
    std::this_thread::sleep_for(std::chrono::milliseconds(ms > 0 ? ms : 50));
    return 0;
  }

  ScopedTempDir temp_dir("hfs_cluster_harness_test");

  test_env_guard();
  test_fault_plans();
  test_process_supervisor(argv[0], temp_dir.path);
  test_history_recorders(temp_dir.path);

  if (g_failures != 0) {
    std::cerr << g_failures << " cluster_harness_test check(s) failed\n";
    return 1;
  }
  std::cout << "cluster_harness_test: ALL TESTS PASSED\n";
  return 0;
}
