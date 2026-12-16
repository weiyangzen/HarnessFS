#include <harnessfs/control/control.hpp>
#include <harnessfs/control/mtls_control.hpp>

#include "compatibility/community_upgrade.hpp"
#include "src/daemon/mount_assembly/mount_assembly.hpp"

#include <harnessfs/edition/rpc.hpp>
#include <harnessfs/restore/restore.hpp>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace harnessfs::upgrade {
bool community_upgrade_control_contract() noexcept;
}
namespace harnessfs::restore {
bool community_restore_control_contract() noexcept;
}

namespace {

namespace ctrl = harnessfs::control;
namespace ma = harnessfs::daemon::mount_assembly;

int g_failures = 0;

void check(bool cond, std::string_view msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << '\n';
    ++g_failures;
  }
}

struct TempDir {
  std::filesystem::path path;
  explicit TempDir(std::string_view pfx) {
    static std::atomic<unsigned long> seq{0};
    path = std::filesystem::temp_directory_path() /
           (std::string(pfx) + "_" + std::to_string(::getpid()) + "_" + std::to_string(++seq));
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
  }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

void make_sparse_disk(const std::filesystem::path& p, std::uint64_t bytes = 160ULL * 1024ULL * 1024ULL) {
  const int fd = ::open(p.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
  check(fd >= 0, "create sparse disk");
  if (fd >= 0) {
    check(::ftruncate(fd, static_cast<off_t>(bytes)) == 0, "ftruncate sparse disk");
    ::close(fd);
  }
}

void test_trusted_subprocess_anti_hijack() {
  TempDir tmp("hfs_plt007_exec");
  const auto attacker_hfsd = tmp.path / "hfsd";
  const auto attacker_fm = tmp.path / "fusermount3";
  for (const auto& p : {attacker_hfsd, attacker_fm}) {
    std::ofstream out(p);
    out << "#!/bin/sh\nexit 99\n";
    out.close();
    ::chmod(p.c_str(), 0755);
  }
  const std::string orig_path = std::getenv("PATH") ? std::getenv("PATH") : "/usr/bin:/bin";
  ::setenv("HFS_HFSD", attacker_hfsd.c_str(), 1);
  ::setenv("PATH", (tmp.path.string() + ":" + orig_path).c_str(), 1);

  // 1. HFS_HFSD hijack & non-allowlisted binary paths MUST fail closed.
  const auto hfsd_err = ctrl::validate_trusted_executable(attacker_hfsd, ctrl::TrustedBinaryRole::hfsd, true);
  check(hfsd_err.code == ctrl::Errc::invalid_argument && hfsd_err.system_error == EPERM,
        "rejects non-allowlisted HFS_HFSD binary path");
  const auto res_hfsd = ctrl::resolve_trusted_hfsd();
  if (res_hfsd) {
    check(res_hfsd.value() == std::filesystem::path(ctrl::kTrustedHfsdPath),
          "resolve_trusted_hfsd ignores HFS_HFSD env and returns /usr/bin/hfsd");
  }

  // 2. PATH fusermount3 hijack & relative paths MUST fail closed.
  const auto rel_err = ctrl::validate_trusted_executable("fusermount3", ctrl::TrustedBinaryRole::fusermount3, false);
  check(rel_err.code == ctrl::Errc::invalid_argument, "rejects relative fusermount3 lookup");
  const auto fm_err = ctrl::validate_trusted_executable(attacker_fm, ctrl::TrustedBinaryRole::fusermount3, true);
  check(fm_err.code == ctrl::Errc::invalid_argument && fm_err.system_error == EPERM,
        "rejects non-allowlisted PATH fusermount3");

  // 3. Symlink and group/world-writable binaries MUST fail closed.
  const auto sym_bin = tmp.path / "sym_bin";
  ::symlink("/bin/sh", sym_bin.c_str());
  const auto sym_err = ctrl::validate_trusted_executable(sym_bin, ctrl::TrustedBinaryRole::hfsd, false);
  check(sym_err.code == ctrl::Errc::invalid_argument && sym_err.system_error == ELOOP,
        "rejects symlink executable (O_NOFOLLOW)");

  const auto ww_bin = tmp.path / "ww_bin";
  {
    std::ofstream out(ww_bin);
    out << "#!/bin/sh\nexit 0\n";
  }
  ::chmod(ww_bin.c_str(), 0777);
  const auto ww_err = ctrl::validate_trusted_executable(ww_bin, ctrl::TrustedBinaryRole::hfsd, false);
  check(ww_err.code == ctrl::Errc::invalid_argument && ww_err.system_error == EPERM,
        "rejects world-writable executable");

  // 4. safe_execve_wait strips HFS_HFSD and caller PATH!
  const std::vector<std::string> sh_args{
      "-c", "[ -z \"${HFS_HFSD:-}\" ] && [ \"${PATH}\" = \"/usr/bin:/bin\" ]"};
  const auto exec_rc = ctrl::safe_execve_wait("/bin/sh", sh_args, ctrl::TrustedBinaryRole::hfsd, false);
  check(exec_rc && exec_rc.value() == 0, "safe_execve_wait sanitizes HFS_HFSD and PATH in child envp");

  ::unsetenv("HFS_HFSD");
  ::setenv("PATH", orig_path.c_str(), 1);
}

void test_pending_quorum_init_and_legacy_v01_migration() {
  TempDir tmp("hfs_plt007_init");
  ::setenv("HFS_ALLOW_FILE_DEVICE", "1", 1);

  check(ctrl::hash_plan(ctrl::Plan{}) ==
            "sha256:429ce05c4a34aabf1d6a012af79e475e72321633ed7bfdcf38291db4742c081f",
        "platform::crypto::sha256 preserves exact canonical Plan hash");

  // 1. Symlink --disk rejected before canonicalization.
  const auto real_disk = tmp.path / "real.img";
  make_sparse_disk(real_disk);
  const auto sym_disk = tmp.path / "sym.img";
  ::symlink(real_disk.c_str(), sym_disk.c_str());
  auto cp = ctrl::make_local_control_plane(tmp.path / "state_sym");
  const auto sym_plan = cp->plan_initialize({"hfs", "127.0.0.1:7443", sym_disk.string(), false});
  check(!sym_plan && sym_plan.error().system_error == ELOOP, "rejects symlink --disk (ELOOP)");

  // 2. Legacy v0.1 HFS1HOSTSNAP0001 at 129 MiB rejected without modifying bytes, then migrated via migrate-v01-to-v2.
  const auto v01_disk = tmp.path / "legacy_v01.img";
  make_sparse_disk(v01_disk, 140ULL * 1024ULL * 1024ULL);
  {
    const int fd = ::open(v01_disk.c_str(), O_RDWR | O_CLOEXEC);
    check(::pwrite(fd, "HFS1HOSTSNAP0001", 16, static_cast<off_t>(129ULL * 1024ULL * 1024ULL)) == 16,
          "seed HFS1HOSTSNAP0001 at 129 MiB");
    ::close(fd);
  }
  auto cp_v01 = ctrl::make_local_control_plane(tmp.path / "state_v01");
  const auto v01_refused = cp_v01->plan_initialize({"hfs", "127.0.0.1:7443", v01_disk.string(), true});
  check(!v01_refused && v01_refused.error().code == ctrl::Errc::corrupt_state,
        "refuses legacy v0.1 HFS1HOSTSNAP0001 disk on init");

  ctrl::MtlsControlService mig_svc({tmp.path / "state_v01", "", {}, {}, 3000});
  const auto mig_plan = mig_svc.migrate_v01_to_v2(v01_disk.string(), "migrated", "127.0.0.1:7443");
  check(mig_plan.ok && mig_plan.fields.at("plan_only") == "1", "migrate-v01-to-v2 --plan succeeds");
  const auto mig_stale = mig_svc.migrate_v01_to_v2(v01_disk.string(), "migrated", "127.0.0.1:7443", "sha256:bad");
  check(!mig_stale.ok && mig_stale.exit_code == 3, "migrate-v01-to-v2 rejects stale plan hash (exit 3)");
  const auto mig_apply = mig_svc.migrate_v01_to_v2(
      v01_disk.string(), "migrated", "127.0.0.1:7443", mig_plan.fields.at("plan_hash"));
  check(mig_apply.ok && mig_apply.fields.at("changed") == "1" && mig_apply.fields.at("phase") == "pending",
        "migrate-v01-to-v2 --apply migrates disk to v2 PENDING state");

  // 3. 1-node init stays PENDING (writable=false, mount blocked) until 2-node quorum commit!
  const auto state_q = tmp.path / "state_quorum";
  auto cp_q = ctrl::make_local_control_plane(state_q);
  const auto p1 = cp_q->plan_initialize({"prod", "127.0.0.1:7443", real_disk.string(), false});
  check(static_cast<bool>(p1), "plan_initialize clean disk");
  const auto ap1 = cp_q->apply(p1.value());
  check(ap1 && ap1.value().changed, "apply 1-node init");
  const auto st1 = cp_q->status();
  check(st1 && st1.value().phase == ctrl::ClusterPhase::pending && !st1.value().writable &&
            st1.value().policy == "raid5",
        "1-node cluster remains PENDING (writable=false, policy=raid5)");
  const auto mnt_blocked = cp_q->mount((tmp.path / "mnt").string());
  check(!mnt_blocked && mnt_blocked.error().code == ctrl::Errc::not_serving,
        "mount blocked while cluster is PENDING");

  const auto sync2 = ctrl::synchronize_membership_status(state_q, st1.value().cluster_id, 2, 2, 2);
  check(sync2.code == ctrl::Errc::none, "synchronize 2-node quorum commit");
  const auto st2 = cp_q->status();
  check(st2 && st2.value().phase == ctrl::ClusterPhase::serving && st2.value().writable &&
            st2.value().cold_layout == "REP2",
        "2-node quorum promotes cluster to SERVING (writable=true, REP2)");
  check(ctrl::synchronize_membership_status(state_q, st1.value().cluster_id, 4, 4, 4).code == ctrl::Errc::none,
        "synchronize 4-node topology");
  check(cp_q->status().value().cold_layout == "3+1", "4-node Community RAID-5 uses 3+1 layout");

  check(harnessfs::upgrade::community_upgrade_control_contract(), "consolidated upgrade_contract");
  check(harnessfs::restore::community_restore_control_contract(), "consolidated restore_contract");
  const auto local_st = ctrl::MtlsControlService({state_q, "", {}, {}, 3000}).query_status();
  check(local_st.ok && local_st.fields.at("metrics_status_text").find("HEALTH OK") != std::string::npos,
        "status renders metrics::render_status");

  ::unsetenv("HFS_ALLOW_FILE_DEVICE");
}

void test_live_mtls_control_rpc_roundtrips() {
  TempDir tmp("hfs_plt007_mtls");
  const auto disk = tmp.path / "srv_disk.img";
  const auto extra_disk = tmp.path / "extra_disk.img";
  make_sparse_disk(disk, 4ULL * 1024ULL * 1024ULL);
  make_sparse_disk(extra_disk, 4ULL * 1024ULL * 1024ULL);
  ::setenv("HFS_ALLOW_FILE_DEVICE", "1", 1);

  ma::FullServerConfig scfg;
  scfg.base.state_dir = tmp.path / "srv_state";
  scfg.base.disk_path = disk.string();
  scfg.base.cluster_id = "plt007-live-cluster";
  scfg.base.node_id = "node-1";
  scfg.base.listen_address = "127.0.0.1:0";
  scfg.base.start_bootstrap_endpoint = true;

  auto [srv, cerr] = ma::FullServerAssembly::create(scfg);
  check(srv != nullptr, "FullServerAssembly::create: " + cerr);
  if (!srv) { ::unsetenv("HFS_ALLOW_FILE_DEVICE"); return; }
  std::string serr;
  check(srv->start(serr), "FullServerAssembly::start: " + serr);
  const std::string ep = "127.0.0.1:" + std::to_string(srv->status().listen_port);

  // Wrong cluster_id policy -> mTLS auth failure -> exit_code 4!
  ctrl::MtlsControlAuthPolicy bad_pol{srv->tls_policy().cluster_id, true};
  bad_pol.expected_cluster_id[0] ^= 0xFFU;
  ctrl::MtlsControlService untrusted({scfg.base.state_dir, ep, std::nullopt, bad_pol, 3000});
  const auto rejected = untrusted.query_status();
  check(!rejected.ok && rejected.exit_code == 4 && rejected.via_mtls,
        "untrusted mTLS policy fails closed with exit_code 4");

  // Authenticated mTLS 1.3 control client using persisted PKI on disk!
  const ctrl::MtlsControlAuthPolicy good_pol{srv->tls_policy().cluster_id, true};
  ctrl::MtlsControlService svc({scfg.base.state_dir, ep, std::nullopt, good_pol, 5000});

  const auto st = svc.query_status();
  check(st.ok && st.via_mtls && st.fields.at("phase") == "pending" &&
            st.fields.at("status_text").find("HEALTH ") != std::string::npos,
        "live mTLS status returns PENDING + metrics::render_status");
  check(svc.explain("policy").ok, "live mTLS explain");
  check(svc.policy_get().fields.at("policy") == "raid5", "live mTLS policy.get == raid5");
  check(svc.policy_set("/", "raid5", "3+1", "REP2").ok, "live mTLS policy.set");

  const auto da_plan = svc.disk_add("node-1", extra_disk.string());
  check(da_plan.ok && da_plan.fields.at("plan_only") == "1", "live mTLS disk.add plan");
  check(svc.disk_add("node-1", extra_disk.string(), da_plan.fields.at("plan_hash")).fields.at("changed") == "1",
        "live mTLS disk.add apply");
  const auto dr_plan = svc.disk_replace("node-1/disk-0", extra_disk.string());
  check(dr_plan.ok && svc.disk_replace("node-1/disk-0", extra_disk.string(), dr_plan.fields.at("plan_hash")).ok,
        "live mTLS disk.replace plan+apply");

  const auto sc_plan = svc.scrub();
  check(sc_plan.ok && svc.scrub(sc_plan.fields.at("plan_hash")).ok, "live mTLS scrub plan+apply");
  check(svc.fsck(false).ok, "live mTLS fsck check");
  const auto fr_plan = svc.fsck(true);
  check(fr_plan.ok && svc.fsck(true, fr_plan.fields.at("plan_hash")).ok, "live mTLS fsck --repair plan+apply");

  const auto bk_plan = svc.backup_create((tmp.path / "bk").string(), 1, false);
  check(bk_plan.ok && svc.backup_create((tmp.path / "bk").string(), 1, false, {}, bk_plan.fields.at("plan_hash")).ok,
        "live mTLS backup.create plan+apply");
  check(svc.restore_verify((tmp.path / "bk").string()).ok, "live mTLS restore.verify");
  check(svc.restore_bootstrap((tmp.path / "bk").string(), 2, true).ok, "live mTLS restore.bootstrap");
  check(svc.force_new_cluster((tmp.path / "bk").string(), 2).ok, "live mTLS force-new-cluster");
  const auto rq_plan = svc.recover_quorum({disk.string()});
  check(rq_plan.ok && svc.recover_quorum({disk.string()}, rq_plan.fields.at("plan_hash")).ok,
        "live mTLS recover-quorum plan+apply");
  check(svc.upgrade("harnessfs_2.0.0_amd64.deb", "node-1").ok, "live mTLS upgrade");

  check(svc.security_rotate_ca().ok, "live mTLS security.rotate-ca");
  check(svc.security_revoke_issuer("old-ca-gen-0").ok, "live mTLS security.revoke-issuer");
  check(svc.security_rotate_handle_key().fields.at("new_key_epoch") == "2",
        "live mTLS security.rotate-handle-key");

  const auto vc1 = svc.version_commit("/cfg.yaml", "alpha: 1\n");
  const auto vc2 = svc.version_commit("/cfg.yaml", "alpha: 2\n");
  check(vc1.ok && vc2.ok && svc.version_list("/cfg.yaml").fields.at("count") == "2",
        "live mTLS version.commit + version.list");
  check(svc.version_tag("/cfg.yaml", "v1.0", vc1.fields.at("version_id")).ok, "live mTLS version.tag");
  check(svc.version_branch("/cfg.yaml", "rel", vc2.fields.at("version_id")).ok, "live mTLS version.branch");
  check(svc.version_diff("/cfg.yaml", vc1.fields.at("version_id"), vc2.fields.at("version_id")).ok,
        "live mTLS version.diff");
  check(svc.version_rollback("/cfg.yaml", vc1.fields.at("version_id")).ok, "live mTLS version.rollback");
  check(svc.version_policy("/cfg.yaml", "full_auto", 4, true).ok, "live mTLS version.policy");
  check(svc.version_prune("/cfg.yaml", 1).ok, "live mTLS version.prune");
  check(svc.version_fork("/cfg.yaml", "/cfg_fork.yaml").ok, "live mTLS version.fork");

  check(svc.snapshot_create("snap-1").ok, "live mTLS snapshot.create");
  check(svc.snapshot_list().fields.at("count") == "1", "live mTLS snapshot.list");
  check(svc.snapshot_delete("snap-1").ok, "live mTLS snapshot.delete");

  srv->stop();
  ::unsetenv("HFS_ALLOW_FILE_DEVICE");
}

}  // namespace

int main() {
  test_trusted_subprocess_anti_hijack();
  test_pending_quorum_init_and_legacy_v01_migration();
  test_live_mtls_control_rpc_roundtrips();
  if (g_failures != 0) {
    std::cerr << "control_plane_contract_test FAILED (" << g_failures << " failures)\n";
    return 1;
  }
  std::cout << "control_plane_contract_test: ALL PASSED\n";
  return 0;
}
