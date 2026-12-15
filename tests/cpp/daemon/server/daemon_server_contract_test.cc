#include "src/daemon/core/bootstrap_adapters.hpp"
#include "src/daemon/core/server_assembly.hpp"

#include "harnessfs/rpc/service/daemon.hpp"
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raft/core/raft_clock.hpp>
#include <harnessfs/raft/core/raft_rpc.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

namespace core = harnessfs::daemon::core;
namespace ports = harnessfs::platform::ports;
namespace rpc = harnessfs::rpc;
namespace format = harnessfs::format;

int g_failures = 0;

void check(bool cond, std::string_view msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << '\n';
    ++g_failures;
  }
}

struct TempDir {
  std::filesystem::path path;
  explicit TempDir(std::string_view prefix) {
    const auto pid = static_cast<unsigned long>(::getpid());
    static std::atomic<unsigned long> seq{0};
    path = std::filesystem::temp_directory_path() /
           (std::string(prefix) + "_" + std::to_string(pid) + "_" +
            std::to_string(++seq));
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
  }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

std::vector<std::uint8_t> make_hfs_frame(std::string_view magic,
                                         std::uint16_t major,
                                         std::uint16_t minor,
                                         const std::vector<std::uint8_t>& body) {
  std::vector<std::uint8_t> out(12U + body.size() + 4U, 0);
  std::memcpy(out.data(), magic.data(), 4);
  out[4] = static_cast<std::uint8_t>(major & 0xFFU);
  out[5] = static_cast<std::uint8_t>((major >> 8U) & 0xFFU);
  out[6] = static_cast<std::uint8_t>(minor & 0xFFU);
  out[7] = static_cast<std::uint8_t>((minor >> 8U) & 0xFFU);
  const std::uint32_t len = static_cast<std::uint32_t>(body.size());
  out[8] = static_cast<std::uint8_t>(len & 0xFFU);
  out[9] = static_cast<std::uint8_t>((len >> 8U) & 0xFFU);
  out[10] = static_cast<std::uint8_t>((len >> 16U) & 0xFFU);
  out[11] = static_cast<std::uint8_t>((len >> 24U) & 0xFFU);
  if (!body.empty()) {
    std::memcpy(out.data() + 12U, body.data(), body.size());
  }
  const std::uint32_t crc = harnessfs::platform::crypto::crc32c(
      std::span<const std::uint8_t>(out.data(), 12U + body.size()));
  const std::size_t coff = 12U + body.size();
  out[coff] = static_cast<std::uint8_t>(crc & 0xFFU);
  out[coff + 1] = static_cast<std::uint8_t>((crc >> 8U) & 0xFFU);
  out[coff + 2] = static_cast<std::uint8_t>((crc >> 16U) & 0xFFU);
  out[coff + 3] = static_cast<std::uint8_t>((crc >> 24U) & 0xFFU);
  return out;
}

void write_bytes(const std::filesystem::path& p,
                 const std::vector<std::uint8_t>& data) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
}

void test_daemon_server_gate_passkey() {
  constexpr rpc::frame::Identifier kTestOp{
      't', 'e', 's', 't', '-', 'o', 'p', '-', '0', '1', 0, 0, 0, 0, 0, 1};
  rpc::service::Dispatcher disp;
  check(disp.register_handler(kTestOp,
                              [](const rpc::frame::Frame& f, std::stop_token) {
                                return rpc::service::HandlerResult::success(
                                    f.payload);
                              }),
        "register_handler");
  rpc::service::Daemon daemon(std::move(disp));
  check(daemon.start(), "Daemon::start");

  rpc::service::LoopbackClient client(daemon);
  check(client.connect().operator bool(), "LoopbackClient::connect");

  rpc::frame::Frame req;
  req.header.cluster_epoch = 1;
  req.header.operation_id = kTestOp;
  req.header.deadline_unix_nanos = std::numeric_limits<std::uint64_t>::max();
  req.header.session_id.fill(0x11);
  req.header.write_epoch = 2;
  req.header.object_generation = 3;
  req.payload = {'p', 'a', 's', 's', 'k', 'e', 'y'};
  const auto res = client.call(req);
  check(res.operator bool() && res.response->payload == req.payload,
        "Daemon dispatch through ServerGate passkey succeeds");

  const auto bad_wire = daemon.exchange({0x00, 0x01, 0x02});
  check(!bad_wire &&
            bad_wire.error.code == rpc::service::ServiceErrc::malformed_frame,
        "Daemon rejects malformed frame before ServerGate");

  daemon.shutdown(rpc::service::ShutdownMode::orderly);
  check(daemon.state() == rpc::service::LifecycleState::stopped,
        "Daemon orderly shutdown");
}

void test_bootstrap_adapters() {
  core::BootstrapMetadataStateMachine sm;
  ports::Uuid cluster_id{};
  cluster_id[0] = 7;
  ports::Digest256 obj1{};
  obj1[0] = 9;
  ports::Digest256 root1{};
  root1[0] = 3;

  format::RaftCommandV2 cmd;
  cmd.opcode = 1;
  cmd.body = {1, 2, 3};
  auto ap = sm.apply_committed({{cluster_id, cluster_id, obj1, 1}, 1, 1, cmd});
  check(ap.has_value() && ap.value().applied_index == 1,
        "MetadataSM apply_committed");
  auto ap_dup =
      sm.apply_committed({{cluster_id, cluster_id, obj1, 1}, 1, 1, cmd});
  check(ap_dup.has_value() &&
            ap_dup.value().state_digest == ap.value().state_digest,
        "MetadataSM idempotent apply");

  check(!sm.register_locator_epoch(0).ok(),
        "MetadataSM rejects layout_epoch 0");
  check(sm.register_locator_epoch(42).ok() && sm.has_locator_epoch(42),
        "MetadataSM registers layout_epoch");

  sm.seed_inode({100, 1, 1, 4096, 0100644, 0, 0, root1});
  sm.seed_dentry(1, "hello.txt", 100);
  check(sm.lookup(1, "hello.txt").value() == 100, "MetadataSM lookup");
  check(sm.getattr(100).value().size_bytes == 4096, "MetadataSM getattr");

  format::ManifestBlockV2 mblk;
  mblk.kind = format::ManifestBlockKindV2::leaf;
  mblk.object_id = root1;
  mblk.logical_end = 4096;
  mblk.extents.push_back({obj1, 1, 0, 4096, obj1});
  sm.seed_manifest_block({root1, 1, mblk});
  check(sm.is_object_referenced(obj1, 1).value() == true,
        "MetadataSM object referenced");
  check(sm.list_live_extents(100).value().size() == 1,
        "MetadataSM list_live_extents");
  check(sm.check_tombstone_safe(obj1, 1, 10).value() == false,
        "MetadataSM tombstone blocked while referenced");
  sm.remove_object_reference(obj1, 1);
  check(sm.check_tombstone_safe(obj1, 1, 10).value() == true,
        "MetadataSM tombstone safe after dereference");

  core::BootstrapQuotaReserve quota;
  ports::Uuid dev{};
  dev[0] = 0xAA;
  check(quota.register_device({dev, 1000, 100, 90}).ok(),
        "Quota register_device");
  auto hold1 =
      quota.hold_reserve({dev, 850, ports::QuotaChargeClass::foreground, 0});
  check(hold1.has_value(), "Quota hold within 90% watermark");
  check(quota.commit_hold(hold1.value()).ok(), "Quota commit_hold");
  auto hold_over =
      quota.hold_reserve({dev, 60, ports::QuotaChargeClass::foreground, 0});
  check(!hold_over.has_value() &&
            hold_over.error().code == ports::PortErrc::repair_reserve_protected,
        "Quota foreground charge cannot breach 90% reserve");
  auto hold_repair =
      quota.hold_reserve({dev, 80, ports::QuotaChargeClass::urgent_repair, 0});
  check(hold_repair.has_value() && quota.release_hold(hold_repair.value()).ok(),
        "Quota urgent_repair allowed into reserve and released");
  check(quota.reclaim_committed({dev, 850, ports::QuotaChargeClass::foreground, 0})
            .ok(),
        "Quota reclaim_committed");
  auto h_exp =
      quota.hold_reserve({dev, 10, ports::QuotaChargeClass::foreground, 100});
  auto h_auto =
      quota.hold_reserve({dev, 10, ports::QuotaChargeClass::foreground, 0});
  check(h_exp.has_value() && h_exp.value() == 100 && h_auto.has_value() &&
            h_auto.value() > 100 && quota.release_hold(h_exp.value()).ok() &&
            quota.release_hold(h_auto.value()).ok(),
        "Quota explicit hold_id advances auto hold_id without conflict");
}

void test_device_probe_and_wal_recovery() {
  TempDir tmp("hfs_plt008_wal");
  const auto reg_disk = tmp.path / "disk.img";
  write_bytes(reg_disk, std::vector<std::uint8_t>(1024 * 1024, 0));

  struct stat st {};
  check(::stat(reg_disk.c_str(), &st) == 0, "stat disk.img");
  {
    core::FileDeviceProbeOps strict_ops(false);
    harnessfs::topology::device::FdProbeInfo info;
    const auto status = strict_ops.inspect_open_fd(-1, st, info);
    check(!status.ok() &&
              status.error ==
                  harnessfs::topology::device::DeviceOpenErrc::not_a_block_device,
          "FileDeviceProbeOps rejects regular file when disabled");
  }
  {
    core::FileDeviceProbeOps allow_ops(true);
    harnessfs::topology::device::FdProbeInfo info;
    const auto status = allow_ops.inspect_open_fd(-1, st, info);
    check(status.ok() && info.capacity_bytes == 1024 * 1024 &&
              info.stable_id.rfind("test-file:", 0) == 0,
          "FileDeviceProbeOps accepts regular file when enabled");
  }

  // Torn tail WAL recovery vs mid-log CRC corruption vs retired 0x01C0
  const auto rec1 = make_hfs_frame("HFSC", 2, 0, std::vector<std::uint8_t>(32, 1));
  const auto rec2 = make_hfs_frame("HFSC", 2, 0, std::vector<std::uint8_t>(32, 2));

  const auto sdir_torn = tmp.path / "torn";
  std::filesystem::create_directories(sdir_torn);
  write_bytes(sdir_torn / ".tmp-orphan", {1, 2, 3});
  auto torn_bytes = rec1;
  torn_bytes.insert(torn_bytes.end(), rec2.begin(), rec2.begin() + 10);
  write_bytes(sdir_torn / "raft.wal", torn_bytes);
  std::string err;
  check(core::validate_and_recover_state_dir(sdir_torn, err),
        "Torn EOF WAL tail recovers cleanly");
  check(!std::filesystem::exists(sdir_torn / ".tmp-orphan"),
        "Orphan .tmp-* swept on startup");
  check(std::filesystem::file_size(sdir_torn / "raft.wal") == rec1.size(),
        "Torn WAL truncated back to valid frame boundary");

  const auto sdir_corrupt = tmp.path / "corrupt";
  std::filesystem::create_directories(sdir_corrupt);
  auto bad_rec1 = rec1;
  bad_rec1[14] ^= 0xFFU;
  bad_rec1.insert(bad_rec1.end(), rec2.begin(), rec2.end());
  write_bytes(sdir_corrupt / "raft.wal", bad_rec1);
  check(!core::validate_and_recover_state_dir(sdir_corrupt, err),
        "Mid-log WAL corruption fails closed");

  const auto sdir_retired = tmp.path / "retired";
  std::filesystem::create_directories(sdir_retired);
  std::vector<std::uint8_t> hfsp_body(124, 0);
  hfsp_body[116] = 0xC0;
  hfsp_body[117] = 0x01;
  write_bytes(sdir_retired / "locator.wal",
              make_hfs_frame("HFSP", 2, 0, hfsp_body));
  check(!core::validate_and_recover_state_dir(sdir_retired, err),
        "Retired 0x01C0 HFSP bits fail closed");

  // HFGP v2.0 valid vs v2.1 / truncated v2.0 / <16B non-HF corrupt WAL fail closed
  const auto sdir_hfgp = tmp.path / "hfgp_ok";
  std::filesystem::create_directories(sdir_hfgp);
  write_bytes(sdir_hfgp / "raft.wal",
              make_hfs_frame("HFGP", 2, 0, std::vector<std::uint8_t>(192, 0)));
  check(core::validate_and_recover_state_dir(sdir_hfgp, err),
        "HFGP v2.0 (192B) passes validation");
  for (const auto& [name, bad] :
       std::vector<std::pair<std::string, std::vector<std::uint8_t>>>{
           {"hfgp_v21", make_hfs_frame("HFGP", 2, 1, std::vector<std::uint8_t>(376, 0))},
           {"hfgp_short", make_hfs_frame("HFGP", 2, 0, std::vector<std::uint8_t>(64, 0))},
           {"short_magic", {'C', 'O', 'R', 'R', 'U', 'P', 'T', '!'}},
       }) {
    const auto sd = tmp.path / name;
    std::filesystem::create_directories(sd);
    write_bytes(sd / "raft.wal", bad);
    check(!core::validate_and_recover_state_dir(sd, err),
          "Rejects invalid WAL: " + name);
  }

  // Symlink in state_dir is skipped (target untouched)
  const auto ext_target = tmp.path / "external_keep";
  write_bytes(ext_target, {9, 9});
  const auto sdir_sym = tmp.path / "sym_state";
  std::filesystem::create_directories(sdir_sym);
  std::filesystem::create_symlink(ext_target, sdir_sym / ".tmp-symlink");
  check(core::validate_and_recover_state_dir(sdir_sym, err) &&
            std::filesystem::exists(ext_target),
        "State dir recovery skips symlinks");

  // control.state parser (control.cc length-prefixed format + fail-closed checks)
  const auto ctrl_file = tmp.path / "control.state";
  auto write_str = [](const std::filesystem::path& p, std::string_view s) {
    std::ofstream c(p, std::ios::binary | std::ios::trunc);
    c.write(s.data(), static_cast<std::streamsize>(s.size()));
  };
  write_str(ctrl_file,
            "schema=1:1\ncluster_id=7:cl-unit\nnode_id=7:node-u1\nname=5:ab\ncd\n"
            "advertise=15:127.0.0.1:45555\ndevice_path=9:/dev/null\n"
            "device_capacity=8:16777216\ntopology_epoch=1:3\nmountpoint=0:\n");
  core::ParsedControlState parsed;
  check(core::parse_control_state_file(ctrl_file, parsed, err) &&
            parsed.cluster_id == "cl-unit" && parsed.node_id == "node-u1" &&
            parsed.advertise == "127.0.0.1:45555" &&
            parsed.device_path == "/dev/null" &&
            parsed.device_capacity == 16777216ULL && parsed.topology_epoch == 3,
        "parse_control_state_file length-prefixed");
  for (std::string_view bad_ctrl :
       {"cluster_id=cl-unit\n", "cluster_id=99:abc\n", "cluster_id=-1:a\n",
        "cluster_id=1:a\ncluster_id=1:b\n", "topology_epoch=3:abc\n"}) {
    write_str(ctrl_file, bad_ctrl);
    check(!core::parse_control_state_file(ctrl_file, parsed, err),
          "Rejects malformed control.state");
  }
}

void test_server_assembly_and_self_test() {
  check(core::default_memory_limit_bytes() > 0,
        "default_memory_limit_bytes() > 0");

  std::ostringstream out;
  std::ostringstream err;
  const int st_rc = core::run_self_test(out, err);
  check(st_rc == 0, "run_self_test exits 0: " + err.str());
  check(!out.str().empty() &&
            out.str().find("PASSED") != std::string::npos &&
            out.str().find("hfs.cli.v2") == std::string::npos,
        "run_self_test emits non-empty diagnostic output without JSON envelope");

  TempDir tmp("hfs_plt008_srv");
  const auto disk = tmp.path / "srv_disk.img";
  write_bytes(disk, std::vector<std::uint8_t>(1024 * 1024, 0));

  ::setenv("HFS_ALLOW_FILE_DEVICE", "1", 1);
  core::ServerConfig cfg;
  cfg.state_dir = tmp.path / "state";
  cfg.disk_path = disk.string();
  cfg.cluster_id = "unit-cl";
  cfg.node_id = "unit-n1";
  cfg.listen_address = "127.0.0.1:0";
  cfg.bootstrap_listen_address = "127.0.0.1:0";
  cfg.memory_limit_bytes = 64ULL * 1024ULL * 1024ULL;
  cfg.reactor_cores = 1;
  cfg.start_bootstrap_endpoint = false;

  auto [srv_no_boot, cerr1] = core::ServerAssembly::create(cfg);
  check(srv_no_boot != nullptr,
        "ServerAssembly::create without bootstrap: " + cerr1);
  if (srv_no_boot) {
    std::string serr;
    check(srv_no_boot->start(serr), "ServerAssembly::start: " + serr);
    const auto st1 = srv_no_boot->status();
    check(st1.started && st1.mtls_port != 0 && st1.bootstrap_port == 0,
          "ServerAssembly binds mTLS and omits bootstrap when flag false");
    srv_no_boot->stop();
    srv_no_boot.reset();
    {
      std::ofstream cf(cfg.state_dir / "control.state", std::ios::binary);
      const std::string ds = disk.string();
      cf << "cluster_id=7:unit-cl\nnode_id=7:unit-n1\nadvertise=11:127.0.0.1:0\n"
         << "device_path=" << ds.size() << ":" << ds << "\n";
    }
    auto cfg_cs = cfg;
    cfg_cs.cluster_id.clear(); cfg_cs.node_id.clear(); cfg_cs.disk_path.clear();
    auto [srv_cs, cerr_cs] = core::ServerAssembly::create(cfg_cs);
    check(srv_cs != nullptr, "ServerAssembly::create from control.state: " + cerr_cs);
  }

  // Negative reactor_cores = 0 and out-of-range port > 65535
  cfg.reactor_cores = 0;
  auto [srv_bad_cores, cerr2] = core::ServerAssembly::create(cfg);
  check(srv_bad_cores == nullptr, "ServerAssembly rejects reactor_cores == 0");
  cfg.reactor_cores = 1;
  cfg.listen_address = "127.0.0.1:70000";
  auto [srv_bad_port, cerr_port] = core::ServerAssembly::create(cfg);
  check(srv_bad_port == nullptr, "ServerAssembly rejects port > 65535");
  cfg.listen_address = "127.0.0.1:0";

  // Legacy HFS1HOSTSNAP0001 disk rejected
  const auto legacy_disk = tmp.path / "legacy.img";
  std::vector<std::uint8_t> legacy_bytes(2 * 1024 * 1024, 0);
  const char magic[] = "HFS1HOSTSNAP0001";
  std::memcpy(legacy_bytes.data(), magic, 16);
  write_bytes(legacy_disk, legacy_bytes);
  cfg.reactor_cores = 1;
  cfg.disk_path = legacy_disk.string();
  cfg.state_dir = tmp.path / "state_leg";
  auto [srv_leg, cerr3] = core::ServerAssembly::create(cfg);
  check(srv_leg == nullptr,
        "ServerAssembly rejects legacy HFS1HOSTSNAP0001 disk");
  ::unsetenv("HFS_ALLOW_FILE_DEVICE");
}

std::pair<int, std::string> run_subprocess(const std::vector<std::string>& args) {
  int p[2]{};
  if (::pipe(p) != 0) return {-1, {}};
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::close(p[0]);
    ::dup2(p[1], STDOUT_FILENO);
    ::dup2(p[1], STDERR_FILENO);
    ::close(p[1]);
    std::vector<char*> argv;
    for (const auto& s : args) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    _exit(127);
  }
  ::close(p[1]);
  std::string out;
  char buf[512];
  ssize_t n = 0;
  while ((n = ::read(p[0], buf, sizeof(buf))) > 0) {
    out.append(buf, static_cast<std::size_t>(n));
  }
  ::close(p[0]);
  int status = 0;
  ::waitpid(pid, &status, 0);
  const int rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return {rc, std::move(out)};
}

void test_hfsd_binary_contracts() {
  const char* hfsd = std::getenv("HFS_HFSD");
  if (hfsd == nullptr || *hfsd == '\0') return;
  const auto [h_rc, h_out] = run_subprocess({hfsd, "--help"});
  check(h_rc == 0 && h_out.find("--server") != std::string::npos && h_out.find("--mount") != std::string::npos, "hfsd --help");
  const auto [v_rc, v_out] = run_subprocess({hfsd, "--version"});
  check(v_rc == 0 && v_out.find("hfsd") != std::string::npos, "hfsd --version");
  const auto [st_rc, st_out] = run_subprocess({hfsd, "--self-test"});
  check(st_rc == 0 && st_out.find("PASSED") != std::string::npos, "hfsd --self-test");
  check(run_subprocess({hfsd, "--definitely-invalid-flag"}).first == 2, "hfsd unknown flag exits 2");
  check(run_subprocess({hfsd, "--server", "--memory-limit-bytes", "0"}).first == 2, "hfsd --memory-limit-bytes 0 exits 2");
  check(run_subprocess({hfsd, "--server", "--reactor-cores", "0"}).first == 2, "hfsd --reactor-cores 0 exits 2");
  check(run_subprocess({hfsd, "--mount", "/tmp", "--allowed-uid-range", "invalid-range"}).first == 2, "hfsd bad uid range exits 2");
}

}  // namespace

int main() {
  test_daemon_server_gate_passkey();
  test_bootstrap_adapters();
  test_device_probe_and_wal_recovery();
  test_server_assembly_and_self_test();
  test_hfsd_binary_contracts();
  if (g_failures != 0) {
    std::cerr << "daemon_server_contract_test FAILED (" << g_failures
              << " failures)\n";
    return 1;
  }
  std::cout << "daemon_server_contract_test: ALL PASSED\n";
  return 0;
}
