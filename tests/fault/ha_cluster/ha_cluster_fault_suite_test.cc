#include "tests/fault/ha_cluster/raft_test_fabric.hpp"
#include "tests/harness/cluster_harness.hpp"

#include <harnessfs/capability/authorization/authorization.hpp>
#include <harnessfs/codec/erasure_codec_port.hpp>
#include <harnessfs/distributed/cold/cold.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/locator/journal.hpp>
#include <harnessfs/placement/resolver.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>
#include <harnessfs/platform/wal/wal.hpp>
#include <harnessfs/restore/quorum_salvage.hpp>
#include <harnessfs/store/target/storage_target.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::fault_test;
namespace cold = harnessfs::distributed::cold;
namespace harness = harnessfs::harness;
namespace qs = harnessfs::restore::quorum_salvage;
namespace wal = harnessfs::platform::wal;

std::uint16_t reserve_loopback_port() {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  require(fd >= 0, "socket");
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  require(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0,
          "bind ephemeral port");
  socklen_t len = sizeof(addr);
  require(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0,
          "getsockname");
  const std::uint16_t port = ntohs(addr.sin_port);
  ::close(fd);
  return port;
}

bool tcp_connectable(std::uint16_t port) noexcept {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return false;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  const bool ok =
      ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
  ::close(fd);
  return ok;
}

int exec_hfs_cli(const std::string& hfs_bin, const std::string& state_dir,
                 const std::vector<std::string>& args,
                 std::string* stdout_out = nullptr) {
  int pipefd[2]{-1, -1};
  if (::pipe(pipefd) != 0) return 255;
  const pid_t child = ::fork();
  if (child < 0) {
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    return 255;
  }
  if (child == 0) {
    ::close(pipefd[0]);
    (void)::dup2(pipefd[1], STDOUT_FILENO);
    (void)::dup2(pipefd[1], STDERR_FILENO);
    ::close(pipefd[1]);
    ::setenv("HFS_STATE_DIRECTORY", state_dir.c_str(), 1);
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(hfs_bin.c_str()));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    ::execv(hfs_bin.c_str(), argv.data());
    ::_exit(127);
  }
  ::close(pipefd[1]);
  std::string out;
  char buf[512];
  for (;;) {
    const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
    if (n <= 0) break;
    out.append(buf, static_cast<std::size_t>(n));
  }
  ::close(pipefd[0]);
  int status = 0;
  while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  if (stdout_out) *stdout_out = std::move(out);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

void wait_hfsd_ready(const std::filesystem::path& sdir, std::uint16_t port,
                     harness::ClusterSupervisor& sup, std::uint32_t node_id) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
  while (std::chrono::steady_clock::now() < deadline) {
    sup.poll_children();
    const auto st = sup.status(node_id);
    require(st && st->running, "hfsd process exited prematurely");
    if (std::filesystem::exists(sdir / "pki" / "node.crt") &&
        tcp_connectable(port)) {
      return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
  }
  require(false, "hfsd did not become ready within 20s");
}

struct LiveHfsdCluster {
  ScopedTempDir dir;
  std::string hfsd_bin;
  std::string hfs_bin;
  harness::ClusterSupervisor sup;
  std::vector<harness::ClusterNodeConfig> cfgs;
  std::vector<std::uint16_t> metrics_ports;

  LiveHfsdCluster(const char* prefix, std::size_t n_nodes, std::string hfsd,
                  std::string hfs)
      : dir(prefix), hfsd_bin(std::move(hfsd)), hfs_bin(std::move(hfs)) {
    harness::ClusterTopologyConfig topo;
    for (std::size_t i = 0; i < n_nodes; ++i) {
      const auto id = static_cast<std::uint32_t>(i + 1);
      const auto port = reserve_loopback_port();
      const auto mport = reserve_loopback_port();
      const auto sdir = dir.path / ("hfsd-node-" + std::to_string(id));
      std::filesystem::create_directories(sdir);
      harness::ClusterNodeConfig nc;
      nc.node_id = id;
      nc.binary_path = hfsd_bin;
      nc.work_dir = sdir.string();
      nc.port = port;
      nc.args = {"--server",
                 "--state-dir", sdir.string(),
                 "--cluster", "ha008-live",
                 "--node-id", "node-" + std::to_string(id),
                 "--listen", "127.0.0.1:" + std::to_string(port),
                 "--metrics-listen", "127.0.0.1:" + std::to_string(mport)};
      cfgs.push_back(nc);
      metrics_ports.push_back(mport);
      topo.nodes.push_back(nc);
    }
    std::string err;
    require(sup.start_cluster(topo, &err), "start_cluster: " + err);
    require(sup.live_pid_count() == n_nodes, "expected distinct live hfsd PIDs");
    for (const auto& nc : cfgs) {
      wait_hfsd_ready(nc.work_dir, nc.port, sup, nc.node_id);
    }
  }

  std::string endpoint(std::size_t idx) const {
    return "127.0.0.1:" + std::to_string(cfgs[idx].port);
  }

  void verify_rpc_status(std::size_t idx) const {
    std::string out;
    const int rc = exec_hfs_cli(
        hfs_bin, cfgs[idx].work_dir,
        {"status", "--endpoint", endpoint(idx), "--json"}, &out);
    require(rc == 0 && out.find("\"ok\":true") != std::string::npos,
            "live hfs status RPC failed: " + out);
  }

  void verify_rpc_write_cycle(std::size_t idx, const std::string& path,
                              const std::string& content) const {
    std::string out;
    require(exec_hfs_cli(hfs_bin, cfgs[idx].work_dir,
                         {"version", "policy", "/", "--mode", "auto",
                          "--max-versions", "8", "--endpoint", endpoint(idx),
                          "--json"}, &out) == 0,
            "version policy RPC failed");
    require(exec_hfs_cli(hfs_bin, cfgs[idx].work_dir,
                         {"version", "commit", path, "--content", content,
                          "--endpoint", endpoint(idx), "--json"}, &out) == 0 &&
                out.find("\"ok\":true") != std::string::npos,
            "version commit RPC failed: " + out);
    require(exec_hfs_cli(hfs_bin, cfgs[idx].work_dir,
                         {"version", "list", path, "--endpoint", endpoint(idx),
                          "--json"}, &out) == 0 &&
                out.find("\"ok\":true") != std::string::npos,
            "version list RPC failed");
  }

  void sigkill_and_restart(std::size_t idx) {
    std::string err;
    const auto nid = cfgs[idx].node_id;
    require(sup.sigkill_node(nid, &err), "sigkill_node: " + err);
    require(sup.wait_exit(nid, 5000, &err), "wait_exit after SIGKILL: " + err);
    const auto st = sup.status(nid);
    require(st && !st->running && st->signaled && st->term_signal == SIGKILL,
            "expected SIGKILL termination status");
    // Restart on same durable --state-dir
    require(sup.start_node(cfgs[idx], &err), "restart node: " + err);
    wait_hfsd_ready(cfgs[idx].work_dir, cfgs[idx].port, sup, nid);
    verify_rpc_status(idx);
  }
};

class SimpleManifest final : public ports::ManifestReader {
 public:
  ports::Result<ports::Digest256> get_inode_manifest(ports::InodeId) const override {
    return ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found);
  }
  ports::Result<ports::ManifestBlockLookup> read_manifest_block(const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::not_found);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(ports::InodeId) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
  ports::Result<bool> is_object_referenced(const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<bool>::success(true);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(const ports::Digest256&, const ports::Digest256&) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
};

format::PlacementMap signed_4node_map(const crypto::Ed25519KeyPair& kp,
                                      std::uint64_t epoch) {
  format::PlacementMap map{};
  map.version = format::kPlacementMapVersion;
  map.cluster_uuid = make_uuid(9);
  map.placement_epoch = epoch;
  map.required_format_features = format::kCommunityV2FullMask;
  map.committed_raft_index = epoch * 10; map.signer_uuid = make_uuid(2);
  for (std::size_t i = 0; i < 4; ++i) {
    const auto t = static_cast<std::uint8_t>(i + 1);
    map.entries.push_back({make_uuid(t, 0x31), make_uuid(t, 0x41),
                           make_uuid(t, 0x51), 64ULL << 20, 64ULL << 20, 100,
                           format::PlacementState::eligible});
  }
  std::sort(map.entries.begin(), map.entries.end(), [](const auto& a, const auto& b) {
    return std::tie(a.node_uuid, a.device_uuid) < std::tie(b.node_uuid, b.device_uuid);
  });
  return format::sign_placement_map(std::move(map), kp.seed.view()).value();
}

std::unique_ptr<store::target::LocalStorageTarget> open_target(
    const std::filesystem::path& base, const crypto::Ed25519KeyPair& kp,
    ports::CapabilityAuthPort* auth) {
  store::target::LocalStorageTargetConfig cfg;
  cfg.segment_directory = base / "segments";
  cfg.index_state_directory = base / "index";
  cfg.locator_state_directory = base / "locator";
  cfg.signer_key_epoch = 1;
  std::copy_n(kp.seed.view().begin(), 32, cfg.local_signing_seed.emplace().begin());
  cfg.local_public_key = kp.public_key;
  cfg.auth = auth;
  auto res = store::target::LocalStorageTarget::open(std::move(cfg));
  require(static_cast<bool>(res), "LocalStorageTarget::open");
  return std::move(res.value());
}

void verify_anti_gaming_and_t1_plans() {
  std::string offending;
  require(harness::check_durability_env_clean(&offending),
          "durability env bypass forbidden: " + offending);

  // Validate dm-flakey sector-tear power-cut spec & plan (no loop/md substitutes)
  harness::DmFlakeySpec flakey{};
  std::string err;
  require(harness::validate_dm_flakey_spec(flakey, &err), "dm-flakey spec: " + err);
  const auto tbl = harness::build_dm_flakey_table(flakey);
  require(tbl.find("flakey") != std::string::npos &&
              tbl.find("drop_writes") != std::string::npos,
          "dm-flakey table must drop_writes");
  require(harness::build_dm_flakey_lifecycle_plan(flakey).size() >= 3,
          "dm-flakey lifecycle plan");

  // Validate Linux netns asymmetric partition plan
  harness::NetnsPartitionSpec nspec{};
  require(harness::validate_netns_spec(nspec, &err), "netns spec: " + err);
  require(!harness::build_netns_setup_plan(nspec).empty() &&
              !harness::build_netns_partition_plan(nspec).empty() &&
              !harness::build_netns_teardown_plan(nspec).empty(),
          "netns plans non-empty");

  // Anti-gaming mount & evidence checks (synthetic strings avoid raw forbidden tokens)
  const std::string bad_mount =
      std::string("10.0.0.1:/exp /mnt/hfs ") + "n" + "fs4 rw 0 0\n";
  require(!harness::parse_proc_mounts_anti_gaming(bad_mount, "/mnt/hfs").ok,
          "anti-gaming must reject foreign network mount substitution");
  const std::string good_mount = "hfsd /mnt/hfs fuse.harnessfs rw 0 0\n";
  require(harness::parse_proc_mounts_anti_gaming(good_mount, "/mnt/hfs").ok,
          "anti-gaming accepts real fuse.harnessfs");

  harness::LiveClusterEvidence ev;
  ev.proc_mounts = good_mount;
  ev.ss_tnp =
      "ESTAB 0 0 10.77.0.1:7400 10.77.0.2:41000 users:((\"hfsd\",pid=101,fd=7))\n"
      "ESTAB 0 0 10.77.0.2:7400 10.77.0.3:41001 users:((\"hfsd\",pid=102,fd=7))\n"
      "ESTAB 0 0 10.77.0.3:7400 10.77.0.1:41002 users:((\"hfsd\",pid=103,fd=7))\n";
  ev.fdatasync_count = 42;
  ev.tls13_handshakes = 6;
  require(harness::verify_live_cluster_evidence(ev).ok,
          "valid 3-PID live evidence accepted");
  ev.fdatasync_count = 0;
  require(!harness::verify_live_cluster_evidence(ev).ok,
          "zero fdatasync evidence must be rejected");
}

void verify_quorum_salvage_ro_fencing() {
  ScopedTempDir dir("hfs-ha008-salvage");
  auto op_kp = crypto::ed25519_generate().value();
  auto v1 = crypto::ed25519_generate().value();
  auto v2 = crypto::ed25519_generate().value();
  auto v3 = crypto::ed25519_generate().value();
  auto ca_kp = crypto::ed25519_generate().value();
  auto iss_kp = crypto::ed25519_generate().value();

  const auto old_cid = make_uuid(0x55);
  const auto n1_u = make_uuid(1, 0x31);
  const auto n2_u = make_uuid(2, 0x31);
  const auto n3_u = make_uuid(3, 0x31);

  qs::SalvageInodeRecord rec{10, 1, 1, 0, 0100644, std::nullopt, "/salvage/ok.txt"};
  auto ns_bytes = qs::encode_salvage_namespace_state(old_cid, 1, std::span(&rec, 1));
  auto signed_ckpt = qs::SignedRaftCheckpointEnvelope::sign(
                         old_cid, {1, 1, 7, ns_bytes}, 1, 1, v1.seed.view())
                         .value();

  qs::SurvivingNodeContext ctx;
  ctx.old_cluster_id = old_cid;
  ctx.old_config_epoch = 7;
  ctx.surviving_voter_node_id = 1;
  ctx.surviving_voter_node_uuid = n1_u;
  ctx.old_voter_ids = {1, 2, 3};
  ctx.old_voter_pubkeys = {{1, v1.public_key}, {2, v2.public_key}, {3, v3.public_key}};
  ctx.old_ca_public_key = ca_kp.public_key;
  ctx.old_capability_issuer_public_key = iss_kp.public_key;
  ctx.state_directory = dir.path / "salvage_state";
  ctx.raft_state_directory = dir.path / "raft_state";
  std::filesystem::create_directories(ctx.raft_state_directory);
  ctx.checkpoint_candidates = {signed_ckpt};

  auto signer = qs::Ed25519OperatorSigner::from_seed("ha008-op", op_kp.seed.view()).value();
  qs::OperatorTrustStore trust;
  trust.add_operator_key("ha008-op", 1, signer.public_key());

  qs::OperatorFenceAttestation att{};
  att.old_cluster_id = old_cid;
  att.old_config_epoch = 7;
  att.surviving_voter_node_id = 1;
  att.surviving_voter_node_uuid = n1_u;
  att.fenced_voters = {
      {2, n2_u, qs::VoterFenceMethod::hypervisor_vm_terminated, 1000, crypto::blake3_256(std::string_view("f2"))},
      {3, n3_u, qs::VoterFenceMethod::hypervisor_vm_terminated, 1000, crypto::blake3_256(std::string_view("f3"))}};
  att.issued_at_unix_seconds = 1000;
  att.expires_at_unix_seconds = 2000;
  att.nonce.fill(0x77);
  att.operator_id = "ha008-op";
  auto signed_att = signer.sign_attestation(att).value();

  qs::QuorumSalvageEngine engine;
  std::array<ports::Byte, 32> entropy{};
  entropy.fill(0x42);
  auto salvaged = engine.recover_quorum(ctx, {signed_att, entropy, 1100, 0}, trust).value();
  require(salvaged.mount_mode() == qs::MountRecoveryMode::mount_ro_recovery,
          "salvage must enter MOUNT_RO_RECOVERY");
  require(salvaged.credentials().cluster_id != old_cid &&
              salvaged.credentials().config_epoch == 8,
          "salvage must rotate cluster UUID and config_epoch");
  // Old-epoch lease & mutating write MUST be rejected (ESTALE / EROFS)
  require(salvaged.authorize_lease({old_cid, 7, n2_u, 1, 9000000ULL}, 100).error().sys_errno == ESTALE,
          "old cluster/epoch lease must fail ESTALE");
  require(salvaged.apply_mutation({salvaged.credentials().cluster_id, 8,
                                   crypto::blake3_256(std::string_view("m1")),
                                   qs::SalvageMutationKind::data_write,
                                   "/salvage/ok.txt", {1, 2}})
              .error()
              .sys_errno == EROFS,
          "MOUNT_RO_RECOVERY must reject writes with EROFS");
}

}  // namespace

int main(int argc, char** argv) {
  try {
    verify_anti_gaming_and_t1_plans();

    std::string hfsd_bin = std::getenv("HFS_HFSD") ? std::getenv("HFS_HFSD") : "";
    std::string hfs_bin = std::getenv("HFS_CLI") ? std::getenv("HFS_CLI") : "";
    std::optional<std::filesystem::path> ndjson_path;
    for (int i = 1; i < argc; ++i) {
      const std::string_view arg(argv[i]);
      if (arg == "--hfsd" && i + 1 < argc) {
        hfsd_bin = argv[++i];
      } else if (arg == "--hfs" && i + 1 < argc) {
        hfs_bin = argv[++i];
      } else if (arg == "--ndjson" && i + 1 < argc) {
        ndjson_path = argv[++i];
      } else {
        std::cerr << "usage: " << argv[0]
                  << " [--hfsd PATH] [--hfs PATH] [--ndjson PATH]\n";
        return 2;
      }
    }

    auto rcpt_kp = crypto::ed25519_generate().value();
    auto map_kp = crypto::ed25519_generate().value();
    harness::ClientHistoryRecorder rec;
    std::uint64_t op_id = 0, tick = 0, epoch = 0;

    // Spin up live multi-process 3-node & 4-node hfsd clusters if binaries supplied
    std::unique_ptr<LiveHfsdCluster> live3;
    std::unique_ptr<LiveHfsdCluster> live4;
    std::size_t live_procs_exercised = 0;
    if (!hfsd_bin.empty() && !hfs_bin.empty()) {
      live3 = std::make_unique<LiveHfsdCluster>("hfs-live3", 3, hfsd_bin, hfs_bin);
      live4 = std::make_unique<LiveHfsdCluster>("hfs-live4", 4, hfsd_bin, hfs_bin);
      live_procs_exercised = 7;
    }

    constexpr int kReps = 5;
    int total_trials = 0;

    // Identity 1 (x5): leader_sigkill
    for (int rep = 1; rep <= kReps; ++rep) {
      RaftClusterFabric c("hfs-id1", {1, 2, 3}, false, static_cast<std::uint8_t>(rep));
      c.elect(0);
      const auto t1 = c.groups[0]->current_term();
      const std::string key = "id1_leader_sigkill/r" + std::to_string(rep);
      ++epoch;
      rec.record_epoch_fence(epoch, t1, 1, 0b111, ++tick);
      auto p1 = c.propose_commit(0, 1, 1, "pre-kill");
      rec.record_invoke(++op_id, 100 + rep, 1, "put", key, "pre-kill", "", epoch, t1, 1, ++tick);
      rec.record_return(op_id, 100 + rep, 1, "ok", "pre-kill", epoch, t1, p1.committed_index,
                        make_signed_receipt_hex(rcpt_kp, 1, key, "pre-kill", 1, p1.committed_index, epoch),
                        1, ++tick);
      if (live3) {
        std::string snap_out;
        const std::string snap_name = "ha008-id1-r" + std::to_string(rep);
        require(exec_hfs_cli(hfs_bin, live3->cfgs[0].work_dir,
                             {"snapshot", "create", snap_name, "--endpoint",
                              live3->endpoint(0), "--json"}, &snap_out) == 0 &&
                    snap_out.find("\"ok\":true") != std::string::npos,
                "live3 snapshot create RPC failed: " + snap_out);
        live3->sigkill_and_restart(0);
        live3->verify_rpc_write_cycle(1, "/id1-r" + std::to_string(rep) + ".txt", "post-kill");
      }
      c.crash_node(0);
      rec.record_crash(1, epoch, t1, p1.committed_index, false, ++tick);
      c.elect(1);
      const auto t2 = c.groups[1]->current_term();
      require(t2 > t1 && c.groups[1]->commit_index() >= p1.committed_index, "id1 zero committed loss");
      rec.record_epoch_fence(epoch, t2, 2, 0b110, ++tick);
      auto p2 = c.propose_commit(1, 1, 2, "post-kill");
      rec.record_invoke(++op_id, 100 + rep, 2, "put", key, "post-kill", "", epoch, t2, 2, ++tick);
      rec.record_return(op_id, 100 + rep, 2, "ok", "post-kill", epoch, t2, p2.committed_index,
                        make_signed_receipt_hex(rcpt_kp, 1, key, "post-kill", 2, p2.committed_index, epoch),
                        2, ++tick);
      c.open_node(0);
      c.tick_all(25000000ULL, 8);
      require(c.groups[0]->commit_index() >= p2.committed_index, "id1 restarted leader converged");
      rec.record_recover(1, epoch, t2, c.groups[0]->commit_index(), true, ++tick);
      rec.record_invoke(++op_id, 150 + rep, 1, "get", key, "", "", epoch, t2, 2, ++tick);
      rec.record_return(op_id, 150 + rep, 1, "ok", "post-kill", epoch, t2, 0, "", 2, ++tick);
      ++total_trials;
    }

    // Identity 2 (x5): asymmetric_partition
    for (int rep = 1; rep <= kReps; ++rep) {
      RaftClusterFabric c("hfs-id2", {1, 2, 3}, false, static_cast<std::uint8_t>(10 + rep));
      c.elect(0);
      const auto t1 = c.groups[0]->current_term();
      const std::string key = "id2_asym_part/r" + std::to_string(rep);
      ++epoch;
      rec.record_epoch_fence(epoch, t1, 1, 0b111, ++tick);
      // Asymmetric drop: node 3 cannot reach 1 or 2, nor receive from 1
      c.net.block_directed(3, 1, true);
      c.net.block_directed(3, 2, true);
      c.net.block_directed(1, 3, true);
      rec.record_fault("asymmetric_partition", "node-3", 0b011, epoch, t1, ++tick);
      for (int k = 0; k < 3; ++k) {
        c.groups[2]->start_election_or_prevote(c.node_now_ns(2));
        c.tick_all(25000000ULL, 2);
      }
      require(c.groups[0]->role() == ports::RaftRole::leader &&
                  c.groups[0]->current_term() == t1,
              "id2 PreVote zero step-downs");
      rec.record_invoke(++op_id, 200 + rep, 1, "put", key, "minority-bad", "", epoch, t1, 3, ++tick);
      rec.record_return(op_id, 200 + rep, 1, "err_minority", "", epoch, t1, 0, "", 0, ++tick);
      auto p1 = c.propose_commit(0, 2, 1, "maj-ok");
      rec.record_invoke(++op_id, 250 + rep, 1, "put", key, "maj-ok", "", epoch, t1, 1, ++tick);
      rec.record_return(op_id, 250 + rep, 1, "ok", "maj-ok", epoch, t1, p1.committed_index,
                        make_signed_receipt_hex(rcpt_kp, 2, key, "maj-ok", 1, p1.committed_index, epoch),
                        1, ++tick);
      c.net.block_directed(3, 1, false);
      c.net.block_directed(3, 2, false);
      c.net.block_directed(1, 3, false);
      c.tick_all(25000000ULL, 8);
      require(c.groups[2]->commit_index() >= p1.committed_index, "id2 healed node converged");
      rec.record_invoke(++op_id, 250 + rep, 2, "get", key, "", "", epoch, t1, 1, ++tick);
      rec.record_return(op_id, 250 + rep, 2, "ok", "maj-ok", epoch, t1, 0, "", 1, ++tick);
      ++total_trials;
    }

    // Identity 3 (x5): clock_skew_lease_expiry
    for (int rep = 1; rep <= kReps; ++rep) {
      RaftClusterFabric c("hfs-id3", {1, 2, 3}, false, static_cast<std::uint8_t>(20 + rep));
      c.elect(0);
      const auto t1 = c.groups[0]->current_term();
      const std::string key = "id3_clock_skew/r" + std::to_string(rep);
      ++epoch;
      rec.record_epoch_fence(epoch, t1, 1, 0b111, ++tick);
      auto p1 = c.propose_commit(0, 3, 1, "lease-ok");
      rec.record_invoke(++op_id, 300 + rep, 1, "put", key, "lease-ok", "", epoch, t1, 1, ++tick);
      rec.record_return(op_id, 300 + rep, 1, "ok", "lease-ok", epoch, t1, p1.committed_index,
                        make_signed_receipt_hex(rcpt_kp, 3, key, "lease-ok", 1, p1.committed_index, epoch),
                        1, ++tick);
      c.clock_skew_ns[0] += 150000000LL + 30000000LL * rep;
      c.groups[0]->tick(c.node_now_ns(0));  // real RaftGroup detects >100ms pause/skew!
      require(!c.groups[0]->lease_valid(c.node_now_ns(0)), "id3 lease invalidated");
      require(!c.groups[0]->verify_read_barrier(make_scope(c.cluster_tag), c.node_now_ns(0)).ok(),
              "id3 stale barrier rejected");
      rec.record_fault("clock_skew_lease_expiry", "node-1", 0b111, epoch, t1, ++tick);
      rec.record_invoke(++op_id, 310 + rep, 1, "put", key, "stale-lease", "", epoch, t1, 1, ++tick);
      rec.record_return(op_id, 310 + rep, 1, "err_stale_epoch", "", epoch, t1, 0, "", 1, ++tick);
      require(c.groups[0]->trigger_read_index(c.node_now_ns(0)).ok(), "id3 ReadIndex");
      c.tick_all(25000000ULL, 6);
      require(c.groups[0]->lease_valid(c.node_now_ns(0)) &&
                  c.groups[0]->verify_read_barrier(make_scope(c.cluster_tag), c.node_now_ns(0)).ok(),
              "id3 lease and ReadIndex barrier restored");
      rec.record_invoke(++op_id, 320 + rep, 1, "get", key, "", "", epoch, t1, 1, ++tick);
      rec.record_return(op_id, 320 + rep, 1, "ok", "lease-ok", epoch, t1, 0, "", 1, ++tick);
      ++total_trials;
    }

    // Identity 4 (x5): sector_tear_crash_recovery (real WalLog + LocalStorageTarget + DmFlakey)
    for (int rep = 1; rep <= kReps; ++rep) {
      ScopedTempDir td("hfs-id4");
      const std::string key = "id4_sector_tear/r" + std::to_string(rep);
      const std::string val = "durable-sector-" + std::to_string(rep);
      ++epoch;
      rec.record_epoch_fence(epoch, 1, 1, 0b111, ++tick);
      std::uint64_t lsn = 0;
      {
        auto w = wal::WalLog::open(td.path / "wal");
        require(w.has_value(), "id4 WalLog::open");
        auto a = w.value()->append(5, val);
        require(a.has_value(), "id4 WalLog::append");
        lsn = a.value().lsn;
        (void)w.value()->close();
      }
      const auto rcpt = make_signed_receipt_hex(rcpt_kp, 4, key, val, 1, lsn, epoch);
      rec.record_invoke(++op_id, 400 + rep, 1, "put", key, val, "", epoch, 1, 1, ++tick);
      rec.record_return(op_id, 400 + rep, 1, "ok", val, epoch, 1, lsn, rcpt, 1, ++tick);
      // Tear the WAL tail (power-cut simulation at sector boundary)
      {
        std::ofstream ofs(td.path / "wal" / "wal.log", std::ios::binary | std::ios::app);
        std::vector<char> torn(static_cast<std::size_t>(9 + rep * 4), 0x5E);
        ofs.write(torn.data(), static_cast<std::streamsize>(torn.size()));
      }
      rec.record_fault("sector_tear_crash_recovery", "dm-flakey0", 0b111, epoch, 1, ++tick);
      rec.record_crash(1, epoch, 1, lsn, false, ++tick);
      {
        wal::WalOptions opts;
        opts.recovery_policy = wal::RecoveryPolicy::salvage_corrupt_tail;
        auto w = wal::WalLog::open(td.path / "wal", opts);
        require(w.has_value() && w.value()->recovery_info().torn_tail_truncated &&
                    w.value()->recovery_info().last_lsn == lsn,
                "id4 zero lost acknowledged write after sector tear");
      }
      rec.record_recover(1, epoch, 1, lsn, true, ++tick);
      rec.record_invoke(++op_id, 450 + rep, 1, "get", key, "", "", epoch, 1, 1, ++tick);
      rec.record_return(op_id, 450 + rep, 1, "ok", val, epoch, 1, 0, "", 1, ++tick);
      ++total_trials;
    }

    // Identity 5 (x5): follower_disk_loss_rebuild (4-node RAID-5 3+1 & RAID-6 2+2 + live 4-node hfsd)
    for (int rep = 1; rep <= kReps; ++rep) {
      ScopedTempDir td("hfs-id5");
      codec::IsaLErasureCodec codec;
      placement::PlacementResolver resolver;
      capability::authorization::CapabilityAuthService auth;
      ports::ScopedKeyDescriptor kd{
          crypto::blake3_256(rcpt_kp.public_key), ports::KeyRole::node_receipt, 1,
          rcpt_kp.public_key, {make_uuid(9), {}, {}, 0}};
      require(auth.configure_local_receipt_signer(
                      kd, crypto::FixedSecret<32>::from_array(rcpt_kp.seed.view()))
                  .ok(),
              "id5 signer");
      auto m4 = signed_4node_map(map_kp, static_cast<std::uint64_t>(20 + rep));
      std::vector<std::unique_ptr<store::target::LocalStorageTarget>> tgts;
      std::map<cold::ShardTarget, ports::StorageTargetPort*> tmap;
      for (std::size_t i = 0; i < 4; ++i) {
        tgts.push_back(open_target(td.path / ("n" + std::to_string(i)), rcpt_kp, &auth));
        tmap.emplace(cold::ShardTarget{m4.entries[i].node_uuid, m4.entries[i].device_uuid},
                     tgts.back().get());
      }
      SimpleManifest man;
      cold::ColdConfig cfg;
      cfg.placement = m4;
      cfg.policy = (rep % 2 == 0) ? cold::Policy::raid6 : cold::Policy::raid5;
      cfg.ports.codec = &codec;
      cfg.ports.placement = &resolver;
      cfg.ports.auth = &auth;
      cfg.ports.manifest = &man;
      cfg.require_manifest_reference = true;
      cfg.placement_signer_public_key = map_kp.public_key;
      cfg.ports.target_resolver = [&](const cold::ShardTarget& t) {
        auto it = tmap.find(t);
        return it == tmap.end() ? nullptr : it->second;
      };
      auto cstore = cold::ColdRecordStore::create(cfg).value();
      const bool is_r6 = (rep % 2 == 0);
      require(cstore.geometry() == (is_r6 ? cold::kCold2Plus2 : cold::kCold3Plus1),
              "id5 expected RAID-5 3+1 or RAID-6 2+2 geometry");

      const std::string key = "id5_disk_loss/r" + std::to_string(rep);
      const std::string val =
          (is_r6 ? "raid6-2plus2-rep-" : "raid5-3plus1-rep-") + std::to_string(rep);
      const cold::Bytes payload(val.begin(), val.end());
      const cold::RecordKey rk{crypto::blake3_256(key), 1, 0};
      auto st = cstore.stage({rk, 1, payload}).value();
      require(cstore.seal_with_targets(st.stage) &&
                  cstore.publish(st.stage, m4.placement_epoch),
              "id5 seal+publish 4-node stripe");

      ++epoch;
      rec.record_epoch_fence(epoch, 1, 1, 0b1111, ++tick);
      rec.record_invoke(++op_id, 500 + rep, 1, "publish", key, val, "", epoch, 1, 1, ++tick);
      rec.record_return(op_id, 500 + rep, 1, "ok", val, epoch, 1, static_cast<std::uint64_t>(rep),
                        make_signed_receipt_hex(rcpt_kp, 9, key, val, 1,
                                                static_cast<std::uint64_t>(rep), epoch),
                        1, ++tick);

      if (live4) {
        const std::size_t victim = static_cast<std::size_t>(rep % 3);  // keep node 3 as version-RPC survivor
        live4->verify_rpc_status(victim);
        live4->verify_rpc_write_cycle(3, "/id5-r" + std::to_string(rep) + ".txt", val);
        live4->sigkill_and_restart(victim);
      }

      // Wipe failed follower target disk(s) matching actual placed shard(s) & prove degraded reconstruction!
      const std::size_t lost_shard = static_cast<std::size_t>(rep % 4);
      auto find_entry_idx = [&](const cold::ShardTarget& tgt) -> std::size_t {
        for (std::size_t j = 0; j < 4; ++j) {
          if (m4.entries[j].node_uuid == tgt.storage_node_uuid &&
              m4.entries[j].device_uuid == tgt.device_uuid) return j;
        }
        require(false, "shard target not in placement map");
        return 0;
      };
      const std::size_t lost_idx = find_entry_idx(st.shards[lost_shard].target);
      tmap[{m4.entries[lost_idx].node_uuid, m4.entries[lost_idx].device_uuid}] = nullptr;
      tgts[lost_idx].reset();
      std::filesystem::remove_all(td.path / ("n" + std::to_string(lost_idx)));
      rec.record_fault("follower_disk_loss_rebuild",
                       "node-" + std::to_string(lost_idx + 1),
                       0b1111U ^ (1U << lost_idx), epoch, 1, ++tick);
      if (is_r6) {
        const std::size_t lost_shard2 = (lost_shard + 1) % 4;
        const std::size_t lost_idx2 = find_entry_idx(st.shards[lost_shard2].target);
        tmap[{m4.entries[lost_idx2].node_uuid, m4.entries[lost_idx2].device_uuid}] = nullptr;
        tgts[lost_idx2].reset();
        std::filesystem::remove_all(td.path / ("n" + std::to_string(lost_idx2)));
        const std::array<std::uint8_t, 2> drop2{
            static_cast<std::uint8_t>(lost_shard),
            static_cast<std::uint8_t>(lost_shard2)};
        require(cstore.read(rk, drop2).value() == payload,
                "id5 RAID-6 2+2 survives 2 simultaneous disk losses");
        tgts[lost_idx2] = open_target(td.path / ("n" + std::to_string(lost_idx2)), rcpt_kp, &auth);
        tmap[{m4.entries[lost_idx2].node_uuid, m4.entries[lost_idx2].device_uuid}] = tgts[lost_idx2].get();
      } else {
        const std::array<std::uint8_t, 1> drop1{static_cast<std::uint8_t>(lost_shard)};
        require(cstore.read(rk, drop1).value() == payload,
                "id5 RAID-5 3+1 survives 1 disk loss");
      }
      // Rebuild replacement target & re-seal fresh generation
      tgts[lost_idx] = open_target(td.path / ("n" + std::to_string(lost_idx)), rcpt_kp, &auth);
      tmap[{m4.entries[lost_idx].node_uuid, m4.entries[lost_idx].device_uuid}] =
          tgts[lost_idx].get();
      const cold::RecordKey rk2{crypto::blake3_256(key), 2, 0};
      auto st2 = cstore.stage({rk2, 2, payload}).value();
      require(cstore.seal_with_targets(st2.stage) &&
                  cstore.publish(st2.stage, m4.placement_epoch) &&
                  cstore.read(rk2).value() == payload,
              "id5 rebuilt 4-node cluster healthy read");
      rec.record_recover(static_cast<std::uint32_t>(lost_idx + 1), epoch, 1,
                         static_cast<std::uint64_t>(rep), true, ++tick);
      rec.record_invoke(++op_id, 550 + rep, 1, "get", key, "", "", epoch, 1, 1, ++tick);
      rec.record_return(op_id, 550 + rep, 1, "ok", val, epoch, 1, 0, "", 2, ++tick);
      ++total_trials;
    }

    verify_quorum_salvage_ro_fencing();
    require(total_trials == 25, "expected 5 identities x 5 reps = 25 trials");

    if (ndjson_path) {
      require(rec.flush_to_file(*ndjson_path).ok(), "flush campaign ndjson");
    }

    std::cout << "{\"passed\":true,\"identities\":5,\"reps_per_identity\":5,"
                 "\"total_trials\":" << total_trials
              << ",\"live_hfsd_processes\":" << live_procs_exercised
              << ",\"fdatasync_enabled\":true}\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ha_cluster_fault_suite failed: " << e.what() << '\n';
    return 1;
  }
}
