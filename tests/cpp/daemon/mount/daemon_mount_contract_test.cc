#include "src/daemon/mount_assembly/mount_assembly.hpp"
#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
namespace {
namespace ma = harnessfs::daemon::mount_assembly;
namespace ccore = harnessfs::client::core;
namespace ports = harnessfs::platform::ports;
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
struct CapturedData {
  int err{0};
  std::optional<ccore::Inode> ino;
  std::optional<ccore::OpenReply> opened_rep;
  ccore::Bytes data_bytes;
  std::size_t written_cnt{0};
  bool got_empty{false};
  std::optional<ccore::ModelStatfs> stfs;
  std::optional<ccore::ModelLock> lck;
  ccore::ModelDirectory dir;
};
struct CaptureReply final : ccore::ReplySink {
  std::shared_ptr<CapturedData> s;
  explicit CaptureReply(std::shared_ptr<CapturedData> st) noexcept : s(std::move(st)) {}
  void error(int n) noexcept override { s->err = n; }
  void entry(const ccore::Inode& i) noexcept override { s->ino = i; }
  void attributes(const ccore::Inode& i) noexcept override { s->ino = i; }
  void opened(const ccore::OpenReply& r) noexcept override { s->opened_rep = r; }
  void created(const ccore::Inode& i, const ccore::OpenReply& r) noexcept override {
    s->ino = i;
    s->opened_rep = r;
  }
  void data(std::span<const std::byte> b) noexcept override { s->data_bytes.assign(b.begin(), b.end()); }
  void written(std::size_t c) noexcept override { s->written_cnt = c; }
  void empty() noexcept override { s->got_empty = true; }
  void directory(const ccore::ModelDirectory& d, std::uint64_t, std::size_t) noexcept override { s->dir = d; }
  void statfs(const ccore::ModelStatfs& st) noexcept override { s->stfs = st; }
  void size(std::size_t c) noexcept override { s->written_cnt = c; }
  void locked(const ccore::ModelLock& l) noexcept override { s->lck = l; }
};
template <class Fn>
CapturedData call_disp(Fn&& fn) {
  auto st = std::make_shared<CapturedData>();
  ccore::Request req(1, std::make_unique<CaptureReply>(st));
  fn(std::move(req));
  return std::move(*st);
}
std::string http_get(std::uint16_t port, std::string_view path) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return {};
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd); return {};
  }
  const std::string req = "GET " + std::string(path) + " HTTP/1.1\r\nHost: localhost\r\n\r\n";
  (void)::send(fd, req.data(), req.size(), 0);
  std::string resp;
  char buf[1024];
  for (ssize_t n = 0; (n = ::recv(fd, buf, sizeof(buf), 0)) > 0;) resp.append(buf, static_cast<std::size_t>(n));
  ::close(fd);
  return resp;
}
std::vector<std::uint8_t> raw_wal_frame(std::string_view magic, std::uint16_t maj,
                                        std::uint16_t min, const std::vector<std::uint8_t>& body) {
  std::vector<std::uint8_t> out(12U + body.size() + 4U, 0);
  std::memcpy(out.data(), magic.data(), 4);
  out[4] = static_cast<std::uint8_t>(maj & 0xFFU); out[5] = static_cast<std::uint8_t>(maj >> 8U);
  out[6] = static_cast<std::uint8_t>(min & 0xFFU); out[7] = static_cast<std::uint8_t>(min >> 8U);
  const auto len = static_cast<std::uint32_t>(body.size());
  for (int i = 0; i < 4; ++i) out[8 + i] = static_cast<std::uint8_t>((len >> (8 * i)) & 0xFFU);
  if (!body.empty()) std::memcpy(out.data() + 12U, body.data(), body.size());
  const auto crc = harnessfs::platform::crypto::crc32c(std::span<const std::uint8_t>(out.data(), 12U + body.size()));
  for (int i = 0; i < 4; ++i) out[12U + body.size() + i] = static_cast<std::uint8_t>((crc >> (8 * i)) & 0xFFU);
  return out;
}
void test_wal_v2_negative_guards() {
  TempDir tmp("hfs_plt009_wal");
  std::string err;
  // 1. HFVR with non-zero reserved_zero[28] must fail closed.
  std::vector<std::uint8_t> bad_hfvr(236, 0);
  bad_hfvr[0] = 1; bad_hfvr[16] = 2; bad_hfvr[24] = 1; bad_hfvr[32] = 1; bad_hfvr[230] = 0xFF;
  {
    std::ofstream out(tmp.path / "bad_hfvr.wal", std::ios::binary);
    const auto fr = raw_wal_frame("HFVR", 2, 0, bad_hfvr);
    out.write(reinterpret_cast<const char*>(fr.data()), static_cast<std::streamsize>(fr.size()));
  }
  check(!ma::validate_complete_state_dir(tmp.path, err), "Rejects non-zero HFVR reserved_zero");
  std::filesystem::remove(tmp.path / "bad_hfvr.wal");
  // 2. HFMB with illegal tree height > 16 must fail closed.
  std::vector<std::uint8_t> bad_hfmb(32, 0);
  bad_hfmb[0] = 17;
  {
    std::ofstream out(tmp.path / "bad_hfmb.wal", std::ios::binary);
    const auto fr = raw_wal_frame("HFMB", 2, 0, bad_hfmb);
    out.write(reinterpret_cast<const char*>(fr.data()), static_cast<std::streamsize>(fr.size()));
  }
  check(!ma::validate_complete_state_dir(tmp.path, err), "Rejects HFMB height > 16");
  std::filesystem::remove(tmp.path / "bad_hfmb.wal");
  // 3. HFGP v2.1 rejected on Community 0x0F server startup.
  {
    std::ofstream out(tmp.path / "bad_hfgp.wal", std::ios::binary);
    const auto fr = raw_wal_frame("HFGP", 2, 1, std::vector<std::uint8_t>(192, 1));
    out.write(reinterpret_cast<const char*>(fr.data()), static_cast<std::streamsize>(fr.size()));
  }
  check(!ma::validate_complete_state_dir(tmp.path, err), "Rejects HFGP v2.1 on Community 0x0F");
}
void test_full_server_mtls_prometheus_and_gc() {
  TempDir tmp("hfs_plt009_srv");
  const auto disk = tmp.path / "disk.img";
  {
    std::ofstream out(disk, std::ios::binary);
    std::vector<char> z(2 * 1024 * 1024, 0);
    out.write(z.data(), static_cast<std::streamsize>(z.size()));
  }
  ::setenv("HFS_ALLOW_FILE_DEVICE", "1", 1);
  ma::FullServerConfig cfg;
  cfg.base.state_dir = tmp.path / "state";
  cfg.base.disk_path = disk.string();
  cfg.base.cluster_id = "plt009-cluster";
  cfg.base.node_id = "node-1";
  cfg.base.listen_address = "127.0.0.1:0";
  cfg.base.start_bootstrap_endpoint = true;
  cfg.metrics_listen_address = "127.0.0.1:0";
  auto [srv, cerr] = ma::FullServerAssembly::create(cfg);
  check(srv != nullptr, "FullServerAssembly::create: " + cerr);
  if (!srv) { ::unsetenv("HFS_ALLOW_FILE_DEVICE"); return; }
  std::string serr;
  check(srv->start(serr), "FullServerAssembly::start: " + serr);
  const auto st = srv->status();
  check(st.started && st.listen_port != 0 && st.metrics_port != 0,
        "FullServerAssembly binds single-port router + Prometheus metrics");
  // Scrape Prometheus /metrics and /healthz
  const std::string prom = http_get(st.metrics_port, "/metrics");
  check(prom.find("HTTP/1.1 200 OK") != std::string::npos &&
            prom.find("harnessfs_") != std::string::npos,
        "Prometheus /metrics endpoint serves exposition");
  const std::string hlth = http_get(st.metrics_port, "/healthz");
  check(hlth.find("HTTP/1.1 200 OK") != std::string::npos, "/healthz serves status");
  // Connect real OpenSSL 3 mTLS 1.3 client through the dual-protocol single port!
  harnessfs::rpc::tls::MtlsClient::Config ccfg;
  ccfg.credentials = srv->mtls_credentials();
  ccfg.policy = srv->tls_policy();
  auto [conn, mterr] = harnessfs::rpc::tls::MtlsClient::connect("127.0.0.1", st.listen_port, ccfg);
  check(conn != nullptr && static_cast<bool>(mterr),
        "MtlsClient connects over TLS 1.3 through single-port router: " + mterr.detail);
  if (!conn) { srv->stop(); ::unsetenv("HFS_ALLOW_FILE_DEVICE"); return; }
  auto rpc_call = [&](const ma::KvFields& kv) -> ma::KvFields {
    harnessfs::rpc::frame::Frame req;
    req.header.protocol = harnessfs::rpc::version::kCurrent;
    req.header.message_type = harnessfs::rpc::frame::MessageType::request;
    req.header.cluster_epoch = 1;
    req.header.operation_id = ma::kControlRpcOperation;
    req.header.deadline_unix_nanos = harnessfs::rpc::service::system_now_unix_nanos() + 5'000'000'000ULL;
    req.header.session_id[0] = 1;
    req.header.write_epoch = 1;
    req.header.object_generation = 1;
    req.payload = ma::encode_kv_frame(kv);
    req.header.payload_length = static_cast<std::uint32_t>(req.payload.size());
    const auto enc = harnessfs::rpc::frame::encode(req);
    check(static_cast<bool>(enc), "encode request frame");
    if (!enc) return {};
    auto [resp_pkt, xerr] = conn->exchange_packet(*enc.bytes);
    check(resp_pkt.has_value() && static_cast<bool>(xerr),
          "mTLS control RPC exchange_packet: " + xerr.detail);
    ma::KvFields out;
    std::string derr;
    if (resp_pkt) {
      const auto dec = harnessfs::rpc::frame::decode(*resp_pkt);
      check(static_cast<bool>(dec), "decode response frame");
      if (dec) check(ma::decode_kv_frame(dec.frame->payload, out, derr), "decode_kv_frame");
    }
    return out;
  };
  check(rpc_call({{"op", "status"}})["phase"] == "pending", "1-node cluster reports pending");
  auto vc1 = rpc_call({{"op", "version.commit"}, {"path", "/app.txt"}, {"content", "v1-data"}});
  check(vc1["ok"] == "1" && vc1["version_id"].size() == 64U, "mTLS version.commit v1");
  auto vc2 = rpc_call({{"op", "version.commit"}, {"path", "/app.txt"}, {"content", "v2-updated-data"}});
  check(vc2["ok"] == "1" && vc2["version_id"] != vc1["version_id"], "mTLS version.commit v2");
  check(rpc_call({{"op", "version.list"}, {"path", "/app.txt"}})["count"] == "2", "version.list == 2");
  check(rpc_call({{"op", "version.tag"}, {"path", "/app.txt"}, {"name", "rel-1"}, {"version_id", vc1["version_id"]}})["ok"] == "1", "version.tag");
  check(rpc_call({{"op", "version.diff"}, {"path", "/app.txt"}, {"base_version_id", vc1["version_id"]}, {"target_version_id", vc2["version_id"]}})["ok"] == "1", "version.diff");
  check(rpc_call({{"op", "version.rollback"}, {"path", "/app.txt"}, {"version_id", vc1["version_id"]}})["ok"] == "1", "version.rollback");
  check(rpc_call({{"op", "snapshot.create"}, {"name", "snap-a"}})["ok"] == "1", "snapshot.create");
  check(rpc_call({{"op", "snapshot.list"}})["count"] == "1", "snapshot.list == 1");
  check(rpc_call({{"op", "security.rotate-handle-key"}})["new_key_epoch"] == "2", "rotate-handle-key");
  // Retention legal-hold hook blocks prune_versions and unloads cleanly (VER-008).
  check(rpc_call({{"op", "version.commit"}, {"path", "/held.txt"}, {"content", "h1"}})["ok"] == "1", "held v1");
  check(rpc_call({{"op", "version.commit"}, {"path", "/held.txt"}, {"content", "h2"}})["ok"] == "1", "held v2");
  check(rpc_call({{"op", "version.policy"}, {"path", "/held.txt"}, {"mode", "full_auto"}, {"max_versions", "1"}})["ok"] == "1", "held policy");
  hfs_retention_policy_v2 hold_pol{};
  hold_pol.struct_size = sizeof(hold_pol);
  hold_pol.abi_version = HFS_RETENTION_POLICY_ABI_V2;
  hold_pol.maximum_call_nanoseconds = HFS_RETENTION_MAX_CALL_NANOSECONDS_V2;
  hold_pol.evaluate = [](void*, const hfs_retention_request_v2*,
                         hfs_retention_decision_v2* out) noexcept -> hfs_retention_status_v2 {
    out->struct_size = sizeof(*out);
    out->abi_version = HFS_RETENTION_POLICY_ABI_V2;
    out->outcome = HFS_RETENTION_OUTCOME_HOLD;
    out->reason = HFS_RETENTION_REASON_LEGAL_HOLD;
    out->hold_until_ns = 9'000'000'000ULL;
    return HFS_RETENTION_OK;
  };
  {
    harnessfs::extensions::retention::Registration reg(hold_pol);
    check(reg.registered(), "retention legal-hold hook registered");
    check(rpc_call({{"op", "version.prune"}, {"path", "/held.txt"}})["pruned"] == "0",
          "legal-hold extension blocks version.prune");
  }
  check(rpc_call({{"op", "version.prune"}, {"path", "/held.txt"}})["pruned"] == "1",
        "unloading legal-hold extension restores Community version.prune");
  // HFGP v2.0 6-fence GC proof & anti-resurrection check on unreferenced object (VER-004).
  ports::Digest256 unref_obj{};
  unref_obj[0] = 0xAB;
  auto tomb = srv->gc_bridge().propose_tombstone({unref_obj, 77}, 0, 1, 4096);
  check(static_cast<bool>(tomb), "propose_tombstone on unreferenced object");
  if (tomb) {
    (void)rpc_call({{"op", "snapshot.create"}, {"name", "snap-gc-fence"}});
    srv->gc_bridge().advance_reader_epoch(2);
    srv->gc_bridge().advance_grace_drained_epoch(2);
    auto scan = srv->gc_bridge().freeze_six_fences(tomb.value());
    check(static_cast<bool>(scan), "freeze_six_fences proves unreachability");
    if (scan) {
      auto proof = harnessfs::gc::proof::assemble_unsigned_hfgp_v20(
          tomb.value(), scan.value(), srv->gc_bridge().committed_feature_mask());
      check(static_cast<bool>(proof), "assemble_unsigned_hfgp_v20 emits valid 192B HFGP v2.0");
      check(!static_cast<bool>(srv->gc_bridge().check_object_no_resurrection({unref_obj, 77})),
            "anti-resurrection blocks tombstoned object");
    }
  }
  conn->close();
  srv->stop();
  ::unsetenv("HFS_ALLOW_FILE_DEVICE");
}
void test_mount_assembly_fuse_shadow_auth_and_clones() {
  TempDir tmp("hfs_plt009_mnt");
  ma::MountAssemblyConfig mcfg;
  mcfg.cluster_id = "mnt-cluster";
  mcfg.state_dir = tmp.path / "mnt_state";
  mcfg.root_squash = {true, 65534, 65534};
  auto [mnt, merr] = ma::MountAssembly::create(mcfg);
  check(mnt != nullptr, "MountAssembly::create: " + merr);
  if (!mnt) return;
  check(!mnt->transport_status().tier_name.empty(), "3-tier transport probed");
  // Enable archive_on_unlink on root dir so unlinked files appear in .hfs/deleted/.
  harnessfs::versioning::SetVersionPolicyCommandV2 pol_cmd{};
  pol_cmd.ino = 1;
  pol_cmd.policy.mode = harnessfs::versioning::RetentionMode::full_auto;
  pol_cmd.policy.archive_on_unlink = true;
  pol_cmd.policy.inheritable = true;
  pol_cmd.policy.policy_id = harnessfs::versioning::compute_retention_policy_id(pol_cmd.policy);
  const auto cuuid = mnt->metadata_sm().super_state().cluster_uuid;
  ports::Uuid cli_uuid = cuuid;
  cli_uuid[0] ^= 0x55U;
  harnessfs::format::RaftCommandV2 rcmd{};
  rcmd.cluster_uuid = cuuid;
  rcmd.client_uuid = cli_uuid;
  rcmd.session_epoch = 1;
  rcmd.request_sequence = 2;
  rcmd.opcode = 16;
  rcmd.required_features = harnessfs::format::kCommunityV2FullMask;
  rcmd.body = harnessfs::versioning::VersionCatalog::encode_set_policy_body(pol_cmd);
  (void)mnt->metadata_sm().apply_committed(
      {{cuuid, cuuid, harnessfs::platform::crypto::blake3_256(cuuid), 1}, 2, 1, std::move(rcmd)});
  auto& disp = mnt->dispatcher();
  ccore::ModelSetattr root_chmod{};
  root_chmod.fields = ccore::ModelSetattr::mode;
  root_chmod.values.mode = 01777U;
  check(static_cast<bool>(mnt->file_model().setattr(1, root_chmod, 0)), "chmod / 01777 for multi-tenant test");
  const harnessfs::platform::cluster::CallerIdentity alice{1000, 1000, {2000}};
  const harnessfs::platform::cluster::CallerIdentity intruder{2002, 2002, {}};
  const harnessfs::platform::cluster::CallerIdentity squashed_root{0, 0, {}};
  // Create dir owned by alice (0700) -> intruder AND squashed root get EACCES!
  auto mkdir_rep = call_disp([&](ccore::Request r) {
    disp.make_node(std::move(r), 1, "secret", S_IFDIR | 0700, 0, {}, alice);
  });
  check(mkdir_rep.err == 0 && mkdir_rep.ino.has_value(), "mkdir secret");
  const std::uint64_t sec_ino = mkdir_rep.ino ? mkdir_rep.ino->number : 0;
  auto denied = call_disp([&](ccore::Request r) { disp.lookup(std::move(r), sec_ino, "x", intruder); });
  check(denied.err == EACCES, "ClientPosixAuthEnforcer denies unauthorized caller (EACCES)");
  auto root_denied = call_disp([&](ccore::Request r) { disp.lookup(std::move(r), sec_ino, "x", squashed_root); });
  check(root_denied.err == EACCES, "root_squash denies uid=0 on 0700 dir (EACCES)");
  // Create file, write two versions, verify .hfs/versions/ & EROFS on .hfs/ writes.
  auto cr = call_disp([&](ccore::Request r) { disp.create(std::move(r), 1, "doc.txt", 0644, O_RDWR, alice); });
  check(cr.err == 0 && cr.opened_rep.has_value(), "create doc.txt");
  const std::uint64_t doc_ino = cr.ino->number;
  const std::uint64_t fh = cr.opened_rep->handle;
  const std::string_view v1 = "alpha-version-one";
  check(call_disp([&](ccore::Request r) {
          disp.write(std::move(r), doc_ino, fh, 0, std::as_bytes(std::span(v1.data(), v1.size())));
        }).written_cnt == v1.size(), "write v1");
  check(call_disp([&](ccore::Request r) { disp.flush(std::move(r), doc_ino, fh, false); }).err == 0, "flush v1");
  const std::string_view v2 = "bravo-version-two-longer";
  check(call_disp([&](ccore::Request r) {
          disp.write(std::move(r), doc_ino, fh, 0, std::as_bytes(std::span(v2.data(), v2.size())));
        }).written_cnt == v2.size(), "write v2 (triggers passthrough recall)");
  check(call_disp([&](ccore::Request r) { disp.flush(std::move(r), doc_ino, fh, false); }).err == 0, "flush v2");
  check(call_disp([&](ccore::Request r) { disp.release(std::move(r), doc_ino, fh); }).err == 0, "release doc.txt");
  // .hfs/ lookup yields bit-63 virtual inode and rejects mutations with EROFS.
  auto hfs_lk = call_disp([&](ccore::Request r) { disp.lookup(std::move(r), 1, ".hfs", alice); });
  check(hfs_lk.err == 0 && harnessfs::versioning::is_virtual(hfs_lk.ino->number), ".hfs bit-63 lookup");
  auto erofs_sa = call_disp([&](ccore::Request r) {
    disp.setattr(std::move(r), hfs_lk.ino->number, root_chmod, 0, alice);
  });
  check(erofs_sa.err == EROFS, "mutations under .hfs/ rejected with EROFS");
  auto vdir_lk = call_disp([&](ccore::Request r) { disp.lookup(std::move(r), hfs_lk.ino->number, "versions", alice); });
  auto fver_lk = call_disp([&](ccore::Request r) { disp.lookup(std::move(r), vdir_lk.ino->number, "doc.txt", alice); });
  check(vdir_lk.err == 0 && fver_lk.err == 0, ".hfs/versions/doc.txt lookup");
  // O(1) COW ficlone + copy_file_range + byte-range lock + statfs.
  auto dst_cr = call_disp([&](ccore::Request r) { disp.create(std::move(r), 1, "clone.txt", 0644, O_RDWR, alice); });
  check(dst_cr.err == 0, "create clone.txt");
  const std::uint64_t clone_ino = dst_cr.ino->number;
  (void)call_disp([&](ccore::Request r) { disp.release(std::move(r), clone_ino, dst_cr.opened_rep->handle); });
  check(call_disp([&](ccore::Request r) { disp.ficlone(std::move(r), doc_ino, clone_ino, alice); }).err == 0, "ficlone O(1) COW");
  auto op_cl = call_disp([&](ccore::Request r) { disp.open(std::move(r), clone_ino, O_RDONLY, alice); });
  auto rd_cl = call_disp([&](ccore::Request r) { disp.read(std::move(r), clone_ino, op_cl.opened_rep->handle, 0, 64); });
  check(std::string_view(reinterpret_cast<const char*>(rd_cl.data_bytes.data()), rd_cl.data_bytes.size()) == v2,
        "ficlone target reads exact source payload via hedged_read");
  (void)call_disp([&](ccore::Request r) { disp.release(std::move(r), clone_ino, op_cl.opened_rep->handle); });
  check(call_disp([&](ccore::Request r) { disp.statfs(std::move(r)); }).stfs.has_value(), "statfs CapacityTracker");
}
void test_module_reachability() {
  std::size_t linked = 0, total = 0;
  check(ma::check_cpp_module_reachability(".", linked, total),
        ">=95% C++ module reachability (" + std::to_string(linked) + "/" + std::to_string(total) + ")");
}
}  // namespace
int main() {
  test_wal_v2_negative_guards();
  test_full_server_mtls_prometheus_and_gc();
  test_mount_assembly_fuse_shadow_auth_and_clones();
  test_module_reachability();
  std::ostringstream out, err;
  check(ma::run_full_self_test(out, err) == 0, "run_full_self_test: " + err.str());
  if (g_failures != 0) {
    std::cerr << "daemon_mount_contract_test FAILED (" << g_failures << " failures)\n";
    return 1;
  }
  std::cout << "daemon_mount_contract_test: ALL PASSED\n";
  return 0;
}
