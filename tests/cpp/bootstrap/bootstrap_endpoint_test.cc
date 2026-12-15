#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"

#include <harnessfs/control/control.hpp>
#include <harnessfs/platform/cluster/control_client.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <memory_budget.hpp>

#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace harnessfs::control {
namespace {
struct ExtEntry { std::string id; ExtensionInstaller fn; };
std::vector<ExtEntry>& ext_list() { static std::vector<ExtEntry> v; return v; }
struct TestControlPlane final : public ControlPlane {
  bool serving{true};
  Result<ClusterStatus> status() override {
    if (!serving) return Result<ClusterStatus>::failure(Errc::not_initialized, "uninit");
    ClusterStatus s; s.cluster_id = "cluster-test"; s.node_id = "storage-1";
    s.phase = ClusterPhase::serving; s.topology_epoch = 1; s.healthy_nodes = 1; s.total_nodes = 1;
    return Result<ClusterStatus>::success(s);
  }
  Result<Plan> plan_initialize(const InitRequest&) override { return Result<Plan>::failure(Errc::invalid_argument, ""); }
  Result<Plan> plan_scrub() override { return Result<Plan>::failure(Errc::invalid_argument, ""); }
  Result<Plan> plan_fsck_repair() override { return Result<Plan>::failure(Errc::invalid_argument, ""); }
  Result<Receipt> apply(const Plan&) override { return Result<Receipt>::failure(Errc::invalid_argument, ""); }
  Result<Receipt> mount(std::string_view) override { return Result<Receipt>::failure(Errc::invalid_argument, ""); }
  Result<Receipt> fsck_check() override { return Result<Receipt>::failure(Errc::invalid_argument, ""); }
};
}  // namespace
std::string_view to_string(Errc e) noexcept { return e == Errc::none ? "none" : "error"; }
bool CommandRegistry::add(std::string n, std::string s, CommandHandler h) {
  const bool ok = !n.empty() && !s.empty() && h && commands_.emplace(std::move(n), Command{std::move(s), std::move(h)}).second;
  if (!ok) registration_valid_ = false;
  return ok;
}
int CommandRegistry::dispatch(Arguments a, std::ostream& out, std::ostream& err) const {
  if (a.empty()) return 2;
  const auto it = commands_.find(std::string(a.front()));
  return it == commands_.end() ? 2 : it->second.handler(a.subspan(1), out, err);
}
std::string CommandRegistry::help() const { return {}; }
ExtensionRegistration::ExtensionRegistration(std::string_view id, ExtensionInstaller fn) { ext_list().push_back({std::string(id), fn}); }
bool install_registered_extensions(CommandRegistry& reg, ControlPlane& ctrl, std::string* err) {
  for (const auto& e : ext_list()) { if (!e.fn) { if (err) *err = "bad"; return false; } e.fn(reg, ctrl); }
  return reg.registration_valid_;
}
std::unique_ptr<ControlPlane> make_local_control_plane(std::filesystem::path) {
  auto p = std::make_unique<TestControlPlane>(); p->serving = false; return p;
}
Error persist_joined_member_status(const std::filesystem::path&, std::string_view, std::string_view, std::string_view,
                                   std::string_view, std::string_view, std::uint64_t, std::uint32_t, std::uint32_t) { return {}; }
}  // namespace harnessfs::control

namespace {
using namespace harnessfs;
using namespace harnessfs::community::bootstrap;
#define REQUIRE(cond) do { if (!(cond)) throw std::runtime_error(std::string("failed: ") + #cond + " line " + std::to_string(__LINE__)); } while (false)

struct FakeRaftPort final : public platform::ports::RaftLogPort {
  bool barrier_ok{true}, lease_ok{true}, propose_ok{true};
  std::uint64_t commit_idx{10}, last_seq{0};
  platform::ports::Status verify_read_barrier(const platform::ports::AuthorityScope&, std::uint64_t) const override {
    return barrier_ok ? platform::ports::Status::success() : platform::ports::Status::failure(platform::ports::PortErrc::quorum_unavailable);
  }
  platform::ports::Status verify_quorum_proof(const platform::ports::QuorumProof&, std::uint64_t) const override { return platform::ports::Status::success(); }
  bool is_leader(const platform::ports::AuthorityScope&) const noexcept override { return lease_ok; }
  platform::ports::Result<platform::ports::RaftProposeResult> propose(const platform::ports::RaftProposeRequest& r) override {
    if (!propose_ok) return platform::ports::Result<platform::ports::RaftProposeResult>::failure(platform::ports::PortErrc::quorum_unavailable);
    if (r.request_sequence <= last_seq) return platform::ports::Result<platform::ports::RaftProposeResult>::failure(platform::ports::PortErrc::stale_epoch);
    last_seq = r.request_sequence; return platform::ports::Result<platform::ports::RaftProposeResult>::success({++commit_idx, 1, {}});
  }
  platform::ports::Result<platform::ports::RaftProgressSnapshot> current_progress(const platform::ports::AuthorityScope& s) const override {
    return platform::ports::Result<platform::ports::RaftProgressSnapshot>::success({s, platform::ports::RaftRole::leader, 1, commit_idx, commit_idx, 1, lease_ok});
  }
  platform::ports::RaftLogIndex last_applied_index(const platform::ports::AuthorityScope&) const noexcept override { return commit_idx; }
  platform::ports::Result<platform::ports::RaftLogIndex> submit_trust_command(const platform::ports::AuthorityScope&, std::span<const platform::ports::Byte>) override { return platform::ports::Result<platform::ports::RaftLogIndex>::success(commit_idx); }
  platform::ports::Result<platform::ports::RaftLogIndex> submit_joint_config(const platform::ports::AuthorityScope&, std::span<const platform::ports::Byte>) override { return platform::ports::Result<platform::ports::RaftLogIndex>::success(commit_idx); }
  platform::ports::Result<format::QuorumCertV21> certify_quorum_cert(const platform::ports::AuthorityScope&, const format::QuorumCertV21& c) override { return platform::ports::Result<format::QuorumCertV21>::success(c); }
};

struct FakeClusterClient final : public platform::cluster::ClusterControlClient {
  platform::cluster::ClusterPhase phase{platform::cluster::ClusterPhase::serving};
  bool self_healing{false}, writable{true};
  std::uint32_t healthy{1}, total{1}, healthy_voters{1}, total_voters{1};
  platform::cluster::Result<platform::cluster::ClusterStatus> status() override {
    platform::cluster::ClusterStatus s;
    s.cluster_id = "cluster-test"; s.node_id = "storage-1"; s.phase = phase; s.topology_epoch = 1;
    s.healthy_nodes = healthy; s.total_nodes = total; s.healthy_voters = healthy_voters; s.total_voters = total_voters;
    s.policy = "raid5"; s.cold_layout = "2+1"; s.hot_layout = "REP2"; s.writable = writable; s.self_healing = self_healing;
    return platform::cluster::Result<platform::cluster::ClusterStatus>::success(s);
  }
  platform::cluster::Result<std::string> explain(std::string_view) override { return platform::cluster::Result<std::string>::success({}); }
  platform::cluster::Result<platform::cluster::PolicySpec> get_policy() override { return platform::cluster::Result<platform::cluster::PolicySpec>::success({}); }
  platform::cluster::Result<platform::cluster::ControlReceipt> set_policy(const platform::cluster::PolicySpec&) override { return platform::cluster::Result<platform::cluster::ControlReceipt>::success({}); }
  platform::cluster::Result<platform::cluster::ControlReceipt> add_disk(std::string_view, std::string_view) override { return platform::cluster::Result<platform::cluster::ControlReceipt>::success({}); }
  platform::cluster::Result<platform::cluster::ControlReceipt> replace_disk(std::string_view, std::string_view, std::string_view) override { return platform::cluster::Result<platform::cluster::ControlReceipt>::success({}); }
  platform::cluster::Result<platform::cluster::ControlReceipt> trigger_scrub(bool) override { return platform::cluster::Result<platform::cluster::ControlReceipt>::success({}); }
  platform::cluster::Result<platform::cluster::ControlReceipt> trigger_fsck(bool, bool) override { return platform::cluster::Result<platform::cluster::ControlReceipt>::success({}); }
  platform::cluster::Result<platform::cluster::SecurityRotationResult> rotate_handle_key() override { return platform::cluster::Result<platform::cluster::SecurityRotationResult>::success({}); }
  platform::cluster::Result<platform::cluster::SecurityRotationResult> rotate_ca(bool) override { return platform::cluster::Result<platform::cluster::SecurityRotationResult>::success({}); }
  platform::cluster::Result<platform::cluster::ControlReceipt> revoke_issuer(const platform::cluster::Digest256&) override { return platform::cluster::Result<platform::cluster::ControlReceipt>::success({}); }
};

struct FakeBudgetPort final : public platform::ports::MetricsAndBudgetPort {
  explicit FakeBudgetPort(std::size_t limit_bytes) : mem_(limit_bytes) {}
  platform::ports::MetricsSink& metrics() noexcept override { std::abort(); }
  const platform::ports::MetricsSink& metrics() const noexcept override { std::abort(); }
  platform::ports::QuotaReservePort& quota() noexcept override { std::abort(); }
  const platform::ports::QuotaReservePort& quota() const noexcept override { std::abort(); }
  platform::ports::MemoryBudgetPort& memory_budget() noexcept override { return mem_; }
  const platform::ports::MemoryBudgetPort& memory_budget() const noexcept override { return mem_; }
  platform::ports::SchedulerBudgetPort& scheduler_budget() noexcept override { std::abort(); }
  const platform::ports::SchedulerBudgetPort& scheduler_budget() const noexcept override { std::abort(); }
  daemon::queues::MemoryBudget mem_;
};

struct FakeFormatter final : public DeviceFormatterPort {
  bool ok{true};
  Error format_and_promote(std::string_view, std::string_view) override { return ok ? Error{} : Error{Errc::mutation_failed, "sim fail"}; }
};
struct NoopMutations final : public edition::MutationPort {
  bool raft_quorum_available(std::uint64_t) const noexcept override { return true; }
  bool commit_raft_membership(const edition::Proposal&) override { return true; }
  bool format_storage_devices(const edition::Proposal&) override { return true; }
  bool enable_shard_placement(const edition::Proposal&) override { return true; }
};

int raw_tcp_connect(std::uint16_t port) {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(port); addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) { ::close(fd); return -1; }
  return fd;
}

std::uint16_t free_tcp_port() {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0); REQUIRE(fd >= 0);
  sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  socklen_t len = sizeof(addr); REQUIRE(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
  const std::uint16_t port = ntohs(addr.sin_port); ::close(fd); return port;
}

void run_all(const char* argv0) {
  const auto root = std::filesystem::temp_directory_path() / ("hfs-sec008-ep-" + std::to_string(::getpid()));
  std::error_code ec; std::filesystem::remove_all(root, ec); std::filesystem::create_directories(root);

  // T0-03: Zero sockets on init even with HFS_BOOTSTRAP_LISTEN set.
  const std::uint16_t trap_port = free_tcp_port();
  ::setenv("HFS_BOOTSTRAP_LISTEN", ("127.0.0.1:" + std::to_string(trap_port)).c_str(), 1);
  ::setenv("HFS_STATE_DIRECTORY", root.c_str(), 1);
  FakeRaftPort raft; FakeClusterClient cluster; FakeBudgetPort budget(4 * 1024 * 1024);
  std::atomic<std::uint64_t> clock_now{10000};
  ServerConfig cfg{"127.0.0.1:0", root, 4, 8, 3000, 5000,
                   {&raft, {}, &cluster, &budget, nullptr, [&] { return clock_now.load(); }, [] { return 1000ULL; }}};
  BootstrapServer server(cfg);
  REQUIRE(!server.running() && raw_tcp_connect(trap_port) < 0);

  FileStateStore store(root / "bootstrap"); NoopMutations noop;
  Service svc(store, noop, [&] { return clock_now.load(); });
  REQUIRE(svc.initialize_pending("cluster-test", "storage-1").code == Errc::none);
  auto tok_valid = svc.issue_token({"tok-ok", std::string(40, 'a'), 10000, 10600, std::string(40, 'b')});
  auto tok_short = svc.issue_token({"tok-exp", std::string(40, 'c'), 10000, 10010, std::string(40, 'd')});
  auto tok_mig = svc.issue_token({"tok-mig", std::string(40, 'e'), 10000, 10600, std::string(40, 'f'), MigrationGrantScope{"mig-1", 1, 2, true}});
  REQUIRE(tok_valid && tok_short && tok_mig && server.start() && server.running());
  const std::string addr = "127.0.0.1:" + std::to_string(server.bound_port());

  // T0-07: TLS 1.2 rejection & SSL_CTX hardening.
  {
    SSL_CTX* t12 = SSL_CTX_new(TLS_client_method());
    REQUIRE(SSL_CTX_set_min_proto_version(t12, TLS1_2_VERSION) == 1 && SSL_CTX_set_max_proto_version(t12, TLS1_2_VERSION) == 1);
    int fd = raw_tcp_connect(server.bound_port()); REQUIRE(fd >= 0);
    SSL* ssl = SSL_new(t12); SSL_set_fd(ssl, fd); REQUIRE(SSL_connect(ssl) != 1);
    SSL_free(ssl); ::close(fd); SSL_CTX_free(t12);
  }

  // T0-05: Pass-the-hash using TokenRecord::digest fails SSL_connect.
  {
    const auto st = store.load(); REQUIRE(st);
    auto fake_psk = decode_psk_hex(std::string_view(st->tokens.at(0).digest).substr(7)); REQUIRE(fake_psk);
    SSL_CTX* pth_ctx = SSL_CTX_new(TLS_client_method());
    REQUIRE(SSL_CTX_set_min_proto_version(pth_ctx, TLS1_3_VERSION) == 1 && SSL_CTX_set_max_proto_version(pth_ctx, TLS1_3_VERSION) == 1 &&
            SSL_CTX_set_max_early_data(pth_ctx, 0) == 1 && SSL_CTX_get_max_early_data(pth_ctx) == 0 &&
            SSL_CTX_set_num_tickets(pth_ctx, 0) == 1 && SSL_CTX_get_num_tickets(pth_ctx) == 0);
    (void)SSL_CTX_set_session_cache_mode(pth_ctx, SSL_SESS_CACHE_OFF);
    REQUIRE(SSL_CTX_get_session_cache_mode(pth_ctx) == SSL_SESS_CACHE_OFF);
    (void)SSL_CTX_set_options(pth_ctx, SSL_OP_NO_TICKET);
    struct Pth { const std::string* id; const platform::crypto::FixedSecret<32>* k; } pth{&st->tokens.at(0).id, &*fake_psk};
    SSL_CTX_set_psk_use_session_callback(pth_ctx, [](SSL* s, const EVP_MD*, const unsigned char** id, std::size_t* len, SSL_SESSION** sess) -> int {
      auto* p = static_cast<Pth*>(SSL_get_app_data(s)); const std::array<unsigned char, 2> cid{0x13, 0x02};
      SSL_SESSION* ss = SSL_SESSION_new(); SSL_SESSION_set_protocol_version(ss, TLS1_3_VERSION);
      SSL_SESSION_set1_master_key(ss, p->k->data(), 32); SSL_SESSION_set_cipher(ss, SSL_CIPHER_find(s, cid.data()));
      SSL_SESSION_set_max_early_data(ss, 0); *id = reinterpret_cast<const unsigned char*>(p->id->data()); *len = p->id->size(); *sess = ss; return 1;
    });
    int fd = raw_tcp_connect(server.bound_port()); REQUIRE(fd >= 0);
    SSL* ssl = SSL_new(pth_ctx); SSL_set_app_data(ssl, &pth); SSL_set_fd(ssl, fd); REQUIRE(SSL_connect(ssl) != 1);
    SSL_free(ssl); ::close(fd); SSL_CTX_free(pth_ctx);
  }

  // T0-09: >= max_workers silent TCP clients (0 bytes) must not starve concurrent valid join (< 1s).
  {
    std::vector<int> stalled;
    for (std::size_t i = 0; i < cfg.max_workers; ++i) { int fd = raw_tcp_connect(server.bound_port()); REQUIRE(fd >= 0); stalled.push_back(fd); }
    EndpointRequest req{addr, RpcMode::plan_only, {edition::Operation::join, "storage-2", edition::NodeRole::storage, {}, false, tok_valid.value->encoded, 10001}, {}, "/dev/null"};
    const auto t0 = std::chrono::steady_clock::now(); auto rep = call_endpoint(req);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    REQUIRE(rep && rep.value->error.code == Errc::none && rep.value->has_plan && rep.value->decision == "admitted" && ms < 1000);
    for (int fd : stalled) ::close(fd);
  }

  // T0-04 + T0-06 + T0-08: Expired (wire now=1) and invalidated migration grant fail inside SSL_accept.
  clock_now.store(10015);
  REQUIRE(!call_endpoint({addr, RpcMode::plan_only, {edition::Operation::join, "s2", edition::NodeRole::storage, {}, false, tok_short.value->encoded, 1}, {}, "/dev/null"}));
  REQUIRE(svc.invalidate_migration_grants("witness-1", true).code == Errc::none);
  REQUIRE(!call_endpoint({addr, RpcMode::plan_only, {edition::Operation::join, "w1", edition::NodeRole::metadata_witness, {}, false, tok_mig.value->encoded, 10015}, {}, "/dev/null"}));

  // T0-10: Live SafetyProof falsification (Raft lease & ClusterControlClient self_healing).
  {
    EndpointRequest plan_req{addr, RpcMode::plan_only, {edition::Operation::join, "storage-2", edition::NodeRole::storage, {}, false, tok_valid.value->encoded, 10015}, {}, "/dev/null"};
    auto plan_rep = call_endpoint(plan_req); REQUIRE(plan_rep && plan_rep.value->has_plan);
    FakeFormatter fmt; EndpointRequest apply_req = plan_req; apply_req.mode = RpcMode::apply; apply_req.confirmation = plan_rep.value->plan_id;
    raft.lease_ok = false; auto d1 = call_endpoint(apply_req, &fmt);
    REQUIRE(d1 && d1.value->error.code == Errc::mutation_failed && !d1.value->token_consumed);
    raft.lease_ok = true; cluster.self_healing = true; auto d2 = call_endpoint(apply_req, &fmt);
    REQUIRE(d2 && d2.value->error.code == Errc::mutation_failed && !d2.value->token_consumed);
    cluster.self_healing = false; cluster.writable = false; auto d3 = call_endpoint(apply_req, &fmt);
    REQUIRE(d3 && d3.value->error.code == Errc::mutation_failed && !d3.value->token_consumed);
    cluster.writable = true; cluster.healthy_voters = 0; cluster.total_voters = 2; auto d4 = call_endpoint(apply_req, &fmt);
    REQUIRE(d4 && d4.value->error.code == Errc::mutation_failed && !d4.value->token_consumed);
    cluster.healthy_voters = 1; cluster.total_voters = 1;

    BootstrapServer no_budget({"127.0.0.1:0", root, 2, 4, 3000, 5000, {&raft, {}, &cluster, nullptr, nullptr, [&] { return clock_now.load(); }, [] { return 1000ULL; }}});
    REQUIRE(no_budget.start()); EndpointRequest nb_req = apply_req; nb_req.address = "127.0.0.1:" + std::to_string(no_budget.bound_port());
    auto d5 = call_endpoint(nb_req, &fmt); REQUIRE(d5 && d5.value->error.code == Errc::mutation_failed && !d5.value->token_consumed);
    no_budget.stop();

    // T0-11 + T0-06: Failed remote format leaves 0 orphan receipts; consumed token fails SSL_accept.
    fmt.ok = false; auto failed = call_endpoint(apply_req, &fmt);
    REQUIRE(failed && failed.value->error.code == Errc::mutation_failed && !failed.value->changed && !failed.value->membership_committed && !failed.value->devices_formatted);
    REQUIRE(!std::filesystem::exists(root / "bootstrap" / "mutation.receipts"));
    REQUIRE(!call_endpoint(plan_req));
  }

  // T0-12: CLI join_command tests.
  {
    control::TestControlPlane ctrl; control::CommandRegistry reg; REQUIRE(control::install_registered_extensions(reg, ctrl));
    std::ostringstream out, err;
    REQUIRE(reg.dispatch(std::vector<std::string_view>{"join-token", "--ttl", "0", "--json"}, out, err) == 2);
    REQUIRE(out.str().find("\"schema_version\":\"hfs.cli.v2\"") != std::string::npos && out.str().find("\"command\":\"join-token\"") != std::string::npos &&
            out.str().find("\"ok\":false") != std::string::npos && out.str().find("\"error_code\":\"invalid_argument\"") != std::string::npos &&
            err.str().find("--migration-id") != std::string::npos && err.str().find("--roster-generation") != std::string::npos &&
            err.str().find("--node-incarnation") != std::string::npos);
    out.str(""); err.str("");
    REQUIRE(reg.dispatch(std::vector<std::string_view>{"join-token", "--ttl", "300", "--json"}, out, err) == 0);
    const std::string jt = out.str(); REQUIRE(jt.find("\"schema_version\":\"hfs.cli.v2\"") != std::string::npos);
    const auto tp = jt.find("\"token\":\""); REQUIRE(tp != std::string::npos);
    const std::string tok = jt.substr(tp + 9, jt.find('"', tp + 9) - (tp + 9)); REQUIRE(tok.starts_with("hfsj_v2_"));

    out.str(""); err.str("");
    REQUIRE(reg.dispatch(std::vector<std::string_view>{"join", addr, "--token", tok, "--disk", "/dev/null", "--identity", "n2", "--role", "storage", "--current-storage", "1"}, out, err) == 2);
    out.str(""); err.str("");
    REQUIRE(reg.dispatch(std::vector<std::string_view>{"join", addr, "--token=" + tok, "--disk", "/dev/null", "--identity", "n2", "--role", "storage", "--current-storage", "1", "--json"}, out, err) == 2);
    REQUIRE(out.str().find("\"schema_version\":\"hfs.cli.v2\"") != std::string::npos && out.str().find("\"ok\":false") != std::string::npos);

    const auto real_tok = root / "join.tok", sym_tok = root / "join.sym";
    { std::ofstream f(real_tok); f << tok << '\n'; }
    std::filesystem::create_symlink(real_tok, sym_tok);
    out.str(""); err.str("");
    REQUIRE(reg.dispatch(std::vector<std::string_view>{"join", addr, "--token-file", sym_tok.c_str(), "--disk", "/dev/null", "--identity", "n2", "--role", "storage", "--current-storage", "1"}, out, err) == 2);
    out.str(""); err.str("");
    REQUIRE(reg.dispatch(std::vector<std::string_view>{"join", addr, "--token-file", real_tok.c_str(), "--disk", "/dev/null", "--identity", "n2", "--role", "storage", "--current-storage", "1", "--plan", "--json"}, out, err) == 0);
    REQUIRE(out.str().find(tok) == std::string::npos && out.str().find("\"plan_hash\":\"sha256:") != std::string::npos);

    int pfd[2]{-1, -1}; REQUIRE(::pipe(pfd) == 0);
    const std::string line = tok + "\n"; REQUIRE(::write(pfd[1], line.data(), line.size()) == static_cast<ssize_t>(line.size())); ::close(pfd[1]);
    const std::string fds = std::to_string(pfd[0]); out.str(""); err.str("");
    REQUIRE(reg.dispatch(std::vector<std::string_view>{"join", addr, "--token-fd", fds, "--disk", "/dev/null", "--identity", "n2", "--role", "storage", "--current-storage", "1", "--plan", "--json"}, out, err) == 0);
    ::close(pfd[0]);

    const std::string dead = "127.0.0.1:" + std::to_string(free_tcp_port()); out.str(""); err.str("");
    REQUIRE(reg.dispatch(std::vector<std::string_view>{"join", dead, "--token-file", real_tok.c_str(), "--disk", "/dev/null", "--identity", "n2", "--role", "storage", "--current-storage", "1", "--plan", "--json"}, out, err) == 2);
    REQUIRE(out.str().find("\"ok\":false") != std::string::npos);

    pid_t child = ::fork(); REQUIRE(child >= 0);
    if (child == 0) { ::execl(argv0, argv0, "--cli-child", addr.c_str(), real_tok.c_str(), nullptr); ::_exit(127); }
    int st = 0; REQUIRE(::waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  }

  // TLS_CHACHA20_POLY1305_SHA256-only and dual-cipher PSK client handshakes.
  for (const char* suites : {"TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"}) {
    auto ch_tok = svc.issue_token({"tok-cc-" + std::string(1, suites[4]), std::string(40, 'r'), 10000, 10600, std::string(40, 's')});
    REQUIRE(ch_tok); auto cred = token_credential(ch_tok.value->encoded); REQUIRE(cred);
    SSL_CTX* cc = SSL_CTX_new(TLS_client_method());
    REQUIRE(SSL_CTX_set_min_proto_version(cc, TLS1_3_VERSION) == 1 && SSL_CTX_set_max_proto_version(cc, TLS1_3_VERSION) == 1 && SSL_CTX_set_ciphersuites(cc, suites) == 1);
    struct CC { const TokenCredential* c; } cctx{&*cred.value};
    SSL_CTX_set_psk_use_session_callback(cc, [](SSL* s, const EVP_MD*, const unsigned char** id, std::size_t* len, SSL_SESSION** sess) -> int {
      const auto* p = static_cast<const CC*>(SSL_get_app_data(s)); const std::array<unsigned char, 2> cid{0x13, 0x03};
      SSL_SESSION* ss = SSL_SESSION_new(); SSL_SESSION_set_protocol_version(ss, TLS1_3_VERSION);
      SSL_SESSION_set1_master_key(ss, p->c->psk.data(), p->c->psk.size()); SSL_SESSION_set_cipher(ss, SSL_CIPHER_find(s, cid.data()));
      SSL_SESSION_set_max_early_data(ss, 0); *id = reinterpret_cast<const unsigned char*>(p->c->id.data()); *len = p->c->id.size(); *sess = ss; return 1;
    });
    int fd = raw_tcp_connect(server.bound_port()); REQUIRE(fd >= 0);
    SSL* ssl = SSL_new(cc); SSL_set_app_data(ssl, &cctx); SSL_set_fd(ssl, fd);
    REQUIRE(SSL_connect(ssl) == 1 && SSL_session_reused(ssl) == 1 && std::string_view(SSL_get_cipher_name(ssl)) == "TLS_CHACHA20_POLY1305_SHA256");
    (void)SSL_shutdown(ssl); SSL_free(ssl); ::close(fd); SSL_CTX_free(cc);
  }
  server.stop();

  // Concurrent 2-thread BootstrapServer::stop().
  for (int i = 0; i < 4; ++i) {
    BootstrapServer conc({"127.0.0.1:0", root, 2, 4, 3000, 5000, {&raft, {}, &cluster, &budget}});
    REQUIRE(conc.start() && conc.running());
    std::atomic<int> ready{0};
    auto stop_fn = [&] { ready.fetch_add(1); while (ready.load() < 2) {} conc.stop(); };
    std::thread t1(stop_fn), t2(stop_fn); t1.join(); t2.join();
    REQUIRE(!conc.running());
  }

  // Concurrent BootstrapServer::start() + stop() barrier race.
  for (int i = 0; i < 40; ++i) {
    BootstrapServer race({"127.0.0.1:0", root, 2, 4, 3000, 5000, {&raft, {}, &cluster, &budget}});
    std::atomic<int> ready{0};
    std::thread t1([&] { ready.fetch_add(1); while (ready.load() < 2) {} (void)race.start(); });
    std::thread t2([&] { ready.fetch_add(1); while (ready.load() < 2) {} if (i & 1) std::this_thread::yield(); race.stop(); });
    t1.join(); t2.join(); race.stop();
    REQUIRE(!race.running());
  }
  REQUIRE(budget.memory_budget().reserved_bytes() == 0);

  // T0-09 bounded overload rejection with tight MemoryBudget.
  {
    FakeBudgetPort tight(1024);
    BootstrapServer tight_srv({"127.0.0.1:0", root, 1, 2, 3000, 5000, {&raft, {}, &cluster, &tight}});
    REQUIRE(tight_srv.start());
    int f = raw_tcp_connect(tight_srv.bound_port()); if (f >= 0) ::close(f);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    REQUIRE(tight_srv.overload_rejections() >= 1);
    tight_srv.stop();
  }
  std::filesystem::remove_all(root, ec);
}

int run_cli_child(const char* addr, const char* tok_file) {
  std::string secret; { std::ifstream in(tok_file); std::getline(in, secret); }
#ifdef __linux__
  std::ifstream cmd("/proc/self/cmdline", std::ios::binary);
  std::string raw((std::istreambuf_iterator<char>(cmd)), {});
  if (!secret.empty() && raw.find(secret) != std::string::npos) return 1;
#endif
  control::TestControlPlane ctrl; control::CommandRegistry reg;
  if (!control::install_registered_extensions(reg, ctrl)) return 1;
  std::ostringstream out, err;
  return reg.dispatch(std::vector<std::string_view>{"join", addr, "--token-file", tok_file, "--disk", "/dev/null",
                                                   "--identity", "child-n2", "--role", "storage", "--current-storage", "1", "--plan", "--json"}, out, err);
}

}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc == 4 && std::string_view(argv[1]) == "--cli-child") return run_cli_child(argv[2], argv[3]);
    run_all(argv[0]);
    std::cout << "bootstrap_endpoint_test: ALL PASSED\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
