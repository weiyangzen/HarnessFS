#include <harnessfs/edition/decision.hpp>
#include <harnessfs/format/quorum_cert_v21.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raft/checkpoint/checkpoint.hpp>
#include <harnessfs/raft/checkpoint/snapshot_backend.hpp>
#include <harnessfs/raft/core/raft_group.hpp>
#include <harnessfs/raft/membership/membership.hpp>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <filesystem>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
using namespace harnessfs;
namespace ports = harnessfs::platform::ports; namespace raft_ckpt = harnessfs::raft::checkpoint;
namespace raft_core = harnessfs::raft::core; namespace raft_memb = harnessfs::raft::membership;
using namespace ports; using namespace raft_core; using namespace raft_memb;

#define REQUIRE(cond) do { if (!(cond)) throw std::runtime_error(std::string("requirement failed: ") + #cond + " at line " + std::to_string(__LINE__)); } while (false)

Uuid make_uuid(std::uint8_t tag) { Uuid u{}; u[0] = 0xA1; u[15] = tag; return u; }
AuthorityScope make_scope() { AuthorityScope s{make_uuid(1), make_uuid(2), {}, 1}; s.authority_scope_id.fill(0x22); return s; }
Voter make_voter(NodeId id, VoterRole role = VoterRole::storage) {
  const auto s = std::to_string(id); return Voter{id, role, {"host-" + s, "power-" + s, "disk-" + s}};
}
VoterSet make_voters(std::vector<NodeId> ids, bool five_admitted = false) {
  std::vector<Voter> vs; for (auto id : ids) vs.push_back(make_voter(id));
  auto res = VoterSet::create_for_mode(std::move(vs), five_admitted); REQUIRE(res); return std::move(res).value();
}
RaftProposeRequest make_prop(std::uint8_t tag, std::uint64_t seq, Bytes data, std::uint16_t op = 1) {
  return {make_scope(), make_uuid(tag), 1, seq, op, format::kBaseV11Feature, std::move(data)};
}
Bytes make_hfsc_cmd(std::uint8_t tag, std::uint64_t seq, std::uint16_t op, Bytes body, std::uint64_t feat = format::kBaseV11Feature) {
  auto r = format::encode_raft_command_v2({format::kRaftCommandV2Version, make_scope().cluster_uuid, make_uuid(tag), 1, seq, op, feat, std::move(body)}, format::kCommunityV2FullMask, format::kCommunityV2FullMask);
  REQUIRE(r); return std::move(r.value());
}
Bytes wrap_msg(NodeId dst, std::uint8_t req_tag, std::uint16_t rt, Bytes body, Uuid cl = make_scope().cluster_uuid) {
  auto r = wrap_raft_wire_envelope(cl, make_uuid(static_cast<std::uint8_t>(dst)), make_uuid(req_tag), req_tag, rt, body);
  REQUIRE(r); return std::move(r.value);
}
format::QuorumCertV21 make_qc_tmpl(std::uint8_t fill) {
  format::QuorumCertV21 q{}; q.purpose_tag = format::QuorumPurposeTag::gc_erase_v20; q.authority_epoch = 1;
  q.cluster_uuid = make_scope().cluster_uuid; q.cell_uuid = make_scope().cell_uuid;
  q.authority_scope_id = make_scope().authority_scope_id; q.target_digest.fill(fill);
  q.cert_kind = format::QuorumCertKind::cft_single; q.old_quorum_min = 2; return q;
}
struct TempDir {
  std::filesystem::path path_;
  explicit TempDir(const char* prefix) {
    static std::atomic<unsigned> seq{};
    path_ = std::filesystem::temp_directory_path() / (std::string(prefix) + "-" + std::to_string(::getpid()) + "-" + std::to_string(seq.fetch_add(1)));
    REQUIRE(std::filesystem::create_directories(path_));
  }
  ~TempDir() { std::error_code ec; std::filesystem::remove_all(path_, ec); }
  const std::filesystem::path& path() const { return path_; }
};

class LoopbackNetwork;
class NodeTransport final : public RpcTransportPort {
 public:
  NodeTransport(NodeId self, Uuid u, LoopbackNetwork* net) : self_(self), self_uuid_(u), net_(net) {}
  ports::Status submit(const RpcRequestView& request, RpcCompletionSink* sink) override;
  ports::Status cancel(const RpcRequestIdentity&) override { return ports::Status::success(); }
  ports::Result<std::size_t> pump(std::uint64_t now_ns, std::size_t max_work) override;
  bool is_peer_connected(const Uuid& peer_uuid) const noexcept override;
  ports::Result<RpcPeerStats> peer_stats(const Uuid& peer_uuid) const override;
  ports::Status grant_credits(const Uuid&, RpcLane, std::size_t) override { return ports::Status::success(); }
  ports::Status close_connections_for_issuer(const Digest256&) override { return ports::Status::success(); }
  ports::Status close_connections_for_serial(std::span<const Byte>) override { return ports::Status::success(); }
  const Uuid& self_uuid() const noexcept { return self_uuid_; }
 private:
  NodeId self_; Uuid self_uuid_; LoopbackNetwork* net_;
};
class LoopbackNetwork {
 public:
  struct QueuedMsg { NodeId from{}, to{}; RpcRequestIdentity identity{}; RpcLane lane{RpcLane::control}; std::uint16_t msg_type{}; Bytes payload; RpcCompletionSink* sink{nullptr}; };
  void register_node(NodeId id, RaftGroup* group, NodeTransport* tr) {
    std::lock_guard<std::mutex> lk(mu_); groups_[id] = group; uuid_to_id_[tr->self_uuid()] = id;
    std::erase_if(control_q_, [id](const QueuedMsg& m) { return m.from == id; });
    std::erase_if(data_q_, [id](const QueuedMsg& m) { return m.from == id; });
  }
  void isolate(NodeId id, const std::vector<NodeId>& others, bool isolated) {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto o : others) if (o != id) { auto key = std::minmax(id, o); if (isolated) blocked_links_.insert(key); else blocked_links_.erase(key); }
  }
  bool is_blocked(NodeId a, NodeId b) const { std::lock_guard<std::mutex> lk(mu_); return blocked_links_.contains(std::minmax(a, b)); }
  std::optional<NodeId> resolve(const Uuid& u) const { std::lock_guard<std::mutex> lk(mu_); auto it = uuid_to_id_.find(u); return it == uuid_to_id_.end() ? std::nullopt : std::optional<NodeId>{it->second}; }
  void enqueue(QueuedMsg m) { std::lock_guard<std::mutex> lk(mu_); (m.lane == RpcLane::control ? control_q_ : data_q_).push_back(std::move(m)); }
  std::size_t pump_all(std::uint64_t now_ns, std::size_t max_work) {
    std::size_t done = 0;
    for (; done < max_work; ++done) {
      QueuedMsg msg; RaftGroup* target = nullptr; bool blocked = false;
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (!control_q_.empty()) { msg = std::move(control_q_.front()); control_q_.pop_front(); }
        else if (!data_q_.empty()) { msg = std::move(data_q_.front()); data_q_.pop_front(); } else break;
        blocked = blocked_links_.contains(std::minmax(msg.from, msg.to));
        if (auto git = groups_.find(msg.to); git != groups_.end()) target = git->second;
      }
      if (blocked || !target) { if (msg.sink) msg.sink->on_rpc_completion(RpcCompletion{msg.identity, PortErrc::unavailable, msg.msg_type, {}}); }
      else {
        auto resp = target->handle_incoming_wire_frame(msg.payload, now_ns);
        if (resp && on_response) if (auto alt = on_response(msg, resp.value)) resp.value = std::move(*alt);
        if (msg.sink) msg.sink->on_rpc_completion(resp ? RpcCompletion{msg.identity, PortErrc::none, msg.msg_type, std::move(resp.value)} : RpcCompletion{msg.identity, PortErrc::unavailable, msg.msg_type, {}});
      }
    }
    return done;
  }
  std::function<std::optional<Bytes>(const QueuedMsg&, const Bytes&)> on_response;
 private:
  mutable std::mutex mu_; std::map<NodeId, RaftGroup*> groups_; std::map<Uuid, NodeId> uuid_to_id_;
  std::set<std::pair<NodeId, NodeId>> blocked_links_; std::deque<QueuedMsg> control_q_, data_q_;
};
ports::Status NodeTransport::submit(const RpcRequestView& req, RpcCompletionSink* sink) {
  auto dst = net_->resolve(req.identity.peer_uuid); if (!dst) return ports::Status::failure(PortErrc::not_found, "unknown peer");
  net_->enqueue({self_, *dst, req.identity, req.lane, req.message_type, Bytes(req.payload.begin(), req.payload.end()), sink}); return ports::Status::success();
}
ports::Result<std::size_t> NodeTransport::pump(std::uint64_t now_ns, std::size_t max_work) { return ports::Result<std::size_t>::success(net_->pump_all(now_ns, max_work)); }
bool NodeTransport::is_peer_connected(const Uuid& u) const noexcept { auto d = net_->resolve(u); return d && !net_->is_blocked(self_, *d); }
ports::Result<RpcPeerStats> NodeTransport::peer_stats(const Uuid& u) const {
  auto d = net_->resolve(u); return d ? ports::Result<RpcPeerStats>::success(RpcPeerStats{0, 0, 64, 64, !net_->is_blocked(self_, *d), true}) : ports::Result<RpcPeerStats>::failure(PortErrc::not_found, "");
}
struct SimCluster {
  TempDir dir{"hfs-raft-sim"}; std::uint64_t sim_now_ns{1'000'000'000ULL}; LoopbackNetwork net;
  std::vector<std::unique_ptr<NodeTransport>> transports; std::vector<std::unique_ptr<RaftGroup>> groups;
  std::vector<format::QuorumVoterKey> voter_keys; std::vector<platform::crypto::Ed25519KeyPair> keypairs;
  explicit SimCluster(std::vector<NodeId> ids, bool five_admitted = false, std::uint64_t max_snap_bps = 4ULL * 1024ULL * 1024ULL, std::size_t chunk_sz = 65536U) {
    auto voters = make_voters(ids, five_admitted);
    for (auto id : ids) {
      auto kp = platform::crypto::ed25519_generate(); REQUIRE(kp);
      voter_keys.push_back({id, 1, kp.value().public_key, false}); keypairs.push_back(std::move(kp).value());
      transports.push_back(std::make_unique<NodeTransport>(id, make_uuid(static_cast<std::uint8_t>(id)), &net));
    }
    groups.resize(ids.size());
    for (std::size_t i = 0; i != ids.size(); ++i) open_idx(i, ids, voters, five_admitted, max_snap_bps, chunk_sz);
  }
  void open_idx(std::size_t i, const std::vector<NodeId>& ids, const VoterSet& voters, bool five_admitted,
                std::uint64_t max_snap_bps = 4ULL * 1024ULL * 1024ULL, std::size_t chunk_sz = 65536U,
                std::shared_ptr<raft_ckpt::StateMachineSnapshotBackend> sb = nullptr,
                std::optional<std::vector<format::QuorumVoterKey>> custom_keys = std::nullopt) {
    NodeId id = ids[i]; RaftGroupConfig cfg; cfg.scope = make_scope(); cfg.self_id = id; cfg.self_peer_uuid = transports[i]->self_uuid();
    for (auto oid : ids) if (oid != id) cfg.peers.push_back({oid, make_uuid(static_cast<std::uint8_t>(oid))});
    cfg.initial_voters = voters; cfg.state_dir = dir.path() / ("node-" + std::to_string(id));
    cfg.signing_key = platform::crypto::ed25519_from_seed(keypairs[i].seed).value();
    cfg.voter_keys = custom_keys ? std::move(*custom_keys) : voter_keys;
    cfg.edition_five_voter_admitted = five_admitted; cfg.max_snapshot_bytes_per_sec = max_snap_bps;
    cfg.snapshot_chunk_bytes = chunk_sz; cfg.clock = [this]() { return sim_now_ns; }; cfg.transport = transports[i].get(); cfg.snapshot_backend = std::move(sb);
    groups[i].reset(); auto g = RaftGroup::open(std::move(cfg)); REQUIRE(g);
    groups[i] = std::move(g.value()); net.register_node(id, groups[i].get(), transports[i].get());
  }
  std::unique_ptr<RaftGroup> open_extra(NodeId id, const VoterSet& voters, const std::vector<NodeId>& peer_ids, std::vector<std::unique_ptr<NodeTransport>>& extra_tr) {
    auto kp = platform::crypto::ed25519_generate(); REQUIRE(kp); Uuid u{}; u[0] = static_cast<Byte>(id); u[8] = 1;
    auto tr = std::make_unique<NodeTransport>(id, u, &net); RaftGroupConfig cfg; cfg.scope = make_scope(); cfg.self_id = id; cfg.self_peer_uuid = u;
    for (auto oid : peer_ids) if (oid != id) cfg.peers.push_back({oid, make_uuid(static_cast<std::uint8_t>(oid))});
    cfg.initial_voters = voters; cfg.state_dir = dir.path() / ("node-" + std::to_string(id));
    cfg.signing_key = platform::crypto::ed25519_from_seed(kp.value().seed).value(); cfg.voter_keys = voter_keys; cfg.voter_keys.push_back({id, 1, kp.value().public_key, false});
    cfg.clock = [this]() { return sim_now_ns; }; cfg.transport = tr.get();
    auto g = RaftGroup::open(std::move(cfg)); REQUIRE(g); net.register_node(id, g.value().get(), tr.get()); extra_tr.push_back(std::move(tr)); return std::move(g.value());
  }
  void tick_all(std::uint64_t step_ns = 25'000'000ULL, unsigned rounds = 4) {
    for (unsigned r = 0; r != rounds; ++r) { sim_now_ns += step_ns; for (auto& g : groups) g->tick(sim_now_ns); net.pump_all(sim_now_ns, 256); }
  }
  void elect(std::size_t idx) { groups[idx]->start_election_or_prevote(sim_now_ns); net.pump_all(sim_now_ns, 256); tick_all(25'000'000ULL, 4); REQUIRE(groups[idx]->role() == RaftRole::leader); }
};

class UnixSocketTransport final : public RpcTransportPort {
 public:
  UnixSocketTransport(NodeId self, std::filesystem::path sock_dir, std::map<Uuid, NodeId> peer_map)
      : self_(self), sock_dir_(std::move(sock_dir)), peer_map_(std::move(peer_map)) {}
  ~UnixSocketTransport() override { if (listen_fd_ >= 0) ::close(listen_fd_); }
  bool bind_listen() {
    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0); if (listen_fd_ < 0) return false;
    ::fcntl(listen_fd_, F_SETFL, ::fcntl(listen_fd_, F_GETFL, 0) | O_NONBLOCK);
    const auto spath = sock_dir_ / ("node-" + std::to_string(self_) + ".sock"); ::unlink(spath.c_str());
    sockaddr_un addr{}; addr.sun_family = AF_UNIX; if (spath.string().size() >= sizeof(addr.sun_path)) return false;
    std::strncpy(addr.sun_path, spath.c_str(), sizeof(addr.sun_path) - 1);
    return ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 && ::listen(listen_fd_, 32) == 0;
  }
  static bool io_all(int fd, void* p, std::size_t n, bool send_mode, int timeout_ms = 150) {
    for (std::size_t off = 0; off < n;) {
      pollfd pfd{fd, static_cast<short>(send_mode ? POLLOUT : POLLIN), 0};
      if (::poll(&pfd, 1, timeout_ms) <= 0) return false;
      ssize_t r = send_mode ? ::send(fd, static_cast<const char*>(p) + off, n - off, 0) : ::recv(fd, static_cast<char*>(p) + off, n - off, 0);
      if (r <= 0) { if (r < 0 && errno == EINTR) continue; return false; }
      off += static_cast<std::size_t>(r);
    }
    return true;
  }
  static bool write_frame(int fd, std::span<const Byte> d) {
    std::uint32_t l = static_cast<std::uint32_t>(d.size());
    std::uint8_t h[4]{static_cast<Byte>(l), static_cast<Byte>(l >> 8), static_cast<Byte>(l >> 16), static_cast<Byte>(l >> 24)};
    return io_all(fd, h, 4, true) && io_all(fd, const_cast<Byte*>(d.data()), d.size(), true);
  }
  static std::optional<Bytes> read_frame(int fd, int timeout_ms) {
    std::uint8_t h[4]{}; if (!io_all(fd, h, 4, false, timeout_ms)) return std::nullopt;
    std::uint32_t l = static_cast<std::uint32_t>(h[0]) | (static_cast<std::uint32_t>(h[1]) << 8) | (static_cast<std::uint32_t>(h[2]) << 16) | (static_cast<std::uint32_t>(h[3]) << 24);
    if (l > 2 * 1024 * 1024) return std::nullopt;
    Bytes buf(l); return io_all(fd, buf.data(), l, false, timeout_ms) ? std::optional<Bytes>{std::move(buf)} : std::nullopt;
  }
  void set_handler(RaftGroup* g) { handler_ = g; }
  ports::Status submit(const RpcRequestView& req, RpcCompletionSink* sink) override {
    auto it = peer_map_.find(req.identity.peer_uuid); if (it == peer_map_.end()) return ports::Status::failure(PortErrc::not_found, "unknown peer");
    outbound_.push_back({it->second, req.identity, req.message_type, Bytes(req.payload.begin(), req.payload.end()), sink}); return ports::Status::success();
  }
  ports::Status cancel(const RpcRequestIdentity&) override { return ports::Status::success(); }
  ports::Result<std::size_t> pump(std::uint64_t now_ns, std::size_t max_work) override {
    std::size_t work = 0;
    for (; work < max_work && listen_fd_ >= 0; ++work) {
      int cfd = ::accept(listen_fd_, nullptr, nullptr); if (cfd < 0) break;
      if (auto f = read_frame(cfd, 100); f && handler_) if (auto r = handler_->handle_incoming_wire_frame(*f, now_ns)) (void)write_frame(cfd, r.value);
      ::close(cfd);
    }
    for (std::deque<Pending> todo = std::move(outbound_); !todo.empty() && work < max_work; ++work) {
      auto p = std::move(todo.front()); todo.pop_front();
      const auto spath = sock_dir_ / ("node-" + std::to_string(p.to) + ".sock"); int sfd = ::socket(AF_UNIX, SOCK_STREAM, 0); bool ok = false; Bytes rb;
      if (sfd >= 0) {
        sockaddr_un addr{}; addr.sun_family = AF_UNIX; std::strncpy(addr.sun_path, spath.c_str(), sizeof(addr.sun_path) - 1);
        if (::connect(sfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 && write_frame(sfd, p.payload))
          if (auto rf = read_frame(sfd, 150)) { rb = std::move(*rf); ok = true; }
        ::close(sfd);
      }
      if (p.sink) p.sink->on_rpc_completion(RpcCompletion{p.id, ok ? PortErrc::none : PortErrc::unavailable, p.msg_type, std::move(rb)});
    }
    return ports::Result<std::size_t>::success(work);
  }
  bool is_peer_connected(const Uuid&) const noexcept override { return true; }
  ports::Result<RpcPeerStats> peer_stats(const Uuid&) const override { return ports::Result<RpcPeerStats>::success(RpcPeerStats{0, 0, 64, 64, true, true}); }
  ports::Status grant_credits(const Uuid&, RpcLane, std::size_t) override { return ports::Status::success(); }
  ports::Status close_connections_for_issuer(const Digest256&) override { return ports::Status::success(); }
  ports::Status close_connections_for_serial(std::span<const Byte>) override { return ports::Status::success(); }
 private:
  struct Pending { NodeId to{}; RpcRequestIdentity id{}; std::uint16_t msg_type{}; Bytes payload; RpcCompletionSink* sink{nullptr}; };
  NodeId self_; std::filesystem::path sock_dir_; std::map<Uuid, NodeId> peer_map_; int listen_fd_{-1}; RaftGroup* handler_{nullptr}; std::deque<Pending> outbound_;
};

void test_multiprocess_sigkill_leader_reelection_and_zero_loss() {
  TempDir dir("hfs-raft-mproc");
  const auto sock_dir = dir.path() / "socks"; REQUIRE(std::filesystem::create_directories(sock_dir));
  const std::vector<NodeId> ids{1, 2, 3}; const auto voters = make_voters(ids);
  int c2p[3][2], p2c[3][2]; pid_t pids[3]{-1, -1, -1};
  for (int i = 0; i < 3; ++i) { REQUIRE(::pipe(c2p[i]) == 0); REQUIRE(::pipe(p2c[i]) == 0); }
  struct ChildGuard { pid_t* pids; ~ChildGuard() { for (int i = 0; i < 3; ++i) if (pids[i] > 0) { ::kill(pids[i], SIGKILL); int st = 0; ::waitpid(pids[i], &st, 0); } } } guard{pids};
  auto run_child = [&](int idx) -> int {
    ::close(c2p[idx][0]); ::close(p2c[idx][1]);
    const NodeId id = ids[idx]; std::map<Uuid, NodeId> pm; std::vector<PeerEndpoint> eps;
    for (auto o : ids) if (o != id) { pm[make_uuid(static_cast<std::uint8_t>(o))] = o; eps.push_back({o, make_uuid(static_cast<std::uint8_t>(o))}); }
    UnixSocketTransport tr(id, sock_dir, std::move(pm)); if (!tr.bind_listen()) return 2;
    RaftGroupConfig cfg; cfg.scope = make_scope(); cfg.self_id = id; cfg.self_peer_uuid = make_uuid(static_cast<std::uint8_t>(id));
    cfg.peers = std::move(eps); cfg.initial_voters = voters; cfg.state_dir = dir.path() / ("node-" + std::to_string(id));
    cfg.election_timeout_ns = 350'000'000ULL; cfg.transport = &tr;
    auto g_res = RaftGroup::open(std::move(cfg)); if (!g_res) return 3;
    auto& g = g_res.value(); tr.set_handler(g.get());
    const auto start = boottime_now_ns(); std::uint64_t last_el = 0; bool p1 = false, p2 = false;
    while (true) {
      const auto now = boottime_now_ns(); tr.pump(now, 32); g->tick(now);
      if (id == 1 && !p1 && now - start > 120'000'000ULL) {
        if (g->role() != RaftRole::leader && now - last_el > 150'000'000ULL) { last_el = now; g->start_election_or_prevote(now); }
        else if (g->role() == RaftRole::leader && g->propose(make_prop(77, 1, {'p', 'r', 'e'}))) {
          p1 = true;
          for (int k = 0; k < 6; ++k) { std::this_thread::sleep_for(std::chrono::milliseconds(20)); g->tick(boottime_now_ns()); tr.pump(boottime_now_ns(), 32); }
          const char m = 'R'; (void)::write(c2p[idx][1], &m, 1);
        }
      }
      if (id == 2 && g->role() != RaftRole::leader) {
        const auto c = g->last_leader_contact_ns();
        if (g->commit_index() >= 1 && c > 0 && now > c + 400'000'000ULL && now - last_el > 150'000'000ULL) { last_el = now; g->start_election_or_prevote(now); }
      }
      if (id == 2 && g->role() == RaftRole::leader && !p2 && g->propose(make_prop(78, 2, {'p', 'o', 's', 't'})) && g->commit_index() >= 2) {
        p2 = true; const char m = 'D'; (void)::write(c2p[idx][1], &m, 1);
      }
      pollfd pfd{p2c[idx][0], POLLIN, 0};
      if (::poll(&pfd, 1, 0) > 0) { char cmd = 0; if (::read(p2c[idx][0], &cmd, 1) > 0 && cmd == 'Q') break; }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return 0;
  };
  for (int i = 0; i < 3; ++i) {
    pid_t pid = ::fork(); REQUIRE(pid >= 0);
    if (pid == 0) { std::signal(SIGPIPE, SIG_IGN); _exit(run_child(i)); }
    pids[i] = pid; ::close(c2p[i][1]); ::close(p2c[i][0]);
  }
  char ch = 0; pollfd rfd{c2p[0][0], POLLIN, 0}; REQUIRE(::poll(&rfd, 1, 10000) > 0 && ::read(c2p[0][0], &ch, 1) == 1 && ch == 'R');
  const auto kill_t0 = std::chrono::steady_clock::now();
  REQUIRE(::kill(pids[0], SIGKILL) == 0); int st0 = 0; REQUIRE(::waitpid(pids[0], &st0, 0) == pids[0]); pids[0] = -1;
  pollfd dfd{c2p[1][0], POLLIN, 0}; REQUIRE(::poll(&dfd, 1, 2000) > 0 && ::read(c2p[1][0], &ch, 1) == 1 && ch == 'D');
  REQUIRE(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - kill_t0).count() < 2000);
  for (int i = 1; i < 3; ++i) { const char q = 'Q'; (void)::write(p2c[i][1], &q, 1); int st = 0; REQUIRE(::waitpid(pids[i], &st, 0) == pids[i]); pids[i] = -1; REQUIRE(WIFEXITED(st) && WEXITSTATUS(st) == 0); }
  for (int i = 0; i < 3; ++i) { ::close(c2p[i][0]); ::close(p2c[i][1]); }
  auto log1 = DurableLog::open(dir.path() / "node-1" / "raft.wal"), log2 = DurableLog::open(dir.path() / "node-2" / "raft.wal");
  REQUIRE(log1 && log1.value->commit_index() >= 1 && log2 && log2.value->commit_index() >= 2);
}

void test_prevote_and_checkquorum_prevent_disruption() {
  SimCluster sim({1, 2, 3}); sim.elect(0); const Term term_before = sim.groups[0]->current_term();
  sim.net.isolate(3, {1, 2, 3}, true);
  for (int i = 0; i < 5; ++i) { sim.tick_all(100'000'000ULL, 6); sim.groups[2]->start_election_or_prevote(sim.sim_now_ns); sim.net.pump_all(sim.sim_now_ns, 128); }
  REQUIRE(sim.groups[2]->current_term() == term_before && sim.groups[2]->role() == RaftRole::pre_candidate && sim.groups[0]->role() == RaftRole::leader);
  sim.net.isolate(3, {1, 2, 3}, false); sim.tick_all(100'000'000ULL, 4);
  REQUIRE(sim.groups[0]->role() == RaftRole::leader && sim.groups[0]->current_term() == term_before && sim.groups[2]->role() == RaftRole::follower);
  sim.net.isolate(1, {1, 2, 3}, true); sim.sim_now_ns += kElectionTimeoutMaxNs; sim.groups[0]->tick(sim.sim_now_ns);
  REQUIRE(sim.groups[0]->role() == RaftRole::follower && !sim.groups[0]->lease_valid(sim.sim_now_ns));
}

void test_suspend_pause_invalidates_lease_and_readindex_fallback() {
  SimCluster sim({1, 2, 3}); sim.elect(0); sim.tick_all(50'000'000ULL, 3);
  REQUIRE(sim.groups[0]->lease_valid(sim.sim_now_ns) && sim.groups[0]->verify_read_barrier(make_scope(), sim.sim_now_ns));
  REQUIRE(sim.groups[0]->lease_deadline_ns() <= sim.sim_now_ns + kMaxLeaderLeaseNs && !sim.groups[0]->lease_valid(sim.sim_now_ns + kMaxLeaderLeaseNs + 1));
  sim.sim_now_ns += 150'000'000ULL; sim.groups[0]->tick(sim.sim_now_ns);
  REQUIRE(!sim.groups[0]->lease_valid(sim.sim_now_ns));
  auto barrier = sim.groups[0]->verify_read_barrier(make_scope(), sim.sim_now_ns);
  REQUIRE(!barrier && barrier.error().code == PortErrc::quorum_unavailable);
  REQUIRE(sim.groups[0]->trigger_read_index(sim.sim_now_ns)); sim.net.pump_all(sim.sim_now_ns, 64);
  REQUIRE(sim.groups[0]->verify_read_barrier(make_scope(), sim.sim_now_ns) && !sim.groups[1]->verify_read_barrier(make_scope(), sim.sim_now_ns));
}

void test_50k_entries_compacted_and_throttled_install_snapshot() {
  SimCluster sim({1, 2, 3}, false, 512ULL * 1024ULL, 65536U); sim.elect(0); sim.net.isolate(3, {1, 2, 3}, true);
  for (int b = 0; b < 100; ++b) {
    std::vector<Bytes> cmds; cmds.reserve(500);
    for (int j = 0; j < 500; ++j) { const int idx = b * 500 + j; cmds.push_back(Bytes{'k', static_cast<Byte>(idx & 0xff), static_cast<Byte>((idx >> 8) & 0xff)}); }
    REQUIRE(sim.groups[0]->propose_batch(cmds)); sim.sim_now_ns += 10'000'000ULL;
  }
  REQUIRE(sim.groups[0]->commit_index() == 50000);
  const auto sz_before = sim.groups[0]->wal_file_size();
  REQUIRE(sim.groups[0]->compact_log(50000) && sim.groups[0]->wal_file_size() < sz_before && sim.groups[0]->wal_file_size() <= 1024 && sim.groups[0]->base_index() == 50000);
  std::filesystem::remove_all(sim.dir.path() / "node-3");
  sim.open_idx(2, {1, 2, 3}, make_voters({1, 2, 3}), false); sim.net.isolate(3, {1, 2, 3}, false);
  const auto ctrl_before = sim.groups[0]->control_rpcs_sent();
  for (int r = 0; r < 40 && sim.groups[2]->last_index() < 50000; ++r) sim.tick_all(100'000'000ULL, 1);
  REQUIRE(sim.groups[2]->base_index() == 50000 && sim.groups[2]->commit_index() == 50000 && sim.groups[0]->snapshot_bytes_sent() > 0 && sim.groups[0]->control_rpcs_sent() > ctrl_before);
}

void test_joint_consensus_cutpoint_crashes_hfsc_22() {
  SimCluster sim({1, 2, 3}); sim.elect(0);
  auto repl = VoterSet::create({make_voter(1), make_voter(2), make_voter(4)}); REQUIRE(repl);
  auto m_joint = sim.groups[0]->membership(); REQUIRE(m_joint.begin_change(repl.value(), ChangeReview{"rev-1", 1, 1, 0}, 0));
  auto bad_stable = Membership::create(make_voters({4, 5, 6}), 2); REQUIRE(bad_stable);
  auto r_bad = sim.groups[0]->submit_joint_config(make_scope(), bad_stable.value().encode_binary());
  REQUIRE(!r_bad && r_bad.error().code == PortErrc::invalid_argument);
  auto r_p22 = sim.groups[0]->propose(make_prop(22, 1, bad_stable.value().encode_binary(), 22));
  REQUIRE(!r_p22 && r_p22.error().code == PortErrc::invalid_argument && sim.groups[0]->last_index() == 0);
  REQUIRE(!sim.groups[0]->propose_batch({make_hfsc_cmd(23, 1, 22, bad_stable.value().encode_binary())}) && sim.groups[0]->last_index() == 0);
  auto dis_m = sim.groups[0]->membership(); REQUIRE(dis_m.begin_joint_transition(bad_stable.value().current(), 1));
  auto r_dis = sim.groups[0]->submit_joint_config(make_scope(), dis_m.encode_binary());
  REQUIRE(!r_dis && r_dis.error().code == PortErrc::quorum_unavailable && sim.groups[0]->membership().phase() == MembershipPhase::stable);

  auto forged_bin = m_joint.encode_binary(); forged_bin[9] |= 2U;
  auto f_cmd = make_hfsc_cmd(24, 1, 22, forged_bin, format::kBaseV11Feature | format::kJointConsensusFeature);
  REQUIRE(sim.groups[1]->handle_incoming_wire_frame(wrap_msg(2, 25, kRpcAppendRequest, encode_rpc_append_request(AppendRequest{1, 1, 0, 0, {LogEntry{1, 1, f_cmd}}, 0})), sim.sim_now_ns));
  REQUIRE(sim.groups[1]->commit_index() == 0 && !sim.groups[1]->membership().joint_configuration_committed());

  sim.net.isolate(1, {1, 2, 3}, true);
  auto r_iso = sim.groups[0]->submit_joint_config(make_scope(), forged_bin);
  REQUIRE(!r_iso && r_iso.error().code == PortErrc::quorum_unavailable && sim.groups[0]->membership().phase() == MembershipPhase::stable);

  sim.net.isolate(1, {1, 2, 3}, false);
  std::atomic<bool> stop_reader{false};
  std::thread reader([&]() { while (!stop_reader.load(std::memory_order_relaxed)) REQUIRE(sim.groups[0]->membership().epoch() >= 1); });
  auto r_ok = sim.groups[0]->submit_joint_config(make_scope(), forged_bin);
  stop_reader.store(true, std::memory_order_relaxed); reader.join(); REQUIRE(r_ok);
  sim.tick_all(100'000'000ULL, 4);
  REQUIRE(sim.groups[0]->membership().phase() == MembershipPhase::stable && sim.groups[0]->membership().epoch() == 2);
  REQUIRE(sim.groups[0]->membership().current().contains(4) && !sim.groups[0]->membership().current().contains(3));
  sim.open_idx(0, {1, 2, 3}, make_voters({1, 2, 3}), false);
  REQUIRE(sim.groups[0]->membership().epoch() == 2 && sim.groups[0]->membership().current().contains(4));
  REQUIRE(sim.groups[0]->compact_log(sim.groups[0]->commit_index()));
  sim.open_idx(0, {1, 2, 3}, make_voters({1, 2, 3}), false);
  REQUIRE(sim.groups[0]->membership().epoch() == 2 && sim.groups[0]->membership().current().contains(4));
}

void test_remediation_regressions() {
  auto make_snap = [](LogIndex idx, Term t, std::uint64_t ep, const std::filesystem::path& p, Bytes d = {'s'}) {
    raft_ckpt::SerializedSnapshotBackend b([d]() { return raft_ckpt::Result<Bytes>::success(d); }, [](std::span<const Byte>) { return raft_ckpt::Status{}; });
    auto r = b.create_snapshot(idx, t, ep, p); REQUIRE(r); return std::move(r).value();
  };
  auto send_snap = [](RaftGroup& g, NodeId dst, NodeId ldr, Term t, const raft_ckpt::SnapshotBundle& b, Bytes mb, std::uint64_t now,
                      const platform::crypto::Ed25519KeyPair* kp = nullptr, std::uint64_t ke = 0, std::optional<format::QuorumCertV21> mc = std::nullopt) {
    RpcInstallSnapshotRequest sreq{t, ldr, raft_ckpt::make_snapshot_chunks(b)[0], std::move(mb), ke, {}, std::move(mc)};
    if (kp) sreq.sender_sig = platform::crypto::ed25519_sign(kp->seed, std::span<const Byte>(install_snapshot_signing_digest(make_scope().cluster_uuid, sreq))).value();
    auto r = g.handle_incoming_wire_frame(wrap_msg(dst, 72, kRpcInstallSnapshotRequest, encode_rpc_install_snapshot_request(sreq)), now);
    REQUIRE(r); return decode_rpc_install_snapshot_response(unwrap_raft_wire_envelope(r.value).value.second).value;
  };
  auto send_qc = [](RaftGroup& g, NodeId dst, Term t, const format::QuorumCertV21& qc, std::uint64_t now) {
    auto enc = encode_rpc_certify_qc_request({t, qc}); REQUIRE(enc);
    auto r = g.handle_incoming_wire_frame(wrap_msg(dst, 73, kRpcCertifyQcRequest, enc.value), now);
    REQUIRE(r); return decode_rpc_certify_qc_response(unwrap_raft_wire_envelope(r.value).value.second).value;
  };

  // 1. Asymmetric PreVote, QuorumProof, CertifyQc, ReadIndex, & rogue/H3 RPCs.
  {
    SimCluster sim({1, 2, 3}); sim.elect(0);
    REQUIRE(sim.groups[0]->propose(make_prop(30, 1, {'a'}))); sim.tick_all(50'000'000ULL, 2);
    const Term t0 = sim.groups[0]->current_term();
    sim.net.isolate(3, {2}, true); sim.tick_all(100'000'000ULL, 8);
    sim.groups[2]->start_election_or_prevote(sim.sim_now_ns); sim.net.pump_all(sim.sim_now_ns, 64);
    REQUIRE(sim.groups[0]->role() == RaftRole::leader && sim.groups[0]->current_term() == t0 && sim.groups[2]->role() == RaftRole::pre_candidate && sim.groups[2]->current_term() == t0);
    sim.net.isolate(3, {2}, false);
    const auto fp = sim.groups[1]->current_quorum_proof(), pre_proof = sim.groups[0]->current_quorum_proof();
    REQUIRE(fp.acks == 0 && fp.lease_deadline_boottime_ns == 0 && !sim.groups[1]->verify_quorum_proof(fp, sim.sim_now_ns));
    REQUIRE(sim.groups[0]->verify_quorum_proof(pre_proof, sim.sim_now_ns) && !sim.groups[0]->verify_quorum_proof(pre_proof, sim.sim_now_ns + 150'000'000ULL));

    for (bool tamper_mask : {false, true}) {
      sim.net.on_response = [&](const LoopbackNetwork::QueuedMsg& qm, const Bytes& raw) -> std::optional<Bytes> {
        if (qm.to != 3 || qm.msg_type != kRpcCertifyQcRequest) return std::nullopt;
        auto unw = unwrap_raft_wire_envelope(raw); if (!unw) return std::nullopt;
        auto dr = decode_rpc_certify_qc_response(unw.value.second); if (!dr) return std::nullopt;
        dr.value.granted = true;
        if (tamper_mask) dr.value.signer.config_role_mask = 0xFF; else { dr.value.signer.node_id = 2; dr.value.signer.ed25519_sig[0] ^= 0xFF; }
        return wrap_raft_wire_envelope(make_scope().cluster_uuid, make_uuid(3), make_uuid(9), qm.identity.sequence, kRpcCertifyQcResponse, encode_rpc_certify_qc_response(dr.value)).value;
      };
      auto qc_ok = sim.groups[0]->certify_quorum_cert(make_scope(), make_qc_tmpl(0x33)); sim.net.on_response = nullptr;
      REQUIRE(qc_ok && qc_ok.value().signers.size() >= 2);
    }

    const auto foreign = make_uuid(0xFE);
    REQUIRE(!sim.groups[0]->handle_incoming_wire_frame(wrap_msg(1, 70, kRpcReadIndexRequest, encode_rpc_read_index_request({t0 + 300, 1, 1}), foreign), sim.sim_now_ns));
    auto r_ri = sim.groups[0]->handle_incoming_wire_frame(wrap_msg(1, 71, kRpcReadIndexRequest, encode_rpc_read_index_request({t0 + 100, 99, 1})), sim.sim_now_ns);
    REQUIRE(r_ri && !decode_rpc_read_index_response(unwrap_raft_wire_envelope(r_ri.value).value.second).value.ok);
    REQUIRE(!send_snap(*sim.groups[0], 1, 99, t0 + 200, make_snap(50, t0 + 200, 1, sim.dir.path() / "sb0"), {}, sim.sim_now_ns).accepted);
    auto fqc = make_qc_tmpl(0x11); fqc.cluster_uuid = foreign; fqc.raft_term = t0 + 300; fqc.committed_index = 1;
    fqc.old_config_digest = sim.groups[0]->membership().current().config_digest();
    auto fsig = format::sign_quorum_cert_entry(fqc, 1, 1, format::kQuorumRoleOld, std::span<const Byte, 32>(sim.keypairs[0].seed.data(), 32));
    REQUIRE(fsig); fqc.signers.push_back(fsig.value());
    auto fqc_enc = encode_rpc_certify_qc_request({t0 + 300, fqc}); REQUIRE(fqc_enc);
    auto r_fqc = sim.groups[0]->handle_incoming_rpc(kRpcCertifyQcRequest, fqc_enc.value, sim.sim_now_ns);
    REQUIRE(r_fqc && !decode_rpc_certify_qc_response(unwrap_raft_wire_envelope(r_fqc.value).value.second).value.granted);
    fqc.cluster_uuid = make_scope().cluster_uuid; fqc.raft_term = UINT64_MAX; fqc.signers = {{99, 1, format::kQuorumRoleOld, {1}}};
    REQUIRE(!send_qc(*sim.groups[0], 1, UINT64_MAX, fqc, sim.sim_now_ns).granted);
    REQUIRE(sim.groups[0]->role() == RaftRole::leader && sim.groups[0]->current_term() == t0);

    sim.net.on_response = [&](const LoopbackNetwork::QueuedMsg& qm, const Bytes& raw) -> std::optional<Bytes> {
      if (qm.to != 2 || qm.msg_type != kRpcVoteRequest) return std::nullopt;
      auto dr = decode_rpc_vote_response(unwrap_raft_wire_envelope(raw).value.second); dr.value.response = {t0 + 50, 3, true};
      return wrap_msg(3, 74, kRpcVoteResponse, encode_rpc_vote_response(dr.value));
    };
    sim.groups[2]->start_election_or_prevote(sim.sim_now_ns); sim.net.pump_all(sim.sim_now_ns, 32);
    sim.net.on_response = nullptr; REQUIRE(sim.groups[2]->current_term() == t0);

    REQUIRE(sim.groups[0]->propose(make_prop(75, 2, {'b'}))); sim.tick_all(50'000'000ULL, 2);
    auto m_h3 = Membership::create(make_voters({1, 3, 4}), 2); REQUIRE(m_h3);
    REQUIRE(!send_snap(*sim.groups[2], 3, 1, t0, make_snap(1, t0, 2, sim.dir.path() / "sbh3"), m_h3.value().encode_binary(), sim.sim_now_ns).accepted);
    sim.open_idx(2, {1, 2, 3}, make_voters({1, 2, 3}), false);
    REQUIRE(sim.groups[2]->base_index() == 0 && sim.groups[2]->commit_index() == 2 && sim.groups[2]->last_index() == 2 && sim.groups[2]->last_applied_index(make_scope()) == 2);

    // C1 (H1f): Unauthenticated / single-voter / chunk-data-tampered InstallSnapshot must not depose leader or advance term.
    auto m_forged = Membership::create(make_voters({1, 98, 99}), 2); REQUIRE(m_forged);
    auto m_ev3 = Membership::create(make_voters({1, 3, 99}), 2); REQUIRE(m_ev3);
    auto h1f_99 = send_snap(*sim.groups[0], 1, 99, UINT64_MAX, make_snap(3, UINT64_MAX, 2, sim.dir.path() / "sf99", {}), m_forged.value().encode_binary(), sim.sim_now_ns);
    auto h1f_3 = send_snap(*sim.groups[0], 1, 3, UINT64_MAX, make_snap(3, UINT64_MAX, 2, sim.dir.path() / "sf3", {}), m_ev3.value().encode_binary(), sim.sim_now_ns, &sim.keypairs[2], 1);
    REQUIRE(!h1f_99.accepted && !h1f_99.done && !h1f_3.accepted && !h1f_3.done);
    // C1d-data-tamper + Minor Finding 2 (bogus cert on !memb_changes) + Minor Finding 5 (multi-epoch rotated key).
    {
      auto b_t = make_snap(3, t0 + 1, 1, sim.dir.path() / "sdt", {'o', 'k'});
      RpcInstallSnapshotRequest dt{t0 + 1, 3, raft_ckpt::make_snapshot_chunks(b_t)[0], {}, 1, {}};
      dt.sender_sig = platform::crypto::ed25519_sign(sim.keypairs[2].seed, std::span<const Byte>(install_snapshot_signing_digest(make_scope().cluster_uuid, dt))).value();
      dt.chunk.data[0] ^= 0xFF;
      auto r_dt = sim.groups[0]->handle_incoming_wire_frame(wrap_msg(1, 76, kRpcInstallSnapshotRequest, encode_rpc_install_snapshot_request(dt)), sim.sim_now_ns);
      REQUIRE(r_dt && !decode_rpc_install_snapshot_response(unwrap_raft_wire_envelope(r_dt.value).value.second).value.accepted);
      auto bogus_qc = make_qc_tmpl(0x44); bogus_qc.cert_kind = format::QuorumCertKind::cft_joint_old_new;
      bogus_qc.raft_term = t0; bogus_qc.committed_index = 1; bogus_qc.config_epoch = 1;
      bogus_qc.old_config_digest.fill(1); bogus_qc.new_config_digest.fill(2); bogus_qc.new_quorum_min = 2; bogus_qc.signers = {{1, 1, format::kQuorumRoleOld, {1}}};
      REQUIRE(format::encode_quorum_cert_v21(bogus_qc) && !send_snap(*sim.groups[0], 1, 3, t0, b_t, {}, sim.sim_now_ns, &sim.keypairs[2], 1, bogus_qc).accepted);
      auto rot_keys = sim.voter_keys; rot_keys[1].revoked = true; rot_keys.push_back({2, 2, sim.keypairs[1].public_key, false});
      sim.open_idx(2, {1, 2, 3}, make_voters({1, 2, 3}), false, 4ULL * 1024ULL * 1024ULL, 64U, nullptr, rot_keys);
      REQUIRE(send_snap(*sim.groups[2], 3, 2, t0, make_snap(5, t0, 1, sim.dir.path() / "srot", {0, 0, 0, 0}), {}, sim.sim_now_ns, &sim.keypairs[1], 2).done);
    }
    REQUIRE(sim.groups[0]->role() == RaftRole::leader && sim.groups[0]->current_term() == t0 && sim.groups[0]->membership().epoch() == 1 && !sim.groups[0]->membership().current().contains(99));

    REQUIRE(sim.groups[0]->trigger_read_index(sim.sim_now_ns)); sim.net.pump_all(sim.sim_now_ns, 64);
    REQUIRE(sim.groups[0]->verify_read_barrier(make_scope(), sim.sim_now_ns) && !sim.groups[0]->verify_read_barrier(make_scope(), 0));
    sim.net.isolate(1, {1, 2, 3}, true); sim.sim_now_ns += 200'000'000ULL; sim.groups[0]->tick(sim.sim_now_ns);
    REQUIRE(!sim.groups[0]->verify_read_barrier(make_scope(), sim.sim_now_ns));
    const auto post_proof = sim.groups[0]->current_quorum_proof();
    REQUIRE(post_proof.lease_deadline_boottime_ns == 0 && !sim.groups[0]->verify_quorum_proof(post_proof, sim.sim_now_ns) && !sim.groups[0]->verify_quorum_proof(pre_proof, sim.sim_now_ns));

    auto rogue = make_qc_tmpl(0x11); rogue.raft_term = sim.groups[1]->current_term(); rogue.committed_index = 999999;
    rogue.config_epoch = sim.groups[1]->membership().epoch(); rogue.old_config_digest = sim.groups[1]->membership().current().config_digest();
    auto rsig = format::sign_quorum_cert_entry(rogue, 1, 1, format::kQuorumRoleOld, std::span<const Byte, 32>(sim.keypairs[0].seed.data(), 32));
    REQUIRE(rsig); rogue.signers.push_back(rsig.value());
    REQUIRE(!send_qc(*sim.groups[1], 2, rogue.raft_term, rogue, sim.sim_now_ns).granted);
  }

  // 2. 2/2 CP propose_batch() fast-fails + UINT64_MAX term overflow guard.
  {
    SimCluster sim2({1, 2}); sim2.elect(0); sim2.net.isolate(2, {1, 2}, true);
    auto r = sim2.groups[0]->propose_batch({Bytes{'d'}}); REQUIRE(!r && r.error().code == PortErrc::quorum_unavailable && sim2.groups[0]->last_index() == 0);
    TempDir td("hfs-maxterm");
    { auto l = DurableLog::open(td.path() / "raft.wal"); REQUIRE(l && l.value->bind_identity(JournalIdentity{1, 2}) && l.value->persist_hard_state({UINT64_MAX, std::nullopt})); }
    RaftGroupConfig cm; cm.scope = make_scope(); cm.self_id = 1; cm.self_peer_uuid = make_uuid(1); cm.peers = {{2, make_uuid(2)}}; cm.initial_voters = make_voters({1, 2}); cm.state_dir = td.path();
    auto gm = RaftGroup::open(std::move(cm)); REQUIRE(gm); gm.value()->start_election_or_prevote(1000); REQUIRE(gm.value()->current_term() == UINT64_MAX);
  }

  // 3. Multi-chunk InstallSnapshot (restart, voter_id=0 spoof, Probe F1 mismatched rpc_type, & shrink compaction).
  {
    SimCluster sim({1, 2, 3}, false, 1024ULL * 1024ULL, 128U); sim.elect(0);
    auto repl = VoterSet::create({make_voter(1), make_voter(2), make_voter(4)}); REQUIRE(repl);
    auto mj = sim.groups[0]->membership(); REQUIRE(mj.begin_change(repl.value(), ChangeReview{"rev-mc", 1, 1, 0}, 0));
    REQUIRE(sim.groups[0]->submit_joint_config(make_scope(), mj.encode_binary())); sim.tick_all(100'000'000ULL, 4); REQUIRE(sim.groups[0]->membership().epoch() == 2);
    for (int i = 0; i < 40; ++i) REQUIRE(sim.groups[0]->propose(make_prop(static_cast<std::uint8_t>(50 + i), static_cast<std::uint64_t>(i + 1), Bytes(32, 'x'))));
    REQUIRE(sim.groups[0]->compact_log(sim.groups[0]->commit_index()));
    std::filesystem::remove_all(sim.dir.path() / "node-2"); sim.open_idx(1, {1, 2, 3}, make_voters({1, 2, 3}), false, 1024ULL * 1024ULL, 128U);
    int mode = 0;
    sim.net.on_response = [&](const LoopbackNetwork::QueuedMsg& qm, const Bytes& raw) -> std::optional<Bytes> {
      if (qm.to != 2 || qm.msg_type != kRpcInstallSnapshotRequest || mode > 1) return std::nullopt;
      if (mode == 0) {
        mode = 1; auto dr = decode_rpc_install_snapshot_response(unwrap_raft_wire_envelope(raw).value.second).value; dr.voter_id = 0;
        return wrap_raft_wire_envelope(make_scope().cluster_uuid, make_uuid(2), make_uuid(91), qm.identity.sequence, kRpcInstallSnapshotResponse, encode_rpc_install_snapshot_response(dr)).value;
      }
      mode = 2; // [Probe F1]: mismatched rpc_type response must still clear snapshot_inflight.
      return wrap_raft_wire_envelope(make_scope().cluster_uuid, make_uuid(2), make_uuid(92), qm.identity.sequence, kRpcAppendResponse, encode_rpc_append_response({sim.groups[0]->current_term(), 2, false, 0, 1, Errc::log_mismatch})).value;
    };
    sim.tick_all(100'000'000ULL, 3); sim.net.on_response = nullptr; REQUIRE(mode == 2);
    sim.open_idx(1, {1, 2, 3}, make_voters({1, 2, 3}), false, 1024ULL * 1024ULL, 128U);
    for (int r = 0; r < 60 && sim.groups[1]->base_index() < sim.groups[0]->base_index(); ++r) sim.tick_all(100'000'000ULL, 1);
    REQUIRE(sim.groups[1]->base_index() == sim.groups[0]->base_index() && sim.groups[1]->membership().epoch() == 2 && sim.groups[1]->membership().current().contains(4));

    SimCluster sm({1, 2, 3}, false, 4ULL * 1024ULL * 1024ULL, 64U); bool shrink = false;
    auto sb_sm = std::make_shared<raft_ckpt::SerializedSnapshotBackend>(
        [&]() { Bytes b{static_cast<Byte>(shrink ? 60 : 252), 0, 0, 0}; b.resize(shrink ? 64 : 256, 's'); return raft_ckpt::Result<Bytes>::success(std::move(b)); },
        [](std::span<const Byte>) { return raft_ckpt::Status{}; });
    sm.open_idx(0, {1, 2, 3}, make_voters({1, 2, 3}), false, 4ULL * 1024ULL * 1024ULL, 64U, sb_sm);
    sm.elect(0); sm.net.isolate(3, {1, 2, 3}, true);
    REQUIRE(sm.groups[0]->propose(make_prop(81, 1, {'a'})) && sm.groups[0]->compact_log(1));
    std::filesystem::remove_all(sm.dir.path() / "node-3"); sm.open_idx(2, {1, 2, 3}, make_voters({1, 2, 3}), false, 4ULL * 1024ULL * 1024ULL, 64U);
    sm.net.isolate(3, {1, 2, 3}, false); sm.tick_all(50'000'000ULL, 2); shrink = true;
    REQUIRE(sm.groups[0]->propose(make_prop(82, 2, {'b'})) && sm.groups[0]->compact_log(2));
    for (int r = 0; r < 10 && sm.groups[2]->base_index() < 2; ++r) sm.tick_all(50'000'000ULL, 1);
    REQUIRE(sm.groups[2]->base_index() == 2);
  }

  // 4. Joint InstallSnapshot (pending voter 4), atomic failure order, & open() fail-closed.
  {
    SimCluster sim({1, 2, 3}); sim.elect(0);
    auto repl = VoterSet::create({make_voter(1), make_voter(2), make_voter(4)}); REQUIRE(repl);
    auto mj = sim.groups[0]->membership(); REQUIRE(mj.begin_joint_transition(repl.value(), 1));
    REQUIRE(sim.groups[0]->submit_joint_config(make_scope(), mj.encode_binary()));
    REQUIRE(sim.groups[0]->commit_index() == 1 && sim.groups[0]->last_index() == 2 && sim.groups[0]->compact_log(1));
    std::vector<std::unique_ptr<NodeTransport>> xtr; auto g4 = sim.open_extra(4, repl.value(), {1, 2, 4}, xtr);
    for (int r = 0; r < 10 && g4->base_index() < 1; ++r) { sim.sim_now_ns += 50'000'000ULL; sim.groups[0]->tick(sim.sim_now_ns); sim.net.pump_all(sim.sim_now_ns, 64); }
    REQUIRE(g4->base_index() == 1 && g4->membership().phase() == MembershipPhase::joint && g4->membership().pending() && g4->membership().pending()->contains(4));

    SimCluster sim_f({1, 2, 3}); sim_f.elect(0); REQUIRE(sim_f.groups[0]->propose(make_prop(85, 1, {'o', 'k'}))); sim_f.tick_all(50'000'000ULL, 2);
    auto bad_snap = make_snap(10, 1, 2, sim_f.dir.path() / "sb", {'b', 'a', 'd'});
    REQUIRE(!send_snap(*sim_f.groups[2], 3, 1, 1, bad_snap, sim_f.groups[2]->membership().encode_binary(), sim_f.sim_now_ns, &sim_f.keypairs[0], 1).accepted);
    REQUIRE(sim_f.groups[2]->base_index() == 0 && sim_f.groups[2]->commit_index() == 1 && sim_f.groups[2]->last_applied_index(make_scope()) == 1);
    REQUIRE(!std::filesystem::exists(sim_f.dir.path() / "node-3" / "state.ckpt") && !std::filesystem::exists(sim_f.dir.path() / "node-3" / "membership.bin"));
    sim_f.open_idx(2, {1, 2, 3}, make_voters({1, 2, 3}), false);
    REQUIRE(sim_f.groups[2]->base_index() == 0 && sim_f.groups[2]->commit_index() == 1 && sim_f.groups[2]->last_applied_index(make_scope()) == 1);

    auto sb_res = make_snap(10, 1, 2, sim_f.dir.path() / "s"); auto bad_m = Membership::create(repl.value(), 2); REQUIRE(bad_m);
    REQUIRE(!send_snap(*sim_f.groups[2], 3, 1, 1, sb_res, bad_m.value().encode_binary(), sim_f.sim_now_ns, &sim_f.keypairs[0], 1).accepted);
    sim_f.open_idx(2, {1, 2, 3}, make_voters({1, 2, 3}), false);
    REQUIRE(sim_f.groups[2]->base_index() == 0 && sim_f.groups[2]->last_applied_index(make_scope()) == 1 && sim_f.groups[2]->membership().epoch() == 1);

    auto m_jc = Membership::create(make_voters({1, 2, 3}), 1); REQUIRE(m_jc && m_jc.value().begin_joint_transition(repl.value(), 1));
    auto cn_m = m_jc.value(); REQUIRE(cn_m.commit_joint_configuration({1, 2, 3}) && cn_m.finalize_change({1, 2, 3}));
    auto jc_cmd = make_hfsc_cmd(60, 1, 22, m_jc.value().encode_binary(), format::kBaseV11Feature | format::kJointConsensusFeature);
    auto cn_cmd = make_hfsc_cmd(61, 2, 22, cn_m.encode_binary(), format::kBaseV11Feature | format::kJointConsensusFeature);
    REQUIRE(sim_f.groups[1]->handle_incoming_wire_frame(wrap_msg(2, 63, kRpcAppendRequest, encode_rpc_append_request({1, 1, 0, 0, {LogEntry{1, 1, jc_cmd}, LogEntry{2, 1, cn_cmd}}, 1})), sim_f.sim_now_ns));
    REQUIRE(sim_f.groups[1]->compact_log(1));
    REQUIRE(sim_f.groups[1]->handle_incoming_wire_frame(wrap_msg(2, 64, kRpcAppendRequest, encode_rpc_append_request({2, 1, 1, 1, {LogEntry{2, 2, make_hfsc_cmd(62, 3, 1, {'x'})}}, 2})), sim_f.sim_now_ns));
    REQUIRE(sim_f.groups[1]->compact_log(2));
    REQUIRE(!send_snap(*sim_f.groups[1], 2, 1, 2, sb_res, {}, sim_f.sim_now_ns, &sim_f.keypairs[0], 1).accepted);
    REQUIRE(sim_f.groups[1]->base_index() == 2 && sim_f.groups[1]->membership().epoch() == 1);
    {
      TempDir dc("hfs-open-fail");
      {
        auto l = DurableLog::open(dc.path() / "raft.wal"); REQUIRE(l && l.value->bind_identity(make_voters({1, 2, 3}).to_journal_identity(1)));
        auto ck = raft_ckpt::DurableCheckpoint::open(dc.path() / "state.ckpt"); REQUIRE(ck && ck.value()->install(bad_snap.checkpoint, 10, 1));
      }
      RaftGroupConfig co; co.scope = make_scope(); co.self_id = 1; co.self_peer_uuid = make_uuid(1); co.initial_voters = make_voters({1, 2, 3}); co.state_dir = dc.path();
      auto ro = RaftGroup::open(std::move(co)); REQUIRE(!ro && ro.error().code == PortErrc::corrupt_data);
    }
  }

  // 5. DurableLog::compact_prefix crash-safe staging recovery.
  {
    TempDir d("hfs-compact-suffix");
    const auto jpath = d.path() / "raft.wal", spath = d.path() / "raft.wal.staging", bpath = d.path() / "raft.wal.bak";
    {
      auto lres = DurableLog::open(jpath); REQUIRE(lres); auto& l = *lres.value;
      REQUIRE(l.bind_identity(JournalIdentity{1, 2}) && l.persist_hard_state(HardState{1, 1}));
      std::vector<LogEntry> es; for (LogIndex i = 1; i <= 5; ++i) es.push_back(LogEntry{i, 1, Bytes{static_cast<Byte>(i)}});
      REQUIRE(l.append(es) && l.persist_commit(4)); std::filesystem::copy_file(jpath, bpath); REQUIRE(l.compact_prefix(2, 1));
    }
    std::filesystem::rename(jpath, spath); std::filesystem::rename(bpath, jpath);
    auto reopened = DurableLog::open(jpath);
    REQUIRE(reopened && !std::filesystem::exists(spath) && reopened.value->base_index() == 2 && reopened.value->commit_index() == 4 && reopened.value->last_index() == 5);
    REQUIRE(reopened.value->entry_at(3)->command == Bytes{3} && reopened.value->entry_at(5)->command == Bytes{5});
    reopened.value.reset();
    { int fd = ::open(spath.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600); REQUIRE(fd >= 0); (void)::write(fd, "junk", 4); ::close(fd); }
    auto reopened2 = DurableLog::open(jpath);
    REQUIRE(reopened2 && !std::filesystem::exists(spath) && reopened2.value->base_index() == 2 && reopened2.value->commit_index() == 4);
  }

  // 6. Joint spoof, H1/C1, C2 (multi-chunk C_new->lagging C_old w/ restart + clobber + C_old-only keys), & self-removed leader.
  {
    SimCluster s5({1, 2, 3, 4, 5}, true, 4ULL * 1024ULL * 1024ULL, 64U);
    auto v123 = make_voters({1, 2, 3}), v145 = make_voters({1, 4, 5});
    for (std::size_t i = 0; i < 5; ++i) s5.open_idx(i, {1, 2, 3, 4, 5}, i < 3 ? v123 : v145, false, 4ULL * 1024ULL * 1024ULL, 64U);
    s5.elect(0);
    auto m35 = s5.groups[0]->membership(); REQUIRE(m35.begin_joint_transition(v145, 1));
    s5.net.on_response = [&](const LoopbackNetwork::QueuedMsg& qm, const Bytes&) -> std::optional<Bytes> {
      if ((qm.to == 4 || qm.to == 5) && qm.msg_type == kRpcAppendRequest)
        return wrap_msg(qm.to, 93, kRpcAppendResponse, encode_rpc_append_response({s5.groups[0]->current_term(), qm.to, false, 0, 1, Errc::log_mismatch}));
      return std::nullopt;
    };
    REQUIRE(!s5.groups[0]->submit_joint_config(make_scope(), m35.encode_binary()) && s5.groups[0]->membership().phase() == MembershipPhase::joint);
    s5.net.isolate(4, {1, 2, 3, 4, 5}, true); s5.net.isolate(5, {1, 2, 3, 4, 5}, true);
    s5.net.on_response = [&](const LoopbackNetwork::QueuedMsg& qm, const Bytes& raw) -> std::optional<Bytes> {
      if (qm.to != 3) return std::nullopt;
      if (qm.msg_type == kRpcAppendRequest) {
        auto dr = decode_rpc_append_response(unwrap_raft_wire_envelope(raw).value.second).value;
        dr.voter_id = 4; dr.success = true; dr.match_index = s5.groups[0]->last_index();
        return wrap_msg(3, 94, kRpcAppendResponse, encode_rpc_append_response(dr));
      }
      if (qm.msg_type == kRpcReadIndexRequest) {
        auto dr = decode_rpc_read_index_response(unwrap_raft_wire_envelope(raw).value.second).value;
        dr.voter_id = 4; dr.ok = true;
        return wrap_msg(3, 94, kRpcReadIndexResponse, encode_rpc_read_index_response(dr));
      }
      return std::nullopt;
    };
    REQUIRE(!s5.groups[0]->propose(make_prop(97, 1, {'s'})) && s5.groups[0]->commit_index() == 0);
    s5.sim_now_ns += 200'000'000ULL; s5.groups[0]->tick(s5.sim_now_ns);
    REQUIRE(s5.groups[0]->trigger_read_index(s5.sim_now_ns)); s5.net.pump_all(s5.sim_now_ns, 64);
    REQUIRE(!s5.groups[0]->verify_read_barrier(make_scope(), s5.sim_now_ns));
    s5.net.on_response = nullptr; s5.net.isolate(4, {1, 2, 3, 4, 5}, false); s5.net.isolate(5, {1, 2, 3, 4, 5}, false);
    s5.tick_all(50'000'000ULL, 6);
    REQUIRE(s5.groups[0]->membership().phase() == MembershipPhase::stable && s5.groups[0]->membership().epoch() == 2 && s5.groups[0]->membership().current().contains(4));

    const Term th1 = s5.groups[0]->current_term();
    auto m_old1 = Membership::create(v123, 1); REQUIRE(m_old1);
    REQUIRE(!send_snap(*s5.groups[0], 1, 3, UINT64_MAX, make_snap(50, UINT64_MAX, 1, s5.dir.path() / "sbh1", {'h'}), m_old1.value().encode_binary(), s5.sim_now_ns).accepted);
    REQUIRE(s5.groups[0]->role() == RaftRole::leader && s5.groups[0]->current_term() == th1);

    // Forged QuorumCertV21 signed by non-voters {4,5} or 1-voter+1-non-voter {3,4} against C_old={1,2,3} with {1..5} keys must be rejected.
    {
      SimCluster sf({1, 2, 3, 4, 5}, true); for (std::size_t i = 0; i < 5; ++i) sf.open_idx(i, {1, 2, 3, 4, 5}, i < 3 ? v123 : v145, false);
      sf.elect(0); const Term tf = sf.groups[0]->current_term();
      auto mk_hijack = [&](std::vector<NodeId> mems, std::vector<std::size_t> sig_idxs, std::vector<std::uint8_t> roles) {
        auto mh = Membership::create(make_voters(std::move(mems)), 2); REQUIRE(mh);
        auto q = make_qc_tmpl(0); q.cert_kind = format::QuorumCertKind::cft_joint_old_new; q.raft_term = tf; q.committed_index = 1; q.config_epoch = 1; q.new_quorum_min = 2;
        q.old_config_digest = v123.config_digest(); q.new_config_digest = mh.value().current().config_digest(); q.target_digest = q.new_config_digest;
        for (std::size_t k = 0; k != sig_idxs.size(); ++k)
          q.signers.push_back(format::sign_quorum_cert_entry(q, sig_idxs[k] + 1, 1, roles[k], std::span<const Byte, 32>(sf.keypairs[sig_idxs[k]].seed.data(), 32)).value());
        REQUIRE(format::encode_quorum_cert_v21(q));
        return send_snap(*sf.groups[0], 1, 4, UINT64_MAX, make_snap(5, UINT64_MAX, 2, sf.dir.path() / "sfj", {'x'}), mh.value().encode_binary(), sf.sim_now_ns, &sf.keypairs[3], 1, q);
      };
      REQUIRE(!mk_hijack({1, 4, 5}, {3, 4}, {format::kQuorumRoleNew, format::kQuorumRoleNew}).accepted);
      REQUIRE(!mk_hijack({1, 3, 4}, {2, 3}, {format::kQuorumRoleNew, format::kQuorumRoleNew}).accepted);
      REQUIRE(sf.groups[0]->role() == RaftRole::leader && sf.groups[0]->current_term() == tf && sf.groups[0]->membership().epoch() == 1);
    }

    // C2 + [BUG C2-B]: restarted/re-elected C_new leader syncs lagging C_old follower (plus clobber defense & C_old-only keys).
    s5.net.isolate(1, {1, 2, 3, 4, 5}, true); s5.tick_all(100'000'000ULL, 6); s5.elect(3);
    for (int k = 0; k < 3; ++k) REQUIRE(s5.groups[3]->propose(make_prop(static_cast<std::uint8_t>(96 + k), static_cast<std::uint64_t>(k + 1), Bytes(32, 'n'))));
    REQUIRE(s5.groups[3]->compact_log(s5.groups[3]->commit_index()));
    std::vector<format::QuorumVoterKey> cold_keys(s5.voter_keys.begin(), s5.voter_keys.begin() + 3);
    std::filesystem::remove_all(s5.dir.path() / "node-1");
    s5.open_idx(0, {1, 2, 3, 4, 5}, v123, false, 4ULL * 1024ULL * 1024ULL, 64U, nullptr, cold_keys);
    s5.net.isolate(1, {1, 2, 3, 4, 5}, false);
    s5.sim_now_ns += 50'000'000ULL; s5.groups[3]->tick(s5.sim_now_ns); s5.net.pump_all(s5.sim_now_ns, 2);
    auto clobber_ch = raft_ckpt::make_snapshot_chunks(make_snap(9, 9, 2, s5.dir.path() / "sbc2", Bytes(128, 'z')), 64U)[0];
    auto r_clob = s5.groups[0]->handle_incoming_wire_frame(wrap_msg(1, 79, kRpcInstallSnapshotRequest, encode_rpc_install_snapshot_request({9, 99, clobber_ch, m_old1.value().encode_binary()})), s5.sim_now_ns);
    REQUIRE(r_clob && !decode_rpc_install_snapshot_response(unwrap_raft_wire_envelope(r_clob.value).value.second).value.accepted);
    s5.open_idx(0, {1, 2, 3, 4, 5}, v123, false, 4ULL * 1024ULL * 1024ULL, 64U, nullptr, cold_keys);
    s5.open_idx(3, {1, 2, 3, 4, 5}, v145, false, 4ULL * 1024ULL * 1024ULL, 64U); // [BUG C2-B]: restart & re-elect C_new leader 4
    s5.sim_now_ns += kElectionTimeoutMaxNs; s5.elect(3);
    REQUIRE(s5.groups[3]->current_term() > s5.groups[0]->current_term() && s5.groups[0]->base_index() == 0);
    for (int r = 0; r < 24 && s5.groups[0]->base_index() < s5.groups[3]->base_index(); ++r) s5.tick_all(50'000'000ULL, 1);
    REQUIRE(s5.groups[0]->base_index() == s5.groups[3]->base_index() && s5.groups[0]->membership().current().contains(4));
  }
  // C1e partial voter_keys ({1,2,3} only, {1,2,3,4} w/ node 4 down) & [Probe G1] post-failover joint completion.
  {
    auto v123 = make_voters({1, 2, 3}), v145 = make_voters({1, 4, 5});
    for (int mode = 0; mode < 3; ++mode) {
      SimCluster sc({1, 2, 3, 4, 5}, true);
      std::vector<format::QuorumVoterKey> ks = mode == 0 ? std::vector<format::QuorumVoterKey>(sc.voter_keys.begin(), sc.voter_keys.begin() + 3)
          : (mode == 1 ? std::vector<format::QuorumVoterKey>(sc.voter_keys.begin(), sc.voter_keys.begin() + 4) : sc.voter_keys);
      for (std::size_t i = 0; i < 5; ++i) sc.open_idx(i, {1, 2, 3, 4, 5}, i < 3 ? v123 : v145, false, 4ULL * 1024ULL * 1024ULL, 64U, nullptr, ks);
      sc.elect(0);
      if (mode == 1) sc.net.isolate(4, {1, 2, 3, 4, 5}, true);
      if (mode == 2) sc.net.on_response = [&](const LoopbackNetwork::QueuedMsg& qm, const Bytes& raw) -> std::optional<Bytes> {
        if (qm.msg_type != kRpcAppendRequest) return std::nullopt;
        auto dr = decode_rpc_append_response(unwrap_raft_wire_envelope(raw).value.second).value;
        return wrap_msg(qm.to, 98, kRpcAppendResponse, encode_rpc_append_response(dr)); // strip sig -> Probe G1
      };
      auto mj = sc.groups[0]->membership(); REQUIRE(mj.begin_joint_transition(v145, 1));
      REQUIRE(sc.groups[0]->submit_joint_config(make_scope(), mj.encode_binary()));
      if (mode == 2) { REQUIRE(sc.groups[1]->handle_incoming_wire_frame(wrap_msg(2, 99, kRpcAppendRequest, encode_rpc_append_request({sc.groups[0]->current_term(), 1, 1, 1, {}, 1})), sc.sim_now_ns)); sc.net.on_response = nullptr; sc.net.isolate(1, {1, 2, 3, 4, 5}, true); sc.sim_now_ns += kElectionTimeoutMaxNs; sc.groups[1]->start_election_or_prevote(sc.sim_now_ns); sc.net.pump_all(sc.sim_now_ns, 256); }
      sc.tick_all(50'000'000ULL, 6);
      const auto& ldr = sc.groups[mode == 2 ? 1 : 0];
      REQUIRE(ldr->membership().phase() == MembershipPhase::stable && ldr->membership().epoch() == 2 && ldr->membership().current().contains(5));
    }
  }
  {
    SimCluster sim5({1, 2, 3, 4, 5}, true); sim5.elect(0);
    REQUIRE(sim5.groups[0]->propose(make_prop(95, 1, {'x'})));
    auto m234 = sim5.groups[0]->membership(); REQUIRE(m234.begin_joint_transition(make_voters({2, 3, 4}), 1));
    REQUIRE(sim5.groups[0]->submit_joint_config(make_scope(), m234.encode_binary())); sim5.tick_all(50'000'000ULL, 6);
    REQUIRE(sim5.groups[0]->role() == RaftRole::follower);
    const auto qp0 = sim5.groups[0]->current_quorum_proof(); REQUIRE(qp0.acks == 0 && qp0.lease_deadline_boottime_ns == 0);
    sim5.sim_now_ns += kElectionTimeoutMaxNs; sim5.elect(1); sim5.tick_all(50'000'000ULL, 2);
    const auto qp1 = sim5.groups[1]->current_quorum_proof();
    REQUIRE(qp1.voter_count == 3 && qp1.acks <= qp1.voter_count && sim5.groups[1]->verify_quorum_proof(qp1, sim5.sim_now_ns));
  }
}

void test_voter_modes_edition_gating_and_quorum_cert() {
  auto cp2 = VoterSet::create_for_mode({make_voter(1), make_voter(2)}, false);
  REQUIRE(cp2 && cp2.value().mode() == ClusterMode::two_voter_cp && !cp2.value().service_ha_certified());
  { SimCluster sim2({1, 2}); sim2.elect(0); sim2.net.isolate(2, {1, 2}, true);
    auto refused = sim2.groups[0]->propose(make_prop(5, 1, {'c'})); REQUIRE(!refused && refused.error().code == PortErrc::quorum_unavailable); }
  auto w3 = VoterSet::create_for_mode({make_voter(1), make_voter(2), make_voter(3, VoterRole::external_witness)}, false);
  REQUIRE(w3 && w3.value().mode() == ClusterMode::two_storage_and_witness && w3.value().quorum_size() == 2);
  std::vector<Voter> five; for (NodeId id = 1; id <= 5; ++id) five.push_back(make_voter(id));
  auto denied = VoterSet::create_edition_gated(five, edition::ExtensionCandidate{}); REQUIRE(!denied && denied.error().code == MembershipErrc::unsupported_mode);
  hfs_edition_extension_v1 ext_desc{}; ext_desc.struct_size = HFS_EDITION_EXTENSION_V1_SIZE; ext_desc.abi_version = HFS_EDITION_EXTENSION_ABI_V1;
  ext_desc.decide = [](void*, const hfs_edition_request_v1* prop, hfs_edition_extension_decision_v1* out) -> std::int32_t {
    out->struct_size = HFS_EDITION_DECISION_V1_SIZE; out->abi_version = HFS_EDITION_EXTENSION_ABI_V1;
    out->outcome = HFS_EDITION_EXTENSION_ADMITTED; out->reason = HFS_EDITION_EXTENSION_REASON_NONE; out->validated_storage_node_ceiling = prop->proposed_storage_nodes; return 0;
  };
  auto admitted = VoterSet::create_edition_gated(five, edition::ExtensionCandidate{&ext_desc, edition::ExtensionTrust::trusted});
  REQUIRE(admitted && admitted.value().quorum_size() == 3);
  SimCluster sim5({1, 2, 3, 4, 5}, true); sim5.elect(0);
  REQUIRE(sim5.groups[0]->submit_trust_command(make_scope(), std::vector<Byte>{'r', 'o', 't'}));
  REQUIRE(sim5.groups[0]->last_applied_index(make_scope()) >= 1);
  auto prog = sim5.groups[0]->current_progress(make_scope());
  REQUIRE(prog && prog.value().role == RaftRole::leader && sim5.groups[0]->verify_quorum_proof(sim5.groups[0]->current_quorum_proof(), sim5.sim_now_ns));
  auto tmpl = make_qc_tmpl(0x5A); auto qc = sim5.groups[0]->certify_quorum_cert(make_scope(), tmpl); REQUIRE(qc && qc.value().signers.size() >= 3);
  format::ResolvedVoterConfig rcfg{sim5.groups[0]->membership().current().config_digest(), sim5.voter_keys};
  REQUIRE(format::verify_quorum_cert_v21(qc.value(), tmpl.target_digest, rcfg, std::nullopt, format::kCommunityV2FullMask).code == format::FormatErrc::none);
}
}  // namespace

int main() {
  std::signal(SIGPIPE, SIG_IGN);
  const std::vector<std::pair<const char*, void (*)()>> tests = {
      {"multiprocess SIGKILL leader re-election <2s", test_multiprocess_sigkill_leader_reelection_and_zero_loss},
      {"PreVote and CheckQuorum zero disruption", test_prevote_and_checkquorum_prevent_disruption},
      {"suspend pause lease invalidation and ReadIndex", test_suspend_pause_invalidates_lease_and_readindex_fallback},
      {"50k entries compacted and throttled InstallSnapshot", test_50k_entries_compacted_and_throttled_install_snapshot},
      {"joint consensus HFSC 22 cutpoint crashes", test_joint_consensus_cutpoint_crashes_hfsc_22},
      {"voter modes edition gating and QuorumCertV21", test_voter_modes_edition_gating_and_quorum_cert},
      {"remediation regressions", test_remediation_regressions},
  };
  for (const auto& [name, fn] : tests) {
    try { fn(); std::cout << "PASS: " << name << std::endl; }
    catch (const std::exception& e) { std::cerr << "FAIL: " << name << ": " << e.what() << std::endl; return 1; }
  }
  return 0;
}
