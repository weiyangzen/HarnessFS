#include <harnessfs/raft/w6/certified_authority.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>
#include <unistd.h>

namespace {

namespace ports = harnessfs::platform::ports;
namespace ports_w6 = harnessfs::platform::ports::w6;
namespace fw6 = harnessfs::format::w6;
namespace raft_core = harnessfs::raft::core;
namespace raft_memb = harnessfs::raft::membership;
namespace raft_w6 = harnessfs::raft::w6;

using harnessfs::format::Byte;
using harnessfs::format::Bytes;
using harnessfs::format::Digest256;
using harnessfs::format::Uuid;
using ports::AuthorityScope;
using ports::PortErrc;

#define REQUIRE(cond)                                                                                   \
  do {                                                                                                  \
    if (!(cond)) {                                                                                      \
      throw std::runtime_error(std::string("REQUIRE failed: ") + #cond + " at line " +                  \
                               std::to_string(__LINE__));                                               \
    }                                                                                                   \
  } while (false)

Uuid make_uuid(std::uint8_t hi, std::uint8_t lo) noexcept {
  Uuid u{};
  u[0] = hi;
  u[15] = lo;
  return u;
}

Digest256 make_digest(std::uint8_t tag, std::uint8_t lo = 0U) noexcept {
  Digest256 d{};
  d.fill(tag);
  if (lo != 0U) d[31] = lo;
  return d;
}

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

struct TempDir {
  std::filesystem::path dir;
  explicit TempDir(std::string_view prefix) {
    static std::atomic<std::uint64_t> seq{1U};
    dir = std::filesystem::temp_directory_path() /
          (std::string(prefix) + "-" + std::to_string(::getpid()) + "-" +
           std::to_string(seq.fetch_add(1U)));
    REQUIRE(std::filesystem::create_directories(dir));
  }
  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

struct FakeBoottimeClock {
  std::atomic<std::uint64_t> now_ns{1'000'000'000ULL};
  std::uint64_t operator()() const noexcept { return now_ns.load(); }
  void advance_ms(std::uint64_t ms) noexcept { now_ns.fetch_add(ms * 1'000'000ULL); }
};

class MultiGroupLoopbackFabric {
 public:
  struct QueuedRpc {
    Uuid from_peer{};
    Uuid to_peer{};
    ports::RpcRequestIdentity identity{};
    ports::RpcLane lane{ports::RpcLane::control};
    std::uint16_t msg_type{};
    Bytes payload{};
    ports::RpcCompletionSink* sink{nullptr};
  };

  class PeerTransport final : public ports::RpcTransportPort {
   public:
    PeerTransport(Uuid self_uuid, MultiGroupLoopbackFabric* fabric)
        : self_uuid_(self_uuid), fabric_(fabric) {}

    ports::Status submit(const ports::RpcRequestView& req,
                         ports::RpcCompletionSink* sink) override {
      if (!fabric_->has_peer(req.identity.peer_uuid)) {
        return ports::Status::failure(PortErrc::not_found, "unknown peer uuid");
      }
      fabric_->enqueue(QueuedRpc{
          self_uuid_, req.identity.peer_uuid, req.identity, req.lane, req.message_type,
          Bytes(req.payload.begin(), req.payload.end()), sink});
      return ports::Status::success();
    }
    ports::Status cancel(const ports::RpcRequestIdentity&) override {
      return ports::Status::success();
    }
    ports::Result<std::size_t> pump(std::uint64_t now_ns, std::size_t max_work) override {
      return ports::Result<std::size_t>::success(fabric_->pump_all(now_ns, max_work));
    }
    bool is_peer_connected(const Uuid& peer_uuid) const noexcept override {
      return fabric_->has_peer(peer_uuid) && !fabric_->is_blocked(self_uuid_, peer_uuid);
    }
    ports::Result<ports::RpcPeerStats> peer_stats(const Uuid& peer_uuid) const override {
      const bool conn = is_peer_connected(peer_uuid);
      return ports::Result<ports::RpcPeerStats>::success(
          ports::RpcPeerStats{0U, 0U, 64U, 64U, conn, conn});
    }
    ports::Status grant_credits(const Uuid&, ports::RpcLane, std::size_t) override {
      return ports::Status::success();
    }
    ports::Status close_connections_for_issuer(const Digest256&) override {
      return ports::Status::success();
    }
    ports::Status close_connections_for_serial(std::span<const Byte>) override {
      return ports::Status::success();
    }
    const Uuid& self_uuid() const noexcept { return self_uuid_; }

   private:
    Uuid self_uuid_;
    MultiGroupLoopbackFabric* fabric_;
  };

  void bind_authority(const Uuid& peer_uuid, raft_w6::SmallGroupCertifiedAuthority* auth) {
    std::lock_guard<std::mutex> lk(mu_);
    nodes_[peer_uuid] = auth;
  }

  void unbind_authority(const Uuid& peer_uuid) {
    std::lock_guard<std::mutex> lk(mu_);
    nodes_.erase(peer_uuid);
  }

  bool has_peer(const Uuid& peer_uuid) const {
    std::lock_guard<std::mutex> lk(mu_);
    return nodes_.find(peer_uuid) != nodes_.end();
  }

  void set_partition(const Uuid& a, const Uuid& b, bool blocked) {
    std::lock_guard<std::mutex> lk(mu_);
    const auto edge = std::minmax(a, b);
    if (blocked) blocked_.insert(edge);
    else blocked_.erase(edge);
  }

  bool is_blocked(const Uuid& a, const Uuid& b) const {
    std::lock_guard<std::mutex> lk(mu_);
    return blocked_.find(std::minmax(a, b)) != blocked_.end();
  }

  void enqueue(QueuedRpc msg) {
    std::lock_guard<std::mutex> lk(mu_);
    if (msg.lane == ports::RpcLane::control) control_q_.push_back(std::move(msg));
    else data_q_.push_back(std::move(msg));
  }

  std::size_t pump_all(std::uint64_t now_ns, std::size_t max_work) {
    std::size_t delivered = 0U;
    for (; delivered < max_work; ++delivered) {
      QueuedRpc msg;
      raft_w6::SmallGroupCertifiedAuthority* target = nullptr;
      bool drop = false;
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (!control_q_.empty()) {
          msg = std::move(control_q_.front());
          control_q_.pop_front();
        } else if (!data_q_.empty()) {
          msg = std::move(data_q_.front());
          data_q_.pop_front();
        } else {
          break;
        }
        drop = blocked_.find(std::minmax(msg.from_peer, msg.to_peer)) != blocked_.end();
        if (auto it = nodes_.find(msg.to_peer); it != nodes_.end()) target = it->second;
      }
      if (drop || target == nullptr) {
        if (msg.sink != nullptr) {
          msg.sink->on_rpc_completion(
              ports::RpcCompletion{msg.identity, PortErrc::unavailable, msg.msg_type, {}});
        }
      } else {
        auto resp = target->handle_incoming_wire_frame(msg.payload, now_ns);
        if (msg.sink != nullptr) {
          msg.sink->on_rpc_completion(ports::RpcCompletion{
              msg.identity, resp ? PortErrc::none : PortErrc::unavailable, msg.msg_type,
              resp ? std::move(resp.value) : Bytes{}});
        }
      }
    }
    return delivered;
  }

 private:
  mutable std::mutex mu_;
  std::map<Uuid, raft_w6::SmallGroupCertifiedAuthority*> nodes_;
  std::set<std::pair<Uuid, Uuid>> blocked_;
  std::deque<QueuedRpc> control_q_;
  std::deque<QueuedRpc> data_q_;
};

raft_memb::Voter make_voter(raft_core::NodeId id, std::string_view group_tag) {
  const std::string s = std::string(group_tag) + "-" + std::to_string(id);
  return raft_memb::Voter{
      id, raft_memb::VoterRole::storage, {"host-" + s, "power-" + s, "nvme-" + s}};
}

harnessfs::platform::crypto::Ed25519KeyPair deterministic_kp(std::uint8_t group_id,
                                                             raft_core::NodeId node_id) {
  std::array<Byte, 32> seed{};
  seed[0] = group_id;
  seed[1] = static_cast<Byte>(node_id & 0xFFU);
  for (std::size_t i = 2U; i != seed.size(); ++i) {
    seed[i] = static_cast<Byte>((group_id * 37U + node_id * 17U + i * 13U) & 0xFFU);
  }
  auto kp = harnessfs::platform::crypto::ed25519_from_seed(seed);
  REQUIRE(kp.has_value());
  return std::move(kp).value();
}

struct SmallGroupHarness {
  std::uint8_t group_tag_byte{};
  ports_w6::AuthorityGroupKind kind;
  AuthorityScope initial_scope;
  FakeBoottimeClock* clock{nullptr};
  MultiGroupLoopbackFabric* fabric{nullptr};
  std::filesystem::path base_dir;
  std::vector<raft_core::NodeId> node_ids;
  std::vector<Uuid> peer_uuids;
  std::vector<harnessfs::format::QuorumVoterKey> voter_keys;
  std::vector<std::unique_ptr<MultiGroupLoopbackFabric::PeerTransport>> transports;
  std::vector<std::unique_ptr<raft_w6::SmallGroupCertifiedAuthority>> nodes;

  SmallGroupHarness(std::uint8_t tag_byte, ports_w6::AuthorityGroupKind gkind,
                    AuthorityScope scope, std::size_t voter_count, FakeBoottimeClock* clk,
                    MultiGroupLoopbackFabric* net, const std::filesystem::path& root_dir,
                    std::uint64_t initial_committed = fw6::kFullV22Mask)
      : group_tag_byte(tag_byte),
        kind(gkind),
        initial_scope(scope),
        clock(clk),
        fabric(net),
        base_dir(root_dir / ("grp-" + std::to_string(tag_byte))) {
    std::vector<raft_memb::Voter> raw_voters;
    std::vector<raft_core::PeerEndpoint> endpoints;
    for (std::size_t i = 0U; i != voter_count; ++i) {
      const raft_core::NodeId nid = static_cast<raft_core::NodeId>(i + 1U);
      const Uuid puuid = make_uuid(tag_byte, static_cast<std::uint8_t>(nid));
      auto kp = deterministic_kp(tag_byte, nid);
      node_ids.push_back(nid);
      peer_uuids.push_back(puuid);
      raw_voters.push_back(make_voter(nid, std::to_string(tag_byte)));
      voter_keys.push_back(harnessfs::format::QuorumVoterKey{nid, 1U, kp.public_key, false});
      endpoints.push_back(raft_core::PeerEndpoint{nid, puuid});
      transports.push_back(
          std::make_unique<MultiGroupLoopbackFabric::PeerTransport>(puuid, fabric));
    }

    for (std::size_t i = 0U; i != voter_count; ++i) {
      raft_w6::SmallGroupAuthorityConfig cfg;
      cfg.group_kind = kind;
      cfg.scope = initial_scope;
      cfg.self_id = node_ids[i];
      cfg.self_peer_uuid = peer_uuids[i];
      cfg.peers = endpoints;
      cfg.raw_initial_voters = raw_voters;
      cfg.state_dir = base_dir / ("voter-" + std::to_string(node_ids[i]));
      std::filesystem::create_directories(cfg.state_dir);
      cfg.signing_key = deterministic_kp(tag_byte, node_ids[i]);
      cfg.key_epoch = 1U;
      cfg.voter_keys = voter_keys;
      cfg.supported_features = fw6::kFullV22Mask;
      cfg.initial_committed_features = initial_committed;
      cfg.clock = [clk]() { return (*clk)(); };
      cfg.transport = transports[i].get();

      auto opened = raft_w6::SmallGroupCertifiedAuthority::open(std::move(cfg));
      REQUIRE(opened.has_value());
      fabric->bind_authority(peer_uuids[i], opened.value().get());
      nodes.push_back(std::move(opened).value());
    }
  }

  ~SmallGroupHarness() {
    for (const auto& u : peer_uuids) fabric->unbind_authority(u);
  }

  void elect_node(std::size_t idx) {
    nodes[idx]->start_election_or_prevote((*clock)());
    for (int round = 0; round < 16; ++round) {
      fabric->pump_all((*clock)(), 256U);
      clock->advance_ms(55U);
      for (auto& n : nodes) n->tick((*clock)());
      fabric->pump_all((*clock)(), 256U);
      const auto sc = nodes[idx]->active_scope();
      if (nodes[idx]->is_leader(sc) && nodes[idx]->verify_read_barrier(sc, (*clock)()).ok()) {
        return;
      }
    }
    const auto sc = nodes[idx]->active_scope();
    REQUIRE(nodes[idx]->is_leader(sc) && nodes[idx]->verify_read_barrier(sc, (*clock)()).ok());
  }

  void sync_all() {
    for (int round = 0; round < 4; ++round) {
      clock->advance_ms(55U);
      for (auto& n : nodes) n->tick((*clock)());
      fabric->pump_all((*clock)(), 256U);
    }
  }

  void reopen_node(std::size_t idx, std::uint64_t initial_committed = fw6::kFullV22Mask) {
    fabric->unbind_authority(peer_uuids[idx]);
    nodes[idx].reset();

    std::vector<raft_memb::Voter> raw_voters;
    std::vector<raft_core::PeerEndpoint> endpoints;
    for (std::size_t i = 0U; i != node_ids.size(); ++i) {
      raw_voters.push_back(make_voter(node_ids[i], std::to_string(group_tag_byte)));
      endpoints.push_back(raft_core::PeerEndpoint{node_ids[i], peer_uuids[i]});
    }
    raft_w6::SmallGroupAuthorityConfig cfg;
    cfg.group_kind = kind;
    cfg.scope = initial_scope;
    cfg.self_id = node_ids[idx];
    cfg.self_peer_uuid = peer_uuids[idx];
    cfg.peers = endpoints;
    cfg.raw_initial_voters = raw_voters;
    cfg.state_dir = base_dir / ("voter-" + std::to_string(node_ids[idx]));
    cfg.signing_key = deterministic_kp(group_tag_byte, node_ids[idx]);
    cfg.key_epoch = 1U;
    cfg.voter_keys = voter_keys;
    cfg.supported_features = fw6::kFullV22Mask;
    cfg.initial_committed_features = initial_committed;
    cfg.clock = [clk = clock]() { return (*clk)(); };
    cfg.transport = transports[idx].get();

    auto reopened = raft_w6::SmallGroupCertifiedAuthority::open(std::move(cfg));
    REQUIRE(reopened.has_value());
    fabric->bind_authority(peer_uuids[idx], reopened.value().get());
    nodes[idx] = std::move(reopened).value();
  }
};

fw6::CertifiedRootTxnEntryV22 make_root_txn(
    const Uuid& repo_id, const AuthorityScope& scope, std::uint64_t req_seq,
    std::vector<fw6::RefUpdateV2> updates, std::vector<fw6::ApplyKvDeltaV22> kvs,
    std::size_t extra_pin_bytes = 0U) {
  std::sort(updates.begin(), updates.end(), [](const auto& a, const auto& b) {
    return std::lexicographical_compare(a.ref_name.begin(), a.ref_name.end(),
                                        b.ref_name.begin(), b.ref_name.end());
  });
  auto uroot = fw6::compute_ref_updates_root_v21(updates);
  REQUIRE(uroot.has_value());

  fw6::CertifiedRootTxnEntryV22 e;
  e.header.repository_id = repo_id;
  e.header.authority_scope = scope.authority_scope_id;
  e.header.authority_epoch = scope.authority_epoch;
  e.header.client_uuid = make_uuid(0xC1, 0x01);
  e.header.request_sequence = req_seq;
  e.header.expected_policy_root = make_digest(0x11);
  e.header.expected_security_root = make_digest(0x22);
  e.header.updates_root = uroot.value();
  e.header.staged_closure_root = make_digest(0x33);
  e.header.durability_proof_root = make_digest(0x44);
  e.header.root_pin_delta = make_digest(0x55);
  e.header.quota_delta = make_digest(0x66);
  e.header.update_count = static_cast<std::uint32_t>(updates.size());
  e.header.flags = 0U;

  e.bundle.bundle_version = 2U;
  e.bundle.bundle_flags = 0U;
  e.bundle.principal_id = make_digest(0x77);
  e.bundle.session_incarnation = 10U;
  e.bundle.updates = std::move(updates);
  e.bundle.kv_deltas = std::move(kvs);
  if (extra_pin_bytes > 0U) e.bundle.pin_delta_bytes.assign(extra_pin_bytes, Byte{0xAB});
  return e;
}

fw6::ProductTransitionPlanV22 make_base_hfpt(
    const AuthorityScope& scope, const Uuid& src_cell, const Uuid& dst_cell,
    const Uuid& plan_uuid, fw6::HfptOperation op, std::uint64_t token) {
  fw6::ProductTransitionPlanV22 p;
  p.required_features = (op == fw6::HfptOperation::cell_move) ? fw6::kProductSwitchFederationMask
                                                              : fw6::kProductSwitchMask;
  p.cluster_uuid = scope.cluster_uuid;
  p.authority_scope_id = scope.authority_scope_id;
  p.source_cell_uuid = src_cell;
  p.target_cell_uuid = dst_cell;
  p.plan_uuid = plan_uuid;
  p.operation = op;
  p.phase = fw6::HfptPhase::planned;
  p.reservation_token = token;
  p.directory_epoch = 1U;
  p.source_layout_epoch = 1U;
  p.target_layout_epoch = 2U;
  p.base_seq_S0 = 10U;
  p.fenced_seq_S1 = 25U;
  p.revision = 1U;
  p.source_geometry_id = make_digest(0x81);
  p.target_geometry_id = make_digest(0x82);
  p.source_manifest_root = make_digest(0x83);
  p.target_manifest_root = make_digest(0x84);
  p.coverage_and_delta_root = make_digest(0x85);
  p.target_placement_root = make_digest(0x86);
  return p;
}

void test_voter_count_bounds_and_small_groups() {
  TempDir tmp("hfs_w6_raft_bounds");
  for (const std::size_t invalid_count : {std::size_t{2}, std::size_t{4}, std::size_t{6},
                                          std::size_t{7}, std::size_t{8}, std::size_t{16},
                                          std::size_t{64}}) {
    std::vector<raft_memb::Voter> voters;
    std::vector<harnessfs::format::QuorumVoterKey> keys;
    for (std::size_t i = 0U; i != invalid_count; ++i) {
      const auto nid = static_cast<raft_core::NodeId>(i + 1U);
      voters.push_back(make_voter(nid, "bad"));
      auto kp = deterministic_kp(0xEE, nid);
      keys.push_back({nid, 1U, kp.public_key, false});
    }
    auto built = raft_w6::build_small_group_voter_set(
        ports_w6::AuthorityGroupKind::cell_placement, voters, keys);
    REQUIRE(!built.has_value());
    REQUIRE(built.error().code == PortErrc::invalid_argument);

    raft_w6::SmallGroupAuthorityConfig cfg;
    cfg.group_kind = ports_w6::AuthorityGroupKind::cell_placement;
    cfg.scope = {make_uuid(0xAA, 1), make_uuid(0xBB, 1), make_digest(0xCC), 1U};
    cfg.self_id = 1U;
    cfg.self_peer_uuid = make_uuid(0xDD, 1);
    cfg.raw_initial_voters = std::move(voters);
    cfg.state_dir = tmp.dir / ("bad-" + std::to_string(invalid_count));
    std::filesystem::create_directories(cfg.state_dir);
    cfg.signing_key = deterministic_kp(0xEE, 1U);
    cfg.voter_keys = std::move(keys);
    auto opened = raft_w6::open_certified_authority(std::move(cfg));
    REQUIRE(!opened.has_value());
    REQUIRE(opened.error().code == PortErrc::invalid_argument);
  }

  // Also explicitly reject v2.0 2-voter CP VoterSet passed via initial_voters
  std::vector<raft_memb::Voter> two_cp{make_voter(1U, "cp"), make_voter(2U, "cp")};
  auto cp_vs = raft_memb::VoterSet::create_for_mode(two_cp, false);
  REQUIRE(static_cast<bool>(cp_vs));
  std::vector<harnessfs::format::QuorumVoterKey> cp_keys{
      {1U, 1U, deterministic_kp(0xEF, 1U).public_key, false},
      {2U, 1U, deterministic_kp(0xEF, 2U).public_key, false}};
  auto st = raft_w6::validate_small_group_voters(
      ports_w6::AuthorityGroupKind::sharded_namespace, cp_vs.value(), cp_keys);
  REQUIRE(!st.ok() && st.error().code == PortErrc::invalid_argument);
}

void test_5voter_zero_io_apply_feature_cas_and_restart() {
  TempDir tmp("hfs_w6_raft_5v");
  FakeBoottimeClock clk;
  MultiGroupLoopbackFabric fabric;
  const Uuid cluster_id = make_uuid(0x10, 0x01);
  const Uuid cell_id = make_uuid(0x20, 0x01);
  const AuthorityScope scope{cluster_id, cell_id, make_digest(0x31), 1U};
  const Uuid repo_id = make_uuid(0x90, 0x01);

  // Start 5-voter Sharded Namespace Authority at Community v2.0 mask (0x000F)
  SmallGroupHarness ns5(0x51, ports_w6::AuthorityGroupKind::sharded_namespace, scope, 5U, &clk,
                        &fabric, tmp.dir, fw6::kCommunityMask);
  ns5.elect_node(0U);
  auto& ldr = *ns5.nodes[0];
  REQUIRE(ldr.configured_voter_count(scope) == 5U);
  REQUIRE(ldr.authority_group_kind() == ports_w6::AuthorityGroupKind::sharded_namespace);

  // Before Wave-6 feature activation, 0x0100 certified_root_txn must fail closed
  const Digest256 c1 = make_digest(0xA1), c2 = make_digest(0xA2);
  auto pre_txn = make_root_txn(
      repo_id, scope, 1U,
      {fw6::RefUpdateV2{to_bytes("refs/heads/main"), fw6::RefUpdateOp::create, std::nullopt, 0U,
                        c1, make_digest(0x11)}},
      {});
  auto pre_res = ldr.propose_certified_root_txn(scope, pre_txn);
  REQUIRE(!pre_res.has_value());
  REQUIRE(pre_res.error().code == PortErrc::unsupported_feature);

  // Reject retired bits 0x01C0 and undrained v2.0 erases in 0x0083 CAS
  fw6::Wave6FeatureActivationCasV22 bad_retired{fw6::kCommunityMask, fw6::kRetiredFeatureMask, 1U};
  REQUIRE(ldr.propose_feature_activation_cas(scope, bad_retired).error().code ==
          PortErrc::unsupported_feature);
  fw6::Wave6FeatureActivationCasV22 undrained{
      fw6::kCommunityMask, fw6::kWave6GcMandateMask, 1U,
      fw6::Wave6ActivationState::draining_pending_v20_erases, false};
  REQUIRE(!ldr.propose_feature_activation_cas(scope, undrained).has_value());

  // Monotonically commit full 0x0E3F Wave-6 mask across all 5 voters
  fw6::Wave6FeatureActivationCasV22 act_ok{
      fw6::kCommunityMask, fw6::kWave6GcMandateMask, 1U,
      fw6::Wave6ActivationState::activation_committed, true};
  auto act_res = ldr.propose_feature_activation_cas(scope, act_ok);
  REQUIRE(act_res.has_value() && act_res.value() == fw6::kFullV22Mask);
  ns5.sync_all();
  for (const auto& n : ns5.nodes) {
    REQUIRE(n->committed_features() == fw6::kFullV22Mask);
    REQUIRE(n->activation_epoch() == 1U);
  }

  // Zero-IO follower apply of bounded embedded ApplyBundle (<= 512 KiB, here ~200 KiB payload)
  std::vector<fw6::ApplyKvDeltaV22> kvs{
      {1U, to_bytes("dentry/main"), fw6::ApplyKvOp::put, to_bytes("tree-v1")},
      {4U, to_bytes("\x40ref/main"), fw6::ApplyKvOp::put, Bytes(196608U, Byte{0x5C})}};
  auto txn1 = make_root_txn(
      repo_id, scope, 1U,
      {fw6::RefUpdateV2{to_bytes("refs/heads/main"), fw6::RefUpdateOp::create, std::nullopt, 0U,
                        c1, make_digest(0x11)},
       fw6::RefUpdateV2{to_bytes("refs/tags/v1"), fw6::RefUpdateOp::create, std::nullopt, 0U,
                        c1, make_digest(0x11)}},
      kvs, 8192U);
  auto r1 = ldr.propose_certified_root_txn(scope, txn1);
  REQUIRE(r1.has_value());
  REQUIRE(r1.value().ref_generations == std::vector<std::uint64_t>({1U, 1U}));
  REQUIRE(r1.value().commit_ids == std::vector<Digest256>({c1, c1}));
  ns5.sync_all();

  // Verify all 4 followers applied the embedded ApplyBundle with zero external state-machine I/O
  for (std::size_t i = 0U; i != ns5.nodes.size(); ++i) {
    const auto ref_main = ns5.nodes[i]->lookup_replicated_ref(repo_id, "refs/heads/main");
    REQUIRE(ref_main.has_value());
    REQUIRE(ref_main->commit_id == c1 && ref_main->ref_generation == 1U);
    const auto kv_val = ns5.nodes[i]->lookup_replicated_kv(4U, to_bytes("\x40ref/main"));
    REQUIRE(kv_val.has_value() && kv_val->size() == 196608U);
    REQUIRE(ns5.nodes[i]->applied_bundle_count() == 1U);
  }

  // Reject oversized ApplyBundle (> 512 KiB)
  auto oversized = make_root_txn(
      repo_id, scope, 99U,
      {fw6::RefUpdateV2{to_bytes("refs/heads/huge"), fw6::RefUpdateOp::create, std::nullopt, 0U,
                        c1, make_digest(0x11)}},
      {}, fw6::kMaxApplyBundleBytes + 1U);
  REQUIRE(!ldr.propose_certified_root_txn(scope, oversized).has_value());

  // Advance main ref via CAS (gen 1 -> 2), then verify Step-0 5-key idempotency of txn1!
  auto txn2 = make_root_txn(
      repo_id, scope, 2U,
      {fw6::RefUpdateV2{to_bytes("refs/heads/main"), fw6::RefUpdateOp::cas, c1, 1U, c2,
                        make_digest(0x11)}},
      {});
  auto r2 = ldr.propose_certified_root_txn(scope, txn2);
  REQUIRE(r2.has_value() && r2.value().ref_generations == std::vector<std::uint64_t>({2U}));
  ns5.sync_all();

  // Exact retry of txn1 (create refs/heads/main) must return cached r1 via Step-0 idempotency
  auto r1_retry = ldr.propose_certified_root_txn(scope, txn1);
  REQUIRE(r1_retry.has_value());
  REQUIRE(r1_retry.value() == r1.value());

  // Divergent retry sharing txn1's 5-key (different new_commit) must fail with IDEMPOTENCY_PAYLOAD_MISMATCH
  auto txn1_divergent = txn1;
  txn1_divergent.bundle.updates[0].new_commit = c2;
  auto uroot_div = fw6::compute_ref_updates_root_v21(txn1_divergent.bundle.updates);
  REQUIRE(uroot_div.has_value());
  txn1_divergent.header.updates_root = uroot_div.value();
  auto div_res = ldr.propose_certified_root_txn(scope, txn1_divergent);
  REQUIRE(!div_res.has_value() && div_res.error().code == PortErrc::conflict);

  // Restart follower #4 from hfs_wal and verify full zero-IO replay parity
  ns5.reopen_node(4U, fw6::kCommunityMask);
  REQUIRE(ns5.nodes[4]->committed_features() == fw6::kFullV22Mask);
  const auto reopened_ref = ns5.nodes[4]->lookup_replicated_ref(repo_id, "refs/heads/main");
  REQUIRE(reopened_ref.has_value() && reopened_ref->commit_id == c2 &&
          reopened_ref->ref_generation == 2U);
}

void test_boottime_lease_read_index_epoch_fencing_and_quorum_certs() {
  TempDir tmp("hfs_w6_raft_qc_lease");
  FakeBoottimeClock clk;
  MultiGroupLoopbackFabric fabric;
  const AuthorityScope scope_e1{make_uuid(0x10, 2), make_uuid(0x20, 2), make_digest(0x32), 1U};

  SmallGroupHarness cell3(0x31, ports_w6::AuthorityGroupKind::cell_placement, scope_e1, 3U, &clk,
                          &fabric, tmp.dir);
  cell3.elect_node(0U);
  auto& ldr = *cell3.nodes[0];
  REQUIRE(ldr.verify_read_barrier(scope_e1, clk()).ok());

  // Mint verifiable QuorumCertV21 (200 B + 81*N) for physical layout retirement (purpose_tag=6)
  fw6::GcProofV21 hfgp;
  hfgp.cluster_epoch = 1U;
  hfgp.frozen_seq = 1U;
  hfgp.target_content_id = make_digest(0xD1);
  hfgp.target_generation = 1U;
  hfgp.grace_epoch = 1U;
  for (auto& f : hfgp.ref_fences) {
    f.checked_at_sequence = 2U;
    f.references = 0U;
  }
  hfgp.required_features = fw6::kProductOnlyMask;
  hfgp.cluster_uuid = scope_e1.cluster_uuid;
  hfgp.authority_scope_id = scope_e1.authority_scope_id;
  hfgp.tombstone_seq = 2U;
  const auto resolved_cfg = ldr.current_resolved_voter_config();
  hfgp.authority_config_digest = resolved_cfg.config_digest;
  std::array<Digest256, harnessfs::format::kGcReferenceFenceCount> inv_roots{};
  for (std::size_t i = 0U; i != inv_roots.size(); ++i) inv_roots[i] = make_digest(static_cast<Byte>(0xE0 + i));
  hfgp.typed_fence_root =
      fw6::compute_gc_typed_fence_root_from_inventories_v21(hfgp.frozen_seq, hfgp.ref_fences, inv_roots);
  hfgp.blake3_proof = fw6::compute_gc_proof_v21_digest(hfgp);
  hfgp.layout_retire_ext =
      fw6::PhysicalLayoutRetireExtV22{make_digest(0xF1), 3U, make_uuid(0x71, 0x09)};
  const Digest256 qc_target = fw6::compute_gc_target_v22_physical_layout(
      scope_e1.cell_uuid, *hfgp.layout_retire_ext, hfgp.blake3_proof);

  auto qc_res = ldr.certify_purpose_barrier(
      scope_e1, harnessfs::format::QuorumPurposeTag::gc_erase_v21_physical_layout, qc_target);
  REQUIRE(qc_res.has_value());
  cell3.sync_all();
  const auto qp_e1 = ldr.current_quorum_proof();
  REQUIRE(ldr.verify_quorum_proof(qp_e1, clk()).ok());
  const auto& qc = qc_res.value();
  REQUIRE(qc.signers.size() == 3U);
  REQUIRE(harnessfs::format::quorum_cert_serialized_size(qc) == 200U + 81U * 3U);
  REQUIRE(qc.signers[0].node_id < qc.signers[1].node_id &&
          qc.signers[1].node_id < qc.signers[2].node_id);
  REQUIRE(harnessfs::format::verify_quorum_cert_v21(qc, qc_target, resolved_cfg, std::nullopt,
                                                    fw6::kFullV22Mask)
              .code == harnessfs::format::FormatErrc::none);

  hfgp.quorum_cert = qc;
  auto enc_hfgp = fw6::encode_gc_proof_v21(hfgp);
  REQUIRE(enc_hfgp.has_value());
  auto dec_hfgp = fw6::decode_and_verify_gc_proof_v21(enc_hfgp.value(), resolved_cfg);
  REQUIRE(dec_hfgp.has_value());

  // Simulate VM/host suspend pause (> 100 ms gap): CLOCK_BOOTTIME lease must immediately invalidate!
  clk.advance_ms(180U);
  REQUIRE(!ldr.verify_read_barrier(scope_e1, clk()).ok());
  REQUIRE(!ldr.verify_quorum_proof(qp_e1, clk()).ok());

  // Linearizable ReadIndex fallback restores read barrier when majority quorum is reachable
  REQUIRE(ldr.linearizable_read_barrier(scope_e1, clk()).ok());

  // Partition leader into minority: invalidate lease -> ReadIndex & QC certification must fail closed
  fabric.set_partition(cell3.peer_uuids[0], cell3.peer_uuids[1], true);
  fabric.set_partition(cell3.peer_uuids[0], cell3.peer_uuids[2], true);
  ldr.invalidate_lease(clk());
  REQUIRE(!ldr.linearizable_read_barrier(scope_e1, clk()).ok());
  REQUIRE(ldr.certify_purpose_barrier(
                 scope_e1, harnessfs::format::QuorumPurposeTag::cell_placement, make_digest(0x99))
              .error()
              .code == PortErrc::quorum_unavailable);

  // Heal partition, refresh heartbeat lease, then advance authority_epoch 1 -> 2
  fabric.set_partition(cell3.peer_uuids[0], cell3.peer_uuids[1], false);
  fabric.set_partition(cell3.peer_uuids[0], cell3.peer_uuids[2], false);
  cell3.sync_all();
  auto ep2 = ldr.advance_authority_epoch(scope_e1, 2U);
  REQUIRE(ep2.has_value() && ep2.value() == 2U);
  cell3.sync_all();

  const AuthorityScope scope_e2{scope_e1.cluster_uuid, scope_e1.cell_uuid,
                                scope_e1.authority_scope_id, 2U};
  for (const auto& n : cell3.nodes) REQUIRE(n->active_scope() == scope_e2);

  // Obsolete authority_epoch == 1 must be deterministically rejected everywhere with stale_epoch
  REQUIRE(ldr.verify_read_barrier(scope_e1, clk()).error().code == PortErrc::stale_epoch);
  REQUIRE(ldr.verify_quorum_proof(qp_e1, clk()).error().code == PortErrc::stale_epoch);
  REQUIRE(ldr.certify_purpose_barrier(
                 scope_e1, harnessfs::format::QuorumPurposeTag::cell_placement, make_digest(0x9A))
              .error()
              .code == PortErrc::stale_epoch);
  REQUIRE(ldr.linearizable_read_barrier(scope_e2, clk()).ok());
}

void test_multigroup_dual_owner_hfpt_uncertain_cas_and_cell_move() {
  TempDir tmp("hfs_w6_raft_multigroup");
  FakeBoottimeClock clk;
  MultiGroupLoopbackFabric fabric;
  const Uuid cluster_id = make_uuid(0x10, 3);
  const Uuid cell_a = make_uuid(0x2A, 1), cell_b = make_uuid(0x2B, 2);
  const Uuid dir_cell = make_uuid(0x2D, 0);
  const Uuid repo_id = make_uuid(0x99, 7);

  const AuthorityScope dir_scope{cluster_id, dir_cell, make_digest(0xD0), 1U};
  const AuthorityScope ns_a_scope{cluster_id, cell_a, make_digest(0xA0), 1U};
  const AuthorityScope ns_b_scope{cluster_id, cell_b, make_digest(0xB0), 2U};
  const AuthorityScope place_a_scope{cluster_id, cell_a, make_digest(0xCA), 1U};
  const AuthorityScope place_b_scope{cluster_id, cell_b, make_digest(0xCB), 1U};

  SmallGroupHarness fed_dir(0x11, ports_w6::AuthorityGroupKind::federation_directory, dir_scope,
                            3U, &clk, &fabric, tmp.dir);
  SmallGroupHarness ns_a(0x21, ports_w6::AuthorityGroupKind::sharded_namespace, ns_a_scope, 3U,
                         &clk, &fabric, tmp.dir);
  SmallGroupHarness ns_b(0x22, ports_w6::AuthorityGroupKind::sharded_namespace, ns_b_scope, 3U,
                         &clk, &fabric, tmp.dir);
  SmallGroupHarness place_a(0x32, ports_w6::AuthorityGroupKind::cell_placement, place_a_scope, 3U,
                            &clk, &fabric, tmp.dir);
  SmallGroupHarness place_b(0x33, ports_w6::AuthorityGroupKind::cell_placement, place_b_scope, 3U,
                            &clk, &fabric, tmp.dir);

  fed_dir.elect_node(0U);
  ns_a.elect_node(0U);
  ns_b.elect_node(0U);
  place_a.elect_node(0U);
  place_b.elect_node(0U);

  auto& dir_ldr = *fed_dir.nodes[0];
  auto& nsa_ldr = *ns_a.nodes[0];
  auto& nsb_ldr = *ns_b.nodes[0];
  auto& pa_ldr = *place_a.nodes[0];
  auto& pb_ldr = *place_b.nodes[0];

  for (auto& n : fed_dir.nodes) {
    REQUIRE(n->register_remote_cell_voter_config(cell_a, pa_ldr.current_resolved_voter_config()).ok());
    REQUIRE(n->register_remote_cell_voter_config(cell_b, pb_ldr.current_resolved_voter_config()).ok());
  }

  // 1. Single canonical namespace range owner & dual-owner split-brain prevention
  raft_w6::NamespaceRangeOwnershipV22 own_a{repo_id, cell_a, ns_a_scope.authority_scope_id, 1U, 1U};
  REQUIRE(dir_ldr.propose_namespace_range_owner(dir_scope, own_a).has_value());
  REQUIRE(nsa_ldr.bind_owned_repository_range(ns_a_scope, repo_id, 1U).ok());
  REQUIRE(nsb_ldr.fence_transferred_repository_range(ns_b_scope, repo_id, 1U).ok());

  // Competing dual-owner claim at same directory_epoch=1 or non-advancing authority_epoch must fail
  raft_w6::NamespaceRangeOwnershipV22 split_claim{repo_id, cell_b, ns_b_scope.authority_scope_id, 1U, 1U};
  REQUIRE(dir_ldr.propose_namespace_range_owner(dir_scope, split_claim).error().code ==
          PortErrc::conflict);

  // NS-B (fenced) must reject mutations on repo_id, while NS-A (canonical owner) commits cleanly
  auto write_nsb_blocked = make_root_txn(
      repo_id, ns_b_scope, 1U,
      {fw6::RefUpdateV2{to_bytes("refs/heads/split"), fw6::RefUpdateOp::create, std::nullopt, 0U,
                        make_digest(0xB1), make_digest(0x11)}},
      {});
  REQUIRE(nsb_ldr.propose_certified_root_txn(ns_b_scope, write_nsb_blocked).error().code ==
          PortErrc::stale_epoch);

  auto write_nsa_ok = make_root_txn(
      repo_id, ns_a_scope, 1U,
      {fw6::RefUpdateV2{to_bytes("refs/heads/main"), fw6::RefUpdateOp::create, std::nullopt, 0U,
                        make_digest(0xA1), make_digest(0x11)}},
      {});
  REQUIRE(nsa_ldr.propose_certified_root_txn(ns_a_scope, write_nsa_ok).has_value());

  // Fence NS-A at directory_epoch=2 and hand ownership to NS-B
  REQUIRE(nsa_ldr.fence_transferred_repository_range(ns_a_scope, repo_id, 2U).ok());
  raft_w6::NamespaceRangeOwnershipV22 own_b{repo_id, cell_b, ns_b_scope.authority_scope_id, 2U, 2U};
  REQUIRE(dir_ldr.propose_namespace_range_owner(dir_scope, own_b).has_value());
  REQUIRE(nsb_ldr.bind_owned_repository_range(ns_b_scope, repo_id, 2U).ok());

  auto write_nsa_stale = make_root_txn(
      repo_id, ns_a_scope, 2U,
      {fw6::RefUpdateV2{to_bytes("refs/heads/stale"), fw6::RefUpdateOp::create, std::nullopt, 0U,
                        make_digest(0xA2), make_digest(0x11)}},
      {});
  REQUIRE(nsa_ldr.propose_certified_root_txn(ns_a_scope, write_nsa_stale).error().code ==
          PortErrc::stale_epoch);
  REQUIRE(nsb_ldr.propose_certified_root_txn(ns_b_scope, write_nsb_blocked).has_value());

  // 2. Intra-cell HFPT transition state machine & deterministic uncertain CAS retry resolution
  const Uuid restripe_uuid = make_uuid(0x70, 1);
  auto p0 = make_base_hfpt(place_a_scope, cell_a, cell_a, restripe_uuid,
                           fw6::HfptOperation::restripe, 500U);
  auto c0 = pa_ldr.propose_hfpt_transition_cas(place_a_scope, std::nullopt, p0);
  REQUIRE(c0.has_value() && c0.value().outcome == raft_w6::HfptCasOutcome::committed_new);

  // Overlapping range reservation_token=500 by a competing plan must fail with conflict
  auto competing = make_base_hfpt(place_a_scope, cell_a, cell_a, make_uuid(0x70, 2),
                                  fw6::HfptOperation::restripe, 500U);
  REQUIRE(pa_ldr.propose_hfpt_transition_cas(place_a_scope, std::nullopt, competing).error().code ==
          PortErrc::conflict);

  // Walk phases 0 -> 1 -> 2 -> 3 -> 4
  Digest256 prev_dig = c0.value().plan_digest;
  fw6::ProductTransitionPlanV22 cur_p = p0;
  for (const auto ph : {fw6::HfptPhase::pinned_and_fenced, fw6::HfptPhase::copying,
                        fw6::HfptPhase::drain_and_replay, fw6::HfptPhase::verified_final}) {
    cur_p.phase = ph;
    cur_p.revision += 1U;
    cur_p.previous_plan_digest = prev_dig;
    auto step = pa_ldr.propose_hfpt_transition_cas(place_a_scope, prev_dig, cur_p);
    REQUIRE(step.has_value());
    prev_dig = step.value().plan_digest;
  }

  // Mint authority-bound HFPT cutover QuorumCertV21 (purpose_tag=4) and commit phase 5 (COMMITTED)
  const Digest256 cutover_target = fw6::compute_qc_target_hfpt_cutover_v22(
      prev_dig, cur_p.fenced_seq_S1, cur_p.target_manifest_root);
  auto cut_qc = pa_ldr.certify_purpose_barrier(
      place_a_scope, harnessfs::format::QuorumPurposeTag::hfpt_cutover, cutover_target);
  REQUIRE(cut_qc.has_value());

  auto p_commit = cur_p;
  p_commit.phase = fw6::HfptPhase::committed;
  p_commit.revision += 1U;
  p_commit.previous_plan_digest = prev_dig;
  auto c_commit = pa_ldr.propose_hfpt_transition_cas(place_a_scope, prev_dig, p_commit, cut_qc.value());
  REQUIRE(c_commit.has_value() && c_commit.value().committed_phase == fw6::HfptPhase::committed);

  // Failover leadership on Cell-A Placement Authority to voter #2 and resolve UNCERTAIN retries!
  place_a.sync_all();
  fabric.set_partition(place_a.peer_uuids[0], place_a.peer_uuids[1], true);
  fabric.set_partition(place_a.peer_uuids[0], place_a.peer_uuids[2], true);
  clk.advance_ms(600U);
  place_a.elect_node(1U);
  fabric.set_partition(place_a.peer_uuids[0], place_a.peer_uuids[1], false);
  fabric.set_partition(place_a.peer_uuids[0], place_a.peer_uuids[2], false);
  place_a.sync_all();
  auto& pa_new_ldr = *place_a.nodes[1];

  // Uncertain Retry Case A: Coordinator retries the exact p_commit after leader failover
  auto retry_exact =
      pa_new_ldr.propose_hfpt_transition_cas(place_a_scope, prev_dig, p_commit, cut_qc.value());
  REQUIRE(retry_exact.has_value());
  REQUIRE(retry_exact.value().outcome == raft_w6::HfptCasOutcome::idempotent_already_committed);
  REQUIRE(retry_exact.value().plan_digest == c_commit.value().plan_digest);
  REQUIRE(retry_exact.value().committed_index == c_commit.value().committed_index);

  // Uncertain Retry Case B: Coordinator attempts pre-commit ABORT at the already-committed revision
  auto retry_abort = cur_p;
  retry_abort.phase = fw6::HfptPhase::aborted;
  retry_abort.revision = p_commit.revision;
  retry_abort.previous_plan_digest = prev_dig;
  REQUIRE(pa_new_ldr.propose_hfpt_transition_cas(place_a_scope, prev_dig, retry_abort).error().code ==
          PortErrc::conflict);

  // Post-commit illegal transition COMMITTED -> ABORTED must also fail closed
  auto illegal_post_abort = p_commit;
  illegal_post_abort.phase = fw6::HfptPhase::aborted;
  illegal_post_abort.revision = p_commit.revision + 1U;
  illegal_post_abort.previous_plan_digest = c_commit.value().plan_digest;
  REQUIRE(pa_new_ldr
              .propose_hfpt_transition_cas(place_a_scope, c_commit.value().plan_digest,
                                           illegal_post_abort)
              .error()
              .code == PortErrc::conflict);

  auto queried = pa_new_ldr.query_committed_transition_plan(place_a_scope, restripe_uuid, clk());
  REQUIRE(queried.has_value() && queried.value().phase == fw6::HfptPhase::committed);

  // 3. Cross-cell CELL_MOVE (0x0323) linearization on Federation Directory + GC vector barrier
  fed_dir.sync_all();
  place_b.sync_all();
  fed_dir.elect_node(0U);
  place_b.elect_node(0U);
  fed_dir.sync_all();
  auto move_vfinal = make_base_hfpt(dir_scope, cell_a, cell_b, make_uuid(0x71, 9),
                                    fw6::HfptOperation::cell_move, 900U);
  move_vfinal.directory_epoch = dir_ldr.directory_epoch();
  move_vfinal.phase = fw6::HfptPhase::verified_final;
  move_vfinal.revision = 4U;
  move_vfinal.previous_plan_digest = make_digest(0x7E);
  auto vfinal_dig = fw6::compute_hfpt_plan_digest(move_vfinal);
  REQUIRE(vfinal_dig.has_value());

  const Digest256 dest_qc_target = fw6::compute_qc_target_hfpt_cutover_v22(
      vfinal_dig.value(), move_vfinal.fenced_seq_S1, move_vfinal.target_manifest_root);
  auto dest_qc = pb_ldr.certify_purpose_barrier(
      place_b_scope, harnessfs::format::QuorumPurposeTag::hfpt_cutover, dest_qc_target);
  REQUIRE(dest_qc.has_value());

  auto move_commit = move_vfinal;
  move_commit.phase = fw6::HfptPhase::committed;
  move_commit.revision = 5U;
  move_commit.previous_plan_digest = vfinal_dig.value();

  ports_w6::DestinationReadyCertV22 ready_cert{
      vfinal_dig.value(),         cell_b,
      move_commit.target_layout_epoch, move_commit.fenced_seq_S1,
      move_commit.target_manifest_root, dest_qc.value()};
  auto mv_res = dir_ldr.propose_cell_move_commit(dir_scope, move_commit, ready_cert);
  REQUIRE(mv_res.has_value());

  // Uncertain retry of 0x0323 cell_move_commit resolves idempotently
  auto mv_retry = dir_ldr.propose_cell_move_commit(dir_scope, move_commit, ready_cert);
  REQUIRE(mv_retry.has_value() && mv_retry.value().result_bytes == mv_res.value().result_bytes);

  const std::uint64_t committed_dir_ep = dir_ldr.directory_epoch();
  REQUIRE(dir_ldr.record_cross_cell_drain_watermark(cell_a, 20U).ok());
  REQUIRE(dir_ldr.record_cross_cell_drain_watermark(cell_b, 30U).ok());

  // Watermark below fenced_seq_S1 (25) or undrained source cell (20 < 25) must fail closed
  REQUIRE(!dir_ldr
               .verify_cross_cell_gc_barrier(
                   {committed_dir_ep, cell_a, 24U, cell_b, 25U}, clk())
               .ok());
  REQUIRE(!dir_ldr
               .verify_cross_cell_gc_barrier(
                   {committed_dir_ep, cell_a, 25U, cell_b, 25U}, clk())
               .ok());

  // Once Cell-A drains past S1=25, vector-watermark GC barrier succeeds!
  REQUIRE(dir_ldr.record_cross_cell_drain_watermark(cell_a, 26U).ok());
  REQUIRE(dir_ldr
              .verify_cross_cell_gc_barrier(
                  {committed_dir_ep, cell_a, 25U, cell_b, 25U}, clk())
              .ok());
}

void test_concurrent_multithread_barriers() {
  TempDir tmp("hfs_w6_raft_mt");
  FakeBoottimeClock clk;
  MultiGroupLoopbackFabric fabric;
  const AuthorityScope scope{make_uuid(0x10, 4), make_uuid(0x20, 4), make_digest(0x34), 1U};

  SmallGroupHarness grp(0x41, ports_w6::AuthorityGroupKind::cell_placement, scope, 3U, &clk,
                        &fabric, tmp.dir);
  grp.elect_node(0U);
  auto& ldr = *grp.nodes[0];

  std::atomic<bool> failed{false};
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < 16; ++i) {
        if (!ldr.verify_read_barrier(scope, clk()).ok()) failed.store(true);
        const auto prog = ldr.current_progress(scope);
        if (!prog.has_value() || !prog.value().lease_valid) failed.store(true);
        static_cast<void>(t);
      }
    });
  }
  for (auto& th : threads) th.join();
  REQUIRE(!failed.load());
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = false;
  for (int i = 1; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--verbose") verbose = true;
  }
  auto run = [&](const char* name, void (*fn)()) {
    fn();
    if (verbose) std::cout << "[HA-013] " << name << ": OK\n";
  };

  run("voter_count_bounds_and_small_groups", test_voter_count_bounds_and_small_groups);
  run("5voter_zero_io_apply_feature_cas_and_restart",
      test_5voter_zero_io_apply_feature_cas_and_restart);
  run("boottime_lease_read_index_epoch_fencing_and_quorum_certs",
      test_boottime_lease_read_index_epoch_fencing_and_quorum_certs);
  run("multigroup_dual_owner_hfpt_uncertain_cas_and_cell_move",
      test_multigroup_dual_owner_hfpt_uncertain_cas_and_cell_move);
  run("concurrent_multithread_barriers", test_concurrent_multithread_barriers);
  return 0;
}
