#pragma once

#include "tests/harness/history_recorder.hpp"

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/raft/checkpoint/checkpoint.hpp>
#include <harnessfs/raft/core/core.hpp>
#include <harnessfs/raft/core/raft_group.hpp>
#include <harnessfs/raft/membership/membership.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <unistd.h>

namespace harnessfs::fault_test {

namespace crypto = harnessfs::platform::crypto;
namespace ports = harnessfs::platform::ports;
namespace raft_ckpt = harnessfs::raft::checkpoint;
namespace raft_core = harnessfs::raft::core;
namespace raft_memb = harnessfs::raft::membership;

template <typename T>
inline void require(const T& cond, std::string_view msg) {
  if (!static_cast<bool>(cond)) {
    throw std::runtime_error(std::string("HA-008 requirement failed: ") +
                             std::string(msg));
  }
}

inline ports::Uuid make_uuid(std::uint8_t tag, std::uint8_t lane = 0xA1) noexcept {
  ports::Uuid u{};
  u[0] = lane;
  u[15] = tag;
  return u;
}

inline ports::AuthorityScope make_scope(std::uint8_t cluster_tag = 1) noexcept {
  ports::AuthorityScope s{make_uuid(cluster_tag), make_uuid(2), {}, 1};
  s.authority_scope_id.fill(0x22);
  return s;
}

inline raft_memb::Voter make_voter(
    raft_core::NodeId id,
    raft_memb::VoterRole role = raft_memb::VoterRole::storage) {
  const auto s = std::to_string(id);
  return {id, role, {"host-" + s, "power-" + s, "disk-" + s}};
}

inline raft_memb::VoterSet make_voters(
    const std::vector<raft_core::NodeId>& ids,
    bool last_is_witness = false) {
  std::vector<raft_memb::Voter> vs;
  for (std::size_t i = 0; i < ids.size(); ++i) {
    const auto role = (last_is_witness && i + 1 == ids.size())
                          ? raft_memb::VoterRole::external_witness
                          : raft_memb::VoterRole::storage;
    vs.push_back(make_voter(ids[i], role));
  }
  auto res = raft_memb::VoterSet::create(std::move(vs));
  require(static_cast<bool>(res), "VoterSet::create");
  return std::move(res).value();
}

inline std::string make_signed_receipt_hex(
    const crypto::Ed25519KeyPair& kp, std::uint8_t cluster_tag,
    std::string_view key, std::string_view payload, std::uint64_t gen,
    std::uint64_t seal_seq, std::uint64_t layout_epoch = 1,
    std::uint8_t shard_idx = 0, std::uint8_t k = 2, std::uint8_t m = 1) {
  format::DurableReceiptV2 r{};
  r.cluster_uuid = make_uuid(cluster_tag);
  r.object_id = crypto::blake3_256(key);
  r.data_generation = gen;
  r.layout_epoch = layout_epoch;
  r.storage_node_uuid = make_uuid(static_cast<std::uint8_t>(shard_idx + 1), 0x31);
  r.device_uuid = make_uuid(static_cast<std::uint8_t>(shard_idx + 1), 0x41);
  r.shard_index = shard_idx;
  r.k = k;
  r.m = m;
  r.payload_length = static_cast<std::uint32_t>(payload.size());
  r.payload_blake3 = crypto::blake3_256(payload);
  r.seal_sequence = seal_seq;
  r.signer_key_epoch = 1;
  auto signed_r = format::sign_receipt_v2(r, kp.seed.view());
  require(signed_r.has_value(), "sign_receipt_v2");
  auto enc = format::encode_receipt_v2(signed_r.value());
  require(enc.has_value() && enc.value().size() == format::kReceiptV2FrameSize,
          "encode_receipt_v2");
  require(format::decode_receipt_v2_verified(enc.value(), kp.public_key).has_value(),
          "decode_receipt_v2_verified");
  return harness::compute_receipt_digest_hex(signed_r.value());
}

struct ScopedTempDir {
  std::filesystem::path path;
  explicit ScopedTempDir(const char* prefix) {
    static std::atomic<unsigned> seq{};
    path = std::filesystem::temp_directory_path() /
           (std::string(prefix) + "-" + std::to_string(::getpid()) + "-" +
            std::to_string(seq.fetch_add(1)));
    require(std::filesystem::create_directories(path), "create temp dir");
  }
  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
  ScopedTempDir(const ScopedTempDir&) = delete;
  ScopedTempDir& operator=(const ScopedTempDir&) = delete;
};

class LoopbackRpcFabric;

class FabricTransport final : public ports::RpcTransportPort {
 public:
  FabricTransport(raft_core::NodeId self, ports::Uuid u, LoopbackRpcFabric* net)
      : self_(self), self_uuid_(u), net_(net) {}
  ports::Status submit(const ports::RpcRequestView& req,
                       ports::RpcCompletionSink* sink) override;
  ports::Status cancel(const ports::RpcRequestIdentity&) override {
    return ports::Status::success();
  }
  ports::Result<std::size_t> pump(std::uint64_t now_ns,
                                  std::size_t max_work) override;
  bool is_peer_connected(const ports::Uuid& peer_uuid) const noexcept override;
  ports::Result<ports::RpcPeerStats> peer_stats(
      const ports::Uuid& peer_uuid) const override;
  ports::Status grant_credits(const ports::Uuid&, ports::RpcLane,
                              std::size_t) override {
    return ports::Status::success();
  }
  ports::Status close_connections_for_issuer(const ports::Digest256&) override {
    return ports::Status::success();
  }
  ports::Status close_connections_for_serial(
      std::span<const ports::Byte>) override {
    return ports::Status::success();
  }
  const ports::Uuid& self_uuid() const noexcept { return self_uuid_; }

 private:
  raft_core::NodeId self_;
  ports::Uuid self_uuid_;
  LoopbackRpcFabric* net_;
};

class LoopbackRpcFabric {
 public:
  struct QueuedMsg {
    raft_core::NodeId from{};
    raft_core::NodeId to{};
    ports::RpcRequestIdentity identity{};
    ports::RpcLane lane{ports::RpcLane::control};
    std::uint16_t msg_type{};
    raft_core::Bytes payload;
    ports::RpcCompletionSink* sink{nullptr};
  };

  void register_node(raft_core::NodeId id, raft_core::RaftGroup* group,
                     FabricTransport* tr) {
    std::lock_guard<std::mutex> lk(mu_);
    groups_[id] = group;
    uuid_to_id_[tr->self_uuid()] = id;
    std::erase_if(control_q_, [id](const QueuedMsg& m) { return m.from == id; });
    std::erase_if(data_q_, [id](const QueuedMsg& m) { return m.from == id; });
  }

  void set_offline(raft_core::NodeId id, bool off) {
    std::lock_guard<std::mutex> lk(mu_);
    if (off) {
      offline_.insert(id);
      groups_[id] = nullptr;
    } else {
      offline_.erase(id);
    }
  }

  void block_directed(raft_core::NodeId from, raft_core::NodeId to, bool blk) {
    std::lock_guard<std::mutex> lk(mu_);
    if (blk) {
      blocked_dir_.insert({from, to});
    } else {
      blocked_dir_.erase({from, to});
    }
  }

  void isolate(raft_core::NodeId id, const std::vector<raft_core::NodeId>& all,
               bool isolated) {
    for (auto o : all) {
      if (o != id) {
        block_directed(id, o, isolated);
        block_directed(o, id, isolated);
      }
    }
  }

  bool is_blocked(raft_core::NodeId from, raft_core::NodeId to) const {
    std::lock_guard<std::mutex> lk(mu_);
    return offline_.contains(from) || offline_.contains(to) ||
           blocked_dir_.contains({from, to});
  }

  std::optional<raft_core::NodeId> resolve(const ports::Uuid& u) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = uuid_to_id_.find(u);
    return it == uuid_to_id_.end() ? std::nullopt
                                   : std::optional<raft_core::NodeId>{it->second};
  }

  void enqueue(QueuedMsg m) {
    std::lock_guard<std::mutex> lk(mu_);
    (m.lane == ports::RpcLane::control ? control_q_ : data_q_)
        .push_back(std::move(m));
  }

  std::size_t pump_all(std::uint64_t now_ns, std::size_t max_work) {
    std::size_t done = 0;
    for (; done < max_work; ++done) {
      QueuedMsg msg;
      raft_core::RaftGroup* target = nullptr;
      bool req_blocked = false;
      bool resp_blocked = false;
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
        req_blocked = offline_.contains(msg.from) || offline_.contains(msg.to) ||
                      blocked_dir_.contains({msg.from, msg.to});
        resp_blocked = offline_.contains(msg.from) || offline_.contains(msg.to) ||
                       blocked_dir_.contains({msg.to, msg.from});
        if (auto it = groups_.find(msg.to); it != groups_.end()) {
          target = it->second;
        }
      }
      if (req_blocked || !target) {
        if (msg.sink) {
          msg.sink->on_rpc_completion(
              {msg.identity, ports::PortErrc::unavailable, msg.msg_type, {}});
        }
        continue;
      }
      auto resp = target->handle_incoming_wire_frame(msg.payload, now_ns);
      if (resp_blocked || !resp) {
        if (msg.sink) {
          msg.sink->on_rpc_completion(
              {msg.identity, ports::PortErrc::unavailable, msg.msg_type, {}});
        }
      } else if (msg.sink) {
        msg.sink->on_rpc_completion(
            {msg.identity, ports::PortErrc::none, msg.msg_type,
             std::move(resp.value)});
      }
    }
    return done;
  }

 private:
  mutable std::mutex mu_;
  std::map<raft_core::NodeId, raft_core::RaftGroup*> groups_;
  std::map<ports::Uuid, raft_core::NodeId> uuid_to_id_;
  std::set<raft_core::NodeId> offline_;
  std::set<std::pair<raft_core::NodeId, raft_core::NodeId>> blocked_dir_;
  std::deque<QueuedMsg> control_q_;
  std::deque<QueuedMsg> data_q_;
};

inline ports::Status FabricTransport::submit(const ports::RpcRequestView& req,
                                             ports::RpcCompletionSink* sink) {
  auto dst = net_->resolve(req.identity.peer_uuid);
  if (!dst) {
    return ports::Status::failure(ports::PortErrc::not_found, "unknown peer");
  }
  net_->enqueue({self_, *dst, req.identity, req.lane, req.message_type,
                 raft_core::Bytes(req.payload.begin(), req.payload.end()),
                 sink});
  return ports::Status::success();
}

inline ports::Result<std::size_t> FabricTransport::pump(std::uint64_t now_ns,
                                                        std::size_t max_work) {
  return ports::Result<std::size_t>::success(net_->pump_all(now_ns, max_work));
}

inline bool FabricTransport::is_peer_connected(
    const ports::Uuid& u) const noexcept {
  auto d = net_->resolve(u);
  return d && !net_->is_blocked(self_, *d);
}

inline ports::Result<ports::RpcPeerStats> FabricTransport::peer_stats(
    const ports::Uuid& u) const {
  auto d = net_->resolve(u);
  if (!d) {
    return ports::Result<ports::RpcPeerStats>::failure(
        ports::PortErrc::not_found, "unknown peer");
  }
  return ports::Result<ports::RpcPeerStats>::success(
      {0, 0, 64, 64, !net_->is_blocked(self_, *d), true});
}

struct RaftClusterFabric {
  ScopedTempDir dir;
  std::vector<raft_core::NodeId> ids;
  raft_memb::VoterSet initial_voters;
  std::uint8_t cluster_tag{1};
  std::uint64_t sim_now_ns{1000000000ULL};
  std::vector<std::int64_t> clock_skew_ns;
  LoopbackRpcFabric net;
  std::vector<std::unique_ptr<FabricTransport>> transports;
  std::vector<std::unique_ptr<raft_core::RaftGroup>> groups;
  std::vector<format::QuorumVoterKey> voter_keys;
  std::vector<crypto::Ed25519KeyPair> keypairs;

  RaftClusterFabric(const char* prefix, std::vector<raft_core::NodeId> node_ids,
                    bool last_is_witness = false, std::uint8_t ctag = 1)
      : dir(prefix),
        ids(std::move(node_ids)),
        initial_voters(make_voters(ids, last_is_witness)),
        cluster_tag(ctag),
        clock_skew_ns(ids.size(), 0) {
    for (auto id : ids) {
      auto kp = crypto::ed25519_generate();
      require(kp.has_value(), "ed25519_generate");
      voter_keys.push_back({id, 1, kp.value().public_key, false});
      keypairs.push_back(std::move(kp).value());
      transports.push_back(std::make_unique<FabricTransport>(
          id, make_uuid(static_cast<std::uint8_t>(id), 0xB1), &net));
    }
    groups.resize(ids.size());
    for (std::size_t i = 0; i < ids.size(); ++i) {
      open_node(i);
    }
  }

  std::uint64_t node_now_ns(std::size_t i) const noexcept {
    const auto skew = clock_skew_ns[i];
    if (skew < 0 && static_cast<std::uint64_t>(-skew) >= sim_now_ns) {
      return 1;
    }
    return static_cast<std::uint64_t>(static_cast<std::int64_t>(sim_now_ns) +
                                      skew);
  }

  void open_node(
      std::size_t i,
      std::shared_ptr<raft_ckpt::StateMachineSnapshotBackend> sb = nullptr) {
    const auto id = ids[i];
    raft_core::RaftGroupConfig cfg;
    cfg.scope = make_scope(cluster_tag);
    cfg.self_id = id;
    cfg.self_peer_uuid = transports[i]->self_uuid();
    for (std::size_t j = 0; j < ids.size(); ++j) {
      if (j != i) {
        cfg.peers.push_back({ids[j], transports[j]->self_uuid()});
      }
    }
    cfg.initial_voters = initial_voters;
    cfg.state_dir = dir.path / ("node-" + std::to_string(id));
    cfg.signing_key = crypto::ed25519_from_seed(keypairs[i].seed).value();
    cfg.voter_keys = voter_keys;
    cfg.clock = [this, i]() { return node_now_ns(i); };
    cfg.transport = transports[i].get();
    cfg.snapshot_backend = std::move(sb);
    groups[i].reset();
    net.set_offline(id, false);
    auto g = raft_core::RaftGroup::open(std::move(cfg));
    require(static_cast<bool>(g), "RaftGroup::open");
    groups[i] = std::move(g.value());
    net.register_node(id, groups[i].get(), transports[i].get());
  }

  void crash_node(std::size_t i) {
    net.set_offline(ids[i], true);
    groups[i].reset();
  }

  void tick_all(std::uint64_t step_ns = 25000000ULL, unsigned rounds = 4) {
    for (unsigned r = 0; r < rounds; ++r) {
      sim_now_ns += step_ns;
      for (std::size_t i = 0; i < groups.size(); ++i) {
        if (groups[i]) {
          groups[i]->tick(node_now_ns(i));
        }
      }
      net.pump_all(sim_now_ns, 256);
    }
  }

  void elect(std::size_t idx) {
    require(groups[idx] != nullptr, "elect offline node");
    sim_now_ns += raft_core::kElectionTimeoutMaxNs + 100000000ULL;
    groups[idx]->start_election_or_prevote(node_now_ns(idx));
    net.pump_all(sim_now_ns, 256);
    tick_all(25000000ULL, 6);
    require(groups[idx]->role() == ports::RaftRole::leader,
            "expected RaftGroup leader after election");
  }

  ports::RaftProposeResult propose_commit(std::size_t leader_idx,
                                          std::uint8_t client_tag,
                                          std::uint64_t req_seq,
                                          std::string_view payload) {
    require(groups[leader_idx] != nullptr, "leader offline");
    ports::RaftProposeRequest req{
        make_scope(cluster_tag),
        make_uuid(client_tag, 0xC1),
        1,
        req_seq,
        1,
        format::kBaseV11Feature,
        raft_core::Bytes(payload.begin(), payload.end())};
    auto res = groups[leader_idx]->propose(req);
    require(static_cast<bool>(res), "RaftGroup::propose");
    tick_all(25000000ULL, 4);
    require(groups[leader_idx]->commit_index() >= res.value().committed_index,
            "proposed entry did not commit");
    return res.value();
  }
};

}  // namespace harnessfs::fault_test
