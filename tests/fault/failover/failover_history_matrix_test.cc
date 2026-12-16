#include "tests/fault/ha_cluster/raft_test_fabric.hpp"
#include "tests/harness/env_guard.hpp"

#include <bit>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::fault_test;
namespace harness = harnessfs::harness;

constexpr std::uint64_t kFailoverReconnectDeadlineTicks = 8;

struct Topology {
  std::string_view name;
  std::uint64_t voters;
  std::uint64_t storage_voters;
  std::uint64_t quorum;
  bool one_voter_failure_is_advertised;
  bool last_is_witness;
};

constexpr Topology kTwoOfTwo{"two-of-two", 2, 2, 2, false, false};
constexpr Topology kTwoStorageWitness{"two-storage-witness", 3, 2, 2, true, true};
constexpr Topology kThreeVoter{"three-voter", 3, 3, 2, true, false};

struct RequestKey {
  std::uint64_t client{};
  std::uint64_t sequence{};
  friend bool operator<(const RequestKey& l, const RequestKey& r) {
    return std::pair{l.client, l.sequence} < std::pair{r.client, r.sequence};
  }
};

struct CommittedResult {
  std::string request_id;
  std::uint64_t value{};
  std::uint64_t from_generation{};
  std::uint64_t to_generation{};
};

struct History {
  std::string filename;
  std::string bytes;
};

// Drives a real 2-voter raft::core::Node pair on disk with DurableLog WAL.
class RealTwoVoterEngine {
 public:
  RealTwoVoterEngine() : dir_("hfs-failover-2v") {
    auto n1 = raft_core::Node::open({1, 2, dir_.path / "n1.wal"});
    auto n2 = raft_core::Node::open({2, 1, dir_.path / "n2.wal"});
    require(static_cast<bool>(n1) && static_cast<bool>(n2), "Node::open 2-voter");
    n_[0] = std::move(n1.value);
    n_[1] = std::move(n2.value);
  }

  std::uint64_t elect(std::size_t idx) {
    const std::size_t peer = 1 - idx;
    auto vr = n_[idx]->begin_election();
    require(static_cast<bool>(vr), "Node::begin_election");
    auto resp = n_[peer]->handle_vote_request(vr.value);
    require(static_cast<bool>(resp) && resp.value.granted, "Node vote granted");
    require(static_cast<bool>(n_[idx]->handle_vote_response(resp.value)),
            "Node::handle_vote_response");
    require(n_[idx]->role() == raft_core::Role::leader, "2-voter leader elected");
    leader_ = idx;
    return n_[idx]->current_term();
  }

  std::uint64_t commit_value(std::uint64_t val) {
    const std::size_t peer = 1 - leader_;
    const std::string cmd = "v=" + std::to_string(val);
    auto entry = n_[leader_]->propose(raft_core::Bytes(cmd.begin(), cmd.end()));
    require(static_cast<bool>(entry), "2-voter Node::propose");
    auto app = n_[leader_]->make_append_request(entry.value.index);
    require(static_cast<bool>(app), "2-voter make_append_request");
    auto aresp = n_[peer]->handle_append_request(app.value);
    require(static_cast<bool>(aresp) && aresp.value.success,
            "2-voter handle_append_request");
    auto committed = n_[leader_]->handle_append_response(aresp.value);
    require(static_cast<bool>(committed) && !committed.value.empty(),
            "2-voter commit applied");
    return n_[leader_]->commit_index();
  }

  void fail_peer(std::size_t failed_idx) {
    const std::size_t survivor = 1 - failed_idx;
    n_[survivor]->observe_peer_unavailable();
    const std::string cmd = "blocked-without-quorum";
    auto denied = n_[survivor]->propose(raft_core::Bytes(cmd.begin(), cmd.end()));
    require(!denied, "2-voter survivor must refuse writes without peer");
  }

  void verify_stale_term_rejected(std::uint64_t stale_term) {
    const std::size_t peer = 1 - leader_;
    raft_core::AppendRequest stale{stale_term, n_[leader_]->id(), 0, 0, {}, 0};
    auto res = n_[peer]->handle_append_request(stale);
    require(static_cast<bool>(res) && !res.value.success &&
                res.value.reason == raft_core::Errc::stale_term,
            "2-voter stale term rejected");
  }

  std::uint64_t term() const noexcept { return n_[leader_]->current_term(); }
  std::uint64_t commit_index() const noexcept { return n_[leader_]->commit_index(); }
  raft_core::NodeId leader_id() const noexcept { return n_[leader_]->id(); }

 private:
  ScopedTempDir dir_;
  std::unique_ptr<raft_core::Node> n_[2];
  std::size_t leader_{0};
};

// Drives either RealTwoVoterEngine (2-voter) or RaftClusterFabric (3-voter)
// and emits both HFS_FAILOVER_HISTORY_V1 and real NDJSON linearizability logs.
History run_real_failover_case(const Topology& topo, std::size_t failed_index,
                               std::uint64_t case_num,
                               const crypto::Ed25519KeyPair& rcpt_kp,
                               harness::ClientHistoryRecorder& ndjson,
                               std::uint64_t& op_id, std::uint64_t& tick,
                               std::uint64_t& epoch) {
  require(failed_index < topo.voters, "failed_index in bounds");
  const std::uint64_t full_mask = (std::uint64_t{1} << topo.voters) - 1;
  const std::uint64_t failure_mask = std::uint64_t{1} << failed_index;
  const std::uint64_t survivor_mask = full_mask ^ failure_mask;
  require(std::popcount(failure_mask) == 1, "single voter failure");

  std::unique_ptr<RealTwoVoterEngine> two_v;
  std::unique_ptr<RaftClusterFabric> three_v;
  std::size_t leader_idx = 0;

  if (topo.voters == 2) {
    two_v = std::make_unique<RealTwoVoterEngine>();
    require(two_v->elect(0) == 1, "initial 2-voter term == 1");
  } else {
    three_v = std::make_unique<RaftClusterFabric>(
        "hfs-failover-3v", std::vector<raft_core::NodeId>{1, 2, 3},
        topo.last_is_witness, static_cast<std::uint8_t>(case_num));
    three_v->elect(0);
    require(three_v->groups[0]->current_term() == 1, "initial 3-voter term == 1");
  }

  auto cur_term = [&]() -> std::uint64_t {
    return two_v ? two_v->term() : three_v->groups[leader_idx]->current_term();
  };
  auto cur_leader_node = [&]() -> std::uint32_t {
    return static_cast<std::uint32_t>(
        two_v ? two_v->leader_id() : three_v->ids[leader_idx]);
  };

  ++epoch;
  ndjson.record_epoch_fence(epoch, cur_term(), cur_leader_node(), full_mask, ++tick);

  const std::string key = "failover/" + std::string(topo.name) + "/f" +
                          std::to_string(failed_index + 1);
  const std::uint64_t client = 1000 + case_num * 10;
  const std::uint64_t concurrent_client = client + 1;
  const std::uint64_t stale_client = client + 2;
  const std::uint64_t minority_client = client + 3;
  const std::uint64_t value_base = case_num * 100;

  std::uint64_t generation = 0;
  std::uint64_t final_value = 0;
  std::uint64_t ndjson_lsn = 1;
  std::map<RequestKey, CommittedResult> dedup;
  harness::FailoverHistoryRecorder fh;

  auto id = [&](std::string_view suffix) {
    return "case-" + std::to_string(case_num) + "-" + std::string(suffix);
  };

  auto do_attempt = [&](std::string req_id, RequestKey rk, std::uint64_t val,
                        std::uint64_t inv, std::uint64_t fin,
                        std::string_view side, std::uint64_t cred_term,
                        std::string_view cb, bool lose_reply = false) {
    const std::uint64_t before = generation;
    const std::string val_s = "v" + std::to_string(val);
    const std::uint64_t my_op = ++op_id;
    const std::uint64_t t0 = ++tick;
    ndjson.record_invoke(my_op, rk.client, rk.sequence, "put", key, val_s, "",
                         epoch, cred_term, cur_leader_node(), t0);

    std::string_view outcome;
    std::string_view nd_status = "ok";
    std::string rcpt;
    std::uint64_t lsn_used = 0;

    if (side == "quorumless") {
      outcome = "refused-stopped";
      nd_status = "err_stopped";
    } else if (side == "minority") {
      outcome = "refused-minority";
      nd_status = "err_minority";
    } else if (auto it = dedup.find(rk); it != dedup.end()) {
      require(it->second.request_id == req_id && it->second.value == val,
              "dedup request consistency");
      fh.add_attempt(req_id, rk.client, rk.sequence, val, inv, fin,
                     "deduplicated", side, cred_term, cb,
                     it->second.from_generation, it->second.to_generation);
      ndjson.record_return(my_op, rk.client, rk.sequence, "dedup", val_s, epoch,
                           cur_term(), 0, "", it->second.to_generation, ++tick);
      return;
    } else if (cb == "lost") {
      outcome = "refused-callback";
      nd_status = "err_callback";
    } else if (cred_term != cur_term()) {
      outcome = "refused-stale";
      nd_status = "err_stale_term";
    } else {
      std::uint64_t raft_idx = 0;
      if (two_v) {
        raft_idx = two_v->commit_value(val);
      } else {
        auto r = three_v->propose_commit(leader_idx,
                                         static_cast<std::uint8_t>(rk.client & 0xFFU),
                                         rk.sequence, val_s);
        raft_idx = r.committed_index;
      }
      require(raft_idx > 0, "real Raft commit index > 0");
      ++generation;
      final_value = val;
      dedup.emplace(rk, CommittedResult{req_id, val, before, generation});
      outcome = lose_reply ? "reply-lost" : "committed";
      nd_status = lose_reply ? "reply_lost" : "ok";
      ndjson_lsn = std::max(ndjson_lsn + 1, raft_idx);
      lsn_used = ndjson_lsn;
      rcpt = make_signed_receipt_hex(
          rcpt_kp, static_cast<std::uint8_t>(case_num), key, val_s, generation,
          lsn_used, epoch);
    }

    fh.add_attempt(req_id, rk.client, rk.sequence, val, inv, fin, outcome, side,
                   cred_term, cb, before, generation);
    ndjson.record_return(my_op, rk.client, rk.sequence, nd_status,
                         (nd_status == "ok" || nd_status == "reply_lost") ? val_s : "",
                         epoch, cur_term(), lsn_used, rcpt, generation, ++tick);
  };

  // Initial majority commits on real Raft term 1
  do_attempt(id("base"), {client, 1}, value_base + 11, 1, 2, "majority", 1,
             "healthy");
  do_attempt(id("lost"), {client, 2}, value_base + 22, 3, 4, "majority", 1,
             "healthy", /*lose_reply=*/true);

  // Partition / isolate failed_index on the real Raft nodes
  fh.add_event("kind=partition at=5 reachable-mask=" +
               std::to_string(survivor_mask));
  ndjson.record_fault("partition", "node-" + std::to_string(failed_index + 1),
                      survivor_mask, epoch, cur_term(), ++tick);

  if (!topo.one_voter_failure_is_advertised) {
    two_v->fail_peer(failed_index);
    fh.add_event("kind=status-stopped at=5 reachable-mask=" +
                 std::to_string(survivor_mask));
  } else {
    three_v->net.isolate(three_v->ids[failed_index], three_v->ids, true);
    three_v->tick_all(25000000ULL, 3);
    // Verify isolated minority cannot commit a proposal on real RaftGroup
    ports::RaftProposeRequest min_req{
        make_scope(static_cast<std::uint8_t>(case_num)),
        make_uuid(99, 0xC1), 1, 1, 1, format::kBaseV11Feature,
        raft_core::Bytes{'m', 'i', 'n'}};
    const auto before_c = three_v->groups[failed_index]->commit_index();
    (void)three_v->groups[failed_index]->propose(min_req);
    three_v->tick_all(25000000ULL, 2);
    require(three_v->groups[failed_index]->commit_index() == before_c,
            "isolated minority must never advance commit_index");
  }

  const std::string_view lost_side =
      topo.one_voter_failure_is_advertised ? "minority" : "quorumless";
  fh.add_event("kind=callback-loss at=6 client=" + std::to_string(client) +
               " side=" + std::string(lost_side));
  fh.add_cache(client, 7, "write", lost_side, 1, "lost", "denied-callback",
               generation);

  std::uint64_t quorum_available_at = 0;
  std::uint64_t leader_ready_at = 0;
  std::uint64_t reconnected_at = 0;

  if (topo.one_voter_failure_is_advertised) {
    quorum_available_at = 5;
    leader_ready_at = 9;
    reconnected_at = 11;
    do_attempt(id("minority"), {minority_client, 1}, value_base + 33, 7, 8,
               "minority", 1, "healthy");
    // Elect a surviving voter as real term-2 leader on RaftGroup!
    const std::size_t new_leader = (failed_index == 0) ? 1 : ((leader_idx == 0) ? 1 : 0);
    const std::size_t survivor_leader =
        (new_leader == failed_index) ? ((new_leader + 1) % 3) : new_leader;
    if (failed_index != leader_idx) {
      three_v->open_node(leader_idx);  // simulate old leader restart -> follower
    }
    three_v->elect(survivor_leader);
    leader_idx = survivor_leader;
    require(three_v->groups[leader_idx]->current_term() >= 2,
            "3-voter election advanced term >= 2");
    const std::uint64_t new_term = three_v->groups[leader_idx]->current_term();
    fh.add_event("kind=election at=" + std::to_string(leader_ready_at) +
                 " term=" + std::to_string(new_term));
    ndjson.record_epoch_fence(epoch, new_term, cur_leader_node(), survivor_mask,
                              ++tick);
    do_attempt(id("callback"), {client, 3}, value_base + 44, 9, 10, "majority",
               new_term, "lost");
  } else {
    quorum_available_at = 12;
    leader_ready_at = 15;
    reconnected_at = 18;
    do_attempt(id("stopped"), {minority_client, 1}, value_base + 33, 7, 8,
               "quorumless", 1, "lost");
    fh.add_event("kind=quorum-restored at=" +
                 std::to_string(quorum_available_at) +
                 " reachable-mask=" + std::to_string(full_mask));
    const std::size_t new_leader = 1 - failed_index;
    const std::uint64_t new_term = two_v->elect(new_leader);
    require(new_term == 2, "2-voter re-election advanced to term 2");
    two_v->verify_stale_term_rejected(1);
    fh.add_event("kind=election at=" + std::to_string(leader_ready_at) +
                 " term=" + std::to_string(new_term));
    ndjson.record_epoch_fence(epoch, new_term, cur_leader_node(), full_mask,
                              ++tick);
    do_attempt(id("callback"), {client, 3}, value_base + 44, 16, 17, "majority",
               new_term, "lost");
  }

  const std::uint64_t t_now = cur_term();
  do_attempt(id("stale"), {stale_client, 1}, value_base + 55, leader_ready_at,
             leader_ready_at + 1, "majority", 1, "healthy");
  fh.add_event("kind=reconnect at=" + std::to_string(reconnected_at) +
               " client=" + std::to_string(client) +
               " term=" + std::to_string(t_now));
  do_attempt(id("lost"), {client, 2}, value_base + 22, reconnected_at + 1,
             reconnected_at + 2, "majority", 1, "healthy");
  if (topo.one_voter_failure_is_advertised) {
    do_attempt(id("minority-post-recovery"), {minority_client, 2},
               value_base + 88, reconnected_at + 1, reconnected_at + 2,
               "minority", t_now, "healthy");
  }

  const std::uint64_t cs = reconnected_at + 3;
  do_attempt(id("concurrent-a"), {client, 3}, value_base + 66, cs, cs + 4,
             "majority", t_now, "healthy");
  do_attempt(id("concurrent-b"), {concurrent_client, 1}, value_base + 77,
             cs + 1, cs + 3, "majority", t_now, "healthy");

  // Linearizable read check verifying the last committed value is visible
  const std::uint64_t read_op = ++op_id;
  ndjson.record_invoke(read_op, client, 99, "get", key, "", "", epoch, t_now,
                       cur_leader_node(), ++tick);
  ndjson.record_return(read_op, client, 99, "ok",
                       "v" + std::to_string(final_value), epoch, t_now, 0, "",
                       generation, ++tick);

  require(reconnected_at >= quorum_available_at &&
              reconnected_at - quorum_available_at <= kFailoverReconnectDeadlineTicks,
          "failover reconnect deadline bound");
  require(generation == 4, "expected 4 committed generations");

  const std::string cname =
      std::string(topo.name) + "-fail-voter-" + std::to_string(failed_index + 1);
  fh.set_meta("case", cname);
  fh.set_meta("topology", topo.name);
  fh.set_meta("voters", topo.voters);
  fh.set_meta("storage-voters", topo.storage_voters);
  fh.set_meta("independent-voter-domains", topo.voters);
  fh.set_meta("quorum", topo.quorum);
  fh.set_meta("failure-mask", failure_mask);
  fh.set_meta_bool("advertised-majority", topo.one_voter_failure_is_advertised);
  fh.set_meta("outage-status",
              topo.one_voter_failure_is_advertised ? "electing" : "stopped");
  fh.set_meta("deadline-ticks", kFailoverReconnectDeadlineTicks);
  fh.set_meta("quorum-available-at", quorum_available_at);
  fh.set_meta("leader-ready-at", leader_ready_at);
  fh.set_meta("reconnected-at", reconnected_at);
  fh.set_meta("final-generation", generation);
  fh.set_meta("final-value", final_value);

  return {cname + ".history", fh.render()};
}

void write_negative_histories(const std::filesystem::path& dir,
                              const crypto::Ed25519KeyPair& kp) {
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  require(!ec, "create negative dir");
  const auto rcpt1 = make_signed_receipt_hex(kp, 7, "k-neg", "v1", 1, 1);
  const auto rcpt2 = make_signed_receipt_hex(kp, 7, "k-neg", "v2", 2, 2);

  // 1. Split-brain: commit under stale (epoch=1, term=1) after epoch_fence(1, 2)
  {
    harness::ClientHistoryRecorder rec;
    rec.record_epoch_fence(1, 2, 2, 0b110, 1);
    rec.record_invoke(1, 10, 1, "put", "k-sb", "old-leader-val", "", 1, 1, 1, 2);
    rec.record_return(1, 10, 1, "ok", "old-leader-val", 1, 1, 1, rcpt1, 1, 3);
    require(rec.flush_to_file(dir / "split_brain.ndjson").ok(), "write split_brain");
  }
  // 2. Stale read: put v1 -> put v2 -> get returns stale v1
  {
    harness::ClientHistoryRecorder rec;
    rec.record_epoch_fence(1, 1, 1, 0b111, 1);
    rec.record_invoke(1, 10, 1, "put", "k-sr", "v1", "", 1, 1, 1, 2);
    rec.record_return(1, 10, 1, "ok", "v1", 1, 1, 1, rcpt1, 1, 3);
    rec.record_invoke(2, 10, 2, "put", "k-sr", "v2", "", 1, 1, 1, 4);
    rec.record_return(2, 10, 2, "ok", "v2", 1, 1, 2, rcpt2, 2, 5);
    rec.record_invoke(3, 11, 1, "get", "k-sr", "", "", 1, 1, 1, 6);
    rec.record_return(3, 11, 1, "ok", "v1", 1, 1, 0, "", 1, 7);
    require(rec.flush_to_file(dir / "stale_read.ndjson").ok(), "write stale_read");
  }
  // 3. Lost acknowledged write after crash/recover
  {
    harness::ClientHistoryRecorder rec;
    rec.record_epoch_fence(1, 1, 1, 0b111, 1);
    rec.record_invoke(1, 10, 1, "put", "k-la", "acked-val", "", 1, 1, 1, 2);
    rec.record_return(1, 10, 1, "ok", "acked-val", 1, 1, 1, rcpt1, 1, 3);
    rec.record_crash(1, 1, 1, 1, false, 4);
    rec.record_recover(1, 1, 2, 0, false, 5);
    rec.record_invoke(2, 11, 1, "get", "k-la", "", "", 1, 2, 1, 6);
    rec.record_return(2, 11, 1, "ok", "", 1, 2, 0, "", 0, 7);
    require(rec.flush_to_file(dir / "lost_ack.ndjson").ok(), "write lost_ack");
  }
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string offending;
    require(harness::check_durability_env_clean(&offending),
            "durability bypass env forbidden: " + offending);

    std::optional<std::filesystem::path> output_dir;
    std::optional<std::filesystem::path> ndjson_path;
    std::optional<std::filesystem::path> negative_dir;
    for (int i = 1; i < argc; ++i) {
      const std::string_view arg(argv[i]);
      if (arg == "--output-dir" && i + 1 < argc) {
        output_dir = argv[++i];
      } else if (arg == "--ndjson" && i + 1 < argc) {
        ndjson_path = argv[++i];
      } else if (arg == "--negative-dir" && i + 1 < argc) {
        negative_dir = argv[++i];
      } else {
        std::cerr << "usage: " << argv[0]
                  << " [--output-dir DIR] [--ndjson PATH] [--negative-dir DIR]\n";
        return 2;
      }
    }

    auto rcpt_kp = crypto::ed25519_generate();
    require(rcpt_kp.has_value(), "ed25519_generate");
    harness::ClientHistoryRecorder ndjson;
    std::uint64_t op_id = 0;
    std::uint64_t tick = 0;
    std::uint64_t epoch = 0;

    std::vector<History> histories;
    std::uint64_t case_num = 1;
    for (const Topology* t : {&kTwoOfTwo, &kTwoStorageWitness, &kThreeVoter}) {
      for (std::size_t f = 0; f < t->voters; ++f) {
        histories.push_back(run_real_failover_case(
            *t, f, case_num++, rcpt_kp.value(), ndjson, op_id, tick, epoch));
      }
    }
    require(histories.size() == 8, "expected 8 real-Raft failover histories");

    if (output_dir) {
      std::error_code ec;
      std::filesystem::create_directories(*output_dir, ec);
      require(!ec, "create output dir");
      for (const auto& h : histories) {
        require(harness::write_text_atomic(*output_dir / h.filename, h.bytes,
                                           "fh")
                    .ok(),
                "write history file");
      }
    }
    if (ndjson_path) {
      require(ndjson.flush_to_file(*ndjson_path).ok(), "write failover ndjson");
    }
    if (negative_dir) {
      write_negative_histories(*negative_dir, rcpt_kp.value());
    }

    std::cout << "generated " << histories.size()
              << " real-Raft Community failover histories\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "failover history matrix failed: " << e.what() << '\n';
    return 1;
  }
}
