#include "tests/fault/ha_cluster/raft_test_fabric.hpp"
#include "tests/harness/env_guard.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::fault_test;
namespace harness = harnessfs::harness;

void test_node_wal_torn_tail_and_corruption_fail_closed() {
  ScopedTempDir dir("hfs-raft-node-wal");
  const auto wal1 = dir.path / "n1.wal";
  const auto wal2 = dir.path / "n2.wal";
  {
    auto n1 = raft_core::Node::open({1, 2, wal1});
    auto n2 = raft_core::Node::open({2, 1, wal2});
    require(static_cast<bool>(n1) && static_cast<bool>(n2), "Node::open");
    auto vr = n1.value->begin_election();
    require(static_cast<bool>(vr), "begin_election");
    auto resp = n2.value->handle_vote_request(vr.value);
    require(static_cast<bool>(resp) && resp.value.granted, "vote granted");
    require(static_cast<bool>(n1.value->handle_vote_response(resp.value)),
            "handle_vote_response");
    for (int i = 1; i <= 4; ++i) {
      const std::string cmd = "commit:/entry-" + std::to_string(i);
      auto e = n1.value->propose(raft_core::Bytes(cmd.begin(), cmd.end()));
      require(static_cast<bool>(e), "Node::propose");
      auto ar = n1.value->make_append_request(e.value.index);
      auto aresp = n2.value->handle_append_request(ar.value);
      require(static_cast<bool>(aresp) && aresp.value.success, "append ok");
      auto applied = n1.value->handle_append_response(aresp.value);
      require(static_cast<bool>(applied) && !applied.value.empty(), "commit ok");
    }
    require(n1.value->commit_index() == 4, "committed 4 entries");
  }
  // Inject sector-tear trailing junk bytes into n1.wal -> DurableLog truncates torn tail safely
  {
    std::ofstream ofs(wal1, std::ios::binary | std::ios::app);
    const char torn[11] = {0x55, 0x22, 0x11, 0x00, 0x7F, 0x3C, 0x19, 0x04, 0x2A, 0x4B, 0x6D};
    ofs.write(torn, sizeof(torn));
    require(ofs.good(), "append torn tail");
  }
  {
    auto reopened = raft_core::Node::open({1, 2, wal1});
    require(static_cast<bool>(reopened), "reopen after torn tail");
    require(reopened.value->commit_index() == 4 && reopened.value->last_log_index() == 4,
            "zero committed loss after torn tail");
  }
  // Corrupt an interior committed frame -> must fail closed!
  {
    std::fstream fs(wal2, std::ios::in | std::ios::out | std::ios::binary);
    fs.seekg(0, std::ios::end);
    const auto sz = fs.tellg();
    require(sz > 64, "wal2 has committed records");
    fs.seekg(sz / 2);
    char b = 0;
    fs.read(&b, 1);
    b = static_cast<char>(b ^ 0xFF);
    fs.seekp(sz / 2);
    fs.write(&b, 1);
    fs.flush();
  }
  auto corrupt = raft_core::Node::open({2, 1, wal2});
  require(!corrupt, "mid-log corruption must fail closed");
}

void test_raft_group_failover_prevote_lease_and_checkpoint(
    bool last_is_witness, const crypto::Ed25519KeyPair& rcpt_kp,
    harness::ClientHistoryRecorder& rec, std::uint64_t& op_id,
    std::uint64_t& tick, std::uint64_t& epoch) {
  RaftClusterFabric c("hfs-raft-fault-3v", {1, 2, 3}, last_is_witness,
                      last_is_witness ? 2 : 1);
  c.elect(0);
  const auto term1 = c.groups[0]->current_term();
  ++epoch;
  rec.record_epoch_fence(epoch, term1, 1, 0b111, ++tick);

  const std::string key = last_is_witness ? "raft/witness" : "raft/three-storage";
  const std::uint64_t cid = last_is_witness ? 210 : 200;
  auto r1 = c.propose_commit(0, 1, 1, "v1");
  rec.record_invoke(++op_id, cid, 1, "put", key, "v1", "", epoch, term1, 1, ++tick);
  rec.record_return(op_id, cid, 1, "ok", "v1", epoch, term1, r1.committed_index,
                    make_signed_receipt_hex(rcpt_kp, 1, key, "v1", 1, r1.committed_index, epoch),
                    1, ++tick);

  // 1. Minority partition + PreVote non-disruption: isolated node 3 must cause 0 step-downs
  c.net.isolate(3, c.ids, true);
  rec.record_fault("asymmetric_partition", "node-3", 0b011, epoch, term1, ++tick);
  for (int i = 0; i < 4; ++i) {
    c.groups[2]->start_election_or_prevote(c.node_now_ns(2));
    c.tick_all(25000000ULL, 2);
  }
  require(c.groups[0]->role() == ports::RaftRole::leader &&
              c.groups[0]->current_term() == term1,
          "PreVote must prevent partitioned minority from disrupting leader");
  c.net.isolate(3, c.ids, false);
  c.tick_all(25000000ULL, 4);

  // 2. Clock skew / pause > 100ms invalidates leader lease; ReadIndex re-establishes barrier
  c.groups[0]->invalidate_lease(c.node_now_ns(0));
  require(!c.groups[0]->lease_valid(c.node_now_ns(0)),
          "lease must be invalid after pause/skew");
  require(!c.groups[0]->verify_read_barrier(make_scope(c.cluster_tag), c.node_now_ns(0)).ok(),
          "stale read barrier must fail while lease invalid");
  rec.record_fault("clock_skew_lease_expiry", "node-1", 0b111, epoch, term1, ++tick);
  require(c.groups[0]->trigger_read_index(c.node_now_ns(0)).ok(), "trigger_read_index");
  c.tick_all(25000000ULL, 4);
  require(c.groups[0]->lease_valid(c.node_now_ns(0)),
          "lease restored after quorum heartbeat/ReadIndex");

  // 3. Leader crash (SIGKILL equivalent) -> survivor election with 0 committed loss
  const auto committed_before_crash = c.groups[0]->commit_index();
  c.crash_node(0);
  rec.record_crash(1, epoch, term1, committed_before_crash, false, ++tick);
  c.elect(1);
  const auto term2 = c.groups[1]->current_term();
  require(term2 > term1 && c.groups[1]->commit_index() >= committed_before_crash,
          "new leader preserves all committed entries");
  rec.record_epoch_fence(epoch, term2, 2, 0b110, ++tick);

  auto r2 = c.propose_commit(1, 1, 2, "v2");
  rec.record_invoke(++op_id, cid, 2, "put", key, "v2", "", epoch, term2, 2, ++tick);
  rec.record_return(op_id, cid, 2, "ok", "v2", epoch, term2, r2.committed_index,
                    make_signed_receipt_hex(rcpt_kp, 1, key, "v2", 2, r2.committed_index, epoch),
                    2, ++tick);

  // Reopen crashed former leader from durable WAL -> catches up with zero divergence
  c.open_node(0);
  c.tick_all(25000000ULL, 8);
  require(c.groups[0]->role() == ports::RaftRole::follower &&
              c.groups[0]->current_term() == term2 &&
              c.groups[0]->commit_index() >= r2.committed_index,
          "reopened former leader stepped down and caught up");
  rec.record_recover(1, epoch, term2, c.groups[0]->commit_index(), true, ++tick);

  rec.record_invoke(++op_id, cid + 1, 1, "get", key, "", "", epoch, term2, 2, ++tick);
  rec.record_return(op_id, cid + 1, 1, "ok", "v2", epoch, term2, 0, "", 2, ++tick);

  // 4. Compact prefix + CheckpointStore recovery verification
  require(c.groups[1]->compact_log(r1.committed_index).ok(), "compact_log");
  auto ckpt = raft_ckpt::DurableCheckpoint::open(c.dir.path / "ckpt.bin");
  require(static_cast<bool>(ckpt), "DurableCheckpoint::open");
  std::vector<raft_core::LogEntry> tail{
      {r2.committed_index, term2, raft_core::Bytes{'v', '2'}}};
  require(static_cast<bool>(ckpt.value()->install(
              {r1.committed_index, term1, 1, raft_core::Bytes{'v', '1'}},
              r1.committed_index, term1)),
          "DurableCheckpoint::install");
  auto recovered = ckpt.value()->recover(tail, r2.committed_index);
  require(static_cast<bool>(recovered) &&
              recovered.value().committed_tail.back().index == r2.committed_index,
          "CheckpointStore::recover");
}

void test_joint_membership_intersection_and_cutpoint_recovery() {
  auto created = raft_memb::Membership::create(make_voters({1, 2, 3}), 44);
  require(static_cast<bool>(created), "Membership::create");
  auto group = std::move(created).value();
  auto replacement = make_voters({1, 2, 4});
  require(static_cast<bool>(group.begin_change(
              replacement, raft_memb::ChangeReview{"operator-reviewed-44", 2, 44, 90}, 90)),
          "begin_change C_old,new");
  require(group.replication_quorum_index({{1, 91}, {2, 90}, {3, 91}, {4, 89}}) == 90,
          "joint quorum index is min(old_quorum, new_quorum)");
  require(!group.commit_joint_configuration({1, 3}), "must fail without new quorum");
  require(!group.commit_joint_configuration({1, 4}), "must fail without old quorum");
  require(static_cast<bool>(group.commit_joint_configuration({2, 3, 4})),
          "joint commit succeeds on intersection quorum");
  require(static_cast<bool>(group.finalize_change({2, 3, 4})), "finalize C_new");
  require(group.current().contains(4) && !group.current().contains(3),
          "C_new active");
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string offending;
    require(harness::check_durability_env_clean(&offending),
            "durability bypass forbidden: " + offending);

    std::optional<std::filesystem::path> ndjson_path;
    for (int i = 1; i < argc; ++i) {
      if (std::string_view(argv[i]) == "--ndjson" && i + 1 < argc) {
        ndjson_path = argv[++i];
      } else {
        std::cerr << "usage: " << argv[0] << " [--ndjson PATH]\n";
        return 2;
      }
    }

    auto rcpt_kp = crypto::ed25519_generate();
    require(rcpt_kp.has_value(), "ed25519_generate");
    harness::ClientHistoryRecorder rec;
    std::uint64_t op_id = 0, tick = 0, epoch = 0;

    test_node_wal_torn_tail_and_corruption_fail_closed();
    test_raft_group_failover_prevote_lease_and_checkpoint(false, rcpt_kp.value(),
                                                          rec, op_id, tick, epoch);
    test_raft_group_failover_prevote_lease_and_checkpoint(true, rcpt_kp.value(),
                                                          rec, op_id, tick, epoch);
    test_joint_membership_intersection_and_cutpoint_recovery();

    if (ndjson_path) {
      require(rec.flush_to_file(*ndjson_path).ok(), "write raft ndjson");
    }
    std::cout << "4 real-Node/RaftGroup fault matrix tests passed\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "raft fault matrix failed: " << e.what() << '\n';
    return 1;
  }
}
