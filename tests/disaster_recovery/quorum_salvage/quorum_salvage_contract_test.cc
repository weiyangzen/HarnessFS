#include <harnessfs/raft/core/raft_group.hpp>
#include <harnessfs/raft/core/raft_rpc.hpp>
#include <harnessfs/restore/restore.hpp>
#include <harnessfs/store/target/storage_target.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace qs = harnessfs::restore::quorum_salvage;
namespace rst = harnessfs::restore;
namespace fmt = harnessfs::format;
namespace crypto = harnessfs::platform::crypto;
namespace cluster = harnessfs::platform::cluster;
namespace ports = harnessfs::platform::ports;
namespace rcore = harnessfs::raft::core;
namespace rckpt = harnessfs::raft::checkpoint;
namespace rmemb = harnessfs::raft::membership;
namespace stgt = harnessfs::store::target;

namespace {

#define REQUIRE(cond)                                                          \
  do {                                                                         \
    if (!(cond)) {                                                             \
      throw std::runtime_error(std::string("REQUIRE failed: ") + #cond +       \
                               " at line " + std::to_string(__LINE__));        \
    }                                                                          \
  } while (false)

qs::Bytes to_bytes(std::string_view s) { return {s.begin(), s.end()}; }

template <class T>
T filled(std::uint8_t seed) {
  T out{};
  for (std::size_t i = 0; i != out.size(); ++i) out[i] = static_cast<std::uint8_t>(seed + i * 11U);
  return out;
}

struct TempDir {
  std::filesystem::path path;
  explicit TempDir(std::string_view tag) {
    static std::atomic<std::uint64_t> seq{0};
    path = std::filesystem::temp_directory_path() /
           ("hfs-ha010-" + std::string(tag) + "-" +
            std::to_string(static_cast<long long>(::getpid())) + "-" + std::to_string(++seq));
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
  }
  ~TempDir() { std::error_code ec; std::filesystem::remove_all(path, ec); }
};

class LoopbackRaftRouter final : public ports::RpcTransportPort {
 public:
  void register_node(const ports::Uuid& peer_uuid, rcore::RaftGroup* group) {
    std::lock_guard lk(mu_); nodes_[peer_uuid] = group; partitioned_.erase(peer_uuid);
  }
  void partition_node(const ports::Uuid& peer_uuid) {
    std::lock_guard lk(mu_); partitioned_.insert(peer_uuid); nodes_.erase(peer_uuid);
  }
  void advance_clock(std::uint64_t delta_ns) noexcept { now_ns_.fetch_add(delta_ns, std::memory_order_relaxed); }
  std::uint64_t now_ns() const noexcept { return now_ns_.load(std::memory_order_relaxed); }

  ports::Status submit(const ports::RpcRequestView& request, ports::RpcCompletionSink* sink) override {
    rcore::RaftGroup* target = nullptr;
    {
      std::lock_guard lk(mu_);
      if (partitioned_.count(request.identity.peer_uuid) == 0) {
        if (auto it = nodes_.find(request.identity.peer_uuid); it != nodes_.end()) target = it->second;
      }
    }
    if (target == nullptr) {
      if (sink) sink->on_rpc_completion({request.identity, ports::PortErrc::unavailable, request.message_type, {}});
      return ports::Status::success();
    }
    auto resp = target->handle_incoming_wire_frame(request.payload, now_ns());
    if (sink) {
      if (resp) sink->on_rpc_completion({request.identity, ports::PortErrc::none,
                                         static_cast<std::uint16_t>(request.message_type + 1U), resp.value});
      else sink->on_rpc_completion({request.identity, ports::PortErrc::corrupt_data, request.message_type, {}});
    }
    return ports::Status::success();
  }
  ports::Status cancel(const ports::RpcRequestIdentity&) override { return ports::Status::success(); }
  ports::Result<std::size_t> pump(std::uint64_t, std::size_t) override { return ports::Result<std::size_t>::success(0); }
  bool is_peer_connected(const ports::Uuid& p) const noexcept override {
    std::lock_guard lk(mu_); return partitioned_.count(p) == 0 && nodes_.count(p) != 0;
  }
  ports::Result<ports::RpcPeerStats> peer_stats(const ports::Uuid& p) const override {
    const bool c = is_peer_connected(p);
    return ports::Result<ports::RpcPeerStats>::success({0, 0, 64, 64, c, c});
  }
  ports::Status grant_credits(const ports::Uuid&, ports::RpcLane, std::size_t) override { return ports::Status::success(); }
  ports::Status close_connections_for_issuer(const ports::Digest256&) override { return ports::Status::success(); }
  ports::Status close_connections_for_serial(std::span<const ports::Byte>) override { return ports::Status::success(); }

 private:
  mutable std::mutex mu_;
  std::map<ports::Uuid, rcore::RaftGroup*> nodes_;
  std::set<ports::Uuid> partitioned_;
  std::atomic<std::uint64_t> now_ns_{1'000'000'000ULL};
};

void seal_raid5_2plus1_stripe(
    const qs::Uuid& cluster_id, std::uint64_t epoch, const qs::Digest256& content_id,
    std::uint64_t generation, std::uint64_t extent_index, const qs::Bytes& logical,
    const std::array<stgt::LocalStorageTarget*, 3>& targets,
    const std::array<qs::Uuid, 3>& node_uuids, const std::array<qs::Uuid, 3>& dev_uuids,
    std::vector<qs::ExpectedExtentLayout>& layouts_out) {
  const std::size_t shard_len = (logical.size() + 1U) / 2U;
  std::array<qs::Bytes, 3> shards{qs::Bytes(shard_len, 0), qs::Bytes(shard_len, 0), qs::Bytes(shard_len, 0)};
  for (std::size_t i = 0; i != logical.size(); ++i) {
    if (i < shard_len) shards[0][i] = logical[i];
    else shards[1][i - shard_len] = logical[i];
  }
  for (std::size_t b = 0; b != shard_len; ++b) shards[2][b] = shards[0][b] ^ shards[1][b];

  qs::ExpectedExtentLayout lay{content_id, generation, extent_index, 2, 1, fmt::Codec::xor_p, {}};
  for (std::uint8_t s = 0; s != 3U; ++s) {
    lay.placements.push_back({s, node_uuids[s], dev_uuids[s]});
    fmt::PersistentHeaderV2 hdr{fmt::kPersistentV2Version, cluster_id, content_id, generation,
                                extent_index, epoch, 2, 1, s, fmt::Codec::xor_p,
                                static_cast<std::uint32_t>(logical.size()),
                                static_cast<std::uint32_t>(shard_len), crypto::blake3_256(shards[s])};
    const ports::StageShardRequest sreq{
        cluster_id, {content_id, generation, extent_index, s}, {node_uuids[s], dev_uuids[s]}, hdr, shards[s], epoch};
    REQUIRE(targets[s]->stage_shard(sreq).ok() && targets[s]->seal_shard(sreq).has_value());
  }
  layouts_out.push_back(std::move(lay));
}

void seal_rep3_extent(
    const qs::Uuid& cluster_id, std::uint64_t epoch, const qs::Digest256& content_id,
    std::uint64_t generation, std::uint64_t extent_index, const qs::Bytes& logical,
    const std::array<stgt::LocalStorageTarget*, 3>& targets,
    const std::array<qs::Uuid, 3>& node_uuids, const std::array<qs::Uuid, 3>& dev_uuids,
    std::vector<qs::ExpectedExtentLayout>& layouts_out) {
  qs::ExpectedExtentLayout lay{content_id, generation, extent_index, 1, 2, fmt::Codec::rep3, {}};
  for (std::uint8_t s = 0; s != 3U; ++s) {
    lay.placements.push_back({s, node_uuids[s], dev_uuids[s]});
    fmt::PersistentHeaderV2 hdr{fmt::kPersistentV2Version, cluster_id, content_id, generation,
                                extent_index, epoch, 1, 2, s, fmt::Codec::rep3,
                                static_cast<std::uint32_t>(logical.size()),
                                static_cast<std::uint32_t>(logical.size()), crypto::blake3_256(logical)};
    const ports::StageShardRequest sreq{
        cluster_id, {content_id, generation, extent_index, s}, {node_uuids[s], dev_uuids[s]}, hdr, logical, epoch};
    REQUIRE(targets[s]->stage_shard(sreq).ok() && targets[s]->seal_shard(sreq).has_value());
  }
  layouts_out.push_back(std::move(lay));
}

fmt::GcProofV2 build_signed_gc_proof_v2(
    const qs::Uuid& cluster_id, std::uint64_t cluster_epoch, const qs::Digest256& target_cid,
    std::uint64_t target_gen,
    const std::vector<std::pair<std::uint64_t, const crypto::Ed25519KeyPair*>>& signers,
    std::uint16_t total_voters) {
  fmt::GcProofV2 pf{};
  pf.cluster_epoch = cluster_epoch; pf.frozen_seq = 10;
  pf.target_content_id = target_cid; pf.target_generation = target_gen; pf.grace_epoch = cluster_epoch;
  for (auto& f : pf.ref_fences) { f.checked_at_sequence = 12; f.references = 0; }
  pf.blake3_proof = fmt::compute_gc_proof_v2_digest(pf);

  const qs::Digest256 cfg_digest = crypto::blake3_256(signers.front().second->public_key);
  fmt::QuorumCertV21 qc{};
  qc.cert_kind = fmt::QuorumCertKind::cft_single;
  qc.purpose_tag = fmt::QuorumPurposeTag::gc_erase_v20;
  qc.old_quorum_min = static_cast<std::uint16_t>(total_voters / 2U + 1U);
  qc.cluster_uuid = cluster_id; qc.cell_uuid = cluster_id;
  qc.authority_scope_id = crypto::blake3_256(cluster_id);
  qc.authority_epoch = cluster_epoch; qc.raft_term = 3; qc.committed_index = 15;
  qc.config_epoch = cluster_epoch; qc.old_config_digest = cfg_digest;
  qc.target_digest = fmt::compute_gc_proof_v2_target_digest(cluster_id, cfg_digest, qc.committed_index, pf.blake3_proof);
  const auto preimage = fmt::quorum_cert_signing_digest(qc);
  for (const auto& [vid, kp] : signers) {
    const auto sig = crypto::ed25519_sign(kp->seed, std::span<const qs::Byte>(preimage)).value();
    qc.signers.push_back({vid, cluster_epoch, fmt::kQuorumRoleOld, sig});
  }
  pf.quorum_cert = std::move(qc);
  return pf;
}

void test_3node_plt008_cluster_2voter_destruction_salvage_and_fencing() {
  TempDir tmp{"cluster3"};
  const qs::Uuid old_cluster = filled<qs::Uuid>(0x21);
  constexpr std::uint64_t kOldEpoch = 7;

  std::array<qs::Uuid, 3> voter_uuids{filled<qs::Uuid>(0x31), filled<qs::Uuid>(0x32), filled<qs::Uuid>(0x33)};
  std::array<qs::Uuid, 4> dev_uuids{filled<qs::Uuid>(0x41), filled<qs::Uuid>(0x42), filled<qs::Uuid>(0x43), filled<qs::Uuid>(0x44)};
  std::array<crypto::Ed25519KeyPair, 3> voter_kps{
      crypto::ed25519_from_seed(filled<qs::Digest256>(0x51)).value(),
      crypto::ed25519_from_seed(filled<qs::Digest256>(0x52)).value(),
      crypto::ed25519_from_seed(filled<qs::Digest256>(0x53)).value()};
  std::array<crypto::Ed25519KeyPair, 4> receipt_kps{
      crypto::ed25519_from_seed(filled<qs::Digest256>(0x61)).value(),
      crypto::ed25519_from_seed(filled<qs::Digest256>(0x62)).value(),
      crypto::ed25519_from_seed(filled<qs::Digest256>(0x63)).value(),
      crypto::ed25519_from_seed(filled<qs::Digest256>(0x64)).value()};
  const auto old_ca_kp = crypto::ed25519_from_seed(filled<qs::Digest256>(0x71)).value();
  const auto old_issuer_kp = crypto::ed25519_from_seed(filled<qs::Digest256>(0x72)).value();

  auto voter_set = rmemb::VoterSet::create({
      {1, rmemb::VoterRole::storage, {"host-1", "pdu-a", "nvme-1"}},
      {2, rmemb::VoterRole::storage, {"host-2", "pdu-b", "nvme-2"}},
      {3, rmemb::VoterRole::storage, {"host-3", "pdu-c", "nvme-3"}},
  });
  REQUIRE(voter_set.operator bool());

  LoopbackRaftRouter router;
  const ports::AuthorityScope old_scope{old_cluster, old_cluster, crypto::blake3_256(old_cluster), kOldEpoch};
  std::vector<fmt::QuorumVoterKey> vkeys;
  for (std::size_t i = 0; i < 3; ++i) vkeys.push_back({i + 1U, kOldEpoch, voter_kps[i].public_key});

  std::array<std::unique_ptr<rcore::RaftGroup>, 3> raft_nodes;
  for (std::size_t i = 0; i < 3; ++i) {
    rcore::RaftGroupConfig rcfg;
    rcfg.scope = old_scope; rcfg.self_id = i + 1U; rcfg.self_peer_uuid = voter_uuids[i];
    for (std::size_t j = 0; j < 3; ++j) if (j != i) rcfg.peers.push_back({j + 1U, voter_uuids[j]});
    rcfg.initial_voters = voter_set.value();
    rcfg.state_dir = tmp.path / ("raft-voter-" + std::to_string(i + 1U));
    rcfg.signing_key = crypto::ed25519_from_seed(voter_kps[i].seed).value();
    rcfg.key_epoch = kOldEpoch; rcfg.voter_keys = vkeys;
    rcfg.clock = [&router]() { return router.now_ns(); };
    rcfg.transport = &router;
    raft_nodes[i] = rcore::RaftGroup::open(std::move(rcfg)).value();
    router.register_node(voter_uuids[i], raft_nodes[i].get());
  }

  router.advance_clock(1'500'000'000ULL);
  raft_nodes[0]->start_election_or_prevote(router.now_ns());
  raft_nodes[0]->tick(router.now_ns());
  REQUIRE(raft_nodes[0]->is_leader(old_scope));

  auto open_tgt = [&](std::size_t idx, const std::string& tag) {
    stgt::LocalStorageTargetConfig sc;
    sc.segment_directory = tmp.path / tag / "segments";
    sc.index_state_directory = tmp.path / tag / "index";
    sc.locator_state_directory = tmp.path / tag / "locator";
    sc.signer_key_epoch = kOldEpoch;
    std::array<qs::Byte, 32> seed_arr{};
    std::copy_n(receipt_kps[idx].seed.data(), 32, seed_arr.begin());
    sc.local_signing_seed = seed_arr; sc.local_public_key = receipt_kps[idx].public_key;
    return stgt::LocalStorageTarget::open(std::move(sc)).value();
  };
  auto tgt_v1_a = open_tgt(0, "store-v1-a");
  auto tgt_v2 = open_tgt(1, "store-v2");
  auto tgt_v3 = open_tgt(2, "store-v3");
  auto tgt_v1_b = open_tgt(3, "store-v1-b");

  std::vector<qs::ExpectedExtentLayout> expected_layouts;
  std::map<qs::Digest256, fmt::ManifestBlockV2> manifests;

  const qs::Bytes healthy_data = to_bytes("healthy-rep3-dataset-survives-2-voter-loss-without-parity");
  const auto healthy_cid = filled<qs::Digest256>(0x81), healthy_mb_id = filled<qs::Digest256>(0x91);
  seal_rep3_extent(old_cluster, kOldEpoch, healthy_cid, 1, 0, healthy_data,
                   {tgt_v1_a.get(), tgt_v2.get(), tgt_v3.get()},
                   {voter_uuids[0], voter_uuids[1], voter_uuids[2]},
                   {dev_uuids[0], dev_uuids[1], dev_uuids[2]}, expected_layouts);
  manifests[healthy_mb_id] = {fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::leaf, 0,
                              healthy_mb_id, 0, healthy_data.size(),
                              {{healthy_cid, 1, 0, healthy_data.size(), crypto::blake3_256(healthy_data)}}, {}};

  const qs::Bytes degraded_data = to_bytes("raid5-2plus1-degraded-stripe-reconstructed-via-xor-parity-ok!");
  const auto degraded_cid = filled<qs::Digest256>(0x82), degraded_mb_id = filled<qs::Digest256>(0x92);
  seal_raid5_2plus1_stripe(old_cluster, kOldEpoch, degraded_cid, 1, 0, degraded_data,
                           {tgt_v1_a.get(), tgt_v2.get(), tgt_v1_b.get()},
                           {voter_uuids[0], voter_uuids[1], voter_uuids[0]},
                           {dev_uuids[0], dev_uuids[1], dev_uuids[3]}, expected_layouts);
  manifests[degraded_mb_id] = {fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::leaf, 0,
                               degraded_mb_id, 0, degraded_data.size(),
                               {{degraded_cid, 1, 0, degraded_data.size(), crypto::blake3_256(degraded_data)}}, {}};

  const qs::Bytes unreadable_data = to_bytes("raid5-2plus1-two-shards-on-destroyed-voters-unrecoverable-bytes");
  const auto unreadable_cid = filled<qs::Digest256>(0x83), unreadable_mb_id = filled<qs::Digest256>(0x93);
  seal_raid5_2plus1_stripe(old_cluster, kOldEpoch, unreadable_cid, 1, 0, unreadable_data,
                           {tgt_v2.get(), tgt_v3.get(), tgt_v1_a.get()},
                           {voter_uuids[1], voter_uuids[2], voter_uuids[0]},
                           {dev_uuids[1], dev_uuids[2], dev_uuids[0]}, expected_layouts);
  manifests[unreadable_mb_id] = {fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::leaf, 0,
                                 unreadable_mb_id, 0, unreadable_data.size(),
                                 {{unreadable_cid, 1, 0, unreadable_data.size(), crypto::blake3_256(unreadable_data)}}, {}};

  const qs::Bytes tail_data = to_bytes("committed-in-raft-log-tail-after-checkpoint-branch-hfmb-file");
  const auto tail_cid = filled<qs::Digest256>(0x84), tail_leaf_id = filled<qs::Digest256>(0x94), tail_branch_id = filled<qs::Digest256>(0x95);
  seal_rep3_extent(old_cluster, kOldEpoch, tail_cid, 1, 0, tail_data,
                   {tgt_v1_a.get(), tgt_v2.get(), tgt_v3.get()},
                   {voter_uuids[0], voter_uuids[1], voter_uuids[2]},
                   {dev_uuids[0], dev_uuids[1], dev_uuids[2]}, expected_layouts);
  manifests[tail_leaf_id] = {fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::leaf, 0,
                             tail_leaf_id, 0, tail_data.size(),
                             {{tail_cid, 1, 0, tail_data.size(), crypto::blake3_256(tail_data)}}, {}};
  manifests[tail_branch_id] = {fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::branch, 1,
                               tail_branch_id, 0, tail_data.size(), {}, {{tail_leaf_id, 0, 0, tail_data.size()}}};

  const auto p1 = raft_nodes[0]->propose({old_scope, voter_uuids[0], 1, 1,
      static_cast<std::uint16_t>(fmt::RaftCommandKindV2::publish_manifest), fmt::kBaseV11Feature, to_bytes("ckpt")});
  REQUIRE(p1 && p1.value().committed_index == 1);

  const std::vector<qs::SalvageInodeRecord> ckpt_inodes{
      {101, 1, 1, healthy_data.size(), 0100644, healthy_mb_id, "/prod/healthy_rep3.bin"},
      {102, 1, 1, unreadable_data.size(), 0100644, unreadable_mb_id, "/prod/unreadable_lost.bin"},
      {103, 1, 1, healthy_data.size(), 0100644, healthy_mb_id, "/prod/unlinked_in_tail.bin"},
  };
  const auto signed_cp1 = qs::SignedRaftCheckpointEnvelope::sign(
      old_cluster, {1, p1.value().term, kOldEpoch, qs::encode_salvage_namespace_state(old_cluster, 1, ckpt_inodes)},
      1, kOldEpoch, voter_kps[0].seed.view()).value();

  REQUIRE(raft_nodes[0]->propose({old_scope, voter_uuids[0], 1, 2,
      static_cast<std::uint16_t>(fmt::RaftCommandKindV2::publish_manifest), fmt::kBaseV11Feature,
      qs::encode_salvage_tail_upsert({104, 1, 1, degraded_data.size(), 0100644, degraded_mb_id, "/prod/raid5_degraded.bin"})}));
  REQUIRE(raft_nodes[0]->propose({old_scope, voter_uuids[0], 1, 3,
      static_cast<std::uint16_t>(fmt::RaftCommandKindV2::publish_manifest), fmt::kBaseV11Feature,
      qs::encode_salvage_tail_upsert({105, 1, 1, tail_data.size(), 0100644, tail_branch_id, "/prod/tail_branch.bin"})}));
  REQUIRE(raft_nodes[0]->propose({old_scope, voter_uuids[0], 1, 4,
      static_cast<std::uint16_t>(fmt::RaftCommandKindV2::unlink), fmt::kBaseV11Feature,
      qs::encode_salvage_tail_unlink("/prod/unlinked_in_tail.bin")}));
  REQUIRE(raft_nodes[0]->commit_index() == 4);

  cluster::HandleKeyRing old_hring;
  REQUIRE(old_hring.set_initial_key(old_cluster, kOldEpoch, filled<qs::Digest256>(0xA1)).ok());
  const auto old_handle = old_hring.mint(101, 1).value();

  ports::CapabilityGrant old_grant{filled<std::array<qs::Byte, 16>>(0xB1),
      crypto::blake3_256(old_issuer_kp.public_key), kOldEpoch, old_scope,
      ports::CapabilityOperation::write_data, 101, healthy_cid, 1'000'000, 2'000'000};
  const auto old_cap_token = qs::sign_capability_token_v2(old_grant, old_issuer_kp.seed.view()).value();
  const auto old_gc_proof = build_signed_gc_proof_v2(
      old_cluster, kOldEpoch, healthy_cid, 1, {{2, &voter_kps[1]}, {3, &voter_kps[2]}}, 3);
  const auto old_gc_proof_bytes = fmt::encode_gc_proof_v2(old_gc_proof).value();

  // Permanent 2-voter destruction (voter 2 & voter 3 wiped) + uncommitted index 5 on survivor.
  router.partition_node(voter_uuids[1]); router.partition_node(voter_uuids[2]);
  raft_nodes[1].reset(); raft_nodes[2].reset(); tgt_v2.reset(); tgt_v3.reset();
  std::filesystem::remove_all(tmp.path / "raft-voter-2");
  std::filesystem::remove_all(tmp.path / "raft-voter-3");
  std::filesystem::remove_all(tmp.path / "store-v2");
  std::filesystem::remove_all(tmp.path / "store-v3");

  const std::uint64_t term_before_loss = raft_nodes[0]->current_term();
  raft_nodes[0].reset();
  {
    auto dlog = rcore::DurableLog::open(tmp.path / "raft-voter-1/raft.wal");
    REQUIRE(dlog && dlog.value->commit_index() == 4);
    fmt::RaftCommandV2 uncomm_cmd{fmt::kRaftCommandV2Version, old_cluster, voter_uuids[0], 1, 5,
        static_cast<std::uint16_t>(fmt::RaftCommandKindV2::publish_manifest), fmt::kBaseV11Feature,
        qs::encode_salvage_tail_upsert({199, 1, 1, healthy_data.size(), 0100644, healthy_mb_id, "/prod/uncommitted_phantom.bin"})};
    REQUIRE(dlog.value->append({{5, term_before_loss, fmt::encode_raft_command_v2(uncomm_cmd).value()}}));
  }

  qs::SurvivingNodeContext ctx;
  ctx.old_cluster_id = old_cluster; ctx.old_config_epoch = kOldEpoch;
  ctx.surviving_voter_node_id = 1; ctx.surviving_voter_node_uuid = voter_uuids[0];
  ctx.old_voter_ids = {1, 2, 3};
  for (std::size_t i = 0; i < 3; ++i) ctx.old_voter_pubkeys[i + 1U] = voter_kps[i].public_key;
  ctx.old_ca_public_key = old_ca_kp.public_key;
  ctx.old_capability_issuer_public_key = old_issuer_kp.public_key;
  for (std::size_t i = 0; i < 3; ++i) ctx.old_node_receipt_pubkeys[voter_uuids[i]] = receipt_kps[i].public_key;
  ctx.state_directory = tmp.path / "salvage-voter-1";
  ctx.raft_state_directory = tmp.path / "raft-voter-1";
  ctx.checkpoint_candidates = {signed_cp1};
  ctx.reachable_targets = {{voter_uuids[0], dev_uuids[0], tgt_v1_a.get()},
                           {voter_uuids[0], dev_uuids[3], tgt_v1_b.get()}};
  ctx.manifest_blocks = manifests;
  ctx.expected_layouts = expected_layouts;

  const auto op_signer = qs::Ed25519OperatorSigner::from_seed("sre-breakglass-root", filled<qs::Digest256>(0xC1), 2).value();
  qs::OperatorTrustStore op_trust;
  op_trust.add_operator_key("sre-breakglass-root", 2, op_signer.public_key());

  qs::OperatorFenceAttestation base_att{
      qs::SalvageMode::recover_quorum, old_cluster, kOldEpoch, 1, voter_uuids[0],
      {{2, voter_uuids[1], qs::VoterFenceMethod::ipmi_power_off, 1'500'010, filled<qs::Digest256>(0xD2)},
       {3, voter_uuids[2], qs::VoterFenceMethod::physical_destroy, 1'500'020, filled<qs::Digest256>(0xD3)}},
      1'500'030, 1'500'630, filled<std::array<qs::Byte, 16>>(0xE1), {}, 1, {}};
  qs::QuorumSalvageEngine engine;
  const auto entropy = filled<qs::Digest256>(0xF1);

  // Adversarial attestation rejections (unsigned, forged, rogue signer, wrong cluster/epoch, partial fencing, expired).
  {
    auto unsig = base_att; unsig.operator_id = "sre-breakglass-root"; unsig.operator_key_epoch = 2;
    REQUIRE(engine.recover_quorum(ctx, {unsig, entropy, 1'500'100, 0}, op_trust).error().code ==
            qs::Errc::invalid_attestation_signature);
    auto forged = op_signer.sign_attestation(base_att).value(); forged.ed25519_signature[17] ^= 0x40U;
    REQUIRE(engine.recover_quorum(ctx, {forged, entropy, 1'500'100, 0}, op_trust).error().code ==
            qs::Errc::invalid_attestation_signature);
    const auto rogue = qs::Ed25519OperatorSigner::from_seed("rogue-op", filled<qs::Digest256>(0xEE), 1).value();
    REQUIRE(engine.recover_quorum(ctx, {rogue.sign_attestation(base_att).value(), entropy, 1'500'100, 0}, op_trust).error().code ==
            qs::Errc::untrusted_operator);
    auto wcl = base_att; wcl.old_cluster_id = filled<qs::Uuid>(0x99);
    REQUIRE(engine.recover_quorum(ctx, {op_signer.sign_attestation(wcl).value(), entropy, 1'500'100, 0}, op_trust).error().sys_errno == ESTALE);
    auto wep = base_att; wep.old_config_epoch = kOldEpoch - 1U;
    REQUIRE(engine.recover_quorum(ctx, {op_signer.sign_attestation(wep).value(), entropy, 1'500'100, 0}, op_trust).error().sys_errno == ESTALE);
    auto part = base_att; part.fenced_voters.pop_back();
    REQUIRE(engine.recover_quorum(ctx, {op_signer.sign_attestation(part).value(), entropy, 1'500'100, 0}, op_trust).error().code ==
            qs::Errc::incomplete_voter_fencing);
    REQUIRE(engine.recover_quorum(ctx, {op_signer.sign_attestation(base_att).value(), entropy, 1'500'999, 0}, op_trust).error().code ==
            qs::Errc::expired_attestation);
  }

  // Execute recover-quorum -> enters MOUNT_RO_RECOVERY, rotates UUID/epoch/CA/keys, rejects replay!
  const auto signed_att = op_signer.sign_attestation(base_att).value();
  auto salvaged = engine.recover_quorum(ctx, {signed_att, entropy, 1'500'100, 0}, op_trust).value();
  REQUIRE(engine.recover_quorum(ctx, {signed_att, entropy, 1'500'105, 0}, op_trust).error().code ==
          qs::Errc::replayed_attestation);

  REQUIRE(salvaged.mount_mode() == qs::MountRecoveryMode::mount_ro_recovery);
  const auto& creds = salvaged.credentials();
  REQUIRE(creds.cluster_id != old_cluster && creds.origin_cluster_id == old_cluster);
  REQUIRE(creds.config_epoch == kOldEpoch + 1U && creds.fenced_through_epoch == kOldEpoch);
  REQUIRE(creds.ca_root_public_key != old_ca_kp.public_key &&
          creds.consensus_voter_public_key != voter_kps[0].public_key &&
          creds.capability_issuer_public_key != old_issuer_kp.public_key &&
          creds.write_receipt_public_key != receipt_kps[0].public_key);

  // Inventory accuracy: 2 healthy, 1 degraded (XOR parity reconstructed), 1 unreadable (exact missing coords).
  const auto& inv = salvaged.inventory();
  REQUIRE(inv.recovered_checkpoint_index == 1 && inv.recovered_commit_index == 4 && inv.applied_tail_entries == 3);
  REQUIRE(inv.healthy_count == 2 && inv.degraded_count == 1 && inv.unreadable_count == 1 && inv.entries.size() == 4);
  REQUIRE(!salvaged.stat_salvaged_path("/prod/unlinked_in_tail.bin") &&
          !salvaged.stat_salvaged_path("/prod/uncommitted_phantom.bin"));

  REQUIRE(salvaged.stat_salvaged_path("/prod/healthy_rep3.bin").value().health == qs::PathHealth::healthy);
  REQUIRE(salvaged.read_salvaged_file("/prod/healthy_rep3.bin").value() == healthy_data);
  REQUIRE(salvaged.stat_salvaged_path("/prod/tail_branch.bin").value().health == qs::PathHealth::healthy);
  REQUIRE(salvaged.read_salvaged_file("/prod/tail_branch.bin").value() == tail_data);

  const auto st_deg = salvaged.stat_salvaged_path("/prod/raid5_degraded.bin").value();
  REQUIRE(st_deg.health == qs::PathHealth::degraded && st_deg.parity_reconstructed &&
          st_deg.missing_shards.size() == 1 && st_deg.missing_shards[0].shard_index == 1 &&
          st_deg.missing_shards[0].expected_node_uuid == voter_uuids[1]);
  REQUIRE(salvaged.read_salvaged_file("/prod/raid5_degraded.bin").value() == degraded_data);

  const auto st_unr = salvaged.stat_salvaged_path("/prod/unreadable_lost.bin").value();
  REQUIRE(st_unr.health == qs::PathHealth::unreadable && st_unr.missing_shards.size() == 2 &&
          st_unr.missing_shards[0].shard_index == 0 && st_unr.missing_shards[0].expected_node_uuid == voter_uuids[1] &&
          st_unr.missing_shards[1].shard_index == 1 && st_unr.missing_shards[1].expected_node_uuid == voter_uuids[2]);
  const auto rd_unr = salvaged.read_salvaged_file("/prod/unreadable_lost.bin");
  REQUIRE(!rd_unr && rd_unr.error().code == qs::Errc::data_unreadable && rd_unr.error().sys_errno == EIO);

  // MOUNT_RO_RECOVERY rejects every mutating data/namespace write, quota hold & write capability with EROFS!
  REQUIRE(salvaged.apply_mutation({creds.cluster_id, creds.config_epoch, filled<qs::Digest256>(0x11),
      qs::SalvageMutationKind::data_write, "/prod/healthy_rep3.bin", to_bytes("x")}).error().sys_errno == EROFS);
  REQUIRE(salvaged.apply_mutation({creds.cluster_id, creds.config_epoch, filled<qs::Digest256>(0x12),
      qs::SalvageMutationKind::namespace_create, "/prod/new.txt", {}}).error().sys_errno == EROFS);
  REQUIRE(salvaged.authorize_quota_reservation({creds.cluster_id, creds.config_epoch, dev_uuids[0], 1, 4096}).error().sys_errno == EROFS);
  const auto mut_cap = salvaged.mint_capability_token(ports::CapabilityOperation::write_data, 101, healthy_cid, 1'500'100, 1'500'900).value();
  REQUIRE(salvaged.authorize_capability_token(mut_cap, 1'500'200).error().sys_errno == EROFS);
  const auto ro_cap = salvaged.mint_capability_token(ports::CapabilityOperation::read_data, 101, healthy_cid, 1'500'100, 1'500'900).value();
  REQUIRE(salvaged.authorize_capability_token(ro_cap, 1'500'200).has_value());

  // Strict epoch & credential fencing: leases, quota, tokens, sessions, handles, Raft RPCs & GC delete intents!
  REQUIRE(salvaged.authorize_lease({old_cluster, creds.config_epoch, voter_uuids[1], 1, 9'000'000'000ULL}, 100).error().sys_errno == ESTALE);
  REQUIRE(salvaged.authorize_lease({creds.cluster_id, kOldEpoch, voter_uuids[0], 1, 9'000'000'000ULL}, 100).error().sys_errno == ESTALE);
  REQUIRE(salvaged.authorize_quota_reservation({old_cluster, kOldEpoch, dev_uuids[0], 77, 65536}).error().sys_errno == ESTALE);
  REQUIRE(salvaged.authorize_capability_token(old_cap_token, 1'500'200).error().sys_errno == ESTALE);
  auto spoof_grant = old_grant;
  spoof_grant.scope.cluster_uuid = creds.cluster_id; spoof_grant.scope.authority_epoch = creds.config_epoch; spoof_grant.key_epoch = creds.config_epoch;
  REQUIRE(salvaged.authorize_capability_token(qs::sign_capability_token_v2(spoof_grant, old_issuer_kp.seed.view()).value(), 1'500'200).error().sys_errno == ESTALE);
  REQUIRE(salvaged.authorize_session_fence({creds.cluster_id, creds.config_epoch, filled<qs::Uuid>(0x55), old_ca_kp.public_key}).error().code == qs::Errc::untrusted_ca);
  REQUIRE(salvaged.authorize_session_fence({creds.cluster_id, kOldEpoch, filled<qs::Uuid>(0x55), creds.ca_root_public_key}).error().sys_errno == ESTALE);
  REQUIRE(salvaged.verify_file_handle(old_handle).error().sys_errno == ESTALE);

  REQUIRE(salvaged.authorize_raft_rpc({old_cluster, kOldEpoch, 2, 999, rcore::kRpcVoteRequest, old_ca_kp.public_key}).error().code == qs::Errc::untrusted_ca);
  REQUIRE(salvaged.authorize_raft_rpc({creds.cluster_id, creds.config_epoch, 2, 999, rcore::kRpcVoteRequest, creds.ca_root_public_key}).error().sys_errno == ESTALE);
  const auto old_wire = rcore::wrap_raft_wire_envelope(old_cluster, voter_uuids[1], filled<qs::Uuid>(0x77), 1,
      rcore::kRpcVoteRequest, rcore::encode_rpc_vote_request({true, {999, 2, 10, 998}})).value;
  REQUIRE(salvaged.authorize_raft_wire_frame(old_wire, old_ca_kp.public_key).error().code == qs::Errc::untrusted_ca);
  REQUIRE(salvaged.authorize_raft_wire_frame(old_wire, creds.ca_root_public_key).error().sys_errno == ESTALE);
  REQUIRE(salvaged.authorize_gc_delete_intent({old_cluster, kOldEpoch, healthy_cid, 1, old_gc_proof_bytes}).error().sys_errno == ESTALE);
  REQUIRE(salvaged.authorize_gc_delete_intent({creds.cluster_id, creds.config_epoch, healthy_cid, 1, old_gc_proof_bytes}).error().sys_errno == ESTALE);

  // Recovery-commit validation & MOUNT_RO_RECOVERY -> MOUNT_RW_ACTIVE transition!
  qs::OperatorRecoveryCommit base_commit{
      creds.cluster_id, creds.config_epoch, inv.plan_digest, inv.degraded_count, inv.unreadable_count,
      true, true, 1'500'300, filled<std::array<qs::Byte, 16>>(0xE2), {}, 1, {}};
  {
    auto bad_plan = base_commit; bad_plan.expected_plan_digest[0] ^= 0xFFU;
    REQUIRE(salvaged.commit_recovery(op_signer.sign_recovery_commit(bad_plan).value(), op_trust).error().code == qs::Errc::plan_digest_mismatch);
    auto no_deg = base_commit; no_deg.allow_degraded_commit = false;
    REQUIRE(salvaged.commit_recovery(op_signer.sign_recovery_commit(no_deg).value(), op_trust).error().code == qs::Errc::unacknowledged_degradation);
    auto no_unr = base_commit; no_unr.acknowledged_unreadable_paths = 0;
    REQUIRE(salvaged.commit_recovery(op_signer.sign_recovery_commit(no_unr).value(), op_trust).error().code == qs::Errc::unacknowledged_unreadable);
    auto forged_c = op_signer.sign_recovery_commit(base_commit).value(); forged_c.ed25519_signature[3] ^= 0x01U;
    REQUIRE(salvaged.commit_recovery(forged_c, op_trust).error().code == qs::Errc::invalid_commit_signature);
    REQUIRE(salvaged.mount_mode() == qs::MountRecoveryMode::mount_ro_recovery);
  }

  const auto valid_commit = op_signer.sign_recovery_commit(base_commit).value();
  REQUIRE(salvaged.commit_recovery(valid_commit, op_trust).value());
  REQUIRE(salvaged.mount_mode() == qs::MountRecoveryMode::mount_rw_active);
  REQUIRE(!salvaged.commit_recovery(valid_commit, op_trust).value());

  const auto mut1 = salvaged.apply_mutation({creds.cluster_id, creds.config_epoch, filled<qs::Digest256>(0x22),
      qs::SalvageMutationKind::data_write, "/prod/post_salvage.bin", to_bytes("new-rw-payload")});
  REQUIRE(mut1 && mut1.value().applied && mut1.value().committed_sequence == 1);
  REQUIRE(salvaged.apply_mutation({old_cluster, kOldEpoch, filled<qs::Digest256>(0x23),
      qs::SalvageMutationKind::data_write, "/prod/post_salvage.bin", to_bytes("fenced")}).error().sys_errno == ESTALE);
  REQUIRE(salvaged.authorize_quota_reservation({creds.cluster_id, creds.config_epoch, dev_uuids[0], 9, 8192}).has_value());
  const auto rw_cap = salvaged.mint_capability_token(ports::CapabilityOperation::write_data, 101, healthy_cid, 1'500'300, 1'500'900).value();
  REQUIRE(salvaged.authorize_capability_token(rw_cap, 1'500'350).has_value());
  const auto fresh_hdl = salvaged.mint_file_handle(101, 2).value();
  REQUIRE(salvaged.verify_file_handle(fresh_hdl).value().cluster_id == creds.cluster_id);

  auto reopened = qs::SalvagedCluster::reopen(ctx.state_directory, ctx.reachable_targets).value();
  REQUIRE(reopened.mount_mode() == qs::MountRecoveryMode::mount_rw_active && reopened.credentials() == creds);
  REQUIRE(reopened.committed_mutations() == 1 && reopened.inventory().plan_digest == inv.plan_digest);
  REQUIRE(reopened.read_salvaged_file("/prod/healthy_rep3.bin").value() == healthy_data);
  REQUIRE(reopened.read_salvaged_file("/prod/raid5_degraded.bin").value() == degraded_data);
  REQUIRE(!reopened.verify_file_handle(old_handle) && reopened.verify_file_handle(fresh_hdl));
}

void test_force_new_cluster_checkpoint_fallback_raid6_and_concurrency() {
  REQUIRE(rst::unified_restore_engines_contract());
  TempDir tmp{"fnc"};
  const qs::Uuid old_cluster = filled<qs::Uuid>(0x15), v1_uuid = filled<qs::Uuid>(0x25), v2_uuid = filled<qs::Uuid>(0x26);
  const qs::Uuid dev_a = filled<qs::Uuid>(0x35), dev_b = filled<qs::Uuid>(0x36);
  constexpr std::uint64_t kOldEpoch = 19;
  const auto v1_kp = crypto::ed25519_from_seed(filled<qs::Digest256>(0x45)).value();
  const auto rcpt_kp = crypto::ed25519_from_seed(filled<qs::Digest256>(0x55)).value();

  auto open_tgt = [&](const std::string& tag) {
    stgt::LocalStorageTargetConfig sc;
    sc.segment_directory = tmp.path / tag / "segments";
    sc.index_state_directory = tmp.path / tag / "index";
    sc.locator_state_directory = tmp.path / tag / "locator";
    sc.signer_key_epoch = kOldEpoch;
    std::array<qs::Byte, 32> seed_arr{};
    std::copy_n(rcpt_kp.seed.data(), 32, seed_arr.begin());
    sc.local_signing_seed = seed_arr; sc.local_public_key = rcpt_kp.public_key;
    return stgt::LocalStorageTarget::open(std::move(sc)).value();
  };
  auto tgt_a = open_tgt("raid6-a"), tgt_b = open_tgt("raid6-b");

  const qs::Bytes r6_data = to_bytes("raid6-2plus2-double-data-loss-pq-reconstruct!");
  const std::size_t slen = (r6_data.size() + 1U) / 2U;
  qs::Bytes d0(slen, 0), d1(slen, 0), p(slen, 0), q(slen, 0);
  for (std::size_t i = 0; i < r6_data.size(); ++i) {
    if (i < slen) d0[i] = r6_data[i]; else d1[i - slen] = r6_data[i];
  }
  for (std::size_t i = 0; i < slen; ++i) {
    const std::uint8_t m2 = static_cast<std::uint8_t>((d1[i] << 1U) ^ ((d1[i] & 0x80U) ? 0x1DU : 0U));
    p[i] = d0[i] ^ d1[i]; q[i] = d0[i] ^ m2;
  }
  const auto r6_cid = filled<qs::Digest256>(0x65), r6_mb = filled<qs::Digest256>(0x75);
  for (const auto& [si, tgt, dv, pay] :
       std::vector<std::tuple<std::uint8_t, stgt::LocalStorageTarget*, qs::Uuid, qs::Bytes>>{
           {2, tgt_a.get(), dev_a, p}, {3, tgt_b.get(), dev_b, q}}) {
    fmt::PersistentHeaderV2 hdr{fmt::kPersistentV2Version, old_cluster, r6_cid, 1, 0, kOldEpoch, 2, 2, si,
                                fmt::Codec::reed_solomon_pq, static_cast<std::uint32_t>(r6_data.size()),
                                static_cast<std::uint32_t>(slen), crypto::blake3_256(pay)};
    const ports::StageShardRequest sreq{old_cluster, {r6_cid, 1, 0, si}, {v1_uuid, dv}, hdr, pay, kOldEpoch};
    REQUIRE(tgt->stage_shard(sreq).ok() && tgt->seal_shard(sreq).has_value());
  }

  const std::vector<qs::SalvageInodeRecord> inodes{{201, 1, 1, r6_data.size(), 0100644, r6_mb, "/archive/raid6_pq.bin"}};
  const auto valid_cp8 = qs::SignedRaftCheckpointEnvelope::sign(
      old_cluster, {8, 3, kOldEpoch, qs::encode_salvage_namespace_state(old_cluster, 8, inodes)},
      1, kOldEpoch, v1_kp.seed.view()).value();
  auto forged_cp12 = qs::SignedRaftCheckpointEnvelope::sign(
      old_cluster, {12, 4, kOldEpoch, qs::encode_salvage_namespace_state(old_cluster, 12, {})},
      1, kOldEpoch, v1_kp.seed.view()).value();
  forged_cp12.ed25519_signature[0] ^= 0x80U;

  qs::SurvivingNodeContext ctx;
  ctx.old_cluster_id = old_cluster; ctx.old_config_epoch = kOldEpoch;
  ctx.surviving_voter_node_id = 1; ctx.surviving_voter_node_uuid = v1_uuid;
  ctx.old_voter_ids = {1, 2}; ctx.old_voter_pubkeys[1] = v1_kp.public_key;
  ctx.old_ca_public_key = filled<qs::Ed25519PublicKey>(0x88);
  ctx.old_capability_issuer_public_key = filled<qs::Ed25519PublicKey>(0x89);
  ctx.old_node_receipt_pubkeys[v1_uuid] = rcpt_kp.public_key;
  ctx.state_directory = tmp.path / "salvage-fnc";
  ctx.checkpoint_candidates = {valid_cp8, forged_cp12};
  ctx.reachable_targets = {{v1_uuid, dev_a, tgt_a.get()}, {v1_uuid, dev_b, tgt_b.get()}};
  ctx.manifest_blocks[r6_mb] = {fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::leaf, 0,
                                r6_mb, 0, r6_data.size(),
                                {{r6_cid, 1, 0, r6_data.size(), crypto::blake3_256(r6_data)}}, {}};

  const auto op_signer = qs::Ed25519OperatorSigner::from_seed("ops-admin", filled<qs::Digest256>(0x99), 1).value();
  qs::OperatorTrustStore trust;
  trust.add_operator_key("ops-admin", 1, op_signer.public_key());
  const auto signed_att = op_signer.sign_attestation({
      qs::SalvageMode::force_new_cluster, old_cluster, kOldEpoch, 1, v1_uuid,
      {{2, v2_uuid, qs::VoterFenceMethod::pdu_outlet_off, 2'000'000, filled<qs::Digest256>(0xAA)}},
      2'000'010, 2'000'600, filled<std::array<qs::Byte, 16>>(0xAB), {}, 1, {}}).value();

  rst::QuorumSalvageEngine engine;
  REQUIRE(!engine.recover_quorum(ctx, {signed_att, filled<qs::Digest256>(0xAC), 2'000'050, 50}, trust));
  auto salvaged = engine.force_new_cluster(ctx, {signed_att, filled<qs::Digest256>(0xAC), 2'000'050, 50}, trust).value();
  REQUIRE(salvaged.credentials().config_epoch == 51 && salvaged.inventory().recovered_checkpoint_index == 8);
  REQUIRE(salvaged.inventory().degraded_count == 1 &&
          salvaged.read_salvaged_file("/archive/raid6_pq.bin").value() == r6_data);

  REQUIRE(salvaged.commit_recovery(op_signer.sign_recovery_commit({
      salvaged.credentials().cluster_id, salvaged.credentials().config_epoch,
      salvaged.inventory().plan_digest, 1, 0, true, false, 2'000'100,
      filled<std::array<qs::Byte, 16>>(0xAD), {}, 1, {}}).value(), trust).value());

  std::atomic<bool> ok{true};
  std::vector<std::thread> workers;
  for (int t = 0; t < 4; ++t) {
    workers.emplace_back([&, t]() {
      for (int iter = 0; iter < 8; ++iter) {
        if (salvaged.read_salvaged_file("/archive/raid6_pq.bin").value() != r6_data) ok.store(false);
        if (salvaged.authorize_lease({old_cluster, kOldEpoch, v2_uuid, 1, 9'000'000'000ULL}, 100).error().sys_errno != ESTALE)
          ok.store(false);
        if (!salvaged.apply_mutation({salvaged.credentials().cluster_id, salvaged.credentials().config_epoch,
            filled<qs::Digest256>(static_cast<std::uint8_t>(t * 16 + iter + 1)),
            qs::SalvageMutationKind::setattr, "/archive/raid6_pq.bin", {}}))
          ok.store(false);
      }
    });
  }
  for (auto& th : workers) th.join();
  REQUIRE(ok.load() && salvaged.committed_mutations() == 32);
}

}  // namespace

int main(int argc, char** argv) {
  const bool verbose = argc > 1 && std::string_view(argv[1]) == "--verbose";
  test_3node_plt008_cluster_2voter_destruction_salvage_and_fencing();
  test_force_new_cluster_checkpoint_fallback_raid6_and_concurrency();
  if (verbose) std::cout << "2 HA-010 quorum salvage contract test groups passed\n";
  return 0;
}
