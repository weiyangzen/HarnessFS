#include <harnessfs/platform/ports/ports.hpp>

#include "background_scheduler_budget.hpp"
#include "bounded_budget.hpp"
#include "bounded_queue_budget.hpp"
#include "buffer_pool.hpp"
#include "memory_budget.hpp"

#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define HFS_TEST_HAS_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define HFS_TEST_HAS_SANITIZER 1
#endif
#endif

#if !defined(HFS_TEST_HAS_SANITIZER)
namespace { std::atomic<std::size_t> g_fail_alloc_min_bytes{0}; }
void* operator new(std::size_t size) {
  const std::size_t min_fail = g_fail_alloc_min_bytes.load(std::memory_order_relaxed);
  if (min_fail != 0 && size >= min_fail) throw std::bad_alloc();
  void* ptr = std::malloc(size == 0 ? 1 : size);
  if (ptr == nullptr) throw std::bad_alloc();
  return ptr;
}
void operator delete(void* ptr) noexcept { std::free(ptr); }
void operator delete(void* ptr, std::size_t) noexcept { std::free(ptr); }
#endif

namespace {

namespace ports = harnessfs::platform::ports;
namespace queues = harnessfs::daemon::queues;
namespace fmt = harnessfs::format;

ports::Uuid make_uuid(std::uint8_t tag) {
  ports::Uuid u{};
  u.fill(tag);
  return u;
}

ports::Digest256 make_digest(std::uint8_t tag) {
  ports::Digest256 d{};
  d.fill(tag);
  return d;
}

ports::AuthorityScope make_scope(std::uint8_t tag = 1) {
  return {make_uuid(tag), make_uuid(static_cast<std::uint8_t>(tag + 1)),
          make_digest(static_cast<std::uint8_t>(tag + 2)), 7};
}

class FakeRpcTransport final : public ports::RpcTransportPort {
 public:
  ports::Status submit(const ports::RpcRequestView& req,
                       ports::RpcCompletionSink* sink) override {
    if (revoked_peers_.count(req.identity.peer_uuid) > 0) {
      return ports::Status::failure(ports::PortErrc::revoked_key, "revoked");
    }
    if (req.lane == ports::RpcLane::external_ingress_isolated) {
      return ports::Status::failure(ports::PortErrc::permission_denied,
                                    "isolated external ingress");
    }
    if (credits_[req.identity.peer_uuid] == 0) {
      return ports::Status::failure(ports::PortErrc::overloaded, "no credits");
    }
    --credits_[req.identity.peer_uuid];
    pending_.push_back({req.identity, req.message_type,
                        ports::Bytes(req.payload.begin(), req.payload.end()),
                        sink});
    return ports::Status::success();
  }
  ports::Status cancel(const ports::RpcRequestIdentity& id) override {
    for (auto it = pending_.begin(); it != pending_.end(); ++it) {
      if (it->id == id) {
        if (it->sink) it->sink->on_rpc_completion({id, ports::PortErrc::cancelled, it->msg_type, {}});
        pending_.erase(it);
        return ports::Status::success();
      }
    }
    return ports::Status::failure(ports::PortErrc::not_found, "unknown rpc");
  }
  ports::Result<std::size_t> pump(std::uint64_t, std::size_t max_work) override {
    std::size_t done = 0;
    while (!pending_.empty() && done < max_work) {
      auto item = std::move(pending_.front());
      pending_.erase(pending_.begin());
      if (item.sink) {
        item.sink->on_rpc_completion(
            {item.id, ports::PortErrc::none, item.msg_type, std::move(item.body)});
      }
      ++done;
    }
    return ports::Result<std::size_t>::success(done);
  }
  bool is_peer_connected(const ports::Uuid& p) const noexcept override {
    return revoked_peers_.count(p) == 0 && connected_peers_.count(p) > 0;
  }
  ports::Result<ports::RpcPeerStats> peer_stats(const ports::Uuid& p) const override {
    ports::RpcPeerStats s{};
    s.connected = is_peer_connected(p);
    s.mtls_verified = s.connected;
    if (auto it = credits_.find(p); it != credits_.end()) s.control_credits = it->second;
    return ports::Result<ports::RpcPeerStats>::success(s);
  }
  ports::Status grant_credits(const ports::Uuid& p, ports::RpcLane, std::size_t c) override {
    connected_peers_.insert(p);
    credits_[p] += c;
    return ports::Status::success();
  }
  ports::Status close_connections_for_issuer(const ports::Digest256& issuer) override {
    if (auto it = issuer_peers_.find(issuer); it != issuer_peers_.end()) {
      for (const auto& p : it->second) {
        revoked_peers_.insert(p);
        connected_peers_.erase(p);
      }
    }
    return ports::Status::success();
  }
  ports::Status close_connections_for_serial(std::span<const ports::Byte> serial) override {
    return serial.empty()
               ? ports::Status::failure(ports::PortErrc::invalid_argument, "empty serial")
               : ports::Status::success();
  }
  void bind_peer_issuer(const ports::Uuid& p, const ports::Digest256& issuer) {
    issuer_peers_[issuer].push_back(p);
  }

 private:
  struct Pending {
    ports::RpcRequestIdentity id;
    std::uint16_t msg_type{};
    ports::Bytes body;
    ports::RpcCompletionSink* sink{nullptr};
  };
  std::set<ports::Uuid> connected_peers_, revoked_peers_;
  std::map<ports::Uuid, std::size_t> credits_;
  std::map<ports::Digest256, std::vector<ports::Uuid>> issuer_peers_;
  std::vector<Pending> pending_;
};

class FakeSink final : public ports::RpcCompletionSink {
 public:
  void on_rpc_completion(ports::RpcCompletion c) noexcept override {
    completions.push_back(std::move(c));
  }
  std::vector<ports::RpcCompletion> completions;
};

class FakeRaftLog final : public ports::CertifiedAuthorityPort {
 public:
  ports::Status verify_read_barrier(const ports::AuthorityScope& scope,
                                    std::uint64_t now_ns) const override {
    return ports::validate_quorum_proof(
        {scope, term_, commit_index_, 1, 3, 2, lease_deadline_ns_}, now_ns);
  }
  ports::Status verify_quorum_proof(const ports::QuorumProof& proof,
                                    std::uint64_t now_ns) const override {
    return ports::validate_quorum_proof(proof, now_ns);
  }
  bool is_leader(const ports::AuthorityScope&) const noexcept override { return true; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest& r) override {
    if (r.opcode == 0) {
      return ports::Result<ports::RaftProposeResult>::failure(ports::PortErrc::invalid_argument, "opcode");
    }
    return ports::Result<ports::RaftProposeResult>::success({++commit_index_, term_, r.body});
  }
  ports::Result<ports::RaftProgressSnapshot> current_progress(
      const ports::AuthorityScope& s) const override {
    return ports::Result<ports::RaftProgressSnapshot>::success(
        {s, ports::RaftRole::leader, term_, commit_index_, commit_index_, 1, true});
  }
  ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override {
    return commit_index_;
  }
  ports::Result<ports::RaftLogIndex> submit_trust_command(
      const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    return ports::Result<ports::RaftLogIndex>::success(++commit_index_);
  }
  ports::Result<ports::RaftLogIndex> submit_joint_config(
      const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    return ports::Result<ports::RaftLogIndex>::success(++commit_index_);
  }
  ports::Result<fmt::QuorumCertV21> certify_quorum_cert(
      const ports::AuthorityScope&, const fmt::QuorumCertV21& cert) override {
    auto out = cert;
    out.committed_index = ++commit_index_;
    return ports::Result<fmt::QuorumCertV21>::success(std::move(out));
  }
  ports::RaftTerm term_{3};
  ports::RaftLogIndex commit_index_{10};
  std::uint64_t lease_deadline_ns_{1000};
};

class FakeMetadataSM final : public ports::MetadataStateMachinePort {
 public:
  ports::Result<ports::Digest256> get_inode_manifest(ports::InodeId ino) const override {
    auto it = inodes_.find(ino);
    return it == inodes_.end()
               ? ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found, "missing")
               : ports::Result<ports::Digest256>::success(it->second.manifest_root);
  }
  ports::Result<ports::ManifestBlockLookup> read_manifest_block(
      const ports::Digest256& id, std::uint64_t gen) const override {
    ports::ManifestBlockLookup out{id, gen, {}};
    out.block.object_id = id;
    return ports::Result<ports::ManifestBlockLookup>::success(std::move(out));
  }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(
      ports::InodeId) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({{make_digest(9), 1, 4096}});
  }
  ports::Result<bool> is_object_referenced(const ports::Digest256& obj,
                                           std::uint64_t) const override {
    return ports::Result<bool>::success(obj == make_digest(9));
  }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(
      const ports::Digest256&, const ports::Digest256&) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
  ports::Result<ports::MetadataApplyResult> apply_committed(
      const ports::MetadataApplyRequest& req) override {
    ports::InodeMetadataView v{100, 1, 1, 4096, 0644, 0, 0, make_digest(5)};
    inodes_[v.ino] = v;
    return ports::Result<ports::MetadataApplyResult>::success({req.raft_index, make_digest(6), {}});
  }
  ports::Result<ports::InodeId> lookup(ports::InodeId, std::string_view) const override {
    return ports::Result<ports::InodeId>::success(100);
  }
  ports::Result<ports::InodeMetadataView> getattr(ports::InodeId ino) const override {
    auto it = inodes_.find(ino);
    return it == inodes_.end()
               ? ports::Result<ports::InodeMetadataView>::failure(ports::PortErrc::not_found, "missing")
               : ports::Result<ports::InodeMetadataView>::success(it->second);
  }
  ports::Status record_dirty_root(const ports::DirtyRootEntry&) override {
    return ports::Status::success();
  }
  ports::Result<bool> check_tombstone_safe(const ports::Digest256& obj, std::uint64_t,
                                           std::uint64_t) const override {
    return ports::Result<bool>::success(obj != make_digest(9));
  }
  ports::Status register_locator_epoch(std::uint64_t) override { return ports::Status::success(); }

 private:
  std::map<ports::InodeId, ports::InodeMetadataView> inodes_;
};

class FakeStorageTarget final : public ports::StorageTargetPort {
 public:
  ports::Status stage_shard(const ports::StageShardRequest& req) override {
    staged_[req.key.content_id] = ports::Bytes(req.payload.begin(), req.payload.end());
    return ports::Status::success();
  }
  ports::Result<ports::SealedShardInfo> seal_shard(const ports::StageShardRequest& req) override {
    if (staged_.count(req.key.content_id) == 0) {
      return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::not_found, "unstaged");
    }
    ports::SealedShardInfo info{req.target, 42, {}};
    info.receipt_v2.cluster_uuid = req.cluster_uuid;
    info.receipt_v2.object_id = req.key.content_id;
    info.receipt_v2.data_generation = req.key.generation;
    info.receipt_v2.seal_sequence = 1;
    info.receipt_v2.signer_key_epoch = 1;
    return ports::Result<ports::SealedShardInfo>::success(std::move(info));
  }
  ports::Result<ports::ReadShardResult> read_shard(
      const ports::ReadShardRequest& req) const override {
    auto it = staged_.find(req.key.content_id);
    if (it == staged_.end()) {
      return ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::not_found, "missing");
    }
    return ports::Result<ports::ReadShardResult>::success({{}, it->second});
  }
  ports::Status verify_receipt(const fmt::DurableReceiptV2& r) const override {
    return r.seal_sequence == 0
               ? ports::Status::failure(ports::PortErrc::invalid_argument, "zero seal_seq")
               : ports::Status::success();
  }
  ports::Status publish_locator(const ports::LocatorRecord& rec) override {
    locators_[rec.key.content_id] = rec;
    return ports::Status::success();
  }
  ports::Result<ports::LocatorRecord> lookup_locator(
      const ports::StorageObjectKey& key) const override {
    auto it = locators_.find(key.content_id);
    return it == locators_.end()
               ? ports::Result<ports::LocatorRecord>::failure(ports::PortErrc::not_found, "missing")
               : ports::Result<ports::LocatorRecord>::success(it->second);
  }
  ports::Status erase(const ports::EraseProofRequest& req) override {
    if (req.gc_proof.target_generation == 0 || req.quorum_cert.signers.empty()) {
      return ports::Status::failure(ports::PortErrc::permission_denied, "proof required");
    }
    staged_.erase(req.key.content_id);
    return ports::Status::success();
  }
  ports::Status forget_segment(std::uint64_t) override { return ports::Status::success(); }

 private:
  std::map<ports::Digest256, ports::Bytes> staged_;
  std::map<ports::Digest256, ports::LocatorRecord> locators_;
};

class FakePlacementResolver final : public ports::PlacementResolverPort {
 public:
  ports::Result<ports::PlacementDecision> lookup_pg(
      const ports::PlacementTableView& table, std::uint32_t pg_index,
      std::uint64_t map_generation, const ports::Digest256& map_identity) const override {
    if (table.map_generation != map_generation || table.map_identity != map_identity) {
      return ports::Result<ports::PlacementDecision>::failure(ports::PortErrc::stale_epoch, "stale");
    }
    if (pg_index >= table.rows.size() || table.rows[pg_index].pg_index != pg_index) {
      return ports::Result<ports::PlacementDecision>::failure(ports::PortErrc::not_found, "bad pg");
    }
    const auto& row = table.rows[pg_index];
    return ports::Result<ports::PlacementDecision>::success(
        {true, pg_index, map_generation, map_identity, row.shard_capacity_bytes, row.targets});
  }
  ports::Result<ports::PlacementDecision> lookup_pg(
      std::uint32_t pg_index, std::uint64_t map_generation,
      const ports::Digest256& map_identity) const override {
    return lookup_pg({active_table_.map_generation, active_table_.map_identity, active_table_.rows},
                     pg_index, map_generation, map_identity);
  }
  ports::Result<std::vector<ports::PlacementTarget>> resolve_object_targets(
      const ports::Digest256&, std::uint64_t) const override {
    if (active_table_.rows.empty()) {
      return ports::Result<std::vector<ports::PlacementTarget>>::failure(
          ports::PortErrc::not_found, "empty");
    }
    return ports::Result<std::vector<ports::PlacementTarget>>::success(
        active_table_.rows.front().targets);
  }
  ports::Status validate_table(const ports::PlacementTableSpec& s) const override {
    return ports::validate_placement_table_spec(s);
  }
  ports::Status verify_domain_isolation(
      const ports::FailureDomainCheckRequest& req) const override {
    return ports::verify_failure_domain_isolation(req);
  }
  ports::PlacementTableSpec active_table_;
};

class FakeErasureCodec final : public ports::ErasureCodecPort {
 public:
  ports::Result<ports::EncodedShardSet> encode(
      const ports::CodecGeometry& g, std::span<const ports::Byte> payload) const override {
    if (auto s = ports::validate_codec_geometry(g); !s.ok()) {
      return ports::Result<ports::EncodedShardSet>::failure(s.error());
    }
    ports::EncodedShardSet set{g, payload.size(), payload.size(), {}};
    set.shards.assign(static_cast<std::size_t>(g.k) + g.m,
                      ports::Bytes(payload.begin(), payload.end()));
    return ports::Result<ports::EncodedShardSet>::success(std::move(set));
  }
  ports::Result<ports::Bytes> reconstruct(
      const ports::CodecGeometry& g, std::size_t logical_size,
      std::span<const std::optional<ports::Bytes>> shards) const override {
    return decode(g, logical_size, shards);
  }
  ports::Result<ports::Bytes> decode(
      const ports::CodecGeometry& g, std::size_t logical_size,
      std::span<const std::optional<ports::Bytes>> shards) const override {
    if (auto s = ports::validate_codec_geometry(g); !s.ok()) {
      return ports::Result<ports::Bytes>::failure(s.error());
    }
    for (const auto& sh : shards) {
      if (sh.has_value()) {
        return ports::Result<ports::Bytes>::success(ports::Bytes(
            sh->begin(),
            sh->begin() + static_cast<std::ptrdiff_t>(std::min(logical_size, sh->size()))));
      }
    }
    return ports::Result<ports::Bytes>::failure(ports::PortErrc::insufficient_shards, "missing");
  }
  ports::Result<ports::CodecVerifyResult> verify_stripe(
      const ports::CodecGeometry&, std::size_t,
      std::span<const std::optional<ports::Bytes>> shards) const override {
    ports::CodecVerifyResult res{};
    for (const auto& s : shards) s.has_value() ? ++res.healthy_shards : ++res.missing_shards;
    res.consistent = res.healthy_shards > 0;
    res.zero_padding_valid = true;
    return ports::Result<ports::CodecVerifyResult>::success(res);
  }
};

class FakeCapabilityAuth final : public ports::CapabilityAuthPort {
 public:
  ports::Status register_key_role(const ports::ScopedKeyDescriptor& d) override {
    return registry_.register_key(d);
  }
  ports::Status revoke_issuer(const ports::Digest256& issuer, std::uint64_t) override {
    revoked_.insert(issuer);
    return ports::Status::success();
  }
  ports::Result<ports::VerifiedCapabilityView> verify_capability(
      std::span<const ports::Byte> tok, std::uint64_t now_s,
      const ports::AuthorityScope& scope) override {
    if (tok.empty()) {
      return ports::Result<ports::VerifiedCapabilityView>::failure(
          ports::PortErrc::unauthenticated, "empty");
    }
    ports::VerifiedCapabilityView v{};
    v.grant.issuer_id = make_digest(tok[0]);
    if (revoked_.count(v.grant.issuer_id) > 0) {
      return ports::Result<ports::VerifiedCapabilityView>::failure(
          ports::PortErrc::revoked_key, "revoked");
    }
    v.grant.scope = scope;
    v.grant.issued_at_s = now_s;
    v.grant.expires_at_s = now_s + 60;
    v.verified = true;
    return ports::Result<ports::VerifiedCapabilityView>::success(v);
  }
  ports::Status check_and_mark_replay(std::span<const ports::Byte, 16> id,
                                      std::uint64_t, std::uint64_t) override {
    std::array<ports::Byte, 16> key{};
    std::copy(id.begin(), id.end(), key.begin());
    if (!seen_.insert(key).second) {
      ++stats_.rejected_replays;
      return ports::Status::failure(ports::PortErrc::replay_detected, "replay");
    }
    stats_.active_entries = seen_.size();
    return ports::Status::success();
  }
  ports::Result<fmt::DurableReceiptV2> sign_receipt_v2(
      const fmt::DurableReceiptV2& r) override {
    auto out = r;
    out.ed25519_sig[0] = 0x42;
    return ports::Result<fmt::DurableReceiptV2>::success(out);
  }
  ports::Status verify_receipt_v2(const fmt::DurableReceiptV2& r) const override {
    return r.ed25519_sig[0] == 0x42
               ? ports::Status::success()
               : ports::Status::failure(ports::PortErrc::unauthenticated, "bad sig");
  }
  ports::Status verify_quorum_cert_v21(
      const ports::QuorumCertVerifyInput& in) const override {
    return in.cert.signers.empty()
               ? ports::Status::failure(ports::PortErrc::quorum_unavailable, "empty")
               : ports::Status::success();
  }
  ports::Status authorize_fenced_action(const ports::VerifiedCapabilityView& cap,
                                        ports::CapabilityOperation op,
                                        std::uint64_t epoch) const override {
    if (!cap.verified || cap.grant.operation != op) {
      return ports::Status::failure(ports::PortErrc::permission_denied, "denied");
    }
    return cap.grant.scope.authority_epoch < epoch
               ? ports::Status::failure(ports::PortErrc::stale_epoch, "stale")
               : ports::Status::success();
  }
  ports::ReplayLedgerStats replay_stats() const noexcept override { return stats_; }

 private:
  ports::KeyRoleRegistry registry_;
  std::set<ports::Digest256> revoked_;
  std::set<std::array<ports::Byte, 16>> seen_;
  ports::ReplayLedgerStats stats_{0, 1024, 0, 0};
};

class FakeMetricsAndBudget final : public ports::MetricsSink,
                                   public ports::QuotaReservePort,
                                   public ports::MetricsAndBudgetPort {
 public:
  FakeMetricsAndBudget(queues::MemoryBudget& mem,
                       queues::BackgroundSchedulerBudget& sched)
      : mem_(mem), sched_(sched) {}

  bool observe_workload(ports::WorkloadKind, std::uint64_t ns,
                        std::uint64_t, std::uint64_t) override {
    ++last_fg_.sample_count;
    last_fg_.p99_nanoseconds = ns;
    return true;
  }
  ports::LatencyQuantiles foreground_latency() const noexcept override { return last_fg_; }
  bool replace_protection(const ports::ProtectionObservation&) override { return true; }
  bool replace_capacity(const ports::CapacityObservation&) override { return true; }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(const ports::RepairThrottleDecision&) override { return true; }
  std::string render_prometheus() const override { return "hfs_up 1\n"; }
  std::string render_status() const override { return "status: ok\n"; }

  ports::Status check_reserve(const ports::QuotaDeviceCharge& c) const override {
    if (c.charge_class == ports::QuotaChargeClass::foreground && c.bytes > 900) {
      return ports::Status::failure(ports::PortErrc::repair_reserve_protected, "reserved");
    }
    return ports::Status::success();
  }
  ports::Result<std::uint64_t> hold_reserve(const ports::QuotaDeviceCharge& c) override {
    auto s = check_reserve(c);
    return s.ok() ? ports::Result<std::uint64_t>::success(1)
                  : ports::Result<std::uint64_t>::failure(s.error());
  }
  ports::Status commit_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status release_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge&) override {
    return ports::Status::success();
  }
  ports::Result<ports::QuotaStatus> device_status(const ports::Uuid&) const override {
    return ports::Result<ports::QuotaStatus>::success({1000, 100, 0, 100, false});
  }

  ports::MetricsSink& metrics() noexcept override { return *this; }
  const ports::MetricsSink& metrics() const noexcept override { return *this; }
  ports::QuotaReservePort& quota() noexcept override { return *this; }
  const ports::QuotaReservePort& quota() const noexcept override { return *this; }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return mem_; }
  const ports::MemoryBudgetPort& memory_budget() const noexcept override { return mem_; }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override { return sched_; }
  const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override { return sched_; }

 private:
  ports::LatencyQuantiles last_fg_{};
  queues::MemoryBudget& mem_;
  queues::BackgroundSchedulerBudget& sched_;
};

void test_port_error_and_types() {
  assert(ports::to_string(ports::PortErrc::overloaded) == "overloaded");
  assert(ports::to_string(ports::PortErrc::key_role_violation) == "key_role_violation");
  assert(ports::to_errno(ports::PortErrc::overloaded) != 0);
  assert(ports::to_errno(ports::PortErrc::none) == 0);
  const auto res = ports::Result<int>::failure(ports::PortErrc::stale_epoch, "stale", 42);
  assert(!res.has_value() && res.error().code == ports::PortErrc::stale_epoch && res.error().detail == 42);
}

void test_key_role_5way_isolation() {
  ports::KeyRoleRegistry reg;
  const auto scope = make_scope(1);
  const std::array<ports::KeyRole, 5> roles{
      ports::KeyRole::consensus_voter, ports::KeyRole::capability_issuer,
      ports::KeyRole::node_receipt, ports::KeyRole::mtls_transport,
      ports::KeyRole::developer_ci};

  for (std::size_t i = 0; i < roles.size(); ++i) {
    ports::ScopedKeyDescriptor d{make_digest(static_cast<std::uint8_t>(10 + i)), roles[i], 1,
                                 make_digest(static_cast<std::uint8_t>(20 + i)), scope};
    assert(reg.register_key(d).ok());
    assert(reg.verify_role(d.key_id, roles[i]).ok());
    assert(reg.verify_public_key_role(d.public_key, roles[i]).ok());
  }

  const auto s1 = reg.register_key(
      {make_digest(10), ports::KeyRole::capability_issuer, 2, make_digest(20), scope});
  assert(!s1.ok() && s1.error().code == ports::PortErrc::key_role_violation);

  const auto s2 = reg.register_key(
      {make_digest(99), ports::KeyRole::developer_ci, 1, make_digest(21), scope});
  assert(!s2.ok() && s2.error().code == ports::PortErrc::key_role_violation);

  const auto s3 = reg.verify_role(make_digest(12), ports::KeyRole::mtls_transport);
  assert(!s3.ok() && s3.error().code == ports::PortErrc::key_role_violation);

  assert(ports::to_string(ports::KeyRole::developer_ci) == "developer_ci");

  auto mutated_scope = scope;
  mutated_scope.cell_uuid = make_uuid(99);
  assert(reg.register_key({make_digest(10), ports::KeyRole::consensus_voter, 2, make_digest(20), mutated_scope}).error().code == ports::PortErrc::conflict);
  auto same_scope_new_epoch = scope;
  same_scope_new_epoch.authority_epoch = 8;
  assert(reg.register_key({make_digest(10), ports::KeyRole::consensus_voter, 2, make_digest(20), same_scope_new_epoch}).ok());

  assert(reg.revoke_key(make_digest(14)).ok());
  assert(reg.verify_role(make_digest(14), ports::KeyRole::developer_ci).error().code == ports::PortErrc::revoked_key);
  assert(reg.verify_public_key_role(make_digest(24), ports::KeyRole::developer_ci).error().code == ports::PortErrc::revoked_key);
  assert(reg.register_key({make_digest(14), ports::KeyRole::consensus_voter, 2, make_digest(24), scope}).error().code == ports::PortErrc::key_role_violation);
  assert(reg.register_key({make_digest(98), ports::KeyRole::mtls_transport, 1, make_digest(24), scope}).error().code == ports::PortErrc::key_role_violation);
  assert(reg.register_key({make_digest(14), ports::KeyRole::developer_ci, 2, make_digest(24), scope}).error().code == ports::PortErrc::revoked_key);
  assert(reg.register_key({make_digest(98), ports::KeyRole::developer_ci, 2, make_digest(24), scope}).error().code == ports::PortErrc::revoked_key);
  reg.clear();
  assert(reg.register_key({make_digest(14), ports::KeyRole::consensus_voter, 1, make_digest(24), scope}).ok());
}

void test_validators_and_all_eight_ports() {
  // 1. RpcTransportPort
  FakeRpcTransport rpc;
  FakeSink sink;
  const auto peer = make_uuid(3);
  const auto issuer = make_digest(33);
  rpc.bind_peer_issuer(peer, issuer);
  assert(rpc.grant_credits(peer, ports::RpcLane::control, 1).ok());
  const std::vector<ports::Byte> body{1, 2, 3, 4};
  ports::RpcRequestView req{{peer, make_uuid(4), 1}, ports::RpcLane::control, 2, 0, 0, body};
  assert(rpc.submit(req, &sink).ok());
  req.identity.sequence = 2;
  assert(rpc.submit(req, &sink).error().code == ports::PortErrc::overloaded);
  assert(rpc.pump(100, 8).value() == 1 && sink.completions.size() == 1);
  req.lane = ports::RpcLane::external_ingress_isolated;
  assert(rpc.submit(req, &sink).error().code == ports::PortErrc::permission_denied);
  assert(rpc.close_connections_for_serial(body).ok());
  assert(rpc.close_connections_for_issuer(issuer).ok());
  assert(!rpc.is_peer_connected(peer));

  // 2. RaftLogPort / CertifiedAuthorityPort / QuorumProver
  FakeRaftLog raft;
  const auto scope = make_scope(2);
  ports::QuorumProver& prover = raft;
  assert(prover.is_leader(scope));
  assert(prover.verify_read_barrier(scope, 500).ok());
  assert(prover.verify_read_barrier(scope, 1500).error().code == ports::PortErrc::stale_epoch);
  assert(raft.propose({scope, make_uuid(5), 1, 1, 1, 0, {9}}).value().committed_index == 11);
  assert(raft.submit_trust_command(scope, body).value() == 12);
  assert(raft.submit_joint_config(scope, body).value() == 13);

  // 3. MetadataStateMachinePort & ManifestReader / ManifestReaderPort
  FakeMetadataSM md;
  ports::ManifestReaderPort& reader = md;
  assert(md.apply_committed({scope, 11, 3, {}}).has_value());
  assert(reader.get_inode_manifest(100).value() == make_digest(5));
  assert(reader.is_object_referenced(make_digest(9), 1).value());
  assert(!md.check_tombstone_safe(make_digest(9), 1, 10).value());

  // 4. StorageTargetPort
  FakeStorageTarget storage;
  ports::StageShardRequest sreq{scope.cluster_uuid, {make_digest(7), 1, 0, 0},
                                {make_uuid(1), make_uuid(2)}, {}, body, 1};
  assert(storage.stage_shard(sreq).ok());
  const auto sealed = storage.seal_shard(sreq);
  assert(sealed.has_value() && storage.verify_receipt(sealed.value().receipt_v2).ok());
  ports::EraseProofRequest bad_erase{sreq.key, {}, {}};
  assert(storage.erase(bad_erase).error().code == ports::PortErrc::permission_denied);
  ports::EraseProofRequest good_erase = bad_erase;
  good_erase.gc_proof.target_generation = 1;
  good_erase.quorum_cert.signers.push_back({});
  assert(storage.erase(good_erase).ok());

  // 5. CapabilityAuthPort
  FakeCapabilityAuth auth;
  const std::array<ports::Byte, 1> tok{33};
  const auto cap = auth.verify_capability(tok, 100, scope);
  assert(cap.has_value() && cap.value().verified);
  const std::array<ports::Byte, 16> tid{1, 2, 3};
  assert(auth.check_and_mark_replay(tid, 160, 100).ok());
  assert(auth.check_and_mark_replay(tid, 160, 101).error().code == ports::PortErrc::replay_detected);
  assert(auth.revoke_issuer(make_digest(33), 2).ok());
  assert(auth.verify_capability(tok, 102, scope).error().code == ports::PortErrc::revoked_key);

  // 6. ErasureCodecPort & Geometry Validator
  FakeErasureCodec codec;
  assert(!ports::validate_codec_geometry({}).ok());
  assert(ports::validate_codec_geometry({ports::CodecFamily::product_gf256, 0, 0, {4, 4}, {1, 1}}).ok());
  const auto enc = codec.encode({ports::CodecFamily::reed_solomon_pq, 2, 2, {}, {}}, body);
  assert(enc.has_value() && enc.value().shards.size() == 4);

  // 7. PlacementResolverPort (PLT-004 decoupling contract)
  FakePlacementResolver placement;
  ports::PlacementTableSpec spec{};
  spec.policy = ports::PlacementPolicy::raid6;
  spec.k = 2;
  spec.m = 2;
  spec.width = 4;
  spec.map_generation = 41;
  spec.map_identity = make_digest(88);
  spec.rows.push_back({0, 1024 * 1024, {
      {0, "n1", "d1", make_digest(1)}, {1, "n2", "d2", make_digest(2)},
      {2, "n3", "d3", make_digest(3)}, {3, "n4", "d4", make_digest(4)},
  }});
  assert(placement.validate_table(spec).ok());
  placement.active_table_ = spec;
  const ports::PlacementTableView view{spec.map_generation, spec.map_identity, spec.rows};
  const auto pg = placement.lookup_pg(view, 0, 41, spec.map_identity);
  assert(pg.has_value() && pg.value().found && pg.value().targets.size() == 4);
  assert(placement.verify_domain_isolation({pg.value().targets, 2}).ok());

  // 8. MetricsAndBudgetPort & RepairThrottle Guard
  queues::MemoryBudget mem(1024 * 1024);
  queues::BackgroundSchedulerBudget sched({}, &mem);
  FakeMetricsAndBudget mab(mem, sched);
  ports::MetricsAndBudgetPort& mbp = mab;
  assert(mbp.metrics().observe_workload(ports::WorkloadKind::read, 1000, 4096, 4096));
  assert(mbp.quota().check_reserve({make_uuid(1), 950, ports::QuotaChargeClass::foreground, 0}).error().code ==
         ports::PortErrc::repair_reserve_protected);
  assert(mbp.quota().check_reserve({make_uuid(1), 950, ports::QuotaChargeClass::urgent_repair, 0}).ok());
  const ports::RepairThrottleConfig cfg{};
  assert(ports::evaluate_repair_throttle_guard(cfg, {0, 0, 0, 0}, 250'000, 1).value().state ==
         ports::RepairThrottleState::no_signal);
  assert(ports::evaluate_repair_throttle_guard(cfg, {5, 100, 200, 16'000'000}, 250'000, 2).value().state ==
         ports::RepairThrottleState::admission_stop);
  assert(ports::evaluate_repair_throttle_guard(cfg, {5, 100, 200, 14'000'000}, 250'000, 3).value().state ==
         ports::RepairThrottleState::backing_off);
}

void test_bounded_budget_and_memory_budget() {
  queues::BoundedBudget raw({2, 100});
  assert(raw.check(60) == queues::ReserveErrc::none);
  raw.reserve(60);
  assert(raw.check(50) == queues::ReserveErrc::byte_limit);
  raw.reserve(40);
  assert(raw.check(0) == queues::ReserveErrc::item_limit);
  raw.release(40);
  raw.release(60);

  queues::MemoryBudget mem(128);
  assert(mem.try_reserve(129) == queues::ServiceErrc::overloaded);
  assert(mem.reserved_bytes() == 0 && mem.overload_rejections() == 1);

  queues::BoundedQueueBudget q({2, 256}, &mem);
  auto g1 = q.try_reserve_guard(96);
  assert(g1.has_value() && mem.reserved_bytes() == 96);
  queues::ServiceErrc err = queues::ServiceErrc::none;
  auto g2 = q.try_reserve_guard(64, &err);
  assert(!g2.has_value() && err == queues::ServiceErrc::overloaded);
  assert(q.items() == 1 && q.bytes() == 96 && mem.reserved_bytes() == 96);
  auto g3 = q.try_reserve_guard(16, &err);
  assert(g3.has_value());
  assert(!q.try_reserve_guard(1, &err).has_value() && err == queues::ServiceErrc::overloaded);
  g3->release();
  g1->release();
  assert(q.items() == 0 && mem.reserved_bytes() == 0);
}

void test_buffer_pool_preallocation_and_exhaustion() {
  queues::MemoryBudget mem(4096);
  queues::ServiceErrc err = queues::ServiceErrc::none;
  auto too_big = queues::BufferPool::create({1024, 5}, mem, &err);
  assert(too_big == nullptr && err == queues::ServiceErrc::overloaded && mem.reserved_bytes() == 0);

  {
    auto pool = queues::BufferPool::create({1024, 4}, mem, &err);
    assert(pool != nullptr && err == queues::ServiceErrc::none && mem.reserved_bytes() == 4096);
    std::vector<queues::SlabHandle> held;
    for (int i = 0; i < 4; ++i) {
      auto h = pool->acquire(&err);
      assert(h.has_value() && err == queues::ServiceErrc::none && h->data().size() == 1024);
      h->data()[0] = static_cast<std::uint8_t>(i + 1);
      held.push_back(std::move(*h));
    }
    assert(pool->available_slabs() == 0);
    assert(!pool->acquire(&err).has_value() && err == queues::ServiceErrc::overloaded);
    assert(pool->exhaustion_count() == 1);
    held.pop_back();
    assert(pool->available_slabs() == 1 && pool->acquire(&err).has_value());
  }
  assert(mem.reserved_bytes() == 0);
}

void test_background_scheduler_7tier_ladder() {
  queues::MemoryBudget mem(1024);
  queues::BackgroundSchedulerConfig cfg{7, 700, {7, 7, 7, 7, 7, 7, 7}, 1, 200, 15'000'000, 25'000'000};
  queues::BackgroundSchedulerBudget sched(cfg, &mem);
  queues::ServiceErrc err = queues::ServiceErrc::none;

  auto l_meta = sched.try_acquire(queues::BackgroundTier::metadata, 50, 16'000'000, &err);
  auto l_fg = sched.try_acquire(queues::BackgroundTier::foreground, 50, 16'000'000, &err);
  auto l_urg = sched.try_acquire(queues::BackgroundTier::urgent_repair, 50, 16'000'000, &err);
  assert(l_meta.has_value() && l_fg.has_value() && l_urg.has_value());
  for (auto t : {queues::BackgroundTier::scrub, queues::BackgroundTier::coldifier,
                 queues::BackgroundTier::rebalance, queues::BackgroundTier::cleaner_gc}) {
    assert(!sched.try_acquire(t, 50, 16'000'000, &err).has_value() && err == queues::ServiceErrc::overloaded);
  }
  assert(!sched.try_acquire(queues::BackgroundTier::urgent_repair, 50, 26'000'000, &err).has_value());
  assert(sched.try_acquire(queues::BackgroundTier::metadata, 50, 26'000'000, &err).has_value());
  l_meta.reset();
  l_fg.reset();
  l_urg.reset();
  assert(sched.total_active_slots() == 0 && mem.reserved_bytes() == 0);

  std::vector<queues::ScheduledWorkLease> fg_leases;
  for (int i = 0; i < 3; ++i) {
    fg_leases.push_back(*sched.try_acquire(queues::BackgroundTier::foreground, 50, 1'000'000, &err));
  }
  assert(!sched.try_acquire(queues::BackgroundTier::cleaner_gc, 50, 1'000'000, &err).has_value());
  fg_leases.push_back(*sched.try_acquire(queues::BackgroundTier::foreground, 50, 1'000'000, &err));
  assert(!sched.try_acquire(queues::BackgroundTier::rebalance, 50, 1'000'000, &err).has_value());
  auto l_cold = sched.try_acquire(queues::BackgroundTier::coldifier, 50, 1'000'000, &err);
  assert(l_cold.has_value());
  assert(!sched.try_acquire(queues::BackgroundTier::coldifier, 50, 1'000'000, &err).has_value());
  auto l_scrub = sched.try_acquire(queues::BackgroundTier::scrub, 50, 1'000'000, &err);
  assert(l_scrub.has_value());
  assert(!sched.try_acquire(queues::BackgroundTier::scrub, 50, 1'000'000, &err).has_value());
  auto l_urgent = sched.try_acquire(queues::BackgroundTier::urgent_repair, 50, 1'000'000, &err);
  assert(l_urgent.has_value());
  assert(!sched.try_acquire(queues::BackgroundTier::urgent_repair, 50, 1'000'000, &err).has_value());
}

void test_concurrent_contention_tsan() {
  queues::MemoryBudget mem(64 * 1024);
  queues::ServiceErrc err = queues::ServiceErrc::none;
  auto pool = queues::BufferPool::create({512, 16}, mem, &err);
  assert(pool != nullptr);
  queues::BackgroundSchedulerConfig cfg{};
  cfg.total_slots = 16;
  cfg.total_bytes = 32 * 1024;
  queues::BackgroundSchedulerBudget sched(cfg, &mem);

  std::atomic<std::size_t> slab_ops{0}, sched_ops{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; ++t) {
    threads.emplace_back([&, t]() {
      const auto tier = static_cast<queues::BackgroundTier>(t % 7);
      for (int iter = 0; iter < 200; ++iter) {
        if (auto slab = pool->acquire()) {
          slab->data()[0] = static_cast<std::uint8_t>(t);
          slab_ops.fetch_add(1, std::memory_order_relaxed);
        }
        if (auto lease = sched.try_acquire(tier, 256, 1'000'000)) {
          sched_ops.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto& th : threads) th.join();
  assert(slab_ops.load() > 0 && sched_ops.load() > 0);
  assert(pool->available_slabs() == 16 && sched.total_active_slots() == 0);
  assert(mem.reserved_bytes() == pool->total_bytes());
}

void test_remediation_regressions() {
  // 1. BackgroundSchedulerBudget overflow-safe subtraction & SIZE_MAX rejection
  {
    queues::BackgroundSchedulerConfig cfg{};
    cfg.total_slots = 4;
    cfg.total_bytes = std::numeric_limits<std::size_t>::max();
    cfg.urgent_repair_reserve_bytes = 0;
    queues::BackgroundSchedulerBudget sched(cfg);
    queues::ServiceErrc err = queues::ServiceErrc::none;
    auto l1 = sched.try_acquire(queues::BackgroundTier::metadata, 100, 0, &err);
    assert(l1.has_value() && err == queues::ServiceErrc::none && sched.total_active_bytes() == 100);
    auto l2 = sched.try_acquire(queues::BackgroundTier::metadata, std::numeric_limits<std::size_t>::max() - 50, 0, &err);
    assert(!l2.has_value() && err == queues::ServiceErrc::overloaded && sched.total_active_bytes() == 100);
    l1.reset();
    assert(sched.total_active_bytes() == 0 && sched.total_active_slots() == 0);
    cfg.urgent_repair_reserve_bytes = 100;
    queues::BackgroundSchedulerBudget sched2(cfg);
    assert(sched2.try_acquire(queues::BackgroundTier::metadata, 200, 0, &err).has_value());
    assert(!sched2.try_acquire(queues::BackgroundTier::scrub, std::numeric_limits<std::size_t>::max() - 50, 0, &err).has_value() && err == queues::ServiceErrc::overloaded);
  }
  // 2. evaluate_repair_throttle_guard large-threshold overflow & quantile/AIMD checks
  {
    ports::RepairThrottleConfig cfg{};
    cfg.foreground_p99_admission_threshold_nanoseconds = 24'000'000'000'000ULL;
    cfg.recovery_parts_per_million = 750'000;
    cfg.backoff_guard_parts_per_million = 900'000;
    const auto res = ports::evaluate_repair_throttle_guard(cfg, {10, 1'000'000, 2'000'000, 5'000'000'000'000ULL}, 250'000, 1);
    assert(res.has_value() && res.value().recovery_watermark_nanoseconds == 18'000'000'000'000ULL);
    assert(res.value().backoff_guard_nanoseconds == 21'600'000'000'000ULL);
    assert(res.value().recovery_watermark_nanoseconds < res.value().backoff_guard_nanoseconds);
    assert(res.value().backoff_guard_nanoseconds < cfg.foreground_p99_admission_threshold_nanoseconds);
    assert(res.value().state == ports::RepairThrottleState::recovering);
    assert(ports::evaluate_repair_throttle_guard(cfg, {5, 200, 100, 300}, 250'000, 2).error().code == ports::PortErrc::invalid_argument);
    auto b1 = cfg; b1.multiplicative_decrease_parts_per_million = ports::kPartsPerMillion;
    auto b2 = cfg; b2.additive_increase_parts_per_million = 0;
    auto b3 = cfg; b3.safe_windows_before_increase = 0;
    for (const auto& bc : {b1, b2, b3}) assert(ports::validate_repair_throttle_config(bc).error().code == ports::PortErrc::invalid_argument);
  }
  // 3. BufferPool::create reservation rollback on failure / std::bad_alloc
  {
    queues::MemoryBudget mem(8ULL * 1024ULL * 1024ULL);
    queues::ServiceErrc err = queues::ServiceErrc::none;
    assert(queues::BufferPool::create({0, 4}, mem, &err) == nullptr && err == queues::ServiceErrc::invalid_argument && mem.reserved_bytes() == 0);
    assert(queues::BufferPool::create({std::numeric_limits<std::size_t>::max(), 2}, mem, &err) == nullptr && err == queues::ServiceErrc::invalid_argument && mem.reserved_bytes() == 0);
#if !defined(HFS_TEST_HAS_SANITIZER)
    g_fail_alloc_min_bytes.store(1024ULL * 1024ULL, std::memory_order_relaxed);
    bool caught = false;
    try { (void)queues::BufferPool::create({1024, 1024}, mem, &err); } catch (const std::bad_alloc&) { caught = true; }
    g_fail_alloc_min_bytes.store(0, std::memory_order_relaxed);
    assert(caught && mem.reserved_bytes() == 0);
    ports::PlacementTableSpec oom_spec{};
    oom_spec.policy = ports::PlacementPolicy::raid5;
    oom_spec.k = 2; oom_spec.m = 1; oom_spec.width = 3;
    oom_spec.map_generation = 1; oom_spec.map_identity = make_digest(7);
    oom_spec.rows.push_back({0, 4096, {{0, "n1", "d1", make_digest(1)}, {1, "n2", "d2", make_digest(2)}, {2, "n3", "d3", make_digest(3)}}});
    ports::FailureDomainCheckRequest oom_req{oom_spec.rows[0].targets, 1};
    queues::MemoryBudget oom_mem(512);
    g_fail_alloc_min_bytes.store(1, std::memory_order_relaxed);
    const auto s_val = ports::validate_placement_table_spec(oom_spec);
    const auto s_dom = ports::verify_failure_domain_isolation(oom_req);
    const auto s_mem = oom_mem.try_reserve_bytes(1024);
    g_fail_alloc_min_bytes.store(0, std::memory_order_relaxed);
    assert(s_val.error().code == ports::PortErrc::overloaded &&
           s_dom.error().code == ports::PortErrc::overloaded &&
           s_mem.error().code == ports::PortErrc::overloaded);
#endif
  }
  // 4. BackgroundSchedulerBudget::evaluate_throttle max_concurrent_jobs == 0
  {
    queues::BackgroundSchedulerBudget sched;
    const auto d = sched.evaluate_throttle(ports::RepairThrottleConfig{}, {10, 100, 200, 1'000'000}, {1000, 0, 1000});
    assert(d.has_value() && d.value().state == ports::RepairThrottleState::admission_stop &&
           !d.value().repair_allowed && d.value().repair_share_parts_per_million == 0 && d.value().admission_stops_total == 1);
  }
  // 5. validate_placement_table_spec m==0, policy mismatch, and shard_capacity_bytes==0
  {
    ports::PlacementTableSpec spec{};
    spec.k = 4; spec.m = 0; spec.width = 4; spec.map_generation = 1; spec.map_identity = make_digest(7);
    spec.rows.push_back({0, 4096, {{0, "n1", "d1", make_digest(1)}, {1, "n2", "d2", make_digest(2)}, {2, "n3", "d3", make_digest(3)}, {3, "n4", "d4", make_digest(4)}}});
    for (auto pol : {ports::PlacementPolicy::raid5, ports::PlacementPolicy::raid6, ports::PlacementPolicy::product_raid}) {
      spec.policy = pol;
      assert(ports::validate_placement_table_spec(spec).error().code == ports::PortErrc::invalid_argument);
    }
    spec.policy = ports::PlacementPolicy::raid5; spec.k = 3; spec.m = 1; spec.rows[0].shard_capacity_bytes = 0;
    assert(ports::validate_placement_table_spec(spec).error().code == ports::PortErrc::invalid_argument);
    spec.rows[0].shard_capacity_bytes = 4096;
    assert(ports::validate_placement_table_spec(spec).ok());
    spec.policy = static_cast<ports::PlacementPolicy>(99);
    assert(ports::validate_placement_table_spec(spec).error().code == ports::PortErrc::invalid_argument);
  }
}

}  // namespace

int main() {
  test_port_error_and_types();
  test_key_role_5way_isolation();
  test_validators_and_all_eight_ports();
  test_bounded_budget_and_memory_budget();
  test_buffer_pool_preallocation_and_exhaustion();
  test_background_scheduler_7tier_ladder();
  test_concurrent_contention_tsan();
  test_remediation_regressions();
  std::cout << "PLT-011 ports_and_queues_test: ALL TESTS PASSED\n";
  return 0;
}
