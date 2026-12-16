#include <harnessfs/upgrade/upgrade.hpp>

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/ports.hpp>

#include <atomic>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::upgrade;
namespace ports = harnessfs::platform::ports;

#define REQUIRE(cond) \
  do { \
    if (!(cond)) { \
      throw std::runtime_error(std::string("REQUIRE failed: ") + #cond + " at line " + \
                               std::to_string(__LINE__)); \
    } \
  } while (false)

template <std::size_t N>
std::array<format::Byte, N> filled_bytes(format::Byte b) {
  std::array<format::Byte, N> out{};
  out.fill(b);
  return out;
}

struct UuidHash {
  std::size_t operator()(const format::Uuid& u) const noexcept {
    std::size_t h = 0;
    std::memcpy(&h, u.data(), sizeof(h));
    return h;
  }
};

class SimRpcTransport final : public ports::RpcTransportPort {
 public:
  void set_peer(const format::Uuid& peer, bool connected, bool mtls_verified) {
    std::lock_guard<std::mutex> lk(mu_);
    peers_[peer] = ports::RpcPeerStats{0, 0, 64, 64, connected, mtls_verified};
  }
  ports::Status submit(const ports::RpcRequestView& req, ports::RpcCompletionSink* sink) override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = peers_.find(req.identity.peer_uuid);
    if (it == peers_.end() || !it->second.connected || !it->second.mtls_verified) {
      return ports::Status::failure(ports::PortErrc::unavailable, "peer unreachable");
    }
    recorded_msg_types_.push_back(req.message_type);
    if (sink) sink->on_rpc_completion({req.identity, ports::PortErrc::none, req.message_type, {}});
    return ports::Status::success();
  }
  ports::Status cancel(const ports::RpcRequestIdentity&) override { return ports::Status::success(); }
  ports::Result<std::size_t> pump(std::uint64_t, std::size_t) override { return ports::Result<std::size_t>::success(1); }
  bool is_peer_connected(const format::Uuid& peer) const noexcept override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = peers_.find(peer);
    return it != peers_.end() && it->second.connected;
  }
  ports::Result<ports::RpcPeerStats> peer_stats(const format::Uuid& peer) const override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = peers_.find(peer);
    return it == peers_.end() ? ports::Result<ports::RpcPeerStats>::failure(ports::PortErrc::not_found)
                              : ports::Result<ports::RpcPeerStats>::success(it->second);
  }
  ports::Status grant_credits(const format::Uuid&, ports::RpcLane, std::size_t) override { return ports::Status::success(); }
  ports::Status close_connections_for_issuer(const ports::Digest256&) override { return ports::Status::success(); }
  ports::Status close_connections_for_serial(std::span<const ports::Byte>) override { return ports::Status::success(); }
  std::size_t count_message(std::uint16_t msg_type) const {
    std::lock_guard<std::mutex> lk(mu_);
    return static_cast<std::size_t>(std::count(recorded_msg_types_.begin(), recorded_msg_types_.end(), msg_type));
  }

 private:
  mutable std::mutex mu_{};
  std::unordered_map<format::Uuid, ports::RpcPeerStats, UuidHash> peers_{};
  std::vector<std::uint16_t> recorded_msg_types_{};
};

class SimRaftLog final : public ports::RaftLogPort {
 public:
  ports::Status verify_read_barrier(const ports::AuthorityScope&, std::uint64_t) const override {
    std::lock_guard<std::mutex> lk(mu_);
    return quorum_healthy_ ? ports::Status::success() : ports::Status::failure(ports::PortErrc::quorum_unavailable);
  }
  ports::Status verify_quorum_proof(const ports::QuorumProof& p, std::uint64_t now_ns) const override {
    return ports::validate_quorum_proof(p, now_ns);
  }
  bool is_leader(const ports::AuthorityScope&) const noexcept override { return true; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest& req) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (!quorum_healthy_) return ports::Result<ports::RaftProposeResult>::failure(ports::PortErrc::quorum_unavailable);
    ++commit_index_;
    committed_opcodes_.push_back(req.opcode);
    last_body_ = req.body;
    return ports::Result<ports::RaftProposeResult>::success({commit_index_, term_, {}});
  }
  ports::Result<ports::RaftProgressSnapshot> current_progress(const ports::AuthorityScope& s) const override {
    std::lock_guard<std::mutex> lk(mu_);
    return ports::Result<ports::RaftProgressSnapshot>::success({s, ports::RaftRole::leader, term_, commit_index_, commit_index_, 1, true});
  }
  ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override {
    std::lock_guard<std::mutex> lk(mu_);
    return commit_index_;
  }
  ports::Result<ports::RaftLogIndex> submit_trust_command(const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    std::lock_guard<std::mutex> lk(mu_);
    return ports::Result<ports::RaftLogIndex>::success(++commit_index_);
  }
  ports::Result<ports::RaftLogIndex> submit_joint_config(const ports::AuthorityScope&, std::span<const ports::Byte>) override {
    std::lock_guard<std::mutex> lk(mu_);
    return ports::Result<ports::RaftLogIndex>::success(++commit_index_);
  }
  ports::Result<format::QuorumCertV21> certify_quorum_cert(const ports::AuthorityScope&, const format::QuorumCertV21& c) override {
    return ports::Result<format::QuorumCertV21>::success(c);
  }
  std::size_t count_opcode(std::uint16_t op) const {
    std::lock_guard<std::mutex> lk(mu_);
    return static_cast<std::size_t>(std::count(committed_opcodes_.begin(), committed_opcodes_.end(), op));
  }
  format::Bytes last_body() const { std::lock_guard<std::mutex> lk(mu_); return last_body_; }

 private:
  mutable std::mutex mu_{};
  bool quorum_healthy_{true};
  std::uint64_t term_{3}, commit_index_{10};
  std::vector<std::uint16_t> committed_opcodes_{};
  format::Bytes last_body_{};
};

class SimPlacement final : public ports::PlacementResolverPort {
 public:
  ports::Result<ports::PlacementDecision> lookup_pg(const ports::PlacementTableView&, std::uint32_t, std::uint64_t, const ports::Digest256&) const override {
    return ports::Result<ports::PlacementDecision>::failure(ports::PortErrc::not_found);
  }
  ports::Result<ports::PlacementDecision> lookup_pg(std::uint32_t, std::uint64_t, const ports::Digest256&) const override {
    return ports::Result<ports::PlacementDecision>::failure(ports::PortErrc::not_found);
  }
  ports::Result<std::vector<ports::PlacementTarget>> resolve_object_targets(const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<std::vector<ports::PlacementTarget>>::success({});
  }
  ports::Status validate_table(const ports::PlacementTableSpec& s) const override { return ports::validate_placement_table_spec(s); }
  ports::Status verify_domain_isolation(const ports::FailureDomainCheckRequest& r) const override { return ports::verify_failure_domain_isolation(r); }
};

class SimMetricsBudget final : public ports::MetricsAndBudgetPort,
                             private ports::MetricsSink,
                             private ports::QuotaReservePort,
                             private ports::MemoryBudgetPort,
                             private ports::SchedulerBudgetPort {
 public:
  void set_device_quota(const format::Uuid& dev, ports::QuotaStatus st) {
    std::lock_guard<std::mutex> lk(mu_);
    quotas_[dev] = st;
  }
  ports::MetricsSink& metrics() noexcept override { return *this; }
  const ports::MetricsSink& metrics() const noexcept override { return *this; }
  ports::QuotaReservePort& quota() noexcept override { return *this; }
  const ports::QuotaReservePort& quota() const noexcept override { return *this; }
  ports::MemoryBudgetPort& memory_budget() noexcept override { return *this; }
  const ports::MemoryBudgetPort& memory_budget() const noexcept override { return *this; }
  ports::SchedulerBudgetPort& scheduler_budget() noexcept override { return *this; }
  const ports::SchedulerBudgetPort& scheduler_budget() const noexcept override { return *this; }

 private:
  bool observe_workload(ports::WorkloadKind, std::uint64_t, std::uint64_t, std::uint64_t) override { return true; }
  ports::LatencyQuantiles foreground_latency() const noexcept override { return {}; }
  bool replace_protection(const ports::ProtectionObservation&) override { return true; }
  bool replace_capacity(const ports::CapacityObservation&) override { return true; }
  bool replace_repair(const ports::RepairObservation&) override { return true; }
  bool replace_throttle(const ports::RepairThrottleDecision&) override { return true; }
  std::string render_prometheus() const override { return {}; }
  std::string render_status() const override { return {}; }
  ports::Status check_reserve(const ports::QuotaDeviceCharge&) const override { return ports::Status::success(); }
  ports::Result<std::uint64_t> hold_reserve(const ports::QuotaDeviceCharge&) override { return ports::Result<std::uint64_t>::success(1); }
  ports::Status commit_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status release_hold(std::uint64_t) override { return ports::Status::success(); }
  ports::Status reclaim_committed(const ports::QuotaDeviceCharge&) override { return ports::Status::success(); }
  ports::Result<ports::QuotaStatus> device_status(const format::Uuid& dev) const override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = quotas_.find(dev);
    return it == quotas_.end() ? ports::Result<ports::QuotaStatus>::failure(ports::PortErrc::not_found)
                               : ports::Result<ports::QuotaStatus>::success(it->second);
  }
  std::size_t limit_bytes() const noexcept override { return 64ULL << 20U; }
  std::size_t reserved_bytes() const noexcept override { return 0; }
  std::size_t peak_bytes() const noexcept override { return 0; }
  ports::Status try_reserve_bytes(std::size_t) noexcept override { return ports::Status::success(); }
  void release_bytes(std::size_t) noexcept override {}
  ports::Result<ports::BudgetGrant> try_acquire_budget(const ports::BudgetGrantRequest& r) override {
    return ports::Result<ports::BudgetGrant>::success({1, r.tier, r.bytes, r.ops});
  }
  ports::Status release_budget(std::uint64_t) override { return ports::Status::success(); }
  ports::Result<ports::RepairThrottleDecision> evaluate_throttle(
      const ports::RepairThrottleConfig&, const ports::LatencyQuantiles&, const ports::RepairResourceView&) override {
    return ports::Result<ports::RepairThrottleDecision>::success({});
  }
  mutable std::mutex mu_{};
  std::unordered_map<format::Uuid, ports::QuotaStatus, UuidHash> quotas_{};
};

struct ReleaseKeyFixture {
  platform::crypto::Ed25519KeyPair kp{};
  ports::ScopedKeyDescriptor desc{};
  static ReleaseKeyFixture make(format::Byte seed_byte, std::uint64_t epoch = 1,
                                ports::KeyRole role = ports::KeyRole::developer_ci) {
    ReleaseKeyFixture f;
    auto gen = platform::crypto::ed25519_from_seed(filled_bytes<32>(seed_byte));
    REQUIRE(gen);
    f.kp = std::move(gen.value());
    f.desc = {platform::crypto::blake3_256(f.kp.public_key), role, epoch, f.kp.public_key,
              {filled_bytes<16>(0xA1), filled_bytes<16>(0xB1), filled_bytes<32>(0xC1), 1}};
    return f;
  }
};

StagedUpgradeBundle make_signed_bundle(
    const ReleaseKeyFixture& signer, std::string pkg_id, Version src, Version dst,
    std::uint64_t advertised_features, std::uint64_t min_free_disk = 64ULL << 20U) {
  format::Bytes payload(512, static_cast<format::Byte>(dst.major * 16 + dst.minor));
  SignedPackageManifest m{kUpgradePackageSchemaVersion, std::move(pkg_id), src, dst, advertised_features,
                          supported_wire_range(dst).oldest, supported_wire_range(dst).newest,
                          platform::crypto::blake3_256(payload), payload.size(), min_free_disk,
                          signer.desc.key_id, signer.desc.key_epoch, {}};
  auto signed_m = sign_package_manifest(std::move(m), signer.kp.seed.view());
  REQUIRE(signed_m);
  auto enc = encode_package_manifest(signed_m.value());
  REQUIRE(enc);
  return {std::move(enc.value()), std::move(payload)};
}

struct SimClusterHarness {
  ports::AuthorityScope scope{
      filled_bytes<16>(0xA1), filled_bytes<16>(0xB1), filled_bytes<32>(0xC1), 1};
  format::Uuid client_uuid{filled_bytes<16>(0xD1)};
  ReleaseKeyFixture signer{ReleaseKeyFixture::make(0x42, 2)};
  PackageTrustVerifier verifier{};
  SimRpcTransport rpc{};
  SimRaftLog raft{};
  SimPlacement placement{};
  SimMetricsBudget metrics{};

  std::vector<ManagedNodeEndpoint> make_nodes(std::size_t count, Version ver) {
    REQUIRE(verifier.register_release_signer(signer.desc));
    std::vector<ManagedNodeEndpoint> nodes;
    for (std::size_t i = 0; i != count; ++i) {
      ManagedNodeEndpoint ep{
          "node-" + std::to_string(i + 1),
          i + 1,
          filled_bytes<16>(static_cast<format::Byte>(0x10 + i)),
          filled_bytes<16>(static_cast<format::Byte>(0x50 + i)),
          filled_bytes<32>(static_cast<format::Byte>(0x80 + i)),
          ver,
          understood_format_features(ver),
          true,
          (count == 2) || (i < 3),
          true,
          false,
          true,
          true,
      };
      rpc.set_peer(ep.peer_uuid, true, true);
      metrics.set_device_quota(ep.device_uuid, {10ULL << 30U, 2ULL << 30U, 0, 1ULL << 30U, false});
      nodes.push_back(std::move(ep));
    }
    if (count == 2) {
      ManagedNodeEndpoint w{"witness", 99, filled_bytes<16>(0x1F), filled_bytes<16>(0x5F),
                            filled_bytes<32>(0x8F), ver, understood_format_features(ver),
                            false, true, true, false, true, true};
      rpc.set_peer(w.peer_uuid, true, true);
      nodes.push_back(std::move(w));
    }
    return nodes;
  }

  static std::vector<LayoutState> make_layouts(std::size_t storage_nodes) {
    std::vector<LayoutState> layouts{{"rep2", 1, 1, {"node-1", "node-2"}}};
    if (storage_nodes >= 3) layouts.push_back({"raid5-2+1", 2, 1, {"node-1", "node-2", "node-3"}});
    if (storage_nodes == 4) {
      layouts.push_back({"raid5-3+1", 3, 1, {"node-1", "node-2", "node-3", "node-4"}});
    }
    return layouts;
  }

  static SafetyEvidence clean_probes() {
    return {false, true, true, true, true, false, false, false, false};
  }

  PltClusterPortDependencies port_deps() {
    return {&rpc, &raft, &verifier, &placement, &metrics, scope, client_uuid, 1};
  }
};

std::string pick_follower_canary(const PltClusterPort& port) {
  const auto leader = port.active_leader();
  return (leader.has_value() && *leader == "node-2") ? "node-1" : "node-2";
}

void drive_to_completion(RollingUpgradeCoordinator& coord) {
  for (std::size_t step = 0; step != 128; ++step) {
    auto r = coord.advance();
    REQUIRE(r);
    if (r.value().phase == Phase::complete || r.value().phase == Phase::rolled_back) return;
  }
  REQUIRE(false);
}

void test_ed25519_package_manifest_security() {
  PackageTrustVerifier verifier;
  const auto valid_signer = ReleaseKeyFixture::make(0x11, 3, ports::KeyRole::developer_ci);
  const auto wrong_role = ReleaseKeyFixture::make(0x22, 3, ports::KeyRole::node_receipt);
  REQUIRE(!verifier.register_release_signer(wrong_role.desc));
  REQUIRE(verifier.register_release_signer(valid_signer.desc));

  auto bundle = make_signed_bundle(valid_signer, "harnessfs-2.0.deb", kCurrentMinor,
                                   kCommunityV2Version, kCommunityV2FeatureMask);
  REQUIRE(verifier.verify_bundle(bundle.encoded_manifest, bundle.payload_bytes, kCurrentMinor,
                                 kCommunityV2Version));

  auto bad_payload = bundle.payload_bytes;
  bad_payload[7] ^= 0xFFU;
  REQUIRE(!verifier.verify_bundle(bundle.encoded_manifest, bad_payload));

  auto decoded = decode_package_manifest(bundle.encoded_manifest);
  REQUIRE(decoded);
  auto forged = decoded.value();
  forged.ed25519_signature[0] ^= 0x01U;
  auto forged_enc = encode_package_manifest(forged);
  REQUIRE(forged_enc && !verifier.verify_bundle(forged_enc.value(), bundle.payload_bytes));

  REQUIRE(!is_safe_package_identity("../escape.deb"));
  REQUIRE(!is_safe_package_identity("/etc/passwd"));
  REQUIRE(!is_safe_package_identity("--option-inject"));
  auto retired_m = decoded.value();
  retired_m.source_version = kCommunityV2Version;
  retired_m.target_version = kWave6V22Version;
  retired_m.advertised_format_features = kCommunityV2FeatureMask | kRetiredV21FeatureBits;
  REQUIRE(!sign_package_manifest(retired_m, valid_signer.kp.seed.view()));

  REQUIRE(verifier.revoke_release_signer(valid_signer.desc.key_id, 4));
  REQUIRE(!verifier.verify_bundle(bundle.encoded_manifest, bundle.payload_bytes));
}

void test_preflight_quorum_mtls_disk_and_write_continuity() {
  {
    SimClusterHarness h;
    auto nodes = h.make_nodes(2, kPreviousMinor);
    PltClusterPort port(h.port_deps());
    port.configure_topology(10, nodes, SimClusterHarness::make_layouts(2), 0,
                            SimClusterHarness::clean_probes(), 0);
    REQUIRE(port.stage_signed_bundle(make_signed_bundle(
        h.signer, "hfs-1.1.deb", kPreviousMinor, kCurrentMinor, kCurrentFormatFeature)));
    RaftUpgradeRecordStore store(&h.raft, {h.scope, h.client_uuid, 1});
    RollingUpgradeCoordinator coord(store, port, h.raft, h.scope, h.client_uuid);

    auto rejected = coord.plan_rolling_upgrade(kCurrentMinor, "hfs-1.1.deb", "node-2");
    REQUIRE(!rejected && rejected.error().code == Errc::preflight_rejected);

    port.set_write_continuity_policy({
        WriteContinuityMode::operator_acknowledged_ro_window,
        false,
        make_ro_drain_window_ack_token(10, "node-2"),
    });
    REQUIRE(coord.plan_rolling_upgrade(kCurrentMinor, "hfs-1.1.deb", "node-2"));
  }
  {
    SimClusterHarness h;
    auto nodes = h.make_nodes(3, kCurrentMinor);
    PltClusterPort port(h.port_deps());
    port.configure_topology(11, nodes, SimClusterHarness::make_layouts(3), kCurrentFormatFeature,
                            SimClusterHarness::clean_probes(), 0);
    REQUIRE(port.stage_signed_bundle(make_signed_bundle(
        h.signer, "hfs-2.0.deb", kCurrentMinor, kCommunityV2Version, kCommunityV2FeatureMask,
        512ULL << 20U)));
    RaftUpgradeRecordStore store(&h.raft, {h.scope, h.client_uuid, 1});
    RollingUpgradeCoordinator coord(store, port, h.raft, h.scope, h.client_uuid);

    h.metrics.set_device_quota(nodes[2].device_uuid,
                               {10ULL << 30U, 9ULL << 30U, 0, 900ULL << 20U, false});
    auto low_disk = coord.plan_rolling_upgrade(kCommunityV2Version, "hfs-2.0.deb", "node-2");
    REQUIRE(!low_disk && low_disk.error().code == Errc::preflight_rejected);

    h.metrics.set_device_quota(nodes[2].device_uuid,
                               {10ULL << 30U, 2ULL << 30U, 0, 1ULL << 30U, false});
    h.rpc.set_peer(nodes[1].peer_uuid, true, false);
    auto bad_mtls = coord.plan_rolling_upgrade(kCommunityV2Version, "hfs-2.0.deb", "node-2");
    REQUIRE(!bad_mtls && bad_mtls.error().code == Errc::preflight_rejected);
  }
}

void test_leader_last_drain_and_step_down_orchestration() {
  SimClusterHarness h;
  auto nodes = h.make_nodes(4, kCurrentMinor);
  PltClusterPort port(h.port_deps());
  port.configure_topology(21, nodes, SimClusterHarness::make_layouts(4), kCurrentFormatFeature,
                          SimClusterHarness::clean_probes(), 0);
  port.set_active_leader("node-1");
  REQUIRE(port.stage_signed_bundle(make_signed_bundle(
      h.signer, "hfs-2.0.deb", kCurrentMinor, kCommunityV2Version, kCommunityV2FeatureMask)));

  RaftUpgradeRecordStore store(&h.raft, {h.scope, h.client_uuid, 1});
  RollingUpgradeCoordinator coord(store, port, h.raft, h.scope, h.client_uuid);

  auto leader_canary = coord.plan_rolling_upgrade(kCommunityV2Version, "hfs-2.0.deb", "node-1");
  REQUIRE(!leader_canary && leader_canary.error().code == Errc::preflight_rejected);

  auto plan = coord.plan_rolling_upgrade(kCommunityV2Version, "hfs-2.0.deb", "node-3");
  REQUIRE(plan);
  const std::vector<std::string> expected_order{"node-3", "node-2", "node-4", "node-1"};
  REQUIRE(plan.value().node_order == expected_order);

  REQUIRE(coord.start(plan.value(), plan.value().id));
  drive_to_completion(coord);

  REQUIRE(port.leader_stepdowns_performed() == 1);
  REQUIRE(h.rpc.count_message(kRpcUpgradeTransferLeader) == 1);
  REQUIRE(h.rpc.count_message(kRpcUpgradeDrainQueues) == 4);
  REQUIRE(port.active_leader().has_value() && *port.active_leader() != "node-1");
}

void test_mixed_version_admission_and_monotonic_w6_barrier() {
  REQUIRE(check_node_record_admission(kCommunityV2Version, kCommunityV2FeatureMask,
                                      kCommunityV2FeatureMask,
                                      kCommunityV2FeatureMask | format::kProductRaidFeature)
              .code == format::FormatErrc::unsupported_feature);
  REQUIRE(check_node_record_admission(kWave6V22Version, kWave6V22FullMask, kCommunityV2FeatureMask,
                                      kCommunityV2FeatureMask | format::kProductRaidFeature)
              .code == format::FormatErrc::unsupported_feature);
  REQUIRE(check_snapshot_install_admission(kCommunityV2FeatureMask,
                                           kCommunityV2FeatureMask | format::kRepositoryDagFeature)
              .code == format::FormatErrc::unsupported_feature);

  std::vector<VoterCapabilityAdvertisement> mixed_voters{
      {"node-1", 1, kWave6V22Version, kWave6V22FullMask, true, true, true},
      {"node-2", 2, kWave6V22Version, kWave6V22FullMask, true, true, true},
      {"node-3", 3, kCommunityV2Version, kCommunityV2FeatureMask, true, true, true},
      {"node-4", 4, kWave6V22Version, kWave6V22FullMask, false, true, false},
  };
  FeatureActivationBarrier barrier({FeatureActivationPhase::idle, kCommunityV2FeatureMask,
                                    kCommunityV2FeatureMask, 1, 0, {}});
  REQUIRE(!barrier.prepare_activation(format::kProductRaidFeature, mixed_voters, 2));

  mixed_voters[2].software_version = kWave6V22Version;
  mixed_voters[2].supported_mask = kWave6V22FullMask;
  REQUIRE(!barrier.prepare_activation(kRetiredV21FeatureBits, mixed_voters, 0));

  auto prep = barrier.prepare_activation(
      format::kProductRaidFeature | format::kOnlineGeometryTransitionFeature, mixed_voters, 3);
  REQUIRE(prep && prep.value().phase == FeatureActivationPhase::activation_preparing);
  REQUIRE(prep.value().activation_epoch == 2);
  REQUIRE(prep.value().fenced_offline_targets == std::vector<std::string>{"node-4"});

  SimRaftLog raft;
  ports::AuthorityScope scope{
      filled_bytes<16>(0xA1), filled_bytes<16>(0xB1), filled_bytes<32>(0xC1), 1};
  REQUIRE(!barrier.commit_activation(raft, scope, filled_bytes<16>(0xD1), 1, 1));
  REQUIRE(barrier.state().phase == FeatureActivationPhase::draining_pending_v20_erases);

  REQUIRE(barrier.update_pending_v20_erases(0));
  auto committed = barrier.commit_activation(raft, scope, filled_bytes<16>(0xD1), 1, 2);
  REQUIRE(committed && committed.value().phase == FeatureActivationPhase::activation_committed);
  REQUIRE(committed.value().committed_mask == 0x060FULL);
  REQUIRE(raft.count_opcode(kHfscWave6FeatureActivationCasOpcode) == 1);

  const auto cas = decode_feature_activation_cas(raft.last_body());
  REQUIRE(cas && cas.value().expected_committed_mask == 0x0FULL &&
          cas.value().new_committed_mask == 0x060FULL &&
          cas.value().fenced_offline_targets == std::vector<std::string>{"node-4"});

  REQUIRE(check_gc_proof_version_law(0x0FULL, {2, 0}).code == format::FormatErrc::none);
  REQUIRE(check_gc_proof_version_law(0x060FULL, {2, 0}).code ==
          format::FormatErrc::unsupported_version);
  REQUIRE(check_gc_proof_version_law(0x060FULL, {2, 1}).code == format::FormatErrc::none);
}

void test_sequential_three_hop_upgrade_archival_and_wal_recovery() {
  const auto tmp_dir =
      std::filesystem::temp_directory_path() /
      ("hfs_ha007_seq_" + std::to_string(std::hash<std::thread::id>{}(std::this_thread::get_id())));
  std::filesystem::remove_all(tmp_dir);

  SimClusterHarness h;
  auto nodes = h.make_nodes(3, kPreviousMinor);
  PltClusterPort port(h.port_deps());
  port.configure_topology(30, nodes, SimClusterHarness::make_layouts(3), 0,
                          SimClusterHarness::clean_probes(), 0);

  auto store_res = RaftUpgradeRecordStore::open(
      tmp_dir, &h.raft, {h.scope, h.client_uuid, 1, platform::wal::SyncMode::standard});
  REQUIRE(store_res);
  RollingUpgradeCoordinator coord(*store_res.value(), port, h.raft, h.scope, h.client_uuid);

  struct Hop {
    Version src;
    Version dst;
    std::string pkg;
    std::uint64_t delta_features;
  };
  const std::vector<Hop> hops{
      {kPreviousMinor, kCurrentMinor, "hfs-1.1.deb", kCurrentFormatFeature},
      {kCurrentMinor, kCommunityV2Version, "hfs-2.0.deb", kCommunityV2FeatureMask},
      {kCommunityV2Version, kWave6V22Version, "hfs-2.2.deb", kWave6V22FullMask},
  };

  for (const auto& hop : hops) {
    REQUIRE(port.stage_signed_bundle(
        make_signed_bundle(h.signer, hop.pkg, hop.src, hop.dst, hop.delta_features)));
    const auto canary = pick_follower_canary(port);
    auto plan = coord.plan_rolling_upgrade(hop.dst, hop.pkg, canary);
    REQUIRE(plan);
    REQUIRE(coord.start(plan.value(), plan.value().id));
    drive_to_completion(coord);
    auto committed = coord.commit_monotonic_features(hop.delta_features, plan.value().id);
    REQUIRE(committed && !committed.value().rollback_window_open);
  }

  const auto arch_cnt = coord.archive_completed_upgrade();
  REQUIRE(arch_cnt && arch_cnt.value() == 3);
  store_res.value().reset();

  auto reopened = RaftUpgradeRecordStore::open(
      tmp_dir, &h.raft, {h.scope, h.client_uuid, 1, platform::wal::SyncMode::standard});
  REQUIRE(reopened);
  const auto active = reopened.value()->load();
  REQUIRE(active && !active.value().has_value());
  REQUIRE(reopened.value()->archived_records().size() == 3);
  REQUIRE(reopened.value()->feature_state().committed_mask == kWave6V22FullMask);
  REQUIRE(reopened.value()->feature_state().phase == FeatureActivationPhase::activation_committed);
  std::filesystem::remove_all(tmp_dir);
}

void test_pre_commit_crash_rollback_and_post_commit_downgrade_block() {
  SimClusterHarness h;
  auto nodes = h.make_nodes(3, kCommunityV2Version);
  PltClusterPort port(h.port_deps());
  port.configure_topology(40, nodes, SimClusterHarness::make_layouts(3), kCommunityV2FeatureMask,
                          SimClusterHarness::clean_probes(), 0);
  port.set_active_leader("node-1");
  REQUIRE(port.stage_signed_bundle(make_signed_bundle(
      h.signer, "hfs-2.2.deb", kCommunityV2Version, kWave6V22Version, kWave6V22FullMask)));

  RaftUpgradeRecordStore store(&h.raft, {h.scope, h.client_uuid, 1});
  RollingUpgradeCoordinator coord(store, port, h.raft, h.scope, h.client_uuid);
  auto plan = coord.plan_rolling_upgrade(kWave6V22Version, "hfs-2.2.deb", pick_follower_canary(port));
  REQUIRE(plan);
  REQUIRE(coord.start(plan.value(), plan.value().id));
  drive_to_completion(coord);

  auto prep = coord.prepare_feature_activation(format::kRepositoryDagFeature, 5);
  REQUIRE(prep && prep.value().phase == FeatureActivationPhase::activation_preparing);
  auto rb = coord.begin_rollback();
  REQUIRE(rb && rb.value().phase == Phase::rolling_back);
  drive_to_completion(coord);
  REQUIRE(coord.current().value()->phase == Phase::rolled_back);
  REQUIRE(coord.feature_state().committed_mask == kCommunityV2FeatureMask);
  const auto inspected_after_rb = port.inspect();
  REQUIRE(inspected_after_rb);
  for (const auto& n : inspected_after_rb.value().nodes) {
    REQUIRE(n.version == kCommunityV2Version && n.online && n.data_clean);
  }

  const auto canary2 = pick_follower_canary(port);
  auto plan2 = coord.plan_rolling_upgrade(kWave6V22Version, "hfs-2.2.deb", canary2);
  REQUIRE(plan2);
  REQUIRE(coord.start(plan2.value(), plan2.value().id));
  drive_to_completion(coord);

  auto faulted = coord.commit_monotonic_features(
      format::kRepositoryDagFeature, plan2.value().id,
      [](CutPoint cut, const UpgradeRecord&) { return cut == CutPoint::format_gate_committed; });
  REQUIRE(!faulted && faulted.error().code == Errc::injected_fault);

  RollingUpgradeCoordinator restarted(store, port, h.raft, h.scope, h.client_uuid);
  auto recovered = restarted.commit_monotonic_features(format::kRepositoryDagFeature, plan2.value().id);
  REQUIRE(recovered && !recovered.value().rollback_window_open);

  REQUIRE(!restarted.begin_rollback());
  REQUIRE(restarted.begin_rollback().error().code == Errc::rollback_blocked);
  REQUIRE(restarted.abort_uncommitted_features().error().code == Errc::rollback_blocked);
  const auto downgrade =
      restarted.plan_rolling_upgrade(kCommunityV2Version, "hfs-2.0.deb", pick_follower_canary(port));
  REQUIRE(!downgrade && downgrade.error().code == Errc::rollback_blocked);
}

void test_multithreaded_zero_write_outage_simulation() {
  SimClusterHarness h;
  auto nodes = h.make_nodes(4, kCurrentMinor);
  PltClusterPort port(h.port_deps());
  port.configure_topology(50, nodes, SimClusterHarness::make_layouts(4), kCurrentFormatFeature,
                          SimClusterHarness::clean_probes(), 0);
  port.set_active_leader("node-1");
  REQUIRE(port.stage_signed_bundle(make_signed_bundle(
      h.signer, "hfs-2.0.deb", kCurrentMinor, kCommunityV2Version, kCommunityV2FeatureMask)));

  RaftUpgradeRecordStore store(&h.raft, {h.scope, h.client_uuid, 1});
  RollingUpgradeCoordinator coord(store, port, h.raft, h.scope, h.client_uuid);
  auto plan = coord.plan_rolling_upgrade(kCommunityV2Version, "hfs-2.0.deb", "node-2");
  REQUIRE(plan && coord.start(plan.value(), plan.value().id));

  std::atomic<bool> stop_io{false};
  std::atomic<std::uint64_t> ok_ops{0};
  std::atomic<std::uint64_t> io_outages{0};

  std::vector<std::thread> workers;
  for (unsigned t = 0; t != 4; ++t) {
    workers.emplace_back([&, t]() {
      std::uint64_t seq = 1;
      while (!stop_io.load(std::memory_order_acquire)) {
        const auto view = port.inspect();
        if (!view) {
          io_outages.fetch_add(1, std::memory_order_relaxed);
          continue;
        }
        const auto avail = assess_availability(view.value());
        if (!avail.reads_available || !avail.metadata_quorum || avail.reachable_storage < 2U) {
          io_outages.fetch_add(1, std::memory_order_relaxed);
          continue;
        }
        const auto prop = h.raft.propose({
            h.scope,
            filled_bytes<16>(static_cast<format::Byte>(0xE0 + t)),
            1,
            seq++,
            static_cast<std::uint16_t>(format::RaftCommandKindV2::publish_manifest),
            kCurrentFormatFeature,
            {0x01, 0x02},
        });
        if (!prop) {
          io_outages.fetch_add(1, std::memory_order_relaxed);
          continue;
        }
        ok_ops.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }

  drive_to_completion(coord);
  auto committed = coord.commit_monotonic_features(kCommunityV2FeatureMask, plan.value().id);
  REQUIRE(committed && !committed.value().rollback_window_open);

  stop_io.store(true, std::memory_order_release);
  for (auto& w : workers) w.join();
  REQUIRE(io_outages.load() == 0 && ok_ops.load() > 0);
}

}  // namespace

int main() {
  try {
    test_ed25519_package_manifest_security();
    test_preflight_quorum_mtls_disk_and_write_continuity();
    test_leader_last_drain_and_step_down_orchestration();
    test_mixed_version_admission_and_monotonic_w6_barrier();
    test_sequential_three_hop_upgrade_archival_and_wal_recovery();
    test_pre_commit_crash_rollback_and_post_commit_downgrade_block();
    test_multithreaded_zero_write_outage_simulation();
  } catch (const std::exception& ex) {
    std::cerr << "HA-007 simulation failure: " << ex.what() << '\n';
    return 1;
  }
  std::cout << "HA-007 rolling_upgrade_v2_simulation: ALL 7 SUITES PASSED\n";
  return 0;
}
