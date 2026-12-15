#include <harnessfs/distributed/hot/hot.hpp>
#include <harnessfs/rpc/service/service.hpp>
#include <harnessfs/rpc/tls/mtls.hpp>
#include <harnessfs/rpc/transport/mtls_transport.hpp>
#include "../../rpc/tls/test_pki.hpp"
#include "../test_helpers.hpp"
#include <limits>
#include <thread>
#include <vector>

namespace {
namespace format = harnessfs::format;
namespace hot = harnessfs::distributed::hot;
namespace ports = harnessfs::platform::ports;
namespace crypto = harnessfs::platform::crypto;
namespace rpc = harnessfs::rpc;
using namespace hfs_dist_test;

void default_rep2_raid6_rep3_and_placement_security() {
  const auto map_kp = make_kp(0x11), rcpt_kp = make_kp(0x22);
  harnessfs::placement::PlacementResolver resolver; harnessfs::capability::authorization::CapabilityAuthService auth;
  ports::ScopedKeyDescriptor desc{crypto::blake3_256(rcpt_kp.public_key), ports::KeyRole::node_receipt, 1, rcpt_kp.public_key, {uuid(1), {}, {}, 0}};
  CHECK(auth.configure_local_receipt_signer(desc, crypto::FixedSecret<32>::from_array(rcpt_kp.seed.view())).ok());
  for (std::size_t nodes = 2; nodes <= 4; ++nodes) {
    hot::HotConfig cfg; cfg.placement = signed_map(nodes, map_kp); cfg.ports.placement = &resolver; cfg.ports.auth = &auth; cfg.placement_signer_public_key = map_kp.public_key;
    auto created = hot::HotRecordStore::create(cfg);
    CHECK(created && created.value().protection() == hot::Protection::rep2 && created.value().required_replicas() == 2);
  }
  hot::HotConfig r6_2; r6_2.policy = hot::Policy::raid6; r6_2.placement = signed_map(2, map_kp); r6_2.placement_signer_public_key = map_kp.public_key;
  CHECK(hot::HotRecordStore::create(r6_2).error().code == hot::HotErrc::policy_unavailable);
  auto bad_feat = r6_2; bad_feat.policy = hot::Policy::raid5; bad_feat.placement = signed_map(3, map_kp, 7, format::kCommunityV2FullMask | 0x0080ULL);
  CHECK(hot::HotRecordStore::create(bad_feat).error().code == hot::HotErrc::unsupported_feature);
}

void multi_replica_failover_disk_targets_mtls_tsan_and_quota() {
  TempDir tmp("hfs-hot"); const auto map_kp = make_kp(0x11), rcpt_kp = make_kp(0x22);
  harnessfs::placement::PlacementResolver resolver; harnessfs::capability::authorization::CapabilityAuthService auth;
  ports::ScopedKeyDescriptor desc{crypto::blake3_256(rcpt_kp.public_key), ports::KeyRole::node_receipt, 1, rcpt_kp.public_key, {uuid(1), {}, {}, 0}};
  CHECK(auth.configure_local_receipt_signer(desc, crypto::FixedSecret<32>::from_array(rcpt_kp.seed.view())).ok());

  auto m3 = signed_map(3, map_kp, 15);
  const auto ca = rpc::tls::test_pki::create_ca("hfs-hot-ca", 1, 1);
  const auto srv_leaf = rpc::tls::test_pki::create_leaf(ca, uuid(1), m3.entries[2].node_uuid, 10, "serverAuth");
  const auto cli_leaf = rpc::tls::test_pki::create_leaf(ca, uuid(1), m3.entries[0].node_uuid, 11, "clientAuth");
  const rpc::tls::AuthenticationPolicy pol{uuid(1), 1, std::nullopt, 7200, 1, ca.fingerprint, {}, {}};
  const rpc::frame::Identifier op_echo{'h', 'f', 's', '-', 's', 't', 'g', 0, 0, 0, 0, 0, 0, 0, 0, 1};
  rpc::service::Dispatcher disp;
  CHECK(disp.register_handler(op_echo, [](const rpc::frame::Frame& f, std::stop_token) { return rpc::service::HandlerResult::success(f.payload); }));
  rpc::service::Server rpc_srv(std::move(disp), rpc::version::kSupported);
  rpc::tls::MtlsServer mtls_srv(rpc_srv, {"127.0.0.1", 0, {ca.cert_pem, srv_leaf.cert_pem, srv_leaf.key_pem, {}, {}}, pol, rpc::tls::PeerPurpose::rpc_client, 5000, {}});
  CHECK(mtls_srv.start());
  struct StopSrv { rpc::tls::MtlsServer& s; ~StopSrv() { s.stop(); } } stop_srv{mtls_srv};
  rpc::transport::MtlsTransportConfig tcfg; tcfg.credentials = {ca.cert_pem, cli_leaf.cert_pem, cli_leaf.key_pem, {}, {}};
  tcfg.policy = pol; tcfg.operation_mapper = [&](std::uint16_t) { return op_echo; };
  rpc::transport::MtlsRpcTransport mtls_rpc(tcfg); mtls_rpc.register_peer(m3.entries[2].node_uuid, "127.0.0.1", mtls_srv.port());
  struct Sink final : public ports::RpcCompletionSink { ports::PortErrc st{ports::PortErrc::unavailable}; void on_rpc_completion(ports::RpcCompletion c) noexcept override { st = c.status; } } init_sink;
  const std::array<ports::Byte, 2> ping{1, 2};
  CHECK(mtls_rpc.submit({{m3.entries[2].node_uuid, m3.entries[0].node_uuid, 9999}, ports::RpcLane::control, 2, 1, std::numeric_limits<std::uint64_t>::max(), ping}, &init_sink).ok());
  CHECK(mtls_rpc.pump(rpc::service::system_now_unix_nanos(), 4) && init_sink.st == ports::PortErrc::none && mtls_rpc.is_peer_connected(m3.entries[2].node_uuid));

  TestQuotaPort quota; quota.total = 500; TestManifest manifest;
  harnessfs::metrics::MetricsAndBudgetAdapter metrics({}, 64ULL * 1024ULL * 1024ULL, {}, &quota);
  std::vector<std::unique_ptr<harnessfs::store::target::LocalStorageTarget>> targets;
  std::map<hot::ReplicaTarget, ports::StorageTargetPort*> tgt_map;
  for (std::size_t i = 0; i != 3; ++i) {
    targets.push_back(open_target(tmp.p, i, rcpt_kp, &auth, i == 1 ? 4 : 64));
    tgt_map.emplace(hot::ReplicaTarget{m3.entries[i].node_uuid, m3.entries[i].device_uuid}, targets.back().get());
  }

  hot::HotConfig cfg; cfg.policy = hot::Policy::raid6; cfg.placement = m3; cfg.local_node_uuid = m3.entries[0].node_uuid;
  cfg.ports.placement = &resolver; cfg.ports.auth = &auth; cfg.ports.metrics_budget = &metrics; cfg.ports.rpc = &mtls_rpc;
  cfg.ports.manifest = &manifest; cfg.require_manifest_reference = true; cfg.placement_signer_public_key = map_kp.public_key;
  cfg.ports.target_resolver = [&](const hot::ReplicaTarget& t) { auto it = tgt_map.find(t); return it == tgt_map.end() ? nullptr : it->second; };

  auto rpc_cfg = cfg; rpc_cfg.policy = hot::Policy::raid5; rpc_cfg.require_manifest_reference = false;
  rpc_cfg.ports.target_resolver = [&](const hot::ReplicaTarget& t) { return t.storage_node_uuid == m3.entries[0].node_uuid ? targets[0].get() : nullptr; };
  auto rpc_store = hot::HotRecordStore::create(rpc_cfg).value();
  const std::array<hot::ReplicaTarget, 2> remote_pair{{{m3.entries[0].node_uuid, m3.entries[0].device_uuid}, {m3.entries[2].node_uuid, m3.entries[2].device_uuid}}};
  CHECK(rpc_store.stage_on({{digest(0x6e), 1, 0}, 0, bytes("mtls-remote-stage")}, remote_pair) && rpc_store.discard(1));

  auto store = hot::HotRecordStore::create(cfg).value();
  const hot::RecordKey rec{digest(0x71), 1, 0};
  auto st = store.stage({rec, 2, bytes("hot-rep3-payload")});
  CHECK(st && st.value().layout.targets.size() == 3 && store.seal_with_targets(st.value().stage));
  const auto prepared_sealed = store.stage_state(st.value().stage).value();
  CHECK(store.publish(st.value().stage, m3.placement_epoch).error().code == hot::HotErrc::unreferenced_object);
  manifest.referenced = true; CHECK(store.publish(st.value().stage, m3.placement_epoch));

  const std::array<std::uint8_t, 2> unavail{0, 1};
  CHECK(store.read(rec, unavail).value() == bytes("hot-rep3-payload"));
  std::vector<std::optional<hot::ReadReplica>> cands(3);
  cands[0] = hot::ReadReplica{prepared_sealed.receipts[0].value(), bytes("CORRUPT-00000000")};
  cands[2] = hot::ReadReplica{prepared_sealed.receipts[2].value(), bytes("hot-rep3-payload")};
  CHECK(store.read_from(rec, cands).value() == bytes("hot-rep3-payload"));
  cands[2]->payload[0] ^= 0xffU; CHECK(store.read_from(rec, cands).error().code == hot::HotErrc::checksum_mismatch);

  const auto fill_bytes = bytes("fill");
  for (std::uint8_t f = 0; f != 4; ++f) {
    format::PersistentHeaderV2 ph{format::kPersistentV2Version, m3.cluster_uuid, digest(0x80 + f), 1, 0, m3.placement_epoch,
        1, 2, 1, format::Codec::rep3, 4, 4, crypto::blake3_256(fill_bytes), format::kCommunityV2FullMask};
    CHECK(targets[1]->stage_shard({m3.cluster_uuid, {digest(0x80 + f), 1, 0, 1}, {m3.entries[1].node_uuid, m3.entries[1].device_uuid}, ph, fill_bytes, m3.placement_epoch}).ok());
  }
  const auto t0_before = targets[0]->staged_count();
  CHECK(store.stage({{digest(0x7f), 1, 0}, 2, bytes("fail-partial")}).error().code == hot::HotErrc::resource_limit && targets[0]->staged_count() == t0_before);
  for (std::uint8_t f = 0; f != 4; ++f) {
    format::PersistentHeaderV2 ph{format::kPersistentV2Version, m3.cluster_uuid, digest(0x80 + f), 1, 0, m3.placement_epoch,
        1, 2, 1, format::Codec::rep3, 4, 4, crypto::blake3_256(fill_bytes), format::kCommunityV2FullMask};
    auto clr = targets[1]->seal_shard({m3.cluster_uuid, {digest(0x80 + f), 1, 0, 1}, {m3.entries[1].node_uuid, m3.entries[1].device_uuid}, ph, fill_bytes, m3.placement_epoch});
    CHECK(clr && targets[1]->forget_segment(clr.value().segment_id).ok());
  }

  auto st_part = store.stage({{digest(0x7d), 1, 0}, 2, bytes("part-commit")});
  CHECK(st_part && store.seal_with_targets(st_part.value().stage));
  if (st_part) {
    quota.fail_commit_after = 1;
    CHECK(!store.publish(st_part.value().stage, m3.placement_epoch) && quota.holds.empty() && quota.committed[m3.entries[0].device_uuid] == 16 &&
          !targets[0]->lookup_locator({st_part.value().key.object_id, 1, 0, 0}).has_value());
    quota.fail_commit_after = -1;
    CHECK(store.publish(st_part.value().stage, m3.placement_epoch) && quota.holds.empty() && quota.committed[m3.entries[0].device_uuid] == 27);
  }
  const std::size_t h_segs = targets[0]->store().size();
  auto st_disc = store.stage({{digest(0x7e), 1, 0}, 2, bytes("disc-sealed")});
  CHECK(st_disc && store.seal_with_targets(st_disc.value().stage) && targets[0]->store().size() == h_segs + 1);
  CHECK(store.discard(st_disc.value().stage) && targets[0]->store().size() == h_segs && quota.holds.empty());
  FaultPublishTarget fault_t1(targets[1].get()); tgt_map[{m3.entries[1].node_uuid, m3.entries[1].device_uuid}] = &fault_t1;
  auto fstore = hot::HotRecordStore::create(cfg).value(); auto st_fl = fstore.stage({{digest(0x7c), 1, 0}, 2, bytes("partial-loc")});
  CHECK(st_fl && fstore.seal_with_targets(st_fl.value().stage)); fault_t1.fail_publish = true;
  CHECK(!fstore.publish(st_fl.value().stage, m3.placement_epoch) && quota.committed[m3.entries[0].device_uuid] == 27 && !fstore.published(st_fl.value().key).has_value());
  fault_t1.fail_publish = false;
  CHECK(fstore.publish(st_fl.value().stage, m3.placement_epoch) && quota.committed[m3.entries[0].device_uuid] == 38);
  tgt_map[{m3.entries[1].node_uuid, m3.entries[1].device_uuid}] = targets[1].get();

  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) threads.emplace_back([&, t]() {
    for (int k = 0; k < 3; ++k) {
      const hot::RecordKey rk{digest(static_cast<std::uint8_t>(0xb0 + t)), static_cast<std::uint64_t>(k + 1), 0};
      auto s = store.stage({rk, static_cast<std::uint32_t>(t + k), bytes("tsan-hot")});
      CHECK(s && store.seal_with_targets(s.value().stage) && store.publish(s.value().stage, m3.placement_epoch) && store.read(rk).value() == bytes("tsan-hot"));
    }
  });
  for (auto& th : threads) th.join();

  corrupt_segs(tmp.p, 3);
  CHECK(store.read(rec).error().code == hot::HotErrc::checksum_mismatch);

  quota.committed[m3.entries[1].device_uuid] = 280;
  CHECK(store.stage({{digest(0x72), 1, 0}, 2, std::vector<hot::Byte>(40, 1)}).error().code == hot::HotErrc::repair_reserve_protected && quota.holds.empty());
}
}  // namespace

int main() {
  default_rep2_raid6_rep3_and_placement_security();
  multi_replica_failover_disk_targets_mtls_tsan_and_quota();
  if (failures != 0) { std::cerr << failures << " HOT record contract checks failed\n"; return 1; }
  std::cout << "HOT record contract checks passed\n";
  return 0;
}
