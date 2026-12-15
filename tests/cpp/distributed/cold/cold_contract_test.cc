#include <harnessfs/distributed/cold/cold.hpp>
#include <harnessfs/distributed/hot/hot.hpp>
#include <harnessfs/codec/erasure_codec_port.hpp>
#include "../test_helpers.hpp"
#include <thread>
#include <vector>

namespace {
namespace cold = harnessfs::distributed::cold;
namespace hot = harnessfs::distributed::hot;
namespace format = harnessfs::format;
namespace ports = harnessfs::platform::ports;
namespace crypto = harnessfs::platform::crypto;
using namespace hfs_dist_test;

cold::DurableReceiptV2 receipt_for(const cold::PlacementMap& map, const cold::PreparedRecord& prep, std::size_t shard, const crypto::Ed25519KeyPair& kp) {
  cold::DurableReceiptV2 r{{2, 0}, map.cluster_uuid, prep.key.object_id, prep.key.data_generation, prep.key.extent_index, prep.layout.layout_epoch,
      prep.shards[shard].target.storage_node_uuid, prep.shards[shard].target.device_uuid, static_cast<std::uint8_t>(shard),
      prep.layout.geometry.k, prep.layout.geometry.m, static_cast<std::uint32_t>(prep.shards[shard].payload.size()), prep.shards[shard].payload_blake3, 100 + shard, 1, {}};
  return format::sign_receipt_v2(std::move(r), kp.seed.view()).value();
}

void default_raid5_placement_sig_and_features_enforced() {
  const auto map_kp = make_kp(0x11), rcpt_kp = make_kp(0x22);
  harnessfs::codec::IsaLErasureCodec codec; harnessfs::placement::PlacementResolver resolver;
  harnessfs::capability::authorization::CapabilityAuthService auth;
  CHECK(auth.register_key_role({crypto::blake3_256(rcpt_kp.public_key), ports::KeyRole::node_receipt, 1, rcpt_kp.public_key, {uuid(1), {}, {}, 0}}).ok());
  CHECK(cold::community_geometry(cold::Policy::unspecified, 4).value() == cold::kCold3Plus1);
  CHECK(cold::community_geometry(cold::Policy::raid5, 3).value() == cold::kCold2Plus1);
  CHECK(cold::community_geometry(cold::Policy::raid6, 4).value() == cold::kCold2Plus2);
  CHECK(cold::community_geometry(cold::Policy::raid5, 2).error().code == cold::ColdErrc::cold_geometry_unavailable);
  cold::ColdConfig cfg; cfg.placement = signed_map(4, map_kp); cfg.ports.codec = &codec; cfg.ports.placement = &resolver;
  cfg.ports.auth = &auth; cfg.placement_signer_public_key = map_kp.public_key;
  auto store = cold::ColdRecordStore::create(cfg); CHECK(store && store.value().geometry() == cold::kCold3Plus1);
  auto tampered = cfg; tampered.placement.signature[0] ^= 0xffU;
  CHECK(cold::ColdRecordStore::create(tampered).error().code == cold::ColdErrc::unauthenticated_placement);
  auto retired = cfg; retired.placement = signed_map(4, map_kp, 7, format::kCommunityV2FullMask | 0x0040ULL);
  CHECK(cold::ColdRecordStore::create(retired).error().code == cold::ColdErrc::unsupported_feature);
}

void auth_receipt_v2_disk_targets_transition_and_1gib_extent() {
  TempDir tmp("hfs-cold"); const auto map_kp = make_kp(0x11), rcpt_kp = make_kp(0x22), wrong_kp = make_kp(0x33);
  harnessfs::codec::IsaLErasureCodec codec; harnessfs::placement::PlacementResolver resolver;
  harnessfs::capability::authorization::CapabilityAuthService auth;
  ports::ScopedKeyDescriptor rcpt_desc{crypto::blake3_256(rcpt_kp.public_key), ports::KeyRole::node_receipt, 1, rcpt_kp.public_key, {uuid(1), {}, {}, 0}};
  CHECK(auth.configure_local_receipt_signer(rcpt_desc, crypto::FixedSecret<32>::from_array(rcpt_kp.seed.view())).ok());
  CHECK(auth.register_key_role({crypto::blake3_256(wrong_kp.public_key), ports::KeyRole::capability_issuer, 1, wrong_kp.public_key, {uuid(1), {}, {}, 0}}).ok());

  std::vector<std::unique_ptr<harnessfs::store::target::LocalStorageTarget>> targets;
  std::map<cold::ShardTarget, ports::StorageTargetPort*> tgt_map;
  auto m4 = signed_map(4, map_kp, 10);
  for (std::size_t i = 0; i != 4; ++i) {
    targets.push_back(open_target(tmp.p, i, rcpt_kp, &auth));
    tgt_map.emplace(cold::ShardTarget{m4.entries[i].node_uuid, m4.entries[i].device_uuid}, targets.back().get());
  }
  TestManifest manifest; cold::ColdConfig cfg;
  cfg.placement = m4; cfg.ports.codec = &codec; cfg.ports.placement = &resolver; cfg.ports.auth = &auth;
  cfg.ports.manifest = &manifest; cfg.require_manifest_reference = true; cfg.placement_signer_public_key = map_kp.public_key;
  cfg.ports.target_resolver = [&](const cold::ShardTarget& t) { auto it = tgt_map.find(t); return it == tgt_map.end() ? nullptr : it->second; };
  auto store = cold::ColdRecordStore::create(cfg).value(); CHECK(store.geometry() == cold::kCold3Plus1);

  const cold::RecordKey rec_a{digest(0x41), 1, 0};
  auto st_a = store.stage({rec_a, 3, bytes("alpha-3plus1-payload")}).value();
  format::DurableReceipt v1{{1, 0}, m4.cluster_uuid, rec_a.object_id, 1, 0, m4.placement_epoch, st_a.shards[0].target.storage_node_uuid,
      st_a.shards[0].target.device_uuid, 0, 3, 1, static_cast<std::uint32_t>(st_a.shards[0].payload.size()), st_a.shards[0].payload_blake3, 1};
  CHECK(store.record_receipt(st_a.stage, format::encode_receipt(v1).value()).error().code == cold::ColdErrc::invalid_receipt);
  CHECK(store.record_receipt(st_a.stage, receipt_for(m4, st_a, 0, wrong_kp)).error().code == cold::ColdErrc::invalid_receipt);
  CHECK(store.seal_with_targets(st_a.stage));
  CHECK(store.publish(st_a.stage, m4.placement_epoch).error().code == cold::ColdErrc::unreferenced_object);
  manifest.referenced = true; CHECK(store.publish(st_a.stage, m4.placement_epoch) && store.read(rec_a).value() == bytes("alpha-3plus1-payload"));

  auto m3 = signed_map(3, map_kp, 11); CHECK(store.install_placement(m3) && store.geometry() == cold::kCold2Plus1);
  const std::array<std::uint8_t, 1> drop_one{1};
  CHECK(store.read(rec_a, drop_one).value() == bytes("alpha-3plus1-payload"));

  const cold::RecordKey rec_1gib{digest(0x42), 1, 256};
  auto st_b = store.stage({rec_1gib, 5, bytes("extent-at-1gib")}).value();
  CHECK(st_b.shards.size() == 3 && store.seal_with_targets(st_b.stage) && store.publish(st_b.stage, m3.placement_epoch));
  CHECK(store.read(rec_1gib).value() == bytes("extent-at-1gib"));

  auto m4_back = signed_map(4, map_kp, 12);
  CHECK(store.install_placement(m4_back) && store.geometry() == cold::kCold3Plus1 && store.read(rec_1gib).value() == bytes("extent-at-1gib"));

  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) threads.emplace_back([&, t]() {
    for (int k = 0; k < 3; ++k) {
      const cold::RecordKey rk{digest(static_cast<std::uint8_t>(0xa0 + t)), static_cast<std::uint64_t>(k + 1), 0};
      auto st = store.stage({rk, static_cast<std::uint32_t>(t + k), bytes("tsan-cold")});
      CHECK(st && store.seal_with_targets(st.value().stage) && store.publish(st.value().stage, m4_back.placement_epoch) && store.read(rk).value() == bytes("tsan-cold"));
    }
  });
  for (auto& th : threads) th.join();

  cold::ColdConfig r6_cfg = cfg; r6_cfg.policy = cold::Policy::raid6; r6_cfg.ports.target_resolver = {};
  CHECK(cold::ColdRecordStore::create(r6_cfg).value().install_placement(m3).error.code == cold::ColdErrc::cold_geometry_unavailable);

  // Shared LocalStorageTarget concurrency across HotRecordStore + ColdRecordStore (TSan)
  hot::HotConfig hcfg; hcfg.placement = m4_back; hcfg.ports.placement = &resolver; hcfg.ports.auth = &auth; hcfg.placement_signer_public_key = map_kp.public_key;
  hcfg.ports.target_resolver = [&](const hot::ReplicaTarget& t) { auto it = tgt_map.find({t.storage_node_uuid, t.device_uuid}); return it == tgt_map.end() ? nullptr : it->second; };
  auto hstore = hot::HotRecordStore::create(hcfg).value();
  std::vector<std::thread> shared_th;
  for (int t = 0; t < 2; ++t) {
    shared_th.emplace_back([&, t]() {
      for (int k = 0; k < 3; ++k) {
        const cold::RecordKey rk{digest(static_cast<std::uint8_t>(0xc0 + t)), static_cast<std::uint64_t>(k + 1), 0};
        auto st = store.stage({rk, static_cast<std::uint32_t>(t + k), bytes("shared-cold")});
        CHECK(st && store.seal_with_targets(st.value().stage) && store.publish(st.value().stage, m4_back.placement_epoch) && store.read(rk).value() == bytes("shared-cold"));
      }
    });
    shared_th.emplace_back([&, t]() {
      for (int k = 0; k < 3; ++k) {
        const hot::RecordKey rk{digest(static_cast<std::uint8_t>(0xd0 + t)), static_cast<std::uint64_t>(k + 1), 0};
        auto st = hstore.stage({rk, static_cast<std::uint32_t>(t + k), bytes("shared-hot")});
        CHECK(st && hstore.seal_with_targets(st.value().stage) && hstore.publish(st.value().stage, m4_back.placement_epoch) && hstore.read(rk).value() == bytes("shared-hot"));
      }
    });
  }
  for (auto& th : shared_th) th.join();

  corrupt_segs(tmp.p, 4);
  const std::array<std::uint8_t, 1> unavail3{3};
  CHECK(store.read(rec_a, unavail3).error().code == cold::ColdErrc::checksum_mismatch &&
        store.read(rec_a).error().code == cold::ColdErrc::checksum_mismatch);
}

void repair_reserve_atomic_hold_commit_and_rollback() {
  const auto map_kp = make_kp(0x11), rcpt_kp = make_kp(0x22);
  harnessfs::codec::IsaLErasureCodec codec; harnessfs::capability::authorization::CapabilityAuthService auth;
  CHECK(auth.register_key_role({crypto::blake3_256(rcpt_kp.public_key), ports::KeyRole::node_receipt, 1, rcpt_kp.public_key, {uuid(1), {}, {}, 0}}).ok());
  TestQuotaPort quota; quota.total = 250; quota.reserve = 200;
  harnessfs::metrics::MetricsAndBudgetAdapter metrics({}, 64ULL * 1024ULL * 1024ULL, {}, &quota);
  auto m3 = signed_map(3, map_kp, 20); cold::ColdConfig cfg;
  cfg.placement = m3; cfg.ports.codec = &codec; cfg.ports.auth = &auth; cfg.ports.metrics_budget = &metrics; cfg.placement_signer_public_key = map_kp.public_key;
  auto store = cold::ColdRecordStore::create(cfg).value();
  quota.committed[m3.entries[1].device_uuid] = 40;
  CHECK(store.stage({{digest(0x51), 1, 0}, 0, std::vector<cold::Byte>(40, 0x11)}).error().code == cold::ColdErrc::repair_reserve_protected && quota.holds.empty());
  auto repair_stage = store.stage({{digest(0x52), 1, 0}, 0, std::vector<cold::Byte>(40, 0x22), ports::QuotaChargeClass::urgent_repair});
  CHECK(repair_stage && quota.holds.size() == 3 && store.discard(repair_stage.value().stage) && quota.holds.empty());
  quota.committed.clear();
  auto part_stage = store.stage({{digest(0x54), 1, 0}, 0, bytes("partial-commit")}).value();
  for (std::size_t s = 0; s != 3; ++s) CHECK(store.record_receipt(part_stage.stage, receipt_for(m3, part_stage, s, rcpt_kp)));
  quota.fail_commit_after = 1;
  CHECK(!store.publish(part_stage.stage, m3.placement_epoch) && quota.holds.empty() && quota.committed[m3.entries[0].device_uuid] == 0);
  quota.fail_commit_after = -1;
  CHECK(store.publish(part_stage.stage, m3.placement_epoch) && quota.holds.empty() && quota.committed[m3.entries[0].device_uuid] > 0);
  const auto comm_after = quota.committed[m3.entries[0].device_uuid];

  TempDir tmp("hfs-cold-q"); harnessfs::placement::PlacementResolver resolver;
  ports::ScopedKeyDescriptor rdesc{crypto::blake3_256(rcpt_kp.public_key), ports::KeyRole::node_receipt, 1, rcpt_kp.public_key, {uuid(1), {}, {}, 0}};
  CHECK(auth.configure_local_receipt_signer(rdesc, crypto::FixedSecret<32>::from_array(rcpt_kp.seed.view())).ok());
  std::vector<std::unique_ptr<harnessfs::store::target::LocalStorageTarget>> tgts; std::map<cold::ShardTarget, ports::StorageTargetPort*> tmap;
  for (std::size_t i = 0; i != 3; ++i) { tgts.push_back(open_target(tmp.p, i, rcpt_kp, &auth)); tmap.emplace(cold::ShardTarget{m3.entries[i].node_uuid, m3.entries[i].device_uuid}, tgts.back().get()); }
  FaultPublishTarget fault_t1(tgts[1].get()); tmap[{m3.entries[1].node_uuid, m3.entries[1].device_uuid}] = &fault_t1;
  cfg.ports.placement = &resolver; cfg.ports.target_resolver = [&](const cold::ShardTarget& t) { auto it = tmap.find(t); return it == tmap.end() ? nullptr : it->second; };
  auto tstore = cold::ColdRecordStore::create(cfg).value();
  const cold::RecordKey rkey{digest(0x55), 1, 0}; auto s1 = tstore.stage({rkey, 0, bytes("retry-quota")}).value();
  CHECK(tstore.seal_with_targets(s1.stage)); quota.fail_commit_after = 1;
  CHECK(!tstore.publish(s1.stage, m3.placement_epoch) && quota.committed[m3.entries[0].device_uuid] == comm_after && !tgts[0]->lookup_locator({rkey.object_id, rkey.data_generation, rkey.extent_index, 0}).has_value());
  quota.fail_commit_after = -1;
  CHECK(tstore.publish(s1.stage, m3.placement_epoch) && quota.committed[m3.entries[0].device_uuid] == comm_after + s1.shards[0].payload.size());
  const auto comm_r = quota.committed[m3.entries[0].device_uuid]; const std::size_t segs_before = tgts[0]->store().size();
  auto s2 = tstore.stage({{digest(0x56), 1, 0}, 0, bytes("discard-sealed")}).value();
  CHECK(tstore.seal_with_targets(s2.stage) && tgts[0]->store().size() == segs_before + 1);
  CHECK(tstore.discard(s2.stage) && tgts[0]->store().size() == segs_before && quota.holds.empty());
  auto s3 = tstore.stage({{digest(0x57), 1, 0}, 0, bytes("partial-loc")}).value();
  CHECK(tstore.seal_with_targets(s3.stage)); fault_t1.fail_publish = true;
  CHECK(!tstore.publish(s3.stage, m3.placement_epoch) && quota.committed[m3.entries[0].device_uuid] == comm_r && !tstore.published(s3.key).has_value());
  fault_t1.fail_publish = false;
  CHECK(tstore.publish(s3.stage, m3.placement_epoch) && quota.committed[m3.entries[0].device_uuid] == comm_r + s3.shards[0].payload.size());
}
}  // namespace

int main() {
  default_raid5_placement_sig_and_features_enforced();
  auth_receipt_v2_disk_targets_transition_and_1gib_extent();
  repair_reserve_atomic_hold_commit_and_rollback();
  if (failures != 0) { std::cerr << failures << " COLD record contract checks failed\n"; return 1; }
  std::cout << "COLD record contract checks passed\n";
  return 0;
}
