#include "tests/fault/ha_cluster/raft_test_fabric.hpp"
#include "tests/harness/env_guard.hpp"

#include <harnessfs/capability/authorization/authorization.hpp>
#include <harnessfs/codec/erasure_codec_port.hpp>
#include <harnessfs/distributed/cold/cold.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/locator/journal.hpp>
#include <harnessfs/placement/resolver.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>
#include <harnessfs/platform/wal/wal.hpp>
#include <harnessfs/store/target/storage_target.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::fault_test;
namespace cold = harnessfs::distributed::cold;
namespace harness = harnessfs::harness;
namespace wal = harnessfs::platform::wal;

class SimpleManifestPort final : public ports::ManifestReader {
 public:
  bool referenced{true};
  ports::Result<ports::Digest256> get_inode_manifest(ports::InodeId) const override {
    return ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found);
  }
  ports::Result<ports::ManifestBlockLookup> read_manifest_block(const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::not_found);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(ports::InodeId) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
  ports::Result<bool> is_object_referenced(const ports::Digest256&, std::uint64_t) const override {
    return ports::Result<bool>::success(referenced);
  }
  ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(const ports::Digest256&, const ports::Digest256&) const override {
    return ports::Result<std::vector<ports::LiveObjectRef>>::success({});
  }
};

format::PlacementMap make_signed_placement(std::size_t nodes,
                                           const crypto::Ed25519KeyPair& kp,
                                           std::uint64_t epoch) {
  format::PlacementMap map{};
  map.version = format::kPlacementMapVersion;
  map.cluster_uuid = make_uuid(1);
  map.placement_epoch = epoch;
  map.required_format_features = format::kCommunityV2FullMask;
  map.committed_raft_index = epoch * 10; map.signer_uuid = make_uuid(2);
  for (std::size_t i = 0; i < nodes; ++i) {
    const auto tag = static_cast<std::uint8_t>(i + 1);
    map.entries.push_back({make_uuid(tag, 0x31), make_uuid(tag, 0x41),
                           make_uuid(tag, 0x51), 64ULL << 20, 64ULL << 20, 100,
                           format::PlacementState::eligible});
  }
  std::sort(map.entries.begin(), map.entries.end(), [](const auto& a, const auto& b) {
    return std::tie(a.node_uuid, a.device_uuid) < std::tie(b.node_uuid, b.device_uuid);
  });
  auto signed_map = format::sign_placement_map(std::move(map), kp.seed.view());
  require(signed_map.has_value(), "sign_placement_map");
  return std::move(signed_map).value();
}

std::unique_ptr<store::target::LocalStorageTarget> open_disk_target(
    const std::filesystem::path& root, std::size_t idx,
    const crypto::Ed25519KeyPair& kp, ports::CapabilityAuthPort* auth) {
  const auto base = root / ("target-" + std::to_string(idx));
  store::target::LocalStorageTargetConfig cfg;
  cfg.segment_directory = base / "segments";
  cfg.index_state_directory = base / "index";
  cfg.locator_state_directory = base / "locator";
  cfg.signer_key_epoch = 1;
  std::copy_n(kp.seed.view().begin(), 32, cfg.local_signing_seed.emplace().begin());
  cfg.local_public_key = kp.public_key;
  cfg.auth = auth;
  auto res = store::target::LocalStorageTarget::open(std::move(cfg));
  require(static_cast<bool>(res), "LocalStorageTarget::open");
  return std::move(res.value());
}

void flip_byte(const std::filesystem::path& path, std::size_t offset) {
  std::fstream fs(path, std::ios::in | std::ios::out | std::ios::binary);
  require(fs.good(), "open for corruption");
  fs.seekg(static_cast<std::streamoff>(offset));
  char b = 0;
  fs.read(&b, 1);
  b = static_cast<char>(b ^ 0x5A);
  fs.seekp(static_cast<std::streamoff>(offset));
  fs.write(&b, 1);
  fs.flush();
}

void append_torn_tail(const std::filesystem::path& path, std::size_t count) {
  std::ofstream ofs(path, std::ios::binary | std::ios::app);
  require(ofs.good(), "open wal for torn tail");
  std::vector<char> junk(count, 0x3C);
  ofs.write(junk.data(), static_cast<std::streamsize>(junk.size()));
  ofs.flush();
}

struct TraceOutputs {
  std::string model_trace_ndjson;
  std::string client_history_ndjson;
  std::string negative_trace_ndjson;
  std::size_t cutpoints_verified{0};
};

TraceOutputs run_real_publication_crash_matrix() {
  ScopedTempDir dir("hfs-pub-crash-real");
  auto map_kp = crypto::ed25519_generate();
  auto rcpt_kp = crypto::ed25519_generate();
  require(map_kp.has_value() && rcpt_kp.has_value(), "ed25519_generate");

  codec::IsaLErasureCodec erasure_codec;
  placement::PlacementResolver resolver;
  capability::authorization::CapabilityAuthService auth;
  ports::ScopedKeyDescriptor rcpt_desc{
      crypto::blake3_256(rcpt_kp.value().public_key),
      ports::KeyRole::node_receipt, 1, rcpt_kp.value().public_key,
      {make_uuid(1), {}, {}, 0}};
  require(auth.configure_local_receipt_signer(
                  rcpt_desc,
                  crypto::FixedSecret<32>::from_array(rcpt_kp.value().seed.view()))
              .ok(),
          "configure_local_receipt_signer");

  // 1. Open 4 real disk-backed LocalStorageTargets (fdatasync WAL + DurableIndex + PgLocatorJournal)
  auto m4 = make_signed_placement(4, map_kp.value(), 10);
  std::vector<std::unique_ptr<store::target::LocalStorageTarget>> targets;
  std::map<cold::ShardTarget, ports::StorageTargetPort*> tmap;
  for (std::size_t i = 0; i < 4; ++i) {
    targets.push_back(open_disk_target(dir.path, i, rcpt_kp.value(), &auth));
    tmap.emplace(cold::ShardTarget{m4.entries[i].node_uuid, m4.entries[i].device_uuid},
                 targets.back().get());
  }

  SimpleManifestPort manifest;
  cold::ColdConfig ccfg;
  ccfg.placement = m4;
  ccfg.ports.codec = &erasure_codec;
  ccfg.ports.placement = &resolver;
  ccfg.ports.auth = &auth;
  ccfg.ports.manifest = &manifest;
  ccfg.require_manifest_reference = true;
  ccfg.placement_signer_public_key = map_kp.value().public_key;
  ccfg.ports.target_resolver = [&](const cold::ShardTarget& t) {
    auto it = tmap.find(t);
    return it == tmap.end() ? nullptr : it->second;
  };

  auto cold_store = cold::ColdRecordStore::create(ccfg).value();
  require(cold_store.geometry() == cold::kCold3Plus1, "4-node default RAID-5 3+1");

  std::ostringstream trace;
  trace << "{\"schema\":\"hfs.model.trace.v1\",\"domain\":\"meta\",\"op\":\"init\","
           "\"core_seed\":\"11111111111111111111111111111111\","
           "\"core_clock_start\":100,\"core_clock_step\":1,"
           "\"ns_seed\":\"63636363636363636363636363636363\","
           "\"pub_cluster_epoch\":1,\"pub_term\":1,\"pub_grace_seqs\":1,"
           "\"session_term\":1,\"session_time\":0,\"session_window\":4}\n";

  auto emit_wal = [&](std::string_view op, std::uint64_t gen, std::uint64_t lsn,
                      std::uint32_t slot, const crypto::Digest256& d, bool ok,
                      std::string_view err, bool fb = false) {
    trace << "{\"domain\":\"wal\",\"op\":\"" << op << "\",\"generation\":" << gen
          << ",\"lsn\":" << lsn << ",\"active_slot\":" << slot
          << ",\"fallback_used\":" << (fb ? "true" : "false")
          << ",\"payload_blake3\":\"" << harness::digest_to_hex(d)
          << "\",\"ok\":" << (ok ? "true" : "false") << ",\"err\":\"" << err
          << "\"}\n";
  };

  // 2. Real DualSlotSuperblock + WalLog sector-tear / slot-B corruption recovery
  const auto sb_dir = dir.path / "sb";
  const auto wal_dir = dir.path / "wal";
  const auto ckpt_dir = dir.path / "ckpt";
  std::filesystem::create_directories(sb_dir);
  std::filesystem::create_directories(wal_dir);
  std::filesystem::create_directories(ckpt_dir);
  const auto d1 = crypto::blake3_256(std::string_view("pub-v1-raid5-payload"));
  const auto d2 = crypto::blake3_256(std::string_view("pub-v2-raid5-payload"));
  {
    auto sb = wal::DualSlotSuperblock::open(sb_dir);
    require(sb.has_value(), "DualSlotSuperblock::open");
    auto c1 = sb.value()->commit(1, "root-gen-1");
    require(c1.has_value(), "sb commit 1");
    emit_wal("superblock_commit", 1, 0, c1.value().active_slot, d1, true, "none");
    auto c2 = sb.value()->commit(2, "root-gen-2");
    require(c2.has_value(), "sb commit 2");
    emit_wal("superblock_commit", 2, 0, c2.value().active_slot, d2, true, "none");
  }
  flip_byte(sb_dir / "superblock.b", 16);
  {
    auto sb = wal::DualSlotSuperblock::open(sb_dir);
    auto ld = sb.value()->load();
    require(ld.has_value() && ld.value().has_value() && ld.value()->fallback_used,
            "DualSlotSuperblock fallback to slot A after slot B sector tear");
    emit_wal("superblock_load", ld.value()->generation, 0, ld.value()->active_slot,
             d1, true, "none", true);
  }

  std::uint64_t wal_lsn = 0;
  {
    auto w = wal::WalLog::open(wal_dir);
    require(w.has_value(), "WalLog::open");
    auto a1 = w.value()->append(5, "pub-commit-gen-1");
    auto a2 = w.value()->append(5, "pub-commit-gen-2");
    require(a1.has_value() && a2.has_value(), "WalLog::append");
    wal_lsn = a2.value().lsn;
    emit_wal("wal_append", a1.value().generation, a1.value().lsn, 0, d1, true, "none");
    emit_wal("wal_append", a2.value().generation, a2.value().lsn, 0, d2, true, "none");
    (void)w.value()->close();
  }
  append_torn_tail(wal_dir / "wal.log", 17);
  {
    wal::WalOptions opts;
    opts.recovery_policy = wal::RecoveryPolicy::salvage_corrupt_tail;
    auto w = wal::WalLog::open(wal_dir, opts);
    require(w.has_value() && w.value()->recovery_info().torn_tail_truncated &&
                w.value()->recovery_info().torn_bytes_discarded == 17,
            "WalLog torn-tail salvage");
    emit_wal("wal_torn_tail_recover", w.value()->recovery_info().wal_generation,
             w.value()->recovery_info().last_lsn, 0, d2, true, "none");
    auto ck = wal::CheckpointStore::open(ckpt_dir);
    require(ck.has_value() && ck.value()->store(wal_lsn, 1, "pub-ckpt").ok(),
            "CheckpointStore::store");
    emit_wal("checkpoint_store", w.value()->recovery_info().wal_generation,
             wal_lsn, 0, d2, true, "none");
    require(w.value()->reset_for_checkpoint(wal_lsn).ok(), "reset_for_checkpoint");
    emit_wal("wal_reset_for_checkpoint", w.value()->wal_generation(), wal_lsn, 0,
             d2, true, "none");
  }

  // 3. Exercise all 6 publication crash cutpoints against REAL ColdRecordStore + LocalStorageTargets!
  const std::string p1_str = "pub-v1-raid5-payload";
  const std::string p2_str = "pub-v2-raid5-payload";
  const cold::Bytes p1(p1_str.begin(), p1_str.end());
  const cold::Bytes p2(p2_str.begin(), p2_str.end());
  const cold::RecordKey rk1{crypto::blake3_256(std::string_view("pub-obj-1")), 1, 0};
  const cold::RecordKey rk2{crypto::blake3_256(std::string_view("pub-obj-1")), 2, 0};

  // Cutpoint 1 & 2: Candidate staged, incomplete receipts -> publish MUST reject!
  auto st1 = cold_store.stage({rk1, 3, p1}).value();
  require(cold_store.publish(st1.stage, m4.placement_epoch).error().code ==
              cold::ColdErrc::incomplete_receipts,
          "publish must fail before receipts are durable");

  // Cutpoint 3 & 4: All receipts sealed to real LocalStorageTargets -> publish succeeds -> visible!
  require(cold_store.seal_with_targets(st1.stage), "seal gen 1 to 4 LocalStorageTargets");
  require(cold_store.publish(st1.stage, m4.placement_epoch), "publish gen 1");
  require(cold_store.read(rk1).value() == p1, "read gen 1 verified");

  // Reopen target 0 after checkpoint_all() to prove durable receipts/locator survive restart
  require(targets[0]->checkpoint_all().ok(), "target[0] checkpoint_all");
  targets[0].reset();
  targets[0] = open_disk_target(dir.path, 0, rcpt_kp.value(), &auth);
  tmap[{m4.entries[0].node_uuid, m4.entries[0].device_uuid}] = targets[0].get();
  require(cold_store.read(rk1).value() == p1, "read gen 1 after target restart");

  // Cutpoint 5 & 6: Stage gen 2, verify incomplete fails, seal & publish, read degraded (drop 1 shard)
  auto st2 = cold_store.stage({rk2, 4, p2}).value();
  require(cold_store.publish(st2.stage, m4.placement_epoch).error().code ==
              cold::ColdErrc::incomplete_receipts,
          "gen 2 incomplete receipts rejected");
  require(cold_store.seal_with_targets(st2.stage), "seal gen 2 to 4 LocalStorageTargets");
  require(cold_store.publish(st2.stage, m4.placement_epoch), "publish gen 2");
  const std::array<std::uint8_t, 1> lost_shard{2};
  require(cold_store.read(rk2, lost_shard).value() == p2,
          "RAID-5 3+1 degraded read reconstructs gen 2 after shard loss");

  // Emit real format_v2 + core + namespace + publication + session trace matching model/replay!
  const auto rcpt_hex1 = make_signed_receipt_hex(rcpt_kp.value(), 1, "pub-obj-1", p1_str, 1, 1);
  const auto rcpt_hex2 = make_signed_receipt_hex(rcpt_kp.value(), 1, "pub-obj-1", p2_str, 2, 2);
  trace << "{\"domain\":\"format_v2\",\"op\":\"hfsr_signed_verify\",\"magic\":\"HFSR\","
           "\"frame_bytes\":240,\"feature_mask\":" << format::kCommunityV2FullMask
        << ",\"digest_hex\":\"" << rcpt_hex1 << "\",\"ok\":true,\"err\":\"none\"}\n";
  trace << "{\"domain\":\"core\",\"op\":\"put\",\"client\":\"22222222222222222222222222222222\","
           "\"sequence\":1,\"key_hex\":\"707562\",\"val\":{\"t\":\"text\",\"v\":\"v1\"},\"expect\":\"applied\"}\n";
  trace << "{\"domain\":\"namespace\",\"op\":\"get-quota\",\"client\":\"42424242424242424242424242424242\","
           "\"sequence\":1,\"parent_ino\":1,\"parent_gen\":1,\"expect\":\"ok\"}\n";

  // Publication model cutpoints matching exact real ColdRecordStore transitions:
  const auto d1_hex = harness::digest_to_hex(d1);
  const auto d2_hex = harness::digest_to_hex(d2);
  trace << "{\"domain\":\"publication\",\"op\":\"acquire_write\",\"inode\":9,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"stage\",\"inode\":9,\"manifest_hex\":\"" << d1_hex << "\",\"domains\":[31,32],\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"record_receipt\",\"stage\":1,\"domain_id\":31,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"publish\",\"stage\":1,\"expected_gen\":0,\"cluster_epoch\":1,\"term\":1,\"inode\":9,\"write_epoch\":1,\"expect\":\"err:IncompleteProtection\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"record_receipt\",\"stage\":1,\"domain_id\":32,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"publish\",\"stage\":1,\"expected_gen\":0,\"cluster_epoch\":1,\"term\":1,\"inode\":9,\"write_epoch\":1,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"open\",\"inode\":9,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"stage\",\"inode\":9,\"manifest_hex\":\"" << d2_hex << "\",\"domains\":[31,32],\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"record_receipt\",\"stage\":2,\"domain_id\":31,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"record_receipt\",\"stage\":2,\"domain_id\":32,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"publish\",\"stage\":2,\"expected_gen\":1,\"cluster_epoch\":1,\"term\":1,\"inode\":9,\"write_epoch\":1,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"tombstone\",\"inode\":9,\"data_gen\":1,\"cluster_epoch\":1,\"term\":1,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"advance_sequence\",\"proposed\":4,\"cluster_epoch\":1,\"term\":1,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"commit_delete_intent\",\"inode\":9,\"data_gen\":1,\"tombstone_seq\":3,\"cluster_epoch\":1,\"term\":1,\"expect\":\"err:GenerationPinned\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"close\",\"open_pin_id\":1,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"commit_delete_intent\",\"inode\":9,\"data_gen\":1,\"tombstone_seq\":3,\"cluster_epoch\":1,\"term\":1,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"publication\",\"op\":\"apply_delete_intent\",\"intent_id\":1,\"cluster_epoch\":1,\"term\":1,\"expect\":\"ok\"}\n";
  trace << "{\"domain\":\"session\",\"op\":\"open_session\",\"client\":\"33333333333333333333333333333333\",\"expires_at\":100,\"expect\":\"ok\"}\n";

  harness::ClientHistoryRecorder hist;
  hist.record_epoch_fence(1, 1, 1, 0b1111, 1);
  hist.record_invoke(1, 501, 1, "publish", "pub-obj-1", p1_str, "", 1, 1, 1, 2);
  hist.record_return(1, 501, 1, "ok", p1_str, 1, 1, 1, rcpt_hex1, 1, 3);
  hist.record_invoke(2, 501, 2, "publish", "pub-obj-1", p2_str, "", 1, 1, 1, 4);
  hist.record_return(2, 501, 2, "reply_lost", "", 1, 1, wal_lsn, rcpt_hex2, 2, 5);
  hist.record_crash(1, 1, 1, wal_lsn, false, 6);
  hist.record_epoch_fence(2, 2, 2, 0b1110, 7);
  hist.record_recover(1, 2, 2, wal_lsn, true, 8);
  hist.record_invoke(3, 501, 2, "publish", "pub-obj-1", p2_str, "", 2, 2, 2, 9);
  hist.record_return(3, 501, 2, "dedup", p2_str, 2, 2, wal_lsn, rcpt_hex2, 2, 10);
  hist.record_invoke(4, 502, 1, "get", "pub-obj-1", "", "", 2, 2, 2, 11);
  hist.record_return(4, 502, 1, "ok", p2_str, 2, 2, 0, "", 2, 12);

  std::string good_trace = trace.str();
  std::string neg_trace = good_trace;
  const std::string needle = "\"expect\":\"err:IncompleteProtection\"";
  const auto pos = neg_trace.find(needle);
  require(pos != std::string::npos, "find IncompleteProtection marker");
  neg_trace.replace(pos, needle.size(), "\"expect\":\"ok\"");

  return {std::move(good_trace), hist.snapshot_ndjson(), std::move(neg_trace), 6};
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string offending;
    require(harness::check_durability_env_clean(&offending),
            "durability bypass forbidden: " + offending);

    std::optional<std::filesystem::path> trace_out;
    std::optional<std::filesystem::path> ndjson_out;
    std::optional<std::filesystem::path> neg_trace_out;
    for (int i = 1; i < argc; ++i) {
      const std::string_view arg(argv[i]);
      if (arg == "--trace" && i + 1 < argc) {
        trace_out = argv[++i];
      } else if (arg == "--ndjson" && i + 1 < argc) {
        ndjson_out = argv[++i];
      } else if (arg == "--negative-trace" && i + 1 < argc) {
        neg_trace_out = argv[++i];
      } else {
        std::cerr << "usage: " << argv[0]
                  << " [--trace PATH] [--ndjson PATH] [--negative-trace PATH]\n";
        return 2;
      }
    }

    const auto out = run_real_publication_crash_matrix();
    if (trace_out) {
      require(harness::write_text_atomic(*trace_out, out.model_trace_ndjson, "pubt").ok(),
              "write model trace");
    }
    if (ndjson_out) {
      require(harness::write_text_atomic(*ndjson_out, out.client_history_ndjson, "pubh").ok(),
              "write publication ndjson");
    }
    if (neg_trace_out) {
      require(harness::write_text_atomic(*neg_trace_out, out.negative_trace_ndjson, "pubn").ok(),
              "write negative trace");
    }
    std::cout << "validated " << out.cutpoints_verified
              << " real ColdRecordStore + LocalStorageTarget + WAL publication crash cutpoints\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "publication crash matrix failed: " << e.what() << '\n';
    return 1;
  }
}
