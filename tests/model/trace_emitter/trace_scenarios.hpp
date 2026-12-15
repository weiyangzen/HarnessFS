#pragma once

#include "tests/harness/history_recorder.hpp"

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/crypto.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::model_trace {

namespace crypto = harnessfs::platform::crypto;
namespace format = harnessfs::format;
namespace harness = harnessfs::harness;
namespace wal = harnessfs::platform::wal;

struct EmittedTraceBundle {
  std::string model_trace_ndjson{};
  std::string client_history_ndjson{};
  std::size_t wal_events{0};
  std::size_t format_v2_events{0};
};

inline void require(bool cond, const char* msg) {
  if (!cond) throw std::runtime_error(msg);
}

inline std::string hex_digest(const crypto::Digest256& d) {
  return harness::digest_to_hex(d);
}

inline void corrupt_file_byte(const std::filesystem::path& path,
                              std::size_t offset) {
  std::fstream fs(path, std::ios::in | std::ios::out | std::ios::binary);
  require(fs.good(), "open file for corruption test");
  fs.seekg(static_cast<std::streamoff>(offset));
  char b = 0;
  fs.read(&b, 1);
  require(fs.good(), "read byte for corruption test");
  b = static_cast<char>(b ^ 0x5A);
  fs.seekp(static_cast<std::streamoff>(offset));
  fs.write(&b, 1);
  fs.flush();
  require(fs.good(), "write byte for corruption test");
}

inline void append_raw_bytes(const std::filesystem::path& path,
                             std::size_t count) {
  std::ofstream ofs(path, std::ios::binary | std::ios::app);
  require(ofs.good(), "open WAL for torn tail append");
  std::vector<char> junk(count, 0x3C);
  ofs.write(junk.data(), static_cast<std::streamsize>(junk.size()));
  ofs.flush();
  require(ofs.good(), "flush torn tail bytes");
}

inline EmittedTraceBundle generate_live_trace_bundle(
    const std::filesystem::path& work_dir) {
  std::error_code ec;
  std::filesystem::remove_all(work_dir, ec);
  std::filesystem::create_directories(work_dir, ec);

  const auto sb_dir = work_dir / "sb";
  const auto wal_dir = work_dir / "wal";
  const auto ckpt_dir = work_dir / "ckpt";
  std::filesystem::create_directories(sb_dir, ec);
  std::filesystem::create_directories(wal_dir, ec);
  std::filesystem::create_directories(ckpt_dir, ec);

  EmittedTraceBundle bundle;
  std::ostringstream out;
  std::size_t wal_count = 0;
  std::size_t fmt_count = 0;

  auto emit_wal = [&](std::string_view op, std::uint64_t gen, std::uint64_t lsn,
                      std::uint32_t slot, const crypto::Digest256& digest,
                      bool ok, std::string_view err,
                      bool fallback_used = false) {
    out << "{\"domain\":\"wal\",\"op\":\"" << op << "\",\"generation\":" << gen
        << ",\"lsn\":" << lsn << ",\"active_slot\":" << slot
        << ",\"fallback_used\":" << (fallback_used ? "true" : "false")
        << ",\"payload_blake3\":\"" << hex_digest(digest)
        << "\",\"ok\":" << (ok ? "true" : "false") << ",\"err\":\"" << err
        << "\"}\n";
    ++wal_count;
  };

  auto emit_fmt = [&](std::string_view op, std::string_view magic,
                      std::size_t frame_bytes, std::uint64_t mask,
                      const crypto::Digest256& digest, bool ok,
                      std::string_view err) {
    out << "{\"domain\":\"format_v2\",\"op\":\"" << op << "\",\"magic\":\""
        << magic << "\",\"frame_bytes\":" << frame_bytes
        << ",\"feature_mask\":" << mask << ",\"digest_hex\":\""
        << hex_digest(digest) << "\",\"ok\":" << (ok ? "true" : "false")
        << ",\"err\":\"" << err << "\"}\n";
    ++fmt_count;
  };

  // Line 1: meta/init
  out << "{\"schema\":\"hfs.model.trace.v1\",\"domain\":\"meta\",\"op\":\"init\","
         "\"core_seed\":\"11111111111111111111111111111111\","
         "\"core_clock_start\":100,\"core_clock_step\":1,"
         "\"ns_seed\":\"63636363636363636363636363636363\","
         "\"pub_cluster_epoch\":1,\"pub_term\":1,\"pub_grace_seqs\":1,"
         "\"session_term\":1,\"session_time\":0,\"session_window\":4}\n";

  // 1. Real hfs_crypto + hfs_format v2 exercises
  crypto::Ed25519Seed s1{};
  s1.fill(0x21);
  auto kp1 = crypto::ed25519_from_seed(s1);
  require(kp1.has_value(), "ed25519 keygen");

  format::Uuid cluster_uuid{};
  cluster_uuid.fill(0xA1);
  const auto obj_id = crypto::blake3_256(std::string_view("trace-obj-1"));
  const auto payload_digest = crypto::blake3_256(std::string_view("payload-1"));

  format::PersistentHeaderV2 hfsp;
  hfsp.cluster_uuid = cluster_uuid;
  hfsp.object_id = obj_id;
  hfsp.data_generation = 1;
  hfsp.extent_index = 0;
  hfsp.layout_epoch = 1;
  hfsp.k = 2;
  hfsp.m = 1;
  hfsp.shard_index = 0;
  hfsp.codec = format::Codec::xor_p;
  hfsp.logical_length = 4096;
  hfsp.payload_length = 2048;
  hfsp.payload_blake3 = payload_digest;
  hfsp.required_format_features = format::kCommunityV2FullMask;
  auto hfsp_enc = format::encode_persistent_v2(hfsp);
  require(hfsp_enc.has_value() && hfsp_enc.value().size() == format::kPersistentV2FrameSize,
          "HFSP encode 140B");
  auto hfsp_dec = format::decode_persistent_v2(hfsp_enc.value());
  require(hfsp_dec.has_value() && hfsp_dec.value() == hfsp, "HFSP decode");
  emit_fmt("hfsp_roundtrip", "HFSP", hfsp_enc.value().size(),
           format::kCommunityV2FullMask, payload_digest, true, "none");

  auto hfsp_bad = hfsp;
  hfsp_bad.required_format_features = format::kRetiredV21FeatureBits;
  auto hfsp_bad_res = format::encode_persistent_v2(hfsp_bad);
  require(!hfsp_bad_res.has_value() &&
              hfsp_bad_res.error().code == format::FormatErrc::unsupported_feature,
          "HFSP retired feature bit rejected");
  emit_fmt("hfsp_retired_reject", "HFSP", format::kPersistentV2FrameSize,
           format::kRetiredV21FeatureBits, payload_digest, false,
           "unsupported_feature");

  format::DurableReceiptV2 hfsr;
  hfsr.cluster_uuid = cluster_uuid;
  hfsr.object_id = obj_id;
  hfsr.data_generation = 1;
  hfsr.layout_epoch = 1;
  hfsr.storage_node_uuid.fill(0x31);
  hfsr.device_uuid.fill(0x41);
  hfsr.shard_index = 0;
  hfsr.k = 2;
  hfsr.m = 1;
  hfsr.payload_length = 4096;
  hfsr.payload_blake3 = payload_digest;
  hfsr.seal_sequence = 1;
  hfsr.signer_key_epoch = 1;
  auto signed_hfsr = format::sign_receipt_v2(hfsr, kp1.value().seed.view());
  require(signed_hfsr.has_value(), "HFSR sign");
  auto hfsr_enc = format::encode_receipt_v2(signed_hfsr.value());
  require(hfsr_enc.has_value() && hfsr_enc.value().size() == format::kReceiptV2FrameSize,
          "HFSR encode 240B");
  auto hfsr_ver = format::decode_receipt_v2_verified(hfsr_enc.value(),
                                                    kp1.value().public_key);
  require(hfsr_ver.has_value(), "HFSR verified decode");
  auto hfsr_dig = format::receipt_v2_signing_digest(signed_hfsr.value());
  require(hfsr_dig.has_value(), "HFSR digest");
  emit_fmt("hfsr_signed_verify", "HFSR", hfsr_enc.value().size(),
           format::kCommunityV2FullMask, hfsr_dig.value(), true, "none");

  auto tampered_hfsr = hfsr_enc.value();
  tampered_hfsr[20] ^= 0x01;
  require(!format::decode_receipt_v2_verified(tampered_hfsr, kp1.value().public_key).has_value(),
          "tampered HFSR rejected");
  emit_fmt("hfsr_tamper_reject", "HFSR", tampered_hfsr.size(),
           format::kCommunityV2FullMask, hfsr_dig.value(), false, "invalid_field");

  format::VersionRecordV2 hfvr;
  hfvr.origin_cluster_uuid = cluster_uuid;
  hfvr.ino = 9;
  hfvr.inode_gen = 2;
  hfvr.data_gen = 1;
  hfvr.manifest_root = payload_digest;
  hfvr.logical_bytes = 4096;
  hfvr.content_digest = payload_digest;
  hfvr.created_seq = 1;
  hfvr.created_ns = 1000;
  auto vid = format::compute_version_id_v2(hfvr);
  require(vid.has_value(), "HFVR vid");
  auto hfvr_enc = format::encode_version_record_v2(hfvr);
  require(hfvr_enc.has_value() && hfvr_enc.value().size() == format::kVersionRecordV2FrameSize,
          "HFVR encode 252B");
  emit_fmt("hfvr_roundtrip", "HFVR", hfvr_enc.value().size(),
           format::kCommunityV2FullMask, vid.value(), true, "none");

  format::RaftCommandV2 hfsc;
  hfsc.cluster_uuid = cluster_uuid;
  hfsc.client_uuid.fill(0x22);
  hfsc.session_epoch = 1;
  hfsc.request_sequence = 1;
  hfsc.opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::publish_manifest);
  hfsc.required_features = format::kBaseV11Feature;
  hfsc.body = {1, 2, 3, 4};
  auto hfsc_enc = format::encode_raft_command_v2(hfsc);
  require(hfsc_enc.has_value(), "HFSC encode");
  emit_fmt("hfsc_classify", "HFSC", hfsc_enc.value().size(),
           format::kCommunityV2FullMask, payload_digest, true, "none");

  auto hfsc_ret = hfsc;
  hfsc_ret.opcode = 0x0200;
  require(!format::encode_raft_command_v2(hfsc_ret).has_value(), "HFSC retired 0x0200 rejected");
  emit_fmt("hfsc_retired_reject", "HFSC", 20, format::kCommunityV2FullMask,
           payload_digest, false, "unsupported_feature");

  // 2. Real DualSlotSuperblock + WalLog + CheckpointStore exercises
  {
    auto sb_res = wal::DualSlotSuperblock::open(sb_dir);
    require(sb_res.has_value(), "superblock open");
    auto& sb = *sb_res.value();
    const std::span<const std::byte> hfsp_span(
        reinterpret_cast<const std::byte*>(hfsp_enc.value().data()),
        hfsp_enc.value().size());
    auto c1 = sb.commit(1, hfsp_span);
    require(c1.has_value(), "superblock commit gen 1");
    emit_wal("superblock_commit", 1, 0, c1.value().active_slot, payload_digest, true, "none");
    auto c2 = sb.commit(2, hfsp_span);
    require(c2.has_value(), "superblock commit gen 2");
    emit_wal("superblock_commit", 2, 0, c2.value().active_slot, payload_digest, true, "none");
    (void)sb.close();
  }
  corrupt_file_byte(sb_dir / "superblock.b", 10);
  {
    auto sb_res = wal::DualSlotSuperblock::open(sb_dir);
    require(sb_res.has_value(), "superblock reopen");
    auto loaded = sb_res.value()->load();
    require(loaded.has_value() && loaded.value().has_value() &&
                loaded.value()->fallback_used,
            "superblock fallback after slot B corruption");
    emit_wal("superblock_load", loaded.value()->generation, 0,
             loaded.value()->active_slot, payload_digest, true, "none",
             loaded.value()->fallback_used);
  }

  std::uint64_t last_lsn = 0;
  {
    auto wres = wal::WalLog::open(wal_dir);
    require(wres.has_value(), "wal open");
    auto& w = *wres.value();
    const std::span<const std::byte> cmd_span(
        reinterpret_cast<const std::byte*>(hfsc_enc.value().data()),
        hfsc_enc.value().size());
    auto r1 = w.append(5, cmd_span);
    require(r1.has_value(), "wal append 1");
    last_lsn = r1.value().lsn;
    emit_wal("wal_append", r1.value().generation, last_lsn, 0, payload_digest, true, "none");
    auto r2 = w.append(10, "version-commit");
    require(r2.has_value(), "wal append 2");
    last_lsn = r2.value().lsn;
    emit_wal("wal_append", r2.value().generation, last_lsn, 0, hfsr_dig.value(), true, "none");
    (void)w.close();
  }
  append_raw_bytes(wal_dir / "wal.log", 13);
  {
    wal::WalOptions opts;
    opts.recovery_policy = wal::RecoveryPolicy::salvage_corrupt_tail;
    auto wres = wal::WalLog::open(wal_dir, opts);
    require(wres.has_value(), "wal torn-tail salvage open");
    auto info = wres.value()->recovery_info();
    require(info.torn_tail_truncated && info.torn_bytes_discarded == 13,
            "wal torn tail truncated 13 bytes");
    emit_wal("wal_torn_tail_recover", info.wal_generation, info.last_lsn, 0,
             payload_digest, true, "none");

    auto ckpt = wal::CheckpointStore::open(ckpt_dir);
    require(ckpt.has_value(), "ckpt open");
    require(ckpt.value()->store(info.last_lsn, 1, "ckpt-image").ok(), "ckpt store");
    emit_wal("checkpoint_store", info.wal_generation, info.last_lsn, 0,
             payload_digest, true, "none");
    require(wres.value()->reset_for_checkpoint(info.last_lsn).ok(),
            "wal reset_for_checkpoint");
    emit_wal("wal_reset_for_checkpoint", wres.value()->wal_generation(),
             info.last_lsn, 0, payload_digest, true, "none");
  }

  // 3. Coupled Core + Namespace (all 12 ops) + Publication + Session trace
  const std::string c_core = "22222222222222222222222222222222";
  const std::string c_ns = "42424242424242424242424242424242";
  const std::string c_sess = "33333333333333333333333333333333";
  const std::string nil_id = "00000000000000000000000000000000";

  out << "{\"domain\":\"core\",\"op\":\"put\",\"client\":\"" << c_core
      << "\",\"sequence\":1,\"key_hex\":\"6b31\",\"val\":{\"t\":\"text\",\"v\":\"v1\"},\"expect\":\"applied\"}\n";
  out << "{\"domain\":\"core\",\"op\":\"get\",\"client\":\"" << c_core
      << "\",\"sequence\":2,\"key_hex\":\"6b31\",\"expect\":\"applied\"}\n";
  out << "{\"domain\":\"core\",\"op\":\"cas\",\"client\":\"" << c_core
      << "\",\"sequence\":3,\"key_hex\":\"6b31\",\"expected\":{\"t\":\"text\",\"v\":\"wrong\"},\"replacement\":{\"t\":\"text\",\"v\":\"v2\"},\"expect\":\"rejected:CompareMismatch\"}\n";
  out << "{\"domain\":\"core\",\"op\":\"put\",\"client\":\"" << c_core
      << "\",\"sequence\":1,\"key_hex\":\"6b31\",\"val\":{\"t\":\"text\",\"v\":\"bad\"},\"expect\":\"error:ConflictingRetry\"}\n";
  out << "{\"domain\":\"core\",\"op\":\"get\",\"client\":\"" << nil_id
      << "\",\"sequence\":1,\"key_hex\":\"6b31\",\"expect\":\"error:InvalidClient\"}\n";

  // Namespace: all 12 ops + rejections + retry
  out << "{\"domain\":\"namespace\",\"op\":\"get-quota\",\"client\":\"" << c_ns << "\",\"sequence\":1,\"parent_ino\":1,\"parent_gen\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"set-quota\",\"client\":\"" << c_ns << "\",\"sequence\":2,\"parent_ino\":1,\"parent_gen\":1,\"logical_limit\":100,\"raw_limit\":200,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"create\",\"client\":\"" << c_ns << "\",\"sequence\":3,\"parent_ino\":1,\"parent_gen\":1,\"name\":\"alpha\",\"kind\":\"regular\",\"mode\":416,\"uid\":1000,\"gid\":1000,\"logical_bytes\":5,\"raw_bytes\":8,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"lookup\",\"client\":\"" << c_ns << "\",\"sequence\":4,\"parent_ino\":1,\"parent_gen\":1,\"name\":\"alpha\",\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"getattr\",\"client\":\"" << c_ns << "\",\"sequence\":5,\"inode_ino\":2,\"inode_gen\":2,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"setattr\",\"client\":\"" << c_ns << "\",\"sequence\":6,\"inode_ino\":2,\"inode_gen\":2,\"expected_attr_gen\":1,\"mode\":384,\"logical_bytes\":7,\"raw_bytes\":10,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"link\",\"client\":\"" << c_ns << "\",\"sequence\":7,\"inode_ino\":2,\"inode_gen\":2,\"parent_ino\":1,\"parent_gen\":1,\"name\":\"beta\",\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"readdir\",\"client\":\"" << c_ns << "\",\"sequence\":8,\"parent_ino\":1,\"parent_gen\":1,\"limit\":10,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"open\",\"client\":\"" << c_ns << "\",\"sequence\":9,\"inode_ino\":2,\"inode_gen\":2,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"rename\",\"client\":\"" << c_ns << "\",\"sequence\":10,\"parent_ino\":1,\"parent_gen\":1,\"name\":\"alpha\",\"new_parent_ino\":1,\"new_parent_gen\":1,\"new_name\":\"gamma\",\"rename_mode\":\"no_replace\",\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"unlink\",\"client\":\"" << c_ns << "\",\"sequence\":11,\"parent_ino\":1,\"parent_gen\":1,\"name\":\"beta\",\"expected_ino\":2,\"expected_gen\":2,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"close\",\"client\":\"" << c_ns << "\",\"sequence\":12,\"pin_id\":1,\"inode_ino\":2,\"inode_gen\":2,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"getattr\",\"client\":\"" << c_ns << "\",\"sequence\":13,\"inode_ino\":2,\"inode_gen\":99,\"expect\":\"err:Stale\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"create\",\"client\":\"" << c_ns << "\",\"sequence\":3,\"parent_ino\":1,\"parent_gen\":1,\"name\":\"alpha\",\"kind\":\"regular\",\"mode\":416,\"uid\":1000,\"gid\":1000,\"logical_bytes\":5,\"raw_bytes\":8,\"expect\":\"retry\"}\n";
  out << "{\"domain\":\"namespace\",\"op\":\"create\",\"client\":\"" << c_ns << "\",\"sequence\":3,\"parent_ino\":1,\"parent_gen\":1,\"name\":\"conflict\",\"kind\":\"regular\",\"mode\":416,\"uid\":1000,\"gid\":1000,\"logical_bytes\":5,\"raw_bytes\":8,\"expect\":\"apply_err:ConflictingRetry\"}\n";

  // Publication backed by HFSR digest
  const std::string man_hex = hex_digest(hfsr_dig.value());
  out << "{\"domain\":\"publication\",\"op\":\"acquire_write\",\"inode\":9,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"stage\",\"inode\":9,\"manifest_hex\":\"" << man_hex << "\",\"domains\":[31,32],\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"record_receipt\",\"stage\":1,\"domain_id\":31,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"publish\",\"stage\":1,\"expected_gen\":0,\"cluster_epoch\":1,\"term\":1,\"inode\":9,\"write_epoch\":1,\"expect\":\"err:IncompleteProtection\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"record_receipt\",\"stage\":1,\"domain_id\":32,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"publish\",\"stage\":1,\"expected_gen\":0,\"cluster_epoch\":1,\"term\":1,\"inode\":9,\"write_epoch\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"open\",\"inode\":9,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"stage\",\"inode\":9,\"manifest_hex\":\"" << hex_digest(payload_digest) << "\",\"domains\":[31,32],\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"record_receipt\",\"stage\":2,\"domain_id\":31,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"record_receipt\",\"stage\":2,\"domain_id\":32,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"publish\",\"stage\":2,\"expected_gen\":1,\"cluster_epoch\":1,\"term\":1,\"inode\":9,\"write_epoch\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"tombstone\",\"inode\":9,\"data_gen\":1,\"cluster_epoch\":1,\"term\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"advance_sequence\",\"proposed\":4,\"cluster_epoch\":1,\"term\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"commit_delete_intent\",\"inode\":9,\"data_gen\":1,\"tombstone_seq\":3,\"cluster_epoch\":1,\"term\":1,\"expect\":\"err:GenerationPinned\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"close\",\"open_pin_id\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"commit_delete_intent\",\"inode\":9,\"data_gen\":1,\"tombstone_seq\":3,\"cluster_epoch\":1,\"term\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"publication\",\"op\":\"apply_delete_intent\",\"intent_id\":1,\"cluster_epoch\":1,\"term\":1,\"expect\":\"ok\"}\n";

  // Session lifecycle & fencing
  out << "{\"domain\":\"session\",\"op\":\"open_session\",\"client\":\"" << c_sess << "\",\"expires_at\":100,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"session\",\"op\":\"grant_capability\",\"client\":\"" << c_sess << "\",\"fencing_epoch\":1,\"cap_id\":0,\"cap_kind\":\"FileWrite\",\"object\":9,\"expires_at\":90,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"session\",\"op\":\"apply_publish\",\"client\":\"" << c_sess << "\",\"fencing_epoch\":1,\"sequence\":1,\"cap_id\":1,\"term\":1,\"cap_kind\":\"FileWrite\",\"object\":9,\"expires_at\":90,\"write_epoch\":1,\"manifest_hex\":\"" << man_hex << "\",\"expect\":\"outcome:Published\"}\n";
  out << "{\"domain\":\"session\",\"op\":\"recall\",\"cap_id\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"session\",\"op\":\"apply_publish\",\"client\":\"" << c_sess << "\",\"fencing_epoch\":1,\"sequence\":2,\"cap_id\":1,\"term\":1,\"cap_kind\":\"FileWrite\",\"object\":9,\"expires_at\":90,\"write_epoch\":1,\"manifest_hex\":\"" << man_hex << "\",\"expect\":\"outcome:Rejected:RecallInProgress\"}\n";
  out << "{\"domain\":\"session\",\"op\":\"ack_recall\",\"cap_id\":1,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"session\",\"op\":\"elect\",\"proposed\":2,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"session\",\"op\":\"acknowledge\",\"client\":\"" << c_sess << "\",\"fencing_epoch\":1,\"proposed\":2,\"expect\":\"ok\"}\n";
  out << "{\"domain\":\"session\",\"op\":\"compact_acked\",\"client\":\"" << c_sess << "\",\"fencing_epoch\":1,\"expect\":\"ok\"}\n";

  // 4. ClientHistoryRecorder output backed by real WAL LSN + HFSR digest
  harness::ClientHistoryRecorder hist;
  hist.record_invoke(1, 1001, 1, "put", "alpha", "v1", "", 1, 1, 1, 1);
  hist.record_return(1, 1001, 1, "ok", "v1", 1, 1, 1, man_hex, 1, 2);
  hist.record_invoke(2, 1001, 2, "put", "alpha", "v2", "", 1, 1, 1, 3);
  hist.record_return(2, 1001, 2, "reply_lost", "", 1, 1, last_lsn, man_hex, 2, 4);
  hist.record_crash(1, 1, 1, last_lsn, false, 5);
  hist.record_epoch_fence(2, 2, 2, 6, 6);
  hist.record_recover(1, 2, 2, last_lsn, true, 7);
  hist.record_invoke(3, 1001, 2, "put", "alpha", "v2", "", 2, 2, 2, 8);
  hist.record_return(3, 1001, 2, "dedup", "v2", 2, 2, last_lsn, man_hex, 2, 9);
  hist.record_invoke(4, 1002, 1, "get", "alpha", "", "", 2, 2, 2, 10);
  hist.record_return(4, 1002, 1, "ok", "v2", 2, 2, last_lsn, "", 2, 11);

  bundle.model_trace_ndjson = out.str();
  bundle.client_history_ndjson = hist.snapshot_ndjson();
  bundle.wal_events = wal_count;
  bundle.format_v2_events = fmt_count;
  return bundle;
}

}  // namespace harnessfs::model_trace
