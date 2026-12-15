#include <harnessfs/format/v2.hpp>
#include "../../../compatibility/community_upgrade.hpp"

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace {

std::atomic<bool> g_track_allocations{false};
std::atomic<std::size_t> g_heap_allocations{0};

}  // namespace

void* operator new(std::size_t size) {
  if (g_track_allocations.load(std::memory_order_relaxed)) {
    g_heap_allocations.fetch_add(1, std::memory_order_relaxed);
  }
  void* ptr = std::malloc(size == 0 ? 1 : size);
  if (ptr == nullptr) {
    throw std::bad_alloc();
  }
  return ptr;
}

void operator delete(void* ptr) noexcept { std::free(ptr); }
void operator delete(void* ptr, std::size_t) noexcept { std::free(ptr); }

void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete[](void* ptr) noexcept { ::operator delete(ptr); }
void operator delete[](void* ptr, std::size_t) noexcept {
  ::operator delete(ptr);
}

namespace {

template <class Fn>
auto measure_allocs(std::size_t& allocs_out, Fn&& fn) {
  struct Guard {
    std::size_t& out;
    ~Guard() {
      g_track_allocations.store(false, std::memory_order_release);
      out = g_heap_allocations.load(std::memory_order_acquire);
    }
  };
  g_heap_allocations.store(0, std::memory_order_relaxed);
  g_track_allocations.store(true, std::memory_order_release);
  Guard guard{allocs_out};
  return fn();
}

using namespace harnessfs::format;
namespace crypto = harnessfs::platform::crypto;

int failures = 0;

void check(bool condition, std::string_view expr, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expr << '\n';
    ++failures;
  }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

template <class T>
void expect_error(const Result<T>& res, FormatErrc code, int line) {
  if (res || res.error().code != code) {
    std::cerr << "line " << line << ": expected " << to_string(code)
              << ", got " << (res ? "success" : to_string(res.error().code))
              << '\n';
    ++failures;
  }
}

#define EXPECT_ERROR(res, code) expect_error((res), (code), __LINE__)

template <std::size_t N>
std::array<Byte, N> filled(Byte first) {
  std::array<Byte, N> out{};
  for (std::size_t i = 0; i != N; ++i) {
    out[i] = static_cast<Byte>(first + i);
  }
  return out;
}

crypto::Ed25519KeyPair deterministic_key(Byte tag) {
  std::array<Byte, 32> seed{};
  for (std::size_t i = 0; i != 32; ++i) {
    seed[i] = static_cast<Byte>(tag ^ (i * 17U + 3U));
  }
  auto kp = crypto::ed25519_from_seed(seed);
  CHECK(kp.has_value());
  return std::move(kp.value());
}

void write_u32_le(Bytes& bytes, std::size_t offset, std::uint32_t value) {
  for (unsigned i = 0; i != 4; ++i) {
    bytes[offset + i] = static_cast<Byte>(value >> (i * 8U));
  }
}

void rewrite_frame_crc(Bytes& bytes) {
  CHECK(bytes.size() >= 16);
  const std::size_t off = bytes.size() - 4;
  write_u32_le(bytes, off, checksum_crc32c(std::span<const Byte>(bytes).first(off)));
}

void test_single_alloc_writer_and_primitives() {
  Writer w(64);
  CHECK(w.capacity() >= 64);
  CHECK(w.allocation_count() == 1);
  w.u8(0xAA);
  w.i16(-1234);
  w.i64(-9876543210LL);
  const std::array<Byte, 3> v16{1, 2, 3};
  const std::array<Byte, 4> v32{4, 5, 6, 7};
  w.var16(v16);
  w.var32(v32);
  w.opt_d32(std::nullopt);
  const Digest256 d = filled<32>(0x55);
  w.opt_d32(d);
  CHECK(w.allocation_count() == 1);

  detail::Reader r(w.bytes());
  Byte b{};
  std::int16_t s16{};
  std::int64_t s64{};
  Bytes out16, out32;
  std::optional<Digest256> od1, od2;
  bool noncanon = false;
  CHECK(r.u8(b) && b == 0xAA);
  CHECK(r.i16(s16) && s16 == -1234);
  CHECK(r.i64(s64) && s64 == -9876543210LL);
  CHECK(r.var16(out16) && out16 == Bytes({1, 2, 3}));
  CHECK(r.var32(out32, 16) && out32 == Bytes({4, 5, 6, 7}));
  CHECK(r.opt_d32(od1, noncanon) && !od1.has_value() && !noncanon);
  CHECK(r.opt_d32(od2, noncanon) && od2 == d && !noncanon);
  CHECK(r.remaining() == 0);

  // Noncanonical opt_d32 prefix byte == 2
  const std::array<Byte, 2> bad_opt{2, 0};
  detail::Reader bad_r(bad_opt);
  CHECK(!bad_r.opt_d32(od1, noncanon) && noncanon);

  // encode_frame single allocation
  const auto framed = detail::encode_frame(kPersistentMagic, {2, 0}, w.bytes());
  CHECK(framed.size() == 12 + w.size() + 4);
}

void test_feature_lattice_and_compatibility() {
  CHECK(kCommunityV2FullMask == 0x0FULL);
  CHECK(kRetiredV21FeatureBits == 0x01C0ULL);
  CHECK(kWave6V22FullMask == 0x0E3FULL);

  CHECK(validate_feature_lattice(0x0FULL, 0x0FULL, 0x0FULL).code == FormatErrc::none);
  CHECK(validate_feature_lattice(0x01C0ULL, 0x0E3FULL, 0x0E3FULL).code ==
        FormatErrc::unsupported_feature);
  CHECK(validate_feature_lattice(1ULL << 6U, 0x0E3FULL, 0x0E3FULL).code ==
        FormatErrc::unsupported_feature);
  CHECK(validate_feature_lattice(1ULL << 12U, 0x1FFFULL, 0x1FFFULL).code ==
        FormatErrc::unsupported_feature);
  // Missing prerequisite bit 0 for bit 1/2/3
  CHECK(validate_feature_lattice(kFileVersionControlFeature, 0x0FULL, 0x0FULL).code ==
        FormatErrc::unsupported_feature);
  // Bit 10 without bit 9
  CHECK(validate_feature_lattice(kCommunityV2FullMask | kOnlineGeometryTransitionFeature,
                                 kWave6V22FullMask, kWave6V22FullMask)
            .code == FormatErrc::unsupported_feature);
  // Monotonic activation vs downgrade
  CHECK(validate_feature_activation_transition(0x03ULL, 0x0FULL, 0x0FULL).code ==
        FormatErrc::none);
  CHECK(validate_feature_activation_transition(0x0FULL, 0x07ULL, 0x0FULL).code ==
        FormatErrc::invalid_field);

  // compatibility/community_upgrade.hpp v2 checks
  CHECK(harnessfs::upgrade::supported_v2_target({2, 0}));
  CHECK(!harnessfs::upgrade::supported_v2_target({1, 1}));
  CHECK(harnessfs::upgrade::community_v2_feature_mask_valid(0x0FULL));
  CHECK(!harnessfs::upgrade::community_v2_feature_mask_valid(0x01C0ULL));
  CHECK(!harnessfs::upgrade::community_v2_feature_mask_valid(0x0002ULL));
  CHECK(harnessfs::upgrade::understood_v2_format_features({2, 0}) == 0x0FULL);
}

void test_hfsp_v2() {
  PersistentHeaderV2 h;
  h.cluster_uuid = filled<16>(0x11);
  h.object_id = filled<32>(0x22);
  h.data_generation = 42;
  h.extent_index = 7;
  h.layout_epoch = 3;
  h.k = 3;
  h.m = 1;
  h.shard_index = 2;
  h.codec = Codec::xor_p;
  h.logical_length = 3U * 4096U;
  h.payload_length = 4096U;
  h.payload_blake3 = filled<32>(0x33);
  h.required_format_features = kBaseV11Feature | kAuthenticatedReceiptV2Feature;

  const auto enc = encode_persistent_v2(h);
  CHECK(enc && enc.value().size() == kPersistentV2FrameSize);
  const auto dec = decode_persistent_v2(enc.value());
  CHECK(dec && dec.value() == h);

  // Reject when required feature not committed
  EXPECT_ERROR(decode_persistent_v2(enc.value(), kCommunityV2FullMask, kBaseV11Feature),
               FormatErrc::unsupported_feature);

  // Reject retired bit 6 in wire bytes
  auto retired = enc.value();
  retired[12 + 116] |= 0x40;
  rewrite_frame_crc(retired);
  EXPECT_ERROR(decode_persistent_v2(retired, kWave6V22FullMask, kWave6V22FullMask),
               FormatErrc::unsupported_feature);

  // Community 2+1 and REP2 also valid
  h.k = 2;
  h.m = 1;
  h.shard_index = 1;
  h.logical_length = 8192;
  h.payload_length = 4096;
  CHECK(decode_persistent_v2(encode_persistent_v2(h).value()).has_value());

  h.k = 1;
  h.m = 1;
  h.shard_index = 0;
  h.codec = Codec::rep2;
  h.logical_length = 4096;
  h.payload_length = 4096;
  CHECK(decode_persistent_v2(encode_persistent_v2(h).value()).has_value());
}

void test_hfsr_v2_ed25519() {
  const auto kp = deterministic_key(0xA1);
  const auto wrong_kp = deterministic_key(0xB2);

  DurableReceiptV2 r;
  r.cluster_uuid = filled<16>(0x10);
  r.object_id = filled<32>(0x20);
  r.data_generation = 9;
  r.extent_index = 1;
  r.layout_epoch = 4;
  r.storage_node_uuid = filled<16>(0x30);
  r.device_uuid = filled<16>(0x40);
  r.shard_index = 1;
  r.k = 3;
  r.m = 1;
  r.payload_length = 65536;
  r.payload_blake3 = filled<32>(0x50);
  r.seal_sequence = 1001;
  r.signer_key_epoch = 7;

  const auto signed_r = sign_receipt_v2(r, kp.seed.view());
  CHECK(signed_r.has_value());
  const auto enc = encode_receipt_v2(signed_r.value());
  CHECK(enc && enc.value().size() == kReceiptV2FrameSize);

  const auto dec_ok = decode_receipt_v2_verified(enc.value(), kp.public_key);
  CHECK(dec_ok && dec_ok.value() == signed_r.value());
  EXPECT_ERROR(decode_receipt_v2_verified(enc.value(), wrong_kp.public_key),
               FormatErrc::invalid_field);

  // Tamper signer_key_epoch -> signature mismatch
  auto tampered = enc.value();
  tampered[12 + 152] ^= 1;
  rewrite_frame_crc(tampered);
  EXPECT_ERROR(decode_receipt_v2_verified(tampered, kp.public_key),
               FormatErrc::invalid_field);

  // Nonzero reserved byte [107] -> noncanonical
  auto noncanon = enc.value();
  noncanon[12 + 107] = 1;
  rewrite_frame_crc(noncanon);
  EXPECT_ERROR(decode_receipt_v2(noncanon), FormatErrc::noncanonical);
}

void test_hfvr_and_hfvh_v2() {
  VersionRecordV2 v;
  v.origin_cluster_uuid = filled<16>(0x12);
  v.ino = 10001;
  v.inode_gen = 3;
  v.data_gen = 5;
  v.parent_vid = filled<32>(0x21);
  v.origin_vid = filled<32>(0x22);
  v.manifest_root = filled<32>(0x23);
  v.logical_bytes = 123456;
  v.content_digest = filled<32>(0x24);
  v.created_seq = 888;
  v.created_ns = 1700000000000000ULL;
  v.uid = 1000;
  v.gid = 1000;
  v.mode = 0100644;
  v.immutable_flags = 1;

  const auto enc = encode_version_record_v2(v);
  CHECK(enc && enc.value().size() == kVersionRecordV2FrameSize);
  const auto dec = decode_version_record_v2(enc.value());
  CHECK(dec && dec.value() == v);

  const auto vid1 = compute_version_id_v2(v);
  CHECK(vid1.has_value());
  // Verify exact BLAKE3("HFVR-ID-v2\0" || payload[0..236])
  crypto::Blake3Hasher h;
  h.update(std::string_view{"HFVR-ID-v2\0", 11});
  h.update(std::span<const Byte>(enc.value()).subspan(12, 236));
  CHECK(vid1.value() == h.finalize());

  // Nonzero byte in reserved_zero[28] -> noncanonical
  auto bad = enc.value();
  bad[12 + 208 + 15] = 0x01;
  rewrite_frame_crc(bad);
  EXPECT_ERROR(decode_version_record_v2(bad), FormatErrc::noncanonical);

  // HFVH v2.0 cold history block
  VersionHistoryBlockV2 block;
  block.prev_block_id = filled<32>(0x77);
  VersionRecordV2 v2 = v;
  v2.data_gen = 6;
  v2.created_seq = 889;
  v2.parent_vid = vid1.value();
  block.records = {v, v2};

  const auto hist_enc = encode_version_history_v2(block);
  CHECK(hist_enc && hist_enc.value().size() <= kMaximumVersionHistoryFrameBytes);
  const auto hist_dec = decode_version_history_v2(hist_enc.value());
  CHECK(hist_dec && hist_dec.value() == block);

  // > 64 KiB rejected
  VersionHistoryBlockV2 too_big = block;
  too_big.records.assign(kMaximumVersionHistoryRecords + 1, v);
  EXPECT_ERROR(encode_version_history_v2(too_big), FormatErrc::size_limit);
}

void test_hfgp_quorum_cert_and_legacy_gcp() {
  const auto k1 = deterministic_key(0x01);
  const auto k2 = deterministic_key(0x02);
  const auto k3 = deterministic_key(0x03);
  const auto k4 = deterministic_key(0x04);

  const Uuid cluster_id = filled<16>(0x44);
  const Digest256 old_cfg_digest = filled<32>(0x55);
  const Digest256 new_cfg_digest = filled<32>(0x66);

  ResolvedVoterConfig old_cfg{
      old_cfg_digest,
      {{1, 10, k1.public_key, false},
       {2, 10, k2.public_key, false},
       {3, 10, k3.public_key, false}}};
  ResolvedVoterConfig new_cfg{
      new_cfg_digest,
      {{2, 10, k2.public_key, false},
       {3, 10, k3.public_key, false},
       {4, 11, k4.public_key, false}}};

  GcProofV2 gc;
  gc.cluster_epoch = 12;
  gc.frozen_seq = 500;
  gc.target_content_id = filled<32>(0x77);
  gc.target_generation = 4;
  gc.grace_epoch = 13;
  for (auto& f : gc.ref_fences) {
    f.checked_at_sequence = 500;
    f.references = 0;
  }
  gc.blake3_proof = compute_gc_proof_v2_digest(gc);

  QuorumCertV21 qc;
  qc.cert_kind = QuorumCertKind::cft_joint_old_new;
  qc.purpose_tag = QuorumPurposeTag::gc_erase_v20;
  qc.old_quorum_min = 2;
  qc.new_quorum_min = 2;
  qc.cluster_uuid = cluster_id;
  qc.authority_epoch = 12;
  qc.raft_term = 5;
  qc.committed_index = 900;
  qc.config_epoch = 2;
  qc.old_config_digest = old_cfg_digest;
  qc.new_config_digest = new_cfg_digest;
  qc.target_digest = compute_gc_proof_v2_target_digest(
      cluster_id, old_cfg_digest, qc.committed_index, gc.blake3_proof);

  qc.signers.push_back(
      sign_quorum_cert_entry(qc, 1, 10, kQuorumRoleOld, k1.seed.view()).value());
  qc.signers.push_back(
      sign_quorum_cert_entry(qc, 2, 10, kQuorumRoleOld | kQuorumRoleNew,
                             k2.seed.view())
          .value());
  qc.signers.push_back(
      sign_quorum_cert_entry(qc, 4, 11, kQuorumRoleNew, k4.seed.view()).value());
  gc.quorum_cert = qc;

  const auto gc_enc = encode_gc_proof_v2(gc, kCommunityV2FullMask);
  CHECK(gc_enc.has_value());
  const auto gc_dec = decode_and_verify_gc_proof_v2(
      gc_enc.value(), old_cfg, new_cfg, kCommunityV2FullMask);
  CHECK(gc_dec && gc_dec.value() == gc);

  // HFGP v2.0 invalid when Wave-6 committed_mask != 0x0F
  EXPECT_ERROR(decode_gc_proof_v2(gc_enc.value(),
                                  kCommunityV2FullMask | kProductRaidFeature),
               FormatErrc::unsupported_feature);

  // Zero-trust checks: spoofed quorum_min, spoofed role mask, revoked voter
  auto spoof_min = qc;
  spoof_min.old_quorum_min = 1;
  CHECK(verify_quorum_cert_v21(spoof_min, qc.target_digest, old_cfg, new_cfg).code ==
        FormatErrc::invalid_field);

  auto spoof_role = qc;
  spoof_role.signers[0].config_role_mask = kQuorumRoleOld | kQuorumRoleNew;
  CHECK(verify_quorum_cert_v21(spoof_role, qc.target_digest, old_cfg, new_cfg).code ==
        FormatErrc::invalid_field);

  auto revoked_cfg = old_cfg;
  revoked_cfg.voters[0].revoked = true;
  CHECK(verify_quorum_cert_v21(qc, qc.target_digest, revoked_cfg, new_cfg).code ==
        FormatErrc::invalid_field);

  // Purpose tag 2..6 rejected under Community 0x0F
  auto wave6_qc = qc;
  wave6_qc.purpose_tag = QuorumPurposeTag::gc_erase_v21_logical;
  EXPECT_ERROR(encode_quorum_cert_v21(wave6_qc, kCommunityV2FullMask),
               FormatErrc::unsupported_feature);
  CHECK(encode_quorum_cert_v21(wave6_qc, kWave6V22FullMask).has_value());

  // Read-only 8-byte 'H','F','S','G','C','P',1,0 (604 B) legacy decoder
  Writer leg(kLegacyGcProofRecordSize);
  leg.fixed(kLegacyGcProofMagic);
  leg.u8(3);  // complete
  for (int i = 0; i != 7; ++i) leg.u8(0);
  leg.fixed(filled<32>(0x11));  // intent_id
  leg.fixed(filled<32>(0x22));  // tombstone.content_id
  leg.u64(1);                   // tombstone.generation
  leg.u64(10);                  // tombstone_seq
  leg.u64(20);                  // not_before_seq
  leg.u64(3);                   // cluster_epoch
  for (std::size_t i = leg.size(); i < 600; ++i) leg.u8(0);
  const auto leg_crc = checksum_crc32c(leg.bytes());
  leg.u32(leg_crc);
  auto leg_bytes = std::move(leg).take();
  CHECK(leg_bytes.size() == 604);
  const auto leg_dec = decode_legacy_hfs_gcp_v1(leg_bytes);
  CHECK(leg_dec.has_value());
  CHECK(leg_dec.value().phase == 3);
  CHECK(leg_dec.value().target_generation == 1);

  leg_bytes[6] = 2;
  EXPECT_ERROR(decode_legacy_hfs_gcp_v1(leg_bytes),
               FormatErrc::unsupported_version);
}

void test_hfmb_v2() {
  ManifestBlockV2 leaf;
  leaf.kind = ManifestBlockKindV2::leaf;
  leaf.height = 0;
  leaf.object_id = filled<32>(0x31);
  leaf.logical_begin = 0;
  leaf.logical_end = 8192;
  leaf.extents.push_back({filled<32>(0x41), 100, 0, 4096, filled<32>(0x51)});
  leaf.extents.push_back({filled<32>(0x42), 2, 4096, 4096, filled<32>(0x52)});

  const auto leaf_enc = encode_manifest_block_v2(leaf);
  CHECK(leaf_enc.has_value());
  const auto leaf_dec = decode_manifest_block_v2(leaf_enc.value());
  CHECK(leaf_dec && leaf_dec.value() == leaf);

  // Branch referencing cross-inode child with height < block.height <= 16
  ManifestBlockV2 branch;
  branch.kind = ManifestBlockKindV2::branch;
  branch.height = 16;
  branch.object_id = filled<32>(0x99);
  branch.logical_begin = 0;
  branch.logical_end = 16384;
  branch.children.push_back({leaf.object_id, 0, 0, 8192});
  branch.children.push_back({filled<32>(0x77), 15, 8192, 16384});
  const auto br_enc = encode_manifest_block_v2(branch);
  CHECK(br_enc.has_value());
  CHECK(decode_manifest_block_v2(br_enc.value()).value() == branch);

  // Reject equal/greater child height, height > 16, self-cycle, overlap
  auto bad_h = branch;
  bad_h.children[1].height = 16;
  EXPECT_ERROR(encode_manifest_block_v2(bad_h), FormatErrc::invalid_field);

  auto over_h = branch;
  over_h.height = 17;
  EXPECT_ERROR(encode_manifest_block_v2(over_h), FormatErrc::invalid_field);

  auto self_cyc = branch;
  self_cyc.children[0].object_id = branch.object_id;
  EXPECT_ERROR(encode_manifest_block_v2(self_cyc), FormatErrc::invalid_field);

  auto overlap = leaf;
  overlap.extents[1].logical_offset = 2048;
  EXPECT_ERROR(encode_manifest_block_v2(overlap), FormatErrc::noncanonical);
}

void test_hfsc_sparse_opcodes() {
  std::size_t v11 = 0, v20_ver = 0, v20_jc = 0, retired = 0, w6 = 0, unass = 0;
  for (std::uint32_t op = 0; op <= 0xFFFFU; ++op) {
    const auto info = classify_hfsc_opcode(static_cast<std::uint16_t>(op));
    switch (info.category) {
      case HfscOpcodeCategory::v11: ++v11; break;
      case HfscOpcodeCategory::v20_versioning: ++v20_ver; break;
      case HfscOpcodeCategory::v20_joint_consensus: ++v20_jc; break;
      case HfscOpcodeCategory::retired_v21: ++retired; break;
      case HfscOpcodeCategory::unassigned: ++unass; break;
      default: ++w6; break;
    }
  }
  CHECK(v11 == 9);
  CHECK(v20_ver == 17);
  CHECK(v20_jc == 1);
  CHECK(retired == 64);
  CHECK(w6 == 26);
  CHECK(unass == 65419);

  RaftCommandV2 cmd;
  cmd.cluster_uuid = filled<16>(0x10);
  cmd.client_uuid = filled<16>(0x20);
  cmd.session_epoch = 1;
  cmd.request_sequence = 7;
  cmd.body = {1, 2, 3};

  // All v2 opcodes 10..27 encode & decode under Community 0x0F
  for (std::uint16_t op = 10; op <= 27; ++op) {
    cmd.opcode = op;
    cmd.required_features =
        (op == 22) ? (kBaseV11Feature | kJointConsensusFeature)
                   : (kBaseV11Feature | kFileVersionControlFeature);
    const auto enc = encode_raft_command_v2(cmd, kCommunityV2FullMask, kCommunityV2FullMask);
    CHECK(enc.has_value());
    const auto dec = decode_raft_command_v2(enc.value(), kCommunityV2FullMask, kCommunityV2FullMask);
    CHECK(dec && dec.value() == cmd);

    // Fails closed if required bit missing in committed_mask
    const std::uint64_t insufficient =
        (op == 22) ? (kBaseV11Feature | kFileVersionControlFeature)
                   : (kBaseV11Feature | kJointConsensusFeature);
    EXPECT_ERROR(decode_raft_command_v2(enc.value(), kCommunityV2FullMask, insufficient),
                 FormatErrc::unsupported_feature);
  }

  // Craft raw frames for retired 0x0200, Wave-6 0x0080/0x0323, unassigned 0x0000/0x001C/0xFFFF
  auto make_raw_cmd = [&](std::uint16_t op, std::uint64_t req_feat) {
    return detail::encode_framed_with(
        kRaftCommandMagic, {2, 0}, detail::kRaftFixedPayloadSize, [&](Writer& w) {
          w.fixed(cmd.cluster_uuid);
          w.fixed(cmd.client_uuid);
          w.u64(1);
          w.u64(1);
          w.u16(op);
          w.u64(req_feat);
          w.u32(0);
        });
  };
  EXPECT_ERROR(decode_raft_command_v2(make_raw_cmd(0x0200, 0), kWave6V22FullMask, kWave6V22FullMask),
               FormatErrc::unsupported_feature);
  EXPECT_ERROR(decode_raft_command_v2(make_raw_cmd(0x023F, 0), kWave6V22FullMask, kWave6V22FullMask),
               FormatErrc::unsupported_feature);
  EXPECT_ERROR(decode_raft_command_v2(make_raw_cmd(0x0080, 0), kCommunityV2FullMask, kCommunityV2FullMask),
               FormatErrc::unsupported_feature);
  EXPECT_ERROR(decode_raft_command_v2(make_raw_cmd(0x0323, 0), kCommunityV2FullMask, kCommunityV2FullMask),
               FormatErrc::unsupported_feature);
  EXPECT_ERROR(decode_raft_command_v2(make_raw_cmd(0x0000, 0), kWave6V22FullMask, kWave6V22FullMask),
               FormatErrc::unknown_command);
  EXPECT_ERROR(decode_raft_command_v2(make_raw_cmd(28, 0), kWave6V22FullMask, kWave6V22FullMask),
               FormatErrc::unknown_command);
  EXPECT_ERROR(decode_raft_command_v2(make_raw_cmd(0x0084, 0), kWave6V22FullMask, kWave6V22FullMask),
               FormatErrc::unknown_command);
  EXPECT_ERROR(decode_raft_command_v2(make_raw_cmd(0xFFFF, 0), kWave6V22FullMask, kWave6V22FullMask),
               FormatErrc::unknown_command);
}

void test_placement_map_1024_and_signature() {
  const auto kp = deterministic_key(0xC3);
  const auto wrong_kp = deterministic_key(0xD4);
  PlacementMap map;
  map.cluster_uuid = filled<16>(0x10);
  map.placement_epoch = 5;
  map.committed_raft_index = 123;
  map.required_format_features = kBaseV11Feature;
  map.signer_uuid = filled<16>(0x20);
  map.entries.reserve(kMaximumPlacementEntries);
  for (std::uint16_t i = 0; i != kMaximumPlacementEntries; ++i) {
    PlacementEntry e{};
    e.node_uuid[0] = static_cast<Byte>((i >> 8U) & 0xFFU);
    e.node_uuid[1] = static_cast<Byte>(i & 0xFFU);
    e.node_uuid[15] = 1;
    e.device_uuid[0] = static_cast<Byte>((i >> 8U) & 0xFFU);
    e.device_uuid[1] = static_cast<Byte>(i & 0xFFU);
    e.device_uuid[15] = 2;
    e.failure_domain_uuid[0] = static_cast<Byte>((i % 8U) + 1U);
    e.capacity_bytes = 10'000'000'000ULL;
    e.available_bytes = 8'000'000'000ULL;
    e.weight = 100;
    e.state = PlacementState::eligible;
    map.entries.push_back(e);
  }
  const auto signed_map = sign_placement_map(map, kp.seed.view());
  CHECK(signed_map.has_value());
  const auto enc = encode_placement_map(signed_map.value());
  CHECK(enc.has_value());
  const auto dec = decode_placement_map_verified(enc.value(), kp.public_key, kBaseV11Feature);
  CHECK(dec && dec.value() == signed_map.value());
  EXPECT_ERROR(decode_placement_map_verified(enc.value(), wrong_kp.public_key, kBaseV11Feature),
               FormatErrc::invalid_field);

  // Duplicate device_uuid caught in O(E log E)
  auto dup = signed_map.value();
  dup.entries[1023].device_uuid = dup.entries[0].device_uuid;
  EXPECT_ERROR(encode_placement_map(dup), FormatErrc::invalid_field);
}

void test_single_allocation_v2_encoders() {
  std::size_t allocs = 0;

  // 1. HFSP v2.0
  PersistentHeaderV2 hfsp;
  hfsp.cluster_uuid = filled<16>(0x11);
  hfsp.object_id = filled<32>(0x22);
  hfsp.data_generation = 42;
  hfsp.extent_index = 7;
  hfsp.layout_epoch = 3;
  hfsp.k = 3;
  hfsp.m = 1;
  hfsp.shard_index = 2;
  hfsp.codec = Codec::xor_p;
  hfsp.logical_length = 3U * 4096U;
  hfsp.payload_length = 4096U;
  hfsp.payload_blake3 = filled<32>(0x33);
  hfsp.required_format_features =
      kBaseV11Feature | kAuthenticatedReceiptV2Feature;
  const auto hfsp_enc =
      measure_allocs(allocs, [&] { return encode_persistent_v2(hfsp); });
  CHECK(hfsp_enc.has_value());
  CHECK(allocs <= 1);

  // 2. HFSR v2.0 + zero-alloc signing digest + wire parity
  const auto kp = deterministic_key(0xA1);
  DurableReceiptV2 r;
  r.cluster_uuid = filled<16>(0x10);
  r.object_id = filled<32>(0x20);
  r.data_generation = 9;
  r.extent_index = 1;
  r.layout_epoch = 4;
  r.storage_node_uuid = filled<16>(0x30);
  r.device_uuid = filled<16>(0x40);
  r.shard_index = 1;
  r.k = 3;
  r.m = 1;
  r.payload_length = 65536;
  r.payload_blake3 = filled<32>(0x50);
  r.seal_sequence = 1001;
  r.signer_key_epoch = 7;
  const auto r_digest =
      measure_allocs(allocs, [&] { return receipt_v2_signing_digest(r); });
  CHECK(r_digest.has_value());
  CHECK(allocs == 0);
  const auto signed_r = sign_receipt_v2(r, kp.seed.view()).value();
  const auto hfsr_enc =
      measure_allocs(allocs, [&] { return encode_receipt_v2(signed_r); });
  CHECK(hfsr_enc.has_value());
  CHECK(allocs <= 1);
  {
    crypto::Blake3Hasher h;
    h.update(std::string_view{"HFSR-v2\0", 8});
    h.update(std::span<const Byte>(hfsr_enc.value())
                 .subspan(detail::kFramePrefixSize, kReceiptV2SignedPrefixSize));
    CHECK(r_digest.value() == h.finalize());
  }

  // 3. HFVR v2.0 + zero-alloc version id digest
  VersionRecordV2 v;
  v.origin_cluster_uuid = filled<16>(0x12);
  v.ino = 10001;
  v.inode_gen = 3;
  v.data_gen = 5;
  v.parent_vid = filled<32>(0x21);
  v.origin_vid = filled<32>(0x22);
  v.manifest_root = filled<32>(0x23);
  v.logical_bytes = 123456;
  v.content_digest = filled<32>(0x24);
  v.created_seq = 888;
  v.created_ns = 1700000000000000ULL;
  v.uid = 1000;
  v.gid = 1000;
  v.mode = 0100644;
  v.immutable_flags = 1;
  const auto vid =
      measure_allocs(allocs, [&] { return compute_version_id_v2(v); });
  CHECK(vid.has_value());
  CHECK(allocs == 0);
  const auto hfvr_enc =
      measure_allocs(allocs, [&] { return encode_version_record_v2(v); });
  CHECK(hfvr_enc.has_value());
  CHECK(allocs <= 1);

  // 4. HFVH v2.0
  VersionHistoryBlockV2 block;
  block.prev_block_id = filled<32>(0x77);
  block.records = {v, v};
  block.records[1].data_gen = 6;
  block.records[1].created_seq = 889;
  block.records[1].parent_vid = vid.value();
  const auto hfvh_enc =
      measure_allocs(allocs, [&] { return encode_version_history_v2(block); });
  CHECK(hfvh_enc.has_value());
  CHECK(allocs <= 1);

  // 5. HFGP v2.0 + zero-alloc proof digest + wire parity + QuorumCertV21
  const auto k1 = deterministic_key(0x01);
  const auto k2 = deterministic_key(0x02);
  const Uuid cluster_id = filled<16>(0x44);
  const Digest256 old_cfg_digest = filled<32>(0x55);
  GcProofV2 gc;
  gc.cluster_epoch = 12;
  gc.frozen_seq = 500;
  gc.target_content_id = filled<32>(0x77);
  gc.target_generation = 4;
  gc.grace_epoch = 13;
  for (auto& f : gc.ref_fences) {
    f.checked_at_sequence = 500;
    f.references = 0;
  }
  gc.blake3_proof =
      measure_allocs(allocs, [&] { return compute_gc_proof_v2_digest(gc); });
  CHECK(allocs == 0);
  QuorumCertV21 qc;
  qc.cert_kind = QuorumCertKind::cft_single;
  qc.purpose_tag = QuorumPurposeTag::gc_erase_v20;
  qc.old_quorum_min = 2;
  qc.cluster_uuid = cluster_id;
  qc.authority_epoch = 12;
  qc.raft_term = 5;
  qc.committed_index = 900;
  qc.config_epoch = 2;
  qc.old_config_digest = old_cfg_digest;
  qc.target_digest = compute_gc_proof_v2_target_digest(
      cluster_id, old_cfg_digest, qc.committed_index, gc.blake3_proof);
  qc.signers.push_back(
      sign_quorum_cert_entry(qc, 1, 10, kQuorumRoleOld, k1.seed.view()).value());
  qc.signers.push_back(
      sign_quorum_cert_entry(qc, 2, 10, kQuorumRoleOld, k2.seed.view()).value());
  gc.quorum_cert = qc;
  const auto qc_enc = measure_allocs(
      allocs, [&] { return encode_quorum_cert_v21(qc, kCommunityV2FullMask); });
  CHECK(qc_enc.has_value());
  CHECK(allocs <= 1);
  const auto hfgp_enc = measure_allocs(
      allocs, [&] { return encode_gc_proof_v2(gc, kCommunityV2FullMask); });
  CHECK(hfgp_enc.has_value());
  CHECK(allocs <= 1);
  {
    crypto::Blake3Hasher h;
    h.update(std::string_view{"HFGP-PROOF-v2\0", 14});
    h.update(std::span<const Byte>(hfgp_enc.value())
                 .subspan(detail::kFramePrefixSize, kGcProofV2PrefixSize));
    CHECK(gc.blake3_proof == h.finalize());
  }

  // 6. HFMB v2.0 (leaf and branch)
  ManifestBlockV2 leaf;
  leaf.kind = ManifestBlockKindV2::leaf;
  leaf.height = 0;
  leaf.object_id = filled<32>(0x31);
  leaf.logical_begin = 0;
  leaf.logical_end = 4096;
  leaf.extents.push_back({filled<32>(0x41), 100, 0, 4096, filled<32>(0x51)});
  const auto hfmb_leaf_enc =
      measure_allocs(allocs, [&] { return encode_manifest_block_v2(leaf); });
  CHECK(hfmb_leaf_enc.has_value());
  CHECK(allocs <= 1);

  ManifestBlockV2 branch;
  branch.kind = ManifestBlockKindV2::branch;
  branch.height = 1;
  branch.object_id = filled<32>(0x99);
  branch.logical_begin = 0;
  branch.logical_end = 4096;
  branch.children.push_back({leaf.object_id, 0, 0, 4096});
  const auto hfmb_branch_enc =
      measure_allocs(allocs, [&] { return encode_manifest_block_v2(branch); });
  CHECK(hfmb_branch_enc.has_value());
  CHECK(allocs <= 1);

  // 7. HFSC v2.0
  RaftCommandV2 cmd;
  cmd.cluster_uuid = filled<16>(0x10);
  cmd.client_uuid = filled<16>(0x20);
  cmd.session_epoch = 1;
  cmd.request_sequence = 7;
  cmd.opcode = static_cast<std::uint16_t>(RaftCommandKindV2::commit_version);
  cmd.required_features = kBaseV11Feature | kFileVersionControlFeature;
  cmd.body = {1, 2, 3, 4};
  const auto hfsc_enc = measure_allocs(allocs, [&] {
    return encode_raft_command_v2(cmd, kCommunityV2FullMask,
                                  kCommunityV2FullMask);
  });
  CHECK(hfsc_enc.has_value());
  CHECK(allocs <= 1);
}

}  // namespace

int main() {
  test_single_alloc_writer_and_primitives();
  test_feature_lattice_and_compatibility();
  test_hfsp_v2();
  test_hfsr_v2_ed25519();
  test_hfvr_and_hfvh_v2();
  test_hfgp_quorum_cert_and_legacy_gcp();
  test_hfmb_v2();
  test_hfsc_sparse_opcodes();
  test_placement_map_1024_and_signature();
  test_single_allocation_v2_encoders();

  if (failures != 0) {
    std::cerr << failures << " v2 format contract check(s) failed\n";
    return 1;
  }
  std::cout << "HarnessFS v2 format contracts: ok\n";
  return 0;
}
