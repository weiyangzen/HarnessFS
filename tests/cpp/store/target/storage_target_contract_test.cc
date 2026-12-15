#include <harnessfs/store/target/storage_target.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>
#include <system_error>
#include <vector>
#include <unistd.h>

namespace target = harnessfs::store::target;
namespace segment = harnessfs::store::segment;
namespace ports = harnessfs::platform::ports;
namespace format = harnessfs::format;
namespace crypto = harnessfs::platform::crypto;

namespace {

int failures = 0;
void expect(bool cond, std::string_view msg) {
  if (!cond) { std::cerr << "FAIL: " << msg << '\n'; ++failures; }
}

struct TempDir {
  std::filesystem::path p;
  TempDir() {
    std::array<char, 64> pat{};
    constexpr std::string_view k = "/tmp/hfs-target-contract-XXXXXX";
    std::copy(k.begin(), k.end(), pat.begin());
    const char* r = ::mkdtemp(pat.data());
    if (!r) std::exit(2);
    p = r;
  }
  ~TempDir() { std::error_code ec; std::filesystem::remove_all(p, ec); }
  const std::filesystem::path& path() const noexcept { return p; }
};

template <std::size_t N>
std::array<ports::Byte, N> make_bytes(std::uint8_t seed) {
  std::array<ports::Byte, N> out{};
  for (std::size_t i = 0; i < N; ++i) out[i] = static_cast<ports::Byte>(seed + i * 13U);
  return out;
}

class MockAuthPort final : public ports::CapabilityAuthPort {
 public:
  MockAuthPort(const crypto::Ed25519KeyPair& kp, std::uint64_t epoch) : kp_(kp), epoch_(epoch) {}
  ports::Status register_key_role(const ports::ScopedKeyDescriptor&) override { return {}; }
  ports::Status revoke_issuer(const ports::Digest256&, std::uint64_t) override { return {}; }
  ports::Result<ports::VerifiedCapabilityView> verify_capability(std::span<const ports::Byte>, std::uint64_t, const ports::AuthorityScope&) override {
    return ports::Result<ports::VerifiedCapabilityView>::failure(ports::PortErrc::unauthenticated);
  }
  ports::Status check_and_mark_replay(std::span<const ports::Byte, 16>, std::uint64_t, std::uint64_t) override { return {}; }
  ports::Result<format::DurableReceiptV2> sign_receipt_v2(const format::DurableReceiptV2& u) override {
    auto r = u; r.signer_key_epoch = epoch_;
    auto s = format::sign_receipt_v2(r, kp_.seed.view());
    return s ? ports::Result<format::DurableReceiptV2>::success(std::move(s).value()) : ports::Result<format::DurableReceiptV2>::failure(ports::PortErrc::internal_error);
  }
  ports::Status verify_receipt_v2(const format::DurableReceiptV2& r) const override {
    if (r.signer_key_epoch != epoch_) return ports::Status::failure(ports::PortErrc::revoked_key);
    return format::verify_receipt_v2_signature(r, kp_.public_key) ? ports::Status::success() : ports::Status::failure(ports::PortErrc::unauthenticated);
  }
  ports::Status verify_quorum_cert_v21(const ports::QuorumCertVerifyInput& in) const override {
    auto e = format::verify_quorum_cert_v21(in.cert, in.expected_payload_digest, in.old_config, in.new_config, in.committed_features);
    return e.code == format::FormatErrc::none ? ports::Status::success() : ports::Status::failure(ports::PortErrc::permission_denied);
  }
  ports::Status authorize_fenced_action(const ports::VerifiedCapabilityView&, ports::CapabilityOperation, std::uint64_t) const override { return {}; }
  ports::ReplayLedgerStats replay_stats() const noexcept override { return {}; }
 private:
  const crypto::Ed25519KeyPair& kp_;
  std::uint64_t epoch_;
};

class MockRaftPort final : public ports::RaftLogPort {
 public:
  bool allow{true};
  std::uint64_t proposals{0};
  ports::Status verify_read_barrier(const ports::AuthorityScope&, std::uint64_t) const override { return allow ? ports::Status::success() : ports::Status::failure(ports::PortErrc::stale_term); }
  ports::Status verify_quorum_proof(const ports::QuorumProof&, std::uint64_t) const override { return allow ? ports::Status::success() : ports::Status::failure(ports::PortErrc::stale_term); }
  bool is_leader(const ports::AuthorityScope&) const noexcept override { return allow; }
  ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest&) override {
    return allow ? ports::Result<ports::RaftProposeResult>::success({++proposals, 1, {}}) : ports::Result<ports::RaftProposeResult>::failure(ports::PortErrc::quorum_unavailable);
  }
  ports::Result<ports::RaftProgressSnapshot> current_progress(const ports::AuthorityScope&) const override { return ports::Result<ports::RaftProgressSnapshot>::success({}); }
  ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override { return proposals; }
  ports::Result<ports::RaftLogIndex> submit_trust_command(const ports::AuthorityScope&, std::span<const ports::Byte>) override { return ports::Result<ports::RaftLogIndex>::success(1); }
  ports::Result<ports::RaftLogIndex> submit_joint_config(const ports::AuthorityScope&, std::span<const ports::Byte>) override { return ports::Result<ports::RaftLogIndex>::success(1); }
  ports::Result<format::QuorumCertV21> certify_quorum_cert(const ports::AuthorityScope&, const format::QuorumCertV21& t) override { return ports::Result<format::QuorumCertV21>::success(t); }
};

ports::StageShardRequest make_stage_req(const ports::Uuid& cluster, const ports::StorageObjectKey& key,
                                        const ports::StorageShardTarget& tgt, std::span<const ports::Byte> payload,
                                        std::uint64_t layout_epoch, std::uint8_t k, std::uint8_t m, std::uint32_t logical_len) {
  ports::StageShardRequest req{};
  req.cluster_uuid = cluster; req.key = key; req.target = tgt;
  req.payload = payload; req.layout_epoch = layout_epoch;
  req.header.cluster_uuid = cluster; req.header.object_id = key.content_id;
  req.header.data_generation = key.generation; req.header.extent_index = key.extent_index;
  req.header.layout_epoch = layout_epoch; req.header.k = k; req.header.m = m;
  req.header.shard_index = key.shard_index;
  req.header.codec = (k == 1 && m == 1) ? format::Codec::rep2 : format::Codec::reed_solomon_pq;
  req.header.logical_length = logical_len;
  req.header.payload_length = static_cast<std::uint32_t>(payload.size());
  req.header.payload_blake3 = crypto::blake3_256(payload);
  return req;
}

ports::EraseProofRequest make_erase_req(
    const ports::StorageObjectKey& key, const ports::Uuid& cluster,
    const ports::Uuid& cell, const ports::Digest256& scope_id,
    const format::ResolvedVoterConfig& old_cfg,
    const std::optional<format::ResolvedVoterConfig>& new_cfg,
    const crypto::Ed25519KeyPair& old_kp,
    const crypto::Ed25519KeyPair* new_kp) {
  ports::EraseProofRequest er{};
  er.key = key; er.gc_proof.cluster_epoch = 1; er.gc_proof.frozen_seq = 12;
  er.gc_proof.target_content_id = key.content_id; er.gc_proof.target_generation = key.generation;
  er.gc_proof.grace_epoch = 2;
  for (auto& f : er.gc_proof.ref_fences) { f.checked_at_sequence = 12; f.references = 0; }
  er.gc_proof.blake3_proof = format::compute_gc_proof_v2_digest(er.gc_proof);
  auto& qc = er.gc_proof.quorum_cert;
  qc.cert_kind = new_kp ? format::QuorumCertKind::cft_joint_old_new : format::QuorumCertKind::cft_single;
  qc.purpose_tag = format::QuorumPurposeTag::gc_erase_v20;
  qc.old_quorum_min = 1; qc.new_quorum_min = new_kp ? 1 : 0;
  qc.cluster_uuid = cluster; qc.cell_uuid = cell; qc.authority_scope_id = scope_id;
  qc.authority_epoch = 1; qc.raft_term = 3; qc.committed_index = 99; qc.config_epoch = new_kp ? 2 : 1;
  qc.old_config_digest = old_cfg.config_digest;
  if (new_cfg) qc.new_config_digest = new_cfg->config_digest;
  qc.target_digest = format::compute_gc_proof_v2_target_digest(qc.cluster_uuid, qc.old_config_digest, qc.committed_index, er.gc_proof.blake3_proof);
  const auto qd = format::quorum_cert_signing_digest(qc);
  auto s_old = crypto::ed25519_sign(old_kp.seed, std::span<const crypto::Byte>(qd));
  expect(static_cast<bool>(s_old), "old quorum signer signs");
  qc.signers.push_back({1, 2, format::kQuorumRoleOld, s_old.value()});
  if (new_kp) {
    auto s_new = crypto::ed25519_sign(new_kp->seed, std::span<const crypto::Byte>(qd));
    expect(static_cast<bool>(s_new), "new quorum signer signs");
    qc.signers.push_back({2, 3, format::kQuorumRoleNew, s_new.value()});
  }
  er.quorum_cert = qc;
  return er;
}

void end_to_end_storage_target_lifecycle() {
  TempDir tmp;
  auto receipt_kp = crypto::ed25519_from_seed(make_bytes<32>(0x33));
  auto voter_old_kp = crypto::ed25519_from_seed(make_bytes<32>(0x44));
  auto voter_new_kp = crypto::ed25519_from_seed(make_bytes<32>(0x55));
  expect(receipt_kp && voter_old_kp && voter_new_kp, "test keypairs created");
  if (!receipt_kp || !voter_old_kp || !voter_new_kp) return;

  MockAuthPort auth(receipt_kp.value(), 17);
  MockRaftPort raft;
  format::ResolvedVoterConfig old_cfg{make_bytes<32>(0x41), {{1, 2, voter_old_kp.value().public_key, false}}};
  format::ResolvedVoterConfig new_cfg{make_bytes<32>(0x42), {{2, 3, voter_new_kp.value().public_key, false}}};
  const auto cluster = make_bytes<16>(0x11), cell = make_bytes<16>(0x12);
  const auto scope_id = make_bytes<32>(0x13);
  auto make_cfg = [&]() {
    target::LocalStorageTargetConfig cfg{tmp.path() / "segments", tmp.path() / "index", tmp.path() / "locator"};
    cfg.pg_count = 4; cfg.signer_key_epoch = 17; cfg.auth = &auth; cfg.raft_log = &raft;
    cfg.authority_scope = ports::AuthorityScope{cluster, cell, scope_id, 1};
    cfg.old_voter_config = old_cfg; cfg.new_voter_config = new_cfg;
    return cfg;
  };

  const ports::StorageObjectKey obj_key_s0{make_bytes<32>(0x71), 3, 0, 0};
  const ports::StorageObjectKey obj_key_s1{make_bytes<32>(0x71), 3, 0, 1};
  const ports::StorageShardTarget tgt0{make_bytes<16>(0x81), make_bytes<16>(0x91)};
  const ports::StorageShardTarget tgt1{make_bytes<16>(0x82), make_bytes<16>(0x92)};
  ports::Bytes large_payload(segment::kMaximumRecordSize, 0xAB);
  for (std::size_t i = 0; i < large_payload.size(); i += 4096) large_payload[i] = static_cast<ports::Byte>(i >> 12U);
  ports::Bytes small_payload(segment::kMaximumRecordSize, 0xCD);
  std::uint64_t seg0 = 0, seg1 = 0;

  {
    auto t_res = target::LocalStorageTarget::open(make_cfg());
    expect(static_cast<bool>(t_res), "LocalStorageTarget opens");
    if (!t_res) return;
    auto& st = *t_res.value();
    const auto req0 = make_stage_req(cluster, obj_key_s0, tgt0, large_payload, 5, 1, 1, static_cast<std::uint32_t>(large_payload.size()));
    const auto req1 = make_stage_req(cluster, obj_key_s1, tgt1, small_payload, 5, 1, 1, static_cast<std::uint32_t>(small_payload.size()));
    auto unstaged = st.seal_shard(req0);
    expect(!unstaged && unstaged.error().code == ports::PortErrc::not_found, "unstaged seal fails closed");
    expect(st.stage_shard(req0) && st.stage_shard(req1) && st.staged_count() == 2, "stage_shard succeeds");
    auto sealed0 = st.seal_shard(req0), sealed1 = st.seal_shard(req1);
    expect(sealed0 && sealed1, "both 4MiB k=1 shards seal");
    if (!sealed0 || !sealed1) return;
    seg0 = sealed0.value().segment_id; seg1 = sealed1.value().segment_id;
    expect(static_cast<bool>(st.verify_receipt(sealed0.value().receipt_v2)), "sealed HFSR v2 receipt verifies");
    auto rd0 = st.read_shard({obj_key_s0, 5, true});
    expect(rd0 && rd0.value().payload == large_payload && rd0.value().header.layout_epoch == 5, "4MiB k=1 companion shard reads identically");
    auto stale_rd = st.read_shard({obj_key_s0, 4, true});
    expect(!stale_rd && stale_rd.error().code == ports::PortErrc::stale_epoch, "read_shard checks expected_layout_epoch");
    ports::LocatorRecord loc_rec{obj_key_s0, 5, {sealed0.value(), sealed1.value()}};
    expect(st.publish_locator(loc_rec) && raft.proposals == 1, "publish_locator commits via Raft + journal");
    auto got_loc = st.lookup_locator(obj_key_s0);
    expect(got_loc && got_loc.value().sealed_shards.size() == 2 &&
               got_loc.value().sealed_shards[0].receipt_v2.signer_key_epoch == 17, "lookup_locator returns HFSR v2 receipts");
    expect(static_cast<bool>(st.checkpoint_all()), "checkpoint_all succeeds");
  }
  {
    auto t2_res = target::LocalStorageTarget::open(make_cfg());
    expect(static_cast<bool>(t2_res), "LocalStorageTarget reopens");
    if (!t2_res) return;
    auto& st2 = *t2_res.value();
    auto got_loc = st2.lookup_locator(obj_key_s0);
    expect(got_loc && got_loc.value().sealed_shards.size() == 2 &&
               static_cast<bool>(st2.verify_receipt(got_loc.value().sealed_shards[1].receipt_v2)), "restarted target preserves signed HFSR v2 receipts");
    const ports::StorageObjectKey inline_key{make_bytes<32>(0x77), 1, 0, 0};
    const ports::Bytes inline_bytes(16384, 0x5E);
    const auto req_inline = make_stage_req(cluster, inline_key, tgt0, inline_bytes, 6, 1, 1, static_cast<std::uint32_t>(inline_bytes.size()));
    expect(st2.stage_shard(req_inline) && st2.seal_shard(req_inline), "inline shard stages and seals");
    auto rd_inline = st2.read_shard({inline_key, 6, true});
    expect(rd_inline && rd_inline.value().payload == inline_bytes, "inline shard reads byte-identically");

    auto er = make_erase_req(obj_key_s0, cluster, cell, scope_id, old_cfg, new_cfg, voter_old_kp.value(), &voter_new_kp.value());

    auto bad_er = er; bad_er.quorum_cert.signers[0].ed25519_sig[0] ^= 0xFFU;
    auto bad_res = st2.erase(bad_er);
    expect(!bad_res && bad_res.error().code == ports::PortErrc::permission_denied, "erase rejects tampered quorum_cert");
    expect(static_cast<bool>(st2.erase(er)), "joint-quorum erase succeeds");
    auto after_er = st2.lookup_locator(obj_key_s0);
    expect(!after_er && after_er.error().code == ports::PortErrc::not_found, "lookup_locator returns not_found after erase");
    expect(st2.forget_segment(seg0) && st2.forget_segment(seg1), "forget_segment succeeds");
    auto after_forget = st2.read_shard({obj_key_s0, 5, true});
    expect(!after_forget && after_forget.error().code == ports::PortErrc::not_found, "read_shard returns not_found after forget_segment");
  }
}

void multi_extent_companion_to_inline_and_signer_check() {
  TempDir tmp;
  auto rkp = crypto::ed25519_from_seed(make_bytes<32>(0x61));
  auto vkp = crypto::ed25519_from_seed(make_bytes<32>(0x62));
  expect(rkp && vkp, "regression keypairs created");
  if (!rkp || !vkp) return;
  MockAuthPort auth(rkp.value(), 9);
  format::ResolvedVoterConfig vcfg{make_bytes<32>(0x63), {{1, 2, vkp.value().public_key, false}}};
  const auto cluster = make_bytes<16>(0x21), cell = make_bytes<16>(0x22);
  const auto scope_id = make_bytes<32>(0x23);
  const ports::StorageShardTarget tgt0{make_bytes<16>(0x31), make_bytes<16>(0x41)};
  const ports::StorageShardTarget tgt1{make_bytes<16>(0x32), make_bytes<16>(0x42)};

  // Missing signer fails before erasing staged or writing segment.
  {
    target::LocalStorageTargetConfig nosig{tmp.path() / "ns_seg", tmp.path() / "ns_idx", tmp.path() / "ns_loc"};
    auto nt = target::LocalStorageTarget::open(nosig);
    expect(static_cast<bool>(nt), "unsigned target opens");
    if (nt) {
      const ports::Bytes p(128, 0x11);
      const auto req = make_stage_req(cluster, {make_bytes<32>(0x91), 1, 0, 0}, tgt0, p, 1, 1, 1, 128);
      expect(static_cast<bool>(nt.value()->stage_shard(req)), "stage succeeds without signer");
      auto sr = nt.value()->seal_shard(req);
      expect(!sr && sr.error().code == ports::PortErrc::unauthenticated && nt.value()->staged_count() == 1 &&
                 std::filesystem::is_empty(nosig.segment_directory),
             "seal_shard checks signer before erasing staged or writing segment");
    }
  }

  target::LocalStorageTargetConfig cfg{tmp.path() / "seg", tmp.path() / "idx", tmp.path() / "loc"};
  cfg.pg_count = 4; cfg.signer_key_epoch = 9; cfg.auth = &auth; cfg.old_voter_config = vcfg;
  auto t_res = target::LocalStorageTarget::open(cfg);
  expect(static_cast<bool>(t_res), "regression target opens");
  if (!t_res) return;
  auto& st = *t_res.value();

  auto stage_and_seal = [&](const ports::StorageObjectKey& k, const ports::StorageShardTarget& tgt,
                            const ports::Bytes& payload, std::uint64_t epoch) {
    const auto req = make_stage_req(cluster, k, tgt, payload, epoch, 1, 1, static_cast<std::uint32_t>(payload.size()));
    const auto staged = st.stage_shard(req);
    return staged ? st.seal_shard(req) : ports::Result<ports::SealedShardInfo>::failure(staged.error());
  };

  const ports::StorageObjectKey ow_key{make_bytes<32>(0xA1), 1, 0, 0};
  const ports::Bytes big(segment::kMaximumRecordSize, 0x5A), tiny(1024, 0x3C);
  expect(stage_and_seal(ow_key, tgt0, big, 1) && stage_and_seal(ow_key, tgt0, tiny, 2), "companion then inline seals");
  auto rd_ow = st.read_shard({ow_key, 2, true});
  expect(rd_ow && rd_ow.value().payload == tiny, "read_shard returns 1KiB inline after 4MiB companion overwrite");

  const auto cid = make_bytes<32>(0xB1);
  const ports::StorageObjectKey e0_s0{cid, 4, 0, 0}, e0_s1{cid, 4, 0, 1}, e1_s0{cid, 4, 1, 0}, e1_s1{cid, 4, 1, 1};
  const ports::Bytes b0(256, 0x1A), b1(256, 0x2B);
  auto s00 = stage_and_seal(e0_s0, tgt0, b0, 1), s01 = stage_and_seal(e0_s1, tgt1, b0, 1);
  auto s10 = stage_and_seal(e1_s0, tgt0, b1, 1), s11 = stage_and_seal(e1_s1, tgt1, b1, 1);
  expect(s00 && s01 && s10 && s11, "both extents seal");
  if (!s00 || !s01 || !s10 || !s11) return;
  expect(st.publish_locator({e0_s0, 1, {s00.value(), s01.value()}}) &&
             st.publish_locator({e1_s0, 1, {s10.value(), s11.value()}}),
         "publish_locator succeeds for extent 0 and extent 1");
  auto l0 = st.lookup_locator(e0_s0), l1 = st.lookup_locator(e1_s0);
  expect(l0 && l1 && l0.value().key.extent_index == 0 && l1.value().key.extent_index == 1 &&
             l0.value().sealed_shards[0].segment_id == s00.value().segment_id &&
             l1.value().sealed_shards[0].segment_id == s10.value().segment_id,
         "lookup_locator returns distinct shards per extent_index");
  expect(static_cast<bool>(st.erase(make_erase_req(e0_s0, cluster, cell, scope_id, vcfg, std::nullopt, vkp.value(), nullptr))),
         "erase extent 0 succeeds");
  auto after_l0 = st.lookup_locator(e0_s0), after_l1 = st.lookup_locator(e1_s0);
  expect(!after_l0 && after_l0.error().code == ports::PortErrc::not_found &&
             after_l1 && after_l1.value().sealed_shards[0].segment_id == s10.value().segment_id,
         "erasing extent 0 leaves extent 1 intact");
}

}  // namespace

int main() {
  end_to_end_storage_target_lifecycle();
  multi_extent_companion_to_inline_and_signer_check();
  if (failures != 0) { std::cerr << failures << " storage target contract assertion(s) failed\n"; return 1; }
  std::cout << "LocalStorageTarget StorageTargetPort contract passed\n"; return 0;
}
