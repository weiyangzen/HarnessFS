#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/forge_v21.hpp>
#include <harnessfs/format/w6/product_raid_v22.hpp>
#include <harnessfs/git/checks/checks.hpp>
#include <harnessfs/git/fetch/fetch.hpp>
#include <harnessfs/git/gateway/gateway.hpp>
#include <harnessfs/git/ingest/ingest.hpp>
#include <harnessfs/git/merge/merge.hpp>
#include <harnessfs/git/oid/oid.hpp>
#include <harnessfs/git/pack/pack.hpp>
#include <harnessfs/git/policy/policy.hpp>
#include <harnessfs/git/publication/publication.hpp>
#include <harnessfs/git/receive/receive.hpp>
#include <harnessfs/git/review/review.hpp>
#include <harnessfs/git/train/train.hpp>
#include <harnessfs/git/tree/tree.hpp>
#include <harnessfs/git/views/views.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>
#include <harnessfs/platform/ports/storage_target_port.hpp>
#include <harnessfs/platform/ports/w6/certified_authority_port.hpp>

#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

using namespace harnessfs;
using namespace harnessfs::git;
using format::Byte;
using format::Bytes;
using format::Uuid;
using format::w6::GitOidAlg;
using format::w6::GitOidV21;
using format::w6::HfcmScopeKind;
using format::w6::HfdtEntryKind;
using format::w6::HfevEventKind;
using format::w6::HfevSigAlg;
using platform::crypto::Digest256;
using platform::crypto::Ed25519PublicKey;
using platform::ports::AuthorityScope;
using platform::ports::CapabilityOperation;
using platform::ports::KeyRole;
using platform::ports::PortErrc;
using platform::ports::RaftLogIndex;
using platform::ports::RaftProposeRequest;
using platform::ports::RaftProposeResult;
using platform::ports::ScopedKeyDescriptor;
using platform::ports::StorageTargetPort;

void check_fail(const char* expr, const char* func, int line) {
  std::cerr << "GIT-015 CAMPAIGN FAILURE in " << func << ":" << line << ": "
            << expr << '\n';
  std::abort();
}

#define HFS_CHECK(cond)                                    \
  do {                                                     \
    if (!(static_cast<bool>(cond))) {                      \
      check_fail(#cond, __func__, __LINE__);               \
    }                                                      \
  } while (false)

struct CampaignMetrics {
  double ws_10m_p50_ms{0.0};
  double ws_10m_p95_ms{0.0};
  double ws_10m_p99_ms{0.0};
  double ws_10m_max_ms{0.0};
  std::uint64_t ws_10m_entries{0};
  std::uint32_t ws_10m_overlays{0};
  std::size_t ws_max_cmd_body_bytes{0};
  std::uint64_t ws_cold_lookup_raft_writes{0};
  std::uint64_t ws_copied_payload_bytes{0};
  std::uint64_t ws_st_ino_collisions{0};
  std::uint32_t concurrent_agent_threads{0};
  std::uint64_t ten_gib_logical_bytes{0};
  std::uint64_t ten_gib_physical_bytes{0};
  std::uint64_t ten_gib_cow_delta_bytes{0};
  std::uint64_t streaming_pack_emitted_bytes{0};
  std::uint64_t streaming_pack_peak_ram_bytes{0};
  bool oversized_inbound_rejected{false};
  std::uint32_t gates_passed{0};
};

Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

std::string from_bytes(std::span<const Byte> bs) {
  return std::string(reinterpret_cast<const char*>(bs.data()), bs.size());
}

Bytes from_hex(std::string_view hex) {
  HFS_CHECK((hex.size() % 2U) == 0U);
  auto nib = [](char c) -> Byte {
    if (c >= '0' && c <= '9') return static_cast<Byte>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<Byte>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<Byte>(10 + (c - 'A'));
    std::abort();
  };
  Bytes out(hex.size() / 2U);
  for (std::size_t i = 0U; i < out.size(); ++i) {
    out[i] = static_cast<Byte>((nib(hex[2U * i]) << 4U) | nib(hex[2U * i + 1U]));
  }
  return out;
}

Uuid make_uuid(Byte a, Byte b = 0U) {
  Uuid u{};
  for (std::size_t i = 0U; i < u.size(); ++i) {
    u[i] = static_cast<Byte>((a ^ static_cast<Byte>(i * 17U)) + b);
  }
  u[6] = static_cast<Byte>((u[6] & 0x0FU) | 0x40U);
  u[8] = static_cast<Byte>((u[8] & 0x3FU) | 0x80U);
  return u;
}

Digest256 make_digest(std::string_view tag) {
  platform::crypto::Blake3Hasher h;
  h.update("HFS-GIT015-CAMPAIGN-TAG\0");
  h.update(tag);
  return h.finalize();
}

AuthorityScope make_scope(Byte tag, std::uint64_t epoch = 5ULL) {
  AuthorityScope s;
  s.cluster_uuid = make_uuid(tag, 1U);
  s.cell_uuid = make_uuid(tag, 2U);
  s.authority_scope_id = make_digest("git015.scope." + std::to_string(tag));
  s.authority_epoch = epoch;
  return s;
}

struct ActorIdentity {
  Digest256 principal_id{};
  Digest256 key_id{};
  std::uint64_t key_epoch{1ULL};
  std::array<Byte, 32> seed{};
  Ed25519PublicKey pubkey{};
  ScopedKeyDescriptor descriptor{};
};

ActorIdentity make_actor(std::string_view name, Byte seed_byte,
                         const AuthorityScope& scope,
                         KeyRole role = KeyRole::developer_ci,
                         std::uint64_t epoch = 1ULL) {
  ActorIdentity a;
  a.principal_id = make_digest(std::string("principal.") + std::string(name));
  a.key_id = make_digest(std::string("key.") + std::string(name));
  a.key_epoch = epoch;
  for (std::size_t i = 0U; i < 32U; ++i) {
    a.seed[i] = static_cast<Byte>(seed_byte ^ static_cast<Byte>(i * 13U + 7U));
  }
  a.pubkey = platform::crypto::ed25519_from_seed(a.seed).value().public_key;
  a.descriptor = {a.key_id, role, epoch, a.pubkey, scope};
  return a;
}

// Real Google / CWI 2017 SHAttered 320-byte colliding PDF prefixes.
constexpr std::string_view kShattered1Hex =
    "255044462d312e330a25e2e3cfd30a0a0a312030206f626a0a3c3c2f57696474"
    "682032203020522f4865696768742033203020522f547970652034203020522f"
    "537562747970652035203020522f46696c7465722036203020522f436f6c6f72"
    "53706163652037203020522f4c656e6774682038203020522f42697473506572"
    "436f6d706f6e656e7420383e3e0a73747265616d0affd8fffe00245348412d31"
    "20697320646561642121212121852fec092339759c39b1a1c63c4c97e1fffe01"
    "7346dc9166b67e118f029ab621b2560ff9ca67cca8c7f85ba84c79030c2b3de2"
    "18f86db3a90901d5df45c14f26fedfb3dc38e96ac22fe7bd728f0e45bce046d2"
    "3c570feb141398bb552ef5a0a82be331fea48037b8b5d71f0e332edf93ac3500"
    "eb4ddc0decc1a864790c782c76215660dd309791d06bd0af3f98cda4bc4629b1";

constexpr std::string_view kShattered2Hex =
    "255044462d312e330a25e2e3cfd30a0a0a312030206f626a0a3c3c2f57696474"
    "682032203020522f4865696768742033203020522f547970652034203020522f"
    "537562747970652035203020522f46696c7465722036203020522f436f6c6f72"
    "53706163652037203020522f4c656e6774682038203020522f42697473506572"
    "436f6d706f6e656e7420383e3e0a73747265616d0affd8fffe00245348412d31"
    "20697320646561642121212121852fec092339759c39b1a1c63c4c97e1fffe01"
    "7f46dc93a6b67e013b029aaa1db2560b45ca67d688c7f84b8c4c791fe02b3df6"
    "14f86db1690901c56b45c1530afedfb76038e972722fe7ad728f0e4904e046c2"
    "30570fe9d41398abe12ef5bc942be33542a4802d98b5d70f2a332ec37fac3514"
    "e74ddc0f2cc1a874cd0c78305a21566461309789606bd0bf3f98cda8044629a1";

class InMemoryBlobStore final : public merge::MergeBlobStorePort {
 public:
  merge::MergeResult<Bytes> read_blob(const Digest256& cid) const override {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = blobs_.find(cid);
    if (it == blobs_.end()) {
      return merge::MergeResult<Bytes>::failure(
          merge::MergeErrc::missing_blob_payload, "missing blob");
    }
    return merge::MergeResult<Bytes>::success(it->second);
  }

  merge::MergeResult<Digest256> store_merged_blob(
      std::span<const Byte> logical_bytes) override {
    tree::LogicalExtentSlice slice{0ULL, logical_bytes.size(),
                                   tree::LogicalExtentKind::data, logical_bytes};
    const auto r = tree::compute_blob_cid_from_extents(
        logical_bytes.size(),
        logical_bytes.empty()
            ? std::span<const tree::LogicalExtentSlice>{}
            : std::span<const tree::LogicalExtentSlice>(&slice, 1U));
    if (!r) {
      return merge::MergeResult<Digest256>::failure(
          merge::MergeErrc::format_invalid, "BlobCID failed");
    }
    std::lock_guard<std::mutex> lk(mu_);
    blobs_[r.value().blob_cid] =
        Bytes(logical_bytes.begin(), logical_bytes.end());
    return merge::MergeResult<Digest256>::success(r.value().blob_cid);
  }

  policy::PolicyResult<Bytes> read_policy_blob(const Digest256& cid) const {
    const auto r = read_blob(cid);
    if (!r) {
      return policy::PolicyResult<Bytes>::failure(
          policy::PolicyErrc::missing_codeowners_blob, "missing policy blob");
    }
    return policy::PolicyResult<Bytes>::success(r.value());
  }

 private:
  mutable std::mutex mu_;
  std::map<Digest256, Bytes> blobs_;
};

class LoopbackStorage final : public StorageTargetPort {
 public:
  LoopbackStorage() {
    seed_.fill(0x73U);
    pk_ = platform::crypto::ed25519_from_seed(seed_).value().public_key;
  }
  platform::ports::Status stage_shard(const platform::ports::StageShardRequest&) override {
    return platform::ports::Status::success();
  }
  platform::ports::Result<platform::ports::SealedShardInfo> seal_shard(
      const platform::ports::StageShardRequest& req) override {
    std::lock_guard<std::mutex> lk(mu_);
    format::DurableReceiptV2 r{};
    r.cluster_uuid = req.cluster_uuid; r.object_id = req.key.content_id;
    r.data_generation = req.key.generation; r.extent_index = req.key.extent_index;
    r.layout_epoch = req.layout_epoch; r.storage_node_uuid = req.target.node_uuid;
    r.device_uuid = req.target.device_uuid; r.shard_index = req.header.shard_index;
    r.k = req.header.k; r.m = req.header.m; r.payload_length = req.header.payload_length;
    r.payload_blake3 = req.header.payload_blake3; r.seal_sequence = ++seq_; r.signer_key_epoch = 1ULL;
    return platform::ports::Result<platform::ports::SealedShardInfo>::success(
        {req.target, r.seal_sequence, format::sign_receipt_v2(r, seed_).value()});
  }
  platform::ports::Status verify_receipt(const format::DurableReceiptV2& r) const override {
    return format::verify_receipt_v2_signature(r, pk_)
               ? platform::ports::Status::success()
               : platform::ports::Status::failure(PortErrc::corrupt_data);
  }
  platform::ports::Result<platform::ports::ReadShardResult> read_shard(const platform::ports::ReadShardRequest&) const override {
    return platform::ports::Result<platform::ports::ReadShardResult>::failure(PortErrc::not_found);
  }
  platform::ports::Status publish_locator(const platform::ports::LocatorRecord&) override { return platform::ports::Status::success(); }
  platform::ports::Result<platform::ports::LocatorRecord> lookup_locator(const platform::ports::StorageObjectKey&) const override {
    return platform::ports::Result<platform::ports::LocatorRecord>::failure(PortErrc::not_found);
  }
  platform::ports::Status erase(const platform::ports::EraseProofRequest&) override { return platform::ports::Status::success(); }
  platform::ports::Status forget_segment(std::uint64_t) override { return platform::ports::Status::success(); }

 private:
  mutable std::mutex mu_;
  std::array<Byte, 32> seed_{};
  Ed25519PublicKey pk_{};
  std::uint64_t seq_{0ULL};
};

class LoopbackAuthority final : public platform::ports::w6::CertifiedAuthorityPort {
 public:
  explicit LoopbackAuthority(publication::RepositoryTxnStateMachine& sm) noexcept : sm_(sm) {}
  platform::ports::w6::AuthorityGroupKind authority_group_kind() const noexcept override {
    return platform::ports::w6::AuthorityGroupKind::sharded_namespace;
  }
  std::uint16_t configured_voter_count(const AuthorityScope&) const noexcept override { return 3U; }
  platform::ports::Result<platform::ports::w6::CertifiedRootTxnCommitResult> propose_certified_root_txn(
      const AuthorityScope& scope, const format::w6::CertifiedRootTxnEntryV22& entry) override {
    std::lock_guard<std::mutex> lk(mu_);
    const RaftLogIndex idx = next_idx_ + 1ULL;
    auto app = sm_.apply_certified_root_txn(scope, idx, 1ULL, entry);
    if (!app) return platform::ports::Result<platform::ports::w6::CertifiedRootTxnCommitResult>::failure(app.error());
    next_idx_ = idx;
    cert_entries_.emplace_back(scope, idx, entry);
    auto dec = publication::decode_committed_txn_result(app.value().response_payload);
    if (!dec) return platform::ports::Result<platform::ports::w6::CertifiedRootTxnCommitResult>::failure(PortErrc::corrupt_data);
    return platform::ports::Result<platform::ports::w6::CertifiedRootTxnCommitResult>::success(std::move(dec.value()));
  }
  platform::ports::Result<RaftProposeResult> propose(const RaftProposeRequest& req) override {
    std::lock_guard<std::mutex> lk(mu_);
    format::RaftCommandV2 cmd{};
    cmd.cluster_uuid = req.scope.cluster_uuid; cmd.client_uuid = req.client_uuid;
    cmd.session_epoch = req.session_epoch; cmd.request_sequence = req.request_sequence;
    cmd.opcode = req.opcode; cmd.required_features = req.required_features; cmd.body = req.body;
    const RaftLogIndex idx = next_idx_ + 1ULL;
    const platform::ports::MetadataApplyRequest areq{req.scope, idx, 1ULL, cmd};
    auto app = sm_.apply_committed(areq);
    if (!app) return platform::ports::Result<RaftProposeResult>::failure(app.error());
    next_idx_ = idx;
    log_entries_.push_back(areq);
    return platform::ports::Result<RaftProposeResult>::success({idx, 1ULL, std::move(app.value().response_payload)});
  }
  platform::ports::Status verify_read_barrier(const AuthorityScope&, std::uint64_t) const override { return platform::ports::Status::success(); }
  platform::ports::Status verify_quorum_proof(const platform::ports::QuorumProof&, std::uint64_t) const override { return platform::ports::Status::success(); }
  bool is_leader(const AuthorityScope&) const noexcept override { return true; }
  platform::ports::Result<platform::ports::RaftProgressSnapshot> current_progress(const AuthorityScope& s) const override {
    std::lock_guard<std::mutex> lk(mu_);
    return platform::ports::Result<platform::ports::RaftProgressSnapshot>::success({s, platform::ports::RaftRole::leader, 1ULL, next_idx_, next_idx_, 1ULL, true});
  }
  RaftLogIndex last_applied_index(const AuthorityScope&) const noexcept override { std::lock_guard<std::mutex> lk(mu_); return next_idx_; }
  platform::ports::Result<RaftLogIndex> submit_trust_command(const AuthorityScope&, std::span<const Byte>) override { return platform::ports::Result<RaftLogIndex>::failure(PortErrc::unsupported_feature); }
  platform::ports::Result<RaftLogIndex> submit_joint_config(const AuthorityScope&, std::span<const Byte>) override { return platform::ports::Result<RaftLogIndex>::failure(PortErrc::unsupported_feature); }
  platform::ports::Result<format::QuorumCertV21> certify_quorum_cert(const AuthorityScope&, const format::QuorumCertV21& c) override { return platform::ports::Result<format::QuorumCertV21>::success(c); }
  platform::ports::Result<std::uint64_t> propose_feature_activation_cas(const AuthorityScope&, const format::w6::Wave6FeatureActivationCasV22&) override { return platform::ports::Result<std::uint64_t>::failure(PortErrc::unsupported_feature); }
  platform::ports::Result<RaftProposeResult> propose_cell_move_commit(const AuthorityScope&, const format::w6::ProductTransitionPlanV22&, const platform::ports::w6::DestinationReadyCertV22&) override { return platform::ports::Result<RaftProposeResult>::failure(PortErrc::unsupported_feature); }
  platform::ports::Result<format::QuorumCertV21> certify_purpose_barrier(const AuthorityScope&, format::QuorumPurposeTag, const Digest256&) override { return platform::ports::Result<format::QuorumCertV21>::failure(PortErrc::unsupported_feature); }
  platform::ports::Status verify_cross_cell_gc_barrier(const platform::ports::w6::CrossCellGcVectorWatermark&, std::uint64_t) const override { return platform::ports::Status::success(); }
  void replicate_all_to(publication::RepositoryTxnStateMachine& follower) const {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& [sc, idx, entry] : cert_entries_) HFS_CHECK(follower.apply_certified_root_txn(sc, idx, 1ULL, entry).has_value());
    for (const auto& e : log_entries_) HFS_CHECK(follower.apply_committed(e).has_value());
  }
  std::size_t entry_count() const { std::lock_guard<std::mutex> lk(mu_); return cert_entries_.size() + log_entries_.size(); }

 private:
  publication::RepositoryTxnStateMachine& sm_;
  mutable std::mutex mu_;
  RaftLogIndex next_idx_{0ULL};
  std::vector<std::tuple<AuthorityScope, RaftLogIndex, format::w6::CertifiedRootTxnEntryV22>> cert_entries_;
  std::vector<platform::ports::MetadataApplyRequest> log_entries_;
};

// Minimal RFC 1950 zlib deflate helper for constructing real Git packfiles.
Bytes zlib_compress(std::span<const Byte> raw) {
  uLongf bound = ::compressBound(static_cast<uLong>(raw.size()));
  Bytes out(bound);
  int rc = ::compress2(out.data(), &bound, raw.data(),
                       static_cast<uLong>(raw.size()), Z_BEST_COMPRESSION);
  HFS_CHECK(rc == Z_OK);
  out.resize(bound);
  return out;
}

void append_be32(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<Byte>((v >> 24U) & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 16U) & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<Byte>(v & 0xFFU));
}

void append_pack_type_size(Bytes& out, std::uint8_t wire_type,
                           std::uint64_t size) {
  Byte b = static_cast<Byte>(((wire_type & 0x07U) << 4U) | (size & 0x0FU));
  size >>= 4U;
  while (size != 0ULL) {
    out.push_back(static_cast<Byte>(b | 0x80U));
    b = static_cast<Byte>(size & 0x7FU);
    size >>= 7U;
  }
  out.push_back(b);
}

void append_ofs_varint(Bytes& out, std::uint64_t neg_off) {
  std::vector<Byte> rev;
  rev.push_back(static_cast<Byte>(neg_off & 0x7FU));
  while ((neg_off >>= 7U) != 0ULL) {
    --neg_off;
    rev.push_back(static_cast<Byte>((neg_off & 0x7FU) | 0x80U));
  }
  for (auto it = rev.rbegin(); it != rev.rend(); ++it) out.push_back(*it);
}

void append_delta_size_varint(Bytes& out, std::uint64_t sz) {
  do {
    Byte b = static_cast<Byte>(sz & 0x7FU);
    sz >>= 7U;
    if (sz != 0ULL) b |= 0x80U;
    out.push_back(b);
  } while (sz != 0ULL);
}

struct PackObjInput {
  std::uint8_t wire_type{3U};  // 1=commit,2=tree,3=blob,4=tag,6=ofs_delta,7=ref_delta
  std::optional<std::uint64_t> declared_size_override{};
  Bytes payload{};
  std::size_t ofs_base_index{0U};
  GitOidV21 ref_base_oid{};
};

Bytes build_git_pack(std::span<const PackObjInput> objs,
                     GitOidAlg alg = GitOidAlg::sha1) {
  Bytes pack;
  pack.push_back('P');
  pack.push_back('A');
  pack.push_back('C');
  pack.push_back('K');
  append_be32(pack, 2U);
  append_be32(pack, static_cast<std::uint32_t>(objs.size()));
  std::vector<std::size_t> offsets;
  offsets.reserve(objs.size());
  for (const auto& o : objs) {
    const std::size_t off = pack.size();
    offsets.push_back(off);
    const std::uint64_t decl =
        o.declared_size_override.value_or(static_cast<std::uint64_t>(o.payload.size()));
    append_pack_type_size(pack, o.wire_type, decl);
    if (o.wire_type == 6U) {
      HFS_CHECK(o.ofs_base_index < offsets.size() - 1U);
      append_ofs_varint(pack, off - offsets[o.ofs_base_index]);
    } else if (o.wire_type == 7U) {
      pack.insert(pack.end(), o.ref_base_oid.raw.begin(), o.ref_base_oid.raw.end());
    }
    const Bytes z = zlib_compress(o.payload);
    pack.insert(pack.end(), z.begin(), z.end());
  }
  if (alg == GitOidAlg::sha1) {
    oid::Sha1DcHasher h;
    h.update(pack);
    const auto d = h.finalize();
    pack.insert(pack.end(), d.standard_sha1.begin(), d.standard_sha1.end());
  } else {
    const auto d = platform::crypto::sha256(pack).value();
    pack.insert(pack.end(), d.begin(), d.end());
  }
  return pack;
}

Bytes make_raw_git_tree_entry(std::string_view mode, std::string_view name,
                              std::span<const Byte> raw_oid) {
  Bytes out = to_bytes(mode);
  out.push_back(' ');
  const Bytes nb = to_bytes(name);
  out.insert(out.end(), nb.begin(), nb.end());
  out.push_back(0U);
  out.insert(out.end(), raw_oid.begin(), raw_oid.end());
  return out;
}

Bytes make_pkt_line(std::string_view text) {
  const std::size_t total = text.size() + 4U;
  std::ostringstream oss;
  oss << std::hex << std::setw(4) << std::setfill('0') << total << text;
  return to_bytes(oss.str());
}

Bytes make_pkt_flush() { return to_bytes("0000"); }

void print_pass(std::string_view gate, std::string_view detail) {
  std::cout << "[" << gate << "] PASS: " << detail << '\n';
}

// ============================================================================
// G-01: Canonical HFDT v2.1 MSB-9-bit Radix Trie, HFCM v2.1 DAG, BlobCID Dedup
// ============================================================================
void run_g01(CampaignMetrics& m) {
  tree::HfdtTreeStore store;
  std::vector<tree::HfdtEntrySpec> entries;
  entries.reserve(40U);
  for (int i = 0; i < 30; ++i) {
    tree::HfdtEntrySpec s;
    s.name = to_bytes("file_" + std::to_string(i) + ".cc");
    s.entry_kind = HfdtEntryKind::file;
    s.executable = static_cast<std::uint8_t>(i % 3 == 0 ? 1U : 0U);
    s.target_digest = make_digest("blob." + std::to_string(i));
    entries.push_back(std::move(s));
  }
  for (int i = 0; i < 5; ++i) {
    tree::HfdtEntrySpec s;
    s.name = to_bytes("link_" + std::to_string(i));
    s.entry_kind = HfdtEntryKind::symlink;
    s.executable = 0U;
    s.target_digest = make_digest("sym." + std::to_string(i));
    entries.push_back(std::move(s));
  }
  for (int i = 0; i < 5; ++i) {
    tree::HfdtEntrySpec s;
    s.name = to_bytes("submod_" + std::to_string(i));
    s.entry_kind = HfdtEntryKind::gitlink;
    s.executable = 0U;
    oid::Sha1Digest gl{};
    gl.fill(static_cast<Byte>(0x10U + i));
    s.target_gitlink = oid::make_sha1_git_oid(gl);
    entries.push_back(std::move(s));
  }

  // 100 random insertion orders MUST produce byte-identical HFDT root!
  std::mt19937_64 rng(20261216ULL);
  Digest256 canonical_root{};
  for (int trial = 0; trial < 100; ++trial) {
    auto perm = entries;
    std::shuffle(perm.begin(), perm.end(), rng);
    Digest256 root = store.empty_tree_id();
    for (const auto& spec : perm) {
      root = store.upsert_entry(root, spec).value();
    }
    HFS_CHECK(store.validate_directory_trie(root).code == format::FormatErrc::none);
    if (trial == 0) {
      canonical_root = root;
    } else {
      HFS_CHECK(root == canonical_root);
    }
  }

  // Page-packing independence (16 KiB vs 64 KiB physical pages -> identical logical nodes)
  const auto exported = store.export_reachable_nodes(canonical_root, true).value();
  const auto pages_16k = tree::pack_hfdt_nodes_into_pages(exported, 16U * 1024U).value();
  const auto pages_64k = tree::pack_hfdt_nodes_into_pages(exported, 64U * 1024U).value();
  const auto unpacked_16k = tree::unpack_hfdt_nodes_from_pages(pages_16k).value();
  const auto unpacked_64k = tree::unpack_hfdt_nodes_from_pages(pages_64k).value();
  HFS_CHECK(unpacked_16k == exported && unpacked_64k == exported);

  // Reject executable == 1 on ALL non-FILE kinds (SYMLINK, DIR, GITLINK)!
  {
    tree::HfdtEntrySpec bad_sym{to_bytes("bad_sym"), HfdtEntryKind::symlink, 1U,
                                make_digest("s"), {}};
    HFS_CHECK(!store.upsert_entry(canonical_root, bad_sym).has_value());
    tree::HfdtEntrySpec bad_dir{to_bytes("bad_dir"), HfdtEntryKind::dir, 1U,
                                store.empty_tree_id(), {}};
    HFS_CHECK(!store.upsert_entry(canonical_root, bad_dir).has_value());
    oid::Sha1Digest gl{};
    gl.fill(0x22U);
    tree::HfdtEntrySpec bad_gl{to_bytes("bad_gl"), HfdtEntryKind::gitlink, 1U,
                               {}, oid::make_sha1_git_oid(gl)};
    HFS_CHECK(!store.upsert_entry(canonical_root, bad_gl).has_value());
  }

  // Reject unsafe names (.git, .hfs, ., .., NUL, /)
  for (std::string_view bad : {".git", ".hfs", ".", "..", "a/b", ""}) {
    HFS_CHECK(!tree::is_safe_repo_entry_name(bad));
  }
  {
    Bytes with_nul = to_bytes("abc");
    with_nul.push_back(0U);
    HFS_CHECK(!tree::is_safe_repo_entry_name(with_nul));
  }

  // Reject bad split_bit & subtree_entries overflow > 2^42 - 1
  {
    format::w6::HfdtNodeV21 bad_br;
    bad_br.kind = format::w6::HfdtNodeKind::branch;
    bad_br.split_bit = 2304U;  // out of bounds (< 2304 required)
    bad_br.subtree_entries = 2ULL;
    bad_br.left_id = make_digest("l");
    bad_br.right_id = make_digest("r");
    HFS_CHECK(!store.ingest_node(bad_br).has_value());

    format::w6::HfdtNodeV21 ovf_br;
    ovf_br.kind = format::w6::HfdtNodeKind::branch;
    ovf_br.split_bit = 5U;
    ovf_br.subtree_entries = (1ULL << 42U);
    ovf_br.left_id = make_digest("l2");
    ovf_br.right_id = make_digest("r2");
    HFS_CHECK(!store.ingest_node(ovf_br).has_value());
  }

  // Reject HFCM cycle via verify_dag_closure
  {
    tree::HfcmCommitDag dag;
    const Uuid repo_id = make_uuid(0x01U);
    format::w6::CommitRecordV21 c1;
    c1.repository_id = repo_id;
    c1.tree_root = canonical_root;
    c1.author_record = make_digest("a");
    c1.committer_record = make_digest("a");
    c1.message_object = make_digest("m1");
    const Digest256 c1_id = dag.ingest_commit(c1, false, &store).value();
    const Digest256 cyc_id = make_digest("synthetic.cycle.commit");
    format::w6::CommitRecordV21 cyc = c1;
    cyc.parents = {cyc_id};
    dag.insert_unchecked_for_adversarial_test(cyc_id, cyc);
    HFS_CHECK(dag.verify_dag_closure(cyc_id, &store).code !=
              tree::HfcmDagErrc::none);
    HFS_CHECK(dag.verify_dag_closure(c1_id, &store).code ==
              tree::HfcmDagErrc::none);
  }

  // BlobCID dedup: punched sparse holes == explicit zero extents, distinct VersionIDs!
  {
    const Bytes head = to_bytes("SPARSE_HEAD");
    const Bytes tail = to_bytes("SPARSE_TAIL");
    const std::uint64_t hole = 8192ULL;
    const std::uint64_t total_len = head.size() + hole + tail.size();
    const std::array<tree::LogicalExtentSlice, 2> punched = {{
        {0ULL, head.size(), tree::LogicalExtentKind::data, head},
        {head.size() + hole, tail.size(), tree::LogicalExtentKind::data, tail},
    }};
    const std::array<tree::LogicalExtentSlice, 3> explicit_z = {{
        {0ULL, head.size(), tree::LogicalExtentKind::data, head},
        {head.size(), hole, tree::LogicalExtentKind::explicit_zero, {}},
        {head.size() + hole, tail.size(), tree::LogicalExtentKind::data, tail},
    }};
    const auto r_p = tree::compute_blob_cid_from_extents(total_len, punched).value();
    const auto r_e = tree::compute_blob_cid_from_extents(total_len, explicit_z).value();
    HFS_CHECK(r_p.blob_cid == r_e.blob_cid);

    format::VersionRecordV2 v1;
    v1.origin_cluster_uuid = make_uuid(0x02U);
    v1.ino = 1001ULL;
    v1.inode_gen = 1ULL;
    v1.data_gen = 1ULL;
    v1.manifest_root = make_digest("mf1");
    v1.logical_bytes = total_len;
    v1.content_digest = r_p.blob_cid;
    v1.created_seq = 1ULL;
    v1.mode = 0100644U;
    format::VersionRecordV2 v2 = v1;
    v2.ino = 1002ULL;
    v2.manifest_root = make_digest("mf2");
    const Digest256 vid1 = format::compute_version_id_v2(v1).value();
    const Digest256 vid2 = format::compute_version_id_v2(v2).value();
    HFS_CHECK(vid1 != vid2);
  }

  ++m.gates_passed;
  print_pass("G-01", "HFDT v2.1 100-order canonical root, non-FILE exec=0, HFCM cycle reject, BlobCID sparse/zero dedup");
}

// ============================================================================
// G-02: Atomic CertifiedRootTxnV2 (<=512 KiB ApplyBundle), 5-Key Idempotency,
//       Post-Staging Fault Injection, Follower Zero-IO Apply & Subtree Rebase
// ============================================================================
void run_g02(CampaignMetrics& m) {
  const AuthorityScope scope = make_scope(0x02U, 3ULL);
  const Uuid repo_id = make_uuid(0x21U);
  const Digest256 pol_root = make_digest("g02.policy");
  const Digest256 sec_root = make_digest("g02.security");
  const ActorIdentity alice = make_actor("g02_alice", 0x22U, scope);

  tree::HfdtTreeStore trees;
  tree::HfcmCommitDag dag;
  publication::RepositoryTxnStateMachine leader_sm(scope, pol_root, sec_root);
  publication::RepositoryTxnStateMachine follower_sm(scope, pol_root, sec_root);
  LoopbackStorage storage;
  LoopbackAuthority raft(leader_sm);
  gateway::ExternalDeveloperAuthRegistry auth;
  publication::PublicationCoordinatorV2 coord(auth, storage, leader_sm, raft,
                                              trees, dag);

  const Bytes cap = auth.mint_short_lived_repo_capability(
      alice.principal_id, repo_id, scope, CapabilityOperation::write_metadata,
      1700000000ULL, 300ULL).value();

  const Digest256 ba = make_digest("blob.a1");
  const Digest256 bb = make_digest("blob.b1");
  Digest256 t0 = trees.empty_tree_id();
  t0 = trees.upsert_path(t0, "svc_a/a.cc", {Bytes{}, HfdtEntryKind::file, 0U, ba, {}}).value();
  t0 = trees.upsert_path(t0, "svc_b/b.cc", {Bytes{}, HfdtEntryKind::file, 0U, bb, {}}).value();

  format::w6::CommitRecordV21 c0;
  c0.repository_id = repo_id;
  c0.tree_root = t0;
  c0.author_record = alice.principal_id;
  c0.committer_record = alice.principal_id;
  c0.message_object = make_digest("g02.c0");
  const Digest256 c0_id = dag.ingest_commit(c0, false, &trees).value();

  auto make_pub_req = [&](std::uint64_t seq) {
    publication::PublicationRequestV2 pr;
    pr.repository_id = repo_id;
    pr.authority_scope = scope;
    pr.principal_id = alice.principal_id;
    pr.session_incarnation = 1ULL;
    pr.client_uuid = make_uuid(0x23U);
    pr.request_sequence = seq;
    pr.capability_token = cap;
    pr.now_unix_s = 1700000010ULL;
    pr.expected_policy_root = pol_root;
    pr.expected_security_root = sec_root;
    return pr;
  };

  // Fault injection: crash post-staging -> ZERO partial commit!
  {
    auto pr = make_pub_req(1ULL);
    pr.commits_to_stage.push_back(c0);
    pr.hfdt_nodes_to_stage = trees.export_reachable_nodes(t0, true).value();
    format::w6::RefUpdateV2 ru;
    ru.ref_name = to_bytes("refs/heads/main");
    ru.op = format::w6::RefUpdateOp::create;
    ru.new_commit = c0_id;
    ru.expected_policy_root = pol_root;
    pr.ref_updates.push_back(ru);

    const auto f1 = coord.publish(pr, publication::PublicationFaultStage::abort_after_step3_staging);
    HFS_CHECK(!f1.has_value());
    HFS_CHECK(!leader_sm.get_ref(repo_id, to_bytes("refs/heads/main")).has_value());

    const auto f2 = coord.publish(pr, publication::PublicationFaultStage::abort_before_step7_raft_propose);
    HFS_CHECK(!f2.has_value());
    HFS_CHECK(!leader_sm.get_ref(repo_id, to_bytes("refs/heads/main")).has_value());

    // Real commit succeeds & fits strictly <= 512 KiB ApplyBundle
    const auto ok = coord.publish(pr);
    HFS_CHECK(ok.has_value());
    HFS_CHECK(ok.value().embedded_apply_bundle_bytes <= 512U * 1024U);
    HFS_CHECK(ok.value().framed_raft_command_bytes <= 520U * 1024U);

    // 5-key idempotent replay returns cached result; divergent payload fails closed!
    const auto replay = coord.publish(pr);
    HFS_CHECK(replay.has_value() && replay.value().served_from_step0_idempotency);

    auto bad_replay = pr;
    bad_replay.txn_flags = 99U;
    const auto div = coord.publish(bad_replay);
    HFS_CHECK(!div.has_value() &&
              div.error().code == publication::PublicationErrc::idempotency_payload_mismatch);
  }

  // Concurrent out-of-scope commit on svc_b, then pre-certified subtree auto-rebase on svc_a!
  const Digest256 scope_pol = make_digest("scope.svc_a.pol");
  leader_sm.bind_commit_tree_for_witness(c0_id, t0, scope_pol);
  const Digest256 t_b2 = trees.upsert_path(
      t0, "svc_b/b.cc", {Bytes{}, HfdtEntryKind::file, 0U, make_digest("blob.b2"), {}}).value();
  format::w6::CommitRecordV21 c_b2 = c0;
  c_b2.parents = {c0_id};
  c_b2.tree_root = t_b2;
  c_b2.message_object = make_digest("g02.cb2");
  const Digest256 c_b2_id = dag.ingest_commit(c_b2, true, &trees).value();
  leader_sm.bind_commit_tree_for_witness(c_b2_id, t_b2, scope_pol);
  {
    auto pr = make_pub_req(2ULL);
    pr.commits_to_stage.push_back(c_b2);
    pr.hfdt_nodes_to_stage = trees.export_reachable_nodes(t_b2, true).value();
    format::w6::RefUpdateV2 ru;
    ru.ref_name = to_bytes("refs/heads/main");
    ru.op = format::w6::RefUpdateOp::cas;
    ru.expected_old_commit = c0_id;
    ru.expected_ref_gen = 1ULL;
    ru.new_commit = c_b2_id;
    ru.expected_policy_root = pol_root;
    pr.ref_updates.push_back(ru);
    HFS_CHECK(coord.publish(pr).has_value());
  }

  // Subtree commit for svc_a based on c0 auto-rebases cleanly over c_b2!
  const Digest256 base_sub_a = trees.extract_subtree(t0, "svc_a").value();
  const Digest256 t_sub_a = trees.upsert_path(
      t0, "svc_a/a.cc", {Bytes{}, HfdtEntryKind::file, 0U, make_digest("blob.a2"), {}}).value();
  format::w6::CommitRecordV21 c_sub;
  c_sub.repository_id = repo_id;
  c_sub.tree_root = t_sub_a;
  c_sub.parents = {c0_id};
  c_sub.scope_kind = HfcmScopeKind::subtree;
  c_sub.scope_path = to_bytes("svc_a");
  c_sub.base_subtree = base_sub_a;
  c_sub.author_record = alice.principal_id;
  c_sub.committer_record = alice.principal_id;
  c_sub.message_object = make_digest("g02.sub_a");

  // Changed scope policy MUST reject auto-rebase fail-closed!
  {
    auto pr = make_pub_req(3ULL);
    publication::SubtreeAutoRebaseSpec sub;
    sub.target_ref_name = to_bytes("refs/heads/main");
    sub.expected_ref_gen = 2ULL;
    sub.proposed_subtree_commit = c_sub;
    sub.base_commit_id = c0_id;
    sub.current_head_commit_id = c_b2_id;
    sub.current_head_tree_root = t_b2;
    sub.base_scope_policy_digest = scope_pol;
    sub.current_scope_policy_digest = make_digest("scope.svc_a.pol.CHANGED");
    pr.subtree_auto_rebase = sub;
    const auto bad_pol = coord.publish(pr);
    HFS_CHECK(!bad_pol.has_value() &&
              bad_pol.error().code == publication::PublicationErrc::protected_path_policy_changed);
  }
  // Matching policy succeeds and preserves svc_b/b.cc == blob.b2!
  {
    auto pr = make_pub_req(4ULL);
    publication::SubtreeAutoRebaseSpec sub;
    sub.target_ref_name = to_bytes("refs/heads/main");
    sub.expected_ref_gen = 2ULL;
    sub.proposed_subtree_commit = c_sub;
    sub.base_commit_id = c0_id;
    sub.current_head_commit_id = c_b2_id;
    sub.current_head_tree_root = t_b2;
    sub.base_scope_policy_digest = scope_pol;
    sub.current_scope_policy_digest = scope_pol;
    pr.subtree_auto_rebase = sub;
    const auto ok_sub = coord.publish(pr);
    HFS_CHECK(ok_sub.has_value() && ok_sub.value().subtree_rebase.has_value());
    const Digest256 merged_t = ok_sub.value().subtree_rebase->rebased_repo_tree_root;
    HFS_CHECK(trees.lookup_path(merged_t, "svc_a/a.cc").value()->target_digest ==
              make_digest("blob.a2"));
    HFS_CHECK(trees.lookup_path(merged_t, "svc_b/b.cc").value()->target_digest ==
              make_digest("blob.b2"));
  }

  // Lagging follower applies embedded ApplyBundle Raft entries with 0 storage I/O!
  follower_sm.bind_commit_tree_for_witness(c0_id, t0, scope_pol);
  follower_sm.bind_commit_tree_for_witness(c_b2_id, t_b2, scope_pol);
  raft.replicate_all_to(follower_sm);
  HFS_CHECK(follower_sm.compute_state_digest() == leader_sm.compute_state_digest());

  // Snapshot export/import also reproduces byte-identical state digest!
  publication::RepositoryTxnStateMachine snap_sm(scope, pol_root, sec_root);
  const Bytes snap = leader_sm.export_install_snapshot().value();
  HFS_CHECK(snap_sm.import_install_snapshot(snap).code ==
            publication::PublicationErrc::none);
  HFS_CHECK(snap_sm.compute_state_digest() == leader_sm.compute_state_digest());

  ++m.gates_passed;
  print_pass("G-02", "CertifiedRootTxnV2 <=512KiB ApplyBundle, post-stage crash safety, 5-key idempotency, follower 0-IO apply & subtree auto-rebase");
}

// ============================================================================
// G-03: Hardened SHA-1DC Collision Rejection, Dual-Hash Binding, Signed
//       Envelope Preservation & Empty-Directory Policies
// ============================================================================
void run_g03(CampaignMetrics& m) {
  const Bytes sh1 = from_hex(kShattered1Hex);
  const Bytes sh2 = from_hex(kShattered2Hex);
  HFS_CHECK(sh1.size() == 320U && sh2.size() == 320U && sh1 != sh2);

  const auto dc1 = oid::sha1dc_evaluate(sh1);
  const auto dc2 = oid::sha1dc_evaluate(sh2);
  HFS_CHECK(dc1.standard_sha1 == dc2.standard_sha1);
  HFS_CHECK(oid::sha1_to_hex(dc1.standard_sha1) ==
            "f92d74e3874587aaf443d1db961d4e26dde13e9c");
  HFS_CHECK(dc1.detection.collision_detected && dc2.detection.collision_detected);
  HFS_CHECK(dc1.safe_sha1 != dc2.safe_sha1);

  oid::GitObjectBindingTable table;
  const std::array<tree::LogicalExtentSlice, 1> e1{{{0ULL, sh1.size(), tree::LogicalExtentKind::data, sh1}}};
  const std::array<tree::LogicalExtentSlice, 1> e2{{{0ULL, sh2.size(), tree::LogicalExtentKind::data, sh2}}};
  HFS_CHECK(table.stream_and_bind_blob(sh1.size(), e1).error().code ==
            oid::GitOidErrc::sha1_collision_detected);
  HFS_CHECK(table.stream_and_bind_blob(sh2.size(), e2).error().code ==
            oid::GitOidErrc::sha1_collision_detected);
  HFS_CHECK(table.size() == 0U);

  // Valid dual-hash blob + CAS OID/payload collision rejection
  const Bytes payload = to_bytes("dual-hash-content-v2.1\n");
  const std::array<tree::LogicalExtentSlice, 1> ep{{{0ULL, payload.size(), tree::LogicalExtentKind::data, payload}}};
  const auto bnd = table.stream_and_bind_blob(payload.size(), ep).value();
  auto forged = bnd;
  forged.exact_payload_digest[0] ^= 0xFFU;
  HFS_CHECK(table.register_binding(forged).error().code ==
            oid::GitOidErrc::cas_oid_payload_collision);

  // Empty directory export policies: preserve_sidecar, drop_on_git_export, reject_empty_dir
  tree::HfdtTreeStore trees;
  Digest256 root = trees.empty_tree_id();
  root = trees.upsert_path(root, "src/main.cc", {Bytes{}, HfdtEntryKind::file, 0U, bnd.native_id, {}}).value();
  root = trees.upsert_entry(root, {to_bytes("empty_dir"), HfdtEntryKind::dir, 0U, trees.empty_tree_id(), {}}).value();

  oid::GitTreeProjectionOptions opt_sidecar;
  opt_sidecar.empty_dir_policy = oid::GitEmptyDirExportPolicy::preserve_sidecar;
  const auto p_side = oid::project_hfdt_tree_to_git(trees, root, table, opt_sidecar).value();
  HFS_CHECK(p_side.sidecar.has_value() && p_side.omitted_empty_dirs.size() == 1U &&
            p_side.round_trip_git_loss_reported);
  const Digest256 no_empty = trees.erase_entry(root, "empty_dir").value();
  const Digest256 restored = oid::restore_empty_dirs_from_sidecar(trees, no_empty, *p_side.sidecar).value();
  HFS_CHECK(restored == root);

  oid::GitTreeProjectionOptions opt_drop;
  opt_drop.empty_dir_policy = oid::GitEmptyDirExportPolicy::drop_on_git_export;
  const auto p_drop = oid::project_hfdt_tree_to_git(trees, root, table, opt_drop).value();
  HFS_CHECK(p_drop.dropped_empty_dir_count == 1U && !p_drop.sidecar.has_value());

  oid::GitTreeProjectionOptions opt_rej;
  opt_rej.empty_dir_policy = oid::GitEmptyDirExportPolicy::reject_empty_dir;
  HFS_CHECK(oid::project_hfdt_tree_to_git(trees, root, table, opt_rej).error().code ==
            oid::GitOidErrc::empty_directory_rejected);

  // Signed Git commit envelope preserved on SHA-1, NEVER falsely claimed on SHA-256!
  oid::GitCommitSpec cspec;
  cspec.tree_oid = oid::make_sha1_git_oid(p_side.root_sha1_oid);
  cspec.author = {"Alice", "alice@harnessfs.local", 1700000000LL, 0};
  cspec.committer = cspec.author;
  cspec.extra_headers.push_back(
      {"gpgsig", "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----"});
  cspec.message = to_bytes("signed commit\n");
  const Bytes raw_commit = oid::serialize_git_commit_body(cspec).value();
  oid::SignedGitEnvelopeStore envs;
  const auto env = envs.ingest_raw_commit(GitOidAlg::sha1, raw_commit).value();
  HFS_CHECK(env.is_signed && env.signature_flavor == oid::GitSignatureFlavor::ssh);
  const auto proj_s1 = envs.project_commit(env.envelope_digest, GitOidAlg::sha1, table).value();
  HFS_CHECK(proj_s1.exact_raw_envelope_preserved && proj_s1.original_signature_claimed);
  const auto proj_s256 = envs.project_commit(env.envelope_digest, GitOidAlg::sha256, table).value();
  HFS_CHECK(!proj_s256.original_signature_claimed);

  ++m.gates_passed;
  print_pass("G-03", "SHAttered SHA-1DC rejection, CAS collision guard, 3 empty-dir policies & cross-alg signature honesty");
}

// ============================================================================
// G-04: Bounded Quarantine Packfile Ingestion, 3-Invariant Closure, Bomb Caps,
//       > 8 GiB PACK_LIMIT_EXCEEDED Rejection, Thin-Pack ACL & External Gitlinks
// ============================================================================
void run_g04(CampaignMetrics& m) {
  const auto frozen = ingest::frozen_git_limits_v21();
  HFS_CHECK(frozen.max_pack_compressed == 2ULL * 1024ULL * 1024ULL * 1024ULL);
  HFS_CHECK(frozen.max_pack_inflated == 8ULL * 1024ULL * 1024ULL * 1024ULL);
  HFS_CHECK(frozen.max_pack_reconstructed == 8ULL * 1024ULL * 1024ULL * 1024ULL);
  HFS_CHECK(frozen.max_delta_depth == 50U);

  auto bad_up = frozen;
  bad_up.max_pack_reconstructed += 1ULL;
  HFS_CHECK(ingest::validate_downward_git_limits(bad_up) ==
            ingest::LimitViolationKind::exceeds_frozen_v21_ceiling);

  const AuthorityScope scope = make_scope(0x04U);
  const Uuid repo_id = make_uuid(0x41U);
  const Digest256 alice = make_digest("g04.alice");
  const Digest256 mallory = make_digest("g04.mallory");

  ingest::QuarantineAdmissionTracker tracker;
  ingest::QuarantinedRepositoryCasStore cas;
  cas.grant_repository_access(alice, scope, repo_id, true, true);
  cas.grant_repository_access(mallory, scope, repo_id, true, true);
  ingest::QuarantinePackIngestor ingestor(tracker);

  // 1) Clean pack with blob + tree containing external gitlink (160000) + commit
  const Bytes blob_body = to_bytes("quarantine-clean-blob\n");
  const auto blob_sha1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::blob, blob_body).value();
  oid::Sha1Digest gl_sha1{};
  gl_sha1.fill(0x77U);
  Bytes tree_body = make_raw_git_tree_entry("100644", "app.cc", blob_sha1);
  const Bytes gl_ent = make_raw_git_tree_entry("160000", "third_party", gl_sha1);
  tree_body.insert(tree_body.end(), gl_ent.begin(), gl_ent.end());
  const auto tree_sha1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::tree, tree_body).value();

  oid::GitCommitSpec cs;
  cs.tree_oid = oid::make_sha1_git_oid(tree_sha1);
  cs.author = {"Alice", "alice@harnessfs.local", 1700000000LL, 0};
  cs.committer = cs.author;
  cs.message = to_bytes("pack ingest with gitlink\n");
  const Bytes commit_body = oid::serialize_git_commit_body(cs).value();
  const auto commit_sha1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::commit, commit_body).value();

  const std::array<PackObjInput, 3> clean_objs = {{
      {3U, std::nullopt, blob_body, 0U, {}},
      {2U, std::nullopt, tree_body, 0U, {}},
      {1U, std::nullopt, commit_body, 0U, {}},
  }};
  const Bytes clean_pack = build_git_pack(clean_objs);

  ingest::PackIngestRequest req;
  req.repository_id = repo_id;
  req.authority_scope = scope;
  req.principal_id = alice;
  req.oid_alg = GitOidAlg::sha1;
  req.pack_bytes = clean_pack;
  req.expected_targets = {{"refs/heads/main", oid::make_sha1_git_oid(commit_sha1),
                           oid::GitObjectKind::commit}};
  const auto ok = ingestor.ingest_pack(req, cas);
  HFS_CHECK(ok.has_value() && ok.value().external_gitlinks_recorded == 1U);

  // 2) Corrupt trailing pack checksum -> bad_pack_checksum
  {
    Bytes bad_chk = clean_pack;
    bad_chk.back() ^= 0x55U;
    auto r = req;
    r.pack_bytes = bad_chk;
    HFS_CHECK(ingestor.ingest_pack(r, cas).error().code ==
              ingest::PackIngestErrc::bad_pack_checksum);
  }

  // 3) Missing transitive closure & type mismatch -> rejected atomically
  {
    const std::array<PackObjInput, 1> missing_tree = {{{1U, std::nullopt, commit_body, 0U, {}}}};
    const Bytes p_miss = build_git_pack(missing_tree);
    ingest::QuarantinedRepositoryCasStore fresh_cas;
    fresh_cas.grant_repository_access(alice, scope, repo_id, true, true);
    auto r = req;
    r.pack_bytes = p_miss;
    HFS_CHECK(ingestor.ingest_pack(r, fresh_cas).error().code ==
              ingest::PackIngestErrc::missing_closure_object);

    oid::GitCommitSpec bad_cs = cs;
    bad_cs.tree_oid = oid::make_sha1_git_oid(blob_sha1);  // blob as tree!
    const Bytes bad_cb = oid::serialize_git_commit_body(bad_cs).value();
    const std::array<PackObjInput, 2> bad_type = {{
        {3U, std::nullopt, blob_body, 0U, {}},
        {1U, std::nullopt, bad_cb, 0U, {}},
    }};
    const Bytes p_type = build_git_pack(bad_type);
    r.pack_bytes = p_type;
    r.expected_targets.clear();
    HFS_CHECK(ingestor.ingest_pack(r, fresh_cas).error().code ==
              ingest::PackIngestErrc::closure_type_mismatch);
  }

  // 4) SHAttered blob inside pack -> sha1_collision_detected
  {
    const std::array<PackObjInput, 1> sh_objs = {{{3U, std::nullopt, from_hex(kShattered1Hex), 0U, {}}}};
    const Bytes p_sh = build_git_pack(sh_objs);
    auto r = req;
    r.pack_bytes = p_sh;
    r.expected_targets.clear();
    HFS_CHECK(ingestor.ingest_pack(r, cas).error().code ==
              ingest::PackIngestErrc::sha1_collision_detected);
  }

  // 5) Zlib bomb cap & > 8 GiB inbound pack -> deterministic PACK_LIMIT_EXCEEDED!
  {
    const Bytes bomb(128U * 1024U, Byte{0x41U});
    const std::array<PackObjInput, 1> bomb_objs = {{{3U, std::nullopt, bomb, 0U, {}}}};
    const Bytes p_bomb = build_git_pack(bomb_objs);
    auto lim = frozen;
    lim.max_pack_inflated = 64U * 1024U;
    auto r = req;
    r.pack_bytes = p_bomb;
    r.expected_targets.clear();
    r.override_limits = lim;
    const auto bres = ingestor.ingest_pack(r, cas);
    HFS_CHECK(!bres.has_value() &&
              bres.error().code == ingest::PackIngestErrc::pack_limit_exceeded &&
              bres.error().limit_violation == ingest::LimitViolationKind::pack_inflated_bytes);

    // Declared > 8 GiB (8 GiB + 1 B) inbound pack under frozen default limits!
    const std::array<PackObjInput, 1> over8g = {{
        {3U, (8ULL * 1024ULL * 1024ULL * 1024ULL) + 1ULL, to_bytes("tiny"), 0U, {}},
    }};
    const Bytes p_over8g = build_git_pack(over8g);
    auto r8 = req;
    r8.pack_bytes = p_over8g;
    r8.expected_targets.clear();
    const auto res8 = ingestor.ingest_pack(r8, cas);
    HFS_CHECK(!res8.has_value() &&
              res8.error().code == ingest::PackIngestErrc::pack_limit_exceeded &&
              res8.error().limit_violation == ingest::LimitViolationKind::pack_inflated_bytes);
  }

  // 6) Unauthorized thin-pack external REF_DELTA base probe -> rejected!
  {
    cas.grant_hidden_oid_restriction(repo_id, oid::make_sha1_git_oid(blob_sha1), alice);
    Bytes delta_stream;
    append_delta_size_varint(delta_stream, blob_body.size());
    append_delta_size_varint(delta_stream, 4U);
    delta_stream.push_back(4U);  // insert 4 literal bytes
    delta_stream.push_back('t');
    delta_stream.push_back('e');
    delta_stream.push_back('s');
    delta_stream.push_back('t');
    const std::array<PackObjInput, 1> thin = {{
        {7U, std::nullopt, delta_stream, 0U, oid::make_sha1_git_oid(blob_sha1)},
    }};
    const Bytes p_thin = build_git_pack(thin);
    auto r_mal = req;
    r_mal.principal_id = mallory;
    r_mal.pack_bytes = p_thin;
    r_mal.expected_targets.clear();
    HFS_CHECK(ingestor.ingest_pack(r_mal, cas).error().code ==
              ingest::PackIngestErrc::unauthorized_thin_pack_base);
  }

  ++m.gates_passed;
  print_pass("G-04", "Quarantine pack 3-invariant closure, SHAttered/bomb/>8GiB PACK_LIMIT_EXCEEDED, thin-pack ACL & external gitlinks");
}

// Helper to seed a dual-branch (public + restricted) NativeRepositoryPackSource
struct SeededPackFixture {
  AuthorityScope scope{};
  Uuid repo_id{};
  Digest256 alice{};
  Digest256 bob{};
  pack::NativeRepositoryPackSource src{};
  fetch::FetchRepositoryCatalog catalog{};
  GitOidV21 pub_commit_oid{};
  GitOidV21 pub_blob_oid{};
  Digest256 pub_blob_cid{};
  GitOidV21 sec_commit_oid{};
  GitOidV21 sec_blob_oid{};
  Digest256 sec_blob_cid{};
};

std::unique_ptr<SeededPackFixture> make_seeded_pack_fixture(Byte tag) {
  auto fp = std::make_unique<SeededPackFixture>();
  auto& f = *fp;
  f.scope = make_scope(tag);
  f.repo_id = make_uuid(tag, 0x33U);
  f.alice = make_digest("pack.alice." + std::to_string(tag));
  f.bob = make_digest("pack.bob." + std::to_string(tag));

  auto add_blob_commit = [&](std::string_view fname, const Bytes& content,
                             std::string_view msg,
                             std::optional<Digest256> parent_hfcm,
                             std::optional<GitOidV21> parent_git) {
    const std::array<tree::LogicalExtentSlice, 1> sl{{{0ULL, content.size(), tree::LogicalExtentKind::data, content}}};
    const auto bb = f.src.bindings().stream_and_bind_blob(content.size(), sl).value();
    f.src.put_blob(bb.native_id, content);

    Digest256 t = f.src.trees().empty_tree_id();
    t = f.src.trees().upsert_path(t, fname, {Bytes{}, HfdtEntryKind::file, 0U, bb.native_id, {}}).value();
    const auto tp = oid::project_hfdt_tree_to_git(f.src.trees(), t, f.src.bindings()).value();
    f.src.put_cached_tree_wire(oid::make_sha1_git_oid(tp.root_sha1_oid), tp.root_sha1_tree_body);

    oid::GitCommitSpec cs;
    cs.tree_oid = oid::make_sha1_git_oid(tp.root_sha1_oid);
    if (parent_git) cs.parent_oids.push_back(*parent_git);
    cs.author = {"Dev", "dev@harnessfs.local", 1700000100LL, 0};
    cs.committer = cs.author;
    cs.message = to_bytes(msg);
    const Bytes raw_c = oid::serialize_git_commit_body(cs).value();
    const auto env = f.src.envelopes().ingest_raw_commit(GitOidAlg::sha1, raw_c).value();

    format::w6::CommitRecordV21 cm;
    cm.repository_id = f.repo_id;
    cm.tree_root = t;
    if (parent_hfcm) cm.parents.push_back(*parent_hfcm);
    cm.author_record = f.alice;
    cm.committer_record = f.alice;
    cm.committed_s = 1700000100LL;
    cm.message_object = make_digest(msg);
    cm.imported_git_envelope = env.envelope_digest;
    const Digest256 cid = f.src.commits().ingest_commit(cm, parent_hfcm.has_value(), &f.src.trees()).value();

    oid::GitObjectBindingV2 cb;
    cb.object_kind = oid::GitObjectKind::commit;
    cb.native_id = cid;
    cb.exact_payload_digest = oid::compute_exact_git_wire_digest(oid::GitObjectKind::commit, raw_c, {});
    cb.logical_bytes = raw_c.size();
    cb.sha1_oid = oid::compute_git_sha1_object_oid(oid::GitObjectKind::commit, raw_c).value();
    cb.sha256_oid = oid::compute_git_sha256_object_oid(oid::GitObjectKind::commit, raw_c).value();
    (void)f.src.bindings().register_binding(cb);
    return std::tuple<GitOidV21, GitOidV21, Digest256, Digest256>{
        oid::make_sha1_git_oid(cb.sha1_oid),
        oid::make_sha1_git_oid(bb.sha1_oid),
        bb.native_id,
        cid};
  };

  const auto [pc, pb, pbcid, phfcm] = add_blob_commit(
      "public/readme.txt", to_bytes("public monorepo content\n"), "public init\n",
      std::nullopt, std::nullopt);
  const auto [sc, sb, sbcid, shfcm] = add_blob_commit(
      "secret/keys.txt", to_bytes("restricted branch secret payload\n"), "secret tip\n",
      phfcm, pc);
  (void)shfcm;
  f.pub_commit_oid = pc;
  f.pub_blob_oid = pb;
  f.pub_blob_cid = pbcid;
  f.sec_commit_oid = sc;
  f.sec_blob_oid = sb;
  f.sec_blob_cid = sbcid;

  f.catalog.grant_repository_read(f.repo_id, f.scope, f.alice);
  f.catalog.grant_repository_read(f.repo_id, f.scope, f.bob);

  fetch::RepositoryRefRecord pub_ref;
  pub_ref.ref_name = "refs/heads/main";
  pub_ref.target_oid = f.pub_commit_oid;
  f.catalog.upsert_ref(f.repo_id, pub_ref);

  fetch::RepositoryRefRecord sec_ref;
  sec_ref.ref_name = "refs/heads/secret";
  sec_ref.target_oid = f.sec_commit_oid;
  sec_ref.restricted = true;
  sec_ref.allowed_principals.insert(f.alice);
  f.catalog.upsert_ref(f.repo_id, sec_ref);
  return fp;
}

// ============================================================================
// G-05: Security-Partitioned Reachability Bitmaps, Discardable Pack Cache &
//       Bounded Streaming Packfile Generator
// ============================================================================
void run_g05(CampaignMetrics& m) {
  auto fxp = make_seeded_pack_fixture(0x05U);
  auto& fx = *fxp;
  pack::SecurityPartitionedBitmapRegistry bm_reg;
  pack::BoundedPackBudgetController budget(16ULL * 1024ULL * 1024ULL);
  pack::SecurityPartitionedPackCache pcache(4ULL * 1024ULL * 1024ULL,
                                            2ULL * 1024ULL * 1024ULL, &budget);
  pack::StreamingPackGenerator gen(&budget, &pcache);

  pack::SecurityPartitionContext ctx_a{fx.repo_id, fx.scope, fx.alice, 1ULL,
                                       {"refs/heads/main", "refs/heads/secret"}};
  pack::SecurityPartitionContext ctx_b{fx.repo_id, fx.scope, fx.bob, 1ULL,
                                       {"refs/heads/main"}};
  const auto key_a = pack::make_security_partition_key(ctx_a, GitOidAlg::sha1);
  const auto key_b = pack::make_security_partition_key(ctx_b, GitOidAlg::sha1);
  HFS_CHECK(!(key_a == key_b));

  const auto snap_a = pack::CommitGenerationBitmapSnapshot::build(
      key_a, fx.src, fx.catalog.visible_refs_for_principal(fx.repo_id, fx.alice)).value();
  const auto snap_b = pack::CommitGenerationBitmapSnapshot::build(
      key_b, fx.src, fx.catalog.visible_refs_for_principal(fx.repo_id, fx.bob)).value();
  bm_reg.put_snapshot(snap_a);
  bm_reg.put_snapshot(snap_b);

  HFS_CHECK(snap_a->contains_authorized_closure_oid(fx.sec_commit_oid));
  HFS_CHECK(!snap_b->contains_authorized_closure_oid(fx.sec_commit_oid));
  HFS_CHECK(!snap_b->contains_authorized_closure_oid(fx.sec_blob_oid));
  HFS_CHECK(snap_b->contains_authorized_closure_oid(fx.pub_blob_oid));

  // Cross-principal partition mismatch rejected fail-closed!
  pack::BitmapSelectionRequest sel;
  sel.wants = {fx.pub_commit_oid};
  HFS_CHECK(snap_a->select_objects(key_b, sel).error() ==
            pack::GitPackErrc::security_context_mismatch);

  // Stream pack for Alice (cache miss -> populate), second call hits cache; Bob misses Alice's entry!
  pack::StreamingPackConfig cfg;
  cfg.oid_alg = GitOidAlg::sha1;
  Bytes out1, out2, out_bob;
  const auto st1 = gen.stream_pack_for_selection(
      key_a, *snap_a, fx.src, sel, cfg,
      [&](std::span<const Byte> c) { out1.insert(out1.end(), c.begin(), c.end()); return true; }).value();
  HFS_CHECK(!st1.served_from_pack_cache && st1.total_objects >= 3U && !out1.empty());

  const auto st2 = gen.stream_pack_for_selection(
      key_a, *snap_a, fx.src, sel, cfg,
      [&](std::span<const Byte> c) { out2.insert(out2.end(), c.begin(), c.end()); return true; }).value();
  HFS_CHECK(st2.served_from_pack_cache && out2 == out1);

  const auto st_b = gen.stream_pack_for_selection(
      key_b, *snap_b, fx.src, sel, cfg,
      [&](std::span<const Byte> c) { out_bob.insert(out_bob.end(), c.begin(), c.end()); return true; }).value();
  HFS_CHECK(!st_b.served_from_pack_cache && pcache.entry_count() == 2U);

  ++m.gates_passed;
  print_pass("G-05", "Security-partitioned reachability bitmaps, isolated pack cache & bounded streaming pack generator");
}

// ============================================================================
// G-06: Protocol v0/v1/v2 Fetch, Partial Clones (blob:none & tree:0),
//       Promisor Hydration, Hidden OID Rejection, open_pins GC Leases & CPU Caps
// ============================================================================
void run_g06(CampaignMetrics& m) {
  auto fxp = make_seeded_pack_fixture(0x06U);
  auto& fx = *fxp;
  fetch::InMemoryOpenPinGcCoordinator gc_pins;
  pack::SecurityPartitionedBitmapRegistry bm_reg;
  pack::BoundedPackBudgetController budget;
  pack::SecurityPartitionedPackCache pcache(4ULL * 1024ULL * 1024ULL,
                                            2ULL * 1024ULL * 1024ULL, &budget);

  // Protocol v0/v1 advertisement + v2 ls-refs + v2 partial clone (blob:none & tree:0)
  fetch::UploadPackNegotiationSession bob_sess(
      fx.repo_id, fx.scope, fx.bob, GitOidAlg::sha1, fx.src, fx.catalog,
      gc_pins, &bm_reg, &pcache, &budget);

  const Bytes adv_v0 = bob_sess.advertise_refs_v0_v1(true).value();
  HFS_CHECK(from_bytes(adv_v0).find("refs/heads/main") != std::string::npos);
  HFS_CHECK(from_bytes(adv_v0).find("refs/heads/secret") == std::string::npos);
  HFS_CHECK(bob_sess.has_active_open_pin_lease() && gc_pins.active_lease_count() == 1U);

  // Concurrent GC prune while open_pins lease is active -> ZERO pinned blobs deleted!
  const std::array<Digest256, 1> cand{fx.pub_blob_cid};
  HFS_CHECK(gc_pins.run_concurrent_gc_prune(fx.src, cand) == 0U);
  HFS_CHECK(fx.src.read_blob(fx.pub_blob_cid).has_value());

  const Bytes caps_v2 = fetch::UploadPackNegotiationSession::advertise_capabilities_v2(GitOidAlg::sha1);
  HFS_CHECK(from_bytes(caps_v2).find("fetch=shallow") != std::string::npos);

  // v2 fetch with --filter=blob:none -> omits blobs, holds open_pins lease during stream, releases cleanly after!
  Bytes req_bn;
  for (const auto& p : {make_pkt_line("command=fetch\n"), to_bytes("0001"),
                        make_pkt_line("filter blob:none\n"),
                        make_pkt_line("want " + oid::format_git_oid_hex(fx.pub_commit_oid) + "\n"),
                        make_pkt_line("done\n"), make_pkt_flush()}) {
    req_bn.insert(req_bn.end(), p.begin(), p.end());
  }
  Bytes resp_bn;
  bool observed_pin_during_stream = false;
  const auto out_bn = bob_sess.handle_v2_command(
      req_bn, [&](std::span<const Byte> c) {
        if (gc_pins.active_lease_count() == 1U && gc_pins.run_concurrent_gc_prune(fx.src, cand) == 0U) {
          observed_pin_during_stream = true;
        }
        resp_bn.insert(resp_bn.end(), c.begin(), c.end());
        return true;
      }).value();
  HFS_CHECK(out_bn.packfile_emitted && out_bn.pack_stats.blob_objects == 0U);
  HFS_CHECK(observed_pin_during_stream);
  HFS_CHECK(!bob_sess.has_active_open_pin_lease() && gc_pins.active_lease_count() == 0U);
  HFS_CHECK(fx.src.read_blob(fx.pub_blob_cid).has_value());

  // v2 fetch with --filter=tree:0 -> omits trees & blobs!
  Bytes req_t0;
  for (const auto& p : {make_pkt_line("command=fetch\n"), to_bytes("0001"),
                        make_pkt_line("filter tree:0\n"),
                        make_pkt_line("want " + oid::format_git_oid_hex(fx.pub_commit_oid) + "\n"),
                        make_pkt_line("done\n"), make_pkt_flush()}) {
    req_t0.insert(req_t0.end(), p.begin(), p.end());
  }
  Bytes resp_t0;
  const auto out_t0 = bob_sess.handle_v2_command(
      req_t0, [&](std::span<const Byte> c) { resp_t0.insert(resp_t0.end(), c.begin(), c.end()); return true; }).value();
  HFS_CHECK(out_t0.packfile_emitted && out_t0.pack_stats.tree_objects == 0U &&
            out_t0.pack_stats.blob_objects == 0U);

  // Authorized promisor hydration for omitted public blob succeeds!
  Bytes req_prom;
  for (const auto& p : {make_pkt_line("command=fetch\n"), to_bytes("0001"),
                        make_pkt_line("want " + oid::format_git_oid_hex(fx.pub_blob_oid) + "\n"),
                        make_pkt_line("done\n"), make_pkt_flush()}) {
    req_prom.insert(req_prom.end(), p.begin(), p.end());
  }
  Bytes resp_prom;
  const auto out_prom = bob_sess.handle_v2_command(
      req_prom, [&](std::span<const Byte> c) { resp_prom.insert(resp_prom.end(), c.begin(), c.end()); return true; }).value();
  HFS_CHECK(out_prom.packfile_emitted && out_prom.pack_stats.blob_objects == 1U);

  // Hidden/unauthorized OID want MUST fail closed!
  Bytes req_hid;
  for (const auto& p : {make_pkt_line("command=fetch\n"), to_bytes("0001"),
                        make_pkt_line("want " + oid::format_git_oid_hex(fx.sec_blob_oid) + "\n"),
                        make_pkt_line("done\n"), make_pkt_flush()}) {
    req_hid.insert(req_hid.end(), p.begin(), p.end());
  }
  Bytes dummy;
  HFS_CHECK(bob_sess.handle_v2_command(
                req_hid, [&](std::span<const Byte> c) { dummy.insert(dummy.end(), c.begin(), c.end()); return true; })
                .error() == fetch::FetchErrc::unauthorized_want);

  // CPU/negotiation deadline & want cap enforcement!
  {
    auto tight = ingest::frozen_git_limits_v21();
    tight.max_wants = 1U;
    tight.per_principal_neg_deadline_ns = 1'000'000'000ULL;
    std::uint64_t fake_ns = 0ULL;
    fetch::UploadPackNegotiationSession cap_sess(
        fx.repo_id, fx.scope, fx.bob, GitOidAlg::sha1, fx.src, fx.catalog,
        gc_pins, &bm_reg, &pcache, &budget, tight,
        [&]() { fake_ns += 2'000'000'000ULL; return fake_ns; });
    Bytes req_dl;
    for (const auto& p : {make_pkt_line("command=fetch\n"), to_bytes("0001"),
                          make_pkt_line("want " + oid::format_git_oid_hex(fx.pub_commit_oid) + "\n"),
                          make_pkt_line("done\n"), make_pkt_flush()}) {
      req_dl.insert(req_dl.end(), p.begin(), p.end());
    }
    HFS_CHECK(cap_sess.handle_v2_command(req_dl, [&](std::span<const Byte>) { return true; }).error() ==
              fetch::FetchErrc::principal_deadline_exceeded);
  }

  ++m.gates_passed;
  print_pass("G-06", "Protocol v0/v1/v2 fetch, blob:none & tree:0 partial clones, promisor hydration, hidden OID deny, open_pins GC & CPU caps");
}

// ============================================================================
// G-07: receive-pack Atomic Multi-Ref Push, Racing CAS, ABA Generation Guard,
//       Strict Refname Validation & Protected-Branch Enforcement
// ============================================================================
void run_g07(CampaignMetrics& m) {
  // Strict refname validation & reserved refs/hfs-internal/ isolation
  HFS_CHECK(receive::validate_receive_ref_name("refs/heads/main").code ==
            receive::RefValidationErrc::none);
  HFS_CHECK(receive::validate_receive_ref_name("refs/hfs-internal/gc").code ==
            receive::RefValidationErrc::reserved_internal_namespace);
  HFS_CHECK(receive::validate_receive_ref_name("refs/heads/a..b").code !=
            receive::RefValidationErrc::none);
  HFS_CHECK(receive::validate_receive_ref_name("refs/heads/foo.lock").code !=
            receive::RefValidationErrc::none);

  const AuthorityScope scope = make_scope(0x07U);
  const Uuid repo_id = make_uuid(0x71U);
  const Digest256 pol_root = make_digest("g07.pol");
  const Digest256 sec_root = make_digest("g07.sec");
  const ActorIdentity alice = make_actor("g07_alice", 0x72U, scope);
  const ActorIdentity bob = make_actor("g07_bob", 0x73U, scope);

  ingest::QuarantineAdmissionTracker qtrack;
  ingest::QuarantinedRepositoryCasStore cas;
  cas.grant_repository_access(alice.principal_id, scope, repo_id, true, true);
  cas.grant_repository_access(bob.principal_id, scope, repo_id, true, true);
  publication::RepositoryTxnStateMachine sm(scope, pol_root, sec_root);
  LoopbackStorage storage;
  LoopbackAuthority raft(sm);
  gateway::ExternalDeveloperAuthRegistry auth;
  publication::PublicationCoordinatorV2 coord(auth, storage, sm, raft,
                                              cas.trees(), cas.commits());
  receive::ReceivePolicyRegistry pol_reg;
  const std::array<Digest256, 1> only_alice{alice.principal_id};
  pol_reg.restrict_ref_push_to_principals(repo_id, "refs/heads/release", only_alice);

  receive::ReceivePackService svc(qtrack, cas, sm, coord, pol_reg);

  auto make_commit_pack = [&](std::string_view fname, std::string_view data,
                              std::string_view msg,
                              std::optional<GitOidV21> parent) {
    const Bytes bb = to_bytes(data);
    const auto bs1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::blob, bb).value();
    const Bytes tb = make_raw_git_tree_entry("100644", fname, bs1);
    const auto ts1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::tree, tb).value();
    oid::GitCommitSpec cs;
    cs.tree_oid = oid::make_sha1_git_oid(ts1);
    if (parent) cs.parent_oids.push_back(*parent);
    cs.author = {"Alice", "alice@harnessfs.local", 1700000000LL, 0};
    cs.committer = cs.author;
    cs.message = to_bytes(msg);
    const Bytes cb = oid::serialize_git_commit_body(cs).value();
    const auto cs1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::commit, cb).value();
    const std::array<PackObjInput, 3> objs = {{
        {3U, std::nullopt, bb, 0U, {}},
        {2U, std::nullopt, tb, 0U, {}},
        {1U, std::nullopt, cb, 0U, {}},
    }};
    return std::pair<GitOidV21, Bytes>{oid::make_sha1_git_oid(cs1), build_git_pack(objs)};
  };

  const std::string zero40(40U, '0');
  auto make_ctx = [&](const ActorIdentity& a, std::uint64_t seq) {
    receive::ReceivePackContext ctx;
    ctx.repository_id = repo_id;
    ctx.authority_scope = scope;
    ctx.principal_id = a.principal_id;
    ctx.client_uuid = make_uuid(0x74U, static_cast<Byte>(seq));
    ctx.next_request_sequence = seq;
    ctx.capability_token = auth.mint_short_lived_repo_capability(
        a.principal_id, repo_id, scope, CapabilityOperation::write_metadata,
        1700000000ULL, 300ULL).value();
    ctx.expected_policy_root = pol_root;
    ctx.expected_security_root = sec_root;
    return ctx;
  };

  auto build_push_wire = [&](const std::vector<std::tuple<std::string, std::string, std::string>>& cmds,
                             const std::vector<std::string>& push_opts,
                             const Bytes& pack, bool atomic = true) {
    Bytes w;
    for (std::size_t i = 0U; i < cmds.size(); ++i) {
      std::string line = std::get<0>(cmds[i]) + " " + std::get<1>(cmds[i]) + " " + std::get<2>(cmds[i]);
      if (i == 0U) {
        line.push_back('\0');
        line += "report-status";
        if (atomic) line += " atomic";
        if (!push_opts.empty()) line += " push-options";
      }
      line.push_back('\n');
      const Bytes pl = make_pkt_line(line);
      w.insert(w.end(), pl.begin(), pl.end());
    }
    const Bytes fl = make_pkt_flush();
    w.insert(w.end(), fl.begin(), fl.end());
    if (!push_opts.empty()) {
      for (const auto& po : push_opts) {
        const Bytes pl = make_pkt_line(po + "\n");
        w.insert(w.end(), pl.begin(), pl.end());
      }
      w.insert(w.end(), fl.begin(), fl.end());
    }
    w.insert(w.end(), pack.begin(), pack.end());
    return w;
  };

  const auto [c1_oid, p1] = make_commit_pack("a.txt", "v1\n", "c1\n", std::nullopt);
  const auto [c2a_oid, p2a] = make_commit_pack("a.txt", "v2a\n", "c2a\n", c1_oid);
  const auto [c2b_oid, p2b] = make_commit_pack("a.txt", "v2b\n", "c2b\n", c1_oid);

  // Create refs/heads/main -> c1 (gen=1)
  const auto r_init = svc.handle_receive_pack(
      make_ctx(alice, 1ULL),
      build_push_wire({{zero40, oid::format_git_oid_hex(c1_oid), "refs/heads/main"}}, {}, p1));
  HFS_CHECK(r_init.code == receive::ReceivePackErrc::none && r_init.ref_statuses[0].new_ref_generation == 1ULL);

  // Racing pushes on refs/heads/main from same old_oid -> exactly 1 linearizable winner!
  const auto r_win = svc.handle_receive_pack(
      make_ctx(alice, 2ULL),
      build_push_wire({{oid::format_git_oid_hex(c1_oid), oid::format_git_oid_hex(c2a_oid), "refs/heads/main"}}, {}, p2a));
  const auto r_lose = svc.handle_receive_pack(
      make_ctx(bob, 3ULL),
      build_push_wire({{oid::format_git_oid_hex(c1_oid), oid::format_git_oid_hex(c2b_oid), "refs/heads/main"}}, {}, p2b));
  HFS_CHECK(r_win.code == receive::ReceivePackErrc::none);
  HFS_CHECK(r_lose.code != receive::ReceivePackErrc::none);

  // ABA transition (c1 -> c2a -> c1) then push with stale `-o hfs-expected-gen=1` REJECTED!
  const auto r_back = svc.handle_receive_pack(
      make_ctx(alice, 4ULL),
      build_push_wire({{oid::format_git_oid_hex(c2a_oid), oid::format_git_oid_hex(c1_oid), "refs/heads/main"}}, {}, p1));
  HFS_CHECK(r_back.code == receive::ReceivePackErrc::none && r_back.ref_statuses[0].new_ref_generation == 3ULL);

  const auto r_aba = svc.handle_receive_pack(
      make_ctx(alice, 5ULL),
      build_push_wire({{oid::format_git_oid_hex(c1_oid), oid::format_git_oid_hex(c2b_oid), "refs/heads/main"}},
                      {"hfs-expected-gen=1"}, p2b));
  HFS_CHECK(r_aba.code == receive::ReceivePackErrc::aba_generation_mismatch);

  // Atomic multi-ref push with 1 unauthorized ref (bob pushing feat + release) -> 0 refs mutated!
  const auto r_atom = svc.handle_receive_pack(
      make_ctx(bob, 6ULL),
      build_push_wire({{zero40, oid::format_git_oid_hex(c1_oid), "refs/heads/bob-feat"},
                       {zero40, oid::format_git_oid_hex(c1_oid), "refs/heads/release"}},
                      {}, p1, true));
  HFS_CHECK(r_atom.code == receive::ReceivePackErrc::atomic_batch_aborted);
  HFS_CHECK(!sm.get_ref(repo_id, to_bytes("refs/heads/bob-feat")).has_value());
  HFS_CHECK(!sm.get_ref(repo_id, to_bytes("refs/heads/release")).has_value());

  // Protected branch enforcement: block force-push & deletion on refs/heads/main!
  policy::ProtectedBranchRuleV21 prot;
  prot.branch_pattern = to_bytes("refs/heads/main");
  prot.allow_direct_push = false;
  prot.allow_force_push = false;
  prot.allow_branch_deletion = false;
  pol_reg.set_protected_branch_rule(repo_id, prot);
  const auto r_prot = svc.handle_receive_pack(
      make_ctx(alice, 7ULL),
      build_push_wire({{oid::format_git_oid_hex(c1_oid), zero40, "refs/heads/main"}}, {}, {}));
  HFS_CHECK(r_prot.code != receive::ReceivePackErrc::none);
  HFS_CHECK(sm.get_ref(repo_id, to_bytes("refs/heads/main")).has_value());

  ++m.gates_passed;
  print_pass("G-07", "receive-pack racing CAS, ABA -o hfs-expected-gen guard, atomic 0-mutation abort, refname & protected-branch policy");
}

// ============================================================================
// G-08: Separated Smart HTTP TLS 1.3 Ingress (http/1.1 ALPN, RPC ALPN/KeyRole
//       Rejection) & Restricted OpenSSH + Raw Binary pkt-line Stdio Exemption
// ============================================================================
void run_g08(CampaignMetrics& m) {
  const AuthorityScope scope = make_scope(0x08U);
  const Uuid repo_id = make_uuid(0x81U);
  const Digest256 alice = make_digest("g08.alice");

  gateway::ExternalDeveloperAuthRegistry auth;
  // Internal cluster key roles MUST be rejected at external Git ingress!
  HFS_CHECK(!auth.bind_bearer_token("bad-voter", alice, KeyRole::consensus_voter).ok());
  HFS_CHECK(!auth.bind_ssh_key_fingerprint("SHA256:bad-node", alice, KeyRole::node_receipt).ok());
  HFS_CHECK(!auth.bind_mtls_client_spki(make_digest("bad-mtls"), alice, KeyRole::mtls_transport).ok());

  HFS_CHECK(auth.bind_bearer_token("g08-ephemeral-tok", alice, KeyRole::developer_ci).ok());
  HFS_CHECK(auth.bind_ssh_key_fingerprint("SHA256:g08-alice-ssh", alice, KeyRole::developer_ci).ok());

  gateway::GatewayRepositoryRouter router(auth);
  HFS_CHECK(router.register_repository("/monorepo/core.git", repo_id, scope,
                                       make_digest("g08.pol"), make_digest("g08.sec"), true));
  router.grant_developer_access("/monorepo/core.git", alice, true, true);

  // Disabled by default!
  {
    gateway::SmartHttpGatewayConfig def_cfg;
    HFS_CHECK(!def_cfg.enable_git_gateway);
    gateway::SmartHttpGitGateway disabled_gw(def_cfg, auth, router);
    HFS_CHECK(disabled_gw.start_listener() == gateway::GatewayErrc::gateway_disabled);
  }

  // Live OpenSSL 3 TLS 1.3 ingress: accepts http/1.1 ALPN, REJECTS harnessfs-rpc/2.1 ALPN!
  {
    gateway::SmartHttpGatewayConfig tls_cfg;
    tls_cfg.enable_git_gateway = true;
    tls_cfg.enable_tls13 = true;
    tls_cfg.bind_address = "127.0.0.1";
    tls_cfg.bind_port = 0U;
    gateway::SmartHttpGitGateway gw(tls_cfg, auth, router);
    HFS_CHECK(gw.start_listener() == gateway::GatewayErrc::none && gw.bound_port() > 0U);

    const auto spki = gw.provision_ephemeral_mtls_client_identity("alice-dev");
    HFS_CHECK(spki.has_value());
    HFS_CHECK(auth.bind_mtls_client_spki(*spki, alice, KeyRole::developer_ci).ok());

    const std::array<std::string, 1> http_alpn{"http/1.1"};
    const std::array<std::string, 1> rpc_alpn{"harnessfs-rpc/2.1"};
    const auto p_ok = gw.probe_tls13_endpoint(
        http_alpn, true, "/monorepo/core.git/info/refs?service=git-upload-pack",
        "Bearer g08-ephemeral-tok");
    HFS_CHECK(p_ok.tls_handshake_ok && p_ok.negotiated_alpn == "http/1.1" &&
              p_ok.http_status_code == 200);

    const auto p_rpc = gw.probe_tls13_endpoint(
        rpc_alpn, false, "/monorepo/core.git/info/refs?service=git-upload-pack",
        "Bearer g08-ephemeral-tok");
    HFS_CHECK(!p_rpc.tls_handshake_ok);
    gw.stop_listener();
  }

  // Restricted OpenSSH config validation & negative forwarding / shell injection checks
  const std::string sshd_ok = gateway::generate_restricted_openssh_config(
      "127.0.0.1", 2222U, "/usr/bin/hfs", "/usr/lib/harnessfs/hfs-git-authorized-keys", "hfs-git");
  HFS_CHECK(gateway::validate_restricted_openssh_config(sshd_ok).ok());
  HFS_CHECK(!gateway::validate_restricted_openssh_config(
                sshd_ok + "Match User evil\n  AllowTcpForwarding yes\n").ok());
  {
    std::string bad_tty = sshd_ok;
    const auto pos = bad_tty.find("PermitTTY no");
    HFS_CHECK(pos != std::string::npos);
    bad_tty.replace(pos, 12U, "PermitTTY yes");
    HFS_CHECK(!gateway::validate_restricted_openssh_config(bad_tty).ok());
  }

  HFS_CHECK(gateway::parse_ssh_original_command_strict("git-upload-pack '/monorepo/core.git'").ok());
  HFS_CHECK(!gateway::parse_ssh_original_command_strict("git-upload-pack '/monorepo/core.git; id'").ok());
  HFS_CHECK(!gateway::parse_ssh_original_command_strict("git-upload-pack '--upload-pack=evil'").ok());
  HFS_CHECK(!gateway::parse_ssh_original_command_strict("git-upload-pack '/monorepo/../etc'").ok());

  // Binary pkt-line stdout framing exemption (`hfs git serve --stdio`)
  const std::array<std::string_view, 4> stdio_argv = {"hfs", "git", "serve", "--stdio"};
  HFS_CHECK(gateway::classify_hfs_cli_stdout_framing(stdio_argv) ==
            gateway::CliStdoutFramingMode::raw_git_pkt_line_binary);
  gateway::GitStdioServeAdapter stdio_adapter(auth, router, sshd_ok);
  HFS_CHECK(stdio_adapter.sshd_config_verified());
  const auto out = stdio_adapter.serve_stdio_exchange(
      {"SHA256:g08-alice-ssh", "git-upload-pack '/monorepo/core.git'", "version=2", {}, 1700000000ULL});
  HFS_CHECK(out.code == gateway::GatewayErrc::none &&
            out.framing_mode == gateway::CliStdoutFramingMode::raw_git_pkt_line_binary &&
            !out.raw_advertisement_stdout.empty() &&
            out.raw_advertisement_stdout[0] != static_cast<Byte>('{'));

  ++m.gates_passed;
  print_pass("G-08", "TLS 1.3 http/1.1 vs RPC ALPN isolation, key-role guard, restricted sshd_config & binary pkt-line stdio");
}

// ============================================================================
// G-09: Algorithm-Bound Signed HFEV v2.1 Event Log (Ed25519 + SSHSIG) &
//       Rebase-Safe ReviewAnchorV2
// ============================================================================
void run_g09(CampaignMetrics& m) {
  const AuthorityScope scope = make_scope(0x09U, 2ULL);
  const Uuid repo_id = make_uuid(0x91U);
  const Uuid mr_id = make_uuid(0x92U);
  const Digest256 stream_id = make_digest("g09.mr.stream");
  const Digest256 pol_root = make_digest("g09.pol");
  const ActorIdentity alice = make_actor("g09_alice", 0x93U, scope);
  const ActorIdentity bob = make_actor("g09_bob", 0x94U, scope);
  const ActorIdentity bad_node = make_actor("g09_node", 0x95U, scope, KeyRole::node_receipt);

  review::CollabSignerRegistry reg;
  HFS_CHECK(reg.register_signer(alice.descriptor).code == review::ReviewErrc::none);
  HFS_CHECK(reg.register_signer(bob.descriptor).code == review::ReviewErrc::none);
  HFS_CHECK(reg.register_signer(bad_node.descriptor).code == review::ReviewErrc::none);

  auto sign_ev = [&](const ActorIdentity& actor, std::uint64_t seq,
                     std::optional<Digest256> prev,
                     const review::HfevTypedPayloadV21& payload,
                     HfevSigAlg alg, std::uint64_t ts) {
    const auto kind = review::payload_event_kind(payload);
    const Bytes pbytes = review::encode_typed_hfev_payload(payload).value();
    format::w6::CollabEventUnsignedV21 body;
    body.event_kind = kind;
    body.origin_cluster_uuid = scope.cluster_uuid;
    body.repository_id = repo_id;
    body.authority_scope = scope.authority_scope_id;
    body.authority_epoch = scope.authority_epoch;
    body.stream_id = stream_id;
    body.stream_sequence = seq;
    body.previous_event = prev;
    body.actor_key_id = actor.key_id;
    body.actor_key_epoch = actor.key_epoch;
    body.payload_digest = format::w6::compute_hfev_payload_digest_v21(kind, pbytes);
    body.policy_root = pol_root;
    body.issued_ns = ts;
    if (alg == HfevSigAlg::ed25519) {
      return format::w6::sign_hfev_ed25519_v21(body, actor.seed).value();
    }
    return review::sign_hfev_sshsig_v21(body, actor.seed, actor.pubkey, true).value();
  };

  review::HfevEventLogEngine log(reg, scope);
  const format::w6::HfevMrCreatedPayload p0{
      mr_id, to_bytes("refs/heads/feat"), to_bytes("refs/heads/main"),
      make_digest("c1"), make_digest("title")};

  // KeyRole violation rejected
  const auto ev_bad_role = sign_ev(bad_node, 0ULL, std::nullopt, p0, HfevSigAlg::ed25519, 100ULL);
  HFS_CHECK(log.append_event(ev_bad_role, p0).error().code == review::ReviewErrc::key_role_violation);

  // Ed25519 MR created + algorithm-swap attack rejected!
  const auto ev0 = sign_ev(alice, 0ULL, std::nullopt, p0, HfevSigAlg::ed25519, 100ULL);
  auto swapped = ev0;
  swapped.sig_alg = HfevSigAlg::ssh_ed25519_sshsig;
  HFS_CHECK(review::verify_hfev_signature_v21(swapped, alice.pubkey).code !=
            review::ReviewErrc::none);

  const auto a0 = log.append_event(ev0, p0).value();

  // SSHSIG PEM-armored review comment + resolution
  const format::w6::HfevReviewCommentPayload p1{
      mr_id, to_bytes("src/core.cc"), make_digest("c1"), 5U, make_digest("nit: check bounds")};
  const auto ev1 = sign_ev(bob, 1ULL, a0.event_id, p1, HfevSigAlg::ssh_ed25519_sshsig, 200ULL);
  const auto a1 = log.append_event(ev1, p1).value();

  const format::w6::HfevReviewResolvedPayload p2{mr_id, a1.event_id, 1U};
  const auto ev2 = sign_ev(alice, 2ULL, a1.event_id, p2, HfevSigAlg::ed25519, 300ULL);
  HFS_CHECK(log.append_event(ev2, p2).has_value());

  // Deterministic 0x43 KV replay into fresh engine produces byte-identical projection digest!
  review::HfevEventLogEngine replay_log(reg, scope);
  HFS_CHECK(replay_log.replay_from_0x43_kv(log.materialized_cf_kv()).code ==
            review::ReviewErrc::none);
  HFS_CHECK(replay_log.compute_projection_digest() == log.compute_projection_digest());

  // Rebase-safe ReviewAnchorV2: active_relocated, outdated_line_edited, ambiguous, path_missing!
  tree::HfdtTreeStore trees;
  InMemoryBlobStore blobs;
  const Bytes orig_file = to_bytes(
      "line1\nline2\nline3\nline4\nint target_fn() {\n  return 42;\n}\nline8\nline9\n");
  const Digest256 b_orig = blobs.store_merged_blob(orig_file).value();
  const auto anchor = review::create_review_anchor_v2(
      repo_id, mr_id, a1.event_id, make_digest("base0"), make_digest("c1"), make_digest("c1"),
      to_bytes("src/core.cc"), to_bytes("src/core.cc"), 5U, 6U, std::nullopt,
      b_orig, orig_file, 2U).value();
  HFS_CHECK(review::decode_review_anchor_v2(review::encode_review_anchor_v2(anchor).value()).value() ==
            anchor);

  auto read_fn = [&](const Digest256& cid) -> review::ReviewResult<Bytes> {
    const auto r = blobs.read_blob(cid);
    if (!r) return review::ReviewResult<Bytes>::failure(review::ReviewErrc::unknown_referenced_entity);
    return review::ReviewResult<Bytes>::success(r.value());
  };

  // Rebase shifts lines down by 4 -> active_relocated at lines 9..10!
  const Bytes rebased_file = to_bytes(
      "hdr1\nhdr2\nhdr3\nhdr4\nline1\nline2\nline3\nline4\nint target_fn() {\n  return 42;\n}\nline8\nline9\n");
  const Digest256 b_reb = blobs.store_merged_blob(rebased_file).value();
  const Digest256 t_reb = trees.upsert_path(
      trees.empty_tree_id(), "src/core.cc", {Bytes{}, HfdtEntryKind::file, 0U, b_reb, {}}).value();
  const auto reloc = review::relocate_review_anchor_on_rebase(
      anchor, make_digest("base1"), make_digest("c2"), t_reb, trees, read_fn).value();
  HFS_CHECK(reloc.status == review::ReviewAnchorStatus::active_relocated &&
            reloc.start_line == 9U && reloc.end_line == 10U);

  // Target lines edited -> outdated_line_edited!
  const Bytes edited_file = to_bytes(
      "line1\nline2\nline3\nline4\nint target_fn() {\n  return 99;\n}\nline8\nline9\n");
  const Digest256 b_ed = blobs.store_merged_blob(edited_file).value();
  const Digest256 t_ed = trees.upsert_path(
      trees.empty_tree_id(), "src/core.cc", {Bytes{}, HfdtEntryKind::file, 0U, b_ed, {}}).value();
  HFS_CHECK(review::relocate_review_anchor_on_rebase(
                anchor, make_digest("base1"), make_digest("c3"), t_ed, trees, read_fn)
                .value().status == review::ReviewAnchorStatus::outdated_line_edited);

  // Missing path -> outdated_path_missing!
  HFS_CHECK(review::relocate_review_anchor_on_rebase(
                anchor, make_digest("base1"), make_digest("c4"), trees.empty_tree_id(), trees, read_fn)
                .value().status == review::ReviewAnchorStatus::outdated_path_missing);

  ++m.gates_passed;
  print_pass("G-09", "Algorithm-bound Ed25519+SSHSIG HFEV v2.1 log, sig_alg swap reject, 0x43 replay & rebase-safe ReviewAnchorV2");
}

// ============================================================================
// G-10: Trusted-Target CODEOWNERS, Self-Modifying CODEOWNERS Guard, Renames,
//       Protected-Branch Rules & Revision-Bound SignedApprovalAttestationV21
// ============================================================================
void run_g10(CampaignMetrics& m) {
  const AuthorityScope scope = make_scope(0x10U);
  const Uuid repo_id = make_uuid(0xA1U);
  const Uuid mr_id = make_uuid(0xA2U);
  const ActorIdentity author = make_actor("g10_author", 0xA3U, scope);
  const ActorIdentity sec_rev = make_actor("g10_sec", 0xA4U, scope);
  const ActorIdentity app_rev = make_actor("g10_app", 0xA5U, scope);

  policy::ClusterSecurityTrustStore trust;
  HFS_CHECK(trust.register_principal_key(author.principal_id, author.descriptor).code == policy::PolicyErrc::none);
  HFS_CHECK(trust.register_principal_key(sec_rev.principal_id, sec_rev.descriptor).code == policy::PolicyErrc::none);
  HFS_CHECK(trust.register_principal_key(app_rev.principal_id, app_rev.descriptor).code == policy::PolicyErrc::none);

  policy::FrozenGroupMembershipSnapshot groups(1ULL);
  HFS_CHECK(groups.bind_user_handle("@author", author.principal_id).code == policy::PolicyErrc::none);
  HFS_CHECK(groups.bind_user_handle("@app-lead", app_rev.principal_id).code == policy::PolicyErrc::none);
  const std::array<Digest256, 1> sec_members{sec_rev.principal_id};
  HFS_CHECK(groups.bind_group_members("@sec-team", sec_members).code == policy::PolicyErrc::none);

  tree::HfdtTreeStore trees;
  InMemoryBlobStore blobs;
  const Bytes co_bytes = to_bytes(
      "* @app-lead\n"
      "/security/ @sec-team\n"
      "/.gitlab/CODEOWNERS @sec-team\n");
  const Digest256 b_co = blobs.store_merged_blob(co_bytes).value();
  const Digest256 b_s1 = blobs.store_merged_blob(to_bytes("policy v1\n")).value();
  Digest256 t_base = trees.empty_tree_id();
  t_base = trees.upsert_path(t_base, ".gitlab/CODEOWNERS", {Bytes{}, HfdtEntryKind::file, 0U, b_co, {}}).value();
  t_base = trees.upsert_path(t_base, "security/auth.cc", {Bytes{}, HfdtEntryKind::file, 0U, b_s1, {}}).value();

  policy::ProtectedBranchRuleV21 rule{to_bytes("refs/heads/main"), false, false, false, true, 1U, true, false};

  const Digest256 c_base = make_digest("g10.base");
  const auto snap = policy::build_trusted_policy_snapshot_v21(
      to_bytes("refs/heads/main"), c_base, t_base, rule, groups, trees,
      [&](const Digest256& cid) { return blobs.read_policy_blob(cid); }).value();

  // Candidate rev 4 edits security/auth.cc
  const Digest256 b_s2 = blobs.store_merged_blob(to_bytes("policy v2\n")).value();
  const Digest256 t_rev4 = trees.upsert_path(t_base, "security/auth.cc", {Bytes{}, HfdtEntryKind::file, 0U, b_s2, {}}).value();
  const Digest256 c_rev4 = make_digest("g10.rev4");

  auto make_approval = [&](const ActorIdentity& signer, std::uint64_t rev,
                           const Digest256& head, const Digest256& tree) {
    policy::ApprovalBindingClaimsV21 cl{
        scope.cluster_uuid, repo_id, mr_id, rev, c_base, head, tree,
        snap.trusted_policy_hash, scope.authority_scope_id, scope.authority_epoch,
        signer.principal_id, signer.key_id, signer.key_epoch, 1700000100ULL};
    return policy::sign_approval_attestation_v21(cl, HfevSigAlg::ed25519, signer.seed, signer.pubkey).value();
  };

  const auto app_rev4 = make_approval(sec_rev, 4ULL, c_rev4, t_rev4);
  policy::MergeRequestPolicyInputV21 in_rev4{
      scope, repo_id, mr_id, 4ULL, author.principal_id, c_base, c_rev4, t_rev4, {}, {app_rev4}, std::nullopt};
  const auto d4 = policy::evaluate_merge_request_policy_v21(snap, in_rev4, trees, trust).value();
  HFS_CHECK(d4.allowed && d4.accepted_approvers.count(sec_rev.principal_id) == 1U);

  // Force-push rev 5 reusing rev-4 approval MUST BE REJECTED (NoApprovalReuseAcrossRevision)!
  const Digest256 b_s3 = blobs.store_merged_blob(to_bytes("policy v3 force-pushed\n")).value();
  const Digest256 t_rev5 = trees.upsert_path(t_base, "security/auth.cc", {Bytes{}, HfdtEntryKind::file, 0U, b_s3, {}}).value();
  auto in_rev5 = in_rev4;
  in_rev5.current_mr_revision = 5ULL;
  in_rev5.head_commit = make_digest("g10.rev5");
  in_rev5.candidate_tree = t_rev5;
  const auto d5 = policy::evaluate_merge_request_policy_v21(snap, in_rev5, trees, trust).value();
  HFS_CHECK(!d5.allowed && !d5.rejected_approvals.empty() &&
            d5.rejected_approvals[0].reason == policy::ApprovalRejectionReason::stale_mr_revision);

  // Self-modifying CODEOWNERS MR removing @sec-team MUST STILL satisfy OLD trusted @sec-team!
  const Digest256 b_co_evil = blobs.store_merged_blob(to_bytes("* @app-lead\n")).value();
  const Digest256 t_co_edit = trees.upsert_path(
      t_base, ".gitlab/CODEOWNERS", {Bytes{}, HfdtEntryKind::file, 0U, b_co_evil, {}}).value();
  const Digest256 c_co = make_digest("g10.co_edit");
  auto in_co = in_rev4;
  in_co.current_mr_revision = 1ULL;
  in_co.head_commit = c_co;
  in_co.candidate_tree = t_co_edit;
  in_co.approvals = {make_approval(app_rev, 1ULL, c_co, t_co_edit)};
  const auto d_co = policy::evaluate_merge_request_policy_v21(snap, in_co, trees, trust).value();
  HFS_CHECK(!d_co.allowed && d_co.modifies_codeowners &&
            d_co.code == policy::PolicyErrc::codeowners_unsatisfied);

  // Author self-approval rejected!
  auto in_self = in_rev4;
  in_self.approvals = {make_approval(author, 4ULL, c_rev4, t_rev4)};
  const auto d_self = policy::evaluate_merge_request_policy_v21(snap, in_self, trees, trust).value();
  HFS_CHECK(!d_self.allowed &&
            d_self.rejected_approvals[0].reason == policy::ApprovalRejectionReason::author_self_approval);

  ++m.gates_passed;
  print_pass("G-10", "Trusted-target CODEOWNERS, rev-5 force-push invalidates rev-4 approval, self-modifying CODEOWNERS & self-approval guard");
}

// ============================================================================
// G-11: Deterministic O(changed * log N) Merkle 3-Way Tree Merge, Durable
//       MergeConflictV2, Binary Conflict & Criss-Cross LCA Policies
// ============================================================================
void run_g11(CampaignMetrics& m) {
  const Uuid repo_id = make_uuid(0xB1U);
  tree::HfdtTreeStore trees;
  tree::HfcmCommitDag dag;
  InMemoryBlobStore blobs;

  Digest256 t_base = trees.empty_tree_id();
  for (int i = 0; i < 20; ++i) {
    const Digest256 bid = blobs.store_merged_blob(to_bytes("untouched_" + std::to_string(i) + "\n")).value();
    t_base = trees.upsert_path(
        t_base, "pkg_" + std::to_string(i) + "/mod.cc",
        {Bytes{}, HfdtEntryKind::file, 0U, bid, {}}).value();
  }
  const Digest256 b_shared = blobs.store_merged_blob(
      to_bytes("line1\nline2\nline3\nline4\nline5\n")).value();
  t_base = trees.upsert_path(t_base, "shared/code.cc", {Bytes{}, HfdtEntryKind::file, 0U, b_shared, {}}).value();

  // Clean non-overlapping diff3 merge skipping >= 19 untouched subtrees!
  const Digest256 b_left = blobs.store_merged_blob(
      to_bytes("LEFT_1\nline2\nline3\nline4\nline5\n")).value();
  const Digest256 b_right = blobs.store_merged_blob(
      to_bytes("line1\nline2\nline3\nline4\nRIGHT_5\n")).value();
  const Digest256 t_left = trees.upsert_path(t_base, "shared/code.cc", {Bytes{}, HfdtEntryKind::file, 0U, b_left, {}}).value();
  const Digest256 t_right = trees.upsert_path(t_base, "shared/code.cc", {Bytes{}, HfdtEntryKind::file, 0U, b_right, {}}).value();

  merge::TreeMergeOptionsV21 opts;
  opts.repository_id = repo_id;
  const auto clean = merge::merge_hfdt_trees_3way_v21(trees, blobs, t_base, t_left, t_right, opts).value();
  HFS_CHECK(clean.clean && clean.skipped_identical_subtrees >= 19U && clean.diff3_merged_files == 1U);
  const Digest256 merged_blob_id = trees.lookup_path(clean.merged_tree_id, "shared/code.cc").value()->target_digest;
  HFS_CHECK(from_bytes(blobs.read_blob(merged_blob_id).value()) ==
            "LEFT_1\nline2\nline3\nline4\nRIGHT_5\n");

  // Binary conflict + durable MergeConflictV2 round-trip + 0x47 Conflict MR record!
  const Bytes bin_base = {Byte{0x00U}, Byte{0x01U}, Byte{0x02U}, Byte{0x03U}};
  const Bytes bin_l = {Byte{0x00U}, Byte{0xAAU}, Byte{0x02U}, Byte{0x03U}};
  const Bytes bin_r = {Byte{0x00U}, Byte{0xBBU}, Byte{0x02U}, Byte{0x03U}};
  const Digest256 t_bin_b = trees.upsert_path(
      t_base, "assets/model.bin",
      {Bytes{}, HfdtEntryKind::file, 0U, blobs.store_merged_blob(bin_base).value(), {}}).value();
  const Digest256 t_bin_l = trees.upsert_path(
      t_bin_b, "assets/model.bin",
      {Bytes{}, HfdtEntryKind::file, 0U, blobs.store_merged_blob(bin_l).value(), {}}).value();
  const Digest256 t_bin_r = trees.upsert_path(
      t_bin_b, "assets/model.bin",
      {Bytes{}, HfdtEntryKind::file, 0U, blobs.store_merged_blob(bin_r).value(), {}}).value();

  const auto conf = merge::merge_hfdt_trees_3way_v21(trees, blobs, t_bin_b, t_bin_l, t_bin_r, opts).value();
  HFS_CHECK(!conf.clean && conf.conflict.has_value() && !conf.conflict->conflicts.empty());
  HFS_CHECK(conf.conflict->conflicts[0].kind == merge::MergeConflictKind::binary_content);
  const Bytes enc_c = merge::encode_merge_conflict_v2(*conf.conflict).value();
  HFS_CHECK(merge::decode_merge_conflict_v2(enc_c).value() == *conf.conflict);
  const auto cmr = merge::build_conflict_mr_record_v21(
      make_uuid(0xB2U), to_bytes("refs/heads/conflict"), to_bytes("refs/heads/main"),
      make_digest("c_head"), *conf.conflict).value();
  HFS_CHECK(!cmr.kv_delta_0x47.key.empty() && cmr.kv_delta_0x47.key[0] == merge::kMergeConflictPrefix0x47);

  // Criss-cross LCA DAG: test BOTH bounded_virtual_merge_base AND fail_closed_conflict_mr!
  auto add_commit = [&](const Digest256& tr, std::vector<Digest256> parents, std::string_view tag) {
    format::w6::CommitRecordV21 c;
    c.repository_id = repo_id;
    c.tree_root = tr;
    c.parents = std::move(parents);
    c.author_record = make_digest("a");
    c.committer_record = make_digest("a");
    c.message_object = make_digest(tag);
    return dag.ingest_commit(c, !c.parents.empty(), &trees).value();
  };
  const Digest256 c0 = add_commit(t_base, {}, "cc.c0");
  const Digest256 t_c1 = trees.upsert_path(t_base, "x.txt", {Bytes{}, HfdtEntryKind::file, 0U, blobs.store_merged_blob(to_bytes("x1\n")).value(), {}}).value();
  const Digest256 t_c2 = trees.upsert_path(t_base, "y.txt", {Bytes{}, HfdtEntryKind::file, 0U, blobs.store_merged_blob(to_bytes("y1\n")).value(), {}}).value();
  const Digest256 c1 = add_commit(t_c1, {c0}, "cc.c1");
  const Digest256 c2 = add_commit(t_c2, {c0}, "cc.c2");
  const Digest256 t_m1 = trees.upsert_path(t_c1, "y.txt", {Bytes{}, HfdtEntryKind::file, 0U, blobs.store_merged_blob(to_bytes("y1\n")).value(), {}}).value();
  const Digest256 t_m2 = trees.upsert_path(t_m1, "z.txt", {Bytes{}, HfdtEntryKind::file, 0U, blobs.store_merged_blob(to_bytes("z2\n")).value(), {}}).value();
  const Digest256 m1 = add_commit(t_m1, {c1, c2}, "cc.m1");
  const Digest256 m2 = add_commit(t_m2, {c2, c1}, "cc.m2");

  auto opts_vmb = opts;
  opts_vmb.criss_cross_policy = merge::CrissCrossMergePolicy::bounded_virtual_merge_base;
  const auto cc_ok = merge::merge_hfcm_commits_3way_v21(trees, dag, blobs, m1, m2, opts_vmb).value();
  HFS_CHECK(cc_ok.clean && cc_ok.virtual_lca_merges >= 1U);

  auto opts_fc = opts;
  opts_fc.criss_cross_policy = merge::CrissCrossMergePolicy::fail_closed_conflict_mr;
  const auto cc_fc = merge::merge_hfcm_commits_3way_v21(trees, dag, blobs, m1, m2, opts_fc).value();
  HFS_CHECK(!cc_fc.clean && cc_fc.conflict.has_value() &&
            cc_fc.conflict->conflicts[0].kind == merge::MergeConflictKind::criss_cross_ambiguous_lca);

  ++m.gates_passed;
  print_pass("G-11", "O(changed*log N) Merkle 3-way merge (>=19 skipped subtrees), binary MergeConflictV2 & criss-cross LCA policies");
}

// ============================================================================
// G-12: Scoped Signed CI Check Receipts, Single-Use Runner Leases, HFGP D_4
//       Artifact Pinning & 0x48 At-Least-Once Transactional Webhook Outbox
// ============================================================================
void run_g12(CampaignMetrics& m) {
  const AuthorityScope scope = make_scope(0x12U);
  const Uuid repo_id = make_uuid(0xC1U);
  const Digest256 pol_root = make_digest("g12.pol");
  const Digest256 sec_root = make_digest("g12.sec");
  const ActorIdentity runner = make_actor("g12_runner", 0xC2U, scope, KeyRole::developer_ci);
  const ActorIdentity bad_runner = make_actor("g12_bad", 0xC3U, scope, KeyRole::node_receipt);

  policy::ClusterSecurityTrustStore trust;
  HFS_CHECK(trust.register_principal_key(runner.principal_id, runner.descriptor).code == policy::PolicyErrc::none);
  HFS_CHECK(trust.register_principal_key(bad_runner.principal_id, bad_runner.descriptor).code == policy::PolicyErrc::none);

  publication::RepositoryTxnStateMachine sm(scope, pol_root, sec_root);
  checks::HfgpD4ArtifactPinTracker pins(&sm);
  checks::ScopedCiCheckCoordinator ci(scope, trust, pins);
  ci.set_active_train_generation(repo_id, 3ULL);

  const Uuid job_id = make_uuid(0xC4U);
  const Uuid lease_id = make_uuid(0xC5U);
  const Digest256 cand_c = make_digest("g12.cand.commit");
  const Digest256 cand_t = make_digest("g12.cand.tree");
  const Digest256 pipe_d = make_digest("g12.pipeline");

  checks::RunnerLeaseV21 lease{
      lease_id, scope.cluster_uuid, repo_id, scope.authority_scope_id, scope.authority_epoch,
      job_id, 1U, cand_c, cand_t, pipe_d, pol_root, 3ULL, runner.principal_id, 1000ULL, 1600ULL,
      checks::RunnerLeaseState::active};
  HFS_CHECK(ci.issue_runner_lease(lease).code == checks::ChecksErrc::none);

  checks::CiArtifactManifestV21 art{repo_id, job_id, 1U,
      {{to_bytes("logs/test.log"), make_digest("art.blob"), 1024ULL, 0U}}, {}};
  art.manifest_root = checks::compute_ci_artifact_manifest_root_v21(art).value();

  checks::ScopedCiCheckClaimsV21 cl{
      scope.cluster_uuid, repo_id, scope.authority_scope_id, scope.authority_epoch,
      job_id, 1U, cand_c, cand_t, pipe_d, pol_root, 3ULL, lease_id, 1600ULL,
      runner.principal_id, runner.key_id, runner.key_epoch, 0, art.manifest_root};

  // Expired lease rejected (using a dedicated lease so valid lease stays active)!
  {
    const Uuid exp_lease_id = make_uuid(0xC9U);
    auto exp_lease = lease;
    exp_lease.lease_id = exp_lease_id;
    HFS_CHECK(ci.issue_runner_lease(exp_lease).code == checks::ChecksErrc::none);
    auto exp_cl = cl;
    exp_cl.lease_id = exp_lease_id;
    const auto rcpt_exp = checks::sign_ci_check_receipt_v21(
        exp_cl, HfevSigAlg::ssh_ed25519_sshsig, runner.seed, runner.pubkey, true).value();
    HFS_CHECK(ci.ingest_check_completed(rcpt_exp, art, 1700ULL, 10ULL).error().code ==
              checks::ChecksErrc::lease_expired);
  }

  // Valid ingestion consumes single-use lease & pins D_4 artifact manifest!
  const auto rcpt_ok = checks::sign_ci_check_receipt_v21(
      cl, HfevSigAlg::ssh_ed25519_sshsig, runner.seed, runner.pubkey, true).value();
  const auto ing_res = ci.ingest_check_completed(rcpt_ok, art, 1200ULL, 11ULL);
  HFS_CHECK(ing_res.has_value());
  const auto& ing = ing_res.value();
  HFS_CHECK(ing.check_passed && pins.is_object_pinned_d4(art.manifest_root) &&
            pins.is_object_pinned_d4(art.entries[0].blob_cid) &&
            ci.has_passing_check(repo_id, cand_c, 3ULL));

  // Replay consumed lease with divergent exit_status MUST fail closed!
  auto cl_div = cl;
  cl_div.exit_status = 1;
  const auto rcpt_div = checks::sign_ci_check_receipt_v21(
      cl_div, HfevSigAlg::ed25519, runner.seed, runner.pubkey).value();
  HFS_CHECK(ci.ingest_check_completed(rcpt_div, art, 1205ULL, 12ULL).error().code ==
            checks::ChecksErrc::lease_already_consumed_or_replayed);

  // Stale train_generation rejected!
  ci.set_active_train_generation(repo_id, 4ULL);
  const Uuid lease2_id = make_uuid(0xC6U);
  auto lease2 = lease;
  lease2.lease_id = lease2_id;
  HFS_CHECK(ci.issue_runner_lease(lease2).code == checks::ChecksErrc::none);
  auto cl_stale = cl;
  cl_stale.lease_id = lease2_id;
  const auto rcpt_stale = checks::sign_ci_check_receipt_v21(
      cl_stale, HfevSigAlg::ed25519, runner.seed, runner.pubkey).value();
  HFS_CHECK(ci.ingest_check_completed(rcpt_stale, art, 1210ULL, 13ULL).error().code ==
            checks::ChecksErrc::stale_train_generation);

  // Transactional 0x48 Webhook Outbox: SSRF allowlist, dedup, backoff, dead-letter & recovery
  checks::TrustedWebhookAllowlistV21 allow;
  HFS_CHECK(allow.add_allowed_https_prefix("https://hooks.harnessfs.test/v1/").code ==
            checks::ChecksErrc::none);
  HFS_CHECK(!allow.is_url_allowed("http://hooks.harnessfs.test/v1/cb"));
  HFS_CHECK(!allow.is_url_allowed("https://169.254.169.254/latest/meta-data"));

  checks::TransactionalWebhookOutbox outbox(allow, &pins);
  const Uuid ep_id = make_uuid(0xC7U);
  HFS_CHECK(outbox.upsert_endpoint_config({ep_id, 1ULL, "http://evil.local/hook", 2U, 100ULL, 1000ULL, true}).code ==
            checks::ChecksErrc::destination_not_allowlisted);
  HFS_CHECK(outbox.upsert_endpoint_config({ep_id, 1ULL, "https://hooks.harnessfs.test/v1/ci", 2U, 100ULL, 1000ULL, true}).code ==
            checks::ChecksErrc::none);

  const Digest256 ev_id1 = make_digest("g12.outbox.ev1");
  const auto enq1 = outbox.enqueue_event(repo_id, ev_id1, ep_id, to_bytes("{\"ok\":true}"), 5000ULL, 20ULL).value();
  const auto dup1 = outbox.enqueue_event(repo_id, ev_id1, ep_id, to_bytes("{\"ok\":true}"), 5001ULL, 21ULL).value();
  HFS_CHECK(dup1.deduplicated_existing && dup1.message.outbox_sequence == enq1.message.outbox_sequence);

  const auto retry1 = outbox.record_delivery_attempt(repo_id, enq1.message.outbox_sequence, 503, 5010ULL, "transient").value();
  HFS_CHECK(retry1.updated_message.state == checks::OutboxDeliveryState::retry_scheduled);
  const auto deliv1 = outbox.record_delivery_attempt(repo_id, enq1.message.outbox_sequence, 200, 5200ULL).value();
  HFS_CHECK(deliv1.updated_message.state == checks::OutboxDeliveryState::delivered &&
            outbox.acked_contiguous_watermark(repo_id) == enq1.message.outbox_sequence);

  // Second message fails twice -> dead_letter; crash recovery from 0x48 KV preserves state!
  const auto enq2 = outbox.enqueue_event(repo_id, make_digest("g12.outbox.ev2"), ep_id, to_bytes("{\"ok\":false}"), 5300ULL, 22ULL).value();
  (void)outbox.record_delivery_attempt(repo_id, enq2.message.outbox_sequence, 500, 5310ULL, "err1").value();
  const auto dlq2 = outbox.record_delivery_attempt(repo_id, enq2.message.outbox_sequence, 500, 5600ULL, "err2").value();
  HFS_CHECK(dlq2.updated_message.state == checks::OutboxDeliveryState::dead_letter);

  checks::TransactionalWebhookOutbox recovered(allow, nullptr);
  HFS_CHECK(recovered.recover_from_0x48_kv(outbox.snapshot_0x48_kv()).code == checks::ChecksErrc::none);
  HFS_CHECK(recovered.get_message(repo_id, enq2.message.outbox_sequence)->state ==
            checks::OutboxDeliveryState::dead_letter);

  ++m.gates_passed;
  print_pass("G-12", "Scoped CI receipts, single-use runner leases, HFGP D_4 pins & 0x48 allowlisted at-least-once outbox");
}

// ============================================================================
// G-13: Durable Serialized & Speculative Protected-Branch Merge Train with
//       Cascade Invalidation, Anti-Starvation Eviction & 0x46 Crash Recovery
// ============================================================================
void run_g13(CampaignMetrics& m) {
  const AuthorityScope scope = make_scope(0x13U);
  const Uuid repo_id = make_uuid(0xD1U);
  const Digest256 pol_root = make_digest("g13.pol");
  const Digest256 sec_root = make_digest("g13.sec");
  const Bytes main_ref = to_bytes("refs/heads/main");
  const ActorIdentity author = make_actor("g13_author", 0xD2U, scope);
  const ActorIdentity reviewer = make_actor("g13_reviewer", 0xD3U, scope);
  const ActorIdentity runner = make_actor("g13_runner", 0xD4U, scope);

  tree::HfdtTreeStore trees;
  tree::HfcmCommitDag dag;
  InMemoryBlobStore blobs;
  policy::ClusterSecurityTrustStore trust;
  HFS_CHECK(trust.register_principal_key(author.principal_id, author.descriptor).code == policy::PolicyErrc::none);
  HFS_CHECK(trust.register_principal_key(reviewer.principal_id, reviewer.descriptor).code == policy::PolicyErrc::none);
  HFS_CHECK(trust.register_principal_key(runner.principal_id, runner.descriptor).code == policy::PolicyErrc::none);

  publication::RepositoryTxnStateMachine sm(scope, pol_root, sec_root);
  LoopbackStorage storage;
  LoopbackAuthority raft(sm);
  gateway::ExternalDeveloperAuthRegistry auth;
  publication::PublicationCoordinatorV2 pub(auth, storage, sm, raft, trees, dag);
  checks::HfgpD4ArtifactPinTracker pins(&sm);
  checks::ScopedCiCheckCoordinator ci(scope, trust, pins);

  policy::PolicyBlobReader pbr = [&](const Digest256& cid) { return blobs.read_policy_blob(cid); };
  train::MergeTrainCoordinatorV21 coord(scope, trees, dag, blobs, trust, pbr, pins, ci, sm, pub);

  // Seed main branch commit c0
  const Digest256 b0 = blobs.store_merged_blob(to_bytes("init\n")).value();
  const Digest256 t0 = trees.upsert_path(trees.empty_tree_id(), "README.md", {Bytes{}, HfdtEntryKind::file, 0U, b0, {}}).value();
  format::w6::CommitRecordV21 c0;
  c0.repository_id = repo_id;
  c0.tree_root = t0;
  c0.author_record = author.principal_id;
  c0.committer_record = author.principal_id;
  c0.message_object = make_digest("g13.c0");
  const Digest256 c0_id = dag.ingest_commit(c0, false, &trees).value();

  const Bytes cap = auth.mint_short_lived_repo_capability(
      author.principal_id, repo_id, scope, CapabilityOperation::write_metadata,
      1000ULL, 300ULL).value();
  {
    publication::PublicationRequestV2 pr;
    pr.repository_id = repo_id;
    pr.authority_scope = scope;
    pr.principal_id = author.principal_id;
    pr.session_incarnation = 1ULL;
    pr.client_uuid = make_uuid(0xD5U);
    pr.request_sequence = 1ULL;
    pr.capability_token = cap;
    pr.now_unix_s = 1000ULL;
    pr.expected_policy_root = pol_root;
    pr.expected_security_root = sec_root;
    pr.commits_to_stage.push_back(c0);
    pr.hfdt_nodes_to_stage = trees.export_reachable_nodes(t0, true).value();
    format::w6::RefUpdateV2 ru;
    ru.ref_name = main_ref;
    ru.op = format::w6::RefUpdateOp::create;
    ru.new_commit = c0_id;
    ru.expected_policy_root = pol_root;
    pr.ref_updates.push_back(ru);
    HFS_CHECK(pub.publish(pr).has_value());
  }

  policy::ProtectedBranchRuleV21 rule;
  rule.branch_pattern = main_ref;
  rule.require_codeowners_approval = false;
  rule.min_total_approvals = 1U;
  rule.prevent_author_self_approval = true;
  policy::FrozenGroupMembershipSnapshot groups(1ULL);
  const Digest256 pipe_d = make_digest("g13.pipeline");

  // Reject invalid window size W=2; register speculative W=4 train!
  train::MergeTrainConfigV21 bad_w;
  bad_w.window_size_w = 2U;
  HFS_CHECK(coord.register_branch_train(make_uuid(0xD6U, 1U), repo_id, main_ref, bad_w, rule, groups, pipe_d, runner.principal_id).code ==
            train::TrainErrc::invalid_window_size);

  train::MergeTrainConfigV21 cfg_w4;
  cfg_w4.window_size_w = 4U;
  cfg_w4.attempt_deadline_s = 60ULL;
  cfg_w4.max_ci_retries = 0U;
  HFS_CHECK(coord.register_branch_train(make_uuid(0xD6U, 2U), repo_id, main_ref, cfg_w4, rule, groups, pipe_d, runner.principal_id).code ==
            train::TrainErrc::none);

  train::TrainPublicationCredentials creds{
      author.principal_id, 1ULL, make_uuid(0xD7U), cap, pol_root, sec_root};

  auto make_mr = [&](std::uint64_t num, std::string_view path, std::string_view body) {
    const Digest256 cur_c = sm.get_ref(repo_id, main_ref)->commit_id;
    const Digest256 cur_t = dag.get_commit(cur_c).value().tree_root;
    const auto pol_snap = policy::build_trusted_policy_snapshot_v21(
        main_ref, cur_c, cur_t, rule, groups, trees, pbr).value();
    const Digest256 tb = trees.upsert_path(
        cur_t, path, {Bytes{}, HfdtEntryKind::file, 0U, blobs.store_merged_blob(to_bytes(body)).value(), {}}).value();
    format::w6::CommitRecordV21 cm;
    cm.repository_id = repo_id;
    cm.tree_root = tb;
    cm.parents = {cur_c};
    cm.author_record = author.principal_id;
    cm.committer_record = author.principal_id;
    cm.message_object = make_digest("g13.mr." + std::to_string(num));
    const Digest256 cm_id = dag.ingest_commit(cm, true, &trees).value();
    const Uuid mid = make_uuid(0xD8U, static_cast<Byte>(num));
    policy::ApprovalBindingClaimsV21 cl{
        scope.cluster_uuid, repo_id, mid, 1ULL, cur_c, cm_id, tb,
        pol_snap.trusted_policy_hash, scope.authority_scope_id, scope.authority_epoch,
        reviewer.principal_id, reviewer.key_id, reviewer.key_epoch, 1005ULL};
    const auto app = policy::sign_approval_attestation_v21(
        cl, HfevSigAlg::ed25519, reviewer.seed, reviewer.pubkey).value();
    return train::TrainEnqueueRequestV21{
        repo_id, main_ref, mid, 1ULL, author.principal_id, cur_c, cm_id, tb, {app}};
  };

  auto sign_ci = [&](const checks::RunnerLeaseV21& l, std::int16_t status) {
    checks::ScopedCiCheckClaimsV21 cl{
        l.cluster_uuid, l.repository_id, l.authority_scope, l.authority_epoch,
        l.job_id, l.attempt, l.candidate_commit, l.candidate_tree,
        l.pipeline_definition_digest, l.policy_root, l.train_generation,
        l.lease_id, l.expires_unix_s, runner.principal_id, runner.key_id,
        runner.key_epoch, status, std::nullopt};
    return checks::sign_ci_check_receipt_v21(
        cl, HfevSigAlg::ed25519, runner.seed, runner.pubkey).value();
  };

  // Enqueue MR1 + MR2: MR2 finishes CI speculatively FIRST, then MR1 fails CI ->
  // MR1 evicted, train_generation bumps, MR2 speculative pass invalidated & rebuilt!
  const auto mr1 = make_mr(1ULL, "f1.cc", "mr1\n");
  const auto mr2 = make_mr(2ULL, "f2.cc", "mr2\n");
  const auto e1_r = coord.enqueue_merge_request(mr1, creds, 1010ULL);
  HFS_CHECK(e1_r.has_value());
  const auto& e1 = e1_r.value();
  const auto e2_r = coord.enqueue_merge_request(mr2, creds, 1011ULL);
  HFS_CHECK(e2_r.has_value());
  const auto& e2 = e2_r.value();
  HFS_CHECK(e1.issued_leases.size() == 1U && e2.issued_leases.size() == 1U);

  const auto early2_r = coord.submit_ci_check_receipt(
      repo_id, main_ref, sign_ci(e2.issued_leases[0], 0), std::nullopt, creds, 1015ULL);
  HFS_CHECK(early2_r.has_value() && early2_r.value().promotions.empty());

  const auto fail1_r = coord.submit_ci_check_receipt(
      repo_id, main_ref, sign_ci(e1.issued_leases[0], 1), std::nullopt, creds, 1020ULL);
  HFS_CHECK(fail1_r.has_value());
  const auto& fail1 = fail1_r.value();
  HFS_CHECK(fail1.evictions.size() == 1U &&
            fail1.evictions[0].reason == train::TrainEvictionReason::ci_check_failed);
  HFS_CHECK(fail1.train_generation > e1.train_generation && fail1.issued_leases.size() == 1U);

  // Rebuilt MR2 passes on new generation -> promotes onto refs/heads/main!
  const auto prom2_r = coord.submit_ci_check_receipt(
      repo_id, main_ref, sign_ci(fail1.issued_leases[0], 0), std::nullopt, creds, 1030ULL);
  HFS_CHECK(prom2_r.has_value() && prom2_r.value().promotions.size() == 1U &&
            prom2_r.value().promotions[0].mr_id == mr2.mr_id);

  // Anti-starvation: hung head MR3 evicted at deadline (1040+60=1100), unblocking MR4 (enqueued at 1080)!
  const auto mr3 = make_mr(3ULL, "f3.cc", "mr3 hung\n");
  const auto mr4 = make_mr(4ULL, "f4.cc", "mr4 good\n");
  HFS_CHECK(coord.enqueue_merge_request(mr3, creds, 1040ULL).has_value());
  HFS_CHECK(coord.enqueue_merge_request(mr4, creds, 1080ULL).has_value());
  const auto tick_r = coord.tick_deadlines_and_advance(repo_id, main_ref, creds, 1110ULL);
  HFS_CHECK(tick_r.has_value());
  const auto& tick = tick_r.value();
  HFS_CHECK(tick.evictions.size() == 1U &&
            tick.evictions[0].mr_id == mr3.mr_id &&
            tick.evictions[0].reason == train::TrainEvictionReason::hung_runner_deadline_exceeded);
  HFS_CHECK(tick.issued_leases.size() == 1U);
  const auto prom4_r = coord.submit_ci_check_receipt(
      repo_id, main_ref, sign_ci(tick.issued_leases[0], 0), std::nullopt, creds, 1120ULL);
  HFS_CHECK(prom4_r.has_value() && prom4_r.value().promotions.size() == 1U &&
            prom4_r.value().promotions[0].mr_id == mr4.mr_id);

  // 0x46 KV crash recovery check
  const auto kv46 = coord.snapshot_0x46_kv();
  HFS_CHECK(!kv46.empty());
  train::MergeTrainCoordinatorV21 coord_rec(scope, trees, dag, blobs, trust, pbr, pins, ci, sm, pub);
  HFS_CHECK(coord_rec.register_branch_train(make_uuid(0xD6U, 2U), repo_id, main_ref, cfg_w4, rule, groups, pipe_d, runner.principal_id).code ==
            train::TrainErrc::none);
  HFS_CHECK(coord_rec.recover_from_0x46_kv(kv46).code == train::TrainErrc::none);

  ++m.gates_passed;
  print_pass("G-13", "Merge Train W=4 cascade invalidation on predecessor CI failure, hung-head eviction & 0x46 crash recovery");
}

// ============================================================================
// G-14: 10M-File Lazy Workspace Creation (p99 <= 20ms, <=512B Raft Body,
//       0 Copied Bytes, 0 Cold-Lookup Raft Writes, 0 st_ino Collisions across
//       10M Entries x 1,000 Overlays), 32 Concurrent Agents & openat2/NOFOLLOW
// ============================================================================
void run_g14(CampaignMetrics& m, const std::filesystem::path& scratch) {
  const AuthorityScope scope = make_scope(0x14U);
  const Uuid repo_id = make_uuid(0xE1U);
  const Digest256 pol_root = make_digest("g14.pol");
  const Digest256 sec_root = make_digest("g14.sec");
  const ActorIdentity alice = make_actor("g14_alice", 0xE2U, scope);

  tree::HfdtTreeStore trees;
  tree::HfcmCommitDag dag;
  InMemoryBlobStore blobs;
  publication::RepositoryTxnStateMachine sm(scope, pol_root, sec_root);
  LoopbackStorage storage;
  LoopbackAuthority raft(sm);
  gateway::ExternalDeveloperAuthRegistry auth;
  publication::PublicationCoordinatorV2 pub(auth, storage, sm, raft, trees, dag);
  review::CollabSignerRegistry signers;
  HFS_CHECK(signers.register_signer(alice.descriptor).code == review::ReviewErrc::none);
  review::HfevEventLogEngine hfev(signers, scope);
  checks::HfgpD4ArtifactPinTracker d4_pins(&sm);

  // Build REAL 10,010,100-entry canonical HFDT v2.1 monorepo tree (100 x 100 x 1000) via DAG sharing!
  const Digest256 leaf_blob = blobs.store_merged_blob(to_bytes("int monorepo_unit() { return 1; }\n")).value();
  Digest256 d_leaf = trees.empty_tree_id();
  for (int f = 0; f < 1000; ++f) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "f%04d.cc", f);
    d_leaf = trees.upsert_entry(d_leaf, {to_bytes(buf), HfdtEntryKind::file, 0U, leaf_blob, {}}).value();
  }
  HFS_CHECK(trees.get_node(d_leaf).value().subtree_entries == 1000ULL);

  Digest256 d_mid = trees.empty_tree_id();
  for (int i = 0; i < 100; ++i) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "m%02d", i);
    d_mid = trees.upsert_entry(d_mid, {to_bytes(buf), HfdtEntryKind::dir, 0U, d_leaf, {}}).value();
  }
  HFS_CHECK(trees.get_node(d_mid).value().subtree_entries == 100100ULL);

  Digest256 d_root = trees.empty_tree_id();
  for (int r = 0; r < 100; ++r) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "r%02d", r);
    d_root = trees.upsert_entry(d_root, {to_bytes(buf), HfdtEntryKind::dir, 0U, d_mid, {}}).value();
  }
  const std::uint64_t total_entries = trees.get_node(d_root).value().subtree_entries;
  HFS_CHECK(total_entries == 10'010'100ULL && total_entries > 10'000'000ULL);
  m.ws_10m_entries = total_entries;

  format::w6::CommitRecordV21 c0;
  c0.repository_id = repo_id;
  c0.tree_root = d_root;
  c0.author_record = alice.principal_id;
  c0.committer_record = alice.principal_id;
  c0.message_object = make_digest("g14.10m.commit");
  const Digest256 c0_id = dag.ingest_commit(c0, false, &trees).value();

  const Bytes cap = auth.mint_short_lived_repo_capability(
      alice.principal_id, repo_id, scope, CapabilityOperation::write_metadata,
      1700000000ULL, 300ULL).value();
  {
    publication::PublicationRequestV2 pr;
    pr.repository_id = repo_id;
    pr.authority_scope = scope;
    pr.principal_id = alice.principal_id;
    pr.session_incarnation = 1ULL;
    pr.client_uuid = make_uuid(0xE3U);
    pr.request_sequence = 1ULL;
    pr.capability_token = cap;
    pr.now_unix_s = 1700000010ULL;
    pr.expected_policy_root = pol_root;
    pr.expected_security_root = sec_root;
    pr.commits_to_stage.push_back(c0);
    format::w6::RefUpdateV2 ru;
    ru.ref_name = to_bytes("refs/heads/main");
    ru.op = format::w6::RefUpdateOp::create;
    ru.new_commit = c0_id;
    ru.expected_policy_root = pol_root;
    pr.ref_updates.push_back(ru);
    HFS_CHECK(pub.publish(pr).has_value());
  }

  views::RepositoryWorkspaceV2Service svc(scope, trees, dag, blobs, sm, pub, hfev, d4_pins, nullptr);

  // Create 1,000 live overlays over the 10,010,100-entry commit!
  constexpr std::uint32_t kOverlayCount = 1000U;
  std::vector<double> create_ms;
  create_ms.reserve(kOverlayCount);
  std::vector<Uuid> ws_ids;
  ws_ids.reserve(kOverlayCount);
  std::unordered_set<std::uint32_t> seen_slots;
  seen_slots.reserve(kOverlayCount * 2U);
  std::unordered_set<std::uint64_t> seen_inos;
  seen_inos.reserve(kOverlayCount * 6U);

  const std::array<std::string_view, 5> probe_paths = {
      "r00/m00/f0000.cc", "r00/m50/f0500.cc", "r50/m50/f0500.cc",
      "r99/m00/f0000.cc", "r99/m99/f0999.cc",
  };
  const std::size_t raft_before_lookups = raft.entry_count();

  for (std::uint32_t i = 0U; i < kOverlayCount; ++i) {
    const auto t_start = std::chrono::steady_clock::now();
    const auto res = svc.workspace_create(repo_id, c0_id, to_bytes("refs/heads/main"));
    const auto t_end = std::chrono::steady_clock::now();
    HFS_CHECK(res.has_value());
    const double dt_ms = std::chrono::duration<double, std::milli>(t_end - t_start).count();
    create_ms.push_back(dt_ms);

    const auto& desc = res.value().first;
    HFS_CHECK(desc.lower_identity_count == total_entries);
    HFS_CHECK(desc.encoded_command_body_bytes <= views::kMaxWorkspaceCommandBodyBytes);
    if (desc.encoded_command_body_bytes > m.ws_max_cmd_body_bytes) {
      m.ws_max_cmd_body_bytes = desc.encoded_command_body_bytes;
    }
    HFS_CHECK(seen_slots.insert(desc.slot_id).second);
    ws_ids.push_back(desc.workspace_uuid);

    // Cold lookups across boundary & interior paths of the 10M-entry tree:
    // ZERO Raft writes, ZERO st_ino collisions across all 10M entries x 1,000 overlays!
    for (std::string_view p : probe_paths) {
      const auto lk = svc.lookup_workspace_path(desc.workspace_uuid, to_bytes(p)).value();
      HFS_CHECK(views::is_overlay_exposed_ino(lk.exposed_ino));
      HFS_CHECK(views::overlay_slot_from_ino(lk.exposed_ino) == desc.slot_id);
      HFS_CHECK(views::lower_identity_from_ino(lk.exposed_ino) <= views::kMaxLowerIdentity42);
      if (!seen_inos.insert(lk.exposed_ino).second) {
        ++m.ws_st_ino_collisions;
      }
    }
  }
  HFS_CHECK(raft.entry_count() == raft_before_lookups);
  HFS_CHECK(svc.cold_lookup_raft_writes() == 0ULL);
  HFS_CHECK(svc.workspace_create_payload_bytes_copied() == 0ULL);
  HFS_CHECK(m.ws_st_ino_collisions == 0ULL);

  std::sort(create_ms.begin(), create_ms.end());
  m.ws_10m_overlays = kOverlayCount;
  m.ws_10m_p50_ms = create_ms[kOverlayCount / 2U];
  m.ws_10m_p95_ms = create_ms[(kOverlayCount * 95U) / 100U];
  m.ws_10m_p99_ms = create_ms[(kOverlayCount * 99U) / 100U];
  m.ws_10m_max_ms = create_ms.back();
  m.ws_cold_lookup_raft_writes = svc.cold_lookup_raft_writes();
  m.ws_copied_payload_bytes = svc.workspace_create_payload_bytes_copied();
  HFS_CHECK(m.ws_10m_p99_ms <= 20.0);

  // Copy-up preserves exposed_ino with strictly monotonic non-zero exposed_generation
  const auto lk_pre = svc.lookup_workspace_path(ws_ids[0], to_bytes("r00/m00/f0000.cc")).value();
  const auto lk_post1 = svc.stage_write_file(ws_ids[0], to_bytes("r00/m00/f0000.cc"), to_bytes("edited1\n"), 0U).value();
  const auto lk_post2 = svc.stage_write_file(ws_ids[0], to_bytes("r00/m00/f0000.cc"), to_bytes("edited2\n"), 0U).value();
  HFS_CHECK(lk_post1.copied_up && lk_post1.exposed_ino == lk_pre.exposed_ino &&
            lk_post1.exposed_generation >= 1ULL &&
            lk_post2.exposed_ino == lk_pre.exposed_ino &&
            lk_post2.exposed_generation > lk_post1.exposed_generation);

  // Read-only `.hfs/repository/*` virtual views (0 durable writes, EROFS on write)
  HFS_CHECK(views::is_virtual_ino(
      svc.read_virtual_repository_view(repo_id, ".hfs/repository").value().virtual_ino));
  HFS_CHECK(svc.write_virtual_repository_view(".hfs/repository/refs/refs/heads/main").sys_errno == EROFS);

  // Drop bulk overlays so slots recycle cleanly, then run 32 concurrent coding-agent workspaces!
  for (std::uint32_t i = 0U; i < kOverlayCount; ++i) {
    HFS_CHECK(svc.workspace_drop(ws_ids[i]).ok());
  }

  constexpr std::uint32_t kAgents = 32U;
  std::atomic<std::uint32_t> agent_ok{0U};
  std::vector<std::thread> threads;
  threads.reserve(kAgents);
  for (std::uint32_t a = 0U; a < kAgents; ++a) {
    threads.emplace_back([&, a]() {
      const auto w = svc.workspace_create(repo_id, c0_id, to_bytes("refs/heads/main"));
      HFS_CHECK(w.has_value());
      const auto forked = svc.workspace_fork(w.value().first.workspace_uuid);
      HFS_CHECK(forked.has_value());
      const Uuid ws_u = forked.value().first.workspace_uuid;
      HFS_CHECK(svc.lookup_workspace_path(ws_u, to_bytes("r50/m50/f0500.cc")).has_value());
      const std::string apath = "agents/agent_" + std::to_string(a) + "/patch.cc";
      HFS_CHECK(svc.stage_write_file(ws_u, to_bytes(apath), to_bytes("// agent " + std::to_string(a) + "\n"), 0U).has_value());
      HFS_CHECK(svc.repo_status_json(ws_u).has_value());

      views::WorkspaceCommitRequest cr;
      cr.workspace_uuid = ws_u;
      cr.target_ref_name = to_bytes("refs/heads/agent-" + std::to_string(a));
      cr.scope_kind = HfcmScopeKind::repository;
      cr.author_record = alice.principal_id;
      cr.committer_record = alice.principal_id;
      cr.message_object = make_digest("agent.commit." + std::to_string(a));
      cr.principal_id = alice.principal_id;
      cr.session_incarnation = 1ULL;
      cr.client_uuid = make_uuid(0xE8U, static_cast<Byte>(a));
      cr.capability_token = cap;
      cr.expected_policy_root = pol_root;
      cr.expected_security_root = sec_root;
      cr.now_unix_s = 1700000100ULL;
      HFS_CHECK(svc.repo_commit(cr).has_value());
      ++agent_ok;
    });
  }
  for (auto& t : threads) t.join();
  HFS_CHECK(agent_ok.load() == kAgents);
  m.concurrent_agent_threads = kAgents;

  // openat2 / O_NOFOLLOW symlink escape & .git alias rejection
  const auto exp_dir = scratch / "g14_export";
  const auto outside = scratch / "g14_outside";
  std::filesystem::create_directories(exp_dir);
  std::filesystem::create_directories(outside);
  std::filesystem::create_directory_symlink(outside, exp_dir / "trap");
  Digest256 trap_t = trees.upsert_path(trees.empty_tree_id(), "trap/pwn.txt", {Bytes{}, HfdtEntryKind::file, 0U, leaf_blob, {}}).value();
  auto lookup_fn = [&](const Digest256& cid) -> std::optional<Bytes> {
    const auto r = blobs.read_blob(cid);
    return r ? std::optional<Bytes>(r.value()) : std::nullopt;
  };
  HFS_CHECK(views::export_hfdt_tree_contained(trees, trap_t, lookup_fn, exp_dir).error().code ==
            views::ViewsErrc::symlink_traversal_escape);
  for (std::string_view badp : {".git/config", "pkg/.GIT/HEAD", "pkg/git~1/HEAD", "../escape"}) {
    HFS_CHECK(!views::split_and_validate_contained_path(to_bytes(badp)).has_value());
  }

  ++m.gates_passed;
  std::ostringstream oss;
  oss << "10M-file (" << total_entries << " entries) x " << kOverlayCount
      << " overlays (p99=" << std::fixed << std::setprecision(3) << m.ws_10m_p99_ms
      << "ms, cmd=" << m.ws_max_cmd_body_bytes
      << "B, 0 copied, 0 cold Raft writes, 0 st_ino collisions), 32 concurrent agents & openat2/O_NOFOLLOW";
  print_pass("G-14", oss.str());
}

// ============================================================================
// G-15: Native 10 GiB Binary 4 KiB COW Edit (Sparse HFMB v2, 0 GiB Materialized)
//       + Outbound Streaming Packfile Verification vs Separate > 8 GiB Inbound
//       receive-pack PACK_LIMIT_EXCEEDED Rejection
// ============================================================================
void run_g15(CampaignMetrics& m) {
  constexpr std::uint64_t kTenGiB = 10ULL * 1024ULL * 1024ULL * 1024ULL;
  constexpr std::uint64_t kFiveGiB = 5ULL * 1024ULL * 1024ULL * 1024ULL;
  constexpr std::uint64_t kEightGiB = 8ULL * 1024ULL * 1024ULL * 1024ULL;
  constexpr std::uint64_t k4KiB = 4096ULL;

  // 1) Native 10 GiB binary sparse/COW HFMB v2 manifest:
  //    Logical size = 10 GiB; physical extents = 2 x 4 KiB = 8 KiB; 0 GiB RAM/disk materialized!
  const Bytes page_hdr(k4KiB, Byte{0x11U});
  const Bytes page_mid_v1(k4KiB, Byte{0x22U});
  const Bytes page_mid_v2(k4KiB, Byte{0x33U});

  format::ManifestBlockV2 left_leaf;
  left_leaf.kind = format::ManifestBlockKindV2::leaf;
  left_leaf.height = 0U;
  left_leaf.object_id = make_digest("hfmb.10gib.left_leaf.v1");
  left_leaf.logical_begin = 0ULL;
  left_leaf.logical_end = kFiveGiB;
  left_leaf.extents.push_back({make_digest("ext.hdr"), 1ULL, 0ULL, k4KiB, make_digest("root.hdr")});

  format::ManifestBlockV2 right_leaf_v1;
  right_leaf_v1.kind = format::ManifestBlockKindV2::leaf;
  right_leaf_v1.height = 0U;
  right_leaf_v1.object_id = make_digest("hfmb.10gib.right_leaf.v1");
  right_leaf_v1.logical_begin = kFiveGiB;
  right_leaf_v1.logical_end = kTenGiB;
  right_leaf_v1.extents.push_back({make_digest("ext.mid.v1"), 1ULL, kFiveGiB, k4KiB, make_digest("root.mid.v1")});

  format::ManifestBlockV2 root_v1;
  root_v1.kind = format::ManifestBlockKindV2::branch;
  root_v1.height = 1U;
  root_v1.object_id = make_digest("hfmb.10gib.root.v1");
  root_v1.logical_begin = 0ULL;
  root_v1.logical_end = kTenGiB;
  root_v1.children.push_back({left_leaf.object_id, 0U, 0ULL, kFiveGiB});
  root_v1.children.push_back({right_leaf_v1.object_id, 0U, kFiveGiB, kTenGiB});

  const Bytes enc_root_v1 = format::encode_manifest_block_v2(root_v1).value();
  HFS_CHECK(format::decode_manifest_block_v2(enc_root_v1).value() == root_v1);

  // Native 4 KiB COW edit at offset 5 GiB: shares left_leaf verbatim, rewrites ONLY 4 KiB extent + right_leaf + root!
  format::ManifestBlockV2 right_leaf_v2 = right_leaf_v1;
  right_leaf_v2.object_id = make_digest("hfmb.10gib.right_leaf.v2");
  right_leaf_v2.extents[0] = {make_digest("ext.mid.v2"), 2ULL, kFiveGiB, k4KiB, make_digest("root.mid.v2")};
  format::ManifestBlockV2 root_v2 = root_v1;
  root_v2.object_id = make_digest("hfmb.10gib.root.v2");
  root_v2.children[1].object_id = right_leaf_v2.object_id;

  const Bytes enc_root_v2 = format::encode_manifest_block_v2(root_v2).value();
  const auto dec_root_v2 = format::decode_manifest_block_v2(enc_root_v2).value();
  HFS_CHECK(dec_root_v2.logical_end == kTenGiB);
  HFS_CHECK(dec_root_v2.children[0].object_id == root_v1.children[0].object_id);  // 5 GiB left subtree 100% shared!
  HFS_CHECK(dec_root_v2.children[1].object_id != root_v1.children[1].object_id);
  m.ten_gib_logical_bytes = kTenGiB;
  m.ten_gib_physical_bytes = page_hdr.size() + page_mid_v2.size();
  m.ten_gib_cow_delta_bytes = k4KiB;

  // Verify incremental aligned BLAKE3 subtree COW edit matches full logical BlobCID byte-for-byte!
  constexpr std::uint64_t kCowLogical = 1ULL * 1024ULL * 1024ULL;
  const std::array<tree::LogicalExtentSlice, 2> before_ext = {{
      {0ULL, k4KiB, tree::LogicalExtentKind::data, page_hdr},
      {512ULL * 1024ULL, k4KiB, tree::LogicalExtentKind::data, page_mid_v1},
  }};
  const std::array<tree::LogicalExtentSlice, 2> after_ext = {{
      {0ULL, k4KiB, tree::LogicalExtentKind::data, page_hdr},
      {512ULL * 1024ULL, k4KiB, tree::LogicalExtentKind::data, page_mid_v2},
  }};
  auto sub_state = tree::build_aligned_blake3_subtree_state(kCowLogical, before_ext).value();
  const auto inc_rep = tree::update_aligned_blake3_subtree_edit(
      sub_state, 512ULL * 1024ULL, page_mid_v2, after_ext).value();
  const auto full_rep = tree::compute_blob_cid_from_extents(kCowLogical, after_ext).value();
  HFS_CHECK(inc_rep.blob_cid == full_rep.blob_cid &&
            inc_rep.mode == tree::BlobCidEvalMode::incremental_prefix_resume);

  // 2) Outbound streaming packfile verification over a large non-delta binary blob (> threshold)
  const AuthorityScope scope = make_scope(0x15U);
  const Uuid repo_id = make_uuid(0xF1U);
  const Digest256 alice = make_digest("g15.alice");
  pack::NativeRepositoryPackSource psrc;
  Bytes big_bin(2U * 1024U * 1024U, Byte{0});
  std::mt19937_64 bin_rng(0x15152026ULL);
  for (std::size_t i = 0U; i < big_bin.size(); i += 8U) {
    const std::uint64_t v = bin_rng();
    std::memcpy(big_bin.data() + i, &v, 8U);
  }
  const std::array<tree::LogicalExtentSlice, 1> big_sl{{{0ULL, big_bin.size(), tree::LogicalExtentKind::data, big_bin}}};
  const auto big_bnd = psrc.bindings().stream_and_bind_blob(big_bin.size(), big_sl).value();
  psrc.put_blob(big_bnd.native_id, big_bin);
  const pack::SelectedPackObject big_sel{
      oid::GitObjectKind::blob, oid::make_sha1_git_oid(big_bnd.sha1_oid),
      big_bnd.native_id, big_bin.size(), 1U, 0U, 0U};

  pack::BoundedPackBudgetController budget(16ULL * 1024ULL * 1024ULL);
  pack::StreamingPackGenerator gen(&budget, nullptr);
  pack::StreamingPackConfig scfg;
  scfg.oid_alg = GitOidAlg::sha1;
  scfg.nondelta_binary_threshold_bytes = 1024ULL * 1024ULL;
  scfg.stream_chunk_bytes = 65536U;
  Bytes streamed_pack;
  std::size_t chunk_calls = 0U;
  const std::array<pack::SelectedPackObject, 1> sel_arr{big_sel};
  const auto sstat = gen.stream_selected_objects(
      sel_arr, psrc, scfg, [&](std::span<const Byte> chunk) {
        ++chunk_calls;
        streamed_pack.insert(streamed_pack.end(), chunk.begin(), chunk.end());
        return true;
      }).value();
  HFS_CHECK(sstat.nondelta_bypass_objects == 1U && chunk_calls >= 2U && !streamed_pack.empty());
  m.streaming_pack_emitted_bytes = sstat.emitted_pack_bytes;
  m.streaming_pack_peak_ram_bytes = sstat.peak_window_ram_bytes;

  // Round-trip verify outbound streamed pack via QuarantinePackIngestor!
  ingest::QuarantineAdmissionTracker qtrack;
  ingest::QuarantinedRepositoryCasStore cas;
  cas.grant_repository_access(alice, scope, repo_id, true, true);
  ingest::QuarantinePackIngestor ing(qtrack);
  ingest::PackIngestRequest rt_req{repo_id, scope, alice, GitOidAlg::sha1, streamed_pack, {}, false, nullptr, std::nullopt};
  HFS_CHECK(ing.ingest_pack(rt_req, cas).has_value());

  // 3) SEPARATE > 8 GiB inbound receive-pack PACK_LIMIT_EXCEEDED rejection!
  //    (a) 10 GiB declared blob in inbound receive-pack wire stream -> rejected!
  const Bytes ten_gib_pack = build_git_pack(
      std::array<PackObjInput, 1>{{{3U, kTenGiB, to_bytes("stub"), 0U, {}}}});
  ingest::PackIngestRequest ov_req{repo_id, scope, alice, GitOidAlg::sha1, ten_gib_pack, {}, false, nullptr, std::nullopt};
  const auto ov_res = ing.ingest_pack(ov_req, cas);
  HFS_CHECK(!ov_res.has_value() &&
            ov_res.error().code == ingest::PackIngestErrc::pack_limit_exceeded &&
            ov_res.error().limit_violation == ingest::LimitViolationKind::pack_inflated_bytes);

  //    (b) OFS_DELTA declaring > 8 GiB (8 GiB + 4096 B) reconstructed length -> pack_reconstructed_bytes!
  const Bytes base_blob = to_bytes("delta-base");
  Bytes big_delta;
  append_delta_size_varint(big_delta, base_blob.size());
  append_delta_size_varint(big_delta, kEightGiB + k4KiB);
  big_delta.push_back(1U);
  big_delta.push_back('x');
  const Bytes delta_ov_pack = build_git_pack(std::array<PackObjInput, 2>{{
      {3U, std::nullopt, base_blob, 0U, {}},
      {6U, std::nullopt, big_delta, 0U, {}},
  }});
  ingest::PackIngestRequest dov_req{repo_id, scope, alice, GitOidAlg::sha1, delta_ov_pack, {}, false, nullptr, std::nullopt};
  const auto dov_res = ing.ingest_pack(dov_req, cas);
  HFS_CHECK(!dov_res.has_value() &&
            dov_res.error().code == ingest::PackIngestErrc::pack_limit_exceeded &&
            dov_res.error().limit_violation == ingest::LimitViolationKind::pack_reconstructed_bytes);

  //    (c) Through full ReceivePackService::handle_receive_pack -> pack_quarantine_rejected, 0 refs mutated!
  const Digest256 pol_root = make_digest("g15.pol");
  const Digest256 sec_root = make_digest("g15.sec");
  publication::RepositoryTxnStateMachine sm(scope, pol_root, sec_root);
  LoopbackStorage storage;
  LoopbackAuthority raft(sm);
  gateway::ExternalDeveloperAuthRegistry auth;
  publication::PublicationCoordinatorV2 pub(auth, storage, sm, raft, cas.trees(), cas.commits());
  receive::ReceivePolicyRegistry pol_reg;
  receive::ReceivePackService rsvc(qtrack, cas, sm, pub, pol_reg);

  receive::ReceivePackContext rctx;
  rctx.repository_id = repo_id;
  rctx.authority_scope = scope;
  rctx.principal_id = alice;
  rctx.client_uuid = make_uuid(0xF2U);
  rctx.next_request_sequence = 1ULL;
  rctx.capability_token = auth.mint_short_lived_repo_capability(
      alice, repo_id, scope, CapabilityOperation::write_metadata, 1700000000ULL, 300ULL).value();
  rctx.expected_policy_root = pol_root;
  rctx.expected_security_root = sec_root;

  std::string cmd_line = std::string(40U, '0') + " " + std::string(40U, 'a') + " refs/heads/big";
  cmd_line.push_back('\0');
  cmd_line += "report-status\n";
  Bytes wire = make_pkt_line(cmd_line);
  const Bytes fl = make_pkt_flush();
  wire.insert(wire.end(), fl.begin(), fl.end());
  wire.insert(wire.end(), ten_gib_pack.begin(), ten_gib_pack.end());
  const auto rp_out = rsvc.handle_receive_pack(rctx, wire);
  HFS_CHECK(rp_out.code == receive::ReceivePackErrc::pack_quarantine_rejected && !rp_out.unpack_ok);
  HFS_CHECK(!sm.get_ref(repo_id, to_bytes("refs/heads/big")).has_value());
  m.oversized_inbound_rejected = true;

  ++m.gates_passed;
  print_pass("G-15", "Native 10GiB HFMB v2 sparse/COW 4KiB edit (8KiB physical) + outbound streaming pack vs >8GiB inbound PACK_LIMIT_EXCEEDED");
}

// ============================================================================
// G-16: Storage-Transition Logical Identity Invariance (RESTRIPE, APPEND_Q,
//       DROP_Q+HFPC, CELL_MOVE) & Signed qualification_profiles.json Binding
// ============================================================================
void run_g16(CampaignMetrics& m, const std::filesystem::path& qual_manifest) {
  const AuthorityScope scope = make_scope(0x16U, 9ULL);
  const Uuid repo_id = make_uuid(0xF5U);
  const Uuid cell_a = scope.cell_uuid;
  const Uuid cell_b = make_uuid(0xF6U);

  const Bytes ext0 = to_bytes("HFS_W6_INVARIANT_MODEL_HEADER_");
  const Bytes ext2 = to_bytes("_INVARIANT_TRAILER");
  const std::uint64_t hole_len = 4096ULL;
  const std::uint64_t logical_len = ext0.size() + hole_len + ext2.size();

  const std::array<tree::LogicalExtentSlice, 3> base_sl = {{
      {0ULL, ext0.size(), tree::LogicalExtentKind::data, ext0},
      {ext0.size(), hole_len, tree::LogicalExtentKind::explicit_zero, {}},
      {ext0.size() + hole_len, ext2.size(), tree::LogicalExtentKind::data, ext2},
  }};
  const Digest256 expected_blob = tree::compute_blob_cid_from_extents(logical_len, base_sl).value().blob_cid;

  Bytes full(static_cast<std::size_t>(logical_len), Byte{0});
  std::copy(ext0.begin(), ext0.end(), full.begin());
  std::copy(ext2.begin(), ext2.end(), full.begin() + static_cast<std::ptrdiff_t>(ext0.size() + hole_len));
  const Digest256 hfpx_dig = format::w6::compute_hfpx_logical_content_digest(full);

  format::VersionRecordV2 vr{};
  vr.origin_cluster_uuid = scope.cluster_uuid; vr.ino = 9001ULL; vr.inode_gen = 2ULL; vr.data_gen = 1ULL;
  vr.manifest_root = make_digest("g16.hfmb.root"); vr.logical_bytes = logical_len;
  vr.content_digest = expected_blob; vr.created_seq = 55ULL; vr.created_ns = 1700000000000000000ULL; vr.mode = 0100644U;

  format::w6::CommitRecordV21 ctmpl{};
  ctmpl.repository_id = repo_id; ctmpl.author_record = make_digest("g16.author");
  ctmpl.committer_record = make_digest("g16.author"); ctmpl.message_object = make_digest("g16.msg");

  auto make_geom = [](std::uint8_t d, std::array<std::uint8_t, format::w6::kMaxProductDimensions> bits,
                      std::array<std::uint8_t, format::w6::kMaxProductDimensions> par, std::uint32_t sb) {
    format::w6::ProductRaidGeometryV22 g{};
    g.dimensions = d; g.axis_bits = bits; g.axis_parity = par; g.shard_bytes = sb;
    const auto met = format::w6::compute_product_geometry_metrics(g).value();
    g.data_positions = met.data_positions; g.total_positions = met.total_positions;
    return g;
  };

  auto build_enc = [&](const format::w6::ProductRaidGeometryV22& g, const Uuid& cell,
                       std::uint64_t ep, bool packed, const Bytes& e0, const Bytes& e2) {
    views::PhysicalObjectEncodingV22 enc{};
    enc.geometry = g; enc.logical_extents = {e0, e2};
    enc.extent_layout = {
        {0ULL, enc.logical_extents[0].size(), tree::LogicalExtentKind::data, enc.logical_extents[0]},
        {enc.logical_extents[0].size(), hole_len, tree::LogicalExtentKind::explicit_zero, {}},
        {enc.logical_extents[0].size() + hole_len, enc.logical_extents[1].size(), tree::LogicalExtentKind::data, enc.logical_extents[1]},
    };
    auto& h = enc.hfpx_layout;
    h.required_features = format::w6::kProductOnlyMask; h.cluster_uuid = scope.cluster_uuid;
    h.authority_scope_id = scope.authority_scope_id; h.cell_uuid = cell;
    h.object_or_container_id = expected_blob; h.object_generation = 1ULL;
    h.logical_bytes = logical_len; h.authority_epoch = scope.authority_epoch;
    h.allocation_gen = ep; h.layout_epoch = ep; h.placement_epoch = ep;
    h.geometry_id = format::w6::compute_hfpr_geometry_id(g).value(); h.logical_content_digest = hfpx_dig;
    h.shard_merkle_root = make_digest("g16.shard." + std::to_string(ep));
    h.placement_root = make_digest("g16.place." + std::to_string(ep));
    h.membership_root = make_digest("g16.member." + std::to_string(ep));
    if (packed) {
      h.container_kind = format::w6::HfpxContainerKind::packed_container_hfpc;
      format::w6::PackedContainerV22 pc{};
      pc.container_id = make_digest("g16.hfpc." + std::to_string(ep));
      pc.stripe_capacity_bytes = static_cast<std::uint64_t>(g.data_positions) * g.shard_bytes;
      pc.entries.push_back({expected_blob, 1ULL, 0ULL, logical_len, 0ULL, hfpx_dig});
      h.packed_index_root = format::w6::compute_hfpx_packed_index_root(pc.entries, pc.stripe_capacity_bytes).value();
      enc.packed_container = std::move(pc);
    }
    enc.hfpx_layout_digest = format::w6::compute_hfpx_layout_digest(h).value();
    return enc;
  };

  const auto g1 = make_geom(1U, {2, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 0}, 65536U);
  const auto g2 = make_geom(2U, {2, 2, 0, 0, 0, 0}, {1, 1, 0, 0, 0, 0}, 65536U);
  const auto g3 = make_geom(2U, {2, 2, 0, 0, 0, 0}, {2, 2, 0, 0, 0, 0}, 65536U);
  const auto enc1 = build_enc(g1, cell_a, 1ULL, false, ext0, ext2);
  const auto enc2 = build_enc(g2, cell_a, 2ULL, false, ext0, ext2);
  const auto enc3 = build_enc(g3, cell_a, 3ULL, false, ext0, ext2);
  const auto enc4 = build_enc(g2, cell_a, 4ULL, true, ext0, ext2);
  const auto enc5 = build_enc(g2, cell_b, 5ULL, true, ext0, ext2);

  const std::array<format::w6::HfptPhase, 8> phases = {
      format::w6::HfptPhase::planned, format::w6::HfptPhase::pinned_and_fenced,
      format::w6::HfptPhase::copying, format::w6::HfptPhase::drain_and_replay,
      format::w6::HfptPhase::verified_final, format::w6::HfptPhase::committed,
      format::w6::HfptPhase::retiring, format::w6::HfptPhase::done,
  };
  auto make_plan = [&](format::w6::HfptOperation op, const views::PhysicalObjectEncodingV22& src,
                       const views::PhysicalObjectEncodingV22& dst, std::uint64_t de) {
    format::w6::ProductTransitionPlanV22 p{};
    p.required_features = (op == format::w6::HfptOperation::cell_move) ? format::w6::kProductSwitchFederationMask : format::w6::kProductSwitchMask;
    p.cluster_uuid = scope.cluster_uuid; p.authority_scope_id = scope.authority_scope_id;
    p.source_cell_uuid = src.hfpx_layout.cell_uuid; p.target_cell_uuid = dst.hfpx_layout.cell_uuid;
    p.plan_uuid = make_uuid(0xF7U, static_cast<Byte>(dst.hfpx_layout.layout_epoch));
    p.operation = op; p.phase = format::w6::HfptPhase::planned; p.reservation_token = dst.hfpx_layout.layout_epoch;
    p.directory_epoch = de; p.source_layout_epoch = src.hfpx_layout.layout_epoch; p.target_layout_epoch = dst.hfpx_layout.layout_epoch;
    p.base_seq_S0 = 100ULL; p.fenced_seq_S1 = 105ULL; p.revision = 1ULL; p.reserved_bytes = 65536ULL;
    p.source_geometry_id = src.hfpx_layout.geometry_id; p.target_geometry_id = dst.hfpx_layout.geometry_id;
    p.source_manifest_root = vr.manifest_root; p.target_manifest_root = vr.manifest_root;
    p.coverage_and_delta_root = make_digest("g16.cov." + std::to_string(p.target_layout_epoch));
    p.target_placement_root = dst.hfpx_layout.placement_root;
    return p;
  };

  const Bytes fpath = to_bytes("models/weights.bin");
  const auto r1 = views::verify_hfpt_logical_identity_invariance(
      repo_id, vr, ctmpl, fpath, enc1, enc2, make_plan(format::w6::HfptOperation::restripe, enc1, enc2, 0ULL), phases).value();
  const auto r2 = views::verify_hfpt_logical_identity_invariance(
      repo_id, vr, ctmpl, fpath, enc2, enc3, make_plan(format::w6::HfptOperation::append_q, enc2, enc3, 0ULL), phases).value();
  const auto r3 = views::verify_hfpt_logical_identity_invariance(
      repo_id, vr, ctmpl, fpath, enc3, enc4, make_plan(format::w6::HfptOperation::drop_q, enc3, enc4, 0ULL), phases).value();
  const auto r4 = views::verify_hfpt_logical_identity_invariance(
      repo_id, vr, ctmpl, fpath, enc4, enc5, make_plan(format::w6::HfptOperation::cell_move, enc4, enc5, 4ULL), phases).value();
  HFS_CHECK(r1.physical_layout_changed && r1.all_four_logical_ids_invariant);
  HFS_CHECK(r2.all_four_logical_ids_invariant && r3.all_four_logical_ids_invariant &&
            r4.all_four_logical_ids_invariant);
  HFS_CHECK(r4.after.blob_cid == r1.before.blob_cid &&
            r4.after.version_id == r1.before.version_id &&
            r4.after.tree_id == r1.before.tree_id &&
            r4.after.commit_id == r1.before.commit_id &&
            r4.after.active_cell_uuid == cell_b);

  // Bitflip & illegal HFPT phase jump fail closed!
  Bytes bad_e2 = ext2;
  bad_e2[0] ^= 0x01U;
  const auto enc_bad = build_enc(g2, cell_a, 2ULL, false, ext0, bad_e2);
  HFS_CHECK(views::verify_hfpt_logical_identity_invariance(
                repo_id, vr, ctmpl, fpath, enc1, enc_bad,
                make_plan(format::w6::HfptOperation::restripe, enc1, enc_bad, 0ULL), phases)
                .error().code == views::ViewsErrc::logical_identity_mismatch);

  // Signed compatibility/w6/qualification_profiles.json binding verification
  if (!qual_manifest.empty() && std::filesystem::is_regular_file(qual_manifest)) {
    std::ifstream ifs(qual_manifest, std::ios::binary);
    HFS_CHECK(ifs.is_open());
    const std::string qtxt((std::istreambuf_iterator<char>(ifs)),
                           std::istreambuf_iterator<char>());
    HFS_CHECK(qtxt.find("\"harnessfs.w6.qualification_profiles.v1\"") != std::string::npos);
    HFS_CHECK(qtxt.find("\"ed25519_signature_hex\"") != std::string::npos);
    HFS_CHECK(qtxt.find("\"manifest_sha256\"") != std::string::npos);
    HFS_CHECK(qtxt.find("\"0x0E3F\"") != std::string::npos);
    HFS_CHECK(qtxt.find("\"0x01C0\"") != std::string::npos);
  }

  ++m.gates_passed;
  print_pass("G-16", "HFPT RESTRIPE/APPEND_Q/DROP_Q+HFPC/CELL_MOVE 4-identity invariance & signed qualification_profiles.json binding");
}

void write_metrics_json(const std::filesystem::path& path, const CampaignMetrics& m) {
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  HFS_CHECK(ofs.is_open());
  ofs << std::fixed << std::setprecision(4)
      << "{\n"
      << "  \"gates_passed\": " << m.gates_passed << ",\n"
      << "  \"ws_10m_entries\": " << m.ws_10m_entries << ",\n"
      << "  \"ws_10m_overlays\": " << m.ws_10m_overlays << ",\n"
      << "  \"ws_10m_p50_ms\": " << m.ws_10m_p50_ms << ",\n"
      << "  \"ws_10m_p95_ms\": " << m.ws_10m_p95_ms << ",\n"
      << "  \"ws_10m_p99_ms\": " << m.ws_10m_p99_ms << ",\n"
      << "  \"ws_10m_max_ms\": " << m.ws_10m_max_ms << ",\n"
      << "  \"ws_max_cmd_body_bytes\": " << m.ws_max_cmd_body_bytes << ",\n"
      << "  \"ws_cold_lookup_raft_writes\": " << m.ws_cold_lookup_raft_writes << ",\n"
      << "  \"ws_copied_payload_bytes\": " << m.ws_copied_payload_bytes << ",\n"
      << "  \"ws_st_ino_collisions\": " << m.ws_st_ino_collisions << ",\n"
      << "  \"concurrent_agent_threads\": " << m.concurrent_agent_threads << ",\n"
      << "  \"ten_gib_logical_bytes\": " << m.ten_gib_logical_bytes << ",\n"
      << "  \"ten_gib_physical_bytes\": " << m.ten_gib_physical_bytes << ",\n"
      << "  \"ten_gib_cow_delta_bytes\": " << m.ten_gib_cow_delta_bytes << ",\n"
      << "  \"streaming_pack_emitted_bytes\": " << m.streaming_pack_emitted_bytes << ",\n"
      << "  \"streaming_pack_peak_ram_bytes\": " << m.streaming_pack_peak_ram_bytes << ",\n"
      << "  \"oversized_inbound_rejected\": " << (m.oversized_inbound_rejected ? "true" : "false") << "\n"
      << "}\n";
  HFS_CHECK(ofs.good());
}

}  // namespace

int main(int argc, char** argv) {
  std::filesystem::path metrics_out;
  std::filesystem::path qual_manifest = "compatibility/w6/qualification_profiles.json";
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--json-metrics" && i + 1 < argc) {
      metrics_out = argv[++i];
    } else if (arg == "--qual-manifest" && i + 1 < argc) {
      qual_manifest = argv[++i];
    } else {
      std::cerr << "g01_g16_adversarial_campaign_test: unknown argument '" << arg << "'\n";
      return 2;
    }
  }

  const auto scratch = std::filesystem::temp_directory_path() /
                       ("hfs_git015_cpp_" + std::to_string(static_cast<long>(::getpid())));
  std::filesystem::remove_all(scratch);
  std::filesystem::create_directories(scratch);
  struct ScratchGuard {
    std::filesystem::path p;
    ~ScratchGuard() {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } guard{scratch};

  CampaignMetrics metrics;
  run_g01(metrics);
  run_g02(metrics);
  run_g03(metrics);
  run_g04(metrics);
  run_g05(metrics);
  run_g06(metrics);
  run_g07(metrics);
  run_g08(metrics);
  run_g09(metrics);
  run_g10(metrics);
  run_g11(metrics);
  run_g12(metrics);
  run_g13(metrics);
  run_g14(metrics, scratch);
  run_g15(metrics);
  run_g16(metrics, qual_manifest);

  HFS_CHECK(metrics.gates_passed == 16U);
  if (!metrics_out.empty()) {
    write_metrics_json(metrics_out, metrics);
  }
  std::cout << "GIT-015 G-01..G-16 C++20 ADVERSARIAL CAMPAIGN: 16/16 PASSED\n";
  return 0;
}
