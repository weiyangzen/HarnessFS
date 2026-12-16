#include <harnessfs/restore/quorum_salvage.hpp>

#include <algorithm>
#include <cstring>
#include <limits>
#include <mutex>
#include <set>

namespace harnessfs::restore::quorum_salvage {
namespace {

namespace crypto = platform::crypto;
namespace wal = platform::wal;
namespace ports = platform::ports;
namespace cluster = platform::cluster;

constexpr std::string_view kAttestDomain{"HFS-QUORUM-SALVAGE-ATTEST-v2\0", 29};
constexpr std::string_view kCommitDomain{"HFS-QUORUM-RECOVERY-COMMIT-v2\0", 30};
constexpr std::string_view kSnapSigDomain{"HFS-RAFT-SNAP-ENV-v2\0", 21};
constexpr std::string_view kPlanDomain{"HFS-SALVAGE-PLAN-v2\0", 20};
constexpr std::string_view kCapTokenDomain{"HFS-SALVAGE-CAP-v2\0", 19};
constexpr std::string_view kCaFpDomain{"HFS-CA-ROOT-v2\0", 15};
constexpr std::array<Byte, 4> kNsStateMagic{'H', 'F', 'Q', 'N'}, kTailUpsertMagic{'H', 'F', 'Q', 'U'};
constexpr std::array<Byte, 4> kTailUnlinkMagic{'H', 'F', 'Q', 'D'}, kSnapEnvMagic{'H', 'F', 'Q', 'C'};
constexpr std::array<Byte, 4> kSuperMagic{'H', 'F', 'Q', 'S'}, kKeysMagic{'H', 'F', 'Q', 'K'};
constexpr std::uint32_t kLedgerRecordAttestation = 1, kLedgerRecordCommit = 2, kLedgerRecordMutation = 3;

template <class T>
bool is_zero(const T& arr) noexcept { return std::all_of(arr.begin(), arr.end(), [](Byte b) { return b == 0; }); }
std::span<const std::byte> as_std_bytes(std::span<const Byte> s) noexcept { return std::as_bytes(s); }
Bytes from_std_bytes(std::span<const std::byte> s) {
  Bytes out(s.size());
  for (std::size_t i = 0; i != s.size(); ++i) out[i] = std::to_integer<Byte>(s[i]);
  return out;
}
std::string hex_encode(std::span<const Byte> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out; out.reserve(bytes.size() * 2U);
  for (const Byte b : bytes) { out.push_back(kHex[(b >> 4U) & 0x0FU]); out.push_back(kHex[b & 0x0FU]); }
  return out;
}

class LeWriter {
 public:
  void u8(Byte v) { buf_.push_back(v); }
  void u16(std::uint16_t v) { buf_.push_back(static_cast<Byte>(v & 0xFFU)); buf_.push_back(static_cast<Byte>((v >> 8U) & 0xFFU)); }
  void u32(std::uint32_t v) { for (unsigned s = 0; s != 32; s += 8) buf_.push_back(static_cast<Byte>((v >> s) & 0xFFU)); }
  void u64(std::uint64_t v) { for (unsigned s = 0; s != 64; s += 8) buf_.push_back(static_cast<Byte>((v >> s) & 0xFFU)); }
  template <std::size_t N> void fixed(const std::array<Byte, N>& a) { buf_.insert(buf_.end(), a.begin(), a.end()); }
  void raw(std::span<const Byte> s) { buf_.insert(buf_.end(), s.begin(), s.end()); }
  void str(std::string_view s) { u32(static_cast<std::uint32_t>(s.size())); buf_.insert(buf_.end(), s.begin(), s.end()); }
  void bytes(std::span<const Byte> b) { u32(static_cast<std::uint32_t>(b.size())); buf_.insert(buf_.end(), b.begin(), b.end()); }
  void opt_digest(const std::optional<Digest256>& d) { if (d) { u8(1); fixed(*d); } else u8(0); }
  Bytes finish() && { return std::move(buf_); }
 private:
  Bytes buf_;
};

class LeReader {
 public:
  explicit LeReader(std::span<const Byte> s) noexcept : s_(s) {}
  [[nodiscard]] std::size_t rem() const noexcept { return s_.size() - pos_; }
  bool u8(Byte& v) noexcept { if (rem() < 1) return false; v = s_[pos_++]; return true; }
  bool u16(std::uint16_t& v) noexcept {
    if (rem() < 2) return false;
    v = static_cast<std::uint16_t>(s_[pos_]) | static_cast<std::uint16_t>(static_cast<std::uint16_t>(s_[pos_ + 1]) << 8U);
    pos_ += 2; return true;
  }
  bool u32(std::uint32_t& v) noexcept {
    if (rem() < 4) return false;
    v = 0; for (unsigned sh = 0; sh != 32; sh += 8) v |= static_cast<std::uint32_t>(s_[pos_++]) << sh;
    return true;
  }
  bool u64(std::uint64_t& v) noexcept {
    if (rem() < 8) return false;
    v = 0; for (unsigned sh = 0; sh != 64; sh += 8) v |= static_cast<std::uint64_t>(s_[pos_++]) << sh;
    return true;
  }
  template <std::size_t N> bool fixed(std::array<Byte, N>& a) noexcept {
    if (rem() < N) return false;
    std::copy_n(s_.data() + pos_, N, a.begin()); pos_ += N; return true;
  }
  bool str(std::string& out, std::size_t max_len = 65536) {
    std::uint32_t n = 0; if (!u32(n) || n > max_len || rem() < n) return false;
    out.assign(reinterpret_cast<const char*>(s_.data() + pos_), n); pos_ += n; return true;
  }
  bool bytes(Bytes& out, std::size_t max_len = 64U * 1024U * 1024U) {
    std::uint32_t n = 0; if (!u32(n) || n > max_len || rem() < n) return false;
    out.assign(s_.data() + pos_, s_.data() + pos_ + n); pos_ += n; return true;
  }
  bool opt_digest(std::optional<Digest256>& d) noexcept {
    Byte tag = 0; if (!u8(tag)) return false;
    if (tag == 0) { d.reset(); return true; }
    Digest256 tmp{}; if (tag != 1 || !fixed(tmp)) return false;
    d = tmp; return true;
  }
 private:
  std::span<const Byte> s_; std::size_t pos_{0};
};

void write_inode(LeWriter& w, const SalvageInodeRecord& in) {
  w.u64(in.ino); w.u64(in.inode_gen); w.u64(in.data_gen); w.u64(in.size_bytes);
  w.u32(in.mode); w.opt_digest(in.manifest_root); w.str(in.canonical_path);
}

bool read_inode(LeReader& r, SalvageInodeRecord& rec) {
  return r.u64(rec.ino) && r.u64(rec.inode_gen) && r.u64(rec.data_gen) &&
         r.u64(rec.size_bytes) && r.u32(rec.mode) && r.opt_digest(rec.manifest_root) &&
         r.str(rec.canonical_path, 4096) && rec.ino != 0 && !rec.canonical_path.empty();
}

void write_missing_shard(LeWriter& w, const MissingShardCoordinate& ms) {
  w.fixed(ms.content_id); w.u64(ms.object_generation); w.u64(ms.extent_index);
  w.u64(ms.logical_offset); w.u64(ms.logical_length); w.u8(ms.shard_index);
  w.fixed(ms.expected_node_uuid); w.fixed(ms.expected_device_uuid);
}

bool read_missing_shard(LeReader& r, MissingShardCoordinate& ms) {
  return r.fixed(ms.content_id) && r.u64(ms.object_generation) && r.u64(ms.extent_index) &&
         r.u64(ms.logical_offset) && r.u64(ms.logical_length) && r.u8(ms.shard_index) &&
         r.fixed(ms.expected_node_uuid) && r.fixed(ms.expected_device_uuid);
}

bool valid_salvage_mode(SalvageMode m) noexcept {
  return m == SalvageMode::force_new_cluster || m == SalvageMode::recover_quorum;
}
bool valid_fence_method(VoterFenceMethod m) noexcept {
  const auto v = static_cast<std::uint8_t>(m);
  return v >= 1 && v <= 5;
}
bool is_mutating_capability(ports::CapabilityOperation op) noexcept {
  return op != ports::CapabilityOperation::read_data &&
         op != ports::CapabilityOperation::read_metadata;
}

Digest256 compute_ca_fingerprint(const Ed25519PublicKey& ca_pub) noexcept {
  crypto::Blake3Hasher h;
  h.update(kCaFpDomain); h.update(ca_pub);
  return h.finalize();
}

Result<Digest256> hkdf_derive_32(std::span<const Byte> salt, std::span<const Byte> ikm,
                                 std::string_view info) {
  auto sb = crypto::hkdf_sha256(salt, ikm, info, 32U);
  if (!sb || sb.value().size() != 32U)
    return Result<Digest256>::failure(Errc::key_reuse, "HKDF-SHA-256 expansion failed");
  Digest256 out{};
  std::copy_n(sb.value().data(), 32U, out.begin());
  return Result<Digest256>::success(out);
}

struct RotatedSecretMaterial {
  RotatedClusterCredentials pub{};
  crypto::FixedSecret<32> ca_seed{}, voter_seed{}, issuer_seed{}, receipt_seed{}, handle_master{};
};

Result<RotatedSecretMaterial> derive_rotated_secrets(
    const SurvivingNodeContext& ctx, const Digest256& attestation_digest,
    const Digest256& entropy, std::uint64_t new_epoch) {
  LeWriter ikm_w;
  ikm_w.fixed(attestation_digest); ikm_w.fixed(entropy); ikm_w.fixed(ctx.old_cluster_id);
  ikm_w.u64(ctx.old_config_epoch); ikm_w.u64(ctx.surviving_voter_node_id);
  ikm_w.fixed(ctx.surviving_voter_node_uuid); ikm_w.u64(new_epoch);
  const Bytes ikm = std::move(ikm_w).finish();

  auto cid_m = hkdf_derive_32(attestation_digest, ikm, "hfs.salvage.cluster_id.v2");
  auto ca_s = hkdf_derive_32(attestation_digest, ikm, "hfs.salvage.ca_ed25519.v2");
  auto vt_s = hkdf_derive_32(attestation_digest, ikm, "hfs.salvage.voter_ed25519.v2");
  auto is_s = hkdf_derive_32(attestation_digest, ikm, "hfs.salvage.cap_issuer_ed25519.v2");
  auto rc_s = hkdf_derive_32(attestation_digest, ikm, "hfs.salvage.node_receipt_ed25519.v2");
  auto hm_s = hkdf_derive_32(attestation_digest, ikm, "hfs.salvage.handle_hmac.v2");
  if (!cid_m || !ca_s || !vt_s || !is_s || !rc_s || !hm_s)
    return Result<RotatedSecretMaterial>::failure(Errc::key_reuse, "HKDF failure");

  RotatedSecretMaterial mat;
  std::copy_n(cid_m.value().begin(), 16U, mat.pub.cluster_id.begin());
  if (mat.pub.cluster_id == ctx.old_cluster_id || is_zero(mat.pub.cluster_id)) {
    mat.pub.cluster_id[0] ^= 0xA5U;
    if (is_zero(mat.pub.cluster_id)) mat.pub.cluster_id[0] = 0x5AU;
  }
  mat.pub.origin_cluster_id = ctx.old_cluster_id;
  mat.pub.config_epoch = new_epoch;
  mat.pub.fenced_through_epoch = ctx.old_config_epoch;
  mat.pub.single_voter_node_id = ctx.surviving_voter_node_id;
  mat.pub.single_voter_node_uuid = ctx.surviving_voter_node_uuid;

  mat.ca_seed = crypto::FixedSecret<32>::from_array(ca_s.value());
  mat.voter_seed = crypto::FixedSecret<32>::from_array(vt_s.value());
  mat.issuer_seed = crypto::FixedSecret<32>::from_array(is_s.value());
  mat.receipt_seed = crypto::FixedSecret<32>::from_array(rc_s.value());
  mat.handle_master = crypto::FixedSecret<32>::from_array(hm_s.value());
  auto ca_kp = crypto::ed25519_from_seed(mat.ca_seed), vt_kp = crypto::ed25519_from_seed(mat.voter_seed);
  auto is_kp = crypto::ed25519_from_seed(mat.issuer_seed), rc_kp = crypto::ed25519_from_seed(mat.receipt_seed);
  if (!ca_kp || !vt_kp || !is_kp || !rc_kp)
    return Result<RotatedSecretMaterial>::failure(Errc::key_reuse, "Ed25519 keygen failed");

  mat.pub.ca_root_public_key = ca_kp.value().public_key;
  mat.pub.ca_fingerprint = compute_ca_fingerprint(mat.pub.ca_root_public_key);
  mat.pub.consensus_voter_public_key = vt_kp.value().public_key;
  mat.pub.consensus_voter_key_id = crypto::blake3_256(mat.pub.consensus_voter_public_key);
  mat.pub.capability_issuer_public_key = is_kp.value().public_key;
  mat.pub.capability_issuer_key_id = crypto::blake3_256(mat.pub.capability_issuer_public_key);
  mat.pub.write_receipt_public_key = rc_kp.value().public_key;
  mat.pub.write_receipt_key_id = crypto::blake3_256(mat.pub.write_receipt_public_key);

  if (mat.pub.ca_root_public_key == ctx.old_ca_public_key ||
      mat.pub.capability_issuer_public_key == ctx.old_capability_issuer_public_key)
    return Result<RotatedSecretMaterial>::failure(Errc::key_reuse, "rotated key matched old key");
  for (const auto& [vid, old_vpk] : ctx.old_voter_pubkeys)
    if ((void)vid, mat.pub.consensus_voter_public_key == old_vpk)
      return Result<RotatedSecretMaterial>::failure(Errc::key_reuse, "voter key reuse");
  for (const auto& [nid, old_rpk] : ctx.old_node_receipt_pubkeys)
    if ((void)nid, mat.pub.write_receipt_public_key == old_rpk)
      return Result<RotatedSecretMaterial>::failure(Errc::key_reuse, "receipt key reuse");

  const ports::AuthorityScope sc{mat.pub.cluster_id, mat.pub.cluster_id, crypto::blake3_256(mat.pub.cluster_id), new_epoch};
  ports::KeyRoleRegistry reg;
  if (!reg.register_key({mat.pub.ca_fingerprint, ports::KeyRole::mtls_transport, new_epoch, mat.pub.ca_root_public_key, sc}) ||
      !reg.register_key({mat.pub.consensus_voter_key_id, ports::KeyRole::consensus_voter, new_epoch, mat.pub.consensus_voter_public_key, sc}) ||
      !reg.register_key({mat.pub.capability_issuer_key_id, ports::KeyRole::capability_issuer, new_epoch, mat.pub.capability_issuer_public_key, sc}) ||
      !reg.register_key({mat.pub.write_receipt_key_id, ports::KeyRole::node_receipt, new_epoch, mat.pub.write_receipt_public_key, sc}))
    return Result<RotatedSecretMaterial>::failure(Errc::key_reuse, "KeyRoleRegistry check failed");
  return Result<RotatedSecretMaterial>::success(std::move(mat));
}

std::uint8_t gf256_mul(std::uint8_t a, std::uint8_t b) noexcept {
  std::uint8_t p = 0;
  for (int i = 0; i < 8; ++i) {
    if ((b & 1U) != 0) p ^= a;
    const bool hi = (a & 0x80U) != 0;
    a = static_cast<std::uint8_t>(a << 1U);
    if (hi) a ^= 0x1DU;
    b = static_cast<std::uint8_t>(b >> 1U);
  }
  return p;
}

std::uint8_t gf256_inv(std::uint8_t a) noexcept {
  if (a == 0) return 0;
  std::uint8_t res = 1, base = a, exp = 254;
  while (exp > 0) {
    if ((exp & 1U) != 0) res = gf256_mul(res, base);
    base = gf256_mul(base, base);
    exp = static_cast<std::uint8_t>(exp >> 1U);
  }
  return res;
}

ports::CodecFamily codec_family_for(format::Codec c) noexcept {
  switch (c) {
    case format::Codec::rep2: return ports::CodecFamily::rep2;
    case format::Codec::rep3: return ports::CodecFamily::rep3;
    case format::Codec::xor_p: return ports::CodecFamily::xor_p;
    case format::Codec::reed_solomon_pq: return ports::CodecFamily::reed_solomon_pq;
  }
  return ports::CodecFamily::unspecified;
}

Result<Bytes> reconstruct_stripe_payload(
    format::Codec codec, std::uint8_t k, std::uint8_t m, std::size_t logical_length,
    const std::vector<std::optional<Bytes>>& shards, const ports::ErasureCodecPort* external_codec) {
  const std::size_t total = static_cast<std::size_t>(k) + m;
  if (k == 0 || logical_length == 0 || shards.size() != total)
    return Result<Bytes>::failure(Errc::data_unreadable, "invalid stripe geometry");
  const std::size_t shard_len = (logical_length + k - 1U) / k;

  if (codec == format::Codec::rep2 || codec == format::Codec::rep3) {
    for (const auto& s : shards) {
      if (s && s->size() == logical_length) return Result<Bytes>::success(*s);
    }
    return Result<Bytes>::failure(Errc::data_unreadable, "no surviving replica");
  }

  bool all_data = true;
  for (std::uint8_t i = 0; i != k; ++i) {
    if (!shards[i] || shards[i]->size() != shard_len) { all_data = false; break; }
  }
  if (all_data) {
    Bytes out;
    out.reserve(k * shard_len);
    for (std::uint8_t i = 0; i != k; ++i) out.insert(out.end(), shards[i]->begin(), shards[i]->end());
    out.resize(logical_length);
    return Result<Bytes>::success(std::move(out));
  }

  if (external_codec != nullptr) {
    auto rec = external_codec->reconstruct({codec_family_for(codec), k, m, {}, {}}, logical_length, shards);
    return (rec && rec.value().size() == logical_length)
               ? Result<Bytes>::success(std::move(rec).value())
               : Result<Bytes>::failure(Errc::data_unreadable, "codec reconstruct failed");
  }

  if (m == 1 && codec == format::Codec::xor_p) {
    std::optional<std::size_t> missing_idx;
    for (std::size_t i = 0; i != total; ++i) {
      if (!shards[i] || shards[i]->size() != shard_len) {
        if (missing_idx.has_value())
          return Result<Bytes>::failure(Errc::data_unreadable, "multiple missing shards in RAID-5");
        missing_idx = i;
      }
    }
    if (!missing_idx.has_value() || *missing_idx >= k)
      return Result<Bytes>::failure(Errc::data_unreadable, "unexpected RAID-5 shard state");
    Bytes recovered(shard_len, 0);
    for (std::size_t i = 0; i != total; ++i) {
      if (i == *missing_idx) continue;
      for (std::size_t b = 0; b != shard_len; ++b) recovered[b] ^= (*shards[i])[b];
    }
    Bytes out;
    out.reserve(k * shard_len);
    for (std::uint8_t i = 0; i != k; ++i) {
      const Bytes& src = (i == *missing_idx) ? recovered : *shards[i];
      out.insert(out.end(), src.begin(), src.end());
    }
    out.resize(logical_length);
    return Result<Bytes>::success(std::move(out));
  }

  if (k == 2 && m == 2 && codec == format::Codec::reed_solomon_pq) {
    const bool has_d0 = shards[0] && shards[0]->size() == shard_len;
    const bool has_d1 = shards[1] && shards[1]->size() == shard_len;
    const bool has_p = shards[2] && shards[2]->size() == shard_len;
    const bool has_q = shards[3] && shards[3]->size() == shard_len;
    Bytes d0 = has_d0 ? *shards[0] : Bytes(shard_len, 0);
    Bytes d1 = has_d1 ? *shards[1] : Bytes(shard_len, 0);
    if (!has_d0 && has_d1 && has_p) {
      for (std::size_t b = 0; b != shard_len; ++b) d0[b] = (*shards[1])[b] ^ (*shards[2])[b];
    } else if (has_d0 && !has_d1 && has_p) {
      for (std::size_t b = 0; b != shard_len; ++b) d1[b] = (*shards[0])[b] ^ (*shards[2])[b];
    } else if (!has_d0 && has_d1 && has_q) {
      for (std::size_t b = 0; b != shard_len; ++b) d0[b] = (*shards[3])[b] ^ gf256_mul(0x02U, (*shards[1])[b]);
    } else if (has_d0 && !has_d1 && has_q) {
      const std::uint8_t inv2 = gf256_inv(0x02U);
      for (std::size_t b = 0; b != shard_len; ++b) d1[b] = gf256_mul(inv2, (*shards[3])[b] ^ (*shards[0])[b]);
    } else if (!has_d0 && !has_d1 && has_p && has_q) {
      const std::uint8_t inv3 = gf256_inv(0x03U);
      for (std::size_t b = 0; b != shard_len; ++b) {
        d1[b] = gf256_mul(inv3, (*shards[2])[b] ^ (*shards[3])[b]);
        d0[b] = (*shards[2])[b] ^ d1[b];
      }
    } else {
      return Result<Bytes>::failure(Errc::data_unreadable, "insufficient RAID-6 shards");
    }
    Bytes out;
    out.reserve(2U * shard_len);
    out.insert(out.end(), d0.begin(), d0.end());
    out.insert(out.end(), d1.begin(), d1.end());
    out.resize(logical_length);
    return Result<Bytes>::success(std::move(out));
  }
  return Result<Bytes>::failure(Errc::data_unreadable, "unsupported erasure reconstruction");
}

struct ProbedExtentOutcome {
  ExtentSalvageStatus status{};
  Result<Bytes> payload{Result<Bytes>::failure(Errc::data_unreadable)};
};

ProbedExtentOutcome probe_and_reconstruct_extent(
    const format::ManifestExtentV2& ext, std::uint64_t ext_idx,
    const Uuid& origin_cluster_id, const Uuid& active_cluster_id,
    std::span<const ReachableStorageTarget> reachable_targets,
    const std::map<Uuid, Ed25519PublicKey>& trusted_receipt_pubkeys,
    const std::map<std::tuple<Digest256, std::uint64_t, std::uint64_t>, ExpectedExtentLayout>& expected_layouts,
    const ports::ErasureCodecPort* erasure_codec) {
  ProbedExtentOutcome out;
  auto& es = out.status;
  es.content_id = ext.content_id;
  es.object_generation = ext.object_generation;
  es.extent_index = ext_idx;
  es.logical_offset = ext.logical_offset;
  es.logical_length = ext.logical_length;

  std::uint8_t k = 0, m = 0;
  format::Codec codec = format::Codec::rep2;
  std::map<std::uint8_t, std::pair<Uuid, Uuid>> expected_coords;

  if (const auto lit = expected_layouts.find({ext.content_id, ext.object_generation, ext_idx});
      lit != expected_layouts.end()) {
    k = lit->second.k; m = lit->second.m; codec = lit->second.codec;
    for (const auto& pl : lit->second.placements)
      expected_coords[pl.shard_index] = {pl.node_uuid, pl.device_uuid};
  }

  std::map<std::uint8_t, Bytes> surviving;
  for (const auto& rt : reachable_targets) {
    if (rt.target == nullptr) continue;
    for (std::uint8_t si = 0; si < 6U; ++si) {
      if (k != 0 && si >= static_cast<std::uint8_t>(k + m)) break;
      const ports::StorageObjectKey skey{ext.content_id, ext.object_generation, ext_idx, si};
      auto loc = rt.target->lookup_locator(skey);
      if (loc) {
        for (const auto& ss : loc.value().sealed_shards) {
          expected_coords[ss.receipt_v2.shard_index] = {ss.location.node_uuid, ss.location.device_uuid};
          if (k == 0) { k = ss.receipt_v2.k; m = ss.receipt_v2.m; }
        }
      }
      if (surviving.count(si) != 0) continue;
      auto rd = rt.target->read_shard({skey, 0, true});
      if (!rd) continue;
      const auto& hdr = rd.value().header;
      if ((hdr.cluster_uuid != origin_cluster_id && hdr.cluster_uuid != active_cluster_id) ||
          hdr.object_id != ext.content_id || hdr.data_generation != ext.object_generation ||
          hdr.extent_index != ext_idx || hdr.shard_index != si ||
          hdr.logical_length != ext.logical_length ||
          crypto::blake3_256(rd.value().payload) != hdr.payload_blake3) {
        continue;
      }
      if (loc) {
        bool bad_rcpt = false;
        for (const auto& ss : loc.value().sealed_shards) {
          if (ss.receipt_v2.shard_index != si) continue;
          const auto pk_it = trusted_receipt_pubkeys.find(ss.receipt_v2.storage_node_uuid);
          if (pk_it != trusted_receipt_pubkeys.end()) {
            if (!format::verify_receipt_v2_signature(ss.receipt_v2, pk_it->second) ||
                ss.receipt_v2.payload_blake3 != hdr.payload_blake3) bad_rcpt = true;
          } else if (!rt.target->verify_receipt(ss.receipt_v2).ok()) {
            bad_rcpt = true;
          }
        }
        if (bad_rcpt) continue;
      }
      if (k == 0) { k = hdr.k; m = hdr.m; codec = hdr.codec; }
      surviving[si] = std::move(rd.value().payload);
    }
  }

  if (k == 0) { k = 2; m = 1; codec = format::Codec::xor_p; }
  es.k = k; es.m = m;
  const std::uint8_t width = static_cast<std::uint8_t>(k + m);
  std::vector<std::optional<Bytes>> shard_vec(width);
  for (std::uint8_t si = 0; si != width; ++si) {
    if (auto it = surviving.find(si); it != surviving.end()) {
      ++es.surviving_shards;
      if (si < k) ++es.surviving_data_shards;
      shard_vec[si] = std::move(it->second);
    } else {
      Uuid en{}, ed{};
      if (const auto cit = expected_coords.find(si); cit != expected_coords.end()) {
        en = cit->second.first; ed = cit->second.second;
      }
      es.missing_shards.push_back(
          {ext.content_id, ext.object_generation, ext_idx, ext.logical_offset, ext.logical_length, si, en, ed});
    }
  }

  const bool is_rep = (codec == format::Codec::rep2 || codec == format::Codec::rep3);
  auto rec = reconstruct_stripe_payload(codec, k, m, ext.logical_length, shard_vec, erasure_codec);
  if (!rec || crypto::blake3_256(rec.value()) != ext.content_root) {
    es.health = PathHealth::unreadable;
    out.payload = Result<Bytes>::failure(Errc::data_unreadable, "insufficient or corrupt surviving shards");
  } else {
    es.health = (is_rep || es.surviving_data_shards == k) ? PathHealth::healthy : PathHealth::degraded;
    es.parity_reconstructed = (es.health == PathHealth::degraded);
    out.payload = std::move(rec);
  }
  return out;
}

Digest256 compute_plan_digest(const SalvageInventoryReport& rep) noexcept {
  crypto::Blake3Hasher h;
  h.update(kPlanDomain);
  h.update(std::array<Byte, 1>{static_cast<Byte>(rep.mode)});
  h.update(rep.old_cluster_id); h.update_le64(rep.old_config_epoch);
  h.update(rep.new_cluster_id); h.update_le64(rep.new_config_epoch);
  h.update_le64(rep.surviving_voter_node_id);
  h.update_le64(rep.recovered_checkpoint_index); h.update_le64(rep.recovered_checkpoint_term);
  h.update_le64(rep.recovered_commit_index); h.update_le64(rep.recovered_term);
  h.update_le64(rep.entries.size());
  for (const auto& e : rep.entries) {
    h.update_le64(e.ino);
    h.update_le32(static_cast<std::uint32_t>(e.canonical_path.size()));
    h.update(e.canonical_path);
    h.update_le64(e.size_bytes);
    h.update(std::array<Byte, 3>{static_cast<Byte>(e.health),
                                 static_cast<Byte>(e.full_stripe_present ? 1 : 0),
                                 static_cast<Byte>(e.parity_reconstructed ? 1 : 0)});
    if (e.manifest_root) {
      h.update(std::array<Byte, 1>{1}); h.update(*e.manifest_root);
    } else {
      h.update(std::array<Byte, 1>{0});
    }
    h.update_le32(static_cast<std::uint32_t>(e.missing_shards.size()));
    for (const auto& ms : e.missing_shards) {
      h.update(ms.content_id); h.update_le64(ms.object_generation); h.update_le64(ms.extent_index);
      h.update_le64(ms.logical_offset); h.update_le64(ms.logical_length);
      h.update(std::array<Byte, 1>{ms.shard_index});
      h.update(ms.expected_node_uuid); h.update(ms.expected_device_uuid);
    }
  }
  return h.finalize();
}

Result<Bytes> read_file_bytes(const std::filesystem::path& dir, std::string_view name,
                              std::uint64_t max_bytes = 16ULL * 1024ULL * 1024ULL) {
  auto dfd = wal::open_directory_nofollow(dir, false);
  if (!dfd) return Result<Bytes>::failure(Errc::not_found, dfd.error().message);
  auto ffd = wal::openat_readonly_nofollow(dfd.value().get(), name);
  if (!ffd) return Result<Bytes>::failure(Errc::not_found, ffd.error().message);
  auto sz = wal::regular_file_size(ffd.value().get());
  if (!sz || sz.value() > max_bytes) return Result<Bytes>::failure(Errc::storage_io, "invalid file size");
  std::vector<std::byte> raw(static_cast<std::size_t>(sz.value()));
  if (!raw.empty() && !wal::pread_all(ffd.value().get(), raw, 0).ok())
    return Result<Bytes>::failure(Errc::storage_io, "pread_all failed");
  return Result<Bytes>::success(from_std_bytes(raw));
}

Result<bool> write_file_atomic_dir(const std::filesystem::path& dir, std::string_view name,
                                   std::span<const Byte> data) {
  auto dfd = wal::open_directory_nofollow(dir, true);
  if (!dfd) return Result<bool>::failure(Errc::storage_io, dfd.error().message);
  auto st = wal::write_atomic_file(dfd.value().get(), name, as_std_bytes(data), "qs");
  return st.ok() ? Result<bool>::success(true) : Result<bool>::failure(Errc::storage_io, st.error().message);
}

void write_report(LeWriter& w, const SalvageInventoryReport& rep) {
  w.u8(static_cast<Byte>(rep.mode));
  w.fixed(rep.old_cluster_id); w.u64(rep.old_config_epoch);
  w.fixed(rep.new_cluster_id); w.u64(rep.new_config_epoch);
  w.u64(rep.surviving_voter_node_id);
  w.u64(rep.recovered_checkpoint_index); w.u64(rep.recovered_checkpoint_term);
  w.u64(rep.recovered_commit_index); w.u64(rep.recovered_term);
  w.u64(rep.applied_tail_entries); w.u64(rep.healthy_count);
  w.u64(rep.degraded_count); w.u64(rep.unreadable_count);
  w.fixed(rep.plan_digest);
  w.u32(static_cast<std::uint32_t>(rep.entries.size()));
  for (const auto& e : rep.entries) {
    w.u64(e.ino); w.str(e.canonical_path); w.u64(e.size_bytes); w.opt_digest(e.manifest_root);
    w.u8(static_cast<Byte>(e.health));
    w.u8(e.full_stripe_present ? 1 : 0); w.u8(e.parity_reconstructed ? 1 : 0);
    w.u32(static_cast<std::uint32_t>(e.total_extents));
    w.u32(static_cast<std::uint32_t>(e.healthy_extents));
    w.u32(static_cast<std::uint32_t>(e.degraded_extents));
    w.u32(static_cast<std::uint32_t>(e.unreadable_extents));
    w.u32(static_cast<std::uint32_t>(e.extents.size()));
    for (const auto& ex : e.extents) {
      w.fixed(ex.content_id); w.u64(ex.object_generation); w.u64(ex.extent_index);
      w.u64(ex.logical_offset); w.u64(ex.logical_length);
      w.u8(ex.k); w.u8(ex.m); w.u8(ex.surviving_shards); w.u8(ex.surviving_data_shards);
      w.u8(ex.parity_reconstructed ? 1 : 0); w.u8(static_cast<Byte>(ex.health));
      w.u32(static_cast<std::uint32_t>(ex.missing_shards.size()));
      for (const auto& ms : ex.missing_shards) write_missing_shard(w, ms);
    }
    w.u32(static_cast<std::uint32_t>(e.missing_shards.size()));
    for (const auto& ms : e.missing_shards) write_missing_shard(w, ms);
  }
}

bool read_report(LeReader& r, SalvageInventoryReport& rep) {
  Byte m = 0; std::uint64_t ate = 0, hc = 0, dc = 0, uc = 0; std::uint32_t ne = 0;
  if (!r.u8(m) || !r.fixed(rep.old_cluster_id) || !r.u64(rep.old_config_epoch) ||
      !r.fixed(rep.new_cluster_id) || !r.u64(rep.new_config_epoch) ||
      !r.u64(rep.surviving_voter_node_id) || !r.u64(rep.recovered_checkpoint_index) ||
      !r.u64(rep.recovered_checkpoint_term) || !r.u64(rep.recovered_commit_index) ||
      !r.u64(rep.recovered_term) || !r.u64(ate) || !r.u64(hc) || !r.u64(dc) || !r.u64(uc) ||
      !r.fixed(rep.plan_digest) || !r.u32(ne) || ne > 262144U || ne > r.rem() / 32U) return false;
  rep.mode = static_cast<SalvageMode>(m);
  rep.applied_tail_entries = static_cast<std::size_t>(ate);
  rep.healthy_count = static_cast<std::size_t>(hc);
  rep.degraded_count = static_cast<std::size_t>(dc);
  rep.unreadable_count = static_cast<std::size_t>(uc);
  rep.entries.clear(); rep.entries.reserve(ne);
  for (std::uint32_t i = 0; i != ne; ++i) {
    PathSalvageEntry e; Byte h = 0, fsp = 0, pr = 0;
    std::uint32_t te = 0, he = 0, de = 0, ue = 0, nex = 0, nms = 0;
    if (!r.u64(e.ino) || !r.str(e.canonical_path, 4096) || !r.u64(e.size_bytes) ||
        !r.opt_digest(e.manifest_root) || !r.u8(h) || !r.u8(fsp) || !r.u8(pr) ||
        !r.u32(te) || !r.u32(he) || !r.u32(de) || !r.u32(ue) || !r.u32(nex) ||
        nex > 65536U || nex > r.rem() / 40U) return false;
    e.health = static_cast<PathHealth>(h); e.full_stripe_present = fsp != 0; e.parity_reconstructed = pr != 0;
    e.total_extents = te; e.healthy_extents = he; e.degraded_extents = de; e.unreadable_extents = ue;
    e.extents.reserve(nex);
    for (std::uint32_t j = 0; j != nex; ++j) {
      ExtentSalvageStatus ex; Byte epr = 0, eh = 0; std::uint32_t ems = 0;
      if (!r.fixed(ex.content_id) || !r.u64(ex.object_generation) || !r.u64(ex.extent_index) ||
          !r.u64(ex.logical_offset) || !r.u64(ex.logical_length) || !r.u8(ex.k) || !r.u8(ex.m) ||
          !r.u8(ex.surviving_shards) || !r.u8(ex.surviving_data_shards) || !r.u8(epr) || !r.u8(eh) ||
          !r.u32(ems) || ems > 256U || ems > r.rem() / 80U) return false;
      ex.parity_reconstructed = epr != 0; ex.health = static_cast<PathHealth>(eh);
      ex.missing_shards.resize(ems);
      for (std::uint32_t q = 0; q != ems; ++q) if (!read_missing_shard(r, ex.missing_shards[q])) return false;
      e.extents.push_back(std::move(ex));
    }
    if (!r.u32(nms) || nms > 65536U || nms > r.rem() / 80U) return false;
    e.missing_shards.resize(nms);
    for (std::uint32_t q = 0; q != nms; ++q) if (!read_missing_shard(r, e.missing_shards[q])) return false;
    rep.entries.push_back(std::move(e));
  }
  return true;
}

}  // namespace

Result<Digest256> attestation_signing_digest(const OperatorFenceAttestation& att) noexcept {
  if (!valid_salvage_mode(att.mode) || is_zero(att.old_cluster_id) || att.old_config_epoch == 0 ||
      att.surviving_voter_node_id == 0 || is_zero(att.surviving_voter_node_uuid) ||
      att.fenced_voters.empty() || att.issued_at_unix_seconds == 0 ||
      att.expires_at_unix_seconds <= att.issued_at_unix_seconds ||
      is_zero(att.nonce) || att.operator_id.empty() || att.operator_key_epoch == 0) {
    return Result<Digest256>::failure(Errc::invalid_argument, "invalid OperatorFenceAttestation");
  }
  for (std::size_t i = 0; i != att.fenced_voters.size(); ++i) {
    const auto& fv = att.fenced_voters[i];
    if (fv.voter_node_id == 0 || fv.voter_node_id == att.surviving_voter_node_id ||
        is_zero(fv.voter_node_uuid) || !valid_fence_method(fv.fence_method) ||
        fv.fenced_at_unix_seconds == 0 || is_zero(fv.hardware_evidence_digest) ||
        (i > 0 && att.fenced_voters[i - 1].voter_node_id >= fv.voter_node_id)) {
      return Result<Digest256>::failure(Errc::invalid_argument, "invalid FencedVoterProof");
    }
  }
  crypto::Blake3Hasher h;
  h.update(kAttestDomain);
  h.update(std::array<Byte, 1>{static_cast<Byte>(att.mode)});
  h.update(att.old_cluster_id); h.update_le64(att.old_config_epoch);
  h.update_le64(att.surviving_voter_node_id); h.update(att.surviving_voter_node_uuid);
  h.update_le32(static_cast<std::uint32_t>(att.fenced_voters.size()));
  for (const auto& fv : att.fenced_voters) {
    h.update_le64(fv.voter_node_id); h.update(fv.voter_node_uuid);
    h.update(std::array<Byte, 1>{static_cast<Byte>(fv.fence_method)});
    h.update_le64(fv.fenced_at_unix_seconds); h.update(fv.hardware_evidence_digest);
  }
  h.update_le64(att.issued_at_unix_seconds); h.update_le64(att.expires_at_unix_seconds);
  h.update(att.nonce);
  h.update_le32(static_cast<std::uint32_t>(att.operator_id.size())); h.update(att.operator_id);
  h.update_le64(att.operator_key_epoch);
  return Result<Digest256>::success(h.finalize());
}

Result<Digest256> recovery_commit_signing_digest(const OperatorRecoveryCommit& commit) noexcept {
  if (is_zero(commit.salvaged_cluster_id) || commit.salvaged_config_epoch == 0 ||
      is_zero(commit.expected_plan_digest) || commit.committed_at_unix_seconds == 0 ||
      is_zero(commit.nonce) || commit.operator_id.empty() || commit.operator_key_epoch == 0) {
    return Result<Digest256>::failure(Errc::invalid_argument, "invalid OperatorRecoveryCommit");
  }
  crypto::Blake3Hasher h;
  h.update(kCommitDomain);
  h.update(commit.salvaged_cluster_id); h.update_le64(commit.salvaged_config_epoch);
  h.update(commit.expected_plan_digest);
  h.update_le64(commit.acknowledged_degraded_paths);
  h.update_le64(commit.acknowledged_unreadable_paths);
  h.update(std::array<Byte, 2>{static_cast<Byte>(commit.allow_degraded_commit ? 1 : 0),
                               static_cast<Byte>(commit.allow_unreadable_data_loss_commit ? 1 : 0)});
  h.update_le64(commit.committed_at_unix_seconds); h.update(commit.nonce);
  h.update_le32(static_cast<std::uint32_t>(commit.operator_id.size())); h.update(commit.operator_id);
  h.update_le64(commit.operator_key_epoch);
  return Result<Digest256>::success(h.finalize());
}

Result<Ed25519OperatorSigner> Ed25519OperatorSigner::from_seed(
    std::string operator_id, std::span<const Byte, 32> seed, std::uint64_t key_epoch) {
  if (operator_id.empty() || key_epoch == 0)
    return Result<Ed25519OperatorSigner>::failure(Errc::invalid_argument, "invalid operator_id/epoch");
  auto kp = crypto::ed25519_from_seed(seed);
  if (!kp) return Result<Ed25519OperatorSigner>::failure(Errc::invalid_argument, "ed25519_from_seed failed");
  Ed25519OperatorSigner out;
  out.operator_id_ = std::move(operator_id); out.key_epoch_ = key_epoch;
  out.pub_ = kp.value().public_key; out.seed_ = crypto::FixedSecret<32>::from_array(seed);
  return Result<Ed25519OperatorSigner>::success(std::move(out));
}
Result<OperatorFenceAttestation> Ed25519OperatorSigner::sign_attestation(OperatorFenceAttestation att) const {
  att.operator_id = operator_id_; att.operator_key_epoch = key_epoch_;
  const auto dig = attestation_signing_digest(att);
  if (!dig) return Result<OperatorFenceAttestation>::failure(dig.error().code, dig.error().detail);
  const auto sig = crypto::ed25519_sign(seed_, std::span<const Byte>(dig.value()));
  if (!sig) return Result<OperatorFenceAttestation>::failure(Errc::invalid_attestation_signature, "sign failed");
  att.ed25519_signature = sig.value(); return Result<OperatorFenceAttestation>::success(std::move(att));
}
Result<OperatorRecoveryCommit> Ed25519OperatorSigner::sign_recovery_commit(OperatorRecoveryCommit commit) const {
  commit.operator_id = operator_id_; commit.operator_key_epoch = key_epoch_;
  const auto dig = recovery_commit_signing_digest(commit);
  if (!dig) return Result<OperatorRecoveryCommit>::failure(dig.error().code, dig.error().detail);
  const auto sig = crypto::ed25519_sign(seed_, std::span<const Byte>(dig.value()));
  if (!sig) return Result<OperatorRecoveryCommit>::failure(Errc::invalid_commit_signature, "sign failed");
  commit.ed25519_signature = sig.value(); return Result<OperatorRecoveryCommit>::success(std::move(commit));
}
void OperatorTrustStore::add_operator_key(std::string operator_id, std::uint64_t key_epoch, const Ed25519PublicKey& pk) {
  if (!operator_id.empty() && key_epoch != 0 && !is_zero(pk)) keys_[{std::move(operator_id), key_epoch}] = pk;
}
bool OperatorTrustStore::has_operator_key(std::string_view operator_id, std::uint64_t key_epoch) const noexcept {
  return keys_.find({std::string(operator_id), key_epoch}) != keys_.end();
}
bool OperatorTrustStore::verify_attestation(const OperatorFenceAttestation& att) const noexcept {
  const auto it = keys_.find({att.operator_id, att.operator_key_epoch});
  if (is_zero(att.ed25519_signature) || it == keys_.end()) return false;
  const auto dig = attestation_signing_digest(att);
  return dig && crypto::ed25519_verify(it->second, std::span<const Byte>(dig.value()), att.ed25519_signature);
}
bool OperatorTrustStore::verify_recovery_commit(const OperatorRecoveryCommit& commit) const noexcept {
  const auto it = keys_.find({commit.operator_id, commit.operator_key_epoch});
  if (is_zero(commit.ed25519_signature) || it == keys_.end()) return false;
  const auto dig = recovery_commit_signing_digest(commit);
  return dig && crypto::ed25519_verify(it->second, std::span<const Byte>(dig.value()), commit.ed25519_signature);
}

Bytes encode_salvage_namespace_state(const Uuid& cluster_id, std::uint64_t namespace_seq,
                                     std::span<const SalvageInodeRecord> inodes) {
  LeWriter w;
  w.fixed(kNsStateMagic); w.fixed(cluster_id); w.u64(namespace_seq);
  w.u32(static_cast<std::uint32_t>(inodes.size()));
  for (const auto& in : inodes) write_inode(w, in);
  return std::move(w).finish();
}

Result<std::vector<SalvageInodeRecord>> decode_salvage_namespace_state(
    std::span<const Byte> bytes, const Uuid* expected_cluster) {
  if (bytes.empty()) return Result<std::vector<SalvageInodeRecord>>::success({});
  LeReader r(bytes);
  std::array<Byte, 4> m{}; Uuid cid{}; std::uint64_t seq = 0; std::uint32_t cnt = 0;
  if (!r.fixed(m) || m != kNsStateMagic || !r.fixed(cid) || !r.u64(seq) ||
      !r.u32(cnt) || cnt > 262144U || cnt > r.rem() / 41U)
    return Result<std::vector<SalvageInodeRecord>>::failure(Errc::corrupt_checkpoint, "malformed ns state");
  if (expected_cluster != nullptr && cid != *expected_cluster)
    return Result<std::vector<SalvageInodeRecord>>::failure(Errc::wrong_cluster, "checkpoint cluster mismatch");
  (void)seq;
  std::vector<SalvageInodeRecord> out(cnt);
  for (std::uint32_t i = 0; i != cnt; ++i) {
    if (!read_inode(r, out[i]))
      return Result<std::vector<SalvageInodeRecord>>::failure(Errc::corrupt_checkpoint, "malformed inode");
  }
  if (r.rem() != 0)
    return Result<std::vector<SalvageInodeRecord>>::failure(Errc::corrupt_checkpoint, "trailing ns bytes");
  return Result<std::vector<SalvageInodeRecord>>::success(std::move(out));
}

Bytes encode_salvage_tail_upsert(const SalvageInodeRecord& in) {
  LeWriter w; w.fixed(kTailUpsertMagic); write_inode(w, in); return std::move(w).finish();
}

Bytes encode_salvage_tail_unlink(std::string_view canonical_path) {
  LeWriter w; w.fixed(kTailUnlinkMagic); w.str(canonical_path); return std::move(w).finish();
}

namespace {
Digest256 checkpoint_envelope_digest(const Uuid& cluster_id, const raft::checkpoint::Checkpoint& cp,
                                     std::uint64_t voter_id, std::uint64_t key_epoch) noexcept {
  crypto::Blake3Hasher h;
  h.update(kSnapSigDomain); h.update(cluster_id);
  h.update_le64(cp.last_included_index); h.update_le64(cp.last_included_term);
  h.update_le64(cp.membership_epoch); h.update_le64(voter_id); h.update_le64(key_epoch);
  h.update_le64(cp.state.size()); h.update(cp.state);
  return h.finalize();
}
}  // namespace

Result<SignedRaftCheckpointEnvelope> SignedRaftCheckpointEnvelope::sign(
    const Uuid& cluster_id, raft::checkpoint::Checkpoint cp,
    std::uint64_t voter_id, std::uint64_t key_epoch, std::span<const Byte, 32> voter_seed) {
  if (is_zero(cluster_id) || cp.membership_epoch == 0 || voter_id == 0 || key_epoch == 0 ||
      ((cp.last_included_index == 0) != (cp.last_included_term == 0))) {
    return Result<SignedRaftCheckpointEnvelope>::failure(Errc::invalid_argument, "invalid checkpoint params");
  }
  const auto dig = checkpoint_envelope_digest(cluster_id, cp, voter_id, key_epoch);
  const auto sig = crypto::ed25519_sign(voter_seed, std::span<const Byte>(dig));
  if (!sig) return Result<SignedRaftCheckpointEnvelope>::failure(Errc::untrusted_checkpoint_signature, "sign failed");
  return Result<SignedRaftCheckpointEnvelope>::success({cluster_id, std::move(cp), voter_id, key_epoch, sig.value()});
}

bool SignedRaftCheckpointEnvelope::verify(const Uuid& expected_cluster_id,
                                          const Ed25519PublicKey& pk) const noexcept {
  if (cluster_id != expected_cluster_id || checkpoint.membership_epoch == 0 || signer_voter_id == 0 ||
      signer_key_epoch == 0 || is_zero(ed25519_signature) ||
      ((checkpoint.last_included_index == 0) != (checkpoint.last_included_term == 0))) return false;
  const auto dig = checkpoint_envelope_digest(cluster_id, checkpoint, signer_voter_id, signer_key_epoch);
  return crypto::ed25519_verify(pk, std::span<const Byte>(dig), ed25519_signature);
}

Bytes SignedRaftCheckpointEnvelope::encode() const {
  LeWriter w;
  w.fixed(kSnapEnvMagic); w.fixed(cluster_id);
  w.u64(checkpoint.last_included_index); w.u64(checkpoint.last_included_term);
  w.u64(checkpoint.membership_epoch); w.bytes(checkpoint.state);
  w.u64(signer_voter_id); w.u64(signer_key_epoch); w.fixed(ed25519_signature);
  Bytes out = std::move(w).finish();
  const std::uint32_t crc = crypto::crc32c(out);
  for (unsigned s = 0; s != 32; s += 8) out.push_back(static_cast<Byte>((crc >> s) & 0xFFU));
  return out;
}

Result<SignedRaftCheckpointEnvelope> SignedRaftCheckpointEnvelope::decode(std::span<const Byte> bytes) {
  if (bytes.size() < 128U)
    return Result<SignedRaftCheckpointEnvelope>::failure(Errc::corrupt_checkpoint, "truncated envelope");
  const auto body = bytes.first(bytes.size() - 4U);
  std::uint32_t stored_crc = 0;
  for (unsigned i = 0; i < 4; ++i)
    stored_crc |= static_cast<std::uint32_t>(bytes[bytes.size() - 4U + i]) << (i * 8U);
  if (crypto::crc32c(body) != stored_crc)
    return Result<SignedRaftCheckpointEnvelope>::failure(Errc::corrupt_checkpoint, "CRC32C mismatch");
  LeReader r(body);
  std::array<Byte, 4> m{}; SignedRaftCheckpointEnvelope env;
  if (!r.fixed(m) || m != kSnapEnvMagic || !r.fixed(env.cluster_id) ||
      !r.u64(env.checkpoint.last_included_index) || !r.u64(env.checkpoint.last_included_term) ||
      !r.u64(env.checkpoint.membership_epoch) ||
      !r.bytes(env.checkpoint.state, raft::checkpoint::DurableCheckpoint::kMaximumStateBytes) ||
      !r.u64(env.signer_voter_id) || !r.u64(env.signer_key_epoch) ||
      !r.fixed(env.ed25519_signature) || r.rem() != 0)
    return Result<SignedRaftCheckpointEnvelope>::failure(Errc::corrupt_checkpoint, "malformed envelope");
  return Result<SignedRaftCheckpointEnvelope>::success(std::move(env));
}

Digest256 capability_grant_signing_digest(const ports::CapabilityGrant& g) noexcept {
  crypto::Blake3Hasher h;
  h.update(kCapTokenDomain); h.update(g.token_id); h.update(g.issuer_id); h.update_le64(g.key_epoch);
  h.update(g.scope.cluster_uuid); h.update(g.scope.cell_uuid);
  h.update(g.scope.authority_scope_id); h.update_le64(g.scope.authority_epoch);
  h.update_le16(static_cast<std::uint16_t>(g.operation));
  h.update_le64(g.target_ino); h.update(g.target_object_id);
  h.update_le64(g.issued_at_s); h.update_le64(g.expires_at_s);
  return h.finalize();
}

Result<SignedCapabilityTokenV2> sign_capability_token_v2(
    ports::CapabilityGrant grant, std::span<const Byte, 32> issuer_seed) {
  if (is_zero(grant.token_id) || is_zero(grant.issuer_id) || grant.key_epoch == 0 ||
      is_zero(grant.scope.cluster_uuid) || grant.scope.authority_epoch == 0 ||
      grant.expires_at_s <= grant.issued_at_s)
    return Result<SignedCapabilityTokenV2>::failure(Errc::invalid_argument, "invalid CapabilityGrant");
  const auto dig = capability_grant_signing_digest(grant);
  const auto sig = crypto::ed25519_sign(issuer_seed, std::span<const Byte>(dig));
  if (!sig) return Result<SignedCapabilityTokenV2>::failure(Errc::stale_credential, "sign capability failed");
  return Result<SignedCapabilityTokenV2>::success({std::move(grant), sig.value()});
}

struct SalvagedCluster::Impl {
  mutable std::mutex mu;
  std::filesystem::path state_dir;
  MountRecoveryMode mount_mode{MountRecoveryMode::uninitialized};
  RotatedClusterCredentials creds{};
  crypto::FixedSecret<32> ca_seed{}, voter_seed{}, issuer_seed{}, receipt_seed{}, handle_master{};
  cluster::HandleKeyRing handle_ring{};
  SalvageInventoryReport report{};

  std::vector<ReachableStorageTarget> reachable_targets{};
  std::map<Uuid, Ed25519PublicKey> trusted_receipt_pubkeys{};
  std::map<Digest256, format::ManifestBlockV2> cached_manifests{};
  std::map<std::tuple<Digest256, std::uint64_t, std::uint64_t>, ExpectedExtentLayout> expected_layouts{};
  const ports::ErasureCodecPort* erasure_codec{nullptr};

  std::set<std::pair<std::string, std::array<Byte, 16>>> consumed_nonces{};
  std::set<Digest256> consumed_digests{};
  std::set<std::array<Byte, 16>> seen_capability_tokens{};
  std::set<Digest256> applied_mutations{};
  std::uint64_t committed_mutations{0}, next_raft_index{1};
  std::optional<Digest256> accepted_commit_digest{};

  Bytes encode_superblock() const {
    LeWriter w;
    w.fixed(kSuperMagic); w.u8(static_cast<Byte>(mount_mode));
    w.fixed(creds.cluster_id); w.fixed(creds.origin_cluster_id);
    w.u64(creds.config_epoch); w.u64(creds.fenced_through_epoch);
    w.u64(creds.single_voter_node_id); w.fixed(creds.single_voter_node_uuid);
    w.fixed(creds.ca_root_public_key); w.fixed(creds.ca_fingerprint);
    w.fixed(creds.consensus_voter_public_key); w.fixed(creds.consensus_voter_key_id);
    w.fixed(creds.capability_issuer_public_key); w.fixed(creds.capability_issuer_key_id);
    w.fixed(creds.write_receipt_public_key); w.fixed(creds.write_receipt_key_id);
    w.u64(committed_mutations); w.u64(next_raft_index); w.opt_digest(accepted_commit_digest);
    w.u32(static_cast<std::uint32_t>(trusted_receipt_pubkeys.size()));
    for (const auto& [nid, pk] : trusted_receipt_pubkeys) { w.fixed(nid); w.fixed(pk); }
    w.u32(static_cast<std::uint32_t>(expected_layouts.size()));
    for (const auto& [k, lay] : expected_layouts) {
      (void)k;
      w.fixed(lay.content_id); w.u64(lay.object_generation); w.u64(lay.extent_index);
      w.u8(lay.k); w.u8(lay.m); w.u8(static_cast<Byte>(lay.codec));
      w.u32(static_cast<std::uint32_t>(lay.placements.size()));
      for (const auto& pl : lay.placements) { w.u8(pl.shard_index); w.fixed(pl.node_uuid); w.fixed(pl.device_uuid); }
    }
    write_report(w, report);
    return std::move(w).finish();
  }

  bool decode_superblock(std::span<const Byte> b) {
    LeReader r(b);
    std::array<Byte, 4> m{}; Byte mm = 0; std::uint32_t nrp = 0, nlay = 0;
    if (!r.fixed(m) || m != kSuperMagic || !r.u8(mm) || !r.fixed(creds.cluster_id) ||
        !r.fixed(creds.origin_cluster_id) || !r.u64(creds.config_epoch) ||
        !r.u64(creds.fenced_through_epoch) || !r.u64(creds.single_voter_node_id) ||
        !r.fixed(creds.single_voter_node_uuid) || !r.fixed(creds.ca_root_public_key) ||
        !r.fixed(creds.ca_fingerprint) || !r.fixed(creds.consensus_voter_public_key) ||
        !r.fixed(creds.consensus_voter_key_id) || !r.fixed(creds.capability_issuer_public_key) ||
        !r.fixed(creds.capability_issuer_key_id) || !r.fixed(creds.write_receipt_public_key) ||
        !r.fixed(creds.write_receipt_key_id) || !r.u64(committed_mutations) ||
        !r.u64(next_raft_index) || !r.opt_digest(accepted_commit_digest) ||
        !r.u32(nrp) || nrp > 4096U || nrp > r.rem() / 48U) return false;
    mount_mode = static_cast<MountRecoveryMode>(mm);
    trusted_receipt_pubkeys.clear();
    for (std::uint32_t i = 0; i != nrp; ++i) {
      Uuid nid{}; Ed25519PublicKey pk{};
      if (!r.fixed(nid) || !r.fixed(pk)) return false;
      trusted_receipt_pubkeys[nid] = pk;
    }
    if (!r.u32(nlay) || nlay > 262144U || nlay > r.rem() / 55U) return false;
    expected_layouts.clear();
    for (std::uint32_t i = 0; i != nlay; ++i) {
      ExpectedExtentLayout lay; Byte c = 0; std::uint32_t npl = 0;
      if (!r.fixed(lay.content_id) || !r.u64(lay.object_generation) || !r.u64(lay.extent_index) ||
          !r.u8(lay.k) || !r.u8(lay.m) || !r.u8(c) || !r.u32(npl) || npl > 64U || npl > r.rem() / 33U) return false;
      lay.codec = static_cast<format::Codec>(c);
      for (std::uint32_t j = 0; j != npl; ++j) {
        ExpectedShardPlacement pl;
        if (!r.u8(pl.shard_index) || !r.fixed(pl.node_uuid) || !r.fixed(pl.device_uuid)) return false;
        lay.placements.push_back(pl);
      }
      expected_layouts[{lay.content_id, lay.object_generation, lay.extent_index}] = std::move(lay);
    }
    return read_report(r, report) && r.rem() == 0;
  }

  Bytes encode_keys() const {
    LeWriter w; w.fixed(kKeysMagic);
    w.raw(ca_seed.view()); w.raw(voter_seed.view()); w.raw(issuer_seed.view());
    w.raw(receipt_seed.view()); w.raw(handle_master.view());
    return std::move(w).finish();
  }
  bool decode_keys(std::span<const Byte> b) {
    LeReader r(b); std::array<Byte, 4> m{};
    std::array<Byte, 32> ca{}, vt{}, is{}, rc{}, hm{};
    if (!r.fixed(m) || m != kKeysMagic || !r.fixed(ca) || !r.fixed(vt) ||
        !r.fixed(is) || !r.fixed(rc) || !r.fixed(hm) || r.rem() != 0) return false;
    ca_seed = crypto::FixedSecret<32>::from_array(ca);
    voter_seed = crypto::FixedSecret<32>::from_array(vt);
    issuer_seed = crypto::FixedSecret<32>::from_array(is);
    receipt_seed = crypto::FixedSecret<32>::from_array(rc);
    handle_master = crypto::FixedSecret<32>::from_array(hm);
    return handle_ring.set_initial_key(creds.cluster_id, creds.config_epoch, handle_master.view()).ok();
  }
  Result<bool> replay_ledger_from_disk() {
    auto wl = wal::WalLog::open(state_dir / "salvage_ledger");
    if (!wl) return Result<bool>::failure(Errc::storage_io, wl.error().message);
    bool parse_ok = true;
    const auto st = wl.value()->replay([&](const wal::WalRecordView& rec) {
      const Bytes pay = from_std_bytes(rec.payload); LeReader r(pay);
      if (rec.record_type == kLedgerRecordAttestation || rec.record_type == kLedgerRecordCommit) {
        std::string op; std::array<Byte, 16> nonce{}; Digest256 dig{};
        if (!r.str(op, 1024) || !r.fixed(nonce) || !r.fixed(dig) || r.rem() != 0) {
          parse_ok = false; return wal::Status::failure(wal::WalErrc::corrupt_wal, 0, "corrupt ledger");
        }
        consumed_nonces.insert({std::move(op), nonce}); consumed_digests.insert(dig);
      } else if (rec.record_type == kLedgerRecordMutation) {
        Digest256 op_id{}; std::uint64_t seq = 0;
        if (!r.fixed(op_id) || !r.u64(seq)) {
          parse_ok = false; return wal::Status::failure(wal::WalErrc::corrupt_wal, 0, "corrupt mutation");
        }
        applied_mutations.insert(op_id); committed_mutations = std::max(committed_mutations, seq);
      }
      return wal::Status::success();
    });
    return (st.ok() && parse_ok) ? Result<bool>::success(true)
                                 : Result<bool>::failure(Errc::storage_io, "salvage_ledger replay failed");
  }
  Result<bool> append_ledger_token(std::uint32_t rec_type, std::string_view operator_id,
                                   const std::array<Byte, 16>& nonce, const Digest256& digest) {
    LeWriter w; w.str(operator_id); w.fixed(nonce); w.fixed(digest);
    const Bytes pay = std::move(w).finish();
    auto wl = wal::WalLog::open(state_dir / "salvage_ledger");
    if (!wl || !wl.value()->append(rec_type, as_std_bytes(pay)))
      return Result<bool>::failure(Errc::storage_io, "ledger append failed");
    consumed_nonces.insert({std::string(operator_id), nonce}); consumed_digests.insert(digest);
    return Result<bool>::success(true);
  }
  Result<bool> commit_superblock() {
    const Bytes sb_bytes = encode_superblock();
    auto sb = wal::DualSlotSuperblock::open(state_dir / "salvage_identity");
    if (!sb || !sb.value()->commit(sb.value()->current_generation() + 1U, as_std_bytes(sb_bytes)))
      return Result<bool>::failure(Errc::storage_io, "superblock commit failed");
    auto dfd = wal::open_directory_nofollow(state_dir, false);
    if (!dfd || !wal::sync_dir(dfd.value().get()).ok())
      return Result<bool>::failure(Errc::storage_io, "state_dir sync failed");
    return Result<bool>::success(true);
  }

  Result<format::ManifestBlockV2> load_manifest_block_unlocked(const Digest256& block_id) const {
    if (const auto it = cached_manifests.find(block_id); it != cached_manifests.end())
      return Result<format::ManifestBlockV2>::success(it->second);
    auto fb = read_file_bytes(state_dir / "salvage_manifests", hex_encode(block_id) + ".hfmb");
    if (!fb) return Result<format::ManifestBlockV2>::failure(Errc::data_unreadable, "missing HFMB");
    auto dec = format::decode_manifest_block_v2(fb.value());
    return (dec && dec.value().object_id == block_id)
               ? Result<format::ManifestBlockV2>::success(std::move(dec).value())
               : Result<format::ManifestBlockV2>::failure(Errc::data_unreadable, "corrupt HFMB");
  }

  bool collect_leaf_extents_unlocked(const Digest256& block_id, std::uint8_t max_height,
                                     std::set<Digest256>& visited,
                                     std::vector<format::ManifestExtentV2>& out) const {
    if (!visited.insert(block_id).second) return false;
    auto blk = load_manifest_block_unlocked(block_id);
    if (!blk || blk.value().height > max_height) return false;
    if (blk.value().kind == format::ManifestBlockKindV2::leaf) {
      out.insert(out.end(), blk.value().extents.begin(), blk.value().extents.end());
      return true;
    }
    for (const auto& ch : blk.value().children) {
      if (ch.height >= blk.value().height ||
          !collect_leaf_extents_unlocked(ch.object_id, ch.height, visited, out)) return false;
    }
    return true;
  }
};

SalvagedCluster::SalvagedCluster(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
SalvagedCluster::~SalvagedCluster() = default;
SalvagedCluster::SalvagedCluster(SalvagedCluster&&) noexcept = default;
SalvagedCluster& SalvagedCluster::operator=(SalvagedCluster&&) noexcept = default;

Result<SalvagedCluster> SalvagedCluster::reopen(
    const std::filesystem::path& state_directory,
    std::vector<ReachableStorageTarget> reachable_targets,
    const ports::ErasureCodecPort* erasure_codec) {
  if (state_directory.empty())
    return Result<SalvagedCluster>::failure(Errc::invalid_argument, "empty state_directory");
  auto sb = wal::DualSlotSuperblock::open(state_directory / "salvage_identity");
  if (!sb) return Result<SalvagedCluster>::failure(Errc::storage_io, sb.error().message);
  auto ld = sb.value()->load();
  if (!ld || !ld.value())
    return Result<SalvagedCluster>::failure(Errc::not_found, "no salvaged superblock");
  auto impl = std::make_unique<Impl>();
  impl->state_dir = state_directory;
  impl->reachable_targets = std::move(reachable_targets);
  impl->erasure_codec = erasure_codec;
  if (!impl->decode_superblock(from_std_bytes(ld.value()->payload)))
    return Result<SalvagedCluster>::failure(Errc::storage_io, "corrupt salvage superblock");
  auto kb = read_file_bytes(state_directory / "salvage_keys", "rotated_keys.bin", 4096);
  if (!kb || !impl->decode_keys(kb.value()))
    return Result<SalvagedCluster>::failure(Errc::storage_io, "missing rotated_keys.bin");
  if (auto rl = impl->replay_ledger_from_disk(); !rl)
    return Result<SalvagedCluster>::failure(rl.error().code, rl.error().detail);
  return Result<SalvagedCluster>::success(SalvagedCluster(std::move(impl)));
}

MountRecoveryMode SalvagedCluster::mount_mode() const noexcept {
  std::lock_guard lk(impl_->mu); return impl_->mount_mode;
}
const RotatedClusterCredentials& SalvagedCluster::credentials() const noexcept { return impl_->creds; }
const SalvageInventoryReport& SalvagedCluster::inventory() const noexcept { return impl_->report; }
std::uint64_t SalvagedCluster::committed_mutations() const noexcept {
  std::lock_guard lk(impl_->mu); return impl_->committed_mutations;
}

Result<PathSalvageEntry> SalvagedCluster::stat_salvaged_path(std::string_view canonical_path) const {
  std::lock_guard lk(impl_->mu);
  if (impl_->mount_mode != MountRecoveryMode::mount_ro_recovery &&
      impl_->mount_mode != MountRecoveryMode::mount_rw_active)
    return Result<PathSalvageEntry>::failure(Errc::invalid_state, "cluster not mounted");
  for (const auto& e : impl_->report.entries) {
    if (e.canonical_path == canonical_path) return Result<PathSalvageEntry>::success(e);
  }
  return Result<PathSalvageEntry>::failure(Errc::not_found, std::string(canonical_path));
}

Result<Bytes> SalvagedCluster::read_salvaged_file(std::string_view canonical_path) const {
  std::lock_guard lk(impl_->mu);
  if (impl_->mount_mode != MountRecoveryMode::mount_ro_recovery &&
      impl_->mount_mode != MountRecoveryMode::mount_rw_active)
    return Result<Bytes>::failure(Errc::invalid_state, "cluster not mounted");
  const PathSalvageEntry* found = nullptr;
  for (const auto& e : impl_->report.entries) {
    if (e.canonical_path == canonical_path) { found = &e; break; }
  }
  if (found == nullptr) return Result<Bytes>::failure(Errc::not_found, std::string(canonical_path));
  if (found->health == PathHealth::unreadable)
    return Result<Bytes>::failure(Errc::data_unreadable, "path unreadable after quorum loss");
  if (found->size_bytes == 0 || !found->manifest_root.has_value()) return Result<Bytes>::success({});
  std::vector<format::ManifestExtentV2> extents;
  std::set<Digest256> visited;
  if (!impl_->collect_leaf_extents_unlocked(*found->manifest_root, format::kMaximumManifestHeight,
                                            visited, extents))
    return Result<Bytes>::failure(Errc::data_unreadable, "corrupt manifest tree");
  Bytes file_bytes(static_cast<std::size_t>(found->size_bytes), 0);
  for (std::size_t i = 0; i != extents.size(); ++i) {
    auto probed = probe_and_reconstruct_extent(
        extents[i], i, impl_->creds.origin_cluster_id, impl_->creds.cluster_id,
        impl_->reachable_targets, impl_->trusted_receipt_pubkeys,
        impl_->expected_layouts, impl_->erasure_codec);
    if (!probed.payload) return std::move(probed.payload);
    const auto& eb = probed.payload.value();
    if (extents[i].logical_offset + eb.size() > file_bytes.size())
      file_bytes.resize(static_cast<std::size_t>(extents[i].logical_offset) + eb.size());
    std::copy(eb.begin(), eb.end(),
              file_bytes.begin() + static_cast<std::ptrdiff_t>(extents[i].logical_offset));
  }
  return Result<Bytes>::success(std::move(file_bytes));
}

Result<bool> SalvagedCluster::authorize_lease(const ClientLeaseClaim& claim,
                                              std::uint64_t now_boottime_ns) const {
  std::lock_guard lk(impl_->mu);
  if (claim.cluster_id != impl_->creds.cluster_id || claim.config_epoch < impl_->creds.config_epoch ||
      claim.config_epoch <= impl_->creds.fenced_through_epoch)
    return Result<bool>::failure(Errc::epoch_fenced, "lease fenced by cluster/epoch rotation");
  if (is_zero(claim.client_id) || claim.lease_id == 0 || claim.lease_deadline_boottime_ns < now_boottime_ns)
    return Result<bool>::failure(Errc::stale_credential, "lease expired or invalid");
  return Result<bool>::success(true);
}

Result<bool> SalvagedCluster::authorize_quota_reservation(const QuotaReservationClaim& claim) const {
  std::lock_guard lk(impl_->mu);
  if (claim.cluster_id != impl_->creds.cluster_id || claim.config_epoch < impl_->creds.config_epoch ||
      claim.config_epoch <= impl_->creds.fenced_through_epoch)
    return Result<bool>::failure(Errc::epoch_fenced, "quota reservation fenced");
  if (impl_->mount_mode == MountRecoveryMode::mount_ro_recovery)
    return Result<bool>::failure(Errc::read_only_recovery, "quota reservation rejected in MOUNT_RO_RECOVERY");
  if (impl_->mount_mode != MountRecoveryMode::mount_rw_active || is_zero(claim.device_uuid) ||
      claim.hold_id == 0 || claim.reserved_bytes == 0)
    return Result<bool>::failure(Errc::invalid_argument, "invalid quota reservation");
  return Result<bool>::success(true);
}

Result<ports::VerifiedCapabilityView> SalvagedCluster::authorize_capability_token(
    const SignedCapabilityTokenV2& token, std::uint64_t now_unix_seconds) {
  std::lock_guard lk(impl_->mu);
  const auto& g = token.grant;
  if (g.scope.cluster_uuid != impl_->creds.cluster_id || g.scope.authority_epoch < impl_->creds.config_epoch ||
      g.key_epoch < impl_->creds.config_epoch || g.key_epoch <= impl_->creds.fenced_through_epoch)
    return Result<ports::VerifiedCapabilityView>::failure(Errc::epoch_fenced, "capability epoch fenced");
  if (g.issuer_id != impl_->creds.capability_issuer_key_id || is_zero(token.ed25519_signature))
    return Result<ports::VerifiedCapabilityView>::failure(Errc::stale_credential, "rotated/unknown issuer");
  const auto dig = capability_grant_signing_digest(g);
  if (!crypto::ed25519_verify(impl_->creds.capability_issuer_public_key, std::span<const Byte>(dig),
                              token.ed25519_signature))
    return Result<ports::VerifiedCapabilityView>::failure(Errc::stale_credential, "bad Ed25519 signature");
  if (now_unix_seconds < g.issued_at_s || now_unix_seconds > g.expires_at_s)
    return Result<ports::VerifiedCapabilityView>::failure(Errc::stale_credential, "capability expired");
  if (is_mutating_capability(g.operation) && impl_->mount_mode == MountRecoveryMode::mount_ro_recovery)
    return Result<ports::VerifiedCapabilityView>::failure(Errc::read_only_recovery, "EROFS in recovery");
  if (!impl_->seen_capability_tokens.insert(g.token_id).second)
    return Result<ports::VerifiedCapabilityView>::failure(Errc::replayed_attestation, "capability replay");
  return Result<ports::VerifiedCapabilityView>::success({g, true});
}

Result<bool> SalvagedCluster::authorize_session_fence(const SessionFenceClaim& claim) const {
  std::lock_guard lk(impl_->mu);
  if (claim.peer_ca_public_key != impl_->creds.ca_root_public_key)
    return Result<bool>::failure(Errc::untrusted_ca, "session peer CA untrusted");
  if (claim.cluster_id != impl_->creds.cluster_id || claim.session_epoch < impl_->creds.config_epoch ||
      claim.session_epoch <= impl_->creds.fenced_through_epoch)
    return Result<bool>::failure(Errc::epoch_fenced, "session epoch fenced");
  return is_zero(claim.session_id) ? Result<bool>::failure(Errc::invalid_argument, "zero session_id")
                                   : Result<bool>::success(true);
}
Result<cluster::FileHandleClaims> SalvagedCluster::verify_file_handle(const cluster::EncodedHandle& handle) const {
  std::lock_guard lk(impl_->mu);
  if (handle.cluster_id() != impl_->creds.cluster_id || handle.key_epoch() < impl_->creds.config_epoch ||
      handle.key_epoch() <= impl_->creds.fenced_through_epoch)
    return Result<cluster::FileHandleClaims>::failure(Errc::epoch_fenced, "EncodedHandle fenced");
  auto res = impl_->handle_ring.verify(handle);
  return res ? Result<cluster::FileHandleClaims>::success(res.value())
             : Result<cluster::FileHandleClaims>::failure(Errc::stale_credential, res.error().message);
}
Result<bool> SalvagedCluster::authorize_raft_rpc(const InboundRaftRpcClaim& claim) const {
  std::lock_guard lk(impl_->mu);
  if (claim.peer_ca_public_key != impl_->creds.ca_root_public_key)
    return Result<bool>::failure(Errc::untrusted_ca, "reconnecting voter presented untrusted CA");
  if (claim.cluster_id != impl_->creds.cluster_id || claim.config_epoch < impl_->creds.config_epoch ||
      claim.config_epoch <= impl_->creds.fenced_through_epoch ||
      claim.sender_voter_id != impl_->creds.single_voter_node_id)
    return Result<bool>::failure(Errc::epoch_fenced, "Raft RPC fenced");
  return Result<bool>::success(true);
}
Result<bool> SalvagedCluster::authorize_raft_wire_frame(
    std::span<const Byte> wire_frame, const Ed25519PublicKey& peer_ca_public_key) const {
  std::lock_guard lk(impl_->mu);
  if (peer_ca_public_key != impl_->creds.ca_root_public_key)
    return Result<bool>::failure(Errc::untrusted_ca, "Raft wire peer presented untrusted CA");
  auto env = format::decode_wire(wire_frame, format::kCommunityV2FullMask);
  if (!env) return Result<bool>::failure(Errc::invalid_argument, "malformed Raft wire frame");
  return (env.value().cluster_uuid == impl_->creds.cluster_id)
             ? Result<bool>::success(true)
             : Result<bool>::failure(Errc::epoch_fenced, "Raft wire frame from fenced old ClusterId");
}
Result<bool> SalvagedCluster::authorize_gc_delete_intent(const GcDeleteIntentClaim& claim) const {
  std::lock_guard lk(impl_->mu);
  if (claim.cluster_id != impl_->creds.cluster_id || claim.config_epoch < impl_->creds.config_epoch ||
      claim.config_epoch <= impl_->creds.fenced_through_epoch)
    return Result<bool>::failure(Errc::epoch_fenced, "GC delete intent fenced");
  if (claim.encoded_gc_proof_v2.has_value()) {
    auto dec = format::decode_gc_proof_v2(*claim.encoded_gc_proof_v2);
    if (!dec) return Result<bool>::failure(Errc::invalid_argument, "malformed HFGP v2 proof");
    const auto& pf = dec.value();
    if (pf.cluster_epoch < impl_->creds.config_epoch || pf.cluster_epoch <= impl_->creds.fenced_through_epoch ||
        pf.quorum_cert.cluster_uuid != impl_->creds.cluster_id ||
        pf.quorum_cert.config_epoch < impl_->creds.config_epoch ||
        pf.quorum_cert.authority_epoch < impl_->creds.config_epoch)
      return Result<bool>::failure(Errc::epoch_fenced, "HFGP v2 / QuorumCertV21 epoch fenced");
    if (impl_->mount_mode == MountRecoveryMode::mount_ro_recovery)
      return Result<bool>::failure(Errc::read_only_recovery, "GC delete blocked in MOUNT_RO_RECOVERY");
    format::ResolvedVoterConfig single_cfg{};
    single_cfg.voters.push_back({impl_->creds.single_voter_node_id, impl_->creds.config_epoch,
                                 impl_->creds.consensus_voter_public_key});
    single_cfg.config_digest = crypto::blake3_256(impl_->creds.consensus_voter_public_key);
    return format::decode_and_verify_gc_proof_v2(*claim.encoded_gc_proof_v2, single_cfg)
               ? Result<bool>::success(true)
               : Result<bool>::failure(Errc::stale_credential, "HFGP v2 QuorumCertV21 verification failed");
  }
  if (impl_->mount_mode == MountRecoveryMode::mount_ro_recovery)
    return Result<bool>::failure(Errc::read_only_recovery, "GC delete blocked in MOUNT_RO_RECOVERY");
  return (is_zero(claim.target_content_id) || claim.target_generation == 0)
             ? Result<bool>::failure(Errc::invalid_argument, "invalid GC target")
             : Result<bool>::success(true);
}
Result<SignedCapabilityTokenV2> SalvagedCluster::mint_capability_token(
    ports::CapabilityOperation operation, InodeId target_ino, const Digest256& target_object_id,
    std::uint64_t issued_at_s, std::uint64_t expires_at_s) const {
  std::lock_guard lk(impl_->mu);
  std::array<Byte, 16> tid{};
  if (!crypto::random_bytes(tid).ok()) return Result<SignedCapabilityTokenV2>::failure(Errc::storage_io, "CSPRNG");
  if (is_zero(tid)) tid[0] = 1;
  return sign_capability_token_v2(
      {tid, impl_->creds.capability_issuer_key_id, impl_->creds.config_epoch,
       {impl_->creds.cluster_id, impl_->creds.cluster_id, crypto::blake3_256(impl_->creds.cluster_id), impl_->creds.config_epoch},
       operation, target_ino, target_object_id, issued_at_s, expires_at_s},
      impl_->issuer_seed.view());
}
Result<cluster::EncodedHandle> SalvagedCluster::mint_file_handle(InodeId ino, std::uint64_t gen) const {
  std::lock_guard lk(impl_->mu);
  auto h = impl_->handle_ring.mint(ino, gen);
  return h ? Result<cluster::EncodedHandle>::success(h.value())
           : Result<cluster::EncodedHandle>::failure(Errc::invalid_argument, h.error().message);
}
Result<format::DurableReceiptV2> SalvagedCluster::sign_write_receipt(format::DurableReceiptV2 r) const {
  std::lock_guard lk(impl_->mu);
  if (impl_->mount_mode == MountRecoveryMode::mount_ro_recovery)
    return Result<format::DurableReceiptV2>::failure(Errc::read_only_recovery, "EROFS in recovery");
  r.cluster_uuid = impl_->creds.cluster_id; r.signer_key_epoch = impl_->creds.config_epoch;
  auto sr = format::sign_receipt_v2(std::move(r), impl_->receipt_seed.view());
  return sr ? Result<format::DurableReceiptV2>::success(std::move(sr).value())
            : Result<format::DurableReceiptV2>::failure(Errc::invalid_argument, "sign_receipt_v2 failed");
}

Result<SalvageMutationReceipt> SalvagedCluster::apply_mutation(const SalvageMutationRequest& req) {
  std::lock_guard lk(impl_->mu);
  if (is_zero(req.operation_id) || req.target_path.empty() ||
      static_cast<std::uint8_t>(req.kind) < 1 || static_cast<std::uint8_t>(req.kind) > 7)
    return Result<SalvageMutationReceipt>::failure(Errc::invalid_argument, "invalid mutation request");
  if (!is_zero(req.cluster_id) &&
      (req.cluster_id != impl_->creds.cluster_id || req.config_epoch < impl_->creds.config_epoch ||
       req.config_epoch <= impl_->creds.fenced_through_epoch))
    return Result<SalvageMutationReceipt>::failure(Errc::epoch_fenced, "mutation epoch fenced");
  if (impl_->mount_mode == MountRecoveryMode::mount_ro_recovery)
    return Result<SalvageMutationReceipt>::failure(Errc::read_only_recovery, "write rejected in MOUNT_RO_RECOVERY");
  if (impl_->mount_mode != MountRecoveryMode::mount_rw_active)
    return Result<SalvageMutationReceipt>::failure(Errc::invalid_state, "not MOUNT_RW_ACTIVE");
  if (is_zero(req.cluster_id))
    return Result<SalvageMutationReceipt>::failure(Errc::epoch_fenced, "missing cluster credential");
  if (impl_->applied_mutations.count(req.operation_id) != 0)
    return Result<SalvageMutationReceipt>::success({false, impl_->committed_mutations, impl_->next_raft_index - 1U});
  if (impl_->committed_mutations == std::numeric_limits<std::uint64_t>::max())
    return Result<SalvageMutationReceipt>::failure(Errc::epoch_exhausted, "mutation counter exhausted");

  const std::uint64_t next_seq = impl_->committed_mutations + 1U;
  const std::uint64_t log_idx = impl_->next_raft_index;
  LeWriter lw;
  lw.fixed(req.operation_id); lw.u64(next_seq); lw.u8(static_cast<Byte>(req.kind));
  lw.str(req.target_path); lw.bytes(req.payload);
  const Bytes rec_bytes = std::move(lw).finish();

  auto wl = wal::WalLog::open(impl_->state_dir / "salvage_ledger");
  if (!wl || !wl.value()->append(kLedgerRecordMutation, as_std_bytes(rec_bytes)))
    return Result<SalvageMutationReceipt>::failure(Errc::storage_io, "mutation WAL append failed");
  auto rlog = raft::core::DurableLog::open(impl_->state_dir / "raft_salvaged/raft.wal");
  if (!rlog) return Result<SalvageMutationReceipt>::failure(Errc::storage_io, rlog.status.message);
  const auto term = rlog.value->hard_state().current_term;
  if (!rlog.value->append({{log_idx, term, rec_bytes}}) || !rlog.value->persist_commit(log_idx))
    return Result<SalvageMutationReceipt>::failure(Errc::storage_io, "single-voter Raft commit failed");

  impl_->applied_mutations.insert(req.operation_id);
  impl_->committed_mutations = next_seq;
  impl_->next_raft_index = log_idx + 1U;
  if (auto cs = impl_->commit_superblock(); !cs)
    return Result<SalvageMutationReceipt>::failure(cs.error().code, cs.error().detail);
  return Result<SalvageMutationReceipt>::success({true, next_seq, log_idx});
}

Result<bool> SalvagedCluster::commit_recovery(const OperatorRecoveryCommit& commit,
                                              const OperatorTrustStore& trust) {
  std::lock_guard lk(impl_->mu);
  const auto dig = recovery_commit_signing_digest(commit);
  if (!dig) return Result<bool>::failure(dig.error().code, dig.error().detail);
  if (!trust.has_operator_key(commit.operator_id, commit.operator_key_epoch))
    return Result<bool>::failure(Errc::untrusted_operator, "untrusted operator on recovery-commit");
  if (!trust.verify_recovery_commit(commit))
    return Result<bool>::failure(Errc::invalid_commit_signature, "invalid recovery-commit signature");
  if (impl_->mount_mode == MountRecoveryMode::mount_rw_active &&
      impl_->accepted_commit_digest.has_value() && *impl_->accepted_commit_digest == dig.value())
    return Result<bool>::success(false);
  if (impl_->mount_mode != MountRecoveryMode::mount_ro_recovery)
    return Result<bool>::failure(Errc::invalid_state, "not in MOUNT_RO_RECOVERY");
  if (impl_->consumed_nonces.count({commit.operator_id, commit.nonce}) != 0 ||
      impl_->consumed_digests.count(dig.value()) != 0)
    return Result<bool>::failure(Errc::replayed_attestation, "replayed recovery-commit");
  if (commit.salvaged_cluster_id != impl_->creds.cluster_id)
    return Result<bool>::failure(Errc::wrong_cluster, "recovery-commit cluster_id mismatch");
  if (commit.salvaged_config_epoch != impl_->creds.config_epoch)
    return Result<bool>::failure(Errc::epoch_mismatch, "recovery-commit config_epoch mismatch");
  if (commit.expected_plan_digest != impl_->report.plan_digest)
    return Result<bool>::failure(Errc::plan_digest_mismatch, "recovery-commit plan_digest mismatch");
  if (impl_->report.degraded_count > 0 &&
      (!commit.allow_degraded_commit || commit.acknowledged_degraded_paths != impl_->report.degraded_count))
    return Result<bool>::failure(Errc::unacknowledged_degradation, "unacknowledged degraded paths");
  if (impl_->report.unreadable_count > 0 &&
      (!commit.allow_unreadable_data_loss_commit ||
       commit.acknowledged_unreadable_paths != impl_->report.unreadable_count))
    return Result<bool>::failure(Errc::unacknowledged_unreadable, "unacknowledged unreadable paths");

  if (auto al = impl_->append_ledger_token(kLedgerRecordCommit, commit.operator_id, commit.nonce, dig.value()); !al)
    return al;
  impl_->mount_mode = MountRecoveryMode::mount_rw_active;
  impl_->accepted_commit_digest = dig.value();
  return impl_->commit_superblock();
}

namespace {

Result<raft::checkpoint::Checkpoint> select_verified_checkpoint(const SurvivingNodeContext& ctx) {
  std::vector<SignedRaftCheckpointEnvelope> signed_cands = ctx.checkpoint_candidates;
  std::error_code ec;
  if (!ctx.raft_state_directory.empty() && std::filesystem::is_directory(ctx.raft_state_directory, ec)) {
    std::vector<std::string> env_files;
    for (std::filesystem::directory_iterator it(ctx.raft_state_directory, ec), end; !ec && it != end; it.increment(ec)) {
      const auto fn = it->path().filename().string();
      if (fn.ends_with(".ckpt.env")) env_files.push_back(fn);
    }
    std::sort(env_files.begin(), env_files.end());
    for (const auto& fn : env_files) {
      auto fb = read_file_bytes(ctx.raft_state_directory, fn,
                                raft::checkpoint::DurableCheckpoint::kMaximumStateBytes + 512U);
      if (!fb) return Result<raft::checkpoint::Checkpoint>::failure(Errc::corrupt_checkpoint, fn);
      auto dec = SignedRaftCheckpointEnvelope::decode(fb.value());
      if (!dec) return Result<raft::checkpoint::Checkpoint>::failure(dec.error().code, dec.error().detail);
      signed_cands.push_back(std::move(dec).value());
    }
  }

  std::optional<raft::checkpoint::Checkpoint> best;
  bool saw_sig_fail = false;
  for (const auto& env : signed_cands) {
    const auto pk_it = ctx.old_voter_pubkeys.find(env.signer_voter_id);
    if (pk_it == ctx.old_voter_pubkeys.end() || !env.verify(ctx.old_cluster_id, pk_it->second)) {
      saw_sig_fail = true; continue;
    }
    if (!best.has_value() ||
        std::tie(env.checkpoint.last_included_term, env.checkpoint.last_included_index) >
            std::tie(best->last_included_term, best->last_included_index)) {
      best = env.checkpoint;
    }
  }
  if (best.has_value()) return Result<raft::checkpoint::Checkpoint>::success(std::move(*best));
  if (saw_sig_fail || ctx.require_signed_checkpoint)
    return Result<raft::checkpoint::Checkpoint>::failure(Errc::untrusted_checkpoint_signature, "no valid signed checkpoint");

  if (!ctx.raft_state_directory.empty() && std::filesystem::exists(ctx.raft_state_directory / "state.ckpt", ec)) {
    auto dcp = raft::checkpoint::DurableCheckpoint::open(ctx.raft_state_directory / "state.ckpt");
    if (!dcp) return Result<raft::checkpoint::Checkpoint>::failure(Errc::corrupt_checkpoint, dcp.error().message);
    if (dcp.value()->installed().has_value())
      return Result<raft::checkpoint::Checkpoint>::success(*dcp.value()->installed());
  }
  return Result<raft::checkpoint::Checkpoint>::failure(Errc::corrupt_checkpoint, "no checkpoint found");
}

Result<format::ManifestBlockV2> resolve_manifest_block(const SurvivingNodeContext& ctx, const Digest256& block_id) {
  if (const auto it = ctx.manifest_blocks.find(block_id); it != ctx.manifest_blocks.end()) {
    return (it->second.object_id == block_id && format::encode_manifest_block_v2(it->second))
               ? Result<format::ManifestBlockV2>::success(it->second)
               : Result<format::ManifestBlockV2>::failure(Errc::data_unreadable, "invalid HFMB");
  }
  if (ctx.manifest_reader != nullptr) {
    auto lk = ctx.manifest_reader->read_manifest_block(block_id, 0);
    if (lk && lk.value().block.object_id == block_id && format::encode_manifest_block_v2(lk.value().block))
      return Result<format::ManifestBlockV2>::success(lk.value().block);
  }
  if (!ctx.state_directory.empty()) {
    if (auto fb = read_file_bytes(ctx.state_directory / "manifests", hex_encode(block_id) + ".hfmb"); fb) {
      if (auto dec = format::decode_manifest_block_v2(fb.value()); dec && dec.value().object_id == block_id)
        return Result<format::ManifestBlockV2>::success(std::move(dec).value());
    }
  }
  return Result<format::ManifestBlockV2>::failure(Errc::data_unreadable, "missing HFMB block");
}

bool gather_manifest_tree(const SurvivingNodeContext& ctx, const Digest256& block_id,
                          std::uint8_t max_height, std::set<Digest256>& visited,
                          std::map<Digest256, format::ManifestBlockV2>& cached_out,
                          std::vector<format::ManifestExtentV2>& extents_out) {
  if (!visited.insert(block_id).second) return false;
  auto blk = resolve_manifest_block(ctx, block_id);
  if (!blk || blk.value().height > max_height) return false;
  cached_out[block_id] = blk.value();
  if (blk.value().kind == format::ManifestBlockKindV2::leaf) {
    extents_out.insert(extents_out.end(), blk.value().extents.begin(), blk.value().extents.end());
    return true;
  }
  for (const auto& ch : blk.value().children) {
    if (ch.height >= blk.value().height ||
        !gather_manifest_tree(ctx, ch.object_id, ch.height, visited, cached_out, extents_out)) return false;
  }
  return true;
}

}  // namespace

Result<SalvagedCluster> QuorumSalvageEngine::execute(
    const SurvivingNodeContext& ctx, const QuorumSalvageRequest& req, const OperatorTrustStore& trust) const {
  if (is_zero(ctx.old_cluster_id) || ctx.old_config_epoch == 0 || ctx.surviving_voter_node_id == 0 ||
      is_zero(ctx.surviving_voter_node_uuid) || ctx.old_voter_ids.size() < 2U ||
      ctx.state_directory.empty() || is_zero(req.rotation_entropy) || req.now_unix_seconds == 0)
    return Result<SalvagedCluster>::failure(Errc::invalid_argument, "invalid context or request");
  if (ctx.old_config_epoch == std::numeric_limits<std::uint64_t>::max() ||
      req.requested_epoch_floor == std::numeric_limits<std::uint64_t>::max())
    return Result<SalvagedCluster>::failure(Errc::epoch_exhausted, "epoch at UINT64_MAX");

  const auto att_dig = attestation_signing_digest(req.attestation);
  if (!att_dig) return Result<SalvagedCluster>::failure(att_dig.error().code, att_dig.error().detail);
  if (!trust.has_operator_key(req.attestation.operator_id, req.attestation.operator_key_epoch))
    return Result<SalvagedCluster>::failure(Errc::untrusted_operator, "untrusted operator");
  if (!trust.verify_attestation(req.attestation))
    return Result<SalvagedCluster>::failure(Errc::invalid_attestation_signature, "bad Ed25519 signature");
  if (req.attestation.old_cluster_id != ctx.old_cluster_id)
    return Result<SalvagedCluster>::failure(Errc::wrong_cluster, "wrong old ClusterId");
  if (req.attestation.old_config_epoch != ctx.old_config_epoch)
    return Result<SalvagedCluster>::failure(Errc::epoch_mismatch, "wrong old config_epoch");
  if (req.attestation.surviving_voter_node_id != ctx.surviving_voter_node_id ||
      req.attestation.surviving_voter_node_uuid != ctx.surviving_voter_node_uuid)
    return Result<SalvagedCluster>::failure(Errc::voter_mismatch, "surviving voter mismatch");
  if (req.now_unix_seconds < req.attestation.issued_at_unix_seconds ||
      req.now_unix_seconds > req.attestation.expires_at_unix_seconds)
    return Result<SalvagedCluster>::failure(Errc::expired_attestation, "attestation outside time window");

  std::set<std::uint64_t> old_voters(ctx.old_voter_ids.begin(), ctx.old_voter_ids.end());
  if (old_voters.size() != ctx.old_voter_ids.size() || old_voters.count(0) != 0 ||
      old_voters.count(ctx.surviving_voter_node_id) == 0)
    return Result<SalvagedCluster>::failure(Errc::voter_mismatch, "invalid old_voter_ids");
  std::set<std::uint64_t> fenced_ids;
  for (const auto& fv : req.attestation.fenced_voters) {
    if (fv.fenced_at_unix_seconds > req.now_unix_seconds)
      return Result<SalvagedCluster>::failure(Errc::expired_attestation, "future fence timestamp");
    fenced_ids.insert(fv.voter_node_id);
  }
  for (const std::uint64_t vid : old_voters) {
    if (vid != ctx.surviving_voter_node_id && fenced_ids.count(vid) == 0)
      return Result<SalvagedCluster>::failure(Errc::incomplete_voter_fencing, "unfenced lost voter");
  }

  std::error_code ec;
  std::filesystem::create_directories(ctx.state_directory, ec);
  if (ec) return Result<SalvagedCluster>::failure(Errc::storage_io, ec.message());
  auto impl = std::make_unique<SalvagedCluster::Impl>();
  impl->state_dir = ctx.state_directory; impl->reachable_targets = ctx.reachable_targets;
  impl->erasure_codec = ctx.erasure_codec; impl->trusted_receipt_pubkeys = ctx.old_node_receipt_pubkeys;
  for (const auto& lay : ctx.expected_layouts)
    impl->expected_layouts[{lay.content_id, lay.object_generation, lay.extent_index}] = lay;
  if (auto rl = impl->replay_ledger_from_disk(); !rl)
    return Result<SalvagedCluster>::failure(rl.error().code, rl.error().detail);
  if (impl->consumed_nonces.count({req.attestation.operator_id, req.attestation.nonce}) != 0 ||
      impl->consumed_digests.count(att_dig.value()) != 0)
    return Result<SalvagedCluster>::failure(Errc::replayed_attestation, "replayed attestation");

  const std::uint64_t new_epoch = std::max(ctx.old_config_epoch, req.requested_epoch_floor) + 1U;
  auto secrets = derive_rotated_secrets(ctx, att_dig.value(), req.rotation_entropy, new_epoch);
  if (!secrets) return Result<SalvagedCluster>::failure(secrets.error().code, secrets.error().detail);
  impl->creds = secrets.value().pub;
  impl->ca_seed = std::move(secrets.value().ca_seed); impl->voter_seed = std::move(secrets.value().voter_seed);
  impl->issuer_seed = std::move(secrets.value().issuer_seed); impl->receipt_seed = std::move(secrets.value().receipt_seed);
  impl->handle_master = std::move(secrets.value().handle_master);
  impl->trusted_receipt_pubkeys[ctx.surviving_voter_node_uuid] = impl->creds.write_receipt_public_key;
  for (const auto& [nid, pk] : ctx.old_node_receipt_pubkeys) impl->trusted_receipt_pubkeys[nid] = pk;
  if (!impl->handle_ring.set_initial_key(impl->creds.cluster_id, impl->creds.config_epoch, impl->handle_master.view()).ok())
    return Result<SalvagedCluster>::failure(Errc::key_reuse, "HandleKeyRing init failed");

  auto sel_cp = select_verified_checkpoint(ctx);
  if (!sel_cp) return Result<SalvagedCluster>::failure(sel_cp.error().code, sel_cp.error().detail);
  const auto& base_cp = sel_cp.value();
  std::uint64_t durable_commit = base_cp.last_included_index, recovered_term = base_cp.last_included_term;
  std::uint64_t old_hard_term = base_cp.last_included_term;
  std::vector<raft::core::LogEntry> committed_tail;
  if (!ctx.raft_state_directory.empty() && std::filesystem::exists(ctx.raft_state_directory / "raft.wal", ec)) {
    auto dlog = raft::core::DurableLog::open(ctx.raft_state_directory / "raft.wal");
    if (!dlog) return Result<SalvagedCluster>::failure(Errc::corrupt_raft_tail, dlog.status.message);
    old_hard_term = std::max(old_hard_term, dlog.value->hard_state().current_term);
    durable_commit = dlog.value->commit_index();
    if (durable_commit < base_cp.last_included_index)
      return Result<SalvagedCluster>::failure(Errc::corrupt_raft_tail, "commit_index < checkpoint");
    std::uint64_t expected_idx = base_cp.last_included_index + 1U, prev_term = base_cp.last_included_term;
    for (const auto& le : dlog.value->entries()) {
      if (le.index <= base_cp.last_included_index) continue;
      if (le.index > durable_commit) break;
      if (le.index != expected_idx || le.term < prev_term)
        return Result<SalvagedCluster>::failure(Errc::corrupt_raft_tail, "non-contiguous Raft tail");
      committed_tail.push_back(le); prev_term = le.term; recovered_term = le.term; ++expected_idx;
    }
    if (expected_idx - 1U != durable_commit)
      return Result<SalvagedCluster>::failure(Errc::corrupt_raft_tail, "missing committed tail entries");
  }

  auto decoded_inodes = decode_salvage_namespace_state(base_cp.state, &ctx.old_cluster_id);
  if (!decoded_inodes) return Result<SalvagedCluster>::failure(decoded_inodes.error().code, decoded_inodes.error().detail);
  std::map<std::string, SalvageInodeRecord> inode_by_path;
  for (auto& rec : decoded_inodes.value()) inode_by_path[rec.canonical_path] = std::move(rec);
  for (const auto& le : committed_tail) {
    auto cmd = format::decode_raft_command_v2(le.command);
    if (!cmd || cmd.value().cluster_uuid != ctx.old_cluster_id)
      return Result<SalvagedCluster>::failure(Errc::corrupt_raft_tail, "invalid tail RaftCommandV2");
    const auto& body = cmd.value().body;
    if (body.size() >= 4U) {
      const std::array<Byte, 4> tag{body[0], body[1], body[2], body[3]};
      LeReader r(std::span<const Byte>(body).subspan(4));
      if (tag == kTailUpsertMagic) {
        SalvageInodeRecord rec;
        if (!read_inode(r, rec) || r.rem() != 0) return Result<SalvagedCluster>::failure(Errc::corrupt_raft_tail, "bad upsert");
        inode_by_path[rec.canonical_path] = std::move(rec);
      } else if (tag == kTailUnlinkMagic) {
        std::string p;
        if (!r.str(p, 4096) || r.rem() != 0 || p.empty()) return Result<SalvagedCluster>::failure(Errc::corrupt_raft_tail, "bad unlink");
        inode_by_path.erase(p);
      }
    }
  }

  SalvageInventoryReport report{req.attestation.mode, ctx.old_cluster_id, ctx.old_config_epoch,
                                impl->creds.cluster_id, impl->creds.config_epoch, ctx.surviving_voter_node_id,
                                base_cp.last_included_index, base_cp.last_included_term, durable_commit,
                                recovered_term, committed_tail.size()};
  for (const auto& [path, ino_rec] : inode_by_path) {
    PathSalvageEntry pe{ino_rec.ino, path, ino_rec.size_bytes, ino_rec.manifest_root};
    if (!ino_rec.manifest_root.has_value() || ino_rec.size_bytes == 0) {
      ++report.healthy_count; report.entries.push_back(std::move(pe)); continue;
    }
    std::vector<format::ManifestExtentV2> extents; std::set<Digest256> visited;
    if (!gather_manifest_tree(ctx, *ino_rec.manifest_root, format::kMaximumManifestHeight, visited, impl->cached_manifests, extents)) {
      pe.health = PathHealth::unreadable; pe.full_stripe_present = false; pe.total_extents = 1; pe.unreadable_extents = 1;
      pe.missing_shards.push_back({*ino_rec.manifest_root, ino_rec.data_gen, 0, 0, ino_rec.size_bytes, 0, {}, {}});
      ++report.unreadable_count; report.entries.push_back(std::move(pe)); continue;
    }
    pe.total_extents = extents.size();
    for (std::size_t ext_idx = 0; ext_idx != extents.size(); ++ext_idx) {
      auto probed = probe_and_reconstruct_extent(extents[ext_idx], ext_idx, ctx.old_cluster_id, impl->creds.cluster_id,
                                                 ctx.reachable_targets, ctx.old_node_receipt_pubkeys, impl->expected_layouts, ctx.erasure_codec);
      auto& es = probed.status;
      if (!es.missing_shards.empty()) {
        pe.full_stripe_present = false;
        pe.missing_shards.insert(pe.missing_shards.end(), es.missing_shards.begin(), es.missing_shards.end());
      }
      if (es.health == PathHealth::unreadable) ++pe.unreadable_extents;
      else if (es.health == PathHealth::degraded) { pe.parity_reconstructed = true; ++pe.degraded_extents; }
      else ++pe.healthy_extents;
      pe.extents.push_back(std::move(es));
    }
    if (pe.unreadable_extents > 0) { pe.health = PathHealth::unreadable; ++report.unreadable_count; }
    else if (pe.degraded_extents > 0) { pe.health = PathHealth::degraded; ++report.degraded_count; }
    else { pe.health = PathHealth::healthy; ++report.healthy_count; }
    report.entries.push_back(std::move(pe));
  }
  report.plan_digest = compute_plan_digest(report); impl->report = std::move(report);

  const auto stage_dir = ctx.state_directory / ".salvage-staging";
  std::filesystem::remove_all(stage_dir, ec);
  for (const char* sub : {"raft_salvaged", "salvage_manifests", "salvage_keys"}) {
    std::filesystem::create_directories(stage_dir / sub, ec);
    if (ec) return Result<SalvagedCluster>::failure(Errc::storage_io, ec.message());
  }
  std::vector<SalvageInodeRecord> folded_vec; folded_vec.reserve(inode_by_path.size());
  for (const auto& [p, rec] : inode_by_path) { (void)p; folded_vec.push_back(rec); }
  const Bytes folded_state = encode_salvage_namespace_state(impl->creds.cluster_id, durable_commit, folded_vec);
  const std::uint64_t boot_index = std::max<std::uint64_t>(durable_commit, 1U), boot_term = std::max<std::uint64_t>(old_hard_term, 1U) + 1U;
  {
    auto scp = raft::checkpoint::DurableCheckpoint::open(stage_dir / "raft_salvaged/state.ckpt");
    if (!scp || !scp.value()->install({boot_index, boot_term, impl->creds.config_epoch, folded_state}, boot_index, boot_term))
      return Result<SalvagedCluster>::failure(Errc::storage_io, "single-voter checkpoint install failed");
    auto slog = raft::core::DurableLog::open(stage_dir / "raft_salvaged/raft.wal");
    if (!slog || !slog.value->install_snapshot_state(boot_index, boot_term) ||
        !slog.value->persist_hard_state({boot_term, ctx.surviving_voter_node_id}))
      return Result<SalvagedCluster>::failure(Errc::storage_io, "single-voter DurableLog init failed");
    LeWriter svw;
    svw.fixed(impl->creds.cluster_id); svw.u64(impl->creds.config_epoch);
    svw.u64(ctx.surviving_voter_node_id); svw.fixed(ctx.surviving_voter_node_uuid);
    svw.fixed(impl->creds.consensus_voter_public_key); svw.u16(1);
    if (!write_file_atomic_dir(stage_dir / "raft_salvaged", "single_voter.bin", std::move(svw).finish()))
      return Result<SalvagedCluster>::failure(Errc::storage_io, "single_voter.bin write failed");
  }
  for (const auto& [bid, blk] : impl->cached_manifests) {
    auto enc = format::encode_manifest_block_v2(blk);
    if (!enc || !write_file_atomic_dir(stage_dir / "salvage_manifests", hex_encode(bid) + ".hfmb", enc.value()))
      return Result<SalvagedCluster>::failure(Errc::storage_io, "HFMB staging failed");
  }
  if (!write_file_atomic_dir(stage_dir / "salvage_keys", "rotated_keys.bin", impl->encode_keys()))
    return Result<SalvagedCluster>::failure(Errc::storage_io, "rotated_keys.bin staging failed");

  impl->next_raft_index = boot_index + 1U; impl->mount_mode = MountRecoveryMode::mount_ro_recovery;
  if (auto al = impl->append_ledger_token(kLedgerRecordAttestation, req.attestation.operator_id, req.attestation.nonce, att_dig.value()); !al)
    return Result<SalvagedCluster>::failure(al.error().code, al.error().detail);
  for (const char* sub : {"raft_salvaged", "salvage_manifests", "salvage_keys"}) {
    const auto dst = ctx.state_directory / sub;
    std::filesystem::remove_all(dst, ec); std::filesystem::rename(stage_dir / sub, dst, ec);
    if (ec) return Result<SalvagedCluster>::failure(Errc::storage_io, ec.message());
  }
  std::filesystem::remove_all(stage_dir, ec);
  if (auto cs = impl->commit_superblock(); !cs) return Result<SalvagedCluster>::failure(cs.error().code, cs.error().detail);
  return Result<SalvagedCluster>::success(SalvagedCluster(std::move(impl)));
}

Result<SalvagedCluster> QuorumSalvageEngine::recover_quorum(
    const SurvivingNodeContext& c, const QuorumSalvageRequest& r, const OperatorTrustStore& t) const {
  return r.attestation.mode == SalvageMode::recover_quorum ? execute(c, r, t)
      : Result<SalvagedCluster>::failure(Errc::invalid_argument, "requires SalvageMode::recover_quorum");
}
Result<SalvagedCluster> QuorumSalvageEngine::force_new_cluster(
    const SurvivingNodeContext& c, const QuorumSalvageRequest& r, const OperatorTrustStore& t) const {
  return r.attestation.mode == SalvageMode::force_new_cluster ? execute(c, r, t)
      : Result<SalvagedCluster>::failure(Errc::invalid_argument, "requires SalvageMode::force_new_cluster");
}

}  // namespace harnessfs::restore::quorum_salvage
