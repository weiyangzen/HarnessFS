#include <harnessfs/backup/control_extension.hpp>
#include <harnessfs/backup/export/export.hpp>

#include <algorithm>
#include <array>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <map>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define HFS_TEST_SANITIZER_ACTIVE 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define HFS_TEST_SANITIZER_ACTIVE 1
#endif
#endif
#ifndef HFS_TEST_SANITIZER_ACTIVE
#define HFS_TEST_SANITIZER_ACTIVE 0
#endif

#if !HFS_TEST_SANITIZER_ACTIVE
namespace {
thread_local bool g_track_allocs = false;
thread_local std::size_t g_cur_alloc_bytes = 0;
thread_local std::size_t g_peak_alloc_bytes = 0;
}  // namespace
void* operator new(std::size_t sz) {
  const std::size_t total = sz + alignof(std::max_align_t);
  void* raw = std::malloc(total == 0 ? alignof(std::max_align_t) : total);
  if (!raw) throw std::bad_alloc();
  *static_cast<std::size_t*>(raw) = sz;
  if (g_track_allocs) {
    g_cur_alloc_bytes += sz;
    if (g_cur_alloc_bytes > g_peak_alloc_bytes) g_peak_alloc_bytes = g_cur_alloc_bytes;
  }
  return static_cast<char*>(raw) + alignof(std::max_align_t);
}
void operator delete(void* ptr) noexcept {
  if (!ptr) return;
  void* raw = static_cast<char*>(ptr) - alignof(std::max_align_t);
  const std::size_t sz = *static_cast<std::size_t*>(raw);
  if (g_track_allocs) g_cur_alloc_bytes = (g_cur_alloc_bytes >= sz) ? (g_cur_alloc_bytes - sz) : 0;
  std::free(raw);
}
void operator delete(void* ptr, std::size_t) noexcept { ::operator delete(ptr); }
#endif

namespace control_ext = harnessfs::backup::control_ext;
namespace exporter = harnessfs::backup::exporter;
namespace format = harnessfs::format;
namespace inventory = harnessfs::backup::inventory;
namespace ports = harnessfs::platform::ports;
namespace sink = harnessfs::backup::sink;

namespace {

#define REQUIRE(cond)                                                          \
  do {                                                                         \
    if (!(cond)) {                                                             \
      throw std::runtime_error(std::string("requirement failed: ") + #cond +   \
                               " at line " + std::to_string(__LINE__));        \
    }                                                                          \
  } while (false)

inventory::Bytes to_bytes(std::string_view t) { return {t.begin(), t.end()}; }
inventory::Uuid make_uuid(std::uint8_t s) {
  inventory::Uuid u{};
  for (std::size_t i = 0; i != u.size(); ++i) u[i] = static_cast<std::uint8_t>(s + i * 11U + 1U);
  return u;
}
inventory::Digest256 make_digest(std::uint8_t s) {
  inventory::Digest256 d{};
  for (std::size_t i = 0; i != d.size(); ++i) d[i] = static_cast<std::uint8_t>(s + i * 17U + 3U);
  return d;
}
std::array<inventory::Byte, 32> make_seed(std::uint8_t tag) {
  std::array<inventory::Byte, 32> s{};
  for (std::size_t i = 0; i != 32; ++i) s[i] = static_cast<inventory::Byte>((tag * 29U) ^ (i * 7U + 0x5aU));
  return s;
}
std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
  std::uint8_t p = 0;
  for (int i = 0; i != 8; ++i) {
    if (b & 1U) p ^= a;
    const bool c = (a & 0x80U) != 0;
    a = static_cast<std::uint8_t>(a << 1U);
    if (c) a ^= 0x1dU;
    b = static_cast<std::uint8_t>(b >> 1U);
  }
  return p;
}

class TestErasureCodec final : public ports::ErasureCodecPort {
 public:
  ports::Result<ports::EncodedShardSet> encode(
      const ports::CodecGeometry& geom, std::span<const ports::Byte> payload) const override {
    if (!ports::validate_codec_geometry(geom).ok() || payload.empty()) {
      return ports::Result<ports::EncodedShardSet>::failure(ports::PortErrc::invalid_argument);
    }
    ports::EncodedShardSet set{geom, payload.size(), payload.size(), {}};
    if (geom.family == ports::CodecFamily::rep2 || geom.family == ports::CodecFamily::rep3) {
      for (std::size_t i = 0; i != static_cast<std::size_t>(geom.k) + geom.m; ++i) {
        set.shards.emplace_back(payload.begin(), payload.end());
      }
      return ports::Result<ports::EncodedShardSet>::success(std::move(set));
    }
    const std::size_t k = geom.k, slen = (payload.size() + k - 1U) / k;
    set.shard_size = slen;
    ports::Bytes pad(k * slen, 0);
    std::copy(payload.begin(), payload.end(), pad.begin());
    for (std::size_t i = 0; i != k; ++i) {
      set.shards.emplace_back(pad.begin() + static_cast<std::ptrdiff_t>(i * slen),
                              pad.begin() + static_cast<std::ptrdiff_t>((i + 1) * slen));
    }
    ports::Bytes p(slen, 0);
    for (std::size_t i = 0; i != k; ++i) for (std::size_t b = 0; b != slen; ++b) p[b] ^= set.shards[i][b];
    set.shards.push_back(std::move(p));
    if (geom.m == 2) {
      ports::Bytes q(slen, 0);
      std::uint8_t c = 1;
      for (std::size_t i = 0; i != k; ++i) {
        for (std::size_t b = 0; b != slen; ++b) q[b] ^= gf_mul(c, set.shards[i][b]);
        c = gf_mul(c, 0x02U);
      }
      set.shards.push_back(std::move(q));
    }
    return ports::Result<ports::EncodedShardSet>::success(std::move(set));
  }

  ports::Result<ports::Bytes> reconstruct(
      const ports::CodecGeometry& geom, std::size_t logical_size,
      std::span<const std::optional<ports::Bytes>> shards) const override {
    if (geom.family == ports::CodecFamily::rep2 || geom.family == ports::CodecFamily::rep3) {
      for (const auto& s : shards) if (s && s->size() == logical_size) return ports::Result<ports::Bytes>::success(*s);
      return ports::Result<ports::Bytes>::failure(ports::PortErrc::not_found);
    }
    const std::size_t k = geom.k, slen = (logical_size + k - 1U) / k;
    std::vector<std::size_t> pres;
    for (std::size_t i = 0; i != shards.size() && pres.size() < k; ++i) {
      if (shards[i] && shards[i]->size() == slen) pres.push_back(i);
    }
    if (pres.size() < k) return ports::Result<ports::Bytes>::failure(ports::PortErrc::insufficient_shards);
    auto gf_inv = [](std::uint8_t a) {
      std::uint8_t acc = 1, base = a;
      for (unsigned e = 254; e != 0; e >>= 1U) { if (e & 1U) acc = gf_mul(acc, base); base = gf_mul(base, base); }
      return acc;
    };
    std::vector<std::vector<std::uint8_t>> m(k, std::vector<std::uint8_t>(2 * k, 0));
    for (std::size_t r = 0; r != k; ++r) {
      if (pres[r] < k) m[r][pres[r]] = 1;
      else if (pres[r] == k) for (std::size_t c = 0; c != k; ++c) m[r][c] = 1;
      else { std::uint8_t c = 1; for (std::size_t j = 0; j != k; ++j) { m[r][j] = c; c = gf_mul(c, 0x02U); } }
      m[r][k + r] = 1;
    }
    for (std::size_t c = 0; c != k; ++c) {
      std::size_t piv = c;
      while (piv < k && m[piv][c] == 0) ++piv;
      if (piv == k) return ports::Result<ports::Bytes>::failure(ports::PortErrc::corrupt_data);
      std::swap(m[piv], m[c]);
      const std::uint8_t inv = gf_inv(m[c][c]);
      for (std::size_t j = c; j != 2 * k; ++j) m[c][j] = gf_mul(m[c][j], inv);
      for (std::size_t r = 0; r != k; ++r) {
        if (r == c || m[r][c] == 0) continue;
        const std::uint8_t f = m[r][c];
        for (std::size_t j = c; j != 2 * k; ++j) m[r][j] ^= gf_mul(f, m[c][j]);
      }
    }
    ports::Bytes out(k * slen, 0);
    for (std::size_t d = 0; d != k; ++d) {
      for (std::size_t r = 0; r != k; ++r) {
        if (!m[d][k + r]) continue;
        for (std::size_t b = 0; b != slen; ++b) out[d * slen + b] ^= gf_mul(m[d][k + r], (*shards[pres[r]])[b]);
      }
    }
    out.resize(logical_size);
    return ports::Result<ports::Bytes>::success(std::move(out));
  }

  ports::Result<ports::Bytes> decode(
      const ports::CodecGeometry& g, std::size_t l, std::span<const std::optional<ports::Bytes>> s) const override {
    return reconstruct(g, l, s);
  }
  ports::Result<ports::CodecVerifyResult> verify_stripe(
      const ports::CodecGeometry&, std::size_t, std::span<const std::optional<ports::Bytes>> s) const override {
    std::size_t h = 0;
    for (const auto& x : s) if (x) ++h;
    return ports::Result<ports::CodecVerifyResult>::success({true, h, s.size() - h, true});
  }
};

exporter::ReachableObject build_obj(
    const inventory::Uuid& cluster, inventory::ObjectKind kind,
    const inventory::Digest256& oid, std::uint64_t gen, std::uint64_t ext,
    const inventory::Bytes& payload,
    ports::CodecGeometry geom = {ports::CodecFamily::rep2, 1, 1, {}, {}},
    std::vector<inventory::LogicalObjectId> refs = {}) {
  TestErasureCodec codec;
  auto enc = codec.encode(geom, payload);
  REQUIRE(enc);
  exporter::RecordExpectation exp{
      cluster, {oid, gen, ext}, 7, geom,
      static_cast<std::uint32_t>(payload.size()), inventory::digest(payload), {}};
  std::vector<std::optional<exporter::Candidate>> cands;
  for (std::size_t i = 0; i != enc.value().shards.size(); ++i) {
    const auto sidx = static_cast<std::uint8_t>(i);
    const auto nu = make_uuid(static_cast<std::uint8_t>(0x10 + i));
    const auto du = make_uuid(static_cast<std::uint8_t>(0x50 + i));
    const auto sdig = inventory::digest(enc.value().shards[i]);
    const auto slen = static_cast<std::uint32_t>(enc.value().shards[i].size());
    exp.shards.push_back({sidx, nu, du, slen, sdig});
    format::DurableReceipt r{{1, 0}, cluster, oid, gen, ext, 7, nu, du, sidx,
        static_cast<std::uint8_t>(geom.k), static_cast<std::uint8_t>(geom.m),
        slen, sdig, 100 + i};
    cands.push_back(exporter::Candidate{r, enc.value().shards[i], std::nullopt, std::nullopt});
  }
  return {{kind, oid, gen, ext}, std::move(exp), std::move(cands), std::move(refs)};
}

inventory::BoundState make_v2_state(std::uint64_t seq = 12) {
  return {make_uuid(1),
          seq == 12 ? inventory::RecoveryBoundary{12, 10, 3, 7, 11, 12}
                    : inventory::RecoveryBoundary{seq, seq, 4, 8, 0, 0},
          {"backup.v2", "manifest.v2", "persistent.v2", "raft.v2"},
          to_bytes("raid5_3_1=/cold;rep2=/hot"),
          to_bytes("uid:1000=builder;node:1=storage")};
}

format::RaftCommandV2 make_cmd(const inventory::Uuid& cluster, std::uint64_t seq) {
  return {{2, 0}, cluster, make_uuid(0x77), 1, seq,
          static_cast<std::uint16_t>(format::RaftCommandKindV2::publish_manifest),
          format::kBaseV11Feature, to_bytes("manifest-commit-" + std::to_string(seq))};
}

exporter::PinnedBackup make_image(std::uint64_t seq = 12) {
  exporter::PinnedBackup res;
  res.state = make_v2_state(seq);
  const auto cl = res.state.cluster_uuid;
  const auto cbytes = to_bytes(seq == 12 ? "cold-logical-object-with-2plus2-reconstruction"
                                         : "updated-content-" + std::to_string(seq));
  const auto cid = make_digest(seq == 12 ? 45 : 53);
  const std::uint64_t cgen = seq == 12 ? 4 : 5;
  const auto cdig = inventory::digest(cbytes);

  format::ManifestBlockV2 mb{{2, 0}, format::ManifestBlockKindV2::leaf, 0,
      make_digest(seq == 12 ? 44 : 54), 0, cbytes.size(),
      {{cid, cgen, 0, cbytes.size(), cdig}}, {}};
  auto mbb = format::encode_manifest_block_v2(mb);
  REQUIRE(mbb);

  format::VersionRecordV2 vr{};
  vr.origin_cluster_uuid = cl; vr.ino = 2; vr.inode_gen = 1; vr.data_gen = cgen;
  vr.manifest_root = mb.object_id; vr.logical_bytes = cbytes.size();
  vr.content_digest = cdig; vr.created_seq = seq; vr.created_ns = 1700000000ULL;
  vr.uid = 1000; vr.gid = 1000; vr.mode = 0100644; vr.immutable_flags = 1;
  auto hvid = format::compute_version_id_v2(vr);
  REQUIRE(hvid);

  auto vhb = format::encode_version_history_v2({{2, 0}, {}, {vr}});
  REQUIRE(vhb);
  const auto vcid = make_digest(seq == 12 ? 46 : 56);

  auto nsb = inventory::encode_namespace_metadata_v2(
      {cl, seq, {{2, 1, cgen, cbytes.size(), 0100644, 1000, 1000, hvid.value(), mb.object_id, "/datasets/model.bin"}}});
  REQUIRE(nsb);
  const auto nsid = make_digest(seq == 12 ? 43 : 52);

  auto ckb = inventory::encode_metadata_checkpoint_v2(
      {cl, res.state.boundary.checkpoint_index, res.state.boundary.checkpoint_term,
       seq, res.state.boundary.membership_epoch, nsid, vcid, inventory::digest(nsb.value())});
  REQUIRE(ckb);

  auto cobj = build_obj(cl, inventory::ObjectKind::content, cid, cgen, 0, cbytes,
      seq == 12 ? ports::CodecGeometry{ports::CodecFamily::reed_solomon_pq, 2, 2, {}, {}}
                : ports::CodecGeometry{ports::CodecFamily::rep2, 1, 1, {}, {}});
  if (seq == 12) {
    cobj.candidates[0]->payload[0] ^= 0x80U;
    cobj.candidates[1].reset();
  }
  auto mobj = build_obj(cl, inventory::ObjectKind::manifest_block, mb.object_id, cgen, 0, mbb.value(),
                        {ports::CodecFamily::rep2, 1, 1, {}, {}}, {cobj.logical_id});
  auto vcobj = build_obj(cl, inventory::ObjectKind::version_catalog, vcid, seq, 0, vhb.value(),
                         {ports::CodecFamily::rep2, 1, 1, {}, {}}, {mobj.logical_id});
  auto nsobj = build_obj(cl, inventory::ObjectKind::namespace_metadata, nsid, seq, 1, nsb.value(),
                         {ports::CodecFamily::rep2, 1, 1, {}, {}}, {mobj.logical_id});

  std::vector<inventory::LogicalObjectId> ck_refs;
  if (seq == 12) {
    auto tb = inventory::encode_raft_tail_v2({cl, 11, 12, 3, {{11, 3, make_cmd(cl, 11)}, {12, 3, make_cmd(cl, 12)}}});
    REQUIRE(tb);
    auto tobj = build_obj(cl, inventory::ObjectKind::raft_tail, make_digest(42), 11, 12, tb.value(),
                          {ports::CodecFamily::rep2, 1, 1, {}, {}}, {nsobj.logical_id, vcobj.logical_id});
    ck_refs.push_back(tobj.logical_id);
    res.reachable_objects.push_back(std::move(tobj));
  } else {
    ck_refs = {nsobj.logical_id, vcobj.logical_id};
  }
  auto ckobj = build_obj(cl, inventory::ObjectKind::metadata_checkpoint, make_digest(seq == 12 ? 41 : 51),
      res.state.boundary.checkpoint_index, res.state.boundary.checkpoint_term, ckb.value(),
      {ports::CodecFamily::rep2, 1, 1, {}, {}}, std::move(ck_refs));
  res.roots = {ckobj.logical_id};
  res.reachable_objects.insert(res.reachable_objects.end(), {cobj, mobj, vcobj, nsobj, ckobj});
  return res;
}

class FixedSource final : public exporter::Source {
 public:
  explicit FixedSource(exporter::PinnedBackup v) : v_(std::move(v)) {}
  exporter::Result<exporter::PinnedBackup> pin(std::uint64_t expected) override {
    ++pins;
    if (expected != v_.state.boundary.namespace_sequence) {
      return exporter::Result<exporter::PinnedBackup>::failure(exporter::Errc::boundary_mismatch);
    }
    return exporter::Result<exporter::PinnedBackup>::success(v_);
  }
  int pins{};
 private:
  exporter::PinnedBackup v_;
};

struct Ed25519Authority {
  std::unique_ptr<exporter::Ed25519RootSigner> signer;
  exporter::Ed25519RootVerifier verifier;
  explicit Ed25519Authority(std::uint8_t tag = 0x5a, std::string id = "backup-ed25519-v2") {
    const auto seed = make_seed(tag);
    signer = exporter::Ed25519RootSigner::from_seed(id, seed, 1).value();
    REQUIRE(verifier.trust_signer(id, signer->public_key(), 1));
  }
};

class FailingSink final : public exporter::ObjectSink {
 public:
  FailingSink(exporter::ObjectSink& s, std::size_t n) : s_(s), rem_(n) {}
  exporter::Result<std::optional<inventory::Bytes>> get(const inventory::Digest256& a) const override { return s_.get(a); }
  exporter::Result<bool> put(const inventory::Digest256& a, std::span<const std::uint8_t> b) override {
    if (rem_ == 0) return exporter::Result<bool>::failure(exporter::Errc::sink_io);
    --rem_; return s_.put(a, b);
  }
  exporter::Result<std::vector<inventory::Digest256>> list() const override { return s_.list(); }
  exporter::Result<std::optional<inventory::Digest256>> published_root() const override { return s_.published_root(); }
  exporter::Result<bool> publish_root(const inventory::Digest256& r, const std::optional<inventory::Digest256>& p) override {
    return s_.publish_root(r, p);
  }
 private:
  exporter::ObjectSink& s_;
  std::size_t rem_;
};

void exact_boundary_ed25519_receipts_and_determinism() {
  TestErasureCodec codec;
  exporter::Exporter engine(&codec);
  exporter::MemoryObjectSink s1, s2;
  exporter::MemoryProgressStore p1, p2;
  FixedSource src1(make_image(12)), src2(make_image(12));
  Ed25519Authority auth;

  auto r1 = engine.run({12, std::nullopt, inventory::HistoryMode::all, 1700000}, src1, s1, p1, *auth.signer);
  REQUIRE(r1 && src1.pins == 1 && r1.value().logical_objects == 6 && r1.value().signed_receipt);
  REQUIRE(auth.verifier.verify_receipt(*r1.value().signed_receipt));
  auto rb = inventory::encode_backup_receipt_v2(*r1.value().signed_receipt);
  auto rd = inventory::decode_backup_receipt_v2(rb.value());
  REQUIRE(rd && auth.verifier.verify_receipt(rd.value()));
  auto bad = rd.value(); bad.bytes_verified += 1;
  REQUIRE(!auth.verifier.verify_receipt(bad));

  auto ver = exporter::verify_repository(s1, {make_v2_state(12).cluster_uuid, make_v2_state(12).boundary, true}, auth.verifier);
  REQUIRE(ver && ver.value().roots_verified == 1 && ver.value().logical_objects == 6);

  auto r2 = engine.run({12, std::nullopt, inventory::HistoryMode::all, 1700000}, src2, s2, p2, *auth.signer);
  REQUIRE(r2 && r2.value().root_digest == r1.value().root_digest);
}

void crafted_200b_inventory_oom_bomb_stays_under_64kib() {
  inventory::Inventory inv;
  inv.state = make_v2_state(12);
  inv.entries = {{{inventory::ObjectKind::metadata_checkpoint, make_digest(1), 10, 3}, make_digest(2), 64},
                 {{inventory::ObjectKind::raft_tail, make_digest(3), 11, 12}, make_digest(4), 64},
                 {{inventory::ObjectKind::namespace_metadata, make_digest(5), 12, 0}, make_digest(6), 64}};
  std::sort(inv.entries.begin(), inv.entries.end());
  auto enc = inventory::encode_inventory(inv);
  REQUIRE(enc);
  const std::size_t plen = enc.value().size() - 3 * inventory::kEncodedEntryBytes;
  REQUIRE(plen < 200);
  inventory::Bytes crafted(200, 0x41);
  std::copy_n(enc.value().begin(), plen, crafted.begin());
  const std::uint32_t bomb = 4'000'000U;
  for (unsigned i = 0; i != 4; ++i) crafted[plen - 4 + i] = static_cast<inventory::Byte>((bomb >> (i * 8U)) & 0xffU);

  REQUIRE(!inventory::decode_inventory(crafted));
  struct rusage ru0{}, ru1{};
  REQUIRE(::getrusage(RUSAGE_SELF, &ru0) == 0);
#if !HFS_TEST_SANITIZER_ACTIVE
  g_cur_alloc_bytes = 0; g_peak_alloc_bytes = 0; g_track_allocs = true;
#endif
  for (int i = 0; i != 256; ++i) {
    auto res = inventory::decode_inventory(crafted);
    REQUIRE(!res && res.error().code == inventory::Errc::malformed);
  }
#if !HFS_TEST_SANITIZER_ACTIVE
  g_track_allocs = false;
  REQUIRE(g_peak_alloc_bytes < 64U * 1024U && g_cur_alloc_bytes == 0);
#endif
  REQUIRE(::getrusage(RUSAGE_SELF, &ru1) == 0);
#if defined(__APPLE__)
  const std::uint64_t delta = ru1.ru_maxrss > ru0.ru_maxrss ? static_cast<std::uint64_t>(ru1.ru_maxrss - ru0.ru_maxrss) : 0;
#else
  const std::uint64_t delta = ru1.ru_maxrss > ru0.ru_maxrss ? static_cast<std::uint64_t>(ru1.ru_maxrss - ru0.ru_maxrss) * 1024ULL : 0;
#endif
  REQUIRE(delta < 4ULL * 1024ULL * 1024ULL);

  inventory::Bytes fbomb(120, 0);
  std::copy_n(enc.value().begin(), 70, fbomb.begin());
  fbomb[70] = 0xff; fbomb[71] = 0xff;
  REQUIRE(!inventory::decode_inventory(fbomb));
}

void sigkill_mid_directory_object_sink_put_leaves_list_and_verify_clean() {
  const auto dir = std::filesystem::temp_directory_path() / ("hfs-sigkill-" + std::to_string(static_cast<long long>(::getpid())));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  Ed25519Authority auth;
  {
    auto sk = exporter::DirectoryObjectSink::open(dir / "repo", true);
    auto pr = exporter::FileProgressStore::open(dir / "state" / "prog");
    FixedSource src(make_image(12));
    REQUIRE(sk && pr && exporter::Exporter{}.run({12, std::nullopt}, src, *sk.value(), *pr.value(), *auth.signer));
  }
  int pfds[2]{-1, -1};
  REQUIRE(::pipe(pfds) == 0);
  const pid_t child = ::fork();
  REQUIRE(child >= 0);
  if (child == 0) {
    ::close(pfds[0]);
    auto cs = exporter::DirectoryObjectSink::open(dir / "repo", false);
    if (!cs) _exit(3);
    cs.value()->set_put_fault_hook_for_test([&](const std::filesystem::path&) {
      const char r = 'R'; (void)::write(pfds[1], &r, 1); ::close(pfds[1]);
      for (;;) ::pause();
    });
    const auto p = to_bytes("crashed-mid-put");
    (void)cs.value()->put(inventory::digest(p), p);
    _exit(0);
  }
  ::close(pfds[1]);
  char tok = 0;
  REQUIRE(::read(pfds[0], &tok, 1) == 1 && tok == 'R');
  ::close(pfds[0]);
  REQUIRE(::kill(child, SIGKILL) == 0);
  int wst = 0;
  REQUIRE(::waitpid(child, &wst, 0) == child && WIFSIGNALED(wst) && WTERMSIG(wst) == SIGKILL);

  std::size_t st_tmps = 0;
  for (const auto& e : std::filesystem::directory_iterator(dir / "repo" / ".staging")) {
    if (e.path().filename().string().starts_with(".tmp-")) ++st_tmps;
  }
  REQUIRE(st_tmps == 1);
  for (const auto& e : std::filesystem::directory_iterator(dir / "repo" / "objects")) {
    REQUIRE(!e.path().filename().string().starts_with(".tmp-"));
  }
  auto re = exporter::DirectoryObjectSink::open(dir / "repo", false);
  REQUIRE(re && re.value()->swept_orphans_on_open() == 1 && re.value()->list().value().size() == 8);
  REQUIRE(exporter::verify_repository(*re.value(), {make_v2_state(12).cluster_uuid, make_v2_state(12).boundary, true}, auth.verifier));
  re.value().reset();
  std::filesystem::remove_all(dir, ec);
}

void truncated_raft_tail_and_broken_dag_caught_by_export_and_verify() {
  Ed25519Authority auth;
  auto broken = make_image(12);
  auto short_tb = inventory::encode_raft_tail_v2(
      {broken.state.cluster_uuid, 11, 11, 3, {{11, 3, make_cmd(broken.state.cluster_uuid, 11)}}});
  REQUIRE(short_tb);
  for (auto& obj : broken.reachable_objects) {
    if (obj.logical_id.kind == inventory::ObjectKind::raft_tail) {
      obj = build_obj(broken.state.cluster_uuid, inventory::ObjectKind::raft_tail,
                      obj.logical_id.object_id, 11, 12, short_tb.value(),
                      {ports::CodecFamily::rep2, 1, 1, {}, {}}, obj.references);
    }
  }
  exporter::MemoryObjectSink se; exporter::MemoryProgressStore pe; FixedSource src(broken);
  auto er = exporter::Exporter{}.run({12, std::nullopt}, src, se, pe, *auth.signer);
  REQUIRE(!er && er.error().code == exporter::Errc::invalid_record);

  exporter::MemoryObjectSink cs;
  inventory::Inventory inv; inv.state = broken.state;
  for (const auto& obj : broken.reachable_objects) {
    auto pl = exporter::reconstruct_verified_record(obj.expectation, obj.candidates);
    REQUIRE(pl && cs.put(obj.expectation.content_root, pl.value()));
    inv.entries.push_back({obj.logical_id, obj.expectation.content_root, pl.value().size()});
  }
  std::sort(inv.entries.begin(), inv.entries.end());
  auto ib = inventory::encode_inventory(inv);
  const auto idig = inventory::digest(ib.value());
  REQUIRE(cs.put(idig, ib.value()));
  inventory::BackupRoot root{inventory::kRootVersion, inv.state, std::nullopt, idig, {std::string(auth.signer->signer_id()), {1}}};
  root.signature.bytes = auth.signer->sign(inventory::root_signing_bytes(root).value()).value();
  auto rb = inventory::encode_root(root);
  const auto rdig = inventory::digest(rb.value());
  REQUIRE(cs.put(rdig, rb.value()) && cs.publish_root(rdig, std::nullopt));
  auto vr = exporter::verify_repository(cs, {inv.state.cluster_uuid, inv.state.boundary, true}, auth.verifier);
  REQUIRE(!vr && vr.error().code == exporter::Errc::corrupt_object);

  // Tampered signature & revoked signer
  exporter::MemoryObjectSink gs; exporter::MemoryProgressStore gp; FixedSource gsrc(make_image(12));
  REQUIRE(exporter::Exporter{}.run({12, std::nullopt}, gsrc, gs, gp, *auth.signer));
  Ed25519Authority wrong(0x33);
  REQUIRE(exporter::verify_repository(gs, {make_v2_state(12).cluster_uuid, std::nullopt, true}, wrong.verifier).error().code == exporter::Errc::invalid_signature);
  auto rev = auth.verifier; rev.revoke_signer(auth.signer->signer_id());
  REQUIRE(exporter::verify_repository(gs, {make_v2_state(12).cluster_uuid, std::nullopt, true}, rev).error().code == exporter::Errc::invalid_signature);
}

void history_modes_all_pinned_and_head_prune_version_dag() {
  REQUIRE(inventory::parse_history_mode("--history=all").value() == inventory::HistoryMode::all);
  REQUIRE(inventory::parse_history_mode("--history=pinned").value() == inventory::HistoryMode::pinned);
  REQUIRE(inventory::parse_history_mode("--history=head").value() == inventory::HistoryMode::head);

  const auto cl = make_uuid(9);
  inventory::BoundState st{cl, {30, 30, 5, 2, 0, 0}, {"backup.v2", "manifest.v2"}, to_bytes("rep2=/"), to_bytes("uid:0=root")};
  struct VB { exporter::ReachableObject c, m; format::VersionRecordV2 r; inventory::Digest256 vid; };
  auto mk = [&](std::uint8_t idx, std::uint64_t seq, std::uint32_t pin) -> VB {
    const auto cb = to_bytes("ver-" + std::to_string(idx));
    const auto cid = make_digest(static_cast<std::uint8_t>(0x60 + idx)), cdig = inventory::digest(cb);
    auto co = build_obj(cl, inventory::ObjectKind::content, cid, idx, 0, cb);
    format::ManifestBlockV2 mb{{2, 0}, format::ManifestBlockKindV2::leaf, 0, make_digest(static_cast<std::uint8_t>(0x70 + idx)), 0, cb.size(), {{cid, idx, 0, cb.size(), cdig}}, {}};
    auto mo = build_obj(cl, inventory::ObjectKind::manifest_block, mb.object_id, idx, 0, format::encode_manifest_block_v2(mb).value(), {ports::CodecFamily::rep2, 1, 1, {}, {}}, {co.logical_id});
    format::VersionRecordV2 vr{};
    vr.origin_cluster_uuid = cl; vr.ino = 10; vr.inode_gen = 1; vr.data_gen = idx;
    vr.manifest_root = mb.object_id; vr.logical_bytes = cb.size(); vr.content_digest = cdig;
    vr.created_seq = seq; vr.created_ns = seq * 1000ULL; vr.mode = 0100644; vr.immutable_flags = pin;
    return {std::move(co), std::move(mo), vr, format::compute_version_id_v2(vr).value()};
  };
  auto v1 = mk(1, 10, 0), v2 = mk(2, 20, 1), v3 = mk(3, 30, 0);
  const auto vcid = make_digest(0x81), nsid = make_digest(0x82);
  auto vco = build_obj(cl, inventory::ObjectKind::version_catalog, vcid, 30, 0,
      format::encode_version_history_v2({{2, 0}, {}, {v1.r, v2.r, v3.r}}).value(),
      {ports::CodecFamily::rep2, 1, 1, {}, {}}, {v1.m.logical_id, v2.m.logical_id, v3.m.logical_id});
  auto nsb = inventory::encode_namespace_metadata_v2({cl, 30, {{10, 1, 3, v3.r.logical_bytes, 0100644, 0, 0, v3.vid, v3.r.manifest_root, "/doc.txt"}}}).value();
  auto nso = build_obj(cl, inventory::ObjectKind::namespace_metadata, nsid, 30, 0, nsb, {ports::CodecFamily::rep2, 1, 1, {}, {}}, {v3.m.logical_id});
  auto cko = build_obj(cl, inventory::ObjectKind::metadata_checkpoint, make_digest(0x83), 30, 5,
      inventory::encode_metadata_checkpoint_v2({cl, 30, 5, 30, 2, nsid, vcid, inventory::digest(nsb)}).value(),
      {ports::CodecFamily::rep2, 1, 1, {}, {}}, {nso.logical_id, vco.logical_id});
  exporter::PinnedBackup img{st, {v1.c, v1.m, v2.c, v2.m, v3.c, v3.m, vco, nso, cko}, {cko.logical_id}};
  Ed25519Authority auth;
  auto run = [&](inventory::HistoryMode m) {
    exporter::MemoryObjectSink s; exporter::MemoryProgressStore p; FixedSource src(img);
    auto r = exporter::Exporter{}.run({30, std::nullopt, m, 100}, src, s, p, *auth.signer);
    REQUIRE(r && exporter::verify_repository(s, {cl, st.boundary, true}, auth.verifier));
    return r.value().logical_objects;
  };
  REQUIRE(run(inventory::HistoryMode::all) == 9);
  REQUIRE(run(inventory::HistoryMode::pinned) == 7);
  REQUIRE(run(inventory::HistoryMode::head) == 5);
}

void hfs_c0035_port_decoupled_control_coordinator_e2e() {
  struct MockRaft final : ports::RaftLogPort {
    std::uint64_t applied{25};
    ports::Status verify_read_barrier(const ports::AuthorityScope&, std::uint64_t) const override { return ports::Status::success(); }
    ports::Status verify_quorum_proof(const ports::QuorumProof&, std::uint64_t) const override { return ports::Status::success(); }
    bool is_leader(const ports::AuthorityScope&) const noexcept override { return true; }
    ports::Result<ports::RaftProposeResult> propose(const ports::RaftProposeRequest&) override { return ports::Result<ports::RaftProposeResult>::failure(ports::PortErrc::unsupported_feature); }
    ports::Result<ports::RaftProgressSnapshot> current_progress(const ports::AuthorityScope& sc) const override { return ports::Result<ports::RaftProgressSnapshot>::success({sc, ports::RaftRole::leader, 4, applied, applied, 1, true}); }
    ports::RaftLogIndex last_applied_index(const ports::AuthorityScope&) const noexcept override { return applied; }
    ports::Result<ports::RaftLogIndex> submit_trust_command(const ports::AuthorityScope&, std::span<const ports::Byte>) override { return ports::Result<ports::RaftLogIndex>::failure(ports::PortErrc::unsupported_feature); }
    ports::Result<ports::RaftLogIndex> submit_joint_config(const ports::AuthorityScope&, std::span<const ports::Byte>) override { return ports::Result<ports::RaftLogIndex>::failure(ports::PortErrc::unsupported_feature); }
    ports::Result<format::QuorumCertV21> certify_quorum_cert(const ports::AuthorityScope&, const format::QuorumCertV21&) override { return ports::Result<format::QuorumCertV21>::failure(ports::PortErrc::unsupported_feature); }
  };
  struct MockMeta final : ports::MetadataStateMachinePort {
    std::map<ports::Digest256, format::ManifestBlockV2> blocks;
    ports::Result<ports::Digest256> get_inode_manifest(ports::InodeId) const override { return ports::Result<ports::Digest256>::failure(ports::PortErrc::not_found); }
    ports::Result<ports::ManifestBlockLookup> read_manifest_block(const ports::Digest256& b, std::uint64_t) const override {
      auto it = blocks.find(b);
      return it == blocks.end() ? ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::not_found)
                                : ports::Result<ports::ManifestBlockLookup>::success({b, 1, it->second});
    }
    ports::Result<std::vector<ports::LiveObjectRef>> list_live_extents(ports::InodeId) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); }
    ports::Result<bool> is_object_referenced(const ports::Digest256&, std::uint64_t) const override { return ports::Result<bool>::success(true); }
    ports::Result<std::vector<ports::LiveObjectRef>> diff_manifest_roots(const ports::Digest256&, const ports::Digest256&) const override { return ports::Result<std::vector<ports::LiveObjectRef>>::success({}); }
    ports::Result<ports::MetadataApplyResult> apply_committed(const ports::MetadataApplyRequest&) override { return ports::Result<ports::MetadataApplyResult>::failure(ports::PortErrc::unsupported_feature); }
    ports::Result<ports::InodeId> lookup(ports::InodeId, std::string_view) const override { return ports::Result<ports::InodeId>::failure(ports::PortErrc::not_found); }
    ports::Result<ports::InodeMetadataView> getattr(ports::InodeId) const override { return ports::Result<ports::InodeMetadataView>::failure(ports::PortErrc::not_found); }
    ports::Status record_dirty_root(const ports::DirtyRootEntry&) override { return ports::Status::success(); }
    ports::Result<bool> check_tombstone_safe(const ports::Digest256&, std::uint64_t, std::uint64_t) const override { return ports::Result<bool>::success(false); }
    ports::Status register_locator_epoch(std::uint64_t) override { return ports::Status::success(); }
  };
  struct MockStorage final : ports::StorageTargetPort {
    std::map<ports::Digest256, ports::LocatorRecord> locators;
    std::map<std::pair<ports::Digest256, std::uint8_t>, ports::Bytes> shards;
    ports::Status stage_shard(const ports::StageShardRequest&) override { return ports::Status::success(); }
    ports::Result<ports::SealedShardInfo> seal_shard(const ports::StageShardRequest&) override { return ports::Result<ports::SealedShardInfo>::failure(ports::PortErrc::unsupported_feature); }
    ports::Result<ports::ReadShardResult> read_shard(const ports::ReadShardRequest& r) const override {
      auto it = shards.find({r.key.content_id, r.key.shard_index});
      return it == shards.end() ? ports::Result<ports::ReadShardResult>::failure(ports::PortErrc::not_found)
                                : ports::Result<ports::ReadShardResult>::success({{}, it->second});
    }
    ports::Status verify_receipt(const format::DurableReceiptV2&) const override { return ports::Status::success(); }
    ports::Status publish_locator(const ports::LocatorRecord&) override { return ports::Status::success(); }
    ports::Result<ports::LocatorRecord> lookup_locator(const ports::StorageObjectKey& k) const override {
      auto it = locators.find(k.content_id);
      return it == locators.end() ? ports::Result<ports::LocatorRecord>::failure(ports::PortErrc::not_found)
                                  : ports::Result<ports::LocatorRecord>::success(it->second);
    }
    ports::Status erase(const ports::EraseProofRequest&) override { return ports::Status::success(); }
    ports::Status forget_segment(std::uint64_t) override { return ports::Status::success(); }
  };

  const auto cl = make_uuid(0x21);
  const auto rseed = make_seed(0x91);
  MockRaft raft; MockMeta meta; MockStorage storage; TestErasureCodec codec;
  auto reg = [&](std::uint8_t tag, std::string_view data) {
    const auto cid = make_digest(tag);
    const auto raw = to_bytes(data);
    const auto enc = codec.encode({ports::CodecFamily::xor_p, 2, 1, {}, {}}, raw).value();
    ports::LocatorRecord loc{{cid, 1, 0, 0}, 8, {}};
    for (std::uint8_t s = 0; s != 3; ++s) {
      format::DurableReceiptV2 r2{{2, 0}, cl, cid, 1, 0, 8, make_uuid(static_cast<std::uint8_t>(0x30 + s)),
          make_uuid(static_cast<std::uint8_t>(0x40 + s)), s, 2, 1,
          static_cast<std::uint32_t>(enc.shards[s].size()), inventory::digest(enc.shards[s]), static_cast<std::uint64_t>(10U + s), 1, {}};
      loc.sealed_shards.push_back({{r2.storage_node_uuid, r2.device_uuid}, 1, format::sign_receipt_v2(r2, rseed).value()});
      if (s != 1) storage.shards[{cid, s}] = enc.shards[s];
    }
    storage.locators[cid] = std::move(loc);
    format::ManifestBlockV2 mb{{2, 0}, format::ManifestBlockKindV2::leaf, 0, make_digest(static_cast<std::uint8_t>(tag + 0x20)), 0, raw.size(), {{cid, 1, 0, raw.size(), inventory::digest(raw)}}, {}};
    meta.blocks[mb.object_id] = mb;
    return std::make_pair(mb.object_id, raw.size());
  };
  const auto [mb1, sz1] = reg(0x11, "file-one-raid5-data");
  const auto dir = std::filesystem::temp_directory_path() / ("hfs-c0035-" + std::to_string(static_cast<long long>(::getpid())));
  std::error_code ec; std::filesystem::remove_all(dir, ec);
  Ed25519Authority auth;
  control_ext::BackupControlCoordinator coord(&codec);
  control_ext::PortBackupSnapshotDescriptor d1{{cl, {}, {}, 1}, 1000,
      {cl, {20, 20, 4, 8, 0, 0}, {"backup.v2", "manifest.v2"}, to_bytes("raid5=/"), to_bytes("uid:0=root")},
      make_digest(0xa1), make_digest(0xa2), std::nullopt, std::nullopt,
      {{2, 1, 1, sz1, 0100644, 0, 0, std::nullopt, mb1, "/a"}}, std::nullopt, std::nullopt,
      {ports::CodecFamily::xor_p, 2, 1, {}, {}}};
  control_ext::PortBackupSource s1(raft, meta, storage, codec, d1);
  REQUIRE(coord.execute_backup({dir / "repo", 20, inventory::HistoryMode::all, false, 1700000}, s1, *auth.signer, auth.verifier));

  const auto [mb2, sz2] = reg(0x12, "file-two-incremental-raid5");
  auto d2 = d1; d2.state.boundary = {25, 25, 4, 8, 0, 0}; d2.checkpoint_object_id = make_digest(0xb1); d2.namespace_object_id = make_digest(0xb2);
  d2.inodes.push_back({3, 1, 1, sz2, 0100644, 0, 0, std::nullopt, mb2, "/b"});
  control_ext::PortBackupSource s2(raft, meta, storage, codec, d2);
  auto inc = coord.execute_backup({dir / "repo", 25, inventory::HistoryMode::all, true, 1700300}, s2, *auth.signer, auth.verifier);
  REQUIRE(inc && inc.value().manifest.ordinal == 1);
  REQUIRE(coord.load_and_verify_latest_receipt(dir / "repo", auth.verifier).value().namespace_sequence == 25);
  auto ds = sink::DirectorySink::open(dir / "repo", auth.verifier, false);
  REQUIRE(ds && sink::verify_repository(*ds.value(), auth.verifier).value().roots.size() == 2);
  ds.value().reset();
  std::filesystem::remove_all(dir, ec);
}

void interruption_and_progress_resume() {
  const auto dir = std::filesystem::temp_directory_path() / ("hfs-resume-" + std::to_string(static_cast<long long>(::getpid())));
  std::error_code ec; std::filesystem::remove_all(dir, ec);
  auto sk = exporter::DirectoryObjectSink::open(dir / "repo", true);
  auto pr = exporter::FileProgressStore::open(dir / "state" / "prog");
  REQUIRE(sk && pr);
  FixedSource src(make_image(12));
  Ed25519Authority auth;
  FailingSink fail_sk(*sk.value(), 2);
  REQUIRE(exporter::Exporter{}.run({12, std::nullopt}, src, fail_sk, *pr.value(), *auth.signer).error().code == exporter::Errc::sink_io);
  pr.value().reset();
  auto pr2 = exporter::FileProgressStore::open(dir / "state" / "prog");
  auto res = exporter::Exporter{}.run({12, std::nullopt}, src, *sk.value(), *pr2.value(), *auth.signer);
  REQUIRE(res && res.value().objects_resumed >= 2);
  sk.value().reset(); pr2.value().reset();
  auto sk2 = exporter::DirectoryObjectSink::open(dir / "repo", false);
  REQUIRE(sk2 && exporter::verify_repository(*sk2.value(), {make_v2_state(12).cluster_uuid, make_v2_state(12).boundary, true}, auth.verifier));
  sk2.value().reset();
  std::filesystem::remove_all(dir, ec);
}

using Test = std::pair<const char*, void (*)()>;
}  // namespace

int main() {
  const std::vector<Test> tests{
      {"exact export & Ed25519 receipts", exact_boundary_ed25519_receipts_and_determinism},
      {"200B crafted inventory OOM guard (<64 KiB)", crafted_200b_inventory_oom_bomb_stays_under_64kib},
      {"SIGKILL mid-DirectoryObjectSink::put()", sigkill_mid_directory_object_sink_put_leaves_list_and_verify_clean},
      {"truncated Raft tail & signature tamper", truncated_raft_tail_and_broken_dag_caught_by_export_and_verify},
      {"--history=all|pinned|head DAG filtering", history_modes_all_pinned_and_head_prune_version_dag},
      {"HFS-C-0035 PLT-011 port coordinator E2E", hfs_c0035_port_decoupled_control_coordinator_e2e},
      {"interruption & progress resume", interruption_and_progress_resume},
  };
  for (const auto& [name, fn] : tests) {
    try { fn(); } catch (const std::exception& e) { std::cerr << name << ": " << e.what() << '\n'; return 1; }
  }
  std::cout << tests.size() << " backup export contract tests passed\n";
  return 0;
}
