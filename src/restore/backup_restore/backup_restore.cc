#include <harnessfs/restore/backup_restore.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <set>
#include <unistd.h>

namespace harnessfs::restore::backup_restore {
namespace {

namespace crypto = platform::crypto;
namespace wal = platform::wal;
namespace ports = platform::ports;

constexpr std::array<Byte, 4> kInvMagic{'H', 'F', 'B', 'I'};
constexpr std::array<Byte, 4> kRootMagic{'H', 'F', 'B', 'R'};
constexpr std::array<Byte, 4> kChainMagic{'H', 'F', 'C', 'H'};
constexpr std::array<Byte, 4> kCkptV2Magic{'H', 'F', 'B', 'C'};
constexpr std::array<Byte, 4> kTailV2Magic{'H', 'F', 'B', 'T'};
constexpr std::array<Byte, 4> kNsV2Magic{'H', 'F', 'B', 'N'};
constexpr std::array<Byte, 4> kRcptV2Magic{'H', 'F', 'B', 'K'};
constexpr std::array<Byte, 4> kProgMagic{'H', 'F', 'R', 'P'};
constexpr std::array<Byte, 4> kIdentMagic{'H', 'F', 'R', 'I'};
constexpr std::size_t kMaxText = 4096;
constexpr std::size_t kMaxState = 16U * 1024U * 1024U;
constexpr std::size_t kMaxStruct = 32U * 1024U * 1024U;
constexpr std::size_t kMaxEntries = 4'194'304;
constexpr std::size_t kEntryBytes = 89;
constexpr std::size_t kIdBytes = 49;

template <std::size_t N>
bool is_zero(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0; });
}

bool valid_topology(std::uint32_t n) noexcept {
  return n >= kMinimumCommunityTopology && n <= kMaximumCommunityTopology;
}

bool valid_kind(ObjectKind k) noexcept {
  const auto v = static_cast<std::uint8_t>(k);
  return v >= 1 && v <= 6;
}

bool valid_text(std::string_view s, std::size_t max_len = kMaxText) noexcept {
  return !s.empty() && s.size() <= max_len && s.find('\0') == std::string_view::npos;
}

std::span<const std::byte> as_std_bytes(std::span<const Byte> b) noexcept {
  return {reinterpret_cast<const std::byte*>(b.data()), b.size()};
}

Bytes from_std_bytes(std::span<const std::byte> b) {
  const auto* p = reinterpret_cast<const Byte*>(b.data());
  return Bytes(p, p + b.size());
}

class LeWriter {
 public:
  void u8(Byte v) { b_.push_back(v); }
  void u16(std::uint16_t v) { u8(static_cast<Byte>(v)); u8(static_cast<Byte>(v >> 8U)); }
  void u32(std::uint32_t v) { for (unsigned s = 0; s != 32; s += 8) u8(static_cast<Byte>(v >> s)); }
  void u64(std::uint64_t v) { for (unsigned s = 0; s != 64; s += 8) u8(static_cast<Byte>(v >> s)); }
  template <std::size_t N> void fixed(const std::array<Byte, N>& a) { b_.insert(b_.end(), a.begin(), a.end()); }
  void raw(std::span<const Byte> s) { b_.insert(b_.end(), s.begin(), s.end()); }
  void bytes(std::span<const Byte> s) { u32(static_cast<std::uint32_t>(s.size())); raw(s); }
  void str(std::string_view s) { bytes({reinterpret_cast<const Byte*>(s.data()), s.size()}); }
  template <std::size_t N> void opt_fixed(const std::optional<std::array<Byte, N>>& o) {
    u8(o ? 1 : 0);
    if (o) fixed(*o);
  }
  Bytes finish() && { return std::move(b_); }
 private:
  Bytes b_;
};

class LeReader {
 public:
  explicit LeReader(std::span<const Byte> b) : b_(b) {}
  bool u8(Byte& v) { if (rem() < 1) return false; v = b_[off_++]; return true; }
  bool u16(std::uint16_t& v) {
    if (rem() < 2) return false;
    v = static_cast<std::uint16_t>(b_[off_]) | static_cast<std::uint16_t>(b_[off_ + 1]) << 8U;
    off_ += 2; return true;
  }
  bool u32(std::uint32_t& v) {
    if (rem() < 4) return false;
    v = 0; for (unsigned s = 0; s != 32; s += 8) v |= static_cast<std::uint32_t>(b_[off_++]) << s;
    return true;
  }
  bool u64(std::uint64_t& v) {
    if (rem() < 8) return false;
    v = 0; for (unsigned s = 0; s != 64; s += 8) v |= static_cast<std::uint64_t>(b_[off_++]) << s;
    return true;
  }
  template <std::size_t N> bool fixed(std::array<Byte, N>& a) {
    if (rem() < N) return false;
    std::copy_n(b_.begin() + static_cast<std::ptrdiff_t>(off_), N, a.begin());
    off_ += N; return true;
  }
  bool bytes(Bytes& out, std::size_t max_len) {
    std::uint32_t n = 0;
    if (!u32(n) || n > max_len || rem() < n) return false;
    out.assign(b_.begin() + static_cast<std::ptrdiff_t>(off_), b_.begin() + static_cast<std::ptrdiff_t>(off_ + n));
    off_ += n; return true;
  }
  bool str(std::string& out, std::size_t max_len) {
    std::uint32_t n = 0;
    if (!u32(n) || n > max_len || rem() < n) return false;
    out.assign(reinterpret_cast<const char*>(b_.data() + off_), n);
    off_ += n; return true;
  }
  bool str16(std::string& out, std::size_t max_len) {
    std::uint16_t n = 0;
    if (!u16(n) || n > max_len || rem() < n) return false;
    out.assign(reinterpret_cast<const char*>(b_.data() + off_), n);
    off_ += n; return true;
  }
  template <std::size_t N> bool opt_fixed(std::optional<std::array<Byte, N>>& o) {
    Byte p = 0; if (!u8(p) || p > 1) return false;
    o.reset();
    if (p) { std::array<Byte, N> v{}; if (!fixed(v)) return false; o = v; }
    return true;
  }
  std::size_t rem() const noexcept { return b_.size() - off_; }
  std::size_t off() const noexcept { return off_; }
 private:
  std::span<const Byte> b_;
  std::size_t off_{};
};

class BeWriter {
 public:
  void u8(Byte v) { b_.push_back(v); }
  void u16(std::uint16_t v) { u8(static_cast<Byte>(v >> 8U)); u8(static_cast<Byte>(v)); }
  void u32(std::uint32_t v) { for (int s = 24; s >= 0; s -= 8) u8(static_cast<Byte>(v >> s)); }
  void u64(std::uint64_t v) { for (int s = 56; s >= 0; s -= 8) u8(static_cast<Byte>(v >> s)); }
  template <std::size_t N> void fixed(const std::array<Byte, N>& a) { b_.insert(b_.end(), a.begin(), a.end()); }
  void raw(std::span<const Byte> s) { b_.insert(b_.end(), s.begin(), s.end()); }
  Bytes finish() && { return std::move(b_); }
 private:
  Bytes b_;
};

class BeReader {
 public:
  explicit BeReader(std::span<const Byte> b) : b_(b) {}
  bool u8(Byte& v) { if (rem() < 1) return false; v = b_[off_++]; return true; }
  bool u16(std::uint16_t& v) { Byte h = 0, l = 0; if (!u8(h) || !u8(l)) return false; v = static_cast<std::uint16_t>((h << 8U) | l); return true; }
  bool u32(std::uint32_t& v) { v = 0; for (int i = 0; i != 4; ++i) { Byte c = 0; if (!u8(c)) return false; v = (v << 8U) | c; } return true; }
  bool u64(std::uint64_t& v) { v = 0; for (int i = 0; i != 8; ++i) { Byte c = 0; if (!u8(c)) return false; v = (v << 8U) | c; } return true; }
  template <std::size_t N> bool fixed(std::array<Byte, N>& a) {
    if (rem() < N) return false;
    std::copy_n(b_.begin() + static_cast<std::ptrdiff_t>(off_), N, a.begin());
    off_ += N; return true;
  }
  bool raw(std::size_t n, Bytes& out) {
    if (rem() < n) return false;
    out.assign(b_.begin() + static_cast<std::ptrdiff_t>(off_), b_.begin() + static_cast<std::ptrdiff_t>(off_ + n));
    off_ += n; return true;
  }
  std::size_t rem() const noexcept { return b_.size() - off_; }
 private:
  std::span<const Byte> b_;
  std::size_t off_{};
};

bool valid_boundary(const RecoveryBoundary& b) noexcept {
  if (b.namespace_sequence == 0 || b.checkpoint_index == 0 || b.checkpoint_term == 0 ||
      b.membership_epoch == 0 || b.checkpoint_index > b.namespace_sequence) return false;
  if (b.checkpoint_index == b.namespace_sequence) return b.raft_tail_first == 0 && b.raft_tail_last == 0;
  return b.raft_tail_first == b.checkpoint_index + 1 && b.raft_tail_last == b.namespace_sequence;
}

bool valid_state(const BoundState& s) noexcept {
  if (is_zero(s.cluster_uuid) || !valid_boundary(s.boundary) || s.format_features.empty() ||
      s.format_features.size() > 65536 || s.policy_catalog.empty() || s.identities.empty() ||
      s.policy_catalog.size() > kMaxState || s.identities.size() > kMaxState) return false;
  for (std::size_t i = 0; i != s.format_features.size(); ++i) {
    if (!valid_text(s.format_features[i]) || (i != 0 && s.format_features[i - 1] >= s.format_features[i])) return false;
  }
  return true;
}

void write_state(LeWriter& w, const BoundState& s) {
  w.fixed(s.cluster_uuid);
  w.u64(s.boundary.namespace_sequence); w.u64(s.boundary.checkpoint_index);
  w.u64(s.boundary.checkpoint_term); w.u64(s.boundary.membership_epoch);
  w.u64(s.boundary.raft_tail_first); w.u64(s.boundary.raft_tail_last);
  w.u32(static_cast<std::uint32_t>(s.format_features.size()));
  for (const auto& f : s.format_features) w.str(f);
  w.bytes(s.policy_catalog); w.bytes(s.identities);
}

bool read_state(LeReader& r, BoundState& s) {
  std::uint32_t nf = 0;
  if (!r.fixed(s.cluster_uuid) || !r.u64(s.boundary.namespace_sequence) || !r.u64(s.boundary.checkpoint_index) ||
      !r.u64(s.boundary.checkpoint_term) || !r.u64(s.boundary.membership_epoch) ||
      !r.u64(s.boundary.raft_tail_first) || !r.u64(s.boundary.raft_tail_last) ||
      !r.u32(nf) || nf > 65536 || nf > r.rem() / 5U) return false;
  s.format_features.clear(); s.format_features.reserve(nf);
  for (std::uint32_t i = 0; i != nf; ++i) {
    std::string f; if (!r.str(f, kMaxText)) return false;
    s.format_features.push_back(std::move(f));
  }
  return r.bytes(s.policy_catalog, kMaxState) && r.bytes(s.identities, kMaxState) && valid_state(s);
}

bool valid_entries(const BoundState& s, const std::vector<Entry>& entries) noexcept {
  if (entries.empty() || entries.size() > kMaxEntries) return false;
  std::size_t ck = 0, tl = 0, ns = 0;
  for (std::size_t i = 0; i != entries.size(); ++i) {
    const auto& e = entries[i];
    if (!valid_kind(e.logical_id.kind) || is_zero(e.logical_id.object_id) || e.logical_id.generation == 0 ||
        is_zero(e.content_digest) || e.byte_length == 0 || (i != 0 && !(entries[i - 1].logical_id < e.logical_id))) return false;
    if (e.logical_id.kind == ObjectKind::metadata_checkpoint) {
      ++ck;
      if (e.logical_id.generation != s.boundary.checkpoint_index || e.logical_id.extent_index != s.boundary.checkpoint_term) return false;
    } else if (e.logical_id.kind == ObjectKind::raft_tail) {
      ++tl;
      if (e.logical_id.generation != s.boundary.raft_tail_first || e.logical_id.extent_index != s.boundary.raft_tail_last) return false;
    } else if (e.logical_id.kind == ObjectKind::namespace_metadata) {
      ++ns;
    }
  }
  return ck == 1 && tl == (s.boundary.raft_tail_first != 0 ? 1U : 0U) && ns >= 1;
}

Bytes wrap_v2(const std::array<Byte, 4>& magic, std::span<const Byte> p) {
  return format::detail::encode_framed_with(magic, {2, 0}, p.size(), [&](format::Writer& w) { w.raw(p); });
}

bool state_is_v2(const BoundState& s) noexcept {
  return std::any_of(s.format_features.begin(), s.format_features.end(), [](const std::string& f) {
    return f.find(".v2") != std::string::npos || f.find("v2.") != std::string::npos || f == "v2";
  });
}

bool has_v2_magic(std::span<const Byte> b) noexcept {
  if (b.size() < 16) return false;
  const std::array<Byte, 4> m{b[0], b[1], b[2], b[3]};
  return m == kCkptV2Magic || m == kTailV2Magic || m == kNsV2Magic || m == kRcptV2Magic ||
         m == format::kManifestBlockMagic || m == format::kVersionHistoryMagic || m == format::kVersionRecordMagic;
}

bool verify_v2_dag(const BoundState& st, const std::vector<Entry>& entries, const std::map<Digest256, Bytes>& objs) {
  const bool req = state_is_v2(st);
  std::optional<MetadataCheckpointV2> ckpt;
  std::map<Digest256, NamespaceMetadataV2> ns_map;
  std::map<Digest256, format::ManifestBlockV2> mb_map;
  std::set<Digest256> ver_ids;
  std::map<std::tuple<Digest256, std::uint64_t, std::uint64_t>, std::pair<Digest256, std::uint64_t>> content_map;

  for (const auto& e : entries) {
    const auto it = objs.find(e.content_digest);
    if (it == objs.end()) return false;
    const auto& pay = it->second;
    const bool v2 = req || has_v2_magic(pay);
    if (e.logical_id.kind == ObjectKind::content) {
      content_map[{e.logical_id.object_id, e.logical_id.generation, e.logical_id.extent_index}] = {e.content_digest, e.byte_length};
      continue;
    }
    if (!v2) continue;
    if (e.logical_id.kind == ObjectKind::metadata_checkpoint) {
      auto d = decode_metadata_checkpoint_v2(pay);
      if (!d || d.value().cluster_uuid != st.cluster_uuid || d.value().checkpoint_index != st.boundary.checkpoint_index ||
          d.value().checkpoint_term != st.boundary.checkpoint_term || d.value().namespace_sequence != st.boundary.namespace_sequence ||
          d.value().membership_epoch != st.boundary.membership_epoch) return false;
      ckpt = std::move(d).value();
    } else if (e.logical_id.kind == ObjectKind::raft_tail) {
      auto d = decode_raft_tail_v2(pay);
      if (!d || d.value().cluster_uuid != st.cluster_uuid || d.value().first_index != st.boundary.raft_tail_first ||
          d.value().last_index != st.boundary.raft_tail_last || d.value().base_term < st.boundary.checkpoint_term) return false;
    } else if (e.logical_id.kind == ObjectKind::namespace_metadata) {
      auto d = decode_namespace_metadata_v2(pay);
      if (!d || d.value().cluster_uuid != st.cluster_uuid || d.value().namespace_sequence != st.boundary.namespace_sequence) return false;
      ns_map.emplace(e.logical_id.object_id, std::move(d).value());
    } else if (e.logical_id.kind == ObjectKind::manifest_block) {
      auto d = format::decode_manifest_block_v2(pay);
      if (!d || d.value().object_id != e.logical_id.object_id) return false;
      mb_map.emplace(e.logical_id.object_id, std::move(d).value());
    } else if (e.logical_id.kind == ObjectKind::version_catalog) {
      if (pay.size() >= 4 && std::array<Byte, 4>{pay[0], pay[1], pay[2], pay[3]} == format::kVersionRecordMagic) {
        auto r = format::decode_version_record_v2(pay);
        if (!r || (!is_zero(r.value().manifest_root) && mb_map.empty() && r.value().logical_bytes > 0)) {}
        if (!r) return false;
        auto vid = format::compute_version_id_v2(r.value());
        if (!vid) return false;
        ver_ids.insert(vid.value());
      } else {
        auto h = format::decode_version_history_v2(pay);
        if (!h) return false;
        for (const auto& r : h.value().records) {
          auto vid = format::compute_version_id_v2(r);
          if (!vid) return false;
          ver_ids.insert(vid.value());
        }
      }
    }
  }
  for (const auto& [id, mb] : mb_map) {
    (void)id;
    if (mb.kind == format::ManifestBlockKindV2::leaf) {
      std::size_t idx = 0;
      for (const auto& ex : mb.extents) {
        auto fit = content_map.find({ex.content_id, ex.object_generation, idx});
        if (fit == content_map.end()) fit = content_map.find({ex.content_id, ex.object_generation, ex.logical_offset});
        if (fit == content_map.end() || fit->second.first != ex.content_root || fit->second.second != ex.logical_length) return false;
        ++idx;
      }
    } else {
      for (const auto& ch : mb.children) {
        const auto cit = mb_map.find(ch.object_id);
        if (cit == mb_map.end() || cit->second.height != ch.height ||
            cit->second.logical_begin != ch.logical_begin || cit->second.logical_end != ch.logical_end) return false;
      }
    }
  }
  if (ckpt) {
    if (!ns_map.contains(ckpt->namespace_object_id)) return false;
  }
  for (const auto& [nid, ns] : ns_map) {
    (void)nid;
    for (const auto& ino : ns.inodes) {
      if (ino.manifest_root && !mb_map.empty() && !mb_map.contains(*ino.manifest_root)) return false;
      if (ino.head_version_id && !ver_ids.empty() && !ver_ids.contains(*ino.head_version_id)) return false;
    }
  }
  return true;
}

Result<std::optional<Bytes>> read_file_at(const std::filesystem::path& dir, std::string_view name, std::uint64_t max_sz = 512ULL << 20) {
  auto dfd = wal::open_directory_nofollow(dir, false);
  if (!dfd) return Result<std::optional<Bytes>>::failure(Errc::repository_io, 0, dfd.error().message);
  const int fd = ::openat(dfd.value().get(), std::string(name).c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    if (errno == ENOENT) return Result<std::optional<Bytes>>::success(std::nullopt);
    return Result<std::optional<Bytes>>::failure(Errc::repository_io, 0, std::strerror(errno));
  }
  wal::UniqueFd guard(fd);
  auto sz = wal::regular_file_size(guard.get());
  if (!sz || sz.value() > max_sz) return Result<std::optional<Bytes>>::failure(Errc::corrupt_repository);
  Bytes out(static_cast<std::size_t>(sz.value()));
  if (!out.empty()) {
    const auto st = wal::pread_all(guard.get(), {reinterpret_cast<std::byte*>(out.data()), out.size()}, 0);
    if (!st.ok()) return Result<std::optional<Bytes>>::failure(Errc::repository_io, 0, st.error().message);
  }
  if (!guard.close_checked().ok()) return Result<std::optional<Bytes>>::failure(Errc::repository_io);
  return Result<std::optional<Bytes>>::success(std::move(out));
}

Result<bool> write_file_atomic(const std::filesystem::path& dir, std::string_view name, std::span<const Byte> data) {
  auto dfd = wal::open_directory_nofollow(dir, true);
  if (!dfd) return Result<bool>::failure(Errc::repository_io, 0, dfd.error().message);
  const auto st = wal::write_atomic_file(dfd.value().get(), name, as_std_bytes(data), "hfs-rst");
  if (!st.ok()) return Result<bool>::failure(Errc::repository_io, 0, st.error().message);
  return Result<bool>::success(true);
}

Result<Digest256> hkdf_32(std::span<const Byte> salt, std::span<const Byte> ikm, std::string_view info) {
  auto sb = crypto::hkdf_sha256(salt, ikm, info, 32);
  if (!sb) return Result<Digest256>::failure(Errc::key_reuse);
  Digest256 out{};
  std::copy_n(sb.value().view().begin(), 32, out.begin());
  return Result<Digest256>::success(out);
}

ports::CodecGeometry default_geometry(std::uint32_t nodes, format::Codec& out_fmt) noexcept {
  if (nodes == 2) { out_fmt = format::Codec::rep2; return {ports::CodecFamily::rep2, 1, 1, {}, {}}; }
  out_fmt = format::Codec::xor_p;
  return {ports::CodecFamily::xor_p, static_cast<std::uint16_t>(nodes - 1U), 1, {}, {}};
}

Result<std::vector<Bytes>> encode_extent_shards(
    std::uint32_t nodes, std::span<const Byte> logical, const ports::ErasureCodecPort* ext_codec, format::Codec& fmt) {
  const auto geom = default_geometry(nodes, fmt);
  if (ext_codec) {
    auto enc = ext_codec->encode(geom, logical);
    if (!enc || enc.value().shards.size() != nodes) return Result<std::vector<Bytes>>::failure(Errc::incomplete);
    return Result<std::vector<Bytes>>::success(std::move(enc).value().shards);
  }
  if (nodes == 2) {
    Bytes b(logical.begin(), logical.end());
    return Result<std::vector<Bytes>>::success({b, b});
  }
  const std::size_t k = geom.k;
  const std::size_t shard_len = (logical.size() + k - 1U) / k;
  std::vector<Bytes> shards(nodes, Bytes(shard_len, 0));
  for (std::size_t i = 0; i != k; ++i) {
    const std::size_t off = i * shard_len;
    if (off < logical.size()) {
      const std::size_t n = std::min(shard_len, logical.size() - off);
      std::copy_n(logical.begin() + static_cast<std::ptrdiff_t>(off), n, shards[i].begin());
    }
    for (std::size_t j = 0; j != shard_len; ++j) shards[k][j] ^= shards[i][j];
  }
  return Result<std::vector<Bytes>>::success(std::move(shards));
}

Result<Bytes> decode_extent_shards(
    std::uint32_t nodes, std::size_t logical_len, const std::vector<std::optional<Bytes>>& shards,
    const ports::ErasureCodecPort* ext_codec) {
  format::Codec fmt{};
  const auto geom = default_geometry(nodes, fmt);
  if (ext_codec) {
    auto dec = ext_codec->reconstruct(geom, logical_len, shards);
    if (!dec) return Result<Bytes>::failure(Errc::corrupt_repository, 0, dec.error().message);
    return Result<Bytes>::success(std::move(dec).value());
  }
  if (shards.size() != nodes) return Result<Bytes>::failure(Errc::corrupt_repository);
  if (nodes == 2) {
    std::optional<Bytes> pick;
    for (const auto& s : shards) {
      if (!s) continue;
      if (s->size() != logical_len) return Result<Bytes>::failure(Errc::corrupt_repository);
      if (pick && *pick != *s) return Result<Bytes>::failure(Errc::corrupt_repository);
      pick = *s;
    }
    if (!pick) return Result<Bytes>::failure(Errc::incomplete);
    return Result<Bytes>::success(std::move(*pick));
  }
  const std::size_t k = geom.k;
  const std::size_t shard_len = (logical_len + k - 1U) / k;
  std::size_t missing = 0, miss_idx = 0;
  for (std::size_t i = 0; i != nodes; ++i) {
    if (!shards[i]) { ++missing; miss_idx = i; }
    else if (shards[i]->size() != shard_len) return Result<Bytes>::failure(Errc::corrupt_repository);
  }
  if (missing > 1) return Result<Bytes>::failure(Errc::incomplete);
  std::vector<Bytes> full(nodes);
  for (std::size_t i = 0; i != nodes; ++i) if (shards[i]) full[i] = *shards[i];
  if (missing == 1) {
    full[miss_idx].assign(shard_len, 0);
    for (std::size_t i = 0; i != nodes; ++i) {
      if (i == miss_idx) continue;
      for (std::size_t j = 0; j != shard_len; ++j) full[miss_idx][j] ^= full[i][j];
    }
  } else {
    for (std::size_t j = 0; j != shard_len; ++j) {
      Byte p = 0; for (std::size_t i = 0; i != k; ++i) p ^= full[i][j];
      if (p != full[k][j]) return Result<Bytes>::failure(Errc::corrupt_repository);
    }
  }
  Bytes out; out.reserve(k * shard_len);
  for (std::size_t i = 0; i != k; ++i) out.insert(out.end(), full[i].begin(), full[i].end());
  for (std::size_t i = logical_len; i < out.size(); ++i) {
    if (out[i] != 0) return Result<Bytes>::failure(Errc::corrupt_repository);
  }
  out.resize(logical_len);
  return Result<Bytes>::success(std::move(out));
}

std::string shard_stem(const Digest256& id, std::uint64_t gen, std::uint64_t ext, std::size_t s) {
  return to_hex(id) + "_g" + std::to_string(gen) + "_e" + std::to_string(ext) + "_s" + std::to_string(s);
}

}  // namespace

Digest256 digest_bytes(std::span<const Byte> bytes) noexcept {
  return crypto::blake3_256(bytes);
}

std::string to_hex(std::span<const Byte> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(bytes.size() * 2, '0');
  for (std::size_t i = 0; i != bytes.size(); ++i) {
    out[i * 2] = kHex[bytes[i] >> 4U];
    out[i * 2 + 1] = kHex[bytes[i] & 0x0fU];
  }
  return out;
}

namespace {
template <std::size_t N>
Result<std::array<Byte, N>> parse_fixed_hex(std::string_view text) {
  if (text.size() != N * 2) return Result<std::array<Byte, N>>::failure(Errc::invalid_argument);
  auto nib = [](char c) -> int {
    return (c >= '0' && c <= '9') ? (c - '0') : ((c >= 'a' && c <= 'f') ? (c - 'a' + 10) : -1);
  };
  std::array<Byte, N> out{};
  for (std::size_t i = 0; i != N; ++i) {
    const int hi = nib(text[i * 2]), lo = nib(text[i * 2 + 1]);
    if (hi < 0 || lo < 0) return Result<std::array<Byte, N>>::failure(Errc::invalid_argument, i * 2);
    out[i] = static_cast<Byte>((hi << 4) | lo);
  }
  return Result<std::array<Byte, N>>::success(out);
}
}  // namespace
Result<Digest256> parse_digest_hex(std::string_view text) { return parse_fixed_hex<32>(text); }
Result<Uuid> parse_uuid_hex(std::string_view text) { return parse_fixed_hex<16>(text); }

Result<Bytes> encode_inventory_record(const InventoryRecord& v) {
  if (v.version != 1 || !valid_state(v.state) || (v.parent_root && is_zero(*v.parent_root)) ||
      !valid_entries(v.state, v.entries)) return Result<Bytes>::failure(Errc::invalid_argument);
  LeWriter w;
  w.fixed(kInvMagic); w.u16(v.version); write_state(w, v.state); w.opt_fixed(v.parent_root);
  w.u32(static_cast<std::uint32_t>(v.entries.size()));
  for (const auto& e : v.entries) {
    w.u8(static_cast<Byte>(e.logical_id.kind)); w.fixed(e.logical_id.object_id);
    w.u64(e.logical_id.generation); w.u64(e.logical_id.extent_index);
    w.fixed(e.content_digest); w.u64(e.byte_length);
  }
  return Result<Bytes>::success(std::move(w).finish());
}

Result<InventoryRecord> decode_inventory_record(std::span<const Byte> b) {
  LeReader r(b);
  std::array<Byte, 4> m{}; InventoryRecord out; std::uint32_t n = 0;
  if (!r.fixed(m) || m != kInvMagic || !r.u16(out.version) || out.version != 1 ||
      !read_state(r, out.state) || !r.opt_fixed(out.parent_root) || !r.u32(n) ||
      n == 0 || n > kMaxEntries || n > r.rem() / kEntryBytes ||
      (out.parent_root && is_zero(*out.parent_root))) {
    return Result<InventoryRecord>::failure(Errc::corrupt_repository);
  }
  out.entries.reserve(n);
  for (std::uint32_t i = 0; i != n; ++i) {
    Entry e; Byte k = 0;
    if (!r.u8(k) || !r.fixed(e.logical_id.object_id) || !r.u64(e.logical_id.generation) ||
        !r.u64(e.logical_id.extent_index) || !r.fixed(e.content_digest) || !r.u64(e.byte_length)) {
      return Result<InventoryRecord>::failure(Errc::corrupt_repository);
    }
    e.logical_id.kind = static_cast<ObjectKind>(k);
    out.entries.push_back(e);
  }
  if (r.rem() != 0 || !valid_entries(out.state, out.entries)) {
    return Result<InventoryRecord>::failure(Errc::corrupt_repository);
  }
  return Result<InventoryRecord>::success(std::move(out));
}

Result<Bytes> root_signing_bytes(const BackupRootRecord& v) {
  if (v.version != 1 || !valid_state(v.state) || (v.parent_root && is_zero(*v.parent_root)) ||
      is_zero(v.inventory_digest) || !valid_text(v.signature.signer_id)) {
    return Result<Bytes>::failure(Errc::invalid_argument);
  }
  LeWriter w;
  w.fixed(kRootMagic); w.u16(v.version); write_state(w, v.state);
  w.opt_fixed(v.parent_root); w.fixed(v.inventory_digest); w.str(v.signature.signer_id);
  return Result<Bytes>::success(std::move(w).finish());
}

Result<Bytes> encode_root_record(const BackupRootRecord& v) {
  auto pfx = root_signing_bytes(v);
  if (!pfx || v.signature.bytes.empty() || v.signature.bytes.size() > 65536) {
    return Result<Bytes>::failure(Errc::invalid_argument);
  }
  LeWriter w; w.raw(pfx.value()); w.bytes(v.signature.bytes);
  return Result<Bytes>::success(std::move(w).finish());
}

Result<BackupRootRecord> decode_root_record(std::span<const Byte> b) {
  LeReader r(b);
  std::array<Byte, 4> m{}; BackupRootRecord out;
  if (!r.fixed(m) || m != kRootMagic || !r.u16(out.version) || out.version != 1 ||
      !read_state(r, out.state) || !r.opt_fixed(out.parent_root) ||
      !r.fixed(out.inventory_digest) || !r.str(out.signature.signer_id, kMaxText) ||
      !r.bytes(out.signature.bytes, 65536) || r.rem() != 0 || !root_signing_bytes(out) ||
      out.signature.bytes.empty()) {
    return Result<BackupRootRecord>::failure(Errc::corrupt_repository);
  }
  return Result<BackupRootRecord>::success(std::move(out));
}

namespace {
Result<Bytes> encode_chain_impl(const ChainManifestRecord& v, bool with_sig) {
  if (v.version != 1 || (v.kind != ChainManifestKind::full && v.kind != ChainManifestKind::incremental) ||
      is_zero(v.selected_root) || is_zero(v.inventory_digest) || is_zero(v.cluster_uuid) ||
      v.namespace_sequence == 0 || !valid_text(v.signature.signer_id, 255) ||
      (v.parent_manifest && is_zero(*v.parent_manifest))) {
    return Result<Bytes>::failure(Errc::invalid_argument);
  }
  if (v.kind == ChainManifestKind::full) {
    if (v.ordinal != 0 || v.parent_manifest || !v.removals.empty() || v.upserts.empty())
      return Result<Bytes>::failure(Errc::invalid_argument);
  } else if (v.ordinal == 0 || !v.parent_manifest || (v.upserts.empty() && v.removals.empty())) {
    return Result<Bytes>::failure(Errc::invalid_argument);
  }
  if (with_sig && (v.signature.bytes.empty() || v.signature.bytes.size() > 4096))
    return Result<Bytes>::failure(Errc::invalid_argument);
  BeWriter w;
  w.fixed(kChainMagic); w.u16(v.version); w.u8(static_cast<Byte>(v.kind)); w.u64(v.ordinal);
  w.u8(v.parent_manifest ? 1 : 0); if (v.parent_manifest) w.fixed(*v.parent_manifest);
  w.fixed(v.selected_root); w.fixed(v.inventory_digest); w.fixed(v.cluster_uuid); w.u64(v.namespace_sequence);
  w.u32(static_cast<std::uint32_t>(v.upserts.size()));
  for (std::size_t i = 0; i != v.upserts.size(); ++i) {
    const auto& e = v.upserts[i];
    if (!valid_kind(e.logical_id.kind) || is_zero(e.logical_id.object_id) || e.logical_id.generation == 0 ||
        is_zero(e.content_digest) || e.byte_length == 0 || (i != 0 && !(v.upserts[i - 1].logical_id < e.logical_id)))
      return Result<Bytes>::failure(Errc::invalid_argument);
    w.u8(static_cast<Byte>(e.logical_id.kind)); w.fixed(e.logical_id.object_id);
    w.u64(e.logical_id.generation); w.u64(e.logical_id.extent_index);
    w.fixed(e.content_digest); w.u64(e.byte_length);
  }
  w.u32(static_cast<std::uint32_t>(v.removals.size()));
  for (std::size_t i = 0; i != v.removals.size(); ++i) {
    const auto& id = v.removals[i];
    if (!valid_kind(id.kind) || is_zero(id.object_id) || id.generation == 0 || (i != 0 && !(v.removals[i - 1] < id)))
      return Result<Bytes>::failure(Errc::invalid_argument);
    const auto ov = std::lower_bound(v.upserts.begin(), v.upserts.end(), id,
                                     [](const Entry& e, const LogicalObjectId& k) { return e.logical_id < k; });
    if (ov != v.upserts.end() && ov->logical_id == id) return Result<Bytes>::failure(Errc::invalid_argument);
    w.u8(static_cast<Byte>(id.kind)); w.fixed(id.object_id); w.u64(id.generation); w.u64(id.extent_index);
  }
  w.u16(static_cast<std::uint16_t>(v.signature.signer_id.size()));
  w.raw({reinterpret_cast<const Byte*>(v.signature.signer_id.data()), v.signature.signer_id.size()});
  if (with_sig) { w.u16(static_cast<std::uint16_t>(v.signature.bytes.size())); w.raw(v.signature.bytes); }
  return Result<Bytes>::success(std::move(w).finish());
}
}  // namespace

Result<Bytes> chain_manifest_signing_bytes(const ChainManifestRecord& v) { return encode_chain_impl(v, false); }
Result<Bytes> encode_chain_manifest(const ChainManifestRecord& v) { return encode_chain_impl(v, true); }

Result<ChainManifestRecord> decode_chain_manifest(std::span<const Byte> b) {
  BeReader r(b);
  std::array<Byte, 4> m{}; ChainManifestRecord out;
  Byte k = 0, hp = 0; std::uint32_t nu = 0, nr = 0; std::uint16_t ss = 0, gs = 0;
  if (!r.fixed(m) || m != kChainMagic || !r.u16(out.version) || out.version != 1 ||
      !r.u8(k) || !r.u64(out.ordinal) || !r.u8(hp) || hp > 1) {
    return Result<ChainManifestRecord>::failure(Errc::corrupt_repository);
  }
  out.kind = static_cast<ChainManifestKind>(k);
  if (hp) { Digest256 p{}; if (!r.fixed(p)) return Result<ChainManifestRecord>::failure(Errc::corrupt_repository); out.parent_manifest = p; }
  if (!r.fixed(out.selected_root) || !r.fixed(out.inventory_digest) || !r.fixed(out.cluster_uuid) ||
      !r.u64(out.namespace_sequence) || !r.u32(nu) || nu > kMaxEntries || nu > r.rem() / kEntryBytes) {
    return Result<ChainManifestRecord>::failure(Errc::corrupt_repository);
  }
  out.upserts.reserve(nu);
  for (std::uint32_t i = 0; i != nu; ++i) {
    Entry e; Byte ek = 0;
    if (!r.u8(ek) || !r.fixed(e.logical_id.object_id) || !r.u64(e.logical_id.generation) ||
        !r.u64(e.logical_id.extent_index) || !r.fixed(e.content_digest) || !r.u64(e.byte_length))
      return Result<ChainManifestRecord>::failure(Errc::corrupt_repository);
    e.logical_id.kind = static_cast<ObjectKind>(ek);
    out.upserts.push_back(e);
  }
  if (!r.u32(nr) || nr > kMaxEntries || nr > r.rem() / kIdBytes || static_cast<std::size_t>(nu) + nr > kMaxEntries)
    return Result<ChainManifestRecord>::failure(Errc::corrupt_repository);
  out.removals.reserve(nr);
  for (std::uint32_t i = 0; i != nr; ++i) {
    LogicalObjectId id; Byte ik = 0;
    if (!r.u8(ik) || !r.fixed(id.object_id) || !r.u64(id.generation) || !r.u64(id.extent_index))
      return Result<ChainManifestRecord>::failure(Errc::corrupt_repository);
    id.kind = static_cast<ObjectKind>(ik);
    out.removals.push_back(id);
  }
  Bytes sb;
  if (!r.u16(ss) || !r.raw(ss, sb) || !r.u16(gs) || gs > 4096 || !r.raw(gs, out.signature.bytes) || r.rem() != 0)
    return Result<ChainManifestRecord>::failure(Errc::corrupt_repository);
  out.signature.signer_id.assign(sb.begin(), sb.end());
  auto can = encode_chain_manifest(out);
  if (!can || can.value().size() != b.size() || !std::equal(can.value().begin(), can.value().end(), b.begin()))
    return Result<ChainManifestRecord>::failure(Errc::corrupt_repository);
  return Result<ChainManifestRecord>::success(std::move(out));
}

Result<Bytes> encode_metadata_checkpoint_v2(const MetadataCheckpointV2& v) {
  if (is_zero(v.cluster_uuid) || v.checkpoint_index == 0 || v.checkpoint_term == 0 ||
      v.namespace_sequence == 0 || v.membership_epoch == 0 || v.checkpoint_index > v.namespace_sequence ||
      is_zero(v.namespace_object_id) || is_zero(v.state_root_blake3) ||
      (v.version_catalog_id && is_zero(*v.version_catalog_id))) {
    return Result<Bytes>::failure(Errc::invalid_argument);
  }
  LeWriter w;
  w.fixed(v.cluster_uuid); w.u64(v.checkpoint_index); w.u64(v.checkpoint_term);
  w.u64(v.namespace_sequence); w.u64(v.membership_epoch);
  w.fixed(v.namespace_object_id); w.opt_fixed(v.version_catalog_id); w.fixed(v.state_root_blake3);
  return Result<Bytes>::success(wrap_v2(kCkptV2Magic, std::move(w).finish()));
}

Result<MetadataCheckpointV2> decode_metadata_checkpoint_v2(std::span<const Byte> b) {
  auto fr = format::detail::decode_frame(b, kCkptV2Magic, {2, 0, 0}, 160);
  if (!fr) return Result<MetadataCheckpointV2>::failure(Errc::corrupt_repository);
  LeReader r(fr.value().payload); MetadataCheckpointV2 out;
  if (!r.fixed(out.cluster_uuid) || !r.u64(out.checkpoint_index) || !r.u64(out.checkpoint_term) ||
      !r.u64(out.namespace_sequence) || !r.u64(out.membership_epoch) || !r.fixed(out.namespace_object_id) ||
      !r.opt_fixed(out.version_catalog_id) || !r.fixed(out.state_root_blake3) || r.rem() != 0 ||
      !encode_metadata_checkpoint_v2(out)) {
    return Result<MetadataCheckpointV2>::failure(Errc::corrupt_repository);
  }
  return Result<MetadataCheckpointV2>::success(std::move(out));
}

Result<Bytes> encode_raft_tail_v2(const RaftTailV2& v) {
  if (is_zero(v.cluster_uuid) || v.first_index == 0 || v.last_index < v.first_index || v.base_term == 0 ||
      v.entries.empty() || (v.last_index - v.first_index + 1ULL) != v.entries.size())
    return Result<Bytes>::failure(Errc::invalid_argument);
  LeWriter w;
  w.fixed(v.cluster_uuid); w.u64(v.first_index); w.u64(v.last_index); w.u64(v.base_term);
  w.u32(static_cast<std::uint32_t>(v.entries.size()));
  std::uint64_t pt = v.base_term;
  for (std::size_t i = 0; i != v.entries.size(); ++i) {
    const auto& e = v.entries[i];
    if (e.index != v.first_index + i || e.term < pt || e.command.cluster_uuid != v.cluster_uuid)
      return Result<Bytes>::failure(Errc::invalid_argument);
    auto cb = format::encode_raft_command_v2(e.command, format::kWave6V22FullMask, format::kWave6V22FullMask);
    if (!cb) return Result<Bytes>::failure(Errc::invalid_argument);
    w.u64(e.index); w.u64(e.term); w.bytes(cb.value()); pt = e.term;
  }
  return Result<Bytes>::success(wrap_v2(kTailV2Magic, std::move(w).finish()));
}

Result<RaftTailV2> decode_raft_tail_v2(std::span<const Byte> b) {
  auto fr = format::detail::decode_frame(b, kTailV2Magic, {2, 0, 0}, kMaxStruct);
  if (!fr) return Result<RaftTailV2>::failure(Errc::corrupt_repository);
  LeReader r(fr.value().payload); RaftTailV2 out; std::uint32_t n = 0;
  if (!r.fixed(out.cluster_uuid) || !r.u64(out.first_index) || !r.u64(out.last_index) || !r.u64(out.base_term) ||
      !r.u32(n) || is_zero(out.cluster_uuid) || out.first_index == 0 || out.last_index < out.first_index ||
      out.base_term == 0 || n == 0 || n > r.rem() / 82U || (out.last_index - out.first_index + 1ULL) != n)
    return Result<RaftTailV2>::failure(Errc::corrupt_repository);
  out.entries.reserve(n);
  std::uint64_t pt = out.base_term;
  for (std::uint32_t i = 0; i != n; ++i) {
    RaftTailLogEntryV2 item; Bytes cf;
    if (!r.u64(item.index) || !r.u64(item.term) || !r.bytes(cf, kMaxStruct) || item.index != out.first_index + i || item.term < pt)
      return Result<RaftTailV2>::failure(Errc::corrupt_repository);
    auto cmd = format::decode_raft_command_v2(cf, format::kWave6V22FullMask, format::kWave6V22FullMask);
    if (!cmd || cmd.value().cluster_uuid != out.cluster_uuid) return Result<RaftTailV2>::failure(Errc::corrupt_repository);
    item.command = std::move(cmd).value(); pt = item.term; out.entries.push_back(std::move(item));
  }
  if (r.rem() != 0) return Result<RaftTailV2>::failure(Errc::corrupt_repository);
  return Result<RaftTailV2>::success(std::move(out));
}

Result<Bytes> encode_namespace_metadata_v2(const NamespaceMetadataV2& v) {
  if (is_zero(v.cluster_uuid) || v.namespace_sequence == 0 || v.inodes.empty())
    return Result<Bytes>::failure(Errc::invalid_argument);
  LeWriter w;
  w.fixed(v.cluster_uuid); w.u64(v.namespace_sequence); w.u32(static_cast<std::uint32_t>(v.inodes.size()));
  for (std::size_t i = 0; i != v.inodes.size(); ++i) {
    const auto& ino = v.inodes[i];
    if (ino.ino == 0 || ino.inode_gen == 0 || !valid_text(ino.canonical_path) || ino.canonical_path.front() != '/' ||
        (ino.head_version_id && is_zero(*ino.head_version_id)) || (ino.manifest_root && is_zero(*ino.manifest_root)) ||
        (ino.size_bytes > 0 && !ino.manifest_root) || (i != 0 && ino.ino <= v.inodes[i - 1].ino))
      return Result<Bytes>::failure(Errc::invalid_argument);
    w.u64(ino.ino); w.u64(ino.inode_gen); w.u64(ino.data_gen); w.u64(ino.size_bytes);
    w.u32(ino.mode); w.u32(ino.uid); w.u32(ino.gid);
    w.opt_fixed(ino.head_version_id); w.opt_fixed(ino.manifest_root);
    w.u16(static_cast<std::uint16_t>(ino.canonical_path.size()));
    w.raw({reinterpret_cast<const Byte*>(ino.canonical_path.data()), ino.canonical_path.size()});
  }
  return Result<Bytes>::success(wrap_v2(kNsV2Magic, std::move(w).finish()));
}

Result<NamespaceMetadataV2> decode_namespace_metadata_v2(std::span<const Byte> b) {
  auto fr = format::detail::decode_frame(b, kNsV2Magic, {2, 0, 0}, kMaxStruct);
  if (!fr) return Result<NamespaceMetadataV2>::failure(Errc::corrupt_repository);
  LeReader r(fr.value().payload); NamespaceMetadataV2 out; std::uint32_t n = 0;
  if (!r.fixed(out.cluster_uuid) || !r.u64(out.namespace_sequence) || !r.u32(n) ||
      is_zero(out.cluster_uuid) || out.namespace_sequence == 0 || n == 0 || n > r.rem() / 49U)
    return Result<NamespaceMetadataV2>::failure(Errc::corrupt_repository);
  out.inodes.reserve(n);
  for (std::uint32_t i = 0; i != n; ++i) {
    NamespaceInodeV2 ino;
    if (!r.u64(ino.ino) || !r.u64(ino.inode_gen) || !r.u64(ino.data_gen) || !r.u64(ino.size_bytes) ||
        !r.u32(ino.mode) || !r.u32(ino.uid) || !r.u32(ino.gid) || !r.opt_fixed(ino.head_version_id) ||
        !r.opt_fixed(ino.manifest_root) || !r.str16(ino.canonical_path, kMaxText))
      return Result<NamespaceMetadataV2>::failure(Errc::corrupt_repository);
    out.inodes.push_back(std::move(ino));
  }
  if (r.rem() != 0 || !encode_namespace_metadata_v2(out))
    return Result<NamespaceMetadataV2>::failure(Errc::corrupt_repository);
  return Result<NamespaceMetadataV2>::success(std::move(out));
}

Result<Bytes> backup_receipt_signing_bytes(const SignedBackupReceiptV2& rcpt) {
  if (is_zero(rcpt.cluster_uuid) || is_zero(rcpt.root_digest) || is_zero(rcpt.inventory_digest) ||
      (rcpt.manifest_digest && is_zero(*rcpt.manifest_digest)) || rcpt.namespace_sequence == 0 ||
      rcpt.logical_objects == 0 || rcpt.signer_key_epoch == 0 || !valid_text(rcpt.signer_id) ||
      static_cast<Byte>(rcpt.history_mode) > static_cast<Byte>(HistoryMode::head))
    return Result<Bytes>::failure(Errc::invalid_argument);
  LeWriter w;
  static constexpr std::string_view kDom{"HFS-BACKUP-RECEIPT-v2\0", 22};
  w.raw({reinterpret_cast<const Byte*>(kDom.data()), kDom.size()});
  w.fixed(rcpt.cluster_uuid); w.fixed(rcpt.root_digest); w.fixed(rcpt.inventory_digest);
  w.opt_fixed(rcpt.manifest_digest); w.u64(rcpt.namespace_sequence);
  w.u8(static_cast<Byte>(rcpt.history_mode)); w.u64(rcpt.logical_objects);
  w.u64(rcpt.bytes_verified); w.u64(rcpt.completed_unix_seconds);
  w.u64(rcpt.signer_key_epoch); w.str(rcpt.signer_id);
  return Result<Bytes>::success(std::move(w).finish());
}

Result<Bytes> encode_backup_receipt_v2(const SignedBackupReceiptV2& rcpt) {
  if (!backup_receipt_signing_bytes(rcpt) || is_zero(rcpt.ed25519_sig))
    return Result<Bytes>::failure(Errc::invalid_argument);
  LeWriter w;
  w.fixed(rcpt.cluster_uuid); w.fixed(rcpt.root_digest); w.fixed(rcpt.inventory_digest);
  w.opt_fixed(rcpt.manifest_digest); w.u64(rcpt.namespace_sequence);
  w.u8(static_cast<Byte>(rcpt.history_mode)); w.u64(rcpt.logical_objects);
  w.u64(rcpt.bytes_verified); w.u64(rcpt.completed_unix_seconds);
  w.u64(rcpt.signer_key_epoch); w.str(rcpt.signer_id); w.fixed(rcpt.ed25519_sig);
  return Result<Bytes>::success(wrap_v2(kRcptV2Magic, std::move(w).finish()));
}

Result<SignedBackupReceiptV2> decode_backup_receipt_v2(std::span<const Byte> b) {
  auto fr = format::detail::decode_frame(b, kRcptV2Magic, {2, 0, 0}, 16384);
  if (!fr) return Result<SignedBackupReceiptV2>::failure(Errc::corrupt_repository);
  LeReader r(fr.value().payload); SignedBackupReceiptV2 out; Byte h = 0;
  if (!r.fixed(out.cluster_uuid) || !r.fixed(out.root_digest) || !r.fixed(out.inventory_digest) ||
      !r.opt_fixed(out.manifest_digest) || !r.u64(out.namespace_sequence) || !r.u8(h) ||
      !r.u64(out.logical_objects) || !r.u64(out.bytes_verified) || !r.u64(out.completed_unix_seconds) ||
      !r.u64(out.signer_key_epoch) || !r.str(out.signer_id, kMaxText) || !r.fixed(out.ed25519_sig) ||
      r.rem() != 0 || h > static_cast<Byte>(HistoryMode::head) || is_zero(out.ed25519_sig))
    return Result<SignedBackupReceiptV2>::failure(Errc::corrupt_repository);
  out.history_mode = static_cast<HistoryMode>(h);
  if (!backup_receipt_signing_bytes(out)) return Result<SignedBackupReceiptV2>::failure(Errc::corrupt_repository);
  return Result<SignedBackupReceiptV2>::success(std::move(out));
}

Result<Ed25519BackupSigner> Ed25519BackupSigner::from_seed(
    std::string signer_id, std::span<const Byte, 32> seed, std::uint64_t key_epoch) {
  if (!valid_text(signer_id, 255) || key_epoch == 0)
    return Result<Ed25519BackupSigner>::failure(Errc::invalid_argument);
  auto kp = crypto::ed25519_from_seed(seed);
  if (!kp) return Result<Ed25519BackupSigner>::failure(Errc::invalid_argument);
  Ed25519BackupSigner out;
  out.signer_id_ = std::move(signer_id);
  out.key_epoch_ = key_epoch;
  out.pub_ = kp.value().public_key;
  out.seed_ = std::move(kp.value().seed);
  return Result<Ed25519BackupSigner>::success(std::move(out));
}

Result<Signature512> Ed25519BackupSigner::sign_ed25519(std::span<const Byte> msg) const noexcept {
  auto sig = crypto::ed25519_sign(seed_, msg);
  if (!sig) return Result<Signature512>::failure(Errc::invalid_argument);
  return Result<Signature512>::success(sig.value());
}

Result<SignedBackupReceiptV2> Ed25519BackupSigner::sign_receipt(SignedBackupReceiptV2 rcpt) const {
  rcpt.signer_id = signer_id_;
  rcpt.signer_key_epoch = key_epoch_;
  auto msg = backup_receipt_signing_bytes(rcpt);
  if (!msg) return Result<SignedBackupReceiptV2>::failure(msg.error().code);
  auto sig = sign_ed25519(msg.value());
  if (!sig) return Result<SignedBackupReceiptV2>::failure(sig.error().code);
  rcpt.ed25519_sig = sig.value();
  return Result<SignedBackupReceiptV2>::success(std::move(rcpt));
}

Ed25519TrustAnchor::Ed25519TrustAnchor(std::string signer_id, const Ed25519PublicKey& pk) {
  add_trusted_key(std::move(signer_id), pk);
}

void Ed25519TrustAnchor::add_trusted_key(std::string signer_id, const Ed25519PublicKey& pk) {
  keys_[std::move(signer_id)] = pk;
}

bool Ed25519TrustAnchor::verify(
    std::string_view signer_id, std::span<const Byte> canonical,
    std::span<const Byte> signature) const noexcept {
  if (signature.size() != 64) return false;
  const auto it = keys_.find(signer_id);
  if (it == keys_.end() || is_zero(it->second)) return false;
  return crypto::ed25519_verify(it->second, canonical, std::span<const Byte, 64>(signature.data(), 64));
}

struct DirectoryBackupRepository::Impl {
  std::filesystem::path root, objects, manifests, receipts, head_path;
};

DirectoryBackupRepository::DirectoryBackupRepository(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
DirectoryBackupRepository::~DirectoryBackupRepository() = default;
const std::filesystem::path& DirectoryBackupRepository::root() const noexcept { return impl_->root; }

Result<std::unique_ptr<DirectoryBackupRepository>> DirectoryBackupRepository::open(
    std::filesystem::path root, bool create_if_missing) {
  if (root.empty()) return Result<std::unique_ptr<DirectoryBackupRepository>>::failure(Errc::invalid_argument);
  auto impl = std::make_unique<Impl>();
  impl->root = std::move(root);
  impl->objects = impl->root / "objects";
  impl->manifests = impl->root / "manifests";
  impl->receipts = impl->root / "receipts";
  impl->head_path = impl->root / "head-manifest";
  std::error_code ec;
  if (create_if_missing) {
    std::filesystem::create_directories(impl->objects, ec);
    if (!ec) std::filesystem::create_directories(impl->manifests, ec);
    if (!ec) std::filesystem::create_directories(impl->receipts, ec);
  }
  if (ec || !std::filesystem::is_directory(impl->objects, ec) || !std::filesystem::is_directory(impl->manifests, ec)) {
    return Result<std::unique_ptr<DirectoryBackupRepository>>::failure(Errc::repository_io);
  }
  return Result<std::unique_ptr<DirectoryBackupRepository>>::success(
      std::unique_ptr<DirectoryBackupRepository>(new DirectoryBackupRepository(std::move(impl))));
}

namespace {
Result<std::vector<Digest256>> list_digest_dir(const std::filesystem::path& dir) {
  std::error_code ec;
  if (!std::filesystem::is_directory(dir, ec)) return Result<std::vector<Digest256>>::failure(Errc::repository_io);
  std::vector<Digest256> out;
  for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    const auto name = it->path().filename().string();
    if (name.starts_with(".tmp-")) continue;
    auto d = parse_digest_hex(name);
    if (!d || is_zero(d.value()) || !it->is_regular_file(ec))
      return Result<std::vector<Digest256>>::failure(Errc::corrupt_repository);
    out.push_back(d.value());
  }
  if (ec) return Result<std::vector<Digest256>>::failure(Errc::repository_io);
  std::sort(out.begin(), out.end());
  return Result<std::vector<Digest256>>::success(std::move(out));
}
}  // namespace

Result<RepositoryHeadStatus> DirectoryBackupRepository::status() const {
  auto objs = list_objects(); if (!objs) return Result<RepositoryHeadStatus>::failure(objs.error().code);
  auto mans = list_manifests(); if (!mans) return Result<RepositoryHeadStatus>::failure(mans.error().code);
  auto hb = read_file_at(impl_->root, "head-manifest", 128);
  if (!hb) return Result<RepositoryHeadStatus>::failure(hb.error().code);
  std::optional<Digest256> head;
  if (hb.value()) {
    std::string txt(hb.value()->begin(), hb.value()->end());
    if (!txt.empty() && txt.back() == '\n') txt.pop_back();
    auto hd = parse_digest_hex(txt);
    if (!hd || is_zero(hd.value())) return Result<RepositoryHeadStatus>::failure(Errc::corrupt_repository);
    head = hd.value();
  }
  return Result<RepositoryHeadStatus>::success({head, objs.value().size(), mans.value().size()});
}

Result<std::optional<Bytes>> DirectoryBackupRepository::get_object(const Digest256& d) const {
  if (is_zero(d)) return Result<std::optional<Bytes>>::failure(Errc::invalid_argument);
  return read_file_at(impl_->objects, to_hex(d));
}

Result<std::optional<Bytes>> DirectoryBackupRepository::get_manifest(const Digest256& d) const {
  if (is_zero(d)) return Result<std::optional<Bytes>>::failure(Errc::invalid_argument);
  return read_file_at(impl_->manifests, to_hex(d));
}

Result<std::vector<Digest256>> DirectoryBackupRepository::list_objects() const { return list_digest_dir(impl_->objects); }
Result<std::vector<Digest256>> DirectoryBackupRepository::list_manifests() const { return list_digest_dir(impl_->manifests); }

Result<std::optional<Bytes>> DirectoryBackupRepository::get_receipt(const Digest256& root_digest) const {
  if (is_zero(root_digest)) return Result<std::optional<Bytes>>::failure(Errc::invalid_argument);
  std::error_code ec;
  if (!std::filesystem::is_directory(impl_->receipts, ec)) return Result<std::optional<Bytes>>::success(std::nullopt);
  return read_file_at(impl_->receipts, to_hex(root_digest), 65536);
}

Result<bool> DirectoryBackupRepository::put_object(const Digest256& d, std::span<const Byte> b) {
  if (is_zero(d) || digest_bytes(b) != d) return Result<bool>::failure(Errc::corrupt_repository);
  return write_file_atomic(impl_->objects, to_hex(d), b);
}

Result<bool> DirectoryBackupRepository::put_receipt(const Digest256& root_digest, std::span<const Byte> b) {
  if (is_zero(root_digest)) return Result<bool>::failure(Errc::invalid_argument);
  auto dec = decode_backup_receipt_v2(b);
  if (!dec || dec.value().root_digest != root_digest) return Result<bool>::failure(Errc::corrupt_repository);
  return write_file_atomic(impl_->receipts, to_hex(root_digest), b);
}

Result<bool> DirectoryBackupRepository::commit_manifest(const Digest256& d, std::span<const Byte> b) {
  if (is_zero(d) || digest_bytes(b) != d) return Result<bool>::failure(Errc::corrupt_repository);
  auto dec = decode_chain_manifest(b);
  if (!dec) return Result<bool>::failure(Errc::corrupt_repository);
  auto w = write_file_atomic(impl_->manifests, to_hex(d), b);
  if (!w) return w;
  const std::string htxt = to_hex(d) + "\n";
  return write_file_atomic(impl_->root, "head-manifest", {reinterpret_cast<const Byte*>(htxt.data()), htxt.size()});
}

Result<RecoveryObjectives> evaluate_objectives(const RecoveryTiming& v) {
  if (v.maximum_measured_schedule_gap_seconds == 0 ||
      v.selected_backup_completed_unix_seconds > v.disaster_declared_unix_seconds ||
      v.disaster_declared_unix_seconds > v.restore_started_unix_seconds ||
      v.restore_started_unix_seconds > v.serving_unix_seconds) {
    return Result<RecoveryObjectives>::failure(Errc::invalid_argument);
  }
  RecoveryObjectives out;
  out.metadata_rpo_seconds = v.disaster_declared_unix_seconds - v.selected_backup_completed_unix_seconds;
  out.restore_rto_seconds = v.serving_unix_seconds - v.restore_started_unix_seconds;
  out.maximum_schedule_gap_seconds = v.maximum_measured_schedule_gap_seconds;
  out.rpo_target_met = out.metadata_rpo_seconds <= kMetadataRpoTargetSeconds &&
                       out.maximum_schedule_gap_seconds <= kMetadataRpoTargetSeconds;
  return Result<RecoveryObjectives>::success(out);
}

namespace {
Result<Selection> verify_candidate_chain(
    const RepositoryReader& repo, const TrustVerifier& trust, const Digest256& head_manifest,
    const Uuid& expected_cluster, bool require_receipt) {
  std::vector<std::pair<Digest256, ChainManifestRecord>> links;
  std::set<Digest256> seen;
  std::optional<Digest256> cur = head_manifest;
  while (cur) {
    if (!seen.insert(*cur).second || links.size() > 4096) return Result<Selection>::failure(Errc::corrupt_repository);
    auto mb = repo.get_manifest(*cur);
    if (!mb) return Result<Selection>::failure(mb.error().code, 0, mb.error().detail);
    if (!mb.value() || digest_bytes(*mb.value()) != *cur) return Result<Selection>::failure(Errc::corrupt_repository);
    auto m = decode_chain_manifest(*mb.value());
    if (!m) return Result<Selection>::failure(Errc::corrupt_repository);
    auto sig_msg = chain_manifest_signing_bytes(m.value());
    if (!sig_msg || !trust.verify(m.value().signature.signer_id, sig_msg.value(), m.value().signature.bytes))
      return Result<Selection>::failure(Errc::untrusted_signer);
    const Digest256 cur_digest = *cur;
    cur = m.value().parent_manifest;
    links.emplace_back(cur_digest, std::move(m).value());
  }
  std::reverse(links.begin(), links.end());
  if (links.empty() || links.front().second.kind != ChainManifestKind::full || links.front().second.ordinal != 0)
    return Result<Selection>::failure(Errc::corrupt_repository);

  std::map<LogicalObjectId, Entry> replay_entries;
  std::optional<Digest256> prev_root;
  std::uint64_t prev_seq = 0;
  std::uint64_t bytes_verified = 0;
  BoundState head_state;

  for (std::size_t i = 0; i != links.size(); ++i) {
    const auto& m = links[i].second;
    if (m.ordinal != i || m.cluster_uuid != expected_cluster || (i != 0 && m.namespace_sequence <= prev_seq))
      return Result<Selection>::failure(Errc::corrupt_repository);
    auto rb = repo.get_object(m.selected_root);
    if (!rb) return Result<Selection>::failure(rb.error().code);
    if (!rb.value() || digest_bytes(*rb.value()) != m.selected_root) return Result<Selection>::failure(Errc::corrupt_repository);
    bytes_verified += rb.value()->size();
    auto root = decode_root_record(*rb.value());
    if (!root || root.value().state.cluster_uuid != expected_cluster ||
        root.value().state.boundary.namespace_sequence != m.namespace_sequence ||
        root.value().inventory_digest != m.inventory_digest || root.value().parent_root != prev_root)
      return Result<Selection>::failure(Errc::corrupt_repository);
    auto rmsg = root_signing_bytes(root.value());
    if (!rmsg || !trust.verify(root.value().signature.signer_id, rmsg.value(), root.value().signature.bytes))
      return Result<Selection>::failure(Errc::untrusted_signer);

    auto ib = repo.get_object(m.inventory_digest);
    if (!ib) return Result<Selection>::failure(ib.error().code);
    if (!ib.value() || digest_bytes(*ib.value()) != m.inventory_digest) return Result<Selection>::failure(Errc::corrupt_repository);
    bytes_verified += ib.value()->size();
    auto inv = decode_inventory_record(*ib.value());
    if (!inv || inv.value().state != root.value().state || inv.value().parent_root != prev_root)
      return Result<Selection>::failure(Errc::corrupt_repository);

    for (const auto& rem : m.removals) {
      if (replay_entries.erase(rem) != 1) return Result<Selection>::failure(Errc::corrupt_repository);
    }
    for (const auto& up : m.upserts) {
      if (!replay_entries.emplace(up.logical_id, up).second) return Result<Selection>::failure(Errc::corrupt_repository);
    }
    std::vector<Entry> flat; flat.reserve(replay_entries.size());
    for (const auto& [k, v] : replay_entries) { (void)k; flat.push_back(v); }
    if (flat != inv.value().entries) return Result<Selection>::failure(Errc::corrupt_repository);
    prev_root = m.selected_root;
    prev_seq = m.namespace_sequence;
    if (i + 1 == links.size()) head_state = std::move(root.value().state);
  }

  std::vector<Entry> final_entries; final_entries.reserve(replay_entries.size());
  std::map<Digest256, Bytes> payloads;
  for (const auto& [k, e] : replay_entries) {
    (void)k;
    final_entries.push_back(e);
    if (!payloads.contains(e.content_digest)) {
      auto ob = repo.get_object(e.content_digest);
      if (!ob) return Result<Selection>::failure(ob.error().code);
      if (!ob.value() || ob.value()->size() != e.byte_length || digest_bytes(*ob.value()) != e.content_digest)
        return Result<Selection>::failure(Errc::corrupt_repository);
      bytes_verified += ob.value()->size();
      payloads.emplace(e.content_digest, std::move(*ob.value()));
    } else if (payloads.at(e.content_digest).size() != e.byte_length) {
      return Result<Selection>::failure(Errc::corrupt_repository);
    }
  }
  if (!verify_v2_dag(head_state, final_entries, payloads))
    return Result<Selection>::failure(Errc::corrupt_repository);

  std::optional<SignedBackupReceiptV2> verified_rcpt;
  auto rcb = repo.get_receipt(*prev_root);
  if (!rcb) return Result<Selection>::failure(rcb.error().code);
  if (rcb.value()) {
    auto rcpt = decode_backup_receipt_v2(*rcb.value());
    if (!rcpt || rcpt.value().cluster_uuid != expected_cluster || rcpt.value().root_digest != *prev_root ||
        rcpt.value().inventory_digest != links.back().second.inventory_digest ||
        rcpt.value().namespace_sequence != head_state.boundary.namespace_sequence ||
        rcpt.value().logical_objects != final_entries.size() ||
        (rcpt.value().manifest_digest && *rcpt.value().manifest_digest != head_manifest))
      return Result<Selection>::failure(Errc::corrupt_repository);
    auto sm = backup_receipt_signing_bytes(rcpt.value());
    if (!sm || !trust.verify(rcpt.value().signer_id, sm.value(), rcpt.value().ed25519_sig))
      return Result<Selection>::failure(Errc::untrusted_signer);
    verified_rcpt = std::move(rcpt).value();
  } else if (require_receipt) {
    return Result<Selection>::failure(Errc::untrusted_signer);
  }

  return Result<Selection>::success(
      {head_manifest, *prev_root, std::move(head_state), std::move(final_entries),
       std::move(verified_rcpt), links.size(), 0, bytes_verified});
}
}  // namespace

Result<Selection> select_newest_valid(
    const RepositoryReader& repository, const TrustVerifier& trust,
    const Uuid& expected_source_cluster, bool require_signed_receipt) {
  if (is_zero(expected_source_cluster)) return Result<Selection>::failure(Errc::invalid_argument);
  auto listed = repository.list_manifests();
  if (!listed) return Result<Selection>::failure(listed.error().code, 0, listed.error().detail);
  const auto& cands = listed.value();
  if (cands.empty()) return Result<Selection>::failure(Errc::no_valid_chain);
  if (!std::is_sorted(cands.begin(), cands.end()) ||
      std::adjacent_find(cands.begin(), cands.end()) != cands.end() ||
      std::any_of(cands.begin(), cands.end(), [](const Digest256& d) { return is_zero(d); }))
    return Result<Selection>::failure(Errc::corrupt_repository);

  std::optional<Selection> best;
  bool tie = false;
  std::size_t invalid = 0;
  for (const auto& c : cands) {
    auto ver = verify_candidate_chain(repository, trust, c, expected_source_cluster, require_signed_receipt);
    if (!ver) {
      if (ver.error().code == Errc::repository_io) return ver;
      ++invalid;
      continue;
    }
    if (!best || ver.value().state.boundary.namespace_sequence > best->state.boundary.namespace_sequence) {
      best = std::move(ver).value();
      tie = false;
    } else if (ver.value().state.boundary.namespace_sequence == best->state.boundary.namespace_sequence &&
               ver.value().manifest_digest != best->manifest_digest) {
      tie = true;
    }
  }
  if (!best) return Result<Selection>::failure(Errc::no_valid_chain, invalid);
  if (tie) return Result<Selection>::failure(Errc::ambiguous_chain);
  best->invalid_candidates = invalid;
  return Result<Selection>::success(std::move(*best));
}

struct DerivedIdentity {
  Digest256 restoration_id{};
  Uuid cluster_uuid{};
  std::uint64_t epoch{};
  Digest256 credential_key_id{};
  Digest256 fencing_key_id{};
  crypto::Ed25519KeyPair ca_kp;
  crypto::Ed25519KeyPair issuer_kp;
  std::vector<crypto::Ed25519KeyPair> node_receipt_kps;
  std::vector<Uuid> node_uuids;
  std::vector<Uuid> device_uuids;
  Digest256 handle_master_key{};
};

struct ReplacementCluster::Impl {
  std::vector<std::filesystem::path> node_dirs;
  const ports::ErasureCodecPort* codec{nullptr};
  Phase phase{Phase::empty};
  bool dirty_nonempty{false};
  Uuid cluster_uuid{};
  Uuid restored_source_cluster{};
  std::uint64_t configuration_epoch{};
  Digest256 credential_key_id{};
  Digest256 fencing_key_id{};
  Ed25519PublicKey ca_public_key{};
  Ed25519PublicKey issuer_public_key{};
  std::vector<Ed25519PublicKey> node_receipt_pubkeys;
  std::vector<Uuid> node_uuids;
  std::vector<Uuid> device_uuids;
  Digest256 handle_master_key{};
  platform::cluster::HandleKeyRing handle_ring;
  Digest256 selected_manifest{};
  Digest256 selected_root{};
  Digest256 restoration_id{};
  std::optional<BoundState> restored_state;
  std::vector<Entry> restored_entries;
  std::map<LogicalObjectId, std::pair<Entry, Digest256>> imported;
  std::set<Digest256> applied_ops;
  std::uint64_t committed_mutations{};

  std::filesystem::path stage_dir(std::size_t idx) const { return node_dirs[idx] / ".restore-staging"; }
  std::filesystem::path active_dir(std::size_t idx, std::string_view sub) const { return node_dirs[idx] / sub; }

  Bytes encode_progress() const {
    LeWriter w;
    w.fixed(kProgMagic); w.u8(static_cast<Byte>(phase));
    w.fixed(cluster_uuid); w.fixed(restored_source_cluster); w.u64(configuration_epoch);
    w.fixed(credential_key_id); w.fixed(fencing_key_id);
    w.fixed(ca_public_key); w.fixed(issuer_public_key); w.fixed(handle_master_key);
    w.fixed(selected_manifest); w.fixed(selected_root); w.fixed(restoration_id);
    w.u32(static_cast<std::uint32_t>(node_dirs.size()));
    for (std::size_t i = 0; i != node_dirs.size(); ++i) {
      w.fixed(node_receipt_pubkeys[i]); w.fixed(node_uuids[i]); w.fixed(device_uuids[i]);
    }
    write_state(w, *restored_state);
    w.u32(static_cast<std::uint32_t>(restored_entries.size()));
    for (const auto& e : restored_entries) {
      w.u8(static_cast<Byte>(e.logical_id.kind)); w.fixed(e.logical_id.object_id);
      w.u64(e.logical_id.generation); w.u64(e.logical_id.extent_index);
      w.fixed(e.content_digest); w.u64(e.byte_length);
    }
    w.u32(static_cast<std::uint32_t>(imported.size()));
    for (const auto& [id, pair] : imported) {
      (void)id;
      const auto& e = pair.first;
      w.u8(static_cast<Byte>(e.logical_id.kind)); w.fixed(e.logical_id.object_id);
      w.u64(e.logical_id.generation); w.u64(e.logical_id.extent_index);
      w.fixed(e.content_digest); w.u64(e.byte_length); w.fixed(pair.second);
    }
    return std::move(w).finish();
  }

  bool decode_progress(std::span<const Byte> b, const std::array<Byte, 4>& expected_magic) {
    LeReader r(b);
    std::array<Byte, 4> m{}; Byte ph = 0; std::uint32_t nn = 0, ne = 0, ni = 0;
    BoundState st;
    if (!r.fixed(m) || m != expected_magic || !r.u8(ph) || !r.fixed(cluster_uuid) ||
        !r.fixed(restored_source_cluster) || !r.u64(configuration_epoch) ||
        !r.fixed(credential_key_id) || !r.fixed(fencing_key_id) ||
        !r.fixed(ca_public_key) || !r.fixed(issuer_public_key) || !r.fixed(handle_master_key) ||
        !r.fixed(selected_manifest) || !r.fixed(selected_root) || !r.fixed(restoration_id) ||
        !r.u32(nn) || nn != node_dirs.size()) return false;
    node_receipt_pubkeys.resize(nn); node_uuids.resize(nn); device_uuids.resize(nn);
    for (std::uint32_t i = 0; i != nn; ++i) {
      if (!r.fixed(node_receipt_pubkeys[i]) || !r.fixed(node_uuids[i]) || !r.fixed(device_uuids[i])) return false;
    }
    if (!read_state(r, st) || !r.u32(ne) || ne > kMaxEntries || ne > r.rem() / kEntryBytes) return false;
    restored_state = std::move(st);
    restored_entries.clear(); restored_entries.reserve(ne);
    for (std::uint32_t i = 0; i != ne; ++i) {
      Entry e; Byte k = 0;
      if (!r.u8(k) || !r.fixed(e.logical_id.object_id) || !r.u64(e.logical_id.generation) ||
          !r.u64(e.logical_id.extent_index) || !r.fixed(e.content_digest) || !r.u64(e.byte_length)) return false;
      e.logical_id.kind = static_cast<ObjectKind>(k);
      restored_entries.push_back(e);
    }
    if (!r.u32(ni) || ni > ne || ni > r.rem() / (kEntryBytes + 32U)) return false;
    imported.clear();
    for (std::uint32_t i = 0; i != ni; ++i) {
      Entry e; Byte k = 0; Digest256 sha{};
      if (!r.u8(k) || !r.fixed(e.logical_id.object_id) || !r.u64(e.logical_id.generation) ||
          !r.u64(e.logical_id.extent_index) || !r.fixed(e.content_digest) || !r.u64(e.byte_length) || !r.fixed(sha)) return false;
      e.logical_id.kind = static_cast<ObjectKind>(k);
      imported.emplace(e.logical_id, std::make_pair(e, sha));
    }
    if (r.rem() != 0) return false;
    phase = static_cast<Phase>(ph);
    if (phase == Phase::serving) {
      (void)handle_ring.set_initial_key(cluster_uuid, configuration_epoch, handle_master_key);
    }
    return true;
  }

  Result<bool> persist_stage_progress() const {
    const auto payload = encode_progress();
    for (std::size_t i = 0; i != node_dirs.size(); ++i) {
      auto ck = wal::CheckpointStore::open(stage_dir(i) / "progress");
      if (!ck) return Result<bool>::failure(Errc::repository_io, i, ck.error().message);
      const auto st = ck.value()->store(imported.size() + 1U, configuration_epoch, as_std_bytes(payload));
      if (!st.ok()) return Result<bool>::failure(Errc::repository_io, i, st.error().message);
    }
    return Result<bool>::success(true);
  }
};

ReplacementCluster::ReplacementCluster(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
ReplacementCluster::~ReplacementCluster() = default;
ReplacementCluster::ReplacementCluster(ReplacementCluster&&) noexcept = default;
ReplacementCluster& ReplacementCluster::operator=(ReplacementCluster&&) noexcept = default;

Result<ReplacementCluster> ReplacementCluster::open_target(
    std::vector<std::filesystem::path> node_directories,
    const ports::ErasureCodecPort* codec) {
  if (!valid_topology(static_cast<std::uint32_t>(node_directories.size())))
    return Result<ReplacementCluster>::failure(Errc::unsupported_topology);
  auto impl = std::make_unique<Impl>();
  impl->codec = codec;
  std::set<std::filesystem::path> uniq;
  std::error_code ec;
  for (auto& d : node_directories) {
    if (d.empty()) return Result<ReplacementCluster>::failure(Errc::invalid_argument);
    std::filesystem::create_directories(d, ec);
    if (ec) return Result<ReplacementCluster>::failure(Errc::repository_io, 0, ec.message());
    const auto can = std::filesystem::weakly_canonical(d, ec);
    if (ec || !uniq.insert(can).second) return Result<ReplacementCluster>::failure(Errc::invalid_argument);
    impl->node_dirs.push_back(std::move(d));
  }

  if (std::filesystem::is_directory(impl->active_dir(0, "identity"), ec)) {
    auto sb = wal::DualSlotSuperblock::open(impl->active_dir(0, "identity"));
    if (sb) {
      auto ld = sb.value()->load();
      if (ld && ld.value()) {
        const auto bytes = from_std_bytes(ld.value()->payload);
        if (impl->decode_progress(bytes, kIdentMagic)) {
          return Result<ReplacementCluster>::success(ReplacementCluster(std::move(impl)));
        }
      }
    }
    impl->dirty_nonempty = true;
    return Result<ReplacementCluster>::success(ReplacementCluster(std::move(impl)));
  }

  if (std::filesystem::is_directory(impl->stage_dir(0) / "progress", ec)) {
    auto ck = wal::CheckpointStore::open(impl->stage_dir(0) / "progress");
    if (ck) {
      auto ld = ck.value()->load();
      if (ld && ld.value()) {
        const auto bytes = from_std_bytes(ld.value()->payload);
        if (impl->decode_progress(bytes, kProgMagic)) {
          return Result<ReplacementCluster>::success(ReplacementCluster(std::move(impl)));
        }
      }
    }
    impl->dirty_nonempty = true;
    return Result<ReplacementCluster>::success(ReplacementCluster(std::move(impl)));
  }

  for (const auto& d : impl->node_dirs) {
    for (std::filesystem::directory_iterator it(d, ec), end; !ec && it != end; it.increment(ec)) {
      impl->dirty_nonempty = true;
    }
  }
  return Result<ReplacementCluster>::success(ReplacementCluster(std::move(impl)));
}

const std::vector<std::filesystem::path>& ReplacementCluster::node_directories() const noexcept { return impl_->node_dirs; }

ClusterStatus ReplacementCluster::status() const {
  return {impl_->phase, static_cast<std::uint32_t>(impl_->node_dirs.size()), impl_->cluster_uuid,
          impl_->restored_source_cluster, impl_->configuration_epoch, impl_->credential_key_id,
          impl_->fencing_key_id, impl_->ca_public_key, impl_->issuer_public_key, impl_->selected_manifest,
          impl_->selected_root, impl_->restoration_id,
          impl_->restored_state ? impl_->restored_state->boundary.namespace_sequence : 0,
          impl_->imported.size(), impl_->restored_entries.size(), impl_->committed_mutations};
}

Result<Credential> ReplacementCluster::current_credential() const {
  if (impl_->phase != Phase::serving) return Result<Credential>::failure(Errc::not_serving);
  return Result<Credential>::success({impl_->cluster_uuid, impl_->configuration_epoch, impl_->credential_key_id, impl_->ca_public_key});
}

Result<MutationReceipt> ReplacementCluster::authorize_and_apply(const MutationRequest& req) {
  if (req.kind < MutationKind::namespace_update || req.kind > MutationKind::publication || is_zero(req.operation_id))
    return Result<MutationReceipt>::failure(Errc::invalid_argument);
  if (impl_->phase != Phase::serving) return Result<MutationReceipt>::failure(Errc::not_serving);
  const Credential cur{impl_->cluster_uuid, impl_->configuration_epoch, impl_->credential_key_id, impl_->ca_public_key};
  if (req.credential != cur) return Result<MutationReceipt>::failure(Errc::stale_credential);
  if (!impl_->applied_ops.insert(req.operation_id).second)
    return Result<MutationReceipt>::success({false, impl_->committed_mutations});
  if (impl_->committed_mutations == std::numeric_limits<std::uint64_t>::max()) {
    impl_->applied_ops.erase(req.operation_id);
    return Result<MutationReceipt>::failure(Errc::epoch_exhausted);
  }
  return Result<MutationReceipt>::success({true, ++impl_->committed_mutations});
}

Result<bool> ReplacementCluster::verify_peer_authority(
    const Uuid& peer_cluster_uuid, std::uint64_t peer_epoch, const Ed25519PublicKey& peer_ca_public_key) const {
  if (impl_->phase != Phase::serving) return Result<bool>::failure(Errc::not_serving);
  return (peer_cluster_uuid == impl_->cluster_uuid && peer_epoch >= impl_->configuration_epoch &&
          peer_ca_public_key == impl_->ca_public_key)
             ? Result<bool>::success(true)
             : Result<bool>::failure(Errc::stale_credential);
}

Result<platform::cluster::EncodedHandle> ReplacementCluster::mint_handle(std::uint64_t ino, std::uint64_t gen) const {
  if (impl_->phase != Phase::serving) return Result<platform::cluster::EncodedHandle>::failure(Errc::not_serving);
  auto h = impl_->handle_ring.mint(ino, gen);
  return h ? Result<platform::cluster::EncodedHandle>::success(h.value())
           : Result<platform::cluster::EncodedHandle>::failure(Errc::invalid_argument, 0, h.error().message);
}

Result<platform::cluster::FileHandleClaims> ReplacementCluster::verify_handle(
    const platform::cluster::EncodedHandle& handle) const {
  if (impl_->phase != Phase::serving) return Result<platform::cluster::FileHandleClaims>::failure(Errc::not_serving);
  auto cl = impl_->handle_ring.verify(handle);
  return cl ? Result<platform::cluster::FileHandleClaims>::success(cl.value())
            : Result<platform::cluster::FileHandleClaims>::failure(Errc::stale_credential, 0, cl.error().message);
}

const std::optional<BoundState>& ReplacementCluster::restored_state() const noexcept { return impl_->restored_state; }
const std::vector<Entry>& ReplacementCluster::restored_entries() const noexcept { return impl_->restored_entries; }

Result<Bytes> ReplacementCluster::read_restored_extent(
    const Digest256& object_id, std::uint64_t generation,
    std::uint64_t extent_index, std::optional<std::size_t> omit_node) const {
  if (impl_->phase != Phase::serving && impl_->phase != Phase::read_only)
    return Result<Bytes>::failure(Errc::not_serving);
  const std::size_t n = impl_->node_dirs.size();
  std::vector<std::optional<Bytes>> shards(n);
  std::optional<std::size_t> logical_len;
  for (std::size_t s = 0; s != n; ++s) {
    if (omit_node && *omit_node == s) continue;
    const auto dir = impl_->phase == Phase::serving ? impl_->active_dir(s, "shards") : (impl_->stage_dir(s) / "shards");
    const auto stem = shard_stem(object_id, generation, extent_index, s);
    auto sp = read_file_at(dir, stem + ".hfsp");
    auto sr = read_file_at(dir, stem + ".hfsr");
    if (!sp || !sr || !sp.value() || !sr.value()) continue;
    if (sp.value()->size() < format::kPersistentV2FrameSize)
      return Result<Bytes>::failure(Errc::corrupt_repository);
    auto hdr = format::decode_persistent_v2(std::span<const Byte>(sp.value()->data(), format::kPersistentV2FrameSize));
    auto rcpt = format::decode_receipt_v2_verified(*sr.value(), impl_->node_receipt_pubkeys[s]);
    if (!hdr || !rcpt || hdr.value().cluster_uuid != impl_->cluster_uuid ||
        hdr.value().object_id != object_id || hdr.value().data_generation != generation ||
        hdr.value().extent_index != extent_index || hdr.value().shard_index != s ||
        rcpt.value().cluster_uuid != impl_->cluster_uuid || rcpt.value().shard_index != s ||
        sp.value()->size() != format::kPersistentV2FrameSize + hdr.value().payload_length)
      return Result<Bytes>::failure(Errc::corrupt_repository);
    Bytes pay(sp.value()->begin() + static_cast<std::ptrdiff_t>(format::kPersistentV2FrameSize), sp.value()->end());
    if (digest_bytes(pay) != hdr.value().payload_blake3 || rcpt.value().payload_blake3 != hdr.value().payload_blake3)
      return Result<Bytes>::failure(Errc::corrupt_repository);
    logical_len = hdr.value().logical_length;
    shards[s] = std::move(pay);
  }
  if (!logical_len) return Result<Bytes>::failure(Errc::incomplete);
  return decode_extent_shards(static_cast<std::uint32_t>(n), *logical_len, shards, impl_->codec);
}

Result<format::ManifestBlockV2> ReplacementCluster::read_restored_manifest(const Digest256& object_id) const {
  if (impl_->phase != Phase::serving && impl_->phase != Phase::read_only)
    return Result<format::ManifestBlockV2>::failure(Errc::not_serving);
  const auto dir = impl_->phase == Phase::serving ? impl_->active_dir(0, "manifests") : (impl_->stage_dir(0) / "manifests");
  auto fb = read_file_at(dir, to_hex(object_id) + ".hfmb");
  if (!fb || !fb.value()) return Result<format::ManifestBlockV2>::failure(Errc::incomplete);
  auto dec = format::decode_manifest_block_v2(*fb.value());
  if (!dec || dec.value().object_id != object_id)
    return Result<format::ManifestBlockV2>::failure(Errc::corrupt_repository);
  return Result<format::ManifestBlockV2>::success(std::move(dec).value());
}

Result<std::vector<format::VersionRecordV2>> ReplacementCluster::read_restored_versions() const {
  if (impl_->phase != Phase::serving && impl_->phase != Phase::read_only)
    return Result<std::vector<format::VersionRecordV2>>::failure(Errc::not_serving);
  const auto dir = impl_->phase == Phase::serving ? impl_->active_dir(0, "versions") : (impl_->stage_dir(0) / "versions");
  std::error_code ec;
  std::vector<format::VersionRecordV2> out;
  if (!std::filesystem::is_directory(dir, ec)) return Result<std::vector<format::VersionRecordV2>>::success(out);
  std::vector<std::string> names;
  for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    const auto nm = it->path().filename().string();
    if (nm.starts_with("vid-") && nm.ends_with(".hfvr")) names.push_back(nm);
  }
  std::sort(names.begin(), names.end());
  for (const auto& nm : names) {
    auto fb = read_file_at(dir, nm, 4096);
    if (!fb || !fb.value()) return Result<std::vector<format::VersionRecordV2>>::failure(Errc::corrupt_repository);
    auto rec = format::decode_version_record_v2(*fb.value());
    if (!rec) return Result<std::vector<format::VersionRecordV2>>::failure(Errc::corrupt_repository);
    out.push_back(std::move(rec).value());
  }
  return Result<std::vector<format::VersionRecordV2>>::success(std::move(out));
}

namespace {
Result<DerivedIdentity> derive_replacement_identity(
    const BootstrapRequest& req, const Selection& sel, std::size_t nodes) {
  const std::uint64_t base_epoch = std::max(req.prior_epoch_floor, sel.state.boundary.membership_epoch);
  if (base_epoch == std::numeric_limits<std::uint64_t>::max())
    return Result<DerivedIdentity>::failure(Errc::epoch_exhausted);
  DerivedIdentity id;
  id.epoch = base_epoch + 1U;
  LeWriter ikm_w;
  ikm_w.fixed(req.operation_id); ikm_w.fixed(req.rotation_entropy);
  ikm_w.fixed(sel.state.cluster_uuid); ikm_w.fixed(sel.manifest_digest);
  ikm_w.fixed(sel.selected_root); ikm_w.u64(id.epoch);
  const Bytes ikm = std::move(ikm_w).finish();

  auto rid = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.restoration_id.v2");
  auto cid = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.cluster_uuid.v2");
  auto crk = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.credential_key.v2");
  auto fnk = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.fencing_key.v2");
  auto cas = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.ca_ed25519.v2");
  auto iss = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.issuer_ed25519.v2");
  auto hmk = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.handle_hmac.v2");
  if (!rid || !cid || !crk || !fnk || !cas || !iss || !hmk)
    return Result<DerivedIdentity>::failure(Errc::key_reuse);
  id.restoration_id = rid.value();
  std::copy_n(cid.value().begin(), 16, id.cluster_uuid.begin());
  if (id.cluster_uuid == sel.state.cluster_uuid) id.cluster_uuid[0] ^= 0x5aU;
  id.credential_key_id = crk.value();
  id.fencing_key_id = fnk.value();
  id.handle_master_key = hmk.value();
  auto cakp = crypto::ed25519_from_seed(cas.value());
  auto isskp = crypto::ed25519_from_seed(iss.value());
  if (!cakp || !isskp || is_zero(id.cluster_uuid) || id.credential_key_id == id.fencing_key_id ||
      cakp.value().public_key == isskp.value().public_key)
    return Result<DerivedIdentity>::failure(Errc::key_reuse);
  id.ca_kp = std::move(cakp).value();
  id.issuer_kp = std::move(isskp).value();
  id.node_receipt_kps.resize(nodes);
  id.node_uuids.resize(nodes);
  id.device_uuids.resize(nodes);
  for (std::size_t i = 0; i != nodes; ++i) {
    auto ns = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.node_rcpt.v2." + std::to_string(i));
    auto nu = hkdf_32(sel.manifest_digest, ikm, "hfs.dr.node_uuid.v2." + std::to_string(i));
    if (!ns || !nu) return Result<DerivedIdentity>::failure(Errc::key_reuse);
    auto nkp = crypto::ed25519_from_seed(ns.value());
    if (!nkp) return Result<DerivedIdentity>::failure(Errc::key_reuse);
    id.node_receipt_kps[i] = std::move(nkp).value();
    std::copy_n(nu.value().begin(), 16, id.node_uuids[i].begin());
    std::copy_n(nu.value().begin() + 16, 16, id.device_uuids[i].begin());
    if (is_zero(id.node_uuids[i])) id.node_uuids[i][0] = static_cast<Byte>(i + 1U);
    if (is_zero(id.device_uuids[i])) id.device_uuids[i][0] = static_cast<Byte>(i + 0x41U);
  }
  return Result<DerivedIdentity>::success(std::move(id));
}
}  // namespace

Result<BootstrapReport> OffClusterRestoreEngine::bootstrap(
    const RepositoryReader& repository, const TrustVerifier& trust,
    const BootstrapRequest& request, ReplacementCluster& replacement) const {
  if (is_zero(request.expected_source_cluster) || is_zero(request.operation_id) || is_zero(request.rotation_entropy))
    return Result<BootstrapReport>::failure(Errc::invalid_argument);
  if (!valid_topology(static_cast<std::uint32_t>(replacement.impl_->node_dirs.size())))
    return Result<BootstrapReport>::failure(Errc::unsupported_topology);

  auto objectives = evaluate_objectives(request.timing);
  if (!objectives) return Result<BootstrapReport>::failure(objectives.error().code);
  if (!objectives.value().rpo_target_met && !request.acknowledge_rpo_breach)
    return Result<BootstrapReport>::failure(Errc::rpo_exceeded);

  auto selection = select_newest_valid(repository, trust, request.expected_source_cluster, request.require_signed_receipt);
  if (!selection) return Result<BootstrapReport>::failure(selection.error().code, selection.error().index, selection.error().detail);

  auto derived = derive_replacement_identity(request, selection.value(), replacement.impl_->node_dirs.size());
  if (!derived) return Result<BootstrapReport>::failure(derived.error().code);
  const auto& id = derived.value();

  auto& impl = *replacement.impl_;
  if (impl.dirty_nonempty) return Result<BootstrapReport>::failure(Errc::target_not_empty);
  const bool same_id = impl.restoration_id == id.restoration_id &&
                       impl.restored_source_cluster == selection.value().state.cluster_uuid &&
                       impl.selected_manifest == selection.value().manifest_digest &&
                       impl.selected_root == selection.value().selected_root &&
                       impl.cluster_uuid == id.cluster_uuid && impl.configuration_epoch == id.epoch &&
                       impl.credential_key_id == id.credential_key_id && impl.fencing_key_id == id.fencing_key_id &&
                       impl.ca_public_key == id.ca_kp.public_key;
  if (impl.phase != Phase::empty && !same_id) {
    return Result<BootstrapReport>::failure(impl.phase == Phase::restoring ? Errc::conflict : Errc::target_not_empty);
  }
  if (impl.phase == Phase::serving) {
    return Result<BootstrapReport>::success(
        {false, !objectives.value().rpo_target_met && request.acknowledge_rpo_breach,
         std::move(selection).value(), objectives.value(),
         {impl.cluster_uuid, impl.configuration_epoch, impl.credential_key_id, impl.ca_public_key},
         impl.fencing_key_id, impl.restoration_id, impl.imported.size(),
         static_cast<std::uint32_t>(impl.node_dirs.size())});
  }

  bool changed = false;
  if (impl.phase == Phase::empty) {
    std::error_code ec;
    for (std::size_t i = 0; i != impl.node_dirs.size(); ++i) {
      for (const char* sub : {"progress", "raft_checkpoint", "raft_wal", "manifests", "versions", "namespaces", "shards"}) {
        std::filesystem::create_directories(impl.stage_dir(i) / sub, ec);
        if (ec) return Result<BootstrapReport>::failure(Errc::repository_io, i, ec.message());
      }
    }
    impl.phase = Phase::restoring;
    impl.cluster_uuid = id.cluster_uuid;
    impl.restored_source_cluster = selection.value().state.cluster_uuid;
    impl.configuration_epoch = id.epoch;
    impl.credential_key_id = id.credential_key_id;
    impl.fencing_key_id = id.fencing_key_id;
    impl.ca_public_key = id.ca_kp.public_key;
    impl.issuer_public_key = id.issuer_kp.public_key;
    impl.node_receipt_pubkeys.clear();
    for (const auto& kp : id.node_receipt_kps) impl.node_receipt_pubkeys.push_back(kp.public_key);
    impl.node_uuids = id.node_uuids;
    impl.device_uuids = id.device_uuids;
    impl.handle_master_key = id.handle_master_key;
    impl.selected_manifest = selection.value().manifest_digest;
    impl.selected_root = selection.value().selected_root;
    impl.restoration_id = id.restoration_id;
    impl.restored_state = selection.value().state;
    impl.restored_entries = selection.value().entries;
    auto ps = impl.persist_stage_progress();
    if (!ps) return Result<BootstrapReport>::failure(ps.error().code, ps.error().index, ps.error().detail);
    changed = true;
  }

  const std::size_t n = impl.node_dirs.size();
  std::size_t imported_now = 0;
  for (std::size_t idx = 0; idx != selection.value().entries.size(); ++idx) {
    const auto& entry = selection.value().entries[idx];
    if (const auto fit = impl.imported.find(entry.logical_id); fit != impl.imported.end()) {
      if (fit->second.first != entry) return Result<BootstrapReport>::failure(Errc::conflict, idx);
      continue;
    }
    auto ob = repository.get_object(entry.content_digest);
    if (!ob) return Result<BootstrapReport>::failure(ob.error().code, idx, ob.error().detail);
    if (!ob.value() || ob.value()->size() != entry.byte_length || digest_bytes(*ob.value()) != entry.content_digest)
      return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
    const Bytes& bytes = *ob.value();
    auto sha = crypto::sha256(bytes);
    if (!sha) return Result<BootstrapReport>::failure(Errc::repository_io, idx);

    if (entry.logical_id.kind == ObjectKind::metadata_checkpoint) {
      for (std::size_t s = 0; s != n; ++s) {
        auto ck = wal::CheckpointStore::open(impl.stage_dir(s) / "raft_checkpoint");
        if (!ck) return Result<BootstrapReport>::failure(Errc::repository_io, idx, ck.error().message);
        const auto st = ck.value()->store(selection.value().state.boundary.checkpoint_index, impl.configuration_epoch, as_std_bytes(bytes));
        if (!st.ok()) return Result<BootstrapReport>::failure(Errc::repository_io, idx, st.error().message);
      }
    } else if (entry.logical_id.kind == ObjectKind::raft_tail) {
      std::error_code wec;
      for (std::size_t s = 0; s != n; ++s) {
        std::filesystem::remove_all(impl.stage_dir(s) / "raft_wal", wec);
        std::filesystem::create_directories(impl.stage_dir(s) / "raft_wal", wec);
        auto wf = write_file_atomic(impl.stage_dir(s) / "raft_wal", to_hex(entry.logical_id.object_id) + ".hfbt", bytes);
        if (!wf) return Result<BootstrapReport>::failure(wf.error().code, idx);
        wal::WalOptions wopt;
        wopt.initial_base_lsn = selection.value().state.boundary.checkpoint_index;
        wopt.initial_generation = impl.configuration_epoch;
        auto wl = wal::WalLog::open(impl.stage_dir(s) / "raft_wal", wopt);
        if (!wl) return Result<BootstrapReport>::failure(Errc::repository_io, idx, wl.error().message);
        if (has_v2_magic(bytes)) {
          auto tl = decode_raft_tail_v2(bytes);
          if (!tl) return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
          for (const auto& le : tl.value().entries) {
            auto cb = format::encode_raft_command_v2(le.command, format::kWave6V22FullMask, format::kWave6V22FullMask);
            if (!cb || !wl.value()->append(static_cast<std::uint32_t>(le.command.opcode), as_std_bytes(cb.value())))
              return Result<BootstrapReport>::failure(Errc::repository_io, idx);
          }
        } else if (!wl.value()->append(1U, as_std_bytes(bytes))) {
          return Result<BootstrapReport>::failure(Errc::repository_io, idx);
        }
      }
    } else if (entry.logical_id.kind == ObjectKind::namespace_metadata) {
      for (std::size_t s = 0; s != n; ++s) {
        auto wf = write_file_atomic(impl.stage_dir(s) / "namespaces", to_hex(entry.logical_id.object_id) + ".hfbn", bytes);
        if (!wf) return Result<BootstrapReport>::failure(wf.error().code, idx);
      }
    } else if (entry.logical_id.kind == ObjectKind::manifest_block) {
      if (has_v2_magic(bytes) && !format::decode_manifest_block_v2(bytes))
        return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
      for (std::size_t s = 0; s != n; ++s) {
        auto wf = write_file_atomic(impl.stage_dir(s) / "manifests", to_hex(entry.logical_id.object_id) + ".hfmb", bytes);
        if (!wf) return Result<BootstrapReport>::failure(wf.error().code, idx);
      }
    } else if (entry.logical_id.kind == ObjectKind::version_catalog) {
      std::vector<format::VersionRecordV2> recs;
      if (bytes.size() >= 4 && std::array<Byte, 4>{bytes[0], bytes[1], bytes[2], bytes[3]} == format::kVersionRecordMagic) {
        auto r = format::decode_version_record_v2(bytes);
        if (!r) return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
        recs.push_back(std::move(r).value());
      } else if (has_v2_magic(bytes)) {
        auto h = format::decode_version_history_v2(bytes);
        if (!h) return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
        recs = std::move(h).value().records;
      }
      for (std::size_t s = 0; s != n; ++s) {
        auto wf = write_file_atomic(impl.stage_dir(s) / "versions", to_hex(entry.logical_id.object_id) + ".hfvh", bytes);
        if (!wf) return Result<BootstrapReport>::failure(wf.error().code, idx);
        for (const auto& rec : recs) {
          if (rec.origin_cluster_uuid != request.expected_source_cluster)
            return Result<BootstrapReport>::failure(Errc::source_mismatch, idx);
          auto vid = format::compute_version_id_v2(rec);
          auto eb = format::encode_version_record_v2(rec);
          if (!vid || !eb) return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
          auto vrw = write_file_atomic(impl.stage_dir(s) / "versions", "vid-" + to_hex(vid.value()) + ".hfvr", eb.value());
          if (!vrw) return Result<BootstrapReport>::failure(vrw.error().code, idx);
        }
      }
    } else if (entry.logical_id.kind == ObjectKind::content) {
      format::Codec fmt{};
      auto shards = encode_extent_shards(static_cast<std::uint32_t>(n), bytes, impl.codec, fmt);
      if (!shards) return Result<BootstrapReport>::failure(shards.error().code, idx);
      const auto geom = default_geometry(static_cast<std::uint32_t>(n), fmt);
      for (std::size_t s = 0; s != n; ++s) {
        const auto& spay = shards.value()[s];
        const auto sdig = digest_bytes(spay);
        format::PersistentHeaderV2 ph{
            format::kPersistentV2Version, impl.cluster_uuid, entry.logical_id.object_id,
            entry.logical_id.generation, entry.logical_id.extent_index, impl.configuration_epoch,
            static_cast<std::uint8_t>(geom.k), static_cast<std::uint8_t>(geom.m), static_cast<std::uint8_t>(s),
            fmt, static_cast<std::uint32_t>(bytes.size()), static_cast<std::uint32_t>(spay.size()), sdig,
            format::kBaseV11Feature | format::kAuthenticatedReceiptV2Feature};
        auto phb = format::encode_persistent_v2(ph);
        format::DurableReceiptV2 dr{
            format::kReceiptV2Version, impl.cluster_uuid, entry.logical_id.object_id,
            entry.logical_id.generation, entry.logical_id.extent_index, impl.configuration_epoch,
            impl.node_uuids[s], impl.device_uuids[s], static_cast<std::uint8_t>(s),
            static_cast<std::uint8_t>(geom.k), static_cast<std::uint8_t>(geom.m),
            static_cast<std::uint32_t>(spay.size()), sdig, idx + 1U, impl.configuration_epoch, {}};
        auto sdr = format::sign_receipt_v2(dr, id.node_receipt_kps[s].seed.view());
        if (!phb || !sdr) return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
        auto drb = format::encode_receipt_v2(sdr.value());
        if (!drb) return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
        Bytes full_sp = std::move(phb).value();
        full_sp.insert(full_sp.end(), spay.begin(), spay.end());
        const auto stem = shard_stem(entry.logical_id.object_id, entry.logical_id.generation, entry.logical_id.extent_index, s);
        if (!write_file_atomic(impl.stage_dir(s) / "shards", stem + ".hfsp", full_sp) ||
            !write_file_atomic(impl.stage_dir(s) / "shards", stem + ".hfsr", drb.value()))
          return Result<BootstrapReport>::failure(Errc::repository_io, idx);
      }
    }

    impl.imported.emplace(entry.logical_id, std::make_pair(entry, sha.value()));
    auto ps = impl.persist_stage_progress();
    if (!ps) return Result<BootstrapReport>::failure(ps.error().code, idx);
    changed = true;
    ++imported_now;
    if (request.interrupt_after_imported_objects && imported_now >= *request.interrupt_after_imported_objects)
      return Result<BootstrapReport>::failure(Errc::interrupted, idx);
  }

  // Reconcile staged disk state (BLAKE3 + SHA-256 + single-node erasure parity + HFVR origin_cluster_uuid)
  impl.phase = Phase::read_only;
  for (std::size_t idx = 0; idx != selection.value().entries.size(); ++idx) {
    const auto& entry = selection.value().entries[idx];
    const auto fit = impl.imported.find(entry.logical_id);
    if (fit == impl.imported.end()) return Result<BootstrapReport>::failure(Errc::incomplete, idx);
    const Digest256& expected_sha = fit->second.second;
    if (entry.logical_id.kind == ObjectKind::metadata_checkpoint) {
      for (std::size_t s = 0; s != n; ++s) {
        auto ck = wal::CheckpointStore::open(impl.stage_dir(s) / "raft_checkpoint");
        if (!ck) return Result<BootstrapReport>::failure(Errc::incomplete, idx);
        auto ld = ck.value()->load();
        if (!ld || !ld.value()) return Result<BootstrapReport>::failure(Errc::incomplete, idx);
        const auto pay = from_std_bytes(ld.value()->payload);
        auto sha = crypto::sha256(pay);
        if (digest_bytes(pay) != entry.content_digest || !sha || sha.value() != expected_sha)
          return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
      }
    } else if (entry.logical_id.kind == ObjectKind::content) {
      auto full = replacement.read_restored_extent(entry.logical_id.object_id, entry.logical_id.generation, entry.logical_id.extent_index);
      auto deg = replacement.read_restored_extent(entry.logical_id.object_id, entry.logical_id.generation, entry.logical_id.extent_index, std::size_t{0});
      if (!full || !deg || full.value() != deg.value())
        return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
      auto sha = crypto::sha256(full.value());
      if (digest_bytes(full.value()) != entry.content_digest || !sha || sha.value() != expected_sha)
        return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
    } else if (entry.logical_id.kind == ObjectKind::manifest_block ||
               entry.logical_id.kind == ObjectKind::namespace_metadata ||
               entry.logical_id.kind == ObjectKind::version_catalog ||
               entry.logical_id.kind == ObjectKind::raft_tail) {
      const char* sub = entry.logical_id.kind == ObjectKind::manifest_block ? "manifests"
                      : entry.logical_id.kind == ObjectKind::namespace_metadata ? "namespaces"
                      : entry.logical_id.kind == ObjectKind::version_catalog ? "versions" : "raft_wal";
      const char* ext = entry.logical_id.kind == ObjectKind::manifest_block ? ".hfmb"
                      : entry.logical_id.kind == ObjectKind::namespace_metadata ? ".hfbn"
                      : entry.logical_id.kind == ObjectKind::version_catalog ? ".hfvh" : ".hfbt";
      for (std::size_t s = 0; s != n; ++s) {
        auto fb = read_file_at(impl.stage_dir(s) / sub, to_hex(entry.logical_id.object_id) + ext);
        if (!fb || !fb.value()) return Result<BootstrapReport>::failure(Errc::incomplete, idx);
        auto sha = crypto::sha256(*fb.value());
        if (digest_bytes(*fb.value()) != entry.content_digest || !sha || sha.value() != expected_sha)
          return Result<BootstrapReport>::failure(Errc::corrupt_repository, idx);
      }
    }
  }
  auto vers = replacement.read_restored_versions();
  if (!vers) return Result<BootstrapReport>::failure(vers.error().code);
  for (const auto& vr : vers.value()) {
    if (vr.origin_cluster_uuid != request.expected_source_cluster)
      return Result<BootstrapReport>::failure(Errc::source_mismatch);
  }

  // Atomic cutover from .restore-staging -> active serving directories + DualSlotSuperblock identity
  impl.phase = Phase::serving;
  Bytes ident_bytes = impl.encode_progress();
  std::copy_n(kIdentMagic.begin(), 4, ident_bytes.begin());
  std::error_code ec;
  for (std::size_t s = 0; s != n; ++s) {
    for (const char* sub : {"raft_checkpoint", "raft_wal", "manifests", "versions", "namespaces", "shards"}) {
      const auto src = impl.stage_dir(s) / sub;
      const auto dst = impl.active_dir(s, sub);
      if (::rename(src.c_str(), dst.c_str()) != 0)
        return Result<BootstrapReport>::failure(Errc::repository_io, s, std::strerror(errno));
    }
    auto sb = wal::DualSlotSuperblock::open(impl.active_dir(s, "identity"));
    if (!sb || !sb.value()->commit(1U, as_std_bytes(ident_bytes)))
      return Result<BootstrapReport>::failure(Errc::repository_io, s);
    std::filesystem::remove_all(impl.stage_dir(s), ec);
    auto dfd = wal::open_directory_nofollow(impl.node_dirs[s], false);
    if (!dfd || !wal::sync_dir(dfd.value().get()).ok())
      return Result<BootstrapReport>::failure(Errc::repository_io, s);
  }
  if (!impl.handle_ring.set_initial_key(impl.cluster_uuid, impl.configuration_epoch, impl.handle_master_key).ok())
    return Result<BootstrapReport>::failure(Errc::key_reuse);

  return Result<BootstrapReport>::success(
      {changed, !objectives.value().rpo_target_met && request.acknowledge_rpo_breach,
       std::move(selection).value(), objectives.value(),
       {impl.cluster_uuid, impl.configuration_epoch, impl.credential_key_id, impl.ca_public_key},
       impl.fencing_key_id, impl.restoration_id, impl.imported.size(),
       static_cast<std::uint32_t>(n)});
}

}  // namespace harnessfs::restore::backup_restore
