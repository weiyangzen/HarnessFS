#include <harnessfs/manifest/manifest_v2.hpp>

#include <harnessfs/platform/crypto/crc32c.hpp>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <list>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace harnessfs::manifest {
namespace {

namespace ports = platform::ports;
namespace fmt = format;

constexpr std::array<Byte, 4> kCatalogMagic{'H', 'F', 'M', 'C'};
constexpr std::uint16_t kCatalogVersion = 2;

template <std::size_t N>
bool all_zero(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0; });
}

struct DigestHash {
  std::size_t operator()(const Digest256& d) const noexcept {
    std::size_t h = 0;
    std::memcpy(&h, d.data(), sizeof(h));
    return h;
  }
};

struct ReceiptKeyV2 {
  Digest256 object_id{};
  std::uint64_t data_generation{};
  std::uint64_t extent_index{};
  Digest256 targets_hash{};
  friend bool operator==(const ReceiptKeyV2&, const ReceiptKeyV2&) = default;
};

struct ReceiptKeyV2Hash {
  std::size_t operator()(const ReceiptKeyV2& k) const noexcept {
    std::size_t h = DigestHash{}(k.object_id) ^ DigestHash{}(k.targets_hash);
    h ^= static_cast<std::size_t>(k.data_generation * 0x9e3779b97f4a7c15ULL);
    return h ^ static_cast<std::size_t>(k.extent_index * 0xbf58476d1ce4e5b9ULL);
  }
};

Digest256 hash_targets(std::span<const ReplicaTarget> targets) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update_le32(static_cast<std::uint32_t>(targets.size()));
  for (const auto& t : targets) { h.update(t.storage_node_uuid); h.update(t.device_uuid); }
  return h.finalize();
}

struct ObjectGenKey {
  Digest256 object_id{};
  std::uint64_t generation{};
  friend bool operator==(const ObjectGenKey&, const ObjectGenKey&) = default;
};

struct ObjectGenKeyHash {
  std::size_t operator()(const ObjectGenKey& k) const noexcept {
    return DigestHash{}(k.object_id) ^
           static_cast<std::size_t>(k.generation * 0x9e3779b97f4a7c15ULL);
  }
};

std::string hex_id(const Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (Byte b : d) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

bool write_atomic_file(const std::filesystem::path& path, std::span<const Byte> data) {
  const auto tmp = path.string() + ".tmp";
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return false;
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n <= 0) { ::close(fd); std::error_code ec; std::filesystem::remove(tmp, ec); return false; }
    off += static_cast<std::size_t>(n);
  }
  const bool synced = ::fsync(fd) == 0;
  ::close(fd);
  if (!synced || ::rename(tmp.c_str(), path.c_str()) != 0) {
    std::error_code ec; std::filesystem::remove(tmp, ec); return false;
  }
  return true;
}

std::optional<Bytes> read_file_bytes(const std::filesystem::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) return std::nullopt;
  Bytes out; std::array<Byte, 8192> buf{};
  for (;;) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) { ::close(fd); return std::nullopt; }
    if (n == 0) break;
    out.insert(out.end(), buf.begin(), buf.begin() + n);
  }
  ::close(fd);
  return out;
}

class LeWriter {
 public:
  void u8(Byte v) { out_.push_back(v); }
  void u16(std::uint16_t v) { u_le(v, 2); }
  void u32(std::uint32_t v) { u_le(v, 4); }
  void u64(std::uint64_t v) { u_le(v, 8); }
  void raw(std::span<const Byte> s) { out_.insert(out_.end(), s.begin(), s.end()); }
  void bytes(std::span<const Byte> s) { u32(static_cast<std::uint32_t>(s.size())); raw(s); }
  [[nodiscard]] Bytes finish() && { return std::move(out_); }
 private:
  void u_le(std::uint64_t v, int n) { for (int i = 0; i < n; ++i) out_.push_back(static_cast<Byte>((v >> (i * 8)) & 0xffU)); }
  Bytes out_;
};

class LeReader {
 public:
  explicit LeReader(std::span<const Byte> s) : s_(s) {}
  bool u8(Byte& v) { if (rem() < 1) return false; v = s_[off_++]; return true; }
  bool u16(std::uint16_t& v) { return u_le(v, 2); }
  bool u32(std::uint32_t& v) { return u_le(v, 4); }
  bool u64(std::uint64_t& v) { return u_le(v, 8); }
  template <std::size_t N>
  bool fixed(std::array<Byte, N>& a) {
    if (rem() < N) return false;
    std::copy_n(s_.begin() + static_cast<std::ptrdiff_t>(off_), N, a.begin());
    off_ += N; return true;
  }
  bool bytes(Bytes& b) {
    std::uint32_t len{};
    if (!u32(len) || rem() < len) return false;
    b.assign(s_.begin() + static_cast<std::ptrdiff_t>(off_), s_.begin() + static_cast<std::ptrdiff_t>(off_ + len));
    off_ += len; return true;
  }
  [[nodiscard]] std::size_t rem() const noexcept { return s_.size() - off_; }
 private:
  template <class T> bool u_le(T& v, int n) {
    if (rem() < static_cast<std::size_t>(n)) return false;
    v = 0; for (int i = 0; i < n; ++i) v |= static_cast<T>(s_[off_++]) << (i * 8);
    return true;
  }
  std::span<const Byte> s_;
  std::size_t off_{};
};

ManifestErrc map_format_err(fmt::FormatErrc err) noexcept {
  switch (err) {
    case fmt::FormatErrc::none: return ManifestErrc::none;
    case fmt::FormatErrc::size_limit: return ManifestErrc::resource_limit;
    case fmt::FormatErrc::checksum_mismatch: return ManifestErrc::checksum_mismatch;
    case fmt::FormatErrc::noncanonical: return ManifestErrc::noncanonical;
    default: return ManifestErrc::malformed_block;
  }
}

}  // namespace

Digest256 compute_hfmb_v2_object_id(const fmt::ManifestBlockV2& block) noexcept {
  platform::crypto::Blake3Hasher hasher;
  hasher.update(fmt::kHfmbV2Domain);
  const Byte kind = static_cast<Byte>(block.kind);
  hasher.update(std::span<const Byte>(&kind, 1));
  hasher.update(std::span<const Byte>(&block.height, 1));
  hasher.update_le64(block.logical_begin); hasher.update_le64(block.logical_end);
  if (block.kind == fmt::ManifestBlockKindV2::leaf) {
    hasher.update_le32(static_cast<std::uint32_t>(block.extents.size()));
    for (const auto& e : block.extents) {
      hasher.update(e.content_id); hasher.update_le64(e.object_generation);
      hasher.update_le64(e.logical_offset); hasher.update_le64(e.logical_length);
      hasher.update(e.content_root);
    }
  } else {
    hasher.update_le32(static_cast<std::uint32_t>(block.children.size()));
    for (const auto& c : block.children) {
      hasher.update(c.object_id); hasher.update(std::span<const Byte>(&c.height, 1));
      hasher.update_le64(c.logical_begin); hasher.update_le64(c.logical_end);
    }
  }
  return hasher.finalize();
}

Digest256 compute_version_id_v2(ports::InodeId inode, std::uint64_t data_generation,
                                  const Digest256& manifest_root) noexcept {
  platform::crypto::Blake3Hasher hasher;
  static constexpr std::string_view kDomain{"HFMB-VER-v2\0", 12};
  hasher.update(kDomain); hasher.update_le64(inode);
  hasher.update_le64(data_generation); hasher.update(manifest_root);
  return hasher.finalize();
}

Result<fmt::ManifestBlockV2> make_hfmb_v2_leaf(
    std::uint64_t logical_begin, std::uint64_t logical_end, std::vector<fmt::ManifestExtentV2> extents) {
  fmt::ManifestBlockV2 block{fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::leaf, 0, {},
                             logical_begin, logical_end, std::move(extents), {}};
  block.object_id = compute_hfmb_v2_object_id(block);
  const auto enc = fmt::encode_manifest_block_v2(block);
  if (!enc) return Result<fmt::ManifestBlockV2>::failure(map_format_err(enc.error().code), {}, enc.error().offset, enc.error().context);
  return Result<fmt::ManifestBlockV2>::success(std::move(block));
}

Result<fmt::ManifestBlockV2> make_hfmb_v2_branch(
    std::uint8_t height, std::uint64_t logical_begin, std::uint64_t logical_end,
    std::vector<fmt::ManifestChildRefV2> children) {
  fmt::ManifestBlockV2 block{fmt::kManifestBlockV2Version, fmt::ManifestBlockKindV2::branch, height, {},
                             logical_begin, logical_end, {}, std::move(children)};
  block.object_id = compute_hfmb_v2_object_id(block);
  const auto enc = fmt::encode_manifest_block_v2(block);
  if (!enc) return Result<fmt::ManifestBlockV2>::failure(map_format_err(enc.error().code), {}, enc.error().offset, enc.error().context);
  return Result<fmt::ManifestBlockV2>::success(std::move(block));
}

bool BlockProtectionV2::fully_protected() const noexcept {
  return !receipts.empty() && std::all_of(receipts.begin(), receipts.end(), [](const auto& r) { return r.has_value(); });
}

std::vector<std::uint8_t> BlockProtectionV2::missing_replicas() const {
  std::vector<std::uint8_t> missing;
  for (std::size_t i = 0; i != receipts.size(); ++i) if (!receipts[i]) missing.push_back(static_cast<std::uint8_t>(i));
  return missing;
}

struct ManifestStoreV2::Impl {
  struct ProtEntry {
    BlockProtectionV2 protection;
    bool staged_only{true};
    std::uint64_t staged_refcount{0};
    std::uint64_t lease_expires_at_ns{0};
  };
  struct StoredBlockMeta {
    std::uint32_t payload_length{0};
    Digest256 payload_blake3{};
    std::uint64_t total_staged_refcount{0};
    ReceiptKeyV2 latest_key{};
    std::vector<ReceiptKeyV2> keys;
    Bytes inline_bytes;
  };
  struct CacheNode {
    Digest256 object_id;
    std::uint64_t generation;
    fmt::ManifestBlockV2 block;
  };

  Impl(ManifestStoreV2Config cfg, Protection pol)
      : config(std::move(cfg)), policy(pol) {}

  ManifestStoreV2Config config;
  Protection policy;
  mutable std::shared_mutex mutex;
  std::unordered_map<Digest256, StoredBlockMeta, DigestHash> blocks;
  std::unordered_map<ReceiptKeyV2, ProtEntry, ReceiptKeyV2Hash> protections;
  std::unordered_map<Digest256, std::uint64_t, DigestHash> block_refcounts;
  std::unordered_map<ObjectGenKey, std::uint64_t, ObjectGenKeyHash> object_refcounts;
  std::map<ports::InodeId, InodeVersionEntry> inodes;
  std::map<ports::InodeId, std::vector<InodeVersionEntry>> history;
  std::uint64_t namespace_sequence{0};

  mutable std::mutex cache_mutex;
  mutable std::list<CacheNode> cache_lru;
  mutable std::unordered_map<Digest256, std::list<CacheNode>::iterator, DigestHash> cache_map;
  mutable ManifestCacheStats stats;

  [[nodiscard]] std::size_t width() const noexcept { return static_cast<std::size_t>(policy); }
  [[nodiscard]] bool disk_backed() const noexcept { return !config.storage_dir.empty(); }
  [[nodiscard]] std::filesystem::path block_path(const Digest256& id) const { return config.storage_dir / "blocks" / (hex_id(id) + ".hfmb"); }
  [[nodiscard]] std::filesystem::path catalog_path() const { return config.storage_dir / "catalog.bin"; }
  [[nodiscard]] std::filesystem::path receipts_wal_path() const { return config.storage_dir / "receipts.wal"; }
  void append_receipt_wal_locked(const Digest256& targets_hash, const fmt::DurableReceiptV2& r) const {
    if (!disk_backed()) return;
    auto enc = fmt::encode_receipt_v2(r);
    if (!enc) return;
    const int fd = ::open(receipts_wal_path().c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    LeWriter fw; fw.raw(targets_hash); fw.bytes(enc.value());
    const Bytes frame = std::move(fw).finish();
    std::size_t off = 0;
    while (off < frame.size()) {
      const ssize_t n = ::write(fd, frame.data() + off, frame.size() - off);
      if (n <= 0) break;
      off += static_cast<std::size_t>(n);
    }
    if (off == frame.size()) (void)::fsync(fd);
    ::close(fd);
  }

  [[nodiscard]] const ProtEntry* find_prot_locked(
      const Digest256& id, std::uint64_t data_generation = 0,
      std::span<const ReplicaTarget> placement = {}) const noexcept {
    auto bit = blocks.find(id);
    if (bit == blocks.end()) return nullptr;
    if (data_generation == 0 && placement.empty()) {
      auto pit = protections.find(bit->second.latest_key);
      return pit == protections.end() ? nullptr : &pit->second;
    }
    const Digest256 th = placement.empty() ? Digest256{} : hash_targets(placement);
    for (auto rit = bit->second.keys.rbegin(); rit != bit->second.keys.rend(); ++rit) {
      if ((data_generation == 0 || rit->data_generation == data_generation) &&
          (placement.empty() || rit->targets_hash == th)) {
        auto pit = protections.find(*rit);
        if (pit != protections.end()) return &pit->second;
      }
    }
    return nullptr;
  }

  [[nodiscard]] const ProtEntry* find_protected_locked(
      const Digest256& id, std::uint64_t data_generation = 0,
      std::span<const ReplicaTarget> placement = {}) const noexcept {
    auto bit = blocks.find(id);
    if (bit == blocks.end()) return nullptr;
    const Digest256 th = placement.empty() ? Digest256{} : hash_targets(placement);
    for (auto rit = bit->second.keys.rbegin(); rit != bit->second.keys.rend(); ++rit) {
      if ((data_generation == 0 || rit->data_generation == data_generation) &&
          (placement.empty() || rit->targets_hash == th)) {
        auto pit = protections.find(*rit);
        if (pit != protections.end() && pit->second.protection.fully_protected()) return &pit->second;
      }
    }
    return nullptr;
  }

  [[nodiscard]] bool validate_receipt_binding_locked(
      const fmt::DurableReceiptV2& r, const BlockProtectionV2& state) const noexcept {
    const std::uint8_t expected_m = policy == Protection::rep2 ? 1 : 2;
    return r.version == fmt::kReceiptV2Version && !all_zero(r.cluster_uuid) &&
           !all_zero(r.object_id) && r.data_generation != 0 && r.layout_epoch != 0 &&
           !all_zero(r.storage_node_uuid) && !all_zero(r.device_uuid) &&
           fmt::detail::known_layout(r.k, r.m, r.shard_index) &&
           r.payload_length != 0 && r.payload_length <= fmt::kMaximumLogicalRecord &&
           !all_zero(r.payload_blake3) && r.seal_sequence != 0 && r.signer_key_epoch != 0 &&
           !all_zero(r.ed25519_sig) && r.cluster_uuid == config.cluster_uuid &&
           r.object_id == state.object_id && r.data_generation == state.data_generation &&
           r.extent_index == state.extent_index && r.layout_epoch == config.layout_epoch &&
           r.k == 1 && r.m == expected_m && r.shard_index < state.targets.size() &&
           r.payload_length == state.payload_length && r.payload_blake3 == state.payload_blake3 &&
           r.storage_node_uuid == state.targets[r.shard_index].storage_node_uuid &&
           r.device_uuid == state.targets[r.shard_index].device_uuid;
  }

  void erase_prot_key_locked(const ReceiptKeyV2& key) {
    auto pit = protections.find(key);
    if (pit == protections.end()) return;
    if (auto bit = blocks.find(key.object_id); bit != blocks.end()) {
      if (bit->second.total_staged_refcount >= pit->second.staged_refcount) {
        bit->second.total_staged_refcount -= pit->second.staged_refcount;
      }
      auto& keys = bit->second.keys;
      keys.erase(std::remove(keys.begin(), keys.end(), key), keys.end());
      if (keys.empty() && !block_refcounts.contains(key.object_id)) {
        if (disk_backed()) { std::error_code ec; std::filesystem::remove(block_path(key.object_id), ec); }
        { std::lock_guard clock(cache_mutex); cache_erase_locked(key.object_id); }
        blocks.erase(bit);
      } else if (bit->second.latest_key == key && !keys.empty()) {
        bit->second.latest_key = keys.back();
      }
    }
    protections.erase(pit);
  }

  void cache_put_locked(const Digest256& id, std::uint64_t gen, const fmt::ManifestBlockV2& block) const {
    if (config.max_cached_blocks == 0) return;
    if (auto it = cache_map.find(id); it != cache_map.end()) {
      it->second->generation = gen; it->second->block = block;
      cache_lru.splice(cache_lru.begin(), cache_lru, it->second);
      return;
    }
    if (cache_lru.size() >= config.max_cached_blocks) {
      cache_map.erase(cache_lru.back().object_id); cache_lru.pop_back();
    }
    cache_lru.push_front(CacheNode{id, gen, block});
    cache_map.emplace(id, cache_lru.begin());
    stats.cached_entries = cache_map.size();
  }

  void cache_erase_locked(const Digest256& id) const {
    if (auto it = cache_map.find(id); it != cache_map.end()) {
      cache_lru.erase(it->second); cache_map.erase(it); stats.cached_entries = cache_map.size();
    }
  }

  [[nodiscard]] ports::StorageTargetPort* target_for_replica(
      const ReplicaTarget& target, std::size_t replica_idx) const noexcept {
    if (config.storage_targets.empty()) return nullptr;
    if (config.storage_targets.size() == config.eligible_targets.size()) {
      for (std::size_t i = 0; i != config.eligible_targets.size(); ++i) {
        if (config.eligible_targets[i] == target) return config.storage_targets[i];
      }
    }
    return config.storage_targets[replica_idx % config.storage_targets.size()];
  }

  [[nodiscard]] bool eligible(const ReplicaTarget& target) const noexcept {
    return std::find(config.eligible_targets.begin(), config.eligible_targets.end(), target) !=
           config.eligible_targets.end();
  }

  [[nodiscard]] ManifestErrc validate_placement(
      std::span<const ReplicaTarget> placement) const noexcept {
    if (placement.size() != width()) return ManifestErrc::invalid_argument;
    std::set<Uuid> nodes, devices;
    for (const auto& t : placement) {
      if (!eligible(t) || !nodes.insert(t.storage_node_uuid).second ||
          !devices.insert(t.device_uuid).second) {
        return ManifestErrc::invalid_argument;
      }
    }
    return ManifestErrc::none;
  }

  [[nodiscard]] ports::Result<ports::ManifestBlockLookup> load_block_locked(
      const Digest256& block_id, std::uint64_t expected_gen) const {
    auto meta_it = blocks.find(block_id);
    if (meta_it == blocks.end()) return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::not_found, "manifest block not found");
    const auto* prot_entry = find_prot_locked(block_id, expected_gen);
    if (!prot_entry) {
      const auto* any_prot = find_prot_locked(block_id, 0);
      return ports::Result<ports::ManifestBlockLookup>::failure(
          ports::PortErrc::stale_epoch, "generation mismatch", any_prot ? any_prot->protection.data_generation : 0);
    }
    const std::uint64_t stored_gen = prot_entry->protection.data_generation;
    {
      std::lock_guard clock(cache_mutex);
      if (auto cit = cache_map.find(block_id); cit != cache_map.end()) {
        ++stats.cache_hits; cache_lru.splice(cache_lru.begin(), cache_lru, cit->second);
        return ports::Result<ports::ManifestBlockLookup>::success({block_id, stored_gen, cit->second->block});
      }
      ++stats.cache_misses;
    }
    std::optional<Bytes> raw_bytes;
    if (disk_backed()) raw_bytes = read_file_bytes(block_path(block_id));
    if (!raw_bytes && !meta_it->second.inline_bytes.empty()) raw_bytes = meta_it->second.inline_bytes;
    if (!raw_bytes && !config.storage_targets.empty()) {
      const auto& prot = prot_entry->protection;
      for (std::size_t idx = 0; idx != prot.targets.size(); ++idx) {
        auto* st = target_for_replica(prot.targets[idx], idx);
        if (!st) continue;
        auto rres = st->read_shard({{prot.object_id, prot.data_generation, prot.extent_index, static_cast<std::uint8_t>(idx)}, config.layout_epoch, true});
        if (rres) { raw_bytes = std::move(rres).value().payload; break; }
      }
    }
    if (!raw_bytes) return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::not_found, "manifest block bytes unavailable");
    { std::lock_guard clock(cache_mutex); ++stats.decode_and_hash_count; }
    auto decoded = fmt::decode_manifest_block_v2(*raw_bytes);
    if (!decoded) return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::corrupt_data, "HFMB v2 decode failed");
    if (decoded.value().object_id != block_id || compute_hfmb_v2_object_id(decoded.value()) != block_id) {
      return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::checksum_mismatch, "HFMB v2 BLAKE3/id mismatch");
    }
    { std::lock_guard clock(cache_mutex); cache_put_locked(block_id, stored_gen, decoded.value()); }
    return ports::Result<ports::ManifestBlockLookup>::success({block_id, stored_gen, std::move(decoded).value()});
  }

  [[nodiscard]] bool persist_catalog_locked() const {
    if (!disk_backed()) return true;
    LeWriter w;
    w.raw(kCatalogMagic); w.u16(kCatalogVersion); w.u64(namespace_sequence);
    w.u32(static_cast<std::uint32_t>(blocks.size()));
    for (const auto& [id, meta] : blocks) {
      w.raw(id); w.u32(meta.payload_length); w.raw(meta.payload_blake3);
      w.u64(meta.total_staged_refcount); w.raw(meta.latest_key.object_id);
      w.u64(meta.latest_key.data_generation); w.u64(meta.latest_key.extent_index);
      w.raw(meta.latest_key.targets_hash);
    }
    w.u32(static_cast<std::uint32_t>(protections.size()));
    for (const auto& [key, entry] : protections) {
      const auto& p = entry.protection;
      w.raw(key.object_id); w.u64(key.data_generation); w.u64(key.extent_index);
      w.raw(key.targets_hash);
      w.u8(static_cast<Byte>(p.policy)); w.u8(entry.staged_only ? 1 : 0);
      w.u64(entry.staged_refcount); w.u64(entry.lease_expires_at_ns);
      w.u32(static_cast<std::uint32_t>(p.targets.size()));
      for (const auto& t : p.targets) { w.raw(t.storage_node_uuid); w.raw(t.device_uuid); }
      w.u32(static_cast<std::uint32_t>(p.receipts.size()));
      for (const auto& r : p.receipts) {
        if (!r) { w.u8(0); continue; }
        auto enc = fmt::encode_receipt_v2(*r);
        if (!enc) return false;
        w.u8(1); w.bytes(enc.value());
      }
    }
    auto wv = [&](const InodeVersionEntry& e) {
      w.u64(e.data_generation); w.raw(e.version_id); w.raw(e.manifest_root);
      w.u64(e.logical_size); w.u64(e.committed_at_sequence);
    };
    w.u32(static_cast<std::uint32_t>(inodes.size()));
    for (const auto& [ino, entry] : inodes) { w.u64(ino); wv(entry); }
    w.u32(static_cast<std::uint32_t>(history.size()));
    for (const auto& [ino, entries] : history) {
      w.u64(ino); w.u32(static_cast<std::uint32_t>(entries.size()));
      for (const auto& e : entries) wv(e);
    }
    w.u32(static_cast<std::uint32_t>(block_refcounts.size()));
    for (const auto& [id, rc] : block_refcounts) { w.raw(id); w.u64(rc); }
    w.u32(static_cast<std::uint32_t>(object_refcounts.size()));
    for (const auto& [k, rc] : object_refcounts) { w.raw(k.object_id); w.u64(k.generation); w.u64(rc); }
    Bytes payload = std::move(w).finish();
    LeWriter fw; fw.raw(payload); fw.u32(platform::crypto::crc32c(payload));
    if (!write_atomic_file(catalog_path(), std::move(fw).finish())) return false;
    std::error_code ec; std::filesystem::remove(receipts_wal_path(), ec);
    return true;
  }

  [[nodiscard]] ManifestErrc load_catalog_locked() {
    if (!disk_backed()) return ManifestErrc::none;
    if (std::filesystem::exists(catalog_path())) {
      auto raw = read_file_bytes(catalog_path());
      if (!raw || raw->size() < 18) return ManifestErrc::checksum_mismatch;
      const std::size_t body = raw->size() - 4;
      std::uint32_t stored_crc{};
      if (!LeReader(std::span<const Byte>(raw->data() + body, 4)).u32(stored_crc) ||
          platform::crypto::crc32c(std::span<const Byte>(raw->data(), body)) != stored_crc) return ManifestErrc::checksum_mismatch;
      LeReader r(std::span<const Byte>(raw->data(), body));
      std::array<Byte, 4> magic{}; std::uint16_t ver{}; std::uint32_t nb{}, np{}, ni{}, nh{}, nbr{}, nor{};
      if (!r.fixed(magic) || !r.u16(ver) || magic != kCatalogMagic || ver != kCatalogVersion ||
          !r.u64(namespace_sequence) || !r.u32(nb)) return ManifestErrc::checksum_mismatch;
      for (std::uint32_t i = 0; i != nb; ++i) {
        Digest256 id{}; StoredBlockMeta m;
        if (!r.fixed(id) || !r.u32(m.payload_length) || !r.fixed(m.payload_blake3) || !r.u64(m.total_staged_refcount) ||
            !r.fixed(m.latest_key.object_id) || !r.u64(m.latest_key.data_generation) ||
            !r.u64(m.latest_key.extent_index) || !r.fixed(m.latest_key.targets_hash)) return ManifestErrc::checksum_mismatch;
        blocks.emplace(id, std::move(m));
      }
      if (!r.u32(np)) return ManifestErrc::checksum_mismatch;
      for (std::uint32_t i = 0; i != np; ++i) {
        ReceiptKeyV2 key{}; ProtEntry entry; Byte pol{}, staged{}; std::uint32_t nt{}, nr{};
        if (!r.fixed(key.object_id) || !r.u64(key.data_generation) || !r.u64(key.extent_index) ||
            !r.fixed(key.targets_hash) || !r.u8(pol) || !r.u8(staged) || !r.u64(entry.staged_refcount) ||
            !r.u64(entry.lease_expires_at_ns) || !r.u32(nt)) return ManifestErrc::checksum_mismatch;
        auto bit = blocks.find(key.object_id);
        if (bit == blocks.end()) return ManifestErrc::corrupt_data;
        auto& p = entry.protection;
        p = {key.object_id, key.data_generation, key.extent_index, bit->second.payload_length,
             bit->second.payload_blake3, static_cast<Protection>(pol), {}, {}};
        entry.staged_only = staged != 0; p.targets.resize(nt);
        for (std::uint32_t j = 0; j != nt; ++j)
          if (!r.fixed(p.targets[j].storage_node_uuid) || !r.fixed(p.targets[j].device_uuid)) return ManifestErrc::checksum_mismatch;
        if (!r.u32(nr)) return ManifestErrc::checksum_mismatch;
        p.receipts.resize(nr);
        for (std::uint32_t j = 0; j != nr; ++j) {
          Byte present{}; Bytes rb;
          if (!r.u8(present)) return ManifestErrc::checksum_mismatch;
          if (!present) continue;
          if (!r.bytes(rb)) return ManifestErrc::checksum_mismatch;
          auto dec = fmt::decode_receipt_v2(rb);
          if (!dec || dec.value().shard_index != j || !validate_receipt_binding_locked(dec.value(), p) ||
              (config.auth_port && !config.auth_port->verify_receipt_v2(dec.value()).ok())) return ManifestErrc::corrupt_data;
          p.receipts[j] = std::move(dec).value();
        }
        bit->second.keys.push_back(key);
        protections.emplace(key, std::move(entry));
      }
      auto rv = [&](ports::InodeId ino, InodeVersionEntry& e) {
        e.inode = ino;
        return r.u64(e.data_generation) && r.fixed(e.version_id) && r.fixed(e.manifest_root) &&
               r.u64(e.logical_size) && r.u64(e.committed_at_sequence);
      };
      if (!r.u32(ni)) return ManifestErrc::checksum_mismatch;
      for (std::uint32_t i = 0; i != ni; ++i) {
        ports::InodeId ino{}; InodeVersionEntry e;
        if (!r.u64(ino) || !rv(ino, e)) return ManifestErrc::checksum_mismatch;
        inodes.emplace(ino, e);
      }
      if (!r.u32(nh)) return ManifestErrc::checksum_mismatch;
      for (std::uint32_t i = 0; i != nh; ++i) {
        ports::InodeId ino{}; std::uint32_t cnt{};
        if (!r.u64(ino) || !r.u32(cnt)) return ManifestErrc::checksum_mismatch;
        std::vector<InodeVersionEntry> vec(cnt);
        for (std::uint32_t j = 0; j != cnt; ++j) if (!rv(ino, vec[j])) return ManifestErrc::checksum_mismatch;
        history.emplace(ino, std::move(vec));
      }
      if (!r.u32(nbr)) return ManifestErrc::checksum_mismatch;
      for (std::uint32_t i = 0; i != nbr; ++i) {
        Digest256 id{}; std::uint64_t rc{};
        if (!r.fixed(id) || !r.u64(rc)) return ManifestErrc::checksum_mismatch;
        block_refcounts.emplace(id, rc);
      }
      if (!r.u32(nor)) return ManifestErrc::checksum_mismatch;
      for (std::uint32_t i = 0; i != nor; ++i) {
        ObjectGenKey k; std::uint64_t rc{};
        if (!r.fixed(k.object_id) || !r.u64(k.generation) || !r.u64(rc)) return ManifestErrc::checksum_mismatch;
        object_refcounts.emplace(k, rc);
      }
      if (r.rem() != 0) return ManifestErrc::checksum_mismatch;
    }
    if (std::filesystem::exists(receipts_wal_path())) {
      auto wal = read_file_bytes(receipts_wal_path());
      if (!wal) return ManifestErrc::corrupt_data;
      LeReader wr(*wal);
      while (wr.rem() > 0) {
        Digest256 wal_th{}; Bytes rb;
        if (!wr.fixed(wal_th) || !wr.bytes(rb)) return ManifestErrc::corrupt_data;
        auto dec = fmt::decode_receipt_v2(rb);
        if (!dec) return ManifestErrc::corrupt_data;
        const auto& rec = dec.value();
        if (config.auth_port && !config.auth_port->verify_receipt_v2(rec).ok()) return ManifestErrc::corrupt_data;
        auto bit = blocks.find(rec.object_id);
        if (bit == blocks.end()) return ManifestErrc::corrupt_data;
        bool applied = false, bound = false;
        for (const auto& k : bit->second.keys) {
          if (k.data_generation != rec.data_generation || k.extent_index != rec.extent_index ||
              k.targets_hash != wal_th) continue;
          auto pit = protections.find(k);
          if (pit == protections.end() || !validate_receipt_binding_locked(rec, pit->second.protection)) continue;
          bound = true;
          auto& slot = pit->second.protection.receipts[rec.shard_index];
          if (slot && *slot == rec) { applied = true; break; }
          if (!slot) { slot = rec; applied = true; break; }
        }
        if (!bound || !applied) return ManifestErrc::corrupt_data;
      }
    }
    return ManifestErrc::none;
  }

  ManifestError validate_graph_locked(
      const Digest256& root_id, std::uint64_t expected_logical_size,
      bool require_protection, std::vector<Digest256>& visited_order,
      std::unordered_set<Digest256, DigestHash>& active,
      std::unordered_set<Digest256, DigestHash>& seen,
      std::uint8_t max_parent_height,
      const fmt::ManifestChildRefV2* expected_ref = nullptr) const {
    if (active.contains(root_id)) return {ManifestErrc::malformed_graph, {root_id}, 0, 0, {}};
    auto meta_it = blocks.find(root_id);
    if (meta_it == blocks.end()) return {ManifestErrc::unreachable_root, {root_id}, 0, 0, {}};
    if (require_protection) {
      const auto* p_ok = find_protected_locked(root_id);
      if (!p_ok) {
        const auto* any_p = find_prot_locked(root_id, 0);
        const std::size_t miss = any_p ? any_p->protection.missing_replicas().size() : width();
        const auto mvec = any_p ? any_p->protection.missing_replicas() : std::vector<std::uint8_t>{};
        return {ManifestErrc::incomplete_protection, {root_id}, width(), width() - miss, mvec};
      }
    }
    auto loaded = load_block_locked(root_id, 0);
    if (!loaded) return {ManifestErrc::checksum_mismatch, {root_id}, 0, 0, {}};
    const auto& blk = loaded.value().block;
    if (blk.height >= max_parent_height || blk.height > fmt::kMaximumManifestHeight) {
      return {ManifestErrc::malformed_graph, {root_id}, max_parent_height, blk.height, {}};
    }
    if (expected_ref != nullptr &&
        (blk.height != expected_ref->height || blk.logical_begin != expected_ref->logical_begin ||
         blk.logical_end != expected_ref->logical_end)) {
      return {ManifestErrc::malformed_graph, {root_id}, expected_ref->logical_end, blk.logical_end, {}};
    }
    if (max_parent_height == 255 &&
        (blk.logical_begin != 0 || blk.logical_end != expected_logical_size)) {
      return {ManifestErrc::malformed_graph, {root_id}, expected_logical_size, blk.logical_end, {}};
    }
    if (!seen.insert(root_id).second) return {};
    visited_order.push_back(root_id);
    if (blk.kind == fmt::ManifestBlockKindV2::branch) {
      active.insert(root_id);
      for (const auto& c : blk.children) {
        if (c.object_id == root_id || c.height >= blk.height) {
          active.erase(root_id);
          return {ManifestErrc::malformed_graph, {c.object_id}, blk.height, c.height, {}};
        }
        auto err = validate_graph_locked(c.object_id, expected_logical_size,
                                         require_protection, visited_order,
                                         active, seen, blk.height, &c);
        if (err.code != ManifestErrc::none) { active.erase(root_id); return err; }
      }
      active.erase(root_id);
    }
    return {};
  }

  void update_ref_locked(const Digest256& node_id, bool inc) {
    if (all_zero(node_id)) return;
    if (inc) { if (++block_refcounts[node_id] > 1) return; }
    else {
      auto it = block_refcounts.find(node_id);
      if (it == block_refcounts.end()) return;
      if (it->second > 1) { --it->second; return; }
      block_refcounts.erase(it);
    }
    auto loaded = load_block_locked(node_id, 0);
    if (!loaded) return;
    const auto& blk = loaded.value().block;
    if (blk.kind == fmt::ManifestBlockKindV2::leaf) {
      for (const auto& ext : blk.extents) {
        if (inc) ++object_refcounts[{ext.content_id, ext.object_generation}];
        else if (auto oit = object_refcounts.find({ext.content_id, ext.object_generation}); oit != object_refcounts.end()) {
          if (oit->second <= 1) object_refcounts.erase(oit); else --oit->second;
        }
      }
    } else for (const auto& c : blk.children) update_ref_locked(c.object_id, inc);
  }
  void inc_ref_locked(const Digest256& id) { update_ref_locked(id, true); }
  void dec_ref_locked(const Digest256& id) { update_ref_locked(id, false); }

  ports::Status collect_extents_range_locked(
      const Digest256& node_id, std::uint64_t offset, std::uint64_t end,
      std::vector<fmt::ManifestExtentV2>& out, std::size_t* blocks_read = nullptr) const {
    if (all_zero(node_id) || offset >= end) return ports::Status::success();
    auto loaded = load_block_locked(node_id, 0);
    if (!loaded) return ports::Status::failure(loaded.error());
    if (blocks_read) ++(*blocks_read);
    const auto& blk = loaded.value().block;
    if (blk.logical_end <= offset || blk.logical_begin >= end) return ports::Status::success();
    if (blk.kind == fmt::ManifestBlockKindV2::leaf) {
      auto it = std::upper_bound(blk.extents.begin(), blk.extents.end(), offset,
          [](std::uint64_t off, const fmt::ManifestExtentV2& e) { return off < e.logical_offset; });
      if (it != blk.extents.begin() && std::prev(it)->logical_offset + std::prev(it)->logical_length > offset) --it;
      for (; it != blk.extents.end() && it->logical_offset < end; ++it) out.push_back(*it);
      return ports::Status::success();
    }
    auto cit = std::upper_bound(blk.children.begin(), blk.children.end(), offset,
        [](std::uint64_t off, const fmt::ManifestChildRefV2& c) { return off < c.logical_begin; });
    if (cit != blk.children.begin() && std::prev(cit)->logical_end > offset) --cit;
    for (; cit != blk.children.end() && cit->logical_begin < end; ++cit) {
      if (auto st = collect_extents_range_locked(cit->object_id, offset, end, out, blocks_read); !st.ok()) return st;
    }
    return ports::Status::success();
  }

  ports::Status collect_all_extents_locked(
      const Digest256& node_id, std::vector<fmt::ManifestExtentV2>& out, ManifestDiffStats* dstats = nullptr) const {
    if (all_zero(node_id)) return ports::Status::success();
    auto loaded = load_block_locked(node_id, 0);
    if (!loaded) return ports::Status::failure(loaded.error());
    if (dstats) ++dstats->blocks_read;
    const auto& blk = loaded.value().block;
    if (blk.kind == fmt::ManifestBlockKindV2::leaf) { out.insert(out.end(), blk.extents.begin(), blk.extents.end()); return ports::Status::success(); }
    for (const auto& c : blk.children) if (auto st = collect_all_extents_locked(c.object_id, out, dstats); !st.ok()) return st;
    return ports::Status::success();
  }

  struct DiffCursorEntry {
    Digest256 node_id{};
    std::uint8_t height{0};
    std::uint64_t begin{0};
    std::uint64_t end{0};
    bool loaded{false};
    bool entered{false};
    fmt::ManifestBlockV2 block;
    std::size_t idx{0};
  };

  ports::Status diff_nodes_locked(const Digest256& root_a, const Digest256& root_b,
                                  std::vector<ManifestDiffEntry>& out,
                                  ManifestDiffStats& dstats) const {
    if (root_a == root_b) { ++dstats.subtrees_skipped; return ports::Status::success(); }
    if (all_zero(root_a) || all_zero(root_b)) {
      std::vector<fmt::ManifestExtentV2> exts;
      auto st = collect_all_extents_locked(all_zero(root_a) ? root_b : root_a, exts, &dstats);
      if (!st.ok()) return st;
      const auto kind = all_zero(root_a) ? ManifestDiffKind::added : ManifestDiffKind::removed;
      for (const auto& e : exts) {
        out.push_back({kind, e.content_id, e.object_generation, e.logical_offset, e.logical_length});
      }
      return ports::Status::success();
    }
    auto la = load_block_locked(root_a, 0);
    if (!la) return ports::Status::failure(la.error());
    auto lb = load_block_locked(root_b, 0);
    if (!lb) return ports::Status::failure(lb.error());
    dstats.blocks_read += 2;
    const auto &ra = la.value().block, &rb = lb.value().block;
    std::vector<DiffCursorEntry> cur_a{{root_a, ra.height, ra.logical_begin, ra.logical_end, true, false, ra, 0}};
    std::vector<DiffCursorEntry> cur_b{{root_b, rb.height, rb.logical_begin, rb.logical_end, true, false, rb, 0}};

    auto pop_cur = [](std::vector<DiffCursorEntry>& st) {
      st.pop_back();
      while (!st.empty()) {
        auto& p = st.back();
        if (++p.idx < p.block.children.size()) {
          const auto& c = p.block.children[p.idx];
          st.push_back({c.object_id, c.height, c.logical_begin, c.logical_end, false, false, {}, 0});
          return;
        }
        st.pop_back();
      }
    };
    auto adv_ext = [&](std::vector<DiffCursorEntry>& st) {
      if (++st.back().idx >= st.back().block.extents.size()) pop_cur(st);
    };
    auto enter = [&](std::vector<DiffCursorEntry>& st) -> ports::Status {
      auto& top = st.back();
      if (!top.loaded) {
        auto l = load_block_locked(top.node_id, 0);
        if (!l) return ports::Status::failure(l.error());
        ++dstats.blocks_read;
        top.block = std::move(l).value().block;
        top.loaded = true;
      }
      top.entered = true; top.idx = 0;
      if (top.block.kind == fmt::ManifestBlockKindV2::leaf) {
        if (top.block.extents.empty()) pop_cur(st);
      } else if (top.block.children.empty()) { pop_cur(st); }
      else {
        const auto& c = top.block.children[0];
        st.push_back({c.object_id, c.height, c.logical_begin, c.logical_end, false, false, {}, 0});
      }
      return ports::Status::success();
    };
    auto push_one = [&](ManifestDiffKind k, const fmt::ManifestExtentV2& ext) {
      out.push_back({k, ext.content_id, ext.object_generation, ext.logical_offset, ext.logical_length});
    };
    auto emit_entry = [&](const DiffCursorEntry& e, ManifestDiffKind k) -> ports::Status {
      if (e.entered) {
        for (std::size_t i = e.idx; i < e.block.extents.size(); ++i) push_one(k, e.block.extents[i]);
        return ports::Status::success();
      }
      std::vector<fmt::ManifestExtentV2> exts;
      if (!e.loaded) { auto st = collect_all_extents_locked(e.node_id, exts, &dstats); if (!st.ok()) return st; }
      else if (e.block.kind == fmt::ManifestBlockKindV2::leaf) { exts = e.block.extents; }
      else for (const auto& c : e.block.children) {
        auto st = collect_all_extents_locked(c.object_id, exts, &dstats); if (!st.ok()) return st;
      }
      for (const auto& ext : exts) push_one(k, ext);
      return ports::Status::success();
    };
    while (!cur_a.empty() && !cur_b.empty()) {
      const auto& ta = cur_a.back(); const auto& tb = cur_b.back();
      if (!ta.entered && !tb.entered) {
        if (ta.node_id == tb.node_id) { ++dstats.subtrees_skipped; pop_cur(cur_a); pop_cur(cur_b); continue; }
        if (ta.end <= tb.begin) { auto s = emit_entry(ta, ManifestDiffKind::removed); if (!s.ok()) return s; pop_cur(cur_a); continue; }
        if (tb.end <= ta.begin) { auto s = emit_entry(tb, ManifestDiffKind::added); if (!s.ok()) return s; pop_cur(cur_b); continue; }
        if (ta.height > tb.height) { auto s = enter(cur_a); if (!s.ok()) return s; }
        else if (tb.height > ta.height) { auto s = enter(cur_b); if (!s.ok()) return s; }
        else { auto sa = enter(cur_a); if (!sa.ok()) return sa; auto sb = enter(cur_b); if (!sb.ok()) return sb; }
      } else if (!ta.entered) {
        const auto& eb = tb.block.extents[tb.idx];
        if (ta.end <= eb.logical_offset) { auto s = emit_entry(ta, ManifestDiffKind::removed); if (!s.ok()) return s; pop_cur(cur_a); }
        else if (eb.logical_offset + eb.logical_length <= ta.begin) { push_one(ManifestDiffKind::added, eb); adv_ext(cur_b); }
        else { auto s = enter(cur_a); if (!s.ok()) return s; }
      } else if (!tb.entered) {
        const auto& ea = ta.block.extents[ta.idx];
        if (tb.end <= ea.logical_offset) { auto s = emit_entry(tb, ManifestDiffKind::added); if (!s.ok()) return s; pop_cur(cur_b); }
        else if (ea.logical_offset + ea.logical_length <= tb.begin) { push_one(ManifestDiffKind::removed, ea); adv_ext(cur_a); }
        else { auto s = enter(cur_b); if (!s.ok()) return s; }
      } else {
        const auto &ea = ta.block.extents[ta.idx], &eb = tb.block.extents[tb.idx];
        const std::uint64_t ea_e = ea.logical_offset + ea.logical_length, eb_e = eb.logical_offset + eb.logical_length;
        if (ea == eb) { adv_ext(cur_a); adv_ext(cur_b); }
        else if (ea.logical_offset == eb.logical_offset && ea.logical_length == eb.logical_length) { push_one(ManifestDiffKind::modified, eb); adv_ext(cur_a); adv_ext(cur_b); }
        else if (ea_e <= eb.logical_offset || ea_e < eb_e) { push_one(ManifestDiffKind::removed, ea); adv_ext(cur_a); }
        else if (eb_e <= ea.logical_offset || eb_e < ea_e) { push_one(ManifestDiffKind::added, eb); adv_ext(cur_b); }
        else { push_one(ManifestDiffKind::removed, ea); push_one(ManifestDiffKind::added, eb); adv_ext(cur_a); adv_ext(cur_b); }
      }
    }
    while (!cur_a.empty()) { auto s = emit_entry(cur_a.back(), ManifestDiffKind::removed); if (!s.ok()) return s; pop_cur(cur_a); }
    while (!cur_b.empty()) { auto s = emit_entry(cur_b.back(), ManifestDiffKind::added); if (!s.ok()) return s; pop_cur(cur_b); }
    return ports::Status::success();
  }

  static Result<fmt::ManifestExtentV2> slice_extent(
      const fmt::ManifestExtentV2& e, std::uint64_t sb, std::uint64_t se,
      const SliceExtentFn& slice_fn) {
    if (!slice_fn) return Result<fmt::ManifestExtentV2>::failure(ManifestErrc::invalid_argument);
    auto res = slice_fn(e, sb, se);
    if (!res) return res;
    const auto& s = res.value();
    if (s.logical_offset != sb || s.logical_length != se - sb ||
        all_zero(s.content_id) || s.object_generation == 0 || all_zero(s.content_root)) {
      return Result<fmt::ManifestExtentV2>::failure(ManifestErrc::invalid_argument);
    }
    return res;
  }

  Result<std::vector<fmt::ManifestChildRefV2>> cow_trim_locked(
      const Digest256& node_id, std::uint64_t cut, bool keep_left,
      const SliceExtentFn& slice_fn, std::vector<fmt::ManifestBlockV2>& created) const {
    auto loaded = load_block_locked(node_id, 0);
    if (!loaded) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(ManifestErrc::unreachable_root, {node_id});
    const auto& blk = loaded.value().block;
    if ((keep_left && blk.logical_end <= cut) || (!keep_left && blk.logical_begin >= cut)) {
      return Result<std::vector<fmt::ManifestChildRefV2>>::success({{node_id, blk.height, blk.logical_begin, blk.logical_end}});
    }
    if ((keep_left && blk.logical_begin >= cut) || (!keep_left && blk.logical_end <= cut)) {
      return Result<std::vector<fmt::ManifestChildRefV2>>::success({});
    }
    if (blk.kind == fmt::ManifestBlockKindV2::leaf) {
      std::vector<fmt::ManifestExtentV2> exts;
      for (const auto& e : blk.extents) {
        const std::uint64_t e_end = e.logical_offset + e.logical_length;
        if (keep_left ? (e.logical_offset >= cut) : (e_end <= cut)) continue;
        if (keep_left ? (e_end <= cut) : (e.logical_offset >= cut)) { exts.push_back(e); continue; }
        auto s = slice_extent(e, keep_left ? e.logical_offset : cut, keep_left ? cut : e_end, slice_fn);
        if (!s) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(s.error().code);
        exts.push_back(std::move(s).value());
      }
      if (exts.empty()) return Result<std::vector<fmt::ManifestChildRefV2>>::success({});
      const std::uint64_t nb = keep_left ? std::min(blk.logical_begin, exts.front().logical_offset) : std::max(blk.logical_begin, cut);
      const std::uint64_t ne = keep_left ? std::min(blk.logical_end, cut) : std::max(blk.logical_end, exts.back().logical_offset + exts.back().logical_length);
      auto leaf_res = make_hfmb_v2_leaf(nb, std::max(ne, nb), std::move(exts));
      if (!leaf_res) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(leaf_res.error().code);
      created.push_back(std::move(leaf_res).value());
      const auto& l = created.back();
      return Result<std::vector<fmt::ManifestChildRefV2>>::success({{l.object_id, l.height, l.logical_begin, l.logical_end}});
    }
    std::vector<fmt::ManifestChildRefV2> nc;
    for (const auto& c : blk.children) {
      if (keep_left ? (c.logical_end <= cut) : (c.logical_begin >= cut)) { nc.push_back(c); }
      else if (keep_left ? (c.logical_begin < cut) : (c.logical_end > cut)) {
        auto sub = cow_trim_locked(c.object_id, cut, keep_left, slice_fn, created);
        if (!sub) return sub;
        nc.insert(nc.end(), sub.value().begin(), sub.value().end());
      }
    }
    if (nc.size() <= 1) return Result<std::vector<fmt::ManifestChildRefV2>>::success(std::move(nc));
    std::uint8_t max_ch = 0;
    for (const auto& c : nc) max_ch = std::max(max_ch, c.height);
    const std::uint8_t h = static_cast<std::uint8_t>(max_ch + 1U);
    if (h > fmt::kMaximumManifestHeight) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(ManifestErrc::resource_limit);
    const std::uint64_t nb = keep_left ? std::min(blk.logical_begin, nc.front().logical_begin) : std::max(blk.logical_begin, cut);
    const std::uint64_t ne = keep_left ? std::min(blk.logical_end, cut) : std::max(blk.logical_end, nc.back().logical_end);
    auto br_res = make_hfmb_v2_branch(h, nb, ne, std::move(nc));
    if (!br_res) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(br_res.error().code);
    created.push_back(std::move(br_res).value());
    const auto& b = created.back();
    return Result<std::vector<fmt::ManifestChildRefV2>>::success({{b.object_id, b.height, b.logical_begin, b.logical_end}});
  }

  Result<std::vector<fmt::ManifestChildRefV2>> compact_and_chunk_children_locked(
      std::vector<fmt::ManifestChildRefV2> nc, std::size_t max_fanout,
      std::uint64_t nb, std::uint64_t ne,
      std::vector<fmt::ManifestBlockV2>& created) const {
    auto load_any = [&](const Digest256& id) -> std::optional<fmt::ManifestBlockV2> {
      for (auto it = created.rbegin(); it != created.rend(); ++it) {
        if (it->object_id == id) return *it;
      }
      auto l = load_block_locked(id, 0);
      return l ? std::optional<fmt::ManifestBlockV2>(l.value().block) : std::nullopt;
    };
    for (std::size_t i = 0; i + 1 < nc.size() && nc.size() > max_fanout;) {
      if (nc[i].height == 0 && nc[i + 1].height == 0) {
        auto la = load_any(nc[i].object_id), lb = load_any(nc[i + 1].object_id);
        if (la && lb && la->extents.size() + lb->extents.size() <= max_fanout) {
          auto exts = std::move(la->extents);
          exts.insert(exts.end(), lb->extents.begin(), lb->extents.end());
          auto m = make_hfmb_v2_leaf(nc[i].logical_begin, nc[i + 1].logical_end, std::move(exts));
          if (!m) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(m.error().code);
          created.push_back(m.value());
          nc[i] = {m.value().object_id, 0, m.value().logical_begin, m.value().logical_end};
          nc.erase(nc.begin() + static_cast<std::ptrdiff_t>(i + 1));
          continue;
        }
      }
      ++i;
    }
    for (std::size_t i = 0; i + 1 < nc.size(); ++i) {
      const bool ul = nc[i].height >= nc[i + 1].height + 2;
      const bool ur = nc[i + 1].height >= nc[i].height + 2;
      if (!ul && !ur) continue;
      const std::size_t ti = ul ? i : i + 1;
      auto tb = load_any(nc[ti].object_id);
      if (!tb || tb->kind != fmt::ManifestBlockKindV2::branch || tb->children.empty() ||
          tb->children.size() > max_fanout) continue;
      const auto& inner = ul ? tb->children.back() : tb->children.front();
      if (inner.height + 2 <= tb->height) {
        nc.erase(nc.begin() + static_cast<std::ptrdiff_t>(ti));
        nc.insert(nc.begin() + static_cast<std::ptrdiff_t>(ti), tb->children.begin(), tb->children.end());
        break;
      }
    }
    while (nc.size() > max_fanout) {
      std::uint8_t max_ch = 0;
      for (const auto& c : nc) max_ch = std::max(max_ch, c.height);
      std::size_t best_k = nc.size();
      std::uint8_t best_h = max_ch;
      for (std::size_t k = 0; k + 1 < nc.size(); ++k) {
        const std::uint8_t ph = std::max(nc[k].height, nc[k + 1].height);
        if (ph < best_h) { best_h = ph; best_k = k; }
      }
      if (best_k >= nc.size()) break;
      std::size_t ge = best_k + 2;
      while (ge < nc.size() && ge - best_k < max_fanout && nc[ge].height <= best_h) ++ge;
      std::vector<fmt::ManifestChildRefV2> sub(nc.begin() + static_cast<std::ptrdiff_t>(best_k),
                                               nc.begin() + static_cast<std::ptrdiff_t>(ge));
      const std::uint8_t bh = static_cast<std::uint8_t>(best_h + 1U);
      if (bh > fmt::kMaximumManifestHeight) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(ManifestErrc::resource_limit);
      auto br = make_hfmb_v2_branch(bh, sub.front().logical_begin, sub.back().logical_end, std::move(sub));
      if (!br) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(br.error().code);
      created.push_back(br.value());
      nc.erase(nc.begin() + static_cast<std::ptrdiff_t>(best_k), nc.begin() + static_cast<std::ptrdiff_t>(ge));
      nc.insert(nc.begin() + static_cast<std::ptrdiff_t>(best_k),
                {br.value().object_id, bh, br.value().logical_begin, br.value().logical_end});
    }
    if (nc.size() <= 1) return Result<std::vector<fmt::ManifestChildRefV2>>::success(std::move(nc));
    if (nc.size() <= max_fanout) {
      std::uint8_t max_ch = 0;
      for (const auto& c : nc) max_ch = std::max(max_ch, c.height);
      const std::uint8_t h = static_cast<std::uint8_t>(max_ch + 1U);
      if (h > fmt::kMaximumManifestHeight) {
        return Result<std::vector<fmt::ManifestChildRefV2>>::failure(ManifestErrc::resource_limit, {}, fmt::kMaximumManifestHeight, h);
      }
      auto br = make_hfmb_v2_branch(h, std::min(nb, nc.front().logical_begin), std::max(ne, nc.back().logical_end), std::move(nc));
      if (!br) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(br.error().code);
      created.push_back(br.value());
      const auto& b = created.back();
      return Result<std::vector<fmt::ManifestChildRefV2>>::success({{b.object_id, b.height, b.logical_begin, b.logical_end}});
    }
    std::vector<fmt::ManifestChildRefV2> refs;
    for (std::size_t i = 0; i < nc.size(); i += max_fanout) {
      const std::size_t ce = std::min(nc.size(), i + max_fanout);
      if (ce - i == 1) { refs.push_back(nc[i]); continue; }
      std::vector<fmt::ManifestChildRefV2> sub(nc.begin() + static_cast<std::ptrdiff_t>(i),
                                               nc.begin() + static_cast<std::ptrdiff_t>(ce));
      std::uint8_t sh = 0;
      for (const auto& c : sub) sh = std::max(sh, c.height);
      const std::uint8_t h = static_cast<std::uint8_t>(sh + 1U);
      if (h > fmt::kMaximumManifestHeight) {
        return Result<std::vector<fmt::ManifestChildRefV2>>::failure(ManifestErrc::resource_limit, {}, fmt::kMaximumManifestHeight, h);
      }
      const std::uint64_t sb = (i == 0) ? std::min(nb, sub.front().logical_begin) : sub.front().logical_begin;
      const std::uint64_t se = (ce == nc.size()) ? std::max(ne, sub.back().logical_end) : sub.back().logical_end;
      auto br = make_hfmb_v2_branch(h, sb, se, std::move(sub));
      if (!br) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(br.error().code);
      created.push_back(br.value());
      const auto& b = created.back();
      refs.push_back({b.object_id, b.height, b.logical_begin, b.logical_end});
    }
    return Result<std::vector<fmt::ManifestChildRefV2>>::success(std::move(refs));
  }

  Result<std::vector<fmt::ManifestChildRefV2>> cow_update_node_locked(
      const Digest256& node_id, std::uint64_t new_logical_size,
      std::uint64_t offset, std::uint64_t end,
      const fmt::ManifestExtentV2& replacement, std::size_t max_fanout,
      const SliceExtentFn& slice_fn,
      std::vector<fmt::ManifestBlockV2>& created) const {
    auto loaded = load_block_locked(node_id, 0);
    if (!loaded) {
      return Result<std::vector<fmt::ManifestChildRefV2>>::failure(
          ManifestErrc::unreachable_root, {node_id});
    }
    const auto& blk = loaded.value().block;
    if (blk.kind == fmt::ManifestBlockKindV2::leaf) {
      std::vector<fmt::ManifestExtentV2> exts;
      exts.reserve(blk.extents.size() + 2);
      bool inserted = false;
      for (const auto& e : blk.extents) {
        const auto e_end = e.logical_offset + e.logical_length;
        if (e_end <= offset) { exts.push_back(e); }
        else if (e.logical_offset >= end) {
          if (!inserted) { exts.push_back(replacement); inserted = true; }
          exts.push_back(e);
        } else {
          if (e.logical_offset < offset) {
            auto left = slice_extent(e, e.logical_offset, offset, slice_fn);
            if (!left) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(left.error().code);
            exts.push_back(std::move(left).value());
          }
          if (!inserted) { exts.push_back(replacement); inserted = true; }
          if (e_end > end) {
            auto right = slice_extent(e, end, e_end, slice_fn);
            if (!right) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(right.error().code);
            exts.push_back(std::move(right).value());
          }
        }
      }
      if (!inserted) exts.push_back(replacement);
      const std::uint64_t nb = std::min(blk.logical_begin, offset);
      const std::uint64_t ne = std::min(new_logical_size, std::max(blk.logical_end, end));
      std::vector<fmt::ManifestChildRefV2> refs;
      for (std::size_t i = 0; i < exts.size(); i += max_fanout) {
        const std::size_t chunk_end = std::min(exts.size(), i + max_fanout);
        std::vector<fmt::ManifestExtentV2> sub(exts.begin() + static_cast<std::ptrdiff_t>(i),
                                               exts.begin() + static_cast<std::ptrdiff_t>(chunk_end));
        const std::uint64_t sb = (i == 0) ? nb : sub.front().logical_offset;
        const std::uint64_t se = (chunk_end == exts.size())
            ? std::max(ne, sub.back().logical_offset + sub.back().logical_length)
            : sub.back().logical_offset + sub.back().logical_length;
        auto leaf_res = make_hfmb_v2_leaf(sb, std::max(se, sb), std::move(sub));
        if (!leaf_res) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(leaf_res.error().code);
        const auto& l = leaf_res.value();
        created.push_back(l);
        refs.push_back({l.object_id, l.height, l.logical_begin, l.logical_end});
      }
      return Result<std::vector<fmt::ManifestChildRefV2>>::success(std::move(refs));
    }
    std::size_t first_ov = 0;
    while (first_ov < blk.children.size() && blk.children[first_ov].logical_end <= offset) ++first_ov;
    std::size_t end_ov = first_ov;
    while (end_ov < blk.children.size() && blk.children[end_ov].logical_begin < end) ++end_ov;

    std::vector<fmt::ManifestChildRefV2> new_children;
    new_children.reserve(blk.children.size() + 3);
    if (end_ov - first_ov <= 1) {
      const std::size_t target = (end_ov == first_ov) ? (first_ov > 0 ? first_ov - 1 : 0) : first_ov;
      for (std::size_t i = 0; i != blk.children.size(); ++i) {
        if (i != target) { new_children.push_back(blk.children[i]); continue; }
        auto sub = cow_update_node_locked(blk.children[i].object_id, new_logical_size,
                                          offset, end, replacement, max_fanout, slice_fn, created);
        if (!sub) return sub;
        for (const auto& rc : sub.value()) new_children.push_back(rc);
      }
    } else {
      for (std::size_t i = 0; i < first_ov; ++i) new_children.push_back(blk.children[i]);
      auto left_refs = cow_trim_locked(blk.children[first_ov].object_id, offset, true, slice_fn, created);
      if (!left_refs) return left_refs;
      for (const auto& rc : left_refs.value()) new_children.push_back(rc);
      auto rep_leaf = make_hfmb_v2_leaf(offset, end, {replacement});
      if (!rep_leaf) return Result<std::vector<fmt::ManifestChildRefV2>>::failure(rep_leaf.error().code);
      created.push_back(rep_leaf.value());
      new_children.push_back({rep_leaf.value().object_id, 0, offset, end});
      auto right_refs = cow_trim_locked(blk.children[end_ov - 1].object_id, end, false, slice_fn, created);
      if (!right_refs) return right_refs;
      for (const auto& rc : right_refs.value()) new_children.push_back(rc);
      for (std::size_t i = end_ov; i < blk.children.size(); ++i) new_children.push_back(blk.children[i]);
    }
    const std::uint64_t nb = std::min(blk.logical_begin, new_children.front().logical_begin);
    const std::uint64_t ne = std::max(blk.logical_end, new_children.back().logical_end);
    return compact_and_chunk_children_locked(std::move(new_children), max_fanout, nb, ne, created);
  }
};

ManifestStoreV2::ManifestStoreV2(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
ManifestStoreV2::~ManifestStoreV2() = default;
ManifestStoreV2::ManifestStoreV2(ManifestStoreV2&&) noexcept = default;
ManifestStoreV2& ManifestStoreV2::operator=(ManifestStoreV2&&) noexcept = default;

Result<std::unique_ptr<ManifestStoreV2>> ManifestStoreV2::open(ManifestStoreV2Config config) {
  if (all_zero(config.cluster_uuid) || config.layout_epoch == 0 ||
      config.maximum_manifest_blocks == 0 || config.eligible_targets.empty()) {
    return Result<std::unique_ptr<ManifestStoreV2>>::failure(ManifestErrc::invalid_config);
  }
  std::set<Uuid> nodes, devices;
  std::set<ReplicaTarget> targets;
  for (const auto& t : config.eligible_targets) {
    if (all_zero(t.storage_node_uuid) || all_zero(t.device_uuid) ||
        !devices.insert(t.device_uuid).second || !targets.insert(t).second) {
      return Result<std::unique_ptr<ManifestStoreV2>>::failure(ManifestErrc::invalid_config);
    }
    nodes.insert(t.storage_node_uuid);
  }
  if (nodes.size() < 2 || nodes.size() > 4) {
    return Result<std::unique_ptr<ManifestStoreV2>>::failure(ManifestErrc::invalid_config, {}, 2, nodes.size());
  }
  const Protection pol = nodes.size() == 2 ? Protection::rep2 : Protection::rep3;
  if (!config.storage_dir.empty()) {
    std::error_code ec; std::filesystem::create_directories(config.storage_dir / "blocks", ec);
    if (ec) return Result<std::unique_ptr<ManifestStoreV2>>::failure(ManifestErrc::invalid_config);
  }
  auto impl = std::make_unique<Impl>(std::move(config), pol);
  if (const auto err = impl->load_catalog_locked(); err != ManifestErrc::none) {
    return Result<std::unique_ptr<ManifestStoreV2>>::failure(err);
  }
  return Result<std::unique_ptr<ManifestStoreV2>>::success(std::unique_ptr<ManifestStoreV2>(new ManifestStoreV2(std::move(impl))));
}

Protection ManifestStoreV2::protection() const noexcept { return impl_ ? impl_->policy : Protection::rep2; }
std::size_t ManifestStoreV2::required_replicas() const noexcept { return impl_ ? impl_->width() : 0; }

Result<Digest256> ManifestStoreV2::stage_block(
    const fmt::ManifestBlockV2& block, std::uint64_t data_generation,
    std::span<const ReplicaTarget> placement, std::uint64_t now_ns,
    std::uint64_t lease_ns, std::uint64_t extent_index) {
  if (!impl_ || data_generation == 0) return Result<Digest256>::failure(ManifestErrc::invalid_argument);
  fmt::ManifestBlockV2 normalized = block;
  if (all_zero(normalized.object_id)) normalized.object_id = compute_hfmb_v2_object_id(normalized);
  else if (compute_hfmb_v2_object_id(normalized) != normalized.object_id) return Result<Digest256>::failure(ManifestErrc::checksum_mismatch);
  const auto enc = fmt::encode_manifest_block_v2(normalized);
  if (!enc) return Result<Digest256>::failure(map_format_err(enc.error().code), {}, enc.error().offset, enc.error().context);
  return stage_encoded_block(enc.value(), data_generation, placement, now_ns, lease_ns, extent_index);
}

Result<Digest256> ManifestStoreV2::stage_encoded_block(
    std::span<const Byte> bytes, std::uint64_t data_generation,
    std::span<const ReplicaTarget> placement, std::uint64_t now_ns,
    std::uint64_t lease_ns, std::uint64_t extent_index) {
  if (!impl_ || data_generation == 0) return Result<Digest256>::failure(ManifestErrc::invalid_argument);
  auto decoded = fmt::decode_manifest_block_v2(bytes);
  if (!decoded) return Result<Digest256>::failure(map_format_err(decoded.error().code), {}, decoded.error().offset, decoded.error().context);
  if (compute_hfmb_v2_object_id(decoded.value()) != decoded.value().object_id) return Result<Digest256>::failure(ManifestErrc::checksum_mismatch);
  if (const auto err = impl_->validate_placement(placement); err != ManifestErrc::none) {
    return Result<Digest256>::failure(err, {decoded.value().object_id}, impl_->width(), placement.size());
  }
  const Digest256 id = decoded.value().object_id;
  const Digest256 pblake = platform::crypto::blake3_256(bytes);
  const std::uint64_t ttl = lease_ns != 0 ? lease_ns : impl_->config.default_stage_lease_ns;
  const std::uint64_t exp = (now_ns != 0 && ttl != 0)
      ? (ttl > std::numeric_limits<std::uint64_t>::max() - now_ns ? std::numeric_limits<std::uint64_t>::max() : now_ns + ttl) : 0;
  const ReceiptKeyV2 rkey{id, data_generation, extent_index, hash_targets(placement)};
  std::vector<ReplicaTarget> req_targets(placement.begin(), placement.end());

  std::unique_lock lock(impl_->mutex);
  auto blk_it = impl_->blocks.find(id);
  if (blk_it != impl_->blocks.end()) {
    if (blk_it->second.payload_blake3 != pblake) return Result<Digest256>::failure(ManifestErrc::immutable_conflict, {id});
    if (auto pit = impl_->protections.find(rkey); pit != impl_->protections.end()) {
      if (pit->second.protection.targets != req_targets) return Result<Digest256>::failure(ManifestErrc::immutable_conflict, {id});
      if (pit->second.staged_only) {
        if (exp == 0) pit->second.lease_expires_at_ns = 0;
        else if (pit->second.lease_expires_at_ns != 0) pit->second.lease_expires_at_ns = std::max(pit->second.lease_expires_at_ns, exp);
        ++pit->second.staged_refcount; ++blk_it->second.total_staged_refcount;
        blk_it->second.latest_key = rkey;
        (void)impl_->persist_catalog_locked();
        return Result<Digest256>::success(id);
      }
      blk_it->second.latest_key = rkey;
      return Result<Digest256>::success(id);
    }
  } else {
    if (impl_->blocks.size() >= impl_->config.maximum_manifest_blocks) {
      return Result<Digest256>::failure(ManifestErrc::resource_limit, {id}, impl_->config.maximum_manifest_blocks, impl_->blocks.size());
    }
    if (impl_->disk_backed() && !write_atomic_file(impl_->block_path(id), bytes)) {
      return Result<Digest256>::failure(ManifestErrc::invalid_config, {id});
    }
  }
  if (!impl_->config.storage_targets.empty()) {
    const std::uint8_t m = impl_->policy == Protection::rep2 ? 1 : 2;
    const fmt::Codec codec = impl_->policy == Protection::rep2 ? fmt::Codec::rep2 : fmt::Codec::rep3;
    for (std::size_t idx = 0; idx != placement.size(); ++idx) {
      auto* st = impl_->target_for_replica(placement[idx], idx);
      if (!st) continue;
      fmt::PersistentHeaderV2 hdr{fmt::kPersistentV2Version, impl_->config.cluster_uuid, id,
          data_generation, extent_index, impl_->config.layout_epoch, 1, m,
          static_cast<std::uint8_t>(idx), codec, static_cast<std::uint32_t>(bytes.size()),
          static_cast<std::uint32_t>(bytes.size()), pblake,
          fmt::kBaseV11Feature | fmt::kFileVersionControlFeature | fmt::kAuthenticatedReceiptV2Feature};
      ports::StageShardRequest sreq{impl_->config.cluster_uuid,
          {id, data_generation, extent_index, static_cast<std::uint8_t>(idx)},
          {placement[idx].storage_node_uuid, placement[idx].device_uuid}, hdr, bytes, impl_->config.layout_epoch};
      if (!st->stage_shard(sreq).ok()) return Result<Digest256>::failure(ManifestErrc::incomplete_protection, {id});
    }
  }
  if (blk_it == impl_->blocks.end()) {
    Impl::StoredBlockMeta meta{static_cast<std::uint32_t>(bytes.size()), pblake, 0, rkey, {}, {}};
    if (!impl_->disk_backed()) meta.inline_bytes.assign(bytes.begin(), bytes.end());
    blk_it = impl_->blocks.emplace(id, std::move(meta)).first;
  }
  BlockProtectionV2 prot{id, data_generation, extent_index, static_cast<std::uint32_t>(bytes.size()),
      pblake, impl_->policy, std::move(req_targets), std::vector<std::optional<format::DurableReceiptV2>>(impl_->width())};
  impl_->protections.emplace(rkey, Impl::ProtEntry{std::move(prot), true, 1, exp});
  blk_it->second.keys.push_back(rkey); blk_it->second.latest_key = rkey; ++blk_it->second.total_staged_refcount;
  { std::lock_guard clock(impl_->cache_mutex); impl_->cache_put_locked(id, data_generation, decoded.value()); }
  (void)impl_->persist_catalog_locked();
  return Result<Digest256>::success(id);
}

Result<bool> ManifestStoreV2::record_receipt_v2(
    const fmt::DurableReceiptV2& receipt, std::span<const ReplicaTarget> placement) {
  if (!impl_) return Result<bool>::failure(ManifestErrc::invalid_config);
  if (receipt.version != fmt::kReceiptV2Version || all_zero(receipt.cluster_uuid) || all_zero(receipt.object_id) ||
      receipt.data_generation == 0 || receipt.layout_epoch == 0 || all_zero(receipt.storage_node_uuid) ||
      all_zero(receipt.device_uuid) || !fmt::detail::known_layout(receipt.k, receipt.m, receipt.shard_index) ||
      receipt.payload_length == 0 || receipt.payload_length > fmt::kMaximumLogicalRecord ||
      all_zero(receipt.payload_blake3) || receipt.seal_sequence == 0 || receipt.signer_key_epoch == 0 ||
      all_zero(receipt.ed25519_sig)) return Result<bool>::failure(ManifestErrc::invalid_receipt);
  if (impl_->config.auth_port != nullptr) {
    if (auto ar = impl_->config.auth_port->verify_receipt_v2(receipt); !ar.ok())
      return Result<bool>::failure(ManifestErrc::invalid_receipt, {receipt.object_id}, 0, static_cast<std::uint64_t>(ar.error().code));
  }
  std::unique_lock lock(impl_->mutex);
  auto bit = impl_->blocks.find(receipt.object_id);
  if (bit == impl_->blocks.end()) return Result<bool>::failure(ManifestErrc::unexpected_receipt);
  Impl::ProtEntry* pe = nullptr; Digest256 matched_th{}; bool any_key = false, any_bound = false;
  if (!placement.empty()) {
    matched_th = hash_targets(placement);
    const auto pit = impl_->protections.find({receipt.object_id, receipt.data_generation, receipt.extent_index, matched_th});
    if (pit == impl_->protections.end()) return Result<bool>::failure(ManifestErrc::unexpected_receipt);
    any_key = true;
    if (impl_->validate_receipt_binding_locked(receipt, pit->second.protection)) { any_bound = true; pe = &pit->second; }
  } else {
    for (const auto& k : bit->second.keys) {
      if (k.data_generation != receipt.data_generation || k.extent_index != receipt.extent_index) continue;
      any_key = true;
      auto pit = impl_->protections.find(k);
      if (pit == impl_->protections.end() || !impl_->validate_receipt_binding_locked(receipt, pit->second.protection)) continue;
      any_bound = true;
      const auto& sl = pit->second.protection.receipts[receipt.shard_index];
      if (!sl || *sl == receipt) { pe = &pit->second; matched_th = k.targets_hash; break; }
      if (!pe) { pe = &pit->second; matched_th = k.targets_hash; }
    }
  }
  if (!any_key) return Result<bool>::failure(ManifestErrc::unexpected_receipt);
  if (!any_bound || !pe) return Result<bool>::failure(ManifestErrc::receipt_mismatch, {receipt.object_id}, impl_->width(), receipt.shard_index);
  auto& state = pe->protection; const std::size_t shard = receipt.shard_index;
  if (!impl_->config.storage_targets.empty()) {
    auto* st = impl_->target_for_replica(state.targets[shard], shard);
    if (st && !st->verify_receipt(receipt).ok()) return Result<bool>::failure(ManifestErrc::invalid_receipt, {state.object_id});
  }
  auto& slot = state.receipts[shard];
  if (!slot) { slot = receipt; impl_->append_receipt_wal_locked(matched_th, receipt); return Result<bool>::success(true); }
  if (*slot == receipt) return Result<bool>::success(false);
  return Result<bool>::failure(ManifestErrc::receipt_conflict, {state.object_id}, slot->seal_sequence, receipt.seal_sequence);
}

Result<bool> ManifestStoreV2::record_receipt_v2(std::span<const Byte> encoded_receipt_v2, std::span<const ReplicaTarget> placement) {
  if (!impl_) return Result<bool>::failure(ManifestErrc::invalid_config);
  auto dec = fmt::decode_receipt_v2(encoded_receipt_v2);
  if (!dec) return Result<bool>::failure(ManifestErrc::invalid_receipt, {}, 0, static_cast<std::uint64_t>(dec.error().code));
  return record_receipt_v2(dec.value(), placement);
}

std::optional<BlockProtectionV2> ManifestStoreV2::block_state(
    const Digest256& block_id, std::uint64_t data_generation,
    std::span<const ReplicaTarget> placement) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  const auto* p = impl_->find_prot_locked(block_id, data_generation, placement);
  return p ? std::optional<BlockProtectionV2>(p->protection) : std::nullopt;
}

bool ManifestStoreV2::fully_protected(
    const Digest256& block_id, std::uint64_t data_generation,
    std::span<const ReplicaTarget> placement) const {
  if (!impl_) return false;
  std::shared_lock lock(impl_->mutex);
  if (data_generation == 0) return impl_->find_protected_locked(block_id, 0, placement) != nullptr;
  const auto* p = impl_->find_prot_locked(block_id, data_generation, placement);
  return p && p->protection.fully_protected();
}

bool ManifestStoreV2::abort_stage(
    const Digest256& block_id, std::uint64_t data_generation,
    std::span<const ReplicaTarget> placement) {
  if (!impl_) return false;
  std::unique_lock lock(impl_->mutex);
  auto bit = impl_->blocks.find(block_id);
  if (bit == impl_->blocks.end()) return false;
  ReceiptKeyV2 target_key = bit->second.latest_key;
  if (data_generation != 0 || !placement.empty()) {
    const Digest256 th = placement.empty() ? Digest256{} : hash_targets(placement);
    bool found = false;
    for (auto rit = bit->second.keys.rbegin(); rit != bit->second.keys.rend(); ++rit) {
      if ((data_generation == 0 || rit->data_generation == data_generation) &&
          (placement.empty() || rit->targets_hash == th)) {
        target_key = *rit; found = true; break;
      }
    }
    if (!found) return false;
  }
  auto pit = impl_->protections.find(target_key);
  if (pit == impl_->protections.end() || !pit->second.staged_only) return false;
  if (pit->second.staged_refcount > 1) {
    --pit->second.staged_refcount;
    if (bit->second.total_staged_refcount > 0) --bit->second.total_staged_refcount;
    (void)impl_->persist_catalog_locked();
    return true;
  }
  impl_->erase_prot_key_locked(target_key);
  (void)impl_->persist_catalog_locked();
  return true;
}

std::size_t ManifestStoreV2::evict_expired_stages(std::uint64_t now_ns) {
  if (!impl_ || now_ns == 0) return 0;
  std::unique_lock lock(impl_->mutex);
  std::vector<ReceiptKeyV2> expired;
  for (const auto& [key, entry] : impl_->protections) {
    if (entry.staged_only && entry.lease_expires_at_ns != 0 &&
        now_ns >= entry.lease_expires_at_ns) {
      expired.push_back(key);
    }
  }
  for (const auto& key : expired) impl_->erase_prot_key_locked(key);
  if (!expired.empty()) (void)impl_->persist_catalog_locked();
  return expired.size();
}

ports::Status ManifestStoreV2::authorize_fenced_mutation(
    std::span<const Byte> token, std::span<const Byte, 16> replay_token_id,
    std::uint64_t expires_at_s, std::uint64_t now_s, const ports::AuthorityScope& scope,
    ports::CapabilityOperation required_op, std::uint64_t current_epoch) const {
  if (!impl_ || !impl_->config.auth_port) {
    return ports::Status::failure(ports::PortErrc::invalid_argument, "CapabilityAuthPort not configured");
  }
  auto cap = impl_->config.auth_port->verify_capability(token, now_s, scope);
  if (!cap) return ports::Status::failure(cap.error());
  auto rep = impl_->config.auth_port->check_and_mark_replay(replay_token_id, expires_at_s, now_s);
  if (!rep.ok()) return rep;
  return impl_->config.auth_port->authorize_fenced_action(cap.value(), required_op, current_epoch);
}

Result<InodeVersionEntry> ManifestStoreV2::commit_inode(
    ports::InodeId inode, std::uint64_t expected_generation, std::uint64_t new_generation,
    const Digest256& root_id, std::uint64_t logical_size, const Digest256& version_id) {
  if (!impl_ || inode == 0 || new_generation == 0 || all_zero(root_id))
    return Result<InodeVersionEntry>::failure(ManifestErrc::invalid_argument, {root_id});
  std::unique_lock lock(impl_->mutex);
  const auto cur = impl_->inodes.find(inode);
  if (cur != impl_->inodes.end() && cur->second.manifest_root == root_id && cur->second.data_generation == new_generation)
    return Result<InodeVersionEntry>::success(cur->second);
  const std::uint64_t actual_gen = cur == impl_->inodes.end() ? 0 : cur->second.data_generation;
  if (actual_gen != expected_generation || new_generation <= expected_generation)
    return Result<InodeVersionEntry>::failure(ManifestErrc::generation_conflict, {root_id}, expected_generation, actual_gen);
  std::vector<Digest256> visited; std::unordered_set<Digest256, DigestHash> active, seen;
  const auto err = impl_->validate_graph_locked(root_id, logical_size, true, visited, active, seen, 255);
  if (err.code != ManifestErrc::none)
    return Result<InodeVersionEntry>::failure(err.code, err.block, err.expected, err.actual, err.missing_replicas);
  if (impl_->namespace_sequence == std::numeric_limits<std::uint64_t>::max())
    return Result<InodeVersionEntry>::failure(ManifestErrc::counter_exhausted, {root_id});
  for (const auto& vid : visited) {
    auto bit = impl_->blocks.find(vid);
    if (bit == impl_->blocks.end()) continue;
    std::vector<Impl::ProtEntry*> pes;
    for (auto rit = bit->second.keys.rbegin(); rit != bit->second.keys.rend(); ++rit) {
      auto pit = impl_->protections.find(*rit);
      if (pit != impl_->protections.end() && pit->second.protection.fully_protected() && rit->data_generation == new_generation)
        pes.push_back(&pit->second);
    }
    if (pes.empty()) {
      for (auto rit = bit->second.keys.rbegin(); rit != bit->second.keys.rend(); ++rit) {
        auto pit = impl_->protections.find(*rit);
        if (pit != impl_->protections.end() && pit->second.protection.fully_protected()) { pes.push_back(&pit->second); break; }
      }
    }
    for (auto* pe : pes) {
      if (pe->staged_only) {
        pe->staged_only = false; pe->lease_expires_at_ns = 0;
        if (bit->second.total_staged_refcount >= pe->staged_refcount) bit->second.total_staged_refcount -= pe->staged_refcount;
        pe->staged_refcount = 0;
      }
      if (!impl_->config.storage_targets.empty()) {
        const auto& prot = pe->protection;
        ports::LocatorRecord loc{{prot.object_id, prot.data_generation, prot.extent_index, 0}, impl_->config.layout_epoch, {}};
        for (std::size_t idx = 0; idx != prot.targets.size(); ++idx)
          if (prot.receipts[idx]) loc.sealed_shards.push_back({{prot.targets[idx].storage_node_uuid, prot.targets[idx].device_uuid}, idx + 1, *prot.receipts[idx]});
        auto* st = impl_->target_for_replica(prot.targets.front(), 0);
        if (st && !st->publish_locator(loc).ok()) return Result<InodeVersionEntry>::failure(ManifestErrc::incomplete_protection, {vid});
      }
    }
  }
  const Digest256 old_root = cur == impl_->inodes.end() ? Digest256{} : cur->second.manifest_root;
  impl_->inc_ref_locked(root_id);
  if (!all_zero(old_root)) impl_->dec_ref_locked(old_root);
  const Digest256 vid = all_zero(version_id) ? compute_version_id_v2(inode, new_generation, root_id) : version_id;
  InodeVersionEntry entry{inode, new_generation, vid, root_id, logical_size, ++impl_->namespace_sequence};
  impl_->inodes[inode] = entry; impl_->history[inode].push_back(entry);
  (void)impl_->persist_catalog_locked();
  return Result<InodeVersionEntry>::success(entry);
}

Result<InodeVersionEntry> ManifestStoreV2::cow_fork_inode(
    ports::InodeId src_inode, ports::InodeId dst_inode, std::uint64_t expected_dst_generation,
    std::uint64_t new_dst_generation, const Digest256& version_id) {
  if (!impl_ || src_inode == 0 || dst_inode == 0 || new_dst_generation == 0)
    return Result<InodeVersionEntry>::failure(ManifestErrc::invalid_argument);
  Digest256 src_root{}; std::uint64_t src_size = 0;
  {
    std::shared_lock lock(impl_->mutex);
    auto sit = impl_->inodes.find(src_inode);
    if (sit == impl_->inodes.end()) return Result<InodeVersionEntry>::failure(ManifestErrc::no_committed_manifest);
    src_root = sit->second.manifest_root; src_size = sit->second.logical_size;
  }
  return commit_inode(dst_inode, expected_dst_generation, new_dst_generation, src_root, src_size, version_id);
}

Result<CowWritePlan> ManifestStoreV2::build_cow_overwrite(
    const Digest256& base_root, std::uint64_t base_logical_size, std::uint64_t offset,
    std::uint64_t length, const fmt::ManifestExtentV2& replacement,
    std::size_t max_branch_fanout, const SliceExtentFn& slice_fn) const {
  if (!impl_ || length == 0 || max_branch_fanout < 2 || replacement.logical_offset != offset ||
      replacement.logical_length != length || offset > std::numeric_limits<std::uint64_t>::max() - length)
    return Result<CowWritePlan>::failure(ManifestErrc::invalid_argument);
  const std::uint64_t end = offset + length, new_size = std::max(base_logical_size, end);
  if (all_zero(base_root)) {
    auto leaf_res = make_hfmb_v2_leaf(0, new_size, {replacement});
    if (!leaf_res) return Result<CowWritePlan>::failure(leaf_res.error().code);
    return Result<CowWritePlan>::success({leaf_res.value().object_id, {std::move(leaf_res).value()}, new_size});
  }
  std::shared_lock lock(impl_->mutex);
  CowWritePlan plan{{}, {}, new_size};
  auto res = impl_->cow_update_node_locked(base_root, new_size, offset, end, replacement, max_branch_fanout, slice_fn, plan.created_blocks);
  if (!res) return Result<CowWritePlan>::failure(res.error().code, res.error().block, res.error().expected, res.error().actual);
  auto roots = std::move(res).value();
  while (roots.size() > max_branch_fanout) {
    auto pk = impl_->compact_and_chunk_children_locked(std::move(roots), max_branch_fanout, 0, new_size, plan.created_blocks);
    if (!pk) return Result<CowWritePlan>::failure(pk.error().code, pk.error().block, pk.error().expected, pk.error().actual);
    roots = std::move(pk).value();
  }
  if (roots.size() == 1) {
    fmt::ManifestBlockV2* found = nullptr;
    for (auto it = plan.created_blocks.rbegin(); it != plan.created_blocks.rend(); ++it) {
      if (it->object_id == roots[0].object_id) { found = &(*it); break; }
    }
    if (!found) {
      auto lb = impl_->load_block_locked(roots[0].object_id, 0);
      if (!lb) return Result<CowWritePlan>::failure(ManifestErrc::unreachable_root, {roots[0].object_id});
      plan.created_blocks.push_back(lb.value().block);
      found = &plan.created_blocks.back();
    }
    if (found->logical_begin != 0 || found->logical_end != new_size) {
      found->logical_begin = 0; found->logical_end = new_size;
      found->object_id = compute_hfmb_v2_object_id(*found);
    }
    plan.new_root = found->object_id;
  } else {
    std::uint8_t max_h = 0;
    for (const auto& c : roots) max_h = std::max(max_h, c.height);
    if (max_h + 1U > fmt::kMaximumManifestHeight) return Result<CowWritePlan>::failure(ManifestErrc::resource_limit);
    auto new_br = make_hfmb_v2_branch(static_cast<std::uint8_t>(max_h + 1U), 0, new_size, std::move(roots));
    if (!new_br) return Result<CowWritePlan>::failure(new_br.error().code);
    plan.new_root = new_br.value().object_id;
    plan.created_blocks.push_back(std::move(new_br).value());
  }
  std::unordered_map<Digest256, const fmt::ManifestBlockV2*, DigestHash> cmap;
  for (const auto& b : plan.created_blocks) cmap[b.object_id] = &b;
  std::unordered_set<Digest256, DigestHash> keep;
  std::vector<Digest256> stk{plan.new_root};
  while (!stk.empty()) {
    auto id = stk.back(); stk.pop_back();
    if (!keep.insert(id).second) continue;
    if (auto it = cmap.find(id); it != cmap.end() && it->second->kind == fmt::ManifestBlockKindV2::branch) {
      for (const auto& c : it->second->children) stk.push_back(c.object_id);
    }
  }
  std::erase_if(plan.created_blocks, [&](const auto& b) { return !keep.contains(b.object_id); });
  return Result<CowWritePlan>::success(std::move(plan));
}

std::optional<InodeVersionEntry> ManifestStoreV2::inode_head(ports::InodeId inode) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  auto it = impl_->inodes.find(inode);
  return it == impl_->inodes.end() ? std::nullopt : std::optional<InodeVersionEntry>(it->second);
}
std::optional<InodeVersionEntry> ManifestStoreV2::inode_version(ports::InodeId inode, const Digest256& version_id) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  auto it = impl_->history.find(inode);
  if (it == impl_->history.end()) return std::nullopt;
  for (auto rit = it->second.rbegin(); rit != it->second.rend(); ++rit) if (rit->version_id == version_id) return *rit;
  return std::nullopt;
}
std::optional<InodeVersionEntry> ManifestStoreV2::inode_generation(ports::InodeId inode, std::uint64_t data_generation) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  auto it = impl_->history.find(inode);
  if (it == impl_->history.end()) return std::nullopt;
  for (auto rit = it->second.rbegin(); rit != it->second.rend(); ++rit) if (rit->data_generation == data_generation) return *rit;
  return std::nullopt;
}
Result<std::vector<fmt::ManifestExtentV2>> ManifestStoreV2::find_extents_in_range(
    const Digest256& root_id, std::uint64_t offset, std::uint64_t length) const {
  if (!impl_) return Result<std::vector<fmt::ManifestExtentV2>>::failure(ManifestErrc::invalid_config);
  if (length == 0 || offset > std::numeric_limits<std::uint64_t>::max() - length) return Result<std::vector<fmt::ManifestExtentV2>>::success({});
  std::shared_lock lock(impl_->mutex);
  std::vector<fmt::ManifestExtentV2> out;
  if (!impl_->collect_extents_range_locked(root_id, offset, offset + length, out).ok())
    return Result<std::vector<fmt::ManifestExtentV2>>::failure(ManifestErrc::unreachable_root, {root_id});
  return Result<std::vector<fmt::ManifestExtentV2>>::success(std::move(out));
}
ports::Result<Bytes> ManifestStoreV2::read_range(ports::InodeId inode, std::uint64_t offset, std::size_t length, const ExtentDataReadFn& reader) const {
  const auto h = inode_head(inode);
  return h ? read_root(h->manifest_root, h->logical_size, offset, length, reader) : ports::Result<Bytes>::failure(ports::PortErrc::not_found, "no committed manifest");
}
ports::Result<Bytes> ManifestStoreV2::read_version(ports::InodeId inode, const Digest256& version_id, std::uint64_t offset, std::size_t length, const ExtentDataReadFn& reader) const {
  const auto v = inode_version(inode, version_id);
  return v ? read_root(v->manifest_root, v->logical_size, offset, length, reader) : ports::Result<Bytes>::failure(ports::PortErrc::not_found, "version_id not found");
}
ports::Result<Bytes> ManifestStoreV2::read_generation(ports::InodeId inode, std::uint64_t data_generation, std::uint64_t offset, std::size_t length, const ExtentDataReadFn& reader) const {
  const auto v = inode_generation(inode, data_generation);
  return v ? read_root(v->manifest_root, v->logical_size, offset, length, reader) : ports::Result<Bytes>::failure(ports::PortErrc::not_found, "data_generation not found");
}

ports::Result<Bytes> ManifestStoreV2::read_root(
    const Digest256& root_id, std::uint64_t logical_size, std::uint64_t offset,
    std::size_t length, const ExtentDataReadFn& reader) const {
  if (!impl_) return ports::Result<Bytes>::failure(ports::PortErrc::invalid_argument, "uninitialized store");
  if (offset >= logical_size || length == 0) return ports::Result<Bytes>::success({});
  const std::uint64_t result_len = std::min<std::uint64_t>(logical_size - offset, length);
  const std::uint64_t read_end = offset + result_len;
  Bytes out(static_cast<std::size_t>(result_len), 0);
  std::vector<fmt::ManifestExtentV2> exts;
  { std::shared_lock lock(impl_->mutex);
    if (auto st = impl_->collect_extents_range_locked(root_id, offset, read_end, exts); !st.ok())
      return ports::Result<Bytes>::failure(st.error()); }
  for (const auto& ext : exts) {
    const std::uint64_t ov_s = std::max(offset, ext.logical_offset), ov_e = std::min(read_end, ext.logical_offset + ext.logical_length);
    if (ov_s >= ov_e) continue;
    const std::size_t cnt = static_cast<std::size_t>(ov_e - ov_s);
    if (!reader) return ports::Result<Bytes>::failure(ports::PortErrc::invalid_argument, "missing reader");
    auto data = reader(ext, ov_s - ext.logical_offset, cnt);
    if (!data) return ports::Result<Bytes>::failure(data.error());
    if (data.value().size() != cnt) return ports::Result<Bytes>::failure(ports::PortErrc::corrupt_data, "extent short read");
    std::copy_n(data.value().begin(), cnt, out.begin() + static_cast<std::ptrdiff_t>(ov_s - offset));
  }
  return ports::Result<Bytes>::success(std::move(out));
}

ports::Result<std::vector<ManifestDiffEntry>> ManifestStoreV2::diff_manifests(
    const Digest256& root_a, const Digest256& root_b, ManifestDiffStats* stats_out) const {
  if (!impl_) return ports::Result<std::vector<ManifestDiffEntry>>::failure(ports::PortErrc::invalid_argument, "uninitialized store");
  std::shared_lock lock(impl_->mutex);
  ManifestDiffStats local_stats{}; std::vector<ManifestDiffEntry> diff;
  if (auto st = impl_->diff_nodes_locked(root_a, root_b, diff, local_stats); !st.ok())
    return ports::Result<std::vector<ManifestDiffEntry>>::failure(st.error());
  if (stats_out) *stats_out = local_stats;
  return ports::Result<std::vector<ManifestDiffEntry>>::success(std::move(diff));
}

ports::Result<Digest256> ManifestStoreV2::get_inode_manifest(ports::InodeId ino) const {
  if (!impl_ || ino == 0) return ports::Result<Digest256>::failure(ports::PortErrc::invalid_argument, "invalid inode");
  std::shared_lock lock(impl_->mutex);
  auto it = impl_->inodes.find(ino);
  return it == impl_->inodes.end() ? ports::Result<Digest256>::failure(ports::PortErrc::not_found, "inode manifest missing")
                                   : ports::Result<Digest256>::success(it->second.manifest_root);
}

ports::Result<ports::ManifestBlockLookup> ManifestStoreV2::read_manifest_block(
    const Digest256& block_id, std::uint64_t expected_gen) const {
  if (!impl_) return ports::Result<ports::ManifestBlockLookup>::failure(ports::PortErrc::invalid_argument, "uninitialized store");
  std::shared_lock lock(impl_->mutex);
  return impl_->load_block_locked(block_id, expected_gen);
}

ports::Result<std::vector<ports::LiveObjectRef>> ManifestStoreV2::list_live_extents(ports::InodeId ino) const {
  if (!impl_ || ino == 0) return ports::Result<std::vector<ports::LiveObjectRef>>::failure(ports::PortErrc::invalid_argument, "invalid inode");
  std::shared_lock lock(impl_->mutex);
  auto it = impl_->inodes.find(ino);
  if (it == impl_->inodes.end()) return ports::Result<std::vector<ports::LiveObjectRef>>::failure(ports::PortErrc::not_found, "inode manifest missing");
  std::vector<fmt::ManifestExtentV2> exts;
  if (auto st = impl_->collect_all_extents_locked(it->second.manifest_root, exts); !st.ok())
    return ports::Result<std::vector<ports::LiveObjectRef>>::failure(st.error());
  std::vector<ports::LiveObjectRef> refs; refs.reserve(exts.size());
  for (const auto& e : exts) refs.push_back({e.content_id, e.object_generation, e.logical_length});
  return ports::Result<std::vector<ports::LiveObjectRef>>::success(std::move(refs));
}

ports::Result<bool> ManifestStoreV2::is_object_referenced(
    const Digest256& object_id, std::uint64_t data_generation) const {
  if (!impl_) return ports::Result<bool>::failure(ports::PortErrc::invalid_argument, "uninitialized store");
  std::shared_lock lock(impl_->mutex);
  const auto it = impl_->object_refcounts.find({object_id, data_generation});
  return ports::Result<bool>::success(it != impl_->object_refcounts.end() && it->second > 0);
}

ports::Result<std::vector<ports::LiveObjectRef>> ManifestStoreV2::diff_manifest_roots(
    const Digest256& base_root, const Digest256& target_root) const {
  auto diff = diff_manifests(base_root, target_root);
  if (!diff) return ports::Result<std::vector<ports::LiveObjectRef>>::failure(diff.error());
  std::vector<ports::LiveObjectRef> out;
  for (const auto& e : diff.value())
    if (e.kind == ManifestDiffKind::added || e.kind == ManifestDiffKind::modified)
      out.push_back({e.object_id, e.data_generation, e.logical_length});
  return ports::Result<std::vector<ports::LiveObjectRef>>::success(std::move(out));
}

ManifestCacheStats ManifestStoreV2::cache_stats() const noexcept {
  if (!impl_) return {};
  std::lock_guard clock(impl_->cache_mutex); return impl_->stats;
}
void ManifestStoreV2::clear_cache() const noexcept {
  if (!impl_) return;
  std::lock_guard clock(impl_->cache_mutex);
  impl_->cache_lru.clear(); impl_->cache_map.clear(); impl_->stats.cached_entries = 0;
}
std::uint64_t ManifestStoreV2::block_refcount(const Digest256& block_id) const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  auto it = impl_->block_refcounts.find(block_id);
  return it == impl_->block_refcounts.end() ? 0 : it->second;
}
std::uint64_t ManifestStoreV2::namespace_sequence() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex); return impl_->namespace_sequence;
}

}  // namespace harnessfs::manifest
