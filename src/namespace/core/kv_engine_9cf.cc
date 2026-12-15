#include <harnessfs/namespace/core/core.hpp>
#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <map>
#include <mutex>
#include <shared_mutex>

namespace harnessfs::namespace_core {
namespace {

using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;

struct CryptoRegistrar {
  CryptoRegistrar() noexcept {
    register_crc32c_provider(+[](std::span<const std::byte> d) noexcept {
      return platform::crypto::crc32c(d);
    });
  }
};
const CryptoRegistrar g_crypto_registrar{};

struct BytesLess {
  bool operator()(const KvBytes& a, const KvBytes& b) const noexcept {
    const std::size_t n = std::min(a.size(), b.size());
    if (n != 0) {
      const int cmp = std::memcmp(a.data(), b.data(), n);
      if (cmp != 0) return cmp < 0;
    }
    return a.size() < b.size();
  }
};

constexpr std::array<std::byte, 4> kSnapMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'9'}, std::byte{'S'}};

class MemoryKvEngine9Cf final : public KvEngine9Cf {
 public:
  PR<std::optional<KvBytes>> get(CfId cf, std::span<const std::byte> key) const override {
    if (!is_valid_cf(cf)) return PR<std::optional<KvBytes>>::failure(PE::invalid_argument, "bad cf");
    std::shared_lock lock(mu_);
    read_ops_.fetch_add(1, std::memory_order_relaxed);
    const auto& m = tables_[static_cast<std::size_t>(cf)];
    auto it = m.find(KvBytes(key.begin(), key.end()));
    if (it == m.end()) return PR<std::optional<KvBytes>>::success(std::nullopt);
    return PR<std::optional<KvBytes>>::success(it->second);
  }

  PS scan_prefix(CfId cf, std::span<const std::byte> prefix, const ScanVisitor& visitor) const override {
    if (!is_valid_cf(cf) || !visitor) return PS::failure(PE::invalid_argument, "bad scan");
    std::shared_lock lock(mu_);
    read_ops_.fetch_add(1, std::memory_order_relaxed);
    const KvBytes p(prefix.begin(), prefix.end());
    const auto& m = tables_[static_cast<std::size_t>(cf)];
    for (auto it = m.lower_bound(p); it != m.end(); ++it) {
      if (it->first.size() < p.size() || std::memcmp(it->first.data(), p.data(), p.size()) != 0) break;
      if (!visitor(it->first, it->second)) break;
    }
    return PS::success();
  }

  PS write_batch(const KvWriteBatch& batch, bool) override {
    for (const auto& op : batch.ops()) {
      if (!is_valid_cf(op.cf)) return PS::failure(PE::invalid_argument, "bad cf");
    }
    std::unique_lock lock(mu_);
    for (const auto& op : batch.ops()) {
      auto& m = tables_[static_cast<std::size_t>(op.cf)];
      if (op.is_delete) m.erase(op.key);
      else m[op.key] = op.value;
    }
    ++batches_;
    return PS::success();
  }

  PS checkpoint() override {
    std::unique_lock lock(mu_);
    ++checkpoints_;
    return PS::success();
  }

  PR<KvBytes> create_snapshot_image() const override {
    return kv_codec::encode_9cf_snapshot(*this);
  }

  PS restore_snapshot_image(std::span<const std::byte> image) override {
    std::array<std::map<KvBytes, KvBytes, BytesLess>, kColumnFamilyCount> next;
    auto st = kv_codec::decode_9cf_snapshot(
        image, [&](CfId cf, KvBytes&& k, KvBytes&& v) {
          next[static_cast<std::size_t>(cf)].emplace(std::move(k), std::move(v));
        });
    if (!st) return st;
    std::unique_lock lock(mu_);
    tables_ = std::move(next);
    return PS::success();
  }

  KvEngineStats stats() const noexcept override {
    std::shared_lock lock(mu_);
    return {batches_, read_ops_.load(std::memory_order_relaxed), 0, checkpoints_, false};
  }

 private:
  mutable std::shared_mutex mu_{};
  std::array<std::map<KvBytes, KvBytes, BytesLess>, kColumnFamilyCount> tables_{};
  std::uint64_t batches_{0};
  mutable std::atomic<std::uint64_t> read_ops_{0};
  std::uint64_t checkpoints_{0};
};

}  // namespace

namespace kv_codec {

PR<KvBytes> encode_9cf_snapshot(const KvReader& reader) {
  KvBytes out; append_raw(out, kSnapMagic); append_le32(out, static_cast<std::uint32_t>(kColumnFamilyCount));
  for (std::size_t i = 0; i < kColumnFamilyCount; ++i) {
    std::vector<std::pair<KvBytes, KvBytes>> entries;
    auto st = reader.scan_prefix(static_cast<CfId>(i), {}, [&](std::span<const std::byte> k, std::span<const std::byte> v) {
      entries.emplace_back(KvBytes(k.begin(), k.end()), KvBytes(v.begin(), v.end())); return true;
    });
    if (!st) return PR<KvBytes>::failure(st.error());
    append_le32(out, static_cast<std::uint32_t>(entries.size()));
    for (const auto& [k, v] : entries) {
      append_le32(out, static_cast<std::uint32_t>(k.size())); append_raw(out, k);
      append_le32(out, static_cast<std::uint32_t>(v.size())); append_raw(out, v);
    }
  }
  append_raw(out, platform::crypto::blake3_256(std::span<const std::byte>(out)));
  return PR<KvBytes>::success(std::move(out));
}

PS decode_9cf_snapshot(std::span<const std::byte> image, const std::function<void(CfId, KvBytes&&, KvBytes&&)>& sink) {
  if (image.size() < 40) return PS::failure(PE::corrupt_data, "snapshot too small");
  const auto payload = image.first(image.size() - 32);
  const auto expected = platform::crypto::blake3_256(payload);
  if (std::memcmp(image.data() + payload.size(), expected.data(), 32) != 0) return PS::failure(PE::checksum_mismatch, "snapshot digest mismatch");
  if (std::memcmp(payload.data(), kSnapMagic.data(), 4) != 0) return PS::failure(PE::corrupt_data, "bad snapshot magic");
  std::size_t off = 4; std::uint32_t cf_count = 0;
  if (!read_le32(payload, off, cf_count) || cf_count != kColumnFamilyCount) return PS::failure(PE::corrupt_data, "bad cf count");
  for (std::size_t i = 0; i < kColumnFamilyCount; ++i) {
    std::uint32_t count = 0; if (!read_le32(payload, off, count)) return PS::failure(PE::corrupt_data, "bad count");
    for (std::uint32_t j = 0; j < count; ++j) {
      std::uint32_t kl = 0, vl = 0;
      if (!read_le32(payload, off, kl) || payload.size() - off < kl) return PS::failure(PE::corrupt_data, "bad snapshot key");
      KvBytes k(payload.begin() + static_cast<std::ptrdiff_t>(off), payload.begin() + static_cast<std::ptrdiff_t>(off + kl)); off += kl;
      if (!read_le32(payload, off, vl) || payload.size() - off < vl) return PS::failure(PE::corrupt_data, "bad snapshot val");
      KvBytes v(payload.begin() + static_cast<std::ptrdiff_t>(off), payload.begin() + static_cast<std::ptrdiff_t>(off + vl)); off += vl;
      sink(static_cast<CfId>(i), std::move(k), std::move(v));
    }
  }
  return off == payload.size() ? PS::success() : PS::failure(PE::corrupt_data, "trailing bytes");
}

}  // namespace kv_codec

PR<std::shared_ptr<KvEngine9Cf>> open_wal_kv_engine_9cf(const std::filesystem::path& dir, KvEngineOptions options);
#if defined(HFS_HAS_ROCKSDB)
PR<std::shared_ptr<KvEngine9Cf>> open_rocksdb_kv_engine_9cf(const std::filesystem::path& dir, KvEngineOptions options);
#endif
void KvWriteBatch::put(CfId cf, std::span<const std::byte> key, std::span<const std::byte> value) {
  ops_.push_back({cf, false, KvBytes(key.begin(), key.end()), KvBytes(value.begin(), value.end())});
}
void KvWriteBatch::del(CfId cf, std::span<const std::byte> key) { ops_.push_back({cf, true, KvBytes(key.begin(), key.end()), {}}); }
PR<std::shared_ptr<KvEngine9Cf>> KvEngine9Cf::open_durable(const std::filesystem::path& dir, KvEngineOptions options) {
#if defined(HFS_HAS_ROCKSDB)
  return open_rocksdb_kv_engine_9cf(dir, options);
#else
  return open_wal_kv_engine_9cf(dir, options);
#endif
}
std::shared_ptr<KvEngine9Cf> KvEngine9Cf::open_in_memory() { return std::make_shared<MemoryKvEngine9Cf>(); }

}  // namespace harnessfs::namespace_core
