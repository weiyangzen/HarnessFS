#include <harnessfs/namespace/core/kv_engine_9cf.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/checkpoint.hpp>
#include <harnessfs/platform/wal/superblock.hpp>
#include <harnessfs/platform/wal/wal_log.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>

namespace harnessfs::namespace_core {
namespace {

using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;

constexpr std::array<std::byte, 4> kBatchMagic{
    std::byte{'H'}, std::byte{'F'}, std::byte{'9'}, std::byte{'B'}};
constexpr std::uint32_t kWalRecordBatch = 1;
constexpr std::uint32_t kSuperblockMagic = 0x48463953U;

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

using TableArray = std::array<std::map<KvBytes, KvBytes, BytesLess>, kColumnFamilyCount>;

KvBytes encode_batch(const KvWriteBatch& batch) {
  KvBytes out; out.reserve(32 + batch.size() * 48);
  kv_codec::append_raw(out, kBatchMagic); kv_codec::append_le32(out, static_cast<std::uint32_t>(batch.size()));
  for (const auto& op : batch.ops()) {
    kv_codec::append_u8(out, static_cast<std::uint8_t>(op.cf)); kv_codec::append_u8(out, op.is_delete ? 2U : 1U);
    kv_codec::append_le32(out, static_cast<std::uint32_t>(op.key.size())); kv_codec::append_raw(out, op.key);
    if (!op.is_delete) { kv_codec::append_le32(out, static_cast<std::uint32_t>(op.value.size())); kv_codec::append_raw(out, op.value); }
  }
  return out;
}

bool decode_and_apply_batch(std::span<const std::byte> payload, TableArray& tables) {
  if (payload.size() < 8 || std::memcmp(payload.data(), kBatchMagic.data(), 4) != 0) return false;
  std::size_t off = 4; std::uint32_t count = 0;
  if (!kv_codec::read_le32(payload, off, count)) return false;
  std::vector<KvBatchOp> parsed; parsed.reserve(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    std::uint8_t cf_raw = 0, op_raw = 0; std::uint32_t kl = 0;
    if (!kv_codec::read_u8(payload, off, cf_raw) || !kv_codec::read_u8(payload, off, op_raw) ||
        cf_raw >= kColumnFamilyCount || (op_raw != 1 && op_raw != 2) ||
        !kv_codec::read_le32(payload, off, kl) || payload.size() - off < kl) return false;
    KvBatchOp op{static_cast<CfId>(cf_raw), op_raw == 2, {}, {}};
    op.key.assign(payload.begin() + static_cast<std::ptrdiff_t>(off), payload.begin() + static_cast<std::ptrdiff_t>(off + kl)); off += kl;
    if (!op.is_delete) {
      std::uint32_t vl = 0; if (!kv_codec::read_le32(payload, off, vl) || payload.size() - off < vl) return false;
      op.value.assign(payload.begin() + static_cast<std::ptrdiff_t>(off), payload.begin() + static_cast<std::ptrdiff_t>(off + vl)); off += vl;
    }
    parsed.push_back(std::move(op));
  }
  if (off != payload.size()) return false;
  for (auto& op : parsed) {
    auto& tbl = tables[static_cast<std::size_t>(op.cf)];
    if (op.is_delete) tbl.erase(op.key); else tbl[std::move(op.key)] = std::move(op.value);
  }
  return true;
}

class WalKvEngine9Cf final : public KvEngine9Cf {
 public:
  WalKvEngine9Cf(std::filesystem::path dir, KvEngineOptions options,
                 std::unique_ptr<platform::wal::DualSlotSuperblock> sb,
                 std::unique_ptr<platform::wal::CheckpointStore> ckpt,
                 std::unique_ptr<platform::wal::WalLog> wal,
                 TableArray tables, std::uint64_t ckpt_lsn)
      : dir_(std::move(dir)), options_(options), sb_(std::move(sb)), ckpt_(std::move(ckpt)),
        wal_(std::move(wal)), tables_(std::move(tables)), checkpoint_lsn_(ckpt_lsn) {}

  ~WalKvEngine9Cf() override {
    if (wal_) (void)wal_->close();
    if (ckpt_) (void)ckpt_->close();
    if (sb_) (void)sb_->close();
  }

  PR<std::optional<KvBytes>> get(CfId cf, std::span<const std::byte> key) const override {
    if (!is_valid_cf(cf)) return PR<std::optional<KvBytes>>::failure(PE::invalid_argument, "bad cf");
    std::shared_lock lock(mu_);
    read_ops_.fetch_add(1, std::memory_order_relaxed);
    const auto& tbl = tables_[static_cast<std::size_t>(cf)];
    auto it = tbl.find(KvBytes(key.begin(), key.end()));
    if (it == tbl.end()) return PR<std::optional<KvBytes>>::success(std::nullopt);
    return PR<std::optional<KvBytes>>::success(it->second);
  }

  PS scan_prefix(CfId cf, std::span<const std::byte> prefix, const ScanVisitor& visitor) const override {
    if (!is_valid_cf(cf) || !visitor) return PS::failure(PE::invalid_argument, "bad scan");
    std::shared_lock lock(mu_);
    read_ops_.fetch_add(1, std::memory_order_relaxed);
    const KvBytes p(prefix.begin(), prefix.end());
    const auto& tbl = tables_[static_cast<std::size_t>(cf)];
    for (auto it = tbl.lower_bound(p); it != tbl.end(); ++it) {
      if (it->first.size() < p.size() || std::memcmp(it->first.data(), p.data(), p.size()) != 0) break;
      if (!visitor(it->first, it->second)) break;
    }
    return PS::success();
  }

  PS write_batch(const KvWriteBatch& batch, bool sync) override {
    for (const auto& op : batch.ops()) {
      if (!is_valid_cf(op.cf)) return PS::failure(PE::invalid_argument, "bad cf");
    }
    if (batch.empty()) return PS::success();
    const KvBytes wire = encode_batch(batch);
    std::unique_lock lock(mu_);
    auto rec = wal_->append(kWalRecordBatch, wire);
    if (!rec) return PS::failure(PE::io_error, rec.error().message);
    if (sync && !options_.sync_on_write) {
      if (auto dfd = platform::wal::open_directory_nofollow(dir_, false, platform::wal::SyncMode::full_barrier)) {
        if (auto wfd = platform::wal::openat_readonly_nofollow(dfd.value().get(), "kv9cf.wal")) {
          if (auto sst = platform::wal::sync_file(wfd.value().get(), platform::wal::SyncMode::full_barrier); !sst) {
            return PS::failure(PE::io_error, sst.error().message);
          }
        }
      }
    }
    for (const auto& op : batch.ops()) {
      auto& tbl = tables_[static_cast<std::size_t>(op.cf)];
      if (op.is_delete) tbl.erase(op.key);
      else tbl[op.key] = op.value;
    }
    ++batches_;
    if (options_.wal_checkpoint_threshold_bytes > 0 &&
        wal_->file_size() >= options_.wal_checkpoint_threshold_bytes) {
      return checkpoint_locked();
    }
    return PS::success();
  }

  PS checkpoint() override {
    std::unique_lock lock(mu_);
    return checkpoint_locked();
  }

  PR<KvBytes> create_snapshot_image() const override {
    return kv_codec::encode_9cf_snapshot(*this);
  }

  PS restore_snapshot_image(std::span<const std::byte> image) override {
    TableArray next;
    auto st = kv_codec::decode_9cf_snapshot(image, [&](CfId cf, KvBytes&& k, KvBytes&& v) {
      next[static_cast<std::size_t>(cf)].emplace(std::move(k), std::move(v));
    });
    if (!st) return st;
    std::unique_lock lock(mu_); tables_ = std::move(next); return checkpoint_locked();
  }
  KvEngineStats stats() const noexcept override {
    std::shared_lock lock(mu_);
    return {batches_, read_ops_.load(std::memory_order_relaxed), wal_ ? wal_->file_size() : 0, checkpoints_, false};
  }

 private:
  PS checkpoint_locked() {
    const std::uint64_t lsn = wal_->last_lsn(); const KvBytes image = encode_tables_locked();
    const auto digest = platform::crypto::blake3_256(image); const std::uint64_t next_gen = sb_->current_generation() + 1;
    if (auto st = ckpt_->store(lsn, next_gen, image); !st) return PS::failure(PE::io_error, st.error().message);
    KvBytes sb_meta; kv_codec::append_le32(sb_meta, kSuperblockMagic); kv_codec::append_le32(sb_meta, 2U);
    kv_codec::append_le64(sb_meta, lsn); kv_codec::append_raw(sb_meta, digest);
    if (auto sr = sb_->commit(next_gen, sb_meta); !sr) return PS::failure(PE::io_error, sr.error().message);
    if (auto rs = wal_->reset_for_checkpoint(lsn); !rs) return PS::failure(PE::io_error, rs.error().message);
    checkpoint_lsn_ = lsn; ++checkpoints_; return PS::success();
  }
  KvBytes encode_tables_locked() const {
    KvBytes out; kv_codec::append_raw(out, std::array<std::byte, 4>{std::byte{'H'}, std::byte{'F'}, std::byte{'9'}, std::byte{'S'}});
    kv_codec::append_le32(out, static_cast<std::uint32_t>(kColumnFamilyCount));
    for (std::size_t i = 0; i < kColumnFamilyCount; ++i) {
      kv_codec::append_le32(out, static_cast<std::uint32_t>(tables_[i].size()));
      for (const auto& [k, v] : tables_[i]) {
        kv_codec::append_le32(out, static_cast<std::uint32_t>(k.size())); kv_codec::append_raw(out, k);
        kv_codec::append_le32(out, static_cast<std::uint32_t>(v.size())); kv_codec::append_raw(out, v);
      }
    }
    kv_codec::append_raw(out, platform::crypto::blake3_256(std::span<const std::byte>(out)));
    return out;
  }

  std::filesystem::path dir_;
  KvEngineOptions options_{};
  std::unique_ptr<platform::wal::DualSlotSuperblock> sb_;
  std::unique_ptr<platform::wal::CheckpointStore> ckpt_;
  std::unique_ptr<platform::wal::WalLog> wal_;
  TableArray tables_{};
  std::uint64_t checkpoint_lsn_{0};
  mutable std::shared_mutex mu_{};
  std::uint64_t batches_{0};
  mutable std::atomic<std::uint64_t> read_ops_{0};
  std::uint64_t checkpoints_{0};
};

}  // namespace

PR<std::shared_ptr<KvEngine9Cf>> open_wal_kv_engine_9cf(const std::filesystem::path& dir, KvEngineOptions options) {
  if (dir.empty()) return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::invalid_argument, "empty dir");
  platform::wal::SuperblockOptions sb_opts;
  sb_opts.lock_filename = "kv9cf.sb.lock"; sb_opts.slot_a_filename = "kv9cf.sb.a"; sb_opts.slot_b_filename = "kv9cf.sb.b";
  auto sb = platform::wal::DualSlotSuperblock::open(dir, sb_opts);
  if (!sb) return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::io_error, sb.error().message);
  if (auto sbs = sb.value()->load(); !sbs) return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::corrupt_data, sbs.error().message);
  platform::wal::CheckpointOptions ckpt_opts;
  ckpt_opts.lock_filename = "kv9cf.ckpt.lock"; ckpt_opts.checkpoint_filename = "kv9cf.ckpt";
  auto ckpt = platform::wal::CheckpointStore::open(dir, ckpt_opts);
  if (!ckpt) return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::io_error, ckpt.error().message);
  auto ckpt_img = ckpt.value()->load();
  if (!ckpt_img) return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::corrupt_data, ckpt_img.error().message);
  TableArray tables; std::uint64_t ckpt_lsn = 0;
  if (ckpt_img.value().has_value()) {
    auto st = kv_codec::decode_9cf_snapshot(ckpt_img.value()->payload, [&](CfId cf, KvBytes&& k, KvBytes&& v) {
      tables[static_cast<std::size_t>(cf)].emplace(std::move(k), std::move(v));
    });
    if (!st) return PR<std::shared_ptr<KvEngine9Cf>>::failure(st.error());
    ckpt_lsn = ckpt_img.value()->lsn;
  }
  platform::wal::WalOptions wal_opts;
  wal_opts.lock_filename = "kv9cf.wal.lock"; wal_opts.wal_filename = "kv9cf.wal"; wal_opts.initial_base_lsn = ckpt_lsn;
  wal_opts.group_commit.mode = platform::wal::CoalesceMode::immediate;
  wal_opts.sync_mode = options.sync_on_write ? platform::wal::SyncMode::full_barrier : platform::wal::SyncMode::standard;
  auto wal = platform::wal::WalLog::open(dir, wal_opts, [&tables, ckpt_lsn](const platform::wal::WalRecordView& rec) -> platform::wal::Status {
    if (rec.lsn <= ckpt_lsn) return platform::wal::Status::success();
    if (rec.record_type != kWalRecordBatch || !decode_and_apply_batch(rec.payload, tables))
      return platform::wal::Status::failure(platform::wal::WalErrc::corrupt_wal, 0, "corrupt kv9cf WAL");
    return platform::wal::Status::success();
  });
  if (!wal) return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::io_error, wal.error().message);
  return PR<std::shared_ptr<KvEngine9Cf>>::success(std::make_shared<WalKvEngine9Cf>(
      dir, options, std::move(sb).value(), std::move(ckpt).value(), std::move(wal).value(), std::move(tables), ckpt_lsn));
}

}  // namespace harnessfs::namespace_core
