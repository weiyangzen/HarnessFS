#include <harnessfs/namespace/core/kv_engine_9cf.hpp>

#if defined(HFS_HAS_ROCKSDB)
#include <rocksdb/db.h>
#include <rocksdb/options.h>
#include <rocksdb/utilities/checkpoint.h>
#include <rocksdb/write_batch.h>

#include <array>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace harnessfs::namespace_core {
namespace {

using PE = platform::ports::PortErrc;
template <class T> using PR = platform::ports::Result<T>;
using PS = platform::ports::Status;

class RocksDbKvEngine9Cf final : public KvEngine9Cf {
 public:
  RocksDbKvEngine9Cf(std::filesystem::path dir, KvEngineOptions options,
                     std::unique_ptr<rocksdb::DB> db,
                     std::array<rocksdb::ColumnFamilyHandle*, kColumnFamilyCount> cfs)
      : dir_(std::move(dir)), options_(options), db_(std::move(db)), cfs_(cfs) {}

  ~RocksDbKvEngine9Cf() override {
    for (auto* h : cfs_) if (h && db_) (void)db_->DestroyColumnFamilyHandle(h);
    if (db_) (void)db_->Close();
  }

  PR<std::optional<KvBytes>> get(CfId cf, std::span<const std::byte> key) const override {
    if (!is_valid_cf(cf)) return PR<std::optional<KvBytes>>::failure(PE::invalid_argument, "bad cf");
    read_ops_.fetch_add(1, std::memory_order_relaxed);
    rocksdb::Slice k(reinterpret_cast<const char*>(key.data()), key.size());
    std::string val;
    const auto s = db_->Get(rocksdb::ReadOptions(), cfs_[static_cast<std::size_t>(cf)], k, &val);
    if (s.IsNotFound()) return PR<std::optional<KvBytes>>::success(std::nullopt);
    if (!s.ok()) return PR<std::optional<KvBytes>>::failure(PE::io_error, s.ToString());
    KvBytes out(val.size());
    if (!val.empty()) std::memcpy(out.data(), val.data(), val.size());
    return PR<std::optional<KvBytes>>::success(std::move(out));
  }

  PS scan_prefix(CfId cf, std::span<const std::byte> prefix, const ScanVisitor& visitor) const override {
    if (!is_valid_cf(cf) || !visitor) return PS::failure(PE::invalid_argument, "bad scan");
    read_ops_.fetch_add(1, std::memory_order_relaxed);
    std::unique_ptr<rocksdb::Iterator> it(
        db_->NewIterator(rocksdb::ReadOptions(), cfs_[static_cast<std::size_t>(cf)]));
    rocksdb::Slice p(reinterpret_cast<const char*>(prefix.data()), prefix.size());
    for (it->Seek(p); it->Valid(); it->Next()) {
      const auto k = it->key();
      if (!k.starts_with(p)) break;
      const auto v = it->value();
      if (!visitor({reinterpret_cast<const std::byte*>(k.data()), k.size()},
                   {reinterpret_cast<const std::byte*>(v.data()), v.size()})) break;
    }
    return it->status().ok() ? PS::success() : PS::failure(PE::io_error, it->status().ToString());
  }

  PS write_batch(const KvWriteBatch& batch, bool sync) override {
    for (const auto& op : batch.ops()) {
      if (!is_valid_cf(op.cf)) return PS::failure(PE::invalid_argument, "bad cf");
    }
    if (batch.empty()) return PS::success();
    rocksdb::WriteBatch wb;
    for (const auto& op : batch.ops()) {
      auto* cfh = cfs_[static_cast<std::size_t>(op.cf)];
      rocksdb::Slice k(reinterpret_cast<const char*>(op.key.data()), op.key.size());
      if (op.is_delete) wb.Delete(cfh, k);
      else wb.Put(cfh, k, rocksdb::Slice(reinterpret_cast<const char*>(op.value.data()), op.value.size()));
    }
    rocksdb::WriteOptions wopts;
    wopts.sync = sync || options_.sync_on_write;
    const auto s = db_->Write(wopts, &wb);
    if (!s.ok()) return PS::failure(PE::io_error, s.ToString());
    batches_.fetch_add(1, std::memory_order_relaxed);
    return PS::success();
  }

  PS checkpoint() override {
    const auto s = db_->FlushWAL(true);
    if (!s.ok()) return PS::failure(PE::io_error, s.ToString());
    checkpoints_.fetch_add(1, std::memory_order_relaxed);
    return PS::success();
  }

  PR<KvBytes> create_snapshot_image() const override {
    std::lock_guard lock(snap_mu_);
    struct Guard {
      rocksdb::DB* db; const rocksdb::Snapshot* snap;
      ~Guard() { if (db && snap) db->ReleaseSnapshot(snap); }
    } g{db_.get(), db_->GetSnapshot()};
    if (!g.snap) return PR<KvBytes>::failure(PE::io_error, "GetSnapshot failed");
    struct SnapReader final : public KvReader {
      rocksdb::DB* db; const std::array<rocksdb::ColumnFamilyHandle*, kColumnFamilyCount>& cfs; rocksdb::ReadOptions ro;
      SnapReader(rocksdb::DB* d, const std::array<rocksdb::ColumnFamilyHandle*, kColumnFamilyCount>& c, const rocksdb::Snapshot* s) : db(d), cfs(c) { ro.snapshot = s; }
      PR<std::optional<KvBytes>> get(CfId, std::span<const std::byte>) const override { return PR<std::optional<KvBytes>>::success(std::nullopt); }
      PS scan_prefix(CfId cf, std::span<const std::byte> pfx, const ScanVisitor& v) const override {
        std::unique_ptr<rocksdb::Iterator> it(db->NewIterator(ro, cfs[static_cast<std::size_t>(cf)]));
        rocksdb::Slice p(reinterpret_cast<const char*>(pfx.data()), pfx.size());
        for (it->Seek(p); it->Valid() && it->key().starts_with(p); it->Next()) {
          if (!v({reinterpret_cast<const std::byte*>(it->key().data()), it->key().size()}, {reinterpret_cast<const std::byte*>(it->value().data()), it->value().size()})) break;
        }
        return it->status().ok() ? PS::success() : PS::failure(PE::io_error, it->status().ToString());
      }
    } sr(db_.get(), cfs_, g.snap);
    return kv_codec::encode_9cf_snapshot(sr);
  }

  PS restore_snapshot_image(std::span<const std::byte> image) override {
    rocksdb::WriteBatch wb;
    for (std::size_t i = 0; i < kColumnFamilyCount; ++i) {
      std::unique_ptr<rocksdb::Iterator> it(db_->NewIterator(rocksdb::ReadOptions(), cfs_[i]));
      for (it->SeekToFirst(); it->Valid(); it->Next()) wb.Delete(cfs_[i], it->key());
    }
    auto st = kv_codec::decode_9cf_snapshot(
        image, [&](CfId cf, KvBytes&& k, KvBytes&& v) {
          wb.Put(cfs_[static_cast<std::size_t>(cf)],
                 rocksdb::Slice(reinterpret_cast<const char*>(k.data()), k.size()),
                 rocksdb::Slice(reinterpret_cast<const char*>(v.data()), v.size()));
        });
    if (!st) return st;
    rocksdb::WriteOptions wopts;
    wopts.sync = true;
    const auto s = db_->Write(wopts, &wb);
    return s.ok() ? PS::success() : PS::failure(PE::io_error, s.ToString());
  }

  KvEngineStats stats() const noexcept override {
    return {batches_.load(std::memory_order_relaxed), read_ops_.load(std::memory_order_relaxed),
            0, checkpoints_.load(std::memory_order_relaxed), true};
  }

 private:
  std::filesystem::path dir_;
  KvEngineOptions options_{};
  std::unique_ptr<rocksdb::DB> db_;
  std::array<rocksdb::ColumnFamilyHandle*, kColumnFamilyCount> cfs_{};
  mutable std::mutex snap_mu_{};
  std::atomic<std::uint64_t> batches_{0};
  mutable std::atomic<std::uint64_t> read_ops_{0};
  std::atomic<std::uint64_t> checkpoints_{0};
};

}  // namespace

PR<std::shared_ptr<KvEngine9Cf>> open_rocksdb_kv_engine_9cf(
    const std::filesystem::path& dir, KvEngineOptions options) {
  if (dir.empty()) return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::invalid_argument, "empty dir");
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::io_error, ec.message());
  rocksdb::DBOptions db_opts;
  db_opts.create_if_missing = true;
  db_opts.create_missing_column_families = true;
  std::vector<rocksdb::ColumnFamilyDescriptor> descriptors;
  descriptors.emplace_back(rocksdb::kDefaultColumnFamilyName, rocksdb::ColumnFamilyOptions());
  for (std::size_t i = 0; i < kColumnFamilyCount; ++i) {
    descriptors.emplace_back(std::string(cf_name(static_cast<CfId>(i))), rocksdb::ColumnFamilyOptions());
  }
  std::vector<rocksdb::ColumnFamilyHandle*> raw_handles;
  rocksdb::DB* raw_db = nullptr;
  const auto s = rocksdb::DB::Open(db_opts, dir.string(), descriptors, &raw_handles, &raw_db);
  if (!s.ok() || !raw_db || raw_handles.size() != kColumnFamilyCount + 1) {
    return PR<std::shared_ptr<KvEngine9Cf>>::failure(PE::io_error, s.ToString());
  }
  std::unique_ptr<rocksdb::DB> db(raw_db);
  if (raw_handles[0]) (void)db->DestroyColumnFamilyHandle(raw_handles[0]);
  std::array<rocksdb::ColumnFamilyHandle*, kColumnFamilyCount> cfs{};
  for (std::size_t i = 0; i < kColumnFamilyCount; ++i) cfs[i] = raw_handles[i + 1];
  return PR<std::shared_ptr<KvEngine9Cf>>::success(
      std::make_shared<RocksDbKvEngine9Cf>(dir, options, std::move(db), cfs));
}

}  // namespace harnessfs::namespace_core
#else
namespace harnessfs::namespace_core {
// RocksDB disabled on this host; WalKvEngine9Cf provides durable 9-CF storage.
}
#endif
