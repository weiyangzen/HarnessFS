#include <harnessfs/store/recovery/recovery.hpp>

#include <harnessfs/platform/wal/posix_io.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::store::recovery {
namespace {

std::optional<std::uint64_t> parse_segment_name(std::string_view name) {
  constexpr std::string_view prefix = "segment-";
  constexpr std::string_view suffix = ".hfsseg";
  if (name.size() != prefix.size() + 16 + suffix.size() ||
      name.substr(0, prefix.size()) != prefix ||
      name.substr(name.size() - suffix.size()) != suffix) {
    return std::nullopt;
  }
  std::uint64_t value = 0;
  for (char character : name.substr(prefix.size(), 16)) {
    std::uint8_t digit;
    if (character >= '0' && character <= '9') {
      digit = static_cast<std::uint8_t>(character - '0');
    } else if (character >= 'a' && character <= 'f') {
      digit = static_cast<std::uint8_t>(character - 'a' + 10);
    } else {
      return std::nullopt;
    }
    value = (value << 4U) | digit;
  }
  return value == 0 ? std::nullopt : std::optional<std::uint64_t>(value);
}

std::string segment_name(std::uint64_t id) {
  std::ostringstream output;
  output << "segment-" << std::hex << std::nouppercase << std::setw(16)
         << std::setfill('0') << id << ".hfsseg";
  return output.str();
}

RecoveryError from_index(const index::IndexError& error) {
  using I = index::IndexErrc;
  RecoveryErrc code = RecoveryErrc::io_error;
  switch (error.code) {
    case I::none: code = RecoveryErrc::none; break;
    case I::invalid_argument: code = RecoveryErrc::invalid_argument; break;
    case I::already_indexed: code = RecoveryErrc::already_indexed; break;
    case I::not_found: code = RecoveryErrc::not_found; break;
    case I::io_error: code = RecoveryErrc::io_error; break;
    case I::corrupt_checkpoint: code = RecoveryErrc::corrupt_checkpoint; break;
    case I::corrupt_wal: code = RecoveryErrc::corrupt_wal; break;
    case I::unsupported_version: code = RecoveryErrc::unsupported_version; break;
    case I::resource_limit: code = RecoveryErrc::resource_limit; break;
  }
  return {code, error.system_error, error.offset};
}

RecoveryError from_segment(const segment::SegmentError& error) {
  if (error.code == segment::SegmentErrc::io_error) {
    return {RecoveryErrc::io_error, error.system_error, error.offset};
  }
  if (error.code == segment::SegmentErrc::unsupported_version) {
    return {RecoveryErrc::unsupported_version, error.system_error, error.offset};
  }
  if (error.code == segment::SegmentErrc::not_found) {
    return {RecoveryErrc::not_found, error.system_error, error.offset};
  }
  return {RecoveryErrc::corrupt_segment, error.system_error, error.offset};
}

template <class T>
Result<T> failure(RecoveryError error) {
  return Result<T>::failure(error.code, error.system_error, error.detail);
}

Result<std::size_t> footer_record_count(const std::filesystem::path& path) {
  platform::wal::UniqueFd descriptor(
      ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  if (!descriptor) {
    return Result<std::size_t>::failure(RecoveryErrc::io_error, errno);
  }
  struct stat metadata {};
  if (::fstat(descriptor.get(), &metadata) != 0) {
    return Result<std::size_t>::failure(RecoveryErrc::io_error, errno);
  }
  if (!S_ISREG(metadata.st_mode) ||
      metadata.st_size < static_cast<off_t>(segment::kSegmentFooterSize) ||
      metadata.st_size > static_cast<off_t>(segment::kMaximumSegmentSize)) {
    return Result<std::size_t>::failure(RecoveryErrc::corrupt_segment);
  }
  std::array<segment::Byte, segment::kSegmentFooterSize> footer{};
  const auto offset =
      static_cast<std::uint64_t>(metadata.st_size) - footer.size();
  const auto st = platform::wal::pread_all(
      descriptor.get(), std::as_writable_bytes(std::span(footer)), offset);
  if (!st) {
    return Result<std::size_t>::failure(
        RecoveryErrc::io_error,
        st.error().sys_errno != 0 ? st.error().sys_errno : EIO);
  }
  std::uint32_t count = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    count |= static_cast<std::uint32_t>(footer[24 + shift / 8]) << shift;
  }
  return Result<std::size_t>::success(count);
}

std::size_t compute_reader_cap(std::size_t configured_max) noexcept {
  long open_max = ::sysconf(_SC_OPEN_MAX);
  std::size_t soft_limit =
      open_max > 0 ? static_cast<std::size_t>(open_max) : 1024;
  struct rlimit rl {};
  if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
      rl.rlim_cur > 0) {
    soft_limit = static_cast<std::size_t>(rl.rlim_cur);
  }
  const std::size_t quarter = std::max<std::size_t>(1, soft_limit / 4);
  return std::max<std::size_t>(1, std::min(configured_max, quarter));
}

class ReaderCache {
 public:
  explicit ReaderCache(std::size_t capacity)
      : capacity_(std::max<std::size_t>(1, capacity)) {}

  struct Lease {
    ReaderCache* cache{nullptr};
    std::uint64_t segment_id{0};
    std::shared_ptr<const segment::SegmentReader> reader{};

    Lease() = default;
    Lease(ReaderCache* c, std::uint64_t id,
          std::shared_ptr<const segment::SegmentReader> r)
        : cache(c), segment_id(id), reader(std::move(r)) {}
    ~Lease() { release(); }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    Lease(Lease&& other) noexcept
        : cache(std::exchange(other.cache, nullptr)),
          segment_id(other.segment_id),
          reader(std::move(other.reader)) {}
    Lease& operator=(Lease&& other) noexcept {
      if (this != &other) {
        release();
        cache = std::exchange(other.cache, nullptr);
        segment_id = other.segment_id;
        reader = std::move(other.reader);
      }
      return *this;
    }

    void release() noexcept {
      reader.reset();
      if (cache != nullptr) {
        cache->decrement_in_flight(segment_id);
        cache = nullptr;
      }
    }
  };

  void put_prewarm(std::uint64_t segment_id,
                   std::shared_ptr<const segment::SegmentReader> reader) {
    std::lock_guard lock(mu_);
    forgotten_.erase(segment_id);
    auto it = entries_.find(segment_id);
    if (it != entries_.end()) {
      lru_.splice(lru_.begin(), lru_, it->second.lru_it);
      it->second.reader = std::move(reader);
      return;
    }
    lru_.push_front(segment_id);
    entries_.emplace(segment_id, Entry{std::move(reader), lru_.begin()});
    evict_excess_locked();
  }

  Lease acquire(std::uint64_t segment_id, const std::filesystem::path& path,
                RecoveryError& err) {
    {
      std::lock_guard lock(mu_);
      if (forgotten_.contains(segment_id)) {
        err = {RecoveryErrc::not_found, 0, segment_id};
        return {};
      }
      if (auto it = entries_.find(segment_id); it != entries_.end()) {
        lru_.splice(lru_.begin(), lru_, it->second.lru_it);
        ++active_in_flight_[segment_id];
        return Lease(this, segment_id, it->second.reader);
      }
      ++opening_[segment_id];
    }
    auto opened = segment::SegmentReader::open(path);
    std::shared_ptr<const segment::SegmentReader> fresh;
    if (opened) {
      fresh = std::make_shared<const segment::SegmentReader>(
          std::move(opened).value());
    }
    std::shared_ptr<const segment::SegmentReader> chosen;
    {
      std::unique_lock lock(mu_);
      if (forgotten_.contains(segment_id)) {
        lock.unlock();
        fresh.reset();
        lock.lock();
        decrement_opening_locked(segment_id);
        err = {RecoveryErrc::not_found, 0, segment_id};
        return {};
      }
      decrement_opening_locked(segment_id);
      if (!opened) {
        err = from_segment(opened.error());
        return {};
      }
      if (auto it = entries_.find(segment_id); it != entries_.end()) {
        lru_.splice(lru_.begin(), lru_, it->second.lru_it);
        chosen = it->second.reader;
      } else {
        lru_.push_front(segment_id);
        entries_.emplace(segment_id, Entry{fresh, lru_.begin()});
        chosen = std::move(fresh);
        evict_excess_locked();
      }
      ++active_in_flight_[segment_id];
    }
    fresh.reset();
    return Lease(this, segment_id, std::move(chosen));
  }

  void evict_and_wait(std::uint64_t segment_id) {
    std::shared_ptr<const segment::SegmentReader> dropped;
    std::unique_lock lock(mu_);
    forgotten_.insert(segment_id);
    if (auto it = entries_.find(segment_id); it != entries_.end()) {
      dropped = std::move(it->second.reader);
      lru_.erase(it->second.lru_it);
      entries_.erase(it);
    }
    lock.unlock();
    dropped.reset();
    lock.lock();
    cv_.wait(lock, [&]() {
      return !opening_.contains(segment_id) &&
             !active_in_flight_.contains(segment_id);
    });
  }

  [[nodiscard]] std::size_t open_count() const noexcept {
    std::lock_guard lock(mu_);
    return entries_.size();
  }

 private:
  struct Entry {
    std::shared_ptr<const segment::SegmentReader> reader;
    std::list<std::uint64_t>::iterator lru_it;
  };

  void evict_excess_locked() {
    while (entries_.size() > capacity_ && !lru_.empty()) {
      const std::uint64_t victim = lru_.back();
      lru_.pop_back();
      entries_.erase(victim);
    }
  }

  void decrement_map_locked(std::unordered_map<std::uint64_t, std::size_t>& m,
                            std::uint64_t segment_id) noexcept {
    if (auto it = m.find(segment_id); it != m.end()) {
      if (it->second <= 1) { m.erase(it); cv_.notify_all(); } else { --it->second; }
    }
  }

  void decrement_opening_locked(std::uint64_t segment_id) noexcept {
    decrement_map_locked(opening_, segment_id);
  }

  void decrement_in_flight(std::uint64_t segment_id) noexcept {
    std::lock_guard lock(mu_);
    decrement_map_locked(active_in_flight_, segment_id);
  }

  std::size_t capacity_{1};
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::unordered_map<std::uint64_t, Entry> entries_;
  std::list<std::uint64_t> lru_;
  std::unordered_map<std::uint64_t, std::size_t> active_in_flight_;
  std::unordered_map<std::uint64_t, std::size_t> opening_;
  std::unordered_set<std::uint64_t> forgotten_;
};

Result<std::size_t> sweep_segment_writer_orphans(int dir_fd) {
  const int dup_fd = ::fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
  if (dup_fd < 0) return Result<std::size_t>::failure(RecoveryErrc::io_error, errno);
  DIR* dir = ::fdopendir(dup_fd);
  if (dir == nullptr) {
    const int err = errno;
    ::close(dup_fd);
    return Result<std::size_t>::failure(RecoveryErrc::io_error, err);
  }
  struct DirCloser {
    DIR* d;
    ~DirCloser() { if (d != nullptr) ::closedir(d); }
  } closer{dir};
  ::rewinddir(dir);
  std::size_t removed = 0;
  for (;;) {
    errno = 0;
    struct dirent* ent = ::readdir(dir);
    if (ent == nullptr) {
      if (errno != 0) return Result<std::size_t>::failure(RecoveryErrc::io_error, errno);
      break;
    }
    const std::string_view name(ent->d_name);
    if (name.size() <= 36 || !parse_segment_name(name.substr(0, 31)).has_value() ||
        name.substr(31, 5) != ".tmp-") {
      continue;
    }
    struct stat st {};
    if (::fstatat(dir_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
      if (errno == ENOENT) continue;
      return Result<std::size_t>::failure(RecoveryErrc::io_error, errno);
    }
    if (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode) || !S_ISREG(st.st_mode)) {
      return Result<std::size_t>::failure(
          RecoveryErrc::io_error, S_ISDIR(st.st_mode) ? EISDIR : EINVAL);
    }
    if (::unlinkat(dir_fd, ent->d_name, 0) != 0) {
      if (errno == ENOENT) continue;
      return Result<std::size_t>::failure(RecoveryErrc::io_error, errno);
    }
    ++removed;
  }
  if (removed > 0) {
    if (const auto st = platform::wal::sync_dir(
            dir_fd, platform::wal::SyncMode::full_barrier);
        !st) {
      return Result<std::size_t>::failure(
          RecoveryErrc::io_error,
          st.error().sys_errno != 0 ? st.error().sys_errno : EIO);
    }
  }
  return Result<std::size_t>::success(removed);
}

}  // namespace

struct RestartStore::Impl {
  std::filesystem::path segment_directory;
  RecoveryLimits limits;
  index::DurableIndex index;
  ReaderCache reader_cache;
  RecoveryInfo info;

  explicit Impl(std::size_t cache_cap) : reader_cache(cache_cap) {}

  [[nodiscard]] Status validate_catalog(
      const std::unordered_map<std::uint64_t,
                               std::filesystem::path>& paths) {
    std::size_t records_checked = 0;
    std::size_t visible_entries = 0;
    for (std::uint64_t id : index.segments()) {
      auto bounded_count = footer_record_count(paths.at(id));
      if (!bounded_count) return {bounded_count.error()};
      const auto count = bounded_count.value();
      if (count > limits.maximum_records_per_segment ||
          count > limits.maximum_records_scanned - records_checked) {
        return {{RecoveryErrc::resource_limit, 0, count}};
      }
      auto reader = segment::SegmentReader::open(paths.at(id));
      if (!reader) return {from_segment(reader.error())};
      if (reader.value().segment_id() != id ||
          reader.value().records().size() != count) {
        return {{RecoveryErrc::corrupt_segment, 0, id}};
      }
      for (const auto& record : reader.value().records()) {
        auto location = index.lookup(record.id);
        if (!location || location.value().segment_id < id ||
            (location.value().segment_id == id &&
             location.value().record != record)) {
          return {{RecoveryErrc::corrupt_checkpoint, 0, id}};
        }
        if (location.value().segment_id == id) ++visible_entries;
      }
      reader_cache.put_prewarm(
          id, std::make_shared<const segment::SegmentReader>(
                  std::move(reader).value()));
      records_checked += count;
    }
    if (visible_entries != index.size()) {
      return {{RecoveryErrc::corrupt_checkpoint, 0, visible_entries}};
    }
    return {};
  }

  [[nodiscard]] Status scan_and_commit(
      const std::filesystem::path& path, std::uint64_t expected_id,
      std::span<const format::DurableReceiptV2> receipts = {}) {
    auto bounded_count = footer_record_count(path);
    if (!bounded_count) return {bounded_count.error()};
    const auto count = bounded_count.value();
    if (info.segments_scanned >= limits.maximum_segments_scanned ||
        count > limits.maximum_records_per_segment ||
        count > limits.maximum_records_scanned - info.records_scanned) {
      return {{RecoveryErrc::resource_limit, 0, count}};
    }
    auto reader = segment::SegmentReader::open(path);
    if (!reader) return {from_segment(reader.error())};
    if (reader.value().segment_id() != expected_id) {
      return {{RecoveryErrc::corrupt_segment, 0, expected_id}};
    }
    if (reader.value().records().size() != count) {
      return {{RecoveryErrc::corrupt_segment, 0, expected_id}};
    }
    const auto status =
        receipts.empty()
            ? index.commit_segment(expected_id, reader.value().records())
            : index.commit_segment_with_receipts(
                  expected_id, reader.value().records(), receipts);
    if (!status) return {from_index(status.error)};
    reader_cache.put_prewarm(
        expected_id, std::make_shared<const segment::SegmentReader>(
                         std::move(reader).value()));
    ++info.segments_scanned;
    info.records_scanned += count;
    info.peak_scan_records = std::max(info.peak_scan_records, count);
    return {};
  }
};

RestartStore::RestartStore() noexcept = default;
RestartStore::~RestartStore() = default;
RestartStore::RestartStore(RestartStore&&) noexcept = default;
RestartStore& RestartStore::operator=(RestartStore&&) noexcept = default;
RestartStore::RestartStore(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<RestartStore> RestartStore::open(
    const std::filesystem::path& segment_directory,
    const std::filesystem::path& state_directory, RecoveryLimits limits) {
  if (segment_directory.empty() || state_directory.empty() ||
      limits.maximum_segments_scanned == 0 ||
      limits.maximum_records_per_segment == 0 ||
      limits.maximum_records_scanned == 0 ||
      limits.max_open_readers == 0) {
    return Result<RestartStore>::failure(RecoveryErrc::invalid_argument);
  }
  std::size_t segment_orphans_swept = 0;
  if (limits.sweep_segment_tmp_orphans) {
    auto dir_res = platform::wal::open_directory_nofollow(
        segment_directory, /*create_if_missing=*/false);
    if (!dir_res) {
      return Result<RestartStore>::failure(
          RecoveryErrc::io_error,
          dir_res.error().sys_errno != 0 ? dir_res.error().sys_errno : ENOENT);
    }
    auto sw_res = platform::wal::sweep_temp_orphans(dir_res.value().get());
    if (!sw_res) {
      return Result<RestartStore>::failure(
          RecoveryErrc::io_error,
          sw_res.error().sys_errno != 0 ? sw_res.error().sys_errno : EIO);
    }
    auto seg_sw_res = sweep_segment_writer_orphans(dir_res.value().get());
    if (!seg_sw_res) {
      return failure<RestartStore>(seg_sw_res.error());
    }
    segment_orphans_swept = sw_res.value() + seg_sw_res.value();
  }
  std::error_code discovery_error;
  std::filesystem::directory_iterator iterator(segment_directory, discovery_error);
  if (discovery_error) {
    return Result<RestartStore>::failure(RecoveryErrc::io_error,
                                         discovery_error.value());
  }
  std::unordered_map<std::uint64_t, std::filesystem::path> paths;
  const std::filesystem::directory_iterator end;
  while (iterator != end) {
    const auto path = iterator->path();
    const auto id = parse_segment_name(path.filename().string());
    if (id) {
      if (paths.size() >= limits.maximum_segments_scanned ||
          paths.size() >= limits.index_limits.maximum_segments) {
        return Result<RestartStore>::failure(RecoveryErrc::resource_limit);
      }
      paths.emplace(*id, path);
    }
    iterator.increment(discovery_error);
    if (discovery_error) {
      return Result<RestartStore>::failure(RecoveryErrc::io_error,
                                           discovery_error.value());
    }
  }
  auto restored = index::DurableIndex::open(state_directory, limits.index_limits);
  if (!restored) return failure<RestartStore>(from_index(restored.error()));

  const std::size_t cache_cap = compute_reader_cap(limits.max_open_readers);
  auto implementation = std::make_unique<Impl>(cache_cap);
  implementation->segment_directory = segment_directory;
  implementation->limits = limits;
  implementation->index = std::move(restored).value();
  implementation->info.checkpoint_restored =
      implementation->index.open_info().checkpoint_loaded;
  implementation->info.torn_wal_tail_discarded =
      implementation->index.open_info().torn_wal_tail_discarded;
  implementation->info.wal_transactions_replayed =
      implementation->index.open_info().wal_transactions_replayed;
  implementation->info.orphans_swept =
      segment_orphans_swept + implementation->index.open_info().orphans_swept;

  const auto known = implementation->index.segments();
  std::unordered_set<std::uint64_t> known_set(known.begin(), known.end());
  for (std::uint64_t id : known) {
    if (!paths.contains(id)) {
      return Result<RestartStore>::failure(RecoveryErrc::missing_segment, 0, id);
    }
  }
  if (!known.empty()) {
    const auto status = implementation->validate_catalog(paths);
    if (!status) return failure<RestartStore>(status.error);
  }
  std::vector<std::uint64_t> unindexed;
  for (const auto& [id, path] : paths) {
    static_cast<void>(path);
    if (!known_set.contains(id)) unindexed.push_back(id);
  }
  std::sort(unindexed.begin(), unindexed.end());
  for (std::uint64_t id : unindexed) {
    const auto status = implementation->scan_and_commit(paths.at(id), id);
    if (!status) return failure<RestartStore>(status.error);
  }
  if (!unindexed.empty() && limits.checkpoint_after_scan) {
    const auto status = implementation->index.checkpoint();
    if (!status) return failure<RestartStore>(from_index(status.error));
  }
  return Result<RestartStore>::success(RestartStore(std::move(implementation)));
}

Status RestartStore::admit(const std::filesystem::path& sealed_segment) {
  return admit_with_receipts(sealed_segment, {});
}

Status RestartStore::admit_with_receipts(
    const std::filesystem::path& sealed_segment,
    std::span<const format::DurableReceiptV2> receipts) {
  if (!impl_ || sealed_segment.empty()) {
    return {{RecoveryErrc::invalid_argument, 0, 0}};
  }
  std::error_code error;
  const auto expected_directory = std::filesystem::weakly_canonical(
      impl_->segment_directory, error);
  if (error) return {{RecoveryErrc::io_error, error.value(), 0}};
  const auto actual = std::filesystem::weakly_canonical(sealed_segment, error);
  if (error) return {{RecoveryErrc::io_error, error.value(), 0}};
  if (actual.parent_path() != expected_directory) {
    return {{RecoveryErrc::invalid_argument, 0, 0}};
  }
  const auto id = parse_segment_name(actual.filename().string());
  if (!id) return {{RecoveryErrc::invalid_argument, 0, 0}};
  return impl_->scan_and_commit(actual, *id, receipts);
}

Status RestartStore::forget_segment(std::uint64_t segment_id) {
  if (!impl_ || segment_id == 0) {
    return {{RecoveryErrc::invalid_argument, 0, 0}};
  }
  const auto st = impl_->index.forget_segment(segment_id);
  if (!st) {
    return {from_index(st.error)};
  }
  impl_->reader_cache.evict_and_wait(segment_id);
  return {};
}

Status RestartStore::checkpoint() {
  if (!impl_) return {{RecoveryErrc::invalid_argument, 0, 0}};
  const auto status = impl_->index.checkpoint();
  return status ? Status{} : Status{from_index(status.error)};
}

Result<index::Location> RestartStore::lookup(const segment::RecordId& id) const {
  if (!impl_) return Result<index::Location>::failure(RecoveryErrc::invalid_argument);
  auto result = impl_->index.lookup(id);
  if (!result) return failure<index::Location>(from_index(result.error()));
  return Result<index::Location>::success(std::move(result).value());
}

Result<format::DurableReceiptV2> RestartStore::lookup_receipt(
    const segment::RecordId& id) const {
  if (!impl_) {
    return Result<format::DurableReceiptV2>::failure(
        RecoveryErrc::invalid_argument);
  }
  auto result = impl_->index.lookup_receipt(id);
  if (!result) {
    return failure<format::DurableReceiptV2>(from_index(result.error()));
  }
  return Result<format::DurableReceiptV2>::success(std::move(result).value());
}

Result<segment::Bytes> RestartStore::read(const segment::RecordId& id) const {
  auto location = lookup(id);
  if (!location) return failure<segment::Bytes>(location.error());
  const auto path = impl_->segment_directory / segment_name(location.value().segment_id);
  RecoveryError err{};
  auto lease =
      impl_->reader_cache.acquire(location.value().segment_id, path, err);
  if (!lease.reader) return failure<segment::Bytes>(err);
  auto bytes = lease.reader->read(location.value().record);
  if (!bytes) return failure<segment::Bytes>(from_segment(bytes.error()));
  return Result<segment::Bytes>::success(std::move(bytes).value());
}

std::vector<index::Location> RestartStore::entries() const {
  return impl_ ? impl_->index.entries() : std::vector<index::Location>{};
}
std::size_t RestartStore::size() const noexcept {
  return impl_ ? impl_->index.size() : 0;
}
std::size_t RestartStore::open_reader_count() const noexcept {
  return impl_ ? impl_->reader_cache.open_count() : 0;
}
const RecoveryInfo& RestartStore::recovery_info() const noexcept {
  static const RecoveryInfo empty;
  return impl_ ? impl_->info : empty;
}

}  // namespace harnessfs::store::recovery
